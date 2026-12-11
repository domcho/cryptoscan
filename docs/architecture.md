# Architecture

```
hosts, networks ──> discover ──> scanner ──> probe (ssh | tls | starttls) ─┐
                                                └── net (Dialer)           ├─> classify ──> EndpointResult
folders ──────────> code scanner (rules + artefact detectors) ─────────────┘       ▲              │
                                                                     catalog, rules, policy (YAML)│
                                                             report (text, JSON) <────────────────┤
                                                   store (SQLite) <── CLI and web interface <─────┘
```

| Module | Responsibility |
|---|---|
| `probes/target.py` | Parse and validate `[scheme://]host[:port]`. |
| `probes/net.py` | `Dialer` (resolve once, pace, count, budget) and `Connection` (deadline, bounded reads). |
| `probes/detect.py` | Decide SSH, SMTP, IMAP, POP3 or TLS from the server's greeting, for a target given without a scheme on an unknown port. |
| `probes/ssh.py` | Read the banner and KEXINIT; one connection. |
| `probes/tls/wire.py` | Build ClientHello bytes; parse ServerHello, HelloRetryRequest, Certificate, ServerKeyExchange. |
| `probes/tls/probe.py` | Enumeration strategy and assembly of the result. |
| `probes/tls/handshake13.py` | TLS 1.3 key exchange and decryption of the server's first flight, to read its certificate. |
| `probes/tls/certs.py` | Certificate metadata and classification. |
| `catalog/` | Load and validate the algorithm catalogue. |
| `policy.py`, `policy.yaml` | The judgements that follow advice (accepted curves, smallest key size, single-algorithm ratings, recommendation texts); every rating passes through it. |
| `classify.py` | Rating + role → severity; endpoint verdict. |
| `models.py` | The data types shared by probes, classification, reports and the store. |
| `scanner.py` | Run probes over targets, a few endpoints at a time. |
| `report.py`, `cli.py` | JSON and text output; command line. |
| `store.py`, `tracking_cli.py` | SQLite tracking of assets, scans and findings; the commands that read and update it. |
| `discover.py` | Expand a small network to addresses and find open ports from a short list. |
| `probes/starttls.py` | Ask an SMTP, IMAP or POP3 server to start TLS, so the TLS probe can run. |
| `code/rules.py`, `code/data/rules.yaml` | Code-scanning rules and the table rating captured algorithm names. |
| `code/scan.py` | Walk a source tree, apply rules line by line, group hits into findings. |
| `code/artefacts.py` | TLS and SSH configuration, PEM certificates and keys, dependency manifests. |
| `web/server.py` | Local HTTP server: access control, routing, forms. |
| `web/pages.py`, `web/static/` | HTML, styling, and one small script that updates scan progress and tells Demaratus a page is open. |
| `web/jobs.py` | Scans started from the web interface, one at a time, in a background thread. |
| `web/agent.py` | The assistant link: what an AI assistant can read and do, and the guide it is given. |
| `web/picker.py` | The system's folder dialog, run as a child process. |
| `web/macapp.py` | The Dock presence of the Mac app (reopen and quit). |

A probe is a function `(Target, Dialer, Catalog) -> EndpointResult`, listed in
`probes.PROBES`. Probes never raise for network or protocol problems; they
return a result with `error` set, or partial results with a note.

## SSH

RFC 4253 has both sides send `SSH_MSG_KEXINIT` straight after the version
banner, unencrypted. It contains ordered name-lists of every key exchange,
host key, cipher and MAC algorithm the server supports. Demaratus sends its own
identification line, reads the server's banner and KEXINIT, and disconnects.

In SSH the *client's* order decides: the first algorithm in the client's list
that the server also supports is used. So the catalogue holds the preference
lists of representative clients, and the report shows what each would get.

## TLS

### Why hand-built messages

A scanner that drives OpenSSL can only offer what that OpenSSL build
implements. If it lacks ML-KEM, "the server does not support X25519MLKEM768"
and "I could not ask" look the same. Demaratus writes the ClientHello itself, so
any code point can be offered on any machine.

### Finding accepted groups without doing any cryptography

RFC 8446 section 4.2.8 lets a client send an empty `key_share`. A server that
supports one of the offered groups must then reply with a HelloRetryRequest
naming it. So each probe is: offer a list of groups, read which one the server
names, drop it, repeat until the server refuses. No keys are generated.

The same loop, with one accepted group fixed, enumerates TLS 1.3 cipher
suites. For TLS 1.2 and earlier the ServerHello names the chosen suite, and
the plaintext ServerKeyExchange names the curve or carries the DH prime.

Groups are offered post-quantum first, so the first pick is what a
post-quantum capable client would get. One extra probe with the list reversed
shows whether the server applies its own preference or follows the client; a
preference rank is only reported in the first case.

### Reading the TLS 1.3 certificate

Everything after ServerHello is encrypted in TLS 1.3. `handshake13.py`
performs the key exchange for one accepted group (X25519, the NIST curves, or
an ML-KEM hybrid), derives the server handshake traffic key per RFC 8446
section 7.1, and decrypts up to CertificateVerify. That yields the chain and
the signature scheme the server actually signs with. Demaratus then closes the
connection: it never verifies, never sends Finished, and never has an
application traffic key.

The key schedule is checked against the RFC 8448 test vectors.

### Cost

Roughly one connection per accepted group and suite, plus one refusal per
list: typically 15 to 50 per endpoint. `--delay` paces them and
`--max-connections` caps them; a scan that hits the cap returns what it has.

## Data model

`EndpointResult` holds a list of `Observation`s. An observation is one
algorithm in one place (`context`), with a role, the two ratings, a severity
and issue tags. `Observation.key` (`context|name`) is stable across scans.

Tracking (`store.py`) turns observations into findings. In code, each
observation with an issue is a finding, followed over time by its key. A
network endpoint has one finding, whose `details["items"]` lists every weak
option the endpoint accepts (severity low or higher); it resolves when a
complete scan sees none.

TLS 1.2 cipher suites bundle four algorithms. They are one observation each,
rated by the weakest part, with the four parts in `details.components`.

## Code scanning

A source tree is scanned into the same `EndpointResult` as an endpoint, with
`protocol = "code"` and target `code:<path>`, so reporting and tracking need
no second model. An observation's `context` is the file's relative path and
its name is the use found (`Cipher: RSA/ECB/PKCS1Padding`). All occurrences in
one file are one observation with the line numbers in `details`, so a finding
keeps its identity when lines move.

There are two kinds of rule. A *capture* rule names an API and captures the
algorithm string passed to it; the string is looked up in the `algorithms`
table, and the role follows from how the API uses it (RSA in a cipher is key
exchange, RSA in a signature is authentication). A *fixed* rule is a pattern
that is a finding by itself (`crypto.createECDH(`). Configuration directives
and PEM blocks are handled in `artefacts.py`, reusing the network catalogue
to rate SSH algorithm names, TLS groups and cipher suites, and certificates.

The scanner reads text and nothing else. It skips dependency and build
folders, binary files, files over 1 MiB and lines over 2000 characters, never
follows symbolic links, and stops at 50,000 files.

## Web interface

`demaratus serve` runs Python's standard `http.server` on 127.0.0.1. Pages are
rendered on the server as plain HTML with one stylesheet and no front-end
build. One small script polls `/jobs/<id>.json` to update the progress of a
running scan; without it the page falls back to reloading itself. The same
script calls `/alive` from every open page: started without a terminal on
Windows, Demaratus stops by itself about an hour after the last page is
closed. Only signed-in requests count as a page being open. The wait is that
long because a browser puts a tab it has not shown for a while to sleep, and a
sleeping tab calls nothing: a shorter wait stopped Demaratus under tabs that
were still open. The Mac app instead runs a Tk event loop on its main thread
(`web/macapp.py`), which puts it in the Dock and lets macOS open it again
while it runs. Quit from the Dock during a scan or with the folder dialog open
does not stop it: it opens the page that asks first (`/quit`).

The two platforms differ on purpose. The idle stop exists only so that a
program nobody can see is not left running. On a Mac the Dock icon shows that
it is running and offers Quit, and an app that left the Dock by itself would
surprise its user, so the Mac app has no idle stop. On Windows nothing is
visible, so the timer is the safeguard. `demaratus serve` has no idle stop
either: its terminal shows that it is running.

Each request opens its own SQLite
connection. A scan runs in one background thread and writes results as they
arrive.

The database keeps two records of scanning. A *run* (table `runs`) is one scan
as a person asked for it: the targets or folders given, the ports, when it
started and finished, and how it ended. The `scans` table holds what a run
recorded for each asset it covered, linked to the run by `run_id`. The History
page and `demaratus history` read the runs. A run is created when the scan
starts, so a scan that reaches nothing still appears, and one left unfinished
by a Demaratus that stopped is closed as failed at the next scan. Deleting a
run removes it from the history and clears `run_id` on its scans; on request it
also deletes the assets that no other run covers, with their findings. Scans
recorded before the history existed belong to no run. See
[security-design.md](security-design.md) for the access model.
