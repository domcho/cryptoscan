# Demaratus

Demaratus finds weak cryptography in your network services and your code, so
that you can plan its replacement. It is a small utility for small networks
and a handful of code bases: it runs on your own computer and needs no server.

What counts as weak keeps changing. Algorithms fall to new attacks, advisories
raise the smallest acceptable key size or retire a curve, and a quantum
computer will break most of the public-key cryptography in use. Demaratus
rates everything it finds against both kinds of threat:

- **Today's attacks:** broken and weak algorithms, modes and protocol versions
  (MD5, SHA-1, RC4, CBC, TLS 1.0), short keys, SSH servers open to the Terrapin
  attack, and whatever current advisories flag. The defaults follow the advice published up to December 2026,
  including the advisories that followed AI-assisted discoveries in
  cryptography. When the advice moves again, you change the ratings on the
  Settings page; no new version is needed.
- **Quantum attacks:** RSA, Diffie-Hellman and elliptic curves, which a
  quantum computer will break, and whether a post-quantum replacement is in
  place.

What it looks at:

- **Network:** scans SSH, TLS and mail (STARTTLS) services, lists **every**
  algorithm each one accepts, and marks which are weak or vulnerable. Give it
  hosts or a small network such as `192.168.1.0/24`.
- **Code:** reads source trees, server configuration, container files,
  certificates and keys, and shows the file and line where weak cryptography
  is used.
- **Tracking:** keeps findings with status, owner, due date and history, in a
  local web interface or from the command line.

Most TLS and SSH checkers report what one handshake negotiated. That hides the
real exposure: a server that offers its strongest option to modern clients may
still accept a weak one from everyone else. Demaratus lists everything a
server accepts, not only what it prefers.

![The Demaratus dashboard: how many assets are exposed to today's and to quantum attacks, and the findings to fix next](docs/screenshot.png)

> **Status: alpha.** Everything described here works and is tested, the
> network probes against servers with known configurations.

## Get it

Download, unzip, double-click. Nothing is installed, and there is nothing else
to download: no Python, no account, no internet connection once you have it.

Demaratus is free and made by volunteers, so the downloads are not signed
with a paid certificate. Windows and macOS therefore warn about a download
started from the browser. The one-line install for each system avoids that
warning and checks the download for you; it is the way we recommend.

### Windows

**The short way.** Open PowerShell (press the Windows key, type
`PowerShell`, press Enter), paste this line and press Enter:

```powershell
irm https://raw.githubusercontent.com/domcho/demaratus/main/install.ps1 | iex
```

It downloads the latest release, checks it against the published checksum,
puts Demaratus in `%LOCALAPPDATA%\Programs\Demaratus`, adds it to the Start
menu and opens it. It needs no administrator rights, and Windows shows no
warning, because the warning applies only to files downloaded with a browser.
Running the line again updates Demaratus. [install.ps1](install.ps1) is short
enough to read first.

**By hand.**

1. Download **Demaratus-Windows.zip** from the
   [latest release](../../releases/latest).
2. Right-click the zip, choose **Extract All**, and open the `Demaratus`
   folder inside the one it makes. Keep the folder anywhere you like.
3. Double-click **Demaratus**. Windows shows "Windows protected your PC":
   click **More info**, then **Run anyway**. Windows asks again for each new
   version you download this way.

> **Do not make a habit of clicking Run anyway.** That screen is Windows
> telling you it cannot vouch for the program, and it is one of the few
> things that stands between you and malware passed off as something useful.
> The steps above include it only for convenience. Before you click it, for
> Demaratus or for any other program, take the time to be sure the file is
> safe: that you downloaded it yourself from the publisher's own page (for
> Demaratus, the [releases page](../../releases/latest) of this project and
> nowhere else), and that it matches the checksum the publisher lists (see
> [Check a download](#check-a-download)). If you cannot check, do not run it:
> use the short way above, which makes those checks for you.

Demaratus opens in your browser.

### Mac

Demaratus needs a Mac with an Apple chip (M1 or later; Apple menu, **About
This Mac** says which you have). Older Macs with an Intel chip are not
supported.

**The short way.** Open Terminal (press Command-Space, type `Terminal`, press
Return), paste this line and press Return:

```sh
curl -fsSL https://raw.githubusercontent.com/domcho/demaratus/main/install.sh | sh
```

It downloads the latest release, checks it against the published checksum,
puts Demaratus in Applications and opens it. It asks for no password, and
macOS shows no warning, because the warning applies only to files downloaded
with a browser. [install.sh](install.sh) is short enough to read first.

**By hand.**

1. Download **Demaratus-Mac.zip** from the
   [latest release](../../releases/latest).
2. Double-click the zip. Move the **Demaratus** app it makes to Applications,
   or leave it where it is.
3. Double-click **Demaratus**. The first time, macOS says it could not verify
   the app: click **Done**. Open **System Settings**, **Privacy & Security**,
   scroll down to "Demaratus was blocked", click **Open Anyway** and confirm.

Either way, macOS asks once whether Demaratus may find devices on your local
network: click **Allow**. Scans of your own network need it, and one started
before you answer finds nothing: run it again. To change the answer later,
open **System Settings**, **Privacy & Security**, **Local Network**.

Demaratus opens in your browser. It has no window of its own, but it sits in
the Dock while it runs: click its icon to open it again, and quit it there.
Quit during a scan does not stop it at once: it opens a page that asks first.

### If the download is blocked, or you prefer a terminal

Some computers refuse unsigned apps outright (for example Windows 11 with
Smart App Control on), and the PowerShell line does not change that.
Installing with uv or pipx avoids those checks, and is
also the way to get the command line and to run Demaratus on Linux. With
[uv](https://docs.astral.sh/uv/), which fetches Python itself:

```sh
uv tool install git+https://github.com/domcho/demaratus
```

or, if you already have Python 3.12 or later, `pipx install git+https://github.com/domcho/demaratus`.
Then run `demaratus-web`, or `demaratus serve` to see the link in the terminal.

### Check a download

Each release lists the SHA-256 checksum of its files in `SHA256SUMS.txt`.
Compare with `certutil -hashfile Demaratus-Windows.zip SHA256` on Windows or
`shasum -a 256 Demaratus-Mac.zip` on a Mac.

### Update it

To find out whether there is a newer version, open **Help** and press
**Check for updates**, or run `demaratus check-updates`. Demaratus never
checks by itself: only that button and that command ask GitHub for the
latest release. Nothing about the computer or your findings is sent; GitHub
sees the computer's internet address, as with any website. When a newer
version exists, the page shows what is new and how to update.

1. Stop the one that is running: press **Stop Demaratus** at the foot of the
   sidebar, or on a Mac quit it in the Dock. A copy that is still running
   keeps the old program in use, and on a Mac the new one then fails to open
   (error -47).
2. Delete the old `Demaratus` folder (Windows) or app (Mac), and download the
   new one as above. Running the one-line install again does both. Your
   findings and settings are kept.

### Remove it

1. In Demaratus, open **Settings** and press **Delete all Demaratus data**
   at the foot of the page. That deletes your findings and settings and stops
   Demaratus.
2. Delete the `Demaratus` folder (Windows) or the Demaratus app (Mac).
   Installed with the PowerShell line, the folder is
   `%LOCALAPPDATA%\Programs\Demaratus`; also delete the Start menu
   shortcut `Demaratus` in `%APPDATA%\Microsoft\Windows\Start Menu\Programs`.
   If you installed from a terminal with uv or pipx:
   `uv tool uninstall demaratus` or `pipx uninstall demaratus`.

Nothing else is left on the computer. If you already deleted the program, the
data is the folder `%LOCALAPPDATA%\demaratus` on Windows,
`~/Library/Application Support/demaratus` on a Mac and
`~/.local/share/demaratus` on Linux: delete it by hand.

## Use

### Web interface

Start Demaratus as above. It has no window of its own: the browser tab is all
of it, and closing the tab does not stop it.

- **To come back to it**, start Demaratus again (on a Mac, clicking its Dock
  icon does the same): it opens a new tab on the one that is already running. A tab that Demaratus did not open itself (an
  old tab, a typed address) is refused and tells you to do this.
- **On a Mac** it stays in the Dock until you quit it there or press **Stop
  Demaratus**. It does not stop by itself: the Dock icon shows that it is
  running.
- **On Windows** nothing shows that it is running, so it stops by itself about
  an hour after its last tab is closed, unless a scan is running. A tab that
  the browser has put to sleep counts as closed: if you come back to one and it
  says Demaratus has stopped, start Demaratus again.
- Started with `demaratus serve` in a terminal, it runs until you stop it,
  and the way back is the link it printed. `demaratus-web` behaves as the
  Windows app does.

Everything can be done from the browser. Start scans from the **Scan** page:
type hosts or a network, or press **Choose a folder** to pick code folders in
your system's usual folder window. Then work through the results under
**Assets** and **Findings**. **History** lists every scan that has run (see
[Scan history](#scan-history)). **Stop Demaratus** at the foot of the sidebar
stops it, after asking you to confirm. The interface listens on your own computer only (127.0.0.1) and cannot be exposed
to the network.

### Fix findings with an AI assistant

A coding assistant that runs on your computer, such as Claude Code, can read
the findings and help you fix them. Open a finding (or the **Help** page), copy
the message shown under the heading about fixing with an AI assistant and
paste it to the assistant. It reads like this:

```text
Use curl to read http://127.0.0.1:8765/agent/<key>/ and follow what it says. Then help me fix finding #3.
```

The link in the message explains itself to the assistant. Through it the
assistant can read your assets and findings, record progress on a finding, and
scan an asset again to confirm a fix. It cannot scan anything new, delete
anything or change settings. The link works only on your computer and only
until Demaratus stops; treat it like a password. What you paste into an
assistant, and what it reads through the link, goes to that assistant's
provider.

### Command line

```sh
demaratus scan example.com ssh://host.example 10.0.0.5:8443 smtp://mail.example
demaratus scan 192.168.1.0/24                     # find and scan services on a small network
demaratus scan -f targets.txt --format json -o report.json
demaratus scan example.com --issues-only --fail-on high   # exit status 2 on findings

demaratus code ~/projects/shop-api ~/projects/shop-web    # source, configuration, keys

demaratus check-updates                           # is a newer version released?
```

A network target is `[scheme://]host[:port]`. Schemes: `ssh`, `tls`, `https`,
`smtps`, `imaps`, `pop3s`, `ldaps`, and `smtp`, `imap`, `pop3` for STARTTLS.
Without a scheme, well-known ports decide the protocol and other ports are
detected by connecting. A host with no scheme and no port (`example.com`,
`192.168.1.10`) is tried on a short list of ports (`--ports`: SSH, HTTPS,
mail and others) and every service found is scanned. The same happens for
each address of a network (`192.168.1.0/24` or `192.168.1.10-50`, at most
1024 addresses). The web interface takes the same targets. `demaratus scan --help` and
`demaratus code --help` list every option.

**Only scan systems you own or are authorised to test.**

### Example

```text
tls://shop.example:443
  Verdict:  PQ OPTIONAL - post-quantum key exchange is offered, but classical is still accepted

  What a client ends up with (key exchange)
    Post-quantum capable client (TLS 1.3)        X25519MLKEM768 (TLS 1.3)                         safe (hybrid)
    TLS 1.3 client without post-quantum support  x25519 (TLS 1.3)                                 VULNERABLE
    TLS 1.2-only client                          TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256 (TLS 1.2)  VULNERABLE

  Key exchange
    #  Algorithm                              Seen in                     Quantum        Classical  Severity
    1  X25519MLKEM768  [ML-KEM-768 + X25519]  TLS 1.3 key exchange group  safe (hybrid)  ok         -
    2  x25519                                 TLS 1.3 key exchange group  VULNERABLE     weak       HIGH
    3  secp256r1  [ECDH P-256]                TLS 1.3 key exchange group  VULNERABLE     weak       HIGH

  Authentication
    -  rsa_pss_rsae_sha256  [RSA-PSS]         TLS 1.3 handshake signature  VULNERABLE    ok         MEDIUM
    -  RSA 2048  [RSA]                        X.509 leaf public key        VULNERABLE    weak       MEDIUM
```

## Scan code

`demaratus code <folder>` reads a source tree and reports, by file and line:

| What | Examples |
|---|---|
| Cryptographic API calls | Java and Kotlin (JCA, Spring, JWT libraries), JavaScript and TypeScript (Node `crypto`, WebCrypto, NestJS JWT), PHP (OpenSSL, sodium, phpseclib), Python, Go, C#, Ruby |
| Server configuration | nginx, Apache, HAProxy, OpenSSH, Spring `application.properties` / `.yml` |
| Containers and scripts | key generation in Dockerfiles, Compose files, shell scripts and CI files |
| Certificates and keys | PEM certificates, private and public keys, SSH public keys |
| Dependencies | crypto libraries declared in `package.json`, `pom.xml`, `composer.json` and others (listed as notes) |

Files are only read as text. Nothing in the repository is executed, built or
installed, and symbolic links are not followed, so it is safe to scan code you
do not trust. To scan a remote repository, clone it first.

Matching is by pattern, line by line. It shows where cryptography is named,
not every way it is reached, and it can flag a line that is not a security
use (an MD5 checksum, for example). Mark such a finding as a false positive,
or add a comment containing `demaratus:ignore` to the line.

## Keep the ratings current

What counts as safe changes as research and official advice move on, sometimes
within days: a new attack, an advisory, an announcement by a browser vendor.
The judgements that follow advice are not built into the program: which elliptic
curves are acceptable, the smallest acceptable RSA or DH size, the rating of
any single algorithm, and the text of the recommendations.

Open **Settings** in the web interface to change them. Your changes are kept
in `policy.yaml` in the data folder and are used by command-line scans too. A
change applies to scans made after it; scan an asset again to re-rate its
findings. The defaults, and the advisories they follow, are described in
[docs/catalog.md](docs/catalog.md).

## Track findings over time

Scans started from the web interface are always recorded. On the command line,
add `--save`. Each piece of work becomes a finding that keeps its status,
owner, due date and history across scans.

- A network endpoint is one finding, "accepts weak cryptography", with the
  list of every weak option it accepts. It stays open until a scan sees none
  of them; its history records which options went away between scans.
- In code, each use of an algorithm in a file is a finding.

```sh
demaratus scan -f targets.txt --save
demaratus code ~/projects/shop-api --save
demaratus assets                                  # posture and open findings per endpoint
demaratus history                                 # every saved scan: when, what, result
demaratus findings --min-severity high            # what still needs work, worst first
demaratus show 12                                 # one finding with its full history
demaratus update 12 --status in_progress --owner "Ana" --due 2027-06-30 --comment "Upgrade planned"
demaratus findings --all --format csv > findings.csv
```

- Scanning the same endpoint or folder again updates its findings; it never
  duplicates them. A code finding is identified by file and use, so it
  survives lines moving.
- A finding that a later scan no longer observes is marked `resolved`
  automatically, and reopened if it comes back. `resolved` cannot be set by
  hand: it takes evidence.
- A scan that fails or is cut short resolves nothing.
- `accepted_risk` and `false_positive` take a finding off the active list
  while keeping it on record.

### Scan history

Every scan is kept in a history: when it ran, what you asked it to scan (the
addresses, networks and ports, or the folders), how it ended and what it
covered. A scan that found nothing is listed too, so you can see which
networks you have already been through. The history is in the database and is
there again the next time you start Demaratus. Times are shown in your
computer's local time.

- In the web interface, open **History**. Each scan opens to the assets it
  covered.
- On the command line, `demaratus history` lists the scans saved with `--save`
  (`--format json` for the full record).

**Delete** takes a scan out of the history. The assets it covered and their
findings stay, unless you tick the box to delete them too: then the assets
that only this scan covered are deleted with their findings and history, and
the page lists them first. An asset that another scan in the history also
covered is always kept. To remove an asset whatever scanned it, delete it on
the **Assets** page.

The database is a single local SQLite file (`--db`, or `DEMARATUS_DB`; by default
in your per-user data directory). It lists weaknesses of real systems: protect
it accordingly.

## What is reported

For each endpoint, every accepted algorithm with its role, where it was seen,
and two independent ratings:

- **Today's attacks** (the `Classical` column on the command line): `ok`,
  `weak` or `broken` (`unknown` for a name that is not in the catalogue).
  Covers broken hashes and ciphers (MD5, SHA-1, RC4, CBC),
  old protocol versions, and the keys and curves that current advisories call
  too small. By default that means RSA and DH below 3072 bits and every
  elliptic curve except P-384 and P-521; see
  [Keep the ratings current](#keep-the-ratings-current).
- **Quantum attacks** (the `Quantum` column): `vulnerable` (broken by Shor's
  algorithm: RSA, DH, ECDH, ECDSA, EdDSA), `hybrid` or `pqc` (safe), `safe`
  (symmetric with adequate margin), `reduced` (128-bit symmetric: margin
  reduced by Grover's algorithm, still accepted by NIST).

Severity follows the role, because urgency does:

| Severity | When |
|---|---|
| High | Anything broken by today's attacks. Also quantum-vulnerable **key exchange**, and protocol versions that cannot negotiate a post-quantum one (TLS 1.2 and earlier): traffic recorded today can be decrypted once a quantum computer exists. |
| Medium | Quantum-vulnerable **authentication** (certificates, host keys, handshake signatures). Only exploitable once a quantum computer exists. Also public-key use in code whose purpose is not known. |
| Low | Weak against today's attacks, or not in the catalogue and needing review. |
| Info | Reduced symmetric margin. |

### Quantum readiness

Each endpoint also gets one verdict on its key exchange, the part of the
quantum threat that matters already (traffic recorded now can be decrypted
later):

| Verdict | Meaning |
|---|---|
| `classical_only` | No post-quantum key exchange is offered. All traffic can be recorded now and decrypted later. |
| `pq_optional` | Post-quantum key exchange is offered, but classical is still accepted. Older clients, and anyone forcing a downgrade, get vulnerable crypto. |
| `pq_enforced` | Only post-quantum or hybrid key exchange is accepted. |
| `unknown` | The key exchange could not be assessed. |

The JSON report carries the same data, plus certificate details and a stable
`key` per finding for tracking across scans.

## How it scans

- **SSH**: one connection. The server's first packet lists all its
  algorithms in the clear, before authentication.
- **TLS**: Demaratus builds its own handshake messages instead of driving a TLS
  library, so it can offer any algorithm regardless of what the local OpenSSL
  supports. It repeats the handshake, each time removing what the server chose,
  until the server refuses. To read the certificate on TLS 1.3 it completes
  the key exchange (including ML-KEM hybrids) and decrypts the server's reply.
  Typically 15 to 50 short connections per endpoint.
- **Mail (STARTTLS)**: Demaratus sends the one or two commands that ask an
  SMTP, IMAP or POP3 server to start TLS, then scans as for TLS.
- **Networks**: one plain connection per address and port to see what is
  open. Only the listed ports are tried; Demaratus is not a general port scanner.

Demaratus never logs in, never sends application data and never completes a
session. Connections are paced, and each endpoint has a connection budget.
See [docs/architecture.md](docs/architecture.md).

## Limits

- TLS scanning covers TLS 1.0 to 1.3, directly or after STARTTLS on SMTP, IMAP
  and POP3. QUIC, SSL 3.0, IPsec, other STARTTLS protocols and endpoints that
  require a client certificate are not covered.
- Code scanning is pattern matching, not program analysis (see above).
  Binary key stores (`.p12`, `.jks`) are listed but not opened.
- SSH host key sizes are not read (that needs a key exchange). The algorithm
  is enough to decide quantum vulnerability.
- Results describe one address at one moment. Load-balanced services can
  differ between nodes.
- The classification of each algorithm lives in
  [`src/demaratus/catalog/data`](src/demaratus/catalog/data), and the judgements
  that follow advice in [`policy.yaml`](src/demaratus/policy.yaml). They reflect
  published advice at the time of release; bring them up to date on the
  Settings page.

## Scope

Demaratus is meant to stay small: a utility for a small business or an
independent contractor, run locally. It is not a hosted service and has no
user accounts, scheduling or enterprise report formats. Ideas that fit that
scope are welcome, in particular catalogue entries, code rules for more
libraries, and lab targets.

## Contributing and security

See [CONTRIBUTING.md](CONTRIBUTING.md). The most valuable contributions are
catalogue entries and lab targets. To report a vulnerability in Demaratus
itself, see [SECURITY.md](SECURITY.md).

## The name

Demaratus was a king of Sparta living in exile at the Persian court when he
learned that Xerxes was preparing to invade Greece. He sent a warning home
that no guard on the road could read: he scraped the wax off a writing tablet,
wrote on the wood beneath, and covered it with fresh wax, so that it looked
blank (Herodotus, *Histories* 7.239). It is one of the oldest secret messages
on record, and it was an early warning of a threat that had not yet arrived.
This tool is named for both.

## Author

Demaratus is written by Dominic Chorafakis, co-authored with Anthropic's
Claude Fable 5.2.

## Licence

Apache-2.0. See [LICENSE](LICENSE).
