# Security design

CryptoScan is run by people with network access to sensitive systems, and its
output is a list of those systems' weaknesses. This note records the threats
considered and what the design does about each.

## Assets

- The machine running CryptoScan.
- The scan results (a map of where weak cryptography is).
- The systems being scanned.

## Threats and controls

### A hostile or compromised endpoint attacks the scanner

Everything a server sends is untrusted.

| Threat | Control |
|---|---|
| Oversized or endless replies | Hard limits on line, record, message and total handshake size; a deadline per connection; a cap on records per handshake. |
| Malformed length fields | All parsing goes through bounds-checked readers that raise `ParseError`; lengths are checked against limits before allocation. Parsers have truncation and random-mutation tests. |
| Malicious certificates | Parsed by `cryptography` (Rust). Only metadata is extracted; unparseable certificates are skipped with a note. |
| Terminal escape injection via banners, names, certificate subjects | `printable()` reduces all such text to printable ASCII, with a length cap, before it is stored. |
| Hanging the whole run | One endpoint's failure or timeout is contained in its own result. |
| Tricking the scanner into trusting something | There is nothing to trust: no certificate validation result is used, no data is sent, no session is completed. |

### The scanner harms the systems it scans

| Threat | Control |
|---|---|
| Load on a fragile service | Connections to one endpoint are sequential and paced (`--delay`), with a budget (`--max-connections`). |
| Account lockout, log noise from auth failures | No authentication is ever attempted. |
| Side effects on the application | No application data is sent; TLS handshakes are abandoned before Finished. |
| Mail servers | STARTTLS sends only the greeting and the upgrade command; no login, no mail. |


### The tool is misused

CryptoScan is not a general port scanner. It accepts single endpoints and small
networks (at most 1024 addresses per run), tries only a short list of ports on
each address, and caps the endpoints scanned per run. The web interface asks
for confirmation of authorisation before each network scan.

### A hostile repository attacks the scanner

Everything in a scanned folder is untrusted.

| Threat | Control |
|---|---|
| Code execution | Files are read as text only. Nothing is executed, imported, built, installed or resolved; no build tool or package manager is invoked. |
| Reading outside the folder | Symbolic links to files and directories are not followed. |
| Exhausting time or memory | Limits on file size, line length and file count; dependency and build folders are skipped. |
| Regular expression blow-up | Rules are single-line patterns without nested quantifiers (enforced by a test) and long lines are skipped. |
| Leaking secrets into reports | Only the matched API token and line numbers are stored, never the line. Private keys are examined only for algorithm and size, and no key material is kept. |
| Markup or escape injection via file names and strings | Captured text is reduced to printable ASCII, and the web interface escapes every value. |

### The web interface is attacked

The interface shows the weaknesses of your systems and can start scans, so
access is restricted to the person who started it.

| Threat | Control |
|---|---|
| Access from the network | It binds to 127.0.0.1. There is no option to bind elsewhere. |
| Another user of the same computer | A random token, printed at start, is needed to open it. It becomes an `HttpOnly`, `SameSite=Strict` session cookie; every request without it is refused. The token lasts until the program stops. |
| A web page you visit sends requests to it (CSRF) | Changes are POSTs that need a CSRF token; a foreign `Origin` is refused; the cookie is `SameSite=Strict`. |
| DNS rebinding | Requests whose `Host` is not the loopback address and port are refused. |
| Script injection through scanned data | Every value is HTML-escaped. The Content-Security-Policy (`default-src 'none'; script-src 'self'`) blocks inline script and script from elsewhere. The one script file, which updates scan progress, writes text only, never HTML. |
| Clickjacking | `frame-ancestors 'none'` and `X-Frame-Options: DENY`. |
| Oversized or malformed requests | Form bodies are capped at 64 KiB and must be URL-encoded. |
| Token in logs | The access log is disabled. |
| Folder dialog | The native dialog runs as a child process with a fixed script and no input from the request; it is opened only by a POST with the CSRF token. |
| Folder chooser reveals the file system | It lists folder names only, never files or contents, and only to the signed-in session. |

The link with the token appears in your terminal and browser history. Anyone
who can read those can use it while CryptoScan is running. It is served over
plain HTTP, which is acceptable only because it never leaves the loopback
interface.

### Results leak

Reports are written only where the user directs. The tracking database is a
local file created readable by its owner only (on POSIX; on Windows it
inherits the profile directory's permissions). It is not encrypted. CryptoScan
sends nothing anywhere else: no telemetry, no update checks, no remote
lookups, and the web interface loads nothing from the internet.

### Supply chain

Two runtime dependencies (`cryptography`, `PyYAML`). YAML is loaded with
`safe_load`. CI runs dependency auditing and static analysis; dependency
updates arrive through Dependabot.

## Known gaps

- Code scanning is pattern matching. It misses cryptography reached through
  wrappers, variables or libraries it has no rule for, and reports some uses
  that are not security relevant.
- The web interface has no accounts or roles; it is for one person.

- Probe parsers are fuzzed with a simple mutation loop, not a coverage-guided
  fuzzer.
- A server can make a scan slow (up to the timeout per connection, times the
  connection budget). Lower `--timeout` and `--max-connections` if that
  matters.
- DNS is resolved once per endpoint and the address reused; CryptoScan does not
  otherwise defend against a target name that resolves to an address the user
  did not intend. Check the address shown in the report.
