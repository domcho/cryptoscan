# Security design

Demaratus is run by people with network access to sensitive systems, and its
output is a list of those systems' weaknesses. This note records the threats
considered and what the design does about each.

## Assets

- The machine running Demaratus.
- The scan results (a map of where weak cryptography is).
- The systems being scanned.

## Threats and controls

### A hostile or compromised endpoint attacks the scanner

Everything a server sends is untrusted.

| Threat | Control |
|---|---|
| Oversized or endless replies | Hard limits on line, record, message and total handshake size; a deadline per connection; a cap on records per handshake. |
| Malformed length fields | All parsing goes through bounds-checked readers that raise `ParseError`; lengths are checked against limits before allocation. Parsers have truncation tests, and the TLS parsers random-mutation tests. |
| Malicious certificates | Parsed by `cryptography` (Rust). Only metadata is extracted; unparseable certificates are skipped with a note. |
| Terminal escape injection via banners, names, certificate subjects | `printable()` reduces all such text to printable ASCII, with a length cap, before it is stored. |
| Hanging the whole run | One endpoint's failure or timeout is contained in its own result. |
| Tricking the scanner into trusting something | There is nothing to trust: no certificate validation result is used, no application data is sent, no session is completed. |

### The scanner harms the systems it scans

| Threat | Control |
|---|---|
| Load on a fragile service | Connections to one endpoint are sequential and paced (`--delay`), with a budget (`--max-connections`). |
| Account lockout, log noise from auth failures | No authentication is ever attempted. |
| Side effects on the application | No application data is sent; TLS handshakes are abandoned before Finished. |
| Mail servers | STARTTLS sends only the greeting and the upgrade command; no login, no mail. |


### The tool is misused

Demaratus is not a general port scanner. It accepts single endpoints and small
networks (at most 1024 addresses per run), tries only a short list of ports on
each address, and caps the endpoints scanned per run. The web interface asks
for confirmation of authorisation before scanning new targets; scanning a
known asset again does not ask.

### A hostile repository attacks the scanner

Everything in a scanned folder is untrusted.

| Threat | Control |
|---|---|
| Code execution | Files are read as text only. Nothing is executed, imported, built, installed or resolved; no build tool or package manager is invoked. |
| Reading outside the folder | Symbolic links and Windows junctions to files and directories are not followed. |
| Exhausting time or memory | Limits on file size, line length and file count; dependency and build folders are skipped. |
| Regular expression blow-up | Rules are single-line patterns without nested quantifiers (enforced by a test) and long lines are skipped. |
| Leaking secrets into reports | Only the matched API token and line numbers are stored, never the line. Private keys are examined only for algorithm and size, and no key material is kept. |
| Markup or escape injection via file names and strings | Text captured from a file is reduced to printable ASCII where it is taken and again where findings are collected. File and folder names keep their letters, in any language; control characters, characters that reorder text and bytes that are not text become `?`. The web interface escapes every value. |

### The web interface is attacked

The interface shows the weaknesses of your systems and can start scans, so
access is restricted to the person who started it.

| Threat | Control |
|---|---|
| Access from the network | It binds to 127.0.0.1. There is no option to bind elsewhere. |
| Another user of the same computer | A random token, printed at start, is needed to open it. Signing in sets an `HttpOnly`, `SameSite=Strict` session cookie holding a different random value. Every request without it is refused, except the style sheet and fonts, which hold nothing private and are needed by the page that says so, and the assistant link (below). The token lasts until the program stops. |
| Another program on the same computer receives the cookie | A browser sends a cookie to every port of 127.0.0.1, and treats those ports as one site. So the pages are under a random path (`/s/<random>/`) and the cookie is limited to that path: the browser sends it to no address that somebody else could know to ask for. The cookie is not the token, so it cannot be turned back into a link. |
| Another user reads the link from the browser's command line | On Linux the arguments of a program are visible to every user. The link Demaratus gives to a browser works once and for two minutes. The lasting link is only printed in the terminal and kept in a file readable by its owner; a second start of the launcher uses it to ask the running Demaratus for a link that works once. |
| Another program on the same computer reads or sets the theme cookie | The theme choice (`demaratus_theme`) is the one cookie for the whole address, so that it outlasts a start. It holds only `light`, `dark` or `system`, nothing private; the server uses its value only if it is one of those three. |
| A web page you visit sends requests to it (CSRF) | Changes made from a page are POSTs that need a CSRF token; a foreign `Origin` is refused; the cookie is `SameSite=Strict`. |
| The assistant link (`/agent/<key>/`) | It needs no cookie, so that a command-line assistant can use it: a random key of its own in the path, new at every start and shown only to the signed-in user, stands in for it. Through it an assistant can read assets and findings, record progress on a finding and scan a known asset again; it cannot add targets, delete anything or change settings. A foreign `Origin` is refused. |
| DNS rebinding | Requests whose `Host` is not the loopback address and port are refused. |
| Script injection through scanned data | Every value is HTML-escaped. The Content-Security-Policy (`default-src 'none'; script-src 'self'`) blocks inline script and script from elsewhere. The one script file (scan progress, the waiting state of a button, and a call that says a page is open) writes text only, never HTML. |
| Clickjacking | `frame-ancestors 'none'` and `X-Frame-Options: DENY`. |
| Oversized or malformed requests | Form bodies are capped at 64 KiB and must be URL-encoded. |
| Token in logs | The access log is disabled. |
| Folder dialog | The native dialog runs as a child process with a fixed script and no input from the request; it is opened only by a POST with the CSRF token. |
| Folder chooser reveals the file system | It lists folder names only, never files or contents, and only to the signed-in session. |

The link with the token appears in your terminal, and the address of the pages
in your browser history. Anyone who can read the terminal can use the link
while Demaratus is running; the address alone opens nothing without the
cookie. A link given to a browser can still be used by whoever reads it from
the process list before the browser does; the browser is then refused, which
shows as a tab that is not connected. It is served over
plain HTTP, which is acceptable only because it never leaves the loopback
interface.

### Results leak

Reports are written only where the user directs. The tracking database is a
local file created readable by its owner only (on POSIX; on Windows it
inherits the profile directory's permissions). It is not encrypted. Demaratus
sends nothing anywhere else: no telemetry, no remote lookups, and the web
interface loads nothing from the internet.

The one exception is an update check, and only when the user asks for it
(**Check for updates** on the Help page, a form post with the CSRF token, or
`demaratus check-updates`). It is one HTTPS GET to
`api.github.com/repos/domcho/demaratus/releases/latest`, with certificate
verification, carrying only a User-Agent with the version. The answer is
size-limited and treated as untrusted: the version must parse, the only page
linked is one of the project's own release pages, and the release notes are
escaped before a small Markdown subset (headings, lists, bold, code) is
turned into HTML; links in them are shown as text. Nothing is downloaded or
installed.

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
- DNS is resolved once per endpoint and the address reused; Demaratus does not
  otherwise defend against a target name that resolves to an address the user
  did not intend. Check the address shown in the report.
