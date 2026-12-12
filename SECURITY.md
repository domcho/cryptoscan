# Security policy

## Reporting a vulnerability

Please report vulnerabilities in Demaratus privately, through **Security >
Report a vulnerability** on this repository (GitHub private vulnerability
reporting). Do not open a public issue.

Include the version, what you did, and what happened. You should get a first
reply within seven days. Fixes are released as soon as practical and credited
to the reporter unless you ask otherwise.

Only the latest release receives security fixes while the project is pre-1.0.

## What counts

Demaratus reads data from servers it does not control. Anything a hostile or
compromised endpoint can do to the machine running Demaratus is in scope, for
example:

- a crash, hang, or unbounded memory or CPU use caused by a server's reply;
- terminal escape sequences or other injection through data taken from a
  server (banners, algorithm names, certificate fields) into reports;
- Demaratus sending more than a handshake, or connecting to a host other than
  the target given.

A wrong classification (an algorithm rated safe that is not, or the reverse)
is a correctness bug with security impact: please report it, publicly is fine.

## Safety properties Demaratus aims to keep

- **Handshakes only.** No login attempts, no application data, no session is
  ever completed.
- **Bounded input.** Every read from the network has a size limit and a
  deadline; parsers are bounds-checked and fuzzed in the test suite.
- **No trust decisions.** Certificates are inspected, never trusted, and no
  application data is sent over any connection that is established.
- **Explicit targets.** Demaratus contacts only the hosts and networks it is
  given, at a limited rate, with a per-endpoint connection budget and a cap on
  the number of targets per run. Given a small network (for example a /24), it
  tries a short list of ports (15 unless you change it) on each address with one plain TCP
  connection, up to 1024 addresses; it never chooses addresses itself.
- **Untrusted text is sanitised** before it reaches a terminal or a report.
- **No telemetry.** Demaratus makes no network connections other than to
  targets, except when the user presses **Check for updates** (or runs
  `demaratus check-updates`): one HTTPS request to the GitHub API for the
  latest release, with nothing about the computer or its findings in it.
- **Few dependencies.** `cryptography` and `PyYAML` only; YAML is loaded with
  the safe loader.

The design notes behind these are in [docs/security-design.md](docs/security-design.md).

## Responsible use

Demaratus is for assessing systems you own or are authorised to test.
Unauthorised scanning may be unlawful where you are.
