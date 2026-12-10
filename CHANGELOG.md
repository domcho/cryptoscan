# Changelog

All notable changes are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[semantic versioning](https://semver.org/).

## [Unreleased]

### Added

- Assistant link: a finding and the Help page show a message to paste to an AI
  coding assistant on the same computer (for example Claude Code). Through the
  link in it the assistant reads assets and findings as JSON, records progress
  on a finding and scans an asset again to confirm a fix. It has its own key,
  and cannot scan new targets, delete or change settings.
- Algorithm catalogue for SSH, TLS and X.509, with separate quantum and
  classical ratings.
- SSH probe: reads every key exchange, host key, cipher and MAC algorithm a
  server offers, in one connection.
- TLS probe: enumerates protocol versions (1.0 to 1.3), key exchange groups
  including ML-KEM hybrids, cipher suites, TLS 1.2 curves and DH sizes, and
  the certificate chain and handshake signature scheme.
- Endpoint verdict (`classical_only`, `pq_optional`, `pq_enforced`) and the
  key exchange each kind of client would negotiate.
- `cryptoscan scan` command with text and JSON output, `--fail-on` for CI use,
  pacing and connection limits.
- Docker lab of servers with known configurations, and integration tests
  against it.
- Renamed from PQScan to CryptoScan: the commands are `cryptoscan` and
  `cryptoscan-web`, the data folder is `cryptoscan`, the environment variables
  start with `CRYPTOSCAN_` and the comment that silences a line is
  `cryptoscan:ignore`.
- Settings page: which curves and key sizes are acceptable, ratings for
  single algorithms, and the text of the recommendations can be changed
  without a new version. The defaults are in `policy.yaml`.
- The defaults follow the advisories of December 2026: every elliptic curve
  except P-384 and P-521, EdDSA, and RSA or DH below 3072 bits are rated weak;
  the sources are listed in `docs/catalog.md`.
- A network endpoint is tracked as one finding that lists every weak option
  it accepts, instead of one finding per option.
- Tracking database (`--save`): findings keep status, owner, due date and an
  append-only history across scans; they resolve automatically when no longer
  observed and reopen on regression.
- `cryptoscan assets`, `findings`, `show` and `update` commands.
- Network targets: `192.168.1.0/24` or `192.168.1.10-50` are searched for
  services on a short list of ports, and each one found is scanned.
- STARTTLS for SMTP, IMAP and POP3, and detection of mail servers on unknown
  ports.
- `cryptoscan code`: scans source code (Java, Kotlin, JavaScript, TypeScript, PHP,
  Python, Go, C#, Ruby), server configuration, container and script files,
  certificates and keys, with findings by file and line.
- `cryptoscan serve`: local web interface with dashboard, assets, the full list of
  what each endpoint accepts, findings workflow, scans and CSV export.
- `cryptoscan findings --format csv`.
- Web interface: code folders are picked in the system's own folder window,
  a stop button, and a `cryptoscan-web` launcher that needs no terminal. Starting
  the launcher again opens the CryptoScan that is already running.
- Browser test (`tests/test_browser.py`) that drives every form in Edge or
  Chrome.
- Live progress while a scan runs, updated in place: progress bar, time left,
  the file or endpoints being examined, findings so far and a feed of what
  was just found.
- Code scanning is about four times faster (rules are tested against the whole
  file before the line-by-line pass).

- Downloads that need no installation: a zip for Windows and for Mac (Apple
  silicon) with Python included, built and published by a release
  workflow.
- **Delete all CryptoScan data** on the Settings page removes the findings,
  the settings and the data folder, so that deleting the program afterwards
  leaves nothing behind.

### Changed

- New look for the web interface: a sidebar, layered panels in light and dark,
  and one accent colour. Each rating has a shape as well as a colour (disc:
  vulnerable, triangle: caution, square: safe, ring: not known). The dashboard
  opens with a one-sentence summary and one sign per endpoint. The Geist and
  Geist Mono typefaces are included.

### Fixed

- On a Mac the folder window is the system's own. The previous one opened
  partly off the screen and could be neither moved nor closed.
- The **Choose a folder** button says "Opening the folder window ..." while it
  waits, and a second press no longer opens a second window.
- Every form in the web interface was refused as cross-site in real browsers:
  under `Referrer-Policy: no-referrer` a browser sends `Origin: null` on form
  posts. The policy is now `same-origin`.
