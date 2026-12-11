# Changelog

All notable changes are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[semantic versioning](https://semver.org/).

## [Unreleased]

### Added

- SSH: a server that does not offer strict key exchange is reported as open
  to the Terrapin attack (CVE-2023-48795) on the ciphers it affects.

### Changed

- `cryptography` 49 or later is required; earlier versions cannot do the
  ML-KEM key exchange the TLS scan uses.

- Ratings reviewed against the primary sources (10 December 2026). HMAC-MD5
  (SSH and TLS) and the TLS group secp192r1 are now `weak`, not `broken`:
  neither has a practical attack. In code, `ES256K` is reported as secp256k1,
  SEED is no longer called a 64-bit block cipher, and SM4, `A128GCM`,
  Camellia-128 and ARIA-128 are rated as 128-bit keys.
- The notes on flagged curves and key sizes name the sources that give the
  advice.
- Documentation brought in line with the program.
- A finding marked as an accepted risk or a false positive is opened again
  when a scan finds a weak option the endpoint did not accept before.
- A scan that some connections did not answer is reported as incomplete, and
  an incomplete scan adds to an endpoint's weak options but removes none.
- `cryptoscan code --exclude` no longer marks findings in the excluded files
  as resolved.
- Code scan notes name the folders that were skipped (`node_modules`, `build`
  and the like, now whatever their case) and count the files over 1 MB.

### Fixed

- TLS: a malformed certificate, or a connection closed after the ServerHello,
  no longer hides the versions and cipher suites already seen.
- TLS: a rating changed in Settings now reaches the quantum readiness verdict;
  a TLS 1.2 ECDSA handshake signature is no longer rated by a curve it does
  not name.
- A host name with several addresses is tried on each until one answers
  (`localhost` on Windows resolved to IPv6 first and was reported unreachable).
- `example.com/` is an endpoint again, not a network; `256.1.1.1`, `127.1`
  and similar are refused; host names are compared without regard to case.
- A scan that failed before the protocol was detected no longer creates a
  second asset named `auto://...`.
- SSH catalogue: `gss-group1-sha1-*`, `gss-group14-sha1-*`, `x509v3-ssh-dss`
  and `x509v3-ssh-rsa` were rated as sound.
- Settings: a rating for one algorithm wins over one for its family, and a
  classical rating given by hand replaces the curve and key size judgement.
- Code scan: a file or folder that cannot be read keeps its findings instead
  of resolving them; Windows junctions are not followed; UTF-16 files and
  `.env` files are read; line numbers match the editor's; a file of `BEGIN`
  lines can no longer stall the scan.
- Code scan: everyday settings (`Groups = admins`, the word "curves") and
  commented-out lines are no longer reported as TLS settings; Go Triple DES,
  Java `SHA` and `PBEWithMD5AndDES` are rated correctly, and checksums such
  as CRC32 are not reported as unknown algorithms.
- Web: a cookie set by another program on this computer no longer signs the
  user out; selecting 50 or more assets works; error pages shown before
  sign-in do not say where the data is kept; stalled connections time out.
- Command line: output redirected to a file on Windows no longer fails on
  file names outside the ANSI code page; a targets file with a UTF-8 byte order
  mark is read, and one saved as UTF-16 is refused with a clear message; `--timeout nan` is refused.

## [0.1.0] - 2026-12-10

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

- The Mac app sits in the Dock while it runs, where it can be seen and quit.
  Quitting it during a scan asks first.
- On Windows, where nothing shows that it is running, CryptoScan stops by
  itself about an hour after its last browser tab is closed or put to sleep
  by the browser (never during a scan). A page left open says so when CryptoScan has stopped.
- A tab that CryptoScan did not open (an old tab, a typed address) gets a
  plain page saying to start CryptoScan again, instead of a bare "Forbidden"
  that named a terminal command.
- New look for the web interface: a sidebar, layered panels in light and dark,
  and one accent colour. Each rating has a shape as well as a colour (disc:
  vulnerable, triangle: caution, square: safe, ring: not known). The dashboard
  opens with a one-sentence summary and one sign per endpoint. The Geist and
  Geist Mono typefaces are included.

### Fixed

- Starting the Mac app while it was already running failed with "the
  application is not running" (error -600) instead of opening it again.
- On a Mac the folder window is the system's own. The previous one opened
  partly off the screen and could be neither moved nor closed.
- The **Choose a folder** button says "Opening the folder window ..." while it
  waits, and a second press no longer opens a second window.
- Every form in the web interface was refused as cross-site in real browsers:
  under `Referrer-Policy: no-referrer` a browser sends `Origin: null` on form
  posts. The policy is now `same-origin`.
