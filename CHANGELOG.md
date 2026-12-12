# Changelog

All notable changes are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[semantic versioning](https://semver.org/).

## [0.6.0] - 2026-12-12

### Added

- A one-line install for Windows (`install.ps1`), run in PowerShell: it
  downloads the latest release, checks its checksum, puts Demaratus in
  `%LOCALAPPDATA%\Programs\Demaratus`, adds it to the Start menu and opens
  it, with no "Windows protected your PC" warning to confirm. Running it again
  updates Demaratus, and the update instructions in the app show it.

### Changed

- The README recommends the one-line install on both systems, and warns
  against making a habit of clicking **Run anyway**.

## [0.5.0] - 2026-12-11

### Added

- Check for updates. The Help page has a **Check for updates** button, and
  `demaratus check-updates` does the same on the command line. Demaratus
  never checks by itself. When a newer version is released, the page shows
  what is new and how to update this copy.
- A theme choice: **Light**, **Dark** or **System** (follow the computer), at
  the foot of the sidebar. The choice is kept from one start to the next.

### Changed

- A new look for the web interface: flatter, more compact panels, a teal
  accent, and the same layout in light and dark.
- The dashboard answers two questions. How exposed am I: how many assets use
  weak or broken cryptography, how many use cryptography a quantum computer
  can break, and how many findings need work, each with a bar that splits the
  count by rating. What do I fix next: the five most urgent findings, in
  order. Below them, the ten most exposed assets.
- The Assets page shows each asset's worst rating against today's attacks and
  against quantum attacks. Deleting assets is done there, no longer on the
  dashboard.
- A finding's facts and its Track form sit in a column beside the details.
- The release notes on GitHub are this changelog's section for the version.

## [0.4.0] - 2026-12-11

### Added

- Scan history. Every scan is kept with when it ran, what was asked for
  (addresses, networks and ports, or folders), how it ended and the assets it
  covered, including scans that found nothing. The **History** page lists
  them and `demaratus history` does the same on the command line. The history
  starts with this version: earlier scans are not listed, and their assets
  and findings are unchanged.
- A scan can be deleted from the history, with the choice to delete the
  assets that only that scan covered, and their findings, at the same time.

### Changed

- Times in the web interface are shown in the computer's local time; they
  were in UTC.
- The database format is version 3. Demaratus upgrades an existing database
  the first time it opens it; an older Demaratus cannot then open it.
- Scans in the web interface are numbered from the history, so a number
  stays the same after Demaratus is restarted.

## [0.3.1] - 2026-12-11

### Added

- On a Mac, when a scan of a local network reaches nothing, the scan page
  points to the Local Network setting in System Settings, which decides
  whether Demaratus may connect to devices there.

## [0.3.0] - 2026-12-11

### Changed

- A host given with no scheme and no port (`192.168.1.10`, `example.com`) is
  now tried on the usual ports (SSH, HTTPS, mail and others), and every
  service found is scanned. Before, only port 443 was tried. `host:port` and
  `scheme://host` still scan that one endpoint. When nothing answers, the
  message says so and how to give another port.

### Added

- A one-line install for the Mac (`install.sh`): it downloads the latest
  release, checks its checksum, puts Demaratus in Applications and opens it,
  with no macOS warning to confirm. Running it again updates Demaratus.
- The README explains the macOS question about devices on the local network.

## [0.2.0] - 2026-12-10

### Changed

- CryptoScan is now called Demaratus. The commands are `demaratus` and
  `demaratus-web`, the downloads are `Demaratus-Windows.zip` and
  `Demaratus-Mac.zip`, the data folder is `demaratus`, the environment
  variables start with `DEMARATUS_` and the comment that silences a line is
  `demaratus:ignore`. To keep the findings of 0.1.0, rename its data folder
  `cryptoscan` to `demaratus` and the file `cryptoscan.db` in it to
  `demaratus.db`.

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
  server offers, in one connection, and reports servers open to the Terrapin
  attack (CVE-2023-48795).
- TLS probe: enumerates protocol versions (1.0 to 1.3), key exchange groups
  including ML-KEM hybrids, cipher suites, TLS 1.2 curves and DH sizes, and
  the certificate chain and handshake signature scheme.
- Endpoint verdict (`classical_only`, `pq_optional`, `pq_enforced`) and the
  key exchange each kind of client would negotiate.
- `cryptoscan scan` command with text and JSON output, `--fail-on` for CI use,
  pacing and connection limits.
- Docker lab of servers with known configurations, and integration tests
  against it.
- Settings page: which curves and key sizes are acceptable, ratings for
  single algorithms, and the text of the recommendations can be changed
  without a new version. The defaults are in `policy.yaml`.
- The defaults follow the advisories of December 2026: every elliptic curve
  except P-384 and P-521, EdDSA, and RSA or DH below 3072 bits are rated weak;
  the sources are listed in `docs/catalog.md`.
- A network endpoint is tracked as one finding that lists every weak option
  it accepts.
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
  the launcher again opens the CryptoScan that is already running. The Mac app
  sits in the Dock while it runs; on Windows it stops by itself about an hour
  after its last browser tab is closed.
- Browser test (`tests/test_browser.py`) that drives every form in Edge or
  Chrome.
- Live progress while a scan runs, updated in place: progress bar, time left,
  the file or endpoints being examined, findings so far and a feed of what
  was just found.
- Downloads that need no installation: a zip for Windows and for Mac (Apple
  silicon) with Python included, built and published by a release
  workflow.
- **Delete all CryptoScan data** on the Settings page removes the findings,
  the settings and the data folder, so that deleting the program afterwards
  leaves nothing behind.
