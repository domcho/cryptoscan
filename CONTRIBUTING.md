# Contributing

Thank you for helping. Bug reports, catalogue corrections, lab targets and
code are all welcome.

## Set up

```sh
python -m venv .venv
.venv/bin/pip install -e ".[dev]"        # Windows: .venv\Scripts\pip
```

## Checks

All of these run in CI and must pass:

```sh
ruff format --check .
ruff check .
mypy
pytest
```

The integration tests need Docker:

```sh
docker compose -f lab/docker-compose.yml up -d --build
CRYPTOSCAN_LAB=1 pytest -m lab
docker compose -f lab/docker-compose.yml down
```

## Where things go

| Change | Where |
|---|---|
| Classification of an algorithm | `src/cryptoscan/catalog/data/*.yaml` (see [docs/catalog.md](docs/catalog.md)) |
| A judgement that follows advice (acceptable curves, key sizes, recommendations) | `src/cryptoscan/policy.yaml` |
| A new protocol | `src/cryptoscan/probes/`, registered in `probes/__init__.py` |
| A server with a known configuration to test against | `lab/` and `tests/test_lab.py` |
| A code pattern (an API call, a configuration directive) | `src/cryptoscan/code/data/rules.yaml`, with a case in `tests/test_code.py` |
| Output | `src/cryptoscan/report.py` (terminal), `src/cryptoscan/web/pages.py` (web) |

## Rules for code-scanning rules

- One line, one regular expression, no nested quantifiers. Rules run on
  untrusted text; a test rejects patterns that can backtrack badly.
- Match the API token, not the whole line, so that no secret on the line ends
  up in a report.
- The scanner only reads files. Never add anything that runs, imports, builds
  or resolves what is in a repository.

## Rules for the web interface

- It serves one person on their own computer: loopback only, no accounts.
- Pages are plain HTML. The one script, `static/job.js`, updates the progress
  of a running scan, shows that a button is waiting, and tells CryptoScan that
  a page is open; it must only write text (`textContent`), never HTML. The
  Content-Security-Policy allows no inline script and nothing from elsewhere.
- Every value shown goes through `e()` in `pages.py`. Add a test with hostile
  input for any new field.
- Every change made from a page is a POST that goes through `Handler._form()`.
  The assistant link's POSTs are authorised by its key (`Handler._agent_act`).
- Exercise new forms in `tests/test_browser.py` (`pip install -e ".[dev,browser]"`).
  Scripted requests do not send the headers a browser sends.

## Rules for probe code

Probes read data from servers nobody controls. Please keep to these:

1. **Handshake only.** A probe must not authenticate, send application data
   or complete a session.
2. **Bound everything.** Use `Connection.recv_exact` and `recv_line`, check
   every length field against a limit before using it, and use `Reader` (or
   an equivalent) so that an out-of-range read raises `ParseError`.
3. **Sanitise text.** Anything taken from the network that ends up in a
   result goes through `printable()`.
4. **Fail closed.** If you cannot tell whether something is safe, report it
   as unknown, never as safe.
5. **Test with hostile input.** New parsers need truncation and
   random-mutation tests like the ones in `tests/test_tls.py`.
6. **Count connections.** Open them through `Dialer` so pacing and the
   budget apply.

## Catalogue changes

Cite a source (a standard, an RFC, an IANA registry) in the pull request for
any new or changed rating. Add a test in `tests/test_catalog.py` for anything
non-obvious.

## Dependencies

New runtime dependencies need a strong reason. CryptoScan is a security tool that
people run with network access; every dependency is attack surface.

CryptoScan must also stay easy to get and easy to remove for people who are not
programmers: one download per system, nothing fetched when it runs, and all of
its data in one folder that **Delete all CryptoScan data** removes. Anything
shipped with it (a font, for example) must be small, carry its licence and be
listed in `NOTICE`.

## Releases

The downloads for Windows and Mac are built by `.github/workflows/release.yml`
from `packaging/cryptoscan.spec`. To publish a release:

1. Set the version in `src/cryptoscan/__init__.py` and move the entries under
   "Unreleased" in `CHANGELOG.md` to that version.
2. Tag the commit `v<version>` and push the tag. The workflow builds the two
   zips, checks that each app starts, and publishes them with their checksums.

To try a build without publishing, start the workflow by hand ("Run workflow"
on its page): the zips are attached to the run. To build on your own computer:

```sh
pip install . -r packaging/requirements.txt
pyinstaller --noconfirm packaging/cryptoscan.spec
```

## Pull requests

Keep them focused, describe what changed and how you tested it, and update
`CHANGELOG.md`. By contributing you agree that your contribution is licensed
under Apache-2.0.
