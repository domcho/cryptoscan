"""Command line interface."""

from __future__ import annotations

import argparse
import io
import math
import os
import sys
from collections.abc import Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from demaratus import __version__
from demaratus.code import scan_code
from demaratus.discover import (
    DEFAULT_MAX_HOSTS,
    DEFAULT_PORTS,
    NOTHING_OPEN,
    parse_ports,
    resolve_targets,
)
from demaratus.models import EndpointResult, Severity
from demaratus.policy import PolicyError
from demaratus.probes.target import Target, TargetError
from demaratus.report import TextReport, to_json
from demaratus.scanner import ScanOptions, scan_targets
from demaratus.store import USER_STATUSES, Status, Store, StoreError, default_db_path
from demaratus.tracking_cli import cmd_assets, cmd_findings, cmd_history, cmd_show, cmd_update
from demaratus.updates import REPO, UpdateError
from demaratus.updates import check as check_release

EXIT_OK, EXIT_ERROR, EXIT_FINDINGS = 0, 1, 2
DEFAULT_MAX_TARGETS = 256

_EPILOG = """\
targets:
  [scheme://]host[:port]   scheme is ssh, tls, https, smtps, imaps, pop3s,
                           ldaps, or smtp, imap, pop3 (STARTTLS). Without a
                           scheme, well-known ports decide and other ports
                           are detected.
  host                     with no scheme and no port, it is tried on --ports
                           and every open one is scanned.
  network                  192.168.1.0/24 or 192.168.1.10-50: every address
                           is tried on --ports and open ones are scanned.
  examples: example.com  ssh://host.example  10.0.0.5:8443  smtp://mail.example
            [2001:db8::1]:22  192.168.1.0/24

Only scan systems you own or are authorised to test. Demaratus performs
handshakes only; it never logs in and sends no application data.
"""


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="demaratus",
        description="Find cryptography that is weak today or vulnerable to quantum attack.",
    )
    parser.add_argument("--version", action="version", version=f"demaratus {__version__}")
    commands = parser.add_subparsers(dest="command", required=True, metavar="command")

    scan = commands.add_parser(
        "scan",
        help="scan network endpoints (SSH, TLS)",
        description="Scan network endpoints and report every algorithm they accept.",
        epilog=_EPILOG,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    scan.add_argument("targets", nargs="*", metavar="target", help="endpoint to scan")
    scan.add_argument(
        "-f", "--targets-file", type=Path, metavar="FILE",
        help="file with one target per line (# starts a comment)",
    )  # fmt: skip
    scan.add_argument("--format", choices=("text", "json"), default="text", help="output format")
    scan.add_argument("-o", "--output", type=Path, metavar="FILE", help="write the report to FILE")
    scan.add_argument(
        "--issues-only", action="store_true", help="text format: hide algorithms with no issue"
    )
    scan.add_argument("--no-color", action="store_true", help="disable coloured text output")
    scan.add_argument(
        "--fail-on", choices=("low", "medium", "high"), metavar="SEVERITY",
        help=f"exit with status {EXIT_FINDINGS} if any finding is at least this severe "
        "(low, medium or high)",
    )  # fmt: skip
    scan.add_argument(
        "--timeout", type=_positive_float, default=5.0, metavar="SECONDS",
        help="time limit per connection (default: 5)",
    )  # fmt: skip
    scan.add_argument(
        "--delay", type=_non_negative_float, default=0.05, metavar="SECONDS",
        help="minimum gap between connections to one endpoint (default: 0.05)",
    )  # fmt: skip
    scan.add_argument(
        "--max-connections", type=_positive_int, default=200, metavar="N",
        help="connection budget per endpoint (default: 200)",
    )  # fmt: skip
    scan.add_argument(
        "--workers", type=_positive_int, default=4, metavar="N",
        help="endpoints scanned in parallel (default: 4)",
    )  # fmt: skip
    scan.add_argument(
        "--max-targets", type=_positive_int, default=DEFAULT_MAX_TARGETS, metavar="N",
        help=f"refuse to scan more than N targets in one run (default: {DEFAULT_MAX_TARGETS})",
    )  # fmt: skip
    scan.add_argument(
        "--ports", type=parse_ports, default=DEFAULT_PORTS, metavar="LIST",
        help="ports tried on a host given without one and on each address of a network (default: "
        + ",".join(map(str, DEFAULT_PORTS)) + ")",
    )  # fmt: skip
    scan.add_argument(
        "--max-hosts", type=_positive_int, default=DEFAULT_MAX_HOSTS, metavar="N",
        help=f"largest network that may be searched (default: {DEFAULT_MAX_HOSTS} addresses)",
    )  # fmt: skip
    _add_save(scan)
    _add_db(scan)

    code = commands.add_parser(
        "code",
        help="scan source code, configuration and keys in a directory",
        description="Scan source trees for weak and quantum-vulnerable cryptography: API calls "
        "(Java, Kotlin, JavaScript, TypeScript, PHP, Python, Go, C#, Ruby), TLS and SSH "
        "configuration, Dockerfiles and scripts, certificates and keys. Files are only "
        "read; nothing in the repository is executed.",
    )
    code.add_argument("paths", nargs="+", type=Path, metavar="path", help="directory to scan")
    code.add_argument(
        "--exclude", action="append", default=[], metavar="GLOB",
        help="skip files matching this pattern (repeatable), e.g. 'tests/*'",
    )  # fmt: skip
    code.add_argument("--format", choices=("text", "json"), default="text", help="output format")
    code.add_argument("-o", "--output", type=Path, metavar="FILE", help="write the report to FILE")
    code.add_argument(
        "--all", action="store_true", help="text format: also list cryptography with no issue"
    )
    code.add_argument("--no-color", action="store_true", help="disable coloured text output")
    code.add_argument(
        "--fail-on", choices=("low", "medium", "high"), metavar="SEVERITY",
        help=f"exit with status {EXIT_FINDINGS} if any finding is at least this severe",
    )  # fmt: skip
    _add_save(code)
    _add_db(code)

    serve = commands.add_parser(
        "serve",
        help="open the web interface on this computer",
        description="Start the web interface. It listens on this computer only "
        "(127.0.0.1) and is opened with a link printed at start, which works until it stops.",
    )
    serve.add_argument(
        "--port", type=int, default=8765, metavar="N", help="port to listen on (default: 8765)"
    )
    serve.add_argument("--no-browser", action="store_true", help="do not open a browser window")
    _add_db(serve)

    assets = commands.add_parser("assets", help="list tracked assets and their posture")
    _add_db(assets)
    assets.add_argument("--format", choices=("text", "json"), default="text")

    history = commands.add_parser(
        "history", help="list the scans that were run and saved, newest first"
    )
    _add_db(history)
    history.add_argument("--format", choices=("text", "json"), default="text")

    findings = commands.add_parser(
        "findings",
        help="list tracked findings",
        description="List tracked findings, most severe first. By default only findings "
        "that still need work (open or in progress) are shown.",
    )
    _add_db(findings)
    findings.add_argument(
        "--status", action="append", choices=[s.value for s in Status], metavar="STATUS",
        help="show this status; repeatable (" + ", ".join(s.value for s in Status) + ")",
    )  # fmt: skip
    findings.add_argument("--all", action="store_true", help="show every status")
    findings.add_argument(
        "--min-severity", choices=("info", "low", "medium", "high"), metavar="SEVERITY",
        help="hide findings below this severity (info, low, medium, high)",
    )  # fmt: skip
    findings.add_argument("--asset", metavar="TEXT", help="only assets whose target contains TEXT")
    findings.add_argument(
        "--role", choices=("key_exchange", "authentication", "encryption", "integrity",
                           "cipher_suite", "protocol", "public_key"), metavar="ROLE",
        help="only this role (key_exchange, authentication, encryption, integrity, "
        "cipher_suite, protocol, public_key)",
    )  # fmt: skip
    findings.add_argument("--format", choices=("text", "json", "csv"), default="text")

    show = commands.add_parser("show", help="show one finding with its history")
    _add_db(show)
    show.add_argument("id", type=_positive_int, help="finding id")
    show.add_argument("--format", choices=("text", "json"), default="text")

    update = commands.add_parser(
        "update",
        help="set the status, owner or due date of a finding, or comment on it",
        description="Update a finding. Every change is recorded in its history. "
        "'resolved' cannot be set by hand: a finding resolves when a scan no longer observes it.",
    )
    _add_db(update)
    update.add_argument("id", type=_positive_int, help="finding id")
    update.add_argument(
        "--status", choices=[s.value for s in USER_STATUSES], metavar="STATUS",
        help="new status (" + ", ".join(s.value for s in USER_STATUSES) + ")",
    )  # fmt: skip
    update.add_argument("--owner", metavar="NAME", help="who is responsible ('' to clear)")
    update.add_argument("--due", metavar="YYYY-MM-DD", help="due date ('' to clear)")
    update.add_argument("--comment", default="", metavar="TEXT", help="note for the history")

    commands.add_parser(
        "check-updates",
        help="ask GitHub whether a newer version has been released",
        description="Ask GitHub for the latest release of Demaratus and compare it with this "
        "one. Demaratus never checks by itself; nothing is downloaded or installed.",
    )
    return parser


def _add_save(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--save", action="store_true",
        help="record the results in the tracking database and update findings",
    )  # fmt: skip


def _add_db(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--db", type=Path, metavar="FILE",
        help="tracking database (default: $DEMARATUS_DB, else a per-user data directory)",
    )  # fmt: skip


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    # Redirected output on Windows would otherwise use the ANSI code page and
    # fail on a file name it cannot encode.
    for stream in (sys.stdout, sys.stderr):
        if isinstance(stream, io.TextIOWrapper):
            if stream.isatty():
                stream.reconfigure(errors="replace")
            else:
                stream.reconfigure(encoding="utf-8", errors="replace")
    handlers = {
        "scan": _scan,
        "code": _code,
        "serve": _serve,
        "assets": cmd_assets,
        "history": cmd_history,
        "findings": cmd_findings,
        "show": cmd_show,
        "update": cmd_update,
        "check-updates": _check_updates,
    }
    try:
        return handlers[args.command](args)
    except (TargetError, StoreError, PolicyError, UpdateError, OSError) as exc:
        print(f"demaratus: error: {exc}", file=sys.stderr)
        return EXIT_ERROR
    except KeyboardInterrupt:
        print("demaratus: interrupted", file=sys.stderr)
        return 130


def _scan(args: argparse.Namespace) -> int:
    show_progress = sys.stderr.isatty()
    given = _read_specs(args.targets, args.targets_file)
    targets = _collect_targets(given, None, args.ports, args.max_hosts, show_progress)
    if not targets:
        raise TargetError(NOTHING_OPEN if args.targets or args.targets_file else "no targets given")
    if len(targets) > args.max_targets:
        raise TargetError(
            f"{len(targets)} targets exceed the limit of {args.max_targets}; "
            "raise --max-targets if this is intended"
        )

    options = ScanOptions(
        timeout=args.timeout,
        delay=args.delay,
        max_connections=args.max_connections,
        workers=args.workers,
    )

    def progress(result: EndpointResult) -> None:
        if show_progress:
            print(f"scanned {result.target}", file=sys.stderr)

    started = datetime.now(UTC).isoformat(timespec="seconds")
    results = scan_targets(targets, options, on_result=progress)
    finished = datetime.now(UTC).isoformat(timespec="seconds")

    if args.format == "json":
        text = to_json(results, started, finished) + "\n"
    else:
        color = (
            args.output is None
            and not args.no_color
            and "NO_COLOR" not in os.environ
            and sys.stdout.isatty()
        )
        text = TextReport(color=color, issues_only=args.issues_only).render(results)

    return _finish(args, results, text, {"targets": given, "ports": list(args.ports)})


def _code(args: argparse.Namespace) -> int:
    started = datetime.now(UTC).isoformat(timespec="seconds")
    results = [scan_code(path, exclude=args.exclude) for path in args.paths]
    finished = datetime.now(UTC).isoformat(timespec="seconds")
    if args.format == "json":
        text = to_json(results, started, finished) + "\n"
    else:
        color = (
            args.output is None
            and not args.no_color
            and "NO_COLOR" not in os.environ
            and sys.stdout.isatty()
        )
        text = TextReport(color=color, issues_only=not args.all).render(results)
    return _finish(args, results, text, {"paths": [str(path) for path in args.paths]})


def _finish(
    args: argparse.Namespace,
    results: Sequence[EndpointResult],
    text: str,
    request: dict[str, Any],
) -> int:
    """Write the report, save if asked, and choose the exit status.

    ``request`` is what was asked for, as the scan history records it.
    """
    if args.output is not None:
        args.output.write_text(text, encoding="utf-8")
    else:
        sys.stdout.write(text)

    if args.save:
        with Store(args.db or default_db_path()) as store:
            totals = {"new": 0, "reopened": 0, "resolved": 0}
            run_id = store.start_run("code" if "paths" in request else "network", request)
            for result in results:
                changes = store.record_scan(result, run_id)
                for name in totals:
                    totals[name] += getattr(changes, name)
            store.finish_run(
                run_id,
                new=totals["new"],
                reopened=totals["reopened"],
                resolved=totals["resolved"],
            )
        print(
            f"saved to {store.path}: {totals['new']} new, {totals['reopened']} reopened, "
            f"{totals['resolved']} resolved",
            file=sys.stderr,
        )

    if not any(r.reachable for r in results):
        return EXIT_ERROR
    if args.fail_on:
        threshold = Severity(args.fail_on).rank
        if any(r.max_severity.rank >= threshold for r in results):
            return EXIT_FINDINGS
    return EXIT_OK


def _check_updates(args: argparse.Namespace) -> int:
    result = check_release()
    latest = result.latest
    if not result.newer:
        print(f"Demaratus {result.current} is up to date (latest release: {latest.version}).")
        return EXIT_OK
    print(f"Demaratus {latest.version} is available; this is {result.current}.")
    print(f"Release: {latest.url}")
    print("If you installed it with uv or pipx, update with one of:")
    print(f"  uv tool install --force git+https://github.com/{REPO}@{latest.tag}")
    print(f"  pipx install --force git+https://github.com/{REPO}@{latest.tag}")
    return EXIT_OK


def _serve(args: argparse.Namespace) -> int:
    from demaratus.web import serve  # imported here so plain scans do not load the web code

    return serve(args.db or default_db_path(), port=args.port, open_browser=not args.no_browser)


def _read_specs(arguments: Sequence[str], targets_file: Path | None) -> list[str]:
    """The targets as given: the arguments, then the lines of the targets file."""
    raw = list(arguments)
    if targets_file is not None:
        try:
            lines = targets_file.read_text(encoding="utf-8-sig").splitlines()
        except UnicodeDecodeError:
            raise TargetError(f"{targets_file} is not UTF-8 text; save it as UTF-8") from None
        for line in lines:
            line = line.split("#", 1)[0].strip()
            if line:
                raw.append(line)
    return raw


def _collect_targets(
    arguments: Sequence[str],
    targets_file: Path | None,
    ports: Sequence[int] = DEFAULT_PORTS,
    max_hosts: int = DEFAULT_MAX_HOSTS,
    show_progress: bool = False,
) -> list[Target]:
    raw = _read_specs(arguments, targets_file)

    def found(target: Target) -> None:
        if show_progress:
            print(f"found {target}", file=sys.stderr)

    def silent(host: str) -> None:
        print(f"demaratus: nothing answered at {host}", file=sys.stderr)

    return resolve_targets(raw, ports, max_hosts=max_hosts, on_open=found, on_silent=silent)


def _positive_float(text: str) -> float:
    value = float(text)
    if not math.isfinite(value) or value <= 0:
        raise argparse.ArgumentTypeError("must be greater than 0")
    return value


def _non_negative_float(text: str) -> float:
    value = float(text)
    if not math.isfinite(value) or value < 0:
        raise argparse.ArgumentTypeError("must not be negative")
    return value


def _positive_int(text: str) -> int:
    value = int(text)
    if value < 1:
        raise argparse.ArgumentTypeError("must be at least 1")
    return value


if __name__ == "__main__":
    sys.exit(main())
