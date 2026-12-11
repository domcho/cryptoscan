"""Background scans started from the web interface. One runs at a time."""

from __future__ import annotations

import contextlib
import ipaddress
import socket
import sys
import threading
import time
from collections import deque
from collections.abc import Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from demaratus.code import scan_code
from demaratus.discover import (
    DEFAULT_MAX_HOSTS,
    NOTHING_OPEN,
    expand_network,
    is_network,
    resolve_targets,
)
from demaratus.models import EndpointResult, Severity
from demaratus.policy import PolicyError
from demaratus.probes.target import Target, TargetError, parse_target
from demaratus.scanner import ScanOptions, scan_targets
from demaratus.store import Store, StoreError

MAX_TARGETS = 256
MAX_LOG = 500
KEEP_JOBS = 20
RECENT = 8  # lines in the feed of what was just found
# macOS lets an app reach the local network only once its user has allowed it,
# and until then every connection there fails as if nothing were listening.
LOCAL_NETWORK_HINT = (
    "On a Mac, also check that Demaratus is allowed in System Settings, "
    "Privacy & Security, Local Network"
)


class JobBusy(Exception):
    """A scan is already running."""


def _shown(target: Target) -> str:
    """A target as shown to the user; the protocol is omitted until it has been detected."""
    return str(target).removeprefix("auto://")


def _on_local_network(host: str) -> bool:
    """True if ``host`` is, or may resolve to, an address on a local network."""
    try:
        addresses = [ipaddress.ip_address(host)]
    except ValueError:
        try:
            found = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
            addresses = [ipaddress.ip_address(str(info[4][0]).split("%")[0]) for info in found]
        except (OSError, ValueError):
            return True  # names on the local network do not resolve either without the permission
    return any(
        (address.is_private or address.is_link_local) and not address.is_loopback
        for address in addresses
    )


def local_network_hint(specs: Sequence[str], platform: str = sys.platform) -> str:
    """The hint to add when nothing could be reached, or "" if it does not apply."""
    if platform != "darwin":
        return ""
    for spec in specs:
        try:
            host = expand_network(spec)[0] if is_network(spec) else parse_target(spec).host
        except (TargetError, IndexError):
            continue
        if _on_local_network(host):
            return LOCAL_NETWORK_HINT
    return ""


def _now() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds")


@dataclass
class Job:
    id: int  # also the id of its run in the scan history
    kind: str  # "network" or "code"
    title: str
    state: str = "running"  # running | done | failed
    started_at: str = field(default_factory=_now)
    finished_at: str | None = None
    log: list[str] = field(default_factory=list)
    error: str | None = None
    new: int = 0
    reopened: int = 0
    resolved: int = 0
    assets: dict[int, str] = field(default_factory=dict)  # asset id -> target
    # Progress, for the page shown while the scan runs.
    phase: str = "Starting"
    done: int = 0
    total: int = 0  # 0: not known yet
    unit: str = ""  # what done/total count, e.g. "files"
    current: str = ""  # the file or endpoints being worked on right now
    found: dict[str, int] = field(default_factory=dict)  # severity -> findings recorded
    live: dict[str, int] = field(default_factory=dict)  # same, in the folder being read
    recent: deque[dict[str, str]] = field(default_factory=lambda: deque(maxlen=RECENT))
    _timed: tuple[float, int] | None = None  # (time, done) when the countable part began

    def tally(self) -> dict[str, int]:
        """Findings so far by severity, including the folder still being read."""
        live = self.live
        return {k: self.found.get(k, 0) + live.get(k, 0) for k in {*self.found, *live}}

    def progress(self, phase: str, done: int, total: int, unit: str, current: str = "") -> None:
        if phase != self.phase or not total:
            self._timed = None
        if total and self._timed is None:
            self._timed = (time.monotonic(), done)
        self.phase, self.done, self.total, self.unit, self.current = (
            phase, done, total, unit, current,
        )  # fmt: skip

    def note(self, severity: str, text: str, where: str) -> None:
        """Add a line to the feed of what was just found."""
        self.recent.appendleft({"severity": severity, "text": text, "where": where})

    def _remaining(self) -> str:
        if self._timed is None:
            return ""
        began, first = self._timed
        elapsed, moved = time.monotonic() - began, self.done - first
        if elapsed < 2 or moved < 1:
            return ""
        seconds = (self.total - self.done) * elapsed / moved
        if seconds < 60:
            return f"about {max(1, round(seconds / 5) * 5)} s left"
        return f"about {round(seconds / 60)} min left"

    def view(self) -> dict[str, Any]:
        """Everything the progress display shows, for the page and for its live updates."""
        done, total = self.done, self.total  # the job's thread may change them meanwhile
        if total:
            detail = f"{done:,} of {total:,} {self.unit}"
            detail += f" \u00b7 {100 * done // total}%"
            remaining = self._remaining()
            if remaining:
                detail += f" \u00b7 {remaining}"
        elif self.done:
            detail = f"{self.done:,} {self.unit} so far"
        else:
            detail = "Starting ..."
        return {
            "state": self.state,
            "phase": self.phase,
            "done": self.done,
            "total": self.total,
            "detail": detail,
            "current": self.current,
            "tally": self.tally(),
            "recent": list(self.recent),
        }

    def say(self, message: str) -> None:
        if len(self.log) < MAX_LOG:
            self.log.append(message)


class JobRunner:
    def __init__(self, db_path: Path) -> None:
        self._db_path = db_path
        self._lock = threading.Lock()
        self._jobs: list[Job] = []
        self._interrupted = False

    def jobs(self) -> list[Job]:
        with self._lock:
            return list(reversed(self._jobs))

    def get(self, job_id: int) -> Job | None:
        with self._lock:
            return next((job for job in self._jobs if job.id == job_id), None)

    def running(self) -> Job | None:
        with self._lock:
            return next((job for job in self._jobs if job.state == "running"), None)

    def _start(self, kind: str, title: str, request: dict[str, Any]) -> Job:
        with self._lock:
            if any(job.state == "running" for job in self._jobs):
                raise JobBusy("a scan is already running; wait for it to finish")
            with Store(self._db_path) as store:
                if not self._interrupted:
                    # Runs that an earlier Demaratus left unfinished when it stopped.
                    store.interrupt_runs()
                    self._interrupted = True
                job = Job(store.start_run(kind, request), kind, title)
            self._jobs = [*self._jobs[-(KEEP_JOBS - 1) :], job]
            return job

    def start_network(self, specs: Sequence[str], ports: Sequence[int]) -> Job:
        request = {"targets": list(specs), "ports": list(ports)}
        job = self._start("network", ", ".join(specs)[:120], request)
        self._launch(job, lambda: self._run_network(job, list(specs), tuple(ports)))
        return job

    def start_code(self, paths: Sequence[Path]) -> Job:
        request = {"paths": [str(p) for p in paths]}
        job = self._start("code", ", ".join(str(p) for p in paths)[:120], request)
        self._launch(job, lambda: self._run_code(job, list(paths)))
        return job

    def _launch(self, job: Job, work: object) -> None:
        def run() -> None:
            try:
                work()  # type: ignore[operator]
                job.state = "done"
            except (TargetError, StoreError, PolicyError, OSError) as exc:
                job.error, job.state = str(exc), "failed"
            except Exception as exc:
                job.error, job.state = f"internal error: {exc.__class__.__name__}", "failed"
            finally:
                job.finished_at = _now()
                # The history is a record, not part of the scan: failing to write it
                # must not turn a finished scan into a failed one.
                with contextlib.suppress(StoreError, OSError), Store(self._db_path) as store:
                    store.finish_run(
                        job.id,
                        error=job.error if job.state == "failed" else None,
                        new=job.new,
                        reopened=job.reopened,
                        resolved=job.resolved,
                    )

        threading.Thread(target=run, name=f"demaratus-job-{job.id}", daemon=True).start()

    def _record(self, job: Job, store: Store, result: EndpointResult) -> None:
        changes = store.record_scan(result, job.id)
        job.new += changes.new
        job.reopened += changes.reopened
        job.resolved += changes.resolved
        job.assets[changes.asset_id] = result.target
        if result.protocol == "code":
            found = [obs.severity for obs in result.observations]
        else:  # an endpoint is one finding, as severe as its worst option
            found = [result.max_severity]
            found = [s for s in found if s is not Severity.INFO]
        for severity in found:
            if severity is not Severity.NONE:
                job.found[severity.value] = job.found.get(severity.value, 0) + 1
        if result.reachable:
            job.say(f"Scanned {result.target}: {changes.new} new, {changes.resolved} resolved")
        else:
            job.say(f"Could not scan {result.target}: {result.error}")

    def _run_network(self, job: Job, specs: list[str], ports: tuple[int, ...]) -> None:
        job.say("Looking for open ports ...")
        phase = "Looking for services on the network"

        def found(target: Target) -> None:
            name = _shown(target)
            job.say(f"Found {name}")
            job.note("info", name, "port open")
            job.current = f"Found {name}"

        def searching(done: int, total: int) -> None:
            job.progress(phase, done, total, "connections tried", job.current)

        def silent(host: str) -> None:
            job.say(f"Nothing answered at {host}")
            job.note("info", host, "no open port")

        job.progress(phase, 0, 0, "")
        targets = resolve_targets(
            specs,
            ports,
            max_hosts=DEFAULT_MAX_HOSTS,
            on_open=found,
            on_progress=searching,
            on_silent=silent,
        )
        hint = local_network_hint(specs)
        if not targets:
            raise TargetError(f"{NOTHING_OPEN}. {hint}" if hint else NOTHING_OPEN)
        if len(targets) > MAX_TARGETS:
            raise TargetError(f"{len(targets)} endpoints found; the limit is {MAX_TARGETS}")
        job.say(f"Scanning {len(targets)} endpoint{'s' if len(targets) != 1 else ''} ...")
        job.recent.clear()
        phase = "Scanning endpoints"
        write = threading.Lock()
        busy: list[str] = []
        finished = reached = 0

        def show() -> None:
            job.progress(
                phase, finished, len(targets), "endpoints scanned",
                "Scanning now: " + ", ".join(busy) if busy else "",
            )  # fmt: skip

        with Store(self._db_path) as store:

            def begin(target: Target) -> None:
                with write:
                    busy.append(_shown(target))
                    show()

            def save(result: EndpointResult) -> None:
                nonlocal finished, reached
                with write:
                    self._record(job, store, result)
                    finished += 1
                    reached += result.reachable
                    # The probe may have named the protocol (auto -> tls), so match by address.
                    address = result.target.split("://", 1)[-1]
                    busy[:] = [name for name in busy if name.split("://", 1)[-1] != address]
                    if result.reachable:
                        count = sum(1 for o in result.observations if o.severity.rank > 1)
                        outcome = f"{result.verdict.value.replace('_', ' ')}, {count} weak options"
                        job.note(result.max_severity.value, result.target, outcome)
                    else:
                        job.note("info", result.target, f"not scanned: {result.error}")
                    show()

            show()
            scan_targets(targets, ScanOptions(), on_result=save, on_start=begin)
        if hint and not reached:
            job.say(f"Nothing could be reached. {hint}.")

    def _run_code(self, job: Job, paths: list[Path]) -> None:
        with Store(self._db_path) as store:
            for number, path in enumerate(paths, 1):
                job.say(f"Reading {path} ...")
                name = path.name or str(path)
                extra = f" (folder {number} of {len(paths)})" if len(paths) > 1 else ""

                def reading(
                    done: int,
                    total: int,
                    where: str,
                    found: dict[str, int],
                    name: str = name,
                    extra: str = extra,
                ) -> None:
                    if total:
                        job.progress(f"Examining {name}{extra}", done, total, "files", where)
                    else:
                        job.progress(f"Counting files in {name}{extra}", done, 0, "files", where)
                    job.live = found

                def finding(severity: str, text: str, file: str, line: int) -> None:
                    job.note(severity, text, f"{file}:{line}")

                job.progress(f"Counting files in {name}{extra}", 0, 0, "files")
                result = scan_code(path, on_progress=reading, on_finding=finding)
                job.live = {}
                self._record(job, store, result)
