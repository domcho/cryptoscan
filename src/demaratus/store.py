"""Persistent tracking of assets, scans and findings in a local SQLite file.

A *finding* is one piece of work on one asset. It is identified by
(asset, key), so scanning the same asset again updates the existing finding
instead of creating a new one. Its status, owner, due date and history
survive across scans.

- A network endpoint has at most one finding: "it accepts weak cryptography".
  Every weak option the endpoint accepts is an item in ``details["items"]``.
  The finding resolves when a scan sees none of them any more. Options rated
  "info" (acceptable, for example AES-128) are not work and are left out.
- In code, each use of an algorithm in a file is a finding (an observation
  whose severity is not "none"), because each is changed separately.

A *run* is one scan as a person asked for it: the addresses, networks or
folders they gave, when, and how it ended. The ``scans`` table holds what a
run recorded for each asset it covered. Runs are the scan history; deleting
one can take with it the assets that no other run covered.

Every change to a finding is written to an append-only event log.

All SQL is parameterised. The database holds a map of weak points in real
systems, so the file is created readable by its owner only (on POSIX; on
Windows it inherits the ACL of the user's profile directory).
"""

from __future__ import annotations

import json
import os
import sqlite3
import sys
from collections.abc import Iterator, Sequence
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import UTC, date, datetime
from enum import StrEnum
from pathlib import Path
from typing import Any

from demaratus.classify import worst_classical, worst_pq
from demaratus.models import ClassicalStatus, EndpointResult, Observation, PQStatus, Severity

SCHEMA_VERSION = 3
ENDPOINT_KEY = "endpoint"  # key of the one finding of a network endpoint
MAX_TEXT = 2000


class Status(StrEnum):
    OPEN = "open"
    IN_PROGRESS = "in_progress"
    ACCEPTED_RISK = "accepted_risk"
    FALSE_POSITIVE = "false_positive"
    RESOLVED = "resolved"  # set automatically when a scan no longer observes it


# Statuses a person may set. "resolved" is decided by evidence from a scan.
USER_STATUSES = (Status.OPEN, Status.IN_PROGRESS, Status.ACCEPTED_RISK, Status.FALSE_POSITIVE)


class StoreError(Exception):
    """A tracking operation failed; the message is safe to show to the user."""


@dataclass(frozen=True)
class ScanChanges:
    """What recording one scan did to the findings of its asset."""

    asset_id: int
    scan_id: int
    new: int = 0
    reopened: int = 0
    resolved: int = 0
    unchanged: int = 0


_RUNS = """
CREATE TABLE runs (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    kind         TEXT NOT NULL,
    request      TEXT NOT NULL,
    started_at   TEXT NOT NULL,
    finished_at  TEXT,
    state        TEXT NOT NULL,
    error        TEXT,
    new          INTEGER NOT NULL DEFAULT 0,
    reopened     INTEGER NOT NULL DEFAULT 0,
    resolved     INTEGER NOT NULL DEFAULT 0
);
"""
_SCHEMA = (
    _RUNS
    + """
CREATE TABLE assets (
    id          INTEGER PRIMARY KEY,
    kind        TEXT NOT NULL,
    target      TEXT NOT NULL UNIQUE,
    label       TEXT NOT NULL DEFAULT '',
    created_at  TEXT NOT NULL
);
CREATE TABLE scans (
    id            INTEGER PRIMARY KEY,
    asset_id      INTEGER NOT NULL REFERENCES assets(id) ON DELETE CASCADE,
    scanned_at    TEXT NOT NULL,
    reachable     INTEGER NOT NULL,
    complete      INTEGER NOT NULL,
    verdict       TEXT NOT NULL,
    max_severity  TEXT NOT NULL,
    error         TEXT,
    result        TEXT NOT NULL,
    run_id        INTEGER REFERENCES runs(id) ON DELETE SET NULL
);
CREATE INDEX scans_asset ON scans(asset_id, id);
CREATE INDEX scans_run ON scans(run_id);
CREATE TABLE findings (
    id            INTEGER PRIMARY KEY,
    asset_id      INTEGER NOT NULL REFERENCES assets(id) ON DELETE CASCADE,
    key           TEXT NOT NULL,
    role          TEXT NOT NULL,
    name          TEXT NOT NULL,
    context       TEXT NOT NULL,
    pq            TEXT NOT NULL,
    classical     TEXT NOT NULL,
    severity      TEXT NOT NULL,
    issues        TEXT NOT NULL,
    family        TEXT NOT NULL,
    note          TEXT NOT NULL,
    details       TEXT NOT NULL,
    status        TEXT NOT NULL,
    owner         TEXT NOT NULL DEFAULT '',
    due_date      TEXT,
    first_seen    TEXT NOT NULL,
    last_seen     TEXT NOT NULL,
    last_scan_id  INTEGER NOT NULL REFERENCES scans(id),
    resolved_at   TEXT,
    UNIQUE (asset_id, key)
);
CREATE INDEX findings_status ON findings(status, severity);
CREATE TABLE finding_events (
    id          INTEGER PRIMARY KEY,
    finding_id  INTEGER NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
    at          TEXT NOT NULL,
    kind        TEXT NOT NULL,
    old_value   TEXT,
    new_value   TEXT,
    comment     TEXT NOT NULL DEFAULT ''
);
CREATE INDEX events_finding ON finding_events(finding_id, id);
"""
)

_SEVERITY_SQL = (
    "CASE severity WHEN 'high' THEN 4 WHEN 'medium' THEN 3 WHEN 'low' THEN 2 "
    "WHEN 'info' THEN 1 ELSE 0 END"
)


def default_db_path() -> Path:
    """Per-user data location, overridable with the DEMARATUS_DB environment variable."""
    override = os.environ.get("DEMARATUS_DB")
    if override:
        return Path(override)
    if sys.platform == "win32":
        base = Path(os.environ.get("LOCALAPPDATA") or Path.home() / "AppData" / "Local")
    elif sys.platform == "darwin":
        base = Path.home() / "Library" / "Application Support"
    else:
        base = Path(os.environ.get("XDG_DATA_HOME") or Path.home() / ".local" / "share")
    return base / "demaratus" / "demaratus.db"


def clean_text(value: str, limit: int = MAX_TEXT) -> str:
    """Normalise free text entered by a user: no control characters, bounded length."""
    cleaned = "".join(ch if ch.isprintable() or ch == "\n" else " " for ch in value).strip()
    if len(cleaned) > limit:
        raise StoreError(f"text is longer than {limit} characters")
    return cleaned


_ITEM_FIELDS = (
    "role", "name", "context", "pq", "classical", "severity", "issues", "family", "note",
    "details",
)  # fmt: skip


def endpoint_finding(protocol: str, items: Sequence[dict[str, Any]]) -> dict[str, Any]:
    """The single finding of an endpoint, from the weak options it accepts.

    Each item has the fields of an observation: role, name, context, pq,
    classical, severity, issues, family, note, details.
    """
    rank = {severity.value: severity.rank for severity in Severity}
    ordered = sorted(
        ({name: item[name] for name in _ITEM_FIELDS} for item in items),
        key=lambda i: (-rank[i["severity"]], i["context"], i["name"]),
    )
    issues: list[str] = []
    roles: list[str] = []
    for item in ordered:
        issues += [issue for issue in item["issues"] if issue not in issues]
        if item["role"] not in roles:
            roles.append(item["role"])
    count = len(ordered)
    return {
        "role": ",".join(roles),
        "name": f"{protocol.upper()} accepts weak cryptography",
        "context": f"{count} weak option{'s' if count != 1 else ''}",
        "pq": worst_pq(PQStatus(i["pq"]) for i in ordered).value,
        "classical": worst_classical(ClassicalStatus(i["classical"]) for i in ordered).value,
        "severity": ordered[0]["severity"],
        "issues": issues,
        "family": "",
        "note": "",
        "details": {"items": ordered},
    }


def _item(obs: Observation) -> dict[str, Any]:
    return {
        "role": obs.role.value,
        "name": obs.name,
        "context": obs.context,
        "pq": obs.pq.value,
        "classical": obs.classical.value,
        "severity": obs.severity.value,
        "issues": list(obs.issues),
        "family": obs.family,
        "note": obs.note,
        "details": obs.details,
    }


def _drafts(result: EndpointResult) -> dict[str, dict[str, Any]]:
    """What a scan says the findings of its asset are, by key."""
    items: dict[str, dict[str, Any]] = {}
    for obs in result.observations:
        if obs.severity is not Severity.NONE:
            items.setdefault(obs.key, _item(obs))
    if result.protocol == "code":
        return items
    weak = [item for item in items.values() if item["severity"] != Severity.INFO.value]
    return {ENDPOINT_KEY: endpoint_finding(result.protocol, weak)} if weak else {}


# Statuses a person chose that take a finding out of the open list.
_DECIDED = ("accepted_risk", "false_positive")


def _item_names(details: dict[str, Any]) -> dict[str, str]:
    return {f"{i['context']}|{i['name']}": i["name"] for i in details.get("items", [])}


def _listed(names: Sequence[str], limit: int = 12) -> str:
    more = f" and {len(names) - limit} more" if len(names) > limit else ""
    return ", ".join(names[:limit]) + more


def _now() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds")


class Store:
    def __init__(self, path: Path | str) -> None:
        self.path = Path(path)
        try:
            if str(path) != ":memory:":
                self.path.parent.mkdir(parents=True, exist_ok=True)
                if not self.path.exists():
                    # Create with owner-only permissions before SQLite opens it.
                    os.close(os.open(self.path, os.O_CREAT | os.O_WRONLY, 0o600))
            self._db = sqlite3.connect(str(path), check_same_thread=False, timeout=15)
        except (OSError, sqlite3.Error) as exc:
            raise StoreError(f"cannot open database {path}: {exc}") from exc
        self._db.row_factory = sqlite3.Row
        self._db.execute("PRAGMA foreign_keys = ON")
        self._migrate()

    def close(self) -> None:
        self._db.close()

    def __enter__(self) -> Store:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    def _migrate(self) -> None:
        try:
            version = self._db.execute("PRAGMA user_version").fetchone()[0]
            if version == 0:
                # executescript commits as it goes, so the script carries its own
                # transaction: a first start that is cut short leaves nothing behind.
                try:
                    self._db.executescript(
                        f"BEGIN IMMEDIATE;\n{_SCHEMA}\n"
                        f"PRAGMA user_version = {SCHEMA_VERSION};\nCOMMIT;"
                    )
                except sqlite3.OperationalError:
                    self._db.rollback()
                    # Another copy starting at the same moment may have made it.
                    if self._db.execute("PRAGMA user_version").fetchone()[0] != SCHEMA_VERSION:
                        raise
            elif version in (1, 2):
                if version == 1:
                    with self._tx():
                        self._group_endpoint_findings()
                        self._db.execute("PRAGMA user_version = 2")
                # Version 3 added the scan history. The script carries its own
                # transaction: a start that is cut short leaves version 2 whole.
                self._db.executescript(
                    f"BEGIN IMMEDIATE;\n{_RUNS}\n"
                    "ALTER TABLE scans ADD COLUMN run_id INTEGER REFERENCES runs(id) "
                    "ON DELETE SET NULL;\n"
                    "CREATE INDEX scans_run ON scans(run_id);\n"
                    f"PRAGMA user_version = {SCHEMA_VERSION};\nCOMMIT;"
                )
            elif version != SCHEMA_VERSION:
                raise StoreError(
                    f"database {self.path} has schema version {version}; this Demaratus "
                    f"understands version {SCHEMA_VERSION}"
                )
        except sqlite3.DatabaseError as exc:
            raise StoreError(f"{self.path} is not a Demaratus database: {exc}") from exc

    def _group_endpoint_findings(self) -> None:
        """Version 1 kept one finding per weak option; combine them per endpoint."""
        assets = self._db.execute(
            "SELECT a.id, s.result FROM assets a JOIN scans s ON s.id = "
            "(SELECT MAX(id) FROM scans WHERE asset_id = a.id) WHERE a.kind = 'endpoint'"
        ).fetchall()
        for asset in assets:
            rows = [
                _finding(row)
                for row in self._db.execute(
                    "SELECT * FROM findings WHERE asset_id = ? ORDER BY id", (asset["id"],)
                )
            ]
            if not rows:
                continue
            statuses = {row["status"] for row in rows}
            status = next(
                s.value
                for s in (Status.IN_PROGRESS, Status.OPEN, Status.ACCEPTED_RISK,
                          Status.FALSE_POSITIVE, Status.RESOLVED)
                if s.value in statuses
            )  # fmt: skip
            # A resolved finding keeps the options it had; otherwise only those still there.
            kept = [
                row
                for row in rows
                if row["severity"] != Severity.INFO.value
                and (status == Status.RESOLVED.value or row["status"] != "resolved")
            ]
            if not kept:  # only options that are acceptable: nothing to track
                self._db.execute("DELETE FROM findings WHERE asset_id = ?", (asset["id"],))
                continue
            protocol = json.loads(asset["result"]).get("protocol", "")
            draft = endpoint_finding(protocol, kept)
            first = min(row["first_seen"] for row in rows)
            self._db.execute("DELETE FROM findings WHERE asset_id = ?", (asset["id"],))
            finding_id = self._insert(
                "INSERT INTO findings (asset_id, key, role, name, context, pq, classical, "
                "severity, issues, family, note, details, status, owner, due_date, first_seen, "
                "last_seen, last_scan_id, resolved_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    asset["id"],
                    ENDPOINT_KEY,
                    *_fields(draft),
                    status,
                    next((row["owner"] for row in rows if row["owner"]), ""),
                    min((row["due_date"] for row in rows if row["due_date"]), default=None),
                    first,
                    max(row["last_seen"] for row in rows),
                    max(row["last_scan_id"] for row in rows),
                    max((row["resolved_at"] or "" for row in rows), default="") or None
                    if status == Status.RESOLVED.value
                    else None,
                ),
            )
            self._event(
                finding_id, first, "detected", None, status,
                f"Combined from {len(rows)} findings, one per weak option, by a newer Demaratus.",
            )  # fmt: skip

    @contextmanager
    def _tx(self) -> Iterator[None]:
        try:
            yield
        except BaseException:
            self._db.rollback()
            raise
        else:
            self._db.commit()

    # -- recording scans -------------------------------------------------------

    def record_scan(self, result: EndpointResult, run_id: int | None = None) -> ScanChanges:
        """Store a scan and bring the asset's findings in line with it.

        ``run_id`` is the run it belongs to (see ``start_run``), if any.

        - What the scan found creates a finding, or refreshes the one already
          tracked (see the module docstring for what makes a finding). A
          previously resolved finding that shows up again is reopened.
        - A tracked finding that a *complete, successful* scan no longer
          observes is marked resolved. A failed or cut-short scan proves
          nothing, so it never resolves anything.
        """
        when = result.scanned_at or _now()
        with self._tx():
            kind = "code" if result.protocol == "code" else "endpoint"
            asset_id = self._asset_id(result.target, when, kind)
            scan_id = self._insert(
                "INSERT INTO scans (asset_id, scanned_at, reachable, complete, verdict, "
                "max_severity, error, result, run_id) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    asset_id,
                    when,
                    int(result.reachable),
                    int(result.complete),
                    result.verdict.value,
                    result.max_severity.value,
                    result.error,
                    json.dumps(result.to_dict()),
                    run_id,
                ),
            )
            if not result.reachable:
                return ScanChanges(asset_id, scan_id)

            existing = {
                row["key"]: row
                for row in self._db.execute(
                    "SELECT id, key, status, details FROM findings WHERE asset_id = ?",
                    (asset_id,),
                )
            }
            new = reopened = unchanged = resolved = 0
            drafts = _drafts(result)
            for key, draft in drafts.items():
                row = existing.get(key)
                if (
                    row is not None
                    and kind == "endpoint"
                    and not result.complete
                    and row["status"] != Status.RESOLVED.value
                ):
                    # A cut-short scan saw only some of the options: add what it
                    # found to what is known, and take nothing away.
                    seen = {f"{i['context']}|{i['name']}": i for i in draft["details"]["items"]}
                    kept = [
                        i
                        for i in json.loads(row["details"]).get("items", [])
                        if f"{i['context']}|{i['name']}" not in seen
                    ]
                    draft = endpoint_finding(result.protocol, [*seen.values(), *kept])
                if row is None:
                    finding_id = self._insert(
                        "INSERT INTO findings (asset_id, key, role, name, context, pq, classical, "
                        "severity, issues, family, note, details, status, first_seen, last_seen, "
                        "last_scan_id) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                        (asset_id, key, *_fields(draft), Status.OPEN.value, when, when, scan_id),
                    )
                    self._event(finding_id, when, "detected", None, Status.OPEN.value)
                    new += 1
                    continue
                self._db.execute(
                    "UPDATE findings SET role = ?, name = ?, context = ?, pq = ?, classical = ?, "
                    "severity = ?, issues = ?, family = ?, note = ?, details = ?, last_seen = ?, "
                    "last_scan_id = ? WHERE id = ?",
                    (*_fields(draft), when, scan_id, row["id"]),
                )
                if row["status"] == Status.RESOLVED.value:
                    self._db.execute(
                        "UPDATE findings SET status = ?, resolved_at = NULL WHERE id = ?",
                        (Status.OPEN.value, row["id"]),
                    )
                    self._event(
                        row["id"], when, "reopened", Status.RESOLVED.value, Status.OPEN.value,
                        "Observed again by a scan.",
                    )  # fmt: skip
                    reopened += 1
                    continue
                # Progress on an endpoint: options removed or added since the last scan.
                before, after = (
                    _item_names(json.loads(row["details"])),
                    _item_names(draft["details"]),
                )
                gone = [name for k, name in before.items() if k not in after]
                added = [name for k, name in after.items() if k not in before]
                if added and row["status"] in _DECIDED:
                    # The decision was about the options known then, not these.
                    self._db.execute(
                        "UPDATE findings SET status = ? WHERE id = ?",
                        (Status.OPEN.value, row["id"]),
                    )
                    self._event(
                        row["id"], when, "reopened", row["status"], Status.OPEN.value,
                        f"Newly accepted: {_listed(added)}.",
                    )  # fmt: skip
                    reopened += 1
                    continue
                unchanged += 1
                if gone or added:
                    parts = []
                    if gone:
                        parts.append(f"No longer accepted: {_listed(gone)}.")
                    if added:
                        parts.append(f"Newly accepted: {_listed(added)}.")
                    self._event(
                        row["id"], when, "changed", str(len(before)), str(len(after)),
                        " ".join(parts),
                    )  # fmt: skip

            if result.complete:
                unread = tuple(f"{path}/" for path in result.unread)
                for key, row in existing.items():
                    if key in drafts or row["status"] == Status.RESOLVED.value:
                        continue
                    if unread and f"{json.loads(row['details']).get('file', '')}/".startswith(
                        unread
                    ):
                        continue  # the file could not be read this time: not known to be fixed
                    self._db.execute(
                        "UPDATE findings SET status = ?, resolved_at = ? WHERE id = ?",
                        (Status.RESOLVED.value, when, row["id"]),
                    )
                    self._event(
                        row["id"], when, "resolved", row["status"], Status.RESOLVED.value,
                        "No longer observed by a scan.",
                    )  # fmt: skip
                    resolved += 1
            return ScanChanges(asset_id, scan_id, new, reopened, resolved, unchanged)

    # -- runs: the scan history ------------------------------------------------

    def start_run(self, kind: str, request: dict[str, Any]) -> int:
        """Record that a scan was asked for. ``request`` is what the person gave:
        ``{"targets": [...], "ports": [...]}`` for a network scan, ``{"paths": [...]}`` for code.
        """
        with self._tx():
            return self._insert(
                "INSERT INTO runs (kind, request, started_at, state) VALUES (?, ?, ?, 'running')",
                (kind, json.dumps(request), _now()),
            )

    def finish_run(
        self,
        run_id: int,
        *,
        error: str | None = None,
        new: int = 0,
        reopened: int = 0,
        resolved: int = 0,
    ) -> None:
        with self._tx():
            self._db.execute(
                "UPDATE runs SET state = ?, error = ?, finished_at = ?, new = ?, reopened = ?, "
                "resolved = ? WHERE id = ?",
                ("failed" if error else "done", error, _now(), new, reopened, resolved, run_id),
            )

    def interrupt_runs(self) -> None:
        """Close the runs that a Demaratus which stopped part-way left as running."""
        with self._tx():
            self._db.execute(
                "UPDATE runs SET state = 'failed', finished_at = ?, "
                "error = 'Demaratus stopped before this scan finished' WHERE state = 'running'",
                (_now(),),
            )

    def runs(self, limit: int = 500) -> list[dict[str, Any]]:
        """The scan history, newest first, with how many assets each run covered and reached."""
        rows = self._db.execute(
            """
            SELECT r.*, (SELECT COUNT(DISTINCT asset_id) FROM scans WHERE run_id = r.id) AS assets,
                   (SELECT COUNT(DISTINCT asset_id) FROM scans
                      WHERE run_id = r.id AND reachable = 1) AS reached
            FROM runs r ORDER BY r.id DESC LIMIT ?
            """,
            (limit,),
        )
        return [_run(row) for row in rows]

    def run(self, run_id: int) -> dict[str, Any]:
        """One run with the assets it covered and what it recorded for each."""
        found = [run for run in self.runs(limit=-1) if run["id"] == run_id]
        if not found:
            raise StoreError(f"no scan with id {run_id}")
        run = found[0]
        run["covered"] = [
            dict(row)
            for row in self._db.execute(
                "SELECT a.id AS asset_id, a.kind, a.target, a.label, s.reachable, s.verdict, "
                "s.max_severity, s.error FROM scans s JOIN assets a ON a.id = s.asset_id "
                "WHERE s.id IN (SELECT MAX(id) FROM scans WHERE run_id = ? GROUP BY asset_id) "
                "ORDER BY a.target",
                (run_id,),
            )
        ]
        return run

    def run_only_assets(self, run_id: int) -> list[dict[str, Any]]:
        """The assets that this run covered and no other run in the history did.

        Scans that belong to no run (made before the history existed, or whose
        run was deleted from it) do not count: the history no longer shows them.
        """
        only = {
            row["asset_id"]
            for row in self._db.execute(
                "SELECT DISTINCT asset_id FROM scans s WHERE run_id = ? AND NOT EXISTS ("
                "SELECT 1 FROM scans o WHERE o.asset_id = s.asset_id "
                "AND o.run_id IS NOT NULL AND o.run_id != ?)",
                (run_id, run_id),
            )
        }
        return [asset for asset in self.assets() if asset["id"] in only]

    def delete_run(self, run_id: int, *, with_assets: bool = False) -> None:
        """Take a run out of the history.

        The assets it covered stay, with their scans and findings, unless
        ``with_assets``: then those that no other run in the history covered are
        deleted with everything recorded for them. An asset that another run
        also covered is always kept.
        """
        run = self.run(run_id)
        if run["state"] == "running":
            raise StoreError("this scan is still running; wait for it to finish")
        doomed = [asset["id"] for asset in self.run_only_assets(run_id)] if with_assets else []
        with self._tx():
            for asset_id in doomed:
                self._db.execute("DELETE FROM findings WHERE asset_id = ?", (asset_id,))
                self._db.execute("DELETE FROM assets WHERE id = ?", (asset_id,))
            self._db.execute("UPDATE scans SET run_id = NULL WHERE run_id = ?", (run_id,))
            self._db.execute("DELETE FROM runs WHERE id = ?", (run_id,))

    def _asset_id(self, target: str, when: str, kind: str = "endpoint") -> int:
        row = self._db.execute("SELECT id FROM assets WHERE target = ?", (target,)).fetchone()
        if row is not None:
            return int(row["id"])
        scheme, found, rest = target.partition("://")
        if kind == "endpoint" and found:
            # A scan that failed before the protocol was detected is named
            # auto://host:port. It is the same endpoint as tls://host:port.
            if scheme == "auto":
                row = self._db.execute(
                    "SELECT id FROM assets WHERE kind = 'endpoint' "
                    "AND substr(target, instr(target, '://') + 3) = ? ORDER BY id",
                    (rest,),
                ).fetchone()
            else:
                row = self._db.execute(
                    "SELECT id FROM assets WHERE target = ?", (f"auto://{rest}",)
                ).fetchone()
                if row is not None:
                    self._db.execute(
                        "UPDATE assets SET target = ? WHERE id = ?", (target, row["id"])
                    )
            if row is not None:
                return int(row["id"])
        return self._insert(
            "INSERT INTO assets (kind, target, created_at) VALUES (?, ?, ?)",
            (kind, target, when),
        )

    def _insert(self, sql: str, params: Sequence[Any]) -> int:
        cursor = self._db.execute(sql, params)
        assert cursor.lastrowid is not None
        return cursor.lastrowid

    def _event(
        self,
        finding_id: int,
        at: str,
        kind: str,
        old: str | None,
        new: str | None,
        comment: str = "",
    ) -> None:
        self._db.execute(
            "INSERT INTO finding_events (finding_id, at, kind, old_value, new_value, comment) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            (finding_id, at, kind, old, new, comment),
        )

    # -- reading ---------------------------------------------------------------

    def assets(self) -> list[dict[str, Any]]:
        """Every asset with its latest scan and counts of findings still needing work."""
        rows = self._db.execute(
            """
            SELECT a.id, a.kind, a.target, a.label, a.created_at,
                   s.scanned_at AS last_scanned, s.reachable, s.verdict, s.error,
                   (SELECT COUNT(*) FROM scans WHERE asset_id = a.id) AS scans,
                   (SELECT COUNT(*) FROM findings WHERE asset_id = a.id) AS findings,
                   (SELECT COUNT(*) FROM findings f WHERE f.asset_id = a.id
                      AND f.status IN ('open', 'in_progress')) AS active,
                   (SELECT COUNT(*) FROM findings f WHERE f.asset_id = a.id
                      AND f.status IN ('open', 'in_progress') AND f.severity = 'high') AS high
            FROM assets a
            LEFT JOIN scans s ON s.id = (SELECT MAX(id) FROM scans WHERE asset_id = a.id)
            ORDER BY a.target
            """
        )
        return [dict(row) for row in rows]

    def asset(self, asset_id: int) -> dict[str, Any]:
        for asset in self.assets():
            if asset["id"] == asset_id:
                return asset
        raise StoreError(f"no asset with id {asset_id}")

    def scans(self, asset_id: int, limit: int = 20) -> list[dict[str, Any]]:
        """Recent scans of an asset, newest first, without the stored results."""
        rows = self._db.execute(
            "SELECT id, scanned_at, reachable, complete, verdict, max_severity, error "
            "FROM scans WHERE asset_id = ? ORDER BY id DESC LIMIT ?",
            (asset_id, limit),
        )
        return [dict(row) for row in rows]

    def latest_result(self, asset_id: int) -> dict[str, Any] | None:
        """The full stored result of the most recent successful scan of an asset."""
        row = self._db.execute(
            "SELECT result FROM scans WHERE asset_id = ? AND reachable = 1 "
            "ORDER BY id DESC LIMIT 1",
            (asset_id,),
        ).fetchone()
        if row is None:
            return None
        result: dict[str, Any] = json.loads(row["result"])
        return result

    def findings(
        self,
        *,
        statuses: Sequence[Status] | None = None,
        min_severity: Severity | None = None,
        asset: str | None = None,
        role: str | None = None,
        asset_id: int | None = None,
        kind: str | None = None,
    ) -> list[dict[str, Any]]:
        """Findings, most severe first. ``asset`` matches any part of the target."""
        # Only fixed SQL fragments are ever added to ``where``; values go in ``params``.
        where: list[str] = ["1 = 1"]
        params: list[str | int] = []
        if statuses:
            where.append(f"f.status IN ({', '.join('?' * len(statuses))})")
            params += [s.value for s in statuses]
        if min_severity is not None:
            where.append(f"{_SEVERITY_SQL} >= ?")
            params.append(min_severity.rank)
        if asset:
            where.append("instr(a.target, ?) > 0")
            params.append(asset)
        if role:
            where.append("instr(',' || f.role || ',', ',' || ? || ',') > 0")
            params.append(role)
        if asset_id is not None:
            where.append("f.asset_id = ?")
            params.append(asset_id)
        if kind:
            where.append("a.kind = ?")
            params.append(kind)
        rows = self._db.execute(
            "SELECT f.*, a.target, a.kind, a.label FROM findings f "  # noqa: S608
            "JOIN assets a ON a.id = f.asset_id "
            f"WHERE {' AND '.join(where)} "
            f"ORDER BY {_SEVERITY_SQL} DESC, a.target, f.context, f.name",
            params,
        )
        return [_finding(row) for row in rows]

    def finding(self, finding_id: int) -> dict[str, Any]:
        """One finding with its event history, oldest first."""
        row = self._db.execute(
            "SELECT f.*, a.target, a.kind, a.label FROM findings f "
            "JOIN assets a ON a.id = f.asset_id WHERE f.id = ?",
            (finding_id,),
        ).fetchone()
        if row is None:
            raise StoreError(f"no finding with id {finding_id}")
        finding = _finding(row)
        finding["events"] = [
            dict(event)
            for event in self._db.execute(
                "SELECT at, kind, old_value, new_value, comment FROM finding_events "
                "WHERE finding_id = ? ORDER BY id",
                (finding_id,),
            )
        ]
        return finding

    def summary(self) -> dict[str, Any]:
        """Counts for a dashboard."""
        by_status = {
            row["status"]: row["n"]
            for row in self._db.execute(
                "SELECT status, COUNT(*) AS n FROM findings GROUP BY status"
            )
        }
        active_by_severity = {
            row["severity"]: row["n"]
            for row in self._db.execute(
                "SELECT severity, COUNT(*) AS n FROM findings "
                "WHERE status IN ('open', 'in_progress') GROUP BY severity"
            )
        }
        verdicts: dict[str, int] = {}
        assets = self.assets()
        for asset in assets:
            if asset["kind"] != "endpoint":
                continue
            verdict = asset["verdict"] if asset["reachable"] else "not_scanned"
            verdicts[verdict or "not_scanned"] = verdicts.get(verdict or "not_scanned", 0) + 1
        return {
            "assets": len(assets),
            "endpoints": sum(verdicts.values()),
            "code": len(assets) - sum(verdicts.values()),
            "verdicts": verdicts,
            "findings_by_status": by_status,
            "active_by_severity": active_by_severity,
        }

    # -- updating --------------------------------------------------------------

    def update_finding(
        self,
        finding_id: int,
        *,
        status: Status | None = None,
        owner: str | None = None,
        due_date: str | None = None,
        comment: str = "",
    ) -> dict[str, Any]:
        """Change status, owner or due date, or add a comment; each is logged.

        ``due_date`` is ``YYYY-MM-DD``, or an empty string to clear it.
        """
        comment = clean_text(comment)
        if status is not None and status not in USER_STATUSES:
            raise StoreError(
                "'resolved' is set by a scan that no longer observes the finding; "
                "it cannot be set by hand"
            )
        if owner is not None:
            owner = clean_text(owner, 200)
        if due_date:
            try:
                due_date = date.fromisoformat(due_date).isoformat()
            except ValueError as exc:
                raise StoreError("due date must be YYYY-MM-DD") from exc

        current = self.finding(finding_id)
        when = _now()
        with self._tx():
            changed = False
            if status is not None and status.value != current["status"]:
                self._db.execute(
                    "UPDATE findings SET status = ?, resolved_at = NULL WHERE id = ?",
                    (status.value, finding_id),
                )
                self._event(finding_id, when, "status", current["status"], status.value, comment)
                changed = True
            if owner is not None and owner != current["owner"]:
                self._db.execute("UPDATE findings SET owner = ? WHERE id = ?", (owner, finding_id))
                self._event(finding_id, when, "owner", current["owner"], owner)
                changed = True
            if due_date is not None and (due_date or None) != current["due_date"]:
                self._db.execute(
                    "UPDATE findings SET due_date = ? WHERE id = ?", (due_date or None, finding_id)
                )
                self._event(finding_id, when, "due_date", current["due_date"], due_date or None)
                changed = True
            if comment and not (status is not None and status.value != current["status"]):
                self._event(finding_id, when, "comment", None, None, comment)
                changed = True
            if not changed:
                raise StoreError("nothing to change")
        return self.finding(finding_id)

    def set_asset_label(self, asset_id: int, label: str) -> None:
        with self._tx():
            cursor = self._db.execute(
                "UPDATE assets SET label = ? WHERE id = ?", (clean_text(label, 200), asset_id)
            )
            if cursor.rowcount == 0:
                raise StoreError(f"no asset with id {asset_id}")

    def delete_asset(self, asset_id: int) -> None:
        """Remove an asset with all its scans, findings and history."""
        self.delete_assets([asset_id])

    def delete_assets(self, asset_ids: Sequence[int]) -> None:
        """Remove assets with everything recorded for them. All or none."""
        with self._tx():
            for asset_id in asset_ids:
                # Findings first: they refer to scans. Their events go with them, and the
                # scans go with the asset (ON DELETE CASCADE).
                self._db.execute("DELETE FROM findings WHERE asset_id = ?", (asset_id,))
                cursor = self._db.execute("DELETE FROM assets WHERE id = ?", (asset_id,))
                if cursor.rowcount == 0:
                    raise StoreError(f"no asset with id {asset_id}")


def _fields(draft: dict[str, Any]) -> tuple[str, ...]:
    return (
        draft["role"],
        draft["name"],
        draft["context"],
        draft["pq"],
        draft["classical"],
        draft["severity"],
        json.dumps(draft["issues"]),
        draft["family"],
        draft["note"],
        json.dumps(draft["details"]),
    )


def _run(row: sqlite3.Row) -> dict[str, Any]:
    run = dict(row)
    run["request"] = json.loads(run["request"])
    return run


def _finding(row: sqlite3.Row) -> dict[str, Any]:
    finding = dict(row)
    finding["issues"] = json.loads(finding["issues"])
    finding["details"] = json.loads(finding["details"])
    return finding
