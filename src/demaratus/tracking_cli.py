"""CLI commands that read and update the tracking database."""

from __future__ import annotations

import argparse
import csv
import io
import json
import sys
from typing import Any

from demaratus.models import Severity
from demaratus.store import Status, Store, default_db_path

_ACTIVE = (Status.OPEN, Status.IN_PROGRESS)


def _open(args: argparse.Namespace) -> Store:
    return Store(args.db or default_db_path())


def _emit(text: str) -> None:
    sys.stdout.write(text if text.endswith("\n") else text + "\n")


def _table(rows: list[list[str]]) -> str:
    widths = [max(len(row[i]) for row in rows) for i in range(len(rows[0]))]
    return "\n".join(
        "  ".join(cell.ljust(widths[i]) for i, cell in enumerate(row)).rstrip() for row in rows
    )


def cmd_assets(args: argparse.Namespace) -> int:
    with _open(args) as store:
        assets = store.assets()
    if args.format == "json":
        _emit(json.dumps(assets, indent=2))
        return 0
    if not assets:
        _emit("No assets tracked yet. Run: demaratus scan <target> --save")
        return 0
    rows = [["ID", "Asset", "Verdict", "Active findings", "High", "Last scanned"]]
    for asset in assets:
        if not asset["reachable"]:
            verdict = f"not scanned ({asset['error']})"
        else:
            verdict = asset["verdict"] if asset["kind"] == "endpoint" else "-"
        rows.append(
            [
                str(asset["id"]),
                asset["target"] + (f"  [{asset['label']}]" if asset["label"] else ""),
                verdict,
                str(asset["active"]),
                str(asset["high"]),
                asset["last_scanned"] or "-",
            ]
        )
    _emit(_table(rows))
    return 0


def run_request(run: dict[str, Any]) -> str:
    """What a run was asked to scan, in one line."""
    request = run["request"]
    return ", ".join(request.get("targets") or request.get("paths") or [])


def cmd_history(args: argparse.Namespace) -> int:
    with _open(args) as store:
        runs = store.runs()
    if args.format == "json":
        _emit(json.dumps(runs, indent=2))
        return 0
    if not runs:
        _emit("No scans recorded yet. Run: demaratus scan <target> --save")
        return 0
    rows = [["ID", "Started", "Type", "Scanned", "Result", "Assets", "New", "Resolved"]]
    for run in runs:
        rows.append(
            [
                str(run["id"]),
                run["started_at"],
                run["kind"],
                run_request(run),
                run["state"] + (f" ({run['error']})" if run["error"] else ""),
                str(run["assets"]),
                str(run["new"]),
                str(run["resolved"]),
            ]
        )
    _emit(_table(rows))
    return 0


def cmd_findings(args: argparse.Namespace) -> int:
    if args.all:
        statuses = None
    elif args.status:
        statuses = [Status(s) for s in args.status]
    else:
        statuses = list(_ACTIVE)
    with _open(args) as store:
        findings = store.findings(
            statuses=statuses,
            min_severity=Severity(args.min_severity) if args.min_severity else None,
            asset=args.asset,
            role=args.role,
        )
    if args.format == "json":
        _emit(json.dumps(findings, indent=2))
        return 0
    if args.format == "csv":
        sys.stdout.write(findings_csv(findings))
        return 0
    if not findings:
        _emit("No findings match.")
        return 0
    rows = [["ID", "Severity", "Status", "Asset", "Finding", "Where", "Owner", "Due"]]
    for f in findings:
        rows.append(
            [
                str(f["id"]),
                f["severity"].upper(),
                f["status"],
                f["target"],
                f["name"],
                f["context"],
                f["owner"] or "-",
                f["due_date"] or "-",
            ]
        )
    _emit(_table(rows))
    _emit(f"\n{len(findings)} finding{'s' if len(findings) != 1 else ''}")
    return 0


CSV_COLUMNS = (
    "id", "severity", "status", "target", "name", "context", "role", "family", "pq",
    "classical", "owner", "due_date", "first_seen", "last_seen", "note", "weak_options",
)  # fmt: skip


def findings_csv(findings: list[dict[str, Any]]) -> str:
    """Findings as CSV. Cells are guarded against spreadsheet formula injection."""
    buffer = io.StringIO()
    writer = csv.writer(buffer, lineterminator="\n")
    writer.writerow(CSV_COLUMNS)
    for finding in findings:
        items = (finding.get("details") or {}).get("items", [])
        finding = {**finding, "weak_options": "; ".join(i["name"] for i in items)}
        row = []
        for column in CSV_COLUMNS:
            cell = "" if finding.get(column) is None else str(finding[column])
            row.append("'" + cell if cell[:1] in ("=", "+", "-", "@", "\t", "\r") else cell)
        writer.writerow(row)
    return buffer.getvalue()


def cmd_show(args: argparse.Namespace) -> int:
    with _open(args) as store:
        finding = store.finding(args.id)
    if args.format == "json":
        _emit(json.dumps(finding, indent=2))
    else:
        _emit(_describe(finding))
    return 0


def cmd_update(args: argparse.Namespace) -> int:
    with _open(args) as store:
        finding = store.update_finding(
            args.id,
            status=Status(args.status) if args.status else None,
            owner=args.owner,
            due_date=args.due,
            comment=args.comment,
        )
    _emit(_describe(finding))
    return 0


def _describe(f: dict[str, Any]) -> str:
    items = f["details"].get("items")
    lines = [f"Finding {f['id']}: {f['name']}", f"  Asset:      {f['target']}"]
    if items is None:
        lines += [
            f"  Seen in:    {f['context']}",
            f"  Role:       {f['role']}",
            f"  Family:     {f['family'] or '-'}",
            f"  Quantum:    {f['pq']}",
            f"  Classical:  {f['classical']}",
        ]
    else:
        lines.append(f"  Accepts:    {f['context']}")
    lines += [
        f"  Severity:   {f['severity'].upper()}  ({', '.join(f['issues']) or 'no issue tags'})",
        f"  Status:     {f['status']}",
        f"  Owner:      {f['owner'] or '-'}",
        f"  Due:        {f['due_date'] or '-'}",
        f"  First seen: {f['first_seen']}",
        f"  Last seen:  {f['last_seen']}",
    ]
    if f["note"]:
        lines.append(f"  Note:       {f['note']}")
    components = f["details"].get("components")
    if components:
        lines.append("  Parts:")
        for role, part in components.items():
            lines.append(
                f"    {role:<15} {part['family']:<28} quantum: {part['pq']:<11} "
                f"classical: {part['classical']}"
            )
    if items:
        lines.append("  Weak options:")
        width = max(len(i["name"]) for i in items)
        for i in items:
            lines.append(
                f"    {i['severity'].upper():<7} {i['name']:<{width}}  {i['context']}  "
                f"({', '.join(i['issues'])})"
            )
    lines.append("  History:")
    for event in f["events"]:
        change = ""
        if event["old_value"] is not None or event["new_value"] is not None:
            change = f" {event['old_value'] or '-'} -> {event['new_value'] or '-'}"
        comment = f"  ({event['comment']})" if event["comment"] else ""
        lines.append(f"    {event['at']}  {event['kind']}{change}{comment}")
    return "\n".join(lines)
