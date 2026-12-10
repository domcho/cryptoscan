"""Rendering of scan results as JSON and as terminal text."""

from __future__ import annotations

import json
from collections.abc import Sequence
from typing import Any

from cryptoscan import __version__
from cryptoscan.models import (
    ClassicalStatus,
    EndpointResult,
    Observation,
    PQStatus,
    Role,
    Severity,
    Verdict,
)

SCHEMA_VERSION = 1

_VERDICT_TEXT = {
    Verdict.CLASSICAL_ONLY: "CLASSICAL ONLY - no post-quantum key exchange is offered",
    Verdict.PQ_OPTIONAL: "PQ OPTIONAL - post-quantum key exchange is offered, "
    "but classical is still accepted",
    Verdict.PQ_ENFORCED: "PQ ENFORCED - only post-quantum or hybrid key exchange is accepted",
    Verdict.UNKNOWN: "UNKNOWN - key exchange could not be assessed",
}
_PQ_TEXT = {
    PQStatus.VULNERABLE: "VULNERABLE",
    PQStatus.HYBRID: "safe (hybrid)",
    PQStatus.PQC: "safe (PQC)",
    PQStatus.SAFE: "safe",
    PQStatus.REDUCED: "reduced margin",
    PQStatus.UNKNOWN: "unknown",
}
_SECTIONS = (
    (Role.PROTOCOL, "Protocol versions"),
    (Role.KEY_EXCHANGE, "Key exchange"),
    (Role.AUTHENTICATION, "Authentication"),
    (
        Role.CIPHER_SUITE,
        "Cipher suites (TLS 1.2 and earlier: key exchange / authentication / "
        "encryption / integrity)",
    ),
    (Role.ENCRYPTION, "Encryption"),
    (Role.INTEGRITY, "Integrity"),
    (Role.PUBLIC_KEY, "Public-key use"),
)

_RED, _YELLOW, _GREEN, _DIM, _BOLD, _RESET = (
    "\x1b[31m", "\x1b[33m", "\x1b[32m", "\x1b[2m", "\x1b[1m", "\x1b[0m",
)  # fmt: skip


def to_json(results: Sequence[EndpointResult], started_at: str, finished_at: str) -> str:
    document: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "tool": {"name": "cryptoscan", "version": __version__},
        "started_at": started_at,
        "finished_at": finished_at,
        "results": [r.to_dict() for r in results],
    }
    return json.dumps(document, indent=2)


class TextReport:
    def __init__(self, *, color: bool = False, issues_only: bool = False) -> None:
        self.color = color
        self.issues_only = issues_only

    def render(self, results: Sequence[EndpointResult]) -> str:
        blocks = [self.endpoint(r) for r in results]
        if len(results) > 1:
            blocks.append(self.summary(results))
        return "\n\n".join(blocks) + "\n"

    def endpoint(self, result: EndpointResult) -> str:
        if result.protocol == "code":
            return self.code(result)
        lines = [self._paint(result.target, _BOLD)]
        if result.address and result.address != result.host:
            lines[0] += f"  ({result.address})"
        if not result.reachable:
            lines.append(f"  Not scanned: {result.error or 'no response'}")
            return "\n".join(lines)

        if result.software:
            lines.append(f"  Software: {result.software}")
        lines.append(f"  Verdict:  {self._paint_verdict(result.verdict)}")

        if result.negotiations:
            lines += ["", "  What a client ends up with (key exchange)"]
            rows = [
                [
                    n.client,
                    n.algorithm or "no common algorithm",
                    self._pq(n.pq) if n.algorithm else "",
                ]
                for n in result.negotiations
            ]
            lines += self._table(rows, indent=4)

        for role, title in _SECTIONS:
            observations = [o for o in result.observations if o.role is role]
            if self.issues_only:
                observations = [o for o in observations if o.severity is not Severity.NONE]
            if not observations:
                continue
            lines += ["", f"  {title}"]
            header = ["#", "Algorithm", "Seen in", "Quantum", "Classical", "Severity"]
            rows = [header] + [self._row(o) for o in observations]
            lines += self._table(rows, indent=4, header=True)
            for obs in observations:
                if obs.note and obs.role is not Role.CIPHER_SUITE:  # suite rows carry their own
                    lines.append(self._paint(f"      {obs.name}: {obs.note}", _DIM))

        if result.notes:
            lines += ["", "  Notes"] + [f"    - {note}" for note in result.notes]
        count = "1 connection" if result.connections == 1 else f"{result.connections} connections"
        lines.append(self._paint(f"\n  {count} in {result.duration_s:.1f}s", _DIM))
        return "\n".join(lines)

    def code(self, result: EndpointResult) -> str:
        """A source tree: findings grouped by file, worst first."""
        lines = [self._paint(result.target, _BOLD)]
        if not result.reachable:
            lines.append(f"  Not scanned: {result.error or 'unreadable'}")
            return "\n".join(lines)
        if result.software:
            lines.append(f"  Languages: {result.software}")
        shown = [o for o in result.observations if o.severity is not Severity.NONE]
        if not self.issues_only:
            shown = list(result.observations)
        issues = sum(1 for o in result.observations if o.severity is not Severity.NONE)
        lines.append(f"  {result.connections} files read, {issues} findings")

        by_file: dict[str, list[Observation]] = {}
        for obs in shown:
            by_file.setdefault(obs.context, []).append(obs)
        worst_first = sorted(
            by_file.items(), key=lambda item: (-max(o.severity.rank for o in item[1]), item[0])
        )
        for file, observations in worst_first:
            lines += ["", f"  {file}"]
            rows = [["Severity", "Lines", "Use", "Algorithm", "Quantum", "Classical"]]
            for obs in sorted(observations, key=lambda o: (-o.severity.rank, o.name)):
                numbers = obs.details.get("lines", [])
                rows.append(
                    [
                        self._severity(obs.severity),
                        ",".join(map(str, numbers[:6])) + ("..." if len(numbers) > 6 else ""),
                        obs.name,
                        obs.family,
                        self._pq(obs.pq),
                        self._classical(obs.classical),
                    ]
                )
            lines += self._table(rows, indent=4, header=True)
        if result.notes:
            lines += ["", "  Notes"] + [f"    - {note}" for note in result.notes]
        return "\n".join(lines)

    def summary(self, results: Sequence[EndpointResult]) -> str:
        rows = [["Endpoint", "Verdict", "Highest severity"]]
        for r in results:
            if r.reachable and r.protocol == "code":
                rows.append([r.target, "-", self._severity(r.max_severity)])
            elif r.reachable:
                rows.append([r.target, r.verdict.value, self._severity(r.max_severity)])
            else:
                rows.append([r.target, "not scanned", r.error or ""])
        return "\n".join([self._paint("Summary", _BOLD), *self._table(rows, indent=2, header=True)])

    # -- helpers -------------------------------------------------------------

    def _row(self, obs: Observation) -> list[str]:
        name = obs.name
        if obs.role is Role.CIPHER_SUITE:
            parts = obs.details["components"]
            flagged = [
                f"{p['family']}"
                for p in parts.values()
                if p["pq"] == PQStatus.VULNERABLE.value
                or p["classical"] != ClassicalStatus.OK.value
            ]
            if flagged:
                name += "  [" + "; ".join(flagged) + "]"
        elif obs.family and obs.family.lower() != obs.name.lower():
            name += f"  [{obs.family}]"
        return [
            str(obs.preference) if obs.preference else "-",
            name,
            obs.context,
            self._pq(obs.pq),
            self._classical(obs.classical),
            self._severity(obs.severity),
        ]

    def _pq(self, status: PQStatus) -> str:
        colour = {
            PQStatus.VULNERABLE: _RED,
            PQStatus.REDUCED: _YELLOW,
            PQStatus.UNKNOWN: _YELLOW,
        }.get(status, _GREEN)
        return self._paint(_PQ_TEXT[status], colour)

    def _classical(self, status: ClassicalStatus) -> str:
        colour = {ClassicalStatus.BROKEN: _RED, ClassicalStatus.WEAK: _YELLOW}.get(status, "")
        return self._paint(status.value, colour)

    def _severity(self, severity: Severity) -> str:
        if severity is Severity.NONE:
            return "-"
        colour = {Severity.HIGH: _RED, Severity.MEDIUM: _YELLOW, Severity.LOW: _YELLOW}.get(
            severity, ""
        )
        return self._paint(severity.value.upper(), colour)

    def _paint_verdict(self, verdict: Verdict) -> str:
        colour = {
            Verdict.CLASSICAL_ONLY: _RED,
            Verdict.PQ_OPTIONAL: _YELLOW,
            Verdict.PQ_ENFORCED: _GREEN,
        }.get(verdict, "")
        return self._paint(_VERDICT_TEXT[verdict], colour)

    def _paint(self, text: str, colour: str) -> str:
        return f"{colour}{text}{_RESET}" if self.color and colour else text

    def _table(self, rows: list[list[str]], *, indent: int, header: bool = False) -> list[str]:
        widths = [max(_visible(row[i]) for row in rows) for i in range(len(rows[0]))]
        out = []
        for n, row in enumerate(rows):
            cells = [cell + " " * (widths[i] - _visible(cell)) for i, cell in enumerate(row)]
            line = " " * indent + "  ".join(cells).rstrip()
            out.append(self._paint(line, _DIM) if header and n == 0 else line)
        return out


def _visible(text: str) -> int:
    """Length of ``text`` without ANSI colour codes."""
    length, i = 0, 0
    while i < len(text):
        if text[i] == "\x1b":
            i = text.index("m", i) + 1
        else:
            length += 1
            i += 1
    return length
