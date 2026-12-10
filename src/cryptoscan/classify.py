"""Turns catalogue ratings into observations, severities and endpoint verdicts.

Every rating passes through the policy (``cryptoscan/policy.py``) on its way
into an observation, so what the policy says about a curve, a key size or a
single algorithm applies wherever the algorithm was found.
"""

from __future__ import annotations

from collections.abc import Iterable
from typing import Any

from cryptoscan import policy
from cryptoscan.models import (
    UNKNOWN_RATING,
    ClassicalStatus,
    Observation,
    PQStatus,
    Rating,
    Role,
    Severity,
    Verdict,
)

QUANTUM_SAFE = frozenset({PQStatus.HYBRID, PQStatus.PQC})

# Roles where a quantum-vulnerable algorithm exposes data recorded today
# ("harvest now, decrypt later"). Authentication is only at risk once a
# quantum computer exists, so it ranks lower.
_CONFIDENTIALITY_ROLES = frozenset({Role.KEY_EXCHANGE, Role.PROTOCOL})


def assess(role: Role, rating: Rating) -> tuple[Severity, tuple[str, ...]]:
    """Severity and issue tags for an algorithm used in a given role."""
    severity = Severity.NONE
    issues: list[str] = []

    if rating.pq is PQStatus.VULNERABLE:
        issues.append("quantum-vulnerable")
        severity = Severity.HIGH if role in _CONFIDENTIALITY_ROLES else Severity.MEDIUM
    elif rating.pq is PQStatus.REDUCED:
        issues.append("quantum-reduced-margin")
        severity = Severity.INFO
    elif rating.pq is PQStatus.UNKNOWN:
        issues.append("unrecognised")
        severity = Severity.LOW

    if rating.classical is ClassicalStatus.BROKEN:
        issues.append("classically-broken")
        severity = Severity.HIGH
    elif rating.classical is ClassicalStatus.WEAK:
        issues.append("classically-weak")
        severity = _max(severity, Severity.LOW)

    return severity, tuple(issues)


def observe(
    role: Role,
    name: str,
    context: str,
    rating: Rating | None,
    *,
    preference: int | None = None,
    details: dict[str, Any] | None = None,
) -> Observation:
    """Build an observation for one algorithm; ``rating=None`` means uncatalogued."""
    rating = policy.current().rate(name, rating or UNKNOWN_RATING)
    severity, issues = assess(role, rating)
    return Observation(
        role=role,
        name=name,
        context=context,
        pq=rating.pq,
        classical=rating.classical,
        severity=severity,
        issues=issues,
        family=rating.family,
        note=rating.note,
        preference=preference,
        details=details or {},
    )


def observe_suite(
    name: str,
    context: str,
    components: dict[Role, tuple[str, Rating]],
    *,
    preference: int | None = None,
    details: dict[str, Any] | None = None,
) -> Observation:
    """Build one observation for a TLS <=1.2 cipher suite from its four parts.

    The suite is as weak as its weakest part, and each part is reported in
    ``details["components"]`` so the report can show which part is the problem.
    """
    severity = Severity.NONE
    issues: list[str] = []
    notes: list[str] = []
    parts: dict[str, Any] = {}
    rules = policy.current()
    components = {
        role: (part, rules.rate(part, rating)) for role, (part, rating) in components.items()
    }
    for role, (part, rating) in components.items():
        part_severity, part_issues = assess(role, rating)
        severity = _max(severity, part_severity)
        for issue in part_issues:
            if issue not in issues:
                issues.append(issue)
        if rating.note:
            notes.append(rating.note)
        parts[role.value] = {
            "name": part,
            "family": rating.family,
            "pq": rating.pq.value,
            "classical": rating.classical.value,
            "severity": part_severity.value,
        }
    return Observation(
        role=Role.CIPHER_SUITE,
        name=name,
        context=context,
        pq=worst_pq(r.pq for _, r in components.values()),
        classical=worst_classical(r.classical for _, r in components.values()),
        severity=severity,
        issues=tuple(issues),
        family=" / ".join(r.family for _, r in components.values()),
        note=" ".join(notes),
        preference=preference,
        details={**(details or {}), "components": parts},
    )


def key_exchange_verdict(statuses: Iterable[PQStatus]) -> Verdict:
    """Posture of an endpoint given the status of every key exchange it accepts.

    An unrecognised algorithm is treated as possibly classical: it can stop an
    endpoint from being called "enforced", never help it.
    """
    seen = set(statuses)
    has_safe = bool(seen & QUANTUM_SAFE)
    has_vulnerable = PQStatus.VULNERABLE in seen
    has_unknown = PQStatus.UNKNOWN in seen
    if has_safe:
        return Verdict.PQ_OPTIONAL if has_vulnerable or has_unknown else Verdict.PQ_ENFORCED
    if has_vulnerable:
        return Verdict.CLASSICAL_ONLY
    return Verdict.UNKNOWN


def _max(a: Severity, b: Severity) -> Severity:
    return a if a.rank >= b.rank else b


_PQ_WORST_FIRST = [
    PQStatus.VULNERABLE,
    PQStatus.UNKNOWN,
    PQStatus.REDUCED,
    PQStatus.SAFE,
    PQStatus.HYBRID,
    PQStatus.PQC,
]
_CLASSICAL_WORST_FIRST = [
    ClassicalStatus.BROKEN,
    ClassicalStatus.WEAK,
    ClassicalStatus.UNKNOWN,
    ClassicalStatus.OK,
]


def worst_pq(statuses: Iterable[PQStatus]) -> PQStatus:
    return min(statuses, key=_PQ_WORST_FIRST.index)


def worst_classical(statuses: Iterable[ClassicalStatus]) -> ClassicalStatus:
    return min(statuses, key=_CLASSICAL_WORST_FIRST.index)
