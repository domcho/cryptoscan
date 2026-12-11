"""Data model shared by probes, classification and reporting."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from enum import StrEnum
from typing import Any


class Role(StrEnum):
    """What an algorithm is used for. Urgency depends on this."""

    KEY_EXCHANGE = "key_exchange"
    AUTHENTICATION = "authentication"
    ENCRYPTION = "encryption"
    INTEGRITY = "integrity"
    CIPHER_SUITE = "cipher_suite"
    PROTOCOL = "protocol"
    PUBLIC_KEY = "public_key"  # public-key use in code whose purpose is not known


class PQStatus(StrEnum):
    """Standing of an algorithm against an attacker with a quantum computer."""

    VULNERABLE = "vulnerable"  # broken by Shor's algorithm
    HYBRID = "hybrid"  # classical + post-quantum combined; safe
    PQC = "pqc"  # post-quantum only; safe
    SAFE = "safe"  # symmetric/hash with an adequate margin
    REDUCED = "reduced"  # symmetric with a margin reduced by Grover's algorithm
    UNKNOWN = "unknown"  # not in the catalogue


class ClassicalStatus(StrEnum):
    """Standing against today's (non-quantum) attacks."""

    OK = "ok"
    WEAK = "weak"
    BROKEN = "broken"
    UNKNOWN = "unknown"


class Severity(StrEnum):
    NONE = "none"
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"

    @property
    def rank(self) -> int:
        return _SEVERITY_ORDER.index(self)


_SEVERITY_ORDER = [Severity.NONE, Severity.INFO, Severity.LOW, Severity.MEDIUM, Severity.HIGH]


class Verdict(StrEnum):
    """Key exchange posture of an endpoint."""

    CLASSICAL_ONLY = "classical_only"  # no post-quantum key exchange offered
    PQ_OPTIONAL = "pq_optional"  # post-quantum offered, classical still accepted
    PQ_ENFORCED = "pq_enforced"  # only post-quantum or hybrid accepted
    UNKNOWN = "unknown"


@dataclass(frozen=True)
class Rating:
    """Catalogue classification of one algorithm."""

    pq: PQStatus
    classical: ClassicalStatus
    family: str = ""
    note: str = ""
    # Facts the policy judges (see cryptoscan/policy.py). Empty when they do not apply.
    curve: str = ""  # elliptic curve of a classical algorithm
    bits: int = 0  # RSA key or finite-field DH group size


UNKNOWN_RATING = Rating(
    PQStatus.UNKNOWN,
    ClassicalStatus.UNKNOWN,
    note="Not in the CryptoScan catalogue; review manually.",
)


@dataclass(frozen=True)
class Observation:
    """One algorithm (or cipher suite, or protocol version) an endpoint accepts."""

    role: Role
    name: str
    context: str  # where it was seen, e.g. "TLS 1.3 group", "SSH key exchange"
    pq: PQStatus
    classical: ClassicalStatus
    severity: Severity
    issues: tuple[str, ...] = ()
    family: str = ""
    note: str = ""
    preference: int | None = None  # 1 = endpoint's first choice, when known
    details: dict[str, Any] = field(default_factory=dict)

    @property
    def key(self) -> str:
        """Stable identifier within an endpoint, used to track findings across scans."""
        return f"{self.context}|{self.name}"


@dataclass(frozen=True)
class Negotiation:
    """What a representative client would end up using with this endpoint."""

    client: str
    role: Role
    algorithm: str | None  # None when client and endpoint have nothing in common
    pq: PQStatus


@dataclass
class EndpointResult:
    """Everything learned about one endpoint in one scan."""

    target: str
    host: str
    port: int
    protocol: str
    address: str | None = None
    reachable: bool = False
    error: str | None = None
    software: str | None = None
    verdict: Verdict = Verdict.UNKNOWN
    observations: list[Observation] = field(default_factory=list)
    negotiations: list[Negotiation] = field(default_factory=list)
    certificates: list[dict[str, Any]] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    complete: bool = True  # False if the scan was cut short; absence then proves nothing
    # Code scans: files and folders that could not be read. Nothing is known about them.
    unread: list[str] = field(default_factory=list)
    connections: int = 0
    duration_s: float = 0.0
    scanned_at: str = ""

    @property
    def max_severity(self) -> Severity:
        return max(
            (o.severity for o in self.observations), key=lambda s: s.rank, default=Severity.NONE
        )

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["max_severity"] = self.max_severity.value
        for obs, raw in zip(self.observations, data["observations"], strict=True):
            raw["key"] = obs.key
            raw["issues"] = list(obs.issues)
        return data
