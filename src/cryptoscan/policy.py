"""The policy: judgements that follow published advice and change over time.

The catalogue records facts (this key exchange uses X25519; that group has
2048 bits). The policy decides what those facts mean today: which curves are
acceptable, the smallest acceptable RSA or DH size, ratings for single
algorithms, and the text of the recommendations.

Defaults ship in ``policy.yaml`` beside this file. A user's changes are kept
in ``policy.yaml`` in the per-user data folder, which holds only the values
that differ from the defaults, so a newer CryptoScan still brings newer
defaults for everything the user left alone.
"""

from __future__ import annotations

import dataclasses
import os
import re
import threading
from dataclasses import dataclass
from datetime import date
from importlib import resources
from pathlib import Path
from typing import Any

import yaml

from cryptoscan.models import ClassicalStatus, PQStatus, Rating

__all__ = [
    "ADVICE",
    "CURVES",
    "Override",
    "Policy",
    "PolicyError",
    "canonical_curve",
    "current",
    "defaults",
    "policy_path",
    "reset",
    "save",
]

# Curves the catalogue knows, with the name shown in settings.
CURVES: dict[str, str] = {
    "p-256": "P-256 (secp256r1)",
    "p-384": "P-384 (secp384r1)",
    "p-521": "P-521 (secp521r1)",
    "x25519": "X25519",
    "x448": "X448",
    "ed25519": "Ed25519",
    "ed448": "Ed448",
    "brainpoolp256r1": "Brainpool P-256",
    "brainpoolp384r1": "Brainpool P-384",
    "brainpoolp512r1": "Brainpool P-512",
    "secp256k1": "secp256k1",
    "sm2": "SM2",
}
_CURVE_ALIASES = {
    "secp256r1": "p-256",
    "prime256v1": "p-256",
    "nistp256": "p-256",
    "secp384r1": "p-384",
    "nistp384": "p-384",
    "secp521r1": "p-521",
    "nistp521": "p-521",
    "curve25519": "x25519",
    "curve448": "x448",
    "curvesm2": "sm2",
}

# Recommendation texts, with the label shown in settings.
ADVICE: dict[str, str] = {
    "key_exchange": "Key exchange that is not post-quantum",
    "signatures": "Signatures and certificates that are not post-quantum",
    "protocol": "TLS 1.2 and earlier",
    "interim": "Interim step, where post-quantum is not possible yet",
    "symmetric": "128-bit symmetric keys",
}

MAX_OVERRIDES = 200
_NAME = re.compile(r"[\w .:@/+()\[\]-]{1,120}")
_OVERRIDE_PQ = (
    PQStatus.VULNERABLE,
    PQStatus.HYBRID,
    PQStatus.PQC,
    PQStatus.SAFE,
    PQStatus.REDUCED,
)
_OVERRIDE_CLASSICAL = (ClassicalStatus.OK, ClassicalStatus.WEAK, ClassicalStatus.BROKEN)


class PolicyError(ValueError):
    """The policy is malformed; the message is safe to show to the user."""


def canonical_curve(name: str) -> str:
    """The policy's name for a curve, from any of the names libraries give it."""
    lowered = name.strip().lower().removesuffix("tls13")
    return _CURVE_ALIASES.get(lowered, lowered)


@dataclass(frozen=True)
class Override:
    """A rating for one algorithm, set by the user. ``None`` keeps the catalogue's value."""

    name: str
    pq: PQStatus | None = None
    classical: ClassicalStatus | None = None
    note: str = ""

    def to_dict(self) -> dict[str, str]:
        data = {"name": self.name}
        if self.pq is not None:
            data["pq"] = self.pq.value
        if self.classical is not None:
            data["classical"] = self.classical.value
        if self.note:
            data["note"] = self.note
        return data


@dataclass(frozen=True)
class Policy:
    as_of: str
    basis: str
    accepted_curves: tuple[str, ...]
    min_public_key_bits: int
    curve_note: str
    size_note: str
    advice: dict[str, str]
    overrides: tuple[Override, ...] = ()

    def rate(self, name: str, rating: Rating) -> Rating:
        """Apply the policy to a catalogue rating of the algorithm called ``name``."""
        # A hybrid is safe if either half holds, so its classical half is not judged.
        judged = rating.pq is PQStatus.VULNERABLE and rating.classical is ClassicalStatus.OK
        # An override by exact name wins over one for the whole family, and one
        # that states the classical rating replaces the curve and size judgement.
        wanted = (name.lower(), rating.family.lower())
        override = next(
            (o for want in wanted if want for o in self.overrides if o.name.lower() == want),
            None,
        )
        if override is not None and override.classical:
            judged = False
        if judged and rating.curve and canonical_curve(rating.curve) not in self.accepted_curves:
            rating = dataclasses.replace(
                rating, classical=ClassicalStatus.WEAK, note=_joined(self.curve_note, rating.note)
            )
        elif judged and 0 < rating.bits < self.min_public_key_bits:
            note = _formatted(self.size_note, rating.bits, self.min_public_key_bits)
            rating = dataclasses.replace(
                rating, classical=ClassicalStatus.WEAK, note=_joined(note, rating.note)
            )
        if override is not None:
            rating = dataclasses.replace(
                rating,
                pq=override.pq or rating.pq,
                classical=override.classical or rating.classical,
                note=override.note or rating.note,
            )
        return rating

    def to_dict(self) -> dict[str, Any]:
        return {
            "as_of": self.as_of,
            "basis": self.basis,
            "accepted_curves": list(self.accepted_curves),
            "min_public_key_bits": self.min_public_key_bits,
            "curve_note": self.curve_note,
            "size_note": self.size_note,
            "advice": dict(self.advice),
            "overrides": [override.to_dict() for override in self.overrides],
        }


def _joined(first: str, second: str) -> str:
    return f"{first} {second}".strip() if second and second != first else first


def _formatted(template: str, bits: int, minimum: int) -> str:
    # Not str.format: the text comes from the user and may hold other braces.
    return template.replace("{bits}", str(bits)).replace("{minimum}", str(minimum))


def _text(value: Any, where: str, limit: int, *, required: bool = True) -> str:
    if not isinstance(value, str):
        raise PolicyError(f"{where}: must be text")
    cleaned = " ".join("".join(ch if ch.isprintable() else " " for ch in value).split())
    if len(cleaned) > limit:
        raise PolicyError(f"{where}: longer than {limit} characters")
    if required and not cleaned:
        raise PolicyError(f"{where}: must not be empty")
    return cleaned


def _override(entry: Any, where: str) -> Override:
    if not isinstance(entry, dict):
        raise PolicyError(f"{where}: must be a mapping")
    name = _text(entry.get("name", ""), f"{where} name", 120)
    if not _NAME.fullmatch(name):
        raise PolicyError(f"{where}: the algorithm name has characters that are not allowed")
    try:
        pq = PQStatus(entry["pq"]) if entry.get("pq") else None
        classical = ClassicalStatus(entry["classical"]) if entry.get("classical") else None
    except ValueError as exc:
        raise PolicyError(f"{where}: {exc}") from exc
    if pq is not None and pq not in _OVERRIDE_PQ:
        raise PolicyError(f"{where}: quantum rating not allowed")
    if classical is not None and classical not in _OVERRIDE_CLASSICAL:
        raise PolicyError(f"{where}: rating against today's attacks not allowed")
    if pq is None and classical is None:
        raise PolicyError(f"{where}: choose at least one rating")
    return Override(name, pq, classical, _text(entry.get("note", ""), where, 500, required=False))


def _build(data: dict[str, Any]) -> Policy:
    """Validate a complete policy mapping."""
    try:
        as_of = date.fromisoformat(str(data["as_of"])).isoformat()
    except (KeyError, ValueError) as exc:
        raise PolicyError("the date must be YYYY-MM-DD") from exc
    curves = data.get("accepted_curves")
    if not isinstance(curves, list) or not all(isinstance(c, str) for c in curves):
        raise PolicyError("accepted curves: must be a list of names")
    accepted = tuple(dict.fromkeys(canonical_curve(c) for c in curves))
    unknown = [c for c in accepted if c not in CURVES]
    if unknown:
        raise PolicyError(f"accepted curves: unknown curve {unknown[0]!r}")
    bits = data.get("min_public_key_bits")
    if not isinstance(bits, int) or isinstance(bits, bool) or not 1024 <= bits <= 16384:
        raise PolicyError("the minimum RSA and DH size must be between 1024 and 16384 bits")
    advice = data.get("advice")
    if not isinstance(advice, dict):
        raise PolicyError("advice: must be a mapping")
    overrides = data.get("overrides") or []
    if not isinstance(overrides, list) or len(overrides) > MAX_OVERRIDES:
        raise PolicyError(f"at most {MAX_OVERRIDES} single-algorithm ratings")
    parsed = [_override(entry, f"rating {i + 1}") for i, entry in enumerate(overrides)]
    names = [override.name.lower() for override in parsed]
    if len(set(names)) != len(names):
        raise PolicyError("an algorithm has more than one rating")
    return Policy(
        as_of=as_of,
        basis=_text(data.get("basis", ""), "based on", 2000, required=False),
        accepted_curves=accepted,
        min_public_key_bits=bits,
        curve_note=_text(data.get("curve_note", ""), "note for a flagged curve", 500),
        size_note=_text(data.get("size_note", ""), "note for a small key", 500),
        advice={key: _text(advice.get(key, ""), f"advice ({key})", 2000) for key in ADVICE},
        overrides=tuple(parsed),
    )


def _read(text: str, where: str) -> dict[str, Any]:
    try:
        data = yaml.safe_load(text)
    except yaml.YAMLError as exc:
        raise PolicyError(f"{where} is not valid YAML") from exc
    if data is None:
        return {}
    if not isinstance(data, dict):
        raise PolicyError(f"{where}: top level must be a mapping")
    return data


def _merged(base: dict[str, Any], changes: dict[str, Any]) -> dict[str, Any]:
    merged = {**base, **{k: v for k, v in changes.items() if k in base and k != "advice"}}
    if isinstance(changes.get("advice"), dict):
        merged["advice"] = {**base["advice"], **changes["advice"]}
    return merged


def _default_data() -> dict[str, Any]:
    text = resources.files("cryptoscan").joinpath("policy.yaml").read_text(encoding="utf-8")
    return _read(text, "the built-in policy")


def defaults() -> Policy:
    """The policy as shipped."""
    return _build(_default_data())


def policy_path() -> Path:
    """Where the user's changes are kept. CRYPTOSCAN_POLICY overrides the location."""
    override = os.environ.get("CRYPTOSCAN_POLICY")
    if override:
        return Path(override)
    from cryptoscan.store import default_db_path  # the same per-user data folder

    return default_db_path().with_name("policy.yaml")


_lock = threading.Lock()
_cached: tuple[Path, Policy] | None = None


def current() -> Policy:
    """The policy in force: the defaults with the user's changes."""
    global _cached
    path = policy_path()
    with _lock:
        if _cached is not None and _cached[0] == path:
            return _cached[1]
        data = _default_data()
        try:
            text = path.read_text(encoding="utf-8")
        except FileNotFoundError:
            text = ""
        except (OSError, UnicodeDecodeError) as exc:
            raise PolicyError(f"cannot read the settings file {path}: {exc}") from exc
        try:
            policy = _build(_merged(data, _read(text, f"the settings file {path}")))
        except PolicyError as exc:
            raise PolicyError(
                f"{exc} (in the settings file {path}; correct it, or delete it to go back "
                "to the defaults)"
            ) from exc
        _cached = (path, policy)
        return policy


def save(changes: dict[str, Any]) -> Policy:
    """Apply ``changes`` to the policy in force and keep what differs from the defaults."""
    global _cached
    base = _default_data()
    policy = _build(_merged(current().to_dict(), changes))
    shipped, wanted = _build(base).to_dict(), policy.to_dict()
    differing: dict[str, Any] = {
        key: value for key, value in wanted.items() if key != "advice" and value != shipped[key]
    }
    advice = {k: v for k, v in wanted["advice"].items() if v != shipped["advice"][k]}
    if advice:
        differing["advice"] = advice
    path = policy_path()
    with _lock:
        try:
            if differing:
                path.parent.mkdir(parents=True, exist_ok=True)
                temporary = path.with_name(path.name + ".new")
                header = "# CryptoScan settings: only what differs from the defaults.\n"
                temporary.write_text(
                    header + yaml.safe_dump(differing, sort_keys=False, allow_unicode=True),
                    encoding="utf-8",
                )
                os.replace(temporary, path)
            else:
                path.unlink(missing_ok=True)
        except OSError as exc:
            raise PolicyError(f"cannot write the settings file {path}: {exc}") from exc
        _cached = (path, policy)
    return policy


def reset() -> Policy:
    """Go back to the defaults."""
    global _cached
    path = policy_path()
    with _lock:
        try:
            path.unlink(missing_ok=True)
        except OSError as exc:
            raise PolicyError(f"cannot remove the settings file {path}: {exc}") from exc
        _cached = None
    return current()


def forget() -> None:
    """Drop the cached policy, so the next use reads the files again."""
    global _cached
    with _lock:
        _cached = None
