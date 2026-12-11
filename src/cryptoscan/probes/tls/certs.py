"""Certificate chain retrieval and classification."""

from __future__ import annotations

import dataclasses
import hashlib
from typing import Any

from cryptography import x509
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives.asymmetric import ec

from cryptoscan.catalog import Catalog
from cryptoscan.classify import observe
from cryptoscan.models import ClassicalStatus, Observation, Rating, Role
from cryptoscan.policy import CURVES, canonical_curve
from cryptoscan.probes.net import printable


def describe_certificate(der: bytes, position: int) -> dict[str, Any] | None:
    """Summarise one DER certificate, or None if it cannot be parsed.

    Only metadata is kept. The certificate is never used to make a trust
    decision.
    """
    try:
        cert = x509.load_der_x509_certificate(der)
        info: dict[str, Any] = {
            "position": position,
            "subject": printable(cert.subject.rfc4514_string()),
            "issuer": printable(cert.issuer.rfc4514_string()),
            "self_signed": cert.subject == cert.issuer,
            "not_before": cert.not_valid_before_utc.isoformat(),
            "not_after": cert.not_valid_after_utc.isoformat(),
            "sha256": hashlib.sha256(der).hexdigest(),
            "public_key_oid": cert.public_key_algorithm_oid.dotted_string,
            "signature_oid": cert.signature_algorithm_oid.dotted_string,
            "key_bits": None,
            "curve": None,
        }
    except Exception:  # the library raises several unrelated types on hostile input
        return None

    try:
        key = cert.public_key()
    except (UnsupportedAlgorithm, ValueError, TypeError):
        return info  # e.g. a post-quantum key this library version cannot load
    if isinstance(key, ec.EllipticCurvePublicKey):
        info["curve"] = key.curve.name
        info["key_bits"] = key.curve.key_size
    else:
        info["key_bits"] = getattr(key, "key_size", None)  # RSA, DSA
    return info


def certificate_observations(
    certificates: list[dict[str, Any]], catalog: Catalog
) -> list[Observation]:
    """One observation per distinct key or signature algorithm in the chain."""
    merged: dict[tuple[str, str], Observation] = {}

    def add(role_context: str, name: str, rating: Rating | None, subject: str) -> None:
        key = (role_context, name)
        existing = merged.get(key)
        if existing is not None:
            existing.details["subjects"].append(subject)
            return
        merged[key] = observe(
            Role.AUTHENTICATION, name, role_context, rating, details={"subjects": [subject]}
        )

    for info in certificates:
        place = "leaf" if info["position"] == 0 else "CA"

        matched = catalog.x509_public_key(info["public_key_oid"])
        if matched is None:
            add(f"X.509 {place} public key", f"OID {info['public_key_oid']}", None, info["subject"])
        else:
            name, rating = matched
            if info["curve"]:
                name = f"{name} {info['curve']}"
            elif info["key_bits"]:
                name = f"{name} {info['key_bits']}"
            add(f"X.509 {place} public key", name, _size_adjusted(rating, info), info["subject"])

        # A self-signed certificate's own signature protects nothing: trust in
        # it comes from being installed as an anchor, not from the signature.
        if info["self_signed"]:
            continue
        matched = catalog.x509_signature(info["signature_oid"])
        if matched is None:
            add(f"X.509 {place} signature", f"OID {info['signature_oid']}", None, info["subject"])
        else:
            add(f"X.509 {place} signature", matched[0], matched[1], info["subject"])

    return list(merged.values())


def _size_adjusted(rating: Rating, info: dict[str, Any]) -> Rating:
    """Rate keys that are too small whatever the advice, and record the curve or size.

    The policy rates the recorded curve or size when the observation is made.
    """
    bits = info["key_bits"]
    if bits is None:
        return rating
    if info["curve"]:
        weak, broken = 224, 160
        rating = dataclasses.replace(rating, curve=canonical_curve(info["curve"]))
        if rating.curve not in CURVES:
            rating = dataclasses.replace(rating, curve="other")
    else:
        weak, broken = 2048, 1024
        rating = dataclasses.replace(rating, bits=bits)
    if bits < broken or (not info["curve"] and bits <= broken):
        return dataclasses.replace(
            rating, classical=ClassicalStatus.BROKEN, note=f"{bits}-bit key is breakable today."
        )
    if bits < weak:
        return dataclasses.replace(
            rating,
            classical=ClassicalStatus.WEAK,
            note=f"{bits}-bit key is below current minimums.",
        )
    return rating
