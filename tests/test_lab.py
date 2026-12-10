"""Integration tests against the Docker lab (see lab/docker-compose.yml).

Skipped unless CRYPTOSCAN_LAB=1. These are the ground-truth tests: each target
has a known configuration, and the scanner must report exactly that posture.
"""

from __future__ import annotations

import os

import pytest

from cryptoscan.models import EndpointResult, PQStatus, Role, Verdict
from cryptoscan.probes.target import parse_target
from cryptoscan.scanner import scan_target

pytestmark = [
    pytest.mark.lab,
    pytest.mark.skipif(os.environ.get("CRYPTOSCAN_LAB") != "1", reason="set CRYPTOSCAN_LAB=1"),
]


def scan(target: str) -> EndpointResult:
    result = scan_target(parse_target(target))
    assert result.reachable, result.error
    return result


def names(result: EndpointResult, context: str) -> set[str]:
    return {o.name for o in result.observations if o.context == context}


def test_ssh_classical() -> None:
    result = scan("ssh://127.0.0.1:2201")
    assert result.verdict is Verdict.CLASSICAL_ONLY
    assert names(result, "SSH key exchange") == {
        "curve25519-sha256",
        "ecdh-sha2-nistp256",
        "diffie-hellman-group14-sha256",
    }


def test_ssh_default_openssh10() -> None:
    result = scan("ssh://127.0.0.1:2202")
    assert result.verdict is Verdict.PQ_OPTIONAL
    kex = names(result, "SSH key exchange")
    assert {"mlkem768x25519-sha256", "curve25519-sha256"} <= kex
    modern, legacy = result.negotiations
    assert modern.algorithm == "mlkem768x25519-sha256" and modern.pq is PQStatus.HYBRID
    assert legacy.pq is PQStatus.VULNERABLE


def test_ssh_pq_only() -> None:
    result = scan("ssh://127.0.0.1:2203")
    assert result.verdict is Verdict.PQ_ENFORCED
    assert names(result, "SSH key exchange") == {"mlkem768x25519-sha256", "sntrup761x25519-sha512"}
    assert result.negotiations[1].algorithm is None


def test_tls_classical() -> None:
    result = scan("tls://127.0.0.1:8441")
    assert result.verdict is Verdict.CLASSICAL_ONLY
    groups = [o for o in result.observations if o.context == "TLS 1.3 key exchange group"]
    assert groups and all(o.pq is PQStatus.VULNERABLE for o in groups)
    assert names(result, "TLS protocol version") == {"TLS 1.3", "TLS 1.2"}
    assert "RSA 2048" in names(result, "X.509 leaf public key")


def test_tls_default_openssl35() -> None:
    result = scan("tls://127.0.0.1:8442")
    assert result.verdict is Verdict.PQ_OPTIONAL
    assert "X25519MLKEM768" in names(result, "TLS 1.3 key exchange group")
    pq_client, classical_client, tls12_client = result.negotiations
    assert pq_client.algorithm == "X25519MLKEM768 (TLS 1.3)"
    assert classical_client.pq is PQStatus.VULNERABLE
    assert tls12_client.pq is PQStatus.VULNERABLE


def test_tls_pq_only() -> None:
    result = scan("tls://127.0.0.1:8443")
    assert result.verdict is Verdict.PQ_ENFORCED
    assert names(result, "TLS 1.3 key exchange group") == {"X25519MLKEM768"}
    assert names(result, "TLS protocol version") == {"TLS 1.3"}
    # The certificate is only reachable through an ML-KEM hybrid handshake.
    assert "EC secp256r1" in names(result, "X.509 leaf public key")
    assert names(result, "TLS 1.3 handshake signature") == {"ecdsa_secp256r1_sha256"}
    assert not [o for o in result.observations if o.role is Role.CIPHER_SUITE]
