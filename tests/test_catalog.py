from __future__ import annotations

import pytest

from cryptoscan.catalog import Catalog, CatalogError, _load_yaml, load_catalog
from cryptoscan.models import ClassicalStatus, PQStatus, Role


def test_catalog_loads_and_is_cached() -> None:
    assert load_catalog() is load_catalog()


@pytest.mark.parametrize(
    ("role", "name", "pq"),
    [
        (Role.KEY_EXCHANGE, "mlkem768x25519-sha256", PQStatus.HYBRID),
        (Role.KEY_EXCHANGE, "sntrup761x25519-sha512@openssh.com", PQStatus.HYBRID),
        (Role.KEY_EXCHANGE, "curve25519-sha256", PQStatus.VULNERABLE),
        (Role.KEY_EXCHANGE, "ecdh-sha2-nistp384", PQStatus.VULNERABLE),
        (Role.KEY_EXCHANGE, "diffie-hellman-group16-sha512", PQStatus.VULNERABLE),
        (Role.AUTHENTICATION, "ssh-ed25519", PQStatus.VULNERABLE),
        (Role.AUTHENTICATION, "rsa-sha2-512", PQStatus.VULNERABLE),
        (Role.AUTHENTICATION, "ssh-mldsa44-ed25519", PQStatus.HYBRID),
        (Role.ENCRYPTION, "aes256-gcm@openssh.com", PQStatus.SAFE),
        (Role.ENCRYPTION, "aes128-ctr", PQStatus.REDUCED),
        (Role.INTEGRITY, "hmac-sha2-256-etm@openssh.com", PQStatus.SAFE),
    ],
)
def test_ssh_classification(role: Role, name: str, pq: PQStatus) -> None:
    rating = load_catalog().ssh(role, name)
    assert rating is not None
    assert rating.pq is pq


def test_ssh_classical_weakness_is_recorded() -> None:
    catalog = load_catalog()
    weak = catalog.ssh(Role.KEY_EXCHANGE, "diffie-hellman-group1-sha1")
    assert weak is not None and weak.classical is ClassicalStatus.BROKEN
    sha1 = catalog.ssh(Role.INTEGRITY, "hmac-sha1")
    assert sha1 is not None and sha1.classical is ClassicalStatus.WEAK


def test_unknown_ssh_algorithm_is_not_guessed() -> None:
    assert load_catalog().ssh(Role.KEY_EXCHANGE, "totally-new-kex@example.com") is None
    # Patterns must match the whole name, not a prefix.
    assert load_catalog().ssh(Role.INTEGRITY, "hmac-sha2-256-evil") is None


def test_tls_groups() -> None:
    groups = load_catalog().tls_groups
    assert groups[0x11EC].name == "X25519MLKEM768"
    assert groups[0x11EC].rating.pq is PQStatus.HYBRID
    assert groups[0x001D].rating.pq is PQStatus.VULNERABLE
    assert groups[0x0201].rating.pq is PQStatus.PQC


def test_every_legacy_suite_splits_into_known_components() -> None:
    catalog = load_catalog()
    for name in catalog.legacy_suites.values():
        parts = catalog.legacy_suite_components(name)
        assert set(parts) == {
            Role.KEY_EXCHANGE,
            Role.AUTHENTICATION,
            Role.ENCRYPTION,
            Role.INTEGRITY,
        }
        # No TLS <=1.2 key exchange is quantum-safe.
        assert parts[Role.KEY_EXCHANGE][1].pq is PQStatus.VULNERABLE


@pytest.mark.parametrize(
    ("name", "expected"),
    [
        ("TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384", ("ECDHE", "RSA", "AES_256_GCM", "AEAD")),
        ("TLS_RSA_WITH_AES_128_CBC_SHA", ("RSA", "RSA", "AES_128_CBC", "SHA")),
        ("TLS_DH_anon_WITH_AES_256_CBC_SHA", ("DH", "anon", "AES_256_CBC", "SHA")),
        ("TLS_ECDHE_ECDSA_WITH_AES_128_CCM", ("ECDHE", "ECDSA", "AES_128_CCM", "AEAD")),
        ("TLS_RSA_WITH_RC4_128_MD5", ("RSA", "RSA", "RC4_128", "MD5")),
        ("TLS_RSA_WITH_NULL_SHA256", ("RSA", "RSA", "NULL", "SHA256")),
    ],
)
def test_split_legacy_suite(name: str, expected: tuple[str, str, str, str]) -> None:
    assert tuple(Catalog.split_legacy_suite(name).values()) == expected


def test_tls13_suites_have_an_encryption_rating() -> None:
    catalog = load_catalog()
    for name in catalog.tls13_suites.values():
        catalog.tls13_suite_encryption(name)
    assert catalog.tls13_suite_encryption("TLS_AES_128_GCM_SHA256")[1].pq is PQStatus.REDUCED


def test_x509_oids() -> None:
    catalog = load_catalog()
    assert catalog.x509_public_key("1.2.840.113549.1.1.1")[0] == "RSA"  # type: ignore[index]
    mldsa = catalog.x509_public_key("2.16.840.1.101.3.4.3.18")
    assert mldsa is not None and mldsa[1].pq is PQStatus.PQC
    slh = catalog.x509_signature("2.16.840.1.101.3.4.3.25")
    assert slh is not None and slh[0] == "SLH-DSA"
    assert catalog.x509_public_key("2.16.840.1.101.3.4.3.99") is None
    assert catalog.x509_public_key("1.2.3.4") is None


def test_invalid_status_is_rejected() -> None:
    ssh = _load_yaml("ssh.yaml")
    ssh["key_exchange"] = [{"name": "x", "pq": "probably-fine", "classical": "ok"}]
    with pytest.raises(CatalogError):
        Catalog(ssh, _load_yaml("tls.yaml"), _load_yaml("x509.yaml"))


def test_duplicate_code_point_is_rejected() -> None:
    tls = _load_yaml("tls.yaml")
    tls["groups"].append(dict(tls["groups"][0]))
    with pytest.raises(CatalogError):
        Catalog(_load_yaml("ssh.yaml"), tls, _load_yaml("x509.yaml"))
