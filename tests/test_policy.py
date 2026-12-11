from __future__ import annotations

from pathlib import Path

import pytest

from cryptoscan import policy
from cryptoscan.catalog import load_catalog
from cryptoscan.classify import observe
from cryptoscan.code.rules import load_rules
from cryptoscan.models import ClassicalStatus, PQStatus, Rating, Role, Severity
from cryptoscan.policy import PolicyError
from cryptoscan.probes.tls.certs import _size_adjusted
from cryptoscan.probes.tls.probe import _dh_adjusted

WEAK, OK, BROKEN = ClassicalStatus.WEAK, ClassicalStatus.OK, ClassicalStatus.BROKEN
KEX, AUTH = Role.KEY_EXCHANGE, Role.AUTHENTICATION


def ssh(role: Role, name: str) -> Rating:
    rating = load_catalog().ssh(role, name)
    assert rating is not None, name
    return policy.current().rate(name, rating)


def test_defaults_follow_the_december_2026_advisories() -> None:
    """Sources are listed in docs/catalog.md."""
    catalog, rules = load_catalog(), policy.current()
    assert rules == policy.defaults()
    # Every curve except P-384 and P-521, and EdDSA, is flagged.
    for name in ("curve25519-sha256", "curve448-sha512", "ecdh-sha2-nistp256"):
        assert ssh(KEX, name).classical is WEAK, name
    for name in ("ecdh-sha2-nistp384", "ecdh-sha2-nistp521", "diffie-hellman-group16-sha512"):
        assert ssh(KEX, name).classical is OK, name
    assert ssh(KEX, "ecdh-sha2-1.3.132.0.10").classical is WEAK  # a curve not catalogued
    assert ssh(KEX, "diffie-hellman-group14-sha256").classical is WEAK  # 2048-bit
    assert "2048-bit" in ssh(KEX, "diffie-hellman-group14-sha256").note
    for name in ("ssh-ed25519", "ecdsa-sha2-nistp256", "sk-ssh-ed25519@openssh.com"):
        assert ssh(AUTH, name).classical is WEAK, name
    assert ssh(AUTH, "ecdsa-sha2-nistp384").classical is OK
    # A hybrid is safe if either half holds.
    assert ssh(KEX, "mlkem768x25519-sha256").classical is OK
    assert ssh(AUTH, "ssh-mldsa44-ed25519").classical is OK
    # A rating that does not depend on advice keeps its own note.
    assert ssh(KEX, "diffie-hellman-group14-sha1").note == "Uses SHA-1."

    groups = {g.name: rules.rate(g.name, g.rating) for g in catalog.tls_groups.values()}
    for name in ("x25519", "secp256r1", "brainpoolP384r1tls13", "ffdhe2048"):
        assert groups[name].classical is WEAK and groups[name].note, name
    for name in ("secp384r1", "secp521r1", "ffdhe3072", "X25519MLKEM768", "MLKEM512"):
        assert groups[name].classical is OK, name
    assert "highest security level" in groups["MLKEM512"].note
    schemes = {n: rules.rate(n, r).classical for n, r in catalog.signature_schemes.values()}
    assert schemes["ed25519"] is WEAK and schemes["ecdsa_secp256r1_sha256"] is WEAK
    assert schemes["ecdsa_secp384r1_sha384"] is OK and schemes["rsa_pss_rsae_sha256"] is OK

    _, ec = catalog.x509_public_key("1.2.840.10045.2.1")  # type: ignore[misc]
    _, rsa = catalog.x509_public_key("1.2.840.113549.1.1.1")  # type: ignore[misc]

    def key(rating: Rating, bits: int, curve: str | None = None) -> ClassicalStatus:
        return rules.rate(
            "key", _size_adjusted(rating, {"key_bits": bits, "curve": curve})
        ).classical

    assert key(ec, 256, "secp256r1") is WEAK and key(ec, 384, "secp384r1") is OK
    assert key(ec, 256, "some-new-curve") is WEAK
    assert key(rsa, 2048) is WEAK and key(rsa, 3072) is OK and key(rsa, 1024) is BROKEN
    assert rules.rate("Ed25519", catalog.x509_public_key("1.3.101.112")[1]).classical is WEAK  # type: ignore[index]
    assert rules.rate("DHE", _dh_adjusted(rsa, 2048)).classical is WEAK
    assert rules.rate("DHE", _dh_adjusted(rsa, 3072)).classical is OK

    code = load_rules()
    for captured, expected in (
        ("ES256", WEAK), ("ES384", OK), ("X25519", WEAK), ("Ed25519", WEAK),
        ("secp256r1", WEAK), ("secp384r1", OK), ("EC", OK),
    ):  # fmt: skip
        algorithm = code.lookup(captured)
        assert algorithm is not None, captured
        assert rules.rate(captured, algorithm.rating).classical is expected, captured


def test_changes_are_kept_and_apply_to_new_observations(own_settings: Path) -> None:
    saved = policy.save(
        {"accepted_curves": ["p-384", "p-521", "x25519"], "min_public_key_bits": 2048}
    )
    assert saved.accepted_curves == ("p-384", "p-521", "x25519")
    text = own_settings.read_text(encoding="utf-8")
    assert "accepted_curves" in text and "advice" not in text  # only what differs

    policy.forget()  # as a new process would
    assert policy.current() == saved
    assert ssh(KEX, "curve25519-sha256").classical is OK
    assert ssh(KEX, "ecdh-sha2-nistp256").classical is WEAK
    assert ssh(KEX, "diffie-hellman-group14-sha256").classical is OK
    kex = observe(
        KEX, "curve25519-sha256", "SSH key exchange", load_catalog().ssh(KEX, "curve25519-sha256")
    )
    assert kex.issues == ("quantum-vulnerable",)  # still quantum-vulnerable, whatever the curve

    policy.save({"accepted_curves": ["p-384", "p-521"], "min_public_key_bits": 3072})
    assert not own_settings.exists()  # back to the defaults: nothing to keep
    assert policy.reset() == policy.defaults()


def test_a_single_algorithm_can_be_rated(own_settings: Path) -> None:
    name = "mlkem768x25519-sha256"
    assert (
        observe(KEX, name, "SSH key exchange", load_catalog().ssh(KEX, name)).severity
        is Severity.NONE
    )
    policy.save(
        {
            "overrides": [
                {"name": "MLKEM768X25519-SHA256", "pq": "vulnerable", "note": "Broken in 2027."},
                {"name": "ML-KEM-768 + X25519", "classical": "weak"},  # a family
                {"name": "brand-new-kex", "pq": "pqc", "classical": "ok"},
            ]
        }
    )
    obs = observe(KEX, name, "SSH key exchange", load_catalog().ssh(KEX, name))
    assert obs.pq is PQStatus.VULNERABLE and obs.severity is Severity.HIGH
    assert obs.note == "Broken in 2027."
    tls = load_catalog().tls_groups[0x11EC]
    assert policy.current().rate(tls.name, tls.rating).classical is WEAK  # matched by family
    # An algorithm the catalogue does not know takes the user's rating.
    assert observe(KEX, "brand-new-kex", "SSH key exchange", None).severity is Severity.NONE
    assert observe(KEX, "other-new-kex", "SSH key exchange", None).issues == ("unrecognised",)


@pytest.mark.parametrize(
    "changes",
    [
        {"min_public_key_bits": 512},
        {"min_public_key_bits": "3072"},
        {"accepted_curves": ["p-384", "made-up"]},
        {"as_of": "soon"},
        {"curve_note": ""},
        {"advice": {"interim": ""}},
        {"overrides": [{"name": "x"}]},
        {"overrides": [{"name": "x", "pq": "unknown"}]},
        {"overrides": [{"name": "<script>", "pq": "pqc"}]},
        {"overrides": [{"name": "x", "pq": "pqc"}, {"name": "X", "classical": "weak"}]},
    ],
)
def test_bad_values_are_refused_and_nothing_is_kept(
    changes: dict[str, object], own_settings: Path
) -> None:
    with pytest.raises(PolicyError):
        policy.save(changes)
    assert not own_settings.exists() and policy.current() == policy.defaults()


def test_a_damaged_settings_file_is_reported_not_ignored(own_settings: Path) -> None:
    own_settings.parent.mkdir(parents=True)
    own_settings.write_text("min_public_key_bits: lots\n", encoding="utf-8")
    policy.forget()
    with pytest.raises(PolicyError, match="delete it to go back to the defaults"):
        policy.current()
    own_settings.write_text(
        "someone_elses_key: 1\nadvice: {interim: Use P-521.}\n", encoding="utf-8"
    )
    policy.forget()
    assert policy.current().advice["interim"] == "Use P-521."
    assert policy.current().advice["protocol"] == policy.defaults().advice["protocol"]
