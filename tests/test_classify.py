from __future__ import annotations

from cryptoscan.catalog import load_catalog
from cryptoscan.classify import assess, key_exchange_verdict, observe, observe_suite
from cryptoscan.models import ClassicalStatus, PQStatus, Rating, Role, Severity, Verdict

OK = ClassicalStatus.OK


def test_vulnerable_key_exchange_outranks_vulnerable_authentication() -> None:
    rating = Rating(PQStatus.VULNERABLE, OK)
    assert assess(Role.KEY_EXCHANGE, rating) == (Severity.HIGH, ("quantum-vulnerable",))
    assert assess(Role.AUTHENTICATION, rating) == (Severity.MEDIUM, ("quantum-vulnerable",))


def test_safe_algorithms_have_no_severity() -> None:
    for status in (PQStatus.HYBRID, PQStatus.PQC, PQStatus.SAFE):
        assert assess(Role.KEY_EXCHANGE, Rating(status, OK)) == (Severity.NONE, ())


def test_classical_problems_are_reported_even_when_quantum_safe() -> None:
    severity, issues = assess(Role.INTEGRITY, Rating(PQStatus.SAFE, ClassicalStatus.BROKEN))
    assert severity is Severity.HIGH
    assert issues == ("classically-broken",)
    severity, issues = assess(Role.ENCRYPTION, Rating(PQStatus.REDUCED, ClassicalStatus.WEAK))
    assert severity is Severity.LOW
    assert issues == ("quantum-reduced-margin", "classically-weak")


def test_uncatalogued_algorithm_is_flagged_for_review() -> None:
    obs = observe(Role.KEY_EXCHANGE, "mystery", "SSH key exchange", None)
    assert obs.pq is PQStatus.UNKNOWN
    assert obs.severity is Severity.LOW
    assert "unrecognised" in obs.issues


def test_cipher_suite_is_as_weak_as_its_weakest_part() -> None:
    catalog = load_catalog()
    name = "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384"
    obs = observe_suite(name, "TLS 1.2 cipher suite", catalog.legacy_suite_components(name))
    assert obs.pq is PQStatus.VULNERABLE
    assert obs.severity is Severity.HIGH
    parts = obs.details["components"]
    assert parts["key_exchange"]["pq"] == "vulnerable"
    assert parts["encryption"]["pq"] == "safe"

    rc4 = "TLS_RSA_WITH_RC4_128_MD5"
    obs = observe_suite(rc4, "TLS 1.0 cipher suite", catalog.legacy_suite_components(rc4))
    assert obs.classical is ClassicalStatus.BROKEN
    assert "classically-broken" in obs.issues


def test_verdicts() -> None:
    v, h = PQStatus.VULNERABLE, PQStatus.HYBRID
    assert key_exchange_verdict([v, v]) is Verdict.CLASSICAL_ONLY
    assert key_exchange_verdict([h, v]) is Verdict.PQ_OPTIONAL
    assert key_exchange_verdict([h, PQStatus.PQC]) is Verdict.PQ_ENFORCED
    assert key_exchange_verdict([]) is Verdict.UNKNOWN
    assert key_exchange_verdict([PQStatus.UNKNOWN]) is Verdict.UNKNOWN
    # An unrecognised algorithm might be classical, so it blocks "enforced".
    assert key_exchange_verdict([h, PQStatus.UNKNOWN]) is Verdict.PQ_OPTIONAL
    assert key_exchange_verdict([v, PQStatus.UNKNOWN]) is Verdict.CLASSICAL_ONLY
