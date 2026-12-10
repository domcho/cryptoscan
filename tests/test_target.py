from __future__ import annotations

import pytest

from cryptoscan.probes.target import AUTO, Target, TargetError, parse_target


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("example.com", Target("example.com", 443, "tls")),
        ("example.com:443", Target("example.com", 443, "tls")),
        ("example.com:22", Target("example.com", 22, "ssh")),
        ("example.com:9000", Target("example.com", 9000, AUTO)),
        ("ssh://example.com", Target("example.com", 22, "ssh")),
        ("ssh://example.com:2200", Target("example.com", 2200, "ssh")),
        ("https://example.com/", Target("example.com", 443, "tls")),
        ("TLS://10.0.0.5:8443", Target("10.0.0.5", 8443, "tls")),
        ("[2001:db8::1]:22", Target("2001:db8::1", 22, "ssh")),
        ("tls://[::1]", Target("::1", 443, "tls")),
        ("  host.example  ", Target("host.example", 443, "tls")),
    ],
)
def test_parse_target(text: str, expected: Target) -> None:
    assert parse_target(text) == expected


@pytest.mark.parametrize(
    "text",
    [
        "",
        "ftp://example.com",
        "example.com:0",
        "example.com:65536",
        "example.com:abc",
        "user@example.com",
        "https://example.com/path",
        "exa mple.com",
        "[not-v6]:22",
        "-leading-hyphen.example",
        "host;rm -rf.example",
        "a" * 300 + ".example",
    ],
)
def test_bad_targets_are_rejected(text: str) -> None:
    with pytest.raises(TargetError):
        parse_target(text)


def test_str_round_trips() -> None:
    assert str(parse_target("[2001:db8::1]:22")) == "ssh://[2001:db8::1]:22"
    assert parse_target(str(parse_target("example.com"))) == parse_target("example.com")
