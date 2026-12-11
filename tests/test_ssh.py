from __future__ import annotations

import contextlib
import struct
from collections.abc import Callable

import pytest

from cryptoscan.models import ClassicalStatus, PQStatus, Role, Severity, Verdict
from cryptoscan.probes.net import ParseError
from cryptoscan.probes.ssh import parse_kexinit
from cryptoscan.probes.target import Target
from cryptoscan.scanner import ScanOptions, scan_target

from .conftest import TcpServer, ssh_kexinit_packet, ssh_name_list

FAST = ScanOptions(timeout=2, delay=0)


def scan(server: TcpServer):  # type: ignore[no-untyped-def]
    return scan_target(Target("127.0.0.1", server.port, "ssh"), FAST)


def test_classical_only_server(ssh_server: Callable[..., TcpServer]) -> None:
    server = ssh_server(kex=["curve25519-sha256", "diffie-hellman-group14-sha256"])
    result = scan(server)
    assert result.reachable and result.error is None
    assert result.software == "SSH-2.0-FakeSSH_1.0"
    assert result.verdict is Verdict.CLASSICAL_ONLY
    assert result.max_severity is Severity.HIGH
    assert server.connections == 1  # one connection is all an SSH scan needs
    kex = [o for o in result.observations if o.role is Role.KEY_EXCHANGE]
    assert [o.name for o in kex] == ["curve25519-sha256", "diffie-hellman-group14-sha256"]
    assert [o.preference for o in kex] == [1, 2]
    assert all(o.pq is PQStatus.VULNERABLE for o in kex)


def test_pq_optional_server_shows_what_each_client_gets(
    ssh_server: Callable[..., TcpServer],
) -> None:
    server = ssh_server(
        kex=[
            "mlkem768x25519-sha256",
            "curve25519-sha256",
            "ext-info-s",
            "kex-strict-s-v00@openssh.com",
        ]
    )
    result = scan(server)
    assert result.verdict is Verdict.PQ_OPTIONAL
    # Protocol markers are not algorithms and must not be reported.
    assert {o.name for o in result.observations if o.role is Role.KEY_EXCHANGE} == {
        "mlkem768x25519-sha256",
        "curve25519-sha256",
    }
    by_client = {n.client: n for n in result.negotiations}
    assert by_client["OpenSSH 10 client"].algorithm == "mlkem768x25519-sha256"
    assert by_client["OpenSSH 10 client"].pq is PQStatus.HYBRID
    legacy = by_client["OpenSSH 8 client (no post-quantum support)"]
    assert legacy.algorithm == "curve25519-sha256"
    assert legacy.pq is PQStatus.VULNERABLE


def test_pq_enforced_server(ssh_server: Callable[..., TcpServer]) -> None:
    result = scan(ssh_server(kex=["mlkem768x25519-sha256", "sntrup761x25519-sha512"]))
    assert result.verdict is Verdict.PQ_ENFORCED
    legacy = result.negotiations[1]
    assert legacy.algorithm is None  # an old client cannot connect at all
    # Host keys are still classical, so the endpoint is not free of findings.
    assert result.max_severity is Severity.MEDIUM


def test_unknown_algorithm_blocks_enforced_verdict(ssh_server: Callable[..., TcpServer]) -> None:
    result = scan(ssh_server(kex=["mlkem768x25519-sha256", "brand-new-kex@example.org"]))
    assert result.verdict is Verdict.PQ_OPTIONAL
    unknown = next(o for o in result.observations if o.name == "brand-new-kex@example.org")
    assert unknown.pq is PQStatus.UNKNOWN and "unrecognised" in unknown.issues


def test_hostile_banner_is_sanitised(ssh_server: Callable[..., TcpServer]) -> None:
    server = ssh_server(banner=b"SSH-2.0-Evil\x1b[2J\x1b]0;pwned\x07", kex=["curve25519-sha256"])
    result = scan(server)
    assert result.software is not None
    assert "\x1b" not in result.software and "\x07" not in result.software


def test_pre_banner_text_is_skipped(ssh_server: Callable[..., TcpServer]) -> None:
    server = ssh_server(banner=b"Welcome to example\r\nSSH-2.0-Late", kex=["curve25519-sha256"])
    assert scan(server).software == "SSH-2.0-Late"


@pytest.mark.parametrize(
    "raw",
    [
        b"",  # banner then silence
        struct.pack(">I", 0xFFFFFFFF),  # absurd packet length
        struct.pack(">IB", 12, 4) + bytes([20]) + bytes(10),  # truncated KEXINIT
        struct.pack(">IB", 6, 200) + bytes(5),  # padding longer than packet
        struct.pack(">IB", 6, 0) + bytes([99]) + bytes(4),  # not KEXINIT
    ],
)
def test_malformed_server_gives_an_error_not_a_crash(
    ssh_server: Callable[..., TcpServer], raw: bytes
) -> None:
    result = scan(ssh_server(kex=[], raw=raw))
    assert not result.reachable
    assert result.error and "internal error" not in result.error


def test_not_ssh_at_all(ssh_server: Callable[..., TcpServer]) -> None:
    result = scan(ssh_server(banner=b"HTTP/1.1 400 Bad Request", kex=[], raw=b""))
    assert not result.reachable and result.error


def test_closed_port() -> None:
    result = scan_target(Target("127.0.0.1", 1, "ssh"), FAST)
    assert not result.reachable
    assert result.error and "connect" in result.error


def test_parse_kexinit_bounds() -> None:
    good = ssh_kexinit_packet(["a"], ["b"], ["c"], ["d"])
    payload = good[5 : len(good) - good[4]]
    assert parse_kexinit(payload).key_exchange == ("a",)
    for cut in range(len(payload)):
        with contextlib.suppress(ParseError):
            parse_kexinit(payload[:cut])
    with pytest.raises(ParseError):
        parse_kexinit(bytes([20]) + bytes(16) + struct.pack(">I", 1_000_000))
    many = bytes([20]) + bytes(16) + ssh_name_list(["x"] * 1000)
    with pytest.raises(ParseError):
        parse_kexinit(many + ssh_name_list([]) * 9)


def test_terrapin_is_flagged_only_without_strict_key_exchange(
    ssh_server: Callable[..., TcpServer],
) -> None:
    ciphers = [
        "chacha20-poly1305@openssh.com",
        "aes256-ctr",
        "aes256-cbc",
        "aes256-gcm@openssh.com",
    ]
    etm, plain = ["hmac-sha2-256-etm@openssh.com"], ["hmac-sha2-256"]

    def rated(kex: list[str], macs: list[str]) -> dict[str, tuple[ClassicalStatus, str]]:
        result = scan(ssh_server(kex=kex, ciphers=ciphers, macs=macs))
        return {
            o.name: (o.classical, o.note) for o in result.observations if o.role is Role.ENCRYPTION
        }

    open_ = rated(["curve25519-sha256"], etm)
    assert open_["chacha20-poly1305@openssh.com"][0] is ClassicalStatus.WEAK
    assert "CVE-2023-48795" in open_["chacha20-poly1305@openssh.com"][1]
    assert "CVE-2023-48795" in open_["aes256-cbc"][1]  # CBC with an encrypt-then-MAC MAC
    assert open_["aes256-ctr"] == (ClassicalStatus.OK, "")
    assert open_["aes256-gcm@openssh.com"] == (ClassicalStatus.OK, "")

    no_etm = rated(["curve25519-sha256"], plain)
    assert "CVE-2023-48795" in no_etm["chacha20-poly1305@openssh.com"][1]
    assert "CVE-2023-48795" not in no_etm["aes256-cbc"][1]

    fixed = rated(["curve25519-sha256", "kex-strict-s-v00@openssh.com"], etm)
    assert fixed["chacha20-poly1305@openssh.com"] == (ClassicalStatus.OK, "")
    assert "CVE-2023-48795" not in fixed["aes256-cbc"][1]
    kex = scan(ssh_server(kex=["curve25519-sha256", "kex-strict-s-v00@openssh.com"]))
    assert [o.name for o in kex.observations if o.role is Role.KEY_EXCHANGE] == [
        "curve25519-sha256"
    ]
