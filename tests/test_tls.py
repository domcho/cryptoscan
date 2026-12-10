from __future__ import annotations

import contextlib
import random
import socket
import ssl
import struct
from collections.abc import Callable

import pytest

from cryptoscan.catalog import load_catalog
from cryptoscan.models import PQStatus, Role, Severity, Verdict
from cryptoscan.probes.net import ParseError
from cryptoscan.probes.target import Target
from cryptoscan.probes.tls.handshake13 import keys_from_transcript_hash
from cryptoscan.probes.tls.wire import (
    HRR_RANDOM,
    TLS12,
    TLS13,
    Reader,
    ReplyKind,
    ServerReply,
    build_client_hello,
    parse_certificate_list,
    parse_server_hello,
    parse_server_key_exchange,
)
from cryptoscan.scanner import ScanOptions, scan_target

from .conftest import TcpServer

FAST = ScanOptions(timeout=2, delay=0)


# -- wire format -----------------------------------------------------------------


def _extensions(hello: bytes) -> dict[int, bytes]:
    r = Reader(hello[9:])  # skip record header (5) and handshake header (4)
    r.take(2 + 32)
    r.vec8()
    r.vec16()
    r.vec8()
    ext = Reader(r.vec16())
    found = {}
    while ext.remaining:
        ext_type = ext.u16()
        found[ext_type] = ext.vec16()
    return found


def test_tls13_client_hello_offers_only_tls13_with_an_empty_key_share() -> None:
    hello = build_client_hello(
        server_name="example.com",
        version=TLS13,
        cipher_suites=[0x1301],
        groups=[0x11EC, 0x001D],
        signature_schemes=[0x0804],
    )
    assert hello[0] == 22 and struct.unpack(">H", hello[3:5])[0] == len(hello) - 5
    ext = _extensions(hello)
    assert ext[43] == b"\x02\x03\x04"  # supported_versions: TLS 1.3 only
    assert ext[51] == b"\x00\x00"  # key_share: empty list
    assert ext[10] == b"\x00\x04\x11\xec\x00\x1d"
    assert ext[0].endswith(b"example.com")


def test_legacy_client_hello_has_no_tls13_extensions_and_no_sni_for_ip() -> None:
    hello = build_client_hello(
        server_name=None,
        version=TLS12,
        cipher_suites=[0xC02F],
        groups=[0x17],
        signature_schemes=[0x0401],
    )
    ext = _extensions(hello)
    assert 43 not in ext and 51 not in ext and 0 not in ext
    assert hello[9:11] == b"\x03\x03"


def _server_hello(random_bytes: bytes, suite: int, extensions: bytes) -> bytes:
    return (
        b"\x03\x03" + random_bytes + b"\x00" + struct.pack(">H", suite) + b"\x00"
        + struct.pack(">H", len(extensions)) + extensions
    )  # fmt: skip


def test_parse_hello_retry_request() -> None:
    ext = b"\x00\x2b\x00\x02\x03\x04" + b"\x00\x33\x00\x02\x11\xec"
    reply = parse_server_hello(_server_hello(HRR_RANDOM, 0x1302, ext))
    assert reply.kind is ReplyKind.HELLO_RETRY_REQUEST
    assert (reply.version, reply.cipher_suite, reply.group) == (TLS13, 0x1302, 0x11EC)


def test_parse_tls12_server_hello_without_extensions() -> None:
    body = b"\x03\x03" + bytes(32) + b"\x00" + b"\xc0\x2f" + b"\x00"
    reply = parse_server_hello(body)
    assert reply.kind is ReplyKind.SERVER_HELLO
    assert (reply.version, reply.cipher_suite, reply.group) == (TLS12, 0xC02F, None)


def test_parse_server_key_exchange() -> None:
    ecdhe = ServerReply(ReplyKind.SERVER_HELLO, version=TLS12)
    parse_server_key_exchange(b"\x03\x00\x1d\x20" + bytes(32) + b"\x08\x04\x00\x00", ecdhe, "ECDHE")
    assert (ecdhe.group, ecdhe.signature_scheme) == (0x001D, 0x0804)

    dhe = ServerReply(ReplyKind.SERVER_HELLO, version=TLS12)
    prime = b"\xff" * 256
    body = struct.pack(">H", 256) + prime + b"\x00\x01\x02" + struct.pack(">H", 256) + prime
    parse_server_key_exchange(body + b"\x04\x01\x00\x00", dhe, "DHE")
    assert (dhe.dh_bits, dhe.signature_scheme) == (2048, 0x0401)

    other = ServerReply(ReplyKind.SERVER_HELLO, version=TLS12)
    parse_server_key_exchange(b"\x00\x00", other, "PSK")
    assert other.group is None and other.dh_bits is None


def test_parsers_reject_truncated_and_random_input() -> None:
    """Whatever the server sends, parsers either succeed or raise ParseError."""
    ext = b"\x00\x2b\x00\x02\x03\x04" + b"\x00\x33\x00\x02\x11\xec"
    good = _server_hello(HRR_RANDOM, 0x1302, ext)
    for cut in range(38):  # anything shorter than the fixed fields must be refused
        with pytest.raises(ParseError):
            parse_server_hello(good[:cut])
    for cut in range(38, len(good)):
        with contextlib.suppress(ParseError):
            parse_server_hello(good[:cut])

    rng = random.Random(1234)
    for _ in range(3000):
        blob = (
            bytearray(good) if rng.random() < 0.5 else bytearray(rng.randbytes(rng.randrange(80)))
        )
        for _ in range(rng.randrange(4)):
            if blob:
                blob[rng.randrange(len(blob))] = rng.randrange(256)
        data = bytes(blob)
        for parse in (parse_server_hello, parse_certificate_list):
            with contextlib.suppress(ParseError):
                parse(data)
        for kex in ("ECDHE", "DHE"):
            parse_server_key_exchange(data, ServerReply(ReplyKind.SERVER_HELLO, version=TLS12), kex)


def test_tls13_key_schedule_matches_rfc8448() -> None:
    """Server handshake traffic key and IV from RFC 8448 section 3 (simple 1-RTT)."""
    shared = bytes.fromhex("8bd4054fb55b9d63fdfbacf9f04b9f0d35e6d63f537563efd46272900f89492d")
    transcript_hash = bytes.fromhex(
        "860c06edc07858ee8e78f0e7428c58edd6b43f2ca3e6e95f02ed063cf0e1cad8"
    )
    key, iv = keys_from_transcript_hash(0x1301, shared, transcript_hash)
    assert key.hex() == "3fce516009c21727d0f2e4e86ee403bc"
    assert iv.hex() == "5d313eb2671276ee13000b30"


# -- against a real TLS server -----------------------------------------------------


def scan(server: TcpServer):  # type: ignore[no-untyped-def]
    return scan_target(Target("127.0.0.1", server.port, "tls"), FAST)


def test_scan_classical_tls_server(tls_server: Callable[..., TcpServer]) -> None:
    result = scan(tls_server())
    assert result.reachable and result.error is None, result.error

    versions = {o.name for o in result.observations if o.role is Role.PROTOCOL}
    assert versions == {"TLS 1.3", "TLS 1.2"}

    groups = [o for o in result.observations if o.context == "TLS 1.3 key exchange group"]
    assert "x25519" in {o.name for o in groups}
    local_has_mlkem = ssl.OPENSSL_VERSION_INFO >= (3, 5)
    if not local_has_mlkem:
        assert all(o.pq is PQStatus.VULNERABLE for o in groups)
        assert result.verdict is Verdict.CLASSICAL_ONLY
    else:
        assert result.verdict is Verdict.PQ_OPTIONAL

    suites13 = {o.name for o in result.observations if o.context == "TLS 1.3 cipher suite"}
    assert "TLS_AES_256_GCM_SHA384" in suites13

    suites12 = [o for o in result.observations if o.context == "TLS 1.2 cipher suite"]
    assert suites12 and all(o.severity is Severity.HIGH for o in suites12)
    assert all("components" in o.details for o in suites12)

    # The certificate is read both from TLS 1.2 (plaintext) and TLS 1.3 (decrypted).
    assert len(result.certificates) == 1
    assert result.certificates[0]["subject"] == "CN=cryptoscan-test"
    assert result.certificates[0]["key_bits"] == 2048
    auth = {(o.context, o.name) for o in result.observations if o.role is Role.AUTHENTICATION}
    assert ("X.509 leaf public key", "RSA 2048") in auth
    assert any(context == "TLS 1.3 handshake signature" for context, _ in auth)
    assert any(context == "TLS 1.2 handshake signature" for context, _ in auth)

    tls12_client = result.negotiations[-1]
    assert tls12_client.client == "TLS 1.2-only client" and tls12_client.pq is PQStatus.VULNERABLE


def test_scan_tls13_only_server_reads_the_encrypted_certificate(
    tls_server: Callable[..., TcpServer],
) -> None:
    result = scan(tls_server(minimum=ssl.TLSVersion.TLSv1_3))
    assert result.reachable
    assert {o.name for o in result.observations if o.role is Role.PROTOCOL} == {"TLS 1.3"}
    assert not [o for o in result.observations if o.role is Role.CIPHER_SUITE]
    assert result.certificates and result.certificates[0]["subject"] == "CN=cryptoscan-test"
    assert result.negotiations[-1].algorithm is None  # a TLS 1.2-only client cannot connect


def test_scan_tls12_only_server(tls_server: Callable[..., TcpServer]) -> None:
    result = scan(tls_server(maximum=ssl.TLSVersion.TLSv1_2))
    assert result.reachable
    assert {o.name for o in result.observations if o.role is Role.PROTOCOL} == {"TLS 1.2"}
    assert result.verdict is Verdict.CLASSICAL_ONLY
    curves = {o.name for o in result.observations if o.context == "TLS 1.2 ECDHE curve"}
    assert "x25519" in curves or "secp256r1" in curves


def test_connection_budget_gives_partial_results(tls_server: Callable[..., TcpServer]) -> None:
    server = tls_server()
    options = ScanOptions(timeout=2, delay=0, max_connections=6)
    result = scan_target(Target("127.0.0.1", server.port, "tls"), options)
    assert result.connections == 6
    assert result.reachable
    assert any("stopped early" in note for note in result.notes)


def test_non_tls_service_is_reported_not_crashed_on() -> None:
    def handler(conn: socket.socket) -> None:
        conn.recv(4096)
        conn.sendall(b"HTTP/1.1 400 Bad Request\r\n\r\n")

    server = TcpServer(handler)
    try:
        result = scan(server)
    finally:
        server.close()
    assert not result.reachable
    assert result.error == "endpoint did not answer with TLS"


def test_every_offered_code_point_is_in_the_catalogue() -> None:
    catalog = load_catalog()
    assert 0x11EC in catalog.tls_groups and 0x0904 in catalog.signature_schemes
