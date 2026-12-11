from __future__ import annotations

import socket
import ssl
from collections.abc import Callable
from pathlib import Path

import pytest

from demaratus.cli import EXIT_OK, main
from demaratus.discover import discover, expand_network, is_network, parse_ports, resolve_targets
from demaratus.models import Verdict
from demaratus.probes.target import TargetError, parse_target
from demaratus.scanner import scan_target

from .conftest import TcpServer


def test_is_network() -> None:
    assert is_network("192.168.1.0/24") and is_network("10.0.0.5-20")
    assert not is_network("example.com") and not is_network("https://example.com/")
    assert not is_network("10.0.0.5:8443")


def test_expand_network() -> None:
    assert expand_network("192.168.1.0/30") == ["192.168.1.1", "192.168.1.2"]
    assert expand_network("10.0.0.7/32") == ["10.0.0.7"]
    assert expand_network("10.0.0.5-7") == ["10.0.0.5", "10.0.0.6", "10.0.0.7"]
    assert len(expand_network("192.168.1.0/24")) == 254


@pytest.mark.parametrize(
    "bad", ["10.0.0.0/8", "10.0.0.9-3", "10.0.0.1-300", "banana/24", "1.2.3/x"]
)
def test_expand_network_rejects(bad: str) -> None:
    with pytest.raises(TargetError):
        expand_network(bad)


def test_parse_ports() -> None:
    assert parse_ports("22, 443,8000-8002,22") == (22, 443, 8000, 8001, 8002)
    for bad in ("", "0", "70000", "9-3", "ssh", "1-5000"):
        with pytest.raises(TargetError):
            parse_ports(bad)


def test_discover_finds_only_open_ports(ssh_server: Callable[..., TcpServer]) -> None:
    server = ssh_server(kex=["curve25519-sha256"])
    with socket.socket() as unused:
        unused.bind(("127.0.0.1", 0))
        closed = unused.getsockname()[1]
        found = discover(["127.0.0.1"], [server.port, closed], timeout=0.5)
    assert [(t.host, t.port) for t in found] == [("127.0.0.1", server.port)]


def test_bare_host_is_searched_on_the_ports(ssh_server: Callable[..., TcpServer]) -> None:
    server = ssh_server(kex=["curve25519-sha256"])
    with socket.socket() as spare:
        spare.bind(("127.0.0.1", 0))
        closed = spare.getsockname()[1]  # bound but not listening
        silent: list[str] = []
        targets = resolve_targets(
            ["127.0.0.1", "LOCALHOST"], [server.port, closed], timeout=0.5, on_silent=silent.append
        )
        assert {str(t) for t in targets} == {
            f"auto://127.0.0.1:{server.port}",
            f"auto://localhost:{server.port}",
        }
        assert silent == []
        # An endpoint is taken as given, and a host where nothing is open is reported.
        targets = resolve_targets(
            [f"127.0.0.1:{closed}", "127.0.0.1"], [closed], timeout=0.5, on_silent=silent.append
        )
        assert [str(t) for t in targets] == [f"auto://127.0.0.1:{closed}"]
        assert silent == ["127.0.0.1"]


def test_resolve_targets_mixes_and_deduplicates(ssh_server: Callable[..., TcpServer]) -> None:
    server = ssh_server(kex=["curve25519-sha256"])
    one = f"127.0.0.1:{server.port}"
    targets = resolve_targets([one, "127.0.0.1/32", "ssh://host.example"], [server.port])
    assert [str(t) for t in targets] == [f"auto://{one}", "ssh://host.example:22"]


def test_cli_scans_a_network(
    ssh_server: Callable[..., TcpServer], capsys: pytest.CaptureFixture[str]
) -> None:
    server = ssh_server(kex=["mlkem768x25519-sha256"])
    assert main(["scan", "127.0.0.1/32", "--ports", str(server.port)]) == EXIT_OK
    assert "PQ ENFORCED" in capsys.readouterr().out


def test_mail_ports_and_schemes() -> None:
    assert parse_target("mail.example:25").protocol == "smtp"
    assert parse_target("mail.example:587").protocol == "smtp"
    assert parse_target("mail.example:143").protocol == "imap"
    assert str(parse_target("pop3://mail.example")) == "pop3://mail.example:110"
    assert str(parse_target("smtps://mail.example")) == "tls://mail.example:465"


def _starttls_server(tls_certificate: tuple[Path, Path], dialogue: list[tuple[bytes, bytes]],
                     greeting: bytes) -> TcpServer:  # fmt: skip
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(*tls_certificate)

    def handler(conn: socket.socket) -> None:
        conn.sendall(greeting)
        for expected, reply in dialogue:
            if not conn.recv(256).startswith(expected):
                return
            conn.sendall(reply)
        with context.wrap_socket(conn, server_side=True) as tls:
            tls.recv(1)

    return TcpServer(handler)


@pytest.mark.parametrize(
    ("scheme", "greeting", "dialogue"),
    [
        ("smtp", b"220-mail.test ESMTP\r\n220 ready\r\n",
         [(b"EHLO", b"250-mail.test\r\n250 STARTTLS\r\n"), (b"STARTTLS", b"220 go ahead\r\n")]),
        ("imap", b"* OK IMAP ready\r\n", [(b"a1 STARTTLS", b"a1 OK begin TLS\r\n")]),
        ("pop3", b"+OK POP3 ready\r\n", [(b"STLS", b"+OK begin TLS\r\n")]),
    ],
)  # fmt: skip
def test_starttls_scan(
    tls_certificate: tuple[Path, Path],
    scheme: str,
    greeting: bytes,
    dialogue: list[tuple[bytes, bytes]],
) -> None:
    server = _starttls_server(tls_certificate, dialogue, greeting)
    try:
        result = scan_target(parse_target(f"{scheme}://127.0.0.1:{server.port}"))
    finally:
        server.close()
    assert result.reachable, result.error
    assert result.protocol == scheme and result.target.startswith(f"{scheme}://")
    assert result.verdict in (Verdict.CLASSICAL_ONLY, Verdict.PQ_OPTIONAL)
    assert any(o.name == "TLS 1.3" for o in result.observations)


def test_starttls_refused_is_reported() -> None:
    def handler(conn: socket.socket) -> None:
        conn.sendall(b"220 mail.test ESMTP\r\n")
        conn.recv(256)
        conn.sendall(b"250 mail.test\r\n")
        conn.recv(256)
        conn.sendall(b"502 not supported\r\n")

    server = TcpServer(handler)
    try:
        result = scan_target(parse_target(f"smtp://127.0.0.1:{server.port}"))
    finally:
        server.close()
    assert not result.reachable
    assert result.error is not None and "STARTTLS" in result.error
    assert result.connections == 1


def test_mail_greeting_is_detected_on_unknown_port(tls_certificate: tuple[Path, Path]) -> None:
    dialogue = [(b"EHLO", b"250 STARTTLS\r\n"), (b"STARTTLS", b"220 go\r\n")]
    server = _starttls_server(tls_certificate, dialogue, b"220 mail.test ESMTP\r\n")
    try:
        result = scan_target(parse_target(f"127.0.0.1:{server.port}"))
    finally:
        server.close()
    assert result.reachable and result.protocol == "smtp"
