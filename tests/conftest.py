"""Local test servers. Everything listens on 127.0.0.1 with an ephemeral port."""

from __future__ import annotations

import datetime
import socket
import ssl
import struct
import threading
from collections.abc import Callable, Iterator
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID


@pytest.fixture(autouse=True)
def own_settings(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[Path]:
    """Each test has its own (absent) settings file, never the user's."""
    from cryptoscan import policy

    path = tmp_path / "settings" / "policy.yaml"
    monkeypatch.setenv("CRYPTOSCAN_POLICY", str(path))
    policy.forget()
    yield path
    policy.forget()


class TcpServer:
    """Runs ``handler(connection)`` for each accepted connection until closed."""

    def __init__(self, handler: Callable[[socket.socket], None]) -> None:
        self._handler = handler
        self._listener = socket.create_server(("127.0.0.1", 0))
        self.port: int = self._listener.getsockname()[1]
        self.connections = 0
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    def _serve(self) -> None:
        while True:
            try:
                conn, _ = self._listener.accept()
            except OSError:
                return
            self.connections += 1
            conn.settimeout(2)
            try:
                self._handler(conn)
            except (OSError, ssl.SSLError):
                pass
            finally:
                conn.close()

    def close(self) -> None:
        self._listener.close()


def ssh_name_list(names: list[str]) -> bytes:
    data = ",".join(names).encode()
    return struct.pack(">I", len(data)) + data


def ssh_kexinit_packet(
    kex: list[str], host_keys: list[str], ciphers: list[str], macs: list[str]
) -> bytes:
    payload = bytes([20]) + bytes(16)
    for names in (kex, host_keys, ciphers, ciphers, macs, macs, ["none"], ["none"], [], []):
        payload += ssh_name_list(names)
    payload += b"\x00" + bytes(4)  # first_kex_packet_follows, reserved
    padding = 8 - (len(payload) + 5) % 8
    padding += 8 if padding < 4 else 0
    return struct.pack(">IB", len(payload) + padding + 1, padding) + payload + bytes(padding)


@pytest.fixture
def ssh_server() -> Iterator[Callable[..., TcpServer]]:
    """Factory for fake SSH servers that send a banner and one KEXINIT."""
    servers: list[TcpServer] = []

    def start(
        *,
        banner: bytes = b"SSH-2.0-FakeSSH_1.0",
        kex: list[str],
        host_keys: list[str] | None = None,
        ciphers: list[str] | None = None,
        macs: list[str] | None = None,
        raw: bytes | None = None,
    ) -> TcpServer:
        packet = (
            raw
            if raw is not None
            else ssh_kexinit_packet(
                kex,
                host_keys or ["ssh-ed25519"],
                ciphers or ["aes256-gcm@openssh.com"],
                macs or ["hmac-sha2-256"],
            )
        )

        def handler(conn: socket.socket) -> None:
            conn.sendall(banner + b"\r\n" + packet)
            conn.recv(256)

        server = TcpServer(handler)
        servers.append(server)
        return server

    yield start
    for server in servers:
        server.close()


@pytest.fixture(scope="session")
def tls_certificate(tmp_path_factory: pytest.TempPathFactory) -> tuple[Path, Path]:
    """A throwaway self-signed RSA-2048 certificate and key, as PEM files."""
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "cryptoscan-test")])
    now = datetime.datetime.now(datetime.UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=30))
        .sign(key, hashes.SHA256())
    )
    directory = tmp_path_factory.mktemp("tls")
    cert_path, key_path = directory / "cert.pem", directory / "key.pem"
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.TraditionalOpenSSL,
            serialization.NoEncryption(),
        )
    )
    return cert_path, key_path


@pytest.fixture
def tls_server(tls_certificate: tuple[Path, Path]) -> Iterator[Callable[..., TcpServer]]:
    """Factory for real TLS servers backed by the Python ``ssl`` module."""
    servers: list[TcpServer] = []

    def start(
        *,
        minimum: ssl.TLSVersion = ssl.TLSVersion.TLSv1_2,
        maximum: ssl.TLSVersion = ssl.TLSVersion.TLSv1_3,
    ) -> TcpServer:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(*tls_certificate)
        context.minimum_version = minimum
        context.maximum_version = maximum

        def handler(conn: socket.socket) -> None:
            with context.wrap_socket(conn, server_side=True) as tls:
                tls.recv(1)

        server = TcpServer(handler)
        servers.append(server)
        return server

    yield start
    for server in servers:
        server.close()
