"""SSH probe.

An SSH server announces every algorithm it supports in its first packet
(SSH_MSG_KEXINIT, RFC 4253 section 7.1), in the clear and before any
authentication. One connection is therefore enough: read the banner, read
KEXINIT, disconnect. No key exchange is performed and no login is attempted.
"""

from __future__ import annotations

import struct
import time
from dataclasses import dataclass

from cryptoscan import __version__
from cryptoscan.catalog import Catalog
from cryptoscan.classify import QUANTUM_SAFE, key_exchange_verdict, observe
from cryptoscan.models import EndpointResult, Negotiation, PQStatus, Role
from cryptoscan.probes.net import Connection, Dialer, ParseError, ProbeError, printable
from cryptoscan.probes.target import Target

SSH_MSG_KEXINIT = 20
MAX_BANNER_LINES = 50  # servers may send free text before the version line
MAX_PACKET = 262144
MAX_NAMES = 256
MAX_NAME_LENGTH = 128


@dataclass(frozen=True)
class KexInit:
    key_exchange: tuple[str, ...]
    host_key: tuple[str, ...]
    encryption: tuple[str, ...]  # server to client
    integrity: tuple[str, ...]  # server to client


def read_banner(conn: Connection) -> str:
    """Return the server's ``SSH-`` identification line."""
    for _ in range(MAX_BANNER_LINES):
        line = conn.recv_line()
        if line.startswith(b"SSH-"):
            return printable(line)
    raise ParseError("no SSH identification line received")


def read_kexinit(conn: Connection) -> KexInit:
    """Read one binary packet and parse it as SSH_MSG_KEXINIT."""
    (packet_length,) = struct.unpack(">I", conn.recv_exact(4))
    if not 2 <= packet_length <= MAX_PACKET:
        raise ParseError(f"implausible SSH packet length {packet_length}")
    packet = conn.recv_exact(packet_length)
    padding = packet[0]
    if padding + 1 > packet_length:
        raise ParseError("SSH padding longer than packet")
    return parse_kexinit(packet[1 : packet_length - padding])


def parse_kexinit(payload: bytes) -> KexInit:
    """Parse a KEXINIT payload: type byte, 16-byte cookie, ten name-lists."""
    if not payload or payload[0] != SSH_MSG_KEXINIT:
        raise ParseError("first SSH packet is not KEXINIT")
    offset = 17
    lists: list[tuple[str, ...]] = []
    for _ in range(10):
        if offset + 4 > len(payload):
            raise ParseError("truncated KEXINIT")
        (length,) = struct.unpack_from(">I", payload, offset)
        offset += 4
        if length > len(payload) - offset:
            raise ParseError("KEXINIT name-list overruns packet")
        raw = payload[offset : offset + length]
        offset += length
        names = [printable(n, MAX_NAME_LENGTH) for n in raw.split(b",") if n]
        if len(names) > MAX_NAMES:
            raise ParseError("too many algorithm names in KEXINIT")
        lists.append(tuple(names))
    # Order: kex, host key, enc c2s, enc s2c, mac c2s, mac s2c, compression x2, languages x2.
    # Servers offer the same ciphers and MACs in both directions in practice;
    # merge the two so nothing is missed if they differ.
    return KexInit(
        key_exchange=lists[0],
        host_key=lists[1],
        encryption=_merge(lists[3], lists[2]),
        integrity=_merge(lists[5], lists[4]),
    )


def _merge(first: tuple[str, ...], second: tuple[str, ...]) -> tuple[str, ...]:
    return first + tuple(n for n in second if n not in first)


def scan_ssh(target: Target, dialer: Dialer, catalog: Catalog) -> EndpointResult:
    result = EndpointResult(str(target), target.host, target.port, "ssh")
    started = time.monotonic()
    try:
        result.address = dialer.resolve()
        with dialer.connect() as conn:
            result.address = dialer.address
            # Some servers wait for the client's identification before sending theirs.
            conn.send(f"SSH-2.0-CryptoScan_{__version__}\r\n".encode("ascii"))
            result.software = read_banner(conn)
            kexinit = read_kexinit(conn)
        result.reachable = True
        _classify(result, kexinit, catalog)
    except ProbeError as exc:
        result.error = str(exc)
    finally:
        result.connections = dialer.connections
        result.duration_s = round(time.monotonic() - started, 3)
    return result


def _classify(result: EndpointResult, kexinit: KexInit, catalog: Catalog) -> None:
    sections = (
        (Role.KEY_EXCHANGE, "SSH key exchange", kexinit.key_exchange),
        (Role.AUTHENTICATION, "SSH host key", kexinit.host_key),
        (Role.ENCRYPTION, "SSH cipher", kexinit.encryption),
        (Role.INTEGRITY, "SSH MAC", kexinit.integrity),
    )
    for role, context, names in sections:
        rank = 0
        for name in names:
            if role is Role.KEY_EXCHANGE and name in catalog.ssh_markers:
                continue
            rank += 1
            if role is Role.ENCRYPTION:
                rating = catalog.ssh_cipher(name, kexinit.key_exchange, kexinit.integrity)
            else:
                rating = catalog.ssh(role, name)
            result.observations.append(observe(role, name, context, rating, preference=rank))

    kex = {o.name: o.pq for o in result.observations if o.role is Role.KEY_EXCHANGE}
    result.verdict = key_exchange_verdict(kex.values())

    # SSH uses the first algorithm in the *client's* list that the server also
    # supports, so the outcome depends on who connects.
    for profile in catalog.ssh_client_profiles:
        chosen = next((name for name in profile.key_exchange if name in kex), None)
        result.negotiations.append(
            Negotiation(
                client=profile.label,
                role=Role.KEY_EXCHANGE,
                algorithm=chosen,
                pq=kex[chosen] if chosen else PQStatus.UNKNOWN,
            )
        )

    host_keys = [o for o in result.observations if o.role is Role.AUTHENTICATION]
    if host_keys and not any(o.pq in QUANTUM_SAFE for o in host_keys):
        result.notes.append(
            "No post-quantum host key algorithm is offered. This does not expose recorded "
            "traffic, but host authentication will be forgeable once a quantum computer exists."
        )
