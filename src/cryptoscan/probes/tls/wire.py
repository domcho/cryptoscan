"""TLS wire format: building ClientHello messages and parsing the server's reply.

CryptoScan writes its own ClientHello bytes instead of driving a TLS library. A
library can only offer what it implements, so a scanner built on one cannot
tell "the server lacks this group" from "my library lacks this group". Here
any code point can be offered, including ones the local OpenSSL has never
heard of. No cryptography is performed: every probe stops as soon as the
server has revealed its choice.

References: RFC 8446 (TLS 1.3), RFC 5246 (TLS 1.2), RFC 8422 (ECC suites).
"""

from __future__ import annotations

import os
import struct
from collections.abc import Callable
from dataclasses import dataclass, field
from enum import Enum

from cryptoscan.probes.net import Connection, ParseError, ProbeError

TLS10, TLS11, TLS12, TLS13 = 0x0301, 0x0302, 0x0303, 0x0304

_HANDSHAKE, _ALERT = 22, 21
_CLIENT_HELLO, _SERVER_HELLO, _CERTIFICATE = 1, 2, 11
_SERVER_KEY_EXCHANGE, _SERVER_HELLO_DONE = 12, 14

_EXT_SERVER_NAME = 0
_EXT_SUPPORTED_GROUPS = 10
_EXT_EC_POINT_FORMATS = 11
_EXT_SIGNATURE_ALGORITHMS = 13
_EXT_SUPPORTED_VERSIONS = 43
_EXT_KEY_SHARE = 51
_EXT_RENEGOTIATION_INFO = 0xFF01

# ServerHello.random of a HelloRetryRequest: SHA-256("HelloRetryRequest").
HRR_RANDOM = bytes.fromhex("cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c")

MAX_RECORD = 16384 + 2048
MAX_HANDSHAKE_BYTES = 262144  # generous for a certificate chain
MAX_RECORDS = 64

ALERT_NAMES = {
    0: "close_notify",
    10: "unexpected_message",
    20: "bad_record_mac",
    40: "handshake_failure",
    42: "bad_certificate",
    47: "illegal_parameter",
    50: "decode_error",
    70: "protocol_version",
    71: "insufficient_security",
    80: "internal_error",
    86: "inappropriate_fallback",
    109: "missing_extension",
    110: "unsupported_extension",
    112: "unrecognized_name",
    120: "no_application_protocol",
}


class ReplyKind(Enum):
    SERVER_HELLO = "server_hello"
    HELLO_RETRY_REQUEST = "hello_retry_request"
    ALERT = "alert"
    NO_REPLY = "no_reply"  # connection closed or timed out without an answer
    NOT_TLS = "not_tls"


@dataclass
class ServerReply:
    kind: ReplyKind
    version: int | None = None  # negotiated protocol version
    cipher_suite: int | None = None
    group: int | None = None  # HelloRetryRequest selection, or TLS <=1.2 ECDHE curve
    key_share: bytes | None = None  # TLS 1.3 ServerHello: the server's public value
    dh_bits: int | None = None  # TLS <=1.2 finite-field DH prime size
    signature_scheme: int | None = None  # TLS 1.2 ServerKeyExchange signature
    alert: int | None = None
    certificates: list[bytes] = field(default_factory=list)  # DER, leaf first (TLS <=1.2)

    @property
    def alert_name(self) -> str:
        if self.alert is None:
            return ""
        return ALERT_NAMES.get(self.alert, f"alert {self.alert}")


class Reader:
    """Cursor over untrusted bytes; every read is bounds-checked."""

    def __init__(self, data: bytes) -> None:
        self._data = data
        self._pos = 0

    @property
    def remaining(self) -> int:
        return len(self._data) - self._pos

    def take(self, n: int) -> bytes:
        if n < 0 or n > self.remaining:
            raise ParseError("truncated TLS message")
        chunk = self._data[self._pos : self._pos + n]
        self._pos += n
        return chunk

    def u8(self) -> int:
        return self.take(1)[0]

    def u16(self) -> int:
        return int.from_bytes(self.take(2), "big")

    def u24(self) -> int:
        return int.from_bytes(self.take(3), "big")

    def vec8(self) -> bytes:
        return self.take(self.u8())

    def vec16(self) -> bytes:
        return self.take(self.u16())

    def vec24(self) -> bytes:
        return self.take(self.u24())


def _vec8(data: bytes) -> bytes:
    return struct.pack(">B", len(data)) + data


def _vec16(data: bytes) -> bytes:
    return struct.pack(">H", len(data)) + data


def _u16_list(values: list[int]) -> bytes:
    return b"".join(struct.pack(">H", v) for v in values)


def _extension(ext_type: int, body: bytes) -> bytes:
    return struct.pack(">H", ext_type) + _vec16(body)


def build_client_hello(
    *,
    server_name: str | None,
    version: int,
    cipher_suites: list[int],
    groups: list[int],
    signature_schemes: list[int],
    key_share: tuple[int, bytes] | None = None,
) -> bytes:
    """Return one TLS record holding a ClientHello.

    ``version`` is the highest version offered. For TLS 1.3 the hello offers
    *only* 1.3 and, unless ``key_share`` (group, public value) is given,
    carries an empty ``key_share``: RFC 8446 section 4.2.8 allows that, and it
    makes a server that supports any of ``groups`` answer with a
    HelloRetryRequest naming the group it picked. That reveals group support
    without generating a key for any algorithm.
    """
    if not cipher_suites:
        raise ValueError("at least one cipher suite is required")
    tls13 = version == TLS13
    legacy_version = TLS12 if tls13 else version

    extensions = b""
    if server_name:
        name = server_name.encode("ascii")
        extensions += _extension(_EXT_SERVER_NAME, _vec16(b"\x00" + _vec16(name)))
    if groups:
        extensions += _extension(_EXT_SUPPORTED_GROUPS, _vec16(_u16_list(groups)))
    extensions += _extension(_EXT_EC_POINT_FORMATS, _vec8(b"\x00"))
    extensions += _extension(_EXT_SIGNATURE_ALGORITHMS, _vec16(_u16_list(signature_schemes)))
    if tls13:
        extensions += _extension(_EXT_SUPPORTED_VERSIONS, _vec8(_u16_list([TLS13])))
        shares = b""
        if key_share is not None:
            shares = struct.pack(">H", key_share[0]) + _vec16(key_share[1])
        extensions += _extension(_EXT_KEY_SHARE, _vec16(shares))
    else:
        extensions += _extension(_EXT_RENEGOTIATION_INFO, _vec8(b""))

    body = (
        struct.pack(">H", legacy_version)
        + os.urandom(32)
        + _vec8(os.urandom(32) if tls13 else b"")  # session id (1.3 middlebox compatibility)
        + _vec16(_u16_list(cipher_suites))
        + _vec8(b"\x00")  # compression: null only
        + _vec16(extensions)
    )
    handshake = struct.pack(">B", _CLIENT_HELLO) + len(body).to_bytes(3, "big") + body
    if len(handshake) > 16384:
        raise ValueError("ClientHello too large for one record")
    # Record version 0x0301 is what real clients send, for compatibility.
    return struct.pack(">BHH", _HANDSHAKE, TLS10, len(handshake)) + handshake


def read_server_reply(
    conn: Connection,
    *,
    key_exchange_of: Callable[[int], str] | None = None,
) -> ServerReply:
    """Read records until the server's choice is known.

    Stops at an alert, at a ServerHello (immediately for TLS 1.3 and
    HelloRetryRequest), or, when ``key_exchange_of`` is given and the server
    chose TLS 1.2 or earlier, at ServerHelloDone so that the plaintext
    Certificate and ServerKeyExchange messages are captured too.
    ``key_exchange_of`` maps a cipher suite id to its key exchange name.
    """
    reply = ServerReply(ReplyKind.NO_REPLY)
    try:
        return _read_server_reply(conn, reply, key_exchange_of)
    except ProbeError:
        # Whatever goes wrong after a ServerHello does not undo the choice it made.
        if reply.kind is ReplyKind.SERVER_HELLO:
            return reply
        raise


def _read_server_reply(
    conn: Connection, found: ServerReply, key_exchange_of: Callable[[int], str] | None
) -> ServerReply:
    """As ``read_server_reply``; a ServerHello is copied into ``found`` as soon as it is read."""
    reply: ServerReply | None = None
    pending = b""
    total = 0
    for _ in range(MAX_RECORDS):
        header = conn.recv_exact(5)
        content_type, major, length = header[0], header[1], int.from_bytes(header[3:5], "big")
        if content_type not in (20, 21, 22, 23) or major != 3 or length > MAX_RECORD:
            return ServerReply(ReplyKind.NOT_TLS)
        fragment = conn.recv_exact(length)

        if content_type == _ALERT:
            if reply is not None:
                return reply  # an alert after ServerHello does not undo the choice
            if len(fragment) < 2:
                raise ParseError("truncated TLS alert")
            return ServerReply(ReplyKind.ALERT, alert=fragment[1])
        if content_type != _HANDSHAKE:
            if reply is not None:
                return reply
            raise ParseError("unexpected TLS record before ServerHello")

        total += length
        if total > MAX_HANDSHAKE_BYTES:
            raise ParseError("TLS handshake too large")
        pending += fragment

        while len(pending) >= 4:
            msg_len = int.from_bytes(pending[1:4], "big")
            if msg_len > MAX_HANDSHAKE_BYTES:
                raise ParseError("TLS handshake message too large")
            if len(pending) < 4 + msg_len:
                break
            msg_type, body = pending[0], pending[4 : 4 + msg_len]
            pending = pending[4 + msg_len :]

            if reply is None:
                if msg_type != _SERVER_HELLO:
                    raise ParseError("expected ServerHello")
                reply = parse_server_hello(body)
                done = (
                    reply.kind is ReplyKind.HELLO_RETRY_REQUEST
                    or reply.version == TLS13
                    or key_exchange_of is None
                )
                if done:
                    return reply
                found.__dict__.update(reply.__dict__)
                reply = found
            elif msg_type == _CERTIFICATE:
                reply.certificates = parse_certificate_list(body)
            elif msg_type == _SERVER_KEY_EXCHANGE:
                assert key_exchange_of is not None and reply.cipher_suite is not None
                parse_server_key_exchange(body, reply, key_exchange_of(reply.cipher_suite))
            elif msg_type == _SERVER_HELLO_DONE:
                return reply
    raise ParseError("TLS handshake did not complete within the record limit")


def parse_server_hello(body: bytes) -> ServerReply:
    r = Reader(body)
    legacy_version = r.u16()
    random = r.take(32)
    r.vec8()  # session id
    cipher_suite = r.u16()
    r.u8()  # compression method

    version = legacy_version
    group: int | None = None
    key_share: bytes | None = None
    is_hrr = random == HRR_RANDOM
    if r.remaining:
        ext = Reader(r.vec16())
        while ext.remaining:
            ext_type = ext.u16()
            data = Reader(ext.vec16())
            if ext_type == _EXT_SUPPORTED_VERSIONS:
                version = data.u16()
            elif ext_type == _EXT_KEY_SHARE:
                group = data.u16()  # HRR: selected group; ServerHello: group of the share
                if not is_hrr:
                    key_share = data.vec16()

    return ServerReply(
        ReplyKind.HELLO_RETRY_REQUEST if is_hrr else ReplyKind.SERVER_HELLO,
        version=version,
        cipher_suite=cipher_suite,
        group=group,
        key_share=key_share,
    )


def parse_certificate_list(body: bytes) -> list[bytes]:
    """Parse a TLS <=1.2 Certificate message into DER blobs, leaf first."""
    r = Reader(Reader(body).vec24())
    certificates = []
    while r.remaining:
        certificates.append(r.vec24())
        if len(certificates) > 16:
            raise ParseError("certificate chain too long")
    return certificates


def parse_server_key_exchange(body: bytes, reply: ServerReply, key_exchange: str) -> None:
    """Extract the ECDHE curve or DH prime size from a TLS <=1.2 ServerKeyExchange.

    ``key_exchange`` is the key exchange part of the chosen cipher suite name
    (``ECDHE``, ``DHE``, ...), which fixes the layout. Other key exchanges
    carry nothing of interest and are skipped.
    """
    r = Reader(body)
    try:
        if key_exchange in ("ECDHE", "ECDH"):
            if r.u8() != 3:  # ECCurveType named_curve
                return
            reply.group = r.u16()
            r.vec8()  # public point
        elif key_exchange in ("DHE", "DH"):
            prime = r.vec16()
            r.vec16()  # generator
            r.vec16()  # server public value
            reply.dh_bits = len(prime.lstrip(b"\x00")) * 8
        else:
            return
        if reply.version == TLS12 and r.remaining >= 2:
            reply.signature_scheme = r.u16()
    except ParseError:
        reply.group = reply.dh_bits = reply.signature_scheme = None
