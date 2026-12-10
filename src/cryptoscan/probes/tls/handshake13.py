"""Minimal TLS 1.3 client handshake, used only to read the server's certificate.

In TLS 1.3 everything after ServerHello is encrypted, so the certificate and
the signature scheme the server authenticates with cannot be seen by a probe
that stops at ServerHello. This module performs the key exchange, derives the
server handshake traffic key (RFC 8446 section 7.1) and decrypts the server's
first flight up to CertificateVerify. Then it disconnects.

It deliberately does *not* verify the certificate or the handshake
signature, never sends Finished, and never exchanges application data:
CryptoScan records what the server presents and makes no trust decision.

Doing this here rather than through the system TLS library means the result
does not depend on what that library supports. In particular it works against
servers that accept only ML-KEM hybrid groups.
"""

from __future__ import annotations

import hashlib
import hmac
import struct
from collections.abc import Callable
from dataclasses import dataclass, field

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.asymmetric import ec, mlkem, x25519
from cryptography.hazmat.primitives.ciphers.aead import AESCCM, AESGCM, ChaCha20Poly1305
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from cryptoscan.probes.net import Connection, Dialer, ParseError, ProbeError
from cryptoscan.probes.tls.wire import (
    MAX_HANDSHAKE_BYTES,
    MAX_RECORD,
    MAX_RECORDS,
    TLS13,
    Reader,
    ReplyKind,
    build_client_hello,
    parse_server_hello,
)

_CHANGE_CIPHER_SPEC, _ALERT, _HANDSHAKE, _APPLICATION_DATA = 20, 21, 22, 23
_SERVER_HELLO, _CERTIFICATE, _CERTIFICATE_VERIFY, _FINISHED = 2, 11, 15, 20

# A key share: (bytes to send, function turning the server's share into the shared secret).
_KeyShare = tuple[bytes, Callable[[bytes], bytes]]


@dataclass
class ServerAuthentication:
    """What a TLS 1.3 server presented to authenticate itself."""

    group: int
    cipher_suite: int
    certificates: list[bytes] = field(default_factory=list)  # DER, leaf first
    signature_scheme: int | None = None


# -- key shares -----------------------------------------------------------------


def _x25519() -> _KeyShare:
    private = x25519.X25519PrivateKey.generate()

    def finish(server_share: bytes) -> bytes:
        if len(server_share) != 32:
            raise ParseError("bad X25519 key share length")
        return private.exchange(x25519.X25519PublicKey.from_public_bytes(server_share))

    return private.public_key().public_bytes_raw(), finish


def _ecdh(curve: ec.EllipticCurve, point_length: int) -> _KeyShare:
    private = ec.generate_private_key(curve)

    def finish(server_share: bytes) -> bytes:
        if len(server_share) != point_length:
            raise ParseError("bad ECDH key share length")
        peer = ec.EllipticCurvePublicKey.from_encoded_point(curve, server_share)
        return private.exchange(ec.ECDH(), peer)

    public = private.public_key().public_bytes(Encoding.X962, PublicFormat.UncompressedPoint)
    return public, finish


def _mlkem768() -> _KeyShare:
    private = mlkem.MLKEM768PrivateKey.generate()
    return private.public_key().public_bytes_raw(), private.decapsulate


def _mlkem1024() -> _KeyShare:
    private = mlkem.MLKEM1024PrivateKey.generate()
    return private.public_key().public_bytes_raw(), private.decapsulate


def _hybrid(first: _KeyShare, second: _KeyShare, first_server_length: int) -> _KeyShare:
    """Concatenate two key shares, and their shared secrets, in the given order."""
    (first_public, first_finish), (second_public, second_finish) = first, second

    def finish(server_share: bytes) -> bytes:
        if len(server_share) <= first_server_length:
            raise ParseError("bad hybrid key share length")
        return first_finish(server_share[:first_server_length]) + second_finish(
            server_share[first_server_length:]
        )

    return first_public + second_public, finish


# Groups this module can complete a key exchange with. For the hybrids the
# order of the two parts is fixed by the specification: ML-KEM first for
# X25519MLKEM768, the elliptic curve first for the two NIST-curve hybrids.
_MLKEM768_CIPHERTEXT = 1088
_KEY_SHARES: dict[int, Callable[[], _KeyShare]] = {
    0x001D: _x25519,
    0x0017: lambda: _ecdh(ec.SECP256R1(), 65),
    0x0018: lambda: _ecdh(ec.SECP384R1(), 97),
    0x0019: lambda: _ecdh(ec.SECP521R1(), 133),
    0x11EC: lambda: _hybrid(_mlkem768(), _x25519(), _MLKEM768_CIPHERTEXT),
    0x11EB: lambda: _hybrid(_ecdh(ec.SECP256R1(), 65), _mlkem768(), 65),
    0x11ED: lambda: _hybrid(_ecdh(ec.SECP384R1(), 97), _mlkem1024(), 97),
}
SUPPORTED_GROUPS = frozenset(_KEY_SHARES)

# -- record protection ----------------------------------------------------------

_Decrypt = Callable[[bytes, bytes, bytes], bytes]  # (nonce, ciphertext, aad) -> plaintext


def _aead(cipher_suite: int, key: bytes) -> _Decrypt:
    if cipher_suite in (0x1301, 0x1302):
        return lambda nonce, data, aad: AESGCM(key).decrypt(nonce, data, aad)
    if cipher_suite == 0x1303:
        return lambda nonce, data, aad: ChaCha20Poly1305(key).decrypt(nonce, data, aad)
    if cipher_suite == 0x1304:
        return lambda nonce, data, aad: AESCCM(key, tag_length=16).decrypt(nonce, data, aad)
    if cipher_suite == 0x1305:
        return lambda nonce, data, aad: AESCCM(key, tag_length=8).decrypt(nonce, data, aad)
    raise ProbeError("unsupported TLS 1.3 cipher suite")


# cipher suite -> (hash name, key length)
_SUITES: dict[int, tuple[str, int]] = {
    0x1301: ("sha256", 16),
    0x1302: ("sha384", 32),
    0x1303: ("sha256", 32),
    0x1304: ("sha256", 16),
    0x1305: ("sha256", 16),
}


def _hkdf_extract(hash_name: str, salt: bytes, ikm: bytes) -> bytes:
    return hmac.new(salt, ikm, hash_name).digest()


def _hkdf_expand_label(hash_name: str, secret: bytes, label: str, context: bytes, n: int) -> bytes:
    full_label = b"tls13 " + label.encode("ascii")
    info = (
        struct.pack(">H", n)
        + bytes([len(full_label)])
        + full_label
        + bytes([len(context)])
        + context
    )
    out, block, counter = b"", b"", 1
    while len(out) < n:
        block = hmac.new(secret, block + info + bytes([counter]), hash_name).digest()
        out += block
        counter += 1
    return out[:n]


def server_handshake_keys(
    cipher_suite: int, shared_secret: bytes, transcript: bytes
) -> tuple[bytes, bytes]:
    """Derive the server handshake traffic key and IV (RFC 8446 section 7.1).

    ``transcript`` is ClientHello followed by ServerHello, as handshake messages.
    """
    hash_name, _ = _SUITES[cipher_suite]
    transcript_hash = hashlib.new(hash_name, transcript).digest()
    return keys_from_transcript_hash(cipher_suite, shared_secret, transcript_hash)


def keys_from_transcript_hash(
    cipher_suite: int, shared_secret: bytes, transcript_hash: bytes
) -> tuple[bytes, bytes]:
    """The key schedule proper, separated so it can be checked against RFC 8448."""
    hash_name, key_length = _SUITES[cipher_suite]
    size = hashlib.new(hash_name).digest_size
    zeros = bytes(size)
    empty_hash = hashlib.new(hash_name, b"").digest()

    early = _hkdf_extract(hash_name, zeros, zeros)
    derived = _hkdf_expand_label(hash_name, early, "derived", empty_hash, size)
    handshake = _hkdf_extract(hash_name, derived, shared_secret)
    traffic = _hkdf_expand_label(hash_name, handshake, "s hs traffic", transcript_hash, size)
    key = _hkdf_expand_label(hash_name, traffic, "key", b"", key_length)
    iv = _hkdf_expand_label(hash_name, traffic, "iv", b"", 12)
    return key, iv


# -- the handshake --------------------------------------------------------------


def read_server_authentication(
    dialer: Dialer,
    *,
    server_name: str | None,
    group: int,
    cipher_suites: list[int],
    signature_schemes: list[int],
) -> ServerAuthentication:
    """Handshake with ``group`` far enough to read Certificate and CertificateVerify."""
    public, finish = _KEY_SHARES[group]()
    hello = build_client_hello(
        server_name=server_name,
        version=TLS13,
        cipher_suites=[s for s in cipher_suites if s in _SUITES],
        groups=[group],
        signature_schemes=signature_schemes,
        key_share=(group, public),
    )
    with dialer.connect() as conn:
        conn.send(hello)
        return _read_flight(conn, hello[5:], group, finish)


def _read_record(conn: Connection) -> tuple[int, bytes, bytes]:
    header = conn.recv_exact(5)
    length = int.from_bytes(header[3:5], "big")
    if header[1] != 3 or length > MAX_RECORD:
        raise ParseError("malformed TLS record")
    return header[0], header, conn.recv_exact(length)


def _read_flight(
    conn: Connection, client_hello: bytes, group: int, finish: Callable[[bytes], bytes]
) -> ServerAuthentication:
    # ServerHello arrives unencrypted, in a record of its own.
    content_type, _, fragment = _read_record(conn)
    if content_type == _ALERT:
        raise ProbeError("server refused the TLS 1.3 handshake")
    if content_type != _HANDSHAKE or len(fragment) < 4 or fragment[0] != _SERVER_HELLO:
        raise ParseError("expected ServerHello")
    length = int.from_bytes(fragment[1:4], "big")
    if len(fragment) != 4 + length:
        raise ParseError("fragmented ServerHello")
    reply = parse_server_hello(fragment[4:])
    if reply.kind is not ReplyKind.SERVER_HELLO or reply.version != TLS13:
        raise ProbeError("server did not complete a TLS 1.3 key exchange")
    if reply.group != group or reply.key_share is None or reply.cipher_suite not in _SUITES:
        raise ParseError("ServerHello does not match the offer")

    try:
        shared_secret = finish(reply.key_share)
    except ValueError as exc:
        raise ParseError("invalid server key share") from exc
    key, iv = server_handshake_keys(reply.cipher_suite, shared_secret, client_hello + fragment)
    decrypt = _aead(reply.cipher_suite, key)

    result = ServerAuthentication(group=group, cipher_suite=reply.cipher_suite)
    pending = b""
    sequence = 0
    for _ in range(MAX_RECORDS):
        content_type, header, fragment = _read_record(conn)
        if content_type == _CHANGE_CIPHER_SPEC:
            continue  # middlebox compatibility; carries nothing
        if content_type != _APPLICATION_DATA:
            raise ParseError("unexpected unencrypted TLS record")
        nonce = (int.from_bytes(iv, "big") ^ sequence).to_bytes(12, "big")
        sequence += 1
        try:
            plaintext = decrypt(nonce, fragment, header)
        except InvalidTag as exc:
            raise ParseError("could not decrypt the server's handshake") from exc
        plaintext = plaintext.rstrip(b"\x00")  # TLSInnerPlaintext: content, type, zero padding
        if not plaintext:
            raise ParseError("empty TLS record")
        inner_type, content = plaintext[-1], plaintext[:-1]
        if inner_type == _ALERT:
            raise ProbeError("server aborted the TLS 1.3 handshake")
        if inner_type != _HANDSHAKE:
            raise ParseError("unexpected content in the server's handshake")

        pending += content
        if len(pending) > MAX_HANDSHAKE_BYTES:
            raise ParseError("TLS handshake too large")
        while len(pending) >= 4:
            length = int.from_bytes(pending[1:4], "big")
            if length > MAX_HANDSHAKE_BYTES:
                raise ParseError("TLS handshake message too large")
            if len(pending) < 4 + length:
                break
            message_type, body = pending[0], pending[4 : 4 + length]
            pending = pending[4 + length :]
            if message_type == _CERTIFICATE:
                result.certificates = _parse_certificate(body)
            elif message_type == _CERTIFICATE_VERIFY:
                result.signature_scheme = Reader(body).u16()
                return result
            elif message_type == _FINISHED:
                return result  # e.g. PSK-only server: no certificate at all
    raise ParseError("TLS handshake did not complete within the record limit")


def _parse_certificate(body: bytes) -> list[bytes]:
    """Parse a TLS 1.3 Certificate message into DER blobs, leaf first."""
    reader = Reader(body)
    reader.vec8()  # certificate_request_context
    entries = Reader(reader.vec24())
    certificates = []
    while entries.remaining:
        certificates.append(entries.vec24())
        entries.vec16()  # per-certificate extensions
        if len(certificates) > 16:
            raise ParseError("certificate chain too long")
    return certificates
