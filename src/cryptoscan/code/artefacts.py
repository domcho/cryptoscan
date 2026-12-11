"""Detectors for things that are not program code: server configuration,
certificates, keys and dependency manifests.

Each detector yields ``Hit``s. Nothing here keeps key material: a key is
only looked at long enough to name its algorithm and size.
"""

from __future__ import annotations

import base64
import binascii
import re
from collections.abc import Iterator
from dataclasses import dataclass, field
from typing import Any

from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

from cryptoscan.catalog import Catalog
from cryptoscan.code.rules import RuleSet, role_for
from cryptoscan.models import ClassicalStatus, PQStatus, Rating, Role
from cryptoscan.probes.net import printable
from cryptoscan.probes.tls.certs import _size_adjusted, describe_certificate

MAX_PEM_BLOCK = 64 * 1024


@dataclass
class Hit:
    name: str
    role: Role
    rating: Rating | None  # None: not recognised
    line: int
    evidence: str = ""
    rule: str = ""
    details: dict[str, Any] = field(default_factory=dict)
    components: dict[Role, tuple[str, Rating]] | None = None  # for TLS <=1.2 cipher suites


# -- TLS settings in server and application configuration ---------------------------

_GROUP_ALIASES = {
    "prime256v1": "secp256r1",
    "p-256": "secp256r1",
    "p256": "secp256r1",
    "p-384": "secp384r1",
    "p384": "secp384r1",
    "p-521": "secp521r1",
    "p521": "secp521r1",
}
# (directive regex, kind). The first group is the directive, the second its value.
_DIRECTIVES: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"^\s*(ssl_protocols)\s+([^;#]+)", re.I), "protocols"),
    (re.compile(r"^\s*(ssl_ecdh_curve)\s+([^;#]+)", re.I), "groups"),
    (re.compile(r"^\s*(ssl_ciphers)\s+([^;#]+)", re.I), "ciphers"),
    (re.compile(r"^\s*(SSLProtocol)\s+([^#]+)", re.I), "protocols"),
    (re.compile(r"^\s*(SSLCipherSuite)\s+([^#]+)", re.I), "ciphers"),
    (re.compile(r"^\s*(SSLOpenSSLConfCmd\s+(?:Curves|Groups))\s+([^#]+)", re.I), "groups"),
    (re.compile(r"\b(ssl-default-(?:bind|server)-curves)\s+([\w:.-]+)"), "groups"),
    # HAProxy: "curves" is an option of a bind or server line, not a word of its own.
    (re.compile(r"^\s*(?:bind|server)\s.*\s(curves)\s+([\w:.-]+)"), "groups"),
    (re.compile(r"\b(ssl-default-(?:bind|server)-ciphers)\s+(\S+)"), "ciphers"),
    (re.compile(r"\b(ssl-min-ver)\s+(\S+)"), "protocols"),
    (re.compile(r"\b(enabled-protocols|ssl\.protocol|sslProtocol)\s*[:=]\s*([^#]+)"), "protocols"),
    (re.compile(r"^\s*(MinProtocol|Groups|Curves)\s*=\s*([^#]+)"), "openssl"),
)
_WEAK_CIPHER_TOKENS: tuple[tuple[re.Pattern[str], str, ClassicalStatus], ...] = (
    (re.compile(r"RC4", re.I), "RC4", ClassicalStatus.BROKEN),
    (re.compile(r"3DES|DES-CBC3", re.I), "Triple DES", ClassicalStatus.WEAK),
    (re.compile(r"(^|[^3A-Z])DES(-|$)", re.I), "DES", ClassicalStatus.BROKEN),
    (
        re.compile(r"^(e?NULL|aNULL|ADH|AECDH)", re.I),
        "No encryption or authentication",
        ClassicalStatus.BROKEN,
    ),
    (re.compile(r"^EXP", re.I), "Export-grade", ClassicalStatus.BROKEN),
    (re.compile(r"MD5", re.I), "MD5", ClassicalStatus.WEAK),
)
_IANA_SUITE = re.compile(r"\bTLS_[A-Z0-9]+(?:_[A-Z0-9]+)*_WITH_[A-Z0-9_]+\b")
_CONFIG_EXTENSIONS = frozenset(
    {"conf", "cfg", "cnf", "ini", "properties", "yml", "yaml", "toml", "env", "template", "vhost"}
)


def is_config(file_name: str, extension: str) -> bool:
    return extension in _CONFIG_EXTENSIONS or file_name in ("nginx.conf", "httpd.conf")


def _tokens(value: str, separators: str) -> list[str]:
    return [t.strip("'\"[]") for t in re.split(separators, value.strip()) if t.strip("'\"[] ")]


def tls_config_hits(line: str, number: int, catalog: Catalog, rules: RuleSet) -> Iterator[Hit]:
    if line.lstrip().startswith(("#", ";", "//")):
        return  # commented out
    for pattern, kind in _DIRECTIVES:
        match = pattern.search(line)
        if not match:
            continue
        directive = " ".join(match[1].split())
        value = match[2]
        # "Groups = ..." is also an everyday setting; only real group names count there.
        known_only = kind == "openssl"
        if kind == "openssl":
            kind = "protocols" if directive.lower() == "minprotocol" else "groups"
        if kind == "protocols":
            for token in _tokens(value, r"[\s,]+"):
                if token.startswith("-"):
                    continue
                token = printable(token.lstrip("+"), 40)
                algorithm = rules.lookup(token)
                if algorithm is not None and algorithm.kind == "protocol":
                    yield Hit(
                        f"{directive}: {token}",
                        Role.PROTOCOL,
                        algorithm.rating,
                        number,
                        token,
                        "config-protocol",
                    )
        elif kind == "groups":
            by_name = {g.name.lower(): g.rating for g in catalog.tls_groups.values()}
            for token in _tokens(value, r"[\s:,]+"):
                key = _GROUP_ALIASES.get(token.lower(), token.lower())
                if key in ("auto", "default") or not re.fullmatch(r"[\w.-]{2,40}", token):
                    continue
                if known_only and key not in by_name:
                    continue
                yield Hit(
                    f"{directive}: {token}",
                    Role.KEY_EXCHANGE,
                    by_name.get(key),
                    number,
                    token,
                    "config-group",
                )
        else:
            for token in _tokens(value, r"[\s:,]+"):
                if token.startswith(("!", "-")):
                    continue
                for weak, family, classical in _WEAK_CIPHER_TOKENS:
                    if weak.search(token.lstrip("+")):
                        rating = Rating(PQStatus.REDUCED, classical, family)
                        yield Hit(
                            f"{directive}: {printable(token, 60)}",
                            Role.CIPHER_SUITE,
                            rating,
                            number,
                            printable(token, 60),
                            "config-cipher",
                        )
                        break


def iana_suite_hits(line: str, number: int, catalog: Catalog) -> Iterator[Hit]:
    """TLS 1.2 cipher suites named in code or configuration (e.g. Spring, Java)."""
    known = set(catalog.legacy_suites.values())
    for match in _IANA_SUITE.finditer(line):
        name = match[0]
        if name in known:
            yield Hit(
                name,
                Role.CIPHER_SUITE,
                None,
                number,
                name,
                "tls-cipher-suite",
                components=catalog.legacy_suite_components(name),
            )


# -- OpenSSH configuration ---------------------------------------------------------

_SSH_DIRECTIVES = {
    "kexalgorithms": Role.KEY_EXCHANGE,
    "hostkeyalgorithms": Role.AUTHENTICATION,
    "pubkeyacceptedalgorithms": Role.AUTHENTICATION,
    "pubkeyacceptedkeytypes": Role.AUTHENTICATION,
    "casignaturealgorithms": Role.AUTHENTICATION,
    "ciphers": Role.ENCRYPTION,
    "macs": Role.INTEGRITY,
}
_SSH_LINE = re.compile(r"^\s*(\w+)[\s=]+(\S+)")


def is_ssh_config(file_name: str, relative_path: str) -> bool:
    return (
        file_name in ("sshd_config", "ssh_config")
        or "ssh_config.d/" in relative_path
        or ("sshd_config.d/" in relative_path)
    )


def ssh_config_hits(line: str, number: int, catalog: Catalog) -> Iterator[Hit]:
    match = _SSH_LINE.match(line)
    if not match or match[1].lower() not in _SSH_DIRECTIVES:
        return
    role = _SSH_DIRECTIVES[match[1].lower()]
    value = match[2]
    if value.startswith("-"):  # removes algorithms from the default set
        return
    for name in value.lstrip("+^").split(","):
        if not name or "*" in name or "?" in name:
            continue
        name = printable(name, 80)
        yield Hit(f"{match[1]}: {name}", role, catalog.ssh(role, name), number, name, "ssh-config")


_SSH_PUBLIC_KEY = re.compile(
    r"(?:^|\s)(ssh-rsa|ssh-dss|ssh-ed25519|ecdsa-sha2-nistp\d{3}|sk-[\w@.-]+)\s+AAAA"
)


def ssh_public_key_hits(line: str, number: int, catalog: Catalog) -> Iterator[Hit]:
    match = _SSH_PUBLIC_KEY.search(line)
    if match:
        rating = catalog.ssh(Role.AUTHENTICATION, match[1])
        yield Hit(
            f"SSH public key: {match[1]}",
            Role.AUTHENTICATION,
            rating,
            number,
            match[1],
            "ssh-public-key",
        )


# -- PEM: certificates and keys ----------------------------------------------------

_PEM_BEGIN = re.compile(r"-----BEGIN ([A-Z0-9 ]{1,40})-----")
_HEADER_TYPES = {"RSA PRIVATE KEY": "RSA", "EC PRIVATE KEY": "EC", "DSA PRIVATE KEY": "DSA"}
_OPENSSH_TYPES = (
    (b"ssh-rsa", "RSA"),
    (b"ssh-ed25519", "Ed25519"),
    (b"ecdsa-sha2", "EC"),
    (b"ssh-dss", "DSA"),
)


def _key_type(key: object) -> str:
    """Algorithm and size of a loaded key object, e.g. ``RSA 2048``."""
    name = type(key).__name__.removeprefix("_")
    for marker, label in (
        ("RSA", "RSA"),
        ("EllipticCurve", "EC"),
        ("DSA", "DSA"),
        ("DH", "DH"),
        ("Ed25519", "Ed25519"),
        ("Ed448", "Ed448"),
        ("X25519", "X25519"),
        ("X448", "X448"),
        ("MLKEM", "ML-KEM"),
        ("MLDSA", "ML-DSA"),
    ):
        if marker in name:
            if isinstance(key, ec.EllipticCurvePrivateKey | ec.EllipticCurvePublicKey):
                return f"EC {key.curve.name}"
            size = getattr(key, "key_size", None)
            return f"{label} {size}" if size else label
    return name


def _sized(rating: Rating | None, key_type: str) -> Rating | None:
    parts = key_type.split()
    if rating is not None and len(parts) == 2 and parts[0] == "EC":
        return _size_adjusted(rating, {"key_bits": 256, "curve": parts[1]})  # size is not judged
    if rating is None or len(parts) != 2 or not parts[1].isdigit():
        return rating
    return _size_adjusted(rating, {"key_bits": int(parts[1]), "curve": None})


def _pem_blocks(text: str) -> Iterator[tuple[str, str, str, int]]:
    """Label, body, whole block and line number of each PEM block of at most MAX_PEM_BLOCK.

    Written as a search from each BEGIN over a bounded stretch: a file of
    BEGIN lines with no END must not cost more than its length.
    """
    line, counted, at = 1, 0, 0
    absent: dict[str, int] = {}  # label -> how far its END marker is known not to start
    last = text.rfind("-----END ")
    while True:
        match = _PEM_BEGIN.search(text, at)
        if match is None or match.end() > last:
            return
        closing = f"-----END {match[1]}-----"
        limit = match.end() + MAX_PEM_BLOCK + len(closing)
        end = text.find(closing, max(match.end(), absent.get(match[1], 0)), limit)
        if end == -1:
            absent[match[1]] = limit - len(closing) + 1
            at = match.end()
            continue
        line += text.count("\n", counted, match.start())
        counted = match.start()
        at = end + len(closing)
        yield match[1], text[match.end() : end], text[match.start() : at], line


def pem_hits(text: str, catalog: Catalog, rules: RuleSet) -> Iterator[Hit]:
    for label, body, whole, line in _pem_blocks(text):
        block = whole.encode("ascii", "replace")

        if label == "CERTIFICATE":
            yield from _certificate_hits(body, line, catalog)
            continue
        if label == "DH PARAMETERS":
            algorithm = rules.lookup("dh")
            yield Hit(
                "Diffie-Hellman parameters",
                Role.KEY_EXCHANGE,
                algorithm.rating if algorithm else None,
                line,
                rule="pem-dh",
            )
            continue
        if not label.endswith(("PRIVATE KEY", "PUBLIC KEY")):
            continue

        private = label.endswith("PRIVATE KEY")
        key_type = _HEADER_TYPES.get(label, "")
        if label == "OPENSSH PRIVATE KEY":
            try:
                raw = base64.b64decode("".join(body.split()), validate=False)
            except (binascii.Error, ValueError):
                raw = b""
            key_type = next((name for marker, name in _OPENSSH_TYPES if marker in raw), "")
        elif "ENCRYPTED" not in label and "ENCRYPTED" not in body[:200]:
            try:
                key: object = (
                    serialization.load_pem_private_key(block, password=None)
                    if private
                    else serialization.load_pem_public_key(block)
                )
                key_type = _key_type(key)
            except (ValueError, TypeError, UnsupportedAlgorithm):
                pass
            finally:
                key = None

        kind = "Private key" if private else "Public key"
        note = "A private key is stored in the repository. " if private else ""
        if not key_type:
            yield Hit(
                f"{kind}: type not readable (encrypted or unsupported)",
                Role.PUBLIC_KEY,
                None,
                line,
                rule="pem-key",
                details={"note": note},
            )
            continue
        algorithm = rules.lookup(key_type.split()[0])
        rating = _sized(algorithm.rating if algorithm else None, key_type)
        role = role_for("auto", algorithm.kind) if algorithm else Role.PUBLIC_KEY
        yield Hit(f"{kind}: {key_type}", role, rating, line, rule="pem-key", details={"note": note})


def _certificate_hits(body: str, line: int, catalog: Catalog) -> Iterator[Hit]:
    try:
        der = base64.b64decode("".join(body.split()), validate=False)
    except (binascii.Error, ValueError):
        return
    info = describe_certificate(der, 0)
    if info is None:
        return
    details = {"subject": info["subject"], "not_after": info["not_after"]}
    matched = catalog.x509_public_key(info["public_key_oid"])
    if matched is None:
        yield Hit(
            f"Certificate public key: OID {info['public_key_oid']}",
            Role.AUTHENTICATION,
            None,
            line,
            rule="pem-certificate",
            details=details,
        )
    else:
        name, rating = matched
        size = info["curve"] or info["key_bits"]
        yield Hit(
            f"Certificate public key: {name}{f' {size}' if size else ''}",
            Role.AUTHENTICATION,
            _size_adjusted(rating, info),
            line,
            rule="pem-certificate",
            details=details,
        )
    if info["self_signed"]:
        return
    signed = catalog.x509_signature(info["signature_oid"])
    yield Hit(
        f"Certificate signature: {signed[0] if signed else 'OID ' + info['signature_oid']}",
        Role.AUTHENTICATION,
        signed[1] if signed else None,
        line,
        rule="pem-certificate",
        details=details,
    )


# -- dependency manifests -----------------------------------------------------------


def declared_libraries(file_name: str, text: str, rules: RuleSet) -> list[str]:
    """Crypto libraries a manifest declares. Matching is by name only."""
    key = "requirements.txt" if re.fullmatch(r"requirements[\w.-]*\.txt", file_name) else file_name
    known = rules.libraries.get(key)
    if not known:
        return []
    lowered = text.lower()
    found = []
    for library in known:
        if re.search(rf"(?<![\w-]){re.escape(library)}(?![\w])", lowered):
            found.append(library)
    return found
