"""Parsing of scan targets given on the command line or in a targets file."""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass

# protocol -> default port, and the URL schemes that select it
_SCHEMES: dict[str, tuple[str, int]] = {
    "ssh": ("ssh", 22),
    "tls": ("tls", 443),
    "https": ("tls", 443),
    "smtps": ("tls", 465),
    "imaps": ("tls", 993),
    "pop3s": ("tls", 995),
    "ldaps": ("tls", 636),
    # Plain-text protocols upgraded to TLS with STARTTLS.
    "smtp": ("smtp", 25),
    "imap": ("imap", 143),
    "pop3": ("pop3", 110),
}
# Ports that imply a protocol when no scheme is given. On any other port the
# protocol is detected by connecting (see demaratus.probes.detect).
_SSH_PORTS = frozenset({22, 2222})
_TLS_PORTS = frozenset({443, 465, 636, 853, 993, 995, 8443})
_STARTTLS_PORTS = {25: "smtp", 587: "smtp", 143: "imap", 110: "pop3"}
AUTO = "auto"

_HOSTNAME = re.compile(
    r"(?=.{1,253}\Z)[A-Za-z0-9_]([A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?"
    r"(\.[A-Za-z0-9_]([A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?)*\.?"
)
# Not host names: a wrong IPv4 address (256.1.1.1) and the short and hex number
# forms (127.1, 0x7f.0.0.1) that the system resolver would quietly accept.
_NUMERIC = re.compile(r"(.*\.)?(\d+|0[xX][0-9A-Fa-f]*)\.?")
_TARGET = re.compile(
    r"(?:(?P<scheme>[A-Za-z][A-Za-z0-9+.-]*)://)?"
    r"(?:\[(?P<v6>[0-9A-Fa-f:.]+)\]|(?P<host>[^\[\]:/@\s]+))"
    r"(?::(?P<port>\d{1,5}))?/?"
)


class TargetError(ValueError):
    """A target string could not be understood."""


@dataclass(frozen=True)
class Target:
    host: str
    port: int
    protocol: str

    @property
    def is_ip(self) -> bool:
        try:
            ipaddress.ip_address(self.host)
        except ValueError:
            return False
        return True

    def __str__(self) -> str:
        host = f"[{self.host}]" if ":" in self.host else self.host
        return f"{self.protocol}://{host}:{self.port}"


def parse_target(text: str) -> Target:
    """Parse ``[scheme://]host[:port]``.

    Accepted schemes are ``ssh``, ``tls``, ``https``, ``smtps``, ``imaps``,
    ``pop3s``, ``ldaps`` and, for STARTTLS, ``smtp``, ``imap`` and ``pop3``.
    Without a scheme the
    protocol is chosen from well-known ports (22 is SSH, 443 is TLS, ...) and
    is otherwise left as ``auto`` to be detected when scanning. Without a port
    the scheme's default is used, and a bare host means TLS on 443 (callers
    that take targets from a person search a bare host's ports instead: see
    ``demaratus.discover.resolve_targets``). IPv6 addresses go in square
    brackets.
    """
    text = text.strip()
    match = _TARGET.fullmatch(text)
    if not match:
        raise TargetError(f"cannot parse target {text!r}; expected [scheme://]host[:port]")

    host = (match["v6"] or match["host"]).lower()
    if match["v6"]:
        try:
            host = str(ipaddress.IPv6Address(host))
        except ValueError as exc:
            raise TargetError(f"invalid IPv6 address in {text!r}") from exc
    elif not _is_ipv4(host) and (not _HOSTNAME.fullmatch(host) or _NUMERIC.fullmatch(host)):
        raise TargetError(f"invalid host name in {text!r}")

    port = int(match["port"]) if match["port"] else None
    if port is not None and not 1 <= port <= 65535:
        raise TargetError(f"port out of range in {text!r}")

    scheme = match["scheme"]
    if scheme is not None:
        try:
            protocol, default_port = _SCHEMES[scheme.lower()]
        except KeyError:
            known = ", ".join(sorted(_SCHEMES))
            raise TargetError(f"unsupported scheme {scheme!r} in {text!r}; use {known}") from None
        return Target(host, port or default_port, protocol)

    if port is None:
        return Target(host, 443, "tls")
    if port in _SSH_PORTS:
        return Target(host, port, "ssh")
    if port in _STARTTLS_PORTS:
        return Target(host, port, _STARTTLS_PORTS[port])
    return Target(host, port, "tls" if port in _TLS_PORTS else AUTO)


def is_bare_host(text: str) -> bool:
    """True if ``text`` is a host with no scheme and no port, such as ``example.com``."""
    match = _TARGET.fullmatch(text.strip())
    return match is not None and match["scheme"] is None and match["port"] is None


def _is_ipv4(host: str) -> bool:
    try:
        ipaddress.IPv4Address(host)
    except ValueError:
        return False
    return True
