"""Finds scannable services on a host or a small network (for example a /24).

A target such as ``192.168.1.0/24`` or ``192.168.1.10-50`` is expanded to its
addresses, and each address is tried on a short list of ports with one plain
TCP connection that is closed at once. Open ports become scan targets. A host
given with no scheme and no port (``192.168.1.10``, ``example.com``) is tried
on the same ports.
"""

from __future__ import annotations

import ipaddress
import re
import socket
import threading
from collections.abc import Callable, Sequence
from concurrent.futures import ThreadPoolExecutor
from itertools import count

from demaratus.probes.target import Target, TargetError, is_bare_host, parse_target

# SSH, HTTPS and its usual alternates, mail (direct TLS and STARTTLS), LDAPS, DNS over TLS.
DEFAULT_PORTS = (22, 25, 110, 143, 443, 465, 587, 636, 853, 993, 995, 2222, 4443, 8443, 9443)
DEFAULT_MAX_HOSTS = 1024
NOTHING_OPEN = (
    "nothing to scan: nothing answered on the ports tried. "
    "If the service uses another port, give it as host:port"
)

_RANGE = re.compile(r"(\d{1,3}\.\d{1,3}\.\d{1,3})\.(\d{1,3})-(\d{1,3})")


def is_network(text: str) -> bool:
    """True if ``text`` names several addresses rather than one endpoint."""
    text = text.strip()
    return bool(_RANGE.fullmatch(text)) or ("/" in text.rstrip("/") and "://" not in text)


def expand_network(text: str, max_hosts: int = DEFAULT_MAX_HOSTS) -> list[str]:
    """Addresses of a CIDR block (``10.0.0.0/24``) or last-octet range (``10.0.0.5-20``)."""
    text = text.strip()
    match = _RANGE.fullmatch(text)
    if match:
        low, high = int(match[2]), int(match[3])
        if not low <= high <= 255:
            raise TargetError(f"invalid address range {text!r}")
        try:
            hosts = [str(ipaddress.IPv4Address(f"{match[1]}.{n}")) for n in range(low, high + 1)]
        except ValueError as exc:
            raise TargetError(f"invalid address range {text!r}") from exc
    else:
        try:
            network = ipaddress.ip_network(text, strict=False)
        except ValueError as exc:
            raise TargetError(f"invalid network {text!r}; expected e.g. 192.168.1.0/24") from exc
        if network.num_addresses > max_hosts + 2:
            raise TargetError(
                f"{text} has {network.num_addresses} addresses; the limit is {max_hosts}"
            )
        hosts = [str(address) for address in network.hosts()]
    if len(hosts) > max_hosts:
        raise TargetError(f"{text} has {len(hosts)} addresses; the limit is {max_hosts}")
    return hosts


def parse_ports(text: str) -> tuple[int, ...]:
    """Parse ``"22,443,8000-8010"``."""
    ports: list[int] = []
    for part in text.replace(" ", "").split(","):
        if not part:
            continue
        low, _, high = part.partition("-")
        try:
            first, last = int(low), int(high or low)
        except ValueError as exc:
            raise TargetError(f"invalid port {part!r}") from exc
        if not 1 <= first <= last <= 65535:
            raise TargetError(f"invalid port {part!r}")
        ports.extend(range(first, last + 1))
    if not ports:
        raise TargetError("no ports given")
    if len(ports) > 1024:
        raise TargetError("more than 1024 ports; this tool is not a general port scanner")
    return tuple(dict.fromkeys(ports))


def discover(
    hosts: Sequence[str],
    ports: Sequence[int] = DEFAULT_PORTS,
    *,
    timeout: float = 1.0,
    workers: int = 64,
    on_open: Callable[[Target], None] | None = None,
    on_progress: Callable[[int, int], None] | None = None,
) -> list[Target]:
    """Return a target for every (host, port) that accepts a TCP connection."""
    pairs = [(host, port) for host in hosts for port in ports]
    checked = count(1)
    progress = threading.Lock()  # keeps the counts in order across the workers

    def check(pair: tuple[str, int]) -> Target | None:
        host, port = pair
        try:
            socket.create_connection((host, port), timeout=timeout).close()
        except OSError:
            return None
        finally:
            if on_progress is not None:
                with progress:
                    on_progress(next(checked), len(pairs))
        target = parse_target(f"[{host}]:{port}" if ":" in host else f"{host}:{port}")
        if on_open is not None:
            on_open(target)
        return target

    with ThreadPoolExecutor(max_workers=max(1, workers)) as pool:
        return [target for target in pool.map(check, pairs) if target is not None]


def resolve_targets(
    specs: Sequence[str],
    ports: Sequence[int] = DEFAULT_PORTS,
    *,
    max_hosts: int = DEFAULT_MAX_HOSTS,
    timeout: float = 1.0,
    on_open: Callable[[Target], None] | None = None,
    on_progress: Callable[[int, int], None] | None = None,
    on_silent: Callable[[str], None] | None = None,
) -> list[Target]:
    """Turn a mix of endpoints, hosts and networks into a de-duplicated list of targets.

    An endpoint (a scheme, a port or both) is taken as given. A host with
    neither, and every address of a network, is searched on ``ports``.
    ``on_silent`` is called with each host named by itself on which no port
    was open.
    """
    targets: list[Target] = []
    hosts: list[str] = []  # the addresses of networks
    named: list[str] = []  # hosts given with no scheme and no port
    for spec in specs:
        if is_network(spec):
            hosts += expand_network(spec, max_hosts)
            continue
        target = parse_target(spec)
        if is_bare_host(spec):
            named.append(target.host)
        else:
            targets.append(target)
    hosts = list(dict.fromkeys(hosts))
    if len(hosts) > max_hosts:
        raise TargetError(f"{len(hosts)} addresses to search; the limit is {max_hosts}")
    search = list(dict.fromkeys(named + hosts))
    if search:
        found = discover(search, ports, timeout=timeout, on_open=on_open, on_progress=on_progress)
        targets += found
        if on_silent is not None:
            answered = {target.host for target in found}
            for host in dict.fromkeys(named):
                if host not in answered:
                    on_silent(host)
    return list(dict.fromkeys(targets))
