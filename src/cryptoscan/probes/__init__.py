"""Network probes. Each probe performs handshakes only: no logins, no payloads."""

from __future__ import annotations

from collections.abc import Callable

from cryptoscan.catalog import Catalog
from cryptoscan.models import EndpointResult
from cryptoscan.probes.net import Dialer
from cryptoscan.probes.ssh import scan_ssh
from cryptoscan.probes.starttls import STARTTLS
from cryptoscan.probes.target import Target
from cryptoscan.probes.tls import scan_tls

Probe = Callable[[Target, Dialer, Catalog], EndpointResult]

# Registry of probes by protocol name. New protocols register here.
PROBES: dict[str, Probe] = {
    "ssh": scan_ssh,
    "tls": scan_tls,
}


def _with_starttls(protocol: str) -> Probe:
    def probe(target: Target, dialer: Dialer, catalog: Catalog) -> EndpointResult:
        dialer.prepare = STARTTLS[protocol]
        return scan_tls(target, dialer, catalog)

    return probe


PROBES.update({name: _with_starttls(name) for name in STARTTLS})

__all__ = ["PROBES", "Dialer", "Probe", "Target"]
