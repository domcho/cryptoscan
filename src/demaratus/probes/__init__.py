"""Network probes. Each probe performs handshakes only: no logins, no payloads."""

from __future__ import annotations

from collections.abc import Callable

from demaratus.catalog import Catalog
from demaratus.models import EndpointResult
from demaratus.probes.net import Dialer
from demaratus.probes.ssh import scan_ssh
from demaratus.probes.starttls import STARTTLS
from demaratus.probes.target import Target
from demaratus.probes.tls import scan_tls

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
