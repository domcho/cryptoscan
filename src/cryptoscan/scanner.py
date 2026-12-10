"""Runs probes against a list of targets."""

from __future__ import annotations

from collections.abc import Callable, Sequence
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, replace
from datetime import UTC, datetime

from cryptoscan.catalog import Catalog, load_catalog
from cryptoscan.models import EndpointResult
from cryptoscan.probes import PROBES, Dialer, Target
from cryptoscan.probes.detect import detect_protocol
from cryptoscan.probes.net import ProbeError
from cryptoscan.probes.target import AUTO


@dataclass(frozen=True)
class ScanOptions:
    timeout: float = 5.0  # seconds per connection
    delay: float = 0.05  # minimum gap between connections to one endpoint
    max_connections: int = 200  # per endpoint
    workers: int = 4  # endpoints scanned in parallel


def scan_target(
    target: Target, options: ScanOptions | None = None, catalog: Catalog | None = None
) -> EndpointResult:
    """Scan one endpoint. Never raises for network or protocol problems."""
    options = options or ScanOptions()
    catalog = catalog or load_catalog()
    dialer = Dialer(
        target.host,
        target.port,
        timeout=options.timeout,
        delay=options.delay,
        max_connections=options.max_connections,
    )
    scanned_at = datetime.now(UTC).isoformat(timespec="seconds")
    try:
        if target.protocol == AUTO:
            target = replace(target, protocol=detect_protocol(dialer))
        result = PROBES[target.protocol](target, dialer, catalog)
    except ProbeError as exc:
        result = EndpointResult(str(target), target.host, target.port, target.protocol)
        result.error = str(exc)
    except Exception as exc:
        result = EndpointResult(str(target), target.host, target.port, target.protocol)
        result.error = f"internal error: {exc.__class__.__name__}"
    result.scanned_at = scanned_at
    return result


def scan_targets(
    targets: Sequence[Target],
    options: ScanOptions | None = None,
    on_result: Callable[[EndpointResult], None] | None = None,
    on_start: Callable[[Target], None] | None = None,
) -> list[EndpointResult]:
    """Scan several endpoints, a few at a time, returning results in input order."""
    options = options or ScanOptions()
    catalog = load_catalog()

    def run(target: Target) -> EndpointResult:
        if on_start is not None:
            on_start(target)
        result = scan_target(target, options, catalog)
        if on_result is not None:
            on_result(result)
        return result

    with ThreadPoolExecutor(max_workers=max(1, options.workers)) as pool:
        return list(pool.map(run, targets))
