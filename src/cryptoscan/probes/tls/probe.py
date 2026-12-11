"""TLS probe: enumerate everything a server accepts, not just what it prefers.

A single handshake shows only the one combination the server picked for that
client. To find every accepted option the probe repeats a hello, each time
removing what the server chose last, until the server refuses. That yields
the accepted set and the order in which the server picks.

Per endpoint this takes roughly one connection per accepted group and cipher
suite, plus one refusal per list. Connections are paced by the dialer.
"""

from __future__ import annotations

import dataclasses
import time
from collections.abc import Callable
from typing import Any

from cryptoscan.catalog import Catalog
from cryptoscan.classify import QUANTUM_SAFE, key_exchange_verdict, observe, observe_suite
from cryptoscan.models import (
    ClassicalStatus,
    EndpointResult,
    Negotiation,
    PQStatus,
    Rating,
    Role,
)
from cryptoscan.probes.net import ConnectError, Dialer, ProbeError, TimedOut
from cryptoscan.probes.target import Target
from cryptoscan.probes.tls.certs import certificate_observations, describe_certificate
from cryptoscan.probes.tls.handshake13 import (
    SUPPORTED_GROUPS,
    ServerAuthentication,
    read_server_authentication,
)
from cryptoscan.probes.tls.wire import (
    TLS10,
    TLS11,
    TLS12,
    TLS13,
    ReplyKind,
    ServerReply,
    build_client_hello,
    read_server_reply,
)

_LEGACY_VERSIONS = (TLS12, TLS11, TLS10)


class _Scan:
    def __init__(self, target: Target, dialer: Dialer, catalog: Catalog) -> None:
        self.dialer = dialer
        self.catalog = catalog
        self.server_name = None if target.is_ip else target.host.rstrip(".")
        self.signature_schemes = list(catalog.signature_schemes)
        self.answered = False  # has the endpoint ever replied with TLS?
        self.timed_out = False  # did any hello go unanswered until the deadline?

        # Offer post-quantum groups first so that the first pick shows what a
        # post-quantum capable client gets.
        tls13_groups = [g for g in catalog.tls_groups.values() if g.tls13]
        self.tls13_groups = [g.id for g in tls13_groups if g.rating.pq in QUANTUM_SAFE] + [
            g.id for g in tls13_groups if g.rating.pq not in QUANTUM_SAFE
        ]
        self.classical_groups = [
            g.id for g in catalog.tls_groups.values() if g.rating.pq is PQStatus.VULNERABLE
        ]
        self.curves = [
            g.id
            for g in catalog.tls_groups.values()
            if g.rating.pq is PQStatus.VULNERABLE and not g.name.startswith("ffdhe")
        ]

        # Results
        self.groups13: list[int] = []
        self.groups13_server_order = False
        self.suites13: list[int] = []
        self.suites13_server_order = False
        self.legacy_suites: dict[int, list[int]] = {}
        self.legacy_server_order: dict[int, bool] = {}
        self.legacy_curves: list[int] = []
        self.legacy_curves_version: int | None = None
        self.dh_bits: dict[int, int] = {}  # suite id -> prime size
        self.chains: dict[bytes, list[bytes]] = {}  # leaf DER -> chain
        self.legacy_signatures: list[int] = []  # TLS 1.2 ServerKeyExchange signature schemes
        self.auth13: ServerAuthentication | None = None
        self.auth13_error: str | None = None

    # -- one probe -----------------------------------------------------------

    def hello(
        self, version: int, suites: list[int], groups: list[int], *, capture: bool = False
    ) -> ServerReply:
        data = build_client_hello(
            server_name=self.server_name,
            version=version,
            cipher_suites=suites,
            groups=groups,
            signature_schemes=self.signature_schemes,
        )
        try:
            with self.dialer.connect() as conn:
                conn.send(data)
                reply = read_server_reply(
                    conn, key_exchange_of=self._key_exchange_of if capture else None
                )
        except ConnectError:
            raise
        except ProbeError as exc:
            # Many servers answer an unacceptable hello by closing the
            # connection instead of sending an alert. Silence is different:
            # it may be a rate limit, so the result is not called complete.
            self.timed_out = self.timed_out or isinstance(exc, TimedOut)
            return ServerReply(ReplyKind.NO_REPLY)
        if reply.kind is ReplyKind.NOT_TLS:
            raise ProbeError("endpoint did not answer with TLS")
        self.answered = True
        return reply

    def _key_exchange_of(self, suite: int) -> str:
        name = self.catalog.legacy_suites.get(suite)
        if name is None:
            return ""
        return self.catalog.split_legacy_suite(name)[Role.KEY_EXCHANGE]

    # -- enumeration ---------------------------------------------------------

    @staticmethod
    def _enumerate(
        offered: list[int], pick: Callable[[list[int]], int | None], accepted: list[int]
    ) -> None:
        """Repeat ``pick`` over a shrinking offer until the server refuses.

        Choices are appended to ``accepted`` as they are found, so that what
        has been learned survives if the scan is cut short.
        """
        remaining = list(offered)
        while remaining:
            choice = pick(remaining)
            if choice is None or choice not in remaining:
                break
            accepted.append(choice)
            remaining.remove(choice)

    @staticmethod
    def _server_orders(accepted: list[int], pick: Callable[[list[int]], int | None]) -> bool:
        """True if the server picks its own favourite regardless of client order."""
        if len(accepted) < 2:
            return True
        return pick(accepted[::-1]) == accepted[0]

    def run(self) -> None:
        all13 = list(self.catalog.tls13_suites)

        def pick_group13(groups: list[int]) -> int | None:
            reply = self.hello(TLS13, all13, groups)
            if reply.kind is ReplyKind.HELLO_RETRY_REQUEST and reply.version == TLS13:
                return reply.group
            return None

        self._enumerate(self.tls13_groups, pick_group13, self.groups13)
        if self.groups13:
            self.groups13_server_order = self._server_orders(self.groups13, pick_group13)
            group = [self.groups13[0]]

            def pick_suite13(suites: list[int]) -> int | None:
                reply = self.hello(TLS13, suites, group)
                if reply.kind is ReplyKind.HELLO_RETRY_REQUEST and reply.version == TLS13:
                    return reply.cipher_suite
                return None

            self._enumerate(all13, pick_suite13, self.suites13)
            self.suites13_server_order = self._server_orders(self.suites13, pick_suite13)
            self._read_tls13_authentication()

        for version in _LEGACY_VERSIONS:

            def pick_legacy(suites: list[int], version: int = version) -> int | None:
                reply = self.hello(version, suites, self.classical_groups, capture=True)
                if reply.kind is not ReplyKind.SERVER_HELLO or reply.version != version:
                    return None
                self._remember(reply)
                return reply.cipher_suite

            accepted: list[int] = []
            try:
                self._enumerate(list(self.catalog.legacy_suites), pick_legacy, accepted)
            finally:
                if accepted:
                    self.legacy_suites[version] = accepted
                    self.legacy_server_order.setdefault(version, False)
            if accepted:
                self.legacy_server_order[version] = self._server_orders(accepted, pick_legacy)

        self._enumerate_legacy_curves()

    def _read_tls13_authentication(self) -> None:
        """Complete one TLS 1.3 key exchange to see the certificate and signature scheme."""
        group = next((g for g in self.groups13 if g in SUPPORTED_GROUPS), None)
        if group is None or not self.suites13:
            self.auth13_error = "none of the accepted groups is implemented by CryptoScan"
            return
        try:
            self.auth13 = read_server_authentication(
                self.dialer,
                server_name=self.server_name,
                group=group,
                cipher_suites=self.suites13,
                signature_schemes=self.signature_schemes,
            )
        except ConnectError:
            raise
        except ProbeError as exc:
            self.auth13_error = str(exc)
            return
        if self.auth13.certificates:
            self.chains.setdefault(self.auth13.certificates[0], self.auth13.certificates)

    def _remember(self, reply: ServerReply) -> None:
        if reply.certificates:
            self.chains.setdefault(reply.certificates[0], reply.certificates)
        if reply.signature_scheme and reply.signature_scheme not in self.legacy_signatures:
            self.legacy_signatures.append(reply.signature_scheme)
        if reply.dh_bits and reply.cipher_suite is not None:
            self.dh_bits[reply.cipher_suite] = reply.dh_bits

    def _enumerate_legacy_curves(self) -> None:
        for version in _LEGACY_VERSIONS:
            ecdhe = [
                s
                for s in self.legacy_suites.get(version, [])
                if self._key_exchange_of(s) == "ECDHE"
            ]
            if not ecdhe:
                continue

            def pick_curve(
                groups: list[int], version: int = version, ecdhe: list[int] = ecdhe
            ) -> int | None:
                reply = self.hello(version, ecdhe, groups, capture=True)
                if reply.kind is not ReplyKind.SERVER_HELLO or reply.version != version:
                    return None
                return reply.group

            self.legacy_curves_version = version
            self._enumerate(self.curves, pick_curve, self.legacy_curves)
            return  # curves are a server-wide setting; the highest legacy version is enough


_GROUP13 = "TLS 1.3 key exchange group"


def scan_tls(target: Target, dialer: Dialer, catalog: Catalog) -> EndpointResult:
    result = EndpointResult(str(target), target.host, target.port, target.protocol)
    started = time.monotonic()
    scan = _Scan(target, dialer, catalog)
    try:
        result.address = dialer.resolve()
        scan.run()
    except ProbeError as exc:
        if scan.answered:
            result.complete = False
            result.notes.append(f"Scan stopped early ({exc}); results may be incomplete.")
        else:
            result.error = str(exc)
    result.address = dialer.address or result.address
    if scan.answered and scan.timed_out and result.complete:
        result.complete = False
        result.notes.append(
            "The endpoint stopped answering some connections; results may be incomplete."
        )
    if scan.answered and not (scan.groups13 or scan.legacy_suites):
        result.error = result.error or (
            "endpoint speaks TLS but accepted none of the offered versions and cipher suites"
        )
    if scan.groups13 or scan.legacy_suites:
        result.reachable = True
        _report(result, scan, catalog)
    elif result.error is None:
        result.error = "no TLS response"
    result.connections = dialer.connections
    result.duration_s = round(time.monotonic() - started, 3)
    return result


def _report(result: EndpointResult, scan: _Scan, catalog: Catalog) -> None:
    add = result.observations.append
    versions = ([TLS13] if scan.groups13 else []) + list(scan.legacy_suites)

    for version in versions:
        name, rating = catalog.tls_versions[version]
        add(observe(Role.PROTOCOL, name, "TLS protocol version", rating))

    for rank, group_id in enumerate(scan.groups13, 1):
        group = catalog.tls_groups[group_id]
        add(
            observe(
                Role.KEY_EXCHANGE,
                group.name,
                _GROUP13,
                group.rating,
                preference=rank if scan.groups13_server_order else None,
                details={"id": f"0x{group_id:04X}"},
            )
        )
    if len(scan.groups13) > 1 and not scan.groups13_server_order:
        result.notes.append(
            "The server follows the client's order for TLS 1.3 groups, so no server "
            "preference is shown; the client decides which accepted group is used."
        )

    for rank, suite_id in enumerate(scan.suites13, 1):
        name = catalog.tls13_suites[suite_id]
        _, rating = catalog.tls13_suite_encryption(name)
        add(
            observe(
                Role.ENCRYPTION,
                name,
                "TLS 1.3 cipher suite",
                rating,
                preference=rank if scan.suites13_server_order else None,
                details={"id": f"0x{suite_id:04X}"},
            )
        )

    for version, suites in scan.legacy_suites.items():
        version_name = catalog.tls_versions[version][0]
        for rank, suite_id in enumerate(suites, 1):
            name = catalog.legacy_suites[suite_id]
            components = catalog.legacy_suite_components(name)
            details: dict[str, Any] = {"id": f"0x{suite_id:04X}"}
            bits = scan.dh_bits.get(suite_id)
            if bits:
                details["dh_bits"] = bits
                part, rating = components[Role.KEY_EXCHANGE]
                components[Role.KEY_EXCHANGE] = (part, _dh_adjusted(rating, bits))
            add(
                observe_suite(
                    name,
                    f"{version_name} cipher suite",
                    components,
                    preference=rank if scan.legacy_server_order[version] else None,
                    details=details,
                )
            )

    if scan.legacy_curves_version is not None:
        version_name = catalog.tls_versions[scan.legacy_curves_version][0]
        for group_id in scan.legacy_curves:
            group = catalog.tls_groups[group_id]
            add(
                observe(
                    Role.KEY_EXCHANGE,
                    group.name,
                    f"{version_name} ECDHE curve",
                    group.rating,
                    details={"id": f"0x{group_id:04X}"},
                )
            )

    _report_certificates(result, scan, catalog)
    _report_posture(result, scan, catalog)


def _report_certificates(result: EndpointResult, scan: _Scan, catalog: Catalog) -> None:
    add = result.observations.append

    def add_signature(scheme: int, context: str, *, tls13: bool) -> None:
        known = catalog.signature_schemes.get(scheme)
        name = known[0] if known else f"scheme 0x{scheme:04X}"
        rating = known[1] if known else None
        if rating is not None and not tls13 and rating.curve.startswith("p-"):
            # Before TLS 1.3 an ECDSA scheme names only the hash; the curve is
            # the certificate's, which is rated with the certificate.
            rating = dataclasses.replace(rating, curve="", family=rating.family.partition(" P-")[0])
        add(
            observe(
                Role.AUTHENTICATION,
                name,
                context,
                rating,
                details={"id": f"0x{scheme:04X}"},
            )
        )

    if scan.auth13 is not None and scan.auth13.signature_scheme is not None:
        add_signature(scan.auth13.signature_scheme, "TLS 1.3 handshake signature", tls13=True)
    elif scan.groups13:
        result.notes.append(
            "The TLS 1.3 certificate and signature could not be read"
            + (f" ({scan.auth13_error})." if scan.auth13_error else ".")
        )
    for scheme in scan.legacy_signatures:
        add_signature(scheme, "TLS 1.2 handshake signature", tls13=False)

    seen: set[str] = set()
    for chain in scan.chains.values():
        for position, der in enumerate(chain):
            info = describe_certificate(der, position)
            if info is None:
                result.notes.append("A certificate in the chain could not be parsed.")
            elif info["sha256"] not in seen:
                seen.add(info["sha256"])
                result.certificates.append(info)
    result.observations.extend(certificate_observations(result.certificates, catalog))


def _report_posture(result: EndpointResult, scan: _Scan, catalog: Catalog) -> None:
    # As rated by the policy, so that a user's override reaches the verdict too.
    rated = {o.name: o.pq for o in result.observations if o.context == _GROUP13}

    def pq(group_id: int) -> PQStatus:
        return rated[catalog.tls_groups[group_id].name]

    statuses = [pq(g) for g in scan.groups13]
    if scan.legacy_suites:
        statuses.append(PQStatus.VULNERABLE)  # TLS <=1.2 has no post-quantum key exchange
    result.verdict = key_exchange_verdict(statuses)

    def legacy_choice() -> tuple[str | None, PQStatus]:
        for version, suites in scan.legacy_suites.items():  # highest version first
            suite = catalog.legacy_suites[suites[0]]
            return f"{suite} ({catalog.tls_versions[version][0]})", PQStatus.VULNERABLE
        return None, PQStatus.UNKNOWN

    def group_choice(group_ids: list[int]) -> tuple[str | None, PQStatus]:
        if not group_ids:
            return legacy_choice()
        group = catalog.tls_groups[group_ids[0]]
        return f"{group.name} (TLS 1.3)", pq(group_ids[0])

    classical13 = [g for g in scan.groups13 if pq(g) is PQStatus.VULNERABLE]
    for client, (algorithm, status) in (
        # groups13[0] is what the server chose when offered every group, post-quantum first.
        ("Post-quantum capable client (TLS 1.3)", group_choice(scan.groups13)),
        ("TLS 1.3 client without post-quantum support", group_choice(classical13)),
        ("TLS 1.2-only client", legacy_choice()),
    ):
        result.negotiations.append(Negotiation(client, Role.KEY_EXCHANGE, algorithm, status))


def _dh_adjusted(rating: Rating, bits: int) -> Rating:
    if bits <= 1024:
        return dataclasses.replace(
            rating,
            classical=ClassicalStatus.BROKEN,
            note=f"{bits}-bit DH group is breakable today.",
        )
    if bits < 2048:
        return dataclasses.replace(
            rating,
            classical=ClassicalStatus.WEAK,
            note=f"{bits}-bit DH group is below current minimums.",
        )
    return dataclasses.replace(rating, bits=bits)  # rated by the policy
