"""Loads and validates the algorithm catalogue shipped in ``catalog/data``.

The catalogue is plain YAML so that classifications can be reviewed and
extended without touching probe code. Everything is validated at load time; a
malformed catalogue fails loudly rather than silently mis-classifying.
"""

from __future__ import annotations

import dataclasses
import re
from collections.abc import Collection
from dataclasses import dataclass
from functools import lru_cache
from importlib import resources
from typing import Any

import yaml

from cryptoscan.models import ClassicalStatus, PQStatus, Rating, Role
from cryptoscan.policy import CURVES

__all__ = ["Catalog", "CatalogError", "ClientProfile", "TLSGroup", "facts", "load_catalog"]

_CATALOG_PQ = {PQStatus.VULNERABLE, PQStatus.HYBRID, PQStatus.PQC, PQStatus.SAFE, PQStatus.REDUCED}
_CATALOG_CLASSICAL = {ClassicalStatus.OK, ClassicalStatus.WEAK, ClassicalStatus.BROKEN}

_SSH_SECTIONS = {
    Role.KEY_EXCHANGE: "key_exchange",
    Role.AUTHENTICATION: "host_key",
    Role.ENCRYPTION: "encryption",
    Role.INTEGRITY: "integrity",
}


class CatalogError(ValueError):
    """The catalogue data is malformed."""


@dataclass(frozen=True)
class TLSGroup:
    id: int
    name: str
    rating: Rating
    tls13: bool


@dataclass(frozen=True)
class ClientProfile:
    id: str
    label: str
    key_exchange: tuple[str, ...]


@dataclass(frozen=True)
class _StrictKex:
    marker: str
    ciphers: tuple[re.Pattern[str], ...]
    ciphers_with_mac: tuple[re.Pattern[str], ...]
    mac: re.Pattern[str]
    note: str


@dataclass(frozen=True)
class _OidRule:
    oid: str | None
    prefix: str | None
    low: int
    high: int
    name: str
    rating: Rating

    def matches(self, dotted: str) -> bool:
        if self.oid is not None:
            return dotted == self.oid
        assert self.prefix is not None
        if not dotted.startswith(self.prefix):
            return False
        tail = dotted[len(self.prefix) :]
        return tail.isdigit() and self.low <= int(tail) <= self.high


def _rating(entry: dict[str, Any], where: str) -> Rating:
    try:
        pq = PQStatus(entry["pq"])
        classical = ClassicalStatus(entry["classical"])
    except (KeyError, ValueError) as exc:
        raise CatalogError(f"{where}: missing or invalid pq/classical value ({exc})") from exc
    if pq not in _CATALOG_PQ or classical not in _CATALOG_CLASSICAL:
        raise CatalogError(f"{where}: pq/classical value not allowed in the catalogue")
    return Rating(
        pq,
        classical,
        str(entry.get("family", "")),
        str(entry.get("note", "")),
        *facts(entry, where),
    )


def facts(entry: dict[str, Any], where: str) -> tuple[str, int]:
    """The ``curve`` and ``bits`` of an entry, for the policy to judge."""
    curve, bits = entry.get("curve", ""), entry.get("bits", 0)
    if not isinstance(curve, str) or not isinstance(bits, int) or isinstance(bits, bool):
        raise CatalogError(f"{where}: 'curve' must be a name and 'bits' a number")
    if curve and curve != "other" and curve not in CURVES:
        raise CatalogError(f"{where}: unknown curve {curve!r}")
    if bits < 0:
        raise CatalogError(f"{where}: 'bits' must not be negative")
    return curve, bits


def _load_yaml(name: str) -> dict[str, Any]:
    text = resources.files("cryptoscan.catalog").joinpath("data", name).read_text(encoding="utf-8")
    data = yaml.safe_load(text)
    if not isinstance(data, dict):
        raise CatalogError(f"{name}: top level must be a mapping")
    return data


class Catalog:
    """Read-only view of the algorithm catalogue."""

    def __init__(self, ssh: dict[str, Any], tls: dict[str, Any], x509: dict[str, Any]) -> None:
        self._init_ssh(ssh)
        self._init_tls(tls)
        self._init_x509(x509)

    # -- SSH ---------------------------------------------------------------

    def _init_ssh(self, data: dict[str, Any]) -> None:
        self.ssh_markers: frozenset[str] = frozenset(data.get("markers", []))
        self._ssh_exact: dict[Role, dict[str, Rating]] = {}
        self._ssh_patterns: dict[Role, list[tuple[re.Pattern[str], Rating]]] = {}
        for role, section in _SSH_SECTIONS.items():
            exact: dict[str, Rating] = {}
            patterns: list[tuple[re.Pattern[str], Rating]] = []
            for i, entry in enumerate(data.get(section, [])):
                where = f"ssh.yaml {section}[{i}]"
                rating = _rating(entry, where)
                if "name" in entry:
                    if entry["name"] in exact:
                        raise CatalogError(f"{where}: duplicate name {entry['name']!r}")
                    exact[entry["name"]] = rating
                elif "pattern" in entry:
                    try:
                        patterns.append((re.compile(entry["pattern"]), rating))
                    except re.error as exc:
                        raise CatalogError(f"{where}: bad pattern ({exc})") from exc
                else:
                    raise CatalogError(f"{where}: needs 'name' or 'pattern'")
            self._ssh_exact[role] = exact
            self._ssh_patterns[role] = patterns

        self._strict_kex: _StrictKex | None = None
        strict = data.get("strict_kex")
        if strict is not None:
            try:
                self._strict_kex = _StrictKex(
                    marker=str(strict["marker"]),
                    ciphers=tuple(re.compile(p) for p in strict["ciphers"]),
                    ciphers_with_mac=tuple(re.compile(p) for p in strict["ciphers_with_mac"]),
                    mac=re.compile(strict["mac"]),
                    note=" ".join(str(strict["note"]).split()),
                )
            except (KeyError, TypeError) as exc:
                raise CatalogError(f"ssh.yaml strict_kex: missing or malformed {exc}") from exc
            except re.error as exc:
                raise CatalogError(f"ssh.yaml strict_kex: bad pattern ({exc})") from exc

        profiles = []
        for i, entry in enumerate(data.get("client_profiles", [])):
            try:
                profiles.append(
                    ClientProfile(entry["id"], entry["label"], tuple(entry["key_exchange"]))
                )
            except KeyError as exc:
                raise CatalogError(f"ssh.yaml client_profiles[{i}]: missing {exc}") from exc
        self.ssh_client_profiles: tuple[ClientProfile, ...] = tuple(profiles)

    def ssh(self, role: Role, name: str) -> Rating | None:
        """Classify an SSH algorithm name, or None if it is not catalogued."""
        exact = self._ssh_exact[role].get(name)
        if exact is not None:
            return exact
        for pattern, rating in self._ssh_patterns[role]:
            if pattern.fullmatch(name):
                return rating
        return None

    def ssh_cipher(
        self, name: str, key_exchange: Collection[str], macs: Collection[str]
    ) -> Rating | None:
        """Classify an SSH cipher, given what else the server offers (see ``strict_kex``)."""
        rating = self.ssh(Role.ENCRYPTION, name)
        rule = self._strict_kex
        if rating is None or rule is None or rule.marker in key_exchange:
            return rating
        exposed = any(p.fullmatch(name) for p in rule.ciphers) or (
            any(p.fullmatch(name) for p in rule.ciphers_with_mac)
            and any(rule.mac.fullmatch(mac) for mac in macs)
        )
        if not exposed:
            return rating
        classical = rating.classical
        if classical is ClassicalStatus.OK:
            classical = ClassicalStatus.WEAK
        note = f"{rating.note} {rule.note}".strip()
        return dataclasses.replace(rating, classical=classical, note=note)

    # -- TLS ---------------------------------------------------------------

    def _init_tls(self, data: dict[str, Any]) -> None:
        groups: dict[int, TLSGroup] = {}
        for i, entry in enumerate(data.get("groups", [])):
            where = f"tls.yaml groups[{i}]"
            gid = _code_point(entry, where)
            if gid in groups:
                raise CatalogError(f"{where}: duplicate id 0x{gid:04X}")
            groups[gid] = TLSGroup(
                gid, str(entry["name"]), _rating(entry, where), bool(entry.get("tls13", True))
            )
        self.tls_groups: dict[int, TLSGroup] = groups

        self.tls13_suites: dict[int, str] = _id_names(data, "cipher_suites_tls13")
        self.legacy_suites: dict[int, str] = _id_names(data, "cipher_suites_legacy")
        self.signature_schemes: dict[int, tuple[str, Rating]] = {}
        for i, entry in enumerate(data.get("signature_schemes", [])):
            where = f"tls.yaml signature_schemes[{i}]"
            self.signature_schemes[_code_point(entry, where)] = (
                str(entry["name"]),
                _rating(entry, where),
            )

        self._components: dict[Role, dict[str, Rating]] = {}
        component_data = data.get("components", {})
        for role in (Role.KEY_EXCHANGE, Role.AUTHENTICATION, Role.ENCRYPTION, Role.INTEGRITY):
            self._components[role] = {
                str(name): _rating(entry, f"tls.yaml components.{role.value}.{name}")
                for name, entry in component_data.get(role.value, {}).items()
            }

        self.tls_versions: dict[int, tuple[str, Rating]] = {}
        for i, entry in enumerate(data.get("protocol_versions", [])):
            where = f"tls.yaml protocol_versions[{i}]"
            rating = _rating(entry, where)
            self.tls_versions[_code_point(entry, where)] = (str(entry["name"]), rating)

        for suite_id, name in self.legacy_suites.items():
            for role, part in self.split_legacy_suite(name).items():
                if part not in self._components[role]:
                    raise CatalogError(
                        f"tls.yaml cipher suite 0x{suite_id:04X} {name}: "
                        f"no components.{role.value} entry for {part!r}"
                    )

    @staticmethod
    def split_legacy_suite(name: str) -> dict[Role, str]:
        """Split ``TLS_<kx>[_<auth>]_WITH_<enc>[_<mac>]`` into its parts."""
        if not name.startswith("TLS_") or "_WITH_" not in name:
            raise CatalogError(f"cipher suite name {name!r} is not in TLS_*_WITH_* form")
        head, rest = name[4:].split("_WITH_", 1)
        key_exchange, _, auth = head.partition("_")
        if not auth:  # TLS_RSA_WITH_*: RSA does both jobs
            auth = key_exchange
        if any(marker in rest for marker in ("GCM", "CCM", "POLY1305")):
            encryption = re.sub(r"_SHA(256|384)$", "", rest)
            integrity = "AEAD"
        else:
            encryption, _, integrity = rest.rpartition("_")
        return {
            Role.KEY_EXCHANGE: key_exchange,
            Role.AUTHENTICATION: auth,
            Role.ENCRYPTION: encryption,
            Role.INTEGRITY: integrity,
        }

    def legacy_suite_components(self, name: str) -> dict[Role, tuple[str, Rating]]:
        return {
            role: (part, self._components[role][part])
            for role, part in self.split_legacy_suite(name).items()
        }

    def tls13_suite_encryption(self, name: str) -> tuple[str, Rating]:
        """Rating of the AEAD in a TLS 1.3 suite name such as TLS_AES_128_GCM_SHA256."""
        part = re.sub(r"_SHA(256|384)$", "", name.removeprefix("TLS_"))
        rating = self._components[Role.ENCRYPTION].get(part)
        if rating is None:
            raise CatalogError(f"tls.yaml: no components.encryption entry for {part!r}")
        return part, rating

    # -- X.509 -------------------------------------------------------------

    def _init_x509(self, data: dict[str, Any]) -> None:
        self._public_keys = _oid_rules(data, "public_keys")
        self._signatures = _oid_rules(data, "signatures")

    def x509_public_key(self, dotted_oid: str) -> tuple[str, Rating] | None:
        return _match_oid(self._public_keys, dotted_oid)

    def x509_signature(self, dotted_oid: str) -> tuple[str, Rating] | None:
        return _match_oid(self._signatures, dotted_oid)


def _code_point(entry: dict[str, Any], where: str) -> int:
    value = entry.get("id")
    if not isinstance(value, int) or isinstance(value, bool) or not 0 <= value <= 0xFFFF:
        raise CatalogError(f"{where}: 'id' must be a 16-bit integer")
    return value


def _id_names(data: dict[str, Any], section: str) -> dict[int, str]:
    out: dict[int, str] = {}
    for i, entry in enumerate(data.get(section, [])):
        where = f"tls.yaml {section}[{i}]"
        code = _code_point(entry, where)
        if code in out:
            raise CatalogError(f"{where}: duplicate id 0x{code:04X}")
        out[code] = str(entry["name"])
    return out


def _oid_rules(data: dict[str, Any], section: str) -> list[_OidRule]:
    rules = []
    for i, entry in enumerate(data.get(section, [])):
        where = f"x509.yaml {section}[{i}]"
        rating = _rating(entry, where)
        if "oid" in entry:
            rules.append(_OidRule(str(entry["oid"]), None, 0, 0, str(entry["name"]), rating))
        elif "oid_prefix" in entry and "oid_range" in entry:
            low, high = entry["oid_range"]
            rules.append(
                _OidRule(
                    None, str(entry["oid_prefix"]), int(low), int(high), str(entry["name"]), rating
                )
            )
        else:
            raise CatalogError(f"{where}: needs 'oid' or 'oid_prefix' with 'oid_range'")
    return rules


def _match_oid(rules: list[_OidRule], dotted: str) -> tuple[str, Rating] | None:
    for rule in rules:
        if rule.matches(dotted):
            return rule.name, rule.rating
    return None


@lru_cache(maxsize=1)
def load_catalog() -> Catalog:
    """Load the built-in catalogue (cached)."""
    return Catalog(_load_yaml("ssh.yaml"), _load_yaml("tls.yaml"), _load_yaml("x509.yaml"))
