"""Loads and validates the source-code rules shipped in ``code/data/rules.yaml``."""

from __future__ import annotations

import re
from dataclasses import dataclass
from functools import lru_cache
from importlib import resources
from typing import Any

import yaml

from cryptoscan.catalog import CatalogError, facts
from cryptoscan.models import ClassicalStatus, PQStatus, Rating, Role

USES = frozenset(
    {"cipher", "signature", "key_agreement", "digest", "mac", "keygen", "protocol", "auto"}
)
KINDS = frozenset({"kem", "sig", "asym", "sym", "hash", "protocol"})

_KIND_ROLE = {
    "kem": Role.KEY_EXCHANGE,
    "sig": Role.AUTHENTICATION,
    "asym": Role.PUBLIC_KEY,
    "sym": Role.ENCRYPTION,
    "hash": Role.INTEGRITY,
    "protocol": Role.PROTOCOL,
}


@dataclass(frozen=True)
class Algorithm:
    match: re.Pattern[str]
    kind: str
    rating: Rating


@dataclass(frozen=True)
class Rule:
    id: str
    files: frozenset[str]
    pattern: re.Pattern[str]
    anywhere: re.Pattern[str]  # the same pattern, for a quick whole-file test
    # Capture rules:
    use: str = ""
    label: str = ""
    # Fixed rules:
    name: str = ""
    role: Role | None = None
    rating: Rating | None = None

    def applies_to(self, file_name: str, extension: str) -> bool:
        return "*" in self.files or extension in self.files or file_name in self.files


@dataclass(frozen=True)
class RuleSet:
    rules: tuple[Rule, ...]
    algorithms: tuple[Algorithm, ...]
    libraries: dict[str, tuple[str, ...]]

    def lookup(self, captured: str) -> Algorithm | None:
        for algorithm in self.algorithms:
            if algorithm.match.search(captured):
                return algorithm
        return None


def role_for(use: str, kind: str) -> Role:
    """The role of an algorithm of ``kind`` reached through an API used for ``use``."""
    if kind in ("asym", "kem") and use in ("cipher", "key_agreement"):
        return Role.KEY_EXCHANGE
    if kind in ("asym", "sig") and use == "signature":
        return Role.AUTHENTICATION
    return _KIND_ROLE[kind]


def _rating(entry: dict[str, Any], where: str) -> Rating:
    try:
        return Rating(
            PQStatus(entry["pq"]),
            ClassicalStatus(entry["classical"]),
            str(entry.get("family", "")),
            str(entry.get("note", "")),
            *facts(entry, where),
        )
    except (KeyError, ValueError) as exc:
        raise CatalogError(f"{where}: bad or missing pq/classical ({exc})") from exc


def _compile(text: Any, where: str, flags: int = 0) -> re.Pattern[str]:
    try:
        return re.compile(str(text), flags)
    except re.error as exc:
        raise CatalogError(f"{where}: invalid regular expression ({exc})") from exc


@lru_cache(maxsize=1)
def load_rules() -> RuleSet:
    text = resources.files("cryptoscan.code").joinpath("data", "rules.yaml").read_text("utf-8")
    data = yaml.safe_load(text)
    if not isinstance(data, dict):
        raise CatalogError("rules.yaml: expected a mapping")

    algorithms: list[Algorithm] = []
    for i, entry in enumerate(data.get("algorithms", [])):
        where = f"rules.yaml algorithms[{i}]"
        if entry.get("kind") not in KINDS:
            raise CatalogError(f"{where}: kind must be one of {sorted(KINDS)}")
        algorithms.append(
            Algorithm(
                _compile(entry.get("match"), where, re.IGNORECASE),
                entry["kind"],
                _rating(entry, where),
            )
        )

    rules: list[Rule] = []
    seen: set[str] = set()
    for i, entry in enumerate(data.get("rules", [])):
        where = f"rules.yaml rules[{i}] ({entry.get('id')})"
        rule_id = str(entry.get("id") or "")
        if not rule_id or rule_id in seen:
            raise CatalogError(f"{where}: missing or duplicate id")
        seen.add(rule_id)
        files = frozenset(str(f) for f in entry.get("files") or ())
        if not files:
            raise CatalogError(f"{where}: no files")
        pattern = _compile(entry.get("pattern"), where)
        anywhere = _compile(entry.get("pattern"), where, re.MULTILINE)
        if "alg" in pattern.groupindex:
            if entry.get("use") not in USES or not entry.get("label"):
                raise CatalogError(f"{where}: capture rules need use and label")
            rules.append(
                Rule(rule_id, files, pattern, anywhere, use=entry["use"], label=str(entry["label"]))
            )
        else:
            try:
                role = Role(entry["role"])
                name = str(entry["name"])
            except (KeyError, ValueError) as exc:
                raise CatalogError(f"{where}: fixed rules need name and role") from exc
            rules.append(
                Rule(
                    rule_id,
                    files,
                    pattern,
                    anywhere,
                    name=name,
                    role=role,
                    rating=_rating(entry, where),
                )
            )

    libraries = {
        str(manifest): tuple(str(n).lower() for n in names)
        for manifest, names in (data.get("libraries") or {}).items()
    }
    return RuleSet(tuple(rules), tuple(algorithms), libraries)
