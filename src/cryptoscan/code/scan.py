"""Scans a source tree for quantum-vulnerable cryptography.

Files are only read as text and matched against rules. Nothing in the
repository is executed, imported, built or resolved, and symbolic links are
not followed, so scanning an untrusted repository is safe.

Matching is line-based pattern matching, not program analysis: it finds where
cryptography is named, not every path by which it is reached.
"""

from __future__ import annotations

import codecs
import os
import re
import time
from collections import Counter
from collections.abc import Callable, Iterator, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from fnmatch import fnmatch
from itertools import islice
from pathlib import Path
from typing import Any

from cryptoscan.catalog import Catalog, load_catalog
from cryptoscan.classify import observe, observe_suite
from cryptoscan.code import artefacts
from cryptoscan.code.artefacts import Hit
from cryptoscan.code.rules import Rule, RuleSet, load_rules, role_for
from cryptoscan.models import EndpointResult, Observation, Rating, Role, Severity
from cryptoscan.probes.net import printable

PROTOCOL = "code"
MAX_FILE_BYTES = 1024 * 1024
MAX_FILES = 50_000
MAX_LINE = 2000
MAX_LINES_KEPT = 50
MAX_PATH_SHOWN = 400
MAX_UNREAD = 200  # unreadable files and folders remembered by name; beyond that the scan is partial
_NEWLINE = re.compile(r"\r\n|\r|\n")
IGNORE_MARKER = "cryptoscan:ignore"

SKIP_DIRS = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        "node_modules",
        "bower_components",
        "vendor",
        "target",
        "build",
        "dist",
        "out",
        ".venv",
        "venv",
        "env",
        "__pycache__",
        ".gradle",
        ".idea",
        ".vscode",
        ".next",
        ".nuxt",
        "coverage",
        ".tox",
        ".mypy_cache",
        ".ruff_cache",
        ".pytest_cache",
        "bin",
        "obj",
        ".terraform",
    }
)
_SKIP_SUFFIXES = (
    ".min.js",
    ".min.css",
    ".map",
    ".lock",
    "-lock.json",
    "-lock.yaml",
    ".sum",
    ".svg",
    ".png",
    ".jpg",
    ".jpeg",
    ".gif",
    ".ico",
    ".webp",
    ".pdf",
    ".zip",
    ".gz",
    ".tar",
    ".tgz",
    ".jar",
    ".war",
    ".class",
    ".so",
    ".dll",
    ".exe",
    ".woff",
    ".woff2",
    ".ttf",
    ".eot",
    ".mp4",
    ".mp3",
    ".bin",
    ".pyc",
    ".db",
    ".sqlite",
)
_KEYSTORES = (".p12", ".pfx", ".jks", ".keystore", ".bks", ".der")
_LANGUAGES = {
    "java": "Java",
    "kt": "Kotlin",
    "scala": "Scala",
    "groovy": "Groovy",
    "js": "JavaScript",
    "mjs": "JavaScript",
    "cjs": "JavaScript",
    "jsx": "JavaScript",
    "ts": "TypeScript",
    "tsx": "TypeScript",
    "php": "PHP",
    "py": "Python",
    "go": "Go",
    "cs": "C#",
    "rb": "Ruby",
}
_USE_ROLE = {
    "cipher": Role.ENCRYPTION,
    "signature": Role.AUTHENTICATION,
    "key_agreement": Role.KEY_EXCHANGE,
    "digest": Role.INTEGRITY,
    "mac": Role.INTEGRITY,
    "protocol": Role.PROTOCOL,
}


@dataclass
class _Found:
    """All hits of one finding (same file, same name)."""

    role: Role
    rating: Rating | None
    rule: str
    evidence: str
    lines: list[int] = field(default_factory=list)
    count: int = 0
    details: dict[str, Any] = field(default_factory=dict)
    components: dict[Role, tuple[str, Rating]] | None = None


def target_for(path: Path) -> str:
    return f"{PROTOCOL}:{path.resolve().as_posix()}"


def path_of(target: str) -> Path:
    return Path(target.removeprefix(f"{PROTOCOL}:"))


def scan_code(
    path: Path | str,
    *,
    exclude: Sequence[str] = (),
    catalog: Catalog | None = None,
    rules: RuleSet | None = None,
    on_progress: Callable[[int, int, str, dict[str, int]], None] | None = None,
    on_finding: Callable[[str, str, str, int], None] | None = None,
) -> EndpointResult:
    """Scan a directory (or one file). Never raises for unreadable content.

    ``on_progress(done, total, where, found)`` is called while files are counted
    (``total`` is 0 and ``where`` is the folder being listed) and then before each
    file is read; ``found`` counts the findings so far by severity.
    ``on_finding(severity, name, file, line)`` is called for each new finding.
    """
    root = Path(path).resolve()
    catalog = catalog or load_catalog()
    rules = rules or load_rules()
    result = EndpointResult(target_for(root), root.name or str(root), 0, PROTOCOL)
    result.scanned_at = datetime.now(UTC).isoformat(timespec="seconds")
    started = time.monotonic()
    if not root.exists():
        result.error = "path does not exist"
        return result
    result.reachable = True
    base = root if root.is_dir() else root.parent

    found: dict[tuple[str, str], _Found] = {}
    languages: Counter[str] = Counter()
    libraries: dict[str, list[str]] = {}
    keystores: list[str] = []
    files = 0
    tally: Counter[str] = Counter()
    listed: list[Path] = []
    missed = _Missed(base)
    for file in islice(_walk(root, exclude, missed), MAX_FILES + 1):
        listed.append(file)
        if on_progress is not None and len(listed) % 50 == 1:
            on_progress(len(listed), 0, _shown(file.parent.relative_to(base)), {})
    if len(listed) > MAX_FILES:
        result.complete = False
        result.notes.append(f"Stopped after {MAX_FILES} files; results are incomplete.")
        del listed[MAX_FILES:]
    if exclude:
        # Findings in the files left out are not known to be fixed.
        result.complete = False
        result.notes.append("Some files were excluded; findings in them are left as they were.")
    for position, file in enumerate(listed):
        relative = _shown(file.relative_to(base))
        if on_progress is not None:
            on_progress(position, len(listed), relative, dict(tally))
        lowered = file.name.lower()
        if lowered.endswith(_KEYSTORES):
            keystores.append(relative)
            continue
        text = _read_text(file, missed)
        if text is None:
            continue
        files += 1
        extension = file.suffix[1:].lower()
        if lowered == ".env" or lowered.startswith(".env."):
            extension = "env"  # ".env" has no suffix, and ".env.production" the wrong one
        if extension in _LANGUAGES:
            languages[_LANGUAGES[extension]] += 1
        declared = artefacts.declared_libraries(file.name, text, rules)
        if declared:
            libraries[relative] = declared
        for hit in _file_hits(file.name, extension, relative, text, catalog, rules):
            # Each source of hits cleans what it takes from the file; this is the net under them.
            name = printable(hit.name, 160)
            entry = found.get((relative, name))
            if entry is None:
                entry = found[(relative, name)] = _Found(
                    hit.role,
                    hit.rating,
                    hit.rule,
                    printable(hit.evidence, 160),
                    details=hit.details,
                    components=hit.components,
                )
                severity = _observation(relative, name, entry).severity
                if severity is not Severity.NONE:
                    tally[severity.value] += 1
                    if on_finding is not None:
                        on_finding(severity.value, name, relative, hit.line)
            entry.count += 1
            if len(entry.lines) < MAX_LINES_KEPT and hit.line not in entry.lines:
                entry.lines.append(hit.line)

    result.observations = [
        _observation(relative, name, entry) for (relative, name), entry in sorted(found.items())
    ]
    result.software = ", ".join(name for name, _ in languages.most_common(4)) or None
    for manifest, names in sorted(libraries.items()):
        result.notes.append(f"Crypto libraries declared in {manifest}: {', '.join(names)}")
    if keystores:
        shown = ", ".join(sorted(keystores)[:10]) + (" ..." if len(keystores) > 10 else "")
        result.notes.append(f"Binary key stores were not inspected: {shown}")
    if missed.folders:
        skipped = ", ".join(
            name + (f" ({count})" if count > 1 else "")
            for name, count in sorted(missed.folders.items())
        )
        result.notes.append(f"Folders of dependencies and build output were not scanned: {skipped}")
    if missed.large:
        result.notes.append(f"Files larger than 1 MB were not read: {missed.large}")
    if missed.unread:
        result.notes.append(
            f"Files or folders that could not be read: {len(missed.unread)}. "
            "Findings in them are left as they were."
        )
        result.unread = sorted(set(missed.unread))[:MAX_UNREAD]
        if len(missed.unread) > MAX_UNREAD or "." in missed.unread:
            result.complete = False
    result.connections = files  # files read; shown as such for code assets
    result.duration_s = round(time.monotonic() - started, 3)
    return result


def _observation(relative: str, name: str, entry: _Found) -> Observation:
    details: dict[str, Any] = {
        "file": relative,
        "lines": entry.lines,
        "occurrences": entry.count,
        "rule": entry.rule,
        **entry.details,
    }
    if entry.evidence:
        details["evidence"] = entry.evidence
    if entry.components is not None:
        return observe_suite(name, relative, entry.components, details=details)
    return observe(entry.role, name, relative, entry.rating, details=details)


def _shown(path: Path) -> str:
    """A path as it is reported: a file name can hold anything, terminal escapes included.

    Letters of any language stay. Control characters, characters that reorder the
    text around them and bytes that are not text become ``?``.
    """
    text = path.as_posix()
    cleaned = "".join(ch if ch.isprintable() else "?" for ch in text[:MAX_PATH_SHOWN])
    return cleaned + ("..." if len(text) > MAX_PATH_SHOWN else "")


@dataclass
class _Missed:
    """What a scan did not look at, for the notes and for the store."""

    base: Path
    unread: list[str] = field(default_factory=list)  # as reported, relative to ``base``
    folders: Counter[str] = field(default_factory=Counter)  # skipped by name
    large: int = 0

    def failed(self, path: str | Path | None) -> None:
        try:
            self.unread.append(_shown(Path(path or self.base).relative_to(self.base)))
        except ValueError:
            self.unread.append(".")


def _walk(root: Path, exclude: Sequence[str], missed: _Missed) -> Iterator[Path]:
    if root.is_file():
        yield root
        return

    def unlisted(error: OSError) -> None:
        missed.failed(error.filename)

    for directory, subdirs, names in os.walk(root, followlinks=False, onerror=unlisted):
        kept = []
        for d in sorted(subdirs):
            full = os.path.join(directory, d)
            # A junction is the Windows link that islink() does not report.
            if os.path.islink(full) or os.path.isjunction(full):
                continue
            if d.lower() in SKIP_DIRS:  # file systems here do not tell Build from build
                missed.folders[d.lower()] += 1
                continue
            kept.append(d)
        subdirs[:] = kept
        for name in sorted(names):
            file = Path(directory, name)
            relative = file.relative_to(root).as_posix()
            if name.lower().endswith(_SKIP_SUFFIXES) or file.is_symlink():
                continue
            if any(fnmatch(relative, pattern) or fnmatch(name, pattern) for pattern in exclude):
                continue
            yield file


def _read_text(file: Path, missed: _Missed) -> str | None:
    try:
        if not file.is_file():
            return None
        if file.stat().st_size > MAX_FILE_BYTES:
            missed.large += 1
            return None
        data = file.read_bytes()
    except OSError:
        missed.failed(file)
        return None
    if data.startswith((codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE)):
        return data.decode("utf-16", "replace")  # usual for PowerShell and .NET files on Windows
    if b"\x00" in data[:4096]:
        return None
    return data.decode("utf-8-sig", "replace")


def _rule_name(file_name: str) -> str:
    """Normalise names such as ``Dockerfile.prod`` so rules can list ``Dockerfile``."""
    lowered = file_name.lower()
    for kind in ("Dockerfile", "Containerfile", "Makefile"):
        if (
            lowered == kind.lower()
            or lowered.startswith(kind.lower() + ".")
            or lowered.endswith("." + kind.lower())
        ):
            return kind
    return file_name


def _file_hits(
    file_name: str, extension: str, relative: str, text: str, catalog: Catalog, rules: RuleSet
) -> Iterator[Hit]:
    name = _rule_name(file_name)
    # Test each rule against the whole file first: most files match nothing, and
    # the line-by-line pass below is the slow part.
    applicable = [
        rule
        for rule in rules.rules
        if rule.applies_to(name, extension) and rule.anywhere.search(text)
    ]
    config = artefacts.is_config(file_name, extension)
    ssh_config = artefacts.is_ssh_config(file_name, relative)
    ssh_keys = extension == "pub" or file_name in ("authorized_keys", "known_hosts")

    if "-----BEGIN " in text:
        yield from artefacts.pem_hits(text, catalog, rules)
    suites = "TLS_" in text
    if not (applicable or suites or config or ssh_config or ssh_keys):
        return
    # Not splitlines(): it also breaks at form feeds and the like, which no editor counts.
    for number, line in enumerate(_NEWLINE.split(text), 1):
        if len(line) > MAX_LINE or IGNORE_MARKER in line:
            continue
        for rule in applicable:
            yield from _rule_hits(rule, line, number, rules)
        if suites and "TLS_" in line:
            yield from artefacts.iana_suite_hits(line, number, catalog)
        if config:
            yield from artefacts.tls_config_hits(line, number, catalog, rules)
        if ssh_config:
            yield from artefacts.ssh_config_hits(line, number, catalog)
        if ssh_keys:
            yield from artefacts.ssh_public_key_hits(line, number, catalog)


def _rule_hits(rule: Rule, line: str, number: int, rules: RuleSet) -> Iterator[Hit]:
    for match in rule.pattern.finditer(line):
        if rule.rating is not None and rule.role is not None:
            yield Hit(rule.name, rule.role, rule.rating, number, printable(match[0], 80), rule.id)
            continue
        captured = printable(match["alg"], 80)
        algorithm = rules.lookup(captured)
        if algorithm is None:
            role = _USE_ROLE.get(rule.use, Role.PUBLIC_KEY)
            yield Hit(f"{rule.label}: {captured}", role, None, number, captured, rule.id)
        else:
            role = role_for(rule.use, algorithm.kind)
            yield Hit(
                f"{rule.label}: {captured}", role, algorithm.rating, number, captured, rule.id
            )
