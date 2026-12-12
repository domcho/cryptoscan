"""Check for a newer release, only when the user asks.

Demaratus never checks by itself. A check is one HTTPS request to the GitHub
API for the latest release of the project; nothing about the computer or its
findings is sent. The answer is compared with this copy's version, and the
user is shown how to update: nothing is downloaded or installed here.
"""

from __future__ import annotations

import json
import re
import ssl
import subprocess
import sys
import urllib.error
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from demaratus import __version__

REPO = "domcho/demaratus"
LATEST_API = f"https://api.github.com/repos/{REPO}/releases/latest"
RELEASES_PAGE = f"https://github.com/{REPO}/releases/latest"
INSTALL_LINE = f"curl -fsSL https://raw.githubusercontent.com/{REPO}/main/install.sh | sh"
INSTALL_LINE_WINDOWS = f"irm https://raw.githubusercontent.com/{REPO}/main/install.ps1 | iex"
TIMEOUT = 10.0
MAX_ANSWER = 1024 * 1024  # bytes read from the API
MAX_NOTES = 8000  # characters of release notes shown

_VERSION = re.compile(r"v?(\d{1,4})\.(\d{1,4})\.(\d{1,4})")

Opener = Callable[[urllib.request.Request, float], Any]


class UpdateError(Exception):
    """A check that did not get an answer; the message is for the user."""


@dataclass(frozen=True)
class Release:
    version: str  # without the leading "v"
    url: str  # the release's page on GitHub
    notes: str
    published: str  # ISO date, may be empty

    @property
    def tag(self) -> str:
        return f"v{self.version}"


@dataclass(frozen=True)
class Check:
    current: str
    latest: Release

    @property
    def newer(self) -> bool:
        """True when the latest release is newer than this copy."""
        mine = parse_version(self.current)
        theirs = parse_version(self.latest.version)
        return mine is not None and theirs is not None and theirs > mine


def parse_version(text: str) -> tuple[int, int, int] | None:
    """``0.4.0`` or ``v0.4.0`` as a tuple; anything else (pre-releases included) is None."""
    match = _VERSION.fullmatch(text.strip())
    if not match:
        return None
    return int(match[1]), int(match[2]), int(match[3])


def install_kind() -> str:
    """How this copy was installed: ``mac-app``, ``windows-app`` or ``package``."""
    if getattr(sys, "frozen", False):
        if sys.platform == "darwin":
            return "mac-app"
        if sys.platform == "win32":
            return "windows-app"
    return "package"


def check(opener: Opener | None = None, current: str = __version__) -> Check:
    """Ask GitHub for the latest release. Raises :class:`UpdateError` on any failure."""
    request = urllib.request.Request(
        LATEST_API,
        headers={
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
            "User-Agent": f"demaratus/{current}",
        },
    )
    open_url = opener or _open
    try:
        with open_url(request, TIMEOUT) as answer:
            body = answer.read(MAX_ANSWER + 1)
    except urllib.error.HTTPError as exc:
        raise UpdateError(_http_problem(exc)) from None
    except (urllib.error.URLError, OSError, ssl.SSLError):
        raise UpdateError(
            "GitHub did not answer. Check that this computer is connected to the internet, "
            "then try again."
        ) from None
    if len(body) > MAX_ANSWER:
        raise UpdateError("GitHub's answer was not a release. Try again later.")
    return Check(current=current, latest=_release(body))


def _http_problem(exc: urllib.error.HTTPError) -> str:
    if exc.code in (403, 429):
        return (
            "GitHub limits how often one internet address can ask, and the limit has been "
            "reached. Try again in an hour."
        )
    if exc.code == 404:
        return "GitHub has no published release of Demaratus."
    return f"GitHub answered with an error ({exc.code}). Try again later."


def _release(body: bytes) -> Release:
    try:
        data = json.loads(body)
    except ValueError:
        data = None
    if not isinstance(data, dict):
        raise UpdateError("GitHub's answer was not a release. Try again later.")
    tag = data.get("tag_name")
    version = parse_version(tag) if isinstance(tag, str) else None
    if version is None:
        raise UpdateError("GitHub's answer was not a release. Try again later.")
    url = data.get("html_url")
    # Only a page of this project is linked; anything else falls back to the releases page.
    if not (isinstance(url, str) and url.startswith(f"https://github.com/{REPO}/releases/")):
        url = RELEASES_PAGE
    notes = data.get("body")
    notes = notes.strip() if isinstance(notes, str) else ""
    if len(notes) > MAX_NOTES:
        notes = notes[:MAX_NOTES].rstrip() + "\n..."
    published = data.get("published_at")
    published = published[:10] if isinstance(published, str) else ""
    return Release(".".join(map(str, version)), url, notes, published)


def _open(request: urllib.request.Request, timeout: float) -> Any:
    # The URL is the fixed https address above.
    return urllib.request.urlopen(request, timeout=timeout, context=_context())  # noqa: S310


def _context() -> ssl.SSLContext:
    """Verify GitHub's certificate against the computer's trusted roots.

    A packaged Mac app finds no roots where OpenSSL looks by default, so the
    system's root certificates are loaded from macOS itself.
    """
    context = ssl.create_default_context()
    if sys.platform == "darwin" and not context.cert_store_stats().get("x509_ca"):
        bundle = Path("/etc/ssl/cert.pem")
        if bundle.is_file():
            context.load_verify_locations(cafile=str(bundle))
        else:
            context.load_verify_locations(cadata=_mac_roots())
    return context


def _mac_roots() -> str:
    keychain = "/System/Library/Keychains/SystemRootCertificates.keychain"
    try:
        found = subprocess.run(  # noqa: S603 - fixed program and arguments
            ["/usr/bin/security", "find-certificate", "-a", "-p", keychain],
            capture_output=True,
            text=True,
            timeout=20,
            check=True,
        )
    except (OSError, subprocess.SubprocessError):
        raise UpdateError("This Mac's trusted certificates could not be read.") from None
    return found.stdout
