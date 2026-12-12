from __future__ import annotations

import io
import json
import urllib.error
import urllib.request
from collections.abc import Callable
from typing import Any

import pytest

from demaratus import __version__, updates
from demaratus.cli import EXIT_ERROR, EXIT_OK, main
from demaratus.updates import Check, Release, UpdateError, check, parse_version


def release(tag: str = "v9.0.0", **extra: object) -> bytes:
    data: dict[str, object] = {
        "tag_name": tag,
        "html_url": f"https://github.com/domcho/demaratus/releases/tag/{tag}",
        "body": "### Added\n\n- Something new.",
        "published_at": "2027-01-02T03:04:05Z",
    }
    data.update(extra)
    return json.dumps(data).encode()


def answering(body: bytes | Exception) -> tuple[Callable[..., Any], list[Any]]:
    """An opener that returns ``body`` (or raises it) and records the requests."""
    seen: list[Any] = []

    def opener(request: urllib.request.Request, timeout: float) -> Any:
        seen.append(request)
        if isinstance(body, Exception):
            raise body
        return io.BytesIO(body)

    return opener, seen


def http_error(code: int) -> urllib.error.HTTPError:
    return urllib.error.HTTPError(updates.LATEST_API, code, "no", {}, None)  # type: ignore[arg-type]


def test_parse_version() -> None:
    assert parse_version("v0.4.0") == (0, 4, 0)
    assert parse_version("0.10.2") == (0, 10, 2)
    for text in ("v1.0", "1.0.0-rc1", "latest", "", "v1.2.3.4"):
        assert parse_version(text) is None


def test_newer_release() -> None:
    opener, seen = answering(release("v0.10.0"))
    result = check(opener, current="0.4.0")
    assert result.newer
    assert result.latest == Release(
        "0.10.0",
        "https://github.com/domcho/demaratus/releases/tag/v0.10.0",
        "### Added\n\n- Something new.",
        "2027-01-02",
    )
    request = seen[0]
    assert request.full_url == "https://api.github.com/repos/domcho/demaratus/releases/latest"
    assert request.get_header("User-agent") == "demaratus/0.4.0"


@pytest.mark.parametrize("tag", ["v0.4.0", "v0.3.9"])
def test_not_newer(tag: str) -> None:
    assert not check(answering(release(tag))[0], current="0.4.0").newer


def test_link_only_to_this_project() -> None:
    body = release(html_url="https://example.com/evil")
    assert check(answering(body)[0]).latest.url == updates.RELEASES_PAGE


def test_long_notes_are_cut() -> None:
    notes = check(answering(release(body="x" * 20000))[0]).latest.notes
    assert len(notes) < updates.MAX_NOTES + 10 and notes.endswith("...")


@pytest.mark.parametrize(
    ("answer", "says"),
    [
        (http_error(403), "Try again in an hour"),
        (http_error(429), "Try again in an hour"),
        (http_error(404), "no published release"),
        (http_error(500), "(500)"),
        (urllib.error.URLError("down"), "connected to the internet"),
        (TimeoutError(), "connected to the internet"),
        (b"not json", "not a release"),
        (b"[]", "not a release"),
        (release(tag="nightly"), "not a release"),
        (b" " * (updates.MAX_ANSWER + 1), "not a release"),
    ],
)
def test_failures_are_explained(answer: bytes | Exception, says: str) -> None:
    with pytest.raises(UpdateError, match=says.replace("(", r"\(").replace(")", r"\)")):
        check(answering(answer)[0])


def test_cli(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    latest = Release("9.0.0", updates.RELEASES_PAGE, "", "")
    monkeypatch.setattr("demaratus.cli.check_release", lambda: Check(__version__, latest))
    assert main(["check-updates"]) == EXIT_OK
    out = capsys.readouterr().out
    assert "Demaratus 9.0.0 is available" in out and "@v9.0.0" in out

    same = Release(__version__, updates.RELEASES_PAGE, "", "")
    monkeypatch.setattr("demaratus.cli.check_release", lambda: Check(__version__, same))
    assert main(["check-updates"]) == EXIT_OK
    assert "up to date" in capsys.readouterr().out

    def offline() -> Check:
        raise UpdateError("GitHub did not answer.")

    monkeypatch.setattr("demaratus.cli.check_release", offline)
    assert main(["check-updates"]) == EXIT_ERROR
    assert "GitHub did not answer" in capsys.readouterr().err
