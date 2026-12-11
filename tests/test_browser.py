"""The web interface in a real browser.

Scripted HTTP requests do not send what a browser sends (the ``Origin`` header
on form posts, for one), so every form is also exercised here. Needs
``pip install -e ".[browser]"`` and an installed Edge or Chrome; skipped otherwise.
"""

from __future__ import annotations

import threading
import time
from collections.abc import Iterator
from pathlib import Path

import pytest

from cryptoscan.web import make_server
from cryptoscan.web.server import App

playwright = pytest.importorskip("playwright.sync_api")
pytestmark = pytest.mark.browser


@pytest.fixture
def app(tmp_path: Path) -> Iterator[App]:
    server, app = make_server(tmp_path / "web.db", 0)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield app
    server.shutdown()
    server.server_close()


@pytest.fixture
def page(app: App) -> Iterator[object]:
    with playwright.sync_playwright() as p:
        browser = None
        for channel in ("msedge", "chrome", None):
            try:
                browser = p.chromium.launch(channel=channel, headless=True)
                break
            except playwright.Error:
                continue
        if browser is None:
            pytest.skip("no browser available")
        page = browser.new_page()
        errors: list[str] = []
        page.on(
            "response",
            lambda r: (
                errors.append(f"{r.status} {r.request.method} {r.url}") if r.status >= 400 else None
            ),
        )
        yield page
        browser.close()
        assert errors == []


def test_every_form_works_in_a_browser(app: App, page: object, tmp_path: Path) -> None:
    repos = [tmp_path / "shop-api", tmp_path / "shop-web"]
    for repo in repos:
        repo.mkdir()
        (repo / "a.py").write_text(
            "k = rsa.generate_private_key(65537, 2048)\nh = hashlib.md5(b)\n", encoding="utf-8"
        )
    answers: list[Path | None] = [repos[0], repos[1], None]
    app.pick = lambda: answers.pop(0)  # stands in for the native folder dialog

    def main() -> str:
        return str(page.inner_text("main"))  # type: ignore[attr-defined]

    click, fill = page.click, page.fill  # type: ignore[attr-defined]
    page.goto(app.url)  # type: ignore[attr-defined]
    click("nav >> text=Scan")
    click("text=Choose a folder")
    assert "Scan 1 folder" in main()
    click("text=Add another folder")
    assert "Scan 2 folders" in main()
    click("text=Add another folder")  # dialog cancelled
    assert "Scan 2 folders" in main()
    click(".chosen li:nth-child(2) >> text=Remove")
    assert "Scan 1 folder" in main()
    click("summary")
    fill("input[name=paths]", str(repos[1]))
    click("details button")
    assert "Scan 2 folders" in main()

    click("text=Scan 2 folders")
    page.wait_for_selector("text=Done", timeout=30000)  # type: ignore[attr-defined]
    assert "4 new findings" in main()

    click("main ul a")
    fill("input[name=label]", "Shop API")
    click("text=Save label")
    assert "Shop API" in main()
    click("text=Scan again")
    page.wait_for_selector("text=Done", timeout=30000)  # type: ignore[attr-defined]

    click("nav >> text=Findings")
    click("td a.nw >> nth=0")
    page.select_option("select[name=status]", "in_progress")  # type: ignore[attr-defined]
    fill("input[name=owner]", "Ana")
    fill("input[name=due]", "2027-06-30")
    fill("textarea[name=comment]", "Planned")
    click("text=Save")
    assert "In progress" in main() and "Planned" in main()

    click("nav >> text=Findings")
    page.check("input[name=id] >> nth=0")  # type: ignore[attr-defined]
    page.select_option(".bulk select[name=status]", "accepted_risk")  # type: ignore[attr-defined]
    click("text=Apply")
    assert "3 findings" in main()

    click("nav >> text=Scan")
    fill("textarea[name=targets]", "127.0.0.1:9")
    page.check("input[name=authorised]")  # type: ignore[attr-defined]
    click("text=Scan network")
    page.wait_for_selector("text=/Done|Failed/", timeout=30000)  # type: ignore[attr-defined]
    assert "Could not scan" in main()

    click("nav >> text=Assets")
    click("text=127.0.0.1")
    click("text=Delete")
    click("button.danger")
    assert "127.0.0.1:9" not in main()

    click("text=Stop CryptoScan")
    click("button.danger")
    assert "has stopped" in str(page.inner_text("body"))  # type: ignore[attr-defined]


def test_folder_button_pressed_twice_opens_one_dialog(
    app: App, page: object, tmp_path: Path
) -> None:
    opened = threading.Event()
    close = threading.Event()
    calls: list[int] = []

    def slow_dialog() -> Path | None:
        calls.append(1)
        opened.set()
        close.wait(20)
        return tmp_path

    app.pick = slow_dialog
    page.goto(app.url)  # type: ignore[attr-defined]
    page.click("nav >> text=Scan")  # type: ignore[attr-defined]
    box = page.locator('form[action$="/scan/pick"] button').bounding_box()  # type: ignore[attr-defined]
    x, y = box["x"] + box["width"] / 2, box["y"] + box["height"] / 2
    # Real mouse presses: the page cannot be read while the dialog holds its answer
    # back, so the button's "Opening the folder window ..." state is not asserted here.
    page.mouse.click(x, y)  # type: ignore[attr-defined]
    assert opened.wait(20)
    time.sleep(0.3)
    page.mouse.click(x, y)  # type: ignore[attr-defined]
    time.sleep(0.3)
    close.set()
    page.wait_for_selector("text=Add another folder")  # type: ignore[attr-defined]
    assert calls == [1] and tmp_path.name in str(page.inner_text("main"))  # type: ignore[attr-defined]
