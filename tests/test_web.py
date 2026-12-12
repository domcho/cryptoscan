from __future__ import annotations

import http.client
import json
import re
import socket
import threading
import time
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any
from urllib.parse import urlencode, urlsplit

import pytest

from demaratus import __version__, updates
from demaratus.code import scan_code
from demaratus.store import Store
from demaratus.updates import Check, Release, UpdateError
from demaratus.web import make_server, pages
from demaratus.web.server import COOKIE, App

from .conftest import TcpServer

XSS = "<script>alert(1)</script>"


class Client:
    """A minimal browser: keeps the session cookie and the CSRF token.

    Signed in, it asks for pages under the session's path, as a browser following
    the links of a page would, and shows links and redirects without that path.
    ``raw`` sends the path as given and returns the answer untouched.
    """

    ROOT = ("/static/app.css", "/static/fonts/", "/agent/", "/?token=", "/?open=", "/link?")

    def __init__(self, app: App) -> None:
        self.app = app
        self.cookie = ""
        self.base = ""

    def request(
        self,
        method: str,
        path: str,
        form: dict[str, str | list[str]] | None = None,
        headers: dict[str, str] | None = None,
        csrf: bool = True,
        raw: bool = False,
    ) -> tuple[int, dict[str, str], str]:
        if not raw and not path.startswith(self.ROOT):
            path = self.base + path
        conn = http.client.HTTPConnection("127.0.0.1", self.app.port, timeout=10)
        send = {"Cookie": self.cookie} if self.cookie else {}
        body = None
        if form is not None:
            if csrf:
                form = {**form, "csrf": self.app.csrf}
            body = urlencode(form, doseq=True)
            send["Content-Type"] = "application/x-www-form-urlencoded"
        send.update(headers or {})
        conn.request(method, path, body=body, headers=send)
        response = conn.getresponse()
        text = response.read().decode()
        conn.close()
        got = {k.lower(): v for k, v in response.getheaders()}
        if self.base and not raw:
            text = text.replace(self.base, "")
            if "location" in got:
                got["location"] = got["location"].removeprefix(self.base)
        return response.status, got, text

    def get(self, path: str, **kwargs: dict[str, str]) -> tuple[int, dict[str, str], str]:
        return self.request("GET", path, **kwargs)  # type: ignore[arg-type]

    def post(
        self, path: str, form: dict[str, str | list[str]], **kwargs: object
    ) -> tuple[int, dict[str, str], str]:
        return self.request("POST", path, form, **kwargs)  # type: ignore[arg-type]

    def sign_in(self) -> None:
        status, headers, _ = self.get(f"/?token={self.app.token}")
        assert status == 303 and headers["location"] == self.app.base + "/"
        self.cookie = headers["set-cookie"].split(";")[0]
        self.base = self.app.base

    def wait_for_job(self, location: str) -> str:
        for _ in range(200):
            _, _, text = self.get(location)
            if "Running" not in text:
                return text
            time.sleep(0.05)
        raise AssertionError("job did not finish")


@pytest.fixture
def web(tmp_path: Path) -> Iterator[Client]:
    server, app = make_server(tmp_path / "web.db", 0)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    client = Client(app)
    client.sign_in()
    yield client
    server.shutdown()
    server.server_close()


def test_access_requires_the_token(web: Client) -> None:
    anonymous = Client(web.app)
    for path in ("/", "/findings", "/findings.csv", "/static/job.js"):
        assert anonymous.get(path)[0] == 403
    assert anonymous.get("/?token=wrong")[0] == 403
    # A tab Demaratus did not open (an old tab, a typed address) is told what to do, on
    # a page that is styled and links nowhere: the style sheet and fonts are not private.
    for path in ("/", "/?token=wrong"):
        page = anonymous.get(path)[2]
        assert "This tab is not connected to Demaratus" in page
        assert "Start Demaratus again" in page and "body class=solo" in page
        assert "<nav" not in page and "<script" not in page and "Data:" not in page
    assert anonymous.get("/static/app.css")[0] == 200
    import http.client

    connection = http.client.HTTPConnection("127.0.0.1", web.app.port, timeout=5)
    connection.request("GET", "/static/fonts/geist.woff2")
    assert connection.getresponse().status == 200
    connection.close()
    anonymous.cookie = f"{COOKIE}=wrong"
    assert anonymous.get("/")[0] == 403
    _, headers, _ = web.get(f"/?token={web.app.token}")
    assert "HttpOnly" in headers["set-cookie"] and "SameSite=Strict" in headers["set-cookie"]


def test_the_cookie_is_not_sent_to_other_programs_on_this_computer(web: Client) -> None:
    """A browser sends a cookie to every port of 127.0.0.1, whoever listens there.

    So the cookie is limited to a path only this run knows, the pages are under
    that path, and neither the cookie nor the path is the token of the link.
    """
    app = web.app
    _, headers, _ = web.get(f"/?token={app.token}")
    name, _, value = headers["set-cookie"].split(";")[0].partition("=")
    assert name == COOKIE and value == app.session and value != app.token
    assert f"Path={app.base}/;" in headers["set-cookie"]
    assert app.base.startswith("/s/") and len(app.base) > 30
    assert app.token not in app.base and app.session not in app.base

    # The cookie alone opens nothing at the root, where a browser would not send it.
    for path in ("/", "/findings", "/findings.csv", "/alive", "/static/job.js", "/s/", "/s/x/"):
        assert web.get(path, raw=True)[0] == 403, path
    # The path alone opens nothing either, and the token is not accepted as a cookie.
    assert Client(app).get(app.base + "/")[0] == 403
    old = Client(app)
    old.cookie = f"{COOKIE}={app.token}"
    assert old.get(app.base + "/")[0] == 403

    # Every link, form and script of a page, and every redirect, stays under the path.
    for path in ("/", "/findings", "/scan", "/settings", "/help", "/quit", "/nothing-here"):
        page = web.get(app.base + path, raw=True)[2]
        links = re.findall(r'(?:href|action|src|data-url)="(/[^"]*)"', page)
        assert links, path
        for link in links:
            assert link.startswith((app.base + "/", "/static/app.css")), (path, link)
    status, headers, _ = web.post(app.base + "/settings/reset", {}, raw=True)
    assert status == 303 and headers["location"] == app.base + "/settings?saved=1"
    assert "window.location.pathname.match(/^\\/s\\/" in web.get("/static/job.js")[2]


def test_the_link_given_to_a_browser_works_once(web: Client) -> None:
    """Other users can read a program's arguments, the browser's link among them."""
    app = web.app
    link = app.open_url()
    assert link.startswith(f"http://127.0.0.1:{app.port}/?open=")
    assert app.token not in link and app.session not in link and app.base not in link
    path = link.split(str(app.port), 1)[1]
    status, headers, _ = Client(app).get(path)
    assert status == 303 and headers["location"] == app.base + "/"
    assert COOKIE in headers["set-cookie"]
    status, headers, _ = Client(app).get(path)  # used
    assert status == 403 and "set-cookie" not in headers
    assert Client(app).get("/?open=unknown")[0] == 403

    from demaratus.web import server

    late = app.open_url().split(str(app.port), 1)[1]
    real = server.time.monotonic
    try:
        server.time.monotonic = lambda: real() + server.OPEN_SECONDS + 1  # type: ignore[assignment]
        assert Client(app).get(late)[0] == 403
    finally:
        server.time.monotonic = real  # type: ignore[assignment]
    made = [app.open_url() for _ in range(server.MAX_OPENS + 5)]
    assert len(app._opens) == server.MAX_OPENS
    assert Client(app).get(made[0].split(str(app.port), 1)[1])[0] == 403  # pushed out
    assert Client(app).get(made[-1].split(str(app.port), 1)[1])[0] == 303


def test_only_the_loopback_host_name_is_served(web: Client) -> None:
    assert web.get("/", headers={"Host": "attacker.example"})[0] == 403
    assert web.get("/", headers={"Host": f"127.0.0.1:{web.app.port + 1}"})[0] == 403
    assert web.get("/", headers={"Host": f"localhost:{web.app.port}"})[0] == 200
    assert web.app.url.startswith("http://127.0.0.1:")


def test_security_headers_and_no_inline_script(web: Client) -> None:
    status, headers, text = web.get("/help")
    assert status == 200
    policy = headers["content-security-policy"]
    assert "default-src 'none'" in policy and "script-src 'self'" in policy
    assert "unsafe" not in policy
    assert "frame-ancestors 'none'" in policy
    assert headers["x-content-type-options"] == "nosniff"
    assert headers["cache-control"] == "no-store"
    # one script, from this server; nothing inline
    assert text.lower().count("<script") == 1 and "onclick" not in text.lower()
    assert '<script src="/static/job.js" defer></script>' in text
    status, headers, css = web.get("/static/app.css")
    assert status == 200 and headers["content-type"].startswith("text/css") and "body" in css
    assert "font-src 'self'" in policy and "http" not in css  # fonts come from this server only
    assert web.get("/static/fonts/nope.woff2")[0] == 403  # at the root, only what exists


def test_posts_need_csrf_token_and_same_origin(web: Client) -> None:
    form: dict[str, str | list[str]] = {"targets": "127.0.0.1:1", "authorised": "yes"}
    assert web.post("/scan/network", form, csrf=False)[0] == 403
    assert web.post("/scan/network", {**form, "csrf": "wrong"}, csrf=False)[0] == 403
    assert web.post("/scan/network", form, headers={"Origin": "http://attacker.example"})[0] == 403
    assert web.post("/scan/network", form, headers={"Content-Type": "text/plain"})[0] == 415
    big = {"targets": "x" * 70_000, "authorised": "yes"}
    assert web.post("/scan/network", big)[0] == 413  # type: ignore[arg-type]
    assert web.app.jobs.jobs() == []


def test_network_scan_needs_authorisation_tick(web: Client) -> None:
    status, _, text = web.post("/scan/network", {"targets": "127.0.0.1:1"})
    assert status == 400 and "authorised" in text
    status, _, text = web.post("/scan/network", {"targets": "10.0.0.0/8", "authorised": "yes"})
    assert web.wait_for_job("/jobs/1").count("limit is 1024") == 1


def test_empty_pages(web: Client) -> None:
    for path in ("/", "/assets", "/findings", "/scan", "/help"):
        assert web.get(path)[0] == 200, path
    assert "Nothing has been scanned yet" in web.get("/")[2]
    for path in ("/nope", "/assets/1/nope", "/jobs/7", "/static/other.css", "/assets/../x"):
        assert web.get(path)[0] == 404, path
    assert web.get("/assets/1")[0] == 400 and web.get("/findings/1")[0] == 400


def test_network_scan_and_finding_workflow(
    web: Client, ssh_server: Callable[..., TcpServer]
) -> None:
    server = ssh_server(kex=["curve25519-sha256", "mlkem768x25519-sha256"])
    target = f"ssh://127.0.0.1:{server.port}"
    status, headers, _ = web.post("/scan/network", {"targets": target, "authorised": "yes"})
    assert status == 303
    text = web.wait_for_job(headers["location"])
    assert "Done" in text and "new findings" in text

    _, _, dashboard = web.get("/")
    assert "PQ optional" in dashboard and "SSH accepts weak cryptography" in dashboard
    _, _, asset = web.get("/assets/1")
    assert "What a client ends up with" in asset and "mlkem768x25519-sha256" in asset
    assert 'Finding <a href="/findings/1">#1</a>' in asset and "tracks this endpoint" in asset
    assert "Vulnerable" in asset and "Safe (hybrid)" in asset
    assert web.get("/assets")[0] == 200

    _, _, listing = web.get("/findings?severity=high")
    assert (
        "<span class=muted>1 finding</span>" in listing
    )  # one for the endpoint, whatever it accepts
    finding_id = re.search(r'href="/findings/(\d+)"', listing)
    assert finding_id is not None
    path = f"/findings/{finding_id[1]}"
    form: dict[str, str | list[str]] = {
        "status": "in_progress",
        "owner": XSS,
        "due": "2027-06-30",
        "comment": f"plan {XSS}",
    }
    assert web.post(path, form)[0] == 303
    _, _, detail = web.get(path)
    assert "In progress" in detail and "2027-06-30" in detail
    assert "Weak options this endpoint accepts" in detail and "curve25519-sha256" in detail
    assert "Enable a hybrid post-quantum key exchange" in detail
    assert "ssh-mldsa44-ed25519" in detail  # the server's host key is classical
    assert XSS not in detail and "&lt;script&gt;" in detail
    assert web.post(path, form)[0] == 303  # saving again with nothing changed is fine
    assert web.post(path, {"status": "resolved"})[0] == 400
    assert web.post(path, {"status": "open", "due": "soon"})[0] == 400

    assert web.post("/assets/1/label", {"label": f"Bastion {XSS}"})[0] == 303
    _, _, asset = web.get("/assets/1")
    assert XSS not in asset and "Bastion &lt;script&gt;" in asset

    status, headers, csv = web.get("/findings.csv?status=all")
    assert status == 200 and headers["content-type"].startswith("text/csv")
    assert csv.splitlines()[0].startswith("id,severity") and "curve25519-sha256" in csv

    ids = re.findall(r'name=id value="(\d+)"', web.get("/findings")[2])
    bulk: dict[str, str | list[str]] = {
        "id": ids,
        "status": "accepted_risk",
        "comment": "lab",
        "back": "severity=high&evil=1",
    }
    status, headers, _ = web.post("/findings/bulk", bulk)
    assert status == 303 and headers["location"] == "/findings?severity=high"
    assert "No findings match" in web.get("/findings")[2]
    assert "Accepted risk" in web.get("/findings?status=all")[2]

    status, headers, _ = web.post("/assets/1/rescan", {})
    assert status == 303
    web.wait_for_job(headers["location"])
    assert "Delete" in web.get("/assets/1/delete")[2]
    assert web.post("/assets/1/delete", {})[0] == 303
    assert web.get("/assets/1")[0] == 400


def test_code_scan_from_the_web(web: Client, tmp_path: Path) -> None:
    repo = tmp_path / "shop-api"
    repo.mkdir()
    (repo / "a.py").write_text("k = rsa.generate_private_key(65537, 2048)\n", encoding="utf-8")
    hostile = f'Cipher.getInstance("{XSS}")\n'
    (repo / "B.java").write_text(hostile, encoding="utf-8")

    assert web.post("/scan/code", {"paths": "relative/path"})[0] == 400
    assert web.post("/scan/code", {"paths": str(tmp_path / "missing")})[0] == 400
    status, headers, _ = web.post("/scan/code", {"paths": str(repo)})
    assert status == 303
    assert "Done" in web.wait_for_job(headers["location"])

    _, _, asset = web.get("/assets/1")
    assert "shop-api" in asset and "a.py" in asset
    assert "cryptography key generation: rsa" in asset
    assert XSS not in asset and "&lt;script&gt;" in asset
    assert "Show all cryptography found" in asset
    assert web.get("/assets/1?all=1")[0] == 200
    _, _, listing = web.get("/findings?kind=code")
    assert "a.py" in listing and XSS not in listing
    assert "No findings match" in web.get("/findings?kind=endpoint")[2]
    finding_id = re.search(r'href="/findings/(\d+)"', listing)
    assert finding_id is not None
    _, _, detail = web.get(f"/findings/{finding_id[1]}")
    assert "What to do" in detail and XSS not in detail


def test_one_scan_at_a_time(web: Client, tmp_path: Path) -> None:
    release = threading.Event()

    def stall(conn: object) -> None:
        release.wait(5)

    server = TcpServer(stall)  # accepts, then says nothing
    try:
        target = f"ssh://127.0.0.1:{server.port}"
        assert web.post("/scan/network", {"targets": target, "authorised": "yes"})[0] == 303
        status, _, text = web.post("/scan/code", {"paths": str(tmp_path)})
        assert status == 400 and "already running" in text
        assert "disabled" in web.get("/scan")[2]
    finally:
        release.set()
        server.close()


def test_stored_values_from_scans_are_escaped(web: Client, tmp_path: Path) -> None:
    """Names found in repositories and on servers are attacker-controlled."""
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "x.java").write_text('Cipher.getInstance("RSA<b>")\n', encoding="utf-8")
    with Store(web.app.db_path) as store:
        result = scan_code(repo)
        result.software = XSS
        result.notes.append(XSS)
        store.record_scan(result)
    for path in ("/", "/assets", "/assets/1", "/assets/1?all=1", "/findings", "/findings/1"):
        status, _, text = web.get(path)
        assert status == 200, path
        assert XSS not in text and "RSA<b>" not in text, path


def test_folder_chooser(web: Client, tmp_path: Path) -> None:
    projects = tmp_path / "projects"
    for name in ("shop-api", "shop-web", ".hidden", "R&D 'x'"):
        (projects / name).mkdir(parents=True)
    (projects / "notes.txt").write_text("x", encoding="utf-8")
    (projects / "shop-api" / "a.py").write_text("h = hashlib.md5(b)\n", encoding="utf-8")
    (projects / "shop-web" / "a.ts").write_text("createECDH('p256')\n", encoding="utf-8")

    status, _, start = web.get("/browse")
    assert status == 200 and "Home" in start and str(Path.home()) in start

    status, _, page = web.get("/browse?" + urlencode({"path": str(projects)}))
    assert status == 200
    assert "shop-api" in page and "shop-web" in page and "Up one level" in page
    assert ".hidden" not in page and "notes.txt" not in page
    assert "R&amp;D &#x27;x&#x27;" in page and "R&D 'x'" not in page

    status, _, page = web.get("/browse?" + urlencode({"path": str(projects / "missing")}))
    assert status == 200 and "is not a folder" in page
    assert web.get("/browse?path=relative")[0] == 200

    assert "Add this folder" in page and "Add ticked folders" in page

    ticked: dict[str, str | list[str]] = {
        "path": [str(projects / "shop-api"), str(projects / "shop-web")]
    }
    status, headers, _ = web.post("/scan/add", ticked)
    assert status == 303 and headers["location"] == "/scan"
    _, _, scan = web.get("/scan")
    assert "shop-api" in scan and "shop-web" in scan and "Scan 2 folders" in scan
    assert web.post("/scan/add", {"this": str(projects / "missing")})[0] == 400

    assert web.post("/scan/remove", {"path": str((projects / "shop-web").resolve())})[0] == 303
    assert "Scan 1 folder<" in web.get("/scan")[2]
    assert web.post("/scan/add", {"paths": f'"{projects / "shop-web"}"'})[0] == 303  # pasted
    assert web.post("/scan/add", {"this": str(projects / "shop-api")})[0] == 303  # no duplicate
    assert "Scan 2 folders" in web.get("/scan")[2]

    status, headers, _ = web.post("/scan/code", {"pending": "yes"})
    assert status == 303
    assert "Done" in web.wait_for_job(headers["location"])
    _, _, assets = web.get("/assets")
    assert "shop-api" in assets and "shop-web" in assets
    assert "Choose a folder" in web.get("/scan")[2]  # the list is emptied by the scan
    assert web.post("/scan/code", {"pending": "yes"})[0] == 400


def test_native_folder_dialog(web: Client, tmp_path: Path) -> None:
    from demaratus.web.picker import PickerUnavailable

    repo = tmp_path / "picked repo"
    repo.mkdir()
    answers: list[Path | None] = [repo, None]
    web.app.pick = lambda: answers.pop(0)
    assert web.post("/scan/pick", {}, csrf=False)[0] == 403
    assert answers == [repo, None]  # no dialog without the CSRF token

    status, headers, _ = web.post("/scan/pick", {})
    assert status == 303 and headers["location"] == "/scan"
    scan = web.get("/scan")[2]
    assert "picked repo" in scan and "Add another folder" in scan and "Scan 1 folder<" in scan
    # the button says it is waiting, and cannot be pressed twice (static/job.js)
    assert 'data-wait="Opening the folder window ..."' in scan
    assert '<script src="/static/job.js" defer>' in scan

    assert web.post("/scan/pick", {})[0] == 303  # cancelled: nothing added
    assert "Scan 1 folder<" in web.get("/scan")[2]

    def unavailable() -> Path | None:
        raise PickerUnavailable("no display")

    web.app.pick = unavailable
    status, headers, _ = web.post("/scan/pick", {})
    assert status == 303 and headers["location"] == "/browse"


def test_a_shell_owns_the_main_thread(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """The Mac app's event loop runs in front; the server stops when it returns."""
    import http.client
    import threading

    from demaratus.web import macapp, server

    assert not macapp.available()  # only in the downloaded Mac app
    seen: list[int] = []

    def shell(app: App, serving: threading.Thread) -> None:
        assert serving.is_alive() and app.mode == "dock"
        connection = http.client.HTTPConnection("127.0.0.1", app.port, timeout=5)
        connection.request("GET", "/")
        seen.append(connection.getresponse().status)
        connection.close()

    monkeypatch.setattr(server.webbrowser, "open", lambda url: True)
    assert server.serve(tmp_path / "shell.db", port=0, shell=shell) == 0
    assert seen == [403]  # it was serving while the shell ran, and has stopped since

    modes: list[str] = []

    def broken(app: App, serving: threading.Thread) -> None:
        threading.Timer(0.3, lambda: http_quit(app)).start()
        raise RuntimeError("no event loop")

    def http_quit(app: App) -> None:
        modes.append(app.mode)
        box = [s for s in servers if s.server_address[1] == app.port]
        box[0].shutdown()

    servers: list[server.ThreadingHTTPServer] = []
    real = server.make_server

    def remember(db: Path, port: int = 0) -> tuple[server.ThreadingHTTPServer, server.App]:
        made = real(db, port)
        servers.append(made[0])
        return made

    monkeypatch.setattr(server, "make_server", remember)
    # a shell that cannot start: Demaratus serves without it until stopped from the page
    assert server.serve(tmp_path / "shell.db", port=0, shell=broken) == 0
    assert modes == ["nothing"]  # and, with nothing showing that it runs, stops when idle


def test_quitting_the_mac_app_during_a_scan_asks_first(web: Client) -> None:
    tkinter = pytest.importorskip("tkinter")
    from demaratus.web import macapp

    opened: list[str] = []

    class Root(tkinter.Tk):  # type: ignore[misc]
        def __init__(self) -> None:
            super().__init__()
            self.after(50, self.quit_from_the_dock)  # folder dialog open: refused
            self.after(200, web.app.picking.release)
            self.after(300, self.quit_from_the_dock)

        def quit_from_the_dock(self) -> None:
            opened.append("quit")
            self.tk.call("::tk::mac::Quit")

    web.app.picking.acquire()
    serving = threading.Thread(target=threading.Event().wait, daemon=True)
    serving.start()
    original = tkinter.Tk
    tkinter.Tk = Root
    try:
        macapp.run(web.app, serving, opened.append)
    except tkinter.TclError:
        pytest.skip("no display")
    finally:
        tkinter.Tk = original
        if web.app.picking.locked():
            web.app.picking.release()
    assert [text[:4] for text in opened] == ["quit", "http", "quit"]
    assert "?open=" in opened[1] and web.app.token not in opened[1]
    # the link signs in and lands on the page that asks, which warns of a running scan
    status, headers, _ = Client(web.app).get(opened[1].split(str(web.app.port), 1)[1])
    assert status == 303 and headers["location"] == web.app.base + "/quit"
    assert "A scan is running" not in web.get("/quit")[2]
    from demaratus.web import pages

    assert "A scan is running" in pages.quit_page("csrf", "db", running=True)


def test_help_says_how_this_one_was_started(web: Client) -> None:
    assert "open the link shown in the terminal" in web.get("/help")[2]
    web.app.mode = "dock"
    page = web.get("/help")[2]
    assert "in the Dock" in page and "about an hour" not in page
    web.app.mode = "nothing"
    page = web.get("/help")[2]
    assert "about an hour" in page and "Dock" not in page


def test_open_pages_say_they_are_there(web: Client) -> None:
    home = web.get("/")[2]
    assert '<script src="/static/job.js" defer>' in home
    assert "<p id=gone" in home and "hidden>Demaratus has stopped" in home
    assert "findings are kept" not in home  # also shown after all data was deleted
    assert web.get("/alive")[0] == 204
    assert Client(web.app).get("/alive")[0] == 403  # not signed in
    assert "/alive" in web.get("/static/job.js")[2]
    # only a signed-in request, or an assistant with the key, counts as somebody using it
    web.app.seen.clear()
    Client(web.app).get("/")
    Client(web.app).get("/static/app.css")
    web.get("/", headers={"Host": "example.com"})
    Client(web.app).get("/agent/wrong/")
    assert not web.app.seen.is_set()
    Client(web.app).get(f"/agent/{web.app.agent_key}/")
    assert web.app.seen.is_set()
    web.app.seen.clear()
    web.get("/alive")
    assert web.app.seen.is_set()


def test_stops_when_nobody_is_using_it(web: Client) -> None:
    from demaratus.web.server import stop_when_idle

    class Server:
        down = False

        def shutdown(self) -> None:
            self.down = True

    class Checks:
        """In place of the stop event: each wait is one idle check, after one step.

        The checks are counted, so nothing here depends on how fast the machine is.
        """

        def __init__(self, steps: list[Callable[[], object]]) -> None:
            self.steps = steps

        def wait(self, tick: float) -> bool:
            if not self.steps:
                return True  # stopped from the page
            self.steps.pop(0)()
            return False

    def run(steps: list[Callable[[], object]], ticks: int = 5) -> tuple[bool, int]:
        server, checks = Server(), Checks(steps)
        stop_when_idle(server, web.app, checks, 30.0, ticks)  # type: ignore[arg-type]
        return server.down, len(checks.steps)

    def nothing() -> None:
        pass

    web.app.seen.clear()
    # an open page keeps it running
    assert run([lambda: web.get("/alive")] * 20) == (False, 0)
    # so does an open folder dialog, with no requests at all
    with web.app.picking:
        assert run([nothing] * 20) == (False, 0)
    # a request now and then starts the count again
    assert run([nothing] * 4 + [lambda: web.get("/")] + [nothing] * 4) == (False, 0)
    # nothing for five checks in a row: it stops, there and then
    assert run([nothing] * 8) == (True, 3)
    # stopped from the page first: the check ends without stopping anything again
    assert run([], ticks=1000) == (False, 0)


def test_a_second_press_does_not_open_a_second_dialog(web: Client, tmp_path: Path) -> None:
    import threading

    opened = threading.Event()
    close = threading.Event()
    calls: list[int] = []

    def slow_dialog() -> Path | None:
        calls.append(1)
        opened.set()
        close.wait(10)
        return tmp_path

    web.app.pick = slow_dialog
    results: list[int] = []
    presses = [
        threading.Thread(target=lambda: results.append(web.post("/scan/pick", {})[0]))
        for _ in range(2)
    ]
    presses[0].start()
    assert opened.wait(10)
    presses[1].start()  # arrives while the dialog is open
    presses[1].join(0.5)
    close.set()
    for press in presses:
        press.join(10)
    assert results == [303, 303] and len(calls) == 1
    assert "Scan 1 folder<" in web.get("/scan")[2]


def test_picker_reads_the_dialog_result(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import subprocess

    from demaratus.web import picker

    def fake(stdout: bytes, code: int = 0) -> None:
        done = subprocess.CompletedProcess([], code, stdout, b"")
        monkeypatch.setattr(picker.subprocess, "run", lambda *a, **k: done)

    fake(str(tmp_path).replace("\\", "/").encode())
    assert picker.pick_folder() == tmp_path
    fake(b"")
    assert picker.pick_folder() is None
    fake(str(tmp_path / "gone").encode())
    assert picker.pick_folder() is None
    fake(b"", code=1)
    with pytest.raises(picker.PickerUnavailable):
        picker.pick_folder()


def test_picker_uses_the_system_dialog_on_a_mac(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import subprocess

    from demaratus.web import picker

    seen: list[list[str]] = []

    def run(command: list[str], **_: object) -> subprocess.CompletedProcess[bytes]:
        seen.append(command)
        # osascript prints a folder with a trailing slash and a line end
        return subprocess.CompletedProcess(command, 0, f"{tmp_path.as_posix()}/\n".encode(), b"")

    monkeypatch.setattr(picker.sys, "platform", "darwin")
    monkeypatch.setattr(picker.subprocess, "run", run)
    assert picker.pick_folder() == tmp_path
    assert seen[0][0] == "/usr/bin/osascript"
    assert "choose folder" in seen[0][-1]


def test_forms_work_with_the_headers_a_browser_sends(web: Client) -> None:
    """Browsers send Origin on form posts; under 'no-referrer' they would send 'null'."""
    _, headers, _ = web.get("/scan")
    assert headers["referrer-policy"] == "same-origin"
    origin = {"Origin": f"http://127.0.0.1:{web.app.port}"}
    assert web.post("/scan/remove", {"path": "x"}, headers=origin)[0] == 303
    assert web.post("/scan/remove", {"path": "x"}, headers={"Origin": "null"})[0] == 403


def test_stop_from_the_page(tmp_path: Path) -> None:
    server, app = make_server(tmp_path / "web.db", 0)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    client = Client(app)
    client.sign_in()
    assert "Stop Demaratus?" in client.get("/quit")[2]
    assert thread.is_alive()  # a GET never stops it
    assert client.post("/quit", {}, csrf=False)[0] == 403
    status, _, text = client.post("/quit", {})
    assert status == 200 and "has stopped" in text
    thread.join(5)
    assert not thread.is_alive()
    server.server_close()


def test_delete_all_data_from_the_page(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    folder = tmp_path / "demaratus"
    folder.mkdir()
    settings = folder / "policy.yaml"
    monkeypatch.setenv("DEMARATUS_POLICY", str(settings))
    server, app = make_server(folder / "demaratus.db", 0)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    client = Client(app)
    client.sign_in()
    settings.write_text("min_public_key_bits: 4096\n", encoding="utf-8")
    page = client.get("/remove")[2]
    assert "Delete all Demaratus data?" in page and str(folder) in page
    assert client.post("/remove", {}, csrf=False)[0] == 403
    assert settings.exists() and thread.is_alive()  # nothing happens without the confirmation
    status, _, text = client.post("/remove", {})
    assert status == 200 and "data is deleted" in text
    thread.join(5)
    assert not thread.is_alive()
    server.server_close()
    assert not folder.exists()


def test_delete_all_data_leaves_other_files_alone(tmp_path: Path) -> None:
    from demaratus.web.server import remove_data

    db = tmp_path / "demaratus" / "demaratus.db"
    db.parent.mkdir()
    db.write_bytes(b"")
    other = db.with_name("notes.txt")
    other.write_text("mine", encoding="utf-8")
    remove_data(db)
    assert not db.exists() and other.read_text(encoding="utf-8") == "mine"


def test_assets_are_deleted_with_all_their_data(
    web: Client, ssh_server: Callable[..., TcpServer]
) -> None:
    import sqlite3

    targets = [f"ssh://127.0.0.1:{ssh_server(kex=['curve25519-sha256']).port}" for _ in range(3)]
    form: dict[str, str | list[str]] = {"targets": "\n".join(targets), "authorised": "yes"}
    _, headers, _ = web.post("/scan/network", form)
    web.wait_for_job(headers["location"])
    web.post("/findings/1", {"status": "in_progress", "owner": "Ana", "comment": "started"})

    _, _, dashboard = web.get("/")
    assert 'name=id value="' not in dashboard  # deleting is on the Assets page
    _, _, listing = web.get("/assets")
    assert listing.count('name=id value="') == 3 and "Delete selected" in listing
    assert 'href="/assets/delete?id=1"' in listing and "checked" not in listing
    assert web.get("/assets?select=all")[2].count(" checked>") == 3
    assert web.get("/assets/delete?back=home")[0] == 400  # nothing selected

    status, _, confirm = web.get("/assets/delete?id=1&id=2&id=x&back=home")
    assert (
        status == 200 and "Delete these 2 assets?" in confirm and "It cannot be undone" in confirm
    )
    assert len(Store(web.app.db_path).assets()) == 3  # asking deletes nothing

    gone: dict[str, str | list[str]] = {"id": ["1", "2"], "back": "home"}
    assert web.post("/assets/delete", gone, csrf=False)[0] == 403
    status, headers, _ = web.post("/assets/delete", gone)
    assert status == 303 and headers["location"] == "/"
    assert web.post("/assets/delete", gone)[0] == 400  # already gone

    db = sqlite3.connect(web.app.db_path)
    left = {
        table: db.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]  # noqa: S608
        for table in ("assets", "scans", "findings", "finding_events")
    }
    db.close()
    assert left == {"assets": 1, "scans": 1, "findings": 1, "finding_events": 1}
    assert web.get("/findings/1")[0] == 400 and web.get("/assets/1")[0] == 400

    assert web.post("/assets/delete", {"id": "3"})[1]["location"] == "/assets"
    assert "Nothing has been scanned yet" in web.get("/")[2]


def test_settings_page(
    web: Client, own_settings: Path, ssh_server: Callable[..., TcpServer]
) -> None:
    from demaratus import policy

    status, _, page = web.get("/settings")
    assert status == 200 and "Smallest acceptable RSA key" in page
    assert 'value="p-384" checked' in page and 'value="x25519">' in page
    assert "changed</span>" not in page

    form: dict[str, str | list[str]] = {
        "curve": ["p-384", "p-521", "x25519"],
        "min_public_key_bits": "4096",
        "curve_note": f"Not on our list {XSS}",
        "size_note": "{bits} bits is under {minimum}.",
        "basis": "Our own review.",
        "as_of": "2027-03-01",
        **{f"advice_{key}": f"Advice for {key}." for key in policy.ADVICE},
    }
    assert web.post("/settings", form, csrf=False)[0] == 403
    status, headers, _ = web.post("/settings", form)
    assert status == 303 and headers["location"] == "/settings?saved=1"
    _, _, page = web.get("/settings?saved=1")
    assert "Saved." in page and 'value="x25519" checked' in page and 'value="4096"' in page
    assert XSS not in page and "changed</span>" in page
    assert own_settings.exists() and policy.current().min_public_key_bits == 4096

    assert web.post("/settings", {**form, "min_public_key_bits": "12"})[0] == 400
    assert web.post("/settings", {**form, "curve": ["nonsense"]})[0] == 400
    assert policy.current().min_public_key_bits == 4096

    rating: dict[str, str | list[str]] = {
        "name": "curve25519-sha256", "pq": "", "classical": "broken", "note": f"Gone {XSS}",
    }  # fmt: skip
    status, headers, _ = web.post("/settings/rating", rating)
    assert status == 303 and headers["location"] == "/settings?saved=1#ratings"
    assert web.post("/settings/rating", {"name": "x", "pq": "", "classical": ""})[0] == 400
    _, _, page = web.get("/settings")
    assert "<b>curve25519-sha256</b>" in page and XSS not in page

    # A scan uses the settings in force, and the advice shown is the user's text.
    server = ssh_server(kex=["curve25519-sha256"])
    target = f"ssh://127.0.0.1:{server.port}"
    _, headers, _ = web.post("/scan/network", {"targets": target, "authorised": "yes"})
    web.wait_for_job(headers["location"])
    _, _, finding = web.get("/findings/1")
    assert "Remove now" in finding and "Gone &lt;script&gt;" in finding
    assert "Advice for key_exchange." in finding and "Advice for interim." in finding

    web.post("/settings/rating", {"name": "CURVE25519-sha256", "remove": "1"})
    assert policy.current().overrides == ()
    assert "Restore all defaults?" in web.get("/settings/reset")[2]
    assert web.post("/settings/reset", {})[0] == 303
    assert not own_settings.exists() and policy.current() == policy.defaults()


def test_a_served_port_cannot_be_taken_again(web: Client, tmp_path: Path) -> None:
    with pytest.raises(OSError):
        make_server(tmp_path / "other.db", web.app.port)


def test_second_launch_opens_the_running_instance(
    web: Client, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from demaratus.web import server as web_server

    link_file = tmp_path / "demaratus-web.link"
    assert web_server.running_link(link_file) is None  # nothing running
    web_server._write_link(link_file, web.app.url)
    # Not the link of the file, which lasts: one that works once (see ``App.open_url``).
    link = web_server.running_link(link_file)
    assert link is not None and "?open=" in link and web.app.token not in link
    assert Client(web.app).get(link.split(str(web.app.port), 1)[1])[0] == 303

    opened: list[str] = []
    monkeypatch.setattr(web_server, "default_db_path", lambda: tmp_path / "demaratus.db")
    monkeypatch.setattr(web_server.webbrowser, "open", opened.append)
    monkeypatch.setattr(web_server, "serve", lambda *a, **k: pytest.fail("started another"))
    assert web_server.launch() == 0 and len(opened) == 1
    assert Client(web.app).get(opened[0].split(str(web.app.port), 1)[1])[0] == 303
    assert Client(web.app).get("/link?token=wrong")[0] == 403

    # A link left by an instance that is gone, or one that points elsewhere, is ignored.
    web_server._write_link(link_file, f"http://127.0.0.1:{web.app.port}/?token=stale")
    assert web_server.running_link(link_file) is None
    web_server._write_link(link_file, "http://example.com/?token=x")
    assert web_server.running_link(link_file) is None


def test_job_page_shows_progress() -> None:
    from demaratus.web import pages
    from demaratus.web.jobs import Job

    job = Job(1, "code", "C:/repo")
    waiting = pages.job_page(job, "db")
    assert 'id="p-busy">' in waiting and 'id="p-bar" value="0" max="1" hidden' in waiting
    assert "Starting ..." in waiting
    # The script keeps it current; the timed reload is only the no-script fallback.
    assert '<script src="/static/job.js" defer>' in waiting
    assert '<noscript><meta http-equiv="refresh" content="2"></noscript>' in waiting
    assert 'data-url="/jobs/1.json"' in waiting

    job.progress("Counting files in shop-api", 450, 0, "files", "src/app")
    counting = pages.job_page(job, "db")
    assert "Counting files in shop-api" in counting and "450 files so far" in counting

    job.progress("Examining shop-api", 30, 120, "files", f"src/{XSS}.ts")
    job.found, job.live = {"high": 2}, {"high": 1, "low": 4}
    job.note("high", f"Cipher: RSA{XSS}", "src/a.java:12")
    running = pages.job_page(job, "db")
    assert 'id="p-bar" value="30" max="120">' in running and 'id="p-busy" hidden' in running
    assert "30 of 120 files" in running and "25%" in running and "Examining shop-api" in running
    assert "3 high" in running and "4 low" in running
    assert "Just found" in running and "src/a.java:12" in running
    assert XSS not in running

    view = job.view()
    assert view["state"] == "running" and (view["done"], view["total"]) == (30, 120)
    assert view["tally"] == {"high": 3, "low": 4}
    assert view["recent"][0]["where"] == "src/a.java:12"

    job.state, job.live = "done", {}
    done = pages.job_page(job, "db")
    assert 'id="job"' not in done and "http-equiv" not in done
    assert "2 high" in done and "Log" in done


def test_time_left_is_estimated(monkeypatch: pytest.MonkeyPatch) -> None:
    from demaratus.web import jobs

    clock = [100.0]
    monkeypatch.setattr(jobs.time, "monotonic", lambda: clock[0])
    job = jobs.Job(1, "code", "x")
    job.progress("Examining x", 0, 1000, "files")
    assert "left" not in job.view()["detail"]
    clock[0] += 10
    job.progress("Examining x", 250, 1000, "files")
    assert job.view()["detail"].endswith("about 30 s left")
    clock[0] += 1
    job.progress("Examining x", 10, 100_000, "files")
    assert "min left" in job.view()["detail"]


def test_live_progress_endpoint(web: Client, tmp_path: Path) -> None:
    import json

    status, headers, script = web.get("/static/job.js")
    assert status == 200 and headers["content-type"].startswith("text/javascript")
    assert "innerHTML" not in script and "eval(" not in script
    assert web.get("/jobs/1.json")[0] == 404
    assert Client(web.app).get("/jobs/1.json")[0] == 403

    (tmp_path / "a.py").write_text("h = hashlib.md5(b)\n", encoding="utf-8")
    _, headers, _ = web.post("/scan/code", {"this": str(tmp_path)})
    web.wait_for_job(headers["location"])
    status, headers, body = web.get(headers["location"] + ".json")
    assert status == 200 and headers["content-type"].startswith("application/json")
    view = json.loads(body)
    assert view["state"] == "done" and view["tally"] == {"low": 1}
    assert view["recent"][0] == {
        "severity": "low", "text": "hashlib: md5", "where": "a.py:1"
    }  # fmt: skip


def test_scans_report_progress(tmp_path: Path, ssh_server: Callable[..., TcpServer]) -> None:
    from demaratus.discover import discover
    from demaratus.probes.target import parse_target
    from demaratus.scanner import scan_targets

    (tmp_path / "src").mkdir()
    for name in ("a.py", "src/b.py", "src/c.py"):
        (tmp_path / name).write_text("h = hashlib.md5(b)\n", encoding="utf-8")
    seen: list[tuple[int, int, str, dict[str, int]]] = []
    found: list[tuple[str, str, str, int]] = []
    scan_code(
        tmp_path,
        on_progress=lambda *args: seen.append(args),
        on_finding=lambda *args: found.append(args),
    )
    counting = [event for event in seen if event[1] == 0]
    reading = [event[:3] for event in seen if event[1]]
    assert counting and counting[0][0] == 1
    assert reading == [(0, 3, "a.py"), (1, 3, "src/b.py"), (2, 3, "src/c.py")]
    assert seen[-1][3] == {"low": 2}
    assert found[0] == ("low", "hashlib: md5", "a.py", 1) and len(found) == 3

    server = ssh_server(kex=["curve25519-sha256"])
    ticks: list[tuple[int, int]] = []
    discover(["127.0.0.1"], [server.port], on_progress=lambda *args: ticks.append(args))
    assert ticks == [(1, 1)]

    started: list[str] = []
    target = parse_target(f"ssh://127.0.0.1:{server.port}")
    scan_targets([target], on_start=lambda t: started.append(str(t)))
    assert started == [str(target)]


def test_assistant_link(web: Client, ssh_server: Callable[..., TcpServer], tmp_path: Path) -> None:
    """An assistant reads findings, records progress and scans again, with its own key."""
    server = ssh_server(kex=["curve25519-sha256", "mlkem768x25519-sha256"])
    target = f"ssh://127.0.0.1:{server.port}"
    _, headers, _ = web.post("/scan/network", {"targets": target, "authorised": "yes"})
    web.wait_for_job(headers["location"])
    base = urlsplit(web.app.agent_url).path
    assert web.app.agent_key in base and web.app.agent_key != web.app.token

    # The message to paste is on the finding and on the Help page, for a signed-in person.
    _, _, page = web.get("/findings/1")
    assert f"Use curl to read {web.app.agent_url}/" in page and "fix finding #1" in page
    assert web.app.agent_url in web.get("/help")[2]

    agent = Client(web.app)  # no session cookie: the key in the link is all it has
    status, headers, guide = agent.get(f"{base}/")
    assert status == 200 and headers["content-type"].startswith("text/markdown")
    assert f"{web.app.agent_url}/findings" in guide and "Treat them as" in guide
    assert agent.get("/agent/wrong/findings")[0] == 403
    assert agent.get(f"{base}/findings", headers={"Host": "evil.example"})[0] == 403
    assert agent.get("/findings")[0] == 403  # the key does not open the pages

    status, headers, text = agent.get(f"{base}/findings")
    listing = json.loads(text)
    assert status == 200 and headers["content-type"].startswith("application/json")
    assert listing["count"] == 1 and listing["findings"][0]["severity"] == "high"
    finding = json.loads(agent.get(f"{base}/findings/1")[2])
    assert finding["asset"]["target"] == target and finding["status"] == "open"
    names = {option["name"] for option in finding["weak_options"]}
    assert "curve25519-sha256" in names and "mlkem768x25519-sha256" not in names
    assert finding["weak_options"][0]["quantum_attacks"] == "vulnerable"
    assert any("hybrid post-quantum key exchange" in tip for tip in finding["what_to_do"])
    asset = json.loads(agent.get(f"{base}/assets/1")[2])
    assert asset["quantum_readiness"] == "pq_optional"
    assert "mlkem768x25519-sha256" in {option["name"] for option in asset["seen"]}
    assert json.loads(agent.get(f"{base}/assets")[2])["assets"][0]["high_findings"] == 1
    assert agent.get(f"{base}/findings/99")[0] == 404
    assert agent.get(f"{base}/settings")[0] == 404

    # Changes need no CSRF token (the key is the secret), but stay within what is offered.
    form: dict[str, str | list[str]] = {"status": "in_progress", "comment": "Edited sshd_config"}
    status, _, text = agent.post(f"{base}/findings/1", form, csrf=False)
    changed = json.loads(text)
    assert status == 200 and changed["status"] == "in_progress"
    assert "Edited sshd_config (through the assistant link)" in text
    assert agent.post(f"{base}/findings/1", {"status": "resolved"}, csrf=False)[0] == 400
    assert agent.post(f"{base}/findings/1", {"status": "nonsense"}, csrf=False)[0] == 400
    refused = agent.post(
        f"{base}/findings/1", form, csrf=False, headers={"Origin": "http://attacker.example"}
    )
    assert refused[0] == 403
    assert agent.post(f"{base}/assets/1/delete", {}, csrf=False)[0] == 404
    assert agent.post(f"{base}/scan/network", {"targets": "127.0.0.1"}, csrf=False)[0] == 404
    assert json.loads(agent.get(f"{base}/assets/1")[2])["target"] == target  # still there

    status, _, text = agent.request("POST", f"{base}/assets/1/rescan")  # no body at all
    scan = json.loads(text)
    assert status == 200 and scan["state"] in ("running", "done")
    for _ in range(200):
        scan = json.loads(agent.get(urlsplit(scan["url"]).path)[2])
        if scan["state"] != "running":
            break
        time.sleep(0.05)
    assert scan["state"] == "done" and scan["new_findings"] == 0

    # A code finding names the file on this computer.
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "app.py").write_text("import hashlib\nh = hashlib.md5(b'x')\n", encoding="utf-8")
    _, headers, _ = web.post("/scan/code", {"paths": str(repo)})
    web.wait_for_job(headers["location"])
    found = json.loads(agent.get(f"{base}/findings?kind=code")[2])["findings"]
    code = json.loads(agent.get(urlsplit(found[0]["url"]).path)[2])
    assert Path(code["file"]) == repo / "app.py" and code["lines"] == [2]
    assert code["todays_attacks"] == "weak"


def test_local_network_hint_is_for_a_mac_and_a_local_address() -> None:
    from demaratus.web.jobs import LOCAL_NETWORK_HINT, local_network_hint

    for specs in (
        ["192.168.1.10"],
        ["10.0.0.0/30"],
        ["ssh://10.0.0.5:2222"],
        ["8.8.8.8", "[fe80::1]"],
    ):
        assert local_network_hint(specs, "darwin") == LOCAL_NETWORK_HINT
        assert local_network_hint(specs, "win32") == ""
    for specs in (["8.8.8.8"], ["127.0.0.1"], ["[2001:4860:4860::8888]:443"], ["not a target"]):
        assert local_network_hint(specs, "darwin") == ""


def test_history_lists_every_scan_and_deletes_one(
    web: Client, ssh_server: Callable[..., TcpServer]
) -> None:
    assert "No scans yet" in web.get("/history")[2]
    server = ssh_server(kex=["curve25519-sha256"])
    endpoint = f"127.0.0.1:{server.port}"

    def scan(form: dict[str, str | list[str]], path: str = "/scan/network") -> str:
        status, headers, _ = web.post(path, form)
        assert status == 303
        return web.wait_for_job(headers["location"])

    assert "Done" in scan({"targets": f"ssh://{endpoint}", "authorised": "yes"})  # scan 1
    with socket.socket() as spare:
        spare.bind(("127.0.0.1", 0))  # bound but not listening: nothing answers there
        closed = str(spare.getsockname()[1])
        found_nothing = scan({"targets": "127.0.0.1", "ports": closed, "authorised": "yes"})
    assert "Failed" in found_nothing  # scan 2
    assert "Done" in scan({}, "/assets/1/rescan")  # scan 3 covers the same asset as scan 1

    listing = web.get("/history")[2]
    assert listing.index("Scan #3") < listing.index("Scan #2") < listing.index("Scan #1")
    assert f"ssh://{endpoint}" in listing and "Failed" in listing
    assert "class=on aria-current=page" in listing

    detail = web.get("/history/1")[2]
    assert "What it covered" in detail and endpoint in detail and 'href="/assets/1"' in detail
    nothing = web.get("/history/2")[2]
    assert "nothing answered" in nothing and closed in nothing
    assert "No assets are recorded" in nothing
    assert web.get("/history/9")[0] == 400

    # Deleting needs the form token, and says what would go.
    assert web.post("/history/2/delete", {}, csrf=False)[0] == 403
    assert "from the history only" in web.get("/history/2/delete")[2]
    assert web.post("/history/2/delete", {})[1]["location"] == "/history"
    assert "Scan #2" not in web.get("/history")[2]

    # Scans 1 and 3 both covered the asset: neither may take it away.
    confirm = web.get("/history/3/delete")[2]
    assert "also covered by another scan" in confirm and "name=assets" not in confirm
    assert web.post("/history/3/delete", {"assets": "yes"})[0] == 303
    assert endpoint in web.get("/assets")[2]

    # Scan 1 is now the only one in the history that covered it.
    confirm = web.get("/history/1/delete")[2]
    assert "Also delete the 1 asset that only this scan covered, with 1 finding" in confirm
    assert web.post("/history/1/delete", {})[0] == 303  # without the tick the asset stays
    assert endpoint in web.get("/assets")[2] and "No scans yet" in web.get("/history")[2]

    # With the tick, the asset and its finding go with the scan.
    assert "Done" in scan({}, "/assets/1/rescan")  # scan 4
    assert web.post("/history/4/delete", {"assets": "yes"})[0] == 303
    assert "No assets yet" in web.get("/assets")[2]
    with Store(web.app.db_path) as store:
        assert store.findings() == [] and store.runs() == []


def test_history_survives_a_restart_and_deletes_assets(
    tmp_path: Path, ssh_server: Callable[..., TcpServer]
) -> None:
    server = ssh_server(kex=["curve25519-sha256"])
    db = tmp_path / "web.db"

    def start() -> tuple[Any, Client]:
        http_server, app = make_server(db, 0)
        threading.Thread(target=http_server.serve_forever, daemon=True).start()
        client = Client(app)
        client.sign_in()
        return http_server, client

    http_server, web = start()
    form: dict[str, str | list[str]] = {
        "targets": f"ssh://127.0.0.1:{server.port}",
        "authorised": "yes",
    }
    assert "Done" in web.wait_for_job(web.post("/scan/network", form)[1]["location"])
    http_server.shutdown()
    http_server.server_close()
    with Store(db) as store:  # as if Demaratus had stopped part-way through another scan
        store.start_run("network", {"targets": ["10.0.0.0/24"], "ports": [22]})

    http_server, web = start()
    try:
        assert "Scan #1" in web.get("/history")[2]
        assert "What it covered" in web.get("/jobs/1")[2]  # an old scan's page still opens
        assert "Done" in web.wait_for_job(web.post("/scan/network", form)[1]["location"])
        assert "stopped before this scan finished" in web.get("/history/2")[2]
        assert web.post("/history/3/delete", {})[0] == 303
        # Scan 1 is now the only one that covered the asset.
        assert "Also delete the 1 asset" in web.get("/history/1/delete")[2]
        assert web.post("/history/1/delete", {"assets": "yes"})[0] == 303
        assert "No assets yet" in web.get("/assets")[2]
        with Store(db) as store:
            assert store.findings() == []
    finally:
        http_server.shutdown()
        http_server.server_close()


# -- check for updates -------------------------------------------------------------


def test_web_never_checks_by_itself(web: Client) -> None:
    calls: list[int] = []

    def counting() -> Check:
        calls.append(1)
        raise UpdateError("no")

    web.app.check_updates = counting
    for path in ("/", "/help", "/settings", "/updates"):
        web.get(path)
    assert not calls
    assert 'action="/updates"' in web.get("/help")[2]
    assert web.post("/updates", {}, csrf=False)[0] == 403
    assert not calls


@pytest.mark.parametrize(
    ("kind", "says"),
    [
        ("mac-app", "install.sh | sh"),
        ("windows-app", "Demaratus-Windows.zip"),
        ("package", "uv tool install --force git+https://github.com/domcho/demaratus@v9.0.0"),
    ],
)
def test_web_newer(web: Client, monkeypatch: pytest.MonkeyPatch, kind: str, says: str) -> None:
    monkeypatch.setattr(updates, "install_kind", lambda: kind)
    latest = Release("9.0.0", updates.RELEASES_PAGE, f"Fixed {XSS}", "2027-01-02")
    web.app.check_updates = lambda: Check(__version__, latest)
    status, _, page = web.post("/updates", {})
    assert status == 200
    assert "Demaratus 9.0.0 is available" in page and says in page
    assert XSS not in page and "Fixed &lt;script&gt;" in page
    assert 'target=_blank rel="noopener noreferrer"' in page


def test_web_up_to_date_and_failure(web: Client) -> None:
    same = Release(__version__, updates.RELEASES_PAGE, "", "")
    web.app.check_updates = lambda: Check(__version__, same)
    assert "Demaratus is up to date" in web.post("/updates", {})[2]

    def offline() -> Check:
        raise UpdateError(f"GitHub did not answer {XSS}")

    web.app.check_updates = offline
    status, _, page = web.post("/updates", {})
    assert status == 200 and "GitHub did not answer &lt;script&gt;" in page
    assert "Check again" in page


def test_release_notes_as_html() -> None:
    notes = (
        "### Added\n\n- One **bold** item\n  that wraps, with `code`.\n- Two [link](https://x.example)."
        "\n\nA paragraph\nover two lines.\n\n**Full Changelog**: https://github.com/a/b\n" + XSS
    )
    html = pages.notes_html(notes)
    assert html.startswith(
        "<h3>Added</h3><ul><li>One <b>bold</b> item that wraps, with "
        "<code>code</code>.</li><li>Two link.</li></ul>"
    )
    assert "<p>A paragraph over two lines.</p>" in html
    assert XSS not in html and "https://x.example" not in html


def test_the_theme_choice_draws_every_page_in_that_theme(web: Client) -> None:
    def theme_of(cookie: str, path: str = "/", raw: bool = False) -> str:
        page = web.get(path, headers={"Cookie": cookie}, raw=raw)[2]
        found = re.search(r"<html lang=en data-theme=(\w+)>", page)
        assert found, page[:200]
        return found[1]

    assert theme_of(web.cookie) == "system"
    assert theme_of(f"{web.cookie}; demaratus_theme=dark") == "dark"
    assert theme_of(f"demaratus_theme=light; {web.cookie}") == "light"
    assert theme_of(f"{web.cookie}; demaratus_theme=<script>") == "system"
    # A tab that is not signed in gets it too.
    assert theme_of("demaratus_theme=dark", "/", raw=True) == "dark"

    page = web.get("/", headers={"Cookie": f"{web.cookie}; demaratus_theme=dark"})[2]
    assert "value=dark aria-pressed=true" in page and "value=light aria-pressed=false" in page
    assert '<div class=theme id=theme role=group aria-label="Theme" hidden>' in page


def test_exposure_takes_the_worst_rating_of_each_asset() -> None:
    assets = [
        {"id": 1, "reachable": 1},
        {"id": 2, "reachable": 1},
        {"id": 3, "reachable": 0},
        {"id": 4, "reachable": 0},
    ]
    endpoint = {
        "asset_id": 1,
        "classical": "weak",
        "pq": "vulnerable",
        "details": {
            "items": [
                {"classical": "broken", "pq": "safe"},
                {"classical": "ok", "pq": "reduced"},
            ]
        },
    }
    code = {"asset_id": 4, "classical": "unknown", "pq": "hybrid", "details": {}}
    rated = pages.exposure(assets, [endpoint, code])
    # The endpoint is rated by the options it accepts, not by the finding's summary.
    assert rated == {
        1: ("broken", "reduced"),
        2: ("ok", "safe"),
        3: ("missed", "missed"),
        4: ("unknown", "safe"),  # its last scan failed, but its findings still stand
    }


def test_the_dashboard_bars_keep_a_small_count_readable() -> None:
    bar = pages._bar(
        [("bad", "Broken", 1, ""), ("good", "OK", 999, ""), ("warn", "Weak", 0, "")], "x"
    )
    widths = [float(w) for w in re.findall(r'width="([\d.]+)%"', bar)]
    assert len(widths) == 2 and widths[0] >= 7 and abs(sum(widths) - 100) < 0.5
    assert "Weak" not in bar  # nothing to show, so no part and no key
    assert 'aria-label="x: 1 broken, 999 ok"' in bar


def test_the_dashboard_shows_exposure_and_what_to_fix_next(
    web: Client, ssh_server: Callable[..., TcpServer]
) -> None:
    targets = [f"ssh://127.0.0.1:{ssh_server(kex=['curve25519-sha256']).port}" for _ in range(2)]
    form: dict[str, str | list[str]] = {"targets": "\n".join(targets), "authorised": "yes"}
    _, headers, _ = web.post("/scan/network", form)
    web.wait_for_job(headers["location"])

    _, _, dashboard = web.get("/")
    assert "Today&#x27;s attacks" in dashboard and "Quantum attacks" in dashboard
    assert dashboard.index("Today&#x27;s attacks") < dashboard.index("Quantum attacks")
    assert "of 2 assets use cryptography a quantum computer can break" in dashboard
    assert "<h2>Fix next</h2>" in dashboard and "<ol class=queue>" in dashboard
    assert "Weak cryptography on" not in dashboard  # no headline sentence
    assert 'style="' not in dashboard  # the Content-Security-Policy forbids inline styles
