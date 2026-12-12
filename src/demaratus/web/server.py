"""The local web interface: a small HTTP server for one person on one computer.

Security model
- Listens on the loopback address only. There is no option to expose it.
- Opened with a link carrying a random token. Signing in gives a session cookie
  (HttpOnly, SameSite=Strict) holding a different random value, and every page
  lives under a random path (``/s/<random>/``) that the cookie is limited to.
  A browser sends a cookie to every port of 127.0.0.1, so a cookie for ``/``
  would reach any other program listening there; one limited to a path nobody
  else knows is sent to Demaratus alone. Requests without both are refused, so
  other users of the same computer cannot read the findings.
- The link Demaratus hands to a browser itself works once and for two minutes:
  on Linux a program's arguments can be read by every user. The lasting link is
  only printed in the terminal and kept in a file private to the user.
- The Host header must name the loopback address (stops DNS rebinding).
- Every change is a POST carrying a CSRF token, and a cross-site Origin is refused.
- The only script is one static file: scan progress, a waiting button, and a call
  that says a page is open.
  The Content-Security-Policy forbids inline script and anything from elsewhere.
- An AI coding assistant on this computer can be given the assistant link
  (``/agent/<key>``), shown on the Help page and on each finding. Its key is separate
  from the session, lasts until Demaratus stops, and opens only what ``agent.py``
  describes: reading, recording progress on a finding, and scanning an asset again.
"""

from __future__ import annotations

import contextlib
import hmac
import http.client
import json
import os
import re
import secrets
import socket
import sys
import threading
import time
import webbrowser
from collections.abc import Callable
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from importlib import resources
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlencode, urlsplit

from demaratus import policy, updates
from demaratus.code import PROTOCOL as CODE
from demaratus.code import path_of
from demaratus.discover import DEFAULT_PORTS, parse_ports
from demaratus.models import Severity
from demaratus.policy import PolicyError
from demaratus.probes.target import TargetError
from demaratus.store import Status, Store, StoreError, default_db_path
from demaratus.tracking_cli import findings_csv
from demaratus.web import agent, macapp, pages
from demaratus.web.jobs import JobBusy, JobRunner
from demaratus.web.picker import PickerUnavailable, pick_folder

HOST = "127.0.0.1"
COOKIE = "demaratus_session"
# The theme chosen on the page (``static/job.js`` sets it). For every path, so the
# page shown to a tab that is not signed in has it too. Not private: any program on
# this computer could read or set it, so only a known theme name is ever used.
THEME_COOKIE = "demaratus_theme"
MAX_BODY = 64 * 1024
MAX_LINES = 64  # targets or paths per scan form
MAX_FOLDERS = 2000  # listed in the folder chooser
OPEN_SECONDS = 120.0  # how long a link handed to the browser can be used, once
MAX_OPENS = 32  # such links outstanding

# Links in a page are written from the root ("/findings"); as it is sent, a page of
# the session gets them moved under the session's path. The style sheet and fonts
# stay at the root: the page shown to a tab that is not signed in needs them.
_LINK = re.compile(r'\b(href|action|src|data-url)="/(?!static/(?:app\.css|fonts/))')

_HEADERS = {
    "Content-Security-Policy": "default-src 'none'; style-src 'self'; script-src 'self'; "
    "connect-src 'self'; img-src 'self'; font-src 'self'; "
    "form-action 'self'; frame-ancestors 'none'; base-uri 'none'",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "same-origin",
    "Cache-Control": "no-store",
    "Cross-Origin-Resource-Policy": "same-origin",
}
_ACTIVE = [Status.OPEN, Status.IN_PROGRESS]
# Findings that stand for real exposure: a false positive does not, an accepted risk does.
_EXPOSED = [*_ACTIVE, Status.ACCEPTED_RISK]


class HttpError(Exception):
    def __init__(self, status: HTTPStatus, message: str) -> None:
        super().__init__(message)
        self.status = status
        self.message = message


class Redirect(Exception):
    def __init__(self, location: str) -> None:
        super().__init__(location)
        self.location = location


class App:
    """State shared by all requests."""

    def __init__(self, db_path: Path, port: int) -> None:
        self.db_path = db_path
        self.port = port
        self.token = secrets.token_urlsafe(32)  # signs in; printed, never given to a browser
        self.session = secrets.token_urlsafe(32)  # the cookie's value
        self.base = "/s/" + secrets.token_urlsafe(24)  # where the pages are; no trailing slash
        self._opens: dict[str, float] = {}  # links that work once, and when each runs out
        self._opens_lock = threading.Lock()
        self.csrf = secrets.token_urlsafe(32)
        self.agent_key = secrets.token_urlsafe(24)
        self.jobs = JobRunner(db_path)
        self.hosts = {f"{HOST}:{port}", f"localhost:{port}"}
        self.origins = {f"http://{host}" for host in self.hosts}
        self.css = resources.files("demaratus.web").joinpath("static", "app.css").read_bytes()
        self.js = resources.files("demaratus.web").joinpath("static", "job.js").read_bytes()
        fonts = resources.files("demaratus.web").joinpath("static", "fonts")
        self.fonts = {
            item.name: item.read_bytes() for item in fonts.iterdir() if item.name.endswith(".woff2")
        }
        self.pick = pick_folder  # shows the native folder dialog
        self.check_updates = updates.check  # asks GitHub; only when the user presses the button
        self.pending: list[str] = []  # folders chosen for the next code scan
        self.removed = False  # the user deleted all data: leave nothing behind on the way out
        self._pending_lock = threading.Lock()
        self.picking = threading.Lock()  # held while the folder dialog is open
        self.seen = threading.Event()  # a request arrived since the idle check last looked
        # What shows that it is running: "terminal", "dock" (the Mac app) or "nothing"
        # (started without a terminal, so it stops by itself). The Help page says which.
        self.mode = "terminal"

    def busy(self) -> bool:
        """True while stopping would cut something short: a scan, an open folder dialog."""
        return self.jobs.running() is not None or self.picking.locked()

    def add_pending(self, paths: list[Path]) -> None:
        """Queue folders for the next code scan. Each must exist on this computer."""
        for path in paths:
            if not path.is_absolute() or not path.exists():
                raise TargetError(f"{path} is not an existing full path on this computer")
        with self._pending_lock:
            for path in paths:
                text = str(path.resolve())
                if text not in self.pending:
                    self.pending.append(text)
            if len(self.pending) > MAX_LINES:
                del self.pending[MAX_LINES:]
                raise TargetError(f"at most {MAX_LINES} folders per scan")

    def remove_pending(self, text: str) -> None:
        with self._pending_lock:
            if text in self.pending:
                self.pending.remove(text)

    def take_pending(self) -> list[str]:
        with self._pending_lock:
            taken, self.pending = self.pending, []
            return taken

    @property
    def url(self) -> str:
        return f"http://{HOST}:{self.port}/?token={self.token}"

    def open_url(self, *, quit: bool = False) -> str:
        """A link to hand to a browser: it signs in once, within ``OPEN_SECONDS``.

        ``quit``: land on the page that asks before stopping.
        """
        nonce = secrets.token_urlsafe(32)
        now = time.monotonic()
        with self._opens_lock:
            self._opens = {key: end for key, end in self._opens.items() if end > now}
            while len(self._opens) >= MAX_OPENS:
                del self._opens[next(iter(self._opens))]
            self._opens[nonce] = now + OPEN_SECONDS
        return f"http://{HOST}:{self.port}/?open={nonce}" + ("&next=quit" if quit else "")

    def redeem(self, nonce: str) -> bool:
        """Use up a link made by ``open_url``. False if unknown, used or too old."""
        with self._opens_lock:
            end = self._opens.pop(nonce, None)
        return end is not None and end > time.monotonic()

    @property
    def agent_url(self) -> str:
        """The assistant link. No trailing slash: paths are added to it."""
        return f"http://{HOST}:{self.port}/agent/{self.agent_key}"

    def store(self) -> Store:
        return Store(self.db_path)


class Handler(BaseHTTPRequestHandler):
    server_version = "demaratus"
    sys_version = ""
    app: App  # set on the subclass made by make_server()
    _base = ""  # the session's path, once the request is known to belong to it
    timeout = 30  # for reading a request: a stalled connection must not hold a thread for ever

    def log_message(self, format: str, *args: object) -> None:
        """Quiet: the access log would repeat the session token and scanned targets."""

    # -- plumbing ------------------------------------------------------------

    def do_GET(self) -> None:
        self._handle(self._get)

    def do_POST(self) -> None:
        self._handle(self._post)

    def _handle(self, route: Callable[[str, dict[str, list[str]]], str]) -> None:
        db = str(self.app.db_path)
        self._base = ""
        try:
            url = urlsplit(self.path)
            if self.headers.get("Host", "") not in self.app.hosts:
                raise HttpError(HTTPStatus.FORBIDDEN, "This address is not allowed.")
            try:
                # Room for a selection of every asset on a page (see ``_ids``).
                query = parse_qs(url.query, max_num_fields=1100)
            except ValueError:
                raise HttpError(HTTPStatus.BAD_REQUEST, "Too many values.") from None
            if url.path.startswith("/agent/"):
                self._agent(url.path, query)
                return
            # The style sheet and fonts hold nothing private, and the page shown to a
            # tab that is not signed in needs them.
            if url.path == "/static/app.css":
                self._send(HTTPStatus.OK, self.app.css, "text/css; charset=utf-8")
                return
            font = self.app.fonts.get(url.path.removeprefix("/static/fonts/"))
            if font is not None and url.path.startswith("/static/fonts/"):
                # The same bytes for every user and version: the one response a browser may keep.
                self._send(HTTPStatus.OK, font, "font/woff2", {"Cache-Control": "max-age=86400"})
                return
            if url.path == "/favicon.ico":
                self._send(HTTPStatus.NO_CONTENT, b"", "image/x-icon")
                return
            if url.path == "/" and ("token" in query or "open" in query):
                if "token" in query:
                    known = self._is_token(query["token"][0])
                else:
                    known = self.app.redeem(query["open"][0])
                self._sign_in(known, "/quit" if query.get("next") == ["quit"] else "/")
                return
            if url.path == "/link" and "token" in query:
                # A second start of the launcher asks for a link to give to the browser.
                if not self._is_token(query["token"][0]):
                    self._signed_out()
                    return
                self._send(HTTPStatus.OK, self.app.open_url().encode(), "text/plain")
                return
            prefix = self.app.base + "/"
            inside = hmac.compare_digest(url.path[: len(prefix)].encode(), prefix.encode())
            if not inside or not self._signed_in():
                self._signed_out()
                return
            # Only now: a refused request is not somebody using Demaratus.
            self.app.seen.set()
            self._base = self.app.base
            url = url._replace(path=url.path[len(self.app.base) :])
            if url.path == "/alive":  # an open page saying it is still there
                self._send(HTTPStatus.NO_CONTENT, b"", "text/plain")
                return
            if url.path == "/static/job.js":
                self._send(HTTPStatus.OK, self.app.js, "text/javascript; charset=utf-8")
                return
            live = re.fullmatch(r"/jobs/(\d{1,12})\.json", url.path)
            if live:
                job = self.app.jobs.get(int(live[1]))
                if job is None:
                    raise HttpError(HTTPStatus.NOT_FOUND, "There is no such scan.")
                data = json.dumps(job.view()).encode()
                self._send(HTTPStatus.OK, data, "application/json; charset=utf-8")
                return
            if url.path == "/findings.csv":
                with self.app.store() as store:
                    data = findings_csv(self._filtered(store, query)[0]).encode()
                self._send(
                    HTTPStatus.OK,
                    data,
                    "text/csv; charset=utf-8",
                    {"Content-Disposition": 'attachment; filename="demaratus-findings.csv"'},
                )
                return
            self._page(HTTPStatus.OK, route(url.path, query))
        except ConnectionError:
            return  # the browser went away; there is nobody to answer
        except Redirect as redirect:
            location = self._base + redirect.location
            self._send(HTTPStatus.SEE_OTHER, b"", "text/plain", {"Location": location})
        except HttpError as exc:
            # Where the data is kept is shown only to the session.
            db = db if self._base else ""
            self._page(exc.status, pages.message_page(exc.status.phrase, exc.message, db))
        except (StoreError, TargetError, JobBusy, PolicyError) as exc:
            self._page(
                HTTPStatus.BAD_REQUEST, pages.message_page("That did not work", str(exc), db)
            )
        except Exception as exc:
            print(f"demaratus: web error: {exc.__class__.__name__}: {exc}", file=sys.stderr)
            page = pages.message_page(
                "Error", "Something went wrong. See the terminal.", db if self._base else ""
            )
            with contextlib.suppress(ConnectionError):
                self._page(HTTPStatus.INTERNAL_SERVER_ERROR, page)

    def _page(self, status: HTTPStatus, page: str) -> None:
        """Send a page, its links moved under the session's path (see ``_LINK``)."""
        if self._base:
            base = self._base
            page = _LINK.sub(lambda match: f'{match[1]}="{base}/', page)
        page = pages.themed(page, self._cookie(THEME_COOKIE))
        self._send(status, page.encode(), "text/html; charset=utf-8")

    def _send(
        self,
        status: HTTPStatus,
        body: bytes,
        content_type: str,
        extra: dict[str, str] | None = None,
    ) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        for name, value in {**_HEADERS, **(extra or {})}.items():
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(body)

    def _is_token(self, token: str) -> bool:
        return hmac.compare_digest(token.encode(), self.app.token.encode())

    def _sign_in(self, known: bool, to: str = "/") -> None:
        if not known:
            self._signed_out()  # a link kept from an earlier run, or one already used
            return
        app = self.app
        # Limited to the session's path: see the module's notes.
        cookie = f"{COOKIE}={app.session}; Path={app.base}/; HttpOnly; SameSite=Strict"
        headers = {"Location": app.base + to, "Set-Cookie": cookie}
        self._send(HTTPStatus.SEE_OTHER, b"", "text/plain", headers)

    def _signed_out(self) -> None:
        """Answer a tab that Demaratus did not open: an old tab, a typed address."""
        self._page(HTTPStatus.FORBIDDEN, pages.signed_out_page())

    def _cookies(self, wanted: str) -> list[str]:
        # Read by hand: the standard parser gives up on the whole header when
        # one cookie of another program on this computer is not to its liking,
        # and the browser sends those along.
        values = []
        for part in self.headers.get("Cookie", "").split(";"):
            name, _, value = part.partition("=")
            if name.strip() == wanted:
                values.append(value.strip())
        return values

    def _cookie(self, wanted: str) -> str:
        return next(iter(self._cookies(wanted)), "")

    def _signed_in(self) -> bool:
        signed_in = False
        for value in self._cookies(COOKIE):
            signed_in |= hmac.compare_digest(value.encode(), self.app.session.encode())
        return signed_in

    def _body(self, *, may_be_empty: bool = False) -> dict[str, list[str]]:
        """Read and check a POSTed form: size, type and origin."""
        origin = self.headers.get("Origin")
        if origin is not None and origin not in self.app.origins:
            raise HttpError(HTTPStatus.FORBIDDEN, "Cross-site request refused.")
        try:
            length = int(self.headers.get("Content-Length", "0" if may_be_empty else ""))
        except ValueError:
            raise HttpError(HTTPStatus.LENGTH_REQUIRED, "Missing content length.") from None
        if not 0 <= length <= MAX_BODY:
            raise HttpError(HTTPStatus.REQUEST_ENTITY_TOO_LARGE, "The form is too large.")
        if may_be_empty and length == 0:
            return {}
        kind = self.headers.get("Content-Type", "").split(";")[0].strip().lower()
        if kind != "application/x-www-form-urlencoded":
            raise HttpError(HTTPStatus.UNSUPPORTED_MEDIA_TYPE, "Unsupported form type.")
        raw = self.rfile.read(length).decode("utf-8", "replace")
        return parse_qs(raw, keep_blank_values=True, max_num_fields=1000)

    def _form(self) -> dict[str, list[str]]:
        """A form from a page: checked as above, and it must carry the CSRF token."""
        form = self._body()
        sent = form.get("csrf", [""])[0]
        if not hmac.compare_digest(sent.encode(), self.app.csrf.encode()):
            raise HttpError(HTTPStatus.FORBIDDEN, "The form has expired. Reload the page.")
        return form

    # -- the assistant link ----------------------------------------------------

    def _json(self, status: HTTPStatus, data: object) -> None:
        body = json.dumps(data, indent=2, ensure_ascii=False).encode()
        self._send(status, body, "application/json; charset=utf-8")

    def _agent(self, path: str, query: dict[str, list[str]]) -> None:
        """Answer an assistant: the guide as Markdown, everything else as JSON."""
        app = self.app
        try:
            key, _, rest = path.removeprefix("/agent/").partition("/")
            if not hmac.compare_digest(key.encode(), app.agent_key.encode()):
                raise HttpError(
                    HTTPStatus.FORBIDDEN,
                    "This assistant link is not valid for the running Demaratus. Ask the "
                    "person for the current one: it is on the Help page.",
                )
            app.seen.set()
            rest = rest.strip("/")
            if self.command == "GET" and not rest:
                text = agent.guide(app.agent_url).encode()
                self._send(HTTPStatus.OK, text, "text/markdown; charset=utf-8")
            elif self.command == "GET":
                self._json(HTTPStatus.OK, self._agent_read(rest, query))
            else:
                self._json(HTTPStatus.OK, self._agent_act(rest))
        except HttpError as exc:
            self._json(exc.status, {"error": exc.message})
        except StoreError as exc:
            missing = str(exc).startswith("no ")
            status = HTTPStatus.NOT_FOUND if missing else HTTPStatus.BAD_REQUEST
            self._json(status, {"error": str(exc)})
        except (TargetError, JobBusy) as exc:
            self._json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})

    def _agent_read(self, rest: str, query: dict[str, list[str]]) -> object:
        app, base = self.app, self.app.agent_url
        match = re.fullmatch(r"(findings|assets|scans)(?:/(\d{1,12}))?", rest)
        if not match:
            raise HttpError(HTTPStatus.NOT_FOUND, f"Nothing here. Read {base}/ for what there is.")
        kind, number = match[1], int(match[2]) if match[2] else None
        if kind == "scans":
            job = app.jobs.get(number) if number is not None else None
            if job is None:
                raise HttpError(HTTPStatus.NOT_FOUND, "There is no such scan.")
            return agent.scan(job, base)
        with app.store() as store:
            if kind == "findings" and number is None:
                found, filters = self._filtered(store, query)
                return {
                    "filters": filters,
                    "count": len(found),
                    "findings": [agent.finding_summary(f, base) for f in found],
                }
            if kind == "findings":
                return agent.finding(store.finding(number), base)  # type: ignore[arg-type]
            if number is None:
                return {"assets": [agent.asset_summary(a, base) for a in store.assets()]}
            asset = store.asset(number)
            return agent.asset(
                asset,
                store.latest_result(asset["id"]),
                store.findings(statuses=None, asset_id=asset["id"]),
                base,
            )

    def _agent_act(self, rest: str) -> object:
        app, base = self.app, self.app.agent_url
        form = self._body(may_be_empty=True)
        match = re.fullmatch(r"findings/(\d{1,12})|assets/(\d{1,12})/rescan", rest)
        if not match:
            raise HttpError(HTTPStatus.NOT_FOUND, f"Nothing to do here. Read {base}/ first.")

        def field(name: str) -> str | None:
            return form[name][0] if name in form else None

        with app.store() as store:
            if match[2]:
                asset = store.asset(int(match[2]))
                if asset["kind"] == CODE:
                    job = app.jobs.start_code([path_of(asset["target"])])
                else:
                    job = app.jobs.start_network([asset["target"]], DEFAULT_PORTS)
                return agent.scan(job, base)
            finding_id = int(match[1])
            try:
                status = Status(field("status") or "") if field("status") else None
            except ValueError:
                raise StoreError("unknown status") from None
            comment = (field("comment") or "").strip()
            if comment:
                comment = f"{comment} ({agent.MARK})"
            elif status is not None or field("owner") is not None or field("due") is not None:
                comment = f"Changed {agent.MARK}"
            try:
                store.update_finding(
                    finding_id,
                    status=status,
                    owner=field("owner"),
                    due_date=field("due"),
                    comment=comment,
                )
            except StoreError as exc:
                if "nothing to change" not in str(exc):
                    raise
            return agent.finding(store.finding(finding_id), base)

    # -- pages ---------------------------------------------------------------

    def _get(self, path: str, query: dict[str, list[str]]) -> str:
        app, db = self.app, str(self.app.db_path)
        match = re.fullmatch(r"/(assets|findings|jobs|history)/(\d{1,12})(/delete)?", path)
        with app.store() as store:
            if path == "/":
                assets = store.assets()
                rated = pages.exposure(assets, store.findings(statuses=_EXPOSED))
                top = store.findings(statuses=_ACTIVE)[: pages.DASHBOARD_FINDINGS]
                return pages.dashboard(store.summary(), assets, top, rated, db)
            if path == "/assets":
                assets = store.assets()
                rated = pages.exposure(assets, store.findings(statuses=_EXPOSED))
                return pages.assets_page(assets, rated, db, query.get("select") == ["all"])
            if path == "/assets/delete":
                wanted = _ids(query.get("id", []))
                chosen = [asset for asset in store.assets() if asset["id"] in wanted]
                if not chosen:
                    raise TargetError("select at least one asset to delete")
                back = "home" if query.get("back") == ["home"] else ""
                return pages.confirm_delete_many(chosen, back, app.csrf, db)
            if path == "/findings":
                findings, filters = self._filtered(store, query)
                return pages.findings_page(findings, filters, app.csrf, db)
            if path == "/history":
                return pages.history_page(store.runs(), db)
            if match and match[1] == "history":
                run = store.run(int(match[2]))
                if match[3]:
                    if run["state"] == "running":
                        raise StoreError("this scan is still running; wait for it to finish")
                    only = store.run_only_assets(run["id"])
                    return pages.confirm_delete_run(run, only, app.csrf, db)
                return pages.run_page(run, db)
            if path == "/scan":
                return pages.scan_page(app.jobs.jobs(), app.csrf, db, list(app.pending))
            if path == "/help":
                return pages.help_page(db, agent.prompt(app.agent_url), app.mode, app.csrf)
            if path == "/settings":
                return pages.settings_page(
                    policy.current(),
                    policy.defaults(),
                    str(policy.policy_path()),
                    app.csrf,
                    db,
                    saved="saved" in query,
                )
            if path == "/settings/reset":
                return pages.confirm_reset(app.csrf, db)
            if path == "/quit":
                return pages.quit_page(app.csrf, db, running=app.jobs.running() is not None)
            if path == "/remove":
                return pages.confirm_remove(_data_folder(app.db_path), app.csrf, db)
            if path == "/browse":
                return self._browse(query.get("path", [""])[0][:4096])
            if match and match[1] == "assets":
                asset = store.asset(int(match[2]))
                if match[3]:
                    return pages.confirm_delete(asset, app.csrf, db)
                return pages.asset_page(
                    asset,
                    store.latest_result(asset["id"]),
                    store.findings(statuses=None, asset_id=asset["id"]),
                    store.scans(asset["id"]),
                    app.csrf,
                    db,
                    show_all="all" in query,
                )
            if match and match[1] == "findings" and not match[3]:
                number = int(match[2])
                return pages.finding_page(
                    store.finding(number), app.csrf, db, agent.prompt(app.agent_url, number)
                )
            if match and match[1] == "jobs" and not match[3]:
                job = app.jobs.get(int(match[2]))
                if job is not None:
                    return pages.job_page(job, db)
                # A scan from before this start: the history has it.
                with contextlib.suppress(StoreError):
                    return pages.run_page(store.run(int(match[2])), db)
        raise HttpError(HTTPStatus.NOT_FOUND, "There is no such page.")

    def _browse(self, wanted: str) -> str:
        """The folder chooser: sub-folders of ``wanted``, by name only."""
        app, db = self.app, str(self.app.db_path)
        home = Path.home()
        places = [("Home", str(home))]
        places += [(p.name, str(p)) for p in (home / "Documents", home / "Desktop") if p.is_dir()]
        if sys.platform == "win32":
            places += [(drive, drive) for drive in os.listdrives()]
        else:
            places.append(("/", "/"))
        current = Path(wanted or home)
        error = ""
        folders: list[tuple[str, str]] = []
        if not current.is_absolute() or not current.is_dir():
            error, current = f"{wanted} is not a folder on this computer.", home
        try:
            current = current.resolve()
            with os.scandir(current) as entries:
                names = sorted(
                    (e.name for e in entries if _is_folder(e) and e.name[:1] not in ".$"),
                    key=str.casefold,
                )
            folders = [(name, str(current / name)) for name in names[:MAX_FOLDERS]]
        except OSError as exc:
            error = f"Cannot open this folder: {exc.strerror or exc.__class__.__name__}"
        parent = str(current.parent) if current.parent != current else None
        return pages.browse_page(
            str(current), parent, places, folders, app.csrf, db,
            running=app.jobs.running() is not None, error=error,
        )  # fmt: skip

    @staticmethod
    def _filtered(
        store: Store, query: dict[str, list[str]]
    ) -> tuple[list[dict[str, Any]], dict[str, str]]:
        def one(name: str, allowed: tuple[str, ...] | None = None, default: str = "") -> str:
            value = query.get(name, [default])[0][:200]
            return value if allowed is None or value in allowed else default

        filters = {
            "status": one("status", ("active", "all", *(s.value for s in Status)), "active"),
            "severity": one("severity", ("high", "medium", "low")),
            "kind": one("kind", ("endpoint", "code")),
            "asset": one("asset"),
        }
        if filters["status"] == "active":
            statuses: list[Status] | None = _ACTIVE
        elif filters["status"] == "all":
            statuses = None
        else:
            statuses = [Status(filters["status"])]
        findings = store.findings(
            statuses=statuses,
            min_severity=Severity(filters["severity"]) if filters["severity"] else None,
            asset=filters["asset"] or None,
            kind=filters["kind"] or None,
        )
        return findings, filters

    def _post(self, path: str, query: dict[str, list[str]]) -> str:
        app = self.app
        form = self._form()

        def field(name: str) -> str:
            return form.get(name, [""])[0]

        def lines(name: str) -> list[str]:
            items = [line.strip() for line in field(name).splitlines() if line.strip()]
            if not items:
                raise TargetError("nothing to scan was given")
            if len(items) > MAX_LINES:
                raise TargetError(f"more than {MAX_LINES} lines; split the scan")
            return items

        if path == "/settings":
            try:
                bits = int(field("min_public_key_bits"))
            except ValueError:
                raise PolicyError("the minimum RSA and DH size must be a number") from None
            policy.save(
                {
                    "as_of": field("as_of"),
                    "basis": field("basis"),
                    "accepted_curves": form.get("curve", [])[: len(policy.CURVES)],
                    "min_public_key_bits": bits,
                    "curve_note": field("curve_note"),
                    "size_note": field("size_note"),
                    "advice": {key: field(f"advice_{key}") for key in policy.ADVICE},
                }
            )
            raise Redirect("/settings?saved=1")
        if path == "/settings/rating":
            kept = [o.to_dict() for o in policy.current().overrides]
            name = " ".join(field("name").split())
            kept = [o for o in kept if o["name"].lower() != name.lower()]
            if not field("remove"):
                kept.append(
                    {
                        "name": name,
                        "pq": field("pq"),
                        "classical": field("classical"),
                        "note": field("note"),
                    }
                )
            policy.save({"overrides": kept})
            raise Redirect("/settings?saved=1#ratings")
        if path == "/settings/reset":
            policy.reset()
            raise Redirect("/settings?saved=1")
        if path == "/scan/network":
            if field("authorised") != "yes":
                raise TargetError("confirm that you are authorised to scan these systems")
            ports = parse_ports(field("ports")) if field("ports").strip() else DEFAULT_PORTS
            raise Redirect(f"/jobs/{app.jobs.start_network(lines('targets'), ports).id}")
        if path == "/scan/code":
            if field("pending"):
                if app.jobs.running() is not None:
                    raise JobBusy("a scan is already running; wait for it to finish")
                chosen = app.take_pending()
                if not chosen:
                    raise TargetError("choose a folder first")
            else:
                chosen = form.get("this") or form.get("path") or lines("paths")
            try:
                if len(chosen) > MAX_LINES:
                    raise TargetError(f"more than {MAX_LINES} folders; split the scan")
                paths = [_typed_path(item) for item in chosen]
                for item in paths:
                    if not item.is_absolute() or not item.exists():
                        raise TargetError(f"{item} is not an existing full path on this computer")
                job = app.jobs.start_code(paths)
            except (TargetError, JobBusy):
                if field("pending"):
                    # Keep the selection: the folders that still exist go back on the list.
                    still = [Path(item) for item in chosen if Path(item).exists()]
                    with contextlib.suppress(TargetError):
                        app.add_pending(still)
                raise
            raise Redirect(f"/jobs/{job.id}")

        if path == "/scan/pick":
            if not app.picking.acquire(blocking=False):
                # A dialog is already open (the button was pressed twice): wait for
                # that one instead of opening a second behind it.
                with app.picking:
                    raise Redirect("/scan")
            try:
                picked = app.pick()
            except PickerUnavailable:
                raise Redirect("/browse") from None  # no native dialog here: browse in the page
            finally:
                app.picking.release()
            if picked is not None:
                app.add_pending([picked])
            raise Redirect("/scan")
        if path == "/scan/add":
            chosen = form.get("this") or form.get("path") or lines("paths")
            app.add_pending([_typed_path(item.strip().strip('"')) for item in chosen])
            raise Redirect("/scan")
        if path == "/scan/remove":
            app.remove_pending(field("path"))
            raise Redirect("/scan")
        if path == "/updates":
            db = str(app.db_path)
            kind = updates.install_kind()
            try:
                result = app.check_updates()
            except updates.UpdateError as exc:
                return pages.updates_page(None, app.csrf, db, kind=kind, error=str(exc))
            return pages.updates_page(result, app.csrf, db, kind=kind)
        if path == "/quit":
            # Answer first, then stop: shutdown() must not run on the serving thread's request.
            threading.Timer(1.0, self.server.shutdown).start()
            return pages.stopped_page()
        if path == "/remove":
            if app.jobs.running() is not None:
                raise JobBusy("a scan is running; wait for it to finish, then delete the data")
            remove_data(app.db_path)
            app.removed = True
            threading.Timer(1.0, self.server.shutdown).start()
            return pages.removed_page()

        gone = re.fullmatch(r"/history/(\d{1,12})/delete", path)
        if gone:
            with app.store() as store:
                store.delete_run(int(gone[1]), with_assets=field("assets") == "yes")
            raise Redirect("/history")

        if path == "/assets/delete":
            with app.store() as store:
                store.delete_assets(sorted(_ids(form.get("id", []))))
            raise Redirect("/" if field("back") == "home" else "/assets")

        match = re.fullmatch(r"/(assets|findings)/(\d{1,12}|bulk)(?:/(rescan|label|delete))?", path)
        if not match:
            raise HttpError(HTTPStatus.NOT_FOUND, "There is no such page.")
        if match[2] == "bulk" and (match[1] != "findings" or match[3]):
            raise HttpError(HTTPStatus.NOT_FOUND, "There is no such page.")
        with app.store() as store:
            if match[1] == "findings" and match[2] == "bulk":
                try:
                    status = Status(field("status")) if field("status") else None
                except ValueError:
                    raise StoreError("unknown status") from None
                changed = 0
                for raw in form.get("id", [])[:1000]:
                    if raw.isdigit():
                        try:
                            store.update_finding(int(raw), status=status, comment=field("comment"))
                            changed += 1
                        except StoreError as exc:
                            if "nothing to change" not in str(exc):
                                raise
                back = parse_qs(field("back")[:1000], max_num_fields=10)
                keep = {
                    k: v[0] for k, v in back.items() if k in ("status", "severity", "kind", "asset")
                }
                raise Redirect("/findings" + (f"?{urlencode(keep)}" if keep else ""))
            if match[1] == "findings" and not match[3]:
                finding_id = int(match[2])
                try:
                    store.update_finding(
                        finding_id,
                        status=Status(field("status")) if field("status") else None,
                        owner=field("owner"),
                        due_date=field("due"),
                        comment=field("comment"),
                    )
                except ValueError:
                    raise StoreError("unknown status") from None
                except StoreError as exc:
                    if "nothing to change" not in str(exc):
                        raise
                raise Redirect(f"/findings/{finding_id}")
            if match[1] == "assets" and match[3]:
                asset = store.asset(int(match[2]))
                if match[3] == "label":
                    store.set_asset_label(asset["id"], field("label"))
                    raise Redirect(f"/assets/{asset['id']}")
                if match[3] == "delete":
                    store.delete_asset(asset["id"])
                    raise Redirect("/assets")
                if asset["kind"] == CODE:
                    job = app.jobs.start_code([path_of(asset["target"])])
                else:
                    job = app.jobs.start_network([asset["target"]], DEFAULT_PORTS)
                raise Redirect(f"/jobs/{job.id}")
        raise HttpError(HTTPStatus.NOT_FOUND, "There is no such page.")


def _typed_path(text: str) -> Path:
    """A path as a person typed it, with ``~`` standing for the home folder."""
    try:
        return Path(text).expanduser()
    except RuntimeError:  # "~name" for a user this computer does not have
        raise TargetError(f"{text} is not an existing full path on this computer") from None


class _Server(ThreadingHTTPServer):
    """Takes its port for itself alone.

    On Windows the usual SO_REUSEADDR lets a second process bind a port that is
    already served; the browser then reaches the first one with the second's link.
    """

    allow_reuse_address = sys.platform != "win32"

    def server_bind(self) -> None:
        if sys.platform == "win32":
            self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        super().server_bind()


def _ids(values: list[str]) -> set[int]:
    """Asset ids from a form or query, ignoring anything that is not one."""
    return {int(value) for value in values[:1000] if value.isdigit() and len(value) <= 12}


def make_server(db_path: Path, port: int = 0) -> tuple[ThreadingHTTPServer, App]:
    """Create the server, bound to the loopback address. ``port=0`` picks a free port."""
    with Store(db_path):  # create or validate the database before serving
        pass
    server = _Server((HOST, port), Handler)
    server.daemon_threads = True
    app = App(db_path, server.server_address[1])
    server.RequestHandlerClass = type("BoundHandler", (Handler,), {"app": app})
    return server, app


def _is_folder(entry: os.DirEntry[str]) -> bool:
    try:
        return entry.is_dir()
    except OSError:
        return False


IDLE_TICK = 30.0  # seconds between idle checks
# Checks in a row with nothing happening before stopping: an hour. A browser puts a
# tab it has not shown for a while to sleep, and a sleeping tab no longer calls
# ``/alive``: the wait has to be long enough that coming back to such a tab after a
# meeting or a meal still finds Demaratus running.
IDLE_TICKS = 120


def stop_when_idle(
    server: ThreadingHTTPServer,
    app: App,
    stopped: threading.Event,
    tick: float = IDLE_TICK,
    ticks: int = IDLE_TICKS,
) -> None:
    """Stop a Demaratus that nobody is using. Runs in its own thread.

    Started without a terminal, Demaratus has no window: once its browser tab
    is closed nothing shows that it is still running. Open pages call ``/alive``;
    when no signed-in request has come for ``ticks`` checks in a row, and no scan
    or folder dialog is open, the server stops. Checks are counted, not timed by the
    clock: a computer that slept has not been idle.
    """
    missed = 0
    while not stopped.wait(tick):
        if app.seen.is_set() or app.busy():
            app.seen.clear()
            missed = 0
            continue
        missed += 1
        if missed >= ticks:
            server.shutdown()
            return


def serve(
    db_path: Path,
    *,
    port: int = 8765,
    open_browser: bool = True,
    any_port: bool = False,
    link_file: Path | None = None,
    idle_stop: bool = False,
    shell: Callable[[App, threading.Thread], None] | None = None,
) -> int:
    """Run until interrupted or stopped from the page. ``any_port``: fall back if taken.

    ``link_file``: where to keep the link while running, so that a second start
    of the launcher opens this instance instead of starting another.
    ``idle_stop``: stop when no page has been open for an hour.
    ``shell``: runs on the main thread while the server runs on another, and
    returns when Demaratus is to stop (the Mac app's event loop, ``macapp.run``).
    """
    if not 0 <= port <= 65535:
        raise TargetError("port out of range")
    try:
        server, app = make_server(db_path, port)
    except OSError:
        if not any_port:
            raise
        server, app = make_server(db_path, 0)
    if link_file is not None:
        _write_link(link_file, app.url)
    print(f"Demaratus is running. Open:\n\n  {app.url}\n\nPress Ctrl+C to stop.", file=sys.stderr)
    if open_browser:
        webbrowser.open(app.open_url())
    stopped = threading.Event()

    def stop_idle() -> None:
        app.mode = "nothing"
        threading.Thread(target=stop_when_idle, args=(server, app, stopped), daemon=True).start()

    if idle_stop:
        stop_idle()
    try:
        if shell is None:
            server.serve_forever()
        else:
            serving = threading.Thread(target=server.serve_forever, daemon=True)
            serving.start()
            app.mode = "dock"
            try:
                shell(app, serving)
            except Exception as exc:  # no event loop after all: serve without one
                print(f"demaratus: {exc.__class__.__name__}: {exc}", file=sys.stderr)
                stop_idle()  # and with nothing showing that it runs
                serving.join()
            server.shutdown()
    except KeyboardInterrupt:
        print("\ndemaratus: stopped", file=sys.stderr)
    finally:
        stopped.set()
        server.server_close()
        if link_file is not None and _read_link(link_file) == app.url:
            link_file.unlink(missing_ok=True)
        if app.removed:
            remove_data(db_path)  # again: a page that was still open may have recreated it
    return 0


def _data_folder(db_path: Path) -> str:
    return str(db_path.resolve().parent)


def remove_data(db_path: Path) -> None:
    """Delete everything Demaratus keeps: findings and scans, settings, and its folder.

    Only files Demaratus made are deleted, and its folder only if nothing else is in it.
    """
    files = [db_path.with_name(db_path.name + suffix) for suffix in ("", "-wal", "-shm")]
    files += [db_path.with_name("demaratus.db-journal"), policy.policy_path()]
    try:
        for file in files:
            file.unlink(missing_ok=True)
    except OSError as exc:
        raise StoreError(
            f"cannot delete {file}: {exc}. Close other Demaratus windows and try again."
        ) from exc
    policy.forget()
    if db_path.parent.name == "demaratus":
        # Stays if not empty: the link file of a running launcher, or files that are not ours.
        with contextlib.suppress(OSError):
            db_path.parent.rmdir()


def _write_link(path: Path, url: str) -> None:
    """Private to the user: the link signs in whoever opens it."""
    path.unlink(missing_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        handle.write(url)


def _read_link(path: Path) -> str | None:
    try:
        return path.read_text(encoding="utf-8").strip()
    except (OSError, UnicodeDecodeError):
        return None


def running_link(path: Path) -> str | None:
    """A link to open the Demaratus that wrote ``path``, if it still answers to it.

    The link in the file is not the one returned: that one lasts, and a link
    given to a browser can be read by other users (see ``App.open_url``). The
    running Demaratus is asked for one that works once.
    """
    link = _read_link(path)
    if link is None:
        return None
    try:
        url = urlsplit(link)
        if url.scheme != "http" or url.hostname != HOST or url.port is None:
            return None
        connection = http.client.HTTPConnection(HOST, url.port, timeout=3)
        try:
            connection.request("GET", f"/link?{url.query}")
            response = connection.getresponse()
            answer = response.read(300).decode("ascii", "replace")
            status = response.status
        finally:
            connection.close()
    except (OSError, ValueError, http.client.HTTPException):
        return None
    # Whatever answers on that port, only a link to that port is passed to the browser.
    expected = rf"http://{re.escape(HOST)}:{url.port}/\?open=[\w-]{{20,80}}"
    return answer if status == HTTPStatus.OK and re.fullmatch(expected, answer) else None


def launch() -> int:
    """Entry point of the windowed launcher (``demaratus-web``): no terminal needed.

    Starting it again opens the Demaratus that is already running. The Mac app
    sits in the Dock until it is quit (``macapp``). Elsewhere nothing shows that
    it is running, so it stops by itself an hour after its last page is
    closed (``stop_when_idle``).
    """
    db_path = default_db_path()
    link_file = db_path.with_name("demaratus-web.link")
    link = running_link(link_file)
    if link is not None:
        webbrowser.open(link)
        return 0
    shell = macapp.run if macapp.available() else None
    return serve(db_path, any_port=True, link_file=link_file, idle_stop=shell is None, shell=shell)
