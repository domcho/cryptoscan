"""HTML for the web interface.

Pages are built as strings. Every value that did not originate in this file
goes through ``e()`` (HTML escaping): algorithm names, banners, paths, labels
and comments all come from scanned systems, repositories or the user.
"""

from __future__ import annotations

import html
import re
from collections.abc import Iterable, Sequence
from datetime import datetime
from typing import Any
from urllib.parse import urlencode

from demaratus import __version__, policy
from demaratus.discover import DEFAULT_PORTS
from demaratus.policy import Policy
from demaratus.store import USER_STATUSES
from demaratus.updates import INSTALL_LINE, INSTALL_LINE_WINDOWS, REPO, Check
from demaratus.web.jobs import Job

ACTIVE = ("open", "in_progress")

_VERDICTS = {
    "classical_only": (
        "Classical only",
        "bad",
        "No post-quantum key exchange is offered. Traffic recorded today can be "
        "decrypted once a quantum computer exists.",
    ),
    "pq_optional": (
        "PQ optional",
        "warn",
        "Post-quantum key exchange is offered, but classical is still accepted. "
        "Older clients, and anyone forcing a downgrade, get vulnerable crypto.",
    ),
    "pq_enforced": ("PQ enforced", "good", "Only post-quantum or hybrid key exchange is accepted."),
    "unknown": ("Unknown", "muted", "Key exchange could not be assessed."),
}
_PQ = {
    "vulnerable": ("Vulnerable", "bad"),
    "hybrid": ("Safe (hybrid)", "good"),
    "pqc": ("Safe (PQC)", "good"),
    "safe": ("Safe", "good"),
    "reduced": ("Reduced margin", "warn"),
    "unknown": ("Unknown", "warn"),
}
_CLASSICAL = {
    "ok": ("OK", "plain"),
    "weak": ("Weak", "warn"),
    "broken": ("Broken", "bad"),
    "unknown": ("Unknown", "warn"),
}
_SEVERITY = {"high": "bad", "medium": "warn", "low": "low", "info": "muted"}
_STATUS = {
    "open": ("Open", "bad"),
    "in_progress": ("In progress", "warn"),
    "accepted_risk": ("Accepted risk", "muted"),
    "false_positive": ("False positive", "muted"),
    "resolved": ("Resolved", "good"),
}
_ROLES = (
    ("protocol", "Protocol versions"),
    ("key_exchange", "Key exchange"),
    ("authentication", "Authentication"),
    ("public_key", "Public-key use"),
    ("cipher_suite", "Cipher suites (TLS 1.2 and earlier)"),
    ("encryption", "Encryption"),
    ("integrity", "Integrity"),
)
_ROLE_NAMES = dict(_ROLES) | {"cipher_suite": "Cipher suite"}


def e(value: object) -> str:
    return html.escape("" if value is None else str(value), quote=True)


def when(iso: str | None) -> str:
    """A stored time (UTC) as the local date and time of this computer, to the minute."""
    if not iso:
        return "&ndash;"
    try:
        return e(datetime.fromisoformat(iso).astimezone().strftime("%Y-%m-%d %H:%M"))
    except ValueError:
        return e(iso.replace("T", " ")[:16])


def badge(text: str, tone: str, kind: str = "") -> str:
    """A solid plate (a severity or a posture) unless ``kind`` says otherwise:
    "rate" is a rating, told by a sign shape; "state" is where the work stands, an outline.
    """
    cls = " ".join(x for x in ("badge", kind, tone) if x)
    return f'<span class="{e(cls)}">{e(text)}</span>'


def sign(tone: str) -> str:
    """The shape for a tone: disc (bad), triangle (warn), square (good), ring (muted)."""
    return f'<i class="sign {e(tone)}"></i>'


def severity_badge(severity: str) -> str:
    if severity in ("none", ""):
        return '<span class="muted">&ndash;</span>'
    return badge(severity.capitalize(), _SEVERITY.get(severity, "muted"))


def pq_badge(pq: str) -> str:
    return badge(*_PQ.get(pq, (pq, "muted")), "rate")


def classical_badge(classical: str) -> str:
    text, tone = _CLASSICAL.get(classical, (classical, "muted"))
    return e(text) if tone == "plain" else badge(text, tone, "rate")


def status_badge(status: str) -> str:
    return badge(*_STATUS.get(status, (status, "muted")), "state")


def verdict_badge(asset: dict[str, Any]) -> str:
    if not asset.get("reachable"):
        return badge("Not scanned", "muted")
    if asset.get("kind") == "code":
        return '<span class="muted">&ndash;</span>'
    text, tone, _ = _VERDICTS.get(asset.get("verdict") or "unknown", _VERDICTS["unknown"])
    return badge(text, tone)


def asset_title(target: str, label: str = "") -> str:
    """Display name of an asset: its label if set, else its target.

    A code asset without a label is named after its folder, with the full path beside it.
    """
    shown = target.removeprefix("code:")
    if not label and target.startswith("code:"):
        label = shown.rstrip("/").rsplit("/", 1)[-1]
    extra = f' <span class="muted small">{e(shown)}</span>' if label else ""
    return f"{e(label or shown)}{extra}"


def table(headers: Sequence[str], rows: Iterable[Sequence[str]], cls: str = "") -> str:
    """``headers`` are plain text; cells are HTML that is already escaped."""
    head = "".join(f"<th>{e(h)}</th>" for h in headers)
    body = "".join("<tr>" + "".join(f"<td>{c}</td>" for c in row) + "</tr>" for row in rows)
    return (
        f'<div class="scroll"><table class="{e(cls)}"><thead><tr>{head}</tr></thead>'
        f"<tbody>{body}</tbody></table></div>"
    )


_ICONS = {
    "home": '<rect x="3" y="3" width="7" height="9" rx="1.5" /><rect x="14" y="3" width="7" '
    'height="5" rx="1.5" /><rect x="14" y="12" width="7" height="9" rx="1.5" />'
    '<rect x="3" y="16" width="7" height="5" rx="1.5" />',
    "assets": '<rect x="3" y="4" width="18" height="7" rx="2" /><rect x="3" y="13" width="18" '
    'height="7" rx="2" /><path d="M7 7.5h.01M7 16.5h.01" />',
    "findings": '<path d="M12 4 21 19.5H3Z" /><path d="M12 10v4M12 17h.01" />',
    "scan": '<circle cx="12" cy="12" r="9" /><circle cx="12" cy="12" r="4" />'
    '<path d="M12 12 18.4 5.6" />',
    "history": '<circle cx="12" cy="12" r="9" /><path d="M12 7v5l3.5 2" />',
    "settings": '<path d="M4 7h9M17 7h3M4 17h3M11 17h9" /><circle cx="15" cy="7" r="2" />'
    '<circle cx="9" cy="17" r="2" />',
    "help": '<circle cx="12" cy="12" r="9" />'
    '<path d="M9.5 9.5a2.5 2.5 0 1 1 3.5 2.3c-.7.4-1 .9-1 1.7M12 17h.01" />',
    "stop": '<path d="M12 3v8" /><path d="M6.3 6.8a8 8 0 1 0 11.4 0" />',
}
# The brand mark: a 3 by 3 lattice of points, one diagonal picked out.
_MARK = '<svg class="mark" viewBox="0 0 24 24" aria-hidden="true">' + "".join(
    f'<circle cx="{4 + 8 * x}" cy="{4 + 8 * y}" r="2.6"{' class="k"' if x + y == 2 else ""} />'
    for y in range(3)
    for x in range(3)
) + "</svg>"  # fmt: skip


def icon(name: str) -> str:
    """A line icon. Presentation attributes only: the Content-Security-Policy forbids styles."""
    return (
        '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" '
        f'stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">{_ICONS[name]}</svg>'
    )


def layout(
    title: str, body: str, *, active: str = "", db: str = "", refresh: int = 0, script: str = ""
) -> str:
    links = (
        ("/", "Dashboard", "home"),
        ("/assets", "Assets", "assets"),
        ("/findings", "Findings", "findings"),
        ("/scan", "Scan", "scan"),
        ("/history", "History", "history"),
        ("/settings", "Settings", "settings"),
        ("/help", "Help", "help"),
    )
    nav = "".join(
        f'<a href="{href}"{" class=on aria-current=page" if key == active else ""}>'
        f"{icon(key)}{text}</a>"
        for href, text, key in links
    )
    # A page with a script updates itself; the timed reload is only for browsers without it.
    meta = f'<meta http-equiv="refresh" content="{int(refresh)}">' if refresh else ""
    if script and meta:
        meta = f"<noscript>{meta}</noscript>"
    # On every page: it tells Demaratus the page is open (see ``static/job.js``).
    meta += '<script src="/static/job.js" defer></script>'
    return (
        f"<!doctype html><html lang=en {_THEME_ATTR}><head><meta charset=utf-8>"
        '<meta name=viewport content="width=device-width, initial-scale=1">'
        f"{meta}<title>{e(title)} - Demaratus</title>"
        '<link rel=stylesheet href="/static/app.css"></head><body>'
        f'<aside class=side><a class=brand href="/">{_MARK}Demaratus</a><nav>{nav}</nav>'
        f"<div class=side-foot>{_THEME_SWITCH}<span class=local>Runs on this computer only</span>"
        f'<a class=stop href="/quit" aria-label="Stop Demaratus">{icon("stop")}'
        "<span>Stop Demaratus</span></a></div></aside>"
        '<div class=page><main><p id=gone class="notice bad" hidden>Demaratus has stopped. '
        f"Start it again to continue.</p>{body}</main>"
        f'<footer><a href="/help#updates">Demaratus {e(__version__)}</a>'
        f"<span>Data: {e(db)}</span></footer></div></body></html>"
    )


# The theme: "light", "dark" or "system" (follow the computer). The choice is a cookie
# that ``static/job.js`` sets; the server writes it into each page as it is sent
# (``themed``), so a page is drawn in the right theme from the start.
THEMES = ("light", "dark", "system")
_THEME_ATTR = "data-theme=system"
# Shown by job.js: without the script it could not do anything.
_THEME_SWITCH = (
    '<div class=theme id=theme role=group aria-label="Theme" hidden>'
    + "".join(
        f"<button type=button value={name} aria-pressed=false>{name.capitalize()}</button>"
        for name in THEMES
    )
    + "</div>"
)


def themed(page: str, theme: str) -> str:
    """The page drawn in ``theme``; anything but a known theme means "system"."""
    theme = theme if theme in THEMES else "system"
    page = page.replace(_THEME_ATTR, f"data-theme={theme}", 1)
    return page.replace(f"value={theme} aria-pressed=false", f"value={theme} aria-pressed=true", 1)


def top(title: str, meta: str = "", action: str = "") -> str:
    """A page's header line: its title, a short fact (HTML) and its main action (HTML)."""
    return (
        f"<header class=top><h1>{e(title)}</h1>"
        + (f"<span class=muted>{meta}</span>" if meta else "")
        + action
        + "</header>"
    )


def message_page(title: str, text: str, db: str = "") -> str:
    return layout(title, f'<h1>{e(title)}</h1><p class="notice">{e(text)}</p>', db=db)


def _csrf(token: str) -> str:
    return f'<input type=hidden name=csrf value="{e(token)}">'


# -- dashboard ----------------------------------------------------------------------

# How exposed an asset is, by the worst rating among the options it accepts or the
# code uses: (key, tone, word), worst first. "missed": never scanned successfully.
_TODAY = (
    ("broken", "bad", "Broken"),
    ("weak", "warn", "Weak"),
    ("unknown", "muted", "Unknown"),
    ("ok", "good", "OK"),
    ("missed", "muted", "Not scanned"),
)
_QUANTUM = (
    ("vulnerable", "bad", "Vulnerable"),
    ("reduced", "warn", "Reduced margin"),
    ("unknown", "muted", "Unknown"),
    ("safe", "good", "Safe"),
    ("missed", "muted", "Not scanned"),
)
_TODAY_RANK = {"broken": 3, "weak": 2, "unknown": 1}
_QUANTUM_RANK = {"vulnerable": 3, "reduced": 2, "unknown": 1}
DASHBOARD_ASSETS = 10  # the worst assets listed on the dashboard
DASHBOARD_FINDINGS = 5  # findings in "Fix next"


def exposure(
    assets: Sequence[dict[str, Any]], findings: Iterable[dict[str, Any]]
) -> dict[int, tuple[str, str]]:
    """Each asset's worst rating against today's attacks and against quantum attacks.

    ``findings``: those that stand for real exposure (open, in progress, accepted risk).
    """
    today: dict[int, int] = {}
    quantum: dict[int, int] = {}
    for f in findings:
        aid = int(f["asset_id"])
        for item in (f.get("details") or {}).get("items") or [f]:
            today[aid] = max(today.get(aid, 0), _TODAY_RANK.get(item["classical"], 0))
            quantum[aid] = max(quantum.get(aid, 0), _QUANTUM_RANK.get(item["pq"], 0))
    result = {}
    for a in assets:
        aid = int(a["id"])
        if aid not in today and not a.get("reachable"):
            result[aid] = ("missed", "missed")
            continue
        result[aid] = (
            ("ok", "unknown", "weak", "broken")[today.get(aid, 0)],
            ("safe", "unknown", "reduced", "vulnerable")[quantum.get(aid, 0)],
        )
    return result


def _bar(parts: Sequence[tuple[str, str, int, str]], label: str) -> str:
    """A bar cut in proportion to counts, with a key. ``parts``: (tone, word, count, link).

    The widths are HTML attributes: the Content-Security-Policy forbids inline styles.
    Every part keeps room for its number, so a small count stays readable.
    """
    shown = [p for p in parts if p[2]]
    total = sum(p[2] for p in shown) or 1
    floor = 8.0
    raw = [max(p[2] / total * 100, floor) for p in shown]
    scale = 100 / sum(raw) if raw else 1
    cells = "".join(
        f'<td class="{e(tone)}" width="{width * scale:.1f}%">'
        + (
            f'<a href="{e(link)}" title="{int(count)} {e(word)}">' if link else
            f'<span title="{int(count)} {e(word)}">'
        )
        + f"{sign(tone)}{int(count)}"
        + ("</a>" if link else "</span>")
        + "</td>"
        for (tone, word, count, link), width in zip(shown, raw, strict=True)
    )  # fmt: skip
    key = "".join(f"<span>{sign(tone)}{e(word)}</span>" for tone, word, _, _ in shown)
    said = ", ".join(f"{int(count)} {word.lower()}" for _, word, count, _ in shown)
    return (
        f'<div class=bar role=img aria-label="{e(label)}: {e(said)}">'
        f"<table role=presentation><tr>{cells}</tr></table></div>"
        f"<p class=key aria-hidden=true>{key}</p>"
    )


def _readout(title: str, number: int, text: str, bar: str) -> str:
    return (
        f"<div class=readout><h2>{e(title)}</h2>"
        f"<p class=read><b>{int(number)}</b><span>{text}</span></p>{bar}</div>"
    )


def dashboard(
    summary: dict[str, Any],
    assets: list[dict[str, Any]],
    top_findings: list[dict[str, Any]],
    rated: dict[int, tuple[str, str]],
    db: str,
) -> str:
    """How exposed the assets are, and what to fix next."""
    if not assets:
        body = top("Dashboard") + (
            "<div class=empty><p>Nothing has been scanned yet.</p>"
            '<p><a class=button href="/scan">Start a scan</a></p></div>'
        )
        return layout("Dashboard", body, active="home", db=db)

    total = len(assets)
    today = [rated[int(a["id"])][0] for a in assets]
    quantum = [rated[int(a["id"])][1] for a in assets]
    weak = sum(1 for x in today if x in ("broken", "weak"))
    vulnerable = sum(1 for x in quantum if x == "vulnerable")
    of = f"of {_plural(total, 'asset')}"
    severity = summary["active_by_severity"]
    active = sum(severity.values())
    low = severity.get("low", 0) + severity.get("info", 0)
    readouts = (
        _readout(
            "Today's attacks",
            weak,
            f"{of} {'uses' if total == 1 else 'use'} weak or broken cryptography",
            _bar(
                [(t, w, today.count(k), "") for k, t, w in _TODAY],
                "Assets by their worst rating against today's attacks",
            ),
        )
        + _readout(
            "Quantum attacks",
            vulnerable,
            f"{of} {'uses' if total == 1 else 'use'} cryptography a quantum computer can break",
            _bar(
                [(t, w, quantum.count(k), "") for k, t, w in _QUANTUM],
                "Assets by their worst rating against quantum attacks",
            ),
        )
        + _readout(
            "Findings that need work",
            active,
            ", ".join(
                f"{int(n)} {word}"
                for n, word in (
                    (severity.get("high", 0), "high"),
                    (severity.get("medium", 0), "medium"),
                    (low, "low"),
                )
                if n
            )
            or "nothing open",
            _bar(
                [
                    ("bad", "High", severity.get("high", 0), "/findings?severity=high"),
                    ("warn", "Medium", severity.get("medium", 0), "/findings?severity=medium"),
                    ("low", "Low and info", low, "/findings"),
                ],
                "Findings that need work, by severity",
            )
            if active
            else "",
        )
    )

    if top_findings:
        rows = "".join(
            f"<li><span class=n>{n}</span>{severity_badge(f['severity'])}"
            f'<a class=what href="/findings/{int(f["id"])}"><b>{e(f["name"])}</b>'
            f"<span>{e(f['context'])}</span></a>"
            f'<a class=where href="/assets/{int(f["asset_id"])}">'
            f"{_asset_lines(f['target'], f.get('label', ''))}</a>"
            f"<span class=state>{status_badge(f['status'])}"
            + (f" <span class=muted>{e(f['owner'])}</span>" if f["owner"] else "")
            + "</span></li>"
            for n, f in enumerate(top_findings[:DASHBOARD_FINDINGS], 1)
        )
        queue = f"<ol class=queue>{rows}</ol>"
    else:
        queue = '<p class="notice good">No open findings.</p>'

    def worst(a: dict[str, Any]) -> tuple[int, int, int, str]:
        t, q = rated[int(a["id"])]
        return (
            -_TODAY_RANK.get(t, 0),
            -_QUANTUM_RANK.get(q, 0),
            -int(a["active"]),
            (a["label"] or a["target"]).lower(),
        )

    listed = sorted(assets, key=worst)[:DASHBOARD_ASSETS]
    last = max((a["last_scanned"] or "" for a in assets), default="")
    more = f"All {total} assets" if total > len(listed) else "Manage assets"
    body = (
        top(
            "Dashboard",
            f"{_plural(total, 'asset')}, last scan {when(last)}",
            '<a class=button href="/scan">New scan</a>',
        )
        + f"<section class=exposure>{readouts}</section>"
        + "<section class=block><div class=bhead><h2>Fix next</h2>"
        + (f'<a href="/findings">All {_plural(active, "finding")}</a>' if active else "")
        + f"</div>{queue}</section>"
        + f'<section class=block><div class=bhead><h2>Assets</h2><a href="/assets">{more}</a>'
        + f"</div>{exposure_table(listed, rated)}</section>"
    )
    return layout("Dashboard", body, active="home", db=db)


def _asset_lines(target: str, label: str = "") -> str:
    """An asset's name above its target, for lists with room for two lines."""
    shown = target.removeprefix("code:")
    if not label and target.startswith("code:"):
        label = shown.rstrip("/").rsplit("/", 1)[-1]
    return f"<span>{e(label or shown)}</span>" + (f"<code>{e(shown)}</code>" if label else "")


def _rating(key: str, scale: Sequence[tuple[str, str, str]]) -> str:
    tone, word = next((t, w) for k, t, w in scale if k == key)
    return badge(word, tone, "rate")


def exposure_table(
    assets: Sequence[dict[str, Any]],
    rated: dict[int, tuple[str, str]],
    *,
    select: bool = False,
    checked: bool = False,
) -> str:
    """Assets with how exposed each is. ``select``: a box per row, and a Delete link."""
    rows = []
    for a in assets:
        aid = int(a["id"])
        t, q = rated[aid]
        row = [
            f'<a class=two href="/assets/{aid}">{_asset_lines(a["target"], a["label"])}</a>',
            _rating(t, _TODAY),
            _rating(q, _QUANTUM),
            f"{int(a['active'])}"
            + (f' <span class="badge bad">{int(a["high"])} high</span>' if a["high"] else ""),
            verdict_badge(a),
            f"<span class=nw>{when(a['last_scanned'])}</span>",
        ]
        if select:
            box = f'<input type=checkbox name=id value="{aid}" aria-label="Select"'
            row.insert(0, box + (" checked>" if checked else ">"))
            row.append(f'<a class="nw danger-link" href="/assets/delete?id={aid}">Delete</a>')
        rows.append(row)
    headers = [
        "Asset",
        "Today's attacks",
        "Quantum attacks",
        "Open findings",
        "Quantum readiness",
        "Last scanned",
    ]
    if select:
        headers = ["", *headers, ""]
    return table(headers, rows, "assets")


def _plural(number: int, one: str, many: str = "") -> str:
    return f"{int(number)} {one if number == 1 else many or one + 's'}"


# -- assets -------------------------------------------------------------------------


def assets_page(
    assets: list[dict[str, Any]],
    rated: dict[int, tuple[str, str]],
    db: str,
    select_all: bool = False,
) -> str:
    """Every asset, how exposed it is, and a way to delete several at once."""
    if not assets:
        content = (
            '<div class=empty><p>No assets yet.</p><p><a class=button href="/scan">Start a scan'
            "</a></p></div>"
        )
        return layout("Assets", top("Assets") + content, active="assets", db=db)
    toggle = (
        '<a href="/assets">Select none</a>'
        if select_all
        else '<a href="/assets?select=all">Select all</a>'
    )
    content = (
        '<form method=get action="/assets/delete">'
        + exposure_table(assets, rated, select=True, checked=select_all)
        + f'<div class="actions bulk">{toggle} <button class="quiet danger">Delete selected'
        "</button></div></form>"
    )
    head = top("Assets", _plural(len(assets), "asset"), '<a class=button href="/scan">New scan</a>')
    return layout("Assets", head + content, active="assets", db=db)


def _observation_rows(
    observations: list[dict[str, Any]], tracked: dict[str, dict[str, Any]], code: bool
) -> list[list[str]]:
    rows = []
    for o in observations:
        name = f"<b class=alg>{e(o['name'])}</b>"
        if o.get("family") and o["family"].lower() != o["name"].lower():
            name += f' <span class="muted">{e(o["family"])}</span>'
        components = (o.get("details") or {}).get("components")
        if components:
            parts = []
            for role, part in components.items():
                flagged = part["pq"] == "vulnerable" or part["classical"] != "ok"
                parts.append(
                    f'<span class="{"flag" if flagged else "muted"}">'
                    f"{e(_ROLE_NAMES.get(role, role))}: {e(part['family'] or part['name'])}</span>"
                )
            name += '<div class="parts">' + "".join(parts) + "</div>"
        if o.get("note"):
            name += f'<div class="muted small">{e(o["note"])}</div>'
        finding = tracked.get(o.get("key", ""))
        link = (
            f'<a href="/findings/{int(finding["id"])}">#{int(finding["id"])}</a> '
            + status_badge(finding["status"])
            if finding
            else ""
        )
        if code:
            lines = (o.get("details") or {}).get("lines", [])
            where = ", ".join(str(int(n)) for n in lines[:8]) + (" ..." if len(lines) > 8 else "")
        else:
            where = (f"#{int(o['preference'])} " if o.get("preference") else "") + e(o["context"])
        rows.append(
            [
                name,
                where,
                classical_badge(o["classical"]),
                pq_badge(o["pq"]),
                severity_badge(o["severity"]),
                link,
            ]
        )
    return rows


def asset_page(
    asset: dict[str, Any],
    result: dict[str, Any] | None,
    findings: list[dict[str, Any]],
    scans: list[dict[str, Any]],
    csrf: str,
    db: str,
    show_all: bool = False,
) -> str:
    aid = int(asset["id"])
    code = asset["kind"] == "code"
    tracked = {f["key"]: f for f in findings} if code else {}
    parts = [f"<h1>{asset_title(asset['target'], asset['label'])}</h1>"]

    if not asset.get("reachable"):
        parts.append(
            f'<p class="notice">The last scan failed: {e(asset.get("error") or "no response")}'
            + (" Results below are from the last successful scan." if result else "")
            + "</p>"
        )
    facts = []
    if result:
        if result.get("software"):
            facts.append(f"{'Languages' if code else 'Software'}: {e(result['software'])}")
        if result.get("address") and result["address"] != result.get("host"):
            facts.append(f"Address: {e(result['address'])}")
        if code:
            facts.append(f"{int(result.get('connections', 0))} files read")
    facts.append(f"Last scanned: {when(asset.get('last_scanned'))}")
    parts.append('<p class="muted meta">' + "".join(f"<span>{x}</span>" for x in facts) + "</p>")

    parts.append(
        f'<div class="actions"><form method=post action="/assets/{aid}/rescan">{_csrf(csrf)}'
        "<button>Scan again</button></form>"
        f'<form method=post action="/assets/{aid}/label">{_csrf(csrf)}'
        f'<input name=label maxlength=200 placeholder="Label" value="{e(asset["label"])}">'
        "<button class=quiet>Save label</button></form>"
        f'<a class="button quiet danger" href="/assets/{aid}/delete">Delete</a></div>'
    )

    current = [f for f in findings if f["status"] != "resolved"]
    if current and not code:
        f = current[0]
        parts.append(
            f'<p class="notice">Finding <a href="/findings/{int(f["id"])}">#{int(f["id"])}</a> '
            f"{status_badge(f['status'])} {severity_badge(f['severity'])} tracks this endpoint: "
            f"{e(f['context'])}, marked in the lists below.</p>"
        )
    if result:
        if not code:
            text, tone, meaning = _VERDICTS.get(
                result.get("verdict", "unknown"), _VERDICTS["unknown"]
            )
            parts.append(
                "<h2>Quantum readiness</h2>"
                f'<p class="verdict {tone}"><b>{e(text)}</b> <span>{e(meaning)}</span></p>'
            )
        negotiations = result.get("negotiations") or []
        if negotiations:
            rows = [
                [
                    e(n["client"]),
                    e(n["algorithm"] or "no common algorithm"),
                    pq_badge(n["pq"]) if n["algorithm"] else "",
                ]
                for n in negotiations
            ]
            parts.append("<h3>What a client ends up with</h3>")
            parts.append(table(["Client", "Key exchange used", "Quantum attacks"], rows))

        observations = result.get("observations") or []
        if code:
            parts.append(_code_sections(observations, tracked, aid, show_all))
        else:
            parts.append(
                "<h2>Everything this endpoint accepts</h2>"
                '<p class="muted">Each row is one option the server accepts. A row marked '
                "Weak, Broken or Vulnerable can be chosen by a client or forced by an attacker.</p>"
            )
            headers = ["Algorithm", "Seen in", "Today's attacks", "Quantum attacks", "Severity"]
            for role, title in _ROLES:
                rows = [
                    row[:-1]
                    for row in _observation_rows(
                        [o for o in observations if o["role"] == role], tracked, False
                    )
                ]
                if rows:
                    parts.append(f"<h3>{e(title)}</h3>" + table(headers, rows, "obs"))

        certificates = result.get("certificates") or []
        if certificates:
            rows = [
                [
                    "Leaf" if c["position"] == 0 else "CA",
                    e(c["subject"]),
                    e(c["issuer"]),
                    e(f"{c.get('curve') or ''} {c.get('key_bits') or ''}".strip()),
                    when(c["not_after"]),
                ]
                for c in certificates
            ]
            parts.append("<h2>Certificates</h2>")
            parts.append(table(["", "Subject", "Issuer", "Key", "Expires"], rows))
        if result.get("notes"):
            notes = "".join(f"<li>{e(n)}</li>" for n in result["notes"])
            parts.append(f"<h2>Notes</h2><ul>{notes}</ul>")

    resolved = [f for f in findings if f["status"] not in ACTIVE]
    if resolved:
        parts.append("<h2>Closed findings</h2>" + findings_table(resolved))
    if scans:
        rows = [
            [
                when(s["scanned_at"]),
                "OK"
                if s["reachable"] and s["complete"]
                else ("Incomplete" if s["reachable"] else e(f"Failed: {s['error'] or ''}")),
                severity_badge(s["max_severity"]) if s["reachable"] else "",
            ]
            for s in scans
        ]
        parts.append("<h2>Scan history</h2>" + table(["When", "Result", "Highest"], rows))
    return layout(asset["label"] or asset["target"], "".join(parts), active="assets", db=db)


def _code_sections(
    observations: list[dict[str, Any]], tracked: dict[str, dict[str, Any]], aid: int, show_all: bool
) -> str:
    rank = {"high": 4, "medium": 3, "low": 2, "info": 1, "none": 0}
    issues = [o for o in observations if o["severity"] != "none"]
    shown = observations if show_all else issues
    toggle = (
        f'<a href="/assets/{aid}">Show findings only</a>'
        if show_all
        else f'<a href="/assets/{aid}?all=1">Show all cryptography found ({len(observations)})</a>'
    )
    parts = [f"<h2>Where cryptography is used</h2><p>{len(issues)} findings. {toggle}</p>"]
    by_file: dict[str, list[dict[str, Any]]] = {}
    for o in shown:
        by_file.setdefault(o["context"], []).append(o)
    ordered = sorted(
        by_file.items(), key=lambda item: (-max(rank[o["severity"]] for o in item[1]), item[0])
    )
    headers = ["Use", "Lines", "Today's attacks", "Quantum attacks", "Severity", "Finding"]
    for file, items in ordered:
        items.sort(key=lambda o: (-rank[o["severity"]], o["name"]))
        parts.append(f'<h3 class="file">{e(file)}</h3>')
        parts.append(table(headers, _observation_rows(items, tracked, True), "obs"))
    if not shown:
        parts.append('<p class="notice good">No findings.</p>')
    return "".join(parts)


def confirm_delete(asset: dict[str, Any], csrf: str, db: str) -> str:
    aid = int(asset["id"])
    body = (
        f"<h1>Delete {asset_title(asset['target'], asset['label'])}?</h1>"
        "<p>This removes the asset with all its scans, findings and history. "
        "It cannot be undone.</p>"
        f'<form method=post action="/assets/{aid}/delete" class=actions>{_csrf(csrf)}'
        f'<button class=danger>Delete</button> <a class="button quiet" href="/assets/{aid}">'
        "Cancel</a></form>"
    )
    return layout("Delete asset", body, active="assets", db=db)


def confirm_delete_many(assets: list[dict[str, Any]], back: str, csrf: str, db: str) -> str:
    """Asks before deleting the chosen assets, saying what goes with each."""
    rows = [
        [
            asset_title(a["target"], a["label"]),
            "Code" if a["kind"] == "code" else "Endpoint",
            f"{int(a['scans'])}",
            f"{int(a['findings'])}",
        ]
        for a in assets
    ]
    ids = "".join(f'<input type=hidden name=id value="{int(a["id"])}">' for a in assets)
    count = len(assets)
    title = "this asset" if count == 1 else f"these {count} assets"
    cancel = "/" if back == "home" else "/assets"
    body = (
        f"<h1>Delete {title}?</h1>"
        "<p>This removes each asset with everything recorded for it: its scans and their "
        "results, its findings, and their status, owner, due date, comments and history. "
        "It cannot be undone.</p>"
        + table(["Asset", "Type", "Scans", "Findings"], rows)
        + f'<form method=post action="/assets/delete" class=actions>{_csrf(csrf)}{ids}'
        f'<input type=hidden name=back value="{e(back)}">'
        f'<button class=danger>Delete</button> <a class="button quiet" href="{cancel}">'
        "Cancel</a></form>"
    )
    return layout("Delete assets", body, active="assets", db=db)


# -- findings -----------------------------------------------------------------------


def findings_table(
    findings: list[dict[str, Any]], *, link_asset: bool = False, select: bool = False
) -> str:
    rows = []
    for f in findings:
        fid = int(f["id"])
        where = e(f["context"])
        lines = (f.get("details") or {}).get("lines")
        if lines:
            where += f' <span class="muted">line {int(lines[0])}</span>'
        row = [
            f'<a class=nw href="/findings/{fid}">#{fid}</a>',
            severity_badge(f["severity"]),
            f"<b>{e(f['name'])}</b>"
            + (f' <span class="muted">{e(f["family"])}</span>' if f.get("family") else ""),
            where,
            status_badge(f["status"]),
            e(f["owner"]) or '<span class="muted">&ndash;</span>',
            f"<span class=nw>{e(f['due_date'])}</span>" if f["due_date"] else "&ndash;",
        ]
        if link_asset:
            row.insert(
                3,
                f'<a href="/assets/{int(f["asset_id"])}">'
                f"{asset_title(f['target'], f.get('label', ''))}</a>",
            )
        if select:
            row.insert(0, f'<input type=checkbox name=id value="{fid}" aria-label="Select">')
        rows.append(row)
    headers = ["ID", "Severity", "Finding", "Where", "Status", "Owner", "Due"]
    if link_asset:
        headers.insert(3, "Asset")
    if select:
        headers.insert(0, "")
    return table(headers, rows)


def _select(name: str, options: Sequence[tuple[str, str]], current: str) -> str:
    items = "".join(
        f'<option value="{e(v)}"{" selected" if v == current else ""}>{e(t)}</option>'
        for v, t in options
    )
    return f"<select name={e(name)}>{items}</select>"


def findings_page(
    findings: list[dict[str, Any]], filters: dict[str, str], csrf: str, db: str
) -> str:
    status_options = [("active", "Needs work"), ("all", "All")] + [
        (key, text) for key, (text, _) in _STATUS.items()
    ]
    form = (
        '<form method=get action="/findings" class="filters">'
        f"<label>Status {_select('status', status_options, filters['status'])}</label>"
        "<label>Severity at least "
        + _select(
            "severity",
            [("", "Any"), ("high", "High"), ("medium", "Medium"), ("low", "Low")],
            filters["severity"],
        )
        + "</label><label>Type "
        + _select(
            "kind", [("", "Any"), ("endpoint", "Endpoints"), ("code", "Code")], filters["kind"]
        )
        + f'</label><label>Asset contains <input name=asset value="{e(filters["asset"])}">'
        "</label><button>Filter</button></form>"
    )
    query = urlencode({k: v for k, v in filters.items() if v})
    if findings:
        statuses = [(s.value, _STATUS[s.value][0]) for s in USER_STATUSES]
        listing = (
            f'<form method=post action="/findings/bulk">{_csrf(csrf)}'
            f'<input type=hidden name=back value="{e(query)}">'
            + findings_table(findings, link_asset=True, select=True)
            + '<div class="actions bulk">With selected: set status '
            + _select("status", statuses, "in_progress")
            + '<input name=comment maxlength=2000 placeholder="Comment (optional)">'
            "<button>Apply</button></div></form>"
        )
    else:
        listing = '<p class="notice">No findings match.</p>'
    count = f"{len(findings)} finding{'s' if len(findings) != 1 else ''}"
    body = (
        top(
            "Findings",
            count,
            f'<a class="button quiet" href="/findings.csv?{e(query)}">Download CSV</a>',
        )
        + form
        + listing
    )
    return layout("Findings", body, active="findings", db=db)


def _some(names: Sequence[str], limit: int = 8) -> str:
    more = f" and {len(names) - limit} more" if len(names) > limit else ""
    return ", ".join(names[:limit]) + more


def endpoint_advice(items: Sequence[dict[str, Any]]) -> list[str]:
    """Next steps for an endpoint, from every weak option it accepts. Most urgent first."""

    def names(issue: str, without: str = "") -> list[str]:
        return [i["name"] for i in items if issue in i["issues"] and without not in i["issues"]]

    def roles(issue: str) -> set[str]:
        return {i["role"] for i in items if issue in i["issues"]}

    tip = policy.current().advice
    tips = []
    broken = names("classically-broken")
    if broken:
        tips.append(f"Remove now, these can be broken with today's computers: {_some(broken)}.")
    vulnerable = roles("quantum-vulnerable")
    if vulnerable & {"key_exchange", "cipher_suite"}:
        tips.append(tip["key_exchange"])
    if "protocol" in vulnerable:
        tips.append(tip["protocol"])
    if "authentication" in vulnerable:
        tips.append(tip["signatures"])
    weak = [n for n in names("classically-weak") if n not in broken]
    if weak:
        tips.append(
            "Plan to remove, these are weak against today's attacks or advised against: "
            f"{_some(weak)}."
        )
    if vulnerable:
        tips.append(tip["interim"])
    unknown = names("unrecognised")
    if unknown:
        tips.append(f"Demaratus does not know these, review them by hand: {_some(unknown)}.")
    tips.append(
        "This finding resolves by itself when a scan no longer sees any weak option. "
        "Scan again after each change to see what is left."
    )
    return tips


def advice(f: dict[str, Any]) -> list[str]:
    """Plain-language next steps for a finding."""
    if "items" in (f.get("details") or {}):
        return endpoint_advice(f["details"]["items"])
    issues, role, code = f["issues"], f["role"], f.get("kind") == "code"
    tip = policy.current().advice
    tips = []
    if "classically-broken" in issues:
        tips.append("Remove this now. It can be broken with today's computers.")
    elif "classically-weak" in issues:
        tips.append(
            "Plan to remove this. It is weak against today's attacks, or current advisories "
            "say not to use it."
        )
    if "quantum-vulnerable" in issues:
        if role == "protocol":
            tips.append(tip["protocol"])
        elif role in ("key_exchange", "cipher_suite"):
            tips.append(tip["key_exchange"])
        elif role == "authentication":
            tips.append(tip["signatures"])
        else:
            tips.append(
                "Find out what this key is used for. If it encrypts data or agrees keys, "
                "treat it as urgent; if it only signs, it can follow later."
            )
        tips.append(tip["interim"])
        if code:
            tips.append(
                "In code, prefer to take the algorithm from configuration, so it can be "
                "changed without a release."
            )
    if "quantum-reduced-margin" in issues and "classically-broken" not in issues:
        tips.append(tip["symmetric"])
    if "unrecognised" in issues:
        tips.append("Demaratus does not know this algorithm. Review it by hand.")
    if code:
        tips.append(
            "If this line is not a security use, add a comment containing demaratus:ignore to "
            "it, or mark the finding as a false positive."
        )
    return tips


def _assistant(text: str, prompt: str) -> str:
    """The message that hands an AI coding assistant the assistant link."""
    return (
        f"<p>{text} Paste this to a coding assistant that runs on this computer, such as "
        "Claude Code:</p>"
        f'<textarea class="prompt" readonly rows=3 aria-label="Message for the assistant">'
        f"{e(prompt)}</textarea>"
        '<p class="muted small">The link in it lets the assistant read your assets and '
        "findings, record progress on a finding and scan an asset again. It cannot scan "
        "anything new, delete anything or change settings. It works only on this computer, "
        "until Demaratus stops. Treat it like a password.</p>"
    )


def finding_page(f: dict[str, Any], csrf: str, db: str, prompt: str = "") -> str:
    fid = int(f["id"])
    details = f.get("details") or {}
    items = details.get("items")
    facts = [
        (
            "Asset",
            f'<a href="/assets/{int(f["asset_id"])}">'
            f"{asset_title(f['target'], f.get('label', ''))}</a>",
        ),
        ("File" if f.get("kind") == "code" else "Seen in", e(f["context"])),
        ("Used for", e(_ROLE_NAMES.get(f["role"], f["role"]))),
        ("Algorithm family", e(f["family"]) or "&ndash;"),
        ("Today's attacks", classical_badge(f["classical"])),
        ("Quantum attacks", pq_badge(f["pq"])),
        ("Severity", severity_badge(f["severity"])),
        ("Status", status_badge(f["status"])),
        ("First seen", when(f["first_seen"])),
        ("Last seen", when(f["last_seen"])),
    ]
    if details.get("lines"):
        lines = ", ".join(str(int(n)) for n in details["lines"])
        facts.insert(2, ("Lines", e(lines) + f" ({int(details.get('occurrences', 0))} uses)"))
    if details.get("subjects"):
        facts.insert(2, ("Certificates", "<br>".join(e(s) for s in details["subjects"])))
    if details.get("subject"):
        facts.insert(2, ("Certificate", e(details["subject"])))
    note = " ".join(x for x in (details.get("note", ""), f["note"]) if x)
    if note:
        facts.append(("Note", e(note)))
    if items is not None:
        # One finding for the whole endpoint: the single-algorithm facts do not apply.
        hidden = ("Seen in", "Used for", "Algorithm family", "Today's attacks", "Quantum attacks")
        facts = [fact for fact in facts if fact[0] not in hidden]
        facts.insert(1, ("Accepts", e(f["context"])))
    rows = "".join(f"<tr><th>{e(k)}</th><td>{v}</td></tr>" for k, v in facts)

    components = details.get("components")
    parts_table = ""
    if items:
        parts_table = (
            "<h2>Weak options this endpoint accepts</h2>"
            '<p class="muted">The finding stays open until a scan sees none of these.</p>'
        )
        headers = ["Algorithm", "Seen in", "Today's attacks", "Quantum attacks", "Severity"]
        for role, title in _ROLES:
            listed = [
                row[:-1]
                for row in _observation_rows([i for i in items if i["role"] == role], {}, False)
            ]
            if listed:
                parts_table += f"<h3>{e(title)}</h3>" + table(headers, listed, "obs")
    if components:
        parts_table = "<h2>Parts of this cipher suite</h2>" + table(
            ["Part", "Algorithm", "Today's attacks", "Quantum attacks"],
            [
                [
                    e(_ROLE_NAMES.get(role, role)),
                    e(part["family"] or part["name"]),
                    classical_badge(part["classical"]),
                    pq_badge(part["pq"]),
                ]
                for role, part in components.items()
            ],
        )
    tips = "".join(f"<li>{e(t)}</li>" for t in advice(f))
    statuses = [(s.value, _STATUS[s.value][0]) for s in USER_STATUSES]
    current = f["status"] if f["status"] != "resolved" else "open"
    form = (
        f'<form method=post action="/findings/{fid}" class="edit">{_csrf(csrf)}'
        f"<label>Status {_select('status', statuses, current)}</label>"
        f'<label>Owner <input name=owner maxlength=200 value="{e(f["owner"])}"></label>'
        f'<label>Due <input type=date name=due value="{e(f["due_date"])}"></label>'
        "<label class=wide>Comment <textarea name=comment maxlength=2000 rows=2></textarea>"
        "</label><button>Save</button></form>"
    )
    if f["status"] == "resolved":
        form = (
            '<p class="notice good">Resolved: the last scan no longer observed this. It reopens '
            "by itself if a later scan sees it again.</p>"
        )
    assist = ""
    if prompt and f["status"] != "resolved":
        assist = "<h2>Fix it with an AI assistant</h2>" + _assistant(
            "An assistant can read this finding, make the change with you and scan again "
            "to check it.",
            prompt,
        )
    history = []
    for event in f.get("events", []):
        change = ""
        if event["old_value"] is not None or event["new_value"] is not None:
            change = f"{e(event['old_value'] or '-')} &rarr; {e(event['new_value'] or '-')}"
        history.append([when(event["at"]), e(event["kind"]), change, e(event["comment"])])
    body = (
        f'<p class="muted crumb"><a href="/findings">Findings</a> / #{fid}</p>'
        f"<h1>{e(f['name'])}</h1>"
        "<div class=split><div class=main-col>"
        f"{parts_table}"
        f"<h2>What to do</h2><ul>{tips}</ul>{assist}"
        "<h2>History</h2>"
        + table(["When", "Event", "Change", "Comment"], history)
        + "</div><aside class=aside-col>"
        f'<div class="scroll facts-wrap"><table class="facts"><tbody>{rows}</tbody></table></div>'
        f"<h2>Track</h2>{form}</aside></div>"
    )
    return layout(f"Finding #{fid}", body, active="findings", db=db)


# -- scanning -----------------------------------------------------------------------


def _folder_name(path: str) -> str:
    return path.replace("\\", "/").rstrip("/").rsplit("/", 1)[-1] or path


def scan_page(
    jobs: list[Job], csrf: str, db: str, pending: Sequence[str] = (), error: str = ""
) -> str:
    running = any(job.state == "running" for job in jobs)
    disabled = " disabled" if running else ""
    notice = f'<p class="notice bad">{e(error)}</p>' if error else ""
    if running:
        active = next(job for job in jobs if job.state == "running")
        notice += (
            f'<p class="notice">A scan is running: {e(active.phase)}. '
            f'<a href="/jobs/{active.id}">Watch its progress</a></p>'
        )
    ports = ",".join(str(p) for p in DEFAULT_PORTS)
    network = (
        f'<form method=post action="/scan/network" class="card">{_csrf(csrf)}'
        "<h2>Network</h2>"
        "<p class=muted>One per line: a host, <code>host:port</code>, "
        "<code>ssh://host</code>, <code>smtp://host</code>, or a small network such as "
        "<code>192.168.1.0/24</code>. A host given without a port, and each address of a "
        "network, is tried on the ports below, and every SSH or TLS service found is "
        "scanned.</p>"
        '<textarea name=targets rows=5 required placeholder="192.168.1.0/24&#10;example.com">'
        "</textarea>"
        f'<label>Ports to try <input name=ports value="{e(ports)}"></label>'
        "<label class=check><input type=checkbox name=authorised value=yes required> "
        "I own these systems or am authorised to test them.</label>"
        f"<button{disabled}>Scan network</button></form>"
    )
    chosen = "".join(
        f"<li><span><b>{e(_folder_name(path))}</b>"
        f'<span class="muted small">{e(path)}</span></span>'
        f'<form method=post action="/scan/remove">{_csrf(csrf)}'
        f'<input type=hidden name=path value="{e(path)}">'
        "<button class=quiet>Remove</button></form></li>"
        for path in pending
    )
    add = "Add another folder ..." if pending else "Choose a folder ..."
    count = f"{len(pending)} folder{'s' if len(pending) != 1 else ''}"
    code = (
        '<div class="card"><h2>Code</h2>'
        "<p class=muted>A repository, a server configuration folder, or a container "
        "build folder on this computer. Files are only read; nothing is run.</p>"
        '<form method=post action="/scan/pick" data-wait="Opening the folder window ...">'
        f"{_csrf(csrf)}"
        f"<button{' class=quiet' if pending else ''}>"
        f"{add}</button></form>"
        '<p class="muted small">Opens the usual folder window. If you do not see it, look '
        "behind the browser.</p>"
        + (f"<ul class=chosen>{chosen}</ul>" if pending else "")
        + (
            f'<form method=post action="/scan/code">{_csrf(csrf)}'
            f"<button name=pending value=yes{disabled}>Scan {count}</button></form>"
            if pending
            else ""
        )
        + "<details><summary>Other ways to add a folder</summary>"
        f'<form method=post action="/scan/add" class=actions>{_csrf(csrf)}'
        '<input name=paths size=40 required placeholder="Paste a full path">'
        "<button class=quiet>Add</button></form>"
        '<p><a href="/browse">Browse folders in this page</a></p></details></div>'
    )
    recent = ""
    if jobs:
        rows = [
            [
                f'<a href="/jobs/{job.id}">#{job.id}</a>',
                e(job.kind.capitalize()),
                e(job.title),
                badge(
                    job.state.capitalize(), {"done": "good", "failed": "bad"}.get(job.state, "warn")
                ),
                when(job.started_at),
            ]
            for job in jobs
        ]
        recent = (
            "<h2>Recent scans</h2>"
            + table(["", "Type", "What", "State", "Started"], rows)
            + '<p class="muted small">Every scan that has run is listed in '
            '<a href="/history">History</a>.</p>'
        )
    body = f"{top('Scan')}{notice}<div class=cards>{network}{code}</div>{recent}"
    return layout("Scan", body, active="scan", db=db)


# -- history ------------------------------------------------------------------------


def _run_state(run: dict[str, Any]) -> str:
    state = str(run["state"])
    return badge(state.capitalize(), {"done": "good", "failed": "bad"}.get(state, "warn"))


def _run_what(run: dict[str, Any], limit: int = 0) -> str:
    """What a run was asked to scan. ``limit``: cut to that many characters for a list."""
    request = run["request"]
    text = ", ".join(str(item) for item in request.get("targets") or request.get("paths") or [])
    if limit and len(text) > limit:
        text = text[: limit - 1].rstrip(", ") + " \u2026"
    ports = request.get("ports") or []
    if limit and ports and tuple(ports) != DEFAULT_PORTS:
        shown = ",".join(str(port) for port in ports[:8]) + (" \u2026" if len(ports) > 8 else "")
        return f'{e(text)} <span class="muted small">ports {e(shown)}</span>'
    return e(text)


def history_page(runs: list[dict[str, Any]], db: str) -> str:
    """Every scan that has run, newest first."""
    if not runs:
        content = (
            "<div class=empty><p>No scans yet. Every scan you run is listed here, with what was "
            'scanned and when.</p><p><a class=button href="/scan">Start a scan</a></p></div>'
        )
        return layout("History", f"<h1>History</h1>{content}", active="history", db=db)
    rows = []
    for run in runs:
        rid = int(run["id"])
        covered = int(run["assets"])
        reached = (
            f"{covered}"
            if run["reached"] == covered
            else f'{covered} <span class="muted small">({int(run["reached"])} reached)</span>'
        )
        rows.append(
            [
                f'<a class=nw href="/history/{rid}">Scan #{rid}</a>',
                f"<span class=nw>{when(run['started_at'])}</span>",
                "Code" if run["kind"] == "code" else "Network",
                _run_what(run, 90),
                _run_state(run),
                reached,
                f"{int(run['new'])}",
                f'<a class="nw danger-link" href="/history/{rid}/delete">Delete</a>',
            ]
        )
    body = top("History", "Every scan that has run, newest first") + table(
        [
            "",
            "Started",
            "Type",
            "What was scanned",
            "Result",
            "Assets",
            "New findings",
            "",
        ],
        rows,
    )
    return layout("History", body, active="history", db=db)


def run_page(run: dict[str, Any], db: str) -> str:
    """One scan from the history: what was asked for and what it covered."""
    rid = int(run["id"])
    request = run["request"]
    parts = [f"<h1>Scan #{rid} {_run_state(run)}</h1>"]
    facts = [
        ("Type", "Code" if run["kind"] == "code" else "Network"),
        ("What was scanned", _run_what(run)),
    ]
    if request.get("ports"):
        facts.append(("Ports tried", e(",".join(str(port) for port in request["ports"]))))
    facts.append(("Started", when(run["started_at"])))
    facts.append(("Finished", when(run["finished_at"])))
    rows = "".join(f"<tr><th>{e(name)}</th><td>{value}</td></tr>" for name, value in facts)
    parts.append(
        f'<div class="scroll facts-wrap"><table class="facts"><tbody>{rows}</tbody></table></div>'
    )
    if run["state"] == "running":
        parts.append(
            f'<p class="notice">This scan is running. <a href="/jobs/{rid}">Watch its progress'
            "</a></p>"
        )
    if run["error"]:
        parts.append(f'<p class="notice bad">{e(run["error"])}</p>')
    parts.append(
        f"<p><b>{int(run['new'])}</b> new findings, <b>{int(run['reopened'])}</b> reopened, "
        f"<b>{int(run['resolved'])}</b> resolved.</p>"
    )
    covered = run["covered"]
    if covered:
        covered_rows = [
            [
                f'<a href="/assets/{int(c["asset_id"])}">'
                f"{asset_title(c['target'], c['label'])}</a>",
                "Code" if c["kind"] == "code" else "Endpoint",
                verdict_badge(c)
                if c["reachable"]
                else f'<span class="muted">Not reached: {e(c["error"])}</span>',
                severity_badge(c["max_severity"]) if c["reachable"] else "",
            ]
            for c in covered
        ]
        parts.append(
            "<h2>What it covered</h2>"
            + table(["Asset", "Type", "Quantum readiness", "Highest severity"], covered_rows)
        )
    else:
        parts.append("<p class=muted>No assets are recorded for this scan.</p>")
    if run["state"] != "running":
        parts.append(
            f'<p class=actions><a class="button quiet danger" href="/history/{rid}/delete">'
            'Delete this scan</a> <a class="button quiet" href="/history">Back to History</a></p>'
        )
    return layout(f"Scan #{rid}", "".join(parts), active="history", db=db)


def confirm_delete_run(run: dict[str, Any], only: list[dict[str, Any]], csrf: str, db: str) -> str:
    """Asks before deleting a scan from the history, and whether its assets go too.

    ``only``: the assets that this scan covered and no other scan in the history did.
    """
    rid = int(run["id"])
    shared = int(run["assets"]) - len(only)
    findings = sum(int(asset["findings"]) for asset in only)
    parts = [
        f"<h1>Delete scan #{rid} from the history?</h1>"
        f"<p>{'Code' if run['kind'] == 'code' else 'Network'} scan of <b>{_run_what(run, 300)}"
        f"</b>, started {when(run['started_at'])}.</p>"
        f'<form method=post action="/history/{rid}/delete">{_csrf(csrf)}'
    ]
    if only:
        parts.append(
            "<p>The assets it covered and their findings stay, unless you tick the box.</p>"
            "<label class=check><input type=checkbox name=assets value=yes> "
            f"Also delete the {_plural(len(only), 'asset')} that only this scan covered, with "
            f"{_plural(findings, 'finding')}</label>"
            + table(
                ["Asset", "Type", "Findings"],
                [
                    [
                        asset_title(a["target"], a["label"]),
                        "Code" if a["kind"] == "code" else "Endpoint",
                        f"{int(a['findings'])}",
                    ]
                    for a in only
                ],
            )
        )
    else:
        parts.append("<p>This removes the scan from the history only.</p>")
    if shared:
        parts.append(
            f"<p>{_plural(shared, 'asset')} of this scan {'was' if shared == 1 else 'were'} also "
            "covered by another scan in the history. "
            f"{'It is' if shared == 1 else 'They are'} kept either way.</p>"
        )
    parts.append(
        "<p>It cannot be undone.</p>"
        "<div class=actions><button class=danger>Delete</button> "
        f'<a class="button quiet" href="/history/{rid}">Cancel</a></div></form>'
    )
    return layout("Delete scan", "".join(parts), active="history", db=db)


def _tally(found: dict[str, int]) -> str:
    return "".join(
        f'<span class="badge {_SEVERITY[level]}">{int(found[level])} {level}</span> '
        for level in ("high", "medium", "low", "info")
        if found.get(level)
    )


def job_page(job: Job, db: str) -> str:
    state = badge(job.state.capitalize(), {"done": "good", "failed": "bad"}.get(job.state, "warn"))
    parts = [f"<h1>Scan #{job.id} {state}</h1><p class=muted>{e(job.title)}</p>"]
    if job.error:
        parts.append(f'<p class="notice bad">{e(job.error)}</p>')
    running = job.state == "running"
    if running:
        parts.append(_progress(job))
    else:
        tally = _tally(job.tally())
        parts.append(
            f"<p><b>{job.new}</b> new findings, <b>{job.reopened}</b> reopened, "
            f"<b>{job.resolved}</b> resolved.</p>" + (f"<p>Found: {tally}</p>" if tally else "")
        )
        if job.assets:
            links = "".join(
                f'<li><a href="/assets/{int(aid)}">{asset_title(target)}</a></li>'
                for aid, target in sorted(job.assets.items(), key=lambda item: item[1])
            )
            parts.append(f"<h2>Scanned</h2><ul>{links}</ul>")
        log = "\n".join(job.log[-200:])
        parts.append(f"<h2>Log</h2><pre>{e(log)}</pre>")
        parts.append(
            f'<p class="muted small">This scan is kept in <a href="/history/{job.id}">History'
            "</a>.</p>"
        )
    return layout(
        f"Scan #{job.id}",
        "".join(parts),
        active="scan",
        db=db,
        refresh=2 if running else 0,
        script="/static/job.js" if running else "",
    )


def _progress(job: Job) -> str:
    """The live part of a running scan. ``static/job.js`` keeps these elements current."""
    view = job.view()
    known = bool(view["total"])
    recent = "".join(
        f"<li>{severity_badge(item['severity'])}<b>{e(item['text'])}</b>"
        f'<span class="muted">{e(item["where"])}</span></li>'
        for item in view["recent"]
    )
    return (
        f'<div class="progress" id="job" data-url="/jobs/{int(job.id)}.json">'
        f'<p class="phase" id="p-phase">{e(view["phase"])}</p>'
        f'<progress id="p-bar" value="{int(view["done"])}" max="{int(view["total"]) or 1}"'
        f"{'' if known else ' hidden'}></progress>"
        f'<div class="busy" id="p-busy"{" hidden" if known else ""}></div>'
        f'<p class="muted" id="p-detail">{e(view["detail"])}</p>'
        f'<p class="current" id="p-current">{e(view["current"])}</p>'
        '<p>Findings so far: <span id="p-tally">'
        f"{_tally(view['tally']) or 'none yet'}</span></p>"
        f'<h3 id="p-recent-title"{"" if recent else " hidden"}>Just found</h3>'
        f'<ul class="recent" id="p-recent">{recent}</ul>'
        '<p class="muted small">You can leave this page; the scan carries on.</p></div>'
    )


# -- settings -----------------------------------------------------------------------

_PQ_CHOICES = (
    ("", "Leave as it is"),
    ("vulnerable", "Vulnerable"),
    ("hybrid", "Safe (hybrid)"),
    ("pqc", "Safe (PQC)"),
    ("safe", "Safe (symmetric or hash)"),
    ("reduced", "Reduced margin"),
)
_CLASSICAL_CHOICES = (("", "Leave as it is"), ("ok", "OK"), ("weak", "Weak"), ("broken", "Broken"))


def _area(name: str, label: str, value: str, default: str, rows: int = 3) -> str:
    changed = "" if value == default else ' <span class="badge warn">changed</span>'
    return (
        f"<label class=wide><span>{e(label)}{changed}</span>"
        f"<textarea name={e(name)} rows={int(rows)} maxlength=2000>{e(value)}</textarea></label>"
    )


def settings_page(
    current: Policy, shipped: Policy, path: str, csrf: str, db: str, saved: bool = False
) -> str:
    """Everything that follows published advice, for the user to change when the advice does."""
    parts = [
        "<h1>Settings</h1>",
        "<p>What counts as safe changes as research and official advice move on. These settings "
        "decide what Demaratus rates as weak and what it recommends, so you can bring them up "
        "to date without waiting for a new version.</p>",
    ]
    if saved:
        parts.append(
            '<p class="notice good">Saved. It applies to scans from now on. Scan an asset again '
            "to rate its existing findings by the new settings.</p>"
        )
    curves = "".join(
        f'<label class="check"><input type=checkbox name=curve value="{e(key)}"'
        f"{' checked' if key in current.accepted_curves else ''}> {e(label)}</label>"
        for key, label in policy.CURVES.items()
    )
    default_curves = ", ".join(policy.CURVES[c] for c in shipped.accepted_curves) or "none"
    bits_changed = (
        "" if current.min_public_key_bits == shipped.min_public_key_bits
        else ' <span class="badge warn">changed</span>'
    )  # fmt: skip
    advice = "".join(
        _area(f"advice_{key}", label, current.advice[key], shipped.advice[key], 4)
        for key, label in policy.ADVICE.items()
    )
    parts.append(
        f'<form method=post action="/settings" class="settings">{_csrf(csrf)}'
        "<h2>Acceptable against today's attacks</h2>"
        '<p class="muted">These do not change the quantum rating: RSA, Diffie-Hellman and every '
        "elliptic curve stay quantum-vulnerable. A hybrid with a post-quantum algorithm is not "
        "affected.</p>"
        "<fieldset><legend>Elliptic curves that are acceptable. Any other is rated weak."
        f'</legend><div class="checks">{curves}</div>'
        f'<p class="muted small">Default: {e(default_curves)}.</p></fieldset>'
        "<label><span>Smallest acceptable RSA key and Diffie-Hellman group, in bits"
        f"{bits_changed}</span>"
        f"<input type=number name=min_public_key_bits min=1024 max=16384 step=1 required "
        f'value="{int(current.min_public_key_bits)}">'
        f'<span class="muted small">Default: {int(shipped.min_public_key_bits)}.</span></label>'
        + _area(
            "curve_note",
            "Note shown on a curve that is not acceptable",
            current.curve_note,
            shipped.curve_note,
            2,
        )
        + _area(
            "size_note",
            "Note shown on a key or group that is too small ({bits} and {minimum} are filled in)",
            current.size_note,
            shipped.size_note,
            2,
        )
        + "<h2>Recommendations</h2>"
        '<p class="muted">Shown under "What to do" on a finding.</p>'
        + advice
        + "<h2>Where this comes from</h2>"
        + _area(
            "basis",
            "Advisories and standards these settings follow",
            current.basis,
            shipped.basis,
            4,
        )
        + f"<label>Brought up to date on <input type=date name=as_of required "
        f'value="{e(current.as_of)}"></label>'
        '<div class="actions"><button>Save settings</button></div></form>'
    )

    rows = [
        [
            f"<b>{e(o.name)}</b>",
            classical_badge(o.classical.value)
            if o.classical
            else '<span class="muted">as it is</span>',
            pq_badge(o.pq.value) if o.pq else '<span class="muted">as it is</span>',
            e(o.note),
            f'<form method=post action="/settings/rating">{_csrf(csrf)}'
            f'<input type=hidden name=name value="{e(o.name)}">'
            "<button class=quiet name=remove value=1>Remove</button></form>",
        ]
        for o in current.overrides
    ]
    parts.append(
        '<h2 id="ratings">Ratings for single algorithms</h2>'
        "<p>If an algorithm is broken, weakened or cleared, rate it here. Use the name exactly "
        "as a scan shows it (for example <code>mlkem768x25519-sha256</code> or "
        "<code>X25519MLKEM768</code>), or the family shown beside it (for example "
        "<code>ML-KEM-768 + X25519</code>) to cover every algorithm of that family. Your rating "
        "replaces Demaratus's, including for algorithms it does not know. A TLS 1.2 cipher "
        "suite is rated by its parts: name the part (for example <code>ECDHE</code>), not the "
        "suite.</p>"
        + (
            table(["Algorithm", "Today's attacks", "Quantum attacks", "Note", ""], rows)
            if rows
            else ""
        )
        + f'<form method=post action="/settings/rating" class="edit">{_csrf(csrf)}'
        "<label>Algorithm or family <input name=name maxlength=120 required></label>"
        f"<label>Today's attacks {_select('classical', _CLASSICAL_CHOICES, '')}</label>"
        f"<label>Quantum attacks {_select('pq', _PQ_CHOICES, '')}</label>"
        "<label class=wide>Note shown with it (why, and what to use instead)"
        "<input name=note maxlength=500></label>"
        "<button>Add rating</button></form>"
    )
    parts.append(
        "<h2>Defaults</h2>"
        f"<p>The defaults were brought up to date on {e(shipped.as_of)}. Your changes are kept in "
        f'<span class="path">{e(path)}</span>; a newer Demaratus keeps them and brings new '
        "defaults for everything you have not changed.</p>"
        '<p><a class="button quiet danger" href="/settings/reset">Restore all defaults</a></p>'
        "<h2>Remove Demaratus</h2>"
        "<p>Demaratus keeps your findings and settings in one folder on this computer, apart "
        "from the program. Delete that data here before you delete the program.</p>"
        '<p><a class="button quiet danger" href="/remove">Delete all Demaratus data</a></p>'
    )
    return layout("Settings", "".join(parts), active="settings", db=db)


def confirm_reset(csrf: str, db: str) -> str:
    body = (
        "<h1>Restore all defaults?</h1>"
        "<p>This removes every change you made on the Settings page, including ratings for "
        "single algorithms. Findings and scans are not touched.</p>"
        f'<form method=post action="/settings/reset" class=actions>{_csrf(csrf)}'
        '<button class=danger>Restore defaults</button> <a class="button quiet" href="/settings">'
        "Cancel</a></form>"
    )
    return layout("Restore defaults", body, active="settings", db=db)


# How Demaratus was started decides what is true about coming back to it and
# about when it stops: (the way back, what is said of stopping).
_RUNNING = {
    "dock": (
        "To come back to it, click its icon in the Dock or start Demaratus again.",
        "It stays in the Dock until you quit it there. It does not stop by itself.",
    ),
    "nothing": (
        "To come back to it, start Demaratus again.",
        "Nothing else shows that it is running, so it stops by itself about an hour after "
        "its last tab is closed, unless a scan is running. A tab that the browser has put "
        "to sleep counts as closed.",
    ),
    "terminal": (
        "To come back to it, open the link shown in the terminal that started it.",
        "It runs until you stop it: it does not stop by itself.",
    ),
}


def help_page(db: str, prompt: str = "", mode: str = "terminal", csrf: str = "") -> str:
    back, stops = _RUNNING[mode]
    verdict_rows = [[badge(text, tone), e(meaning)] for text, tone, meaning in _VERDICTS.values()]
    body = (
        "<h1>Help</h1>"
        "<h2>What Demaratus looks for</h2>"
        "<p>Demaratus finds weak cryptography in your systems and code, and rates each "
        "algorithm in two ways.</p><ul>"
        "<li><b>Today's attacks</b>: broken (for example RC4, DES, SSL 3), or weak: too "
        "small, outdated, or advised against by current security advisories. The Settings page "
        "holds what the advisories say, so you can keep it up to date.</li>"
        "<li><b>Quantum attacks</b>: a large quantum computer will break the public-key "
        "cryptography in use today (RSA, Diffie-Hellman, elliptic curves). Traffic recorded "
        "now can be decrypted then, so the move to post-quantum algorithms (ML-KEM for key "
        "exchange, ML-DSA for signatures) has to start before one exists.</li></ul>"
        "<h2>Quantum readiness of an endpoint</h2>"
        "<p>Separate from its findings, each endpoint is summed up by the key exchange it "
        "accepts.</p>"
        + table(["Quantum readiness", "Meaning"], verdict_rows)
        + "<h2>Severity</h2>"
        + table(
            ["Severity", "When"],
            [
                [
                    severity_badge("high"),
                    "Vulnerable <b>key exchange</b>, and TLS 1.2 or earlier, which cannot use a "
                    "post-quantum one: traffic recorded today can be decrypted later. Also "
                    "anything broken by today's computers.",
                ],
                [
                    severity_badge("medium"),
                    "Vulnerable <b>authentication</b> (certificates, host "
                    "keys, signatures), or public-key use in code whose purpose is not known.",
                ],
                [severity_badge("low"), "Weak against today's attacks, or not recognised."],
                [severity_badge("info"), "128-bit symmetric keys: reduced margin, still accepted."],
            ],
        )
        + "<h2>Findings</h2>"
        "<p>A finding is one problem on one asset. Scanning again updates it; it is never "
        "duplicated. When a scan no longer sees it, it becomes <b>Resolved</b> by itself, "
        "and it reopens if it comes back. Use <b>Accepted risk</b> or <b>False positive</b> "
        "to take a finding off the list while keeping it on record.</p>"
        + (
            "<h2>Fix findings with an AI assistant</h2>"
            + _assistant(
                "An assistant can go through the findings with you and help fix them.", prompt
            )
            + "<p>Each finding has the same message, already naming that finding.</p>"
            if prompt
            else ""
        )
        + "<h2>Starting and stopping</h2>"
        "<p>Demaratus has no window of its own: this browser tab is all of it, and closing "
        f"the tab does not stop it. {back}</p><ul>"
        f"<li>{stops}</li>"
        "<li><b>Stop Demaratus</b> in the sidebar stops it, after asking. Do that before "
        "replacing Demaratus with a newer version.</li></ul>"
        + _update_section(csrf)
        + "<h2>Limits</h2><ul>"
        "<li>Network scans perform handshakes only. They never log in.</li>"
        "<li>Code scanning matches patterns line by line. It shows where cryptography is "
        "named, not every way it is reached, and it can flag lines that are not a security "
        "use.</li>"
        "<li>Only scan systems you own or are authorised to test.</li></ul>"
    )
    return layout("Help", body, active="help", db=db)


_CHECK_NOTE = (
    "Demaratus never checks for updates by itself. When you press the button, it asks "
    "GitHub, where Demaratus is published, for its latest release. Nothing about this "
    "computer or your findings is sent; like any website, GitHub sees the computer's "
    "internet address."
)


def _update_section(csrf: str) -> str:
    return (
        f"<h2 id=updates>Updates</h2><p>This is Demaratus {e(__version__)}. {_CHECK_NOTE}</p>"
        f'<form method=post action="/updates" class=actions>{_csrf(csrf)}'
        "<button>Check for updates</button></form>"
    )


def _link_out(url: str, text: str) -> str:
    return f'<a href="{e(url)}" target=_blank rel="noopener noreferrer">{e(text)}</a>'


def _how_to_update(kind: str, tag: str, url: str) -> str:
    """Steps to replace this copy with the release ``tag``, for the way it was installed."""
    stop = (
        "<li>Stop Demaratus: quit it in the Dock.</li>"
        if kind == "mac-app"
        else "<li>Stop Demaratus: press <b>Stop Demaratus</b> at the foot of the sidebar.</li>"
    )
    if kind == "mac-app":
        return (
            "<h2>How to update</h2><ol>" + stop + "<li>Open Terminal (press Command-Space, type "
            "<code>Terminal</code>, press Return), paste this line and press Return. It replaces "
            "Demaratus in Applications and opens the new version.</li></ol>"
            f"<pre>{e(INSTALL_LINE)}</pre>"
            "<p>Or by hand: delete the Demaratus app, then download <b>Demaratus-Mac.zip</b> "
            f"from {_link_out(url, 'the release page')} and install it as the first time.</p>"
            "<p>Your findings and settings are kept.</p>"
        )
    if kind == "windows-app":
        return (
            "<h2>How to update</h2><ol>" + stop + "<li>Open PowerShell (press the Windows key, "
            "type <code>PowerShell</code>, press Enter), paste this line and press Enter. It "
            "replaces Demaratus in your user folder and opens the new version.</li></ol>"
            f"<pre>{e(INSTALL_LINE_WINDOWS)}</pre>"
            "<p>If this copy is in another folder (you extracted the zip yourself), delete that "
            "folder afterwards. Or by hand: delete the old <code>Demaratus</code> folder, then "
            f"download <b>Demaratus-Windows.zip</b> from {_link_out(url, 'the release page')} "
            "and install it as the first time.</p><p>Your findings and settings are kept.</p>"
        )
    source = f"git+https://github.com/{REPO}@{tag}"
    return (
        "<h2>How to update</h2><ol>" + stop + "<li>In a terminal, run the line for the tool "
        "you installed Demaratus with, then start it again.</li></ol>"
        f"<pre>uv tool install --force {e(source)}\npipx install --force {e(source)}</pre>"
        "<p>Your findings and settings are kept.</p>"
    )


_INLINE = (
    (re.compile(r"\*\*(.+?)\*\*"), r"<b>\1</b>"),
    (re.compile(r"`([^`]+)`"), r"<code>\1</code>"),
    (re.compile(r"\[([^\]]+)\]\([^)]*\)"), r"\1"),  # a link keeps its text only
)


def _inline(text: str) -> str:
    text = e(text)
    for pattern, replacement in _INLINE:
        text = pattern.sub(replacement, text)
    return text


def notes_html(notes: str) -> str:
    """Release notes (the changelog's Markdown) as HTML: headings, lists, paragraphs.

    Only that much Markdown is understood; the text is escaped first, so the notes
    can add no markup of their own.
    """
    blocks: list[tuple[str, list[str]]] = []  # (kind, lines): "h", "li" or "p"
    blank = True
    for line in notes.splitlines():
        text = line.strip()
        if not text:
            blank = True
            continue
        if text.startswith("#"):
            blocks.append(("h", [text.lstrip("#").strip()]))
        elif text.startswith(("- ", "* ")):
            blocks.append(("li", [text[2:]]))
        elif not blank and blocks[-1][0] in ("li", "p"):
            blocks[-1][1].append(text)  # a wrapped line goes on with its item or paragraph
        else:
            blocks.append(("p", [text]))
        blank = False
    parts: list[str] = []
    in_list = False
    for kind, lines in blocks:
        if kind == "li" and not in_list:
            parts.append("<ul>")
        elif kind != "li" and in_list:
            parts.append("</ul>")
        in_list = kind == "li"
        text = _inline(" ".join(lines))
        parts.append({"h": "<h3>{}</h3>", "li": "<li>{}</li>", "p": "<p>{}</p>"}[kind].format(text))
    if in_list:
        parts.append("</ul>")
    return "".join(parts)


def updates_page(
    result: Check | None, csrf: str, db: str, *, kind: str = "package", error: str = ""
) -> str:
    """The answer to Check for updates: newer release, up to date, or why there is no answer."""
    again = (
        f'<form method=post action="/updates" class=actions>{_csrf(csrf)}'
        '<button class=quiet>Check again</button> <a class="button quiet" href="/help#updates">'
        "Back to Help</a></form>"
    )
    if result is None:
        body = (
            f'<h1>Check for updates</h1><p class="notice bad">{e(error)}</p>'
            f"<p>This is Demaratus {e(__version__)}.</p>{again}"
        )
        return layout("Updates", body, active="help", db=db)
    latest = result.latest
    if not result.newer:
        body = (
            "<h1>Demaratus is up to date</h1>"
            f'<p class="notice">This is Demaratus {e(result.current)}. The latest release is '
            f"{e(latest.version)}"
            + (f", published {e(latest.published)}" if latest.published else "")
            + f".</p>{again}"
        )
        return layout("Updates", body, active="help", db=db)
    published = f" (published {e(latest.published)})" if latest.published else ""
    notes = (
        f"<h2>What is new</h2><div class=notes>{notes_html(latest.notes)}</div>"
        if latest.notes
        else ""
    )
    body = (
        f"<h1>Demaratus {e(latest.version)} is available</h1>"
        f'<p class="notice">This is Demaratus {e(result.current)}. Version '
        f"{e(latest.version)}{published} is on {_link_out(latest.url, 'its release page')}.</p>"
        + notes
        + _how_to_update(kind, latest.tag, latest.url)
        + '<p><a class="button quiet" href="/help#updates">Back to Help</a></p>'
    )
    return layout("Updates", body, active="help", db=db)


def browse_page(
    current: str,
    parent: str | None,
    places: Sequence[tuple[str, str]],
    folders: Sequence[tuple[str, str]],
    csrf: str,
    db: str,
    *,
    running: bool = False,
    error: str = "",
) -> str:
    """Pick folders to scan. ``places`` and ``folders`` are (name, full path) pairs."""

    def link(path: str, text: str) -> str:
        return f'<a href="/browse?{e(urlencode({"path": path}))}">{e(text)}</a>'

    parts = ["<h1>Choose folders to scan</h1>"]
    if error:
        parts.append(f'<p class="notice bad">{e(error)}</p>')
    if running:
        parts.append('<p class="notice">A scan is running. Wait for it to finish.</p>')
    parts.append(
        '<p class="places"><span>Go to</span>' + "".join(link(p, n) for n, p in places) + "</p>"
    )
    if current:
        up = link(parent, "Up one level") if parent is not None else ""
        parts.append(f'<p class="places">{up}<b class="path">{e(current)}</b></p>')
        rows = "".join(
            f'<li><label class=check><input type=checkbox name=path value="{e(path)}">'
            f"</label>{link(path, name)}</li>"
            for name, path in folders
        )
        listing = f"<ul class=folders>{rows}</ul>" if rows else "<p class=muted>No subfolders.</p>"
        parts.append(
            f'<form method=post action="/scan/add">{_csrf(csrf)}'
            f'<div class="actions"><button name=this value="{e(current)}">'
            "Add this folder</button>"
            "<button class=quiet>Add ticked folders</button> "
            '<a class="button quiet" href="/scan">Back to Scan</a></div>'
            "<p class=muted>Click a name to open it. Tick folders to add several at once; "
            f"each is scanned as its own asset.</p>{listing}</form>"
        )
    return layout("Choose folders", "".join(parts), active="scan", db=db)


def quit_page(csrf: str, db: str, *, running: bool = False) -> str:
    warning = (
        '<p class="notice bad">A scan is running. Stopping now cuts it short: wait for it '
        "to finish, or scan again later.</p>"
        if running
        else ""
    )
    body = (
        "<h1>Stop Demaratus?</h1><p>The web interface closes. Your findings are kept; start "
        f"Demaratus again to continue.</p>{warning}"
        f'<form method=post action="/quit" class=actions>{_csrf(csrf)}'
        '<button class=danger>Stop</button> <a class="button quiet" href="/">Cancel</a></form>'
    )
    return layout("Stop", body, db=db)


def confirm_remove(folder: str, csrf: str, db: str) -> str:
    body = (
        "<h1>Delete all Demaratus data?</h1>"
        "<p>This deletes every asset, scan and finding with its status, owner, due date, "
        "comments and history, and every change you made on the Settings page. It cannot be "
        "undone. To keep a copy of the findings first, "
        '<a href="/findings.csv?status=all">download them as CSV</a>.</p>'
        f'<p>The data is in <span class="path">{e(folder)}</span>. Demaratus then stops.</p>'
        f'<form method=post action="/remove" class=actions>{_csrf(csrf)}'
        '<button class=danger>Delete all data</button> <a class="button quiet" href="/settings">'
        "Cancel</a></form>"
    )
    return layout("Delete all data", body, active="settings", db=db)


def _last_page(title: str, text: str) -> str:
    """The page shown as Demaratus stops. It links nothing but the style sheet."""
    return (
        f"<!doctype html><html lang=en {_THEME_ATTR}><head><meta charset=utf-8>"
        f"<title>{e(title)}</title>"
        '<meta name=viewport content="width=device-width, initial-scale=1">'
        '<link rel=stylesheet href="/static/app.css"></head><body class=solo>'
        f"<main><h1>{e(title)}</h1>{text}</main></body></html>"
    )


def signed_out_page() -> str:
    """For a tab Demaratus did not open itself: an old tab, a bookmark, a typed address."""
    return _last_page(
        "This tab is not connected to Demaratus",
        "<p>Demaratus only answers the browser tab that it opens itself, so that nothing "
        "else on this computer can read your findings.</p>"
        "<p><b>Start Demaratus again</b>, the same way you started it before. It opens a "
        "connected tab, and nothing is lost. You can close this tab.</p>"
        '<p class="muted small">Started from a terminal? Use the link that '
        "<code>demaratus serve</code> printed.</p>",
    )


def stopped_page() -> str:
    return _last_page("Demaratus has stopped", "<p>You can close this tab.</p>")


def removed_page() -> str:
    return _last_page(
        "All Demaratus data is deleted",
        "<p>Demaratus has stopped. To finish removing it, delete the program:</p><ul>"
        "<li>If you downloaded it, delete the Demaratus folder (Windows) or the Demaratus "
        "app (Mac).</li>"
        "<li>If you installed it from a terminal, run <code>uv tool uninstall demaratus</code> "
        "or <code>pipx uninstall demaratus</code>, whichever you installed it with.</li></ul>"
        "<p>You can close this tab.</p>",
    )
