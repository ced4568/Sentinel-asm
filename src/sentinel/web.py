"""Lightweight web front end (stdlib WSGI, no extra dependencies).

Routes:
  GET /healthz      -> {"status": "ok", "version": ...}. Never exposes config.
  GET /[?scan=ID]   -> HTML attack-surface report. Demo mode renders bundled
                       synthetic data. Live mode renders stored scans from
                       SENTINEL_DB, read-only. No request ever starts a scan.

Live mode serves real data without authentication (planned for v0.8.0), so:
- it refuses to start unless bound to a loopback address;
- every route except /healthz requires a Host header naming that loopback
  address and port, which blocks DNS-rebinding reads from a local browser;
- the database is opened read-only, per request;
- no CORS headers are ever sent.
Reach it remotely only through an SSH tunnel or a private overlay network,
never a public reverse proxy.

Binds to 127.0.0.1:8080 by default. Override with SENTINEL_HTTP_HOST /
SENTINEL_HTTP_PORT. This module must not import the Shodan client or requests.
"""

from __future__ import annotations

import ipaddress
import json
import logging
import re
import socketserver
import sys
from collections.abc import Callable, Iterable
from datetime import datetime
from html import escape
from typing import Any
from urllib.parse import parse_qs
from wsgiref.simple_server import WSGIRequestHandler, WSGIServer, make_server

from sentinel import __version__, clock, exposure, store
from sentinel.config import ConfigError
from sentinel.demo import DEMO_BANNER, DemoDataError, load_demo_scan
from sentinel.findings import is_stale, state_label
from sentinel.models import SEVERITY_ORDER, ScanResult
from sentinel.settings import RuntimeSettings, load_runtime_settings

logger = logging.getLogger("sentinel.web")

StartResponse = Callable[..., Any]
WSGIApp = Callable[[dict[str, Any], StartResponse], Iterable[bytes]]

_BASE_HEADERS = [
    ("X-Content-Type-Options", "nosniff"),
    ("X-Frame-Options", "DENY"),
    ("Referrer-Policy", "no-referrer"),
    ("Cache-Control", "no-store"),
    ("Cross-Origin-Opener-Policy", "same-origin"),
    ("Cross-Origin-Resource-Policy", "same-origin"),
    ("Server", "sentinel"),  # replaces wsgiref's default, which discloses the Python version
]
_HTML_CSP = (
    "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; "
    "form-action 'none'; frame-ancestors 'none'"
)
_LIVE_NOTICE = (
    "Live mode: the web front end never starts scans. Run <code>sentinel scan</code> "
    "from a scheduled job to produce reports."
)
_LIVE_NO_DB_NOTICE = _LIVE_NOTICE + " Set <code>SENTINEL_DB</code> to view stored scan history."
_LIVE_BANNER = (
    "LIVE data, as indexed by the provider at the times shown. Not a reachability "
    "test; provider-tagged CVEs are unverified. UNKNOWN means no usable data, not "
    "no exposure."
)
_RECENT_SCANS = 20
_STYLE = """
body{font-family:system-ui,sans-serif;max-width:60rem;margin:2rem auto;padding:0 1rem;color:#1a1a1a}
.banner{background:#fff3cd;border:2px solid #b8860b;padding:.75rem 1rem;font-weight:700}
.notice{background:#e7f1ff;border:1px solid #6c8ebf;padding:.75rem 1rem}
table{border-collapse:collapse;width:100%;margin:.5rem 0 1.5rem}
th,td{border:1px solid #ccc;padding:.35rem .5rem;text-align:left}
.critical{color:#a40000;font-weight:700}.warning{color:#8a5a00;font-weight:700}
"""


def healthz_body() -> bytes:
    """Static health payload: status and version only, by design."""
    return json.dumps({"status": "ok", "version": __version__}).encode()


def _findings_html(result: ScanResult) -> str:
    if not result.findings:
        return "<p>No findings.</p>"
    rows = "".join(
        f'<tr><td class="{escape(f.severity)}">{escape(f.severity.upper())}</td>'
        f"<td>{escape(f.kind)}</td><td><code>{escape(f.asset)}</code></td>"
        f"<td>{escape(f.detail)}</td></tr>"
        for f in sorted(result.findings, key=lambda f: SEVERITY_ORDER.get(f.severity, 9))
    )
    return (
        "<table><thead><tr><th>Severity</th><th>Kind</th><th>Asset</th><th>Detail</th>"
        f"</tr></thead><tbody>{rows}</tbody></table>"
    )


def _when(value: datetime | None) -> str:
    return f"{value:%Y-%m-%d %H:%M} UTC" if value else "—"


def _hosts_html(result: ScanResult, now: datetime, stale_after_days: int) -> str:
    parts = []
    for host in result.hosts:
        rows = "".join(
            f"<tr><td>{svc.port}</td><td>{escape(svc.transport)}</td>"
            f"<td>{escape(svc.product or '—')}</td><td>{escape(svc.version or '—')}</td>"
            f"<td>{escape(', '.join(svc.cve_ids) or '—')}</td>"
            f"<td>{escape(_when(svc.seen_at))}</td></tr>"
            for svc in sorted(host.services, key=lambda s: s.port)
        )
        stale = (
            ' <span class="warning">STALE</span>'
            if is_stale(host.last_update, now, stale_after_days)
            else ""
        )
        parts.append(
            f"<h3><code>{escape(host.ip)}</code></h3>"
            f"<p>Hostnames: {escape(', '.join(host.hostnames) or '—')} · "
            f"Org: {escape(host.org or '—')} · "
            f"Provider last update: {escape(_when(host.last_update))}{stale}</p>"
            "<table><thead><tr><th>Port</th><th>Transport</th><th>Product</th>"
            "<th>Version</th><th>CVEs</th><th>Seen</th></tr></thead>"
            f"<tbody>{rows}</tbody></table>"
        )
    return "".join(parts)


def _statuses_html(result: ScanResult, now: datetime, stale_after_days: int) -> str:
    if not result.statuses:
        return ""
    rows = "".join(
        f"<tr><td><code>{escape(st.asset)}</code></td>"
        f"<td>{escape(state_label(st, now, stale_after_days))}</td>"
        f"<td>{escape(_when(st.provider_last_update))}</td>"
        f"<td>{escape(st.error or '—')}</td></tr>"
        for st in result.statuses
    )
    return (
        "<h2>Asset status</h2><table><thead><tr><th>Asset</th><th>State</th>"
        f"<th>Provider last update</th><th>Detail</th></tr></thead><tbody>{rows}</tbody></table>"
    )


def _scan_ref(scan_id: object) -> str:
    return f"#{scan_id}" if isinstance(scan_id, int) else "—"


def _exposure_findings_html(findings: list[dict]) -> str:
    if not findings:
        return "<h2>Active exposure findings</h2><p>No active findings.</p>"
    rows = "".join(
        f'<tr><td class="{escape(str(f["severity"]))}">{escape(str(f["severity"]).upper())}</td>'
        f"<td>{escape(str(f['state']))}</td><td><code>{escape(str(f['address']))}</code></td>"
        f"<td>{escape(str(f['kind']))}</td><td><code>{escape(str(f['key']))}</code></td>"
        f"<td>{escape(str(f['detail']))}</td><td>{_scan_ref(f['last_seen_scan'])}</td></tr>"
        for f in sorted(findings, key=lambda f: SEVERITY_ORDER.get(str(f["severity"]), 9))
    )
    return (
        "<h2>Active exposure findings</h2><table><thead><tr><th>Severity</th><th>State</th>"
        "<th>Asset</th><th>Kind</th><th>Key</th><th>Detail</th><th>Last seen in scan</th>"
        "</tr></thead>"
        f"<tbody>{rows}</tbody></table>"
    )


def _unknown_html(unknown: dict[str, str]) -> str:
    if not unknown:
        return ""
    rows = "".join(
        f"<tr><td><code>{escape(a)}</code></td><td>{escape(r)}</td></tr>"
        for a, r in sorted(unknown.items())
    )
    return (
        "<h2>Unknown exposure</h2><p>No usable data for these assets. UNKNOWN is not "
        "no exposure: nothing was compared or resolved for them.</p>"
        f"<table><thead><tr><th>Asset</th><th>Why</th></tr></thead><tbody>{rows}</tbody></table>"
    )


def _changes_html(changes: dict) -> str:
    rows = []
    for address, diff in sorted(changes.items()):
        if diff is None:
            text = "no comparison (no earlier usable scan, or no usable data now)"
        elif diff.empty:
            text = f"no change since scan #{int(diff.previous_scan)}"
        else:
            parts = [
                f"{label} {', '.join(specs)}"
                for label, specs in (
                    ("added", diff.added),
                    ("removed", diff.removed),
                    ("changed", diff.changed),
                )
                if specs
            ]
            text = f"since scan #{int(diff.previous_scan)}: " + "; ".join(parts)
        rows.append(f"<tr><td><code>{escape(address)}</code></td><td>{escape(text)}</td></tr>")
    if not rows:
        return ""
    return (
        "<h2>Exposure changes</h2><table><thead><tr><th>Asset</th><th>Change</th></tr>"
        f"</thead><tbody>{''.join(rows)}</tbody></table>"
    )


def _scans_html(scans: list, current: int) -> str:
    if not scans:
        return ""
    rows = "".join(
        f"<tr><td>{'<strong>' if s['id'] == current else ''}"
        f'<a href="/?scan={int(s["id"])}">#{int(s["id"])}</a>'
        f"{'</strong>' if s['id'] == current else ''}</td>"
        f"<td>{escape(str(s['started_at']))}</td><td>{escape(str(s['status']))}</td>"
        f"<td>{int(s['assets'])}</td></tr>"
        for s in scans
    )
    return (
        "<h2>Recent scans</h2><table><thead><tr><th>Scan</th><th>Started</th>"
        f"<th>Status</th><th>Assets</th></tr></thead><tbody>{rows}</tbody></table>"
    )


def render_index(
    result: ScanResult | None,
    banner_html: str,
    banner_class: str,
    *,
    extra_html: str = "",
    stale_after_days: int = 30,
    now: datetime | None = None,
) -> bytes:
    now = now or clock.now()
    body = f'<div class="{banner_class}" role="status">{banner_html}</div>'
    if result is not None:
        body += (
            f"<p>Report generated {result.started_at:%Y-%m-%d %H:%M} UTC · "
            f"{len(result.assets)} asset(s) · {len(result.hosts)} host(s) · "
            f"{len(result.findings)} finding(s)</p>"
            f"{_statuses_html(result, now, stale_after_days)}"
            f"<h2>Findings</h2>{_findings_html(result)}"
            f"<h2>Hosts</h2>{_hosts_html(result, now, stale_after_days)}"
        )
    body += extra_html
    page = (
        '<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width,initial-scale=1">'
        f"<title>Sentinel ASM</title><style>{_STYLE}</style></head>"
        f"<body><h1>Sentinel attack surface report</h1>{body}</body></html>"
    )
    return page.encode()


def is_loopback_host(host: str) -> bool:
    """True only for a loopback IP literal (127.0.0.0/8 or ::1).

    Names such as "localhost" are refused: they depend on name resolution.
    """
    try:
        return ipaddress.ip_address(host.strip("[]")).is_loopback
    except ValueError:
        return False


def allowed_hosts(port: int, bind: str = "127.0.0.1") -> frozenset[str]:
    """Host header values the live viewer answers to (anything else gets 421).

    Exact matches only, which defeats DNS rebinding: a rebound attacker name
    arrives with the attacker's hostname in the Host header.
    """
    ip = ipaddress.ip_address(bind.strip("[]"))
    bound = f"[{ip}]" if ip.version == 6 else str(ip)
    names = ("127.0.0.1", "localhost", "[::1]", bound)
    hosts = {f"{n}:{port}" for n in names}
    if port == 80:
        hosts.update(names)
    return frozenset(hosts)


def _live_page(settings: RuntimeSettings, query: str) -> tuple[str, bytes]:
    """Render the live viewer from the database, read-only. Returns (status, html)."""
    if not settings.db_path:
        return "200 OK", render_index(None, _LIVE_NO_DB_NOTICE, "notice")
    raw_id = parse_qs(query).get("scan", [None])[0]
    if raw_id is not None and not re.fullmatch(r"[0-9]{1,18}", raw_id):
        return "400 Bad Request", render_index(None, "Invalid scan id.", "notice")
    try:
        conn = store.open_db(settings.db_path, readonly=True)
    except store.StoreError as exc:
        logger.warning("Live viewer cannot open database: %s", exc)
        return "503 Service Unavailable", render_index(None, "History unavailable.", "notice")
    try:
        scan_id = int(raw_id) if raw_id is not None else store.latest_scan_id(conn)
        result = store.load_scan(conn, scan_id) if scan_id is not None else None
        scans = store.list_scans(conn, _RECENT_SCANS)
        has_hosts = any(e.kind == "host" for e in store.list_scope_entries(conn))
        view = (
            exposure.view_scan(conn, scan_id, stale_after_days=settings.stale_after_days)
            if result is not None and scan_id is not None
            else None
        )
    finally:
        conn.close()
    if raw_id is not None and result is None:
        return "404 Not Found", render_index(None, "No such scan.", "notice")
    extra = _scans_html(scans, scan_id or 0)
    if view is not None:
        extra = (
            '<p class="notice">Hostname (DNS) results, <code>dns_error</code> and '
            "<code>dns_out_of_scope</code>, are in each scan's report only; this page does "
            "not show them.</p>"
            if has_hosts
            else ""
        ) + (
            _exposure_findings_html(view.findings)
            + _unknown_html(view.unknown)
            + _changes_html(view.changes)
            + extra
        )
    if result is None:
        return "200 OK", render_index(
            None, _LIVE_NOTICE + " No completed scans yet.", "notice", extra_html=extra
        )
    page = render_index(
        result,
        escape(_LIVE_BANNER),
        "notice",
        extra_html=extra,
        stale_after_days=settings.stale_after_days,
    )
    return "200 OK", page


def create_app(settings: RuntimeSettings) -> WSGIApp:
    """Build the WSGI app. The demo report is loaded once, at startup.

    Raises ConfigError if live mode is configured on a non-loopback address.
    """
    demo_result = load_demo_scan() if settings.is_demo else None
    if not settings.is_demo and not is_loopback_host(settings.http_host):
        raise ConfigError(
            "live mode serves real data without authentication and must bind to a loopback "
            f"IP literal such as 127.0.0.1 or ::1 (got SENTINEL_HTTP_HOST="
            f"{settings.http_host!r}). Use an SSH tunnel or "
            "a private overlay network for remote access."
        )
    live_hosts = allowed_hosts(settings.http_port, settings.http_host)

    def app(environ: dict[str, Any], start_response: StartResponse) -> Iterable[bytes]:
        method = environ.get("REQUEST_METHOD", "GET")
        path = environ.get("PATH_INFO", "/")
        if path not in ("/", "/healthz"):
            return _respond(start_response, "404 Not Found", b"not found", "text/plain", method)
        if method not in ("GET", "HEAD"):
            start_response(
                "405 Method Not Allowed",
                [("Content-Type", "text/plain"), ("Allow", "GET, HEAD"), *_BASE_HEADERS],
            )
            return [b"method not allowed"]
        if path == "/healthz":
            return _respond(start_response, "200 OK", healthz_body(), "application/json", method)
        if demo_result is not None:
            page = render_index(demo_result, escape(DEMO_BANNER), "banner")
            return _respond(start_response, "200 OK", page, "text/html; charset=utf-8", method)
        if environ.get("HTTP_HOST", "").lower() not in live_hosts:
            return _respond(
                start_response, "421 Misdirected Request", b"misdirected", "text/plain", method
            )
        status, page = _live_page(settings, environ.get("QUERY_STRING", ""))
        return _respond(start_response, status, page, "text/html; charset=utf-8", method)

    return app


def _respond(
    start_response: StartResponse, status: str, body: bytes, content_type: str, method: str
) -> list[bytes]:
    headers = [("Content-Type", content_type), ("Content-Length", str(len(body)))]
    if content_type.startswith("text/html"):
        headers.append(("Content-Security-Policy", _HTML_CSP))
    start_response(status, headers + _BASE_HEADERS)
    return [] if method == "HEAD" else [body]


class _ThreadingWSGIServer(socketserver.ThreadingMixIn, WSGIServer):
    daemon_threads = True


class _QuietHandler(WSGIRequestHandler):
    """Route access logs through `logging` instead of raw stderr."""

    def log_message(self, format: str, *args: Any) -> None:
        logger.info("%s %s", self.command, self.path)


def make_web_server(settings: RuntimeSettings) -> WSGIServer:
    return make_server(
        settings.http_host,
        settings.http_port,
        create_app(settings),
        server_class=_ThreadingWSGIServer,
        handler_class=_QuietHandler,
    )


def main() -> None:
    """Console entry point: `sentinel-web`."""
    logging.basicConfig(level=logging.INFO)
    try:
        settings = load_runtime_settings()
        server = make_web_server(settings)
    except (ConfigError, DemoDataError, OSError) as exc:
        print(f"sentinel-web: {exc}", file=sys.stderr)
        sys.exit(2)
    logger.info(
        "Serving %s mode on http://%s:%d", settings.mode, settings.http_host, settings.http_port
    )
    with server:
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            logger.info("Shutting down")


if __name__ == "__main__":
    main()
