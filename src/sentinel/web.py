"""Lightweight web front end (stdlib WSGI, no extra dependencies).

Routes:
  GET /healthz  -> {"status": "ok", "version": ...}. Never exposes config.
  GET /         -> HTML attack-surface report. Demo mode renders bundled
                   synthetic data; live mode never scans from a request.

Binds to 127.0.0.1:8080 by default. Override with SENTINEL_HTTP_HOST /
SENTINEL_HTTP_PORT. This module must not import the Shodan SDK.
"""

from __future__ import annotations

import json
import logging
import socketserver
import sys
from collections.abc import Callable, Iterable
from html import escape
from typing import Any
from wsgiref.simple_server import WSGIRequestHandler, WSGIServer, make_server

from sentinel import __version__
from sentinel.config import ConfigError
from sentinel.demo import DEMO_BANNER, DemoDataError, load_demo_scan
from sentinel.models import ScanResult
from sentinel.settings import RuntimeSettings, load_runtime_settings

logger = logging.getLogger("sentinel.web")

StartResponse = Callable[..., Any]
WSGIApp = Callable[[dict[str, Any], StartResponse], Iterable[bytes]]

_SEVERITY_ORDER = {"critical": 0, "warning": 1, "info": 2}
_BASE_HEADERS = [
    ("X-Content-Type-Options", "nosniff"),
    ("X-Frame-Options", "DENY"),
    ("Referrer-Policy", "no-referrer"),
    ("Cache-Control", "no-store"),
    ("Server", "sentinel"),  # replaces wsgiref's default, which discloses the Python version
]
_HTML_CSP = "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'"
_LIVE_NOTICE = (
    "Live mode: the web front end never starts scans. Run <code>sentinel scan</code> "
    "from a scheduled job to produce reports."
)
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
        for f in sorted(result.findings, key=lambda f: _SEVERITY_ORDER.get(f.severity, 9))
    )
    return (
        "<table><thead><tr><th>Severity</th><th>Kind</th><th>Asset</th><th>Detail</th>"
        f"</tr></thead><tbody>{rows}</tbody></table>"
    )


def _hosts_html(result: ScanResult) -> str:
    parts = []
    for host in result.hosts:
        rows = "".join(
            f"<tr><td>{svc.port}</td><td>{escape(svc.transport)}</td>"
            f"<td>{escape(svc.product or '—')}</td><td>{escape(svc.version or '—')}</td>"
            f"<td>{escape(', '.join(svc.cve_ids) or '—')}</td></tr>"
            for svc in sorted(host.services, key=lambda s: s.port)
        )
        parts.append(
            f"<h3><code>{escape(host.ip)}</code></h3>"
            f"<p>Hostnames: {escape(', '.join(host.hostnames) or '—')} · "
            f"Org: {escape(host.org or '—')}</p>"
            "<table><thead><tr><th>Port</th><th>Transport</th><th>Product</th>"
            f"<th>Version</th><th>CVEs</th></tr></thead><tbody>{rows}</tbody></table>"
        )
    return "".join(parts)


def render_index(result: ScanResult | None, banner_html: str, banner_class: str) -> bytes:
    body = f'<div class="{banner_class}" role="status">{banner_html}</div>'
    if result is not None:
        body += (
            f"<p>Report generated {result.started_at:%Y-%m-%d %H:%M} UTC · "
            f"{len(result.hosts)} host(s) · {len(result.findings)} finding(s)</p>"
            f"<h2>Findings</h2>{_findings_html(result)}<h2>Hosts</h2>{_hosts_html(result)}"
        )
    page = (
        '<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width,initial-scale=1">'
        f"<title>Sentinel ASM</title><style>{_STYLE}</style></head>"
        f"<body><h1>Sentinel attack surface report</h1>{body}</body></html>"
    )
    return page.encode()


def create_app(settings: RuntimeSettings) -> WSGIApp:
    """Build the WSGI app. The demo report is loaded once, at startup."""
    demo_result = load_demo_scan() if settings.is_demo else None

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
        else:
            page = render_index(None, _LIVE_NOTICE, "notice")
        return _respond(start_response, "200 OK", page, "text/html; charset=utf-8", method)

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
