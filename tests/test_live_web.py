"""Live viewer: read-only history from SENTINEL_DB, loopback-only, Host-checked."""

import subprocess
import sys
from contextlib import closing
from datetime import UTC, datetime, timedelta

import pytest

from sentinel import store
from sentinel.config import ConfigError
from sentinel.models import (
    STATE_ERROR,
    STATE_NO_DATA,
    STATE_OBSERVED,
    Asset,
    AssetStatus,
    HostResult,
    ScanResult,
    ServiceBanner,
)
from sentinel.settings import RuntimeSettings
from sentinel.web import create_app, make_web_server
from tests.wsgi_helpers import call_app

NOW = datetime(2026, 12, 5, 12, 0, tzinfo=UTC)  # conftest.FIXTURE_NOW


@pytest.fixture
def live_db(tmp_path):
    path = tmp_path / "sentinel.db"
    with closing(store.open_db(path, create=True)) as conn:
        for ip in ("203.0.113.10", "203.0.113.11", "203.0.113.12"):
            store.add_asset(conn, ip, 4, authorized_by="Owner A")
        scan_id = store.begin_scan(conn, "shodan", NOW)
        host = HostResult(
            ip="203.0.113.10",
            hostnames=["<img src=x onerror=alert(1)>.example.com"],
            org="Example Org",
            last_update=NOW - timedelta(days=90),  # stale
            services=[
                ServiceBanner(
                    port=443,
                    transport="tcp",
                    product="<script>alert('xss')</script>",
                    cve_ids=["CVE-0000-1001"],
                    cvss={"CVE-0000-1001": 9.8},
                )
            ],
        )
        statuses = [
            AssetStatus("203.0.113.10", STATE_OBSERVED, provider_last_update=host.last_update),
            AssetStatus("203.0.113.11", STATE_NO_DATA),
            AssetStatus("203.0.113.12", STATE_ERROR, error="authentication failed (HTTP 401)"),
        ]
        store.save_scan(
            conn,
            scan_id,
            ScanResult(NOW, NOW, [Asset(s.asset) for s in statuses], [host], [], statuses),
        )
    return path


def _live(db_path=None, **kw) -> RuntimeSettings:
    return RuntimeSettings(mode="live", db_path=str(db_path) if db_path else None, **kw)


def test_live_viewer_renders_latest_scan_with_states(live_db):
    status, headers, body = call_app(create_app(_live(live_db)), "/")
    html = body.decode()

    assert status == "200 OK"
    assert "LIVE data" in html and "DEMO" not in html
    assert "203.0.113.10" in html and "CVE-0000-1001" in html and "CRITICAL" in html
    assert "OBSERVED (STALE)" in html
    assert "UNKNOWN (not indexed)" in html
    assert "UNKNOWN (lookup failed)" in html and "HTTP 401" in html
    assert "3 asset(s)" in html
    assert "Recent scans" in html and 'href="/?scan=1"' in html


def test_provider_strings_are_escaped(live_db):
    html = call_app(create_app(_live(live_db)), "/")[2].decode()
    assert "<script>" not in html and "<img" not in html
    assert "&lt;script&gt;" in html


def test_specific_scan_and_bad_scan_ids(live_db):
    app = create_app(_live(live_db))
    assert call_app(app, "/", query="scan=1")[0] == "200 OK"
    assert call_app(app, "/", query="scan=999")[0] == "404 Not Found"
    for bad in ("scan=abc", "scan=-1", "scan=1%20OR%201=1"):
        assert call_app(app, "/", query=bad)[0] == "400 Bad Request"


@pytest.mark.parametrize(
    "host", [None, "", "evil.example", "evil.example:8080", "127.0.0.1:9999", "0.0.0.0:8080"]
)
def test_dns_rebinding_wrong_or_missing_host_is_refused(live_db, host):
    status, _, body = call_app(create_app(_live(live_db)), "/", host=host)
    assert status == "421 Misdirected Request"
    assert b"203.0.113" not in body


@pytest.mark.parametrize(
    "host", ["127.0.0.1:8080", "localhost:8080", "[::1]:8080", "LOCALHOST:8080"]
)
def test_loopback_host_headers_are_accepted(live_db, host):
    assert call_app(create_app(_live(live_db)), "/", host=host)[0] == "200 OK"


def test_healthz_works_with_any_host(live_db):
    assert call_app(create_app(_live(live_db)), "/healthz", host="evil.example")[0] == "200 OK"


@pytest.mark.parametrize(
    "bind", ["0.0.0.0", "::", "198.51.100.5", "sentinel.example.com", "localhost"]
)
def test_live_mode_refuses_non_loopback_bind(live_db, bind):
    # "localhost" is refused too: it depends on name resolution, so live mode
    # requires an explicit 127.0.0.0/8 or ::1 literal.
    with pytest.raises(ConfigError, match="loopback"):
        create_app(_live(live_db, http_host=bind))


@pytest.mark.parametrize("bind", ["127.0.0.1", "::1", "127.0.0.5"])
def test_live_mode_accepts_loopback_bind(live_db, bind):
    create_app(_live(live_db, http_host=bind))


@pytest.mark.parametrize("bind, host", [("127.0.0.5", "127.0.0.5:8080"), ("::1", "[::1]:8080")])
def test_bind_address_is_an_accepted_host_header(live_db, bind, host):
    app = create_app(_live(live_db, http_host=bind))
    assert call_app(app, "/", host=host)[0].startswith("200")
    assert call_app(app, "/", host="127.0.0.6:8080")[0].startswith("421")


def test_no_cors_and_security_headers(live_db):
    _, headers, _ = call_app(create_app(_live(live_db)), "/")
    assert not any(h.lower().startswith("access-control-") for h in headers)
    assert headers["Cache-Control"] == "no-store"
    assert "frame-ancestors 'none'" in headers["Content-Security-Policy"]
    assert "script-src" not in headers["Content-Security-Policy"]
    assert headers["X-Frame-Options"] == "DENY"
    assert headers["Cross-Origin-Resource-Policy"] == "same-origin"


@pytest.mark.parametrize("method", ["POST", "PUT", "DELETE", "PATCH", "OPTIONS"])
def test_only_get_and_head(live_db, method):
    assert call_app(create_app(_live(live_db)), "/", method=method)[0] == "405 Method Not Allowed"


def test_viewer_never_modifies_the_database(live_db):
    before = live_db.read_bytes()
    app = create_app(_live(live_db))
    for _ in range(3):
        call_app(app, "/")
        call_app(app, "/", query="scan=1")
    assert live_db.read_bytes() == before


def test_missing_or_broken_database_is_503_without_details(tmp_path):
    for db_path in (tmp_path / "missing.db", tmp_path / "broken.db"):
        if db_path.name == "broken.db":
            db_path.write_bytes(b"garbage" * 100)
        status, _, body = call_app(create_app(_live(db_path)), "/")
        assert status == "503 Service Unavailable"
        assert str(tmp_path).encode() not in body and b"garbage" not in body


def test_live_without_db_shows_notice(tmp_path):
    status, _, body = call_app(create_app(_live()), "/")
    assert status == "200 OK" and b"SENTINEL_DB" in body


def test_empty_database_shows_no_scans_notice(tmp_path):
    path = tmp_path / "empty.db"
    store.open_db(path, create=True).close()
    body = call_app(create_app(_live(path)), "/")[2]
    assert b"No completed scans yet" in body


def test_real_server_refuses_wrong_host_over_http(live_db):
    import http.client
    import threading

    server = make_web_server(_live(live_db, http_port=0))
    port = server.server_address[1]
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        # Host header naming port 0 never matches, so even a "correct" name is refused:
        # this checks a real socket request, not just the WSGI function.
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        conn.request("GET", "/", headers={"Host": "attacker.example"})
        assert conn.getresponse().status == 421
    finally:
        server.shutdown()
        server.server_close()


def test_web_never_imports_provider_or_http_client(live_db):
    script = (
        "import sys\n"
        "from sentinel.settings import RuntimeSettings\n"
        "from sentinel.web import create_app\n"
        f"app = create_app(RuntimeSettings(mode='live', db_path={str(live_db)!r}))\n"
        "env = {'REQUEST_METHOD': 'GET', 'PATH_INFO': '/', 'HTTP_HOST': '127.0.0.1:8080'}\n"
        "list(app(env, lambda *a: None))\n"
        "bad = sorted(m for m in sys.modules if m.split('.')[0] in ('shodan', 'requests')\n"
        "             or m in ('sentinel.shodan_client', 'sentinel.scan'))\n"
        "assert not bad, bad\n"
    )
    proc = subprocess.run(
        [sys.executable, "-c", script], capture_output=True, text=True, timeout=60
    )
    assert proc.returncode == 0, proc.stderr
