import json
import threading
import urllib.request

import pytest

from sentinel import __version__
from sentinel.settings import RuntimeSettings
from sentinel.web import create_app, make_web_server
from tests.wsgi_helpers import call_app

DEMO = RuntimeSettings(mode="demo")
LIVE = RuntimeSettings(mode="live")


@pytest.mark.parametrize("settings", [DEMO, LIVE])
def test_healthz_returns_only_status_and_version(settings):
    status, headers, body = call_app(create_app(settings), "/healthz")

    assert status == "200 OK"
    assert headers["Content-Type"] == "application/json"
    assert json.loads(body) == {"status": "ok", "version": __version__}


# v0.3.0: live mode now refuses non-loopback binds, so the non-loopback case runs in
# demo mode and live mode is checked on a distinctive loopback address instead.
@pytest.mark.parametrize(
    "settings",
    [
        RuntimeSettings(mode="demo", http_host="198.51.100.99", http_port=9999),
        RuntimeSettings(mode="live", http_host="127.0.0.2", http_port=9999, db_path="/srv/x.db"),
    ],
)
def test_healthz_does_not_leak_config_or_environment(monkeypatch, settings):
    secret_values = {
        "SHODAN_API_KEY": "sk-should-never-appear",
        "NETBOX_TOKEN": "nb-should-never-appear",
        "DISCORD_WEBHOOK": "https://discord.example.com/hook-should-never-appear",
    }
    for key, value in secret_values.items():
        monkeypatch.setenv(key, value)
    _, _, body = call_app(create_app(settings), "/healthz", host="anything.example")
    text = body.decode().lower()

    forbidden_values = [*secret_values.values(), settings.http_host, "9999", "live", "demo", "srv"]
    for forbidden in forbidden_values:
        assert forbidden.lower() not in text
    for forbidden in ("key", "token", "host", "path", "env", "mode", "/"):
        assert forbidden not in text


def test_index_demo_renders_banner_and_synthetic_report():
    status, headers, body = call_app(create_app(DEMO), "/")
    html = body.decode()

    assert status == "200 OK"
    assert headers["Content-Type"].startswith("text/html")
    assert "default-src 'none'" in headers["Content-Security-Policy"]
    assert "DEMO — synthetic data" in html
    assert "192.0.2.10" in html
    assert "CVE-0000-0001" in html
    assert "CRITICAL" in html


def test_index_live_shows_notice_and_never_scans(monkeypatch):
    import sentinel.shodan_client as shodan_client

    def _boom(*_a, **_k):
        raise AssertionError("web request must not construct a Shodan client")

    monkeypatch.setattr(shodan_client.ShodanClient, "__init__", _boom)

    status, _, body = call_app(create_app(LIVE), "/")
    html = body.decode()

    assert status == "200 OK"
    assert "never starts scans" in html
    assert "DEMO" not in html


def test_unknown_path_is_404():
    status, _, _ = call_app(create_app(DEMO), "/admin")

    assert status == "404 Not Found"


def test_post_is_405():
    status, headers, _ = call_app(create_app(DEMO), "/", method="POST")

    assert status == "405 Method Not Allowed"
    assert headers["Allow"] == "GET, HEAD"


def test_head_returns_headers_without_body():
    status, headers, body = call_app(create_app(DEMO), "/healthz", method="HEAD")

    assert status == "200 OK"
    assert int(headers["Content-Length"]) > 0
    assert body == b""


def test_security_headers_present():
    _, headers, _ = call_app(create_app(DEMO), "/")

    assert headers["X-Content-Type-Options"] == "nosniff"
    assert headers["X-Frame-Options"] == "DENY"
    assert headers["Cache-Control"] == "no-store"


def test_real_server_on_loopback_serves_healthz():
    server = make_web_server(RuntimeSettings(mode="demo", http_host="127.0.0.1", http_port=0))
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/healthz", timeout=5) as resp:
            assert resp.status == 200
            assert json.loads(resp.read())["status"] == "ok"
            assert "Python" not in resp.headers.get("Server", "")
    finally:
        server.shutdown()
        server.server_close()


def test_main_exits_with_error_on_invalid_port(monkeypatch, capsys):
    from sentinel import web

    monkeypatch.setenv("SENTINEL_HTTP_PORT", "not-a-port")

    with pytest.raises(SystemExit) as exc:
        web.main()

    assert exc.value.code == 2
    assert "SENTINEL_HTTP_PORT" in capsys.readouterr().err
