"""Live viewer exposure panels (v0.4.1): read-only, escaped, loopback and Host-checked."""

import hashlib
from contextlib import closing
from datetime import timedelta

import pytest

from sentinel import exposure, store
from sentinel.models import (
    STATE_NO_DATA,
    STATE_OBSERVED,
    Asset,
    AssetStatus,
    HostResult,
    ScanResult,
    ServiceBanner,
)
from sentinel.settings import RuntimeSettings
from sentinel.web import create_app
from tests.conftest import FIXTURE_NOW
from tests.wsgi_helpers import call_app

V4, V4B = "203.0.113.10", "203.0.113.11"
HOSTILE = "<script>alert(1)</script>"


def _save(conn, services, *, at):
    statuses = [
        AssetStatus(V4, STATE_OBSERVED, provider_last_update=at),
        AssetStatus(V4B, STATE_NO_DATA),
    ]
    host = HostResult(V4, [f"{HOSTILE}.example.com"], HOSTILE, services, last_update=at)
    result = ScanResult(at, at, [Asset(V4), Asset(V4B)], [host], statuses=statuses)
    scan_id = store.begin_scan(conn, "shodan", at)
    store.save_scan(conn, scan_id, result)
    exposure.evaluate_scan(conn, scan_id, stale_after_days=30, now=at)


@pytest.fixture
def db(tmp_path):
    path = tmp_path / "sentinel.db"
    with closing(store.open_db(path, create=True)) as conn:
        store.add_asset(conn, V4, 4, authorized_by="A")
        store.add_asset(conn, V4B, 4, authorized_by="A")
        exposure.set_policy(conn, None, ["443"], created_by="A")
        first = FIXTURE_NOW - timedelta(days=2)
        _save(conn, [ServiceBanner(443, "tcp", product="nginx", seen_at=first)], at=first)
        _save(
            conn,
            [
                ServiceBanner(443, "tcp", product="nginx", seen_at=FIXTURE_NOW),
                ServiceBanner(22, "tcp", product=HOSTILE, version=HOSTILE, seen_at=FIXTURE_NOW),
            ],
            at=FIXTURE_NOW,
        )
    return path


def _get(db, path="/", **kw):
    settings = RuntimeSettings(mode="live", db_path=str(db))
    return call_app(create_app(settings), path, **kw)


def _digest(path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def test_panels_show_findings_unknown_and_changes(db):
    status, _, body = _get(db)
    html = body.decode()
    assert status == "200 OK"
    assert "Active exposure findings" in html
    assert "unexpected_service" in html and "22/tcp" in html
    assert "Unknown exposure" in html and V4B in html and "not indexed" in html
    assert "Exposure changes" in html and "since scan #1: added 22/tcp" in html


def test_provider_text_is_escaped_everywhere(db):
    html = _get(db)[2].decode()
    assert HOSTILE not in html and "<script" not in html
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html


def test_viewer_is_read_only(db):
    before = _digest(db)
    for path, query in (("/", ""), ("/", "scan=1"), ("/", "scan=2")):
        assert _get(db, path, query=query)[0] == "200 OK"
    assert _digest(db) == before
    with closing(store.open_db(db)) as conn:
        assert conn.execute("SELECT count(*) FROM finding_events").fetchone()[0] > 0
        states = {r[0] for r in conn.execute("SELECT state FROM findings")}
        assert "acknowledged" not in states


@pytest.mark.parametrize("method", ["POST", "PUT", "PATCH", "DELETE"])
def test_no_write_methods(db, method):
    assert _get(db, method=method)[0] == "405 Method Not Allowed"


@pytest.mark.parametrize("path", ["/ack", "/finding/1/ack", "/exception", "/api/findings"])
def test_no_action_routes(db, path):
    assert _get(db, path)[0] == "404 Not Found"


def test_page_has_no_forms_or_scripts(db):
    html = _get(db)[2].decode().lower()
    assert "<form" not in html and "<button" not in html and "<input" not in html
    assert "<script" not in html


@pytest.mark.parametrize("host", ["evil.example:8080", "127.0.0.1:9999", None])
def test_host_check_covers_the_new_panels(db, host):
    status, _, body = _get(db, host=host)
    assert status == "421 Misdirected Request"
    assert b"Active exposure" not in body and b"203.0.113" not in body


def test_old_scan_reads_unknown_when_viewed_later(db, fake_clock):
    fake_clock.advance(days=365)
    html = _get(db)[2].decode()
    assert "Unknown exposure" in html and "STALE" in html
    assert "no comparison" in html  # no diff is shown across stale data
