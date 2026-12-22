"""Synthetic (demo) and live data must never mix."""

import sqlite3
from contextlib import closing

import pytest
from click.testing import CliRunner

from sentinel import store
from sentinel.cli import main
from sentinel.demo import load_demo_scan
from sentinel.settings import RuntimeSettings, load_runtime_settings
from sentinel.web import create_app
from tests.wsgi_helpers import call_app


@pytest.fixture
def no_sqlite(monkeypatch):
    def _deny(*_a, **_k):
        raise AssertionError("demo mode opened a database")

    monkeypatch.setattr(sqlite3, "connect", _deny)


def test_demo_web_never_opens_a_database_even_with_sentinel_db(no_sqlite, tmp_path):
    settings = load_runtime_settings({"SENTINEL_MODE": "demo", "SENTINEL_DB": str(tmp_path / "x")})
    app = create_app(settings)
    assert call_app(app, "/")[0] == "200 OK"
    assert not (tmp_path / "x").exists()


def test_demo_cli_never_opens_a_database_even_with_sentinel_db(no_sqlite, tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    result = CliRunner().invoke(
        main, ["scan", "--demo"], env={"SENTINEL_DB": str(tmp_path / "live.db")}
    )
    assert result.exit_code == 0, result.output
    assert not (tmp_path / "live.db").exists()


def test_demo_results_are_marked_synthetic_and_refused_by_store(tmp_path):
    demo = load_demo_scan()
    assert demo.synthetic and demo.provider == "synthetic"
    with closing(store.open_db(tmp_path / "live.db", create=True)) as conn:
        scan_id = store.begin_scan(conn, "shodan", demo.started_at)
        with pytest.raises(store.StoreError, match="synthetic"):
            store.save_scan(conn, scan_id, demo)


def test_live_viewer_never_shows_demo_data(tmp_path):
    path = tmp_path / "live.db"
    store.open_db(path, create=True).close()
    html = call_app(create_app(RuntimeSettings(mode="live", db_path=str(path))), "/")[2].decode()
    assert "DEMO" not in html and "192.0.2.10" not in html and "example.com" not in html


def test_database_not_stamped_live_is_refused(tmp_path):
    path = tmp_path / "other.db"
    with closing(store.open_db(path, create=True)) as conn:
        conn.execute("UPDATE meta SET value = 'synthetic' WHERE key = 'dataset'")
    with pytest.raises(store.StoreError):
        store.open_db(path, readonly=True)
