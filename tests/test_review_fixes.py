"""Regression tests for the v0.4.1 independent security review findings."""

import threading
from contextlib import closing
from datetime import timedelta

import pytest
from click.testing import CliRunner

from sentinel import cli, exposure, store
from sentinel.models import STATE_OBSERVED
from sentinel.settings import RuntimeSettings
from sentinel.web import create_app
from tests.conftest import CANARY_KEY, FIXTURE_NOW
from tests.wsgi_helpers import call_app


@pytest.fixture
def env(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    return {
        "SENTINEL_DB": str(tmp_path / "data" / "sentinel.db"),
        "SENTINEL_ALLOW_DOC_ADDRESSES": "1",
        "SHODAN_API_KEY": CANARY_KEY,
    }


def run(args, env):
    return CliRunner().invoke(cli.main, args, env=env, catch_exceptions=False)


# L1: a provider timestamp in the future is not fresh.
@pytest.mark.parametrize("ahead", [timedelta(days=2), timedelta(days=3650)])
def test_future_provider_timestamp_is_unknown(ahead):
    stamp = (FIXTURE_NOW + ahead).isoformat()
    reason = exposure.unusable_reason(STATE_OBSERVED, stamp, FIXTURE_NOW, 30)
    assert reason and "future" in reason


def test_small_clock_skew_is_tolerated():
    stamp = (FIXTURE_NOW + timedelta(hours=6)).isoformat()
    assert exposure.unusable_reason(STATE_OBSERVED, stamp, FIXTURE_NOW, 30) is None


# L2: scope changes take the scan lock.
@pytest.mark.parametrize(
    "args",
    [
        ["scope", "disable", "1"],
        ["scope", "enable", "1"],
        ["scope", "remove", "1"],
        ["scope", "add", "cidr", "198.51.100.0/30", "--authorized-by", "A"],
    ],
)
def test_scope_changes_refuse_while_a_scan_runs(env, args):
    run(["db", "init"], env)
    run(["scope", "add", "host", "www.example.com", "--authorized-by", "A"], env)
    held, release = threading.Event(), threading.Event()

    def hold():
        with store.scan_lock(env["SENTINEL_DB"]):
            held.set()
            release.wait(5)

    t = threading.Thread(target=hold)
    t.start()
    held.wait(5)
    try:
        result = run(args, env)
    finally:
        release.set()
        t.join()
    assert result.exit_code == 1 and "another scan or restore is running" in result.output
    with closing(store.open_db(env["SENTINEL_DB"])) as conn:
        (entry,) = store.list_scope_entries(conn)
        assert entry.enabled


# L3: removing one of two overlapping blocks keeps coverage under the other.
def test_removing_an_overlapping_block_hands_assets_to_the_other(env, monkeypatch):
    monkeypatch.setenv("SENTINEL_ALLOW_DOC_ADDRESSES", "1")
    run(["db", "init"], env)
    run(["scope", "add", "cidr", "198.51.100.0/29", "--authorized-by", "A"], env)  # #1
    run(["scope", "add", "cidr", "198.51.100.0/31", "--authorized-by", "B"], env)  # #2
    with closing(store.open_db(env["SENTINEL_DB"])) as conn:
        entries = {e.id: e for e in store.list_scope_entries(conn)}
        for e in sorted(entries.values(), key=lambda e: -e.id):  # #2 claims .0/.1 first
            for ip in cli.expand_cidr(e.value, allow_documentation=True):
                store.ensure_derived_asset(conn, str(ip), 4, e)
        assert store.get_asset(conn, "198.51.100.1").scope_entry_id == 2
        assert store.remove_scope_entry(conn, 2) == 0
        heir = store.get_asset(conn, "198.51.100.1")
        assert heir.scope_entry_id == 1 and heir.deleted_at is None
        targets, _ = cli._inventory_targets(conn)
        assert "198.51.100.1" in targets
        # With no other block, removal still soft-deletes.
        assert store.remove_scope_entry(conn, 1) == 7
        assert cli._inventory_targets(conn)[0] == []


# L4: odd scan ids are a 400, never a 500.
@pytest.mark.parametrize("raw", ["²", "9" * 5000, str(2**63), "-1", "1e3", " 1"])
def test_strange_scan_ids_are_bad_requests(tmp_path, raw):
    db = tmp_path / "s.db"
    with closing(store.open_db(db, create=True)):
        pass
    app = create_app(RuntimeSettings(mode="live", db_path=str(db)))
    assert call_app(app, "/", query=f"scan={raw}")[0] == "400 Bad Request"


# M2 (scoped): DNS results are report-only; the viewer says so.
def test_viewer_notes_that_dns_results_are_report_only(tmp_path):
    from sentinel.models import Asset, AssetStatus, ScanResult

    db = tmp_path / "s.db"
    with closing(store.open_db(db, create=True)) as conn:
        store.add_asset(conn, "203.0.113.10", 4, authorized_by="A")
        store.add_scope_entry(conn, "host", "www.example.com", authorized_by="A")
        scan_id = store.begin_scan(conn, "shodan", FIXTURE_NOW)
        status = AssetStatus("203.0.113.10", "no_data")
        store.save_scan(
            conn,
            scan_id,
            ScanResult(FIXTURE_NOW, FIXTURE_NOW, [Asset("203.0.113.10")], [], statuses=[status]),
        )
    html = call_app(create_app(RuntimeSettings(mode="live", db_path=str(db))), "/")[2].decode()
    assert "dns_out_of_scope" in html and "report only" in html


# INFO: the normalized hostname is what gets resolved.
def test_resolver_receives_the_normalized_hostname(env, monkeypatch):
    run(["db", "init"], env)
    run(["scope", "add", "host", "www.example.com", "--authorized-by", "A"], env)
    with closing(store.open_db(env["SENTINEL_DB"])) as conn:
        conn.execute("UPDATE scope_entries SET value = ' WWW.Example.COM. '")
        conn.commit()
        seen = []
        monkeypatch.setattr(cli, "system_resolver", lambda n, **_k: seen.append(n) or [])
        cli._inventory_targets(conn)
    assert seen == ["www.example.com"]
