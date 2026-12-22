"""Date-shift regression: the same data, read one and five years later.

Every path here takes "now" from sentinel.clock (pinned by conftest.fake_clock),
never from an explicit argument, so these tests fail if a module reads the real
wall clock or treats an old observation as current. RFC 5737/3849 addresses only.
"""

import json
import sqlite3
from contextlib import closing
from datetime import timedelta

import pytest
import responses
from click.testing import CliRunner

from sentinel import exposure, store
from sentinel.cli import main
from sentinel.findings import is_stale
from sentinel.models import (
    STATE_OBSERVED,
    Asset,
    AssetStatus,
    HostResult,
    ScanResult,
    ServiceBanner,
)
from tests.conftest import CANARY_KEY, FIXTURE_NOW, load_fixture

V4 = "203.0.113.10"
SHIFTS = pytest.mark.parametrize("years", [1, 5])


def _years(n: int) -> timedelta:
    return timedelta(days=365 * n + n // 4)


@pytest.fixture
def env(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "config.yaml").write_text(
        "reports:\n  output_dir: ./out\n  format: json\nhistory:\n  stale_after_days: 30\n"
    )
    (tmp_path / ".env").write_text("")
    return {
        "SENTINEL_DB": str(tmp_path / "data" / "sentinel.db"),
        "SENTINEL_ALLOW_DOC_ADDRESSES": "1",
        "SHODAN_API_KEY": CANARY_KEY,
    }


def _mock_host():
    url = f"https://api.shodan.io/shodan/host/{V4}"
    responses.add(responses.GET, url, json=load_fixture("host_ipv4.json"))


def run(args, env):
    return CliRunner().invoke(main, args, env=env, catch_exceptions=False)


@pytest.fixture
def conn(tmp_path):
    c = store.open_db(tmp_path / "data" / "sentinel.db", create=True)
    store.add_asset(c, V4, 4, authorized_by="Owner A")
    yield c
    c.close()


def _scan(conn, services, *, last_update, evaluate=True, **ev):
    """Save a scan stamped by the clock; the provider timestamp is set explicitly."""
    started = store.clock.now()
    status = AssetStatus(V4, STATE_OBSERVED, provider_last_update=last_update)
    host = HostResult(V4, [], None, list(services), last_update=last_update)
    result = ScanResult(started, started, [Asset(V4)], [host], statuses=[status])
    scan_id = store.begin_scan(conn, "shodan", started)
    store.save_scan(conn, scan_id, result)
    if not evaluate:
        return scan_id, None
    return scan_id, exposure.evaluate_scan(conn, scan_id, stale_after_days=30, **ev)


def _svc(port, **kw):
    return ServiceBanner(port=port, transport="tcp", seen_at=store.clock.now(), **kw)


def _states(conn):
    return {(f["kind"], f["key"]): f["state"] for f in exposure.list_findings(conn)}


# -- end to end: the 2026-12-01 fixture, scanned in later years ---------------------


@responses.activate
@SHIFTS
def test_fixture_scanned_years_later_is_unknown_not_clean(env, tmp_path, fake_clock, years):
    fake_clock.advance(days=_years(years).days)
    assert run(["db", "init"], env).exit_code == 0
    assert run(["asset", "add", V4, "--authorized-by", "Owner A"], env).exit_code == 0
    _mock_host()

    result = run(["scan", "--config", "config.yaml"], env)

    assert result.exit_code == 0, result.output
    assert "1 asset(s) UNKNOWN" in result.output
    data = json.loads(next((tmp_path / "out").glob("scan-*.json")).read_text())
    assert list(data["exposure"]["unknown"]) == [V4]
    assert "STALE" in data["exposure"]["unknown"][V4]
    # No baseline can be accepted from evidence this old.
    accepted = run(["baseline", "accept", V4, "--by", "Owner A"], env)
    assert accepted.exit_code == 1 and "no fresh observation" in accepted.output


@responses.activate
def test_fixture_scanned_inside_window_is_observed(env, tmp_path):
    """Control for the test above: same fixture, pinned clock, usable evidence."""
    run(["db", "init"], env)
    run(["asset", "add", V4, "--authorized-by", "Owner A"], env)
    _mock_host()
    result = run(["scan", "--config", "config.yaml"], env)
    assert result.exit_code == 0 and "UNKNOWN" not in result.output
    data = json.loads(next((tmp_path / "out").glob("scan-*.json")).read_text())
    assert data["exposure"]["unknown"] == {}


# -- the staleness boundary ---------------------------------------------------------


def test_stale_boundary_is_exclusive():
    window = 30
    edge = FIXTURE_NOW - timedelta(days=window)
    assert not is_stale(edge, FIXTURE_NOW, window)  # exactly 30 days: still fresh
    assert is_stale(edge - timedelta(seconds=1), FIXTURE_NOW, window)
    assert exposure.unusable_reason(STATE_OBSERVED, edge.isoformat(), FIXTURE_NOW, window) is None
    late = (edge - timedelta(seconds=1)).isoformat()
    assert "STALE" in exposure.unusable_reason(STATE_OBSERVED, late, FIXTURE_NOW, window)


@SHIFTS
def test_observation_ages_into_unknown_and_resolves_nothing(conn, fake_clock, years):
    exposure.set_policy(conn, None, ["443"], created_by="Owner A")
    _scan(conn, [_svc(22)], last_update=store.clock.now())
    assert _states(conn)[("unexpected_service", "22/tcp")] == "open"

    fake_clock.advance(days=_years(years).days)
    # The provider never re-indexed: same old timestamp, port 22 gone from the record.
    _, summary = _scan(conn, [], last_update=FIXTURE_NOW)

    assert V4 in summary.unknown and "STALE" in summary.unknown[V4]
    assert _states(conn)[("unexpected_service", "22/tcp")] == "open"  # not resolved


# -- certificate expiry boundaries --------------------------------------------------


@pytest.mark.parametrize(
    "remaining, severity, text",
    [
        (timedelta(days=30), None, None),  # outside the 21-day warning window
        (timedelta(days=21), "medium", "expires in 21 day(s)"),
        (timedelta(days=14), "medium", "expires in 14 day(s)"),
        (timedelta(days=8), "medium", "expires in 8 day(s)"),
        (timedelta(days=7), "high", "expires in 7 day(s)"),
        (timedelta(hours=1), "high", "expires in 0 day(s)"),
        (timedelta(0), "high", "expired"),
        (-timedelta(days=400), "high", "expired"),
    ],
)
def test_certificate_expiry_boundaries(conn, fake_clock, remaining, severity, text):
    not_after = FIXTURE_NOW + _years(1) + remaining
    fake_clock.set(FIXTURE_NOW + _years(1))
    fake_clock.tick = timedelta(0)  # exact boundaries: every read returns the same instant
    _, summary = _scan(conn, [_svc(443, cert_not_after=not_after)], last_update=store.clock.now())
    found = [f for f in summary.findings if f["kind"] == "cert_expiry"]
    if severity is None:
        assert found == []
    else:
        (f,) = found
        assert f["severity"] == severity and text in f["detail"]


def test_certificate_valid_today_is_expired_five_years_on(conn, fake_clock):
    cert = _svc(443, cert_sha256="a" * 64, cert_not_after=FIXTURE_NOW + _years(1))
    _, summary = _scan(conn, [cert], last_update=store.clock.now())
    assert not [f for f in summary.findings if f["kind"] == "cert_expiry"]
    fake_clock.advance(days=_years(5).days)
    _, summary = _scan(conn, [cert], last_update=store.clock.now())
    (f,) = [f for f in summary.findings if f["kind"] == "cert_expiry"]
    assert "expired" in f["detail"]


# -- finding transitions and exceptions over time -----------------------------------


def test_transitions_are_stamped_with_the_shifted_clock(conn, fake_clock):
    exposure.set_policy(conn, None, ["443"], created_by="Owner A")
    _scan(conn, [_svc(22)], last_update=store.clock.now())
    fake_clock.advance(days=_years(1).days)
    _scan(conn, [_svc(443)], last_update=store.clock.now())  # 22 gone: resolves
    fake_clock.advance(days=_years(4).days)
    _scan(conn, [_svc(22)], last_update=store.clock.now())  # back: reopens

    (finding,) = [f for f in exposure.list_findings(conn) if f["key"] == "22/tcp"]
    events = exposure.finding_events(conn, finding["id"])
    assert [e["to_state"] for e in events] == ["open", "resolved", "reopened"]
    years = [store._dt(e["at"]).year for e in events]
    assert years == [2026, 2027, 2031]


@SHIFTS
def test_exception_expires_by_the_clock(conn, fake_clock, years):
    exposure.set_policy(conn, None, ["443"], created_by="Owner A")
    asset_id = store.get_asset(conn, V4).id
    exposure.add_exception(
        conn, asset_id, "unexpected_service", "22/tcp", reason="r", approved_by="A", days=365
    )
    _scan(conn, [_svc(22)], last_update=store.clock.now())
    assert _states(conn)[("unexpected_service", "22/tcp")] == "suppressed"

    fake_clock.advance(days=364)
    _scan(conn, [_svc(22)], last_update=store.clock.now())
    assert _states(conn)[("unexpected_service", "22/tcp")] == "suppressed"

    fake_clock.advance(days=_years(years).days)
    _scan(conn, [_svc(22)], last_update=store.clock.now())
    assert _states(conn)[("unexpected_service", "22/tcp")] == "open"
    assert exposure.list_exceptions(conn) == [] or all(
        store._dt(e["expires_at"]) <= store.clock.now() for e in exposure.list_exceptions(conn)
    )


# -- backups restored years later ---------------------------------------------------


def test_backup_restored_five_years_later_keeps_metadata_and_stays_unknown(tmp_path, fake_clock):
    db = tmp_path / "data" / "sentinel.db"
    with closing(store.open_db(db, create=True)) as conn:
        store.add_asset(conn, V4, 4, authorized_by="Owner A")
        _scan(conn, [_svc(443)], last_update=store.clock.now())
        before = store.get_asset(conn, V4)
        store.backup(conn, tmp_path / "backup.db")

    fake_clock.advance(days=_years(5).days)
    store.restore(tmp_path / "backup.db", db)

    with closing(store.open_db(db)) as conn:
        after = store.get_asset(conn, V4)
        assert (after.authorized_by, after.authorized_at) == (
            before.authorized_by,
            before.authorized_at,
        )
        assert after.authorized_at.startswith("2026-")
        (status,) = store.load_scan(conn, 1).statuses
        reason = exposure.unusable_reason(
            status.state, status.provider_last_update.isoformat(), store.clock.now(), 30
        )
        assert "STALE" in reason  # the restored observation is not current evidence
        # Retention runs on the shifted clock but never deletes the newest scan.
        assert store.prune(conn, 365) == 0
        _scan(conn, [_svc(443)], last_update=store.clock.now(), evaluate=False)
        assert store.prune(conn, 365) == 1
    with closing(sqlite3.connect(db)) as raw:
        assert raw.execute("SELECT count(*) FROM scans").fetchone()[0] == 1
