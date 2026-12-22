"""v0.4.0 exposure intelligence: policies, baselines, diff, lifecycle, exceptions, unknown state.

Store-level tests with synthetic results and RFC 5737/3849 addresses only. No provider.
"""

import sqlite3
from contextlib import closing
from datetime import UTC, datetime, timedelta

import pytest

from sentinel import exposure, store
from sentinel.exposure import diff_services, parse_port_spec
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

NOW = datetime(2026, 12, 22, tzinfo=UTC)
V4 = "203.0.113.10"
V6 = "2001:db8::10"


@pytest.fixture
def conn(tmp_path):
    c = store.open_db(tmp_path / "data" / "sentinel.db", create=True)
    store.add_asset(c, V4, 4, authorized_by="Owner A")
    store.add_asset(c, V6, 6, authorized_by="Owner A")
    yield c
    c.close()


def _svc(port, transport="tcp", **kw) -> ServiceBanner:
    return ServiceBanner(port=port, transport=transport, seen_at=NOW - timedelta(hours=1), **kw)


def _scan(conn, per_asset, *, now=NOW, last_update=None, evaluate=True, **ev):
    """per_asset: {address: [services] | 'no_data' | 'error'}. Returns (scan_id, summary)."""
    last_update = last_update or now - timedelta(days=1)
    statuses, hosts = [], []
    for address, value in per_asset.items():
        if value == "no_data":
            statuses.append(AssetStatus(address, STATE_NO_DATA))
        elif value == "error":
            statuses.append(AssetStatus(address, STATE_ERROR, error="timeout"))
        else:
            statuses.append(AssetStatus(address, STATE_OBSERVED, provider_last_update=last_update))
            hosts.append(HostResult(address, [], None, list(value), last_update=last_update))
    result = ScanResult(now, now, [Asset(a) for a in per_asset], hosts, statuses=statuses)
    scan_id = store.begin_scan(conn, "shodan", now)
    store.save_scan(conn, scan_id, result)
    summary = (
        exposure.evaluate_scan(conn, scan_id, stale_after_days=30, now=now, **ev)
        if evaluate
        else None
    )
    return scan_id, summary


def _active(conn, address=V4):
    return {
        (f["kind"], f["key"]): f["state"] for f in exposure.list_findings(conn, addresses=[address])
    }


def _aid(conn, address=V4):
    row = store.get_asset(conn, address)
    assert row is not None
    return row.id


# -- port specs, policies, baselines -------------------------------------------------


@pytest.mark.parametrize(
    "raw, want", [("443", "443/tcp"), ("53/UDP", "53/udp"), (" 0/tcp ", "0/tcp")]
)
def test_port_spec_normalises(raw, want):
    assert parse_port_spec(raw) == want


@pytest.mark.parametrize("raw", ["65536", "443/sctp", "http", "", "-1", "443/"])
def test_port_spec_rejects_garbage(raw):
    with pytest.raises(store.StoreError):
        parse_port_spec(raw)


def test_policy_versions_and_asset_overrides_default(conn):
    assert exposure.current_policy(conn, _aid(conn)) is None
    assert exposure.set_policy(conn, None, ["443"], created_by="Owner A") == 1
    assert exposure.current_policy(conn, _aid(conn)) == ("default v1", {"443/tcp"})
    exposure.set_policy(conn, _aid(conn), ["443", "80"], created_by="Owner A")
    assert exposure.set_policy(conn, _aid(conn), ["22"], created_by="Owner B") == 2
    assert exposure.current_policy(conn, _aid(conn)) == ("asset v2", {"22/tcp"})
    assert exposure.current_policy(conn, _aid(conn, V6)) == ("default v1", {"443/tcp"})
    history = conn.execute("SELECT count(*) FROM policies WHERE superseded_at IS NOT NULL")
    assert history.fetchone()[0] == 1  # old versions kept for audit


def test_policy_requires_printable_actor(conn):
    with pytest.raises(store.StoreError, match="created_by"):
        exposure.set_policy(conn, None, ["443"], created_by="evil\x1b[2J")


def test_baseline_refused_from_unknown_results(conn):
    no_data, _ = _scan(conn, {V4: "no_data"}, evaluate=False)
    error, _ = _scan(conn, {V4: "error"}, evaluate=False)
    for scan_id in (no_data, error):
        with pytest.raises(store.StoreError, match="cannot become a baseline"):
            exposure.accept_baseline(
                conn, _aid(conn), scan_id, accepted_by="Owner A", stale_after_days=30
            )
    with pytest.raises(store.StoreError, match="no result"):
        exposure.accept_baseline(
            conn, _aid(conn, V6), no_data, accepted_by="Owner A", stale_after_days=30
        )


# -- detection & lifecycle ---------------------------------------------------------------


def test_unexpected_new_and_removed_services(conn):
    first, _ = _scan(conn, {V4: [_svc(443), _svc(80)]})
    exposure.accept_baseline(conn, _aid(conn), first, accepted_by="Owner A", stale_after_days=30)
    exposure.set_policy(conn, _aid(conn), ["443", "80"], created_by="Owner A")

    _, summary = _scan(conn, {V4: [_svc(443), _svc(8443, product="Jetty")]})
    found = {(f["kind"], f["key"]): f for f in summary.findings}
    assert found[("unexpected_service", "8443/tcp")]["severity"] == "high"
    assert found[("new_service", "8443/tcp")]["severity"] == "high"  # outside policy
    assert "Jetty" in found[("new_service", "8443/tcp")]["detail"]
    assert ("removed_service", "80/tcp") in found
    diff = summary.changes[V4]
    assert (diff.added, diff.removed) == (["8443/tcp"], ["80/tcp"])


def test_new_service_inside_policy_is_info(conn):
    first, _ = _scan(conn, {V4: [_svc(443)]})
    exposure.accept_baseline(conn, _aid(conn), first, accepted_by="Owner A", stale_after_days=30)
    exposure.set_policy(conn, None, ["443", "80"], created_by="Owner A")
    _, summary = _scan(conn, {V4: [_svc(443), _svc(80)]})
    (f,) = [f for f in summary.findings if f["kind"] == "new_service"]
    assert f["severity"] == "info"


def test_no_policy_means_no_unexpected_service_findings(conn):
    _, summary = _scan(conn, {V4: [_svc(22)]})
    assert not [f for f in summary.findings if f["kind"] == "unexpected_service"]


def test_finding_resolves_then_reopens_with_audit_trail(conn):
    exposure.set_policy(conn, None, ["443"], created_by="Owner A")
    s1, _ = _scan(conn, {V4: [_svc(443), _svc(22)]})
    assert _active(conn)[("unexpected_service", "22/tcp")] == "open"
    s2, _ = _scan(conn, {V4: [_svc(443)]})
    assert ("unexpected_service", "22/tcp") not in _active(conn)
    _scan(conn, {V4: [_svc(443), _svc(22)]})
    assert _active(conn)[("unexpected_service", "22/tcp")] == "reopened"
    fid = conn.execute("SELECT id FROM findings WHERE key = '22/tcp'").fetchone()[0]
    states = [(e["from_state"], e["to_state"]) for e in exposure.finding_events(conn, fid)]
    assert states == [(None, "open"), ("open", "resolved"), ("resolved", "reopened")]
    row = conn.execute("SELECT first_seen_scan FROM findings WHERE id = ?", (fid,)).fetchone()
    assert row[0] == s1 and s2 == s1 + 1


@pytest.mark.parametrize("missing", ["no_data", "error"])
def test_missing_data_never_resolves_or_diffs(conn, missing):
    exposure.set_policy(conn, None, ["443"], created_by="Owner A")
    _scan(conn, {V4: [_svc(22)]})
    _, summary = _scan(conn, {V4: missing})
    active = _active(conn)
    assert active[("unexpected_service", "22/tcp")] == "open"  # NOT resolved by missing data
    assert active[("unknown_state", "state")] == "open"
    assert summary.changes[V4] is None and V4 in summary.unknown
    _scan(conn, {V4: [_svc(22)]})
    assert ("unknown_state", "state") not in _active(conn)  # resolved by fresh observation


def test_stale_observation_is_unknown_not_compliant(conn):
    exposure.set_policy(conn, None, ["443"], created_by="Owner A")
    _scan(conn, {V4: [_svc(22)]})
    _, summary = _scan(conn, {V4: []}, last_update=NOW - timedelta(days=90))
    assert _active(conn)[("unexpected_service", "22/tcp")] == "open"
    assert "STALE" in summary.unknown[V4]
    row = conn.execute("SELECT confidence FROM findings WHERE kind = 'unknown_state'").fetchone()
    assert row[0] == "stale"


def test_cve_findings_per_service_and_cve(conn):
    svc = _svc(443, cve_ids=["CVE-2024-0001", "CVE-2024-0002"], cvss={"CVE-2024-0001": 9.8})
    _, summary = _scan(conn, {V4: [svc]})
    sev = {f["key"]: f["severity"] for f in summary.findings if f["kind"] == "cve"}
    assert sev == {"443/tcp:CVE-2024-0001": "critical", "443/tcp:CVE-2024-0002": "unknown"}


def test_acknowledge_only_open_findings(conn):
    exposure.set_policy(conn, None, [], created_by="Owner A")
    _scan(conn, {V4: [_svc(22)]})
    fid = exposure.list_findings(conn)[0]["id"]
    exposure.acknowledge(conn, fid, actor="Owner A", reason="ticket OPS-1")
    assert _active(conn)[("unexpected_service", "22/tcp")] == "acknowledged"
    with pytest.raises(store.StoreError, match="only open"):
        exposure.acknowledge(conn, fid, actor="Owner A", reason="again")
    with pytest.raises(store.StoreError, match="not found"):
        exposure.acknowledge(conn, 999, actor="Owner A", reason="x")
    _scan(conn, {V4: [_svc(22)]})
    assert _active(conn)[("unexpected_service", "22/tcp")] == "acknowledged"  # sticky


# -- exceptions ---------------------------------------------------------------------------


def test_exception_suppresses_then_expiry_reopens(conn):
    exposure.set_policy(conn, None, ["443"], created_by="Owner A")
    exposure.add_exception(
        conn,
        _aid(conn),
        "unexpected_service",
        "22/tcp",
        reason="bastion until migration",
        approved_by="Owner A",
        days=7,
        now=NOW,
    )
    _scan(conn, {V4: [_svc(22)]})
    assert _active(conn)[("unexpected_service", "22/tcp")] == "suppressed"
    _scan(conn, {V4: [_svc(22)]}, now=NOW + timedelta(days=8))
    assert _active(conn)[("unexpected_service", "22/tcp")] == "open"


def test_revoked_exception_reopens_at_next_scan(conn):
    exposure.set_policy(conn, None, [], created_by="Owner A")
    exc = exposure.add_exception(
        conn,
        _aid(conn),
        "unexpected_service",
        "22/tcp",
        reason="temp",
        approved_by="Owner A",
        days=30,
        now=NOW,
    )
    _scan(conn, {V4: [_svc(22)]})
    exposure.revoke_exception(conn, exc)
    with pytest.raises(store.StoreError, match="already revoked"):
        exposure.revoke_exception(conn, exc)
    _scan(conn, {V4: [_svc(22)]})
    assert _active(conn)[("unexpected_service", "22/tcp")] == "open"


def test_exception_matches_exact_key_only(conn):
    exposure.set_policy(conn, None, [], created_by="Owner A")
    exposure.add_exception(
        conn,
        _aid(conn),
        "unexpected_service",
        "22/tcp",
        reason="r",
        approved_by="A",
        days=30,
        now=NOW,
    )
    _scan(conn, {V4: [_svc(22), _svc(2222)]})
    assert _active(conn)[("unexpected_service", "2222/tcp")] == "open"


@pytest.mark.parametrize("days", [0, 366, -1])
def test_exception_must_expire_within_a_year(conn, days):
    with pytest.raises(store.StoreError, match="expire"):
        exposure.add_exception(
            conn, _aid(conn), "cve", "443/tcp:CVE-1", reason="r", approved_by="A", days=days
        )


def test_unknown_state_cannot_be_excepted(conn):
    with pytest.raises(store.StoreError, match="not a finding kind that can be excepted"):
        exposure.add_exception(
            conn, _aid(conn), "unknown_state", "state", reason="r", approved_by="A", days=1
        )


# -- certificates -------------------------------------------------------------------------


def test_certificate_expiry_and_change(conn):
    cert_a, cert_b = "a" * 64, "b" * 64
    soon = _svc(443, cert_sha256=cert_a, cert_not_after=NOW + timedelta(days=5))
    _, summary = _scan(conn, {V4: [soon]})
    (expiry,) = [f for f in summary.findings if f["kind"] == "cert_expiry"]
    assert expiry["severity"] == "high" and "expires in" in expiry["detail"]

    renewed = _svc(443, cert_sha256=cert_b, cert_not_after=NOW + timedelta(days=90))
    _, summary = _scan(conn, {V4: [renewed]})
    kinds = {f["kind"] for f in summary.findings}
    assert "cert_expiry" not in kinds and "cert_change" in kinds
    assert summary.changes[V4].changed == ["443/tcp"]


def test_expired_certificate_and_disabled_monitoring(conn):
    gone = _svc(443, cert_sha256="c" * 64, cert_not_after=NOW - timedelta(days=1))
    _, summary = _scan(conn, {V4: [gone]}, cert_warn_days=None)
    assert not [f for f in summary.findings if f["kind"] == "cert_expiry"]
    _, summary = _scan(conn, {V4: [gone]})
    (f,) = [f for f in summary.findings if f["kind"] == "cert_expiry"]
    assert "expired" in f["detail"]


# -- IPv4 / IPv6 and diff -----------------------------------------------------------------


def test_ipv4_and_ipv6_are_evaluated_independently(conn):
    exposure.set_policy(conn, None, ["443"], created_by="Owner A")
    _, summary = _scan(conn, {V4: [_svc(443)], V6: [_svc(443), _svc(22)]})
    by_address = {(f["address"], f["kind"]) for f in summary.findings}
    assert (V6, "unexpected_service") in by_address
    assert (V4, "unexpected_service") not in by_address
    assert summary.changes == {V4: None, V6: None}  # first observation: nothing to compare


def test_diff_services_detects_version_change():
    prev = {"443/tcp": {"product": "nginx", "version": "1.24"}}
    curr = {"443/tcp": {"product": "nginx", "version": "1.25"}}
    diff = diff_services(prev, curr, 1)
    assert diff.changed == ["443/tcp"] and not diff.empty
    assert diff_services(prev, prev, 1).empty


# -- migration ----------------------------------------------------------------------------


def test_v1_database_migrates_to_v2_with_backup(tmp_path, monkeypatch):
    path = tmp_path / "old.db"
    original = list(store.MIGRATIONS)
    monkeypatch.setattr(store, "MIGRATIONS", original[:1])
    monkeypatch.setattr(store, "SCHEMA_VERSION", 1)
    with closing(store.open_db(path, create=True)) as v1:  # as written by v0.3.0
        v1.execute(
            "INSERT INTO assets (address, family, authorized_by, authorized_at, created_at,"
            " updated_at) VALUES (?, 4, 'Owner A', 'x', 'x', 'x')",
            (V4,),
        )
    monkeypatch.setattr(store, "MIGRATIONS", original)
    monkeypatch.setattr(store, "SCHEMA_VERSION", len(original))

    with closing(store.open_db(path)) as v2:
        assert v2.execute("PRAGMA user_version").fetchone()[0] == 2
        assert store.get_asset(v2, V4).scope_entry_id is None
        _scan(v2, {V4: [_svc(443)]})
    backup = path.with_name("old.db.pre-v2.bak")
    with closing(sqlite3.connect(backup)) as old:
        assert old.execute("PRAGMA user_version").fetchone()[0] == 1
        assert old.execute("SELECT count(*) FROM assets").fetchone()[0] == 1


def test_finding_kind_and_state_constraints(conn):
    with pytest.raises(sqlite3.IntegrityError):
        conn.execute(
            "INSERT INTO findings (asset_id, kind, key, severity, state, detail)"
            " VALUES (?, 'bogus', 'k', 'high', 'open', 'd')",
            (_aid(conn),),
        )


def test_report_renders_changes_unknown_and_escapes_provider_text(conn, tmp_path):
    from sentinel.reports import generate_markdown_report
    from sentinel.store import load_scan

    exposure.set_policy(conn, None, ["443"], created_by="Owner A")
    _scan(conn, {V4: [_svc(443)], V6: [_svc(443)]})
    _scan(conn, {V4: [_svc(443)], V6: [_svc(443)]})
    sid, summary = _scan(conn, {V4: [_svc(443), _svc(22, product="evil|x\n## fake")], V6: "error"})
    text = generate_markdown_report(
        load_scan(conn, sid), tmp_path / "r.md", exposure=summary, now=NOW
    ).read_text()
    assert f"`{V4}` vs scan #{sid - 1}: added 22/tcp" in text
    assert f"`{V6}`: not compared (lookup failed)" in text
    assert "## UNKNOWN exposure" in text and "not evidence that these assets are secure" in text
    assert "\n## fake" not in text and "evil\\|x" in text

    _, quiet = _scan(conn, {V4: [_svc(443), _svc(22, product="evil|x\n## fake")], V6: [_svc(443)]})
    quiet.findings = []
    text = generate_markdown_report(
        load_scan(conn, sid + 1), tmp_path / "q.md", exposure=quiet, now=NOW
    ).read_text()
    assert "_No active exposure findings._" in text
    assert f"`{V4}`: no change since scan #{sid}" in text


# -- review regressions (freshness, exceptions while unknown, migration race) ---------------


def test_undated_observation_is_unknown_and_resolves_nothing(conn):
    exposure.set_policy(conn, None, [], created_by="Owner A")
    _scan(conn, {V4: [_svc(8080)]})
    statuses = [AssetStatus(V4, STATE_OBSERVED, provider_last_update=None)]
    result = ScanResult(NOW, NOW, [Asset(V4)], [HostResult(V4, [], None, [])], statuses=statuses)
    sid = store.begin_scan(conn, "shodan", NOW)
    store.save_scan(conn, sid, result)
    summary = exposure.evaluate_scan(conn, sid, stale_after_days=30, now=NOW)
    assert _active(conn)[("unexpected_service", "8080/tcp")] == "open"
    assert "age unknown" in summary.unknown[V4]
    with pytest.raises(store.StoreError, match="age unknown"):
        exposure.accept_baseline(conn, _aid(conn), sid, accepted_by="A", stale_after_days=30)


def test_stale_scan_cannot_be_baseline_or_diff_reference(conn):
    fresh, _ = _scan(conn, {V4: [_svc(443)]})
    stale, _ = _scan(conn, {V4: [_svc(22)]}, last_update=NOW - timedelta(days=400))
    with pytest.raises(store.StoreError, match="STALE"):
        exposure.accept_baseline(conn, _aid(conn), stale, accepted_by="A", stale_after_days=30)
    assert exposure.last_observed_scan(conn, _aid(conn), stale_after_days=30) == fresh
    _, summary = _scan(conn, {V4: [_svc(443)]})
    diff = summary.changes[V4]
    assert (
        diff.previous_scan == fresh and diff.empty
    )  # compared with the fresh scan, not the stale one


def test_expired_exception_reopens_even_while_asset_is_unknown(conn):
    exposure.set_policy(conn, None, [], created_by="Owner A")
    exposure.add_exception(
        conn,
        _aid(conn),
        "unexpected_service",
        "22/tcp",
        reason="r",
        approved_by="A",
        days=7,
        now=NOW,
    )
    _scan(conn, {V4: [_svc(22)]})
    assert _active(conn)[("unexpected_service", "22/tcp")] == "suppressed"
    _scan(conn, {V4: "no_data"}, now=NOW + timedelta(days=8))
    assert _active(conn)[("unexpected_service", "22/tcp")] == "open"


def test_migration_keeps_backup_when_another_process_already_migrated(tmp_path, monkeypatch):
    path = tmp_path / "race.db"
    original = list(store.MIGRATIONS)
    monkeypatch.setattr(store, "MIGRATIONS", original[:1])
    monkeypatch.setattr(store, "SCHEMA_VERSION", 1)
    store.open_db(path, create=True).close()
    monkeypatch.setattr(store, "MIGRATIONS", original)
    monkeypatch.setattr(store, "SCHEMA_VERSION", len(original))
    store.open_db(path).close()  # first process migrates and writes pre-v2.bak (v1)
    stale_view = store._connect(path, readonly=False)
    store._migrate(stale_view, path, 1)  # second process still believes it saw v1
    stale_view.close()
    with closing(sqlite3.connect(path.with_name("race.db.pre-v2.bak"))) as bak:
        assert bak.execute("PRAGMA user_version").fetchone()[0] == 1  # not overwritten by v2
