import sqlite3
import stat
from contextlib import closing
from datetime import UTC, datetime, timedelta

import pytest

from sentinel import store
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

NOW = datetime(2026, 12, 20, tzinfo=UTC)


def _mode(path) -> int:
    return stat.S_IMODE(path.stat().st_mode)


@pytest.fixture
def db(tmp_path):
    path = tmp_path / "data" / "sentinel.db"
    conn = store.open_db(path, create=True)
    yield path, conn
    conn.close()


def _add(conn, address="203.0.113.10", family=4, **kw):
    return store.add_asset(conn, address, family, authorized_by=kw.pop("by", "Owner A"), **kw)


def _result(statuses, hosts=(), synthetic=False, started=NOW) -> ScanResult:
    return ScanResult(
        started_at=started,
        finished_at=started + timedelta(seconds=3),
        assets=[Asset(s.asset) for s in statuses],
        hosts=list(hosts),
        statuses=list(statuses),
        synthetic=synthetic,
    )


def _host(ip="203.0.113.10") -> HostResult:
    return HostResult(
        ip=ip,
        hostnames=["www.example.com"],
        org="Example Org",
        last_update=NOW - timedelta(days=1),
        services=[
            ServiceBanner(
                port=443,
                transport="tcp",
                product="nginx",
                cve_ids=["CVE-0000-1001"],
                cvss={"CVE-0000-1001": 9.8},
                seen_at=NOW - timedelta(days=1),
                evidence_sha256="ab" * 32,
            )
        ],
    )


def _save(conn, statuses, hosts=(), started=NOW) -> int:
    scan_id = store.begin_scan(conn, "shodan", started)
    store.save_scan(conn, scan_id, _result(statuses, hosts, started=started))
    return scan_id


# -- creation, permissions, compatibility --------------------------------------


def test_new_database_is_private_and_stamped_live(db):
    path, conn = db
    assert _mode(path) == 0o600
    assert _mode(path.parent) == 0o700
    assert conn.execute("PRAGMA user_version").fetchone()[0] == store.SCHEMA_VERSION
    assert conn.execute("SELECT value FROM meta WHERE key='dataset'").fetchone()[0] == "live"


def test_open_tightens_loose_permissions(db):
    path, conn = db
    conn.close()
    path.chmod(0o644)
    store.open_db(path).close()
    assert _mode(path) == 0o600


def test_missing_database_is_not_created_implicitly(tmp_path):
    with pytest.raises(store.StoreError, match="db init"):
        store.open_db(tmp_path / "nope.db")
    assert not (tmp_path / "nope.db").exists()


def test_newer_schema_is_refused(db):
    path, conn = db
    conn.execute(f"PRAGMA user_version = {store.SCHEMA_VERSION + 1}")
    conn.close()
    with pytest.raises(store.StoreError, match="Upgrade Sentinel"):
        store.open_db(path)


def test_wrong_dataset_marker_is_refused(db):
    path, conn = db
    conn.execute("UPDATE meta SET value = 'synthetic' WHERE key = 'dataset'")
    conn.close()
    with pytest.raises(store.StoreError, match="not a Sentinel live database"):
        store.open_db(path)
    with pytest.raises(store.StoreError):
        store.open_db(path, readonly=True)


def test_non_database_file_is_refused(tmp_path):
    bogus = tmp_path / "bogus.db"
    bogus.write_bytes(b"this is not sqlite" * 100)
    with pytest.raises(store.StoreError, match="not a valid"):
        store.open_db(bogus)


def test_readonly_connection_cannot_write(db):
    path, conn = db
    _add(conn)
    ro = store.open_db(path, readonly=True)
    with pytest.raises(sqlite3.OperationalError, match="readonly"):
        ro.execute("DELETE FROM assets")
    ro.close()
    assert len(store.list_assets(conn)) == 1


# -- migrations ----------------------------------------------------------------


def test_upgrade_takes_pre_migration_backup_and_is_atomic(db, monkeypatch):
    path, conn = db
    _add(conn)
    conn.close()
    monkeypatch.setattr(
        store, "MIGRATIONS", [*store.MIGRATIONS, "ALTER TABLE assets ADD COLUMN owner TEXT"]
    )
    monkeypatch.setattr(store, "SCHEMA_VERSION", len(store.MIGRATIONS))

    current = store.SCHEMA_VERSION
    with closing(store.open_db(path)) as upgraded:
        assert upgraded.execute("PRAGMA user_version").fetchone()[0] == current
        assert "owner" in [r[1] for r in upgraded.execute("PRAGMA table_info(assets)")]

    backup = path.with_name(f"sentinel.db.pre-v{current}.bak")
    assert _mode(backup) == 0o600
    with closing(sqlite3.connect(backup)) as old:
        assert old.execute("PRAGMA user_version").fetchone()[0] == current - 1
        assert old.execute("SELECT count(*) FROM assets").fetchone()[0] == 1


def test_failed_migration_rolls_back_and_leaves_database_usable(db, monkeypatch):
    path, conn = db
    _add(conn)
    conn.close()
    original = list(store.MIGRATIONS)
    broken = "ALTER TABLE assets ADD COLUMN owner TEXT; SELECT * FROM no_such_table"
    monkeypatch.setattr(store, "MIGRATIONS", [*original, broken])
    monkeypatch.setattr(store, "SCHEMA_VERSION", len(original) + 1)

    with pytest.raises(sqlite3.OperationalError):
        store.open_db(path)

    monkeypatch.setattr(store, "MIGRATIONS", original)
    monkeypatch.setattr(store, "SCHEMA_VERSION", len(original))
    with closing(store.open_db(path)) as again:
        assert again.execute("PRAGMA user_version").fetchone()[0] == len(original)
        assert "owner" not in [r[1] for r in again.execute("PRAGMA table_info(assets)")]
        assert len(store.list_assets(again)) == 1


def test_readonly_open_refuses_unmigrated_database(db, monkeypatch):
    path, conn = db
    conn.close()
    monkeypatch.setattr(store, "MIGRATIONS", [*store.MIGRATIONS, "SELECT 1"])
    monkeypatch.setattr(store, "SCHEMA_VERSION", len(store.MIGRATIONS))
    with pytest.raises(store.StoreError, match="migrate"):
        store.open_db(path, readonly=True)


# -- assets --------------------------------------------------------------------


def test_asset_crud_and_soft_delete(db):
    _, conn = db
    row = _add(conn, label="web", note="ticket 1")
    assert (row.address, row.family, row.enabled, row.authorized_by) == (
        "203.0.113.10",
        4,
        True,
        "Owner A",
    )
    with pytest.raises(store.StoreError, match="already"):
        _add(conn)

    updated = store.update_asset(conn, "203.0.113.10", label="web-01", enabled=False)
    assert (updated.label, updated.scope_note, updated.enabled) == ("web-01", "ticket 1", False)

    store.remove_asset(conn, "203.0.113.10")
    assert store.list_assets(conn) == []
    assert store.list_assets(conn, include_deleted=True)[0].deleted_at
    with pytest.raises(store.StoreError):
        store.update_asset(conn, "203.0.113.10", label="x")

    restored = _add(conn, by="Owner B")
    assert restored.deleted_at is None and restored.authorized_by == "Owner B"


def test_attestation_is_required(db):
    _, conn = db
    with pytest.raises(store.StoreError):
        _add(conn, by="   ")


def test_hostile_text_is_stored_literally(db):
    _, conn = db
    evil = "x'); DROP TABLE assets; --"
    _add(conn, label=evil, note=evil)
    assert store.list_assets(conn)[0].label == evil


# -- scans ---------------------------------------------------------------------


def test_scan_round_trip_preserves_states_provenance_and_findings(db):
    _, conn = db
    _add(conn, "203.0.113.10")
    _add(conn, "203.0.113.11")
    _add(conn, "2001:db8::10", family=6)
    scan_id = _save(
        conn,
        [
            AssetStatus("203.0.113.10", STATE_OBSERVED, provider_last_update=NOW),
            AssetStatus("203.0.113.11", STATE_NO_DATA),
            AssetStatus("2001:db8::10", STATE_ERROR, error="HTTP 503"),
            AssetStatus("198.51.100.1", STATE_ERROR, error="not in inventory"),
        ],
        [_host()],
    )

    loaded = store.load_scan(conn, scan_id)

    assert loaded is not None
    assert [(s.asset, s.state) for s in loaded.statuses] == [  # ordered by address
        ("2001:db8::10", STATE_ERROR),
        ("203.0.113.10", STATE_OBSERVED),
        ("203.0.113.11", STATE_NO_DATA),
    ]
    svc = loaded.hosts[0].services[0]
    assert (svc.port, svc.cvss, svc.seen_at, svc.evidence_sha256) == (
        443,
        {"CVE-0000-1001": 9.8},
        NOW - timedelta(days=1),
        "ab" * 32,
    )
    kinds = {(f.asset, f.kind, f.severity) for f in loaded.findings}
    assert ("203.0.113.10", "new_cve", "critical") in kinds
    assert ("203.0.113.11", "not_indexed", "unknown") in kinds
    assert ("2001:db8::10", "scan_error", "warning") in kinds
    assert len(loaded.assets) == 3  # ad-hoc target outside the inventory is not stored
    assert store.list_scans(conn)[0]["status"] == "partial"


def test_scan_status_ok_and_failed(db):
    _, conn = db
    _add(conn)
    ok = _save(conn, [AssetStatus("203.0.113.10", STATE_NO_DATA)])
    failed = _save(conn, [AssetStatus("203.0.113.10", STATE_ERROR, error="x")])
    statuses = {s["id"]: s["status"] for s in store.list_scans(conn)}
    assert statuses == {ok: "ok", failed: "failed"}


def test_synthetic_results_are_never_persisted(db):
    _, conn = db
    _add(conn)
    scan_id = store.begin_scan(conn, "shodan", NOW)
    with pytest.raises(store.StoreError, match="synthetic"):
        store.save_scan(
            conn, scan_id, _result([AssetStatus("203.0.113.10", STATE_OBSERVED)], synthetic=True)
        )
    assert conn.execute("SELECT count(*) FROM asset_scan_status").fetchone()[0] == 0


def test_interrupted_scan_is_marked_on_next_scan(db):
    _, conn = db
    _add(conn)
    abandoned = store.begin_scan(conn, "shodan", NOW)  # process "crashes" here
    assert store.latest_scan_id(conn) is None
    _save(conn, [AssetStatus("203.0.113.10", STATE_NO_DATA)])
    statuses = {s["id"]: s["status"] for s in store.list_scans(conn)}
    assert statuses[abandoned] == "interrupted"


def test_save_failure_rolls_back_whole_scan(db, monkeypatch):
    _, conn = db
    _add(conn, "203.0.113.10")
    _add(conn, "203.0.113.11")
    scan_id = store.begin_scan(conn, "shodan", NOW)
    bad_host = _host("203.0.113.11")
    bad_host.services[0].transport = "sctp"  # violates CHECK constraint mid-transaction
    result = _result(
        [
            AssetStatus("203.0.113.10", STATE_OBSERVED),
            AssetStatus("203.0.113.11", STATE_OBSERVED),
        ],
        [_host(), bad_host],
    )
    with pytest.raises(sqlite3.IntegrityError):
        store.save_scan(conn, scan_id, result)
    assert conn.execute("SELECT count(*) FROM observations").fetchone()[0] == 0
    assert conn.execute("SELECT count(*) FROM asset_scan_status").fetchone()[0] == 0
    assert store.list_scans(conn)[0]["status"] == "running"


def test_scan_lock_prevents_concurrent_scans(db):
    path, _ = db
    with store.scan_lock(path):
        with pytest.raises(store.StoreError, match="another scan"):
            with store.scan_lock(path):
                pass
    with store.scan_lock(path):  # released
        pass


def test_history_lists_ports_per_scan(db):
    _, conn = db
    _add(conn)
    _save(conn, [AssetStatus("203.0.113.10", STATE_OBSERVED)], [_host()])
    _save(conn, [AssetStatus("203.0.113.10", STATE_NO_DATA)])
    rows = store.history(conn, "203.0.113.10")
    assert [(r["state"], r["ports"]) for r in rows] == [("no_data", None), ("observed", "443/tcp")]


# -- retention, purge ----------------------------------------------------------


def test_prune_removes_old_scans_but_keeps_newest(db):
    _, conn = db
    _add(conn)
    old = _save(conn, [AssetStatus("203.0.113.10", STATE_OBSERVED)], [_host()], started=NOW)
    assert store.prune(conn, 30, now=NOW + timedelta(days=400)) == 0  # only scan = newest
    new = _save(conn, [AssetStatus("203.0.113.10", STATE_NO_DATA)], started=NOW)
    assert store.prune(conn, 30, now=NOW + timedelta(days=400)) == 1
    assert [s["id"] for s in store.list_scans(conn)] == [new]
    assert conn.execute("SELECT count(*) FROM observations").fetchone()[0] == 0
    assert store.load_scan(conn, old) is None
    with pytest.raises(store.StoreError):
        store.prune(conn, 0)


def test_purge_removes_every_trace_from_the_file(db):
    path, conn = db
    _add(conn, "203.0.113.77", label="purge-me-label")
    _add(conn, "203.0.113.10")
    _save(
        conn,
        [AssetStatus("203.0.113.77", STATE_OBSERVED), AssetStatus("203.0.113.10", STATE_NO_DATA)],
        [_host("203.0.113.77")],
    )
    store.remove_asset(conn, "203.0.113.77", purge=True)
    conn.close()

    raw = path.read_bytes()
    assert b"203.0.113.77" not in raw
    assert b"purge-me-label" not in raw
    with closing(store.open_db(path)) as reopened:
        assert [a.address for a in store.list_assets(reopened, include_deleted=True)] == [
            "203.0.113.10"
        ]


# -- backup / restore ----------------------------------------------------------


def test_backup_restore_round_trip(db, tmp_path):
    path, conn = db
    _add(conn, "203.0.113.10")
    backup = store.backup(conn, tmp_path / "b.db")
    assert _mode(backup) == 0o600
    with pytest.raises(store.StoreError, match="exists"):
        store.backup(conn, backup)

    _add(conn, "203.0.113.11")  # change after backup
    conn.close()
    previous = store.restore(backup, path)

    assert previous is not None and previous.exists()
    with closing(store.open_db(path)) as restored:
        assert [a.address for a in store.list_assets(restored)] == ["203.0.113.10"]
    assert _mode(path) == 0o600


@pytest.mark.parametrize("kind", ["corrupt", "newer", "synthetic", "empty", "missing"])
def test_restore_refuses_bad_backups_and_leaves_live_db_untouched(db, tmp_path, kind):
    path, conn = db
    _add(conn)
    conn.close()
    before = path.read_bytes()
    src = tmp_path / f"{kind}.db"
    if kind == "corrupt":
        src.write_bytes(b"garbage" * 1000)
    elif kind == "empty":
        sqlite3.connect(src).close()
    elif kind != "missing":
        with closing(sqlite3.connect(src)) as other, closing(sqlite3.connect(path)) as live:
            live.backup(other)
            if kind == "newer":
                other.execute(f"PRAGMA user_version = {store.SCHEMA_VERSION + 5}")
            else:
                other.execute("UPDATE meta SET value='synthetic' WHERE key='dataset'")
                other.commit()

    with pytest.raises(store.StoreError):
        store.restore(src, path)
    assert path.read_bytes() == before


# -- release-candidate acceptance: locking, permissions, attestation ------------


def test_platform_without_file_locking_fails_safely(db, monkeypatch):
    path, _ = db
    monkeypatch.setattr(store, "fcntl", None)
    with pytest.raises(store.StoreError, match="not supported on this platform.*without --db"):
        with store.scan_lock(path):
            pytest.fail("must not run unlocked")


def test_preexisting_loose_lock_file_is_tightened(db):
    path, _ = db
    lock = path.with_name(path.name + ".lock")
    lock.touch(mode=0o644)
    lock.chmod(0o644)
    with store.scan_lock(path):
        assert _mode(lock) == 0o600


def test_every_file_the_store_creates_is_private(db, tmp_path):
    path, conn = db
    _add(conn)
    _save(conn, [AssetStatus("203.0.113.10", STATE_OBSERVED)], [_host()])
    store.backup(conn, path.parent / "manual.bak")
    with store.scan_lock(path):
        pass
    conn.close()
    store.restore(path.parent / "manual.bak", path)
    with closing(store.open_db(path)) as again:
        store.prune(again, 1, now=NOW + timedelta(days=30))

    assert _mode(path.parent) == 0o700
    files = list(path.parent.iterdir())
    assert {f.name for f in files} >= {"sentinel.db", "sentinel.db.lock", "manual.bak"}
    assert {f.name: _mode(f) for f in files} == {f.name: 0o600 for f in files}


@pytest.mark.parametrize("by", ["Owner\x1b[2J", "a\nb", "x" * 201])
def test_attestation_rejects_control_characters_and_overlong_text(db, by):
    _, conn = db
    with pytest.raises(store.StoreError, match="authorized_by"):
        _add(conn, by=by)


def test_attestation_stays_with_its_canonical_asset(db):
    _, conn = db
    _add(conn, "2001:db8::10", family=6, by="Owner A")
    _add(conn, "203.0.113.10", by="Owner B")
    store.update_asset(conn, "2001:db8::10", label="renamed")
    by_address = {a.address: a.authorized_by for a in store.list_assets(conn)}
    assert by_address == {"2001:db8::10": "Owner A", "203.0.113.10": "Owner B"}

    store.remove_asset(conn, "203.0.113.10")
    restored = _add(conn, "203.0.113.10", by="Owner C")  # re-add needs a fresh attestation
    assert restored.authorized_by == "Owner C"
