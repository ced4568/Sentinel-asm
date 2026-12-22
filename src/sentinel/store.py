"""SQLite persistence for live inventory and scan history (stdlib sqlite3 only).

Guarantees:
- The database, its directory and backups are created owner-only (0600/0700).
- Schema changes are forward-only migrations tracked in `PRAGMA user_version`.
  Each runs in one transaction. An existing database is backed up to
  `<db>.pre-v<N>.bak` before it is migrated.
- A database written by a newer Sentinel, or not stamped `dataset=live`, is refused.
- Synthetic (demo) results are never persisted.
- A scan is saved atomically. A scan that never finished (crash, kill) stays
  `running` until the next scan marks it `interrupted`. Concurrent scans are
  prevented with an exclusive lock file.

See docs/Data.md for the schema, retention and backup procedures.
"""

from __future__ import annotations

import contextlib
import ipaddress
import json
import os
import sqlite3
from collections.abc import Iterator
from contextlib import closing
from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import Path

from sentinel import __version__, clock
from sentinel.findings import cve_findings, not_indexed_finding, scan_error_finding
from sentinel.models import (
    STATE_ERROR,
    STATE_NO_DATA,
    STATE_OBSERVED,
    Asset,
    AssetStatus,
    Finding,
    HostResult,
    ScanResult,
    ServiceBanner,
)

try:  # ponytail: POSIX lock only; Windows runs without scan locking.
    import fcntl
except ImportError:  # pragma: no cover
    fcntl = None  # type: ignore[assignment]

DATASET = "live"
MIN_SQLITE = (3, 37, 0)  # STRICT tables
MAX_ATTESTATION_CHARS = 200

MIGRATIONS: list[str] = [
    # 1 — v0.3.0
    """
    CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL) STRICT;
    INSERT INTO meta (key, value) VALUES ('dataset', 'live');

    CREATE TABLE assets (
      id INTEGER PRIMARY KEY,
      address TEXT NOT NULL UNIQUE,
      family INTEGER NOT NULL CHECK (family IN (4, 6)),
      label TEXT,
      authorized_by TEXT NOT NULL CHECK (length(trim(authorized_by)) > 0),
      authorized_at TEXT NOT NULL,
      scope_note TEXT,
      enabled INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0, 1)),
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL,
      deleted_at TEXT
    ) STRICT;

    CREATE TABLE scans (
      id INTEGER PRIMARY KEY,
      started_at TEXT NOT NULL,
      finished_at TEXT,
      status TEXT NOT NULL
        CHECK (status IN ('running', 'ok', 'partial', 'failed', 'interrupted')),
      provider TEXT NOT NULL,
      sentinel_version TEXT NOT NULL
    ) STRICT;

    CREATE TABLE asset_scan_status (
      scan_id INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
      asset_id INTEGER NOT NULL REFERENCES assets(id) ON DELETE CASCADE,
      state TEXT NOT NULL CHECK (state IN ('observed', 'no_data', 'error')),
      provider_last_update TEXT,
      hostnames TEXT NOT NULL DEFAULT '[]',
      org TEXT,
      error TEXT,
      PRIMARY KEY (scan_id, asset_id)
    ) STRICT;

    CREATE TABLE observations (
      id INTEGER PRIMARY KEY,
      scan_id INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
      asset_id INTEGER NOT NULL REFERENCES assets(id) ON DELETE CASCADE,
      port INTEGER NOT NULL CHECK (port BETWEEN 0 AND 65535),
      transport TEXT NOT NULL CHECK (transport IN ('tcp', 'udp')),
      product TEXT,
      version TEXT,
      cve_ids TEXT NOT NULL DEFAULT '[]',
      cvss TEXT NOT NULL DEFAULT '{}',
      provider_seen_at TEXT,
      evidence_sha256 TEXT,
      confidence TEXT NOT NULL DEFAULT 'provider_reported'
        CHECK (confidence IN ('provider_reported'))
    ) STRICT;
    CREATE INDEX observations_asset_scan ON observations (asset_id, scan_id);
    """,
    # 2 — v0.4.0: scope entries, certificates, policies, baselines, findings, exceptions
    """
    CREATE TABLE scope_entries (
      id INTEGER PRIMARY KEY,
      kind TEXT NOT NULL CHECK (kind IN ('cidr', 'host')),
      value TEXT NOT NULL UNIQUE,
      authorized_by TEXT NOT NULL CHECK (length(trim(authorized_by)) > 0),
      authorized_at TEXT NOT NULL,
      note TEXT,
      enabled INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0, 1)),
      created_at TEXT NOT NULL
    ) STRICT;
    ALTER TABLE assets ADD COLUMN scope_entry_id INTEGER
      REFERENCES scope_entries(id) ON DELETE SET NULL;

    ALTER TABLE observations ADD COLUMN cert_sha256 TEXT;
    ALTER TABLE observations ADD COLUMN cert_not_after TEXT;
    ALTER TABLE observations ADD COLUMN cert_subject TEXT;

    CREATE TABLE policies (
      id INTEGER PRIMARY KEY,
      asset_id INTEGER REFERENCES assets(id) ON DELETE CASCADE,
      version INTEGER NOT NULL,
      allowed TEXT NOT NULL,
      created_at TEXT NOT NULL,
      created_by TEXT NOT NULL CHECK (length(trim(created_by)) > 0),
      superseded_at TEXT
    ) STRICT;
    CREATE UNIQUE INDEX policies_current ON policies (coalesce(asset_id, 0))
      WHERE superseded_at IS NULL;

    CREATE TABLE baselines (
      asset_id INTEGER PRIMARY KEY REFERENCES assets(id) ON DELETE CASCADE,
      scan_id INTEGER REFERENCES scans(id) ON DELETE SET NULL,
      services TEXT NOT NULL,
      accepted_at TEXT NOT NULL,
      accepted_by TEXT NOT NULL CHECK (length(trim(accepted_by)) > 0)
    ) STRICT;

    CREATE TABLE findings (
      id INTEGER PRIMARY KEY,
      asset_id INTEGER NOT NULL REFERENCES assets(id) ON DELETE CASCADE,
      kind TEXT NOT NULL CHECK (kind IN ('unexpected_service', 'new_service', 'removed_service',
        'cve', 'cert_expiry', 'cert_change', 'unknown_state')),
      key TEXT NOT NULL,
      severity TEXT NOT NULL,
      state TEXT NOT NULL
        CHECK (state IN ('open', 'acknowledged', 'suppressed', 'resolved', 'reopened')),
      detail TEXT NOT NULL,
      first_seen_scan INTEGER REFERENCES scans(id) ON DELETE SET NULL,
      last_seen_scan INTEGER REFERENCES scans(id) ON DELETE SET NULL,
      resolved_scan INTEGER REFERENCES scans(id) ON DELETE SET NULL,
      observed_at TEXT,
      confidence TEXT NOT NULL DEFAULT 'provider_reported'
        CHECK (confidence IN ('provider_reported', 'provider_inferred', 'stale')),
      UNIQUE (asset_id, kind, key)
    ) STRICT;

    CREATE TABLE finding_events (
      id INTEGER PRIMARY KEY,
      finding_id INTEGER NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
      at TEXT NOT NULL,
      from_state TEXT,
      to_state TEXT NOT NULL,
      actor TEXT NOT NULL,
      reason TEXT
    ) STRICT;

    CREATE TABLE exceptions (
      id INTEGER PRIMARY KEY,
      asset_id INTEGER NOT NULL REFERENCES assets(id) ON DELETE CASCADE,
      kind TEXT NOT NULL,
      key TEXT NOT NULL,
      reason TEXT NOT NULL CHECK (length(trim(reason)) > 0),
      approved_by TEXT NOT NULL CHECK (length(trim(approved_by)) > 0),
      created_at TEXT NOT NULL,
      expires_at TEXT NOT NULL,
      revoked_at TEXT
    ) STRICT;
    """,
]
SCHEMA_VERSION = len(MIGRATIONS)


class StoreError(Exception):
    """Database missing, invalid, incompatible or a constraint was violated."""


@dataclass(frozen=True)
class AssetRow:
    id: int
    address: str
    family: int
    label: str | None
    authorized_by: str
    authorized_at: str
    scope_note: str | None
    enabled: bool
    deleted_at: str | None
    scope_entry_id: int | None = None


@dataclass(frozen=True)
class ScopeEntry:
    id: int
    kind: str  # cidr | host
    value: str
    authorized_by: str
    authorized_at: str
    note: str | None
    enabled: bool


def _now() -> str:
    return clock.now().isoformat(timespec="seconds")


def _iso(value: datetime | None) -> str | None:
    return value.isoformat() if value else None


def _dt(value: str | None) -> datetime | None:
    return datetime.fromisoformat(value) if value else None


def attestation(text: str, field: str) -> str:
    """Validate a self-declared actor/attestation/reason: printable, 1..200 chars."""
    text = (text or "").strip()
    if not text:
        raise StoreError(f"{field} is required")
    if len(text) > MAX_ATTESTATION_CHARS or not text.isprintable():
        raise StoreError(
            f"{field} must be printable text of at most {MAX_ATTESTATION_CHARS} characters"
        )
    return text


# -- files & connections -----------------------------------------------------


def _create_private_file(path: Path) -> None:
    """Create an empty 0600 file, plus a 0700 parent directory if missing."""
    if not path.parent.exists():
        path.parent.mkdir(mode=0o700, parents=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    os.close(fd)


def _connect(path: Path, *, readonly: bool) -> sqlite3.Connection:
    if sqlite3.sqlite_version_info < MIN_SQLITE:
        raise StoreError(f"SQLite {sqlite3.sqlite_version} is too old; 3.37+ is required")
    if readonly:
        uri = path.resolve().as_uri() + "?mode=ro"
        conn = sqlite3.connect(uri, uri=True, timeout=5, isolation_level=None)
    else:
        conn = sqlite3.connect(path, timeout=5, isolation_level=None)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    if not readonly:
        conn.execute("PRAGMA secure_delete = ON")
    return conn


@contextlib.contextmanager
def transaction(conn: sqlite3.Connection) -> Iterator[sqlite3.Connection]:
    conn.execute("BEGIN IMMEDIATE")
    try:
        yield conn
    except BaseException:
        conn.execute("ROLLBACK")
        raise
    conn.execute("COMMIT")


def _check_compatible(conn: sqlite3.Connection, path: Path) -> int:
    try:
        version = conn.execute("PRAGMA user_version").fetchone()[0]
        if version > SCHEMA_VERSION:
            raise StoreError(
                f"{path.name} uses schema v{version}; this Sentinel supports up to "
                f"v{SCHEMA_VERSION}. Upgrade Sentinel or restore an older backup."
            )
        if version > 0:
            row = conn.execute("SELECT value FROM meta WHERE key = 'dataset'").fetchone()
            if row is None or row[0] != DATASET:
                raise StoreError(f"{path.name} is not a Sentinel live database; refusing it")
    except sqlite3.DatabaseError as exc:
        raise StoreError(f"{path.name} is not a valid Sentinel database ({exc})") from None
    return int(version)


def open_db(
    path: str | Path, *, readonly: bool = False, create: bool = False
) -> sqlite3.Connection:
    """Open the live database, migrating it if needed (never when read-only)."""
    path = Path(path)
    if not path.exists():
        if not create or readonly:
            raise StoreError(f"database {path} not found; run `sentinel db init` first")
        _create_private_file(path)
    elif not readonly:
        os.chmod(path, 0o600)
    conn = _connect(path, readonly=readonly)
    try:
        version = _check_compatible(conn, path)
        if readonly:
            if version != SCHEMA_VERSION:
                raise StoreError(
                    f"{path.name} is at schema v{version}; run a `sentinel` CLI command "
                    "to migrate it"
                )
        else:
            _migrate(conn, path, version)
    except BaseException:
        conn.close()
        raise
    return conn


def _migrate(conn: sqlite3.Connection, path: Path, version: int) -> None:
    if version == SCHEMA_VERSION:
        return
    if version > 0:
        dest = path.with_name(f"{path.name}.pre-v{SCHEMA_VERSION}.bak")
        tmp = path.with_name(f".{dest.name}.tmp")
        backup(conn, tmp, overwrite=True)
        with closing(sqlite3.connect(tmp)) as copy:
            copied = copy.execute("PRAGMA user_version").fetchone()[0]
        if copied != version:  # another process migrated meanwhile: keep its backup
            tmp.unlink()
            version = _check_compatible(conn, path)
            if version == SCHEMA_VERSION:
                return
            raise StoreError(f"{path.name} changed during migration; retry")
        os.replace(tmp, dest)
    for target in range(version + 1, SCHEMA_VERSION + 1):
        # executescript would commit implicitly, so run statements in an explicit transaction.
        with transaction(conn):
            current = conn.execute("PRAGMA user_version").fetchone()[0]
            if current >= target:  # applied by a concurrent process under its write lock
                continue
            for statement in _split_sql(MIGRATIONS[target - 1]):
                conn.execute(statement)
            if target == 1:
                conn.execute(
                    "INSERT INTO meta (key, value) VALUES ('created_by_version', ?)",
                    (__version__,),
                )
            conn.execute(f"PRAGMA user_version = {target}")


def _split_sql(script: str) -> list[str]:
    # ponytail: migrations contain no semicolons inside literals; use sqlite3.complete_statement
    # if that ever changes.
    return [s.strip() for s in script.split(";") if s.strip()]


# -- backup / restore ----------------------------------------------------------


def backup(conn: sqlite3.Connection, dest: str | Path, *, overwrite: bool = False) -> Path:
    """Online-safe copy of `conn` to a new 0600 file, verified with integrity_check."""
    dest = Path(dest)
    if dest.exists():
        if not overwrite:
            raise StoreError(f"{dest} already exists; refusing to overwrite")
        dest.unlink()
    _create_private_file(dest)
    target = sqlite3.connect(dest)
    try:
        conn.backup(target)
        ok = target.execute("PRAGMA integrity_check").fetchone()[0]
    finally:
        target.close()
    if ok != "ok":
        raise StoreError(f"backup {dest} failed integrity check")
    return dest


def restore(src: str | Path, db_path: str | Path) -> Path | None:
    """Replace the live DB with a verified backup. Returns the previous DB's saved path.

    The source must pass integrity_check, be a live dataset and have a schema
    no newer than this version. The swap uses atomic os.replace. The previous
    database is kept as `<db>.pre-restore.bak`.
    """
    src, db_path = Path(src), Path(db_path)
    if not src.exists():
        raise StoreError(f"backup {src} not found")
    source = _connect(src, readonly=True)
    try:
        try:
            ok = source.execute("PRAGMA integrity_check").fetchone()[0]
        except sqlite3.DatabaseError as exc:
            raise StoreError(f"{src.name} is not a valid Sentinel database ({exc})") from None
        if ok != "ok":
            raise StoreError(f"{src.name} failed integrity check")
        if _check_compatible(source, src) == 0:
            raise StoreError(f"{src.name} is empty, not a Sentinel backup")
        tmp = db_path.with_name(f".{db_path.name}.restore-tmp")
        backup(source, tmp, overwrite=True)
    finally:
        source.close()
    previous = None
    with scan_lock(db_path):
        if db_path.exists():
            previous = db_path.with_name(f"{db_path.name}.pre-restore.bak")
            os.replace(db_path, previous)
        os.replace(tmp, db_path)
    return previous


@contextlib.contextmanager
def scan_lock(db_path: str | Path) -> Iterator[None]:
    """Exclusive, non-blocking lock so only one scan/restore runs per database."""
    db_path = Path(db_path)
    lock_path = db_path.with_name(f"{db_path.name}.lock")
    if not lock_path.parent.exists():
        lock_path.parent.mkdir(mode=0o700, parents=True)
    if fcntl is None:  # e.g. native Windows: refuse rather than run unlocked
        raise StoreError(
            "database scans and restores need POSIX file locking, which is not supported on "
            "this platform yet. Run under Linux, macOS, WSL or the Docker image, or scan "
            "without --db (report-only)."
        )
    fd = os.open(lock_path, os.O_RDWR | os.O_CREAT, 0o600)
    try:
        os.fchmod(fd, 0o600)  # an existing lock file may have looser permissions
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise StoreError("another scan or restore is running on this database") from None
        yield
    finally:
        os.close(fd)


# -- assets --------------------------------------------------------------------


def _asset(row: sqlite3.Row) -> AssetRow:
    return AssetRow(
        id=row["id"],
        address=row["address"],
        family=row["family"],
        label=row["label"],
        authorized_by=row["authorized_by"],
        authorized_at=row["authorized_at"],
        scope_note=row["scope_note"],
        enabled=bool(row["enabled"]),
        deleted_at=row["deleted_at"],
        scope_entry_id=row["scope_entry_id"],
    )


def get_asset(conn: sqlite3.Connection, address: str) -> AssetRow | None:
    row = conn.execute("SELECT * FROM assets WHERE address = ?", (address,)).fetchone()
    return _asset(row) if row else None


def add_asset(
    conn: sqlite3.Connection,
    address: str,
    family: int,
    *,
    authorized_by: str,
    label: str | None = None,
    note: str | None = None,
) -> AssetRow:
    """Add an asset (address already validated by sentinel.scope).

    `authorized_by` is a self-declared attestation recorded for audit; Sentinel
    cannot verify ownership. Re-adding a soft-deleted asset requires a new one.
    """
    authorized_by = attestation(authorized_by, "authorized_by")
    now = _now()
    existing = get_asset(conn, address)
    with transaction(conn):
        if existing and existing.deleted_at is None:
            raise StoreError(f"{address} is already in the inventory")
        if existing:
            conn.execute(
                "UPDATE assets SET deleted_at = NULL, enabled = 1, authorized_by = ?,"
                " authorized_at = ?, label = ?, scope_note = ?, updated_at = ? WHERE id = ?",
                (authorized_by, now, label, note, now, existing.id),
            )
        else:
            conn.execute(
                "INSERT INTO assets (address, family, label, authorized_by, authorized_at,"
                " scope_note, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (address, family, label, authorized_by, now, note, now, now),
            )
    asset = get_asset(conn, address)
    assert asset is not None
    return asset


def update_asset(
    conn: sqlite3.Connection,
    address: str,
    *,
    label: str | None = None,
    note: str | None = None,
    enabled: bool | None = None,
) -> AssetRow:
    asset = get_asset(conn, address)
    if asset is None or asset.deleted_at:
        raise StoreError(f"{address} is not in the inventory")
    with transaction(conn):
        conn.execute(
            "UPDATE assets SET label = COALESCE(?, label), scope_note = COALESCE(?, scope_note),"
            " enabled = COALESCE(?, enabled), updated_at = ? WHERE id = ?",
            (label, note, None if enabled is None else int(enabled), _now(), asset.id),
        )
    updated = get_asset(conn, address)
    assert updated is not None
    return updated


def list_assets(conn: sqlite3.Connection, *, include_deleted: bool = False) -> list[AssetRow]:
    sql = "SELECT * FROM assets"
    if not include_deleted:
        sql += " WHERE deleted_at IS NULL"
    return [_asset(r) for r in conn.execute(sql + " ORDER BY address")]


def remove_asset(conn: sqlite3.Connection, address: str, *, purge: bool = False) -> None:
    """Soft-delete (keep history) or purge (delete asset and all its history, then VACUUM)."""
    asset = get_asset(conn, address)
    if asset is None or (asset.deleted_at and not purge):
        raise StoreError(f"{address} is not in the inventory")
    with transaction(conn):
        if purge:
            conn.execute("DELETE FROM assets WHERE id = ?", (asset.id,))
        else:
            now = _now()
            conn.execute(
                "UPDATE assets SET deleted_at = ?, enabled = 0, updated_at = ? WHERE id = ?",
                (now, now, asset.id),
            )
    if purge:
        conn.execute("VACUUM")


# -- scope entries (authorized CIDR blocks and hostnames) -------------------------


def _entry(row: sqlite3.Row) -> ScopeEntry:
    return ScopeEntry(
        id=row["id"],
        kind=row["kind"],
        value=row["value"],
        authorized_by=row["authorized_by"],
        authorized_at=row["authorized_at"],
        note=row["note"],
        enabled=bool(row["enabled"]),
    )


def add_scope_entry(
    conn: sqlite3.Connection, kind: str, value: str, *, authorized_by: str, note: str | None = None
) -> ScopeEntry:
    """Record an authorized CIDR block or hostname (value already validated by sentinel.scope)."""
    authorized_by = attestation(authorized_by, "authorized_by")
    now = _now()
    try:
        with transaction(conn):
            cur = conn.execute(
                "INSERT INTO scope_entries (kind, value, authorized_by, authorized_at, note,"
                " created_at) VALUES (?, ?, ?, ?, ?, ?)",
                (kind, value, authorized_by, now, note, now),
            )
    except sqlite3.IntegrityError:
        raise StoreError(f"{value} is already a scope entry") from None
    row = conn.execute("SELECT * FROM scope_entries WHERE id = ?", (cur.lastrowid,)).fetchone()
    return _entry(row)


def list_scope_entries(conn: sqlite3.Connection, *, enabled_only: bool = False) -> list[ScopeEntry]:
    sql = "SELECT * FROM scope_entries" + (" WHERE enabled = 1" if enabled_only else "")
    return [_entry(r) for r in conn.execute(sql + " ORDER BY kind, value")]


def get_scope_entry(conn: sqlite3.Connection, entry_id: int) -> ScopeEntry:
    row = conn.execute("SELECT * FROM scope_entries WHERE id = ?", (entry_id,)).fetchone()
    if row is None:
        raise StoreError(f"scope entry #{entry_id} not found")
    return _entry(row)


def set_scope_entry_enabled(conn: sqlite3.Connection, entry_id: int, enabled: bool) -> ScopeEntry:
    """Pause or resume a scope entry. Its derived assets and their history are untouched.

    While disabled, its hostname is not resolved and its derived assets are not looked
    up. Re-enabling never restores assets a person removed or disabled individually.
    """
    get_scope_entry(conn, entry_id)
    with transaction(conn):
        conn.execute("UPDATE scope_entries SET enabled = ? WHERE id = ?", (int(enabled), entry_id))
    return get_scope_entry(conn, entry_id)


def derived_asset_count(conn: sqlite3.Connection, entry_id: int) -> int:
    """Live (not removed) assets created by a scope entry."""
    row = conn.execute(
        "SELECT count(*) FROM assets WHERE scope_entry_id = ? AND deleted_at IS NULL",
        (entry_id,),
    ).fetchone()
    return int(row[0])


def remove_scope_entry(conn: sqlite3.Connection, entry_id: int) -> int:
    """Delete a scope entry and soft-delete the assets it created. Returns that count.

    An asset another CIDR entry also covers is handed to that entry instead, so
    removing one of two overlapping blocks does not silently end coverage.
    """
    get_scope_entry(conn, entry_id)
    others = [
        (e.id, ipaddress.ip_network(e.value))
        for e in list_scope_entries(conn)
        if e.kind == "cidr" and e.id != entry_id
    ]
    now = _now()
    removed = 0
    with transaction(conn):
        rows = conn.execute(
            "SELECT id, address FROM assets WHERE scope_entry_id = ? AND deleted_at IS NULL",
            (entry_id,),
        ).fetchall()
        for row in rows:
            ip = ipaddress.ip_address(row["address"])
            heir = next(
                (oid for oid, net in others if ip.version == net.version and ip in net), None
            )
            if heir is not None:
                conn.execute(
                    "UPDATE assets SET scope_entry_id = ?, scope_note = ?, updated_at = ?"
                    " WHERE id = ?",
                    (heir, f"via scope entry #{heir}", now, row["id"]),
                )
                continue
            conn.execute(
                "UPDATE assets SET deleted_at = ?, enabled = 0, updated_at = ? WHERE id = ?",
                (now, now, row["id"]),
            )
            removed += 1
        conn.execute("DELETE FROM scope_entries WHERE id = ?", (entry_id,))
    return removed


def ensure_derived_asset(
    conn: sqlite3.Connection, address: str, family: int, entry: ScopeEntry
) -> AssetRow | None:
    """Inventory row for an address expanded from a CIDR entry.

    Returns the asset to scan, or None when the address was removed or disabled
    (a person's removal always wins over expansion). Attestation comes from the entry.
    """
    existing = get_asset(conn, address)
    if existing is not None:
        return existing if existing.enabled and existing.deleted_at is None else None
    now = _now()
    with transaction(conn):
        conn.execute(
            "INSERT INTO assets (address, family, authorized_by, authorized_at, scope_note,"
            " scope_entry_id, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (
                address,
                family,
                entry.authorized_by,
                entry.authorized_at,
                f"via scope entry #{entry.id} ({entry.value})",
                entry.id,
                now,
                now,
            ),
        )
    return get_asset(conn, address)


# -- scans ---------------------------------------------------------------------


def begin_scan(conn: sqlite3.Connection, provider: str, started_at: datetime) -> int:
    """Record a running scan. Call under scan_lock(). Marks abandoned scans interrupted."""
    with transaction(conn):
        conn.execute(
            "UPDATE scans SET status = 'interrupted', finished_at = ? WHERE status = 'running'",
            (_now(),),
        )
        cur = conn.execute(
            "INSERT INTO scans (started_at, status, provider, sentinel_version)"
            " VALUES (?, 'running', ?, ?)",
            (_iso(started_at), provider, __version__),
        )
    assert cur.lastrowid is not None
    return cur.lastrowid


def save_scan(conn: sqlite3.Connection, scan_id: int, result: ScanResult) -> str:
    """Atomically store every asset's status and observations and finish the scan."""
    if result.synthetic:
        raise StoreError("refusing to persist synthetic (demo) data into a live database")
    hosts = {h.ip: h for h in result.hosts}
    states = [s.state for s in result.statuses]
    status = "ok" if all(s != STATE_ERROR for s in states) else "partial"
    if states and all(s == STATE_ERROR for s in states):
        status = "failed"
    with transaction(conn):
        for st in result.statuses:
            asset = get_asset(conn, st.asset)
            if asset is None:
                continue  # ad-hoc target outside the inventory: report-only
            host = hosts.get(st.asset)
            conn.execute(
                "INSERT INTO asset_scan_status (scan_id, asset_id, state, provider_last_update,"
                " hostnames, org, error) VALUES (?, ?, ?, ?, ?, ?, ?)",
                (
                    scan_id,
                    asset.id,
                    st.state,
                    _iso(st.provider_last_update),
                    json.dumps(host.hostnames if host else []),
                    host.org if host else None,
                    st.error,
                ),
            )
            for svc in host.services if host and st.state == STATE_OBSERVED else []:
                conn.execute(
                    "INSERT INTO observations (scan_id, asset_id, port, transport, product,"
                    " version, cve_ids, cvss, provider_seen_at, evidence_sha256, cert_sha256,"
                    " cert_not_after, cert_subject) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    (
                        scan_id,
                        asset.id,
                        svc.port,
                        svc.transport,
                        svc.product,
                        svc.version,
                        json.dumps(svc.cve_ids),
                        json.dumps(svc.cvss),
                        _iso(svc.seen_at),
                        svc.evidence_sha256,
                        svc.cert_sha256,
                        _iso(svc.cert_not_after),
                        svc.cert_subject,
                    ),
                )
        conn.execute(
            "UPDATE scans SET status = ?, finished_at = ? WHERE id = ?",
            (status, _iso(result.finished_at), scan_id),
        )
    return status


def fail_scan(conn: sqlite3.Connection, scan_id: int) -> None:
    with transaction(conn):
        conn.execute(
            "UPDATE scans SET status = 'failed', finished_at = ? WHERE id = ?", (_now(), scan_id)
        )


def list_scans(conn: sqlite3.Connection, limit: int = 20) -> list[sqlite3.Row]:
    return conn.execute(
        "SELECT s.*, (SELECT count(*) FROM asset_scan_status a WHERE a.scan_id = s.id) AS assets"
        " FROM scans s ORDER BY s.id DESC LIMIT ?",
        (limit,),
    ).fetchall()


def latest_scan_id(conn: sqlite3.Connection) -> int | None:
    row = conn.execute(
        "SELECT id FROM scans WHERE status IN ('ok', 'partial', 'failed') ORDER BY id DESC LIMIT 1"
    ).fetchone()
    return row[0] if row else None


def load_scan(conn: sqlite3.Connection, scan_id: int) -> ScanResult | None:
    """Rebuild a ScanResult from storage (findings are derived, not stored)."""
    scan = conn.execute("SELECT * FROM scans WHERE id = ?", (scan_id,)).fetchone()
    if scan is None:
        return None
    statuses: list[AssetStatus] = []
    hosts: list[HostResult] = []
    findings: list[Finding] = []
    rows = conn.execute(
        "SELECT st.*, a.address FROM asset_scan_status st JOIN assets a ON a.id = st.asset_id"
        " WHERE st.scan_id = ? ORDER BY a.address",
        (scan_id,),
    ).fetchall()
    for row in rows:
        status = AssetStatus(
            asset=row["address"],
            state=row["state"],
            provider_last_update=_dt(row["provider_last_update"]),
            error=row["error"],
        )
        statuses.append(status)
        if status.state == STATE_OBSERVED:
            services = [
                ServiceBanner(
                    port=o["port"],
                    transport=o["transport"],
                    product=o["product"],
                    version=o["version"],
                    cve_ids=json.loads(o["cve_ids"]),
                    cvss=json.loads(o["cvss"]),
                    seen_at=_dt(o["provider_seen_at"]),
                    evidence_sha256=o["evidence_sha256"],
                    cert_sha256=o["cert_sha256"],
                    cert_not_after=_dt(o["cert_not_after"]),
                    cert_subject=o["cert_subject"],
                )
                for o in conn.execute(
                    "SELECT * FROM observations WHERE scan_id = ? AND asset_id = ? ORDER BY port",
                    (scan_id, row["asset_id"]),
                )
            ]
            host = HostResult(
                ip=row["address"],
                hostnames=json.loads(row["hostnames"]),
                org=row["org"],
                services=services,
                last_update=status.provider_last_update,
            )
            hosts.append(host)
            findings.extend(cve_findings(host.ip, host))
        elif status.state == STATE_NO_DATA:
            findings.append(not_indexed_finding(status.asset))
        else:
            findings.append(scan_error_finding(status.asset, status.error or "lookup failed"))
    started = _dt(scan["started_at"])
    assert started is not None
    return ScanResult(
        started_at=started,
        finished_at=_dt(scan["finished_at"]) or started,
        assets=[Asset(target=s.asset) for s in statuses],
        hosts=hosts,
        findings=findings,
        statuses=statuses,
        provider=scan["provider"],
    )


def history(conn: sqlite3.Connection, address: str | None = None, limit: int = 20) -> list[dict]:
    """Per-scan, per-asset state with observed ports, newest first."""
    sql = (
        "SELECT s.id AS scan_id, s.started_at, s.status, a.address, st.state,"
        " st.provider_last_update,"
        " (SELECT group_concat(port || '/' || transport, ', ') FROM"
        "   (SELECT port, transport FROM observations o"
        "    WHERE o.scan_id = st.scan_id AND o.asset_id = st.asset_id ORDER BY port)) AS ports"
        " FROM asset_scan_status st JOIN scans s ON s.id = st.scan_id"
        " JOIN assets a ON a.id = st.asset_id"
    )
    params: list[object] = []
    if address:
        sql += " WHERE a.address = ?"
        params.append(address)
    sql += " ORDER BY s.id DESC, a.address LIMIT ?"
    params.append(limit)
    return [dict(r) for r in conn.execute(sql, params)]


def prune(conn: sqlite3.Connection, retention_days: int, now: datetime | None = None) -> int:
    """Delete scans that started more than `retention_days` ago, always keeping the newest."""
    if retention_days < 1:
        raise StoreError("retention_days must be at least 1")
    cutoff = (now or clock.now()) - timedelta(days=retention_days)
    with transaction(conn):
        cur = conn.execute(
            "DELETE FROM scans WHERE started_at < ? AND id != (SELECT max(id) FROM scans)",
            (cutoff.isoformat(),),
        )
    if cur.rowcount:
        conn.execute("VACUUM")
    return cur.rowcount
