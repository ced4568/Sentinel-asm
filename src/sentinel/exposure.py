"""Exposure intelligence (v0.4.0): policies, baselines, change detection, finding lifecycle.

Rules that every function here keeps:
- Only a fresh OBSERVED lookup is evidence. `no_data`, `error` and stale data
  produce an `unknown_state` finding and never resolve or change anything else:
  missing data is not proof that an asset is secure.
- Baselines and policies are explicit human acts (`accepted_by` / `created_by`).
- Exceptions always expire (at most MAX_EXCEPTION_DAYS) and suppress exactly one
  (asset, kind, key). An expired or revoked exception reopens its finding.
- Every finding state change is written to `finding_events`.
"""

from __future__ import annotations

import json
import re
import sqlite3
from dataclasses import dataclass, field
from datetime import datetime, timedelta

from sentinel import clock
from sentinel.findings import cvss_severity, is_stale
from sentinel.models import STATE_NO_DATA, STATE_OBSERVED
from sentinel.store import StoreError, _dt, _iso, _now, attestation, transaction

MAX_EXCEPTION_DAYS = 365
DEFAULT_CERT_WARN_DAYS = 21
# Provider timestamps later than this past "now" are not evidence of freshness.
FUTURE_SKEW = timedelta(days=1)
ACTIVE_STATES = ("open", "acknowledged", "reopened", "suppressed")
FINDING_KINDS = (
    "unexpected_service",
    "new_service",
    "removed_service",
    "cve",
    "cert_expiry",
    "cert_change",
    "unknown_state",
)
_PORT_SPEC = re.compile(r"^(\d{1,5})(?:/(tcp|udp))?$")


def parse_port_spec(raw: str) -> str:
    """'443' or '443/tcp' -> '443/tcp'. Raises StoreError on anything else."""
    m = _PORT_SPEC.match((raw or "").strip().lower())
    if not m or int(m.group(1)) > 65535:
        raise StoreError(f"{raw!r}: expected PORT or PORT/tcp|udp (0-65535)")
    return f"{int(m.group(1))}/{m.group(2) or 'tcp'}"


# -- policies & baselines --------------------------------------------------------


def set_policy(
    conn: sqlite3.Connection, asset_id: int | None, allowed: list[str], *, created_by: str
) -> int:
    """Replace the current policy (asset_id None = default). Returns the new version."""
    created_by = attestation(created_by, "created_by")
    ports = sorted({parse_port_spec(p) for p in allowed}, key=_port_sort)
    where = "asset_id IS ?" if asset_id is None else "asset_id = ?"
    now = _now()
    with transaction(conn):
        row = conn.execute(
            f"SELECT max(version) FROM policies WHERE {where}", (asset_id,)
        ).fetchone()
        version = (row[0] or 0) + 1
        conn.execute(
            f"UPDATE policies SET superseded_at = ? WHERE {where} AND superseded_at IS NULL",
            (now, asset_id),
        )
        conn.execute(
            "INSERT INTO policies (asset_id, version, allowed, created_at, created_by)"
            " VALUES (?, ?, ?, ?, ?)",
            (asset_id, version, json.dumps(ports), now, created_by),
        )
    return version


def current_policy(conn: sqlite3.Connection, asset_id: int) -> tuple[str, set[str]] | None:
    """(source, allowed ports) from the asset policy, else the default; None if neither exists."""
    for source, where, param in (
        ("asset", "asset_id = ?", asset_id),
        ("default", "asset_id IS ?", None),
    ):
        row = conn.execute(
            f"SELECT version, allowed FROM policies WHERE {where} AND superseded_at IS NULL",
            (param,),
        ).fetchone()
        if row:
            return f"{source} v{row['version']}", set(json.loads(row["allowed"]))
    return None


def accept_baseline(
    conn: sqlite3.Connection,
    asset_id: int,
    scan_id: int,
    *,
    accepted_by: str,
    stale_after_days: int,
) -> list[str]:
    """Accept the services observed in `scan_id` as the asset's baseline.

    Refused unless that scan's result was a usable (fresh, timestamped) observation:
    unknown or stale data cannot become a baseline.
    """
    accepted_by = attestation(accepted_by, "accepted_by")
    row = conn.execute(
        "SELECT st.state, st.provider_last_update, s.started_at FROM asset_scan_status st"
        " JOIN scans s ON s.id = st.scan_id WHERE st.scan_id = ? AND st.asset_id = ?",
        (scan_id, asset_id),
    ).fetchone()
    if row is None:
        raise StoreError(f"scan #{scan_id} has no result for this asset")
    started = _dt(row["started_at"])
    assert started is not None
    reason = unusable_reason(row["state"], row["provider_last_update"], started, stale_after_days)
    if reason is not None:
        raise StoreError(
            f"scan #{scan_id} is not a usable observation of this asset ({reason}); "
            "unknown or stale data cannot become a baseline"
        )
    services = sorted(_scan_services(conn, scan_id, asset_id), key=_port_sort)
    with transaction(conn):
        conn.execute(
            "INSERT OR REPLACE INTO baselines (asset_id, scan_id, services, accepted_at,"
            " accepted_by) VALUES (?, ?, ?, ?, ?)",
            (asset_id, scan_id, json.dumps(services), _now(), accepted_by),
        )
    return services


def get_baseline(conn: sqlite3.Connection, asset_id: int) -> sqlite3.Row | None:
    return conn.execute("SELECT * FROM baselines WHERE asset_id = ?", (asset_id,)).fetchone()


def unusable_reason(
    state: str, provider_last_update: str | None, at: datetime, stale_after_days: int
) -> str | None:
    """Why a lookup is not evidence at time `at`, or None if it is a usable observation.

    Usable means OBSERVED, with a provider timestamp, no older than `stale_after_days`
    and not more than FUTURE_SKEW in the future.
    A missing timestamp is unknown age, never fresh.
    """
    if state == STATE_NO_DATA:
        return "not indexed by the provider"
    if state != STATE_OBSERVED:
        return "lookup failed"
    last_update = _dt(provider_last_update)
    if last_update is None:
        return "provider gave no last-update time (age unknown)"
    if last_update > at + FUTURE_SKEW:
        return "provider timestamp is in the future (clock skew or bad data; age unknown)"
    if is_stale(last_update, at, stale_after_days):
        return f"provider data older than {stale_after_days} days (STALE)"
    return None


def last_observed_scan(
    conn: sqlite3.Connection,
    asset_id: int,
    *,
    stale_after_days: int,
    before: int | None = None,
) -> int | None:
    """Newest scan whose result for the asset was usable (fresh) when that scan ran."""
    sql = (
        "SELECT st.scan_id, st.provider_last_update, s.started_at FROM asset_scan_status st"
        " JOIN scans s ON s.id = st.scan_id WHERE st.asset_id = ? AND st.state = 'observed'"
    )
    params: list[object] = [asset_id]
    if before is not None:
        sql += " AND st.scan_id < ?"
        params.append(before)
    # ponytail: linear walk over this asset's history; bounded by retention_days.
    for row in conn.execute(sql + " ORDER BY st.scan_id DESC", params):
        started = _dt(row["started_at"])
        assert started is not None
        if (
            unusable_reason(STATE_OBSERVED, row["provider_last_update"], started, stale_after_days)
            is None
        ):
            return int(row["scan_id"])
    return None


# -- exceptions -------------------------------------------------------------------


def add_exception(
    conn: sqlite3.Connection,
    asset_id: int,
    kind: str,
    key: str,
    *,
    reason: str,
    approved_by: str,
    days: int,
    now: datetime | None = None,
) -> int:
    if kind not in FINDING_KINDS or kind == "unknown_state":
        raise StoreError(f"{kind!r}: not a finding kind that can be excepted")
    if not 1 <= days <= MAX_EXCEPTION_DAYS:
        raise StoreError(f"exceptions must expire within 1..{MAX_EXCEPTION_DAYS} days")
    reason = attestation(reason, "reason")
    approved_by = attestation(approved_by, "approved_by")
    key = attestation(key, "key")
    now = now or clock.now()
    with transaction(conn):
        cur = conn.execute(
            "INSERT INTO exceptions (asset_id, kind, key, reason, approved_by, created_at,"
            " expires_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
            (asset_id, kind, key, reason, approved_by, _iso(now), _iso(now + timedelta(days=days))),
        )
    assert cur.lastrowid is not None
    return cur.lastrowid


def revoke_exception(conn: sqlite3.Connection, exception_id: int) -> None:
    with transaction(conn):
        cur = conn.execute(
            "UPDATE exceptions SET revoked_at = ? WHERE id = ? AND revoked_at IS NULL",
            (_now(), exception_id),
        )
    if not cur.rowcount:
        raise StoreError(f"exception #{exception_id} not found or already revoked")


def list_exceptions(conn: sqlite3.Connection) -> list[sqlite3.Row]:
    return conn.execute(
        "SELECT e.*, a.address FROM exceptions e JOIN assets a ON a.id = e.asset_id ORDER BY e.id"
    ).fetchall()


def _active_exceptions(conn: sqlite3.Connection, asset_id: int, now: datetime) -> set[tuple]:
    rows = conn.execute(
        "SELECT kind, key, expires_at FROM exceptions WHERE asset_id = ? AND revoked_at IS NULL",
        (asset_id,),
    )
    return {(r["kind"], r["key"]) for r in rows if (_dt(r["expires_at"]) or now) > now}


# -- change detection -----------------------------------------------------------------


@dataclass
class ServiceDiff:
    """Changes between two OBSERVED lookups of one asset."""

    previous_scan: int
    added: list[str] = field(default_factory=list)
    removed: list[str] = field(default_factory=list)
    changed: list[str] = field(default_factory=list)  # product/version or certificate changed

    @property
    def empty(self) -> bool:
        return not (self.added or self.removed or self.changed)


def _port_sort(spec: str) -> tuple[int, str]:
    port, _, transport = spec.partition("/")
    return int(port), transport


def _scan_services(conn: sqlite3.Connection, scan_id: int, asset_id: int) -> dict[str, dict]:
    rows = conn.execute(
        "SELECT * FROM observations WHERE scan_id = ? AND asset_id = ?", (scan_id, asset_id)
    )
    return {f"{r['port']}/{r['transport']}": dict(r) for r in rows}


def diff_services(prev: dict[str, dict], curr: dict[str, dict], previous_scan: int) -> ServiceDiff:
    diff = ServiceDiff(previous_scan=previous_scan)
    diff.added = sorted(set(curr) - set(prev), key=_port_sort)
    diff.removed = sorted(set(prev) - set(curr), key=_port_sort)
    for spec in sorted(set(prev) & set(curr), key=_port_sort):
        before, after = prev[spec], curr[spec]
        fields = ("product", "version", "cert_sha256")
        if any(before.get(f) != after.get(f) for f in fields):
            diff.changed.append(spec)
    return diff


# -- evaluation ---------------------------------------------------------------------


@dataclass
class Candidate:
    severity: str
    detail: str
    observed_at: str | None = None


@dataclass
class ExposureSummary:
    """What a scan's evaluation found, for reports. Addresses are keys."""

    findings: list[dict] = field(default_factory=list)  # active findings for scanned assets
    changes: dict[str, ServiceDiff | None] = field(default_factory=dict)  # None = no comparison
    unknown: dict[str, str] = field(default_factory=dict)  # address -> reason


def _candidates(
    conn: sqlite3.Connection,
    scan_id: int,
    asset_id: int,
    services: dict[str, dict],
    now: datetime,
    cert_warn_days: int | None,
    prev_scan: int | None,
) -> dict[tuple[str, str], Candidate]:
    out: dict[tuple[str, str], Candidate] = {}
    policy = current_policy(conn, asset_id)
    baseline_row = get_baseline(conn, asset_id)
    baseline = set(json.loads(baseline_row["services"])) if baseline_row else None
    prev = _scan_services(conn, prev_scan, asset_id) if prev_scan else {}

    for spec, svc in sorted(services.items(), key=lambda kv: _port_sort(kv[0])):
        seen = svc["provider_seen_at"]
        product = " ".join(x for x in (svc["product"], svc["version"]) if x) or "unidentified"
        outside = policy is not None and spec not in policy[1]
        if outside:
            assert policy is not None
            out[("unexpected_service", spec)] = Candidate(
                "high", f"{spec} ({product}) is not allowed by the {policy[0]} policy", seen
            )
        if baseline is not None and spec not in baseline:
            severity = "high" if outside else ("info" if policy else "medium")
            out[("new_service", spec)] = Candidate(
                severity, f"{spec} ({product}) newly observed; not in the accepted baseline", seen
            )
        cvss = json.loads(svc["cvss"])
        for cve in json.loads(svc["cve_ids"]):
            score = cvss.get(cve)
            severity = cvss_severity(score) if score is not None else "unknown"
            note = f"CVSS {score:.1f}" if score is not None else "CVSS unavailable"
            out[("cve", f"{spec}:{cve}")] = Candidate(
                severity, f"{spec}: {cve} (provider-tagged, unverified; {note})", seen
            )
        not_after = _dt(svc["cert_not_after"])
        warn = timedelta(days=cert_warn_days) if cert_warn_days is not None else None
        if not_after is not None and warn is not None and not_after - now <= warn:
            days = (not_after - now).days
            severity = "high" if days <= 7 else "medium"
            text = "expired" if not_after <= now else f"expires in {days} day(s)"
            out[("cert_expiry", spec)] = Candidate(
                severity,
                f"{spec}: provider-observed certificate {text} ({not_after:%Y-%m-%d})",
                seen,
            )
        old_cert = prev.get(spec, {}).get("cert_sha256")
        if old_cert and svc["cert_sha256"] and old_cert != svc["cert_sha256"]:
            out[("cert_change", f"{spec}:{svc['cert_sha256'][:16]}")] = Candidate(
                "info", f"{spec}: certificate changed since scan #{prev_scan}", seen
            )
    for spec in sorted((baseline or set()) - set(services), key=_port_sort):
        out[("removed_service", spec)] = Candidate(
            "info", f"{spec} in the accepted baseline is no longer observed"
        )
    return out


def _transition(
    conn: sqlite3.Connection, finding_id: int, old: str | None, new: str, actor: str, reason: str
) -> None:
    if old == new:
        return
    conn.execute("UPDATE findings SET state = ? WHERE id = ?", (new, finding_id))
    conn.execute(
        "INSERT INTO finding_events (finding_id, at, from_state, to_state, actor, reason)"
        " VALUES (?, ?, ?, ?, ?, ?)",
        (finding_id, _now(), old, new, actor, reason),
    )


def _upsert(
    conn: sqlite3.Connection,
    scan_id: int,
    asset_id: int,
    kind: str,
    key: str,
    cand: Candidate,
    excepted: bool,
    confidence: str = "provider_reported",
) -> None:
    row = conn.execute(
        "SELECT id, state FROM findings WHERE asset_id = ? AND kind = ? AND key = ?",
        (asset_id, kind, key),
    ).fetchone()
    if row is None:
        cur = conn.execute(
            "INSERT INTO findings (asset_id, kind, key, severity, state, detail, first_seen_scan,"
            " last_seen_scan, observed_at, confidence) VALUES (?, ?, ?, ?, 'open', ?, ?, ?, ?, ?)",
            (
                asset_id,
                kind,
                key,
                cand.severity,
                cand.detail,
                scan_id,
                scan_id,
                cand.observed_at,
                confidence,
            ),
        )
        assert cur.lastrowid is not None
        fid = cur.lastrowid
        conn.execute(
            "INSERT INTO finding_events (finding_id, at, from_state, to_state, actor, reason)"
            " VALUES (?, ?, NULL, 'open', 'scan', ?)",
            (fid, _now(), f"first seen in scan #{scan_id}"),
        )
        old = "open"
    else:
        fid, old = row["id"], row["state"]
        conn.execute(
            "UPDATE findings SET severity = ?, detail = ?, last_seen_scan = ?, observed_at = ?,"
            " confidence = ?, resolved_scan = NULL WHERE id = ?",
            (cand.severity, cand.detail, scan_id, cand.observed_at, confidence, fid),
        )
    if excepted:
        _transition(conn, fid, old, "suppressed", "scan", "matches an active exception")
    elif old == "suppressed":
        _transition(conn, fid, old, "open", "scan", "exception expired or revoked")
    elif old == "resolved":
        _transition(conn, fid, old, "reopened", "scan", f"seen again in scan #{scan_id}")


def _lapse_exceptions(conn: sqlite3.Connection, asset_id: int, excepted: set[tuple]) -> None:
    """Suppressed findings whose exception expired or was revoked go back to open."""
    rows = conn.execute(
        "SELECT id, kind, key FROM findings WHERE asset_id = ? AND state = 'suppressed'",
        (asset_id,),
    ).fetchall()
    for r in rows:
        if (r["kind"], r["key"]) not in excepted:
            _transition(conn, r["id"], "suppressed", "open", "scan", "exception expired or revoked")


def _resolve_missing(
    conn: sqlite3.Connection, scan_id: int, asset_id: int, keep: set[tuple[str, str]]
) -> None:
    rows = conn.execute(
        f"SELECT id, kind, key, state FROM findings WHERE asset_id = ? AND state IN "
        f"({','.join('?' * len(ACTIVE_STATES))})",
        (asset_id, *ACTIVE_STATES),
    ).fetchall()
    for r in rows:
        if (r["kind"], r["key"]) in keep:
            continue
        conn.execute("UPDATE findings SET resolved_scan = ? WHERE id = ?", (scan_id, r["id"]))
        _transition(
            conn,
            r["id"],
            r["state"],
            "resolved",
            "scan",
            f"not present in fresh observed scan #{scan_id}",
        )


def evaluate_scan(
    conn: sqlite3.Connection,
    scan_id: int,
    *,
    stale_after_days: int,
    cert_warn_days: int | None = DEFAULT_CERT_WARN_DAYS,
    now: datetime | None = None,
) -> ExposureSummary:
    """Update the finding lifecycle from a saved scan and summarize it for reports.

    `cert_warn_days=None` disables certificate expiry findings (ssl_monitor.enabled: false).
    """
    now = now or clock.now()
    summary = ExposureSummary()
    rows = conn.execute(
        "SELECT st.*, a.address FROM asset_scan_status st JOIN assets a ON a.id = st.asset_id"
        " WHERE st.scan_id = ? ORDER BY a.address",
        (scan_id,),
    ).fetchall()
    with transaction(conn):
        for row in rows:
            asset_id, address = row["asset_id"], row["address"]
            excepted = _active_exceptions(conn, asset_id, now)
            _lapse_exceptions(conn, asset_id, excepted)  # even when the asset is unknown
            reason = unusable_reason(
                row["state"], row["provider_last_update"], now, stale_after_days
            )
            if reason is not None:
                summary.unknown[address] = reason
                summary.changes[address] = None
                _upsert(
                    conn,
                    scan_id,
                    asset_id,
                    "unknown_state",
                    "state",
                    Candidate(
                        "unknown", f"Exposure UNKNOWN: {reason}", row["provider_last_update"]
                    ),
                    excepted=False,
                    confidence="stale" if row["state"] == STATE_OBSERVED else "provider_reported",
                )
                continue  # never resolve or diff across missing, undated or stale data
            services = _scan_services(conn, scan_id, asset_id)
            prev_scan = last_observed_scan(
                conn, asset_id, stale_after_days=stale_after_days, before=scan_id
            )
            summary.changes[address] = (
                diff_services(_scan_services(conn, prev_scan, asset_id), services, prev_scan)
                if prev_scan
                else None
            )
            cands = _candidates(conn, scan_id, asset_id, services, now, cert_warn_days, prev_scan)
            for (kind, key), cand in cands.items():
                _upsert(conn, scan_id, asset_id, kind, key, cand, (kind, key) in excepted)
            _resolve_missing(conn, scan_id, asset_id, set(cands))
    summary.findings = list_findings(conn, addresses=[r["address"] for r in rows])
    return summary


def view_scan(
    conn: sqlite3.Connection, scan_id: int, *, stale_after_days: int, now: datetime | None = None
) -> ExposureSummary:
    """Read-only exposure view of a saved scan, for the web viewer. Writes nothing.

    `unknown` is judged as of `now` (so an old scan reads as stale today), `changes`
    compares each usable result with the asset's previous usable scan, and `findings`
    lists every active finding in the database, not only this scan's assets.
    """
    now = now or clock.now()
    summary = ExposureSummary(findings=list_findings(conn))
    rows = conn.execute(
        "SELECT st.*, a.address FROM asset_scan_status st JOIN assets a ON a.id = st.asset_id"
        " WHERE st.scan_id = ? ORDER BY a.address",
        (scan_id,),
    ).fetchall()
    for row in rows:
        address = row["address"]
        reason = unusable_reason(row["state"], row["provider_last_update"], now, stale_after_days)
        if reason is not None:
            summary.unknown[address] = reason
            summary.changes[address] = None
            continue
        prev = last_observed_scan(
            conn, row["asset_id"], stale_after_days=stale_after_days, before=scan_id
        )
        summary.changes[address] = (
            diff_services(
                _scan_services(conn, prev, row["asset_id"]),
                _scan_services(conn, scan_id, row["asset_id"]),
                prev,
            )
            if prev
            else None
        )
    return summary


# -- finding queries & actions ----------------------------------------------------------


def list_findings(
    conn: sqlite3.Connection, *, addresses: list[str] | None = None, include_inactive: bool = False
) -> list[dict]:
    sql = "SELECT f.*, a.address FROM findings f JOIN assets a ON a.id = f.asset_id WHERE 1 = 1"
    params: list[object] = []
    if not include_inactive:
        sql += f" AND f.state IN ({','.join('?' * len(ACTIVE_STATES))})"
        params.extend(ACTIVE_STATES)
    if addresses is not None:
        if not addresses:
            return []
        sql += f" AND a.address IN ({','.join('?' * len(addresses))})"
        params.extend(addresses)
    return [dict(r) for r in conn.execute(sql + " ORDER BY a.address, f.kind, f.key", params)]


def acknowledge(conn: sqlite3.Connection, finding_id: int, *, actor: str, reason: str) -> None:
    actor = attestation(actor, "actor")
    reason = attestation(reason, "reason")
    row = conn.execute("SELECT state FROM findings WHERE id = ?", (finding_id,)).fetchone()
    if row is None:
        raise StoreError(f"finding #{finding_id} not found")
    if row["state"] not in ("open", "reopened"):
        raise StoreError(
            f"finding #{finding_id} is {row['state']}; only open findings can be acknowledged"
        )
    with transaction(conn):
        _transition(conn, finding_id, row["state"], "acknowledged", actor, reason)


def finding_events(conn: sqlite3.Connection, finding_id: int) -> list[sqlite3.Row]:
    return conn.execute(
        "SELECT * FROM finding_events WHERE finding_id = ? ORDER BY id", (finding_id,)
    ).fetchall()
