"""Sentinel CLI entrypoint."""

from __future__ import annotations

import functools
import logging
import logging.config
import math
import os
import time
from collections.abc import Callable
from contextlib import closing
from pathlib import Path
from typing import Any

import click
import yaml

from sentinel import clock, edges, store
from sentinel.config import ConfigError, ReportsConfig, load_config
from sentinel.demo import DEMO_BANNER, DemoDataError, load_demo_scan
from sentinel.exposure import ExposureSummary, evaluate_scan, unusable_reason
from sentinel.models import STATE_ERROR, Finding, ScanResult
from sentinel.reports import generate_json_report, generate_markdown_report
from sentinel.scope import (
    DNS_TIMEOUT_SECONDS,
    MAX_LOOKUPS_PER_SCAN,
    IPAddress,
    ScopeError,
    expand_cidr,
    parse_hostname,
    parse_ip,
    parse_scope_target,
    resolve_hostname,
    system_resolver,
)
from sentinel.settings import MODE_DEMO, MODE_LIVE, allow_documentation_addresses, parse_mode

logger = logging.getLogger("sentinel.cli")

DB_HELP = "SQLite database for inventory and history (or set SENTINEL_DB)."


# Exit codes: 0 scan ran (some assets may be UNKNOWN), 1 error before or after the
# scan (config, key, scope, report write), 2 command-line usage (click), 3 the scan
# ran but every lookup failed, so nothing usable was observed.
EXIT_SCAN_FAILED = 3


def _configure_logging(config_path: Path) -> None:
    if not config_path.exists():
        logging.basicConfig(level=logging.INFO)
        return
    try:
        with config_path.open() as f:
            logging.config.dictConfig(yaml.safe_load(f))
    except (OSError, ValueError) as exc:
        # e.g. a file handler on a read-only filesystem: log to the console instead
        # of crashing before the scan starts.
        logging.basicConfig(level=logging.INFO, force=True)
        click.echo(
            f"Warning: {config_path} could not be applied ({exc}); logging to the console.",
            err=True,
        )


def _scan_failed(result: ScanResult) -> bool:
    """True when the scan ran but every asset lookup errored (same rule as store.save_scan)."""
    return bool(result.statuses) and all(s.state == STATE_ERROR for s in result.statuses)


def _exit_if_failed(result: ScanResult) -> None:
    if _scan_failed(result):
        click.echo(
            f"Scan failed: every lookup errored; nothing usable was observed "
            f"(exit {EXIT_SCAN_FAILED}).",
            err=True,
        )
        raise SystemExit(EXIT_SCAN_FAILED)


def _resolve_cli_mode(demo_flag: bool) -> str:
    """`--demo` wins; otherwise honour an explicit SENTINEL_MODE.

    When SENTINEL_MODE is unset the CLI keeps its original behaviour (live
    scanning), so existing `sentinel scan` invocations are unchanged.
    """
    if demo_flag:
        return MODE_DEMO
    try:
        return parse_mode(os.environ.get("SENTINEL_MODE"), default=MODE_LIVE)
    except ConfigError as exc:
        raise click.ClickException(str(exc)) from exc


def _friendly_errors(func: Callable[..., Any]) -> Callable[..., Any]:
    """Turn expected domain errors into clean CLI errors (exit code 1)."""

    @functools.wraps(func)
    def wrapper(*args: Any, **kwargs: Any) -> Any:
        try:
            return func(*args, **kwargs)
        except (store.StoreError, ScopeError, ConfigError) as exc:
            raise click.ClickException(str(exc)) from exc

    return wrapper


def _write_reports(
    result: ScanResult,
    reports: ReportsConfig,
    prefix: str,
    banner: str | None = None,
    stale_after_days: int = 30,
    exposure: ExposureSummary | None = None,
) -> None:
    out_dir = Path(reports.output_dir)
    try:
        _write_report_files(result, reports, out_dir, prefix, banner, stale_after_days, exposure)
    except OSError as exc:
        raise click.ClickException(
            f"Cannot write the report to {out_dir}: {exc.strerror or exc}. "
            "Point reports.output_dir at a writable directory (in a read-only container, "
            "mount a volume or tmpfs there). Scan history, if a database is in use, "
            "was already saved."
        ) from exc


def _write_report_files(
    result: ScanResult,
    reports: ReportsConfig,
    out_dir: Path,
    prefix: str,
    banner: str | None,
    stale_after_days: int,
    exposure: ExposureSummary | None,
) -> None:
    timestamp = result.started_at.strftime("%Y%m%d-%H%M%S")
    if reports.format in ("markdown", "both"):
        path = generate_markdown_report(
            result,
            out_dir / f"{prefix}-{timestamp}.md",
            banner,
            stale_after_days=stale_after_days,
            exposure=exposure,
        )
        click.echo(f"Wrote {path}")
    if reports.format in ("json", "both"):
        path = generate_json_report(result, out_dir / f"{prefix}-{timestamp}.json", exposure)
        click.echo(f"Wrote {path}")


def _run_demo(targets: tuple[str, ...], dry_run: bool) -> None:
    """Demo path: synthetic data only. No config, no API key, no network, no database."""
    if targets:
        raise click.UsageError("--target cannot be used in demo mode (demo data is synthetic).")
    try:
        result = load_demo_scan()
    except DemoDataError as exc:
        raise click.ClickException(str(exc)) from exc

    click.echo(DEMO_BANNER)
    click.echo(f"Demo: {len(result.hosts)} host(s), {len(result.findings)} finding(s).")
    if dry_run:
        click.echo("--dry-run set, no report written.")
        _exit_if_failed(result)
        return
    _write_reports(result, ReportsConfig(), prefix="demo-scan", banner=DEMO_BANNER)


def _run_live(
    targets: tuple[str, ...], config_path: Path, dry_run: bool, db_path: Path | None
) -> None:
    """Live path: queries Shodan's index. Requires SHODAN_API_KEY."""
    # Imported here so demo mode never loads the provider or HTTP stack.
    from sentinel.scan import run_scan
    from sentinel.shodan_client import ShodanClient

    try:
        cfg = load_config(config_path)
    except ConfigError as exc:
        raise click.ClickException(str(exc)) from exc

    _configure_logging(Path("config/logging.yaml"))
    deadline = float(cfg.history.scan_deadline_seconds)
    # The client enforces the same budget on its own waits and socket timeouts.
    # Defence in depth: the CLI checks scope itself, and also turns on the opt-in
    # guards so a target that slipped past would still be refused before a request.
    allow_doc = allow_documentation_addresses()
    client = ShodanClient(
        cfg.shodan_api_key, deadline_s=deadline, require_scope=True, allow_documentation=allow_doc
    )

    exposure = None
    if db_path is not None and not targets:
        scan = functools.partial(run_scan, require_scope=True, allow_documentation=allow_doc)
        result, exposure = _scan_inventory(db_path, cfg, client, deadline, scan)
    else:
        if db_path is not None:
            click.echo("Warning: --target given; results are report-only and not saved to the DB.")
        scan_targets = list(targets) or cfg.targets
        if not scan_targets:
            raise click.ClickException(
                "No targets to scan. Pass --target or set 'targets' in config.yaml."
            )
        _require_in_scope(scan_targets, fix="Fix the --target values or config 'targets'.")
        result = run_scan(
            scan_targets,
            client.lookup_host,
            deadline_s=deadline,
            require_scope=True,
            allow_documentation=allow_doc,
        )

    click.echo(f"Scanned {len(result.hosts)} host(s), {len(result.findings)} finding(s).")
    stale_days = cfg.history.stale_after_days
    unknown = [
        s
        for s in result.statuses
        if unusable_reason(
            s.state,
            s.provider_last_update.isoformat() if s.provider_last_update else None,
            result.started_at,
            stale_days,
        )
    ]
    if unknown:
        click.echo(
            f"{len(unknown)} asset(s) UNKNOWN (not indexed, lookup failed, undated or stale)."
        )

    if dry_run:
        click.echo("--dry-run set, no report written.")
        _exit_if_failed(result)
        return

    if exposure is not None:
        active = [f for f in exposure.findings if f["state"] != "suppressed"]
        click.echo(
            f"{len(active)} active exposure finding(s); see the report or `sentinel finding list`."
        )
    _write_reports(
        result,
        cfg.reports,
        prefix="scan",
        stale_after_days=cfg.history.stale_after_days,
        exposure=exposure,
    )
    _exit_if_failed(result)


def _require_in_scope(
    addresses: list[str],
    fix: str = "Remove them with `sentinel asset remove` before scanning.",
) -> None:
    """Fail closed unless every live target passes scope rules.

    Applies to every live path: inventory, --target and config targets. For
    the inventory this re-checks rows that may have arrived without `asset add`
    (restored backup, manual edit, documentation opt-in since revoked).
    """
    allow_doc = allow_documentation_addresses()
    bad = []
    for address in addresses:
        try:
            parse_scope_target(address, allow_documentation=allow_doc)
        except ScopeError:
            bad.append(address)
    if bad:
        raise click.ClickException(
            f"Refusing to scan: out of scope target(s): {', '.join(bad)}. Only single "
            f"public IP addresses may be looked up. {fix} Nothing was looked up."
        )


def _inventory_targets(
    conn: Any,
    resolver: Any = None,
    *,
    dns_timeout_s: float = DNS_TIMEOUT_SECONDS,
    budget_s: float = math.inf,
    monotonic: Any = time.monotonic,
) -> tuple[list[str], list[Finding]]:
    """Enabled assets plus authorized scope entries, as single addresses to look up.

    CIDR entries expand (bounded) into inventory rows carrying the entry's attestation.
    Hostnames never add targets: an address they resolve to is looked up only if it
    is already authorized; anything else becomes a `dns_out_of_scope` finding.
    Each name gets at most `dns_timeout_s`, and all names together at most `budget_s`;
    a name that times out or is skipped for lack of budget is a `dns_error`, never clean.
    Every scope entry is re-validated first: a hand-edited, invalid entry stops the
    scan before anything is written or resolved.
    """
    allow_doc = allow_documentation_addresses()
    end = monotonic() + budget_s
    entries = store.list_scope_entries(conn, enabled_only=True)
    for entry in entries:  # fail closed on hand-edited rows, before any write
        if entry.kind == "host":
            parse_hostname(entry.value)
        elif entry.kind != "cidr":
            raise ScopeError(f"scope entry {entry.id} has unknown kind {entry.kind!r}")
    live_entries = {e.id for e in entries}
    targets = {
        a.address
        for a in store.list_assets(conn)
        if a.enabled and (a.scope_entry_id is None or a.scope_entry_id in live_entries)
    }
    extra: list[Finding] = []
    expanded = [
        (ip, entry)
        for entry in entries
        if entry.kind == "cidr"
        for ip in expand_cidr(entry.value, allow_documentation=allow_doc)
    ]
    new = {str(ip) for ip, _ in expanded if store.get_asset(conn, str(ip)) is None}
    if len(targets | new) > MAX_LOOKUPS_PER_SCAN:  # refuse before writing anything
        raise click.ClickException(
            f"Refusing to scan: {len(targets | new)} targets exceed the limit of "
            f"{MAX_LOOKUPS_PER_SCAN} provider lookups per scan. Nothing was looked up."
        )
    for ip, entry in expanded:
        row = store.ensure_derived_asset(conn, str(ip), ip.version, entry)
        if row is not None:
            targets.add(row.address)
    for entry in (e for e in entries if e.kind == "host"):
        timeout = min(dns_timeout_s, end - monotonic())
        if timeout <= 0:
            detail = "not resolved (scan time budget exhausted); its addresses were not checked"
            extra.append(Finding("dns_error", entry.value, detail, "warning"))
            continue
        try:
            resolved = resolve_hostname(
                parse_hostname(entry.value),
                resolver or functools.partial(system_resolver, timeout_s=timeout),
            )
        except ScopeError as exc:
            extra.append(Finding("dns_error", entry.value, str(exc), "warning"))
            continue
        extra.extend(
            _dns_scope_findings(entry.value, [ip for ip in resolved if str(ip) not in targets])
        )
        if not resolved:
            extra.append(Finding("dns_error", entry.value, "no addresses resolved", "warning"))
    return sorted(targets, key=lambda a: (parse_ip(a).version, int(parse_ip(a)))), extra


def _dns_scope_findings(name: str, outside: list[IPAddress]) -> list[Finding]:
    """One `dns_out_of_scope` finding per answer class: other (high), non-public (low), edge (info).

    Severity is for the report only; none of these addresses is looked up.
    """
    groups: dict[str, list[str]] = {}
    for ip in outside:
        groups.setdefault(edges.classify(ip), []).append(str(ip))
    found = []
    if other := groups.pop("other", []):
        detail = f"resolves to {', '.join(other)}, outside the authorized inventory; not looked up"
        found.append(Finding("dns_out_of_scope", name, detail, "high"))
    if private := groups.pop("non-public", []):
        detail = f"publishes non-public address(es) {', '.join(private)} in DNS; not looked up"
        found.append(Finding("dns_out_of_scope", name, detail, "low"))
    for cls, ips in sorted(groups.items()):
        detail = (
            f"resolves to the {cls.removeprefix('edge:')} shared provider edge "
            f"({', '.join(ips)}); expected for a proxied or hosted name; not looked up"
        )
        found.append(Finding("dns_out_of_scope", name, detail, "info"))
    return found


def _scan_inventory(
    db_path: Path, cfg: Any, client: Any, deadline: float, guarded_scan: Any
) -> tuple[ScanResult, ExposureSummary]:
    """Scan enabled inventory assets, save the result atomically and evaluate exposure."""
    retention_days = cfg.history.retention_days
    try:
        with store.scan_lock(db_path):
            conn = store.open_db(db_path)
            try:
                started = time.monotonic()
                addresses, dns_findings = _inventory_targets(
                    conn, dns_timeout_s=cfg.history.dns_timeout_seconds, budget_s=deadline
                )
                deadline = max(0.0, deadline - (time.monotonic() - started))
                if not addresses:
                    raise click.ClickException(
                        "No enabled assets in the inventory. Add one with `sentinel asset add`."
                    )
                _require_in_scope(addresses)
                scan_id = store.begin_scan(conn, "shodan", clock.now())
                try:
                    result: ScanResult = guarded_scan(
                        addresses, client.lookup_host, deadline_s=deadline
                    )
                except BaseException:
                    store.fail_scan(conn, scan_id)
                    raise
                status = store.save_scan(conn, scan_id, result)
                result.findings.extend(dns_findings)
                click.echo(f"Saved scan #{scan_id} ({status}).")
                exposure = evaluate_scan(
                    conn,
                    scan_id,
                    stale_after_days=cfg.history.stale_after_days,
                    cert_warn_days=cfg.ssl_warn_days if cfg.ssl_monitor_enabled else None,
                )
                pruned = store.prune(conn, retention_days)
                if pruned:
                    click.echo(f"Pruned {pruned} scan(s) older than {retention_days} days.")
            finally:
                conn.close()
    except (store.StoreError, ScopeError) as exc:
        raise click.ClickException(str(exc)) from exc
    return result, exposure


@click.group()
def main() -> None:
    """Sentinel: passive attack surface management for addresses you are authorized to monitor."""


@main.command()
@click.option(
    "--target",
    "targets",
    multiple=True,
    help="Target IP to look up (repeatable). Overrides config/inventory; not saved to the DB.",
)
@click.option(
    "--config", "config_path", default="config/config.yaml", type=click.Path(path_type=Path)
)
@click.option(
    "--dry-run",
    is_flag=True,
    help="Scan but don't write a report — useful for verifying config/API key.",
)
@click.option(
    "--demo",
    "demo_flag",
    is_flag=True,
    help="Use bundled synthetic data instead of Shodan. No API key or network needed.",
)
@click.option(
    "--db",
    "db_path",
    envvar="SENTINEL_DB",
    type=click.Path(path_type=Path, dir_okay=False),
    help=DB_HELP + " If set, scans the inventory and saves history.",
)
def scan(
    targets: tuple[str, ...],
    config_path: Path,
    dry_run: bool,
    demo_flag: bool,
    db_path: Path | None,
) -> None:
    """Run a scan against configured (or explicitly passed) targets.

    With --db/SENTINEL_DB, scans the enabled inventory assets instead and saves
    the result. With --demo (or SENTINEL_MODE=demo) a report is produced from
    synthetic sample data instead and no database is touched.
    """
    if _resolve_cli_mode(demo_flag) == MODE_DEMO:
        _run_demo(targets, dry_run)
    else:
        _run_live(targets, config_path, dry_run, db_path)


db_option = click.option(
    "--db",
    "db_path",
    envvar="SENTINEL_DB",
    required=True,
    type=click.Path(path_type=Path, dir_okay=False),
    help=DB_HELP,
)


# -- inventory -----------------------------------------------------------------


@main.group()
def asset() -> None:
    """Manage the inventory of IP addresses you are authorized to monitor."""


@asset.command("add")
@click.argument("address")
@click.option(
    "--authorized-by",
    required=True,
    help="Who attests that monitoring this address is authorized (recorded with a timestamp).",
)
@click.option("--label", help="Short name for the asset.")
@click.option("--note", help="Scope note (e.g. ownership or ticket reference).")
@db_option
@_friendly_errors
def asset_add(
    address: str, authorized_by: str, label: str | None, note: str | None, db_path: Path
) -> None:
    """Add a single public IPv4/IPv6 ADDRESS to the inventory."""
    ip = parse_scope_target(address, allow_documentation=allow_documentation_addresses())
    with closing(store.open_db(db_path)) as conn:
        row = store.add_asset(
            conn, str(ip), ip.version, authorized_by=authorized_by, label=label, note=note
        )
    click.echo(f"Added {row.address} (authorized by {row.authorized_by} at {row.authorized_at}).")


@asset.command("list")
@click.option("--all", "include_deleted", is_flag=True, help="Include removed assets.")
@db_option
@_friendly_errors
def asset_list(include_deleted: bool, db_path: Path) -> None:
    """List inventory assets."""
    with closing(store.open_db(db_path)) as conn:
        rows = store.list_assets(conn, include_deleted=include_deleted)
    if not rows:
        click.echo("Inventory is empty.")
        return
    for r in rows:
        state = "removed" if r.deleted_at else ("enabled" if r.enabled else "disabled")
        click.echo(
            f"{r.address:<39} {state:<8} {r.label or '-':<20} "
            f"authorized by {r.authorized_by} at {r.authorized_at}"
        )


@asset.command("update")
@click.argument("address")
@click.option("--label")
@click.option("--note")
@click.option("--enable/--disable", "enabled", default=None, help="Include in scans or not.")
@db_option
@_friendly_errors
def asset_update(
    address: str, label: str | None, note: str | None, enabled: bool | None, db_path: Path
) -> None:
    """Update an asset's label, note or enabled flag."""
    canonical = str(parse_ip(address))
    with closing(store.open_db(db_path)) as conn:
        row = store.update_asset(conn, canonical, label=label, note=note, enabled=enabled)
    click.echo(f"Updated {row.address}.")


@asset.command("remove")
@click.argument("address")
@click.option(
    "--purge",
    is_flag=True,
    help="Permanently delete the asset AND all its history (e.g. authorization revoked).",
)
@click.option("--yes", is_flag=True, help="Do not ask for confirmation.")
@db_option
@_friendly_errors
def asset_remove(address: str, purge: bool, yes: bool, db_path: Path) -> None:
    """Remove an asset from scanning (history kept), or --purge it entirely."""
    canonical = str(parse_ip(address))
    if purge and not yes:
        click.confirm(f"Permanently delete {canonical} and all its history?", abort=True)
    with closing(store.open_db(db_path)) as conn:
        store.remove_asset(conn, canonical, purge=purge)
    click.echo(f"{'Purged' if purge else 'Removed'} {canonical}.")


# -- history -------------------------------------------------------------------


@main.command()
@click.argument("address", required=False)
@click.option("--limit", default=20, show_default=True, type=click.IntRange(1, 1000))
@db_option
@_friendly_errors
def history(address: str | None, limit: int, db_path: Path) -> None:
    """Show stored per-asset scan history, newest first."""
    canonical = str(parse_ip(address)) if address else None
    with closing(store.open_db(db_path)) as conn:
        rows = store.history(conn, canonical, limit)
    if not rows:
        click.echo("No history.")
        return
    labels = {
        "observed": "observed",
        "no_data": "UNKNOWN (not indexed)",
        "error": "UNKNOWN (error)",
    }
    for r in rows:
        ports = r["ports"] or ("—" if r["state"] == "observed" else "")
        click.echo(
            f"#{r['scan_id']:<5} {r['started_at'][:16]}  {r['address']:<39} "
            f"{labels[r['state']]:<22} {ports}"
        )


# -- database ------------------------------------------------------------------


@main.group()
def db() -> None:
    """Create, inspect, back up, restore and prune the database."""


@db.command("init")
@db_option
@_friendly_errors
def db_init(db_path: Path) -> None:
    """Create a new database (owner-only permissions), or migrate an existing one."""
    with closing(store.open_db(db_path, create=True)) as conn:
        version = conn.execute("PRAGMA user_version").fetchone()[0]
    click.echo(f"Database {db_path} ready (schema v{version}).")


@db.command("status")
@db_option
@_friendly_errors
def db_status(db_path: Path) -> None:
    """Show schema version, asset count and recent scans."""
    with closing(store.open_db(db_path)) as conn:
        version = conn.execute("PRAGMA user_version").fetchone()[0]
        assets = store.list_assets(conn)
        scans = store.list_scans(conn, 5)
    click.echo(f"Schema v{version}; {len(assets)} asset(s).")
    for s in scans:
        click.echo(f"  scan #{s['id']} {s['started_at'][:16]} {s['status']} ({s['assets']} assets)")


@db.command("backup")
@click.argument("dest", type=click.Path(path_type=Path, dir_okay=False))
@db_option
@_friendly_errors
def db_backup(dest: Path, db_path: Path) -> None:
    """Write a verified, owner-only backup to DEST (refuses to overwrite)."""
    with closing(store.open_db(db_path)) as conn:
        store.backup(conn, dest)
    click.echo(f"Backup written to {dest}.")


@db.command("restore")
@click.argument("src", type=click.Path(path_type=Path, dir_okay=False))
@click.option("--yes", is_flag=True, help="Do not ask for confirmation.")
@db_option
@_friendly_errors
def db_restore(src: Path, yes: bool, db_path: Path) -> None:
    """Replace the database with a verified backup SRC (the current one is kept)."""
    if not yes:
        click.confirm(f"Replace {db_path} with {src}?", abort=True)
    previous = store.restore(src, db_path)
    click.echo(f"Restored {db_path} from {src}.")
    if previous:
        click.echo(f"Previous database kept at {previous}.")


@db.command("prune")
@click.option("--days", default=365, show_default=True, type=click.IntRange(min=1))
@db_option
@_friendly_errors
def db_prune(days: int, db_path: Path) -> None:
    """Delete scans older than --days (the newest scan is always kept)."""
    with closing(store.open_db(db_path)) as conn:
        count = store.prune(conn, days)
    click.echo(f"Pruned {count} scan(s).")


from sentinel import cli_exposure  # noqa: E402  (registers policy/baseline/finding/... commands)

cli_exposure.register(main)

if __name__ == "__main__":
    main()
