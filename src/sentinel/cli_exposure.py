"""v0.4.0 CLI commands: scope entries, policies, baselines, findings and exceptions."""

from __future__ import annotations

import ipaddress
import json
import sqlite3
from contextlib import closing
from pathlib import Path

import click

from sentinel import exposure, store
from sentinel.scope import ScopeError, expand_cidr, parse_hostname, parse_ip
from sentinel.settings import allow_documentation_addresses

DB = click.option(
    "--db",
    "db_path",
    envvar="SENTINEL_DB",
    required=True,
    type=click.Path(path_type=Path, dir_okay=False),
    help="SQLite database for inventory and history (or set SENTINEL_DB).",
)
BY = click.option("--by", "actor", required=True, help="Who is making this change (recorded).")


def _asset_id(conn: sqlite3.Connection, address: str) -> int:
    row = store.get_asset(conn, str(parse_ip(address)))
    if row is None or row.deleted_at:
        raise store.StoreError(f"{address} is not in the inventory")
    return row.id


def _run(func):  # type: ignore[no-untyped-def]
    """Open the DB for a command and turn domain errors into clean CLI errors."""

    def wrapper(db_path: Path, **kwargs):  # type: ignore[no-untyped-def]
        try:
            with closing(store.open_db(db_path)) as conn:
                return func(conn, **kwargs)
        except (store.StoreError, ScopeError) as exc:
            raise click.ClickException(str(exc)) from exc

    wrapper.__name__ = func.__name__
    wrapper.__doc__ = func.__doc__
    return wrapper


def _locked(func):  # type: ignore[no-untyped-def]
    """Like _run, under the scan lock: scope changes never race a running scan."""

    def wrapper(db_path: Path, **kwargs):  # type: ignore[no-untyped-def]
        try:
            with store.scan_lock(db_path), closing(store.open_db(db_path)) as conn:
                return func(conn, **kwargs)
        except (store.StoreError, ScopeError) as exc:
            raise click.ClickException(str(exc)) from exc

    wrapper.__name__ = func.__name__
    wrapper.__doc__ = func.__doc__
    return wrapper


# -- scope -------------------------------------------------------------------------------


@click.group()
def scope() -> None:
    """Authorized CIDR blocks and hostnames (bounded, attested)."""


@scope.command("add")
@click.argument("kind", type=click.Choice(["cidr", "host"]))
@click.argument("value")
@click.option("--authorized-by", required=True, help="Who attests monitoring is authorized.")
@click.option("--note", help="Scope note (e.g. ownership or ticket reference).")
@DB
@_locked
def scope_add(conn, kind: str, value: str, authorized_by: str, note: str | None) -> None:  # type: ignore[no-untyped-def]
    """Add an authorized CIDR block (at most 256 addresses) or a hostname.

    Every address in a CIDR block must be public. A hostname is resolved at scan
    time but only looked up where it resolves to an already authorized address.
    """
    if kind == "cidr":
        count = len(expand_cidr(value, allow_documentation=allow_documentation_addresses()))
        canonical = str(ipaddress.ip_network(value.strip()))
        detail = f"{count} address(es)"
    else:
        canonical = parse_hostname(value)
        detail = "resolved at scan time; only authorized addresses are looked up"
    entry = store.add_scope_entry(conn, kind, canonical, authorized_by=authorized_by, note=note)
    click.echo(f"Added scope entry #{entry.id} {kind} {entry.value} ({detail}).")


@scope.command("list")
@DB
@_run
def scope_list(conn) -> None:  # type: ignore[no-untyped-def]
    """List scope entries."""
    entries = store.list_scope_entries(conn)
    if not entries:
        click.echo("No scope entries.")
    for e in entries:
        state = "enabled " if e.enabled else "DISABLED"
        derived = f" · {store.derived_asset_count(conn, e.id)} asset(s)" if e.kind == "cidr" else ""
        click.echo(
            f"#{e.id:<4} {e.kind:<5} {e.value:<43} {state} authorized by {e.authorized_by} "
            f"at {e.authorized_at}{derived}"
        )


@scope.command("disable")
@click.argument("entry_id", type=int)
@DB
@_locked
def scope_disable(conn, entry_id: int) -> None:  # type: ignore[no-untyped-def]
    """Pause a scope entry: no resolution, no lookups for it. History is kept."""
    entry = store.set_scope_entry_enabled(conn, entry_id, False)
    click.echo(f"Disabled scope entry #{entry.id} {entry.kind} {entry.value}.")


@scope.command("enable")
@click.argument("entry_id", type=int)
@DB
@_locked
def scope_enable(conn, entry_id: int) -> None:  # type: ignore[no-untyped-def]
    """Resume a scope entry. Assets you removed or disabled individually stay that way."""
    entry = store.get_scope_entry(conn, entry_id)
    if entry.kind == "cidr":  # re-validate: the rules or the documentation opt-in may differ now
        expand_cidr(entry.value, allow_documentation=allow_documentation_addresses())
    else:
        parse_hostname(entry.value)
    entry = store.set_scope_entry_enabled(conn, entry_id, True)
    click.echo(f"Enabled scope entry #{entry.id} {entry.kind} {entry.value}.")


@scope.command("remove")
@click.argument("entry_id", type=int)
@DB
@_locked
def scope_remove(conn, entry_id: int) -> None:  # type: ignore[no-untyped-def]
    """Remove a scope entry; assets it created are removed from scanning (history kept)."""
    count = store.remove_scope_entry(conn, entry_id)
    click.echo(f"Removed scope entry #{entry_id} and {count} derived asset(s).")


# -- policy ------------------------------------------------------------------------------


@click.group()
def policy() -> None:
    """Allowed ports per asset (or a default for all assets)."""


@policy.command("set")
@click.argument("address", required=False)
@click.option("--default", "is_default", is_flag=True, help="Set the default policy instead.")
@click.option("--allow", "allowed", multiple=True, help="PORT or PORT/tcp|udp (repeatable).")
@BY
@DB
@_run
def policy_set(
    conn, address: str | None, is_default: bool, allowed: tuple[str, ...], actor: str
) -> None:  # type: ignore[no-untyped-def]
    """Replace the allowed-port policy. No --allow means nothing is allowed."""
    if bool(address) == is_default:
        raise click.UsageError("give exactly one of ADDRESS or --default")
    asset_id = None if is_default else _asset_id(conn, address or "")
    version = exposure.set_policy(conn, asset_id, list(allowed), created_by=actor)
    ports = sorted({exposure.parse_port_spec(p) for p in allowed}, key=exposure._port_sort)
    target = "default" if is_default else address
    click.echo(f"Policy for {target} is now v{version}: {', '.join(ports) or 'nothing allowed'}.")


@policy.command("show")
@click.argument("address")
@DB
@_run
def policy_show(conn, address: str) -> None:  # type: ignore[no-untyped-def]
    """Show the policy that applies to ADDRESS."""
    current = exposure.current_policy(conn, _asset_id(conn, address))
    if current is None:
        click.echo(f"No policy applies to {address} (unexpected-service checks are off).")
        return
    ports = ", ".join(sorted(current[1], key=exposure._port_sort)) or "nothing allowed"
    click.echo(f"{address}: {current[0]} policy: {ports}")


# -- baseline ----------------------------------------------------------------------------


@click.group()
def baseline() -> None:
    """Accepted exposure baselines."""


@baseline.command("accept")
@click.argument("address")
@click.option("--scan", "scan_id", type=int, help="Scan to accept (default: latest fresh one).")
@click.option(
    "--stale-after-days",
    default=30,
    show_default=True,
    type=click.IntRange(min=1),
    envvar="SENTINEL_STALE_AFTER_DAYS",
    help="Match history.stale_after_days in config.yaml.",
)
@BY
@DB
@_run
def baseline_accept(
    conn, address: str, scan_id: int | None, stale_after_days: int, actor: str
) -> None:  # type: ignore[no-untyped-def]
    """Accept the services observed for ADDRESS as its baseline."""
    asset_id = _asset_id(conn, address)
    scan_id = scan_id or exposure.last_observed_scan(
        conn, asset_id, stale_after_days=stale_after_days
    )
    if scan_id is None:
        raise store.StoreError(f"{address} has no fresh observation; nothing to accept")
    services = exposure.accept_baseline(
        conn, asset_id, scan_id, accepted_by=actor, stale_after_days=stale_after_days
    )
    click.echo(
        f"Baseline for {address} from scan #{scan_id}: {', '.join(services) or 'no services'}."
    )


@baseline.command("show")
@click.argument("address")
@DB
@_run
def baseline_show(conn, address: str) -> None:  # type: ignore[no-untyped-def]
    """Show the accepted baseline for ADDRESS."""
    row = exposure.get_baseline(conn, _asset_id(conn, address))
    if row is None:
        click.echo(f"No baseline for {address}.")
        return
    services = ", ".join(json.loads(row["services"])) or "no services"
    click.echo(
        f"{address}: {services} (scan #{row['scan_id']}, accepted by {row['accepted_by']} "
        f"at {row['accepted_at']})"
    )


# -- findings ----------------------------------------------------------------------------


@click.group()
def finding() -> None:
    """Exposure findings and their lifecycle."""


@finding.command("list")
@click.argument("address", required=False)
@click.option("--all", "include_inactive", is_flag=True, help="Include resolved findings.")
@DB
@_run
def finding_list(conn, address: str | None, include_inactive: bool) -> None:  # type: ignore[no-untyped-def]
    """List active findings (open, acknowledged, reopened, suppressed)."""
    addresses = [str(parse_ip(address))] if address else None
    rows = exposure.list_findings(conn, addresses=addresses, include_inactive=include_inactive)
    if not rows:
        click.echo("No findings.")
    for r in rows:
        click.echo(
            f"#{r['id']:<5} {r['state']:<12} {r['severity']:<8} {r['address']:<39} "
            f"{r['kind']:<18} {r['detail']}"
        )


@finding.command("ack")
@click.argument("finding_id", type=int)
@click.option("--reason", required=True)
@BY
@DB
@_run
def finding_ack(conn, finding_id: int, reason: str, actor: str) -> None:  # type: ignore[no-untyped-def]
    """Acknowledge an open finding (it stays visible until resolved)."""
    exposure.acknowledge(conn, finding_id, actor=actor, reason=reason)
    click.echo(f"Acknowledged finding #{finding_id}.")


@finding.command("events")
@click.argument("finding_id", type=int)
@DB
@_run
def finding_events_cmd(conn, finding_id: int) -> None:  # type: ignore[no-untyped-def]
    """Show the state history of a finding."""
    for e in exposure.finding_events(conn, finding_id):
        click.echo(
            f"{e['at']}  {e['from_state'] or '-':<12} -> {e['to_state']:<12} "
            f"{e['actor']}: {e['reason'] or ''}"
        )


# -- exceptions --------------------------------------------------------------------------


@click.group("exception")
def exception_group() -> None:
    """Time-limited suppressions for individual findings."""


@exception_group.command("add")
@click.argument("address")
@click.option("--kind", required=True, type=click.Choice(exposure.FINDING_KINDS[:-1]))
@click.option("--key", required=True, help="Finding key, e.g. 8443/tcp or 443/tcp:CVE-2024-0001.")
@click.option("--reason", required=True)
@click.option(
    "--days",
    required=True,
    type=click.IntRange(1, exposure.MAX_EXCEPTION_DAYS),
    help=f"Expiry in days (1-{exposure.MAX_EXCEPTION_DAYS}).",
)
@BY
@DB
@_run
def exception_add(
    conn, address: str, kind: str, key: str, reason: str, days: int, actor: str
) -> None:  # type: ignore[no-untyped-def]
    """Suppress one finding on ADDRESS until the exception expires."""
    exc_id = exposure.add_exception(
        conn, _asset_id(conn, address), kind, key, reason=reason, approved_by=actor, days=days
    )
    click.echo(f"Added exception #{exc_id}; it expires in {days} day(s). Applied at the next scan.")


@exception_group.command("list")
@DB
@_run
def exception_list(conn) -> None:  # type: ignore[no-untyped-def]
    """List exceptions."""
    rows = exposure.list_exceptions(conn)
    if not rows:
        click.echo("No exceptions.")
    for r in rows:
        status = "revoked" if r["revoked_at"] else f"expires {r['expires_at'][:10]}"
        click.echo(
            f"#{r['id']:<4} {r['address']:<39} {r['kind']}:{r['key']}  {status}  "
            f"by {r['approved_by']}: {r['reason']}"
        )


@exception_group.command("revoke")
@click.argument("exception_id", type=int)
@DB
@_run
def exception_revoke(conn, exception_id: int) -> None:  # type: ignore[no-untyped-def]
    """Revoke an exception; its finding reopens at the next scan."""
    exposure.revoke_exception(conn, exception_id)
    click.echo(f"Revoked exception #{exception_id}.")


def register(main: click.Group) -> None:
    for group in (scope, policy, baseline, finding, exception_group):
        main.add_command(group)
