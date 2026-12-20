"""Sentinel CLI entrypoint."""

from __future__ import annotations

import logging
import logging.config
import os
from datetime import UTC, datetime
from pathlib import Path

import click
import yaml

from sentinel.config import ConfigError, ReportsConfig, load_config
from sentinel.demo import DEMO_BANNER, DemoDataError, load_demo_scan
from sentinel.findings import cve_findings
from sentinel.models import Finding, ScanResult
from sentinel.reports import generate_json_report, generate_markdown_report
from sentinel.settings import MODE_DEMO, MODE_LIVE, parse_mode

logger = logging.getLogger("sentinel.cli")


def _configure_logging(config_path: Path) -> None:
    if config_path.exists():
        with config_path.open() as f:
            logging.config.dictConfig(yaml.safe_load(f))
    else:
        logging.basicConfig(level=logging.INFO)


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


def _write_reports(
    result: ScanResult, reports: ReportsConfig, prefix: str, banner: str | None = None
) -> None:
    out_dir = Path(reports.output_dir)
    timestamp = result.started_at.strftime("%Y%m%d-%H%M%S")
    if reports.format in ("markdown", "both"):
        path = generate_markdown_report(result, out_dir / f"{prefix}-{timestamp}.md", banner)
        click.echo(f"Wrote {path}")
    if reports.format in ("json", "both"):
        path = generate_json_report(result, out_dir / f"{prefix}-{timestamp}.json")
        click.echo(f"Wrote {path}")


def _run_demo(targets: tuple[str, ...], dry_run: bool) -> None:
    """Demo path: synthetic data only. No config, no API key, no network."""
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
        return
    _write_reports(result, ReportsConfig(), prefix="demo-scan", banner=DEMO_BANNER)


def _run_live(targets: tuple[str, ...], config_path: Path, dry_run: bool) -> None:
    """Live path: queries Shodan's index. Requires SHODAN_API_KEY."""
    # Imported here so demo mode never loads the Shodan SDK.
    from sentinel.shodan_client import ShodanClient, ShodanClientError

    try:
        cfg = load_config(config_path)
    except ConfigError as exc:
        raise click.ClickException(str(exc)) from exc

    _configure_logging(Path("config/logging.yaml"))

    scan_targets = list(targets) or cfg.targets
    if not scan_targets:
        raise click.ClickException(
            "No targets to scan. Pass --target or set 'targets' in config.yaml."
        )

    client = ShodanClient(cfg.shodan_api_key)
    started_at = datetime.now(UTC)
    hosts = []
    findings: list[Finding] = []

    for target in scan_targets:
        logger.info("Scanning %s", target)
        try:
            host = client.lookup_host(target)
        except ShodanClientError as exc:
            logger.warning("Skipping %s: %s", target, exc)
            findings.append(
                Finding(kind="scan_error", asset=target, detail=str(exc), severity="warning")
            )
            continue
        hosts.append(host)
        findings.extend(cve_findings(target, host))

    result = ScanResult(
        started_at=started_at,
        finished_at=datetime.now(UTC),
        assets=[],
        hosts=hosts,
        findings=findings,
    )

    click.echo(f"Scanned {len(hosts)} host(s), {len(findings)} finding(s).")

    if dry_run:
        click.echo("--dry-run set, no report written.")
        return

    _write_reports(result, cfg.reports, prefix="scan")


@click.group()
def main() -> None:
    """Sentinel: automated attack surface management."""


@main.command()
@click.option(
    "--target",
    "targets",
    multiple=True,
    help="Target to scan (repeatable). Overrides config.yaml targets.",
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
def scan(targets: tuple[str, ...], config_path: Path, dry_run: bool, demo_flag: bool) -> None:
    """Run a scan against configured (or explicitly passed) targets.

    With --demo (or SENTINEL_MODE=demo) a report is produced from synthetic
    sample data instead.
    """
    if _resolve_cli_mode(demo_flag) == MODE_DEMO:
        _run_demo(targets, dry_run)
    else:
        _run_live(targets, config_path, dry_run)


if __name__ == "__main__":
    main()
