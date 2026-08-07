"""Sentinel CLI entrypoint."""

from __future__ import annotations

import logging
import logging.config
from datetime import UTC, datetime
from pathlib import Path

import click
import yaml

from sentinel.config import ConfigError, load_config
from sentinel.models import Finding, ScanResult
from sentinel.reports import generate_json_report, generate_markdown_report
from sentinel.shodan_client import ShodanClient, ShodanClientError

logger = logging.getLogger("sentinel.cli")


def _configure_logging(config_path: Path) -> None:
    if config_path.exists():
        with config_path.open() as f:
            logging.config.dictConfig(yaml.safe_load(f))
    else:
        logging.basicConfig(level=logging.INFO)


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
def scan(targets: tuple[str, ...], config_path: Path, dry_run: bool) -> None:
    """Run a scan against configured (or explicitly passed) targets."""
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
        for svc in host.services:
            if svc.cve_ids:
                findings.append(
                    Finding(
                        kind="new_cve",
                        asset=target,
                        detail=f"Port {svc.port}: {', '.join(svc.cve_ids)}",
                        severity="critical",
                    )
                )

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

    out_dir = Path(cfg.reports.output_dir)
    timestamp = started_at.strftime("%Y%m%d-%H%M%S")
    if cfg.reports.format in ("markdown", "both"):
        path = generate_markdown_report(result, out_dir / f"scan-{timestamp}.md")
        click.echo(f"Wrote {path}")
    if cfg.reports.format in ("json", "both"):
        path = generate_json_report(result, out_dir / f"scan-{timestamp}.json")
        click.echo(f"Wrote {path}")


if __name__ == "__main__":
    main()
