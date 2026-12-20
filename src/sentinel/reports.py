"""Render a ScanResult to Markdown or JSON.

Report files are created owner-only (0600) because live reports describe real
exposure. Raw service banners are never included (only their SHA-256).
"""

from __future__ import annotations

import json
import os
from dataclasses import asdict
from datetime import UTC, datetime
from pathlib import Path

from sentinel.findings import is_stale, state_label
from sentinel.models import SEVERITY_ORDER, ScanResult

# Bump when the JSON report shape changes. See docs/Data.md.
JSON_REPORT_SCHEMA = "sentinel.scan-report/2"
PROVENANCE_NOTE = (
    "Data is as indexed by the provider at the times shown. It is not a live "
    "reachability test, and provider-tagged CVEs are not verified exploitability. "
    "UNKNOWN means no usable data, not no exposure."
)


def write_private(path: Path, text: str) -> Path:
    """Write `text` to `path` with 0600 permissions, creating a 0700 parent if needed."""
    if not path.parent.exists():
        path.parent.mkdir(mode=0o700, parents=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        os.fchmod(f.fileno(), 0o600)  # in case the file already existed
        f.write(text)
    return path


def _fmt(value: datetime | None) -> str:
    return f"{value:%Y-%m-%d %H:%M} UTC" if value else "—"


def generate_markdown_report(
    scan_result: ScanResult,
    output_path: Path,
    banner: str | None = None,
    *,
    stale_after_days: int = 30,
    now: datetime | None = None,
) -> Path:
    """Render `scan_result` as a Markdown report and write it to `output_path`.

    `banner`, if given, is rendered as a prominent notice under the title
    (used to label demo reports as synthetic).
    """
    now = now or datetime.now(UTC)
    lines: list[str] = []
    lines.append(f"# Sentinel Scan Report — {scan_result.started_at:%Y-%m-%d %H:%M}")
    lines.append("")
    if banner:
        lines.append(f"> **{banner}**")
        lines.append("")
    duration = (scan_result.finished_at - scan_result.started_at).total_seconds()
    lines.append(f"- Assets scanned: {len(scan_result.assets)}")
    lines.append(f"- Duration: {duration:.1f}s")
    lines.append(f"- Findings: {len(scan_result.findings)}")
    lines.append(f"- Provider: {scan_result.provider}")
    lines.append("")
    lines.append(f"_{PROVENANCE_NOTE}_")
    lines.append("")

    if scan_result.statuses:
        lines.append("## Asset status")
        lines.append("")
        lines.append("| Asset | State | Provider last update | Detail |")
        lines.append("|---|---|---|---|")
        for st in scan_result.statuses:
            label = state_label(st, now, stale_after_days)
            detail = st.error or "—"
            lines.append(f"| `{st.asset}` | {label} | {_fmt(st.provider_last_update)} | {detail} |")
        lines.append("")

    if scan_result.findings:
        lines.append("## Findings")
        lines.append("")
        for finding in sorted(
            scan_result.findings, key=lambda f: SEVERITY_ORDER.get(f.severity, 9)
        ):
            lines.append(f"- **[{finding.severity.upper()}]** `{finding.asset}` — {finding.detail}")
        lines.append("")

    lines.append("## Hosts")
    lines.append("")
    for host in scan_result.hosts:
        hostnames = ", ".join(host.hostnames) if host.hostnames else "—"
        stale = " **(STALE)**" if is_stale(host.last_update, now, stale_after_days) else ""
        lines.append(f"### {host.ip}")
        lines.append("")
        lines.append(f"- Hostnames: {hostnames}")
        lines.append(f"- Org: {host.org or '—'}")
        lines.append(f"- Provider last update: {_fmt(host.last_update)}{stale}")
        lines.append("")
        if host.services:
            lines.append("| Port | Transport | Product | Version | CVEs | Seen |")
            lines.append("|---|---|---|---|---|---|")
            for svc in sorted(host.services, key=lambda s: s.port):
                cves = ", ".join(svc.cve_ids) if svc.cve_ids else "—"
                lines.append(
                    f"| {svc.port} | {svc.transport} | {svc.product or '—'} "
                    f"| {svc.version or '—'} | {cves} | {_fmt(svc.seen_at)} |"
                )
        else:
            lines.append("_No services indexed by the provider._")
        lines.append("")

    return write_private(output_path, "\n".join(lines))


def generate_json_report(scan_result: ScanResult, output_path: Path) -> Path:
    """Render `scan_result` as machine-readable JSON and write it to `output_path`."""
    data = {"report_schema": JSON_REPORT_SCHEMA, **asdict(scan_result)}
    for host in data["hosts"]:
        for svc in host["services"]:
            svc.pop("banner", None)  # raw banners are never exported
    return write_private(output_path, json.dumps(data, indent=2, default=str))
