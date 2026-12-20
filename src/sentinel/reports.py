"""Render a ScanResult to Markdown or JSON."""

from __future__ import annotations

import json
from dataclasses import asdict
from pathlib import Path

from sentinel.models import ScanResult

_SEVERITY_ORDER = {"critical": 0, "warning": 1, "info": 2}


def generate_markdown_report(
    scan_result: ScanResult, output_path: Path, banner: str | None = None
) -> Path:
    """Render `scan_result` as a Markdown report and write it to `output_path`.

    `banner`, if given, is rendered as a prominent notice under the title
    (used to label demo reports as synthetic).
    """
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
    lines.append("")

    if scan_result.findings:
        lines.append("## Findings")
        lines.append("")
        for finding in sorted(
            scan_result.findings, key=lambda f: _SEVERITY_ORDER.get(f.severity, 9)
        ):
            lines.append(f"- **[{finding.severity.upper()}]** `{finding.asset}` — {finding.detail}")
        lines.append("")

    lines.append("## Hosts")
    lines.append("")
    for host in scan_result.hosts:
        hostnames = ", ".join(host.hostnames) if host.hostnames else "—"
        lines.append(f"### {host.ip}")
        lines.append("")
        lines.append(f"- Hostnames: {hostnames}")
        lines.append(f"- Org: {host.org or '—'}")
        lines.append("")
        if host.services:
            lines.append("| Port | Transport | Product | Version | CVEs |")
            lines.append("|---|---|---|---|---|")
            for svc in sorted(host.services, key=lambda s: s.port):
                cves = ", ".join(svc.cve_ids) if svc.cve_ids else "—"
                lines.append(
                    f"| {svc.port} | {svc.transport} | {svc.product or '—'} "
                    f"| {svc.version or '—'} | {cves} |"
                )
        else:
            lines.append("_No open services found._")
        lines.append("")

    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text("\n".join(lines))
    return output_path


def generate_json_report(scan_result: ScanResult, output_path: Path) -> Path:
    """Render `scan_result` as machine-readable JSON and write it to `output_path`."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(json.dumps(asdict(scan_result), indent=2, default=str))
    return output_path
