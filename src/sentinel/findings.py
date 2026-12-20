"""Derive findings from host results.

Shared by the live scan path and demo mode so both produce findings the
same way. Pure functions only — no network access.
"""

from __future__ import annotations

from sentinel.models import Finding, HostResult


def cve_findings(asset: str, host: HostResult) -> list[Finding]:
    """Return one critical `new_cve` finding per service that has CVEs."""
    return [
        Finding(
            kind="new_cve",
            asset=asset,
            detail=f"Port {svc.port}: {', '.join(svc.cve_ids)}",
            severity="critical",
        )
        for svc in host.services
        if svc.cve_ids
    ]
