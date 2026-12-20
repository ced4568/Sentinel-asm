"""Derive findings and freshness from host results.

Shared by the live scan path, the live viewer and demo mode. Pure functions only,
no network access.
"""

from __future__ import annotations

from datetime import datetime, timedelta

from sentinel.models import STATE_ERROR, STATE_NO_DATA, AssetStatus, Finding, HostResult


def cvss_severity(score: float) -> str:
    """CVSS v3 qualitative rating."""
    if score >= 9.0:
        return "critical"
    if score >= 7.0:
        return "high"
    if score >= 4.0:
        return "medium"
    if score > 0.0:
        return "low"
    return "info"


def cve_findings(asset: str, host: HostResult) -> list[Finding]:
    """One `new_cve` finding per service that has provider-tagged CVEs.

    Severity comes from the highest provider-supplied CVSS score among the
    service's CVEs, or "unknown" when no score is available. CVEs are tagged by
    the provider from version banners. They are not verified exploitability.
    """
    findings = []
    for svc in host.services:
        if not svc.cve_ids:
            continue
        scores = [svc.cvss[c] for c in svc.cve_ids if c in svc.cvss]
        severity = cvss_severity(max(scores)) if scores else "unknown"
        cvss_note = f"max CVSS {max(scores):.1f}" if scores else "CVSS unavailable"
        findings.append(
            Finding(
                kind="new_cve",
                asset=asset,
                detail=(
                    f"Port {svc.port}/{svc.transport}: {', '.join(svc.cve_ids)} "
                    f"(provider-tagged, unverified; {cvss_note})"
                ),
                severity=severity,
            )
        )
    return findings


def is_stale(last_update: datetime | None, now: datetime, stale_after_days: int) -> bool:
    """True if the provider's data is older than the freshness window."""
    return last_update is not None and now - last_update > timedelta(days=stale_after_days)


def not_indexed_finding(asset: str) -> Finding:
    return Finding(
        kind="not_indexed",
        asset=asset,
        detail="Not indexed by the provider: exposure UNKNOWN (not the same as no exposure)",
        severity="unknown",
    )


def scan_error_finding(asset: str, error: str) -> Finding:
    return Finding(kind="scan_error", asset=asset, detail=error, severity="warning")


def state_label(status: AssetStatus, now: datetime, stale_after_days: int) -> str:
    """Human-readable lookup state. Anything but OBSERVED is explicitly UNKNOWN."""
    if status.state == STATE_NO_DATA:
        return "UNKNOWN (not indexed)"
    if status.state == STATE_ERROR:
        return "UNKNOWN (lookup failed)"
    if is_stale(status.provider_last_update, now, stale_after_days):
        return "OBSERVED (STALE)"
    return "OBSERVED"
