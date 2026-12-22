"""Scan orchestration: look up each target and build a ScanResult.

Pure orchestration. The provider lookup is injected, so tests run fully offline.
Every target ends in exactly one state (observed / no_data / error). Missing
data is never treated as "no exposure".
"""

from __future__ import annotations

import time
from collections.abc import Callable, Iterable
from dataclasses import replace

from sentinel import clock as wallclock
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
)
from sentinel.scope import ScopeError, parse_ip, parse_scope_target
from sentinel.shodan_client import NotIndexedError, ShodanClientError

Lookup = Callable[[str], HostResult]
DEFAULT_DEADLINE_S = 900.0


def run_scan(
    targets: Iterable[str],
    lookup: Lookup,
    *,
    deadline_s: float = DEFAULT_DEADLINE_S,
    clock: Callable[[], float] = time.monotonic,
    provider: str = "shodan",
    require_scope: bool = False,
    allow_documentation: bool = False,
) -> ScanResult:
    """Look up every target until the overall deadline.

    Targets not reached before the deadline are recorded as errors. A lookup
    already in flight is bounded by the provider's own timeouts and retries.

    By default targets are checked for syntax only (a bare IP), as in v0.4.0.
    `require_scope=True` is an opt-in guard for library callers: every target
    must pass `parse_scope_target` (public, globally routable) before any lookup,
    otherwise ScopeError is raised and nothing is looked up. It checks the
    address class only. It cannot know which addresses you are authorized to
    monitor; that is the CLI inventory's job.
    """
    if require_scope:
        targets = list(targets)
        refused = []
        for raw in targets:
            try:
                parse_scope_target(raw, allow_documentation=allow_documentation)
            except ScopeError as exc:
                refused.append(str(exc))
        if refused:
            raise ScopeError("refusing to scan, nothing looked up: " + "; ".join(refused))
    started_at = wallclock.now()
    deadline = clock() + deadline_s
    assets: list[Asset] = []
    hosts: list[HostResult] = []
    statuses: list[AssetStatus] = []
    findings: list[Finding] = []

    for raw in targets:
        try:
            address = str(parse_ip(raw))
        except ScopeError as exc:
            address = raw.strip() or raw
            statuses.append(AssetStatus(address, STATE_ERROR, error=str(exc)))
            findings.append(scan_error_finding(address, str(exc)))
            assets.append(Asset(target=address))
            continue
        assets.append(Asset(target=address))
        if clock() >= deadline:
            error = "scan deadline exceeded; not looked up"
            statuses.append(AssetStatus(address, STATE_ERROR, error=error))
            findings.append(scan_error_finding(address, error))
            continue
        try:
            host = replace(lookup(address), ip=address)
        except NotIndexedError:
            statuses.append(AssetStatus(address, STATE_NO_DATA))
            findings.append(not_indexed_finding(address))
            continue
        except ShodanClientError as exc:
            statuses.append(AssetStatus(address, STATE_ERROR, error=str(exc)))
            findings.append(scan_error_finding(address, str(exc)))
            continue
        statuses.append(AssetStatus(address, STATE_OBSERVED, provider_last_update=host.last_update))
        hosts.append(host)
        findings.extend(cve_findings(address, host))

    return ScanResult(
        started_at=started_at,
        finished_at=wallclock.now(),
        assets=assets,
        hosts=hosts,
        findings=findings,
        statuses=statuses,
        provider=provider,
    )
