"""Shared dataclasses used across Sentinel modules."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime

# Per-asset lookup outcome. Anything other than OBSERVED means "unknown":
# never treat it as "no exposure" or "compliant".
STATE_OBSERVED = "observed"  # provider returned an indexed record
STATE_NO_DATA = "no_data"  # provider has no record for this address (not indexed)
STATE_ERROR = "error"  # lookup failed (timeout, quota, auth, malformed response, ...)
ASSET_STATES = (STATE_OBSERVED, STATE_NO_DATA, STATE_ERROR)

# Display/sort order for finding severities. CVE severities follow the CVSS
# qualitative scale; "unknown" means no authoritative score was available.
SEVERITY_ORDER = {
    "critical": 0,
    "high": 1,
    "medium": 2,
    "low": 3,
    "unknown": 4,
    "warning": 5,
    "info": 6,
}


@dataclass
class Asset:
    """A single target being monitored."""

    target: str  # single IP address (scope entries expand to these)
    netbox_device_id: int | None = None


@dataclass
class ServiceBanner:
    """A single service the provider has indexed on a host."""

    port: int
    transport: str  # tcp | udp
    product: str | None = None
    version: str | None = None
    # Raw banners are no longer captured (they can contain sensitive data).
    # Kept for API compatibility; always None from the live provider.
    banner: str | None = None
    cve_ids: list[str] = field(default_factory=list)
    cvss: dict[str, float] = field(default_factory=dict)  # CVE id -> provider CVSS score
    seen_at: datetime | None = None  # when the provider observed this service
    evidence_sha256: str | None = None  # SHA-256 of the raw banner, for change tracking
    # TLS certificate as indexed by the provider (never a live handshake).
    cert_sha256: str | None = None
    cert_not_after: datetime | None = None
    cert_subject: str | None = None


@dataclass
class HostResult:
    """What the provider has indexed for one address."""

    ip: str
    hostnames: list[str]
    org: str | None
    services: list[ServiceBanner]
    ssl_expires: datetime | None = None
    last_update: datetime | None = None  # provider's last update for this host


@dataclass
class AssetStatus:
    """Outcome of looking up one asset in one scan."""

    asset: str
    state: str  # one of ASSET_STATES
    provider_last_update: datetime | None = None
    error: str | None = None  # sanitized; never contains secrets or URLs


@dataclass
class Finding:
    """A single actionable item derived from scan results."""

    kind: str  # new_cve | scan_error | not_indexed | new_asset | new_open_port | cert_expiring
    asset: str
    detail: str
    severity: str = "info"  # see SEVERITY_ORDER


@dataclass
class ScanResult:
    """The full output of one scan run."""

    started_at: datetime
    finished_at: datetime
    assets: list[Asset]
    hosts: list[HostResult]
    findings: list[Finding] = field(default_factory=list)
    statuses: list[AssetStatus] = field(default_factory=list)
    provider: str = "shodan"
    synthetic: bool = False  # True only for bundled demo data; never persisted
