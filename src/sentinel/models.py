"""Shared dataclasses used across Sentinel modules."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime


@dataclass
class Asset:
    """A single target being monitored."""

    target: str  # hostname, IP, or CIDR
    netbox_device_id: int | None = None


@dataclass
class ServiceBanner:
    """A single open port/service found on a host."""

    port: int
    transport: str  # tcp | udp
    product: str | None = None
    version: str | None = None
    banner: str | None = None
    cve_ids: list[str] = field(default_factory=list)


@dataclass
class HostResult:
    """Raw Shodan findings for one asset."""

    ip: str
    hostnames: list[str]
    org: str | None
    services: list[ServiceBanner]
    ssl_expires: datetime | None = None
    last_update: datetime | None = None


@dataclass
class Finding:
    """A single actionable item derived from diffing scan results."""

    kind: str  # new_asset | new_open_port | cert_expiring | new_cve
    asset: str
    detail: str
    severity: str = "info"  # info | warning | critical


@dataclass
class ScanResult:
    """The full output of one scan run."""

    started_at: datetime
    finished_at: datetime
    assets: list[Asset]
    hosts: list[HostResult]
    findings: list[Finding] = field(default_factory=list)
