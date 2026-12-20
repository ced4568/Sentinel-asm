"""Demo mode: build a ScanResult from bundled SYNTHETIC sample data.

This module is the only data source for demo mode. It must never import
`shodan`, `sentinel.shodan_client` or anything that opens a network
connection — tests enforce this.

All sample data uses documentation-only address space (RFC 5737 IPv4,
RFC 3849 IPv6) and reserved example domains (RFC 2606). None of it
describes real infrastructure.
"""

from __future__ import annotations

import json
from datetime import datetime
from importlib import resources
from typing import Any

from sentinel.findings import cve_findings
from sentinel.models import (
    STATE_OBSERVED,
    Asset,
    AssetStatus,
    Finding,
    HostResult,
    ScanResult,
    ServiceBanner,
)

DEMO_DATA_PACKAGE = "sentinel.data"
DEMO_DATA_FILE = "demo_scan.json"
DEMO_BANNER = "DEMO — synthetic data. No real hosts were scanned and Shodan was not contacted."


class DemoDataError(Exception):
    """Raised when the bundled demo data is missing or malformed."""


def _load_raw() -> dict[str, Any]:
    try:
        text = resources.files(DEMO_DATA_PACKAGE).joinpath(DEMO_DATA_FILE).read_text("utf-8")
        data = json.loads(text)
    except (OSError, json.JSONDecodeError) as exc:
        raise DemoDataError(f"Could not load bundled demo data: {exc}") from exc
    if not isinstance(data, dict) or data.get("synthetic") is not True:
        raise DemoDataError("Bundled demo data is not marked synthetic; refusing to use it.")
    return data


def _parse_host(raw: dict[str, Any]) -> HostResult:
    services = [
        ServiceBanner(
            port=int(svc["port"]),
            transport=svc.get("transport", "tcp"),
            product=svc.get("product"),
            version=svc.get("version"),
            banner=svc.get("banner"),
            cve_ids=list(svc.get("cve_ids", [])),
            cvss={str(k): float(v) for k, v in svc.get("cvss", {}).items()},
        )
        for svc in raw.get("services", [])
    ]
    ssl_expires = raw.get("ssl_expires")
    return HostResult(
        ip=raw["ip"],
        hostnames=list(raw.get("hostnames", [])),
        org=raw.get("org"),
        services=services,
        ssl_expires=datetime.fromisoformat(ssl_expires) if ssl_expires else None,
    )


def load_demo_scan() -> ScanResult:
    """Return a ScanResult built entirely from the bundled synthetic data."""
    data = _load_raw()
    try:
        hosts = [_parse_host(h) for h in data["hosts"]]
        extra = [Finding(**f) for f in data.get("findings", [])]
        started_at = datetime.fromisoformat(data["started_at"])
        finished_at = datetime.fromisoformat(data["finished_at"])
    except (KeyError, TypeError, ValueError) as exc:
        raise DemoDataError(f"Bundled demo data is malformed: {exc}") from exc

    findings = [f for host in hosts for f in cve_findings(host.ip, host)] + extra
    return ScanResult(
        started_at=started_at,
        finished_at=finished_at,
        assets=[Asset(target=h.ip) for h in hosts],
        hosts=hosts,
        findings=findings,
        statuses=[AssetStatus(h.ip, STATE_OBSERVED) for h in hosts],
        provider="synthetic",
        synthetic=True,
    )
