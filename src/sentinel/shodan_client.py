"""Thin wrapper around the Shodan SDK.

Sentinel only ever reads from Shodan's existing index (host lookups and
search) — it never performs active scanning against targets. See
ADR-001 and docs/Configuration.md for why.
"""

from __future__ import annotations

import logging
from datetime import datetime

import shodan

from sentinel.models import HostResult, ServiceBanner

logger = logging.getLogger("sentinel.shodan_client")


class ShodanClientError(Exception):
    """Raised when a Shodan API call fails in a way callers should handle."""


class ShodanClient:
    def __init__(self, api_key: str):
        self._api = shodan.Shodan(api_key)

    def lookup_host(self, ip: str) -> HostResult:
        """Return exposure data for a single IP address."""
        try:
            raw = self._api.host(ip)
        except shodan.exception.APIError as exc:
            raise ShodanClientError(f"Shodan lookup failed for {ip}: {exc}") from exc

        services = [
            ServiceBanner(
                port=item.get("port"),
                transport=item.get("transport", "tcp"),
                product=item.get("product"),
                version=item.get("version"),
                banner=(item.get("data") or "").strip()[:500] or None,
                cve_ids=sorted((item.get("vulns") or {}).keys()),
            )
            for item in raw.get("data", [])
        ]

        last_update = None
        if raw.get("last_update"):
            try:
                last_update = datetime.fromisoformat(raw["last_update"])
            except ValueError:
                logger.debug("Could not parse last_update %r for %s", raw.get("last_update"), ip)

        return HostResult(
            ip=raw.get("ip_str", ip),
            hostnames=raw.get("hostnames", []),
            org=raw.get("org"),
            services=services,
            last_update=last_update,
        )

    def search(self, query: str, limit: int = 100) -> list[HostResult]:
        """Run a raw Shodan search query. Consumes query credits faster
        than lookup_host — use sparingly.
        """
        try:
            results = self._api.search(query, limit=limit)
        except shodan.exception.APIError as exc:
            raise ShodanClientError(f"Shodan search failed for {query!r}: {exc}") from exc

        hosts: dict[str, HostResult] = {}
        for match in results.get("matches", []):
            ip = match.get("ip_str")
            if ip not in hosts:
                hosts[ip] = HostResult(
                    ip=ip,
                    hostnames=match.get("hostnames", []),
                    org=match.get("org"),
                    services=[],
                )
            hosts[ip].services.append(
                ServiceBanner(
                    port=match.get("port"),
                    transport=match.get("transport", "tcp"),
                    product=match.get("product"),
                    version=match.get("version"),
                    banner=(match.get("data") or "").strip()[:500] or None,
                    cve_ids=sorted((match.get("vulns") or {}).keys()),
                )
            )
        return list(hosts.values())
