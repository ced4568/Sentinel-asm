# ADR-003: Prometheus for metrics

## Status
Accepted (implementation pending — see [Roadmap](../docs/Roadmap.md))

## Context
Sentinel needs to expose operational and security metrics (open ports per asset, days-until-cert-expiry, CVE counts, scan health) somewhere a dashboard and alerting layer can consume them, rather than requiring someone to read through Markdown reports to notice a trend.

## Decision
Expose metrics via a `/metrics` HTTP endpoint in Prometheus text-exposition format, scraped on an interval, rather than pushing to a metrics API or writing straight to a time-series database.

## Rationale
- Pull-based scraping fits Sentinel's scheduled-batch-job model: the exporter can simply serve the result of the most recent scan, with no need to manage a persistent push connection.
- Prometheus is already the observability backend in the target deployment environment (homelab), so this avoids introducing a second, redundant metrics pipeline.
- Gauges (e.g., days-until-expiry) map naturally onto Prometheus's data model and let Grafana alert on thresholds directly, rather than parsing report text.
- The Python client library (`prometheus-client`) is mature and requires minimal code to wire up.

## Consequences
- Metrics only reflect the most recent completed scan — Sentinel is not a real-time system, and the exporter shouldn't be treated as one.
- Requires the process to stay running (or be fronted by something that keeps the last scrape result available) between scan runs if metrics need to persist between scheduled invocations — see the exporter design notes once implemented.
