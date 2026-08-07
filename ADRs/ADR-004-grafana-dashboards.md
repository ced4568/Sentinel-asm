# ADR-004: Grafana dashboards

## Status
Accepted (implementation pending — see [Roadmap](../docs/Roadmap.md))

## Context
Following [ADR-003](ADR-003-prometheus-for-metrics.md), Sentinel exposes metrics via Prometheus. Those metrics need a visualization layer so exposure trends (open ports over time, upcoming cert expirations, CVE counts) are actually legible to a human, not just queryable.

## Decision
Ship dashboards as Grafana JSON definitions, checked into [`dashboards/`](../dashboards/), importable directly rather than requiring manual panel construction.

## Rationale
- Grafana is the standard visualization layer paired with Prometheus, and is already the dashboard tool in the target deployment environment.
- Checking dashboard JSON into the repo means the dashboards are versioned alongside the code that produces the metrics they display — a metric rename in `sentinel.metrics` and the corresponding dashboard update ship in the same PR.
- Import-by-JSON is a two-click setup for anyone self-hosting Sentinel, versus asking them to hand-build panels from a metrics reference doc.

## Consequences
- Dashboard JSON needs to be kept in sync with metric names/labels as the exporter evolves — a mismatch here fails silently (empty panel) rather than loudly, so this is called out explicitly in [Development](../docs/Development.md) as something to check before merging a metrics change.
- Dashboards are Grafana-specific; someone using a different visualization tool against the same Prometheus endpoint is on their own to rebuild them, which is an acceptable tradeoff given Grafana's dominance in this space.
