# Dashboards

**Status: planned.** Tracked in the roadmap alongside the Prometheus exporter — see [ADR-003](../ADRs/ADR-003-prometheus-for-metrics.md) and [ADR-004](../ADRs/ADR-004-grafana-dashboards.md) for the reasoning, and [Roadmap](Roadmap.md) for sequencing.

## Intent

Once `sentinel.metrics` ships, Sentinel will expose a `/metrics` endpoint (Prometheus text format) covering:

- Total monitored assets
- Open ports per asset, tagged by service
- Days-until-expiry for each monitored certificate (as a gauge, so Grafana can alert on a threshold rather than parsing log lines)
- CVE count per asset, by severity
- Scan duration and Shodan API credits consumed per run

## Planned dashboard panels

- **Exposure overview** — total open ports across all assets, trended over time
- **Certificate expiry** — table sorted by days-remaining, red below the configured warning threshold
- **CVE exposure** — count by severity, with drill-down to affected asset
- **Scan health** — last successful run, API credit consumption trend (so you notice before you run out of Shodan query credits mid-month)

## Screenshots

Will be added to [`screenshots/`](../screenshots/) once the dashboards exist. Placeholder — nothing to show yet.

## Import

Once built, the dashboard JSON will live in [`dashboards/`](../dashboards/) and can be imported directly into Grafana via **Dashboards → Import → Upload JSON file**.
