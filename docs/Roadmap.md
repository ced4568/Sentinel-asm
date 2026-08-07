# Roadmap

## Done

- [x] **Shodan API client** — host lookups and search, wrapped with typed results (`sentinel.shodan_client`)
- [x] **Markdown/JSON report generation** — point-in-time exposure reports (`sentinel.reports`)

## In progress / planned

- [ ] **Prometheus metrics exporter** — see [ADR-003](../ADRs/ADR-003-prometheus-for-metrics.md)
- [ ] **Grafana dashboards** — see [ADR-004](../ADRs/ADR-004-grafana-dashboards.md), depends on the metrics exporter
- [ ] **Discord notifications** — diff-based alerts on new exposure (new open port, new CVE match, cert nearing expiry)
- [ ] **NetBox integration** — pull targets from NetBox inventory instead of a static list, reconcile discovered assets against known devices; see [ADR-005](../ADRs/ADR-005-netbox-integration.md)
- [ ] **Web UI** — browse scan history and findings without reading raw Markdown/JSON reports

## Sequencing rationale

NetBox integration and the Prometheus/Grafana pair are independent of each other and can land in either order. Discord notifications depend on the diff logic already used by the report generator, so it's a relatively small lift once prioritized. The Web UI is intentionally last — it's the most effort for the least immediate value versus just reading a Markdown report, and its design will be informed by actually using the CLI/reports for a while first.

## Not planned

- **Active scanning** (port scanning, banner grabbing directly against targets). Sentinel is intentionally a passive-data consumer of Shodan's existing index — see [ADR-001](../ADRs/ADR-001-use-python.md) and the security notes in [Configuration](Configuration.md) for why.
