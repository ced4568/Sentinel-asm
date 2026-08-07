# Architecture

## Overview

Sentinel is a scheduled job, not a long-running server (with the exception of the optional Prometheus exporter). Each run:

1. Loads targets — either the static list in `config.yaml`, or pulled live from NetBox if `netbox.enabled: true`.
2. Queries the Shodan API for each target.
3. Diffs the result against the previous run's snapshot to identify new hosts, new open ports, new CVEs, and certificates nearing expiry.
4. Fans out findings to configured sinks: Markdown/JSON reports, Prometheus metrics, Discord webhook.

```
                        ┌──────────────┐
                        │   Shodan     │
                        │   API        │
                        └──────┬───────┘
                               │
┌──────────────┐       ┌───────▼───────┐       ┌──────────────┐
│   NetBox      │◄─────►│   Sentinel    │──────►│  Prometheus  │
│  (inventory)  │       │   Core        │       │   /metrics   │
└──────────────┘       └───────┬───────┘       └──────┬───────┘
                               │                       │
                    ┌──────────┼──────────┐     ┌──────▼───────┐
                    │                      │     │   Grafana    │
             ┌──────▼──────┐      ┌────────▼───┐ │  Dashboards  │
             │  Markdown   │      │  Discord   │ └──────────────┘
             │  Reports    │      │  Webhook   │
             └─────────────┘      └────────────┘
```

## Module layout

```
src/sentinel/
├── cli.py             # entrypoint, argument parsing
├── config.py           # config.yaml + .env loading/validation
├── shodan_client.py     # Shodan API wrapper
├── reports.py           # Markdown/JSON report generation
├── netbox_client.py      # NetBox integration (planned)
├── metrics.py            # Prometheus exporter (planned)
├── notifiers/
│   └── discord.py         # Discord webhook notifier (planned)
└── models.py             # shared dataclasses (Asset, Finding, ScanResult)
```

## Design principles

- **Read-only against targets.** Sentinel only ever queries Shodan's existing index — it does not perform active scanning of your infrastructure. See [ADR-001](../ADRs/ADR-001-use-python.md) and the security notes in [Configuration](Configuration.md).
- **Diff-based alerting.** Every finding is compared against the last snapshot so notifications represent genuine *changes* in exposure, not a re-announcement of the same open port every run.
- **Sinks are independent.** Reports, metrics, and Discord notifications are separate, optional outputs — disabling one doesn't affect the others.

See individual ADRs in [`../ADRs/`](../ADRs/) for the reasoning behind specific technology choices.
