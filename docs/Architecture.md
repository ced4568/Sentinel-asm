# Architecture

## Current (v0.2.0)

Sentinel is a scheduled CLI job plus an optional minimal web front end. Each `sentinel scan` run:

1. Loads targets from `config.yaml` (or `--target`). Single IPv4/IPv6 addresses only.
2. Looks each one up in Shodan's existing index. Sentinel never scans targets itself.
3. Derives one finding per service that carries Shodan-tagged CVEs.
4. Writes a Markdown and/or JSON report.

There is no persistence yet, so there is no history or diffing between runs.

```
config targets / --target ──► sentinel scan ──► Shodan API (read-only index lookups)
                                    │
                                    └──► Markdown / JSON reports

sentinel-web ──► GET /healthz (status + version)
             └─► GET /        (synthetic demo report; live mode shows a notice and never scans)
```

## Module layout

```
src/sentinel/
├── cli.py             # `sentinel` entrypoint (scan, demo/live selection)
├── config.py          # config.yaml + .env loading/validation
├── settings.py        # runtime env settings (mode, bind host/port)
├── shodan_client.py   # Shodan host lookup / search wrapper
├── findings.py        # pure finding derivation (shared by live and demo)
├── reports.py         # Markdown/JSON report generation
├── demo.py            # synthetic demo data loader (never touches the network)
├── web.py             # `sentinel-web` stdlib WSGI front end
├── models.py          # shared dataclasses (Asset, HostResult, Finding, ScanResult)
└── data/demo_scan.json
```

## Planned

See [Roadmap](Roadmap.md). In order: SQLite inventory and history (v0.3.0), then policy and change detection (v0.4.0), notifications (v0.5.0), metrics (v0.6.0), NetBox read-only reconciliation (v0.7.0) and authentication (v0.8.0). Each one is added as a small module. Provider adapters, persistence, policy evaluation, reporting, web and notifiers stay separate.

## Design principles

- **Passive only.** Sentinel only queries Shodan's existing index. It never actively scans, probes or exploits targets. See [ADR-001](../ADRs/ADR-001-use-python.md) and the security notes in [Configuration](Configuration.md).
- **Reported, not confirmed.** Shodan data shows what Shodan observed at some time, not live reachability or exploitability. Missing data is unknown, never "compliant".
- **Demo and live never mix.** Demo mode uses bundled synthetic data and never loads the Shodan SDK or opens a connection.
- **Sinks are independent.** Reports, and later metrics and notifications, are separate optional outputs.
