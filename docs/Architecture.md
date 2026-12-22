# Architecture

## Current (v0.3.0)

Sentinel is a scheduled CLI job plus an optional minimal web front end. Each `sentinel scan` run:

1. Loads targets: the enabled inventory assets if a database is configured (`SENTINEL_DB`), otherwise `config.yaml` or `--target`. Single IPv4/IPv6 addresses only.
2. Looks each one up in Shodan's existing index, with timeouts, bounded retries, rate limiting and an overall deadline. Sentinel never scans targets itself.
3. Records one state per asset (observed / not indexed / lookup failed) and derives CVE findings, with CVSS severity or `unknown`.
4. With a database, saves the scan atomically and prunes old history. Then writes Markdown/JSON reports (0600).

There is no diffing between runs yet (v0.4.0).

```
inventory (SENTINEL_DB) ─┐
config targets/--target ─┴─► sentinel scan ──► Shodan API (read-only index lookups)
                                   │
                                   ├──► SQLite history (opt-in, 0600)
                                   └──► Markdown / JSON reports (0600)

sentinel-web ──► GET /healthz (status + version)
             └─► GET /        demo: synthetic report
                              live: read-only view of SQLite history (loopback + Host check)
```

## Module layout

```
src/sentinel/
├── cli.py             # `sentinel` entrypoint (scan, demo/live selection)
├── config.py          # config.yaml + .env loading/validation
├── settings.py        # runtime env settings (mode, bind host/port)
├── scope.py           # target validation: single IPs; public-only for the inventory
├── scan.py            # scan orchestration (injected lookup, overall deadline)
├── store.py           # SQLite inventory/history, migrations, backup/restore, prune/purge
├── shodan_client.py   # Shodan REST client (timeouts, retries, rate limit, sanitized errors)
├── findings.py        # pure finding derivation (shared by live and demo)
├── reports.py         # Markdown/JSON report generation
├── demo.py            # synthetic demo data loader (never touches the network)
├── web.py             # `sentinel-web` stdlib WSGI front end
├── models.py          # shared dataclasses (Asset, HostResult, AssetStatus, Finding, ScanResult)
└── data/demo_scan.json
```

## Planned

See [Roadmap](Roadmap.md). Next: policy and change detection (v0.4.0), notifications (v0.5.0), metrics (v0.6.0), NetBox read-only reconciliation (v0.7.0) and authentication (v0.8.0). Each one is added as a small module. Provider adapters, persistence, policy evaluation, reporting, web and notifiers stay separate.

## Design principles

- **Passive only.** Sentinel only queries Shodan's existing index. It never actively scans, probes or exploits targets. See [ADR-001](../ADRs/ADR-001-use-python.md) and the security notes in [Configuration](Configuration.md).
- **Reported, not confirmed.** Shodan data shows what Shodan observed at some time, not live reachability or exploitability. Missing data is unknown, never "compliant".
- **Demo and live never mix.** Demo mode uses bundled synthetic data and never loads the provider client, opens a connection or opens a database. Demo results are marked synthetic and the store refuses them.
- **Sinks are independent.** Reports, and later metrics and notifications, are separate optional outputs.
