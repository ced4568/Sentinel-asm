# Sentinel

A self-hosted attack surface management (ASM) tool built with Python. Sentinel asks Shodan what its index already knows about **IP addresses you are authorized to monitor** and reports the exposed services and Shodan-tagged CVEs. Then you find out about a forgotten open port from your own tooling, not from someone else's Shodan search.

Sentinel is **passive**: it only reads Shodan's existing index. It never port-scans, probes or exploits anything. Shodan data shows what Shodan saw at some point, not a live reachability test or confirmed vulnerability.

## What works today (v0.4.0)

- Shodan host lookups for single IPv4/IPv6 addresses, with timeouts, bounded retries, rate limiting and an overall scan deadline
- Per-service port, transport, product, version and *seen* time, plus Shodan-tagged CVE IDs with CVSS-based severity (or `unknown`)
- Explicit per-asset state: observed, **unknown (not indexed)**, **unknown (lookup failed)**, and stale-data flags. Missing data is never reported as "no exposure"
- Opt-in **inventory and scan history** in SQLite (`SENTINEL_DB`): authorization attestation, history, retention, purge, verified backup/restore, safe migrations. See [Data](docs/Data.md)
- **Exposure intelligence** (v0.4.0, with `SENTINEL_DB`): allowed-port policies, accepted baselines, change detection, a persisted finding lifecycle with audit trail, expiring exceptions, provider-observed certificate expiry/change, and an explicit UNKNOWN section. Missing or stale data never resolves a finding
- **Bounded scope** (v0.4.0): authorized CIDR blocks of at most 256 addresses and hostnames that can never widen scope; at most 256 lookups per scan
- Markdown and JSON reports (owner-only files; raw banners never exported)
- Demo mode with bundled synthetic data (no API key, no network, no database)
- `sentinel-web`: `GET /healthz`, a demo report page, and a **read-only, loopback-only live history viewer** with active exposure findings, UNKNOWN exposure and exposure changes (v0.4.1; no acknowledge or exception actions)

## Planned (not implemented)

ntfy/Discord notifications (v0.5.0); Prometheus metrics and Grafana dashboards (v0.6.0); NetBox read-only reconciliation (v0.7.0); authentication (no later than v0.8.0). Config keys for these features exist in `config.example.yaml` but currently do nothing. See [`docs/Roadmap.md`](docs/Roadmap.md).

## How it runs

```
config targets / --target ──► sentinel scan ──► Shodan API (read-only index lookups)
                                    │
                                    └──► Markdown / JSON reports
```

Sentinel runs as a scheduled job (cron or systemd timer; see [Automation](docs/Automation.md)). The planned architecture is in [`docs/Architecture.md`](docs/Architecture.md); the reasoning behind key decisions is in [`ADRs/`](ADRs/).

## Quickstart

```bash
git clone https://github.com/ced4568/Sentinel-asm.git
cd Sentinel-asm
cp config/config.example.yaml config/config.yaml   # list the IPs you're authorized to monitor
cp .env.example .env                               # add your Shodan API key
pip install -e .
sentinel scan --target 203.0.113.10                # replace with an IP you own
```

Only monitor addresses you own or are explicitly authorized to assess. Full details: [`docs/Installation.md`](docs/Installation.md) and [`docs/Configuration.md`](docs/Configuration.md).

## Demo mode and web front end

Try Sentinel without a Shodan API key. Demo mode renders a report from bundled, clearly labelled **synthetic** data (documentation-only IPs and `example.*` domains). It never contacts Shodan or scans anything.

```bash
python -m venv .venv && source .venv/bin/activate
pip install -e .
SENTINEL_MODE=demo sentinel-web
# in another terminal:
curl localhost:8080/healthz      # {"status": "ok", "version": "0.3.0"}
# then browse to http://localhost:8080/ for the HTML report ("DEMO — synthetic data" banner)
```

CLI equivalent: `sentinel scan --demo` writes `reports/demo-scan-<timestamp>.md`.

| Variable | Default | Meaning |
|---|---|---|
| `SENTINEL_MODE` | `demo` (web), `live` (CLI) | `demo` uses synthetic data; `live` uses Shodan and needs `SHODAN_API_KEY` |
| `SENTINEL_HTTP_HOST` | `127.0.0.1` | Address `sentinel-web` binds to |
| `SENTINEL_HTTP_PORT` | `8080` | Port `sentinel-web` listens on (1–65535) |

| Route | Purpose |
|---|---|
| `GET /healthz` | Load-balancer health check. Returns only `{"status": "ok", "version": "..."}` |
| `GET /` | HTML attack-surface report. Synthetic report in demo mode. In live mode it shows stored history from `SENTINEL_DB` read-only, and never starts a scan |

**Security notes**

- `sentinel-web` binds to `127.0.0.1` by default. Set `SENTINEL_HTTP_HOST=0.0.0.0` only inside a container or behind a load balancer or reverse proxy you control.
- `/healthz` returns a fixed status and the package version. It never includes mode, configuration, keys, hostnames, IP addresses, file paths or environment values, and a test enforces this.
- Web requests never start scans in either mode.
- **Live mode** refuses to bind to anything but loopback and rejects requests whose `Host` header isn't the loopback address and port (DNS-rebinding protection). There is no authentication yet: use an SSH tunnel or a private overlay network for remote access, never a public reverse proxy.
- Responses send `nosniff`, `DENY` framing, `no-referrer`, `no-store` and, for HTML, a restrictive Content-Security-Policy with no scripts.
- The server is the Python standard library's `wsgiref` with threads. It is fine for demos and health checks. For production traffic, put it behind a reverse proxy or run the WSGI app (`sentinel.web:create_app`) under a production WSGI server.

More detail: [`docs/demo.md`](docs/demo.md).

## Documentation

| Doc | Purpose |
|---|---|
| [Architecture](docs/Architecture.md) | How the pieces fit together |
| [Installation](docs/Installation.md) | Getting it running |
| [Configuration](docs/Configuration.md) | config.yaml and .env reference |
| [API](docs/API.md) | Internal module/API reference |
| [Dashboards](docs/Dashboards.md) | Grafana dashboard plan (not implemented) |
| [Automation](docs/Automation.md) | Scheduling scans (cron, systemd, GitHub Actions) |
| [Roadmap](docs/Roadmap.md) | What's built, what's next |
| [Development](docs/Development.md) | Contributing, testing, local dev setup |
| [Demo mode](docs/demo.md) | Synthetic data, demo/live separation, web front end |
| [Data](docs/Data.md) | Inventory, history states, schema, retention, backup/restore, report schema changes |
| [Threat model](docs/ThreatModel.md) | Threats, controls and the tests that enforce them |
| [Release v0.4.0](docs/Release-v0.4.0.md) | Release notes, upgrade from 0.3.0, rollback, known limitations |
| [Release v0.3.0](docs/Release-v0.3.0.md) | Release notes, upgrade steps, rollback, known limitations |
| [Security policy](SECURITY.md) | Reporting vulnerabilities, supported versions |

## License

[MIT](LICENSE)
