# Sentinel

An automated attack surface management (ASM) platform built with Python. Sentinel continuously scans your public-facing infrastructure via Shodan, cross-references it against your NetBox inventory, and reports on exposure, CVEs, and certificate health — so you find out about a misconfigured open port from your own tooling, not from Shodan's public search bar being used against you.

## Features

- Shodan API integration for internet-exposure discovery
- Internet exposure reports (Markdown + JSON)
- CVE lookups against discovered services
- SSL/TLS certificate expiry monitoring
- NetBox integration for asset inventory reconciliation
- Prometheus metrics endpoint
- Grafana dashboards
- Discord notifications for new exposures
- Markdown report generation for point-in-time audits

## Architecture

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

Sentinel runs as a scheduled job (cron, systemd timer, or GitHub Actions), pulls known assets from NetBox, queries Shodan for each, diffs the result against the previous run, and fans out findings to Markdown reports, Prometheus metrics, and Discord.

## Screenshots

_Coming soon — see [`screenshots/`](screenshots/) once the Grafana dashboards are built (tracked in the roadmap below)._

## Technologies

- Python
- Docker
- Grafana
- Prometheus
- NetBox
- Shodan
- GitHub Actions

## Roadmap

- [x] Shodan API client
- [x] Markdown report generation
- [ ] Prometheus metrics + Grafana dashboards
- [ ] Discord notifications
- [ ] NetBox integration
- [x] Demo mode and lightweight web front end (`/`, `/healthz`)
- [ ] Web UI (scan history browser)

See [`docs/Roadmap.md`](docs/Roadmap.md) for detail and [`ADRs/`](ADRs/) for the reasoning behind key design decisions.

## Quickstart

```bash
git clone https://github.com/ced4568/sentinel-asm.git
cd sentinel-asm
cp config/config.example.yaml config/config.yaml
cp .env.example .env
# fill in your Shodan API key in .env
pip install -e .
sentinel scan --target your-domain.com
```

Full installation and configuration details: [`docs/Installation.md`](docs/Installation.md) and [`docs/Configuration.md`](docs/Configuration.md).

## Demo mode and web front end

Try Sentinel without a Shodan API key. Demo mode renders a report from bundled, clearly labelled **synthetic** data (documentation-only IPs and `example.*` domains). It never contacts Shodan or scans anything.

```bash
python -m venv .venv && source .venv/bin/activate
pip install -e .
SENTINEL_MODE=demo sentinel-web
# in another terminal:
curl localhost:8080/healthz      # {"status": "ok", "version": "0.2.0"}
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
| `GET /` | HTML attack-surface report. Synthetic report in demo mode. In live mode it shows a notice and never starts a scan |

**Security notes**

- `sentinel-web` binds to `127.0.0.1` by default. Set `SENTINEL_HTTP_HOST=0.0.0.0` only inside a container or behind a load balancer or reverse proxy you control.
- `/healthz` returns a fixed status and the package version. It never includes mode, configuration, keys, hostnames, IP addresses, file paths or environment values, and a test enforces this.
- Web requests never start scans in either mode.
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
| [Dashboards](docs/Dashboards.md) | Grafana dashboard setup (planned) |
| [Automation](docs/Automation.md) | Scheduling scans (cron, systemd, GitHub Actions) |
| [Roadmap](docs/Roadmap.md) | What's built, what's next |
| [Development](docs/Development.md) | Contributing, testing, local dev setup |
| [Demo mode](docs/demo.md) | Synthetic data, demo/live separation, web front end |

## License

[MIT](LICENSE)
