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
- [ ] Web UI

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

## License

[MIT](LICENSE)
