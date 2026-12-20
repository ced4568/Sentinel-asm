# Changelog

All notable changes to this project are documented in this file.

Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added
- Initial project scaffold: docs, ADRs, config templates, CI workflow
- Shodan API client (`sentinel.shodan_client`)
- Markdown report generator (`sentinel.reports`)

### Planned
- Prometheus metrics exporter
- Grafana dashboards
- Discord webhook notifications
- NetBox inventory reconciliation
- Web UI (scan history browser)

## [0.2.0] - Unreleased

### Added
- Demo mode: `sentinel scan --demo` (or `SENTINEL_MODE=demo`) builds a report from bundled, clearly labelled synthetic data. No Shodan API key, config file or network access needed.
- `sentinel.demo` module and `sentinel/data/demo_scan.json` synthetic dataset (RFC 5737/3849 addresses, RFC 2606 domains, placeholder `CVE-0000-*` IDs).
- `sentinel-web` console script (`sentinel.web`): a standard-library WSGI front end with `GET /healthz` (status and version only) and `GET /` (HTML report with a "DEMO — synthetic data" banner in demo mode; a notice in live mode, never a scan).
- Runtime settings from the environment (`sentinel.settings`): `SENTINEL_MODE` (`demo`|`live`), `SENTINEL_HTTP_HOST` (default `127.0.0.1`), `SENTINEL_HTTP_PORT` (default `8080`), with validation.
- Optional `banner` argument to `generate_markdown_report`.
- Tests for settings parsing, demo data, web routes, CLI modes and a no-network guarantee for demo mode.
- `docs/demo.md`.

### Changed
- CLI imports the Shodan client lazily, only on the live scan path.
- CVE finding derivation moved to `sentinel.findings` and shared by live and demo paths. Behaviour is unchanged.

### Unchanged
- `sentinel scan` without `--demo` and without `SENTINEL_MODE` still runs a live scan and still requires `SHODAN_API_KEY`.

## [0.1.0] - Unreleased

Initial scaffold. Not yet released to PyPI.
