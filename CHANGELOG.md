# Changelog

All notable changes to this project are documented in this file.

Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/).

Releases are git tags only; nothing is published to PyPI or a container registry yet.

## [Unreleased]

## [0.3.0] - Unreleased

Inventory, persistence and history. See [docs/Data.md](docs/Data.md) and [docs/ThreatModel.md](docs/ThreatModel.md).

### Added
- Opt-in SQLite inventory and scan history (`SENTINEL_DB` / `--db`). Commands: `sentinel asset add|list|update|remove [--purge]`, `sentinel history`, `sentinel db init|status|backup|restore|prune`.
- Inventory admission: single public IPv4/IPv6 addresses only, with a required `--authorized-by` attestation. Scope is re-checked when an inventory scan starts; any out-of-scope row stops the scan before a lookup is made.
- Per-asset scan states `observed`, `no_data` (not indexed) and `error`, plus stale-data flags (`history.stale_after_days`). Missing data is reported as UNKNOWN, never as "no exposure".
- Provider freshness: host `last_update` and per-service `seen_at`. Banner SHA-256 (`evidence_sha256`) instead of raw banners.
- Forward-only schema migrations with an automatic pre-migration backup. Newer or foreign databases are refused.
- Atomic scan saves, interrupted-scan detection, a per-database scan lock, verified backups, verified atomic restore, retention pruning and purge with `VACUUM`/`secure_delete`.
- Read-only, loopback-only live history viewer in `sentinel-web` with Host-header validation (DNS-rebinding protection), plus extra security headers.
- `history.scan_deadline_seconds`, `history.retention_days`, `SENTINEL_STALE_AFTER_DAYS`, `SENTINEL_ALLOW_DOC_ADDRESSES` (tests/trials only).
- `scripts/restore-drill.sh` (run in CI), `docs/Data.md`, `docs/ThreatModel.md`.

### Changed (intentional behaviour and output changes)
- **Shodan SDK replaced** by a small `requests`-based client: explicit connect/read timeouts, bounded retries with exponential backoff and jitter (429/5xx/timeouts only), `Retry-After` honoured (capped), 1 req/s, 10 MiB response cap, no redirects, sanitized errors. The `shodan` package and 4 transitive dependencies (click-plugins, requests-file, tldextract, xlsxwriter) were dropped. `ShodanClient.lookup_host`/`search` keep their signatures; `search` returns the first page only.
- **Targets are validated:** hostnames and CIDR ranges in config or `--target` now fail fast per target with a clear message instead of a confusing provider error. They never worked (Shodan's host lookup takes a single IP).
- **CVE severity** is derived from the provider's CVSS score (critical/high/medium/low) or `unknown`. It was always `critical`. The finding detail now reads `Port <port>/<transport>: … (provider-tagged, unverified; …)`.
- A Shodan "not indexed" response is a `not_indexed` finding (severity `unknown`), no longer a `scan_error`.
- **Reports:** "Assets scanned" is correct for live scans (it was always 0). Markdown adds a provenance note, an asset status table and freshness columns. JSON adds `report_schema: "sentinel.scan-report/2"`, `statuses`, `provider`, `synthetic`, and per service `cvss`, `seen_at` and `evidence_sha256`. **The raw `banner` field is removed.**
- Report files are created `0600` and new report directories `0700`.
- `sentinel-web` in live mode refuses non-loopback binds.

### Unchanged
- `sentinel scan` with no database configured still scans `config.yaml` targets and writes the same report files. `--target`, `--dry-run`, `--demo`, `--config` and `sentinel-web` demo mode behave as before. `/healthz` still returns exactly `{"status", "version"}`.

### Engineering: added
- `uv.lock`: reproducible, hash-pinned dependency lock for runtime and dev dependencies.
- `scripts/reproducible-build.sh`: builds the wheel twice, fails unless both builds are bit-identical, writes `dist/SHA256SUMS`, and optionally runs the test suite against the installed wheel.
- CI: Python 3.11/3.12/3.13 matrix, `mypy`, a 90% coverage gate, `pip-audit` against the lockfile, gitleaks over the full git history, reproducible-build and installed-wheel tests, and a Docker build that asserts a non-root user.
- `SECURITY.md`: vulnerability disclosure policy and supported versions.
- Public/private repository separation rules in `CONTRIBUTING.md`.

### Engineering: changed
- CI actions are pinned to full commit SHAs. The workflow token is limited to `contents: read`, and checkout does not persist credentials.
- Docker image: base images pinned by digest, dependencies installed from `uv.lock`, runs as an unprivileged user (uid 10001).
- README and docs now separate what works from what is planned. The quickstart and example config use IP addresses, because hostname and CIDR targets are not supported yet.
- `docs/Automation.md` warns against uploading live reports as Actions artifacts from public repositories, and its example pins actions by SHA.

## [0.2.0] - 2026-12-19

Git tag `v0.2.0` (commit `0c610c4`). Wheel SHA-256 `5faf505f7aeab4de67ca5b15db459e08d7491a59946198fba55a92200f8fd3c0` (reproducible with `SOURCE_DATE_EPOCH=1797736653`).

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

## [0.1.0] - 2026-08-07

Initial scaffold (never tagged).

### Added
- Project docs, ADRs, config templates and CI workflow (lint, format check, tests).
- Shodan API client (`sentinel.shodan_client`).
- Markdown and JSON report generator (`sentinel.reports`).
