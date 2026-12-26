# Changelog

All notable changes to this project are documented in this file.

Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/).

Releases are git tags only; nothing is published to PyPI or a container registry yet.

## [Unreleased]

## [0.4.4] - Unreleased

Edge-list refresh from the second pilot scan. No schema change, no new dependencies, no change to what is looked up. See [docs/Release-v0.4.4.md](docs/Release-v0.4.4.md).

### Changed
- Vercel edge ranges now include `216.150.1.0/24` and `216.150.16.0/24` (ARIN: Vercel, Inc.). Hostnames hosted on Vercel that resolve there are **info**, not **high**.

## [0.4.3] - 2026-12-23

Report-noise patch from the first live pilot scan. No schema change, no new dependencies, no change to what is looked up. See [docs/Release-v0.4.3.md](docs/Release-v0.4.3.md).

### Changed
- `dns_out_of_scope` severity now depends on the answer. An answer on a known shared provider edge (Cloudflare, Vercel, GitHub Pages) is **info**. A private, CGNAT/overlay, loopback, link-local or ULA answer is **low** ("publishes non-public address(es) ... in DNS"). Any other answer stays **high**. A name with mixed answers gets one finding per class, so an unexpected origin is never hidden behind a proxy answer. In the first pilot scan this turned 60 high lines into 55 info, 4 low and 1 high.

## [0.4.2] - 2026-12-23

Runtime patch from the first pilot dry run. No schema change, no new dependencies, no change to scanning, scope or reports. See [docs/Release-v0.4.2.md](docs/Release-v0.4.2.md).

### Changed
- `sentinel scan` exits **3** when the scan ran but every lookup failed (no network, provider outage, bad key). The scan is still saved as `failed` and its report is still written. Partial scans still exit 0 and report UNKNOWN assets. Exit codes are now documented (0 ran, 1 error, 2 usage, 3 scan failed).

### Fixed
- A report directory that can't be written (e.g. a read-only container) gives a one-line error instead of a traceback, and saved history is kept.
- A logging config that can't be applied (e.g. a file handler on a read-only filesystem) no longer stops the scan; Sentinel warns and logs to the console.

## [0.4.1] - 2026-12-22

Hardening patch. No schema change and no new dependencies. See [docs/Release-v0.4.1.md](docs/Release-v0.4.1.md) and [docs/ThreatModel.md](docs/ThreatModel.md) (T23–T25).

### Added
- `history.dns_timeout_seconds` (default 5). Hostname resolution runs in an isolated child process that is killed at the limit. All names share `scan_deadline_seconds`, and DNS time is deducted from the provider budget.
- `sentinel scope disable|enable <id>`. `scope list` shows the state and the derived-asset count.
- Opt-in `require_scope` and `allow_documentation` on `run_scan` and `ShodanClient` (off by default; the CLI turns them on).
- Live viewer: read-only *Active exposure findings*, *Unknown exposure* and *Exposure changes* sections.
- `sentinel.clock.now()` as the single wall-clock source, plus date-shift (+1 y, +5 y), provider entry-point and authorization-matrix regression suites.

### Fixed
- The scan summary counted only not-indexed and failed lookups as UNKNOWN. Stale and undated observations now count too.
- Hand-edited invalid hostname or CIDR scope rows now stop the scan before any resolution, request or write.
- DNS timeouts, an exhausted scan budget and malformed resolver answers are `dns_error` findings, never empty results.
- Provider timestamps more than one day in the future are UNKNOWN, not fresh.
- `scope add/remove/enable/disable` take the scan lock and refuse while a scan runs.
- `scope remove` on one of two overlapping blocks hands the shared addresses to the other.
- The live viewer answers 400, not 500, for non-ASCII or oversized `?scan=` ids.


## [0.4.0] - 2026-12-22

Exposure intelligence. See [docs/Data.md](docs/Data.md#exposure-intelligence-v040), [docs/Release-v0.4.0.md](docs/Release-v0.4.0.md) and [docs/ThreatModel.md](docs/ThreatModel.md) (T17–T21).

### Added
- **Schema v2** (automatic migration with `<db>.pre-v2.bak`): `scope_entries`, `policies`, `baselines`, `findings`, `finding_events`, `exceptions`; certificate columns on `observations`; `assets.scope_entry_id`.
- `sentinel scope add cidr|host`, `scope list`, `scope remove`. CIDR blocks are limited to 256 addresses (IPv4 /24, IPv6 /120) and expand into attested inventory rows. Hostnames never widen scope: addresses they resolve to are looked up only if already authorized, otherwise they are reported as `dns_out_of_scope` (HIGH).
- At most 256 provider lookups per scan; a larger target set refuses the whole scan before any lookup.
- `sentinel policy set|show`: versioned allowed-port policies per asset, with a default.
- `sentinel baseline accept|show`: accepted exposure baselines (refused from unknown results).
- `sentinel finding list|ack|events`: persisted lifecycle (`open`, `acknowledged`, `suppressed`, `resolved`, `reopened`) for `unexpected_service`, `new_service`, `removed_service`, `cve`, `cert_expiry`, `cert_change`, `unknown_state`, with an audit trail.
- `sentinel exception add|list|revoke`: exact-key suppressions that must expire within 365 days and reopen their finding on expiry or revocation.
- Certificate intelligence from the provider's indexed `ssl.cert` block (SHA-256, expiry, subject CN); `ssl_monitor.warn_days_before_expiry` now applies.
- Reports: *Exposure findings*, *Changes since the previous observation* and *UNKNOWN exposure* sections.

### Changed
- JSON report schema `sentinel.scan-report/3`: adds `exposure` (null for report-only scans) and certificate fields on services.
- Markdown table cells built from provider text collapse whitespace and escape `|`.
- `ssl_monitor.warn_days_before_expiry` must be a positive integer.
- Missing, undated or stale data never resolves a finding, becomes a baseline or serves as a diff reference; it opens `unknown_state`.
- Provider vuln keys that are not CVE IDs are dropped; hostnames, org, CVEs and finding details are escaped in Markdown reports.

### Not changed
- SQLite, single tenant. MIT licence. No new dependencies. Passive only: no scanning, no TLS handshakes.

## [0.3.0] - 2026-12-22

Inventory, persistence and history. See [docs/Data.md](docs/Data.md) and [docs/ThreatModel.md](docs/ThreatModel.md).

### Added
- Opt-in SQLite inventory and scan history (`SENTINEL_DB` / `--db`). Commands: `sentinel asset add|list|update|remove [--purge]`, `sentinel history`, `sentinel db init|status|backup|restore|prune`.
- Inventory admission: single public IPv4/IPv6 addresses only, with a required `--authorized-by` attestation (printable, at most 200 characters). The attestation is self-declared and recorded for audit. Sentinel does not verify ownership.
- Per-asset scan states `observed`, `no_data` (not indexed) and `error`, plus stale-data flags (`history.stale_after_days`). Missing data is reported as UNKNOWN, never as "no exposure".
- Provider freshness: host `last_update` and per-service `seen_at`. Banner SHA-256 (`evidence_sha256`) instead of raw banners.
- Forward-only schema migrations with an automatic pre-migration backup. Newer or foreign databases are refused.
- Atomic scan saves, interrupted-scan detection, a per-database scan lock, verified backups, verified atomic restore, retention pruning and purge with `VACUUM`/`secure_delete`.
- Read-only, loopback-only live history viewer in `sentinel-web` with Host-header validation (DNS-rebinding protection), plus extra security headers.
- `history.scan_deadline_seconds`, `history.retention_days`, `SENTINEL_STALE_AFTER_DAYS`, `SENTINEL_ALLOW_DOC_ADDRESSES` (tests/trials only).
- `scripts/restore-drill.sh` (run in CI), `docs/Data.md`, `docs/ThreatModel.md`.

### Changed (intentional behaviour and output changes)
- **Shodan SDK replaced** by a small `requests`-based client: explicit connect/read timeouts, bounded retries with exponential backoff and jitter (429/5xx/timeouts only), `Retry-After` honoured (capped), 1 req/s, 10 MiB response cap, no redirects, sanitized errors. The `shodan` package and 4 transitive dependencies (click-plugins, requests-file, tldextract, xlsxwriter) were dropped. `ShodanClient.lookup_host`/`search` keep their signatures; `search` returns the first page only.
- **Every live scan is scope-checked before any lookup**, whether its targets come from the inventory, `--target` or config `targets`. Only single public IP addresses pass. If any target is a hostname, CIDR range, private, loopback, reserved or documentation address, the whole scan is refused with a clear message and nothing is looked up. Before, private and documentation addresses were sent to Shodan, and hostnames and CIDR ranges failed with a confusing provider error (they never worked). Use `SENTINEL_ALLOW_DOC_ADDRESSES=1` only for tests and local trials. Inventory rows are re-checked at scan time, so a restored or hand-edited database cannot bypass admission.
- **CVE severity** is derived from the provider's CVSS score (critical/high/medium/low) or `unknown`. It was always `critical`. The finding detail now reads `Port <port>/<transport>: … (provider-tagged, unverified; …)`.
- A Shodan "not indexed" response is a `not_indexed` finding (severity `unknown`), no longer a `scan_error`.
- **Reports:** "Assets scanned" is correct for live scans (it was always 0). Markdown adds a provenance note, an asset status table and freshness columns. JSON adds `report_schema: "sentinel.scan-report/2"`, `statuses`, `provider`, `synthetic`, and per service `cvss`, `seen_at` and `evidence_sha256`. **The raw `banner` field is removed.**
- Report files are created `0600` and new report directories `0700`.
- `sentinel-web` in live mode refuses to bind anywhere except a loopback IP literal (`127.0.0.0/8` or `::1`). `localhost` is refused because it depends on name resolution. The bound address is added to the Host allowlist.
- **Scan deadline covers the provider too:** throttle waits, retry delays (including `Retry-After`) and connect/read timeouts are capped by the time left in `history.scan_deadline_seconds`, and a slow, trickling response is abandoned once the budget is spent.
- Database scans and restores refuse to run on platforms without POSIX file locking (native Windows) instead of running unlocked. Report-only scans without `--db` still work there.

### Unchanged
- `sentinel scan` with no database configured still scans `config.yaml` targets and writes the same report files. `--dry-run`, `--demo`, `--config` and `sentinel-web` demo mode behave as before. `--target` behaves as before for public IP addresses. `/healthz` still returns exactly `{"status", "version"}`.

### Engineering: added
- `uv.lock`: reproducible, hash-pinned dependency lock for runtime and dev dependencies.
- `scripts/reproducible-build.sh`: builds the wheel twice, fails unless both builds are bit-identical, writes `dist/SHA256SUMS`, and optionally runs the test suite against the installed wheel.
- CI: Python 3.11/3.12/3.13 matrix, `mypy`, a 90% coverage gate, `pip-audit` against the lockfile, gitleaks over the full git history, reproducible-build and installed-wheel tests, and a Docker build that asserts a non-root user.
- `SECURITY.md`: vulnerability disclosure policy and supported versions.
- `build-constraints.txt`: the build backend (hatchling 1.33.0) and its dependencies, hash-pinned. The reproducible build and the Docker image build with it, and a wrong hash fails the build.
- `scripts/sbom.sh`: CycloneDX 1.5 SBOM (uv's exporter) and a runtime licence inventory that fails CI on an unknown or non-allowlisted licence.
- `docs/Release-v0.3.0.md`: release checklist, migration, rollback and known limitations.
- Public/private repository separation rules in `CONTRIBUTING.md`.

### Engineering: changed
- CI actions are pinned to full commit SHAs. The workflow token is limited to `contents: read`, and checkout does not persist credentials.
- Docker image: base images pinned by digest, dependencies installed from `uv.lock`, the project installed as a wheel built with the hash-pinned backend, runs as an unprivileged user (uid 10001).
- The installed-wheel test step installs its test tools from the lockfile with hashes.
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
