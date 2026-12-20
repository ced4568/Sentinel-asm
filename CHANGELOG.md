# Changelog

All notable changes to this project are documented in this file.

Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/).

Releases are git tags only; nothing is published to PyPI or a container registry yet.

## [Unreleased]

### Added
- `uv.lock`: reproducible, hash-pinned dependency lock for runtime and dev dependencies.
- `scripts/reproducible-build.sh`: builds the wheel twice, fails unless both builds are bit-identical, writes `dist/SHA256SUMS`, and optionally runs the test suite against the installed wheel.
- CI: Python 3.11/3.12/3.13 matrix, `mypy`, a 90% coverage gate, `pip-audit` against the lockfile, gitleaks over the full git history, reproducible-build and installed-wheel tests, and a Docker build that asserts a non-root user.
- `SECURITY.md`: vulnerability disclosure policy and supported versions.
- Public/private repository separation rules in `CONTRIBUTING.md`.

### Changed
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
