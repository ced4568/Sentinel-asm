# Roadmap

Sentinel is a passive, self-hosted ASM tool for addresses you are authorized to monitor. Each release has an acceptance gate. A release ships only when its gate passes with mocked providers and synthetic data.

**Security prerequisite, regardless of version order:** live data is never exposed over a network without authentication. Until authentication ships (no later than v0.8.0), the live viewer binds to loopback only. Remote access means an SSH tunnel or a private overlay network to that loopback port, never a public reverse proxy. The public demo is synthetic only.

## Done

- **v0.1.0**: Shodan client for single-IP host lookups; Markdown/JSON reports.
- **v0.2.0**: synthetic demo mode, `sentinel-web` (`/healthz`, demo report), runtime settings.
- **v0.3.0**: inventory, persistence, history, hardening.
- **v0.4.0** *(in review)*: see the table below. Implemented as specified, with SQLite retained.

## Planned

| Release | Deliverables | Acceptance gate |
|---|---|---|
| v0.3.0 | Asset inventory (single public IPs, with authorization attestation), SQLite persistence, schema migrations with automatic pre-migration backup, observation history, backup/restore/prune/purge, provider freshness and confidence indicators (observed / not indexed / lookup failed / stale), bounded provider timeouts and retries, loopback-only read-only live viewer | CRUD, migration and restore tests, provenance fields, no cross-mode (demo/live) leakage, no secrets in logs/errors/reports, v0.2.0 CLI and `/healthz` compatibility |
| v0.4.0 | Policy engine (per-asset allowed ports), finding lifecycle, change detection, IPv4/IPv6 comparison, **hostname resolution and authorized CIDR expansion** with explicit scope rules, **certificate expiry monitoring**, authoritative CVSS severity | Added/removed/unknown/stale observation tests; exception expiry; no diff across missing data |
| v0.4.2 | Runtime patch: documented exit codes (3 = every lookup failed), clean errors for unwritable report directories, console fallback for unusable logging config. No schema change | `test_runtime_fixes.py` |
| v0.4.3 | Report noise: shared-provider-edge DNS answers are info, non-public answers low, others stay high. No schema change | `test_dns_edges.py` |
| v0.4.4 | Edge-list refresh: two more Vercel ranges (216.150.1.0/24, 216.150.16.0/24). No schema change | `test_dns_edges.py` |
| v0.4.1 | Hardening patch: bounded DNS inside the scan budget, controlled clock and date-shift tests, provider entry-point inventory and opt-in library scope guard, `scope enable`/`disable`, read-only exposure panels in the live viewer. No schema change | `test_dns_timeout.py`, `test_date_shift.py`, `test_authorization.py`, `test_scope_toggle.py`, `test_web_exposure.py` |
| v0.5.0 | ntfy and Discord adapters, notification outbox, deduplication, retry/backoff, redaction | Mock delivery, failure recovery, no secrets in logs, SSRF protection for configurable URLs |
| v0.6.0 | Prometheus metrics, Grafana dashboards, structured logs | Bounded label cardinality, dashboard import, no sensitive labels |
| v0.7.0 | NetBox read-only inventory reconciliation | Mock API, pagination, mapping, conflict handling; no writeback |
| v0.8.0 | **Basic authentication** (prerequisite for any remote live access), scheduler, job locking, quotas, report exports, hardened deployment with **secure deployment documentation** | Unauthenticated access denied, job locking, missed-job handling, backup/restore drill in container |
| v0.9.0 | Roles, authorization matrix, audit trail, multi-organization design and isolation | Authorization matrix tests, tenant isolation negative tests |
| v1.0.0 | Stable community release: **release support and migration policy**, **SBOM**, **dependency and license inventory**, packaging, hardening, docs | Full regression, dependency and secret scans, clean install, restore drill, maintainer release approval |

Ongoing from v0.2.x: CI with SHA-pinned actions, locked dependencies, `pip-audit`, gitleaks, reproducible wheels, and a [vulnerability disclosure policy](../SECURITY.md).

## Not planned

- **Active scanning** (port scanning, banner grabbing, exploitation against targets). Sentinel only consumes Shodan's existing index.
- **Automatic remediation** (firewall or network changes). Sentinel reports; people decide.
