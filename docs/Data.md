# Data: inventory, history, retention, backup

From v0.3.0 Sentinel can keep a **live** inventory and scan history in a local SQLite database. It is opt-in: set `SENTINEL_DB` (or pass `--db`). Without it, `sentinel scan` behaves as before and keeps nothing.

The database describes your real exposure. Treat it, its backups and live reports like secrets.

## Quick start

```bash
export SENTINEL_DB=/var/lib/sentinel/sentinel.db
sentinel db init                                   # creates the file 0600 (directory 0700)
sentinel asset add 198.51.100.7 --authorized-by "Jane Doe (owner)" --label web-01
sentinel scan                                      # scans enabled inventory assets, saves history
sentinel history                                   # per-scan, per-asset state and ports
SENTINEL_MODE=live sentinel-web                    # read-only viewer on 127.0.0.1:8080
```

## Inventory and authorized scope

- Only **single public IPv4/IPv6 addresses** are accepted. Private, loopback, link-local, multicast, reserved, shared (CGNAT) and unspecified addresses are refused, and so are hostnames and CIDR ranges (planned for v0.4.0).
- `--authorized-by` is required: printable text, at most 200 characters. It records who attests that monitoring the address is authorized, with a timestamp. **It is a self-declared attestation for audit, not verified ownership.** Sentinel cannot check who owns an address. Monitor only what you own or are explicitly authorized to assess. Re-adding a removed asset requires a new attestation, and `asset update` cannot change it.
- `asset remove` stops scanning but keeps history. `asset remove --purge` deletes the asset and all of its history, then compacts the file (`VACUUM`, with `secure_delete` on) so the data no longer exists in the database file. Backups and `.bak` files made earlier still contain it: delete those too if authorization was revoked.
- `--target` still works for ad-hoc lookups. With a database configured, those results are report-only and never saved.
- RFC 5737/3849 documentation addresses are accepted only when `SENTINEL_ALLOW_DOC_ADDRESSES=1` is set. That switch exists for tests and local trials.

## What a scan records

Every asset in a scan ends in exactly one state:

| State | Meaning | Shown as |
|---|---|---|
| `observed` | The provider returned an indexed record | `OBSERVED`, or `OBSERVED (STALE)` if the provider's last update is older than `stale_after_days` (default 30) |
| `no_data` | The provider has no record (HTTP 404) | `UNKNOWN (not indexed)`. This is **not** "no open ports" |
| `error` | Timeout, rate limit, auth failure, malformed response, deadline exceeded | `UNKNOWN (lookup failed)` plus a sanitized reason |

Missing data is never treated as compliant or "no exposure". All data is **provider-reported**: what Shodan indexed at the times shown, not a live reachability test. Provider-tagged CVEs are not verified exploitability.

Freshness is kept at two levels: the provider's `last_update` per host and the per-service `timestamp` (shown as *Seen*). Sentinel also records when it ran the scan.

**CVE severity** is the highest provider-supplied CVSS score among a service's CVEs, mapped to the CVSS v3 bands (critical ≥ 9.0, high ≥ 7.0, medium ≥ 4.0, low > 0). If no score is available it is `unknown`. Before v0.3.0 every CVE was labelled `critical`.

**Banners:** raw service banners are not stored or exported (they can contain sensitive strings). Only a SHA-256 of each raw banner is kept (`evidence_sha256`), so a later version can tell when a banner changed without keeping its contents.

## Schema (v1)

`PRAGMA user_version` holds the schema version. Tables are `STRICT` and foreign keys are enforced.

| Table | Purpose |
|---|---|
| `meta` | `dataset=live` marker (a database without it is refused), `created_by_version` |
| `assets` | address, family (4/6), label, `authorized_by`, `authorized_at`, scope note, enabled, soft-delete timestamp |
| `scans` | start/finish time, status (`running`, `ok`, `partial`, `failed`, `interrupted`), provider, Sentinel version |
| `asset_scan_status` | per scan and asset: state, provider last update, hostnames, org, sanitized error |
| `observations` | per scan and asset: port, transport, product, version, CVE ids, CVSS scores, provider seen-at, banner SHA-256, confidence (`provider_reported`) |

Findings are derived when read, not stored. A persisted finding lifecycle arrives in v0.4.0 as schema v2.

## Integrity and concurrency

- A scan is written in a single transaction. If Sentinel is killed mid-scan, nothing partial is saved. The scan row stays `running` and is marked `interrupted` by the next scan.
- An exclusive lock file (`<db>.lock`) stops two scans, or a scan and a restore, from running against the same database at once (POSIX only).
- The web viewer opens the database **read-only** on every request.

## Migrations and rollback

- Migrations are forward-only. Each runs in one transaction and is applied automatically by any writing CLI command. Before migrating an existing database, Sentinel writes `<db>.pre-v<N>.bak`.
- A database from a **newer** Sentinel is refused ("upgrade Sentinel") rather than modified.
- **Rollback:** reinstall the previous wheel (check its SHA-256 against the release tag), then `sentinel db restore <db>.pre-v<N>.bak --yes`.

## Retention

- `history.retention_days` (default 365) is applied after every saved scan. `sentinel db prune --days N` does the same on demand. The newest scan is always kept, and the file is compacted afterwards.

## Backup and restore

```bash
sentinel db backup /secure/backups/sentinel-$(date +%F).db   # online-safe, verified, 0600, never overwrites
sentinel db restore /secure/backups/sentinel-2026-12-20.db    # asks for confirmation
```

A restore checks the backup's integrity, that it is a live dataset and that its schema is not newer than the installed Sentinel. It then swaps it in atomically and keeps the previous database as `<db>.pre-restore.bak`. A backup that fails any check is refused and the live database is left untouched.

`scripts/restore-drill.sh` runs the whole procedure on synthetic data. CI runs it on every push.

## Report output changes (v0.3.0)

- Markdown reports add a provenance note, an **Asset status** table and *Provider last update* / *Seen* columns. "Assets scanned" now counts every target (it was always 0 for live scans).
- JSON reports add `"report_schema": "sentinel.scan-report/2"`, `statuses`, `provider`, `synthetic`, and per service `cvss`, `seen_at` and `evidence_sha256`. The raw `banner` field is **removed**.
- Findings: `new_cve` severity comes from CVSS (or `unknown`), and the detail reads `Port <port>/<transport>: <CVEs> (provider-tagged, unverified; ...)`. New kind `not_indexed` (severity `unknown`).
- Report files are created `0600` and new report directories `0700`.
