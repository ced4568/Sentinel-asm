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

- `asset add` accepts only **single public IPv4/IPv6 addresses**. Private, loopback, link-local, multicast, reserved, shared (CGNAT) and unspecified addresses are refused.
- `scope add cidr <block>` (v0.4.0) authorizes a block of **at most 256 addresses** (IPv4 `/24` or smaller, IPv6 `/120` or smaller). Larger blocks are refused, never truncated. Every address in the block must pass the public-address check. At scan time the block's addresses become inventory rows carrying the entry's attestation (`scope_note` says which entry). `asset remove` on one of them wins over expansion: it is not re-added. `scope remove` removes the entry and stops scanning the assets it created (history kept).
- `scope disable <id>` / `scope enable <id>` (v0.4.1) pause and resume an entry without deleting anything. While disabled, a hostname entry is not resolved and a block's derived assets are not looked up; their rows and history stay. `enable` re-validates the entry first, and never brings back an asset you removed (`asset remove`) or paused (`asset update --disable`) individually, nor does removing and re-adding the entry. An explicitly added asset inside a block is independent of it: disabling or removing the block does not touch it. When two blocks overlap, an address stays in scope while any enabled block covers it, and `scope remove` on one of them hands the shared addresses to the other instead of removing them. `scope add`, `remove`, `enable` and `disable` take the scan lock: they refuse while a scan is running. `scope list` shows each entry's state and derived asset count.
- `scope add host <name>` (v0.4.0) records a hostname. **A hostname never widens scope.** It is resolved at scan time, and the scan only covers addresses that are already authorized (an inventory asset or an address in an authorized CIDR block). Any other address it resolves to is reported as a `dns_out_of_scope` finding and is **not** looked up. Severity (v0.4.3): INFO for a known shared provider edge (Cloudflare, Vercel, GitHub Pages), LOW for a non-public answer (private, CGNAT/overlay, loopback, link-local, ULA), HIGH for anything else. Resolution failures are reported, never guessed around.
- A scan performs at most **256 provider lookups**. If the inventory plus expanded scope would exceed that, the whole scan is refused before any lookup.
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

## Exposure intelligence (v0.4.0)

Evaluated after every saved inventory scan. Only a **usable observation** counts as evidence: state `observed`, with a provider last-update time, no older than `stale_after_days` when its scan ran. An observation without a provider timestamp is of unknown age and is treated as UNKNOWN.

- **Policies:** `sentinel policy set <address>|--default --allow 443/tcp --allow 80 --by <name>`. The asset policy wins over the default. No policy means no `unexpected_service` checks. Every change creates a new version; old versions are kept.
- **Baselines:** `sentinel baseline accept <address> [--scan N] --by <name>` accepts the services observed in a scan (default: the latest usable one). Refused for `no_data`, `error`, undated and stale results. Pass `--stale-after-days` (or `SENTINEL_STALE_AFTER_DAYS`) if your `history.stale_after_days` is not 30.
- **Findings** (`sentinel finding list|ack|events`): `unexpected_service` (outside policy, HIGH), `new_service` (not in the baseline), `removed_service`, `cve` (one per service and CVE, CVSS severity), `cert_expiry` (provider-observed certificate within `ssl_monitor.warn_days_before_expiry`), `cert_change`, and `unknown_state`.
- **Lifecycle:** `open` → `acknowledged` (by a person) → `resolved` (absent from a fresh observed scan) → `reopened` (seen again). Every change is written to `finding_events` with the actor and reason.
- **Missing or stale data never resolves a finding**, never produces a diff and never clears exposure. It opens an `unknown_state` finding instead, and the report lists the asset under *UNKNOWN exposure*.
- **Exceptions:** `sentinel exception add <address> --kind K --key KEY --reason R --days N --by <name>` suppresses exactly one finding. `--days` is required (1–365). When an exception expires or is revoked, the finding reopens at the next scan. `unknown_state` cannot be excepted.
- **Change detection:** each report compares every asset with its previous *usable* observation: added, removed, and changed (product, version or certificate) ports.
- **Certificates:** parsed only from the provider's indexed `ssl.cert` block (SHA-256, expiry, subject CN). Sentinel never performs a TLS handshake.

## Schema (v2)

`PRAGMA user_version` holds the schema version. Tables are `STRICT` and foreign keys are enforced.

| Table | Purpose |
|---|---|
| `meta` | `dataset=live` marker (a database without it is refused), `created_by_version` |
| `assets` | address, family (4/6), label, `authorized_by`, `authorized_at`, scope note, enabled, soft-delete timestamp |
| `scans` | start/finish time, status (`running`, `ok`, `partial`, `failed`, `interrupted`), provider, Sentinel version |
| `asset_scan_status` | per scan and asset: state, provider last update, hostnames, org, sanitized error |
| `observations` | per scan and asset: port, transport, product, version, CVE ids, CVSS scores, provider seen-at, banner SHA-256, certificate SHA-256 / not-after / subject (v2), confidence (`provider_reported`) |
| `scope_entries` (v2) | authorized CIDR blocks and hostnames, with attestation |
| `policies` (v2) | versioned allowed ports per asset or default (`asset_id` NULL) |
| `baselines` (v2) | accepted services per asset, source scan, who accepted it and when |
| `findings` (v2) | one row per (asset, kind, key): severity, state, detail, first/last/resolved scan, provider observed-at, confidence |
| `finding_events` (v2) | append-only state history: from, to, actor, reason |
| `exceptions` (v2) | suppression for one (asset, kind, key) with a mandatory expiry; revocable |

`assets` gains `scope_entry_id` (v2). The per-scan findings in reports are still derived from observations; the lifecycle tables hold state across scans.

## Integrity and concurrency

- A scan is written in a single transaction. If Sentinel is killed mid-scan, nothing partial is saved. The scan row stays `running` and is marked `interrupted` by the next scan.
- An exclusive lock file (`<db>.lock`) stops two scans, or a scan and a restore, from running against the same database at once (POSIX only).
- The web viewer opens the database **read-only** on every request.

## Migrations and rollback

- Migrations are forward-only. Each runs in one transaction and is applied automatically by any writing CLI command. Before migrating an existing database, Sentinel writes `<db>.pre-v<N>.bak`.
- A database from a **newer** Sentinel is refused ("upgrade Sentinel") rather than modified.
- **Rollback:** reinstall the previous wheel (check its SHA-256 against the release tag), then `sentinel db restore <db>.pre-v<N>.bak --yes`. For v0.4.0 → v0.3.0 that file is `<db>.pre-v2.bak`. v0.3.0 refuses a v2 database, so restoring the backup is required. Scans, policies, baselines, findings and exceptions recorded after the upgrade are lost on rollback; take `sentinel db backup` first if you may want them back.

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
