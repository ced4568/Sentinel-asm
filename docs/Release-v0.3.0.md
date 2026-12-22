# Release v0.3.0 — checklist, migration, rollback

Status: **release candidate.** Not tagged or published until the maintainer approves the exact commit.

## Proposed release notes

**Sentinel 0.3.0: inventory, history and a hardened provider.**

- **Asset inventory and scan history (opt-in).** Point `SENTINEL_DB` (or `--db`) at a SQLite file. Then add the addresses you are authorized to monitor with `sentinel asset add <ip> --authorized-by "<who>"`, scan them with `sentinel scan`, and review changes with `sentinel history`. Backups, verified restore, retention pruning and purge are built in.
- **Honest results.** Every asset ends in exactly one state: observed, not indexed, or lookup failed. Missing data is shown as UNKNOWN, never as "no exposure". Stale provider data is flagged. CVE severity comes from the provider's CVSS score, or `unknown` when there is none.
- **Scope enforced on every live scan.** Only single public IP addresses are looked up, whether they come from the inventory, `--target` or the config. One out-of-scope target stops the whole scan before any lookup.
- **Hardened Shodan client.** The SDK is replaced by a small client with timeouts, bounded retries, rate limiting, a response size cap and no redirects. The scan deadline caps all of it, and errors never contain the API key.
- **Read-only local history viewer.** `sentinel-web` in live mode shows scan history. It binds only to a loopback IP and rejects unexpected Host headers.
- **Privacy.** Raw banners are no longer stored or reported, only a SHA-256 of each. Databases, backups and reports are created readable by the owner only.

Full details: [CHANGELOG](../CHANGELOG.md), [Data](Data.md), [Threat model](ThreatModel.md).

## Upgrading from 0.2.0

Nothing changes unless you opt in to the database, except for the points below.

1. **Live targets must be single public IPs.** A config or `--target` entry that is a hostname, a CIDR range, or a private, loopback, reserved or documentation address now stops the scan with "Refusing to scan: out of scope target(s) …". Hostnames and CIDR ranges never worked. Private and documentation addresses used to be sent to Shodan to no purpose. Fix the listed entries. Hostname and CIDR support is planned for v0.4.0.
2. **Report consumers.**
   - JSON reports now carry `report_schema: "sentinel.scan-report/2"`.
   - The per-service `banner` field is removed; use `evidence_sha256`.
   - CVE findings have real severities (`critical`/`high`/`medium`/`low`/`unknown`) instead of always `critical`.
   - "Not indexed" is a `not_indexed` finding, not a `scan_error`.
   - Update any parser or alert rule that keyed on those.
3. **Library users.** The `shodan` package is no longer a dependency. `ShodanClient.lookup_host` and `search` keep their signatures. `search` returns the first page only, and it is not a scan path.
4. **`sentinel-web` live mode.**
   - `SENTINEL_HTTP_HOST` must be a loopback IP literal (`127.0.0.1` or `::1`).
   - `localhost` and `0.0.0.0` are refused.
   - For remote access, use an SSH tunnel. Never use a public reverse proxy, because there is no authentication yet.
5. **Windows.** Scans without a database work as before. Database commands that lock (`scan --db`, `db restore`) need Linux, macOS, WSL or the Docker image.

To start using history:

```bash
export SENTINEL_DB=./data/sentinel.db
sentinel db init
sentinel asset add 198.51.100.7 --authorized-by "Jane Doe (owner)" --label web-01   # your own public IP
sentinel scan
sentinel history
```

## Rollback

0.3.0 does not change any file that 0.2.0 reads, so rolling back is safe.

1. Reinstall 0.2.0. Install the wheel whose SHA-256 is recorded in the 0.2.0 CHANGELOG entry (`5faf505f…`), or check out the `v0.2.0` source.
2. 0.2.0 ignores `SENTINEL_DB` and the database file. Keep the file if you may upgrade again, or delete it along with its `.bak` and `.lock` siblings to remove all history.
3. Reports written by 0.3.0 stay readable. Their JSON schema is `/2`, and 0.2.0 tools expecting a `banner` field will not find one.
4. If a future upgrade's migration misbehaves, the pre-migration copy is next to the database as `<db>.pre-v<N>.bak`. Restore it with `sentinel db restore`.

## Known limitations

- Single IP addresses only. Hostnames, CIDR ranges and certificate monitoring are planned for v0.4.0.
- `--authorized-by` is a self-declared attestation recorded for audit. Sentinel cannot verify ownership.
- No authentication on the live viewer. It is loopback-only, and authentication is planned no later than v0.8.0.
- No native Windows support for database scans or restores.
- The scan deadline can be overrun by at most one socket read, itself capped by the remaining budget. DNS resolution is not bounded.
- The Shodan API key travels as a URL query parameter (an API requirement), protected by TLS.
- Old backups keep data that was later purged, until they are deleted.
- Not yet validated against the live Shodan API. All provider behaviour is tested against recorded and synthetic responses.

## Release checklist (maintainer)

- [ ] PR #3 approved, marked ready for review (this runs PR CI), CI green, then merged to `main`
- [ ] Post-merge CI on `main` green (7 jobs)
- [ ] On the merge commit:
  - [ ] `scripts/reproducible-build.sh --test`: builds identical, wheel SHA-256 recorded
  - [ ] `scripts/sbom.sh`: SBOM and licence inventory generated, licence gate passes
  - [ ] `scripts/restore-drill.sh` passes
- [ ] `CHANGELOG.md`: change `[0.3.0] - Unreleased` to the release date and add the wheel SHA-256
- [ ] Optional, separately authorized: one live lookup of an owned public IP, to confirm the real provider format
- [ ] Annotated tag `v0.3.0` whose message has the wheel SHA-256 and `SOURCE_DATE_EPOCH` (founder approval)
- [ ] GitHub release with these notes. Attach the wheel, `SHA256SUMS`, `sbom.cdx.json` and `THIRD_PARTY_LICENSES.md`. Publishing needs founder approval.
- [ ] Enable GitHub private vulnerability reporting, which `SECURITY.md` links to
