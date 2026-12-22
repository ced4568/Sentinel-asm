# Release v0.4.0 — notes, migration, rollback

Status: **release candidate, not released.** Requires maintainer approval before merge, tag or publication. Nothing is published to PyPI.

## Release notes

Sentinel 0.4.0 turns scan history into exposure intelligence for addresses you are authorized to monitor:

- **Policies and baselines.** Declare allowed ports per asset (or a default) and accept an observed scan as the baseline. Services outside policy are HIGH `unexpected_service` findings; services not in the baseline are `new_service`; baseline services no longer seen are `removed_service`.
- **Finding lifecycle.** Findings persist across scans: `open` → `acknowledged` → `resolved` → `reopened`, each transition recorded with actor and reason. Exceptions suppress one exact finding and always expire (≤ 365 days).
- **Change detection.** Every report compares each asset with its previous observed scan.
- **Certificates.** Expiry and change, from the provider's indexed certificate data only.
- **Bounded scope.** Authorized CIDR blocks (≤ 256 addresses) and hostnames that can never widen scope; at most 256 lookups per scan.
- **Unknown stays unknown.** Missing or stale provider data never resolves a finding or clears exposure.

## Upgrading from 0.3.0

1. Back up: `sentinel db backup ./sentinel-pre-0.4.db`.
2. Install the 0.4.0 wheel and verify its SHA-256 against the release `SHA256SUMS`.
3. Run any writing command, e.g. `sentinel db status`. The database migrates to schema v2 in one transaction and Sentinel writes `<db>.pre-v2.bak` first. `db status` reports `Schema v2`.
4. Optional setup:
   - `sentinel policy set --default --allow 443/tcp --by "<you>"`
   - after the next scan: `sentinel baseline accept <address> --by "<you>"`
   - `sentinel scope add cidr <block> --authorized-by "<you>"` for authorized blocks.
5. JSON report consumers: the schema is now `sentinel.scan-report/3` (new `exposure` key, new service certificate fields). Existing keys are unchanged.

The CLI, `--target`, config `targets`, demo mode, `/healthz` and the live viewer behave as in 0.3.0. Without `SENTINEL_DB`, scans are report-only and have no exposure section.

## Rollback to 0.3.0

v0.3.0 refuses a schema v2 database ("upgrade Sentinel"), so rollback means restoring the pre-migration backup:

1. Stop scheduled scans.
2. Optional: `sentinel db backup ./sentinel-v2-keep.db` to keep the v0.4 data.
3. Reinstall the v0.3.0 wheel (`5da2be3d9cf3e0f13b7846d35acb09dde6bf1d1f1bdd3f6c843851c04c0b70a9`).
4. `sentinel db restore <db>.pre-v2.bak --yes`. The v2 database is kept as `<db>.pre-restore.bak`.
5. `sentinel db status` reports `Schema v1`.

Scans, policies, baselines, findings and exceptions recorded after the upgrade are not in the v1 backup.

## Known limitations

- Hostname checks depend on the local resolver; DNS resolution has no timeout of its own.
- Certificates are provider-observed and not validated (chain, revocation, name match).
- CIDR entries expand to inventory rows on the first scan after `scope add` (an over-limit target set is refused before any row is written).
- The live web viewer shows scan history only; findings are in reports and the CLI.
- Library callers (`run_scan`, `ShodanClient`) bypass CLI scope checks, as in 0.3.0.

## Release checklist (maintainer)

- [ ] CI green on the PR head; coverage ≥ 90%; ruff, mypy, pip-audit, gitleaks clean.
- [ ] Reproducible wheel; installed-wheel tests; Docker non-root; restore drill on schema v2.
- [ ] Migration v1 → v2 and rollback rehearsed on a copy.
- [ ] Approve the head SHA; squash-merge; tag `v0.4.0` on the verified main commit; publish the GitHub release with wheel, SBOM, `SHA256SUMS`, licences.
