# Release v0.4.4: notes, compatibility, rollback

## Release notes

v0.4.4 refreshes the static Vercel edge list. A hostname hosted on Vercel moved to addresses in `216.150.1.0/24` and `216.150.16.0/24`, which v0.4.3 did not list, so its `dns_out_of_scope` finding came back HIGH instead of INFO. ARIN registers both blocks to Vercel, Inc. (VERCEL-09 and VERCEL-08).

| Answer | v0.4.3 | v0.4.4 |
|---|---|---|
| `216.150.1.0/24`, `216.150.16.0/24` | HIGH | INFO (Vercel shared provider edge) |
| Everything else | unchanged | unchanged |

Nothing changes in what is resolved or looked up.

## Trade-offs and limits

The same limits as v0.4.3 apply: the edge lists are static and refreshed by hand, and Vercel publishes no complete list. A range Vercel adds later shows as HIGH until the next refresh. That direction is safe.

## Compatibility

| Area | Change |
|---|---|
| Database | None. Schema v2 |
| Reports | None. Same JSON schema `sentinel.scan-report/3`; only the severity for the two added ranges changes |
| CLI, config, library | None |

## Upgrading from 0.4.3

1. Optional: `sentinel db backup ./sentinel-pre-0.4.4.db`. No migration runs.
2. Install the 0.4.4 wheel and verify its SHA-256 against the release `SHA256SUMS`.

## Rollback

Reinstall the 0.4.3 wheel (`6241e28f…9f25`). The database is unchanged, so nothing else is needed.

## Release checklist

- [ ] CI green on the PR head
- [ ] Founder approves the head SHA; squash-merge; tag `v0.4.4` on the verified main commit; GitHub release with wheel, SBOM, `SHA256SUMS`, licences. No PyPI.
