# Release v0.4.3: notes, compatibility, rollback

## Release notes

v0.4.3 fixes report noise found by the first live pilot scan. In that scan, 60 of 66 findings were hostnames that resolve to Cloudflare, Vercel or GitHub Pages, all marked HIGH. That is expected for proxied or hosted names, and it buried the findings that matter.

`dns_out_of_scope` severity now depends on what the name resolves to:

| Answer | Severity | Example detail |
|---|---|---|
| Known shared provider edge: Cloudflare, Vercel, GitHub Pages | INFO | `resolves to the Cloudflare shared provider edge (...); expected for a proxied or hosted name` |
| Non-public: RFC 1918, CGNAT/overlay `100.64.0.0/10`, loopback, link-local, IPv6 ULA | LOW | `publishes non-public address(es) ... in DNS` |
| Anything else | HIGH (unchanged) | `resolves to ..., outside the authorized inventory` |

A name with mixed answers gets one finding per class, so an unexpected origin next to a proxy answer is still HIGH. Nothing changes in what is resolved or looked up: these addresses are never sent to the provider.

Replaying the first pilot scan, the 60 HIGH lines become 55 INFO, 4 LOW (overlay addresses published in public DNS) and 1 HIGH.

## Trade-offs and limits

- **The edge lists are static** (`src/sentinel/edges.py`). They are refreshed by hand at each release. A provider range added later shows as HIGH until the next release. That direction is safe.
- **A record moved to another customer's site on the same edge is now INFO, not HIGH.** Sentinel can't tell two Cloudflare customers apart, and it couldn't before either; only the severity changed. A record that leaves the edge for an origin address is still HIGH.
- Vercel publishes no complete list. The included ranges are its documented apex and anycast ranges.

## Compatibility

| Area | Change |
|---|---|
| Database | None. Schema v2 |
| Reports | Same kind `dns_out_of_scope` and same JSON schema `sentinel.scan-report/3`. Only severity and detail text vary. A consumer that alerts on every `dns_out_of_scope` should filter by severity. |
| CLI, config, library | None |

## Upgrading from 0.4.2

1. Optional: `sentinel db backup ./sentinel-pre-0.4.3.db`. No migration runs.
2. Install the 0.4.3 wheel and verify its SHA-256 against the release `SHA256SUMS`.

## Rollback

Reinstall the 0.4.2 wheel (`fd63f839…3d41`). The database is unchanged, so nothing else is needed.

## Release checklist

- [ ] CI green on the PR head
- [ ] Founder approves the head SHA; squash-merge; tag `v0.4.3` on the verified main commit; GitHub release with wheel, SBOM, `SHA256SUMS`, licences. No PyPI.
