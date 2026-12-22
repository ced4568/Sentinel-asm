# Release v0.4.1: notes, compatibility, rollback

Status: **release candidate, not released.** Requires maintainer approval before merge, tag or publication. Nothing is published to PyPI.

## Release notes

Sentinel 0.4.1 is a hardening patch. It adds no new data, no new dependencies and no schema change.

- **Bounded DNS.** Each hostname scope entry resolves in an isolated child process that is killed at `history.dns_timeout_seconds` (default 5). All names share `history.scan_deadline_seconds`, and DNS time is deducted from the provider's budget. A timeout, an exhausted budget or a malformed answer is reported as `dns_error`, never as an empty, clean result. DNS answers still cannot add targets.
- **Date-proof freshness.** Every wall-clock read goes through one clock, and the test suite runs the same data one and five years later. **Behaviour fix:** the scan summary now counts stale and undated observations as UNKNOWN. Before, a provider record years old could print `Saved scan #N (ok)` with no UNKNOWN line, although the report and findings already treated it as unknown.
- **Authorization coverage.**
  - Every provider entry point is inventoried (see [API](API.md#provider-entry-points)), and a test fails if new code reaches the provider outside the reviewed CLI paths.
  - Hand-edited CIDR or hostname rows now stop the scan before any request or write. Before, an invalid hostname row was resolved, and a CIDR row could be partly expanded before a later row failed.
  - New opt-in `require_scope=True` on `run_scan` and `ShodanClient` for library callers. It defaults to off, so existing callers see no change. The CLI turns it on.
- **`sentinel scope disable|enable <id>`.** Pauses an entry without deleting history. Re-enabling never brings back an asset you removed or disabled individually.
- **Live viewer.** It adds read-only panels for active exposure findings, UNKNOWN exposure and exposure changes. There are still no actions, forms or new routes, and the bind and Host checks are the same.

## Compatibility

| Area | 0.4.0 → 0.4.1 |
|---|---|
| Database | Schema v2, unchanged. No migration and no `.pre-v*.bak`. 0.4.0 and 0.4.1 open each other's databases. |
| Config | New optional `history.dns_timeout_seconds` (positive integer, default 5). 0.4.0 ignores it. |
| CLI | New `scope enable` and `scope disable`. `scope list` shows the state and the derived-asset count. The UNKNOWN summary line now also counts stale and undated results, and its wording changed. |
| Scans | Invalid hand-edited scope rows now refuse the scan. Before, they were partly processed. |
| JSON report | `sentinel.scan-report/3`, unchanged. |
| Library | `run_scan` and `ShodanClient` gain keyword-only `require_scope` and `allow_documentation`, both off by default. `scope.system_resolver(name, timeout_s=5)` now runs in a child process. Callers that passed their own resolver are unaffected. |
| Web | `/` gains three read-only sections. Routes, methods and headers are unchanged. |

## Upgrading from 0.4.0

1. Optional: `sentinel db backup ./sentinel-pre-0.4.1.db`. No migration runs, but a backup costs nothing.
2. Install the 0.4.1 wheel and verify its SHA-256 against the release `SHA256SUMS`.
3. `sentinel db status` still reports `Schema v2`.
4. Optional: set `history.dns_timeout_seconds` if 5 s per hostname is wrong for your resolver.

## Rollback to 0.4.0

The schema is identical, so rollback is a reinstall:

1. Stop scheduled scans.
2. Reinstall the v0.4.0 wheel (`f763ec040592b6a877f98c09c39dd43b78711fef25720fed2b82ae4382d4e640`).
3. `sentinel db status` reports `Schema v2`, and every scan, finding and exception recorded under 0.4.1 remains.

Disabled scope entries stay disabled after rollback. 0.4.0 honours `scope_entries.enabled` at scan time but has no command to re-enable them. Re-enable them before rolling back, or with `sqlite3 <db> "UPDATE scope_entries SET enabled = 1 WHERE id = <id>"`. DNS reverts to the unbounded system resolver.

## Independent security review

The review covered the full `v0.4.0..HEAD` diff and was review-only. It found no CRITICAL or HIGH issues. Every MEDIUM and LOW finding has a regression test in `tests/test_review_fixes.py` or `tests/test_authorization.py`:

| Finding | Resolution |
|---|---|
| M1 The AST provider allowlist could be bypassed through module aliases, string-built `getattr`, class bodies and module-level lambdas | **Fixed.** The inventory now covers imports of the provider modules, attribute access, any non-constant `getattr`, class bodies and module scope. Each bypass has a regression test. |
| M2 DNS findings (`dns_error`, `dns_out_of_scope`) appear only in the scan's report, not in the database or the viewer. This predates 0.4.1. | **Mitigated; persistence deferred to v0.5.** Storing them needs a schema change, which a patch release does not allow. The viewer now states that hostname results are report-only. |
| L1 Provider timestamps in the future counted as fresh | **Fixed.** A timestamp more than one day ahead is UNKNOWN. |
| L2 Scope commands could run during a scan | **Fixed.** `scope add/remove/enable/disable` take the scan lock and refuse while a scan runs. |
| L3 Removing one of two overlapping blocks silently ended coverage under the other. This predates 0.4.1. | **Fixed.** Shared addresses move to the remaining block. |
| L4 `?scan=²` or very large ids returned a 500. This predates 0.4.1. | **Fixed.** Ids must be 1–18 ASCII digits; anything else returns 400. |
| Info: the raw hostname value was resolved | **Fixed.** The normalized hostname is resolved. |

## Known limitations

- `dns_error` and `dns_out_of_scope` appear only in each scan's report, not in the database, the CLI finding list or the viewer. Persisting them is planned for v0.5.
- Hostname checks depend on the local resolver. A poisoned resolver can hide a record change, though it cannot add targets.
- The DNS child costs one short-lived interpreter per hostname (tens of milliseconds), and the bound applies per hostname within the scan budget.
- `require_scope` is opt-in and checks the address class only. It is **not** universal enforcement and cannot know which public addresses are authorized. Do not expose `run_scan`, `ShodanClient` or `lookup` callables to untrusted callers.
- The live viewer is still unauthenticated and loopback-only. Its exposure panels are judged as of the time of viewing.
- Certificates are provider-observed and not validated.

## Release checklist (maintainer)

- [ ] CI green on the PR head; coverage ≥ 90%; ruff, mypy, pip-audit, gitleaks clean.
- [ ] Reproducible wheel; installed-wheel tests; Docker non-root; restore drill.
- [ ] Upgrade from the published 0.4.0 wheel and roll back to it, rehearsed on a copy.
- [ ] Approve the head SHA; squash-merge; tag `v0.4.1` on the verified main commit; publish the GitHub release with wheel, SBOM, `SHA256SUMS`, licences.
