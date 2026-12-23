# Threat model (v0.4.0)

Scope: a single operator running Sentinel on a host they control, with a local SQLite database and an optional loopback web viewer.

## What we protect

| Asset | Why it matters |
|---|---|
| Shodan API key | Quota theft, and lookups attributed to the operator |
| Inventory | It tells an attacker which IPs the operator owns and cares about |
| Scan history and reports | A map of exposed services and CVEs: a target list |
| Integrity of results | Wrong "all clear" results lead to unremediated exposure |

## Who we defend against

- an unprivileged local user on the same host;
- a malicious web page in a browser on the same host (DNS rebinding, CSRF-style reads);
- a network attacker who can reach the host's interfaces;
- hostile or malformed provider data (banners, product strings, oversized or broken responses);
- supply-chain compromise of dependencies or CI actions.

Out of scope: a compromised host or root user, the correctness of Shodan's data, and physical access.

## Threats, controls and the tests that enforce them

| # | Threat | Control | Test |
|---|---|---|---|
| T1 | API key leaks through logs, exceptions, reports or the DB | Key sent only as the required query parameter. Errors carry only an HTTP status or exception class name, raised with no chained exception. urllib3 logger kept at WARNING. Config repr hides the key | `test_provider.py::test_key_never_appears_in_logs_or_errors` (real socket, DEBUG logging), `test_connection_refused_error_hides_url_and_key` (walks the exception chain), `test_cli_inventory.py::test_inventory_scan_persists_history_and_private_reports` (canary absent from reports, DB, output) |
| T2 | Live data served on a network interface | Live mode refuses non-loopback binds | `test_live_web.py::test_live_mode_refuses_non_loopback_bind` |
| T3 | DNS rebinding / cross-site reads | Live bind must be a loopback IP literal (no name resolution); exact Host-header allowlist (loopback names, the bound address, the port) on every live route except `/healthz`; no CORS headers; CORP/COOP same-origin | `test_dns_rebinding_wrong_or_missing_host_is_refused`, `test_real_server_refuses_wrong_host_over_http`, `test_live_mode_refuses_non_loopback_bind`, `test_bind_address_is_an_accepted_host_header`, `test_no_cors_and_security_headers` |
| T4 | XSS through provider strings | All output HTML-escaped; CSP allows no scripts; raw banners never rendered | `test_provider_strings_are_escaped` |
| T5 | SQL injection | Parameterized queries only; scan id must be digits | `test_store.py::test_hostile_text_is_stored_literally`, `test_specific_scan_and_bad_scan_ids` |
| T6 | Synthetic data mixed with live data | Demo never opens a DB; demo results are flagged and refused by the store; DB must be stamped `dataset=live` | `test_cross_mode.py` (5 tests) |
| T7 | Out-of-scope or accidental targets | Every live target (inventory, `--target`, config) must be a single public IP; any failure refuses the whole scan before a lookup; inventory rows are re-checked at scan time (restored or edited DBs); attestation required and validated; `search` has no scan path | `test_scope.py`, `test_asset_add_refuses_out_of_scope_targets`, `test_inventory_scan_refuses_out_of_scope_rows`, `test_adhoc_and_config_targets_are_scope_checked`, `test_attestation_rejects_control_characters_and_overlong_text`, `test_attestation_stays_with_its_canonical_asset` |
| T8 | Target string injected into the provider URL | Only parsed `ipaddress` values reach the URL | `test_non_ip_targets_never_reach_the_network` |
| T9 | Provider hangs or floods | Connect/read timeouts, bounded retries with jitter, `Retry-After` capped, 1 req/s, 10 MiB response cap, overall scan deadline | `test_request_uses_explicit_timeouts_and_no_redirects`, `test_5xx_retries_are_bounded_with_backoff`, `test_oversized_response_is_rejected`, `test_overall_deadline_stops_further_lookups`, `test_deadline.py` (6 tests: exhausted budget, shrinking timeouts, trickling response, retry delay, throttle wait) |
| T10 | Malformed provider data hides or crashes results | Defensive parsing; per-asset `error` state; the scan continues | `test_bad_responses_are_errors`, `test_observed_host_parses_services_freshness_and_cvss` |
| T11 | Data at rest readable by other users | DB, lock file, backups, restore temp file and reports 0600; new directories 0700; loose modes tightened when opened (DB, lock); SQLite's journal inherits the DB's mode | `test_new_database_is_private_and_stamped_live`, `test_every_file_the_store_creates_is_private`, `test_preexisting_loose_lock_file_is_tightened`, `test_reports_are_private_and_count_assets`, restore drill |
| T12 | Purged data recoverable from the file | `DELETE` + `secure_delete` + `VACUUM` | `test_purge_removes_every_trace_from_the_file` |
| T13 | Missing data read as "safe" | Explicit `no_data`/`error` states rendered as UNKNOWN; stale flag | `test_live_viewer_renders_latest_scan_with_states`, `test_missing_data_is_never_silently_dropped` |
| T14 | Partial/corrupt history after a crash or bad restore | Atomic scan save, interrupted-scan marking, scan lock, verified atomic restore, pre-migration backup | `test_save_failure_rolls_back_whole_scan`, `test_interrupted_scan_is_marked_on_next_scan`, `test_restore_refuses_bad_backups_and_leaves_live_db_untouched`, `test_failed_migration_rolls_back_and_leaves_database_usable` |
| T15 | Web request triggers a scan or provider call | Web code never imports the provider, the HTTP client or the scanner | `test_web_never_imports_provider_or_http_client`, `test_index_live_shows_notice_and_never_scans` |
| T17 | CIDR scope used to sweep large ranges | Blocks limited to 256 addresses (IPv4 /24, IPv6 /120), refused not truncated; every address must be public; at most 256 lookups per scan, else the whole scan is refused; a revoked documentation opt-in fails the scan closed | `test_scope_entries.py::test_blocks_larger_than_256_addresses_are_refused_not_truncated`, `test_bad_blocks_are_refused`, `test_lookup_cap_refuses_whole_scan`, `test_cidr_entry_fails_closed_when_doc_opt_in_is_revoked` |
| T18 | DNS used to widen scope (hijacked or changed record) | Hostnames add no targets: only already-authorized addresses are looked up; others become `dns_out_of_scope` findings (HIGH, or LOW for a non-public answer and INFO for a known shared provider edge since v0.4.3); resolver answers canonicalised, scoped/garbage dropped; tests can never reach real DNS (autouse guard) | `test_cidr_entry_scans_derived_assets_and_hostname_cannot_widen_scope`, `test_resolver_answers_are_canonicalised_and_garbage_dropped`, `test_dns_failures_and_empty_answers_are_reported_not_scanned`, `test_bad_hostnames_are_refused` |
| T19 | Missing, undated or stale data read as remediation | Only a *usable* observation (observed, provider-timestamped, fresh when its scan ran) resolves findings, is a diff/cert-change reference or becomes a baseline; anything else opens `unknown_state` + UNKNOWN report section | `test_exposure.py::test_missing_data_never_resolves_or_diffs`, `test_stale_observation_is_unknown_not_compliant`, `test_undated_observation_is_unknown_and_resolves_nothing`, `test_stale_scan_cannot_be_baseline_or_diff_reference`, `test_baseline_refused_from_unknown_results` |
| T20 | Permanent or broad suppression hides exposure | Exceptions match one exact key, must expire within 365 days, reopen on expiry/revocation (even while the asset is unknown); `unknown_state` cannot be excepted; every state change audited with actor | `test_exception_suppresses_then_expiry_reopens`, `test_revoked_exception_reopens_at_next_scan`, `test_exception_matches_exact_key_only`, `test_exception_must_expire_within_a_year`, `test_expired_exception_reopens_even_while_asset_is_unknown`, `test_finding_resolves_then_reopens_with_audit_trail` |
| T21 | Provider text forges report content or finding keys | Provider text in Markdown (cells, hostnames, org, CVEs, finding details) collapses whitespace and escapes `\|`; vuln keys not matching `CVE-YYYY-NNNN` are dropped; cert fields parsed defensively (hex SHA-256, printable CN, strict time format) | `test_report_renders_changes_unknown_and_escapes_provider_text`, `test_non_cve_vuln_keys_are_dropped`, `test_malformed_cert_blocks_yield_nothing` |
| T22 | Concurrent first open corrupts the pre-migration backup | Backup written to a temp file and only kept if it holds the old version; each migration step re-checks `user_version` under the write lock | `test_migration_keeps_backup_when_another_process_already_migrated` |
| T23 | Stalled DNS hangs the scan or reports a clean result | Each hostname resolves in an isolated child interpreter (`-I -S`, minimal environment without the API key) killed and reaped at `history.dns_timeout_seconds`; all names share the scan budget, and DNS time is deducted from what the provider gets; a timeout, exhausted budget, crash, oversized or malformed answer is a `dns_error`, never an empty answer; hand-edited invalid hostname entries stop the scan before any write | `test_dns_timeout.py` (17 tests: kill and reap at deadline, budget exhaustion, invalid answers, environment isolation, provider deadline deduction, fail-closed hostname rows) |
| T24 | New code path reaches the provider without scope checks | AST inventory of every use of `ShodanClient`, `run_scan`, `lookup_host`, `search`, `_get` against a reviewed allowlist; reviewed CLI sites must pass `require_scope=True`; `ShodanClient`'s public surface is pinned; CLI path matrix with a provider spy proves only authorized addresses are requested; hand-edited CIDR or hostname entries stop the scan with zero requests and zero writes | `test_authorization.py` (26 tests) |
| T25 | Viewer exposure panels leak or act | Active findings, UNKNOWN exposure and changes computed by `exposure.view_scan`, which writes nothing, over the per-request read-only connection; every provider string HTML-escaped; GET/HEAD only, no action routes, no forms or scripts; the same loopback bind and Host allowlist as every live route | `test_web_exposure.py` (16 tests: escaping, DB unchanged byte-for-byte, no write methods or action routes, Host check on panels, stale scan read later) |
| T16 | Supply chain | `uv.lock` with hashes, hash-pinned build backend (`build-constraints.txt`), SHA-pinned actions, digest-pinned images, read-only token, pip-audit, gitleaks, reproducible wheel, SBOM and licence gate | CI |

## Residual risks (accepted for v0.4.1)

- **No authentication.** Anyone who can reach the loopback port (any local user, or anyone with an SSH tunnel) can read live data. Mitigations: loopback only, Host check. Authentication is planned no later than v0.8.0 and is a prerequisite for any remote access. **Do not put the live viewer behind a public reverse proxy.**
- **The key travels in the URL query** (a Shodan API requirement). It is protected by TLS, but any HTTPS-intercepting proxy in the path would see it.
- **Old backups keep purged data** until the operator deletes them.
- **No native Windows support for `--db`.** Without POSIX locking, database scans and restores refuse to run (`test_platform_without_file_locking_fails_safely`). Use WSL or Docker. Report-only scans still work.
- **Deadline overshoot.** A lookup in flight can overrun the scan budget by at most one socket read, which is itself capped by the budget left. Hostname resolution is bounded separately (T23).
- **Attestation is self-declared.** `--authorized-by` records a claim for audit. It does not prove ownership.
- **Hostname attestation covers the name, not its future records.** A hostname can only point scans at already authorized addresses, but `dns_out_of_scope` relies on the resolver Sentinel runs on; a poisoned local resolver can hide a move.
- **DNS findings are report-only.** `dns_error` and `dns_out_of_scope` are written to each scan's report but not stored, so the viewer and `finding list` cannot show them (the viewer says so). Persisting them is planned for v0.5.
- **Future provider timestamps** more than one day ahead are UNKNOWN. Skew below one day is accepted as fresh.
- **Certificate data is provider-observed**, possibly days old, and not validated (chain, revocation, hostname match).
- **Library callers bypass CLI scope checks unless they opt in.** By default `run_scan` and `ShodanClient` validate syntax only; scope enforcement lives in the CLI. `require_scope=True` (v0.4.1) adds an address-class check, but it is opt-in and cannot know which public addresses are authorized. Do not expose these interfaces to untrusted callers.
- **Shodan's terms** on storing and retaining results apply to the operator. Review them for your plan.
