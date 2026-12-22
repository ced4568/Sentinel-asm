# Threat model (v0.3.0)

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
| T16 | Supply chain | `uv.lock` with hashes, hash-pinned build backend (`build-constraints.txt`), SHA-pinned actions, digest-pinned images, read-only token, pip-audit, gitleaks, reproducible wheel, SBOM and licence gate | CI |

## Residual risks (accepted for v0.3.0)

- **No authentication.** Anyone who can reach the loopback port (any local user, or anyone with an SSH tunnel) can read live data. Mitigations: loopback only, Host check. Authentication is planned no later than v0.8.0 and is a prerequisite for any remote access. **Do not put the live viewer behind a public reverse proxy.**
- **The key travels in the URL query** (a Shodan API requirement). It is protected by TLS, but any HTTPS-intercepting proxy in the path would see it.
- **Old backups keep purged data** until the operator deletes them.
- **No native Windows support for `--db`.** Without POSIX locking, database scans and restores refuse to run (`test_platform_without_file_locking_fails_safely`). Use WSL or Docker. Report-only scans still work.
- **Deadline overshoot.** A lookup in flight can overrun the scan budget by at most one socket read, which is itself capped by the budget left. DNS resolution is not bounded by `requests`.
- **Attestation is self-declared.** `--authorized-by` records a claim for audit. It does not prove ownership.
- **Library callers bypass CLI scope checks.** `run_scan` and `ShodanClient` validate syntax only, and scope enforcement lives in the CLI.
- **Shodan's terms** on storing and retaining results apply to the operator. Review them for your plan.
