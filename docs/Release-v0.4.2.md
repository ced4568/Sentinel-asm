# Release v0.4.2 — notes, compatibility, rollback

## Release notes

v0.4.2 is a small runtime patch. It fixes three problems found by the first pilot dry run, which ran the published image in a read-only, network-less container.

- **Failed scans exit 3.** If every lookup failed (no network, provider outage, bad key), `sentinel scan` used to exit 0. Schedulers then saw success. It now exits 3. The scan is still saved as `failed` and its report is still written. Partial scans exit 0 as before, with the UNKNOWN count in the summary.
- **Clear error when reports can't be written.** On a read-only filesystem the demo and live scans used to crash with a Python traceback. They now print one line that names the directory, and say that saved history is kept.
- **Logging can't stop a scan.** If `config/logging.yaml` can't be applied (for example its log file is on a read-only filesystem), Sentinel warns and logs to the console instead of crashing before the scan.

Exit codes and the read-only container setup are documented in [Installation](Installation.md).

## Compatibility

| Area | Change |
|---|---|
| Database | None. Schema v2, unchanged since v0.4.0 |
| CLI | `scan` exits 3 for a fully failed scan; it used to exit 0. Other commands and all output formats are unchanged. |
| Config | None |
| Library | None (`run_scan`, `ShodanClient` and the opt-in guard are unchanged) |
| Web | None |

## Upgrading from 0.4.1

1. Install the 0.4.2 wheel and verify its SHA-256 against the release `SHA256SUMS`.
2. If a wrapper script treats any non-zero exit as an error, it now also catches fully failed scans. That is the intended change.

## Rollback to 0.4.1

Reinstall the 0.4.1 wheel (`12ad67bf677c3beff4bded9b8f1716c7971050eda73bcf7897504c569b3422e2`). The database needs no action.

## Known limitations

Unchanged from [v0.4.1](Release-v0.4.1.md#known-limitations).

## Release checklist (maintainer)

- [ ] CI green on the PR head; coverage ≥ 90%; ruff, mypy, pip-audit, gitleaks clean.
- [ ] Reproducible wheel; installed-wheel tests; Docker non-root.
- [ ] Re-run the P0 container steps with `--read-only` against the RC image.
- [ ] Approve the head SHA; squash-merge; tag `v0.4.2` on the verified main commit; publish the GitHub release with wheel, SBOM, `SHA256SUMS`, licences.
