# Configuration

Sentinel is configured through two files, neither of which is committed to git:

- `config/config.yaml` — non-secret settings (targets, feature toggles, output paths)
- `.env` — secrets (API keys, webhook URLs, tokens)

Both have `.example` templates checked into the repo. Copy them and fill in your own values — see [Installation](Installation.md).

## `config.yaml` reference

| Key | Type | Default | Description |
|---|---|---|---|
| `targets` | list[str] | `[]` | Single IPv4/IPv6 addresses to look up in Shodan. Hostnames and CIDR ranges are **not supported yet** (planned for v0.4.0) and produce a per-target error. |
| `netbox.enabled` | bool | `false` | *(planned for v0.7.0; currently ignored)* |
| `netbox.url` | str | — | *(planned; currently ignored)* |
| `reports.output_dir` | str | `./reports` | Where generated reports are written. |
| `reports.format` | str | `markdown` | `markdown`, `json`, or `both`. Report files are written `0600`. |
| `history.retention_days` | int | `365` | With a database: scans older than this are pruned after each saved scan (newest always kept). |
| `history.stale_after_days` | int | `30` | Provider data older than this is flagged STALE in reports. |
| `history.scan_deadline_seconds` | int | `900` | Overall budget for one scan, hostname resolution included. It also caps the provider's throttle waits, retry delays and socket timeouts. Targets not reached are recorded as errors. |
| `history.dns_timeout_seconds` | int | `5` | Limit for resolving one hostname scope entry. The lookup runs in a child process that is killed at the limit, so no DNS work outlives it. A name that times out, or is skipped because the scan budget ran out, is reported as `dns_error` and none of its addresses are looked up. |
| `cve_lookup.enabled` | bool | `true` | *(currently ignored)* CVE IDs come from Shodan's own `vulns` tags. |
| `cve_lookup.source` | str | `nvd` | *(planned; currently ignored)* |
| `ssl_monitor.enabled` | bool | `true` | *(planned for v0.4.0; currently ignored)* |
| `ssl_monitor.warn_days_before_expiry` | int | `21` | *(planned; currently ignored)* |
| `prometheus.enabled` | bool | `false` | Start the metrics exporter. *(planned — not yet implemented)* |
| `discord.enabled` | bool | `false` | Send notifications to a Discord webhook. *(planned — not yet implemented)* |

## `.env` reference

| Variable | Required | Description |
|---|---|---|
| `SHODAN_API_KEY` | Live mode only | Your Shodan API key. |
| `DISCORD_WEBHOOK` | No | *(planned for v0.5.0; currently unused)* |
| `NETBOX_TOKEN` | No | *(planned for v0.7.0; currently unused)* |

## Runtime environment variables

These control how Sentinel runs, not what it scans. None of them is a secret.

| Variable | Default | Description |
|---|---|---|
| `SENTINEL_MODE` | `demo` for `sentinel-web`; `live` for `sentinel scan` | `demo` uses bundled synthetic data and needs no API key. `live` uses Shodan and requires `SHODAN_API_KEY`. See [Demo mode](demo.md). |
| `SENTINEL_HTTP_HOST` | `127.0.0.1` | Bind address for `sentinel-web`. Live mode requires a loopback IP literal (`127.0.0.1`, `::1`); `localhost` is refused. |
| `SENTINEL_HTTP_PORT` | `8080` | Listen port for `sentinel-web` (1–65535). Invalid values stop startup with an error. |
| `SENTINEL_DB` | unset | Opt-in SQLite database for inventory and history ([Data](Data.md)). Used by `sentinel scan`/`asset`/`history`/`db` and the live viewer. Never opened in demo mode. |
| `SENTINEL_STALE_AFTER_DAYS` | `30` | Live viewer freshness window. |
| `SENTINEL_ALLOW_DOC_ADDRESSES` | unset | `1` admits RFC 5737/3849 documentation addresses into the inventory. Tests and local trials only. |

## Security notes

- Never commit `config.yaml` or `.env` — both are gitignored by default; don't remove those lines.
- `config.yaml` can contain your real internal IP ranges and hostnames. Treat it the same as a secret even though it holds no credentials directly.
- In live mode, `sentinel-web` refuses to bind to anything but a loopback address and rejects requests whose Host header isn't that loopback address and port. There is no authentication yet (planned no later than v0.8.0): reach it remotely only through an SSH tunnel or a private overlay network, **never a public reverse proxy**.
- The database, backups and live reports describe your real exposure. They are created owner-only. Keep them that way and out of version control.
- Rotate `SHODAN_API_KEY` if it's ever exposed (committed, pasted into a log, etc.) via your [Shodan account settings](https://account.shodan.io/).
