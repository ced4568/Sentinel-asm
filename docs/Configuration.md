# Configuration

Sentinel is configured through two files, neither of which is committed to git:

- `config/config.yaml` — non-secret settings (targets, feature toggles, output paths)
- `.env` — secrets (API keys, webhook URLs, tokens)

Both have `.example` templates checked into the repo. Copy them and fill in your own values — see [Installation](Installation.md).

## `config.yaml` reference

| Key | Type | Default | Description |
|---|---|---|---|
| `targets` | list[str] | `[]` | Hostnames, IPs, or CIDR ranges to query Shodan for. Ignored if `netbox.enabled` is true and NetBox returns results. |
| `netbox.enabled` | bool | `false` | Pull targets from NetBox instead of the static list. |
| `netbox.url` | str | — | Base URL of your NetBox instance. |
| `reports.output_dir` | str | `./reports` | Where generated reports are written. |
| `reports.format` | str | `markdown` | `markdown`, `json`, or `both`. |
| `cve_lookup.enabled` | bool | `true` | Cross-reference discovered service banners against known CVEs. |
| `cve_lookup.source` | str | `nvd` | `nvd` or `vulners`. |
| `ssl_monitor.enabled` | bool | `true` | Track certificate expiry on discovered hosts. |
| `ssl_monitor.warn_days_before_expiry` | int | `21` | Flag certs expiring within this window. |
| `prometheus.enabled` | bool | `false` | Start the metrics exporter. *(planned — not yet implemented)* |
| `discord.enabled` | bool | `false` | Send notifications to a Discord webhook. *(planned — not yet implemented)* |

## `.env` reference

| Variable | Required | Description |
|---|---|---|
| `SHODAN_API_KEY` | Live mode only | Your Shodan API key. |
| `DISCORD_WEBHOOK` | If `discord.enabled` | Discord webhook URL for notifications. |
| `NETBOX_TOKEN` | If `netbox.enabled` | NetBox API token. |

## Runtime environment variables

These control how Sentinel runs, not what it scans. None of them is a secret.

| Variable | Default | Description |
|---|---|---|
| `SENTINEL_MODE` | `demo` for `sentinel-web`; `live` for `sentinel scan` | `demo` uses bundled synthetic data and needs no API key. `live` uses Shodan and requires `SHODAN_API_KEY`. See [Demo mode](demo.md). |
| `SENTINEL_HTTP_HOST` | `127.0.0.1` | Bind address for `sentinel-web`. |
| `SENTINEL_HTTP_PORT` | `8080` | Listen port for `sentinel-web` (1–65535). Invalid values stop startup with an error. |

## Security notes

- Never commit `config.yaml` or `.env` — both are gitignored by default; don't remove those lines.
- `config.yaml` can contain your real internal IP ranges and hostnames. Treat it the same as a secret even though it holds no credentials directly.
- Rotate `SHODAN_API_KEY` if it's ever exposed (committed, pasted into a log, etc.) via your [Shodan account settings](https://account.shodan.io/).
