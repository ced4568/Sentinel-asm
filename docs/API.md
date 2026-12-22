# API Reference

Internal module reference. This documents the Python API for contributors and for anyone importing Sentinel as a library rather than using the CLI.

## `sentinel.shodan_client`

### `ShodanClient(api_key: str)`

Read-only Shodan REST client built on `requests` (since v0.3.0; the `shodan` SDK is no longer a dependency). It has explicit timeouts, bounded retries with jitter, a 1 req/s rate limit, a response size cap and no redirects. Its errors never contain URLs or the key.

```python
from sentinel.shodan_client import ShodanClient

client = ShodanClient(api_key="...")
result = client.lookup_host("203.0.113.10")
```

`ShodanClient(api_key, *, deadline_s=None, require_scope=False, allow_documentation=False, ...)`: with `deadline_s`, every throttle wait, retry delay and socket timeout is capped by the time left, and a lookup past the budget raises `ShodanClientError("scan deadline exceeded")`. The CLI passes `history.scan_deadline_seconds`.

#### `lookup_host(ip: str) -> HostResult`
Returns what Shodan has indexed for a single IP: services (port, transport, product, version), Shodan-tagged CVE ids with CVSS scores where available, per-service `seen_at`, the host's `last_update`, and a SHA-256 of each raw banner (the banner itself is not kept). Raises `NotIndexedError` if Shodan has no record and `ShodanClientError` on any other failure.

#### `search(query: str, limit: int = 100) -> list[HostResult]`
Runs a Shodan search query and returns matching hosts, first page only (at most 100 matches). Consumes query credits. Use sparingly.

**Not a scan path.** No CLI command calls it, and its results are never saved or reported. A search returns whatever third-party hosts match the query, which are outside your inventory and its authorization. Do not feed its results into `run_scan` or the inventory.

### Opt-in scope guard (v0.4.1)

`ShodanClient(..., require_scope=True)` makes `lookup_host` refuse any address that is not public and globally routable (documentation ranges only with `allow_documentation=True`) and disables `search`. `run_scan(..., require_scope=True)` checks every target the same way before the first lookup and raises `ScopeError` if any fails, so nothing is looked up. Both default to `False`, so v0.4.0 callers see no change. The CLI turns both on, in addition to its own checks.

**Opt-in is not universal enforcement.** The guard is off unless the caller turns it on, and it checks the address *class* only. It cannot know which public addresses you are authorized to monitor: only the CLI inventory, with its attestation and scope entries, decides that. A library caller that leaves the guard off, or passes its own `lookup` callable to `run_scan`, gets syntax checks only. Do not expose `ShodanClient`, `run_scan` or `lookup` callables to untrusted callers (a web request, a chat bot, a job queue fed by others).

### Provider entry points

| Entry point | Reached from | Controls |
|---|---|---|
| `ShodanClient.lookup_host` | `cli._run_live` (`--target`, config), `cli._scan_inventory` (inventory) | CLI scope check before any lookup, plus `require_scope=True` |
| `ShodanClient.search` | nothing in Sentinel | refused under `require_scope=True` |
| `ShodanClient._get` | `lookup_host`, `search` only | private |
| `run_scan` | the two CLI paths above | `require_scope=True` |

`tests/test_authorization.py` parses the package and fails if any other function reaches these, if a reviewed call site drops the guard, or if `ShodanClient` gains a public method.

## `sentinel.scope`

`parse_ip(raw)` accepts a single IPv4/IPv6 address. `parse_scope_target(raw)` additionally requires a public, globally routable address. Both raise `ScopeError`. The CLI applies `parse_scope_target` to every live target (inventory, `--target`, config) before any lookup. By default `run_scan` itself only parses syntax, so library callers must apply scope themselves or turn on the opt-in guard (above).

## `sentinel.scan`

### `run_scan(targets, lookup, *, deadline_s=900, require_scope=False, allow_documentation=False) -> ScanResult`
Looks up every target with the injected `lookup` callable and records one `AssetStatus` per target (`observed`, `no_data` or `error`).

## `sentinel.store`

SQLite inventory and history: `open_db`, `add_asset`/`update_asset`/`list_assets`/`remove_asset`, `begin_scan`/`save_scan`/`load_scan`/`list_scans`/`history`, `backup`/`restore`, `prune`, `scan_lock`. See [Data](Data.md).

## `sentinel.reports`

### `generate_markdown_report(scan_result: ScanResult, output_path: Path) -> Path`
Renders a `ScanResult` to a Markdown file and returns the path written.

### `generate_json_report(scan_result: ScanResult, output_path: Path) -> Path`
Same, but machine-readable JSON — useful for feeding into other tooling.

## `sentinel.models`

Shared dataclasses used across modules:

- `Asset` — a target being monitored (hostname/IP, optional NetBox device ID)
- `HostResult` — what the provider indexed for one asset
- `AssetStatus` — one asset's lookup outcome in one scan (`observed` / `no_data` / `error`)
- `Finding` — a single actionable item (matched CVE, not indexed, lookup error)
- `ScanResult` — the full output of one scan run: `Asset`s, `HostResult`s, `AssetStatus`es and derived `Finding`s

## `sentinel.config`

### `load_config(path: Path) -> Config`
Loads and validates `config.yaml`, merging in secrets from the environment (`.env`, loaded via `python-dotenv`). Raises `ConfigError` on missing required fields.

## `sentinel.settings`

### `load_runtime_settings(env: Mapping[str, str] | None = None) -> RuntimeSettings`
Reads `SENTINEL_MODE`, `SENTINEL_HTTP_HOST` and `SENTINEL_HTTP_PORT` and raises `ConfigError` on invalid values.

## `sentinel.demo`

### `load_demo_scan() -> ScanResult`
Builds a `ScanResult` from the bundled synthetic dataset. Makes no network calls and never imports the Shodan SDK. Raises `DemoDataError` if the data is missing, malformed or not marked synthetic.

## `sentinel.web`

### `create_app(settings: RuntimeSettings) -> WSGI app`
Standard WSGI callable serving `GET /healthz` and `GET /`. In live mode it raises `ConfigError` unless bound to loopback, and serves stored history read-only from `SENTINEL_DB`. `sentinel-web` runs it with `wsgiref`; any WSGI server can host it.

## Planned modules

- `sentinel.netbox_client` — NetBox inventory reconciliation (see [Roadmap](Roadmap.md))
- `sentinel.metrics` — Prometheus exporter
- `sentinel.notifiers.discord` — Discord webhook notifier

These are documented here as they land — see [CHANGELOG.md](../CHANGELOG.md) for what's shipped in each version.
