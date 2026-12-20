# API Reference

Internal module reference. This documents the Python API for contributors and for anyone importing Sentinel as a library rather than using the CLI.

## `sentinel.shodan_client`

### `ShodanClient(api_key: str)`

Thin wrapper around the [`shodan`](https://pypi.org/project/shodan/) SDK.

```python
from sentinel.shodan_client import ShodanClient

client = ShodanClient(api_key="...")
result = client.lookup_host("203.0.113.10")
```

#### `lookup_host(ip: str) -> HostResult`
Returns exposure data for a single IP: open ports, service banners, detected products/versions, and any Shodan-tagged vulnerabilities.

#### `search(query: str) -> list[HostResult]`
Runs a raw Shodan search query and returns matching hosts. Use sparingly — search queries consume query credits faster than host lookups.

## `sentinel.reports`

### `generate_markdown_report(scan_result: ScanResult, output_path: Path) -> Path`
Renders a `ScanResult` to a Markdown file and returns the path written.

### `generate_json_report(scan_result: ScanResult, output_path: Path) -> Path`
Same, but machine-readable JSON — useful for feeding into other tooling.

## `sentinel.models`

Shared dataclasses used across modules:

- `Asset` — a target being monitored (hostname/IP, optional NetBox device ID)
- `HostResult` — raw Shodan findings for one asset
- `Finding` — a single actionable item (new open port, expiring cert, matched CVE)
- `ScanResult` — the full output of one scan run: a list of `Asset`s, their `HostResult`s, and derived `Finding`s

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
Standard WSGI callable serving `GET /healthz` and `GET /`. `sentinel-web` runs it with `wsgiref`; any WSGI server can host it.

## Planned modules

- `sentinel.netbox_client` — NetBox inventory reconciliation (see [Roadmap](Roadmap.md))
- `sentinel.metrics` — Prometheus exporter
- `sentinel.notifiers.discord` — Discord webhook notifier

These are documented here as they land — see [CHANGELOG.md](../CHANGELOG.md) for what's shipped in each version.
