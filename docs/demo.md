# Demo mode

Demo mode shows what Sentinel does without a Shodan API key and without
touching any real infrastructure. It renders a report from a small bundled
**synthetic** dataset.

## What the synthetic data is

The dataset lives at [`src/sentinel/data/demo_scan.json`](../src/sentinel/data/demo_scan.json)
and is marked `"synthetic": true`. The loader refuses any file without that
flag. Everything in it is made up:

| Data | Source |
|---|---|
| IPv4 addresses | RFC 5737 documentation ranges only (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`) |
| IPv6 addresses | RFC 3849 documentation prefix only (`2001:db8::/32`) |
| Hostnames | RFC 2606 reserved domains only (`example.com`, `example.net`, `example.org`) |
| Organisation | `Example Org (synthetic)` |
| CVE IDs | Placeholders in the `CVE-0000-*` range. They do not refer to real vulnerabilities |
| Product versions | Suffixed `-demo` |

A test (`tests/test_demo.py`) checks that every address in the dataset falls
inside those documentation ranges and that every hostname is an example domain.

Every demo output is labelled. The web page shows a "DEMO — synthetic data"
banner, CLI output prints it, and Markdown reports written in demo mode carry
it under the title and use a `demo-scan-` filename prefix.

## How demo and live are kept apart

| | Demo | Live |
|---|---|---|
| Data source | `sentinel.demo` (bundled JSON) | `sentinel.shodan_client` (Shodan index) |
| Needs `SHODAN_API_KEY` | No | Yes |
| Needs `config/config.yaml` | No | Yes |
| Network access | None | Shodan API only |
| Loads the provider client or `requests` | Never | Yes, lazily inside the live scan path |
| Opens a database | Never, even if `SENTINEL_DB` is set | Only if `SENTINEL_DB`/`--db` is set |
| Results can be persisted | No: marked `synthetic` and refused by the store | Yes |

- `sentinel.demo` imports only the standard library and Sentinel's model and
  findings modules. It does not import `shodan` or `sentinel.shodan_client`.
- `sentinel.cli` imports `ShodanClient` inside the live scan function only, so
  `sentinel scan --demo` never loads the Shodan SDK.
- `sentinel.web` never imports the Shodan client in either mode. In live mode,
  `/` shows a notice instead of scanning, because web requests must never start
  scans.
- `tests/test_no_network.py` blocks `socket.connect`, `socket.create_connection`
  and `socket.getaddrinfo` and makes `shodan.Shodan()` raise, then runs the demo
  loader, the demo web routes and `sentinel scan --demo`. A second test runs the
  demo paths in a fresh interpreter and asserts that no `shodan` module was
  imported.

## Selecting the mode

| Entry point | How to choose demo | Default when `SENTINEL_MODE` is unset |
|---|---|---|
| `sentinel-web` | `SENTINEL_MODE=demo` | `demo` |
| `sentinel scan` | `--demo` flag or `SENTINEL_MODE=demo` | `live` (keeps the pre-0.2.0 CLI behaviour) |

The CLI default stays `live` on purpose, so existing `sentinel scan`
invocations and scheduled jobs behave exactly as before. `--target` cannot be
combined with demo mode because demo data never comes from a real target.

## Running it

```bash
pip install -e .
SENTINEL_MODE=demo sentinel-web          # serves http://127.0.0.1:8080
curl localhost:8080/healthz              # {"status": "ok", "version": "0.2.0"}
sentinel scan --demo                     # writes reports/demo-scan-<timestamp>.md
sentinel scan --demo --dry-run           # prints a summary only
```
