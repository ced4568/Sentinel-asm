# ADR-006: Direct Shodan REST client instead of the SDK

## Status
Accepted (v0.3.0). Supersedes the SDK rationale in [ADR-001](ADR-001-use-python.md).

## Context
Sentinel runs unattended on a schedule. The `shodan` SDK sets no HTTP timeout and offers no retry or backoff control, so one stalled connection could hang a scan indefinitely. It also pulls in transitive dependencies Sentinel doesn't use (spreadsheet export, domain parsing). Sentinel needs only two endpoints.

## Decision
Call the Shodan REST API directly with `requests` (already a dependency) in `sentinel.shodan_client`, keeping the public `ShodanClient.lookup_host` / `search` signatures.

## Consequences
- Every request has explicit connect/read timeouts, a response size cap, no redirects, bounded retries with exponential backoff and jitter (429/5xx/timeouts only), `Retry-After` handling and a 1 req/s rate limit.
- Shodan accepts the API key only as a `key` query parameter. Because `requests` exception messages embed the URL, every error is rebuilt from the HTTP status or exception class name and raised with no chained exception. urllib3's DEBUG request log is suppressed. Tests run a real loopback server with DEBUG logging to prove the key never appears.
- Four transitive packages leave the runtime dependency tree.
- Sentinel now owns response parsing. It is defensive by design and covered by malformed-response fixtures.
