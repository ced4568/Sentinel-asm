# ADR-007: Loopback-only live viewer until authentication exists

## Status
Accepted (v0.3.0). To be revisited when authentication lands (no later than v0.8.0).

## Context
v0.3.0 stores real exposure history, and the web front end can display it. There is no authentication yet. A live viewer reachable over a network would hand an attacker a curated target list, and even a loopback-only server can be read by a malicious web page in a local browser through DNS rebinding.

## Decision
- In live mode `sentinel-web` refuses to start unless bound to a loopback address.
- Every live route except `/healthz` requires a `Host` header that exactly matches the loopback address and port (`127.0.0.1`, `localhost`, `[::1]`). Anything else gets `421`.
- The database is opened read-only per request. No CORS headers, GET/HEAD only, a CSP with no scripts, `no-store` caching.
- The web module never imports the provider client, the HTTP client or the scanner, so no request can start a scan.
- Remote access means an SSH tunnel or a private overlay network to the loopback port. A public reverse proxy is explicitly unsupported.

## Consequences
- Single-operator use is safe by default. Multi-user or remote access waits for authentication, which is a hard prerequisite for lifting this rule.
- Anyone with local shell access, or a tunnel, can read the viewer. That is accepted and documented in [docs/ThreatModel.md](../docs/ThreatModel.md).
