# ADR-002: Use SQLite initially

## Status
Accepted

## Context
Sentinel needs to persist scan history to diff each run against the previous one (see [Architecture](../docs/Architecture.md)) — new open ports, new CVEs, and certificate-expiry tracking all depend on comparing "now" against "last run," not just reporting a snapshot.

## Decision
Store scan history in SQLite for the initial implementation, rather than standing up Postgres/MySQL.

## Rationale
- Sentinel runs as a single-host scheduled job (cron/systemd timer/GitHub Actions) — there's no concurrent-writer scenario that SQLite can't handle.
- Zero operational overhead: no separate database service to deploy, credential, back up, or monitor, which matters for a tool meant to be easy for anyone to self-host.
- The data volume is small (one row per asset per scan run) and query patterns are simple (latest-N runs per asset) — nothing here needs a heavier RDBMS's feature set.
- Python's standard library ships `sqlite3` — no new dependency required for the storage layer itself.

## Consequences
- If Sentinel later grows a multi-host or multi-tenant deployment mode, this decision will need revisiting — SQLite's single-writer model becomes a real constraint at that point, not before.
- The storage layer is isolated behind a small interface (not spread throughout the codebase) specifically so swapping the backend later is a contained change, not a rewrite.
