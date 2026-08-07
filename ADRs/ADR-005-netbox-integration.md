# ADR-005: NetBox integration

## Status
Accepted (implementation pending — see [Roadmap](../docs/Roadmap.md))

## Context
Sentinel's default mode of operation is a static `targets` list in `config.yaml`. That works for a small, stable set of assets, but drifts out of date as infrastructure changes — someone has to remember to update the config file every time a new host goes public. NetBox already exists as a source of truth for infrastructure inventory in the target deployment environment.

## Decision
Add an optional NetBox integration (`netbox.enabled: true` in `config.yaml`) that pulls the target list from NetBox's device/IP inventory at scan time, instead of relying solely on the static list.

## Rationale
- Eliminates the "someone forgot to add the new host to Sentinel's config" failure mode — if it's in NetBox, it's monitored.
- NetBox already models the distinction between internal and external-facing assets (via device roles, tags, or custom fields), which Sentinel can filter on to avoid needlessly querying Shodan for hosts that were never meant to be internet-reachable in the first place.
- `pynetbox` is a mature, official client library — minimal integration surface to maintain.
- Reconciliation runs both directions conceptually: assets Shodan finds that *aren't* in NetBox are themselves a finding worth surfacing (shadow IT / forgotten infrastructure), not just the reverse.

## Consequences
- Adds a hard dependency on NetBox being reachable at scan time when enabled — a NetBox outage shouldn't silently skip the scan, so this requires explicit error handling and a fallback to the static `targets` list (see `config.example.yaml`) rather than failing the whole run.
- NetBox's data model doesn't map 1:1 onto "things Shodan should check" out of the box — filtering logic (which device roles/tags count as in-scope) needs to be configurable, not hardcoded, since this will differ per deployment.
