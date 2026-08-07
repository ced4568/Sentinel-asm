# ADR-001: Use Python

## Status
Accepted

## Context
Sentinel needs to talk to several REST APIs (Shodan, NetBox, Discord webhooks), do lightweight data transformation (diffing scan results, rendering reports), and eventually expose a Prometheus metrics endpoint. It runs as a scheduled batch job, not a latency-sensitive service.

## Decision
Build Sentinel in Python.

## Rationale
- First-class official SDKs exist for the two primary dependencies (`shodan`, `pynetbox`), reducing the amount of REST-client boilerplate to maintain.
- The observability targets (Prometheus, Grafana) have mature, well-documented Python client libraries.
- Batch/scheduled workloads with moderate API-call volume are I/O-bound, not CPU-bound — Python's performance ceiling isn't a real constraint here.
- It's the language most homelab/security tooling in this space is already written in (Shodan's own CLI, most ASM open-source tools), which keeps this project legible to anyone else looking at it.

## Consequences
- Packaging and distribution use standard Python tooling (`pyproject.toml`, `pip`), not a single static binary — the Docker image (see [`docker/`](../docker/)) exists specifically to smooth over that tradeoff for deployment.
- Type checking (`mypy`) is opt-in rather than compiler-enforced, so it's treated as a CI gate (see [`.github/workflows/`](../.github/workflows/)) rather than assumed.
