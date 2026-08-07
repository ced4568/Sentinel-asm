# Contributing to Sentinel

## Getting started

```bash
git clone https://github.com/ced4568/sentinel-asm.git
cd sentinel-asm
python -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
cp config/config.example.yaml config/config.yaml
cp .env.example .env
```

## Workflow

1. Open an issue describing the change before starting significant work.
2. Branch from `main`: `git checkout -b feat/short-description`.
3. Write tests for new behavior — see [`docs/Development.md`](docs/Development.md).
4. Run the checks below before opening a PR.
5. Keep PRs scoped to one change; note any resulting ADR in the PR description.

## Before opening a PR

```bash
ruff check .
ruff format --check .
pytest
```

## Commit style

Conventional commits (`feat:`, `fix:`, `docs:`, `chore:`, `test:`, `refactor:`). Keep the subject line under 72 characters.

## Design decisions

Non-trivial architectural choices belong in [`ADRs/`](ADRs/), not buried in a PR description. See existing ADRs for the format.

## Security

Found a vulnerability? Do not open a public issue. Email the maintainer directly (see GitHub profile) instead.
