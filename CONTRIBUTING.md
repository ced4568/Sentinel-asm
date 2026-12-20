# Contributing to Sentinel

## Getting started

```bash
git clone https://github.com/ced4568/Sentinel-asm.git
cd Sentinel-asm
uv sync --locked --extra dev        # creates .venv from uv.lock
source .venv/bin/activate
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
mypy src
pytest --cov=sentinel          # fails below 90% coverage
gitleaks git . --no-banner     # if installed
```

Dependency changes go through `pyproject.toml` followed by `uv lock`. Commit the updated `uv.lock`.

## Commit style

Conventional commits (`feat:`, `fix:`, `docs:`, `chore:`, `test:`, `refactor:`). Keep the subject line under 72 characters.

## Design decisions

Non-trivial architectural choices belong in [`ADRs/`](ADRs/), not buried in a PR description. See existing ADRs for the format.

## What never goes in this repository

This is a public repository. Keep it free of anything that identifies real infrastructure or people:

- **No credentials:** API keys, tokens, webhook URLs, passwords, private keys. They belong in `.env` (gitignored) or a secret manager.
- **No real targets:** real IP addresses, hostnames, network ranges or scan output, including in tests, fixtures, docs, screenshots and issues. Use RFC 5737 (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`) and RFC 3849 (`2001:db8::/32`) addresses, `example.com/.net/.org` domains, and `CVE-0000-*` placeholder IDs.
- **No private planning or operational notes:** deployment inventories, internal hostnames, cloud account details, employer or customer information. Keep these in a private location **outside** this working tree. `Plans/` and `private/` are gitignored as a safety net, not as a place to store them.
- **No live reports or databases:** `reports/`, `data/` and `*.db` are gitignored.

CI runs gitleaks over the full history on every push. If something sensitive is committed, treat it as exposed: rotate the credential first, then clean up.

## Security

Found a vulnerability? See [SECURITY.md](SECURITY.md). Do not open a public issue.
