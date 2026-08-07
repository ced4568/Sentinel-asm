# Development

## Local setup

```bash
git clone https://github.com/ced4568/sentinel-asm.git
cd sentinel-asm
python -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
cp config/config.example.yaml config/config.yaml
cp .env.example .env
```

## Running tests

```bash
pytest
pytest --cov=sentinel --cov-report=term-missing
```

## Linting and formatting

```bash
ruff check .
ruff format .
mypy src/
```

All three run in CI on every push — see [`.github/workflows/`](../.github/workflows/).

## Project structure

See [Architecture](Architecture.md) for the module layout and how pieces fit together.

## Adding a new sink (e.g. a new notification channel)

1. Add the module under `src/sentinel/notifiers/`.
2. Implement a `notify(scan_result: ScanResult) -> None` function matching the existing notifier signature.
3. Wire it into `cli.py` behind a config flag (`config.example.yaml` + `Configuration.md`).
4. Add tests under `tests/`.
5. If the choice involved a non-obvious tradeoff (new dependency, different delivery guarantees, etc.), write an ADR — see existing ones in [`ADRs/`](../ADRs/) for the format.

## Release process

1. Update `CHANGELOG.md` under a new version heading.
2. Bump `version` in `pyproject.toml`.
3. Tag: `git tag vX.Y.Z && git push --tags`.
4. GitHub Actions builds and attaches release artifacts (once the release workflow lands — see [Roadmap](Roadmap.md)).
