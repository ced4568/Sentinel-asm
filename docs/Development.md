# Development

## Local setup

```bash
git clone https://github.com/ced4568/Sentinel-asm.git
cd Sentinel-asm
uv sync --locked --extra dev        # creates .venv from uv.lock
source .venv/bin/activate
cp config/config.example.yaml config/config.yaml
cp .env.example .env
```

## Running tests

```bash
pytest
pytest --cov=sentinel --cov-report=term-missing   # CI fails below 90%
```

Tests never contact Shodan or any real host. Provider behaviour is tested with mocked HTTP responses and synthetic fixtures.

## Linting and formatting

```bash
ruff check .
ruff format .
mypy src/
```

## What CI runs

See [`.github/workflows/ci.yaml`](../.github/workflows/ci.yaml). Every push and pull request runs:

- ruff, `ruff format --check`, mypy and pytest with coverage on Python 3.11, 3.12 and 3.13, from `uv.lock`;
- `pip-audit` against the hash-pinned lockfile export;
- gitleaks over the full git history (pinned release binary, checksum-verified);
- `scripts/reproducible-build.sh --test`: two clean wheel builds must be bit-identical, then the tests run against the installed wheel;
- `scripts/sbom.sh`: CycloneDX SBOM and a runtime licence inventory that fails on an unknown or non-allowlisted licence;
- a Docker build that asserts the image runs as a non-root user.

All actions are pinned to full commit SHAs and the workflow token is read-only. Update a pinned action by resolving the new tag's commit SHA and keeping the tag as a trailing comment.

## Dependencies

Add or change dependencies in `pyproject.toml`, then run `uv lock` and commit `uv.lock`. CI installs with `--locked`, so a stale lockfile fails the build.

The build backend is pinned in `pyproject.toml` (`hatchling==…`) and hash-pinned with its dependencies in `build-constraints.txt`. To update it, change the pin, then regenerate:

```bash
echo "hatchling==<version>" | uv pip compile - --generate-hashes --universal --python-version 3.11 --no-header -o build-constraints.txt
```

## Project structure

See [Architecture](Architecture.md) for the module layout and how pieces fit together.

## Adding a new sink (e.g. a new notification channel)

1. Add the module under `src/sentinel/notifiers/`.
2. Implement a `notify(scan_result: ScanResult) -> None` function matching the existing notifier signature.
3. Wire it into `cli.py` behind a config flag (`config.example.yaml` + `Configuration.md`).
4. Add tests under `tests/`.
5. If the choice involved a non-obvious tradeoff (new dependency, different delivery guarantees, etc.), write an ADR — see existing ones in [`ADRs/`](../ADRs/) for the format.

## Release process

Releases need maintainer approval of the exact commit.

1. Update `CHANGELOG.md` under a new version heading and bump `version` in `pyproject.toml` and `src/sentinel/__init__.py`.
2. Merge to `main` with CI green.
3. Run `scripts/reproducible-build.sh --test` on the merge commit and record the wheel SHA-256 from `dist/SHA256SUMS`.
4. Create an annotated tag whose message includes the wheel hash and `SOURCE_DATE_EPOCH`.

Nothing is published to PyPI or a container registry yet. The per-release checklist lives in `docs/Release-v<version>.md`.
