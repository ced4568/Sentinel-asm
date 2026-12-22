#!/usr/bin/env bash
# Release SBOM and licence inventory for the runtime dependency set in uv.lock.
#
#   dist/sbom.cdx.json            CycloneDX 1.5 (uv's built-in exporter; purls + hashes)
#   dist/THIRD_PARTY_LICENSES.md  licence per package; exits 1 on unknown/non-allowlisted
#
# Free tooling only: uv plus the Python standard library.
set -euo pipefail

cd "$(git rev-parse --show-toplevel)"
mkdir -p dist
uv export --quiet --locked --no-dev --format cyclonedx1.5 -o dist/sbom.cdx.json

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
uv export --quiet --locked --no-dev --no-emit-project --format requirements-txt > "$work/req.txt"
uv venv --quiet "$work/venv"
uv pip install --quiet --python "$work/venv/bin/python" --require-hashes -r "$work/req.txt"
"$work/venv/bin/python" -I scripts/licenses.py "$work/req.txt" > dist/THIRD_PARTY_LICENSES.md
echo "OK: dist/sbom.cdx.json, dist/THIRD_PARTY_LICENSES.md"
