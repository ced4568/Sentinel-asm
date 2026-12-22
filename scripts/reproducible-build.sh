#!/usr/bin/env bash
# Build the wheel twice from a clean tree and fail unless both builds are
# bit-identical. Writes dist/<wheel> and dist/SHA256SUMS.
#
#   scripts/reproducible-build.sh          # build + compare
#   scripts/reproducible-build.sh --test   # also run the test suite against the installed wheel
#
# Requires uv. SOURCE_DATE_EPOCH defaults to the HEAD commit time.
set -euo pipefail

cd "$(git rev-parse --show-toplevel)"
export SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-$(git log -1 --format=%ct)}"

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

for n in 1 2; do
  git archive HEAD | tar -x -C "$work" --one-top-level="src$n"
  # Build backend and its deps come only from the hash-pinned constraints file.
  uv build --wheel --quiet --no-cache --directory "$work/src$n" --out-dir "$work/out$n" \
    --build-constraints "$work/src$n/build-constraints.txt" --require-hashes
done

a=("$work"/out1/*.whl)
b=("$work"/out2/*.whl)
if ! cmp -s "${a[0]}" "${b[0]}"; then
  echo "FAIL: wheel builds differ" >&2
  sha256sum "${a[0]}" "${b[0]}" >&2
  exit 1
fi

mkdir -p dist
cp "${a[0]}" dist/
(cd dist && sha256sum "$(basename "${a[0]}")" | tee SHA256SUMS)
echo "OK: reproducible (SOURCE_DATE_EPOCH=$SOURCE_DATE_EPOCH)"

if [[ "${1:-}" == "--test" ]]; then
  uv venv --quiet "$work/venv"
  # Test tooling from the lockfile (hash-checked), then the wheel itself with no resolution.
  uv export --quiet --locked --extra dev --no-emit-project --format requirements-txt \
    > "$work/test-requirements.txt"
  uv pip install --quiet --python "$work/venv/bin/python" --require-hashes \
    -r "$work/test-requirements.txt"
  uv pip install --quiet --python "$work/venv/bin/python" --no-deps "dist/$(basename "${a[0]}")"
  # Run from a copy of the tests only, so `sentinel` is imported from the installed wheel.
  cp -r tests "$work/tests"
  (cd "$work" && "$work/venv/bin/python" -I -m pytest -q -p no:cacheprovider tests)
fi
