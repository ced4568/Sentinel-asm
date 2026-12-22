#!/usr/bin/env bash
# Backup/restore drill on synthetic data. No network, no API key, no real targets.
#
#   scripts/restore-drill.sh            # uses `sentinel` on PATH
#   SENTINEL=".venv/bin/sentinel" scripts/restore-drill.sh
#
# Exits non-zero on the first failed check.
set -euo pipefail

SENTINEL="${SENTINEL:-sentinel}"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

export SENTINEL_DB="$work/data/sentinel.db"
export SENTINEL_ALLOW_DOC_ADDRESSES=1  # documentation addresses only (RFC 5737/3849)
unset SHODAN_API_KEY

step() { printf '\n== %s\n' "$*"; }
fail() { echo "FAIL: $*" >&2; exit 1; }
mode() { stat -c '%a' "$1"; }

step "init + inventory"
"$SENTINEL" db init
"$SENTINEL" asset add 203.0.113.10 --authorized-by "Drill" --label drill-a
"$SENTINEL" asset add 2001:db8::10 --authorized-by "Drill" --label drill-b
[[ "$(mode "$SENTINEL_DB")" == 600 ]] || fail "database is not 0600"
[[ "$(mode "$work/data")" == 700 ]] || fail "data directory is not 0700"

step "backup"
"$SENTINEL" db backup "$work/backup.db"
[[ "$(mode "$work/backup.db")" == 600 ]] || fail "backup is not 0600"
if "$SENTINEL" db backup "$work/backup.db" 2>/dev/null; then fail "backup overwrote a file"; fi

step "simulate data loss"
"$SENTINEL" asset remove 203.0.113.10 --purge --yes
if "$SENTINEL" asset list | grep -q 203.0.113.10; then fail "purge did not remove asset"; fi

step "refuse a corrupt backup (live DB untouched)"
head -c 4096 /dev/urandom > "$work/corrupt.db"
before="$(sha256sum "$SENTINEL_DB")"
if "$SENTINEL" db restore "$work/corrupt.db" --yes 2>/dev/null; then fail "corrupt backup accepted"; fi
[[ "$(sha256sum "$SENTINEL_DB")" == "$before" ]] || fail "live DB changed after refused restore"

step "restore"
"$SENTINEL" db restore "$work/backup.db" --yes
"$SENTINEL" asset list | grep -q 203.0.113.10 || fail "asset not restored"
"$SENTINEL" asset list | grep -q 2001:db8::10 || fail "asset missing after restore"
[[ -f "$SENTINEL_DB.pre-restore.bak" ]] || fail "previous DB not kept"
[[ "$(mode "$SENTINEL_DB")" == 600 ]] || fail "restored database is not 0600"
"$SENTINEL" db status

echo
echo "OK: restore drill passed"
