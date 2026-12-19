#!/usr/bin/env bash
# Refresh the local RustSec advisory DB for pre-push hooks using a TTL cache
# (default: 24 hours). Set BROOMIE_FORCE_AUDIT_DB_UPDATE=1 to always fetch.
# CI and scripts/audit/verify.sh continue calling `cargo audit update-db` directly.
set -euo pipefail

TTL_HOURS="${BROOMIE_AUDIT_DB_TTL_HOURS:-24}"
case "$TTL_HOURS" in
  ''|*[!0-9]*)
    echo "error: BROOMIE_AUDIT_DB_TTL_HOURS must be a non-negative integer (got '$TTL_HOURS')" >&2
    exit 2
    ;;
esac

CARGO_HOME_DIR="${CARGO_HOME:-$HOME/.cargo}"
DB_DIR="${CARGO_HOME_DIR}/advisory-db"
MARKER=""
if [ -f "${DB_DIR}/.git/FETCH_HEAD" ]; then
  MARKER="${DB_DIR}/.git/FETCH_HEAD"
elif [ -f "${DB_DIR}/.git/HEAD" ]; then
  MARKER="${DB_DIR}/.git/HEAD"
fi

if [ "${BROOMIE_FORCE_AUDIT_DB_UPDATE:-}" != "1" ] && [ -n "$MARKER" ] && [ "$TTL_HOURS" -gt 0 ]; then
  now_epoch="$(date +%s)"
  mtime_epoch="$(stat -c %Y "$MARKER" 2>/dev/null || stat -f %m "$MARKER" 2>/dev/null || echo 0)"
  age_secs=$((now_epoch - mtime_epoch))
  max_secs=$((TTL_HOURS * 3600))
  if [ "$mtime_epoch" -gt 0 ] && [ "$age_secs" -ge 0 ] && [ "$age_secs" -lt "$max_secs" ]; then
    echo "advisory-db is fresh (${age_secs}s old < ${TTL_HOURS}h TTL); skipping fetch."
    exit 0
  fi
fi

cargo audit update-db
