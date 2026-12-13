#!/usr/bin/env bash
# Check both lockfiles before any build without modifying either one. Version bumps affect the
# workspace lockfile and the separately resolved fuzz workspace.
set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/../.."

if ! command -v cargo >/dev/null 2>&1; then
  echo "SKIP: cargo not installed on this host (CI enforces it)" >&2
  exit 77
fi

status=0

check_lockfile() {
  local manifest="$1" lockfile="$2"
  if [ ! -f "$lockfile" ]; then
    echo "error: $lockfile is missing" >&2
    status=1
    return
  fi

  if ! cargo metadata --manifest-path "$manifest" --format-version 1 --locked >/dev/null; then
    echo "error: could not resolve $manifest with $lockfile (see Cargo error above)" >&2
    echo "       if stale, refresh: cargo metadata --manifest-path $manifest --format-version 1 >/dev/null" >&2
    status=1
  fi
}

check_lockfile Cargo.toml Cargo.lock
check_lockfile fuzz/Cargo.toml fuzz/Cargo.lock

if [ "$status" -ne 0 ]; then
  exit 1
fi

echo "Lockfiles are current for Cargo.toml and fuzz/Cargo.toml."