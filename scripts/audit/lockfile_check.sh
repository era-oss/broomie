#!/usr/bin/env bash
# Every cargo invocation in the gate and in CI passes `--locked`, so a lockfile that cargo would
# rewrite turns into a hard failure on a pull request that otherwise looks fine. The release job
# bumps `[workspace.package].version`, and until this gate existed it rewrote only `Cargo.lock`,
# leaving `fuzz/Cargo.lock` pinned to the previous version.
#
# `cargo metadata` rewrites a stale lockfile, so run it twice: the first call performs the rewrite,
# the second must then leave the file byte-identical.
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

  # Resolve the manifest without touching the tree, then compare against the committed lockfile.
  local resolved
  resolved="$(mktemp)"
  cp "$lockfile" "$resolved"

  if ! cargo metadata --manifest-path "$manifest" --format-version 1 --locked >/dev/null 2>&1; then
    echo "error: $lockfile is out of date for $manifest (cargo --locked refuses it)" >&2
    echo "       fix: cargo metadata --manifest-path $manifest --format-version 1 >/dev/null" >&2
    status=1
  else
    cargo metadata --manifest-path "$manifest" --format-version 1 >/dev/null 2>&1 || true
    if ! cmp -s "$resolved" "$lockfile"; then
      echo "error: cargo rewrote $lockfile; the committed file is stale" >&2
      echo "       fix: cargo metadata --manifest-path $manifest --format-version 1 >/dev/null" >&2
      status=1
    fi
    git checkout -- "$lockfile" 2>/dev/null || true
  fi

  rm -f "$resolved"
}

check_lockfile Cargo.toml Cargo.lock
check_lockfile fuzz/Cargo.toml fuzz/Cargo.lock

if [ "$status" -ne 0 ]; then
  exit 1
fi

echo "Lockfiles are current for Cargo.toml and fuzz/Cargo.toml."