#!/usr/bin/env bash
# cargo-dist release plan gate mirroring CI's `dist-plan` job.
set -euo pipefail

command -v dist >/dev/null 2>&1 || {
  echo "SKIP: cargo-dist (dist) not installed; run 'mise install' (CI enforces it)" >&2
  exit 0
}

cd "$(dirname "${BASH_SOURCE[0]}")/../.."

plan_dir="${TMPDIR:-/tmp}"
mkdir -p "$plan_dir"
plan="$(mktemp "$plan_dir/broomie-dist-plan.XXXXXX.json")"
trap 'rm -f "$plan"' EXIT

dist plan --tag=v0.0.0-ci --force-tag --output-format=json >"$plan"

jq -e '([.releases[].app_name] | contains(["broomie-cli", "broomie-gui"]))' "$plan" >/dev/null
jq -e '(.artifacts | keys | any(contains("aarch64-pc-windows-msvc")))' "$plan" >/dev/null

echo "dist plan ok (broomie-cli + broomie-gui, aarch64-pc-windows-msvc artifact present)."