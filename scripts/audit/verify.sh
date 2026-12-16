#!/usr/bin/env bash
# Local pre-commit/pre-push gate used by `mise run verify`. CI calls the shared gate scripts
# and exercises the native platform and packaging matrix.
#
# A failure is fatal. An incomplete run reports the missing gates and exits 77.
#
# A developer shell that exports NO_COLOR (or FORCE_COLOR) would change theme palettes the
# TUI tests assert on; CI never sets them, so neutralise them here for identical results.
#
# Git exports GIT_DIR/GIT_INDEX_FILE/GIT_PREFIX and friends into hook children. Tests that run
# `git -C <tempdir> init` would then operate on this repository instead of their temp dir, so
# scrub them: the gate must touch only the working tree it is verifying.
#
set -euo pipefail
unset NO_COLOR FORCE_COLOR CLICOLOR CLICOLOR_FORCE
unset GIT_DIR GIT_WORK_TREE GIT_INDEX_FILE GIT_PREFIX GIT_OBJECT_DIRECTORY \
  GIT_ALTERNATE_OBJECT_DIRECTORIES GIT_COMMON_DIR GIT_NAMESPACE

cd "$(dirname "${BASH_SOURCE[0]}")/../.."

full=1
if [ "${1:-}" = "--fast" ]; then
  full=0
fi

step() { printf '\n== %s ==\n' "$1"; }
skipped=0
have() { command -v "$1" >/dev/null 2>&1; }
skip() {
  echo "SKIP: $1 not installed on this host; CI enforces it" >&2
  skipped=$((skipped + 1))
}

# Exit code a child gate uses when it could not run (missing host tool, no Vulkan adapter, no
# display). That is not a pass: the child already printed its SKIP line, so count it and move on
# here. In CI, where every tool is installed, the same 77 fails the job on purpose.
gate_skip=77
run_gate() {
  local rc=0
  bash "$@" || rc=$?
  if [ "$rc" -eq "$gate_skip" ]; then
    skipped=$((skipped + 1))
    return 0
  fi
  return "$rc"
}

check_tmp_free_space() {
  local tmp_dir="${TMPDIR:-/tmp}"
  local min_mib=1536
  local min_kib=$((min_mib * 1024))
  if ! command -v df >/dev/null 2>&1; then
    skip "df (${tmp_dir} free-space check)"
    return 0
  fi
  if [ ! -d "$tmp_dir" ]; then
    mkdir -p "$tmp_dir" 2>/dev/null || true
  fi
  local avail_kib
  avail_kib="$(df -Pk "$tmp_dir" 2>/dev/null | awk 'NR==2 && $4 ~ /^[0-9]+$/ { print $4 }')"
  if [ -z "$avail_kib" ]; then
    skip "df (${tmp_dir} free-space check)"
    return 0
  fi
  local avail_mib=$((avail_kib / 1024))
  if [ "$avail_kib" -lt "$min_kib" ]; then
    echo "error: ${tmp_dir} has only ${avail_mib} MiB free (< ${min_mib} MiB required for nextest/temp artifacts); free space or set TMPDIR to a larger filesystem." >&2
    exit 1
  fi
  echo "tmp free space ok (${tmp_dir}: ${avail_mib} MiB available >= ${min_mib} MiB)."
}

step 'preflight: temp filesystem free space'
check_tmp_free_space

step 'format: rust (workspace + fuzz) and TOML'
cargo fmt --all -- --check
cargo fmt --manifest-path fuzz/Cargo.toml -- --check
if have taplo; then
  git ls-files -z '*.toml' | xargs -0 taplo format --check
else
  skip taplo
fi

step 'lockfiles (cargo --locked input is current)'
run_gate scripts/audit/lockfile_check.sh

step 'GitHub Actions workflows'
run_gate scripts/audit/workflow_check.sh

step 'typos'
if have typos; then
  typos
else
  skip typos
fi

step 'clippy (workspace, headless GUI, fuzz)'
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo clippy --locked -p broomie-gui --no-default-features --all-targets -- -D warnings
cargo clippy --locked --manifest-path fuzz/Cargo.toml --all-targets -- -D warnings

step 'build (workspace + headless GUI)'
cargo build --workspace --locked
cargo build -p broomie-gui --no-default-features --locked

step 'test (workspace + headless GUI, CI profile)'
cargo nextest run --workspace --locked --profile ci
cargo nextest run -p broomie-gui --no-default-features --locked --profile ci

step 'test (v1.0.0 GA audit suites, as the CI Linux job runs them)'
cargo nextest run -p broomie-cli -p broomie-core --locked --profile ci -E 'binary(/^v100_/)'
cargo test --locked -p broomie-cli --test v100_packaging_and_docs_audit
cargo test --locked -p broomie-core --test v100_supply_chain_audit

step 'audit (cargo deny)'
if have cargo-deny; then
  cargo deny check
else
  skip cargo-deny
fi

step 'audit (cargo audit against a fresh advisory DB)'
if cargo audit --version >/dev/null 2>&1; then
  cargo audit update-db
  cargo audit --no-fetch
else
  skip cargo-audit
fi

step 'audit (supply chain script)'
run_gate scripts/audit/supply_chain_audit.sh

step 'audit (cargo machete)'
if have cargo-machete; then
  cargo machete
else
  skip cargo-machete
fi

step 'packaging (manifests, scripts, AppStream, desktop entry, YAML, dist assets)'
run_gate scripts/audit/packaging_check.sh

step 'release plan (cargo-dist)'
run_gate scripts/audit/dist_plan_check.sh

if [ "$full" -eq 1 ]; then
  step 'GUI smoke (headless scene, tree, snapshot, live window)'
  run_gate scripts/audit/gui_smoke.sh

  step 'portability (macOS target type-check)'
  run_gate scripts/audit/macos_check.sh

  # Late on purpose: it is the slowest gate and the one most likely to be skipped on a laptop
  # without docker, and CI's `windows-latest` leg remains the authority.
  step 'portability (Windows target type-check)'
  run_gate scripts/audit/windows_check.sh
fi

if [ "$skipped" -gt 0 ]; then
  echo
  echo "verify incomplete: ${skipped} gate(s) skipped on this host; CI runs the full set." >&2
  exit 77
else
  echo
  echo "verify passed: all requested local gates ran."
fi
