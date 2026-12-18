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

ci_tools_bin="${BROOMIE_CI_TOOLS_DIR:-${XDG_CACHE_HOME:-$HOME/.cache}/broomie-ci-tools}/bin"
if [ -d "$ci_tools_bin" ]; then
  case ":${PATH}:" in
    *":${ci_tools_bin}:"*) ;;
    *) export PATH="${ci_tools_bin}:${PATH}" ;;
  esac
fi

full=1
reuse_verified_tree=0
for arg in "$@"; do
  case "$arg" in
    --fast) full=0 ;;
    --reuse-verified-tree) reuse_verified_tree=1 ;;
    *)
      echo "usage: $0 [--fast] [--reuse-verified-tree]" >&2
      exit 2
      ;;
  esac
done

step() { printf '\n== %s ==\n' "$1"; }
skipped=0
have() { command -v "$1" >/dev/null 2>&1; }
skip() {
  echo "SKIP: $1 not installed on this host; CI enforces it" >&2
  skipped=$((skipped + 1))
}

resolve_verified_tree_stamp_path() {
  local common_dir=""
  common_dir="$(git rev-parse --git-common-dir 2>/dev/null || true)"
  if [ -z "$common_dir" ] || [ ! -d "$common_dir" ]; then
    return 1
  fi
  common_dir="$(cd "$common_dir" && pwd)"
  printf '%s/.broomie-verified-tree\n' "$common_dir"
}

try_reuse_verified_tree() {
  local max_age_secs=86400
  if [ "$full" -ne 1 ] || [ "$reuse_verified_tree" -ne 1 ]; then
    return 1
  fi
  case "${BROOMIE_FORCE_VERIFY:-}" in
    "" | 0 | false | no) ;;
    *)
      echo "verify stamp bypassed: BROOMIE_FORCE_VERIFY=${BROOMIE_FORCE_VERIFY}."
      return 1
      ;;
  esac

  local stamp_file=""
  stamp_file="$(resolve_verified_tree_stamp_path)" || return 1
  if [ ! -f "$stamp_file" ]; then
    return 1
  fi

  # Only reuse when the working tree and index match HEAD cleanly.
  if ! git diff HEAD --quiet >/dev/null 2>&1 || ! git diff --cached --quiet >/dev/null 2>&1; then
    echo "verify stamp ignored: working tree or index has uncommitted changes."
    return 1
  fi

  local head_tree="" cur_rustc=""
  head_tree="$(git rev-parse --verify 'HEAD^{tree}' 2>/dev/null || true)"
  cur_rustc="$(rustc --version 2>/dev/null || true)"
  if [ -z "$head_tree" ] || [ -z "$cur_rustc" ]; then
    return 1
  fi

  local stamp_tree="" stamp_rustc="" stamp_ts=""
  while IFS='=' read -r key val; do
    case "$key" in
      tree_sha) stamp_tree="$val" ;;
      rustc_version) stamp_rustc="$val" ;;
      timestamp) stamp_ts="$val" ;;
    esac
  done <"$stamp_file"

  if [ -z "$stamp_tree" ] || [ "$head_tree" != "$stamp_tree" ]; then
    echo "verify stamp stale: HEAD tree (${head_tree}) differs from verified tree (${stamp_tree:-none})."
    return 1
  fi
  if [ -z "$stamp_rustc" ] || [ "$cur_rustc" != "$stamp_rustc" ]; then
    echo "verify stamp stale: rustc toolchain changed."
    return 1
  fi
  if ! [[ "$stamp_ts" =~ ^[0-9]+$ ]]; then
    return 1
  fi

  local now_ts="" age=0
  now_ts="$(date +%s)"
  age=$((now_ts - stamp_ts))
  if [ "$age" -lt 0 ] || [ "$age" -ge "$max_age_secs" ]; then
    echo "verify stamp expired (age=${age}s >= ${max_age_secs}s)."
    return 1
  fi

  # Even when reusing a verified tree, run cargo-audit against the fresh advisory DB.
  if ! cargo audit --version >/dev/null 2>&1; then
    skip cargo-audit
    echo "verify incomplete: cargo-audit missing; cannot reuse verified tree without advisory check." >&2
    exit 77
  fi
  step 'audit (cargo audit against current advisory DB before reusing verified tree)'
  cargo audit --no-fetch

  echo
  echo "verify reused: tree ${head_tree} verified ${age}s ago (< ${max_age_secs}s); fresh cargo audit passed."
  return 0
}

write_verified_tree_stamp() {
  if [ "$full" -ne 1 ] || [ "$skipped" -ne 0 ]; then
    return 0
  fi
  # Only stamp when the working tree matches the staged index (`git write-tree` represents what passed).
  if ! git diff --quiet >/dev/null 2>&1; then
    echo "verify note: skipping verified-tree stamp because unstaged tracked diffs exist."
    return 0
  fi
  local stamp_file="" tree_sha="" rustc_ver="" now_ts="" tmp_stamp=""
  stamp_file="$(resolve_verified_tree_stamp_path)" || return 0
  tree_sha="$(git write-tree 2>/dev/null || true)"
  rustc_ver="$(rustc --version 2>/dev/null || true)"
  now_ts="$(date +%s)"
  if [ -z "$tree_sha" ] || [ -z "$rustc_ver" ]; then
    return 0
  fi
  tmp_stamp="$(mktemp "${stamp_file}.XXXXXX")"
  {
    printf 'tree_sha=%s\n' "$tree_sha"
    printf 'rustc_version=%s\n' "$rustc_ver"
    printf 'timestamp=%s\n' "$now_ts"
  } >"$tmp_stamp"
  mv -f "$tmp_stamp" "$stamp_file"
  echo "verify stamp recorded: tree ${tree_sha} -> ${stamp_file}"
}

if try_reuse_verified_tree; then
  exit 0
fi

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

step 'CI anti-recurrence hygiene'
run_gate scripts/audit/ci_hygiene_check.sh --self-test
run_gate scripts/audit/ci_hygiene_check.sh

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
export NEXTEST_SHOW_PROGRESS="${NEXTEST_SHOW_PROGRESS:-counter}"
cargo nextest run --workspace --locked --profile ci --no-input-handler -E 'not binary(/^v100_/)'
cargo nextest run -p broomie-gui --no-default-features --locked --profile ci --no-input-handler

step 'test (v1.0.0 GA audit suites, CI profile)'
cargo nextest run --workspace --locked --profile ci --no-input-handler -E 'binary(/^v100_/)'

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
  write_verified_tree_stamp
  echo
  echo "verify passed: all requested local gates ran."
fi
