#!/usr/bin/env bash
# Unified SemVer bump & verification helper across workspace manifests, lockfiles,
# packaging manifests (via update_packaging_manifests.py), and the generated manpage.
set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/../.."

usage() {
  cat <<'EOF'
Usage:
  scripts/release/bump_version.sh --check [VERSION]
  scripts/release/bump_version.sh --dry-run [--date YYYY-MM-DD] <VERSION>
  scripts/release/bump_version.sh [--date YYYY-MM-DD] <VERSION>

Options:
  --check             Verify Cargo.toml, Cargo.lock, fuzz/Cargo.lock, packaging manifests,
                      and packaging/man/broomie.1 match the current version (or VERSION).
  --dry-run           Validate VERSION and show the changes without modifying any files.
  --date YYYY-MM-DD  Release date passed to update_packaging_manifests.py (default: UTC today).
  -h, --help          Show this help text.
EOF
}

mode="apply"
release_date=""
raw_version=""

while [ "$#" -gt 0 ]; do
  case "$1" in
    --check)
      mode="check"
      shift
      ;;
    --dry-run)
      mode="dry-run"
      shift
      ;;
    --date)
      if [ "$#" -lt 2 ]; then
        echo "error: --date requires a YYYY-MM-DD argument" >&2
        exit 2
      fi
      release_date="$2"
      shift 2
      ;;
    -h | --help)
      usage
      exit 0
      ;;
    -*)
      echo "error: unknown flag '$1'" >&2
      usage >&2
      exit 2
      ;;
    *)
      if [ -n "$raw_version" ]; then
        echo "error: unexpected extra argument '$1'" >&2
        usage >&2
        exit 2
      fi
      raw_version="$1"
      shift
      ;;
  esac
done

normalize_version() {
  local v="${1#v}"
  v="${v#V}"
  if ! [[ "$v" =~ ^[0-9]+\.[0-9]+\.[0-9]+([+-][0-9A-Za-z.-]+)?$ ]]; then
    echo "error: invalid semantic version '$1' (expected X.Y.Z)" >&2
    exit 2
  fi
  printf '%s\n' "$v"
}

read_workspace_version() {
  python3 -c 'import tomllib; print(tomllib.load(open("Cargo.toml", "rb"))["workspace"]["package"]["version"])'
}

if [ -n "$release_date" ] && ! [[ "$release_date" =~ ^[0-9]{4}-[0-9]{2}-[0-9]{2}$ ]]; then
  echo "error: invalid --date '$release_date' (expected YYYY-MM-DD)" >&2
  exit 2
fi

current_version="$(read_workspace_version)"

check_all() {
  local expected_version="$1"
  local actual_version
  actual_version="$(read_workspace_version)"
  if [ "$actual_version" != "$expected_version" ]; then
    echo "error: Cargo.toml [workspace.package].version is '${actual_version}', expected '${expected_version}'" >&2
    return 1
  fi
  bash scripts/audit/lockfile_check.sh
  python3 scripts/release/update_packaging_manifests.py --check
  local manpage="packaging/man/broomie.1"
  if [ ! -f "$manpage" ] || ! grep -Fq ".TH BROOMIE 1 \"\" \"broomie ${expected_version}\"" "$manpage"; then
    echo "error: ${manpage} header does not match version '${expected_version}'" >&2
    return 1
  fi
  echo "version check ok: workspace, lockfiles, packaging manifests, and manpage match ${expected_version}."
}

if [ "$mode" = "check" ]; then
  expected="$current_version"
  if [ -n "$raw_version" ]; then
    expected="$(normalize_version "$raw_version")"
  fi
  check_all "$expected"
  exit 0
fi

if [ -z "$raw_version" ]; then
  echo "error: VERSION is required in ${mode} mode" >&2
  usage >&2
  exit 2
fi

target_version="$(normalize_version "$raw_version")"

if [ "$mode" = "dry-run" ]; then
  echo "Dry-run version bump: ${current_version} -> ${target_version}"
  if [ -n "$release_date" ]; then
    echo "Release date: ${release_date}"
  fi
  echo "Files that would be updated:"
  echo "  - Cargo.toml ([workspace.package].version)"
  echo "  - Cargo.lock (cargo metadata --manifest-path Cargo.toml --offline)"
  echo "  - fuzz/Cargo.lock (cargo metadata --manifest-path fuzz/Cargo.toml --offline)"
  echo "  - packaging manifests (update_packaging_manifests.py --bump ${target_version})"
  echo "  - packaging/man/broomie.1 (cargo run --locked -p broomie-cli -- manpage)"
  echo
  python3 scripts/release/update_packaging_manifests.py --check
  echo "Dry-run validated cleanly (no files modified)."
  exit 0
fi

echo "Bumping Broomie workspace & packaging manifests: ${current_version} -> ${target_version}"

python3 - "$target_version" <<'PY'
import pathlib
import re
import sys

new_ver = sys.argv[1]
cargo_path = pathlib.Path("Cargo.toml")
text = cargo_path.read_text(encoding="utf-8")

section_re = re.compile(r"(?ms)(^\[workspace\.package\]\n.*?)(?=^\[|\Z)")
match = section_re.search(text)
if not match:
    raise SystemExit("Could not locate [workspace.package] section in Cargo.toml")

section = match.group(1)
updated_section, count = re.subn(
    r'(?m)^(version\s*=\s*")[^"]+(")',
    rf"\g<1>{new_ver}\g<2>",
    section,
    count=1,
)
if count != 1:
    raise SystemExit("Could not locate version key inside [workspace.package] in Cargo.toml")

cargo_path.write_text(
    text[: match.start(1)] + updated_section + text[match.end(1) :],
    encoding="utf-8",
)
PY

cargo metadata --manifest-path Cargo.toml --format-version 1 --offline >/dev/null
cargo metadata --manifest-path fuzz/Cargo.toml --format-version 1 --offline >/dev/null
bash scripts/audit/lockfile_check.sh

bump_args=(--bump "$target_version" --check)
if [ -n "$release_date" ]; then
  bump_args+=(--date "$release_date")
fi
python3 scripts/release/update_packaging_manifests.py "${bump_args[@]}"

tmp_man="$(mktemp)"
trap 'rm -f "$tmp_man"' EXIT
cargo run --locked -p broomie-cli -- manpage >"$tmp_man"
mv -f "$tmp_man" packaging/man/broomie.1
trap - EXIT

check_all "$target_version"
echo
echo "Next steps: update CHANGELOG.md, README.md, and docs/vi/README.md for v${target_version}, then run 'mise run verify'."
