#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT_DIR"

HOST_TARGET="$(rustc -vV | awk '/^host: / { print $2 }')"
if [ -z "$HOST_TARGET" ]; then
  echo "ERROR: could not determine host target triple from rustc -vV" >&2
  exit 1
fi

echo "[supply-chain-audit] 1/4: cargo deny (offline, target ${HOST_TARGET})"
cargo deny --offline --target "$HOST_TARGET" check

echo "[supply-chain-audit] 2/4: cargo audit (--no-fetch)"
cargo audit --no-fetch

echo "[supply-chain-audit] 3/4: workspace metadata version & license check"
metadata_file="$(mktemp)"
trap 'rm -f "$metadata_file"' EXIT
cargo metadata --offline --locked --no-deps --format-version 1 > "$metadata_file"
python3 - "$metadata_file" <<'PY'
import json
import sys
import tomllib

with open("Cargo.toml", "rb") as fh:
    ws_pkg = tomllib.load(fh)["workspace"]["package"]
expected_version = ws_pkg["version"]
expected_license = ws_pkg["license"]

with open(sys.argv[1], "rb") as fh:
    meta = json.load(fh)
packages = meta.get("packages", [])
if len(packages) != 13:
    raise SystemExit(f"expected 13 workspace crates, found {len(packages)}")

for pkg in packages:
    name = pkg["name"]
    version = pkg["version"]
    license_id = pkg.get("license")
    if version != expected_version:
        raise SystemExit(f"crate {name} has version {version!r}, expected {expected_version!r}")
    if license_id != expected_license:
        raise SystemExit(f"crate {name} has license {license_id!r}, expected {expected_license!r}")

print(f"Verified {len(packages)} workspace crates at version {expected_version} ({expected_license}).")
PY

echo "[supply-chain-audit] 4/4: embedded rules/ dataset size check (< 2 MiB)"
max_bytes=$((2 * 1024 * 1024))
read -r rules_bytes rules_data_bytes <<<"$(python3 - <<'PY'
import os

def tree_bytes(root):
    total = 0
    for dirpath, _, filenames in os.walk(root):
        for name in filenames:
            total += os.lstat(os.path.join(dirpath, name)).st_size
    return total

print(tree_bytes("rules"), tree_bytes(os.path.join("rules", "data")))
PY
)"

if [ "$rules_bytes" -ge "$max_bytes" ]; then
  echo "ERROR: rules/ size ${rules_bytes} bytes exceeds 2 MiB limit (${max_bytes} bytes)" >&2
  exit 1
fi
if [ "$rules_data_bytes" -ge "$max_bytes" ]; then
  echo "ERROR: rules/data/ size ${rules_data_bytes} bytes exceeds 2 MiB limit (${max_bytes} bytes)" >&2
  exit 1
fi

echo "Verified rules/ (${rules_bytes} bytes) and rules/data/ (${rules_data_bytes} bytes) < ${max_bytes} bytes."
echo "[supply-chain-audit] ALL CHECKS PASSED."
