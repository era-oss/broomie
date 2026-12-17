#!/usr/bin/env bash
# Packaging gate mirroring the CI `packaging-smoke` job's manifest/script/YAML validation.
# Tools missing on the host print SKIP and make the script exit 77 ("could not run") after the
# checks it could perform; `verify.sh` counts that as a skip and CI, which runs every tool, fails.
set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/../.."

skipped=0
have() { command -v "$1" >/dev/null 2>&1; }
skip() {
  echo "SKIP: $1 missing on this host (CI enforces it)" >&2
  skipped=$((skipped + 1))
}

python3 scripts/release/update_packaging_manifests.py --check

bump_rc=0
bash scripts/release/bump_version.sh --check || bump_rc=$?
if [ "$bump_rc" -eq 77 ]; then
  echo "SKIP: bump_version.sh --check requires cargo (missing on this host; CI enforces it)" >&2
  skipped=$((skipped + 1))
elif [ "$bump_rc" -ne 0 ]; then
  exit "$bump_rc"
fi

bash -n \
  scripts/audit/*.sh \
  scripts/bench/*.sh \
  scripts/release/*.sh
sh -n scripts/install.sh packaging/linux/deb/postinst
if have shellcheck; then
  shellcheck \
    scripts/install.sh \
    scripts/release/*.sh \
    scripts/audit/*.sh \
    scripts/bench/*.sh
else
  skip shellcheck
fi

if have desktop-file-validate; then
  desktop-file-validate assets/linux/broomie.desktop
else
  skip desktop-file-validate
fi

if have appstreamcli; then
  appstreamcli validate --pedantic --no-net packaging/linux/dev.broomie.app.metainfo.xml
else
  skip appstreamcli
fi

python3 - <<'PY'
import pathlib
import sys

try:
    import yaml
except ImportError:
    print("SKIP: python3 yaml module missing on this host (CI enforces it)", file=sys.stderr)
    sys.exit(77)

paths = [
    *pathlib.Path(".github").rglob("*.yml"),
    *pathlib.Path("packaging").rglob("*.yml"),
    *pathlib.Path("packaging").rglob("*.yaml"),
    pathlib.Path("snapcraft.yaml"),
]
for path in sorted(paths):
    yaml.safe_load(path.read_text(encoding="utf-8"))
print(f"YAML ok: {len(paths)} files")

# cargo-dist include assets referenced by crate manifests must exist.
import tomllib

missing = []
for manifest in sorted(pathlib.Path("crates").glob("*/Cargo.toml")):
    data = tomllib.loads(manifest.read_text(encoding="utf-8"))
    includes = data.get("package", {}).get("metadata", {}).get("dist", {}).get("include", [])
    for rel in includes:
        target = (manifest.parent / rel).resolve()
        if not target.exists():
            missing.append(f"{manifest}: {rel} -> {target}")
if missing:
    raise SystemExit("Missing cargo-dist include assets:\n" + "\n".join(missing))
PY

if have rpmspec; then
  rpmspec -P packaging/linux/rpm/broomie.spec >/dev/null
else
  skip rpmspec
fi

if [ "$skipped" -gt 0 ]; then
  echo "packaging check passed with ${skipped} skipped tool(s); CI runs the full set." >&2
  exit 77
fi
echo "packaging check passed."
