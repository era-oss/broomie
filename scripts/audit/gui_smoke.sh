#!/usr/bin/env bash
# GUI smoke gate mirroring CI's `gui-smoke` job.
#
# 1. Headless render (always): the real `broomie-gui` binary lists scenes, exports the
#    dashboard-dark scene as an element tree and a PNG, and the export parses back. This needs
#    a Vulkan adapter but no display server.
# 2. Live window (needs a display): a 4 s `--standalone` run under the host display or Xvfb.
#
# A stage that cannot run prints a loud SKIP line and exits 77: `verify.sh` counts that as a
# skip, and CI (which installs xvfb and mesa-vulkan-drivers) fails on the same code rather than
# reporting a pass for work it never did. The success line prints only when every stage ran.
set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/../.."

if [ -n "${BROOMIE_GUI_SMOKE_SKIP:-}" ]; then
  echo "SKIP: BROOMIE_GUI_SMOKE_SKIP set" >&2
  exit 77
fi

cargo build --locked -p broomie-gui
GUI_BIN="$PWD/target/debug/broomie-gui"

if [ "${BROOMIE_GUI_SMOKE_HOST_DISPLAY:-}" = "1" ] && [ -n "${DISPLAY:-}${WAYLAND_DISPLAY:-}" ]; then
  run_gui() { "$@"; }
elif command -v xvfb-run >/dev/null 2>&1; then
  # Prefer isolated Xvfb (matching CI) so host Wayland/Hyprland sessions without a
  # working Vulkan adapter do not trigger spurious SKIPs.
  run_gui() {
    env -u WAYLAND_DISPLAY -u XDG_RUNTIME_DIR -u HYPRLAND_INSTANCE_SIGNATURE -u DISPLAY \
      xvfb-run -a "$@"
  }
elif [ -n "${DISPLAY:-}${WAYLAND_DISPLAY:-}" ]; then
  run_gui() { "$@"; }
else
  run_gui() { "$@"; }
  no_display=1
fi

# mise and similar shims resolve through $HOME. Resolve the real interpreter before the sandbox
# rewrites HOME, or the JSON check fails on a machine where a shim shadows the system python3.
PYTHON_BIN="$(python3 -c 'import sys; print(sys.executable)')"
HOST_CACHE_HOME="${XDG_CACHE_HOME:-$HOME/.cache}"
HOST_HOME_CACHE="$HOME/.cache"

# Heal stale cached lavapipe ICD manifests (e.g. a library_path pointing to an old /tmp dir)
# whenever libvulkan_lvp.so still exists inside the cache directory.
CACHED_LAVAPIPE_ICD=""
heal_lavapipe_manifest() {
  local manifest="$1"
  [ -f "$manifest" ] || return 0
  "$PYTHON_BIN" - "$manifest" "${BROOMIE_CI_TOOLS_DIR:-}" \
    "${HOST_CACHE_HOME}/broomie-ci-tools" "${HOST_HOME_CACHE}/broomie-ci-tools" <<'PY'
import json
import os
import sys
import tempfile

manifest = sys.argv[1]
cache_roots = [os.path.dirname(manifest), *[p for p in sys.argv[2:] if p]]

try:
    with open(manifest, encoding="utf-8") as fh:
        data = json.load(fh)
except Exception:
    sys.exit(0)

icd = data.get("ICD")
if not isinstance(icd, dict):
    sys.exit(0)

lib_path = icd.get("library_path")
if isinstance(lib_path, str) and lib_path and os.path.exists(lib_path):
    sys.exit(0)

found_lvp = None
for root in cache_roots:
    if not root or not os.path.isdir(root):
        continue
    preferred = os.path.join(root, "root", "usr", "lib", "libvulkan_lvp.so")
    if os.path.isfile(preferred):
        found_lvp = preferred
        break
    for dirpath, _, filenames in os.walk(root):
        if "libvulkan_lvp.so" in filenames:
            candidate = os.path.join(dirpath, "libvulkan_lvp.so")
            if os.path.isfile(candidate):
                found_lvp = candidate
                break
    if found_lvp:
        break

if not found_lvp:
    sys.exit(0)

icd["library_path"] = found_lvp
parent = os.path.dirname(manifest) or "."
fd, tmp_path = tempfile.mkstemp(prefix=".lavapipe.", suffix=".json", dir=parent)
try:
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        json.dump(data, fh, indent=2)
        fh.write("\n")
    os.replace(tmp_path, manifest)
    print(f"gui_smoke: healed lavapipe ICD library_path -> {found_lvp}", file=sys.stderr)
except Exception:
    try:
        os.unlink(tmp_path)
    except OSError:
        pass
PY
}

for cache_dir in \
  "${BROOMIE_CI_TOOLS_DIR:-}" \
  "${HOST_CACHE_HOME}/broomie-ci-tools" \
  "${HOST_HOME_CACHE}/broomie-ci-tools"; do
  [ -n "$cache_dir" ] || continue
  candidate_icd="${cache_dir}/lavapipe.json"
  if [ -f "$candidate_icd" ]; then
    heal_lavapipe_manifest "$candidate_icd"
    if [ -z "$CACHED_LAVAPIPE_ICD" ]; then
      CACHED_LAVAPIPE_ICD="$candidate_icd"
    fi
  fi
done

for icd_env in "${VK_DRIVER_FILES:-}" "${VK_ICD_FILENAMES:-}"; do
  [ -n "$icd_env" ] || continue
  IFS=':' read -r -a icd_entries <<<"$icd_env"
  for icd_entry in "${icd_entries[@]}"; do
    [ -n "$icd_entry" ] || continue
    heal_lavapipe_manifest "$icd_entry"
  done
done

SMOKE_DIR="$(mktemp -d)"
# The GUI/container runtimes can leave `xdg-data/containers/...` entries owned by another
# uid inside the sandbox; a failing cleanup must not turn a green smoke into a red gate.
trap 'chmod -R u+rwX "$SMOKE_DIR" 2>/dev/null; rm -rf "$SMOKE_DIR" 2>/dev/null || true' EXIT
export BROOMIE_HOME="$SMOKE_DIR/home"
export HOME="$SMOKE_DIR/home"
export XDG_CONFIG_HOME="$SMOKE_DIR/xdg-cfg"
export XDG_DATA_HOME="$SMOKE_DIR/xdg-data"
export XDG_CACHE_HOME="$SMOKE_DIR/xdg-cache"
export XDG_STATE_HOME="$SMOKE_DIR/xdg-state"
mkdir -p "$BROOMIE_HOME"

if ! run_gui "$GUI_BIN" --list-scenes >"$SMOKE_DIR/scenes.txt" 2>"$SMOKE_DIR/scenes.err"; then
  if grep -q 'no GPU adapter' "$SMOKE_DIR/scenes.err" \
    && [ -n "$CACHED_LAVAPIPE_ICD" ] \
    && [ "${VK_DRIVER_FILES:-}" != "$CACHED_LAVAPIPE_ICD" ]; then
    export VK_DRIVER_FILES="$CACHED_LAVAPIPE_ICD"
    export VK_ICD_FILENAMES="$CACHED_LAVAPIPE_ICD"
    if ! run_gui "$GUI_BIN" --list-scenes >"$SMOKE_DIR/scenes.txt" 2>"$SMOKE_DIR/scenes.err"; then
      if grep -q 'no GPU adapter' "$SMOKE_DIR/scenes.err"; then
        echo "SKIP: no GPU/Vulkan adapter; install a software Vulkan driver (e.g. vulkan-swrast) for the full smoke" >&2
        exit 77
      fi
      cat "$SMOKE_DIR/scenes.err" >&2
      exit 1
    fi
  elif grep -q 'no GPU adapter' "$SMOKE_DIR/scenes.err"; then
    echo "SKIP: no GPU/Vulkan adapter; install a software Vulkan driver (e.g. vulkan-swrast) for the full smoke" >&2
    exit 77
  else
    cat "$SMOKE_DIR/scenes.err" >&2
    exit 1
  fi
fi
grep -qx 'dashboard-dark' "$SMOKE_DIR/scenes.txt"

if ! run_gui "$GUI_BIN" \
  --scene dashboard-dark \
  --tree "$SMOKE_DIR/tree.json" \
  --snap "$SMOKE_DIR/snap.png" >"$SMOKE_DIR/render.log" 2>&1; then
  if grep -q 'no GPU adapter' "$SMOKE_DIR/render.log"; then
    echo "SKIP: no GPU/Vulkan adapter; install a software Vulkan driver (e.g. vulkan-swrast) for the full smoke" >&2
    exit 77
  fi
  cat "$SMOKE_DIR/render.log" >&2
  exit 1
fi
test -s "$SMOKE_DIR/tree.json"
test -s "$SMOKE_DIR/snap.png"
"$PYTHON_BIN" -c 'import json, sys; json.load(open(sys.argv[1], encoding="utf-8"))' "$SMOKE_DIR/tree.json"

if [ -n "${no_display:-}" ]; then
  echo "SKIP: no DISPLAY/WAYLAND_DISPLAY and xvfb-run not installed; live --standalone window not started (CI runs it under xvfb)" >&2
  exit 77
fi

set +e
run_gui timeout 4s "$GUI_BIN" --standalone >"$SMOKE_DIR/live.log" 2>&1
live_rc=$?
set -e
if [ "$live_rc" -ne 0 ] && [ "$live_rc" -ne 124 ]; then
  cat "$SMOKE_DIR/live.log" >&2
  exit "$live_rc"
fi

echo "gui smoke ok ($(wc -l <"$SMOKE_DIR/scenes.txt") scenes, $(wc -c <"$SMOKE_DIR/snap.png") B png, $(wc -c <"$SMOKE_DIR/tree.json") B tree)."
