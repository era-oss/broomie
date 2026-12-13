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

if [ -n "${DISPLAY:-}${WAYLAND_DISPLAY:-}" ]; then
  run_gui() { "$@"; }
elif command -v xvfb-run >/dev/null 2>&1; then
  run_gui() { xvfb-run -a "$@"; }
else
  run_gui() { "$@"; }
  no_display=1
fi

# mise and similar shims resolve through $HOME. Resolve the real interpreter before the sandbox
# rewrites HOME, or the JSON check fails on a machine where a shim shadows the system python3.
PYTHON_BIN="$(python3 -c 'import sys; print(sys.executable)')"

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
  if grep -q 'no GPU adapter' "$SMOKE_DIR/scenes.err"; then
    echo "SKIP: no GPU/Vulkan adapter; install a software Vulkan driver (e.g. vulkan-swrast) for the full smoke" >&2
    exit 77
  fi
  cat "$SMOKE_DIR/scenes.err" >&2
  exit 1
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
