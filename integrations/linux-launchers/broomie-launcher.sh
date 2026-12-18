#!/usr/bin/env bash
# Universal Linux launcher script for KDE KRunner, Walker, and Vicinae backed by `broomie --json`.
set -euo pipefail

export BROOMIE_NO_UPDATE_CHECK=1
BROOMIE_BIN="${BROOMIE_BIN:-$(command -v broomie || true)}"

if [ -z "$BROOMIE_BIN" ]; then
  echo "error: broomie binary not found in PATH" >&2
  exit 1
fi

MODE="${1:-list}"
ARG="${2:-$HOME}"

case "$MODE" in
  list)
    cat <<'EOF'
smart-care	Smart Care — Scan safe reclaimable caches and system health
space-lens	Space Lens — Analyze disk usage tree for $HOME
uninstall	Uninstall App — Browse installed applications and remnants
dev-purge	Dev Purge — Scan stale developer toolchains and build caches
ai-burn	AI Burn Status — View 5h rolling coding-agent token and USD burn rate
health	System Health — Live host health score and daemon IPC status
EOF
    ;;
  json-menu)
    python3 - "$BROOMIE_BIN" <<'PY'
import json
import sys

bin_path = sys.argv[1]
entries = [
    {"id": "smart-care", "title": "Smart Care", "subtitle": "Scan safe reclaimable caches", "cmd": [bin_path, "care", "--json"]},
    {"id": "space-lens", "title": "Space Lens", "subtitle": "Inspect disk usage tree", "cmd": [bin_path, "analyze", "--top", "25", "--json"]},
    {"id": "uninstall", "title": "Uninstall App", "subtitle": "List installed apps & remnants", "cmd": [bin_path, "uninstall", "--json"]},
    {"id": "dev-purge", "title": "Dev Purge", "subtitle": "Scan stale dev build artifacts", "cmd": [bin_path, "dev", "--json"]},
    {"id": "ai-burn", "title": "AI Burn Status", "subtitle": "5h rolling AI token/USD burn rate", "cmd": [bin_path, "agents", "usage", "--statusline", "--json"]},
    {"id": "health", "title": "System Health", "subtitle": "Host health score & daemon status", "cmd": [bin_path, "status", "--json"]},
]
print(json.dumps({"items": entries}))
PY
    ;;
  smart-care)
    exec "$BROOMIE_BIN" care --json
    ;;
  space-lens)
    exec "$BROOMIE_BIN" analyze "$ARG" --top 25 --json
    ;;
  uninstall)
    exec "$BROOMIE_BIN" uninstall --json
    ;;
  dev-purge)
    exec "$BROOMIE_BIN" dev --json
    ;;
  ai-burn)
    exec "$BROOMIE_BIN" agents usage --statusline --json
    ;;
  health)
    exec "$BROOMIE_BIN" status --json
    ;;
  daemon-status)
    exec "$BROOMIE_BIN" daemon status --json
    ;;
  *)
    echo "usage: $0 {list|json-menu|smart-care|space-lens [DIR]|uninstall|dev-purge|ai-burn|health|daemon-status}" >&2
    exit 2
    ;;
esac
