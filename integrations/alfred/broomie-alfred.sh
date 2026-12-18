#!/usr/bin/env bash
# Alfred Script Filter emitting valid Alfred JSON items backed by `broomie --json`.
set -euo pipefail

export PATH="/opt/homebrew/bin:/usr/local/bin:$PATH"
export BROOMIE_NO_UPDATE_CHECK=1

BROOMIE_BIN="${BROOMIE_BIN:-$(command -v broomie || true)}"
if [ -z "$BROOMIE_BIN" ]; then
  printf '{"items":[{"title":"broomie binary not found","subtitle":"Install broomie or set BROOMIE_BIN in workflow environment","valid":false}]}\n'
  exit 0
fi

QUERY="${1:-}"

python3 - "$BROOMIE_BIN" "$QUERY" <<'PY'
import json
import shlex
import subprocess
import sys

bin_path = sys.argv[1]
query = sys.argv[2].strip().lower()

def run_json(args):
    try:
        proc = subprocess.run(
            [bin_path, *args, "--json"],
            capture_output=True,
            text=True,
            timeout=8,
            check=True,
        )
        return json.loads(proc.stdout)
    except Exception as exc:
        return {"_error": str(exc)}

def fmt_bytes(b):
    val = float(b or 0)
    for unit in ("B", "KiB", "MiB", "GiB", "TiB"):
        if val < 1024 or unit == "TiB":
            return f"{int(val)} B" if unit == "B" else f"{val:.1f} {unit}"
        val /= 1024

qbin = shlex.quote(bin_path)
items = []

# Fast statusline & daemon probes first when query is empty or matches
if not query or any(k in query for k in ("health", "status", "daemon")):
    st = run_json(["status"])
    dm = run_json(["daemon", "status"])
    if "_error" not in st:
        score = st.get("health", {}).get("score", "?")
        grade = st.get("health", {}).get("grade", "?")
        cpu = st.get("resources", {}).get("cpu_total_percent", 0.0)
        daemon_txt = "daemon warm" if dm.get("running") else "standalone"
        items.append({
            "uid": "broomie-health",
            "title": f"System Health: {score}/100 ({grade})",
            "subtitle": f"CPU {cpu:.1f}% · {daemon_txt} · Run broomie status in Terminal",
            "arg": f"{qbin} status",
            "autocomplete": "health",
        })

if not query or any(k in query for k in ("ai", "burn", "agent", "token", "usage")):
    ag = run_json(["agents", "usage", "--statusline"])
    if "_error" not in ag:
        line = ag.get("statusline_compact") or "No recent AI agent usage"
        usd = ag.get("rolling_window", {}).get("burn_rate_usd_per_hour", 0.0)
        items.append({
            "uid": "broomie-ai-burn",
            "title": f"AI Burn Status: {line}",
            "subtitle": f"5h rolling burn rate: ${usd:.2f}/hr · Open detailed usage",
            "arg": f"{qbin} agents usage",
            "autocomplete": "ai burn",
        })

items.extend([
    {
        "uid": "broomie-smart-care",
        "title": "Smart Care",
        "subtitle": "Run 1-click safe junk scan (broomie care)",
        "arg": f"{qbin} care",
        "autocomplete": "smart care",
    },
    {
        "uid": "broomie-space-lens",
        "title": "Space Lens ($HOME)",
        "subtitle": "Analyze disk usage tree and large files (broomie analyze ~)",
        "arg": f"{qbin} analyze ~ --top 25",
        "autocomplete": "space lens",
    },
    {
        "uid": "broomie-uninstall",
        "title": "Uninstall App",
        "subtitle": "List installed apps and remnants (broomie uninstall)",
        "arg": f"{qbin} uninstall",
        "autocomplete": "uninstall",
    },
    {
        "uid": "broomie-dev-purge",
        "title": "Dev Purge",
        "subtitle": "Scan stale developer build artifacts & caches (broomie dev)",
        "arg": f"{qbin} dev",
        "autocomplete": "dev purge",
    },
])

if query == "care":
    care = run_json(["care"])
    if "_error" not in care:
        items.insert(0, {
            "uid": "broomie-care-live",
            "title": f"Smart Care Ready: {len(care.get('safe_clean_items', []))} safe items ({fmt_bytes(care.get('safe_reclaimable_bytes', 0))})",
            "subtitle": "Press Enter to review & apply safe cleanups in Terminal",
            "arg": f"{qbin} care --apply",
        })

print(json.dumps({"items": items}))
PY
