# Official Launcher Ecosystem & User-Scope OS Context Menus

Broomie provides zero-bloat launcher plugins backed by `broomie --json` and daemon IPC, plus opt-in, strictly user-scope file-manager context menus (zero root or administrator privileges required).

---

## Launcher Plugins (`integrations/`)

| Platform | Launcher | Location | Commands |
| :--- | :--- | :--- | :--- |
| macOS | **Raycast** | [`integrations/raycast/`](../integrations/raycast/) | Smart Care, Space Lens, Uninstall App, Dev Purge, AI Burn Status, System Health |
| macOS | **Alfred 5** | [`integrations/alfred/`](../integrations/alfred/) | Script Filter (`broomie`) + Terminal action routing |
| Windows | **PowerToys Run** | [`integrations/powertoys-run/`](../integrations/powertoys-run/) | `br` action keyword + PowerShell `--json` bridge |
| Linux | **KDE KRunner / Walker / Vicinae** | [`integrations/linux-launchers/`](../integrations/linux-launchers/) | Freedesktop `.desktop` actions + universal JSON/TSV runner script |

All launcher integrations invoke the `broomie` CLI with explicit argument arrays (no shell string interpolation) and rely on the stable JSON schemas verified by `crates/broomie-cli/tests/launcher_json_contract.rs`.

---

## User-Scope File-Manager Context Menus

Broomie never touches system-wide registry hives (`HKLM`), `/Library/Services`, or `/usr/share/kio/servicemenus`. All three context menu actions are strictly scoped to the active user account:

1. **Deep Uninstall with Broomie** — `broomie uninstall --force <target>`
2. **Inspect in Space Lens** — `broomie analyze <dir>`
3. **Dedupe Folder** — `broomie dupes <dir>`

### Per-OS User-Scope Locations

- **macOS (Finder Quick Actions):** `~/Library/Services/Broomie-Deep-Uninstall.workflow`, `~/Library/Services/Broomie-Inspect-Space-Lens.workflow`, `~/Library/Services/Broomie-Dedupe-Folder.workflow` (`Info.plist` + `document.wflow`)
- **Linux (Dolphin & Nautilus):**
  - Dolphin KIO ServiceMenu: `~/.local/share/kio/servicemenus/broomie.desktop`
  - Nautilus Scripts: `~/.local/share/nautilus/scripts/Broomie-*` (`chmod 0755`)
- **Windows (Explorer per-user shell verbs):**
  - `HKCU\Software\Classes\Directory\shell\BroomieDeepUninstall`
  - `HKCU\Software\Classes\*\shell\BroomieDeepUninstall`
  - `HKCU\Software\Classes\Directory\shell\BroomieSpaceLens`
  - `HKCU\Software\Classes\Directory\shell\BroomieDedupeFolder`

### CLI & GUI Usage

```bash
# Inspect current installation status
broomie integrations context-menu status [--json]

# Preview targets without modifying files or HKCU keys
broomie integrations context-menu install --dry-run [--json]

# Install user-scope file-manager context menus
broomie integrations context-menu install [--json]

# Remove Broomie user-scope context menus idempotently
broomie integrations context-menu uninstall [--dry-run] [--json]
```

In the desktop GUI, toggle **User-Scope Context Menus** under **Settings -> Daemon & Startup**.
