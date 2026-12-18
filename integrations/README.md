# Broomie Official Launcher Ecosystem

Zero-bloat, local-first launcher integrations backed directly by `broomie --json` and Broomie's shared background daemon IPC (`broomie daemon status --json`).

Every launcher plugin invokes the `broomie` CLI using explicit argument vectors (no shell string interpolation) and consumes the stable JSON contract verified by `crates/broomie-cli/tests/launcher_json_contract.rs`.

## Supported Launchers

| Platform | Launcher | Directory | Capabilities |
| :--- | :--- | :--- | :--- |
| macOS | **Raycast** | [`raycast/`](raycast/) | Smart Care, Space Lens, Uninstall App, Dev Purge, AI Burn Status, System Health |
| macOS | **Alfred 5** | [`alfred/`](alfred/) | Keyword-triggered Script Filter (`broomie`) + direct JSON actions |
| Windows | **PowerToys Run** | [`powertoys-run/`](powertoys-run/) | `br` action keyword plugin manifest + PowerShell `--json` bridge |
| Linux | **KRunner / Walker / Vicinae** | [`linux-launchers/`](linux-launchers/) | Universal JSON/dmenu runner script + freedesktop `.desktop` actions |

## Daemon IPC Integration

When the Broomie background daemon is running (`broomie daemon start`), CLI commands automatically connect to the warm daemon socket/named pipe for low-latency responses. Launchers also query `broomie daemon status --json` to display warm telemetry availability without spawning duplicate background processes.

## User-Scope File-Manager Context Menus

Broomie also ships opt-in, strictly user-scope (zero root/admin) right-click actions for **Deep Uninstall with Broomie**, **Inspect in Space Lens**, and **Dedupe Folder**:

```bash
broomie integrations context-menu status
broomie integrations context-menu install --dry-run
broomie integrations context-menu install
broomie integrations context-menu uninstall
```

Or toggle **User-Scope Context Menus** in **Broomie GUI -> Settings -> Daemon & Startup**.
