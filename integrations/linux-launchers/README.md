# Linux Launchers (KDE KRunner, Walker, Vicinae)

Zero-bloat Linux launcher integrations backed by `broomie --json` and daemon IPC.

## 1. Freedesktop Desktop Actions (KRunner / GNOME / Vicinae / Walker)

Install `broomie-actions.desktop` into your user applications directory (zero root required):

```bash
install -Dm644 broomie-actions.desktop ~/.local/share/applications/broomie-actions.desktop
update-desktop-database ~/.local/share/applications || true
```

Launchers that index `.desktop` `Actions=` (KDE KRunner, Vicinae, Walker, Fuzzel) immediately expose:
- **Broomie: Smart Care**
- **Broomie: Space Lens ($HOME)**
- **Broomie: Uninstall App**
- **Broomie: Dev Purge**
- **Broomie: AI Burn Status**
- **Broomie: System Health**

## 2. Walker / Vicinae Custom Script Source

Make `broomie-launcher.sh` executable (`chmod +x broomie-launcher.sh`) and point your Walker/Vicinae script runner at:

- Menu listing: `./broomie-launcher.sh list` (or `./broomie-launcher.sh json-menu`)
- Subcommand JSON output: `./broomie-launcher.sh {smart-care|space-lens|uninstall|dev-purge|ai-burn|health|daemon-status}`
