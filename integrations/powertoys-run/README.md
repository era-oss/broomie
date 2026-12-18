# Broomie PowerToys Run Integration

PowerToys Run plugin manifest (`plugin.json`) and PowerShell JSON bridge (`broomie-powertoys.ps1`) for Windows.

## Invocation Contract

- Action keyword: `br` (defined in `plugin.json`)
- Supported commands routed to `broomie.exe ... --json`:
  - `broomie care --json` (Smart Care)
  - `broomie analyze <PATH> --top 15 --json` (Space Lens)
  - `broomie uninstall --json` (Uninstall App)
  - `broomie dev --json` (Dev Purge)
  - `broomie agents usage --statusline --json` (AI Burn Status)
  - `broomie status --json` + `broomie daemon status --json` (System Health & Daemon IPC)

## Quick Test (PowerShell)

```powershell
pwsh -NoProfile -File .\broomie-powertoys.ps1 health
pwsh -NoProfile -File .\broomie-powertoys.ps1 ai-burn
```
