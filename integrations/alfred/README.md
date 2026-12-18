# Broomie Alfred 5 Workflow

Zero-bloat Alfred workflow backed by `broomie --json` and daemon IPC.

## Installation

1. Copy or zip `info.plist` and `broomie-alfred.sh` into a `.alfredworkflow` archive (or import the folder in Alfred Preferences -> Workflows).
2. Ensure `broomie-alfred.sh` is executable (`chmod +x broomie-alfred.sh`) and `broomie` is in `/opt/homebrew/bin`, `/usr/local/bin`, or `$PATH`.
3. Trigger Alfred with `broomie` (e.g. `broomie`, `broomie health`, `broomie ai`, `broomie care`).
