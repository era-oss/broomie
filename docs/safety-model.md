# Broomie Safety Model

`broomie` enforces strict guardrails before any file deletion, CLI cleanup command, SQLite modification, or process termination occurs.

## 1. Deletion Modes

- **`DryRun`**: Enumerates targets and computes reclaimable bytes without mutating the filesystem or running destructive commands.
- **`Trash` (Default)**: Sends files and directories to the OS Trash/Recycle Bin via `trash::delete_all` so users can recover items.
- **`Permanent` (`--permanent`)**: Opt-in direct unlinking after explicit confirmation.
- **`Shred` (`--shred`)**: Opt-in overwrite-before-unlink for sensitive privacy targets.

## 2. `SafetyGuard` Invariants

1. **Protected Path Blocklist**: Unconditionally rejects `/`, `/bin`, `/sbin`, `/usr`, `/etc`, `/lib`, `/lib64`, `/boot`, `/dev`, `/proc`, `/sys`, `/System`, `C:\Windows`, `C:\Program Files`, `C:\Program Files (x86)`, `$HOME` itself, `~/.ssh`, `~/.gnupg`, `~/.aws`, and any path containing `.git`, `.env`, or `.env.*`.
2. **Symlink Escape Guard**: Uses `symlink_metadata()` before touching targets; rejects symlinks pointing outside `allowed_root` or into protected paths, and walks recursive deletions without following directory symlinks.
3. **Active-Process Guard**: Checks running processes (`ProcessInspector`) to block auto-cleaning active browser profiles, IDEs, SQLite databases, or running build workspaces unless explicitly overridden.
4. **SQLite Audit Log**: Every executed or skipped item is recorded in `telemetry.db` (`audit_logs`) with session ID, timestamp, cleaner ID, path, size, mode, risk level, outcome, and optional error message.

## 3. Least-Privilege & Per-Action Elevation

`broomie` never runs the TUI or CLI as root/Administrator by default. Items requiring elevated privileges are scanned read-only and tagged with an `ElevationPlan` (`pkexec`/`sudo` on Linux, `osascript`/`sudo` on macOS, UAC on Windows, or a copyable command). Unprivileged batches skip elevation-required items cleanly rather than failing the whole run.

## 4. Coding Agent Reaper Self-Protection

- Never signals PID `0`, PID `1`, `broomie` itself, its parent shell, or its terminal emulator.
- For `TrueZombie` (`Z`) processes, sends `SIGCHLD` to the parent first or performs a user-confirmed parent/PGID kill instead of meaningless `SIGKILL` on the defunct PID.
