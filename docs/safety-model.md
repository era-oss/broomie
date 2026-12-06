# Broomie Safety Model

`broomie` enforces strict guardrails before any file deletion, CLI cleanup command, SQLite modification, or process termination occurs.

## 1. Deletion Modes

- **`DryRun`**: Enumerates targets and computes reclaimable bytes without mutating the filesystem or running destructive commands.
- **`Trash` (Default)**: Sends files and directories to the OS Trash/Recycle Bin via `trash::delete_all` so users can recover items.
- **`Permanent` (`--permanent`)**: Opt-in direct unlinking after explicit confirmation.
- **`Shred` (`--shred`)**: Opt-in overwrite-before-unlink for sensitive privacy targets.

## 2. `SafetyGuard` Invariants

1. **Protected Path Blocklist & Root-Scoped Ephemeral Exemptions**: Unconditionally rejects `/`, `/bin`, `/sbin`, `/usr`, `/etc`, `/lib`, `/lib64`, `/boot`, `/dev`, `/proc`, `/sys`, `/System`, `C:\Windows`, `C:\Program Files`, `C:\Program Files (x86)`, `$HOME` itself, `.ssh`, `.gnupg`, `.aws` at any depth, any top-level target containing `.git` or `.env*`, active Linux swapfiles (`/proc/swaps`), active filesystem mountpoints (`st_dev` transitions), and read-only filesystems. For descendants *inside* an already-validated ephemeral cache root, `SafetyGuard` and `fs_util` permit:
   - Ephemeral dependency checkouts (`.git`) strictly nested inside `.build/{index-build/,<triple>/,}checkouts/<dep>/.../.git`, `DerivedData/.../SourcePackages/checkouts/<dep>/.../.git`, `.cargo/git/{checkouts,db}/.../.git`, `node_modules`, `Pods`, `target/<dir>`, `.nx/cache/<entry>`, `.moon/cache/<entry>`, or `~/.cache/<tool>/<sub...>`.
   - Compiled/staged environment copies (`.env*`) strictly inside `.nx/cache/<entry>`, `~/.cache/nx/<entry>`, `~/Library/Caches/nx/<entry>`, `.moon/cache/<entry>`, `.next/standalone`, or `.turbo/cache/<entry>` (never dependency checkouts like `.build/checkouts` or `node_modules`).
   - Symlink leaves named `.git`/`.env*` or symlinks resolving outside the cleanup root to protected entries remain strictly rejected.
2. **Collector Basket Confirmation & Non-Negotiable Hard Floor**: Before cleaning Space Lens Collector Basket selections, `InspectCollectorBasketRisks` scans staged items for nested `.git`/`.env*` project markers (requiring explicit confirmation checkbox acknowledgment even in `Trash` mode and passing `allow_nested_project_markers`) while enforcing a hard safety floor that can never be overridden (OS prefixes, `$HOME`, ancestors of `$HOME`/protected roots, `.ssh`/`.gnupg`/`.aws` at any depth, direct `.git`/`.env` leaves, active mountpoints, read-only filesystems, active Linux swapfiles, and symlinks escaping the basket root into external `.git`/`.env`/protected targets).
3. **Symlink Escape Guard & Pre-Validated Recursive Unlink**: Uses `symlink_metadata()` before touching targets, pre-validates every directory descendant before Trash, Permanent, or Shred deletion so batches fail before partial deletion, checks per-entry `fstatat`/`openat(..., O_NOFOLLOW | O_CLOEXEC)` without crossing `st_dev` mount boundaries or read-only filesystems, and rejects symlinks resolving outside `allowed_root` or into protected paths.
4. **Active-Process & SQLite WAL Guards**: Uses tri-state process probing (`ProcessInspector`) — failing closed (`ProcessProbeInconclusive`) when probes cannot determine whether guarded processes are running — and checks companion `<db>-wal`/`<db>-shm` modification timestamps (`SqliteWalActive`, 5s window) to block auto-cleaning or vacuuming active browser profiles, IDEs, SQLite databases, or running build workspaces unless explicitly overridden.
5. **SQLite Audit Trail**: Every executed or skipped item is recorded in `telemetry.db` (`BASELINE_SCHEMA_V8` / `LATEST_SCHEMA_VERSION = 8`, `audit_logs`) with session ID, timestamp, cleaner ID, path, size, mode, risk level, outcome, and optional error message. Read-only inspection paths use `StorageDb::open_read_only` (`query_only = ON`).

## 3. Least-Privilege & Per-Action Elevation

`broomie` never runs the TUI or CLI as root/Administrator by default. Items requiring elevated privileges are scanned read-only and tagged with an `ElevationPlan` (`pkexec`/`sudo` on Linux, `osascript`/`sudo` on macOS, UAC on Windows, or a copyable command). Unprivileged batches skip elevation-required items cleanly rather than failing the whole run. In mixed elevated batches (`execute_clean_elevated_with_progress`), supplied passwords (`ElevationPassword`, `Zeroize`d in memory and redacted in `Debug`) are validated once before mutating any normal or elevated item, and diagnostic log layers (`TracingDiagnosticLayer`) redact sensitive field keys (`password`, `secret`, `token`, `credential`).

## 4. Coding Agent Reaper Self-Protection

- Never signals PID `0`, PID `1`, `broomie` itself, its parent shell, or its terminal emulator.
- For `TrueZombie` (`Z`) processes, sends `SIGCHLD` to the parent first or performs a user-confirmed parent/PGID kill instead of meaningless `SIGKILL` on the defunct PID.

## 5. Data Recovery Safety Guardrails

Data recovery is fail-closed by design so inspecting or exporting lost files can never overwrite recoverable data or compromise host security:

1. **Strict Read-Only Source Access**:
   - Recovery never opens scan sources for writing, and never auto-mounts, unmounts, repairs (`fsck`/`chkdsk`), or modifies partition tables.
   - **Unix**: Opens sources read-only with `O_NONBLOCK` (`nix::fcntl::OFlag::O_NONBLOCK`) to avoid hanging on named pipes/FIFOs, surfacing actionable UDisks2/polkit or `.img` guidance on `PermissionDenied`.
   - **Windows**: Opens volumes via `CreateFileW` with `GENERIC_READ` + `FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE` and `FSCTL_ALLOW_EXTENDED_DASD_IO` to read up to partition boundaries without mutating disk state.
   - Live previews and exports open independent read handles (`read_at` / separate `SourceFile` handle) so they never disturb active scan cursors, while `ResilientReader` isolates unreadable sectors without aborting healthy surrounding extents.

2. **Different-Volume Destination Guard**:
   - `check_destination` inspects backing physical storage (`sysfs`/`dm-crypt` on Linux, `IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS` on Windows, Disk Arbitration / BSD whole-disk on macOS) and classifies the target as `DestinationCheck::{Separate, SameDrive, Unknown}`.
   - **Hard-blocks `SameDrive`** (`RecoveryError::SameDriveDestination`) for Tier 3/4 exports and `.img` disk imaging so recovered output cannot overwrite unallocated source clusters.
   - **Requires explicit confirmation on `Unknown`** (`allow_unknown_destination`; otherwise fails closed with `RecoveryError::UnknownDestination`).
   - Controlled exception: Tier 1 (Trash) and Tier 2 (Snapshots) may restore to the original volume after verifying `available_space_bytes` and target path safety.

3. **Untrusted Metadata, Path Traversal & Bidi Spoofing Guard**:
   - Treats all metadata parsed from `.trashinfo`, Windows `$I*`, macOS `.DS_Store`, `$MFT`, FAT/exFAT, ext2–4, and HFS+ as untrusted input.
   - `lexical_normalize` and `validate_relative_subpath` reject null bytes and `..` (`ParentDir`) components; `SafetyGuard::validate_recovery_target` (and `validate_safe_restore_target`) require absolute paths, block protected OS/credential/`.git`/`.env` prefixes (`/etc`, `/usr`, `~/.ssh`, `~/.gnupg`, `~/.aws`, `~/.kube`, `~/.docker`, `C:\Windows`, etc.), and detect symlink escapes across ancestors.
   - `portable_name` strips control characters and Unicode Bidi overrides/isolates (`U+061C`, `U+200E..=U+200F`, `U+202A..=U+202E`, `U+2066..=U+2069`) to prevent extension spoofing, replaces OS-reserved characters, prefixes `_` on Windows reserved device names (`CON`, `PRN`, `AUX`, `NUL`, `COM1..=9`, `LPT1..=9`), and truncates at UTF-8 char boundaries.
   - `write_atomic_noclobber` writes to a private temporary file (`0o600` on Unix), flushes and calls `sync_all()`, then uses `persist_noclobber` with automatic `stem (1).ext` numbering so existing files are never overwritten.

4. **Local-Only Elevation & Strictly Read-Only MCP**:
   - Elevation credentials remain strictly local and never cross daemon IPC (`ElevationCredential` is never serialized over sockets or Named Pipes).
   - `broomie-mcp` remains strictly read-only with zero restore, export, disk-imaging, or raw block-device tools; only `broomie_list_trash` and `broomie_list_snapshots` are exposed for discovery so AI assistants can guide users to run recovery commands themselves.

5. **Hardware, SSD TRIM & Encryption Guardrails**:
   - **SSD TRIM Transparency**: Detects SSD/non-rotational drives and warns upfront before Tier 3/4 scans that OS `TRIM`/`UNMAP` discards zero out freed blocks permanently; flags all-zero freed candidate payloads as `Recoverability::TrimSuspected`.
   - **Locked Encryption Gate**: Detects `EncryptionStatus::{Luks, BitLocker, FileVault}` headers and blocks raw/metadata scanning (`RecoveryError::EncryptedVolume`) until the user unlocks the volume and scans the decrypted device.
   - **Carved `Unverified` & Scan-Mode Guardrails**: Defaults Tier 4 carving to `ScanMode::UnusedOnly` (never silently falling back to `FullRaw`), persists `last_scanned_offset` in `telemetry.db` (`LATEST_SCHEMA_VERSION = 8`) `recovery_sessions` for deterministic resume, and tags unvalidated signature hits as `Recoverability::Unverified` / `ValidationLevel::Unverified` with explicit warnings to inspect before opening or executing.

## 6. Verified Self-Update Guardrails

- `broomie update` checks GitHub Releases, requires a matching release SHA-256 asset (`verify_sha256_bytes` using pure-Rust FIPS 180-4 SHA-256), rejects archive entries containing `..` traversal, absolute/control/leading-`-` paths, symlinks/hardlinks, or zip bombs, and refuses to replace a symlinked executable before performing an atomic binary swap with rollback.
