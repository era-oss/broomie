# Broomie Architecture

`broomie` is organized as an acyclic 12-crate Cargo workspace (Rust Edition 2024, `resolver = "3"`) separating OS abstraction, storage, domain logic, application orchestration, shared localization, and thin frontends.

## Crate Dependency DAG

```mermaid
flowchart BT
    PLAT["broomie-platform (Layer 0: Paths, Elevation, Process)"]
    STOR["broomie-storage (Layer 0: telemetry.db, SCHEMA_V8)"]
    CLN["broomie-cleaners (Layer 1: Hybrid Cleaners)"]
    MON["broomie-monitor (Layer 1: Telemetry, Agents, Radar, Sentinel)"]
    ANZ["broomie-analyzer (Layer 1: Space Lens, Dupes, Integrity)"]
    REC["broomie-recovery (Layer 1: 4-Tier Recovery & Disk Imaging)"]
    CORE["broomie-core (Layer 2: SafetyGuard, Commands/Events, Daemon)"]
    I18N["broomie-i18n (Layer 2.5: EN/VI)"]
    MCP["broomie-mcp (Layer 3: Strictly Read-Only, 11 Tools)"]
    TUI["broomie-tui (Layer 3: Hybrid Rail TUI)"]
    GUI["broomie-gui (Layer 3: bin broomie-gui)"]
    CLI["broomie-cli (Layer 3: bin broomie)"]

    PLAT --> CLN & MON & ANZ & REC & CORE
    STOR --> MON & CORE
    CLN & MON & ANZ & REC --> CORE
    CORE --> I18N & MCP & TUI & GUI & CLI
    I18N --> TUI & GUI
    MCP & TUI --> CLI
```

### Layer Rules

- **Layer 0** (`broomie-platform`, `broomie-storage`): Zero domain dependencies.
  - `broomie-platform` detects OS, distro, arch, WSL/container flags, privilege level, package managers, dev toolchains, and elevation tools; resolves `StandardPaths`; and exposes cross-platform `ProcessInspector` and `ProcessSignaler` traits (plus `MockProcessBackend` for deterministic tests).
  - `broomie-storage` wraps bundled SQLite (`rusqlite`) with monotonic `LATEST_SCHEMA_VERSION = 8` migrations (`BASELINE_SCHEMA_V8`, `PRAGMA user_version = 8`, `PRAGMA foreign_keys = ON`, WAL mode + passive checkpointing, and `open_read_only` with `query_only = ON`) for clean audit logs, directory growth snapshots, process write telemetry, `media_hashes` perceptual caches (incl. `is_lossless` & `idx_media_hashes_updated_at`), Sentinel event history, `recovery_sessions` (incl. `last_scanned_offset` resume tracking) / `recovery_candidates` (with `ON DELETE CASCADE` and 30-day retention pruning of finished sessions while preserving `Running` and `Paused` sessions), `disk_snapshots`, `smart_samples`, `privacy_rollback_entries`, `install_traces`, and `vault_entries`.
- **Layer 1** (`broomie-cleaners`, `broomie-monitor`, `broomie-analyzer`, `broomie-recovery`): Domain crates must never depend on each other or on `broomie-core`.
  - `broomie-recovery` depends **only** on `broomie-platform` (never on sibling Layer 1 crates, `broomie-storage`, or `broomie-core`). It provides Tier 1 (`trash_undo`), Tier 2 (`snapshots`), Tier 3 (`fs_meta` for NTFS/FAT/exFAT/ext2-4/HFS+ + `dir_tree` + `Recoverability`), Tier 4 (`carver`, `io_engine` `.img`/`.map` imaging, `preview`), native `drives` / MBR+GPT inspection, and `safety` guards. Algorithms adapted from `sudo-py-dev/reclaim` (MIT) are attributed in `crates/broomie-recovery/NOTICE`.
- **Layer 2** (`broomie-core`): 100% UI-agnostic orchestrator (`CoreCommand`, `CoreEvent`, `CoreBackend`, `DaemonControl`, `CancellationToken`), `SafetyGuard`, configuration (`BroomieConfig`), optimization engine, and scan profiles. Contains zero `ratatui`, `crossterm`, `clap`, `rune`, or `rune-kit` dependencies and no localized UI copy.
  - Orchestrates all **16 Recovery `CoreCommand`s and 17 `CoreEvent`s** via `recovery_bridge.rs` (bridging `broomie-recovery`, `StorageDb`, and `SafetyGuard::validate_recovery_target`), enforces locked-encryption blocks, batches `StorageDb` candidate writes, throttles scan/imaging progress (~60ms), and exposes the 12 read-only/scan/imaging/preview Recovery commands as cancellable daemon background jobs (`is_background_job_allowed`).
  - Emits a deterministic **Shared Core Build Fingerprint** at compile time (`crates/broomie-core/build.rs`) exposed as `daemon::build_id()`, ensuring `broomie` and `broomie-gui` binaries built from the same workspace share an identical daemon protocol fingerprint.
- **Layer 2.5** (`broomie-i18n`): Shared English/Vietnamese (`EN`/`VI`) localization crate depending solely on `broomie-core` (for `Language`). Provides `tr`, `next_language`, and `language_name` for both `broomie-tui` and `broomie-gui` (including all Recovery UI keys) with zero UI framework dependencies.
- **Layer 3** (`broomie-mcp`, `broomie-tui`, `broomie-gui`, `broomie-cli`): Thin frontends communicating over `Arc<dyn CoreBackend>` using `Clone + Serialize + Deserialize` DTOs.
  - `broomie-mcp` exposes **11 strictly read-only tools**, adding only `broomie_list_trash` and `broomie_list_snapshots` for recovery discovery with zero restore, export, imaging, or raw block-device tools.
  - `broomie-gui` (`bin: broomie-gui`) renders the native GPU desktop UI via `anomalyco/rune` + `rune-kit` (13 sections across 5 sidebar groups, including the 4-sub-tab `Recovery` view under `Storage` and `Update` under `System`) and remains isolated from `broomie-cli`.
  - `broomie-tui` renders the 11-tab Hybrid Rail terminal UI (`TabId::ALL`, including `Update` and `Recovery`).
  - `broomie-cli` (`bin: broomie`) includes `broomie recover` subcommands (`undo`, `trash`, `snapshots`, `drives`, `scan`, `export`, `image`, `sessions`) and does not depend on `broomie-gui`, keeping the CLI/TUI binary lightweight for servers and headless environments.

## Shared On-Demand Daemon

CLI, TUI, and Desktop GUI share a single per-user background daemon by default (opt out with `--standalone` or `BROOMIE_NO_DAEMON=1`):

- Because `broomie` and `broomie-gui` share the same `broomie-core` build fingerprint (`daemon::build_id()`), the Desktop GUI connects seamlessly to an active CLI/TUI daemon without `DaemonBuildMismatch`.
- When `broomie-gui` auto-spawns a daemon (`ClientKind::Gui`), it resolves the sibling `broomie` / `broomie.exe` executable next to `broomie-gui` (falling back to `broomie` on `PATH`) and never invokes `broomie-gui` recursively. If no `broomie` binary is available, it falls back cleanly to `Standalone` mode.
- Privilege elevation stays strictly local: credential-bearing commands bypass daemon IPC so admin passwords never cross sockets or Named Pipes.
- `broomie mcp` runs strictly isolated read-only and never spawns or connects to the daemon.

## Cross-Platform Strategy

- Compile-time OS gating via `#[cfg(target_os = "linux" | "macos" | "windows")]`.
- Runtime capability filtering via `CleanerModule::support_status(&PlatformProfile)` returning `Supported`, `Unavailable { reason }`, or `NeedsElevation(ElevationPlan)`.
- Pure parsing helpers (e.g., `parse_os_release`, `parse_proc_stat`, `parse_proc_net_tcp`, `parse_lsof_ports`) are unit-tested on Linux regardless of host OS.
