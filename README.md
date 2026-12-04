<div align="center">

<img src="assets/icons/broomie.svg" width="96" alt="Broomie" />

# Broomie

**Cross-platform Rust system & developer-cache cleaner, 4-tier data recovery suite, live telemetry monitor, coding-agent zombie reaper, disk analyzer, and safe MCP server — with a native GPU Desktop GUI, TUI, and CLI.**

[![CI](https://github.com/era-oss/broomie/actions/workflows/ci.yml/badge.svg)](https://github.com/era-oss/broomie/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/era-oss/broomie)](https://github.com/era-oss/broomie/releases/latest)
[![License](https://img.shields.io/badge/license-GPLv3-blue)](#license)
[![Rust Edition](https://img.shields.io/badge/rust-Edition%202024-orange)](#workspace-architecture)
[![Platforms](https://img.shields.io/badge/platforms-Linux%20%C2%B7%20macOS%20%C2%B7%20Windows-informational)](#installation)

[Features](#features) · [Install](#installation) · [Desktop GUI](#desktop-gui) · [CLI & TUI](#quick-start) · [Safety](#safety-first) · [Architecture](#workspace-architecture)

</div>

---

## Interfaces at a Glance

Broomie pairs a single UI-agnostic Rust core (`broomie-core`) with four specialized frontends so you can clean, inspect, and monitor from anywhere:

| Interface | Binary | Built With | Highlights |
| :--- | :--- | :--- | :--- |
| **Desktop GUI** | `broomie-gui` | `anomalyco/rune` + `rune-kit` | GPU-accelerated native app · 5-group, 13-section sidebar incl. 4-tier `Recovery` & `Update` · Space Lens treemap · live charts · 7 themes · EN/VI · opt-in System Tray |
| **Terminal UI** | `broomie` | `ratatui` + `crossterm` | Hybrid Rail TUI with `Recovery` tab · Vim & mouse nav · `80×24` compact Monitor · command palette · `dust`-style bar tree · 7 themes · EN/VI |
| **CLI** | `broomie <cmd>` | `clap` | 28 subcommands (incl. `broomie recover`) · `--json` output · `--dry-run` · `--elevate` / `--password-stdin` · `--detach` background jobs · shell completions |
| **MCP Server** | `broomie mcp` | stdio JSON-RPC 2.0 | 11 strictly read-only inspection, health & recovery-discovery tools · isolated from daemon · safe for AI assistants |

---

## Desktop GUI

`broomie-gui` delivers full feature parity with the CLI and core engine in an adaptive native desktop window (client-side `WindowTitlebar` on macOS, Windows, and GNOME CSD; native server-side decorations on Hyprland, Sway, KDE, and X11):

- **5 Sidebar Groups, 13 Sections (incl. `Recovery` & `Update`)**:
  - **Overview**: `Dashboard` (0–100 Health Score radial gauge, Smart Care 1-Click card, live KPIs, Start with System card)
  - **Cleanup**: `Cleaner` (System, Browser, App, Privacy, Installers, External Volume picker, Export Report) · `Dev Caches` (Global toolchains & AI caches, `$HOME` artifacts, Rust `cargo sweep`)
  - **Storage**: `Disk & Space Lens` (Interactive Squarified Treemap with click drill-down, Large/Old files, Exact & Perceptual Media Dupes, Broken Files & Bad Extensions) · `Recovery` (4 sub-tabs: `Trash & Undo`, `Snapshots`, `Deep Scan & Carving` with Virtual Tree / Type List & Live Preview, `Drive Check & Imaging` with MBR/GPT, `.img` + `.map`, saved sessions & Sector Hex Viewer)
  - **Live**: `Monitor` (2s live CPU & Network `LineChart`, per-core bars, SMART/Battery, sortable Top Processes, active TCP/UDP sockets) · `Coding Agents` (harness tree & reaper) · `Junk Radar & Sentinel` (disk writers, directory growth, read-only Sentinel events, SQLite audit logs)
  - **System**: `Apps & Startup` (uninstaller, config references, full Orphans & Outdated lists, Startup Manager) · `Optimize & Utilities` (24-rule optimizer, Auto-Hygiene timers, System Doctor, macOS Touch ID & Universal App Slimmer) · `Settings` (live theme/language switching, exclusions, daemon/tray controls) · `Update` (verified GitHub release self-updater) · `Error Logs` (unread badge & Copy Bug Report)
- **Safety & Background Ergonomics**:
  - Supports all **4 deletion modes** (`Dry-Run`, `Trash` default, `Permanent`, `Shred`) with unified `ConfirmModal` dialogs, irreversible red danger checkboxes, and automatic reset back to `Trash` after destructive runs.
  - Non-blocking multi-slot `GuiTaskManager` + **Daemon Background Jobs Drawer** (`Run in Background`, attach, cancel) and **Command Palette** (`Ctrl+P`).
  - **Opt-in System Tray** (`minimize_to_tray`) showing Health Score, Daemon/Sentinel status, quick Smart Care scan, and restore/quit actions.
  - **7 Themes** (`Adaptive` following OS dark/light, `Catppuccin`, `TokyoNight`, `Gruvbox`, `Dracula`, `Nord`, `HighContrast`) + **EN / VI** localization powered by `broomie-i18n`.

---

## Features

### Smart Care & Hybrid Cleaning
- **Smart Care 1-Click** (`broomie care`): Strictly `Safe`, non-elevated, non-active cleanup paired with a hardware-aware 0–100 health score, optimization summary, and coding-agent overview.
- **Hybrid Cleaner Engine**: Combines Rust `CleanerModule` plugins with declarative TOML rules (`rules/browsers/*`, `rules/apps/*`, `rules/agents/*`) and per-user overrides (`~/.config/broomie/rules/`).
- **Scheduled Auto-Hygiene** (`broomie hygiene`): Opt-in `daily-safe`, `weekly-dev`, and `privacy-safe` profiles backed by native `systemd`, `launchd`, or Windows Task Scheduler timers.
- **Targeted Cleaners**: OS installer package cleanup (`broomie installers` for `.dmg`, `.pkg`, `.deb`, `.AppImage`, `.msi`), explicit external-volume metadata debris (`broomie clean --external <PATH>`), heavy Mail/Thunderbird attachments, per-origin Service Worker cache protection, and deduplicated audit ledgers (`--report-file <PATH>`).

### Single-Pass `$HOME` Dev Cache Scanner
- Parallel `jwalk` + `rayon` discovery of `target/`, `node_modules/`, `.venv/`, `build/`, `vendor/`, and polyglot/game-engine caches (Terraform, Unity, Unreal, Godot, Elixir, Haskell, SwiftPM, CMake).
- **Container & Local LLM Caches**: Docker/Podman cleanup including inactive `buildx` builders (`DockerDevCleaner`), plus LM Studio, GPT4All, ComfyUI, llama.cpp, and MLX caches/models.
- **Incremental `cargo sweep` Pruning**: Reclaim stale Rust `target/` artifacts by age (`broomie dev --sweep-days <DAYS>`) with 14-day idle classification and active-build protection.

### Disk Space Lens, Deduplication & Integrity
- **Space Lens & Nested Tree**: Squarified treemap in `broomie-gui`, `dust`-style nested proportional bar tree (`b` in TUI `Disk`), interactive `ncdu`-style tree with **Hidden-Space Insights**, and a **Windows NTFS `$MFT` fast scanner** (`FSCTL_ENUM_USN_DATA` when elevated, with automatic `jwalk` fallback).
- **Exact & Perceptual Media Deduplication**: 2-phase BLAKE3 exact matching plus perceptual image/audio/video deduplication (`broomie dupes --media --max-distance <N> --include-video`) with persistent SQLite `media_hashes` caching, `[Keep]` best-quality protection + keep-≥1-copy invariant, and optional external `ffmpeg` CLI support.
- **Broken File & Bad-Extension Detector**: `broomie dupes --broken-files --bad-extensions` validates PNG/JPEG/ZIP/PDF structure and detects `infer` magic-byte extension mismatches, alongside empty directory and broken symlink cleanup.

### 4-Tier Data Recovery & Disk Imaging
- **Tier 1 — Trash & Broomie Audit-Log 1-Click Undo**: Correlates `telemetry.db` (`audit_logs`) cleanup sessions with live OS Trash entries for 1-click batch undo; natively parses Linux FreeDesktop `.trashinfo`, Windows `$Recycle.Bin` `$I`/`$R` (v1 + v2), and macOS `~/.Trash` + `.DS_Store` (`ptbL`/`ptbN`) Put-Back metadata.
- **Tier 2 — Read-Only CoW Snapshots & Shadow Copies**: Discovers, browses, and safely restores files from read-only point-in-time snapshots across Btrfs / Snapper / Timeshift, ZFS (`.zfs/snapshot`), macOS APFS Time Machine local snapshots (`tmutil`), and Windows Volume Shadow Copies (VSS).
- **Tier 3 — Filesystem Metadata Undelete**: Elevated read-only metadata recovery for NTFS (`$MFT` + `$Bitmap`), FAT12/16/32 (LFN checksum recovery), exFAT, ext2/3/4 (JBD2 journal & freed indirect block maps), and HFS+ — reconstructing a cycle-safe **Virtual Directory Tree** (`[Orphaned Files]` fallback) with per-file **Recoverability Scores** (`High`, `Partial`, `Overwritten`, `TrimSuspected`, `Unverified`).
- **Tier 4 — Unused-Space Carving & Byte-to-Byte Disk Imaging**: Safe-by-default `UnusedOnly` signature carving (explicit `FullRaw` opt-in), structural validators (PNG, JPEG, GIF, WebP, BMP, HEIF/HEIC, TIFF/Camera RAW `CR2`/`NEF`/`ARW`/`DNG`, PDF, ZIP/ZIP64, GZIP, TAR, 7z, MP4/MOV, WAV, AVI, MKV/WebM, Ogg, SQLite), byte-to-byte `.img` + `.map` bad-sector resume imaging, independent-handle live preview (32 MiB cap, PNG thumbnail / text / hex), and SQLite `SCHEMA_V4` session persistence (`Pause`/`Resume`).
- **Recovery Frontends**: Full 4-sub-tab **Recovery** view in `broomie-gui`, **Recovery** tab in `broomie` TUI, `broomie recover` CLI (with `--detach` daemon jobs), and 2 strictly read-only MCP discovery tools (`broomie_list_trash`, `broomie_list_snapshots`).

### Live Monitor, Coding Agents, Junk Radar & Sentinel
- **Resource Monitor & Hardware Health**: Live total & per-core CPU, RAM/Swap, Network RX/TX, Disk space/I/O, Top Processes, best-effort thermal/GPU telemetry, **NVMe S.M.A.R.T. & battery health** (`broomie status --watch`), and **per-process TCP/UDP sockets & remote endpoints** (TUI `Monitor` toggles Hardware/Network via `w` in `80×24` compact mode).
- **Coding Agent Zombie Reaper**: Groups process trees by coding-agent harness, enriches with CWD, Git branch/worktree, and listening ports, classifies `Active` / `TrueZombie` / `OrphanedHelper` / `Runaway`, and performs safe parent `SIGCHLD`/kill reaping or tree kills with strict self-protection.
- **Junk Radar & Opt-In Sentinel**: Tracks per-process disk-write velocity and directory growth in `telemetry.db` (`table`/`json`/`md` reports + opt-in timer). **Sentinel Trash-Watcher** (`broomie sentinel`) uses `notify` + native desktop notifications + SQLite event history (`W` in TUI `Tools`), and is **strictly read-only** — it never auto-deletes or auto-trashes.

### Apps, Optimization Engine & Shared Daemon
- **App Uninstaller, Outdated Hub & Self-Updater**: Deep uninstaller with official-uninstaller warnings, `--keep-data`, `--orphans`, and post-uninstall config-reference scans; `broomie outdated`; verified GitHub release self-updater (`broomie update`) with mandatory SHA-256 verification and atomic binary swap/rollback; OS startup manager; and macOS `touchid` (`pam_tid.so`) + hardened `slim` (Universal `arm64` slimmer with `ditto --clone`, `xattr`, Trash backup, and rollback).
- **24-Rule Optimization Engine**: Cross-platform `broomie optimize` / `broomie optimize apply` with root-cause, evidence, expected-outcome, and rollback notes — including hardware SMART/battery health advisories, strictly read-only Btrfs/Snapper snapshot advisories, and WSL2/Docker `.vhdx` compaction advisories.
- **Shared On-Demand Daemon & Start with System**: CLI, TUI, and Desktop GUI connect to a single per-user daemon (auto-spawns sibling `broomie` on first use; auto-exits after `300s` idle by default; opt out with `--standalone` or `BROOMIE_NO_DAEMON=1`). Offload long scans via `--detach` and manage them with `broomie daemon [jobs|attach|cancel|status|stop]`. Configure opt-in login launch with `broomie autostart enable --mode [daemon|gui|sentinel]` (XDG Autostart on Linux, LaunchAgent on macOS, `HKCU\...\Run` on Windows).

<details>
<summary><strong>11 Read-Only MCP Tools (<code>broomie mcp</code>)</strong></summary>

`broomie mcp` runs over stdio JSON-RPC 2.0, strictly isolated from the background daemon, and exposes zero restore, export, disk-imaging, or raw block-device tools:

| Tool | Purpose |
| :--- | :--- |
| `broomie_system_health` | 0–100 `health_score`, `hidden_space_insights`, `hardware_health`, `process_network`, `sentinel_status`, `recent_sentinel_events`, and `auto_start` status |
| `broomie_scan_junk` | Read-only junk and cache scan by profile |
| `broomie_list_agents` | Coding-agent harness tree and anomaly classification |
| `broomie_junk_report` | Junk Radar top disk writers and directory growth report |
| `find_large_files` | Large/old file discovery above size and age thresholds |
| `scan_optimizations` | Host-specific optimization findings and advisories |
| `broomie_smart_care` | Read-only Smart Care assessment and safe reclaimable summary |
| `scan_media_duplicates` | Perceptual image/audio/video duplicate groups |
| `scan_broken_files` | Structural broken-file and magic-byte extension mismatch findings |
| `broomie_list_trash` | Read-only listing of live OS Trash items and Broomie `audit_logs` undoable sessions |
| `broomie_list_snapshots` | Read-only discovery of available CoW/VSS snapshots (Btrfs, ZFS, APFS, Windows VSS) |

</details>

---

## Installation

### CLI & TUI (`broomie`) — Quick Install Script

Installs the **latest GitHub Release** by default with automatic OS/architecture detection and mandatory SHA-256 verification. Pass `--version` (or `BROOMIE_VERSION`) to pin any specific release:

```bash
# Linux & macOS — latest GitHub release
curl -fsSL https://raw.githubusercontent.com/era-oss/broomie/main/scripts/install.sh | sh

# Linux & macOS — custom version (with or without leading "v")
curl -fsSL https://raw.githubusercontent.com/era-oss/broomie/main/scripts/install.sh | sh -s -- --version v0.3.2
BROOMIE_VERSION=0.3.2 curl -fsSL https://raw.githubusercontent.com/era-oss/broomie/main/scripts/install.sh | sh

# Custom install directory (default: ~/.local/bin)
curl -fsSL https://raw.githubusercontent.com/era-oss/broomie/main/scripts/install.sh | sh -s -- --dir /usr/local/bin
```

```powershell
# Windows (PowerShell) — latest GitHub release
irm https://raw.githubusercontent.com/era-oss/broomie/main/scripts/install.ps1 | iex

# Windows (PowerShell) — custom version
$env:BROOMIE_VERSION = "v0.3.2"; irm https://raw.githubusercontent.com/era-oss/broomie/main/scripts/install.ps1 | iex
```

<details>
<summary><strong>Alternative: Release-hosted <code>cargo-dist</code> installers</strong></summary>

```bash
# Linux & macOS
curl --proto '=https' --tlsv1.2 -LsSf https://github.com/era-oss/broomie/releases/latest/download/broomie-cli-installer.sh | sh
```

```powershell
# Windows (PowerShell)
powershell -ExecutionPolicy ByPass -c "irm https://github.com/era-oss/broomie/releases/latest/download/broomie-cli-installer.ps1 | iex"
```

</details>

### Desktop GUI (`broomie-gui`)

```bash
# Linux & macOS (latest or add --version v0.3.2)
curl -fsSL https://raw.githubusercontent.com/era-oss/broomie/main/scripts/install.sh | sh -s -- --gui

# Or via cargo-dist installer
curl --proto '=https' --tlsv1.2 -LsSf https://github.com/era-oss/broomie/releases/latest/download/broomie-gui-installer.sh | sh
```

```powershell
# Windows (PowerShell)
powershell -ExecutionPolicy ByPass -c "irm https://github.com/era-oss/broomie/releases/latest/download/broomie-gui-installer.ps1 | iex"
```

### OS-Native Desktop Bundles

Download native desktop packages directly from [GitHub Releases](https://github.com/era-oss/broomie/releases/latest):

| Platform | Architectures | Package | Notes |
| :--- | :--- | :--- | :--- |
| **macOS** | Apple Silicon (`aarch64`), Intel (`x86_64`) | `broomie-gui-<tag>-<target>.dmg` (`Broomie.app`) | Bundles sibling `broomie` CLI. Ad-hoc signed by default; if Gatekeeper blocks first launch, run:<br/>`xattr -dr com.apple.quarantine /Applications/Broomie.app` |
| **Linux** | `x86_64`, `aarch64` | `broomie-gui-<tag>-<target>.AppImage` | Includes `broomie.desktop`, icon, and sibling `broomie` CLI (`chmod +x` and run) |
| **Windows** | `x86_64` | `broomie-gui-x86_64-pc-windows-msvc.msi` | Standard Windows Installer package (`broomie-gui.exe`) |

### Build from Source

<details>
<summary><strong>Cargo build instructions & Linux GUI prerequisites</strong></summary>

On Debian/Ubuntu, install the system libraries required by `rune` and `arboard` before building `broomie-gui`:

```bash
sudo apt-get update && sudo apt-get install -y --no-install-recommends \
  libxkbcommon-dev libwayland-dev libx11-dev libxcb1-dev libxcb-render0-dev \
  libxcb-shape0-dev libxcb-xfixes0-dev libfontconfig1-dev pkg-config
```

Then build either or both binaries:

```bash
# Lightweight CLI + 11-tab TUI
cargo build --release -p broomie-cli

# Native GPU Desktop GUI
cargo build --release -p broomie-gui
```

</details>

---

## Quick Start

```bash
# Launch the 11-tab TUI (default) or Desktop GUI
broomie
broomie-gui
```

<details open>
<summary><strong>Smart Care & Cleaning</strong></summary>

```bash
broomie doctor                                      # Check platform, toolchains & paths
broomie care                                        # 1-Click Smart Care assessment
broomie care --apply --dry-run                      # Preview strictly safe cleanups
broomie hygiene list                                # Inspect auto-hygiene profiles
broomie hygiene run --profile daily-safe --dry-run  # Dry-run scheduled hygiene profile
broomie clean --dry-run --elevate                   # Preview including elevated targets
broomie clean --elevate --report-file report.txt    # Clean + save deduplicated audit ledger
broomie clean --external /mnt/usb --dry-run         # Preview external-volume metadata debris
broomie installers --dry-run                        # Scan downloaded OS installers
printf '%s\n' "$SUDO_PASS" | broomie clean --elevate -y --password-stdin --json
```

</details>

<details>
<summary><strong>Dev Caches, Disk Analysis & Deduplication</strong></summary>

```bash
broomie dev --sweep-days 30 --dry-run               # Scan dev caches + stale Rust target/ artifacts
broomie analyze .                                   # Interactive disk tree & large/old files
broomie dupes ~/Pictures --media --max-distance 6 --include-video
broomie dupes ~/Downloads --broken-files --bad-extensions
broomie uninstall --orphans                         # Find orphaned application data
broomie uninstall <APP> --keep-data --dry-run       # Preview app removal preserving user data
```

</details>

<details>
<summary><strong>Monitor, Agents, Radar, Sentinel & System Utilities</strong></summary>

```bash
broomie status --json --watch                       # Live telemetry, SMART/Battery & sockets
broomie agents list                                 # Inspect coding-agent process trees
broomie report --since 7d                           # Generate Junk Radar report
broomie sentinel status                             # Inspect read-only Sentinel Trash-Watcher
broomie sentinel events                             # List recorded filesystem events
broomie outdated                                    # Check package managers for updates
broomie optimize                                    # Scan host-specific optimizations
broomie optimize apply <ID>                         # Apply an optimization recommendation
broomie touchid status                              # macOS: inspect Touch ID sudo status
broomie slim --dry-run                              # macOS ARM64: preview Universal app slimming
broomie update --check                              # Check GitHub Releases (SHA-256 verified)
broomie history                                     # View SQLite cleaning & optimization log
```

</details>

<details>
<summary><strong>4-Tier Data Recovery (<code>broomie recover</code>)</strong></summary>

```bash
broomie recover undo --dry-run                      # Preview 1-click Undo for latest Broomie Trash session
broomie recover trash --search invoice              # Search OS Trash (.trashinfo / $I/$R / .DS_Store)
broomie recover snapshots list                      # List Btrfs/Snapper/Timeshift, ZFS, APFS, or VSS snapshots
broomie recover snapshots restore <ID> <REL_PATH> --dest /mnt/recovery
broomie recover drives --inspect /dev/sdb1          # Inspect partition table (MBR/GPT), SSD TRIM & encryption
broomie recover scan /dev/sdb1 --mode unused --types image,doc --detach
broomie recover image /dev/sdb --out /mnt/backup/disk.img --map /mnt/backup/disk.map --detach
broomie recover export <SESSION_ID> --dest /mnt/recovery/out --dry-run
```

</details>

<details>
<summary><strong>Daemon, Detached Background Jobs, Auto-Start & MCP</strong></summary>

```bash
broomie daemon status                               # Inspect running daemon & build fingerprint
broomie daemon start --no-idle-exit                 # Run persistent background daemon
broomie analyze . --detach                          # Offload heavy scan to daemon
broomie dupes ~/Pictures --detach
broomie scan --profile dev --detach
broomie daemon jobs                                 # List background jobs
broomie daemon attach <JOB_ID>                      # Stream job progress (Ctrl+C detaches cleanly)
broomie daemon cancel <JOB_ID>                      # Cancel a background job
broomie daemon stop                                 # Stop daemon cleanly
broomie --standalone doctor                         # Bypass daemon for a single invocation

broomie autostart enable                            # Start daemon on OS login (default mode)
broomie autostart enable --mode gui                 # Start Desktop GUI on OS login
broomie autostart enable --mode sentinel            # Start Sentinel watcher on OS login
broomie autostart disable

broomie mcp                                         # Start isolated read-only MCP stdio server
```

</details>

---

## Safety First

Broomie treats filesystem mutation and process signaling conservatively by default:

- **Trash-by-Default & 4 Deletion Modes**: `Trash` (`trash` crate) is always the default. `DryRun` simulates without mutating; `Permanent` and `Shred` require explicit flags or red confirmation checkboxes in the GUI (and auto-reset to `Trash` after execution).
- **Protected Path & Symlink-Escape Guards**: `SafetyGuard` unconditionally blocks system roots, `$HOME`, `~/.ssh`, `~/.gnupg`, `~/.aws`, `.git`, and `.env*`, and verifies `symlink_metadata()` before touching targets so symlinks cannot escape `allowed_root`.
- **Active-Process & Fail-Closed Guards**: Active browser profiles, IDEs, SQLite WAL files, and running build workspaces are skipped by automatic cleanups.
- **Local-Only Privilege Elevation**: Broomie never runs as root by default. Elevation prompts (`pkexec`/`sudo`, `osascript`, UAC) stay strictly local — admin passwords are `Zeroize`d in memory and never traverse daemon IPC. Unix sockets enforce `0700`/`0600` + `peer_cred()` UID checks; Windows Named Pipes enforce per-user SDDL ACLs with `PIPE_REJECT_REMOTE_CLIENTS`.
- **SQLite Audit Trail & Read-Only Isolation**: Every cleaned or skipped path is logged in `telemetry.db`. Both `broomie mcp` and `broomie sentinel` are strictly read-only.
- **Data Recovery Guardrails**: Recovery enforces strict read-only source access (`O_NONBLOCK`, Windows `GENERIC_READ` + `FSCTL_ALLOW_EXTENDED_DASD_IO`), a **Different-Volume Destination Guard** (hard-blocking `SameDrive` and requiring explicit confirmation for `Unknown`), untrusted metadata & Unicode Bidi sanitization (`portable_name`) with atomic `0o600` no-clobber writes, and upfront SSD TRIM / locked-encryption gates.

See [docs/safety-model.md](docs/safety-model.md) for the complete specification.

---

## Workspace Architecture

Broomie is structured as an acyclic 12-crate Cargo workspace (Rust Edition 2024, `resolver = "3"`):

| Crate | Layer | Responsibility |
| :--- | :--- | :--- |
| [`broomie-platform`](crates/broomie-platform) | Layer 0 | OS/distro/toolchain detection, `StandardPaths`, `ElevationPlan`, process inspection & signaling |
| [`broomie-storage`](crates/broomie-storage) | Layer 0 | Bundled SQLite (`rusqlite`) `SCHEMA_V4` audit log, Junk Radar snapshots, `media_hashes` cache, Sentinel events, `recovery_sessions` & `recovery_candidates` |
| [`broomie-cleaners`](crates/broomie-cleaners) | Layer 1 | `CleanerModule` trait, `CleanerRegistry`, TOML rule engine, system/dev/privacy cleaners |
| [`broomie-monitor`](crates/broomie-monitor) | Layer 1 | Resource telemetry, `SystemHealthScore`, Coding Agent Reaper, Junk Radar, Sentinel Trash-Watcher |
| [`broomie-analyzer`](crates/broomie-analyzer) | Layer 1 | Disk space tree (with Windows NTFS `$MFT` fast path), squarified treemap, large/old files, BLAKE3 & perceptual media dupes, broken files / bad extensions, remnants, startup entries |
| [`broomie-recovery`](crates/broomie-recovery) | Layer 1 | 4-tier data recovery engine: Trash/audit undo, CoW/VSS snapshots, NTFS/FAT/exFAT/ext/HFS+ metadata undelete, unused-space carving, `.img`/`.map` disk imaging & recovery safety guards |
| [`broomie-core`](crates/broomie-core) | Layer 2 | UI-agnostic async `CoreCommand`/`CoreEvent` bus (incl. 16 Recovery commands / 17 events), `DaemonControl`, shared build fingerprint, `SafetyGuard`, 24-rule optimizer, config & profiles |
| [`broomie-i18n`](crates/broomie-i18n) | Layer 2.5 | Shared English & Vietnamese (`EN`/`VI`) translations for `broomie-tui` and `broomie-gui` |
| [`broomie-mcp`](crates/broomie-mcp) | Layer 3 | Isolated strictly read-only stdio MCP server (11 tools, incl. `broomie_list_trash` & `broomie_list_snapshots`) |
| [`broomie-tui`](crates/broomie-tui) | Layer 3 | Hybrid Rail `ratatui` TUI with `Recovery` tab, Vim/mouse nav, command palette, 7 themes & `IconSet` |
| [`broomie-gui`](crates/broomie-gui) | Layer 3 | Native GPU desktop UI (`anomalyco/rune` + `rune-kit`) with 4-tier `Recovery` view sharing the `broomie` daemon |
| [`broomie-cli`](crates/broomie-cli) | Layer 3 | `broomie` binary (default TUI + 28 CLI subcommands incl. `recover` + `--json` + `mcp` + `daemon`) |

---

## Development & Releases

```bash
# Install mise tools, Rust components & dependency sources, then wire lefthook git hooks
mise run setup

# Format check, clippy (-D warnings), TOML lint & typo checks
mise run check

# Run workspace test suite (cargo-nextest)
mise run test

# Preview next SemVer version or regenerate CHANGELOG.md
mise run next-version
mise run changelog
```

- **Git Hooks**: [lefthook](https://lefthook.dev/) (`lefthook.yml`) runs formatting, build, `clippy`, `typos`, and tests on `pre-commit` / `pre-push`. Skip once with `LEFTHOOK=0 git commit …`.
- **Dual Releases**: [Conventional Commits](https://www.conventionalcommits.org/) + [git-cliff](https://git-cliff.org/) (`cliff.toml`) + [cargo-dist](https://opensource.axo.dev/cargo-dist/) (`dist-workspace.toml`) drive automated SemVer releases via [`.github/workflows/auto-release.yml`](.github/workflows/auto-release.yml) and [`.github/workflows/release.yml`](.github/workflows/release.yml), publishing both `broomie-cli` and `broomie-gui` binaries alongside macOS `.dmg`, Linux `.AppImage`, and Windows `.msi` bundles.

## Documentation

- [Architecture Overview](docs/architecture.md)
- [Safety Model](docs/safety-model.md)
- [Writing a Cleaner](docs/writing-a-cleaner.md)

## License

Licensed under the [GNU General Public License v3.0](LICENSE) (`GPL-3.0-only`).

### Acknowledgments & Third-Party Attributions

Portions of [`broomie-recovery`](crates/broomie-recovery) — specifically algorithms and designs for unused-space carving, filesystem metadata and allocation parsers (NTFS, FAT, exFAT, ext2/3/4, HFS+), resilient sector-aligned reading, different-volume destination guards, partition inspection, and `portable_name` sanitization — are ported and adapted from [`sudo-py-dev/reclaim`](https://github.com/sudo-py-dev/reclaim) (MIT License) under Broomie's `GPL-3.0-only` license. See [`crates/broomie-recovery/NOTICE`](crates/broomie-recovery/NOTICE) for the full copyright and MIT permission notice.
