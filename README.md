<div align="center">

<img src="assets/icons/broomie.svg" width="96" alt="Broomie" />

# Broomie

**Cross-platform Rust system & developer-cache cleaner, Pro 4-tier data recovery suite, live resource & homelab monitor, coding-agent command center, Space Lens 3.0 analyzer, and strictly read-only MCP server — with a native GPU Desktop GUI, 5-group TUI, and scriptable CLI.**

[![CI](https://github.com/era-oss/broomie/actions/workflows/ci.yml/badge.svg)](https://github.com/era-oss/broomie/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/era-oss/broomie)](https://github.com/era-oss/broomie/releases/latest)
[![License](https://img.shields.io/badge/license-GPLv3-blue)](#license)
[![Rust Edition](https://img.shields.io/badge/rust-Edition%202024-orange)](#workspace-architecture)
[![Platforms](https://img.shields.io/badge/platforms-Linux%20%C2%B7%20macOS%20%C2%B7%20Windows-informational)](#installation)

[Interfaces](#interfaces-at-a-glance) · [Features](#features) · [Install](#installation) · [Quick Start](#quick-start) · [Safety](#safety-first) · [Architecture](#workspace-architecture) · [Docs](#documentation)

**English** | [Tiếng Việt](docs/vi/README.md) · *7-language in-app UI (`EN / VI / DE / ES / FR / JA / zh-CN`)*

</div>

---

## Interfaces at a Glance

Broomie pairs a UI-agnostic 13-crate Rust Edition 2024 core (`broomie-core`) with four specialized interfaces and an optional minimal-privilege helper:

| Interface / Service | Binary | Built With | Highlights |
| :--- | :--- | :--- | :--- |
| **Desktop GUI** | `broomie-gui` | `anomalyco/rune` + `rune-kit` | Native GPU app · **5-Group Sidebar IA** (15 sections: `Overview` + 5 groups `Clean & Storage`, `Apps & Tune`, `Safety & Recovery`, `Monitor & AI`, `App & System` incl. dedicated `Schedules`, `Apps & Uninstaller`, `Update`, `About` + pinned `Activity & Logs` footer, keeping `Clean` & `Recovery` strictly separate) · **Ambient Tray Popover** (`< 80 ms`) + Floating Mini-Widget + **15s Screen Clean** · 8 themes (`Adaptive`, `StudioLight`, `Catppuccin`, `TokyoNight`, `Gruvbox`, `Dracula`, `Nord`, `HighContrast`) · 7 languages (EN/VI/JA/zh-CN/DE/FR/ES) |
| **Terminal UI** | `broomie` | `ratatui` + `crossterm` | **5-Group / 14-Section + `Logs`/`Jobs` overlay** TUI aligned with Desktop GUI (`Overview` + 5 groups incl. `Schedules`, `Apps & Uninstaller`, `Optimize`, isolated `Recovery`, `Monitor & AI`, `Settings`, `Update`, `About`) · Vim & mouse nav · Unicode Braille graphs (`'p'` / `Alt+0..9` presets) · `80×24` adaptive bar · Command Palette · 8 themes · 7 languages (EN/VI/JA/zh-CN/DE/FR/ES) |
| **CLI** | `broomie <cmd>` | `clap` | Full scriptable CLI (`care`, `clean`, `dev`, `analyze`, `dupes`, `agents`, `recover`, `vault`, `network`, `quarantine`, `sleep`, `triggers`, `hygiene-deep`, `smart`, `upgrade`, `plan`, `secret-run`, `helper`, `completions`, `manpage`) · `--json` · `--dry-run` · `--emit-script` · `--detach` |
| **MCP Server** | `broomie mcp` | stdio JSON-RPC 2.0 | **66 strictly read-only** inspection, health, analytics, AI-agent, security-audit, signed-proposal & recovery-discovery tools · `--profile` (`core`/`dev`/`security`/`recovery`/`full`) & 1-click `broomie mcp install` · zero `broomie-helper` dependency · zero disk writes |
| **Opt-In Helper** | `broomie-helper` | Unix socket / Named Pipe | 100% opt-in minimal-privilege service · `SO_PEERCRED`/`LOCAL_PEERCRED` & Windows SID SDDL peer auth · strictly **4 typed RPCs** + `Ping` · interim probe-only Linux eBPF verification + `/proc` `UserSpaceFallback` |

---

## Desktop GUI (5-Group Sidebar IA)

`broomie-gui` delivers full feature parity with the CLI and core engine in an adaptive native desktop window (client-side `WindowTitlebar` on macOS, Windows, and GNOME CSD; native server-side decorations on Hyprland, Sway, KDE, and X11):

- **5-Group Sidebar IA — 15 Sections (`Overview` + 5 Named Groups + Pinned `Activity & Logs` Footer)** (`Clean & Storage` and `Safety & Recovery` are strictly isolated, with all 14 sidebar items kept stable across `Standard` and `Power` modes and zero secondary `hub-section-tabs` row):
  - **Overview** *(top anchor)*: `Dashboard` (0–100 Health Score radial gauge with integrated `Export SVG`/`PNG`, Smart Care 1-Click, Space-Reclaimed Analytics trends, Context-Aware Smart Care deferral & low-disk alerts, live KPIs, Start with System).
  - **Clean & Storage**: `System & Privacy` (System, Browser, App, Privacy, OS Traces, Installers, External Volume picker, `Winapp2.ini` & CleanerML packs, `--emit-script`, Export Report) · `Dev & AI Caches` (toolchains, local AI/LLM models, coding-agent storage & SQLite `VACUUM`, Git Worktree CoW Reflink, multi-context **Docker & Containers** across `docker`/`podman`/Apple `container`/`nerdctl`/`finch` with strict volume confirmation, VMs/K8s/Android, `$HOME` artifacts, Rust `cargo sweep`, Deep Hygiene Pack, fast Permanent-default dev cleanup with `--trash` opt-in) · `Space Lens & Disk` (**Space Lens 3.0** with 4 views — `Treemap`, `Sunburst`, `MillerColumns`, `FlatFiles` — plus `Allocated` vs `Apparent` byte basis, Volume Space Reconciler, `ncdu2` Zstd snapshots & diffs, Package-Aware Linux Lens, Large/Old files, Collector Basket, **Media Dupes 2.0** with zero auto-select for similars, difference badges & adaptive learning, Broken Files & Bad Extensions) · `Schedules` (unified Master–Detail cleanup scheduling view with single auto-saving switch per profile, fixed time-of-day/weekday or relative interval OS timers, Smart Care deferral rules enforced on `--scheduled` runs, and honest drift status).
  - **Apps & Tune**: `Apps & Uninstaller` (Uninstaller 2.0 with 300+ blueprints, 4-tier BCU confidence, batch queue, `--reset`, `--force`, Install Trace Snapshots, Orphaned App Data, App & Package Updates & `--remote` SSH cascading upgrades, Machine Bundle export/diff/verify, Browser Extensions, Persistence Audit, Startup Manager) · `Optimize` (36-rule optimizer, Secret Hygiene 2.0, Privacy/Permissions, local PUP scanner, System Doctor, macOS Touch ID & Universal App Slimmer).
  - **Safety & Recovery**: Dedicated 6-sub-tab `Recovery` section (`Trash & Undo`, `CoW Vault`, `Snapshots` incl. `snapper diff`/rollback, plus Power-mode `Quarantine` `.bqv`, `Deep Scan` Stages A/B/C with 79+ format carver + external `carving_rules.toml` + `untrunc` + MACB + keyword search + NSRL + ACR camera stitcher + Virtual RAID + in-RAM Unlock, and `Disk Imaging` with `ddrescue -m`/thermal pause/DriveDx SMART/RMA PDF/Emergency Evacuation — strictly separate from Clean).
  - **Monitor & AI**: `System Monitor` (unified 5 sub-tabs across GUI & TUI: `Overview` with cached CPU/core/OS/RAM/uptime spec strip + battery W/ETA + disk-runway pill + 900-sample `1m|5m|15m` CPU/RAM/Disk/Net/GPU/Thermals charts + P/E core clusters + `MemoryComposition` bar with live VM page-in/swap-in rates + KPI jump CTAs, `Processes` with pinned-first `★` watch/filter + native Treegrid/Flat/Grouped Apps + `0.5s|1s|2s|5s` pause/cadence + Deep Process Inspector with wakeup rate & `.mmdb`/Service-enriched remotes + guarded Quit/Force Kill, `Hardware & Sensors` with Sleep Blockers & Wake Assertions + battery power/ETA/adapter/temp + Cooling Fans/`ThermalThrottleState`/Top Energy Culprits/GPU/NPU/S.M.A.R.T. & safe read bench, `Network` with live Network Interfaces card + Dev Listening Ports Explorer (`Copy URL`, `:port` jump, guarded `Safe Stop`) + Active Socket Inspector (`All|Listen|Established`) + live Wi-Fi & LAN neighbors + Time Machine + GeoIP `.mmdb` + Anomaly Alerts + Silent Mode + PCAP + ECMP, and Power-only `Automation & Boot` with Trigger Rules/Alert Sinks test send/Automation & Alert Timeline + Causal Forensics jump/ProBalance-Lite/File Locksmith/Boot Gantt with baseline `+ms/-ms` diff & CSV export/Prometheus `/metrics` & OTLP test push, plus JSON/Markdown snapshot export & presets) · `Coding Agents` (AI Command Center 2.0: 40+ harnesses, `ccusage` token/USD telemetry, Duplicate MCP Storm detector, MCP Supply-Chain Security 2.0 & Behavioral Firewall, Agent Flight Recorder, `broomie secret-run` Keychain migration) · `Junk Radar` (disk writers, directory growth, read-only Sentinel, SQLite audit logs).
  - **App & System**: `Settings` (7 tabs: Appearance, Cleaning & Vault, Smart Care & Rules, Daemon & Startup, Permissions, plus Power-mode Datasets & System Helper) · `Update` (dedicated Software Updates view with Release Notes, SHA-256 verification, instant-save auto-check preference, and 12h cooldown metadata) · `About` (Brand Hero, Copy System Info, safety & privacy guarantees, license & source repository).
  - **Pinned Footer**: `Activity & Logs`, `Standard | Power` mode toggle, and `Standalone / Daemon` background jobs drawer trigger.
- **Ambient Tray Popover & Screen Clean Mode**:
  - Prewarmed Tray Live Popover (`< 80 ms` open, `< 1%` idle CPU via state fingerprinting), Floating Mini-Widget, and **15-second Screen Cleaning Mode** overlay (clean your keyboard/display safely with double-`Esc` or hold-`Esc` early exit).
  - All **4 deletion modes** (`DryRun`, `Trash` default, `Permanent`, `Shred`) with 5-second irreversible countdown guardrails, `ConfirmModal` dialogs, and automatic reset back to `Trash`.

---

## Features

### Smart Care, Hybrid Cleaning & Community Rules
- **Smart Care 1-Click (`broomie care`)**: Strictly `Safe`, non-elevated, non-active cleanup paired with a hardware-aware 0–100 health score and context-aware deferral (`--check-context` for battery, quiet hours, active coding agents, and low-disk alerts).
- **Hybrid Cleaner Engine & `Winapp2.ini` Linter**: Combines Rust `CleanerModule` plugins with declarative TOML rules (`rules/browsers/*`, `rules/apps/*`, `rules/agents/*`), CleanerML XML import (`broomie rules import-cleanerml`), and strict `Winapp2.ini` transpilation (`broomie rules import-winapp2`) with optional SHA-256 pinning, zero broad user-folder globs, and zero `RegKey#` registry cleaners.
- **Auditable Script Export (`--emit-script`)**: Generate POSIX `.sh` or PowerShell `.ps1` cleanup/dedupe scripts for peer review before executing anything.
- **Scheduled Auto-Hygiene (`broomie hygiene`)**: Opt-in `daily-safe`, `weekly-dev`, `dev-cache-sweep`, and `privacy-safe` profiles backed by `systemd`, `launchd`, or Windows Task Scheduler.

### Space Lens 3.0, Media Dupes 2.0 & Dev Hygiene
- **Space Lens 3.0**: 4 interactive views (`Treemap`, `Sunburst`, `MillerColumns`, `FlatFiles`), `Allocated` vs `Apparent` byte basis, Volume Space Reconciler (purgeable, APFS local snapshots, container siblings, Btrfs `compsize`/`qgroups`, hidden space), `ncdu` JSON & `ncdu 2.6+` Zstd block-indexed snapshot export/import (`--export-ncdu2` / `--import-ncdu2`), Windows NTFS `$MFT` fast scan, and Package-Aware Linux Lens (`--packages`).
- **Media Dupes 2.0 & Integrity**: 2-phase BLAKE3 exact matching (`reflink` / `hardlink` / `extent-dedupe` / `trash`), perceptual image/audio/video duplicates (`--media`) with **zero auto-selection** for similars, difference badges (`RAW`, `+MP`, `× larger`), adaptive selection learning, plus broken PNG/JPEG/ZIP/PDF and magic-byte mismatch detection (`--broken-files --bad-extensions`).
- **Git Worktree CoW Reflink & Deep Dev Hygiene**: `broomie dev worktree-create` / `worktree-dedupe` / `worktree-prune` share `node_modules`/`.venv`/`target` via CoW reflinks across sibling worktrees without hardlink corruption; `broomie hygiene-deep` detects Bidi/control-char filenames (`sanitize-names`), `ffprobe` corrupted videos & non-stripped ELF binaries (`scan-media-elf`), and runs bounded cancellable free-space wipes (`wipe-free`) with mandatory SSD/NVMe wear warnings.

### AI Command Center 2.0 & Secret Isolation
- **40+ Coding Agent Harnesses & Zombie Reaper**: Tracks Claude Code, Codex, Gemini CLI, Cursor, Windsurf, Zed, Antigravity, OpenCode, Cline, Roo, Kilo, Amp, Goose, Kiro, Amazon Q, Devin, Aider, Copilot, Pi, Hermes, OpenClaw, and more; flags **Duplicate MCP Server Storms**, stale worktrees, and agent SQLite bloat.
- **`ccusage` Telemetry (`broomie agents usage`)**: Incremental byte-offset JSONL parser (`500+ MiB` logs refreshed in `< 50 ms`, `< 5 ms` stat hit) tracking tokens, prompt-cache hit ratios, 5-hour rolling burn-rate, and USD spend.
- **`broomie secret-run` & CoW Keychain Migration**: Pre-runtime standalone secret injector fetching credentials from the OS Keychain (`security` stdin, `secret-tool` stdin, Win32 `CredReadW`) into `Zeroizing<String>` and passing them exclusively via child `Command::env` — bypassing daemon IPC and update notices to keep raw JSON-RPC stdio spotless.
- **Agent Flight Recorder (`broomie agents flight`) & MCP Behavioral Firewall**: Captures CoW checkpoints in an isolated `flight_vault` for high-autonomy sessions (`rewind` restores workspaces safely), monitors MCP runtime behaviors, and audits configs for BLAKE3 schema drift, prompt-injection/Unicode steganography, and toxic data flows (`broomie audit mcp`).
- **Signed Cleanup Proposals (`broomie://plan/<hash>`)**: Read-only MCP/CLI plans emit canonical `CleanupPlan` payloads hashed with BLAKE3 (and keyed-MAC signed when writable `proposal.key` exists); `broomie plan verify` and `broomie plan apply` verify fail-closed before human confirmation.

### Pro Data Recovery Suite (Stages A, B & C)
Strictly `O_RDONLY` across every recovery engine (`0` bytes written to source media), enforced by a **Different-Volume Destination Guard** (`SameDrive` hard-blocked), `portable_name` Unicode Bidi sanitization, and atomic `0o600` no-clobber writes:

- **Stage A**: 1-click Undo + OS Trash (`.trashinfo` / `$I`/`$R` / `.DS_Store`), CoW/VSS/Snapper diff & rollback (`broomie recover snapper`), **Opt-In CoW Recovery Vault** (`broomie vault`), 79+ format SIMD/Aho-Corasick carver + external `rules/data/carving_rules.toml`, 4-phase GNU `ddrescue` with `-m` domain mapfiles (`--domain-map` / `--allocated-only`), destination-only `--fill-mode`, and thermal pause (`> 55°C` / resume `<= 48°C`), pure-Rust streaming `untrunc` (`broomie recover repair-mp4`), SleuthKit `mactime`-compatible MACB timelines (`broomie recover macb`), bounded 4 MiB unallocated keyword/regex search (`broomie recover search`), and `BNSRLB01` NSRL known-good skipping.
- **Stage B**: Read-only filesystem metadata undelete across **7 filesystem families** (`NTFS`, `FAT12/16/32` & `exFAT`, `ext2/3/4` incl. HTree & JBD2, `HFS+`/`HFSX`, `APFS`, `Btrfs`, `XFS`) + pure-Rust **in-RAM unlock** (`broomie recover unlock`) for **LUKS2**, **BitLocker**, and **FileVault** (`ZeroizeOnDrop`, zero disk key/plaintext persistence).
- **Stage C**: **Reference-free ACR camera video stitcher** (`broomie recover acr-stitch` for GoPro/DJI/Sony/Insta360 with SPS/PPS/VPS synthesis and LRV separation), **Virtual Software RAID / NAS Builder** (`broomie recover raid-scan` for RAID `0`/`1`/`5`/`6` `GF(2^8)` Reed-Solomon/`10`/`mdadm` v1.2/Synology SHR), and **DriveDx SMART Storytelling**, SSD TRIM/healthy-only benchmark, pure-Rust **PDF 1.4 RMA Diagnostic Bundles**, and **Emergency Pre-Failure Evacuation** (`broomie smart`).

### Homelab, Network Intelligence, Apps & Quarantine
- **Network Time Machine & Pure-Rust GeoIP/ASN `.mmdb`**: native Linux `NETLINK_SOCK_DIAG` IPv4/IPv6 TCP + UDP socket telemetry (zero per-poll `ss` spawns; captures QUIC/HTTP3/DNS with clean sandbox fallback), 6,000+ embedded service/port catalog, 24h/7d/30d historical rollups (`broomie network timeline`), opt-in `.mmdb` GeoIP/ASN resolution, first-seen binary / Wi-Fi Evil-Twin / new LAN device anomaly alerts with Silent Mode (`broomie network anomalies`), bounded **Synthetic Flow-Summary `.pcap`** export/inspect (`pcap-export` / `pcap-inspect`, flow telemetry metadata rather than raw wire capture), and **ECMP multi-flow traceroute** (`broomie network ecmp`, falling back honestly to `SingleHopTcpFallback` when external traceroute binaries are absent).
- **Homelab Monitoring & Remote SSH**: Read-only remote disk analysis (`broomie analyze ssh://[user@]host[:port]/path` with strict host-key verification and non-shell `ssh`), cascading multi-host upgrades (`broomie upgrade --remote`), opt-in localhost-default **OpenMetrics / Prometheus `/metrics`** (`broomie status --prometheus :9100`), Bluetooth peripheral batteries, and per-process **Energy Impact (`PowerScore`)**.
- **Uninstaller 2.0, Triggers, App Sleep & `.bqv` Quarantine**: 300+ embedded app blueprints, 4-tier BCU remnant confidence, sequential batch uninstall, `--reset` & `--force`, Install Trace Snapshots, sustained-window Trigger Rules (`broomie triggers`), ProBalance-Lite restraint, Reversible App Sleep (`broomie sleep`), local offline PUP/adware scanner, and **ChaCha20-Poly1305 `.bqv` Quarantine Vault** (`broomie quarantine`).

<details>
<summary><strong>66 Strictly Read-Only MCP Tools (<code>broomie mcp</code>)</strong></summary>

`broomie mcp` runs over bounded stdio JSON-RPC 2.0 (or opt-in Streamable HTTP), supports curated toolset profiles (`--profile core|dev|security|recovery|full`, default `full`) and 1-click client setup (`broomie mcp install` with CoW backup), has **zero** dependency on `broomie-helper`, writes **zero** bytes to disk/`telemetry.db`/`proposal.key`, and sets `readOnlyHint: true`, `destructiveHint: false`, `idempotentHint: true`, `openWorldHint: false`, and `additionalProperties: false` across all **66 tools**:

| Category | Read-Only Tools (66 Total) |
| :--- | :--- |
| **Health, Telemetry & Pools (12)** | `broomie_system_health`, `broomie_smart_care`, `broomie_smart_care_context`, `broomie_space_reclaimed_analytics`, `broomie_sample_process_bandwidth`, `broomie_sample_deep_sensors`, `broomie_profile_boot_time`, `broomie_smart_story`, `broomie_backup_health`, `broomie_forecast_disk`, `broomie_pool_health`, `broomie_sample_sleep_blockers` |
| **Cleaning, Plans & Rules (7)** | `broomie_scan_junk`, `broomie_junk_report`, `broomie_plan_cleanup`, `broomie_propose_cleanup_plan` *(non-destructive `trash`/`dry_run`, `persist: false`)*, `broomie_lint_cleanerml`, `scan_optimizations`, `broomie_explain_entity` *(offline `explainer.toml` only)* |
| **Disk, Cloud & Analysis (10)** | `find_large_files`, `scan_media_duplicates`, `scan_broken_files`, `broomie_scan_disk_tree`, `broomie_find_exact_duplicates`, `broomie_volume_space_breakdown`, `broomie_cloud_storage_summary`, `broomie_diff_disk_snapshots`, `broomie_package_disk_ownership`, `broomie_causal_forensics` |
| **Coding Agents & Dev (11)** | `broomie_list_agents`, `broomie_agent_usage_summary`, `broomie_scan_agent_storage`, `broomie_agent_flight_sessions`, `broomie_agent_quotas`, `broomie_list_ai_models`, `broomie_gguf_vram_advisor`, `broomie_list_git_worktrees`, `broomie_dev_infra_summary`, `broomie_nix_gcroots`, `broomie_sample_sockets` |
| **Apps, Network & Locks (9)** | `broomie_list_apps`, `broomie_list_browser_extensions`, `broomie_list_install_traces`, `broomie_plan_universal_upgrade`, `broomie_export_machine_bundle`, `broomie_file_locks`, `broomie_network_timeline_summary`, `broomie_list_startup`, `broomie_inspect_process` |
| **Security & Quarantine (10)** | `broomie_audit_persistence`, `broomie_audit_secret_hygiene`, `broomie_audit_permissions`, `broomie_mcp_security_audit`, `broomie_mcp_firewall`, `broomie_helper_status`, `broomie_list_audit_logs`, `broomie_verify_audit_chain`, `broomie_quarantine_list` *(metadata only; never decrypts)*, `broomie_scan_pup` |
| **Recovery Discovery (4)** | `broomie_list_trash`, `broomie_list_snapshots`, `broomie_list_vault_entries`, `broomie_search_lost_partitions` |
| **Homelab & Policy (3)** | `broomie_fleet_status`, `broomie_policy_validate`, `broomie_list_policy_envelopes` |

See [MCP & Helper Guide](docs/mcp-and-helper-guide.md) for schemas, bounds, and client configuration.

</details>

---

## Installation

### Quick Install Script (Latest `v2.6.0` Release)

Installs the latest GitHub Release with automatic OS/architecture detection and mandatory SHA-256 verification:

```bash
# Linux & macOS — CLI + 5-group TUI (broomie; default when no component flag is given)
curl -fsSL https://raw.githubusercontent.com/era-oss/broomie/main/scripts/install.sh | sh

# Linux & macOS — Desktop GUI (broomie-gui)
curl -fsSL https://raw.githubusercontent.com/era-oss/broomie/main/scripts/install.sh | sh -s -- --gui

# Linux & macOS — opt-in minimal-privilege helper service (broomie-helper)
curl -fsSL https://raw.githubusercontent.com/era-oss/broomie/main/scripts/install.sh | sh -s -- --helper

# Combine component flags, pin a specific version, or choose a custom directory
curl -fsSL https://raw.githubusercontent.com/era-oss/broomie/main/scripts/install.sh | sh -s -- --cli --helper --version v2.6.0 --dir /usr/local/bin
```

```powershell
# Windows (PowerShell) — CLI + TUI or cargo-dist installers
irm https://raw.githubusercontent.com/era-oss/broomie/main/scripts/install.ps1 | iex
powershell -ExecutionPolicy ByPass -c "irm https://github.com/era-oss/broomie/releases/latest/download/broomie-gui-installer.ps1 | iex"
```

### Package Managers & Native OS Bundles

| Platform | Channels & Packaging Files | Notes |
| :--- | :--- | :--- |
| **Linux** | **AUR** (`packaging/linux/aur/PKGBUILD` — `broomie` & `broomie-gui`)<br/>**AppImage** (`broomie-gui-*-*.AppImage`)<br/>**Flatpak** (`packaging/linux/flatpak/dev.broomie.app.yml`)<br/>**Debian/Ubuntu `.deb`** (`packaging/linux/deb/control`)<br/>**Fedora/RHEL `.rpm`** (`packaging/linux/rpm/broomie.spec`) | Bundles `dev.broomie.app.metainfo.xml`, `broomie.desktop`, systemd user unit (`packaging/linux/broomie.service`), manpage (`broomie manpage`), and `bash`/`zsh`/`fish` completions. |
| **macOS** | **Homebrew Formula** (`packaging/macos/Formula/broomie.rb`)<br/>**Homebrew Cask** (`packaging/macos/Casks/broomie.rb`)<br/>**`.dmg`** (`Broomie.app` for `aarch64` & `x86_64`) | Ad-hoc signed by default; if Gatekeeper blocks first launch, run:<br/>`xattr -dr com.apple.quarantine /Applications/Broomie.app`<br/>Optional helper template: `packaging/macos/dev.broomie.helper.plist`. |
| **Windows** | **WinGet** (`packaging/windows/winget/EraOss.Broomie.yaml`)<br/>**Scoop** (`packaging/windows/scoop/broomie.json`)<br/>**`.msi`** (`broomie-gui-x86_64-pc-windows-msvc.msi`) | Every `.msi`, `.zip`, `.dmg`, and `.AppImage` ships with a matching `.sha256` checksum file. |

### Shell Completions & Manpage

```bash
# Generate shell completions (bash, zsh, fish, powershell, elvish)
broomie completions bash > ~/.local/share/bash-completion/completions/broomie
broomie completions zsh  > ~/.zfunc/_broomie
broomie completions fish > ~/.config/fish/completions/broomie.fish

# Generate deterministic man(1) page (also shipped at packaging/man/broomie.1)
broomie manpage | sudo tee /usr/local/share/man/man1/broomie.1 >/dev/null
```

### Build from Source

<details>
<summary><strong>Cargo build instructions & Linux GUI prerequisites</strong></summary>

On Debian/Ubuntu, install the system libraries required by `rune` and `arboard` before building `broomie-gui`:

```bash
sudo apt-get update && sudo apt-get install -y --no-install-recommends \
  libxkbcommon-dev libwayland-dev libx11-dev libxcb1-dev libxcb-render0-dev \
  libxcb-shape0-dev libxcb-xfixes0-dev libfontconfig1-dev pkg-config
```

Then build the binaries:

```bash
# Lightweight CLI + 5-group TUI
cargo build --release -p broomie-cli

# Native GPU Desktop GUI
cargo build --release -p broomie-gui

# Optional minimal-privilege helper
cargo build --release -p broomie-helper
```

</details>

---

## Quick Start

```bash
broomie                                             # Launch the 5-Group / 14-Section + overlay TUI
broomie-gui                                         # Launch the 5-Group Sidebar Desktop GUI
```

<details open>
<summary><strong>Essential v2.6.0 Workflows</strong></summary>

```bash
# Smart Care, Script Export & Hygiene
broomie doctor                                      # Inspect platform, toolchains & paths
broomie care                                        # 1-Click Smart Care assessment
broomie care --check-context                        # Evaluate battery / quiet hours / active agents
broomie clean --dry-run --emit-script cleanup.sh    # Preview & export auditable cleanup script
broomie rules import-winapp2 Winapp2.ini --dry-run  # Lint Winapp2.ini safely (zero RegKey#)

# Space Lens, Worktrees & Deep Dev Hygiene
broomie analyze ~/Projects                          # Interactive disk tree & large/old files
broomie analyze ssh://ops@homelab:/var/log          # Read-only remote SSH disk analysis
broomie dupes ~/Pictures --media --max-distance 6   # Media Dupes 2.0 (zero auto-select for similars)
broomie dev worktree-create . feat/agent-x          # Isolated Git worktree with CoW seeding
broomie hygiene-deep sanitize-names ~/Downloads     # Detect Bidi/control chars in filenames

# AI Command Center 2.0, MCP & Secret Isolation
broomie agents usage                                # Incremental ccusage token & USD telemetry
broomie agents flight list                          # List Agent Flight Recorder checkpoints
broomie audit mcp                                   # MCP Supply-Chain Security 2.0 audit
broomie secret-run --service openai --key API_KEY -- your-mcp-server
broomie mcp                                         # Start 66-tool read-only MCP stdio server (--profile core|dev|security|recovery|full)
broomie mcp install --dry-run                       # Preview 1-click MCP client setup with CoW backup
broomie plan verify broomie://plan/<hash>           # Verify signed MCP cleanup proposal

# Network, Homelab, Quarantine & Smart Diagnostics
broomie network timeline --since 24h                # Network Time Machine rollups
broomie network ecmp 1.1.1.1                        # ECMP multi-flow traceroute
broomie status --prometheus :9100                   # Opt-in localhost 127.0.0.1:9100 /metrics
broomie smart story                                 # DriveDx SMART narrative & lifetime left
broomie smart rma-bundle ./rma-report.pdf           # Export pure-Rust PDF 1.4 RMA bundle
broomie quarantine scan                             # Offline PUP/adware hotspot scan
broomie upgrade --remote ops@node1 ops@node2        # Cascading non-shell SSH upgrade preview

# Pro Data Recovery (Strictly O_RDONLY)
broomie recover drives --inspect /dev/sdb1          # MBR/GPT, encryption & TRIM inspection
broomie recover unlock /dev/sdb1 --passphrase-stdin # In-RAM LUKS2/BitLocker/FileVault unlock
broomie recover raid-scan --level raid5 --disk d0.img --disk d1.img --disk missing --disk d3.img
broomie recover acr-stitch /dev/sdc1 --out /mnt/recovery/video
broomie recover image /dev/sdb --ddrescue --allocated-only --out /mnt/backup/disk.img --map /mnt/backup/disk.map
```

</details>

---

## Safety First

Broomie treats filesystem mutation, process signaling, secrets, and data recovery conservatively by default:

- **Trash-by-Default, `--emit-script` & 5s Irreversible Countdown**: `Trash` is always the default (`DryRun` simulates; `Permanent`/`Shred` require explicit confirmation plus a 5-second GUI countdown and auto-reset back to `Trash`).
- **`SafetyGuard` & `openat(O_NOFOLLOW | O_CLOEXEC)`**: Unconditionally blocks system roots, `$HOME`, `~/.ssh`, `~/.gnupg`, `~/.aws`, `.git`, `.env*`, active swapfiles, mount boundaries (`st_dev`), and symlink escapes; writes dual audit logs (`telemetry.db` `SCHEMA_V14` + `operations.log` via `StandardPaths`).
- **66 Read-Only MCP Tools & Signed Proposals (`broomie://plan/<hash>`)**: `broomie mcp` writes `0` bytes to disk, never spawns `broomie-helper`, and rejects destructive modes (`permanent`/`shred`). Plans require human approval via `broomie plan apply` or the UI.
- **Opt-In Minimal-Privilege `broomie-helper` & `broomie secret-run`**: Broomie runs unprivileged by default. `broomie-helper` exposes strictly 4 typed RPCs over peer-authenticated sockets/Named Pipes; `broomie secret-run` injects OS Keychain secrets solely into child `Command::env` using `Zeroizing<String>`.
- **Zero-Write `O_RDONLY` Recovery & `.bqv` AEAD Quarantine**: Every Stage A/B/C recovery engine writes `0` bytes to source media, enforces the Different-Volume Destination Guard (`SameDrive` blocked), keeps unlocked encryption keys strictly in RAM (`ZeroizeOnDrop`), and encrypts quarantined files with ChaCha20-Poly1305 AEAD.

See [Safety Model](docs/safety-model.md) for the full specification.

---

## Workspace Architecture

Broomie is an acyclic **13-crate** Rust Edition 2024 workspace (`resolver = "3"`):

| Crate | Layer | Responsibility |
| :--- | :--- | :--- |
| [`broomie-platform`](crates/broomie-platform) | Layer 0 | OS/distro/toolchain detection, `StandardPaths`, `ElevationPlan`, CoW clones, OS `KeychainBackend`, File Locksmith, `ProcessInspector`/`Signaler`, pure-Rust `Sha256` |
| [`broomie-storage`](crates/broomie-storage) | Layer 0 | Bundled SQLite (`rusqlite`) `SCHEMA_V14` (`audit_logs`, `media_hashes`, `recovery_sessions`, `disk_snapshots`, `agent_usage_offsets`, `mcp_baselines`, `agent_flight_sessions`, `agent_ingest_sessions`, `agent_ingest_spans`, `signed_cleanup_proposals`, `network_flow_rollups`, `trigger_rules`, `app_sleep_state`, `app_sleep_units`, `quarantine_entries`) |
| [`broomie-helper`](crates/broomie-helper) | Layer 0.5 | 100% opt-in minimal-privilege service (peer auth, 4 typed RPCs + `Ping`, interim probe-only Linux eBPF + `/proc` `UserSpaceFallback`) |
| [`broomie-cleaners`](crates/broomie-cleaners) | Layer 1 | Hybrid TOML/Rust cleaners, CleanerML & strict `Winapp2.ini` linter, Git worktree hygiene, bounded `WipeFreeSpace` |
| [`broomie-monitor`](crates/broomie-monitor) | Layer 1 | Live telemetry, native Linux `NETLINK_SOCK_DIAG` (TCP+UDP), 40+ Coding Agents, `ccusage`, MCP Firewall, Flight Recorder, Network Time Machine, `.mmdb` GeoIP/ASN, Anomaly Alerts, Synthetic Flow-Summary `.pcap`, Prometheus `/metrics`, ECMP (`SingleHopTcpFallback`), DriveDx SMART/RMA PDF, Bluetooth batteries, Energy Impact |
| [`broomie-analyzer`](crates/broomie-analyzer) | Layer 1 | Space Lens 3.0, NTFS `$MFT`, `ncdu2`, remote `ssh://` analyzer, Media Dupes 2.0, Uninstaller 2.0 (300+ blueprints), Deep Hygiene Pack, PUP scanner, MCP Security 2.0, Secret Hygiene 2.0 |
| [`broomie-recovery`](crates/broomie-recovery) | Layer 1 | Pro Data Recovery Stages A/B/C (`O_RDONLY`), 7-FS undelete, in-RAM LUKS2/BitLocker/FileVault unlock, ACR stitcher, Virtual RAID/SHR, `ddrescue -m`/thermal pause, `untrunc`, MACB, NSRL, CoW Vault, `.bqv` AEAD Quarantine |
| [`broomie-core`](crates/broomie-core) | Layer 2 | UI-agnostic `CoreCommand`/`CoreEvent` bus, `SafetyGuard`, `--emit-script`, `SignedCleanupProposal`, App Sleep, remote upgrade, Emergency Evacuation, daemon & shared build fingerprint |
| [`broomie-i18n`](crates/broomie-i18n) | Layer 2.5 | Shared 7-language (`EN`/`VI`/`JA`/`zh-CN`/`DE`/`FR`/`ES`) localization with 100% key parity |
| [`broomie-mcp`](crates/broomie-mcp) | Layer 3 | Strictly read-only stdio JSON-RPC 2.0 server (**66 tools**, `--profile` filtering, zero `broomie-helper` dependency) |
| [`broomie-tui`](crates/broomie-tui) | Layer 3 | **5-Group / 14-Section + overlay** `ratatui` TUI with Unicode Braille graphs, command palette & 8 themes |
| [`broomie-gui`](crates/broomie-gui) | Layer 3 | Native GPU **5-Group Sidebar** desktop UI (`anomalyco/rune` + `rune-kit`) + Ambient Tray Popover & 15s Screen Clean |
| [`broomie-cli`](crates/broomie-cli) | Layer 3 | `broomie` binary (default TUI + full CLI subcommands + `mcp` + `secret-run` + `completions` + `manpage`) |

---

## Documentation

- [Architecture Overview](docs/architecture.md)
- [Safety Model](docs/safety-model.md)
- [CLI Reference](docs/cli-reference.md)
- [MCP & Minimal-Privilege Helper Guide](docs/mcp-and-helper-guide.md)
- [Pro Data Recovery & Homelab Guide](docs/recovery-and-homelab-guide.md)
- [Release Benchmarks & Cross-OS Verification Matrix](docs/benchmarks.md)
- [Release Signing & Upstream Package Registry Runbook](docs/release-signing.md)
- [Writing a Cleaner](docs/writing-a-cleaner.md)

Localized documentation: [Tiếng Việt (`docs/vi/`)](docs/vi/README.md) · In-app UI supports 7 languages (`EN / VI / DE / ES / FR / JA / zh-CN`).

---

## Development & Release Verification

```bash
# Offline formatting, clippy (-D warnings), and typos check
cargo fmt --all -- --check
cargo clippy --workspace --offline --all-targets -- -D warnings
cargo clippy -p broomie-gui --no-default-features --offline --all-targets -- -D warnings
typos

# Full offline locked test suite + milestone security, supply-chain & IA audits
cargo test --workspace --offline --locked
cargo nextest run --workspace --offline --locked

# Offline supply-chain audit & --release benchmark suite (9 canonical SLAs)
bash scripts/audit/supply_chain_audit.sh
bash scripts/bench/run_v100_benchmarks.sh
```

## License

Licensed under the [GNU General Public License v3.0](LICENSE) (`GPL-3.0-only`).

### Acknowledgments & Third-Party Attributions

Portions of [`broomie-recovery`](crates/broomie-recovery) — specifically algorithms and designs for unused-space carving, filesystem metadata and allocation parsers (NTFS, FAT, exFAT, ext2/3/4, HFS+), resilient sector-aligned reading, different-volume destination guards, partition inspection, and `portable_name` sanitization — are ported and adapted from [`sudo-py-dev/reclaim`](https://github.com/sudo-py-dev/reclaim) (MIT License) under Broomie's `GPL-3.0-only` license. See [`crates/broomie-recovery/NOTICE`](crates/broomie-recovery/NOTICE) for the full copyright and MIT permission notice.
