# broomie

Cross-platform Rust system & developer-cache cleaner, real-time resource monitor, coding-agent zombie reaper, junk radar, disk/duplicate/uninstaller/startup analyzer, and safe read-only MCP server with a `ratatui` TUI, `clap` CLI, and `anomalyco/rune` desktop GUI readiness.

## Features

- **Cross-Platform Parity**: Linux (Arch/Omarchy, Debian/Ubuntu, Fedora, NixOS, openSUSE, Alpine), macOS, and Windows.
- **Hybrid Cleaner Engine**: Rust `CleanerModule` trait + declarative TOML rule engine (`rules/browsers/*`, `rules/apps/*`, `rules/agents/*`) with user overrides, **Smart Care 1-Click** (`broomie care` — strictly `Safe`, non-elevated, non-active cleanup + hardware-aware health/optimization/agent summary), **opt-in Scheduled Auto-Hygiene** (`broomie hygiene` profiles with `systemd`/`launchd`/`schtasks` timers), `broomie installers` (`.dmg`/`.pkg`/`.deb`/`.AppImage`/`.msi` discovery & cleaning), `broomie clean --external <PATH>` (explicit external-volume metadata debris cleanup), `broomie clean --report-file <PATH>` (deduplicated clean/dry-run ledger), heavy Mail/Thunderbird attachment cleanup, and per-origin Service Worker cache protection.
- **Single-Pass `$HOME` Dev Cache Scanner**: Parallel `jwalk` + `rayon` discovery of `target/`, `node_modules/`, `.venv/`, `build/`, `vendor/`, polyglot & game-engine artifacts (Terraform, Unity, Unreal, Godot, Elixir, Haskell, SwiftPM, CMake), Docker/Podman & inactive `buildx` builder cleanup (`docker buildx rm -f` in `DockerDevCleaner`), local-LLM caches/models (LM Studio, GPT4All, ComfyUI, llama.cpp, MLX), and incremental `cargo-sweep`-style `target/` artifact pruning (`broomie dev --sweep-days <DAYS>`), with 14-day idle staleness classification and active-build protection.
- **Safety First**: Trash-by-default (`trash` crate), protected path blocklist, symlink-escape guard, fail-closed config/SQLite WAL/active-process guards, SQLite audit log, and per-action privilege elevation (`pkexec`/`sudo` with masked TUI/GUI/CLI password entry or native OS prompt, `osascript`/`sudo`, UAC, or copyable command).
- **Resource Monitor & Mini-HUD**: Live CPU (total & per-core), RAM/Swap, Network RX/TX, Disk space/I/O, Top Processes, best-effort temperature/GPU telemetry, **hardware NVMe S.M.A.R.T. & battery health** (`broomie status` / `--watch`, factoring into the Smart Care hardware-aware health score), and **per-process network connections** (active TCP/UDP sockets & endpoints); in the TUI, `Monitor` (`80×24` compact mode) toggles Hardware/Network details with `w`, and `Tools` toggles the Sentinel service with `W`.
- **Coding Agent Zombie Reaper**: Process tree grouping by agent harness, CWD/Git branch/port enrichment, 4-state anomaly detection (`Active`, `TrueZombie`, `OrphanedHelper`, `Runaway`), safe parent `SIGCHLD`/kill reaping, tree kill, and self-protection.
- **Junk Radar & Opt-In Sentinel Trash-Watcher**: Live per-process disk-write velocity + SQLite directory growth snapshots (`telemetry.db`) with `table`/`json`/`md` reporting and opt-in background timer, plus an opt-in **Sentinel Trash-Watcher Daemon** (`broomie sentinel [run|status|events|install|uninstall]`) using `notify` filesystem watching, OS desktop notifications, and SQLite event history (`telemetry.db`), strictly read-only (notifications and event logging only — never auto-deletes or auto-trashes).
- **Extended Analyzer, Space Lens, Perceptual Media Dedupe & Optimization Suite**:
  - **Space Lens & Nested Bar Tree**: Squarified treemap visualization in the Rune GUI (`Disk & Large`) and a `dust`-style nested proportional bar tree (`b` toggle in TUI `4: Disk -> Tree`), backed by a **Windows NTFS `$MFT` fast disk scanner** (`FSCTL_ENUM_USN_DATA` fast path when elevated on NTFS volumes with seamless `jwalk` fallback).
  - **Exact & Perceptual Media Deduplication**: 2-phase BLAKE3 exact duplicate finder plus **Perceptual Image/Audio/Video Deduplication** (`broomie dupes --media --max-distance <N> --include-video`) with SQLite `media_hashes` persistent caching, `[Keep]` best-quality protection + keep-≥1-copy guard, and optional external `ffmpeg` CLI in `PATH` with zero GPL linking.
  - **Broken File & Bad-Extension Detector**: `broomie dupes --broken-files --bad-extensions` for structural PNG/JPEG/ZIP/PDF verification and `infer` magic-byte extension mismatch detection, alongside empty dir & broken symlink hygiene and large/old file discovery.
  - **App Uninstaller, Utilities & Optimization Engine**: Interactive disk tree (`ncdu`-style) with **Hidden-Space Insights**, deep app uninstaller with official uninstaller warnings, `--keep-data` preservation, `--orphans` confidence-tagged leftover detection, & post-uninstall config-reference scanning, **Outdated App Hub** (`broomie outdated`), **GitHub release self-updater** (`broomie update [--check] [--apply]` with mandatory SHA-256 verification and atomic binary swap/rollback), startup manager, macOS utilities (`broomie touchid` for `pam_tid.so`, hardened `broomie slim [--apply --password-stdin]` for Universal `arm64` binary slimming with `ditto --clone` + `xattr` + Trash backup & automatic rollback on `lipo`/`codesign` failure), and a **cross-platform System Optimization Engine** (`broomie optimize` / `broomie optimize apply`, including hardware NVMe S.M.A.R.T. & battery health advisory `opt.hardware.health`, strictly read-only Btrfs/Snapper snapshot space-pinning advisory `opt.storage.btrfs_snapshots` that never deletes snapshots, and WSL2/Docker `.vhdx` compaction advisories) with root-cause/evidence summaries and consent-gated execution.
- **On-Demand Daemon & Detached Background Jobs**: CLI, TUI, and Rune GUI connect to a shared per-user background daemon by default (auto-spawns on first use for warm telemetry and shared SQLite access, and auto-exits after `300s` idle by default — configurable via `daemon_auto_start`, `daemon_idle_timeout_secs`, and `daemon_embed_sentinel` in `config.toml`; opt out anytime with `--standalone` or `BROOMIE_NO_DAEMON=1`).
  - Manage or inspect the daemon with `broomie daemon [start|stop|status|jobs|attach|cancel|schema|run]`, including `--idle-timeout <SECS>`, `--no-idle-exit` persistent mode, and `--embed-sentinel`.
  - Offload heavy scans with `--detach` (`broomie analyze --detach`, `broomie dupes --detach`, `broomie scan --detach`), then list, stream, or stop them with `broomie daemon jobs`, `broomie daemon attach <JOB_ID>` (`Ctrl+C` detaches cleanly without killing the background job, while `Ctrl+C` continues cancelling foreground commands), and `broomie daemon cancel <JOB_ID>`.
  - Live `Daemon` / `Standalone` runtime badges appear in both the TUI HUD and Rune GUI sidebar, alongside interactive Daemon auto-start and idle-timeout controls in TUI `8: Tools -> Settings`.
  - **IPC & Isolation Security**: Unix socket directories use `0700` permissions with `0600` sockets and `peer_cred()` UID checks; Windows Named Pipes enforce per-user SDDL ACLs with `PIPE_REJECT_REMOTE_CLIENTS`; privilege elevation stays strictly local (passwords never traverse IPC); and `broomie mcp` runs strictly isolated read-only (never spawns or connects to the daemon).
- **OS-Native Start with System**: Opt-in login auto-start (`broomie autostart [status|enable --mode daemon|gui|sentinel|disable]`, defaulting `enable` to `--mode daemon` for a persistent background daemon on login while keeping `--mode gui` and `--mode sentinel` available; also configurable in TUI `8: Tools -> Settings` & Command Palette and Rune GUI Dashboard `Start with System` card) using native per-user OS mechanisms:
  - **Linux**: XDG Autostart (`$XDG_CONFIG_HOME/autostart/broomie.desktop`)
  - **macOS**: Per-user LaunchAgent (`~/Library/LaunchAgents/com.broomie.autostart.plist`)
  - **Windows**: Per-user Registry `HKCU\Software\Microsoft\Windows\CurrentVersion\Run` (`Broomie`)
- **Safe Read-Only MCP Server**: `broomie mcp` over stdio JSON-RPC (strictly isolated read-only, never spawns or connects to the daemon) exposing 9 strictly read-only tools: `broomie_system_health` (with 0–100 `health_score`, `hidden_space_insights`, `hardware_health`, `process_network`, `sentinel_status`, `recent_sentinel_events`, and read-only `auto_start` status), `broomie_scan_junk`, `broomie_list_agents`, `broomie_junk_report`, `find_large_files`, `scan_optimizations`, `broomie_smart_care`, `scan_media_duplicates`, and `scan_broken_files`.

## Workspace Crates

| Crate | Layer | Responsibility |
| :--- | :--- | :--- |
| `broomie-platform` | Layer 0 | OS/distro/toolchain detection, `StandardPaths`, `ElevationPlan`, process inspection & signaling |
| `broomie-storage` | Layer 0 | Bundled SQLite (`rusqlite`) audit log, Junk Radar snapshots, `media_hashes` cache, and Sentinel event history |
| `broomie-cleaners` | Layer 1 | `CleanerModule` trait, `CleanerRegistry`, TOML rule engine, system/dev/privacy cleaners |
| `broomie-monitor` | Layer 1 | Resource telemetry, `SystemHealthScore`, Coding Agent Reaper, Junk Radar, and Sentinel Trash-Watcher |
| `broomie-analyzer` | Layer 1 | Disk space tree (with Windows NTFS `$MFT` fast path), squarified treemap, large/old files, BLAKE3 & perceptual media duplicates, broken file / bad-extension detector, remnants, startup entries |
| `broomie-core` | Layer 2 | UI-agnostic async `CoreCommand`/`CoreEvent` bus, `SafetyGuard`, optimization engine, config & profiles |
| `broomie-mcp` | Layer 3 | Safe read-only stdio MCP server (9 tools) |
| `broomie-tui` | Layer 3 | 9-tab Hybrid Rail `ratatui` TUI with Vim/mouse navigation, command palette, i18n, 7 themes & `IconSet` |
| `broomie-gui` | Layer 3 | Native GPU desktop UI via `anomalyco/rune` wired to `broomie-core` |
| `broomie-cli` | Layer 3 | `broomie` binary (default TUI + CLI subcommands + `--json` + `mcp`) |

## Quick Start

```bash
# Check environment & detected platform capabilities
cargo run -p broomie-cli -- doctor

# Run 1-Click Smart Care assessment or apply strictly safe cleanups
broomie care
broomie care --apply --dry-run

# Inspect or run opt-in scheduled auto-hygiene profiles
broomie hygiene list
broomie hygiene run --profile daily-safe --dry-run

# Scan developer caches including stale incremental Rust target/ artifacts
broomie dev --sweep-days 30 --dry-run

# Dry-run or clean including admin-required items (prompts masked sudo password on TTY)
broomie clean --dry-run --elevate
broomie clean --elevate --report-file clean-report.txt
broomie clean --external /mnt/usb --dry-run
broomie installers --dry-run

# Non-interactive elevated clean reading the sudo password from stdin
printf '%s\n' "$SUDO_PASS" | broomie clean --elevate -y --password-stdin --json

# Scan host-specific system optimizations, hardware/network status, outdated apps, or self-updates
broomie status --json --watch
broomie outdated
broomie update --check
broomie update --apply -y
broomie uninstall --orphans
broomie uninstall <APP> --keep-data --dry-run
broomie optimize
broomie optimize apply <ID>
broomie touchid status
broomie slim --dry-run
printf '%s\n' "$SUDO_PASS" | broomie slim --apply -y --password-stdin
broomie dupes ~/Pictures --media --max-distance 6 --include-video
broomie dupes ~/Downloads --broken-files --bad-extensions
broomie sentinel status
broomie sentinel events
# On-demand daemon & detached background scans
broomie daemon status
broomie daemon start --no-idle-exit
broomie analyze . --detach
broomie dupes ~/Pictures --detach
broomie scan --profile dev --detach
broomie daemon jobs
broomie daemon attach <JOB_ID>
broomie daemon cancel <JOB_ID>
broomie daemon schema
broomie daemon stop
broomie --standalone doctor

broomie autostart status
broomie autostart enable
broomie autostart enable --mode gui
broomie autostart enable --mode sentinel
broomie autostart disable
broomie history

# Install mise tools, Rust components & dependency sources, then wire git hooks
mise run setup

# Run formatting, clippy, TOML & typo checks
mise run check

# Run tests
mise run test

# Preview next SemVer version or regenerate CHANGELOG.md
mise run next-version
mise run changelog
```

## Git Hooks

[lefthook](https://lefthook.dev/) (`lefthook.yml`) is installed by `mise run setup` and enforces the same checks locally that CI runs:

- `pre-commit`: formats sources in place and re-stages only the hunks that were already staged, then runs build, lint (clippy + typos) and the full test suite.
- `pre-push`: verifies formatting without writing, then runs build, lint and the full test suite.
- `post-merge`: runs `mise install` and `mise run deps` (`rustup component add clippy rustfmt` + `cargo fetch`) so a merge that changes `mise.toml`, `rust-toolchain.toml` or `Cargo.lock` leaves a working checkout.

Skip once with `LEFTHOOK=0 git commit …`; re-wire hooks at any time with `lefthook install`.

## Releases & Changelog

Broomie uses [Conventional Commits](https://www.conventionalcommits.org/) with [git-cliff](https://git-cliff.org/) (`cliff.toml`) and [cargo-dist](https://opensource.axo.dev/cargo-dist/) for automated SemVer releases:

- Pushes to `main` trigger [`.github/workflows/auto-release.yml`](.github/workflows/auto-release.yml), which computes the next SemVer version via `git-cliff --bumped-version`, bumps `Cargo.toml`/`Cargo.lock`, updates `CHANGELOG.md`, tags `v<version>`, and invokes [`.github/workflows/release.yml`](.github/workflows/release.yml) to build cross-platform binaries and publish the GitHub Release with `git-cliff` release notes.
- Manual tag pushes (`vX.Y.Z`) and `workflow_dispatch` dry-runs (`dry_run: true`) are also supported.

## Documentation

- [Architecture Overview](docs/architecture.md)
- [Safety Model](docs/safety-model.md)
- [Writing a Cleaner](docs/writing-a-cleaner.md)

## License

Dual-licensed under either [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE) at your option.
