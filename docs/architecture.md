# Broomie Architecture

`broomie` is organized as an acyclic Cargo workspace (Rust Edition 2024, `resolver = "3"`) separating OS abstraction, storage, domain logic, application orchestration, and thin frontends.

## Crate Dependency DAG

```text
Layer 0:  broomie-platform     broomie-storage
                ▲                    ▲
                │         ┌──────────┘
Layer 1:  broomie-cleaners   broomie-monitor   broomie-analyzer
                ▲                  ▲                 ▲
                └──────────────────┼─────────────────┘
                                   │
Layer 2:                     broomie-core
                      ▲         ▲         ▲         ▲
                      │         │         │         │
Layer 3:      broomie-mcp  broomie-tui  broomie-gui │
                      ▲         ▲                   │
                      └─────────┴───────────────────┴── broomie-cli (bin: `broomie`)
```

### Layer Rules

- **Layer 0** (`broomie-platform`, `broomie-storage`): Zero domain dependencies.
  - `broomie-platform` detects OS, distro, arch, WSL/container flags, privilege level, package managers, dev toolchains, and elevation tools; resolves `StandardPaths`; and exposes cross-platform `ProcessInspector` and `ProcessSignaler` traits (plus `MockProcessBackend` for deterministic tests).
  - `broomie-storage` wraps bundled SQLite (`rusqlite`) with schema migrations for clean audit logs, directory growth snapshots, and process write telemetry.
- **Layer 1** (`broomie-cleaners`, `broomie-monitor`, `broomie-analyzer`): Domain crates must never depend on each other or on `broomie-core`.
- **Layer 2** (`broomie-core`): 100% UI-agnostic orchestrator (`CoreCommand`, `CoreEvent`, `CoreBackend`, `CancellationToken`), `SafetyGuard`, configuration (`BroomieConfig`), and scan profiles. Contains zero `ratatui`, `crossterm`, `clap`, or `rune` dependencies.
- **Layer 3** (`broomie-mcp`, `broomie-tui`, `broomie-gui`, `broomie-cli`): Thin frontends communicating over `Arc<dyn CoreBackend>` using `Clone + Serialize + Deserialize` DTOs. `broomie-cli` does not depend on `broomie-gui` to keep the CLI/TUI binary lightweight.

## Cross-Platform Strategy

- Compile-time OS gating via `#[cfg(target_os = "linux" | "macos" | "windows")]`.
- Runtime capability filtering via `CleanerModule::support_status(&PlatformProfile)` returning `Supported`, `Unavailable { reason }`, or `NeedsElevation(ElevationPlan)`.
- Pure parsing helpers (e.g., `parse_os_release`, `parse_proc_stat`, `parse_proc_net_tcp`, `parse_lsof_ports`) are unit-tested on Linux regardless of host OS.
