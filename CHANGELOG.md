# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.0.0](https://github.com/era-oss/broomie/releases/tag/v1.0.0) - 2026-12-07

Broomie **`v1.0.0 GA`** consolidates Milestones 1–5 (`v0.10.0` through `v0.14.0`) with full security & safety audit probes, supply-chain integrity verification, reproducible `--release` performance benchmarks, EN/VI documentation, deterministic manpage/completions, and cross-OS packaging.

### Added

- **v0.10.0 — SafetyGuard Performance, Auditable Scripts & Recovery Foundations:**
  - `SafetyGuard` single-walk `openat(..., O_NOFOLLOW | O_CLOEXEC)` validation (`>= 5.0x` 50k-file speedup), `--emit-script` (`.sh`/`.ps1`), SIMD/Aho-Corasick double-buffered carver (`>= 4.0x` speedup), and `60fps` virtualized GUI/TUI table rendering.
- **v0.11.0 — Space Lens 3.0, Media Dupes 2.0 & 6-Hub IA:**
  - 6-Hub GUI navigation (`Overview`, `Clean`, `Storage`, `Recovery`, `Live`, `System` with `Clean` & `Recovery` strictly separated), 10-tab + `Logs`/`Jobs` overlay TUI, Space Lens 3.0 (4 views: `Treemap`, `Sunburst`, `MillerColumns`, `FlatFiles` + `Allocated`/`Apparent` basis + Volume Space Reconciler + `ncdu2` Zstd snapshots), 5-second irreversible countdown undo bar, and Media Dupes 2.0 (zero auto-select for similars, difference badges, adaptive selection learning).
- **v0.12.0 — AI Command Center 2.0, `broomie secret-run` & Signed Proposals:**
  - Incremental `ccusage` JSONL token/prompt-cache/5h-burn-rate/USD telemetry (`< 50ms` incremental / `< 5ms` stat hit on 500+ MiB logs), MCP Supply-Chain Security 2.0 & Behavioral Firewall, Agent Flight Recorder (`flight_vault` CoW checkpoints & `rewind`), Git Worktree CoW Reflink (`worktree-create`, `worktree-dedupe`, `worktree-prune`), `broomie secret-run` OS Keychain injection, and `SignedCleanupProposal` (`broomie://plan/<hash>`) verification/application (`broomie plan verify/apply`).
- **v0.13.0 — Opt-In `broomie-helper`, Ambient Tray, Network Time Machine, Uninstaller 2.0 & `.bqv` Quarantine:**
  - New `broomie-helper` crate (13-crate workspace) with peer-authenticated Unix socket / Windows Named Pipe IPC, strictly 4 typed RPCs + `Ping`, and Linux CO-RE eBPF with automatic `UserSpaceFallback`.
  - Prewarmed Ambient Tray Live Popover (`< 80ms`), Floating Mini-Widget, and 15-second Screen Cleaning Mode overlay.
  - Network Time Machine (`SCHEMA_V11` 30-day rollups), pure-Rust offline `.mmdb` GeoIP/ASN reader, 6,000+ service/port catalog, Anomaly Alerts + Silent Mode, bounded `.pcap` export/inspect, sustained Trigger Rules, Cgroup/Bundle App Groups, ProBalance-Lite, Reversible App Sleep (`broomie sleep`), File Locksmith (`broomie monitor --locks`), Uninstaller 2.0 (300+ blueprints, 4-tier BCU confidence, batch queue, `--reset`, `--force`), `Winapp2.ini` safety linter, Deep Dev & Media Hygiene Pack (`broomie hygiene-deep`), local PUP scanner, and ChaCha20-Poly1305 `.bqv` Quarantine Vault (`broomie quarantine`).
- **v0.14.0 — Pro Data Recovery Suite (Stages A/B/C) & Homelab Extensions:**
  - Strictly `O_RDONLY` recovery Stages A/B/C: 7-filesystem-family metadata undelete (`NTFS`, `FAT`/`exFAT`, `ext2–4` HTree/JBD2, `HFS+`, `APFS`, `Btrfs`, `XFS`), pure-Rust in-RAM LUKS2/BitLocker/FileVault unlock (`broomie recover unlock`, `ZeroizeOnDrop`), reference-free ACR camera video stitcher (`broomie recover acr-stitch`), Virtual Software RAID 0/1/5/6 (`GF(2^8)` Reed-Solomon)/10/`mdadm` v1.2/Synology SHR (`broomie recover raid-scan`), GNU `ddrescue -m`/destination-only `--fill-mode`/thermal pause (`> 55°C` / `<= 48°C`), streaming `untrunc` (`repair-mp4`), MACB `mactime` timelines, 4 MiB unallocated keyword/regex search, `BNSRLB01` NSRL Bloom filter, and `snapper diff`/rollback.
  - DriveDx SMART storytelling, SSD TRIM/healthy-only benchmark, pure-Rust PDF 1.4 RMA diagnostic bundles, and Emergency Pre-Failure Evacuation (`broomie smart`).
  - Homelab extensions: read-only `broomie analyze ssh://`, non-shell cascading `broomie upgrade --remote`, opt-in localhost-default Prometheus `/metrics` (`broomie status --prometheus`), ECMP multi-flow traceroute (`broomie network ecmp`), Bluetooth peripheral batteries, and per-process Energy Impact (`PowerScore`).
- **v1.0.0 GA — Feature Freeze, Audits, Benchmarks, Docs & Cross-OS Packaging:**
  - Workspace bumped to `1.0.0` across all 13 crates (`broomie --version` → `broomie 1.0.0`, `broomie-mcp` `serverInfo.version` → `"1.0.0"`), **41 strictly read-only MCP tools**, deterministic pure-Rust `broomie manpage` + `packaging/man/broomie.1`, and `v100_security_audit`, `v100_supply_chain_audit`, `v100_ia_antiscope_audit`, and `v100_packaging_and_docs_audit` gates.
  - Reproducible `--release` benchmark harness (`scripts/bench/run_v100_benchmarks.sh`) across 9 canonical SLAs, offline supply-chain audit (`scripts/audit/supply_chain_audit.sh`), full EN & VI documentation (`docs/` & `docs/vi/`), and Linux/macOS/Windows packaging (`AUR`, `AppImage`, `Flatpak`, `.deb`, `.rpm`, `Homebrew`, `WinGet`, `Scoop`, `.msi`).

### Fixed

- **ci,cross-platform:** Harden Windows Btrfs/blocker test parity, macOS `git-optimize` isolation, and `#[cfg(unix)]` daemon test gating ([1971e6d](https://github.com/era-oss/broomie/commit/1971e6d), [97c7d87](https://github.com/era-oss/broomie/commit/97c7d87), [d73f6de](https://github.com/era-oss/broomie/commit/d73f6de), [fc1250c](https://github.com/era-oss/broomie/commit/fc1250c))

## [0.9.1](https://github.com/era-oss/broomie/releases/tag/v0.9.1) - 2026-12-06

### Fixed

- **workspace:** Harden storage schema, safety guards, daemon IPC, blocker UX, and updates ([fc1250c](https://github.com/era-oss/broomie/commit/fc1250ce53dd3917b2a18890d10562bbbd1b19c7))
- **ci,cleaners:** Avoid let_underscore_must_use on Windows in is_same_device_dir ([d73f6de](https://github.com/era-oss/broomie/commit/d73f6de45c5517e789416e6246efbacee9f51b25))
- **ci,tests:** Gate unix-only daemon_tests imports under cfg(unix) ([97c7d87](https://github.com/era-oss/broomie/commit/97c7d87dd2e8ef439af41487bc2f8c4de54ce5b9))
- **ci,cross-platform:** Fix Windows Btrfs/blocker test parity and isolate macOS git-optimize test ([1971e6d](https://github.com/era-oss/broomie/commit/1971e6d2ec084dfdbd921bc8ddad74c4e0d2cec5))

## [0.9.0](https://github.com/era-oss/broomie/releases/tag/v0.9.0) - 2026-12-05

### Added

- **workspace:** Add self-update guard, orphan/sort/trash UX, elevation caching, Linux Btrfs/paccache, and TUI/GUI polish ([fbb89bc](https://github.com/era-oss/broomie/commit/fbb89bc6b45846b72da04b2aef0b146e93abec5e))

### Fixed

- **ci,tests:** Gate unix-only LEGACY_MAX_SCHEMA_VERSION import and non-linux tracker3 registry assertion ([6482c53](https://github.com/era-oss/broomie/commit/6482c53b2169a439eff1239eefd93e871e19eb4a))
- **ci,tests:** Ungate CoreBackend/CoreCommand imports used cross-platform in safety_guard ([c64db8a](https://github.com/era-oss/broomie/commit/c64db8a0afdbf49fd5b6a50d5ad1819e58d2aca1))
- **ci,tui:** Scope probe_wayland_socket_in_dir test import to cfg(unix) ([cb1a78d](https://github.com/era-oss/broomie/commit/cb1a78dc17eaa4d287fd8a7531d3ad921376af4a))
- **ci,tui:** Use Windows named pipe endpoint and isolated tempdir in TUI tests ([0d6e899](https://github.com/era-oss/broomie/commit/0d6e899e41c4925e35bb493a75755e802f795fdb))
## [0.8.0](https://github.com/era-oss/broomie/releases/tag/v0.8.0) - 2026-12-05

### Added

- **workspace:** Deliver batch 3 UI 2.0, GUI/TUI parity, disk optimization, and safe cleaners ([be5c5df](https://github.com/era-oss/broomie/commit/be5c5dfcc56bfa0ccd6cf3fc40c088c8fa845224))

### Fixed

- **ci:** Resolve Windows and macOS clippy lints in analyzer and cleaners ([25e7456](https://github.com/era-oss/broomie/commit/25e7456adce591926fea3d31946a03bfb220475a))
- **ci:** Satisfy let_underscore_must_use on macOS and unused_mut on Windows ([551f5e5](https://github.com/era-oss/broomie/commit/551f5e577786bff3a18ee44d0d171576eb2961b5))
- **cross-platform:** Fix macOS /private/var ancestor symlinks, ClearLogs race, worktree path matching, and Windows test parity ([d6fba2a](https://github.com/era-oss/broomie/commit/d6fba2a21367e891fbe8b1688db40056f89e9783))
- **tui,windows:** Compute word-wrapped scroll bounds accurately in scrollable paragraphs ([919cc52](https://github.com/era-oss/broomie/commit/919cc52da1bc5f590cdba3fd7b9097cffc0045da))
- **tui,tests:** Dismiss floating toasts before asserting bottom-right inspector diff text ([61f35fd](https://github.com/era-oss/broomie/commit/61f35fd99847e5acf6eaa741ee246d214cb88993))
## [0.7.0](https://github.com/era-oss/broomie/releases/tag/v0.7.0) - 2026-12-04

### Added

- **workspace:** Deliver batch 2 self-update, package upgrades, coding agents catalog, and cleaner/recovery UX fixes ([985ff0c](https://github.com/era-oss/broomie/commit/985ff0c4724c5117985e193eea24dd6964f9b106))

### Fixed

- **windows,ci:** Handle cross-platform paths in AppImage target detection and raw block device classifier ([7362f8c](https://github.com/era-oss/broomie/commit/7362f8c1b8a3a832fc3334b99103d8c0642cc155))
## [0.6.0](https://github.com/era-oss/broomie/releases/tag/v0.6.0) - 2026-12-04

### Added

- **workspace:** Harden safety, recovery & daemon, fix VM/macOS rules, and enhance GUI UX ([79ba794](https://github.com/era-oss/broomie/commit/79ba7942fedf63247288b4c01e24045882fc9fc7))

### Fixed

- **recovery:** Gate unix-only trash root test imports on #[cfg(unix)] ([cb332e0](https://github.com/era-oss/broomie/commit/cb332e04c3d07798cef5b64c4a69921af3a6ef37))
- **safety:** Collapse nested if in non-unix shred fallback ([52e35fc](https://github.com/era-oss/broomie/commit/52e35fcb7d5814b1d6494a27631db4eb9c8a8cf3))
- **safety:** Gate unix-only cleaner and backend test imports on #[cfg(unix)] ([5664523](https://github.com/era-oss/broomie/commit/56645234774435d96cf90bdf0cf4ab51c6133485))
- **windows,ci:** Isolate synthetic homes from Windows registry scan and stabilize Windows tests ([fbf6f6e](https://github.com/era-oss/broomie/commit/fbf6f6e92c2d2a400794d17da0688e810ada8aeb))

### Performance

- **upgrade,ci:** Filter outdated manager probes by policy and split heavy CLI e2e tests ([f08d626](https://github.com/era-oss/broomie/commit/f08d62692663f550ce1b1f8bd0011d7ebdfaa25b))

### Documentation

- **readme:** Add Desktop GUI Installation & Verification Notes ([3a170fd](https://github.com/era-oss/broomie/commit/3a170fd15756c254f35b8f91d7d265e8d67bea88))

### Miscellaneous

- **lint:** Exclude auto-generated CHANGELOG.md from typos ([f5636da](https://github.com/era-oss/broomie/commit/f5636daad52b80b5c97a27799fa1748681400c6e))
## [0.5.0](https://github.com/era-oss/broomie/releases/tag/v0.5.0) - 2026-12-04

### Added

- **gui:** Redesign desktop UI with 6-hub shell, virtualized tables, Rune CPU preview & fix update cache ([3ede6fe](https://github.com/era-oss/broomie/commit/3ede6fe5c63e7500bdc3d0e4af30a116d83a443f))
## [0.4.0](https://github.com/era-oss/broomie/releases/tag/v0.4.0) - 2026-12-04

### Added

- **install:** Add CLI/TUI install scripts with custom version support ([45f7e13](https://github.com/era-oss/broomie/commit/45f7e13f09e7a0c994e46062fcfec3a44ad8ed77))
- **v0.5:** Pro speed, universal upgrade, ddrescue v2, deep telemetry & macOS fixes ([0d64253](https://github.com/era-oss/broomie/commit/0d6425398d54d60e64db607db90e0c0cfcae96d7))
- **v0.6:** CoW vault, 79-format carver, MP4 repair, analytics & 40+ coding agents ([3a5ec56](https://github.com/era-oss/broomie/commit/3a5ec56b6ee15a5f16b764f2b2617d971198e229))

### Testing

- **cleaners:** Use canonical paths and RFC 8089 file URIs in v06 tests ([2f28a1d](https://github.com/era-oss/broomie/commit/2f28a1d3f1e735431ba50a6c7affffbf915bef48))
- **cleaners:** Set directory mtime on Windows via BACKUP_SEMANTICS ([b5b6473](https://github.com/era-oss/broomie/commit/b5b6473237128cd8c6483e134a395ed4b4da89fd))

### Miscellaneous

- **hooks:** Add cargo deny audit check to pre-push hook ([1e319be](https://github.com/era-oss/broomie/commit/1e319be481a6e7067d8bb4aee393f8172bd40fa4))
## [0.3.2](https://github.com/era-oss/broomie/releases/tag/v0.3.2) - 2026-12-03

### Fixed

- **release,windows:** Resolve sibling broomie.exe from CargoTargetDir in WiX MSI ([c57a5da](https://github.com/era-oss/broomie/commit/c57a5da99450748ae6a079482d349b2bf5e2ae93))
## [0.3.1](https://github.com/era-oss/broomie/releases/tag/v0.3.1) - 2026-12-03

### Fixed

- **release,ci:** Fix cargo-dist broomie-gui include asset paths and validate in CI ([18d31d7](https://github.com/era-oss/broomie/commit/18d31d71780b6af1efae060dcffcb4fdec6e1466))
## [0.3.0](https://github.com/era-oss/broomie/releases/tag/v0.3.0) - 2026-12-03

### Added

- **v0.3:** Add zero-loss reflink dedupe, cloud dehydrator, ncdu diff, Win uninstaller, browser privacy/extensions, and predictive SMART gate ([a850312](https://github.com/era-oss/broomie/commit/a8503125356ce50cad2b1a4135f61c5c7af7b115))
- **v0.4:** Ship AI/LLM, dev infra, security audits, MCP plans, and fix cross-OS CI ([5356b4e](https://github.com/era-oss/broomie/commit/5356b4e4e9a916c594a427a2854f9b54dd31cff6))

### Fixed

- **safety,ci:** Rescue macOS/Windows builds and harden security and data-loss guards ([9ffae52](https://github.com/era-oss/broomie/commit/9ffae52cd196b3f54728e8bbc931690a24eec593))
- **runtime,recovery,storage:** Harden parsers, IPC lifecycles, SCHEMA_V4, frontends, and Windows signing ([ca55845](https://github.com/era-oss/broomie/commit/ca5584532ce43b8f66a7423438ab5bca45a83543))
- **tests,ci:** Fix macOS BSD touch and Windows runtime test portability ([fc05d67](https://github.com/era-oss/broomie/commit/fc05d676d466358e1c8e11a92f150221a6338073))
- **windows,daemon,tests:** Fix Windows named pipe owner SID, BROOMIE_HOME, reflink identity, and warm telemetry flake ([1d5db64](https://github.com/era-oss/broomie/commit/1d5db64840e7a2a9c7373bd0209d35a07a111143))
- **ci,platform,daemon:** Bound OS probes, fix Windows stdio inheritance and macOS tests ([ab79e32](https://github.com/era-oss/broomie/commit/ab79e32107499e8762dc1041c468e6c8a1a2a5db))
- **windows,macos,tests:** Fix deepest remnant anchor, empty-inspector net probe, and cross-OS path tests ([a16448c](https://github.com/era-oss/broomie/commit/a16448cf087dd894e76af1a4725f71469469abec))
- **safety,ci:** Protect canonicalized home credential dirs on symlinked homes and bump CI timeout ([3260982](https://github.com/era-oss/broomie/commit/326098247c48c248c195d860e48f58cf0de735b7))
- **ci,monitor:** Harden Windows timing budgets and cap concurrent cli_integration e2e workers ([25247ac](https://github.com/era-oss/broomie/commit/25247ac9f21bcc89388eaab3125310f970ea3a78))

### Performance

- Eliminate carver, SQLite, process-scan, analyzer, and UI O(N^2) and I/O bottlenecks ([47d6e23](https://github.com/era-oss/broomie/commit/47d6e23a23d10ac432687893a9fea58a54672ead))

### Changed

- **workspace:** Split god modules, trim deps, gate test-support, box enums, unify unicode-width, and sync docs ([f809052](https://github.com/era-oss/broomie/commit/f8090527722c3f3047826e9a68ce1879285130c3))
## [0.2.0](https://github.com/era-oss/broomie/releases/tag/v0.2.0) - 2026-12-03

### Added

- Add Rune desktop GUI, 4-tier data recovery, 12h update tab, dual release CI, and GPL-3.0-only migration ([cd13752](https://github.com/era-oss/broomie/commit/cd1375201f715ca0276375544579f4ff28a18cf5))
## [0.1.2](https://github.com/era-oss/broomie/releases/tag/v0.1.2) - 2026-12-03

### Miscellaneous

- **hooks:** Enforce build, lint, test and format via lefthook ([407135a](https://github.com/era-oss/broomie/commit/407135a2295ff57b331b253a8959e3c8621d700a))
## [0.1.1](https://github.com/era-oss/broomie/releases/tag/v0.1.1) - 2026-12-03

### Miscellaneous

- Merge upstream Rust.gitignore rules ([91ff71f](https://github.com/era-oss/broomie/commit/91ff71f10343c901b7cfa9b641a0b6da62987d3d))
## [0.1.0](https://github.com/era-oss/broomie/releases/tag/v0.1.0) - 2026-12-03

### Added

- Implement Broomie v0.1.0 workspace with full audit hardening ([767f6e1](https://github.com/era-oss/broomie/commit/767f6e104216c7adde5812b227e241775b65c464))
- Add admin password elevation, error log tab with toasts, and large files support ([b4245ef](https://github.com/era-oss/broomie/commit/b4245ef29bd6411bf6b48226e70163ab68ecf652))
- Redesign TUI with hybrid rail, add optimization engine, and expand cleaners ([5b4be8c](https://github.com/era-oss/broomie/commit/5b4be8c40e7aeb08dc6d4ea35d359f4da56c9e40))
- Complete clean-room Rust port with expanded optimizers, guards, and utilities ([2087377](https://github.com/era-oss/broomie/commit/2087377c9e4dbf9e6cc99cf300db93c0cbcc00e5))
- Add Smart Care 1-click, scheduled hygiene, dev/LLM/mail cleaners, and WSL2 VHDX optimizer ([6a18a5c](https://github.com/era-oss/broomie/commit/6a18a5cbe57406a4fd9612b11d74eb12c1e99640))
- Add orphaned app scanner, outdated hub, SMART/battery & network telemetry, status --watch, and self-update ([49a95dc](https://github.com/era-oss/broomie/commit/49a95dc9f63e52f512bc9b06d18598512a052d63))
- Add squarified treemap, perceptual media dedupe, broken file detector, NTFS MFT scan, and Sentinel watcher ([6382578](https://github.com/era-oss/broomie/commit/6382578a6376e6611ff25d718353aa29cd40fb8c))
- Add OS-native Start with System autostart across Linux, macOS, and Windows ([452e46e](https://github.com/era-oss/broomie/commit/452e46e77aac87ae9a87b248616ff79a2ec5a54e))
- Add clean-room on-demand daemon engine with warm telemetry and detachable jobs ([9dfb805](https://github.com/era-oss/broomie/commit/9dfb8051598be935e46bd433b1771d3148a62560))
- Wire on-demand daemon default across CLI, TUI, GUI, detach jobs, and autostart ([376db73](https://github.com/era-oss/broomie/commit/376db73d83aaa04a36ec658a0b4dcd185d16a27b))

### Fixed

- Harden security/safety guards, fix audit bugs, and complete update/buildx/hardware/btrfs gaps ([3d62678](https://github.com/era-oss/broomie/commit/3d62678cc9f3ddcd35a1e0f01b740a921f6a1d3c))

### CI

- **release:** Add git-cliff changelog and automated semver release workflow ([cc47262](https://github.com/era-oss/broomie/commit/cc472628d3b936be418079d4a722f3b32feda13b))

### Miscellaneous

- Initial commit ([e1095d8](https://github.com/era-oss/broomie/commit/e1095d8e94295fca818c7d0e8f00c3ea51539157))
- Migrate repository URLs to era-oss/broomie ([0823f75](https://github.com/era-oss/broomie/commit/0823f75e79df4a36cd123d05e4cca48d4f851d76))

