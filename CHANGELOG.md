# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [2.9.1](https://github.com/era-oss/broomie/releases/tag/v2.9.1) - 2026-12-28

### Changed

- **Spaced macOS menu bar network speed units (`broomie-gui`)**:
  - Updated `format_net_menubar` to insert a readable space between the numeric value and unit (`0 B/s`, `420 B/s`, `10 KB/s`, `1.5 MB/s`, `10 MB/s`, `1.2 GB/s`, `1.5 TB/s`, and `0 b/s`, `100 Kb/s`, `1.0 Mb/s`, `1.0 Gb/s`).
  - Widened `FontPreset::NetLine` space advance (`2.7 → 4.0 px`) and `NET_VALUE_BOX_W` (`68.0 → 72.0 px`, `NET_COL_W = 84 px`), and rolled `999.5 B/s` (`999.5 b/s`) up to `1 KB/s` (`1K`) in `quantize_net_rate`.

### Fixed

- **Security & safety hardening across the 13-crate workspace**:
  - *TOCTOU & symlink/reparse defenses*: Fixed `execute_safe_truncate` (`O_NOFOLLOW` / `FILE_FLAG_OPEN_REPARSE_POINT` without `O_TRUNC`, verify `is_file()` on open fd, then `set_len(0)` + `sync_all()` + regression test); enforced `is_symlink_or_reparse_point` on Windows `%TEMP%` / `CrashDumps` / `is_temp_entry_aged_at_least` and orphan checks; hardened `fill_bad_sectors_in_image`, `bscan.rs`, `vdisk.rs`, `agents/usage.rs`, `backups.rs`, and `mmdb.rs` with `O_NOFOLLOW` / reparse-point guards, `is_file()` checks, and bounded `.take(limit + 1)` reads; validated `record_size`, `search_tree_size`, and `checked_add` bounds in `mmdb.rs`; enforced `is_explicit: true` for `gguf_vram_advisor` `model_path` in `broomie-mcp`.
  - *Redirects, path policy & helper escaping*: Switched `broomie-platform/src/http.rs` to manual redirect handling (`max_redirects(0)`) when `allowed_redirect_hosts` is set so keep-alive reuse cannot bypass the allowlist; enforced `ALLOWED_UPDATE_HOSTS` in `apply_github_release_update_for_package`; added post-canonicalization `is_protected_path` + `canonical_path_within` checks on `git worktree remove` and swapfile checks; replaced remaining raw `Path::starts_with` calls with `path_starts_with` in `locks.rs`, `git_hygiene.rs`, `snapshots.rs`, `drives/linux.rs`, and `uninstaller/windows.rs`; rejected `\r`/`\n`/NUL and escaped `%` → `%%`, `$` → `$$` in `escape_systemd_arg`; rejected embedded `\r`/`\n` in `send_raw_json`; eliminated relative `canonicalize()` on `git_hygiene` args.
  - *Correctness & concurrency*: Pinned and `.enable()`d `Notified` before predicate checks across all 7 daemon loops (`DaemonEventBus::subscribers_changed_notified()`); added RAII `InflightGuard` (`Drop`) in `remote_ssh.rs` to prevent permanent coalescing deadlock on panic; added `.kill_on_drop(true)` + cancel `select!` for `xcrun simctl`; scoped `record_command_error` to `TaskSlot` in `broomie-gui`; moved `SamplePublicIp` onto `TaskSlot::MonitorProbe` so it never stalls `MonitorTick` (and removed the dead hidden-window `MonitorProcessInspect` poll); routed `ExportNetworkPcap` → `MonitorExport` and `InspectNetworkPcap` → `MonitorProbe` with `try_spawn_scan_cmd` for Prometheus/OTLP/AlertSinks; dropped the `WindowsEtwSession` mutex before its 30 s poll; added bounded timeout/byte caps to `broomie slim`, drain timeout to `broomie secret-run`, and `EINTR` retry + EOF stderr draining to `rclone_lens.rs`.

### Performance

- **CPU, allocation & query optimizations across `cleaners`, `analyzer`, `core`, `storage`, `monitor`, `gui`, `tui`, and `helper`**:
  - Reduced redundant filesystem syscalls in `rule_engine.rs`, `fs_util.rs`, `disk_tree/{aggregation,large_old,insights}.rs`, `duplicates.rs`, `pkg_lens.rs`, `dev/rust.rs`, and `uninstaller/{mod,windows}.rs`; switched `malware_scan.rs` to single-pass read+hash for small files/manifests and `HashSet`/`HashMap` IOC indexing; excluded symlinks and accounted allocated bytes cleanly in `rust.rs` and `uninstaller`.
  - Eliminated O(N²) BFS/liveness scans in `flight_recorder.rs` (`HashMap` indexes) and `\r\n\r\n` scans in `agent_ingest.rs`; added `with_config(...)` to avoid full `BroomieConfig` clones on hot paths and 30 s negative caching on `latency_cache`; offloaded `ScanAgents`/`ScanAgentUsage` from daemon `ResourceTick`; used discrete `bucket_secs` predicates in `network_rollups.rs` to hit `idx_net_rollups_bucket_secs_ts`.
  - Cached Windows `nvidia-smi` / macOS `sysctl` / Linux `zram` / Windows `NtQuerySystemInformation` buffers and skipped `/proc/vmstat` when `!include_processes`; routed `probe_smart_extended_diagnostics` through `cached_smartctl_command`; added `--rescan no` to `nmcli dev wifi list`.
  - Minimized `TrayOverlayFingerprint` when `!tray_popover_open` with zero-clone hashing, avoided string/Vec clones in `views/monitor/network.rs` and `filtered_diagnostics()`, single-passed `large_selection_stats()`, used `partition_point` + reused drain Vecs in `ebpf.rs`, bounded TUI clipboard channel (`mpsc::channel(32)`) and cached Wayland socket, and loaded `config.lang` read-only on CLI fast paths.

## [2.9.0](https://github.com/era-oss/broomie/releases/tag/v2.9.0) - 2026-12-27

### Added

- **Full `exelban/stats`-parity Network tab, persistent data usage & Top 5/10 Overview (`broomie-monitor`, `broomie-core`, `broomie-gui`, `broomie-i18n`)**:
  - *Internal IP, Public IP & Connectivity*: Added default-on HTTPS Public IP lookup (`api.ipify.org`, `SsrfPolicy::public_only()`, 5 min cache / 30 s miss TTL, `Copy` + `Refresh` buttons with loading state, opt-out toggle in Settings and Network tab), lightweight TCP reachability/latency probe (`1.1.1.1:443` / `8.8.8.8:443`, cancellable, 30 s cache, skipped in read-only/MCP mode), and full active non-loopback interface listing (up to 6 interfaces with `Wi-Fi` / `Ethernet` / `VPN / Virtual` badges, `UP`/`DOWN` dot, IPv4, global/ULA IPv6, normalized MAC address, link speed, DNS, and per-interface `rx/tx` counters).
  - *Persistent Total Download / Upload Ledger*: Added `NetworkUsageLedger` (`network_usage.json`, atomic `save_atomic` via `spawn_blocking` serialized by save lock/generation + `Drop` flush) tracking session and cumulative totals with 90-day history, counter wrap/reboot handling, auto-reset schedules (`Never`, `Daily`, `Weekly`, `Monthly`, `OnBoot` using local dates), CSV/JSON/Markdown report export (collision-safe filenames, symlink-safe `O_NOFOLLOW` + `hard_link` with `Unsupported` fallback for FAT32/exFAT/network mounts, formula/Markdown sanitization), and 2-step reset confirmation in both the Network popover tab and Settings.
  - *Overview Top 5 / Top 10 & Network Strip*: Upgraded Overview from fixed Top 3 to toggleable **`Top 5` / `Top 10`** processes sorted by **`CPU` / `RAM` / `Disk`** (NaN-safe `total_cmp`), plus a compact Overview network summary strip showing online status, latency, Internal/Public IP, and cumulative `↓ / ↑`.
  - *Settings & 7-Language i18n*: Exposed `Module Spacing (0–8 px)`, `Overview Top Processes`, `Show Public IP`, `Connectivity Ping`, `Data Usage` (`Auto-Reset`, `Export CSV/JSON/MD`, confirmed `Reset Data`), and 6 per-metric `Alert Thresholds` steppers in `Settings -> Menu Bar` with 50 new keys across all 7 locales (`en`, `vi`, `de`, `es`, `fr`, `ja`, `zh_cn`), and added `broomie-monitor` to the `m2_zero_dead_keys` check.

### Changed

- **Larger macOS menu bar network speed numerals & redesigned 7-tab popover (`broomie-gui`)**:
  - Increased `FontPreset::NetLine` from `13.0 px` (stroke `1.85 px`) to **`16.0 px` (stroke `2.1 px`)**, widened `NET_VALUE_BOX_W` from `58 px` to `68 px` (symmetric `[3..19]` / `[21..37]` rows inside the `40 px` Retina strip, `9×12` arrows @ `1.75 px` stroke; default 5-module `Bars` strip stays `<= 416 px`).
  - Redesigned all 7 non-Overview tabs (`CPU`, `GPU`, `RAM`, `Disk`, `Network`, `Power`, `Clock`) using cohesive `hero_card`, `section_header`, `kv_grid_pair`, `status_pill`, and `legend_dot` primitives with restored `menubar.sensors.throttle` and `menubar.net.totals` indicators, CPU/RAM-specific hog sorting on their respective tabs, inline Cancel on reset confirm, and UTF-8-safe SMART `wear` capitalization.

### Fixed

- **Two-pass independent code review fixes & popover layout/polling bugs**:
  - Fixed collapsed/clipped non-Overview popover tabs by removing `.h_full().min_h(0.0)` under `OverlaySpec::fit_content_height()`, lowering `POPOVER_TAB_MAX_HEIGHT` to `430.0` (verified at `ui_font_scale = 1.15` in DE/VI inside `740 pt`), and wrapping Overview body in `scrollable_tab`.
  - Fixed 0 ms wake busy-loop & dropped popover refresh commands by folding `SampleProcessNetwork { top: 10 }`, `GetNetworkUsage`, `SamplePublicIp`, and 30 s extras into `TaskSlot::MonitorTick` with 500 ms busy backoff and enforced `MIN_NETWORK_POLL_INTERVAL`.
  - Fixed `confirm_reset_usage` staying armed across popover close/hide, stale `NetworkContextReady` / `MonitorTick` overwriting newer `PublicIpReady` or prematurely clearing `public_ip_refreshing`, `TrayOverlayFingerprint` missing `public_ip_updated_at.is_some()` and filtering `bw.processes` after `.take(5)`, false `"Offline"` badges before initial context arrives, stale `latency` after toggling `show_latency_probe` off, `ResetNetworkUsage`/`ExportNetworkUsage` cancelling each other or active `TaskSlot::Mutation`, and `OnBoot` false wipes on NIC toggles / transient `uptime_secs = None`.
  - Hardened `network_anomalies.rs` across OSes (Windows `IPv6Address` array, numeric `TransmitLinkSpeed`/`ReceiveLinkSpeed` with `u64::MAX` guard, unified `is_virtual_interface_name` with ZeroTier `zt*` support and tightened `ap`/`wg`/`zt` prefixes, IPv4-mapped link-local detection and malformed IPv6 rejection, macOS IPv6-only `UP` and exact `lo`/`lo0`/`lo:` checks), hardened `MockCoreBackend` (persistent in-memory ledger, no arbitrary FS writes), unified `public_ip_cache` between triggers and Network tab, fixed `dirty`-bit TOCTOU race in `RealCoreBackend::drop`, and eliminated `O_NOFOLLOW`/temp-file collision issues in ledger loading and report export.

## [2.8.2](https://github.com/era-oss/broomie/releases/tag/v2.8.2) - 2026-12-26

### Changed

- **Larger macOS menu bar numerals & explicit network speed units (`broomie-gui`)**: Increased `FontPreset::Value` from `14 px` to `18 px` (stroke `2.1` → `2.45`), `FontPreset::NetLine` from `11 px` to `13 px`, tightened `FontPreset::Label` to `9 px`, added crisp `/` and lowercase `s`/`b` glyphs with aligned geometry, widened dynamic columns (`VALUE_COL_W = 46`, `NET_VALUE_BOX_W = 58`, `CLOCK_COL_W = 52`) while staying notch-safe under `640 px`, and switched menu bar / tray title / VoiceOver network readouts to explicit units (`B/s`, `KB/s`, `MB/s`, `GB/s`, `TB/s` for `BytesPerSec`; `b/s`, `Kb/s`, `Mb/s`, `Gb/s`, `Tb/s` for `BitsPerSec`). Added full 7-language localization for `menubar.ram.swap_rate`, SMART labels (`menubar.disk.smart_ok`, `smart_fail`, `smart_wear`), and calendar weekdays (`menubar.clock.wd_mon..wd_sun`).

### Fixed

- **Security, safety & cross-platform hardening across all 13 crates (2-pass audit + independent diff review)**:
  - *MCP & SSRF*: Fixed macOS `/System/Volumes/Data` bare-root symlink path-jail bypass, applied firmlink normalization to both `requested` and `resolved` paths with `path_starts_with`, normalized Windows repeated slashes and blocked `\??\` / `\\?\physicaldrive` / `\\?\volume{`, added `SsrfPolicy::loopback_only()` to stop DNS rebinding on `LlmNetworkPolicy::LocalOnly` (normalizing IPv4-mapped IPv6), enforced total HTTP deadlines and SSE/non-SSE `POST_CANCEL_AWAIT_TIMEOUT` (2 s) + poison recovery on rate limiting, and switched `handle_search_lost_partitions` to `spawn_blocking`.
  - *Recovery & Platform*: Enforced `O_NOFOLLOW` / `FILE_FLAG_OPEN_REPARSE_POINT` + post-open `is_file()` verification and bounded `.map` reads in `DiskImager`/`ddrescue`/`open_readonly_nofollow`, fixed `write_atomic_noclobber` to write into canonicalized `safe_dir`, stopped `SourceFile::read_at` from disabling or falling through `O_DIRECT` on media `EIO`, throttled `ddrescue` thermal probes (2 s), replaced unbounded `Command::output()` calls with bounded helpers, added Unix `process_group(0)` + `killpg` on timeout/cancel, fixed macOS pipe drain timeout and `CFString` dynamic buffer / `CFGetTypeID` guards, fixed `ESRCH` in `is_process_alive`, guarded `pid`/`pgid <= 0`, added `--` and hardening flags on SSH `ControlMaster` exit, polled `SERVICE_STOP_PENDING` on Windows helper stop, and replaced raw `Path::starts_with` / `strip_prefix` across `core`, `cleaners`, `analyzer`, `gui`, `recovery`, and `mcp`.
  - *Cleaners & Analyzer*: Made `antigravity_cli_active_conversation_ids` fail-closed and cached once per store root, split `conversations clean` so early returns never skip `compact`/crashes/logs/worktrees/advisories, checked `out.status.success()` and `cancel.is_cancelled()`, fixed `open_stale_bytes` accounting, always protected Claude plugin `referenced_tokens`, gated auto-selection on `processes.is_some()`, validated `CACHEDIR.TAG` contents, rejected `..` in `HOMEBREW_CACHE`, fixed `/mnt` pruning under `/mnt` roots, supported `K/M/G/T`/commas/scientific notation in `parse_human_size`, retained high-priority `disk_tree` provenance flags past `32_000` leaf entries, and fixed `find_empty_and_broken` on `PermissionDenied` and sparse `wasted_bytes`.
  - *Helper, CLI, TUI & i18n*: Fixed eBPF lock contention, sentinel-first PID filter widening, `CACHED_PROBE` downgrade race, and `POLLERR`/`POLLHUP`/`POLLNVAL` busy-spin; matched advisory locks by `(pid, dev, ino)` with strict `Option<u64>` hex parsing; added single-pass JSON parsing (`StrictPingFrame`) and reusable frame buffers; scoped macOS/Windows sensor probes; fixed `--redact-output` pump awaiting, `SIGKILL` timeout, duplicate keychain reads, early `--json` usage errors, password prompt `Alt`/`Super` filtering and 64 KiB cap; guarded TUI `RunElevated` resume, update staging failures, input coalescing (`command_palette`/`search_active`), force-update pending elevation cleanup, left-click-only mouse handling, and `tr_plural_args` `{count}` ordering.
  - *GUI & Menu Bar*: Isolated standalone `SaveConfig` dispatches onto `TaskSlot::ConfigSave` with `settings_save_gen` race protection, unified `quantize_net_rate` (`round_ties_even()`), threaded a single `Local::now()` snapshot through tray rendering/fingerprints, prevented extra-refresh starvation under Daemon Pub/Sub, gated poll timestamps on `SpawnOutcome::Spawned`, completed `TrayOverlayFingerprint` fields + minute tick, wrapped all non-Overview popover tabs in `scrollable_tab`, hid empty Sensors card and Dashboard empty pill, fixed `SmartCareScan`/`KillProcess` popover hiding, and keyed `gpu_procs_cache` on monotonic `deep_sensors_version`.

### Performance

- **CPU, RAM & I/O reductions**: Replaced nested Rayon `try_fold`/`try_reduce` with flat `rayon::scope` (skipping empty accumulators) and removed `POSIX_FADV_DONTNEED` thrashing / duplicate `[0..4K]` hashing in `duplicates.rs`; precomputed normalized prefixes and eliminated duplicate protection checks per file in `ProtectedScanContext`; computed `extra_toolchain_bin_dirs()` once per subprocess spawn; upgraded `TrustCache` to true LRU-half eviction; shared `Arc<CoreEvent>` in daemon `JobBroadcast` with non-progress cap and real `evicted_before_seq` lag notices; added 4 SQLite retention/query indexes while restoring `TOTAL()` overflow safety and non-mutating `access(W_OK)` read-only probing; added 15 s `smartctl` cache (without negative-caching timeouts); avoided redundant `Vec` history clones, OS menu rebuilds (5% buckets), and `Arc` `.to_vec()` chart copies in `broomie-gui`; relaxed TUI busy tick to `250 ms` and event poll to `50 ms`.

## [2.8.1](https://github.com/era-oss/broomie/releases/tag/v2.8.1) - 2026-12-25

### Changed

- **Unified 2× Retina macOS Menu Bar Monitor (`broomie-gui`)**: Replaced disconnected unlabeled bars and wide `set_title` text with a self-contained, notch-safe frosted glass capsule strip (`20 pt` logical height, `40 px @ 2×` + premultiplied `1×` multi-scale `TrayIcon`), powered by a zero-dependency pixel-hinted geometric sans SDF micro-font (`menubar_font.rs`) with tabular fixed-width columns, dual-mode collision-free Dark/Light semantic palettes, 1 px framed tracks & hairlines, smooth rounded-cap SDF arcs (`Rings`/`Dial`), vertical gradient area-filled sparklines, alert-red spike tinting, adaptive battery charging bolts, single `|| PAUSED` badge, and live VoiceOver accessibility labels (`set_accessibility_label`). Upgraded the `44×44` square fallback and clearly labeled `format_menubar_title` for Linux/Windows.

### Fixed

- **Overview `Disk Free` donut chart overlapping its percentage label (`broomie-gui`)**: Enlarged compact tile rings (`44 pt` → `54 pt`, `stroke = 5.4`, `inner_diam ≈ 42.6 pt`), switched compact `< 84 pt` rings to a single centered tabular percentage (`9.5–11.5 px`) instead of stacking `20 px` `ty_kpi` + caption, fixed `junk_other` clamping against `used_frac_total` (matching `capacity_bar`), handled `total_bytes == 0` as `0%` free, and kept empty-volume fallback rings on the neutral track only.
- **Menu bar theme & cache-invalidation edge cases (`broomie-gui`)**: Updated `LAST_SYSTEM_DARK` from all overlay views, handled Windows `TrayEvent::ThemeChanged`, synced menu bar appearance in `poll_app_state` even when paused, fixed `visual_fingerprint` alert threshold boundaries / Fahrenheit rounding / 16-point sparkline window / `Some(NaN)` collision, preserved lowercase `'b'` (`bit/s` vs `B/s`) and aligned `'D'`/`'5'`/`'6'`/`'9'` glyph geometry, clamped extreme sensor temperatures (`-99..=999°`) and normalized `-0`, used `"CHG"` consistently in `Dial`, replaced angle loops with `rem_euclid` + finiteness guards, clipped sparkline area fill to `clip_rect`, and zeroed RGB when downsampled alpha rounds to `0`.

## [2.8.0](https://github.com/era-oss/broomie/releases/tag/v2.8.0) - 2026-12-25

### Added

- **Dedicated macOS Menu Bar visibility toggle & richer Stats telemetry (`broomie-core`, `broomie-gui`, `broomie-i18n`)**: Decoupled menu bar monitor visibility (`show_in_menu_bar`, defaulting to `true` on macOS) from `minimize_to_tray`, added `Settings -> Appearance` switch (`settings-mb-visible-switch`) and 7-language copy, polled lightweight telemetry at `update_interval()` whenever the menu bar icon is visible and not `IconOnly`, tracked live macOS dark/light appearance (`LAST_SYSTEM_DARK`) for crisp contrast, added `net_history` sparklines, extended floating widget/popover metrics (`power_on_hours`/`tbw`, `swap_ins/outs`, `sleep_blockers`, localized `throttle_state`, Clock `Today` button, top network processes, unit toggles), Settings module reordering and world clock quick-add/remove UI, and `boot`/lowest-free disk & lowest BLE battery tray readouts.
- **Cross-crate feature upgrades (`broomie-cleaners`, `broomie-monitor`, `broomie-analyzer`, `broomie-core`, `broomie-cli`, `broomie-gui`, `broomie-tui`)**:
  - *Cleaners & Rules*: Partial-failure isolation preserving `Cancelled` propagation, `AgentStorageCleaner` ordered ahead of `NodeDevCleaner`, per-app `active_pids` guards (`messenger`, `mail_attachments`, `ai_dev`, `editors_gaming.toml`, `virtualization.toml`), `state.vscdb` raw/fragmentation reporting, `CLAUDE_CONFIG_DIR` & `PLAYWRIGHT_BROWSERS_PATH` single-dir overrides, `watchOS`/`tvOS`/`visionOS` SDK retention, macOS `tmutil` probe, Linux DaVinci Resolve, `has_long_lived_auth_cookie`, Flatpak/Snap browser coverage, per-file `.lnk` traces with age summary, and macOS/Windows/systemd timer parsing.
  - *Monitor & Sensors*: Expanded `BatteryHealth` (+7 optional capacity/power/adapter fields), `BluetoothBatteryDevice` (+5 L/R/Case/RSSI/connected fields), `WifiConnectionObservation` (`noise_dbm`, `snr_db`), multi-rail GPU energy summation, and `TOP_PROCESS_LIMIT` raised from `10` to `40` (union of top CPU, RAM, and Disk processes).
  - *Analyzer & Storage*: ML/VM/package classification (`.gguf`, `.safetensors`, `.onnx`, `.pt`, `.ckpt`, `.qcow2`, `.vhdx`, `.vmdk`, `.vdi`, `.whl`, `.crate`, compound `.tar.*`), pre-compact apparent age/MIME indices, Linux XFS reflink geometry probe (`O_NONBLOCK | O_NOFOLLOW`), `SpaceQuery` `is:sparse/cloud/reflink/clone` predicates, richer `insights` probes (Podman/Lima/Colima/Ollama/HF/LM Studio/AVD/Gradle/WSL2 `ext4.vhdx`), smart duplicate keeper comparator, and `Zstd` default for `insert_disk_snapshot`.
  - *Core, CLI, GUI & TUI*: 10 MiB rotation + `0600` atomic symlink-safe `operations.log`, expanded `normalize_harness_id` & `pricing_unknown`, `SmartCareSkippedBreakdown`, cached `brew list --cask --versions` in Uninstaller, `broomie history --cleaner/--outcome/--mode/--session` filters, macOS signing/TCC in `diagnostics`, `runtime`/config/tools in `doctor`, 30d daily / 90d weekly dashboard analytics buckets, GPU/NVMe/thermal_zone alert coverage, `avg/min/max` entropy in `drive_imaging`, `build_id`/runtime mode in TUI `About`, and `[Sparse]` provenance badge ordering in TUI `Disk`.

### Changed

- **Upgraded `rune`, `rune-kit`, workspace dependencies & `mise` tools**: Updated `anomalyco/rune` and `rune-kit` to `fe9b5cfd5409a32d66958d3ecad4645197ae2c75` (removing obsolete `[patch.crates-io]` overrides, migrating `.on_press_tx` → `.on_press`, enabling `layer-effects`, `retained-paint`, `partial-damage`, `macos-standard-menus`, `desktop-shell`, `ico`, `cpu-boot`, `tooling`, and updating `APPROVED_RUNE_REV` and `OFL-1.1` in `deny.toml`); bumped `libc`, `lzma-rust2`, `notify`, `thiserror`, `tokio`, `zip`, `zune-jpeg`, `cargo-binstall`, and `just`.

### Fixed

- **Two-pass independent code review & security hardening**:
  - Refused `PinMcpBaseline` when no real probed `schema_blake3` exists (and now retries with `probe_live_schemas: true` when an initially discovered server lacks a schema hash instead of falling back to `entrypoint_blake3`).
  - Hardened `operations.log` rotation with `O_NOFOLLOW`, `fchmod`, and safe append fallback on rename failure; expanded `homebrew_zap` forbidden personal/credential/AppData/startup/SSH guards; ensured `os_traces` never deletes parent `Recent` directories wholesale.
  - Defanged attribute/trailing-slash/Unicode-whitespace closing tags and `_` token boundaries in `llm::sanitize`; made `llm::test_profile` fail when the configured model is missing and fall back only on `404`/`405`/`501`.
  - Fixed single-pass `parse_generic_reclaimed_bytes`, `resolve_single_env_override_dir` (no `split_paths`), `has_claude_config_marker`, `ProtectedTargetException::ClaudeStaleTranscript` preservation on `.claude/projects/*/*.jsonl`, `O_NONBLOCK | O_NOFOLLOW` on XFS ioctl, `redact_diagnostic_text` on `doctor` TOML errors, `0 Second(s)` timer guard, 0-block sparse/cloud measurement in `insights`, `saturating_add` on bandwidth, `BackendMode::Standalone` guard in `history`, `Recovery` toolbar VI `1.15x` overflow, and `export_macb_timeline_csv_offloads_write_via_spawn_blocking` readiness polling.

## [2.7.0](https://github.com/era-oss/broomie/releases/tag/v2.7.0) - 2026-12-25

### Added

- **Menu Bar System Monitor (`broomie-core::menubar_stats`, `broomie-gui`, `broomie-i18n`)**: Brought `exelban/stats`-inspired live telemetry to the menu bar and system tray with 9 configurable modules (`CPU`, `GPU`, `RAM`, `Disk`, `Network`, `Battery`, `Sensors`, `Bluetooth`, `Clock`), live RGBA menu bar rendering (`Bars`, `Rings`, `Sparkline`, `Dial`, `CompactText`, `IconOnly`) with `Tray::set_title` readouts (2× Retina wide strip on macOS, crisp `44×44` icon on Linux/Windows), an 8-tab interactive popover (`Overview`, `CPU`, `GPU`, `RAM`, `Disk`, `Network`, `Power`, `Clock` with pinned world clocks & ISO month calendar), quick tray submenus, Pause/Resume & refresh interval controls, `°C`/`°F` and `B/s`/`bit/s` unit toggles, cooldown-deduplicated threshold alerts via `TrayNotificationTracker`, Settings controls, and 7-language translations (`en`, `vi`, `de`, `es`, `fr`, `ja`, `zh-CN`).
- **Expanded Coding Agent Catalog (50 agents)**: Added 9 coding agents (`kimi`, `codebuddy`, `rovodev`, `hermes`, `qoder`, `iflow`, `lingma`, `tabby`, `grok`) across `rules/agents/signatures.toml`, `agents_catalog.rs`, and 7-language i18n tables.
- **Native Antigravity CLI Compaction & Expanded Agent Storage Coverage (`broomie-cleaners`, `broomie-core`)**: Added allowlisted `agy conversations compact --yes` (and `--delete-backups --yes`, strictly rejecting `--undo` and arbitrary IDs), accurate `agy ... --dry-run` sizing (returning empty cleanly when `agy` reports zero matches instead of falling back to raw mtime), `conversation_summaries.db` and Codex `goals_*.sqlite`/`memories_*.sqlite`/`queue_*.sqlite` SQLite `VACUUM` coverage, disposable Antigravity CLI `crashes/`, `log/`, `jetbox_summaries_proto.pb.*.tmp`, and Copilot CLI `logs/` entries, read-only advisories for large `~/.gemini/antigravity-cli/worktrees` and per-session CLI commands (`codex delete`, `opencode session delete`, `claude rm`/`purge`, `goose session remove`, `cline history delete`), and clear `[CLI: agy]` / `[VACUUM]` / `[Trash]` badges in both GUI and TUI `Agent Data` views.

### Fixed

- **Antigravity CLI scratch directories blocked by unrelated open `agy` sessions (`broomie-cleaners`)**: `scan_antigravity_cli_scratch` and `convert_entries_to_clean_items` now verify per-conversation `presence/<id>.lock` flock state when `presence/` exists, so stale (>24h) unheld scratch directories are no longer skipped merely because another `agy` tab is open (while still failing closed when `presence/` is absent or the lock is held).
- **Menu Bar Clock idle tick & immediate pause/interval wake resync (`broomie-gui`)**: Included `(hour, minute)` in `MenuBarLiveSample::visual_fingerprint` when `MenuBarModule::Clock` is enabled, and re-synced wake timers immediately on Pause/Resume or refresh interval changes.

## [2.6.0](https://github.com/era-oss/broomie/releases/tag/v2.6.0) - 2026-12-24

### Performance

- **HTTP, IPC & subprocess efficiency (`broomie-platform`, `broomie-helper`, `broomie-core`)**: Added an exclusive idle-checkout `ureq::Agent` pool keyed by `(https_only, SsrfPolicy)` with per-request thread-local `RequestResolverGuard` SSRF/redirect isolation (`CP-1`) and `execute_owned` zero-copy request body dispatch for LLM calls (`CP-17`); kept persistent verified connections in `HelperClient` with coalesced frame writes and client-side read timeouts (`CP-6`); switched `broomie-helper` to a `current_thread` Tokio runtime (`CP-11`); replaced unbounded `.output()`/`.status()` calls across `backup_drill`, `update`, `sleep_mode`, `update_handoff`, and `tools_optimize` with bounded runners (`CP-2`, `CP-7`, `CP-12`); reused `Vec<u8>` NDJSON write buffers with coalesced flushes and `serde_json::from_slice` decoding (`CP-15`); eliminated duplicate `ResourceTick` publishes and per-command observer task churn (`CP-16`); shared `last_disk_tree` via `Arc<DiskTreeNode>` (`CP-9`); retained `lto = "thin"` and `codegen-units = 1` in `[profile.dist]` (keeping `[profile.release]` fast for CI `.deb`/`.rpm` packaging smoke) and narrowed `broomie-platform`'s `sysinfo` dependency to `["system"]` (`CP-14`).
- **Process & lock inspection (`broomie-platform`, `broomie-helper`, `broomie-monitor`)**: Streamed `/proc/<pid>/maps` with reusable line buffers, read `/proc/<pid>/comm` lazily, skipped `stat()` on `/memfd:` links, and replaced O(P×L) advisory-lock scans with indexed O(1) lookups (`CP-3`, `CP-4`, `CP-19`); reused `sysinfo` state and `getpgid` on Linux (`CP-5`, `CP-13`, `CP-18`); switched Unix `broomie-monitor` bounded command draining to `poll(2)` with zero idle sleeps (`MR-8`); reused NVML handles and reduced thermal zone opens (`MR-5`); added `LazyLock<AhoCorasick>` matching in agent usage scanning (`MR-4`); parallelized alert sink delivery and pruned `seen_starts` (`MR-14`, `MR-15`).
- **Recovery & remote SSH (`broomie-recovery`, `broomie-analyzer`)**: Enabled optional SSH `ControlMaster=auto`/`ControlPersist=60` in private `0o700` dirs (preserving strict host-key verification), larger aligned read-only `dd` blocks, and bounded wall-clock read timeouts (`MR-1`, `AC-5`); buffered WAL reading with bounded memory in `sqlite_salvage` (`MR-2`); upgraded `SshBlockReader` to `Arc<[u8]>` + multi-slot LRU caching (`MR-3`); reused export buffers (`MR-13`).
- **Cleaners & analyzer (`broomie-cleaners`, `broomie-analyzer`)**: Replaced repeated recursive exclude checks with a single fail-closed iterative post-order walk (`AC-1`); unified path deduplication behind normalized `PathDedupSet` (`AC-2`); bounded-parallelized macOS `pkgutil`/`lsbom` (`AC-3`); piggybacked `.git` discovery onto the single `$HOME` walk with exclude pruning (`AC-4`); shared task-local `SharedProcCache` (`AC-6`); trimmed allocations with zero-alloc parsing, TLS/bounded glob caches, shared walk thread pools, `bplist` sniffing, and bounded `docker` probes (`AC-7`, `AC-8`, `AC-11`, `AC-12`, `AC-14`, `AC-15`, `AC-16`); unified 3 `try_wait` loops onto `broomie_platform::cmd` (`AC-13`).
- **Storage, MCP & CLI (`broomie-storage`, `broomie-mcp`, `broomie-cli`)**: Indexed `network_rollups` downsampling (`SC-1`); added a shared concurrency semaphore and bounded `413` drain on HTTP MCP (`SC-2`, `SC-3`); switched `ReaderPool` to lazy expansion, added `temp_store = MEMORY` / tuned `cache_size` / bounded `64 MiB` `mmap_size` on explicit `immutable=1` non-Windows read-only handles only (`SC-6`, `SC-11`); offloaded snapshot compression/decompression outside DB locks; dropped transient progress events in MCP tools (`SC-7`); offloaded MCP read-only path validation onto `spawn_blocking` (`SC-17`).
- **GUI, TUI & i18n (`broomie-gui`, `broomie-tui`, `broomie-i18n`)**: Moved `MediaDuplicatesReady` image-quality analysis and Quick Look metadata/EXIF/thumbnail decoding off the GUI UI thread (`UI-1`, `UI-2`); added in-flight guard, `tokio::join!`, and `2s` timeouts to GUI daemon job polling (`UI-3`); lazy-loaded Monitor subview probes with TTL gating in GUI and TUI (`UI-4`); precomputed `max_bytes` to eliminate O(N²) cold-cache fallback (`UI-5`); added prefix-routed lookup fast paths in `broomie-i18n` (`UI-6`); cached `ProcessTreeRow` slices and eliminated per-frame table `Rc<Vec<_>>` clones (`UI-8`); bounded `media_thumbnails_failed` at `1024` (`UI-9`); kept idle TUI polling at `750ms` (`UI-10`); removed intermediate `Vec` allocations in `evenly_spaced_time_labels()` (`UI-14`).

### Changed

- **Boxed `BroomieConfig` in IPC command/event enums (`broomie-core`, `broomie-cli`, `broomie-tui`, `broomie-gui`)**: Wrapped `SaveConfig` and `ConfigUpdated` payloads in `Box<BroomieConfig>` (`CP-10`), removing all 16 `#[allow(clippy::large_enum_variant)]` suppressions (`CoreCommand` `1264 B` → `~208 B`, `CoreEvent` `1264 B` → `~256 B`, `SystemCommand` `1264 B` → `~105 B`) with identical `serde_json` wire format.
- **Bounded progress/event channels (`broomie-core`, `broomie-cleaners`)**: Replaced `mpsc::unbounded_channel` with bounded channels (`512` in daemon client forwarders, `256` for `ScanContext::progress_tx` and `wipe_free_space_with_{progress,profile}`) using non-blocking `try_send` (`CP-8`).

### Added

- **Cached EXIF `DateTimeOriginal` metadata (`broomie-storage`, `broomie-core`, `broomie-analyzer`)**: Added additive `exif_taken_at_ms INTEGER` and `exif_checked INTEGER NOT NULL DEFAULT 0` columns to `media_hashes` with 3-tier missing-column fallback so cached JPEGs skip re-opening files to read EXIF (`AC-9`).
- **Storage & HTTP ergonomics (`broomie-storage`, `broomie-core`, `broomie-platform`)**: Added `StorageDb::open_single` for short-lived CLI commands, `StorageDb::list_agent_usage_offsets_limited`, `CoreBackend::storage_arc()` (reused by `broomie agents ingest`, `SC-10`), and `broomie_platform::http::execute_owned` (`CP-17`).

### Fixed

- **Clean WAL checkpoint on `StorageDb` drop (`broomie-storage`)**: `StorageDb` now drops `readers` before `writer`, ensuring SQLite checkpoints and unlinks `-wal` on close instead of leaving stale WAL files that tripped `SafetyGuard::check_sqlite_wal_in_use` or obscured flushed CLI audit rows.
- **Helper socket permission re-validation on persistent connections (`broomie-helper`)**: `HelperClient` re-validates parent directory (`0o700`) and socket (`0o600`, no symlink) metadata before reusing a cached Unix connection (`CP-6`).

## [2.5.0](https://github.com/era-oss/broomie/releases/tag/v2.5.0) - 2026-12-23

### Added

- **Antigravity CLI conversations cleaned through the vendor CLI (`broomie-cleaners`, `broomie-core`)**: `dev agent-storage` now surfaces the Antigravity CLI conversation store as a `CleanMethod::CliCommand` item that delegates to `agy conversations clean --older-than 7d --keep-recent 10 --yes`, so Broomie never unlinks a live SQLite conversation store and Antigravity's own cross-process presence locks decide which open sessions are skipped. The item reports only the bytes whose conversation DB is genuinely older than the threshold (and stays hidden when nothing is stale), while the reported freed bytes come from the CLI's own `Deleted N conversation(s), reclaimed <size>` summary.
- **`agy` command allowlist in the SafetyGuard script ledger (`broomie-core`)**: `validate_agy_conversations_clean_args` accepts only `agy conversations clean` with bounded `--older-than <Nh|Nd|Nw>`, `--keep-recent <n>`, `--min-size <size>` values plus `--yes`, rejects every other subcommand and non-`ai.agent_storage` caller, and treats `agy` as a virtual (non-path) CLI for byte accounting.
- **Presence-lock probe for Antigravity conversations (`broomie-cleaners`)**: `antigravity_cli_presence_held` and `antigravity_cli_active_conversation_ids` flock-probe each `presence/<conversation>.lock` stub, so a live `agy` attachment is detected without requiring the agent to be closed and without treating a stale lock file as an open session.

### Changed

- **Antigravity conversation cleanup no longer blocked by the `agy` process guard (`broomie-cleaners`)**: Conversation stores used to be skipped whenever an `agy` process was running (which is always, for a live agent), so the batch reported `Cleaned 0 items` while the store kept growing. They now route through the vendor CLI, which skips only its own open sessions, and the reported size counts only conversations past the age threshold.
- **Overview dashboard redesign (`broomie-gui`)**: The Storage & Junk Footprint card now leads with per-volume `free · pct · used of total` rows over a three-segment capacity bar (free / reclaimable junk / other used) and states the reclaimable total with its share of the volume; the Disk Free tile replaces the bare free-ring with a matching segmented capacity donut plus a capacity bar; the Smart Care card condenses its two key-value blocks into one review strip (`Safe fixes · Health · Needs review`) that keeps the pre/post health score, the category breakdown pills and the deletion-mode pill. Card heights are unchanged, so the Quick Jump strip keeps its position at every audited viewport.

## [2.4.1](https://github.com/era-oss/broomie/releases/tag/v2.4.1) - 2026-12-22

### Fixed

- **Scheduled Trash cleans failing on `usrquota` tmpfs (`broomie-core`)**: When the FreeDesktop per-volume trash (`/tmp/.Trash-<uid>`) returns `EDQUOT`/`ENOSPC`, `trash_path_platform_safe` now falls back to the Linux home trash (`$XDG_DATA_HOME/Trash` or `~/.local/share/Trash`) with a spec-compliant percent-encoded `.trashinfo` receipt (copy + remove across filesystems, symlinks preserved, unique name allocation) so `daily-safe` Trash cleanups succeed and items stay restorable instead of reporting `CLEAN_FAILED` for every stale `/tmp` entry.
- **TUI `Schedules` timer state never reaching the UI (`broomie-tui`, `broomie-core`)**: Removed the `CoreEvent::HygieneTimerUpdated` discard arm that dropped every timer status reply (leaving profiles stuck at `Timer not installed (re-enable)` and making the toggle non-converging), stopped deduplicating per-profile `HygieneTimerStatus` queries, cleared `BusyOp::HygieneTimer` only when the last hygiene timer task finishes, rendered `Timer ON (<backend>)` with substituted arguments instead of a raw `{0}`, showed `Enable Schedule` when off, allowed a single toggle press to repair drift even before the status query returns, and reported systemd timers whose unit file exists but is inactive/disabled as drift (`installed: false`).
- **Launcher JSON contract tests racing a live local daemon (`broomie-cli`)**: The contract harness now pins `BROOMIE_DAEMON_SOCKET` to a path inside its throwaway home so a developer's running daemon cannot satisfy `daemon.running == false` assertions.

[2.4.1]: https://github.com/era-oss/broomie/compare/v2.4.0...v2.4.1

## [2.4.0](https://github.com/era-oss/broomie/releases/tag/v2.4.0) - 2026-12-20

### Changed

- **Master–Detail `Schedules` redesign (`broomie-gui`, `broomie-tui`)**: Unified both desktop and terminal `Schedules` views into a matching 2-pane Master–Detail layout with one auto-saving switch per profile (eliminating the conflicting `Enabled` + `Install OS Timer` split and `Save`/`Reset` bar), honest OS timer drift warnings (`Timer not installed (re-enable)`), inline editable `Smart Care Rules` (defer on battery, defer when agents active, quiet hours, low disk threshold) kept 2-way synced with `Settings`, `Stale Age` (`3d`/`7d`/`14d`) on both `dev-cache-sweep` and `weekly-dev`, collapsible technical details/steps on GUI, and standard form keyboard navigation on TUI (`Tab` switch pane, `j/k` or `↑/↓` move, `Space`/`Enter` toggle, `h/l` or `←/→` step value, `P` dry-run, `p` run now; legacy `g`/`G`/`n`/`c` bindings removed).

### Added

- **Fixed time-of-day & weekday scheduling (`broomie-core`, `broomie-cli`, `broomie-gui`, `broomie-tui`)**: Added optional `run_hour` (`0..=23`, default `03:00`) and `run_weekday` (`1=Mon..=7=Sun`) fields on `HygieneProfile` and `--at-hour`/`--weekday` flags on `broomie hygiene install-timer`, rendering `systemd` `OnCalendar`, `launchd` `StartCalendarInterval`, and Windows Task Scheduler `/ST` / `/SC WEEKLY` alongside relative interval mode.
- **Smart Care deferral enforcement on scheduled runs (`broomie-core`, `broomie-cli`)**: OS timers now invoke `broomie hygiene run <profile> --scheduled --yes`, skipping unattended runs cleanly when Smart Care rules trigger (battery, quiet hours, or active coding agents) and persisting `last_deferred_at`/`last_deferred_reason` on `HygieneRunRecord` / `TimerStatus` while manual `Run Now` always executes normally.

## [2.3.0](https://github.com/era-oss/broomie/releases/tag/v2.3.0) - 2026-12-20

### Added

- **Dedicated `Schedules` sidebar section in TUI (`broomie-tui`)**: Promoted cleanup scheduling (Auto-Hygiene profiles, OS timer controls, Dev Cache Sweep steps, per-profile Safe-only category toggles with `h`/`l` move & `c` toggle, and a Smart Care schedule status summary) out of `Optimize` into its own top-level `TabId::Schedules` section under `Clean & Storage` (`TabId::ALL.len()` `13 -> 14`, keeping `1..0` shortcuts unchanged) for 1:1 parity with the GUI. Added `tab.short.schedules` across all 7 locales and updated EN/VI docs, Command Palette, icons/badges, and `visual_matrix`.

### Fixed

- **Post-self-update daemon detach without spurious reconnect warning (`broomie-tui`)**: After `CoreEvent::UpdateApplied`, the TUI now detaches directly to an in-process local backend instead of calling `daemon_status()` on the old `DaemonCoreBackend` (which triggered a reconnect, spawned the newly swapped binary's daemon, and logged a spurious `running daemon is newer than client` warning). Background daemon job polling is also gated on `state.last_update_apply.is_none()` until the user restarts.
- **Accurate `cleanup target` wording in `SafetyGuard` errors (`broomie-core`)**: Replaced misleading `"inside trash target"` / `"trash target descendant"` messages in `safety/guards.rs` with `"inside cleanup target"` / `"cleanup target descendant"` so `Permanent` and `Shred` refusals report accurate wording without changing any safety rule.

## [2.2.0](https://github.com/era-oss/broomie/releases/tag/v2.2.0) - 2026-12-19

### Added

- **Dedicated `Schedules` sidebar section (`broomie-gui`)**: Promoted cleanup scheduling (Auto-Hygiene profiles, OS timer controls, Dev Cache Sweep schedule, and a quick Smart Care policy toggle + link to Settings) out of `Optimize -> Hygiene` into its own top-level `GuiSection::Schedules` entry under `Clean & Storage` (`GuiSection::ALL.len()` `14 -> 15`, keeping `⌘1..⌘9` unchanged), synced across all 7 locales and EN/VI docs.

### Fixed

- **Graceful package-registry release guards (`.github/workflows/release.yml`, `scripts/release/check_registry_targets.sh`)**: By default on tagged releases (`BROOMIE_REGISTRY_POLICY` unset or `optional`), downstream registry jobs (`Homebrew`, `WinGet`, `Scoop`, `AUR`, `Flathub`) whose secrets are unconfigured now skip cleanly with a `::warning::` annotation and summary note instead of failing red. Setting `BROOMIE_REGISTRY_POLICY=required` or manually dispatching `publish_registries: true` still fails closed, and all publisher scripts remain fail-closed when invoked directly.
- **Deterministic signature tamper tests (`broomie-core`, `broomie-platform`)**: Replaced random `sig.replace('A', "B")` tampering and CSPRNG keypair generation in `dataset_catalog` with `Ed25519Keypair::from_seed_bytes([0x42; 32])` and a deterministic first-char mutation + `assert_ne!`, eliminating the ~6–20% Windows CI flake; added `assert_ne!` to `crypto_sign` tamper test.
- **Recovery symlink prefix re-validation & narrow GUI text guards (`broomie-recovery`, `broomie-gui`)**: Re-validate `canonicalize_safe_restore_prefix` output against `validate_safe_restore_target` in `git_salvage` and `snapshots` (with a Unix symlink-prefix regression test simulating macOS `/var -> /private/var`), and add `.truncate().shrink().min_w(0.0)` to dynamic multi-metric labels in `junk_radar`, `agents_quota`, `agents`, and `dev_caches`.

### Changed

- **Hermetic local CI gates & advisory-db TTL cache**: Prefer isolated `xvfb-run -a` in `scripts/audit/gui_smoke.sh` (unless `BROOMIE_GUI_SMOKE_HOST_DISPLAY=1`), pin `.with_no_color(false)` in `broomie-tui` mock test builders, add `[HYGIENE-TAMPER-REPLACE]` to `scripts/audit/ci_hygiene_check.sh`, and add a 24h TTL cache (`scripts/audit/update_advisory_db.sh` / `mise run audit:update-db:cached`) for `lefthook` `pre-push` while keeping CI fresh.

## [2.1.0](https://github.com/era-oss/broomie/releases/tag/v2.1.0) - 2026-12-19

### Added

- **Scheduled Auto-Hygiene category configuration (`broomie-gui`, `broomie-tui`, `broomie-core`)**: Each Auto-Hygiene profile (`daily-safe`, `weekly-dev`, `privacy-safe`, `dev-cache-sweep`) now exposes per-profile category toggles over the new `CoreCommand::SetHygieneProfileCategories` command in both GUI (`Optimize -> Hygiene`) and TUI (`Optimize`, `h`/`l` to move, `c` to toggle). Categories are validated and normalized, persisted to `config.toml`, and always restricted to `System`, `Browser`, `App`, `DevGlobal`, `DevProject`, `Privacy`, and `AiAgent`.
- **Strict Safe-only guarantee for scheduled cleanup**: `select_hygiene_items` and the `dev-cache-sweep` planner now select only `RiskLevel::Safe`, non-elevated, non-active items matching the profile's categories; `Moderate`/`Caution` items (including stale Rust `target/` cargo artifacts, which previously could be swept automatically) are never auto-cleaned, and `mise prune`/`go clean -cache` steps are gated on the `DevGlobal` category.

### Fixed

- **Volume-level Optimize refused at pre-mutation snapshot (`opt.storage.btrfs_metadata_balance`)**: Under `SmartDefault`, volume-level optimizations (Btrfs metadata balance/resize, `fstrim`, remounts) that have no bounded user file set to clone now attempt the native volume snapshot and skip Auto-CoW-Vault when the OS snapshot backend is unavailable (for example non-root `snapper`/`/.broomie-snapshots` denied) instead of failing the operation with a misleading Auto-CoW-Vault permission error. Explicit `ForceSnapshot` still fails closed, and bounded `Optimize` actions that clone files (such as SQLite vacuum) keep requiring a verified snapshot.

### Changed

- **Dev Cache Sweep steps**: `broomie hygiene status` and the GUI/TUI step lists now report 4 steps (`mise_prune`, `go_clean_cache`, `zig_moon_caches`, `agent_scratch_and_global`); the stale Rust cargo sweep step and its `Moderate` risk artifacts were removed from scheduled cleanup (manual `DevCaches` cargo sweep remains available).

## [2.0.1](https://github.com/era-oss/broomie/releases/tag/v2.0.1) - 2026-12-19

### Fixed

- **macOS System Monitor crash (`broomie-gui`)**: `ResourceMonitor::collect_os_wakeup_counters` passed `&mut ptr` (the address of an 8-byte local pointer) to `proc_pid_rusage`, which writes the full `rusage_info_v2` struct at the given address and smashed the stack on the first `SampleResources` tick triggered by opening System Monitor. Pass the `rusage_info_v2` struct's own address instead.
- **SmartDefault Auto-CoW-Vault file-count cap**: Under the default `SmartDefault` policy, regenerable cache file deletions (`DevProject`/`DevGlobal` at `Safe`/`Moderate` risk and `Safe` `AiAgent` items) and `Safe` Trash cleanups skip per-file `Auto-CoW-Vault` cloning so large cache cleans no longer fail with "exceeds the maximum file count limit of 10000 files"; `Caution` dev data (`.venv`, Xcode Archives), `Moderate`/`Caution` AI data, SQLite operations, `Uninstall`, and `Deduplicate` remain vault-protected.
- **Actionable vault cap refusal**: Exhausting the 10,000-file `Auto-CoW-Vault` batch limit now reports `RecoveryError::VaultFileLimitExceeded` with an explicit "Nothing was deleted" and "Re-select a smaller subset (or split the cleanup into batches)" message instead of a generic I/O error.
- **Daemon build-mismatch fallback log**: Downgrade the active-jobs build-id mismatch fallback from `WARN` to `DEBUG` to cut noise after upgrades.

## [2.0.0](https://github.com/era-oss/broomie/releases/tag/v2.0.0) - 2026-12-18

### Added

- **Monitor 2.0 (Wave 4B)**: Click-a-Spike process replay (`Overview` chart spike selection + Causal Forensics jump), macOS/Linux/Windows Persistence & Camera/Mic activity watchers, Network 2.0 grouping (`App`/`Domain`/`ASN`/`Country`), DNS encryption posture (`DoH/DoT`/`UDP:53`/`Loopback Stub`), port Exposure badges (`Loopback`/`LAN`/`Tailscale Serve`/`Public Funnel`), ECMP jitter probe, Idle Container Radar, Soft Core Restraint (`broomie-helper` priority guardrails), MAD statistical anomaly detection, Beszel Fleet metrics ingestion, and App Sleep OS background service suspension + `broomie sleep --restore-all`.
- **Cleaner & Space Lens 2.0 (Wave 4B)**: Space Lens live Query Bar (`age>6m size>100mb ext:mp4 *.log`) & read-only Quick Look preview, parallel 3-OS `pkg_lens` (`dpkg`/`rpm`/`pacman`/`apk`/Homebrew/WinGet), Updater Locksmith holder detection, Release Notes viewer & `--skip-version` persistence, Messenger cache cleaner, Media Dupes blur/overexposed/underexposed burst quality scoring, and strictly read-only remote `rclone lsjson` Space Lens (`rclone:remote/prefix`).
- **Wave 4A Resilience, SMART 2.0 & Pro Recovery 2.0**: `SCHEMA_V15` migration resilience, DriveDx SMART 2.0 & emergency evacuation hardening, blind RAID/SHR geometry solver (`broomie recover raid-solve`), portable `.bscan` session export/import (`0o600`, BLAKE3-verified, key-redacted), and read-only remote SSH NAS recovery (`ssh://`).

### Changed

- **SemVer Major Release (`v2.0.0`)**: Bump workspace, lockfiles, packaging manifests, and generated `broomie(1)` manpage from `1.6.1` to `2.0.0`.

## [1.6.1](https://github.com/era-oss/broomie/releases/tag/v1.6.1) - 2026-12-17

### Performance

- **macOS Apple Silicon Idle CPU Reduction**: Eliminate continuous 120 Hz ProMotion idle Metal rendering in `broomie-gui` (stop pulsing `runtime-status-dot` when idle in daemon mode, remove passive pulsing loops on Monitor/Agents status dots, cap background animation pacing via `.ambient_fps(30.0)` / `.unfocused_fps(10.0)` while keeping user interaction uncapped, and switch floating mini-widget overlays from `OverlayInput::Regions` to `OverlayInput::All` to stop 120 Hz macOS pointer polling).
- **GUI Wake & Redraw Efficiency**: Replace all unkeyed `tx.wake_after(...)` timers with keyed `tx.wake_after_key(...)` + `tx.cancel_wake(...)` across live polling, overlays, toasts, and drawers; switch silent `MonitorTick` and daemon-job refreshes to `AppHandle::update_if(...)` gated on window visibility, section telemetry, and fingerprint diffs; remove redundant `theme.kit` clones in Dashboard and disable no-op resource ticks on non-live TUI tabs.
- **Core, Monitor & Daemon Overhead**: Replace unnecessary `list_processes()` calls (which spawned `lsof` on macOS) with `list_processes_light()`, add targeted `ProcessInspector::list_listening_ports(pids)` for active agent scans, feed `IoTracker` directly from `ResourceMonitor`'s existing process snapshot without a second OS scan, reuse cached `ServicePortCatalog` and GeoIP MMDB readers, and deduplicate process scans in daemon network rollups.

### Fixed

- **Cross-Platform Path Containment & Error Truncation**: Harden `path_starts_with` and `PathMatchMode` across Linux, macOS, and Windows (lexical `..` normalization, UTF-8-safe prefix checks, literal `\` preservation on macOS, `\\?\` verbatim and UNC `{server, share}` handling, Unicode NTFS case-folding) and preserve actionable error tails after long macOS `/private/var/folders/...` paths.
- **CI & Test Reliability**: Eliminate parallel live Windows VSS / OS snapshot contention across integration tests, replace bare `sleep(...)` test races with `Notify`/bounded polling, deduplicate Linux `v100_*` and cross-OS build/fuzz steps, pin `macos-15` runners with 0-step outage auto-retry, add `bump_version.sh` round-trip verification, and ship `mise run doctor:ci`.

## [1.6.0](https://github.com/era-oss/broomie/releases/tag/v1.6.0) - 2026-12-17

### Added

- **Agents Data Age Filtering, Sorting & Bulk Cleanup**: Add customizable age filtering (`All` / `>7d` / `>14d` / `>30d` / `>90d` / custom days), Age sorting, and bulk cleanup of filtered old entries across TUI and GUI with 7-language (`EN`, `VI`, `JA`, `zh-CN`, `DE`, `FR`, `ES`) i18n parity.
- **CoW Vault Stale-Entry Pruning & CLI (`broomie vault prune`)**: Add automatic and on-demand pruning of stale `pre_mutation_vault` and `broomie_snapshots.json` entries via daemon maintenance and `broomie vault prune`.
- **Safe `mise` Shim Resolution & Live Diagnostics**: Resolve unconfigured `mise` shims safely to real binaries with actionable fallback hints, install a global diagnostic panic hook, and drain live diagnostics in the GUI.
- **Release Tooling & Windows CI Speedup**: Add unified `scripts/release/bump_version.sh` version-bump helper and configure faster `lld-link` linking in Windows release/CI workflows.

### Changed

- **On-Demand GUI Scanning**: Stop auto-scanning filesystems, cleaners, and disks on GUI launch or tab/subview navigation; switch to on-demand scanning with empty-state `Scan` CTAs while preserving cached hydration and live telemetry.
- **SmartDefault CoW Vault Exemptions & Caps**: Exempt regenerable `DevProject`/`DevGlobal` caches and `Safe` Trash from `Auto-CoW-Vault` cloning and bound CoW vault byte quota and file count.

### Fixed

- **macOS Network Probe Hang & Daemon Lifecycle**: Fix the macOS `Network & metrics probe` 33% infinite hang (`CoreCommand::SampleNetworkContext` dispatch bucket mismatch, `DaemonServer` panic isolation on `Execute`/`AttachJob`, client post-cancel grace timeout, macOS `proc_pidinfo` errno check, and bounded post-kill child reaping) and eliminate leaked daemon `active_mutating_tasks`/`active_commands` counters with `ActiveCommandDropGuard`.
- **Linux Btrfs CoW Vault & Cross-FS Cleaning**: Prevent zero-freed-space extent pinning from `Auto-CoW-Vault` clones on Linux Btrfs and fix multi-root/cross-filesystem regular Cleaner refusals.
- **SafetyGuard, SQLite, Symlinks, MCP & UI Fixes**: Fix `SafetyGuard` Unix FD exhaustion (`O(depth)`) and Windows fail-closed `ReadDir`, resolve SQLite write-lock stalls during retention pruning, detect symlink cycles and broken symlinks cleanly, add MCP SSE timeouts and pagination clamping, and fix GUI media thumbnail retry loops and TUI sibling-subview clamping.

### Performance

- **Workspace-Wide CPU & Memory Optimizations (13 Crates)**: Share GUI disk trees via `Arc`, cache GUI/TUI query and Space Lens analytics, bound telemetry buffers with `VecDeque`, switch regex matching to `O(N)` streaming NFA and rule dedup to `O(depth)`, optimize audio dedup with BK-Tree/pigeonhole indexing, compute Space Lens indices in a single pass, halve NSRL Bloom filter peak RAM, tile carver scanning, accelerate ACR stitching with `AhoCorasick`/`memchr`, use single-pass Linux lock probes and top-10 process selection, cache TLS/MMDB/MCP tool schemas, and bound `telemetry.db` `process_write_samples` ingestion with a 250k-row retention cap.

## [1.5.0](https://github.com/era-oss/broomie/releases/tag/v1.5.0) - 2026-12-16

### Changed

- **System Monitor GUI Redesign & 212-Combo Anti-Overlap Audit**: Redesign all 5 `broomie-gui` System Monitor sub-tabs (`Overview`, `Processes`, `Hardware & Sensors`, `Network`, `Automation & Boot`) and the Deep Process Inspector with shared filter-segment/popover primitives, compact header/toolbar/export menus, 7-language (`EN`, `VI`, `JA`, `zh-CN`, `DE`, `FR`, `ES`) localization parity, and `visual_layout_audit` verification confirming zero overlaps and zero overflows across 212 viewport, theme, mode, sub-tab, and popover combinations.

### Added

- **OTLP, Alert Sinks, Live Wi-Fi, Energy Culprits & System Spec**: Surface on-demand OpenTelemetry (`[[otlp]]`) test pushes and secret-redacted `[[alert_sinks]]` (ntfy, Gotify, Slack, Discord, Telegram, webhook) test sends across GUI and TUI, live Wi-Fi SSID/RSSI/channel and on-demand LAN neighbor discovery, service-catalog and `.mmdb` GeoIP/ASN enrichment on remote connections, cached CPU/OS/uptime System Spec strip, disk-runway badge, Top Energy Culprits (`PowerScore` + wakeup rate), and safe sequential read SSD benchmark (`[B]`).
- **Dev Listening Ports, Sleep Blockers, Battery Telemetry, Process Pinning, Socket Inspector, Timeline & Boot Diff**: Add Dev Listening Ports Explorer (`Copy URL`, `:port` filter jump, confirmation-guarded `Safe Stop`), Active Socket Connection Inspector (`All` | `Listen` | `Established`), live Network Interfaces cards (IPv4/IPv6/gateway/DNS/link speed), OS Sleep Blockers & Wake Assertions (`pmset`/`systemd-inhibit`/`powercfg`) with clickable PID inspection, Battery Watts/ETA/adapter/temperature telemetry, pinned-first `★` process watch & filter (`*`/`M`), live VM page-in/swap-in rates, unified Automation & Alert Timeline linked to `Junk Radar -> Causal Forensics`, and 5-run Boot Profile `+ms/-ms` baseline diff with `SafetyGuard`-validated CSV export (`[X]`).

## [1.4.0](https://github.com/era-oss/broomie/releases/tag/v1.4.0) - 2026-12-15

### Added

- **5-Group TUI Sync**: Align `broomie-tui` (`TabId::ALL.len() == 13` + `[L]`/`F9` `Logs`/`Jobs` overlay) with the Desktop GUI 5-group Sidebar IA (`Overview`, `Clean & Storage`, `Apps & Tune`, `Safety & Recovery`, `Monitor & AI`, `App & System`), adding dedicated `About` and `Update` views, responsive `80×24` rail collapse, and 7-language i18n parity.
- **Empty Trash Quick-Action**: Add one-click `Empty Trash` across GUI and TUI (`Recovery` & cleaner contexts) with pre-flight item/size enumeration, protected-root `SafetyGuard` validation, and explicit confirmation modal.
- **Docker & Containers Sub-Tab**: Add dedicated `Docker & Containers` views in GUI and TUI with multi-context runtime discovery (`docker`, `podman`, Apple `container`, `nerdctl`, `finch`), container/image/build-cache/network/volume breakdown, and strict named confirmation before deleting volumes.
- **Unified 5-Tab System Monitor & Deep Sensors**: Align GUI and TUI System Monitor to 5 sub-tabs (`Overview`, `Processes`, `Hardware & Sensors`, `Network`, `Automation & Boot`), adding 900-sample `1m|5m|15m` multi-metric charts, Apple Silicon P/E core clusters, `MemoryComposition` breakdown, collapsible `ProcessTree`, `0.5s|1s|2s|5s` pause/cadence controls, on-demand Deep Process Inspector + guarded `Quit`/`Force Kill`, cooling fan RPM / `ThermalThrottleState` / `fanless_hint` probes, extended NVIDIA & AMD GPU telemetry, presets, and `JSON`/`Markdown` monitor snapshot export.

### Performance

- **4-Tier Dev Cleanup Engine**: Enforce `Permanent` deletion by default for dev cleanup (`--profile dev`, `broomie dev --clean`, `agent-storage --clean`) with explicit `--trash` opt-in, parallel safe directory unlinking, and non-blocking atomic staging drain.

### Fixed

- **macOS Quit & Reopen & Idle CPU**: Repair macOS GUI child daemon teardown / Dock reopen lifecycle and add state fingerprinting + view-scoped polling so idle GUI/daemon CPU stays under `1%`; clean up `README.md`.

## [1.3.0](https://github.com/era-oss/broomie/releases/tag/v1.3.0) - 2026-12-14

### Changed

- Reorganize `broomie-gui` navigation into a **5-Group Sidebar IA** (`14` sections: top anchor `Overview`, 5 named groups `Clean & Storage`, `Apps & Tune`, `Safety & Recovery`, `Monitor & AI`, `App & System`, and pinned `Activity & Logs` footer), keeping `Clean & Storage` and `Safety & Recovery` strictly separate, removing the secondary `hub-section-tabs` row, promoting `Apps & Uninstaller` to a top-level item, adding `16x16` monochrome SVG icons and semantic badges, and aligning `⌘1`–`⌘9` / `⌘Shift+R` / `⌘,` shortcuts, Command Palette entries, and Toolbar breadcrumbs.
- Split `UpdatesAbout` out of `Settings` (`7` tabs) into dedicated `Update` (elevated Release Notes card, SHA-256 verification and 12h cooldown metadata, instant-save `auto_check_updates` switch, auto-check on enter) and `About` (Brand Hero, Copy System Info, safety pillars, license and source repository) views.
- Consolidate Space Lens and Apps & Uninstaller controls into compact overflow/control rows, move Dashboard SVG/PNG export actions into the System Health Score card header, remove duplicate in-view Refresh buttons across views, and reveal row-level `Explain Item` actions on hover in Cleaner.
- Update 7-language (`en`, `vi`, `ja`, `zh-CN`, `de`, `fr`, `es`) localization tables and EN/VI documentation (`README.md`, `docs/architecture.md`, `docs/safety-model.md`, and `docs/vi/`) for the 5-Group Sidebar IA.

### Fixed

- Resolve the `SettingsTab::CleaningVault` translation key (`settings.group.cleaning_vault`), filter `Recovery` sub-tabs cleanly between `Standard` and `Power` modes with an inline `Unlock Power Recovery` prompt, scope the Monitor process sort bar to `Processes`, and scope the `Carver Formats: 79` badge to `Deep Scan`.

## [1.2.3](https://github.com/era-oss/broomie/releases/tag/v1.2.3) - 2026-12-14

### Fixed

- Bound `DiskTreeReady` and `DiskTreeExtrasReady` IPC compaction within the 64 MiB daemon frame limit, downgrade redundant reconnect local-fallback warnings, and widen the Windows daemon readiness timeout (#9).
- Separate pre-mutation vault quota exhaustion from filesystem out-of-space errors, pre-flight planned CoW/copy budgets, raise the default vault budget from 2 GiB to 8 GiB, and handle concurrent transient files cleanly (#9).
- Route unwritable, root-owned, or immutable macOS cleanup targets to explicit elevation plans, classify `trashItemAtURL` denials with Full Disk Access guidance, wire explicit permanent-deletion consent for elevated app uninstalls, and deduplicate diagnostic log echoes (#9).
- Resolve sealed SSV `/` mounts for local APFS snapshots, normalize snapshot directory error paths, and invalidate stale snapshot cache entries on `NotFound` (#9).

### Security

- Embed Broomie's production Minisign release public key (`DEFAULT_RELEASE_MINISIGN_PUBKEY`), publish `sha256.sum.minisig` and `broomie-release-signing-key.minisign.pub`, pair `.minisig` lookups strictly with the selected checksum manifest, and support `broomie-gui-*.msi` fallback for Windows CLI self-updates (#9).

## [1.2.2](https://github.com/era-oss/broomie/releases/tag/v1.2.2) - 2026-12-13

### Fixed

- GUI-only installations can run in daemon mode without a separate `broomie` executable.
- macOS Recovery can browse local APFS snapshots through the correct read-only volume.
- Windows cleanup preserves the entire batch and identifies blocked files when endpoint protection prevents a required snapshot.
- Automatic update checks no longer repeat immediately or report that the app is up to date when GitHub is unreachable.

### CI

- Isolate scanner fixtures and require all three native CI jobs before approving a release from the tested commit.

## [1.2.1](https://github.com/era-oss/broomie/releases/tag/v1.2.1) - 2026-12-11

### Fixed

- **release:** Still package the macOS DMG without a signing certificate ([9b9a8d0](https://github.com/era-oss/broomie/commit/9b9a8d095048fcec6382497d1e82650f27792a79))
- Repair the release artifacts, retired log warnings, and update guidance ([0d95a8a](https://github.com/era-oss/broomie/commit/0d95a8a7324d90361275ba999a739ecb6e163a2e))

### CI

- **release:** Do not fail the publish job when the backfill PR is blocked ([6cccd55](https://github.com/era-oss/broomie/commit/6cccd5546af34b17234f77f17dce30e67508aa31))
- Catch Windows-only breakage and stale lockfiles before they reach a PR ([3e4069d](https://github.com/era-oss/broomie/commit/3e4069d3f4ebd887e20b3bc35f67d030fb668e51))
- **release:** Preflight signing credentials before cutting the tag ([e624014](https://github.com/era-oss/broomie/commit/e6240141ba0c1f666a525ea78a778139ff0eb239))
- Install the Windows target explicitly in the typecheck job ([0558c34](https://github.com/era-oss/broomie/commit/0558c343c698b242dff9579a3e4d30f7f4713218))

### Miscellaneous

- **fuzz:** Sync the fuzz lockfile with the 1.2.0 workspace versions ([50e183b](https://github.com/era-oss/broomie/commit/50e183b4340e2f4c7a9ce2996bdae2f98271150a))
## [1.2.0](https://github.com/era-oss/broomie/releases/tag/v1.2.0) - 2026-12-11

### Added

- **m0:** Core/helper/platform P0 hardening, pure-Rust ureq HTTP client, bplist00 parser, and safety fixes ([821ab28](https://github.com/era-oss/broomie/commit/821ab2833eff0bdb079b4d360634ef8fedf69661))
- **m0:** Migrate secret_hygiene live probe off curl to broomie_platform::http and align allocated-byte tests ([65f1f1e](https://github.com/era-oss/broomie/commit/65f1f1e20b581d4975d37b701d0f810434860382))
- **m1a-storage:** Decompose broomie-storage, complete v12 retention/WAL hygiene, SQL vault expiry, gzip snapshots, and query fixes ([fd8799e](https://github.com/era-oss/broomie/commit/fd8799ea2e3a6d194e10b27ff63479154336b5e1))
- **m1:** Decompose disk_tree, add win hardlinks/alloc ranking, resource cadence, alert sinks, and streaming JunkRadar ([566b9d9](https://github.com/era-oss/broomie/commit/566b9d9e7702a8d02cf074e3195eabb40914446b))
- **platform,helper,i18n:** Implement M1 Wave 1A 3-OS parity, sensors, and shared Language/permissions ([269b847](https://github.com/era-oss/broomie/commit/269b84741c5bdf8f77bea8045c0dc20ebd65f3c1))
- **cli:** M1C parity, global flags, semantic exit codes, NDJSON attach, and inline unlock ([850705c](https://github.com/era-oss/broomie/commit/850705c25701e487fe017379e917f2a392387ec2))
- **i18n:** Modularize tables, add tr_plural & formatters, OS locale detect, CLI --lang wiring ([ec1a3ba](https://github.com/era-oss/broomie/commit/ec1a3ba6a1ca8a9561abc7a5e247683c8fd0dfb2))
- **gui,i18n:** Migrate GUI views, state, and plurals to broomie-i18n ([15bd393](https://github.com/era-oss/broomie/commit/15bd3931dc754224b82fda309399219185305f5b))
- **cli,i18n:** Localize all CLI commands for EN/VI and add m2_cli_i18n tests ([886deff](https://github.com/era-oss/broomie/commit/886deff3d060ee8fa5377672729acf1c3992af78))
- **i18n:** Migrate TUI strings, plurals, and locale formatters (EN/VI) ([6fa140f](https://github.com/era-oss/broomie/commit/6fa140fbbf69b1188e57adf8405e3a4d32d9d8d1))
- **i18n,gui:** Convert remaining plural strings, prune dead keys, add M2 regression tests ([b9076f3](https://github.com/era-oss/broomie/commit/b9076f3f1455e4d4ae53cd5a6c840754a73cd32c))
- **platform,skills:** Add redirect host pinning, Ed25519/Minisign crypto, and cross-harness SKILL.md ([a1fefaf](https://github.com/era-oss/broomie/commit/a1fefaf5df0596265b9e20b73ca6a0fa1d5637dd))
- **storage,recovery:** Add v13 BLAKE3 audit ledger chain and 4-backend pre-mutation snapshots ([a7b9905](https://github.com/era-oss/broomie/commit/a7b9905e90a80c507f7cdc8ca1575d363ab289ee))
- **m3:** Add hardware-aware AI model hub, GGUF VRAM advisor, CoW dedupe, backup auditor, and agent quota guard ([371f69e](https://github.com/era-oss/broomie/commit/371f69edfe9b7b4e4f5a7bdb5df360446e6a1fe4))
- **core:** Implement Milestone M3 orchestration, BYOK LLM, PreMutationGuard, and Rust updater trampoline ([8d17b97](https://github.com/era-oss/broomie/commit/8d17b9785b63b9cb50c609e86654eb9de2e49dc5))
- **cli:** Implement M3 Wave 3C CLI surfaces, BYOK LLM config, skill installer, and updater trampoline ([83954c0](https://github.com/era-oss/broomie/commit/83954c07d3cec39ec070f8dac875bf73e0c84c71))
- **mcp:** Upgrade broomie-mcp to 2025-06-18 spec, resources, prompts & 54 read-only tools ([72995f8](https://github.com/era-oss/broomie/commit/72995f860def0b253dd3d0cc6950df08f8823a11))
- **m3c:** Add GUI/TUI self-update trampoline, BYOK LLM settings, and Track A/B surfaces ([2e84364](https://github.com/era-oss/broomie/commit/2e84364fc4195b634b9bc276ef8eca2227dba917))
- **m4a:** Add Rule Schema v2, Ed25519 community pack verifier, and gaming/creative/nix/homelab cleaners ([1ed9094](https://github.com/era-oss/broomie/commit/1ed909405b6364c7be7609902c9baeb1587b7245))
- **monitor:** Add disk-exhaustion forecasting, ZFS/Btrfs pool care, auth Prometheus, OTLP/HTTP, and Grafana dashboard ([a7da672](https://github.com/era-oss/broomie/commit/a7da6723a218bb89bd0c38f329878bbac3a522c1))
- **analyzer:** Add 3-OS volume reconciler parity, ncdu 2.6+ CBOR import, and zero-port fleet mode ([6c8f7f7](https://github.com/era-oss/broomie/commit/6c8f7f7e63aeb547c6e3291291a3d5b7b2bf5fd8))
- **m4a:** Merge Track C/D engine packs (Rule v2, Forecast, Pool Care, 3-OS Space Lens, Fleet) ([aaa7e3f](https://github.com/era-oss/broomie/commit/aaa7e3f3540ddec552252bab75061da5ff5eea83))
- **m4b:** Implement Track C/D orchestration, policy-code, ci-clean, and daemon Prometheus/OTLP ([fe47828](https://github.com/era-oss/broomie/commit/fe4782825ace4cc86e102c7ce94ce8a65faf9ce2))
- **m4c:** Add Track C/D CLI commands, 5 read-only MCP tools, broomie://forecast, i18n, and docs ([b2cc201](https://github.com/era-oss/broomie/commit/b2cc2012a3750e1347f6d4435a5451042da6ea95))
- **m4c:** Add TUI & GUI surfaces for Forecast, Pool Care, Fleet, 3-OS Space Lens, and Nix GC Roots ([0f4dde0](https://github.com/era-oss/broomie/commit/0f4dde04c9e7bed81e2e10c75d26b5b465fede66))
- **recovery:** Implement v1.2.0 Stage-D O_RDONLY deep recovery engines ([dc45bcc](https://github.com/era-oss/broomie/commit/dc45bccc9d74bc2cf2fafab9b4e211fc559f68d0))
- **m5a:** Add Ed25519 proposals, Two-Tier policy envelopes, and Streamable HTTP MCP ([360066c](https://github.com/era-oss/broomie/commit/360066c1bd9811483da442b8febdfdef9f889eee))
- **ui:** Add font scaling, reduced motion toggle, and SVG/PNG snapshot export ([5e444ea](https://github.com/era-oss/broomie/commit/5e444ea561b7c18822df5959d8184a942153498d))
- **m5a:** Merge Stage-D recovery, Ed25519 Policy Envelopes, Streamable HTTP MCP, and UI polish ([64e006a](https://github.com/era-oss/broomie/commit/64e006a783b3e94aa9f1ba44e230fe4a310f4ca3))
- **m5b:** Add Policy Envelope GUI/TUI views and 7-language i18n infrastructure ([1e2f214](https://github.com/era-oss/broomie/commit/1e2f214a19793183cbf66818d0dea45e06d5a606))
- **i18n:** Add complete Japanese (ja) localization tables (6,626 standard + 489 plural) ([4841d37](https://github.com/era-oss/broomie/commit/4841d378d5d266283d99ec85fc6088a8c7d9a686))
- **i18n:** Add full Simplified Chinese (zh-CN) locale tables ([7449344](https://github.com/era-oss/broomie/commit/744934417028615909beb2d6d8f93f27203e5c86))
- **i18n:** Add full German (de) standard and plural locale tables ([97d982a](https://github.com/era-oss/broomie/commit/97d982a469767b2af1427c56e9b7a231792c301e))
- **m5c:** Merge 5-language (ja, zh-CN, de, fr, es) localization tables ([b428ead](https://github.com/era-oss/broomie/commit/b428ead0b79ded6c8060226dde5ae39738647556))
- **m5c:** Enforce 7-language i18n parity and complete v1.2.0 release gate ([f3e4dd7](https://github.com/era-oss/broomie/commit/f3e4dd7217221cbddd5cf3e1bd5962fbdd89cb53))
- **i18n:** Localize permission labels and agent/insight hints into all 7 languages ([5cb12b3](https://github.com/era-oss/broomie/commit/5cb12b3515c827fea2fb998710ba7833acc27f2f))

### Fixed

- **engines:** Resolve M0 P0 cleaner, analyzer, recovery, and monitor issues ([4f45b52](https://github.com/era-oss/broomie/commit/4f45b526afe2fcc4890b09b56d343bf7332fb21d))
- **m0:** Resolve CLI, TUI, GUI, and MCP P0 bugs with regression tests ([6e07f0f](https://github.com/era-oss/broomie/commit/6e07f0feac74e41b250000d43195872628ecdc00))
- **m0:** Switch secret_run SIGINT to SignalKind::SigInt and confine ureq antiscope guard to broomie-platform ([303c4c9](https://github.com/era-oss/broomie/commit/303c4c906285946ccd0dc320a98e0b8d9467ac6e))
- **m1a:** Bump expected LATEST_SCHEMA_VERSION to 12 in challenger_v10_backend_probes ([185725e](https://github.com/era-oss/broomie/commit/185725e8eb92ea85ac4fdd75e230ae72c04263f0))
- **cleaners:** Guard UTF-8 char boundaries in cleanerml prefix checks ([348a48c](https://github.com/era-oss/broomie/commit/348a48c70b214176e58fd6988631deebb4ed9bc4))
- **deps:** Bump yanked serde trio and make broomie-core tests self-sufficient ([58eb659](https://github.com/era-oss/broomie/commit/58eb65914349bdb75017e966935b6e68cc89f0b0))
- **ci:** Make a skipped gate distinguishable from a passed one ([dcbe51c](https://github.com/era-oss/broomie/commit/dcbe51c6543babdfd72285751f81b23a8f6c1d79))
- **recovery:** Skip clean targets that vanished before the pre-mutation snapshot ([b3e9d16](https://github.com/era-oss/broomie/commit/b3e9d169b9c0b8f30ccc88ab0974dac9378178da))
- **mcp:** Evict the least recently used HTTP session ([c4a12dd](https://github.com/era-oss/broomie/commit/c4a12dd2485c029920592fd1d63129e80571a350))
- **i18n:** Honour the rest of a POSIX LANGUAGE preference list ([391609b](https://github.com/era-oss/broomie/commit/391609ba832f120782617fd84cb978f708299041))
- **ci:** Repair the macOS export, the deb build-deps, and the X11 smoke library ([1d0dc52](https://github.com/era-oss/broomie/commit/1d0dc520c5acf163e3110d6ef0382b6c6ff9a464))
- **ci:** Repair the pre-existing Windows and macOS clippy/compile breakage ([bff1dea](https://github.com/era-oss/broomie/commit/bff1dea3632c1b25d2e7d88ea16e5bf5e92f62a5))
- **packaging:** Stop specifying the debhelper compat level twice ([d7be754](https://github.com/era-oss/broomie/commit/d7be7543b68008c97198be09fe8653b9fb253d23))
- **ci:** Finish repairing the Windows-only analyzer build ([205117a](https://github.com/era-oss/broomie/commit/205117a546b4ff8b640539d103e551a639935b45))
- **ci:** Clear the last Windows-only clippy and visibility errors ([ce3620e](https://github.com/era-oss/broomie/commit/ce3620ed04e8a1860280469db99782f4fbe1c609))
- **ci:** Drop the unused macOS walker imports that only compiled on some targets ([b1414b2](https://github.com/era-oss/broomie/commit/b1414b2af7edf434bd68e5b875ce6b59db5eff87))
- **ci:** Resolve the remaining macOS-only unused imports and needless bool ([b29e714](https://github.com/era-oss/broomie/commit/b29e714abe61cf43a4ec0df652c170aa08f6b1df))
- **ci:** Supply the macOS elevation runner import and gate unix-only test imports ([6907e09](https://github.com/era-oss/broomie/commit/6907e09e2a276010ee8e9bec5ad5aabb19d6564d))
- **ci:** Fix the macOS borrow conflict in the handoff swap and a dead import ([0dfd26f](https://github.com/era-oss/broomie/commit/0dfd26f35063af1cc44f5881236fc29cbe081068))
- **ci:** Widen the nested-symlink validator and gate a unix-only test import ([15a8e84](https://github.com/era-oss/broomie/commit/15a8e84c533b75e2178aadb3a3baeba6be9b9c93))
- **packaging:** Drop the unsupported --no-start from dh_installsystemduser ([b423665](https://github.com/era-oss/broomie/commit/b423665af845ec709e0b2ba143a933b4494f82b3))
- **ci:** Drop the needless return in the macOS process-owner check ([fcd3631](https://github.com/era-oss/broomie/commit/fcd3631320c5d8f4a0d613125c87d9daa2ba5c35))
- **ci:** Honour CARGO_TARGET_DIR in the rpm spec and gate the GUI Path import ([184ef9f](https://github.com/era-oss/broomie/commit/184ef9f68f76f322d41756205f526c88c305ce28))
- **ci:** Keep the smoke cleanup non-fatal and fix the cross-platform dead-code gate ([24cb084](https://github.com/era-oss/broomie/commit/24cb084d49bdc5b74e4e53ca9ff7039cd05264ec))
- **ci:** Scope the FFI-coverage test imports and handle to unix ([17fa1ec](https://github.com/era-oss/broomie/commit/17fa1ecc53540109a6f5ab8fcb46270fefbc202d))
- **ci:** Build the release binaries once for both packaging smoke routes ([1bac29f](https://github.com/era-oss/broomie/commit/1bac29f52038e3b0cc675158e49a8f1a231d0092))
- **ci:** Create the shared cargo target symlink once ([fc70f45](https://github.com/era-oss/broomie/commit/fc70f459a0e7101a2faec41851b24877ec5389d1))
- **mcp,analyzer:** Stop macOS firmlinks from looking like protected roots ([cf96d0f](https://github.com/era-oss/broomie/commit/cf96d0f52075d03385968cdd996c8e61eea264b2))
- **ci:** Gate the proposal disk-inspection test to unix ([1e06706](https://github.com/era-oss/broomie/commit/1e067061eb7be38f8ff397d3f8b840ccc56ef9ca))
- **packaging:** Let debian/rules reuse an external cargo target dir ([ae0ad69](https://github.com/era-oss/broomie/commit/ae0ad695f71550063ed92b06e76620ed413168dd))
- **tests:** Make three macOS-only failures platform-neutral ([76e0d6e](https://github.com/era-oss/broomie/commit/76e0d6e3e008d724e3f2dc0c6e973187054a5029))
- **ci:** Gate the second unix-only proposal test ([02de52e](https://github.com/era-oss/broomie/commit/02de52e0f86b284e0ab3aaba6f4e46b2e8a34e32))
- **ci:** Give the packaging smoke enough time for two release builds ([255c198](https://github.com/era-oss/broomie/commit/255c1984df997c6b0241596e58f8e86a32902de9))
- **packaging:** Skip the empty debuginfo subpackage in the rpm spec ([98ea7bc](https://github.com/era-oss/broomie/commit/98ea7bc49a687b535eaa2e4a329ce3586485d874))
- **tests:** Make the suite run on Windows ([3ab8456](https://github.com/era-oss/broomie/commit/3ab84566c9f42e1a4131f4c0224cdb130887bc0b))
- **tests:** Match the event vector in the Windows export arm ([89f7c65](https://github.com/era-oss/broomie/commit/89f7c65a630d93d46cb1ea6430339c9894584033))
- Close the remaining Windows-only test and transport failures ([a65161b](https://github.com/era-oss/broomie/commit/a65161b912f25a806e63a80506a7bc07275bd34c))
- **release:** Gate unsigned fallback behind BROOMIE_SIGNING_POLICY ([151e38a](https://github.com/era-oss/broomie/commit/151e38aaf4e4e17e6fa13f8a5b0e817d6cbd9535))

### Changed

- **core,mcp:** Complete M1 Wave 1B architecture refactor, MCP isolation, hardening & headless alerts ([8a11f20](https://github.com/era-oss/broomie/commit/8a11f20e106bb43d026f7edcb652ac954e7d402b))
- **tui:** Decompose god-modules, share ui_model/permissions, interactive panes & NO_COLOR ([49cab70](https://github.com/era-oss/broomie/commit/49cab70ecf1c5e54037b58418046dc4f876d0bfe))
- **gui:** Decompose god modules, adopt ui_model/ProbeSystemPermissions, add tray notifications, pagination, LRU/Arc caching, and full a11y labels ([2426dfa](https://github.com/era-oss/broomie/commit/2426dfa2498ec6a6e427da7e9322c4166dbd75c2))

### Documentation

- Correct the MCP tool count to 60 and drop stale v1.0.0 claims ([93f05cc](https://github.com/era-oss/broomie/commit/93f05cc10c15ec3c31d308c32ee88684e2ac5ef7))

### CI

- Harden M2 workflows, signing/SBOM/SLSA, 3-OS packages, governance & VI docs ([9c5f849](https://github.com/era-oss/broomie/commit/9c5f849b62f31d7d50e93891104e2a64571e9a6d))
- **hooks:** Make commit and push run every CI gate ([5f52669](https://github.com/era-oss/broomie/commit/5f52669e386a6ccaafcee14b8affe6ecab291cb9))
- Bootstrap unzip on the Windows runner before installing tools ([4ff597a](https://github.com/era-oss/broomie/commit/4ff597afea82c911f79b3ef2d6fddbfe0e3f9415))
- Raise the check-job timeout to cover Windows ([0e43b88](https://github.com/era-oss/broomie/commit/0e43b88cb7d4363a61d6ffde0fdbdf859753e62b))
- Install unzip from Chocolatey on the Windows runner ([32e8d66](https://github.com/era-oss/broomie/commit/32e8d667c32151399d744dd428e52628467a0362))

### Testing

- **m1a-storage:** Allow worker auto-flush race in process_write_batcher shutdown check ([2219c2b](https://github.com/era-oss/broomie/commit/2219c2bf9b6a60cc483d313f10c5c88346b93605))
- **m2:** Add cargo-fuzz harnesses, proptest suites, E2E/PTY/FFI tests, and pin MSRV 1.100 ([2cd7bea](https://github.com/era-oss/broomie/commit/2cd7bea579b170114536fdeee3556e073a822815))

### Miscellaneous

- **m1a:** Refresh Cargo.lock for broomie-i18n -> broomie-platform dependency ([ef3fe48](https://github.com/era-oss/broomie/commit/ef3fe483ba207ba513365169c5fff2b781a94832))
- **m2:** Integrate CI/packaging/docs and fuzz/proptest/MSRV branches with glue updates ([066b316](https://github.com/era-oss/broomie/commit/066b316e1083a98d8e21436c4574f7802bc8ec26))
- **m2:** Refresh Cargo.lock for broomie-i18n chrono and regenerate broomie.1 manpage ([30650b3](https://github.com/era-oss/broomie/commit/30650b370be874943301995af338cfca8a656e50))
- **fuzz:** Sync fuzz/Cargo.lock after removing unused broomie-recovery/thiserror ([76742d5](https://github.com/era-oss/broomie/commit/76742d57d67347f054dbcdd5aee0f4267a891426))
- **m3a:** Sync Cargo.lock, fuzz/Cargo.lock, and v13 schema assertion ([251877b](https://github.com/era-oss/broomie/commit/251877b130882a5f424af5beb1c6b4ab96e1fdbd))
- **m3a:** Wire new M3A enum variants and backup_readiness in gui/tui ([5644163](https://github.com/era-oss/broomie/commit/56441634cd842d30f1d753c6fea95b754e783d09))

### I18n

- **fr:** Populate full French standard and plural locale tables ([8d0d4de](https://github.com/era-oss/broomie/commit/8d0d4de3695dcb49929841f253a6a1d97b001f85))
- **es:** Populate full Spanish localization tables (6,626 standard + 489 plural) ([ae47664](https://github.com/era-oss/broomie/commit/ae476648090a3bbd0e906b63c84cda5af7e027fe))

### Merge

- **m0:** Land m0-core-http (821ab28) ([1d2112c](https://github.com/era-oss/broomie/commit/1d2112c423fb139d29b595811e2bcd1f8d64b91a))
- **m0:** Land m0-engines (4f45b52) ([300d841](https://github.com/era-oss/broomie/commit/300d84106217d1760b1e106559fcfce14e0197c1))
- **m0:** Land m0-interfaces (6e07f0f) ([36c0b34](https://github.com/era-oss/broomie/commit/36c0b343dffd7eef6ea3a3e64450f2e0a3d915ea))
- **m1a:** Land m1a-storage (fd8799e) ([057aea4](https://github.com/era-oss/broomie/commit/057aea41788860d8dae43a8715f173c4620b6c7c))
- **m1a:** Land m1a-analyzer-monitor (566b9d9) ([0fc1809](https://github.com/era-oss/broomie/commit/0fc18097f7518effb417691b6710870c7b73ee88))
- **m1a:** Land m1a-platform-3os (269b847) ([c2bc7ca](https://github.com/era-oss/broomie/commit/c2bc7ca0b220e518f187085f0f5591531d40f61a))
## [1.1.0](https://github.com/era-oss/broomie/releases/tag/v1.1.0) - 2026-12-08

### Added

- **workspace:** Overhaul GUI/TUI UX, macOS signing, elevated safety, and deps ([cf890c4](https://github.com/era-oss/broomie/commit/cf890c4eb4a4204d461705448b7766e7e74ab8bd))

### Fixed

- **core,cleaners:** Fix macOS dmg/signing checks, codex tmp symlink safety, and persisted log parsing ([15e1bb5](https://github.com/era-oss/broomie/commit/15e1bb5ed90c47b5e8e3e4e6560f68e8d04ca6d9))
- **core,cleaners,gui:** Handle mise shim Go modcache cleanup safely and fix macOS clippy ([917ae37](https://github.com/era-oss/broomie/commit/917ae3729db433e909c924f714fdfc0aade95c4a))
## [1.0.0](https://github.com/era-oss/broomie/releases/tag/v1.0.0) - 2026-12-07

### Fixed

- **ci:** Resolve Windows and macOS clippy lints in platform, helper, and monitor ([a64ffb7](https://github.com/era-oss/broomie/commit/a64ffb7c971cdae0378536cb7e10d0cce5671bec))
- **ci:** Resolve remaining Windows and macOS clippy lints across cleaners, analyzer, and monitor ([34d360f](https://github.com/era-oss/broomie/commit/34d360f2d36e33009e80021117f5ee06956da046))
- **ci:** Fix MIB_TCP6ROW initializer on Windows and lock_report binding on macOS ([8365ff8](https://github.com/era-oss/broomie/commit/8365ff8478f7fe5ac6130a11bd45da9bca2d0e81))
- **ci:** Resolve remaining Windows cfg(unix) clippy lints in core and recovery ([af8245f](https://github.com/era-oss/broomie/commit/af8245f41790a2fb516cb191d74d16550838199f))
- **ci:** Resolve macOS APFS path and single-disk parity issues ([ea88d0b](https://github.com/era-oss/broomie/commit/ea88d0b077fad6ada8f124b43335038b11d15040))
- **ci:** Ungate cross-platform check_destination import in challenger_v14_recovery_probes ([b280099](https://github.com/era-oss/broomie/commit/b280099e7000f31cc2f33f460d77848c2111d55f))
- **ci:** Canonicalize existing prefix of uncreated ephemeral cache roots ([c0d7297](https://github.com/era-oss/broomie/commit/c0d7297e21482caa7926b25945cb7300206ec912))
- **ci:** Gate unix-only test imports under cfg(unix) for Windows clippy ([65ffbe5](https://github.com/era-oss/broomie/commit/65ffbe58b74f3c7a10f9933d72c150de449f6c5f))
- **ci:** Differentiate debug vs release tray popover render budgets ([6872d9e](https://github.com/era-oss/broomie/commit/6872d9ebdf64a5f753a483440159b76e2210bdfc))
- **cleaners:** Fall back to serial walk on jwalk rayon busy timeouts ([eb25729](https://github.com/era-oss/broomie/commit/eb25729db9fd8a902e48514e78aa90191935d972))
- **ci:** Remove trailing return in windows cfg block in port_expansions ([69fe32b](https://github.com/era-oss/broomie/commit/69fe32bd25ab4978675d2b0bdeeae98b810a632f))
- **ci:** Gate unix-only test helpers and imports for Windows clippy ([5ec3f19](https://github.com/era-oss/broomie/commit/5ec3f19b59333b462a36416dbe393e8a276f68d1))
- **ci:** Make wipe-free cancellation deterministic and raise bundle probe timeout ([802e696](https://github.com/era-oss/broomie/commit/802e69632240abc54e480a2aca714a1b5a513f83))
- **ci:** Fix Windows Clippy unused imports in main_tests and TempDir type in v14_core_and_safety_tests ([e3c0ee9](https://github.com/era-oss/broomie/commit/e3c0ee9b39e913686a9c7a781a6dd99089c1eda9))
- **monitor:** Verify live OS PID identity on macOS ProBalance and isolate synthetic test PIDs ([4f13104](https://github.com/era-oss/broomie/commit/4f13104338915a000b9d92b6313ddc4098d41b82))
- **ci:** Eliminate cfg-only unused_mut in Windows security and safety tests ([38117b0](https://github.com/era-oss/broomie/commit/38117b0a63c9a8eeabb5903c865d4b5d3965b853))
- **platform:** Add proc_pidpath identity fallback and align probalance test expectations ([9784601](https://github.com/era-oss/broomie/commit/97846013af30b244c18f29859a40549701c5812b))
- **ci:** Use imported SafetyError in v0_11_0_core for Windows clippy ([f0df01b](https://github.com/era-oss/broomie/commit/f0df01b89a997d7875b20228fcbbbe6186084521))
- **windows:** Resolve MSVC stack limit and cross-platform test compatibility ([ff61788](https://github.com/era-oss/broomie/commit/ff61788dd0eb23518dd0c0101fb67f547830168d))
- **windows:** Query fallback compressed size, enlarge layout thread stack, and avoid admin DISM in daemon test ([648fd7d](https://github.com/era-oss/broomie/commit/648fd7d0c89a7877af3c61421d6d5294be273ee2))

### CI

- Raise matrix job timeout from 35 to 55 minutes for Windows test and cache saving ([c15dd1d](https://github.com/era-oss/broomie/commit/c15dd1dfc2d32bcaf1c705df3dab184f6c3afe0e))

### Testing

- **platform:** Cover live_process_name_matches across all OS targets ([d2894e1](https://github.com/era-oss/broomie/commit/d2894e11bb9355c1a39a3403adf895ba900c1ba2))
- **core:** Allow v14 SmartFailureTransitionAlert before health and SMART events ([5c654a2](https://github.com/era-oss/broomie/commit/5c654a277468c4339b12f7f8b57c9a6fa4c0fe8e))
- **monitor:** Tolerate debug-mode shared-runner jitter in 500MiB usage test ([c4cdb52](https://github.com/era-oss/broomie/commit/c4cdb527aa6174e76325c5b9c87f998c681c4e0f))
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

