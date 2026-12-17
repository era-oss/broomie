# Release Benchmarks & Cross-OS Verification Matrix (`v1.6.1`)

Broomie verifies performance budgets with a deterministic `--release --offline --locked` benchmark runner and validates cross-OS behavior through pure cross-OS parser tests plus a 3-OS native GitHub Actions CI matrix.

---

## 1. Running the Canonical `--release` Benchmark Suite

Run all 9 canonical `--release` performance gates offline and generate reproducible Markdown + JSON reports:

```bash
bash scripts/bench/run_v100_benchmarks.sh
```

The runner:
1. Executes all 9 benchmark targets with `cargo test --release --offline --locked ... -- --nocapture`.
2. Records wall-clock latency (`wall_ms`), peak child resident memory (`max_rss_kb`), and structured metric highlights per target.
3. Writes reproducible artifacts to:
   - `target/bench-results/v1.0.0-benchmark-report.md`
   - `target/bench-results/v1.0.0-benchmark-report.json`
   - `target/bench-results/<bench_id>.log`
4. Exits non-zero if any `--release` SLA fails.

---

## 2. The 9 Canonical `--release` Benchmark Gates

| # | Bench ID | Crate & Test Target | Release SLA |
|---:|:---|:---|:---|
| 1 | `safety_guard_50k` | `broomie-core` (`safety_guard` — `safety_guard_50k_file_deletion_achieves_at_least_5x_speedup_vs_canonicalize_double_walk`) | **`>= 5.0x` speedup** deleting 50,000 files vs per-child `canonicalize()` + double-walk baseline. |
| 2 | `carver_throughput` | `broomie-recovery` (`v10_recovery_tests` — `carver_simd_double_buffered_throughput_exceeds_4x_scalar_baseline`) | **`>= 4.0x` speedup** scanning a 24 MiB multi-format image with double-buffered Aho-Corasick/SIMD prefiltering vs scalar baseline. |
| 3 | `gui_5k_table` | `broomie-gui` (`--features rune-ui`, `perf_60fps_tests`) | **`>= 60 fps` (`< 16.6 ms` frame)** across six 5,000-row virtualized tables + **`< 16.0 ms`** clean tab switch across all 12 `GuiSection`s. |
| 4 | `space_lens_100k` | `broomie-gui` (`--features rune-ui`, `v11_space_lens_perf_tests`) | **`>= 60 fps` (`< 16.6 ms` frame)** on a 100,101-node `DiskTreeNode` fixture across all 4 `SpaceLensViewMode`s (`Treemap`, `Sunburst`, `MillerColumns`, `FlatFiles`), plus 5s irreversible countdown & Media Dupes 2.0 checks. |
| 5 | `tray_popover` | `broomie-gui` (`--features rune-ui`, `v13_tray_popover_tests`) | **`< 80 ms`** cold & warm prewarmed Tray Popover render in both EN and VI, plus **`< 1%` idle CPU** via `TrayOverlayFingerprint` skip logic and 15s Screen Clean checks. |
| 6 | `tui_viewport` | `broomie-tui` (`viewport_windowing_bench`) | **`< 2 ms` per draw** on 5,000-entry Disk & Cleaner viewports with active throbber ticks (`compute_viewport_window`). |
| 7 | `agent_ccusage` | `broomie-monitor` (`v12_usage_perf`) | **`< 50 ms`** incremental 4 KiB append refresh and **`< 5 ms`** stat-only cache hit on a **505+ MiB** JSONL session log. |
| 8 | `analyzer_dedupe_scan` | `broomie-analyzer` (`v100_dedupe_and_scan_bench`) | Over 10,500 files (800 exact duplicate clusters + 400 4 KiB-prefix collision near-dupes + 2,100 unique): `scan_disk_tree` **`<= 5,000 ms` & `>= 2,000 files/sec`**; 2-phase BLAKE3 `find_duplicates` **`<= 8,000 ms` & `>= 10.0 MB/s`** with `0` false-positive groups. |
| 9 | `recovery_corpus` | `broomie-recovery` (`v14_recovery_corpus`) | End-to-end `O_RDONLY` (`0o444` + pre/post SHA-256 & `mtime`) corpus across 6 filesystems (NTFS, ext4 HTree/JBD2, HFS+, APFS, Btrfs, XFS), 3 encrypted containers (LUKS2, BitLocker, FileVault), degraded RAID-5/6/`mdadm` v1.2/SHR/RAID-10, and ACR H.264/HEVC stitching. |

> **Debug vs Release Guards:** Under `cargo test` (debug `opt-level = 0`), benchmark tests enforce generous debug ceilings so developer inner-loop test runs never flake, while strict SLAs are enforced under `#[cfg(not(debug_assertions))]` via `scripts/bench/run_v100_benchmarks.sh`.

---

## 3. Cross-OS Parser & CI Verification Matrix

### Pure Cross-OS Parsers Executed Natively on Linux (and All OSes)

Broomie isolates OS-format parsers into pure-Rust modules with zero OS-syscall requirements so they execute natively on Linux CI and local developer workstations regardless of host OS:

| Domain | Pure Parsers Verified Cross-Platform |
| :--- | :--- |
| **Filesystems & Containers** | NTFS `$MFT`/`$Bitmap`, FAT12/16/32, exFAT, ext2/3/4 (HTree + JBD2), HFS+/HFSX Catalog B-tree, APFS (`NXSB`/`APSB`), Btrfs (`_BHRfS_M`), XFS (`XFSB`), LUKS2, BitLocker, FileVault, `mdadm` v1.2, Synology SHR, ISOBMFF/MP4 + H.264/HEVC NALUs |
| **Windows Artifacts** | `Winapp2.ini` transpiler/linter, `.reg`/MSI/PowerShell parsers, `tracert` & `netsh wlan` parsers, Windows `$I`/`$R` Recycle Bin v1+v2 parsers, SDDL builder |
| **macOS Artifacts** | `tmutil`, `diskutil`, `ioreg`, `nettop`, `airport`, `launchd` plist, APFS firmlinks, `.DS_Store` (`Bud1`) parsers |
| **Linux Artifacts** | `statx`, `/proc/stat`, `/proc/swaps`, `/proc/net/tcp`, `/proc/net/arp`, `ip neigh`, `iw link`, `nmcli`, `btrfs`/`snapper`, `systemd` unit parsers |
| **Network & Supply Chain** | Native Linux `NETLINK_SOCK_DIAG` (IPv4/IPv6 TCP + UDP), MaxMind `.mmdb` GeoIP/ASN, `services_ports.tsv` (6,000+ rows), Synthetic Flow-Summary `libpcap` `.pcap` reader/writer, `paris-traceroute`/`mtr` (`SingleHopTcpFallback`), `BNSRLB01` NSRL Bloom filter, `.bqv` ChaCha20-Poly1305 AEAD, `ccusage` JSONL |

### Full Native 3-OS CI Matrix (`.github/workflows/ci.yml`)

GitHub Actions runs full native compilation, `clippy --all-targets -- -D warnings`, headless GUI (`--no-default-features`), and `cargo nextest run --workspace --locked --profile ci` on:

- **`ubuntu-latest`** (plus `cargo deny check`, `typos`, and `cargo-dist` dual CLI+GUI plan validation)
- **`macos-15`** (native CoreFoundation / DiskArbitration / IOKit / Security / Apple Silicon telemetry)
- **`windows-latest`** (native Win32 FFI, NTFS `$MFT`, Named Pipe SDDL, CredReadW, Windows Service & WiX MSI validation)

> **Why Cross-Target `cargo check` on Offline Linux Requires Online Target Crates:** Running `cargo check --target x86_64-pc-windows-msvc` or `--target aarch64-apple-darwin` from an offline Linux host requires target-specific sys crates (such as `anstyle-wincon`, `ntapi`, `winresource`, `core-foundation-sys`) to have been pre-fetched into the Cargo cache for those target triples. On offline Linux hosts, `scripts/audit/supply_chain_audit.sh` scopes `cargo deny` with `--target x86_64-unknown-linux-gnu` while native Windows and macOS compilation is verified directly in the 3-OS CI matrix.

## Related Guides

- **English**: [Architecture](architecture.md) · [Safety Model](safety-model.md) · [Pro Data Recovery & Homelab Guide](recovery-and-homelab-guide.md)
- **Tiếng Việt**: [Tổng quan](vi/README.md) · [Benchmark & Ma trận Kiểm chứng](vi/benchmarks.md) · [Kiến trúc](vi/architecture.md)
