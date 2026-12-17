# Benchmark Phát hành & Ma trận Kiểm chứng Đa Hệ điều hành (`v1.6.1`)

Broomie kiểm chứng ngân sách hiệu năng bằng trình chạy benchmark xác định `--release --offline --locked`, đồng thời xác thực hành vi đa nền tảng thông qua các bài kiểm thử phân tích định dạng thuần Rust chạy trực tiếp trên mọi hệ điều hành và ma trận CI bản địa 3 hệ điều hành trên GitHub Actions.

---

## 1. Chạy Bộ Benchmark `--release` Chuẩn

Chạy toàn bộ 9 cổng hiệu năng `--release` chuẩn ở chế độ ngoại tuyến và sinh báo cáo Markdown + JSON có thể tái lập:

```bash
bash scripts/bench/run_v100_benchmarks.sh
```

Trình chạy thực hiện các bước sau:
1. Thực thi tất cả 9 mục tiêu benchmark bằng `cargo test --release --offline --locked ... -- --nocapture`.
2. Ghi nhận độ trễ thực tế (`wall_ms`), mức bộ nhớ cư trú đỉnh của tiến trình con (`max_rss_kb`), và các chỉ số nổi bật có cấu trúc cho từng mục tiêu.
3. Ghi các tệp báo cáo tái lập tại:
   - `target/bench-results/v1.0.0-benchmark-report.md`
   - `target/bench-results/v1.0.0-benchmark-report.json`
   - `target/bench-results/<bench_id>.log`
4. Thoát với mã khác `0` nếu bất kỳ SLA `--release` nào không đạt.

---

## 2. 9 Cổng Benchmark `--release` Chuẩn

| # | Mã Bench | Crate & Mục tiêu Kiểm thử | SLA Bản `--release` |
|---:|:---|:---|:---|
| 1 | `safety_guard_50k` | `broomie-core` (`safety_guard` — `safety_guard_50k_file_deletion_achieves_at_least_5x_speedup_vs_canonicalize_double_walk`) | **Tăng tốc `>= 5.0x`** khi xóa 50.000 tệp so với chuẩn đối sánh `canonicalize()` từng nút + duyệt hai lượt. |
| 2 | `carver_throughput` | `broomie-recovery` (`v10_recovery_tests` — `carver_simd_double_buffered_throughput_exceeds_4x_scalar_baseline`) | **Tăng tốc `>= 4.0x`** khi quét ảnh đĩa 24 MiB đa định dạng bằng bộ lọc trước Aho-Corasick/SIMD đệm kép so với đường cơ sở vô hướng. |
| 3 | `gui_5k_table` | `broomie-gui` (`--features rune-ui`, `perf_60fps_tests`) | **`>= 60 fps` (`< 16.6 ms`/khung)** trên 6 bảng ảo hóa 5.000 dòng + chuyển tab mượt **`< 16.0 ms`** qua tất cả 12 `GuiSection`. |
| 4 | `space_lens_100k` | `broomie-gui` (`--features rune-ui`, `v11_space_lens_perf_tests`) | **`>= 60 fps` (`< 16.6 ms`/khung)** trên cây mẫu `DiskTreeNode` 100.101 nút ở cả 4 chế độ `SpaceLensViewMode` (`Treemap`, `Sunburst`, `MillerColumns`, `FlatFiles`), kèm đếm ngược không hoàn tác 5 giây và kiểm tra Media Dupes 2.0. |
| 5 | `tray_popover` | `broomie-gui` (`--features rune-ui`, `v13_tray_popover_tests`) | **`< 80 ms`** cho lượt dựng Tray Popover nguội và ấm ở cả EN và VI, cộng **`< 1%` CPU rỗi** nhờ cơ chế bỏ qua theo dấu vân tay `TrayOverlayFingerprint` và kiểm tra chế độ Lau màn hình 15s. |
| 6 | `tui_viewport` | `broomie-tui` (`viewport_windowing_bench`) | **`< 2 ms` mỗi lượt vẽ** trên khung nhìn Disk & Cleaner 5.000 mục có nhịp spinner đang chạy (`compute_viewport_window`). |
| 7 | `agent_ccusage` | `broomie-monitor` (`v12_usage_perf`) | **`< 50 ms`** làm mới tăng dần khi nối thêm 4 KiB và **`< 5 ms`** khi trúng bộ đệm chỉ kiểm tra `stat` trên nhật ký phiên JSONL **505+ MiB**. |
| 8 | `analyzer_dedupe_scan` | `broomie-analyzer` (`v100_dedupe_and_scan_bench`) | Trên hơn 10.500 tệp (800 cụm trùng lặp chính xác + 400 tệp va chạm tiền tố 4 KiB gần giống + 2.100 tệp duy nhất): `scan_disk_tree` **`<= 5,000 ms` & `>= 2,000 files/sec`**; `find_duplicates` BLAKE3 2 pha **`<= 8,000 ms` & `>= 10.0 MB/s`** với `0` nhóm dương tính giả. |
| 9 | `recovery_corpus` | `broomie-recovery` (`v14_recovery_corpus`) | Kho kiểm thử đầu-cuối tuyệt đối `O_RDONLY` (`0o444` + đối chiếu SHA-256 & `mtime` trước/sau) trên 6 hệ tập tin (NTFS, ext4 HTree/JBD2, HFS+, APFS, Btrfs, XFS), 3 vùng chứa mã hóa (LUKS2, BitLocker, FileVault), RAID-5/6/`mdadm` v1.2/SHR/RAID-10 suy giảm, và ghép video ACR H.264/HEVC. |

> **Bảo vệ Debug vs Release:** Khi chạy `cargo test` ở chế độ debug (`opt-level = 0`), các bài kiểm thử benchmark dùng ngưỡng trần rộng rãi để vòng lặp phát triển cục bộ không bị dao động giả, trong khi các SLA nghiêm ngặt được thực thi dưới `#[cfg(not(debug_assertions))]` thông qua `scripts/bench/run_v100_benchmarks.sh`.

---

## 3. Bộ Phân tích Đa Hệ điều hành & Ma trận Kiểm chứng CI

### Bộ Phân tích Thuần Rust Chạy Bản địa trên Linux (và Mọi Hệ điều hành)

Broomie cô lập các bộ phân tích định dạng đặc thù OS vào các mô-đun Rust thuần không cần syscall của OS đích, giúp chúng chạy bản địa ngay trên CI Linux và máy trạm lập trình viên bất kể hệ điều hành chủ:

| Miền | Bộ Phân tích Thuần Được Kiểm chứng Đa Nền tảng |
| :--- | :--- |
| **Hệ tập tin & Vùng chứa** | NTFS `$MFT`/`$Bitmap`, FAT12/16/32, exFAT, ext2/3/4 (HTree + JBD2), HFS+/HFSX Catalog B-tree, APFS (`NXSB`/`APSB`), Btrfs (`_BHRfS_M`), XFS (`XFSB`), LUKS2, BitLocker, FileVault, `mdadm` v1.2, Synology SHR, ISOBMFF/MP4 + NALU H.264/HEVC |
| **Hiện vật Windows** | Trình chuyển đổi/kiểm lỗi `Winapp2.ini`, phân tích `.reg`/MSI/PowerShell, `tracert` & `netsh wlan`, Thùng rác Windows `$I`/`$R` v1+v2, trình dựng SDDL |
| **Hiện vật macOS** | `tmutil`, `diskutil`, `ioreg`, `nettop`, `airport`, `launchd` plist, APFS firmlinks, `.DS_Store` (`Bud1`) |
| **Hiện vật Linux** | `statx`, `/proc/stat`, `/proc/swaps`, `/proc/net/tcp`, `/proc/net/arp`, `ip neigh`, `iw link`, `nmcli`, `btrfs`/`snapper`, unit `systemd` |
| **Mạng & Chuỗi cung ứng** | Linux `NETLINK_SOCK_DIAG` bản địa (IPv4/IPv6 TCP + UDP), MaxMind `.mmdb` GeoIP/ASN, `services_ports.tsv` (hơn 6.000 dòng), đọc/ghi `.pcap` tóm tắt luồng tổng hợp chuẩn `libpcap`, `paris-traceroute`/`mtr` (`SingleHopTcpFallback`), bộ lọc Bloom NSRL `BNSRLB01`, `.bqv` ChaCha20-Poly1305 AEAD, `ccusage` JSONL |

### Ma trận CI 3 Hệ điều hành Bản địa Đầy đủ (`.github/workflows/ci.yml`)

GitHub Actions chạy biên dịch bản địa đầy đủ, `clippy --all-targets -- -D warnings`, GUI không màn hình (`--no-default-features`), `cargo deny check`, `cargo audit`, `typos`, và `cargo nextest run --workspace --locked --profile ci` trên:

- **`ubuntu-latest`** (kèm `scripts/audit/supply_chain_audit.sh`, `taplo fmt --check`, `cargo machete`, kiểm thử khói GUI `xvfb-run`, đóng gói khói `.deb`/`.rpm`, và kiểm chứng kế hoạch `cargo-dist`)
- **`macos-15`** (CoreFoundation / DiskArbitration / IOKit / Security / telemetry Apple Silicon bản địa)
- **`windows-latest`** (Win32 FFI, NTFS `$MFT`, Named Pipe SDDL, CredReadW, Windows Service & WiX MSI bản địa)

> **Tại sao `cargo check` chéo mục tiêu trên Linux ngoại tuyến cần crate của mục tiêu đích:** Việc chạy `cargo check --target x86_64-pc-windows-msvc` hoặc `--target aarch64-apple-darwin` trên máy Linux ngoại tuyến đòi hỏi các crate `*-sys` đặc thù OS (như `anstyle-wincon`, `ntapi`, `winresource`, `core-foundation-sys`) phải được tải sẵn vào bộ đệm Cargo cho các triple đó. Trên máy Linux ngoại tuyến, `scripts/audit/supply_chain_audit.sh` giới hạn `cargo deny` theo `--target` của máy chủ, còn việc biên dịch Windows và macOS bản địa được xác thực trực tiếp trong ma trận CI 3 hệ điều hành.

## Tài liệu Liên quan

- **Tiếng Việt**: [Tổng quan](README.md) · [Kiến trúc](architecture.md) · [Mô hình An toàn](safety-model.md) · [Hướng dẫn Khôi phục Dữ liệu & Homelab](recovery-and-homelab-guide.md)
- **English**: [English Benchmarks](../benchmarks.md) · [Architecture](../architecture.md) · [Safety Model](../safety-model.md)
