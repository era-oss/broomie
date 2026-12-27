# Kiến trúc Hệ thống Broomie (`v2.0.0`)

`broomie` được tổ chức theo không gian làm việc Cargo gồm **13 crate** sắp xếp thành đồ thị có hướng không chu trình (DAG), sử dụng Rust Edition 2024 (`resolver = "3"`). Kiến trúc này tách bạch hoàn toàn lớp trừu tượng hệ điều hành, dịch vụ hỗ trợ tối giản quyền tùy chọn, lưu trữ SQLite, logic nghiệp vụ miền, điều phối ứng dụng, bản địa hóa dùng chung và các giao diện người dùng mỏng.

---

## 1. Đồ thị Phụ thuộc 13 Crate (DAG)

```mermaid
flowchart BT
    PLAT["broomie-platform (Layer 0: Paths, Elevation, Process, CoW, Keychain, Sha256)"]
    STOR["broomie-storage (Layer 0: telemetry.db, SCHEMA_V15)"]
    HLP["broomie-helper (Layer 0.5: Dịch vụ tối giản quyền tùy chọn, Kiểm tra eBPF + Dự phòng /proc)"]
    CLN["broomie-cleaners (Layer 1: Bộ dọn dẹp lai, Winapp2.ini Linter, Worktrees, Wipe Free)"]
    MON["broomie-monitor (Layer 1: Telemetry, DriveDx SMART/RMA PDF, Prometheus, ECMP, Năng lượng, BT)"]
    ANZ["broomie-analyzer (Layer 1: Space Lens 3.0, SSH từ xa, Uninstaller 2.0, PUP, MCP Security 2.0)"]
    REC["broomie-recovery (Layer 1: Khôi phục Giai đoạn A/B/C, Mở khóa RAM, ACR, Virtual RAID, .bqv)"]
    CORE["broomie-core (Layer 2: SafetyGuard, App Sleep, Explainer, --emit-script, Daemon)"]
    I18N["broomie-i18n (Layer 2.5: 7 ngôn ngữ: EN/VI/JA/zh-CN/DE/FR/ES)"]
    MCP["broomie-mcp (Layer 3: Chỉ đọc tuyệt đối, 66 Công cụ, Không phụ thuộc Helper)"]
    TUI["broomie-tui (Layer 3: TUI 13-Mục + Lớp phủ)"]
    GUI["broomie-gui (Layer 3: bin broomie-gui, Sidebar 5 Nhóm IA, Tray Popover + Screen Clean)"]
    CLI["broomie-cli (Layer 3: bin broomie)"]

    PLAT --> HLP & CLN & MON & ANZ & REC & CORE
    STOR --> MON & CORE
    HLP & CLN & MON & ANZ & REC --> CORE
    CORE --> I18N & MCP & TUI & GUI & CLI
    I18N --> TUI & GUI
    MCP & TUI --> CLI
```

---

## 2. Quy tắc Phân tầng Chi tiết

### Tầng 0 (`broomie-platform`, `broomie-storage`) — Không phụ thuộc logic nghiệp vụ

- **`broomie-platform`**:
  - Phát hiện hệ điều hành, bản phân phối Linux, kiến trúc CPU, môi trường WSL/container, mức đặc quyền, trình quản lý gói, toolchain lập trình và công cụ nâng quyền (`pkexec`/`sudo`, `osascript`, UAC).
  - Phân giải `StandardPaths` nhất quán theo từng nền tảng.
  - Cung cấp nguyên thủy sao chép Copy-on-Write dùng chung `try_cow_clone_file` (`cow.rs`, được tái sử dụng bởi cả `broomie-recovery` và `broomie-analyzer` mà không làm các crate Tầng 1 phụ thuộc lẫn nhau).
  - Giao diện `KeychainBackend` đa nền tảng (`OsKeychainBackend` dùng `security -i` qua stdin trên macOS, `secret-tool` qua stdin trên Linux, Win32 FFI `CredWriteW`/`CredReadW` trên Windows, kèm `MockKeychainBackend` cho kiểm thử).
  - Bộ kiểm tra khóa tệp không gian người dùng File Locksmith (`locks.rs`), Hunter Mode (`window_pick.rs`), phân loại nhóm ứng dụng theo Cgroup/Bundle, tín hiệu tạm dừng có hoàn tác (`SigStop`/`SigCont`), hạ mức ưu tiên không cần quyền root (`lower_process_priority_unprivileged`), và hàm băm FIPS 180-4 (`Sha256`, `sha256_bytes`, `sha256_file_hex`).
  - Các trait `ProcessInspector` và `ProcessSignaler` (cùng `MockProcessBackend`).

- **`broomie-storage` (`SCHEMA_V15`)**:
  - Đóng gói SQLite (`rusqlite` bundled) với di trú phiên bản đơn điệu **`LATEST_SCHEMA_VERSION = 15`** (`SCHEMA_V15`, `PRAGMA user_version = 15`, `PRAGMA foreign_keys = ON`).
  - Hỗ trợ WAL writer + nhóm kết nối đọc đồng thời (`ReaderPool`), và `open_read_only` (`query_only = ON`) có cơ chế tương thích lùi với cơ sở dữ liệu V5–V14 khi mở chỉ đọc.
  - Quản lý các bảng: nhật ký dọn dẹp (`audit_logs`), ảnh chụp tăng trưởng thư mục, telemetry ghi đĩa theo tiến trình, bộ đệm băm cảm nhận `media_hashes` (gồm `is_lossless` & `idx_media_hashes_updated_at`), lịch sử sự kiện Sentinel, phiên khôi phục `recovery_sessions` (lưu `last_scanned_offset` để tiếp tục quét) & `recovery_candidates` (`ON DELETE CASCADE`, chỉ mục FTS5 `recovery_candidates_fts`, tự động dọn phiên đã hoàn tất sau 30 ngày trong khi giữ nguyên phiên `Running`/`Paused`), `disk_snapshots` (nén zlib `flate2`), `smart_samples`, `smart_history_samples` (chuỗi thời gian S.M.A.R.T. phục vụ tốc độ hao mòn & ước lượng tuổi thọ còn lại), `backup_drill_runs` (kết quả diễn tập khôi phục hộp cát, RTO & BLAKE3), `privacy_rollback_entries`, `install_traces`, `vault_entries`, `agent_usage_offsets` (đọc tăng dần JSONL của `ccusage`), `mcp_baselines` (ghim schema/entrypoint BLAKE3, không bao giờ tự hết hạn), `agent_flight_sessions` (giới hạn 256 KiB & nén zlib), `agent_ingest_sessions` / `agent_ingest_spans` (`ON DELETE CASCADE`, dọn theo `telemetry_days`), `signed_cleanup_proposals`, `network_flow_rollups` (nén phân tầng 60s 24h → 3600s 30d → 86400s 365d cho Network Time Machine), `trigger_rules`, `app_sleep_state` / `app_sleep_units` (lưu trạng thái dịch vụ OS qua khởi động lại), và `quarantine_entries` (không bao giờ tự xóa khi đang hoạt động).

### Tầng 0.5 (`broomie-helper`) — Dịch vụ Tối giản Quyền Tùy chọn 100%

- Không bao giờ được cài đặt hoặc yêu cầu mặc định; khi vắng mặt, Broomie tự động hạ cấp mượt mà về cơ chế thăm dò không gian người dùng (`UserSpaceFallback`).
- Chỉ phụ thuộc vào `broomie-platform` và thư viện vận chuyển/runtime.
- Chỉ mở **4 RPC hẹp có định kiểu** (`StreamEbpfEvents`, `InspectSystemLocks`, `AdjustPrioritySafe`, `ReadPrivilegedSensors`) cộng với `Ping`, qua IPC nội bộ đã xác thực danh tính ngang hàng:
  - **Unix**: Socket `0o600` trong thư mục `0o700`, xác thực UID bằng `SO_PEERCRED` / `LOCAL_PEERCRED`.
  - **Windows**: Named Pipe với SDDL DACL ràng buộc đúng User SID + `SY`, xác thực token SID của tiến trình kết nối.
- Áp dụng `#[serde(deny_unknown_fields)]` và giới hạn kích thước cứng: `MAX_HELPER_FRAME_BYTES = 4 MiB`, `max_events <= 4096`, `timeout_ms <= 30_000`, `target_paths.len() <= 256`.
- Triển khai kiểm tra khả năng và tải thử bytecode eBPF CO-RE thuần Rust trên Linux (`BPF_PROG_LOAD` trên stub rỗng cho `sched_process_exec`, `sys_enter_openat`, `inet_sock_set_state`) kèm luồng sự kiện dự phòng `/proc` `UserSpaceFallback` trung thực (bộ thu ringbuf CO-RE sẽ bổ sung ở Mốc 3), cùng mẫu dịch vụ `systemd`, LaunchDaemon/`SMAppService` và Windows Service.
- **Cô lập tuyệt đối với `broomie-mcp`**: `crates/broomie-mcp/Cargo.toml` có **0** phụ thuộc vào `broomie-helper` và không bao giờ mở kết nối IPC tới `broomie-helper`.

### Tầng 1 (Các Crate Nghiệp vụ Độc lập)

Các crate Tầng 1 tuyệt đối không phụ thuộc lẫn nhau và không phụ thuộc vào `broomie-core`:

- **`broomie-recovery`**: Chỉ phụ thuộc `broomie-platform` (không phụ thuộc `broomie-storage`, `broomie-core` hay crate Tầng 1 nào khác). Triển khai **Bộ Khôi phục Dữ liệu Chuyên sâu Giai đoạn A/B/C** truy cập nguồn tuyệt đối `O_RDONLY` (`SourceFile::open` / `&dyn ReadAt`):
  - **Giai đoạn A**: `trash_undo`, `snapshots` (gồm `snapper diff`/rollback), `io_engine` (`ddrescue -m` bản đồ miền, `--fill-mode` chỉ ghi đích, tạm dừng nhiệt `> 55°C` / chạy lại `<= 48°C`), `mp4_repair` (`untrunc` luồng xen kẽ A/V), `forensics` (dòng thời gian MACB tương thích SleuthKit `mactime`, tìm kiếm vùng chưa phân bổ giới hạn 4 MiB), `nsrl` (Bộ lọc Bloom `BNSRLB01`), `carver` (79 định dạng tích hợp + `rules/data/carving_rules.toml`).
  - **Giai đoạn B**: `fs_meta` (`NTFS`, `FAT`/`exFAT`, `ext2`–`ext4` gồm cây HTree, `HFS+`/`HFSX`, `APFS`, `Btrfs`, `XFS` kèm cây thư mục ảo & `Recoverability`) và `crypto_unlock` (FIPS 197 AES, BitLocker Elephant Diffuser, Argon2id, PBKDF2, AFsplitter thuần Rust mở khóa `BitLocker` gồm cả AES-CBC + Elephant Diffuser, `LUKS1`/`LUKS2`, `FileVault` APFS và `CoreStorage` **chỉ trong RAM** với `UnlockedVolumeReadAt`, `SecretRecoveryKey` có `ZeroizeOnDrop`).
  - **Giai đoạn C**: `acr_stitcher` (ghép video GoPro/DJI/Sony/Insta360 không cần tệp mẫu) và `virtual_raid` (lắp ghép chỉ đọc `RAID 0/1/5/6/10`, `mdadm` v1.2, `SynologyShrLayer` bằng Reed-Solomon GF(2^8)).
  - Bao gồm kho lưu trữ CoW `vault` và Kho Cách ly mã hóa `.bqv` (`quarantine.rs` + RFC 8439 ChaCha20-Poly1305 AEAD trong `aead.rs`).
- **`broomie-cleaners`**: Quy tắc TOML + mô-đun Rust, nhóm quét dùng chung `JWALK_POOL` 4–6 luồng cho quét mô-đun song song và quét `target/` một lượt với `sweep_days`, bộ chuyển đổi & kiểm lỗi `Winapp2.ini` (`winapp2.rs`), loại trừ `whitelist` qua `StandardPaths`, bảo vệ `WorkingDirectory` của dịch vụ đang chạy và thư mục đồng bộ đám mây, miễn trừ `carving_rules.toml` qua `is_non_cleaner_metadata_toml`, và `WipeFreeSpace` có dọn tệp tạm đảm bảo qua `Drop`.
- **`broomie-monitor`**: Telemetry CPU/RAM/GPU/NPU/PSI/boot, giám sát socket/băng thông Linux trực tiếp qua `NETLINK_SOCK_DIAG` (IPv4/IPv6 TCP + UDP, có dự phòng `ss -tinp`), chỉ số năng lượng tiến trình `PowerScore`, pin Bluetooth (`BluetoothBatteryDevice`), báo cáo S.M.A.R.T. DriveDx & xuất gói RMA PDF 1.4 (`export_rma_diagnostic_bundle`), quản lý 40+ coding agent (`AgentReaper`), `ccusage` tăng dần (`agents::usage`), tường lửa hành vi MCP (`agents::mcp_firewall`), Agent Flight Recorder, Trigger Rules, App Groups, ProBalance-Lite, bộ đọc `.mmdb` GeoIP/ASN thuần Rust, bộ ghi/đọc `.pcap` tóm tắt luồng tổng hợp có giới hạn (siêu dữ liệu luồng, không phải bắt gói thô trên dây), Network Time Machine, cảnh báo bất thường mạng, Prometheus `/metrics`, và traceroute đa đường ECMP (dự phòng trung thực `SingleHopTcpFallback`).
- **`broomie-analyzer`**: Space Lens 3.0 (`disk_tree`, `space_lens`, khử trùng lặp CoW giữa worktree), phân tích ổ đĩa từ xa qua SSH (`remote_ssh.rs`), khử trùng lặp media cảm nhận, Uninstaller 2.0 (300+ `app_blueprints.toml`, 4 mức tin cậy BCU, hàng đợi gỡ hàng loạt), gói vệ sinh Dev/Media (`hygiene_deep.rs`), quét PUP/adware ngoại tuyến, nhóm nâng cấp SemVer & kiểm chứng `MachineBundle`, kiểm toán chuỗi cung ứng MCP 2.0 và kiểm toán khóa bí mật (`secret_hygiene` 2.0).

### Chính sách Dữ liệu Lai (Hybrid Dataset Policy) & Không gọi Mạng khi Khởi động

- Các tập dữ liệu nhúng dưới `rules/data/` (`services_ports.tsv`, `app_blueprints.toml`, `explainer.toml` với hơn 500 mục giải thích có trường tin cậy cấu trúc, `pup_signatures.toml`, `carving_rules.toml`) luôn có tổng dung lượng **nhỏ hơn 2 MB** và không cần mạng; người dùng có thể ghi đè tại `paths.config_dir.join("data/")`.
- Các gói dữ liệu lớn hoặc mở rộng tùy chọn (`.mmdb` GeoIP/ASN, `Winapp2.ini`, `nsrl_bloom.bin` kiểm tra magic `BNSRLB01`, gói blueprint `Homebrew Cask zap` `homebrew_cask_zap_blueprints.toml`, và gói chữ ký PUP `pup_signatures_pack.toml`) chỉ được cài đặt khi người dùng chủ động bật từ danh mục đã ký tuyển chọn (`Settings → Datasets` / `InstallDatasetPack`) qua HTTPS kèm xác minh Minisign + SHA-256 bắt buộc.
- `RealCoreBackend::new_with_paths`, `StorageDb::open`, và `CleanerRegistry::with_defaults` thực hiện **0 cuộc gọi mạng** lúc khởi động.

### Tầng 2 (`broomie-core`) & Tầng 2.5 (`broomie-i18n`)

- **`broomie-core`**: Điều phối không đồng bộ độc lập giao diện (`CoreCommand`, `CoreEvent`, `CoreBackend`, `DaemonControl`, `CancellationToken`), `SafetyGuard` (xác thực/xóa song song có giới hạn qua `dirfd` trên Unix / `FileDispositionInfoEx` trên Windows và dọn staging nguyên tử nền cho phiên GUI/TUI tương tác ở chế độ `Permanent`), `BroomieConfig`, trình giải thích tiếng Anh thuần túy `explainer.rs` (ưu tiên `explainer.toml` nội bộ), trình sinh kịch bản `--emit-script` (`script_emit.rs`), tích hợp `HelperClient` (tự động ngắt khi `read_only == true`), `remote_upgrade.rs`, lập kế hoạch & thực thi di tản khẩn cấp (`engine/v14.rs`), và `SignedCleanupProposal` (`proposal.rs`: `blake3::hash` + `blake3::keyed_hash`). Phát sinh dấu vân tay biên dịch dùng chung `daemon::build_id()` trong `build.rs`.
- **`broomie-i18n`**: Bản địa hóa **7 ngôn ngữ** (`EN`/`VI`/`JA`/`zh-CN`/`DE`/`FR`/`ES`) dùng chung cho `broomie-cli`, `broomie-tui` và `broomie-gui` với tỷ lệ khớp khóa 100% trên cả 7 ngôn ngữ, không chứa mã phụ thuộc framework giao diện và không rẽ nhánh ngôn ngữ trực tiếp trong code giao diện.

### Tầng 3 (Các Giao diện Người dùng Mỏng)

- **Giám sát Thanh menu (`broomie-gui` + `broomie-core::menubar_stats`)**: Lấy cảm hứng từ `exelban/stats`, hỗ trợ 9 mô-đun (`CPU`, `GPU`, `RAM`, `Disk`, `Network`, `Battery`, `Sensors`, `Bluetooth`, `Clock`), vẽ biểu tượng RGBA trực tiếp (`Bars`, `Rings`, `Sparkline`, `Dial`, `CompactText`, `IconOnly`) với chỉ số `NetLine` phóng to, khoảng cách mô-đun tùy chỉnh `0–8 px` kèm `set_title`, popover 8 tab tích hợp Top 5/10 tiến trình ở Overview, đồng hồ thế giới & lịch ISO, submenu khay hệ thống, cảnh báo ngưỡng (tùy chỉnh trực tiếp CPU/RAM/Ổ đĩa/Nhiệt độ/Pin/Bluetooth) qua `TrayNotificationTracker` và cài đặt đủ 7 ngôn ngữ. Tab Mạng hiển thị IP nội bộ và IP công cộng (bật mặc định qua HTTPS `api.ipify.org`, cache 5 phút kèm công tắc tắt riêng), thống kê & địa chỉ MAC từng giao diện mạng, kiểm tra kết nối/độ trễ TCP khi mở bảng, cùng sổ theo dõi lưu lượng bền vững `NetworkUsageLedger` hỗ trợ lịch tự động đặt lại (`Không bao giờ`, `Hàng ngày`, `Hàng tuần`, `Hàng tháng`, `Khi khởi động`) và xuất báo cáo CSV/JSON/Markdown.
- **Danh mục Coding Agent & Dọn `Agent Data` an toàn**: Theo dõi 50 coding agent trong `rules/agents/signatures.toml` và `agents_catalog.rs` (bổ sung `kimi`, `codebuddy`, `rovodev`, `hermes`, `qoder`, `iflow`, `lingma`, `tabby`, `grok`). `AgentStorageCleaner` phân biệt rõ `CLI: agy` (`agy conversations clean` & `agy conversations compact --yes` kèm `--dry-run` chính xác), `VACUUM` (`conversation_summaries.db`, Codex `goals/memories/queue`, OpenCode, Goose, Copilot, Kiro, Devin, `state.vscdb`) và `Trash` (scratch Antigravity kiểm tra `presence/<id>.lock`, crashes/logs, temp snapshots, Copilot logs), cùng advisory chỉ đọc cho `worktrees` và lệnh CLI xóa từng phiên của các agent khác.

- **`broomie-mcp`**: Đúng **66 công cụ chỉ đọc** (lọc theo `--profile core|dev|security|recovery|full`) qua JSON-RPC 2.0 stdio, cô lập hoàn toàn khỏi `broomie-helper` và daemon, không ghi đĩa (`0` byte vào `telemetry.db`, `operations.log`, `quarantine/`, `proposal.key`).
- **`broomie-gui`** (`bin: broomie-gui`): Giao diện GPU bản địa (`anomalyco/rune` + `rune-kit`) tuân thủ nghiêm ngặt **Kiến trúc Sidebar 5 Nhóm IA**:
  - `GuiSection::ALL.len() == 15` (`Overview` đầu thanh bên + 5 nhóm: `Dọn dẹp & Lưu trữ` [`Cleaner`, `DevCaches`, `Disk`, `Schedules`], `Ứng dụng & Tối ưu` [`AppsStartup` — *Ứng dụng & Gỡ bỏ*, `Optimize`], `An toàn & Khôi phục` [`Recovery`], `Giám sát & AI` [`Monitor`, `Agents`, `JunkRadar`], `Hệ thống & Ứng dụng` [`Settings`, `Update`, `About`] — cộng chân trang ghim `Nhật ký & Lỗi` [`Logs`], giữ `Dọn dẹp & Lưu trữ` tách biệt tuyệt đối khỏi `An toàn & Khôi phục`, bỏ hẳn tầng `hub-section-tabs` và giữ ổn định cả 14 mục thanh bên giữa `Tiêu chuẩn` / `Nâng cao`), bổ sung thẻ con **Docker & Container** (`DevCachesSubView::Docker`) hiển thị ở cả hai chế độ `Tiêu chuẩn` và `Nâng cao` với dò đa nền tảng (`Docker Desktop`, `OrbStack`, `Kiri`, `Colima`, `Rancher Desktop`, `Podman`, `Apple container`, `nerdctl / containerd`, `Finch`), 3 tầng rủi ro và phát hiện ảnh đĩa VM (`Kiri`, `Rancher Desktop`, `Podman Machine`, `Finch`, `Docker.raw`, `OrbStack`, `Colima/Lima`).
  - `RecoverySubTab::ALL.len() == 6` (`TrashUndo`, `Vault`, `Snapshots` ở Tiêu chuẩn; thêm `QuarantineVault`, `DeepScan`, `Imaging` ở Nâng cao).
  - `SettingsTab::ALL.len() == 7` (5 tab ở Tiêu chuẩn; thêm `Datasets` và `SystemHelper` ở Nâng cao — với `Update` & `About` được tách thành mục thanh bên độc lập).
  - `MonitorSubView::ALL.len() == 5` với tương đồng 1:1 giữa GUI và TUI (`Overview`, `Processes`, `Hardware`, `Network` ở Tiêu chuẩn/Nâng cao; `Automation` chỉ hiện ở Nâng cao): biểu đồ trực tiếp 900 mẫu (`1m | 5m | 15m`), cụm nhân P/E Apple Silicon & thanh cấu phần bộ nhớ `MemoryComposition`, KPI nhảy 1 chạm, cây tiến trình thu gọn được, tạm dừng & chu kỳ `0.5s | 1s | 2s | 5s`, Thanh tra tiến trình kèm biểu đồ mini theo PID & khóa bảo vệ PID hệ thống khi thoát/buộc dừng, cảm biến quạt/bóp xung nhiệt/GPU mở rộng, bố cục mẫu, và xuất ảnh chụp JSON/Markdown.
  - Hỗ trợ Tray Live Popover dựng sẵn, Floating Mini-Widget, Chế độ lau màn hình 15s và biểu ngữ Di tản Khẩn cấp tự động.
- **`broomie-tui`**: Giao diện đầu cuối **5 Nhóm / 14 Mục + lớp phủ `Logs`/`Jobs`** (`TabId::ALL.len() == 14`): `Tổng quan` (`[1] Dashboard`), `Dọn dẹp & Lưu trữ` (`[2] Cleaner`, `[3] DevCaches` bao gồm mục con `Docker & Container` `DevSubView::Docker` ở cả `Tiêu chuẩn` & `Nâng cao` với 3 tầng rủi ro, lọc nền tảng và đồng hồ đếm ngược 5 giây cho volume, `[4] Disk` gộp Duplicates, `Schedules` độc lập (form Master–Detail 2 cột, 1 công tắc tự lưu, hẹn giờ cố định theo giờ/thứ hoặc tương đối, điều kiện tạm hoãn Smart Care ngay tại chỗ, điều hướng chuẩn `Tab`/`j`/`k`/`Space`/`h`/`l`)), `Ứng dụng & Tối ưu` (`[5] Apps` — 6 mục con, `[6] Optimize` — 4 mục con), `An toàn & Khôi phục` (`[7]`/`[R] Recovery`), `Giám sát & AI` (`[8] Monitor` đồng bộ 5 mục con 1:1 với GUI kèm đồ thị Unicode Braille độ phân giải cao, cây tiến trình `[t]`, Thanh tra `[i]`, rào chắn thoát `[x]`/`[K]` có xác nhận, `[p]`/`Alt+0..9` và xuất `[J]`/`Ctrl+E`, `[9] Agents`, `JunkRadar`), `Hệ thống & Ứng dụng` (`[0]`/`,`/`Alt+,` `Settings`, `Update`, `About`), và lớp phủ `[L]`/`F9` (tự động chuyển sang thanh 2 hàng gọn ở `80×24`).
- **`broomie-cli`** (`bin: broomie`): Nhị phân CLI nhẹ dùng cho máy chủ và hệ thống không màn hình (không phụ thuộc `broomie-gui`), tích hợp TUI mặc định, `broomie manpage`, `broomie completions`, `broomie secret-run`, và toàn bộ lệnh con quản trị/khôi phục/homelab.

---

## 3. Daemon Dùng chung theo Nhu cầu

CLI, TUI và Desktop GUI dùng chung một tiến trình nền (daemon) cho mỗi người dùng theo mặc định (có thể tắt bằng `--standalone` hoặc `BROOMIE_NO_DAEMON=1`, tự thoát sau `300s` nhàn rỗi):

- Do `broomie` và `broomie-gui` dùng chung dấu vân tay biên dịch từ `broomie-core` (`daemon::build_id()`), Desktop GUI kết nối liền mạch vào daemon CLI/TUI đang chạy mà không gặp lỗi `DaemonBuildMismatch`.
- Khi chưa có daemon tương thích, `broomie-gui` có thể khởi chạy daemon từ chính tệp thực thi mà không mở thêm cửa sổ hay cần CLI trong `PATH`. Nếu không khởi chạy được daemon, ứng dụng chuyển sang `Standalone`.
- Mọi thao tác nâng quyền mang mật khẩu đều chạy cục bộ và bỏ qua daemon IPC; `broomie mcp` cũng luôn chạy cô lập chỉ đọc, không khởi tạo hay kết nối daemon.
- **Luồng Đẩy Pub/Sub (`SubscribeEvents` / `UnsubscribeEvents` / `PushEvent`)**: Tương thích ngược với các máy khách `Execute`/`AttachJob` hiện có, đẩy các sự kiện định kiểu (`SentinelAppTrashed`, `AgentBurnUpdate`, `TriggerAlert`, `SmartHealthTransition`, `PendingSafeUpdates`, `ResourceTick`) qua hàng đợi vòng có giới hạn bỏ sự kiện cũ nhất để máy khách chậm không bao giờ làm nghẽn daemon. Ở chế độ Daemon, Tray Live Popover (`< 80 ms`) đăng ký trực tiếp luồng đẩy (loại bỏ truy vấn nền thừa, tự dự phòng về chế độ độc lập) và hiển thị các thẻ hành động Chi phí & Hạn mức AI 5g (`80%`/`95%`), Nhắc dọn tàn dư Sentinel khi xoá ứng dụng và Cập nhật an toàn đang chờ.

---

## 4. Chiến lược Đa nền tảng

- Phân nhánh theo hệ điều hành tại thời điểm biên dịch bằng `#[cfg(target_os = "linux" | "macos" | "windows")]`.
- Lọc khả năng thực thi tại runtime qua `CleanerModule::support_status(&PlatformProfile)` (`Supported`, `Unavailable { reason }`, hoặc `NeedsElevation(ElevationPlan)`).
- Các bộ phân tích thuần Rust không phụ thuộc API hệ điều hành (`$MFT`, FAT/exFAT, APFS, Btrfs, XFS, HFS+, BitLocker, FileVault, LUKS2, `Winapp2.ini`, `.reg`/MSI/`tracert`, `tmutil`/`diskutil`/`ioreg`/`nettop`/`launchd`, `statx`/`/proc`/`snapper`/`systemd`) được kiểm thử trực tiếp trên Linux bên cạnh ma trận CI bản địa trên Windows, macOS và Linux.
