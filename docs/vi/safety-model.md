# Mô hình An toàn Broomie (`v2.0.0`)

Broomie áp dụng cơ chế bảo vệ đóng khi gặp lỗi (**fail-closed**) trước mọi thao tác xóa tệp, sửa đổi SQLite, ngắt tiến trình, giải mã ổ đĩa hay thao tác từ xa.

---

## 1. Các Chế độ Xóa & Sinh Kịch bản Có thể Kiểm toán

- **`DryRun` & `--emit-script <ĐƯỜNG_DẪN>`**: Liệt kê đối tượng và tính toán dung lượng thu hồi mà không làm thay đổi hệ thống tệp. Tùy chọn `--emit-script` xuất kịch bản `.sh` (POSIX) hoặc `.ps1` (PowerShell) đã thoát ký tự đặc biệt an toàn để người dùng kiểm tra thủ công trước khi tự chạy.
- **`Trash` (Mặc định cho dữ liệu người dùng & bộ đệm chung)**: Di chuyển tệp và thư mục vào Thùng rác hệ điều hành qua crate `trash`, cho phép hoàn tác dễ dàng (luôn giữ cho `Cleaner`, `Disk`, `Apps` và `Git Worktrees`). Trên Linux, khi Thùng rác theo ổ đĩa (`/tmp/.Trash-<uid>` trên tmpfs bật `usrquota`) từ chối di chuyển với `EDQUOT`/`ENOSPC`, `broomie` chuyển sang Thùng rác tại nhà theo chuẩn FreeDesktop (`$XDG_DATA_HOME/Trash` hoặc `~/.local/share/Trash`) kèm tệp biên nhận `.trashinfo` mã hóa phần trăm (sao chép rồi xóa khi khác hệ thống tệp, symlink được tạo lại dưới dạng symlink) để vẫn có thể khôi phục; lỗi quyền không bao giờ bị biến thành di chuyển âm thầm.
- **`Permanent` (`--permanent`, mặc định cho cache build/dev tái tạo được)**: Xóa trực tiếp qua `SafetyGuard`; là mặc định cho cache dev/build có thể tái tạo (`DevCaches`, `AiModels`, `AgentStorage`, `broomie dev`, `broomie dev agent-storage`, `broomie clean --profile dev`, và hồ sơ `weekly-dev`, kèm `--trash` tùy chọn trên CLI), và bật theo xác nhận cho các mục thông thường.
- **`Shred` (`--shred`)**: Ghi đè tệp thông thường trước khi xóa vĩnh viễn đối với các mục riêng tư nhạy cảm (đi kèm cảnh báo wear-leveling trên SSD/CoW).

---

## 2. Bất biến Bảo vệ của `SafetyGuard`

1. **Danh sách chặn Đường dẫn Bảo vệ & Miễn trừ Cache Ephemeral**:
   - Chặn vô điều kiện `/`, `/bin`, `/sbin`, `/usr`, `/etc`, `/lib`, `/lib64`, `/boot`, `/dev`, `/proc`, `/sys`, `/System`, `C:\Windows`, `C:\Program Files`, `C:\Program Files (x86)`, bản thân `$HOME`, `.ssh`, `.gnupg`, `.aws` ở mọi độ sâu, mọi mục gốc chứa `.git` hoặc `.env*`, swapfile Linux đang hoạt động (`/proc/swaps`), ranh giới điểm gắn kết (`st_dev`), và hệ thống tệp chỉ đọc.
   - Bên trong thư mục gốc cache tạm thời đã xác thực, chỉ cho phép `.git`/`.env*` ở đúng vị trí phụ thuộc/cache đã biết (ví dụ `.build/checkouts/.../.git`, `.cargo/git/checkouts/.../.git`, `node_modules`, `Pods`, `.nx/cache/<entry>`), nhưng vẫn từ chối tuyệt đối mọi symlink mang tên `.git`/`.env*` hoặc trỏ thoát ra ngoài.
2. **Xác nhận Rổ thu thập (`Collector Basket`) & Sàn An toàn Không thể Vượt qua**:
   - Quét trước `.git`/`.env*` lồng nhau (`InspectCollectorBasketRisks`) và buộc xác nhận riêng ngay cả ở chế độ `Trash`. Các đường dẫn hệ điều hành, `$HOME`, `.ssh`/`.gnupg`/`.aws`, điểm gắn kết đang hoạt động và symlink thoát ra ngoài không bao giờ được phép vượt qua kể cả khi bật `allow_nested_project_markers`.
3. **Chống Thoát qua Symlink, Xác thực Song song Có giới hạn & Dọn Staging Nguyên tử**:
   - Gọi `symlink_metadata()` trước khi chạm vào mục tiêu; kiểm tra toàn bộ cây con trước khi thực hiện batch Trash/Permanent/Shred qua nhóm luồng có giới hạn: trên Unix dùng `openat(..., O_NOFOLLOW | O_CLOEXEC)` + `fstat` (`dev`/`ino`) không vượt ranh giới `st_dev`; trên Windows kiểm tra `FILE_ATTRIBUTE_REPARSE_POINT`/khối lượng gốc và xóa bằng `CreateFileW(FILE_FLAG_OPEN_REPARSE_POINT | DELETE)` + `FileDispositionInfoEx`. Trong phiên GUI/TUI ở chế độ `Permanent`, thư mục đã xác thực có thể được đổi tên nguyên tử sang `<state_dir>/.broomie-staging-<pid>/` cùng hệ thống tệp để dọn nền song song (CLI/CI/khác FS `EXDEV`/thiếu dung lượng tự động rơi về xóa song song đồng bộ, và thư mục mồ côi chỉ được quét dọn qua `SafetyGuard` khi khởi động ở chế độ ghi).
4. **Bảo vệ Tiến trình Đang chạy, SQLite WAL, `whitelist` & Dịch vụ Hệ thống**:
   - Kiểm tra tiến trình 3 trạng thái (`ProcessInspector`, đóng khi kết quả không chắc chắn `ProcessProbeInconclusive`), kiểm tra tệp `-wal`/`-shm` trong cửa sổ 5 giây (`SqliteWalActive`), nạp danh sách loại trừ từ `paths.config_dir.join("whitelist")` qua `StandardPaths`, và bảo vệ `WorkingDirectory` của dịch vụ đang hoạt động cùng thư mục đồng bộ đám mây.
5. **Nhật ký Kiểm toán SQLite (`SCHEMA_V15`) & `operations.log` Nối thêm**:
   - Mọi thao tác dọn dẹp (cũng như lệnh `CoreCommand::EmptyTrash` thực thi thật dưới mã `recovery.empty_trash`) đều được ghi vào `telemetry.db` (`audit_logs`) và nối thêm vào `paths.state_dir.join("operations.log")`. Các luồng chỉ đọc dùng `StorageDb::open_read_only` (`query_only = ON`).
6. **Bộ kiểm lỗi `Winapp2.ini` Nghiêm ngặt & Cấm Dọn Registry**:
   - `transpile_winapp2_ini` hỗ trợ kiểm tra SHA-256, **tuyệt đối không chuyển đổi** `RegKey#` thành trình dọn registry, từ chối mọi mẫu rộng trỏ vào thư mục người dùng (`C:\Users\*`, `%UserProfile%\*.*`, `$HOME/*`, `~/*`, `%UserProfile%\Documents\*`), từ chối đường dẫn UNC (`\\server\share\*`) và `CurDir`, và ép mọi quy tắc đi qua `lint_rule_definition`.
7. **File Locksmith Tự động & `WipeFreeSpace` Có Giới hạn**:
   - Khi gặp lỗi khóa tệp (`EBUSY`, `ETXTBSY`, `ERROR_SHARING_VIOLATION`, `ERROR_LOCK_VIOLATION`), `broomie-core` tự động kiểm tra tiến trình giữ khóa và phát sự kiện `FileLocksDetectedForFailure`.
   - `wipe_free_space` tạo tệp tạm bằng `OpenOptions::create_new(true)` được bảo vệ bởi `TempWipeFileGuard` (đảm bảo dọn sạch qua `Drop` dù lỗi hoặc hủy), giữ lại `reserve_free_bytes`, kiểm tra `CancellationToken` mỗi 1 MiB, và luôn cảnh báo hao mòn SSD/NVMe TRIM.
8. **Danh sách trắng vị từ `find` & ID Thùng rác theo mẫu nhà sản xuất**: Mọi lệnh `find` không tin cậy đều được phân tích theo từng vị từ (`script_ledger::validate_find_cli_args`): `-exec*`/`-ok*`/`-fprint*`/`-fls`/`-L`/`-H`/`-follow` bị từ chối tuyệt đối, đường dẫn đích phải khớp `item.path` (hoặc các thư mục con `files`/`info`/`expunged` với Thùng rác), `..` bị từ chối, và `-delete` chỉ được chấp nhận cho các hồ sơ cleaner trong danh sách trắng với `-mindepth >= 1`. ID mục Thùng rác được sinh từ đường dẫn đích (`make_item_id("system.common", "empty_trash:<dir>")`, thay `:`→`_` và thêm hash), nên danh sách trắng khớp theo *mẫu nhà sản xuất* (`system.common:empty_trash_*`) thay vì chuỗi viết tay; được kiểm chứng bằng `safety::tests::find_validator_accepts_producer_generated_empty_trash_item_id`.
9. **Danh sách trắng CLI Container (`--context`, `network`, `container`, `nerdctl`, `finch`) & Xác nhận 3 Tầng cho Volume**: `SafetyGuard` (`script_ledger`) giới hạn `docker`/`podman`/`nerdctl`/`finch` trong các lệnh `prune -f` / `--force` (`-a`/`--all`) đối với `system`/`builder`/`image`/`container`/`volume`/`network` (và `docker buildx rm -f <builders...>`), chỉ cho phép tiền tố `--context <tên>` trên `docker` khi `is_valid_docker_context_name` xác thực cú pháp nghiêm ngặt (`<= 128` ký tự ASCII `[A-Za-z0-9._-]`, không mở đầu bằng `-`/`.`/`_`, không có `..`, không có siêu ký tự shell), và giới hạn Apple `container` chỉ trong `["prune"]`, `["image", "prune"]` (`-a`/`--all`), `["volume", "prune"]`. Trong thẻ `Docker & Container` (GUI & TUI), chế độ `Trash` và `Shred` bị ẩn/cấm (chỉ còn `Chạy thử | Thực thi CLI Prune`), `Chọn tất cả` dừng ở Tầng 2 Vừa (`system prune` giữ nguyên volume), mọi thao tác đều mở hộp thoại xác nhận hiển thị nhãn nền tảng và lệnh CLI chính xác, và **mọi** thao tác xóa Volume Tầng 3 (không phải Dry-Run) luôn ép hộp thoại Nguy hiểm màu đỏ liệt kê volume chưa dùng (`links == 0` hoặc cảnh báo khi không truy vấn được), hộp kiểm xác nhận bắt buộc và bộ đếm ngược **5 giây** bất kể tùy chọn `is_dev_caches_permanent` hay chế độ `Trash`.

Trên Windows, nếu phần mềm bảo vệ chặn truy cập tệp cần cho bản chụp trước khi dọn dẹp, Broomie giữ nguyên cả lô. Kiểm tra lịch sử bảo vệ cho mục được báo, xử lý tại đó rồi quét lại hoặc thử lại mà không chọn mục đó. Không tắt chức năng bảo vệ bằng bản chụp.

Theo chính sách `SmartDefault` mặc định, việc xóa tệp cache tái tạo được (`DevProject`/`DevGlobal` mức `Safe`/`Moderate` và các mục `AiAgent` mức `Safe`) cùng các lần dọn `Safe` Trash sẽ bỏ qua việc sao chép từng tệp vào `Auto-CoW-Vault`, để các lần dọn cache lớn không bị treo hoặc vượt giới hạn tệp. Mục dev mức `Caution` (`.venv`, Xcode Archives), dữ liệu agent AI mức `Moderate` (transcript cũ, checkpoint file-history, snapshot), dữ liệu người dùng/AI mức `Caution`, SQLite vacuum/domain prune, `Uninstall`, `Deduplicate` và yêu cầu `ForceSnapshot` tường minh vẫn đóng khi lỗi. Mỗi lô `Auto-CoW-Vault` giới hạn 10.000 tệp; vượt giới hạn sẽ từ chối toàn bộ lần dọn mà không xóa gì và báo lỗi số lượng tệp rõ ràng thay vì lỗi I/O. Tối ưu cấp ổ đĩa (Btrfs metadata balance/resize, `fstrim`, remount) không có tập tệp người dùng hữu hạn để sao chép: theo `SmartDefault`, Broomie thử bản chụp gốc của hệ điều hành và tiếp tục mà không tạo bản sao vault khi backend chụp gốc của hệ điều hành không khả dụng (ví dụ `snapper`/`/.broomie-snapshots` bị từ chối khi không chạy root); `ForceSnapshot` tường minh vẫn đóng khi lỗi, và các hành động `Optimize` có phạm vi hữu hạn cần sao chép tệp (như SQLite vacuum) vẫn yêu cầu bản chụp đã xác minh.

Các hồ sơ Tự động Vệ sinh định kỳ (`daily-safe`, `weekly-dev`, `privacy-safe`, `dev-cache-sweep`) có cấu hình nhóm riêng trong GUI và TUI (`System`, `Browser`, `App`, `DevGlobal`, `DevProject`, `Privacy`, `AiAgent`) qua `CoreCommand::SetHygieneProfileCategories`. Bất kể nhóm nào được chọn, lần chạy định kỳ chỉ chọn các mục mức `RiskLevel::Safe`, không cần nâng quyền, không đang hoạt động; các mục `Moderate`/`Caution` (bao gồm artifact `target/` Rust cũ) không bao giờ được tự động dọn.

---

## 3. Đặc quyền Tối thiểu & Nâng quyền Cục bộ

- Broomie không bao giờ chạy TUI/CLI dưới quyền root/Administrator mặc định. Các mục cần quyền cao (bao gồm thư mục bộ nhớ đệm macOS thuộc sở hữu người dùng khác hoặc thư mục cha không ghi được) được quét chỉ đọc và gắn nhãn `ElevationPlan` (`pkexec`/`sudo`, `osascript`/`sudo`, UAC).
- Ở chế độ Thùng rác (`Trash`), các mục và ứng dụng cần quyền cao không bao giờ bị chuyển ngầm sang xóa vĩnh viễn: Broomie từ chối bằng `ELEVATED_TRASH_UNSUPPORTED` trừ khi người dùng xác nhận rõ ràng việc xóa vĩnh viễn có nâng quyền (trong khi phần còn lại không cần quyền cao vẫn vào Thùng rác).
- Mật khẩu quản trị (`ElevationPassword` được `Zeroize` trong bộ nhớ và che trong `Debug`) được xác thực cục bộ một lần và không bao giờ đi qua daemon IPC. Lớp log `TracingDiagnosticLayer` tự động che các khóa `password`, `secret`, `token`, `credential`.

---

## 4. Bảo vệ Agent Reaper, ProBalance-Lite & App Sleep

- Không bao giờ gửi tín hiệu tới PID `0`, PID `1`, chính tiến trình `broomie`, shell cha, trình giả lập terminal, nhân hệ điều hành, dịch vụ âm thanh (`pipewire`, `wireplumber`, `pulseaudio`, `coreaudiod`) hoặc trình quản lý cửa sổ/compositor (`systemd`, `launchd`, `WindowServer`, `dwm.exe`, `csrss.exe`, `sway`, `Hyprland`, `kwin_wayland`, `gnome-shell`, `dbus-daemon`).
- Với tiến trình `TrueZombie` (`Z`), gửi `SIGCHLD` cho tiến trình cha trước khi hỏi người dùng về việc xử lý cha/PGID.
- **ProBalance-Lite (`probalance.rs`)**: Tắt mặc định, kẹp `target_nice` trong `5..=19`, **không bao giờ tăng mức ưu tiên** (`target_nice < current_nice` bị từ chối).
- **App Sleep (`sleep_mode.rs`)**: Lưu trạng thái `app_sleep_state` và `app_sleep_units` vào `SCHEMA_V15` và kiểm tra danh sách PID được bảo vệ trước khi gửi `SIGSTOP`/`SIGCONT` (`NtSuspendProcess`/`NtResumeProcess`).
- **Thao tác Tiến trình Trực tiếp & Xuất Ảnh chụp Giám sát (`QuitProcess`, `ExportMonitorSnapshot`)**: Các nút `Thoát (SIGTERM)` / `Buộc dừng (SIGKILL)` trên GUI và TUI dùng chung rào chắn `is_protected_system_pid` (chặn PID `0`/`1`, tiến trình `broomie`, shell/terminal, luồng nhân, âm thanh và trình quản lý cửa sổ), vô hiệu hóa thao tác khi `read_only == true` và luôn yêu cầu hộp thoại xác nhận tường minh. Xuất ảnh chụp giám sát (`JSON`/`Markdown`) chuẩn hóa đường dẫn đích và không ghi lên dữ liệu hệ thống.

---

## 5. Rào chắn Khôi phục Dữ liệu (`broomie-recovery`)

1. **Đảm bảo 0 Byte Ghi lên Nguồn (`O_RDONLY`)**:
   - Không bao giờ tự mount, unmount, chạy `fsck`/`chkdsk` hoặc sửa bảng phân vùng. Trên Unix mở nguồn với `O_RDONLY | O_NONBLOCK`; trên Windows mở với `GENERIC_READ` + `FSCTL_ALLOW_EXTENDED_DASD_IO`.
   - Áp dụng thống nhất trên mọi động cơ Giai đoạn A/B/C: quét metadata **7 họ hệ tập tin** (`NTFS`, `FAT`/`exFAT`, `ext2`–`ext4`, `HFS+`/`HFSX`, `APFS`, `Btrfs`, `XFS`), `ddrescue -m` & tạm dừng nhiệt (`> 55°C` / tiếp tục `<= 48°C`), `--fill-mode` (từ chối thiết bị khối thô hoặc tệp nguồn, chỉ ghi vào tệp `.img` đích), `untrunc` MP4, tìm kiếm từ khóa, MACB, mở khóa trong RAM, ACR Stitcher, Virtual RAID/SHR và Di tản khẩn cấp.
2. **Bảo vệ Ổ đĩa Đích Khác Ổ Nguồn (`Different-Volume Guard`)**:
   - Kiểm tra thiết bị vật lý gốc (`sysfs`/`dm-crypt`, `IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS`, Disk Arbitration) và phân loại `DestinationCheck::{Separate, SameDrive, Unknown}`.
   - **Chặn cứng `SameDrive`** (`RecoveryError::SameDriveDestination`) khi xuất tệp Giai đoạn 3/4 hoặc tạo ảnh `.img`; yêu cầu xác nhận tường minh (`allow_unknown_destination`) đối với `Unknown`.
3. **Làm sạch Siêu dữ liệu Không tin cậy & Chống Bidi Spoofing**:
   - `lexical_normalize` và `validate_relative_subpath` chặn ký tự null và `..`; `portable_name` loại bỏ ký tự điều khiển và các mã đảo hướng Unicode Bidi (`U+061C`, `U+200E..=U+200F`, `U+202A..=U+202E`, `U+2066..=U+2069`), thêm tiền tố `_` cho tên thiết bị dành riêng trên Windows (`CON`, `NUL`, `COM1..9`, `LPT1..9`).
   - `write_atomic_noclobber` ghi ra tệp tạm `0o600`, `sync_all()`, và đổi tên không ghi đè (`stem (1).ext`).
4. **Mở khóa Mã hóa Hoàn toàn trong RAM (`BitLocker`, `LUKS2`, `FileVault`)**:
   - Bọc mật khẩu/khóa khôi phục trong `SecretRecoveryKey(Zeroizing<String>)` (`ZeroizeOnDrop`, `Debug` in ra `"[REDACTED]"`, `#[serde(skip)]`, 0 byte khóa hay bản rõ ghi ra đĩa).
   - Giới hạn tham số KDF/AF chống tấn công từ chối dịch vụ (`argon2_memory_kib <= 1_048_576`, `argon2_parallel <= 16`, `argon2_iterations <= 64`, `pbkdf2_iterations <= 10_000_000`, `af_stripes <= 16_384`), hỗ trợ giải mã chỉ trong RAM cho cả BitLocker AES-XTS và BitLocker AES-CBC-128/256 + **Elephant Diffuser** (`AesCbcBitlockerElephant`) cùng LUKS1/LUKS2, APFS FileVault và Apple CoreStorage, và xóa sạch vùng nhớ khóa khi đóng phiên hoặc drop backend.
5. **Di tản Khẩn cấp & Kiểm soát SSD TRIM**:
   - Khi ổ đĩa chuyển sang `Warning`/`Failing` (`SmartFailureTransitionAlert`), ưu tiên di tản khóa SSH/GPG và kho Git bẩn trước tài liệu. `probe_ssd_trim_and_benchmark` từ chối ghi tệp benchmark lên ổ `Warning`/`Failing`.

---

## 6. Kho Cách ly Mã hóa `.bqv` (ChaCha20-Poly1305 AEAD)

- Khóa chủ 32 byte từ OS CSPRNG lưu tại `paths.data_dir.join("quarantine/master.key")` (`0o600` trong thư mục `0o700`), luôn giữ trong `Zeroizing<[u8; 32]>`.
- `quarantine_file` từ chối symlink, tệp không thông thường, đường dẫn hệ thống và placeholder đám mây; mã hóa theo từng khối `64 KiB` bằng RFC 8439 ChaCha20-Poly1305 AEAD với nonce riêng và AAD (`entry_id || original_path || blake3_hex`) vào tệp `.bqv` tạm, `sync_all()`, đổi tên nguyên tử rồi mới xóa tệp gốc.
- `restore_quarantined_file` kiểm tra đích qua `validate_safe_restore_target`, xác thực mọi thẻ Poly1305 theo thời gian hằng số trước khi xuất dữ liệu, kiểm tra lại băm BLAKE3 và xóa sạch bộ đệm khóa/bản rõ. Mọi lỗi lật 1 bit ở magic, nonce, độ dài khối, bản mã, thẻ AEAD, cắt cụt hay đổi thứ tự khối đều đóng lỗi (`fail-closed`) mà không rò rỉ tệp đích.

---

## 7. Đề xuất Dọn dẹp Ký mật mã (`SignedCleanupProposal` — `broomie://plan/<hash>`)

- Công cụ MCP `broomie_propose_cleanup_plan` **chỉ chấp nhận** `trash` và `dry_run` (từ chối `permanent`/`shred` bằng mã lỗi JSON-RPC `-32602`), ép `persist: false`, không tạo `proposal.key` và ghi `0` byte ra đĩa.
- Tính `proposal_hash = blake3::hash(canonical_bytes)` (`uri = broomie://plan/<hash>`). Khi backend ở chế độ ghi (`RealCoreBackend::new_with_paths`), sử dụng khóa `proposal.key` (32 byte, `0o600`) để ký bằng `blake3::keyed_hash` và kiểm tra bằng so sánh thời gian hằng số `constant_time_eq_bytes`.
- Nếu `proposal.key` không tồn tại khi chạy chỉ đọc, đề xuất trả về `signature_kind = "unsigned_no_device_key"` kèm cảnh báo rõ ràng; mọi sai lệch hash, sai lệch chữ ký MAC hoặc hết hạn TTL đều bị từ chối tuyệt đối (`HashMismatch`, `SignatureMismatch`, `Expired`), và việc thực thi qua `broomie plan apply` hoặc GUI/TUI luôn yêu cầu con người xác nhận trực tiếp.

---

## 8. Tự động Cập nhật Xác minh SHA-256 & Hạn chế của `broomie-helper` / `secret-run` / Homelab

- Nếu kiểm tra cập nhật nền không kết nối được GitHub, ứng dụng không coi phiên bản hiện tại là mới nhất. Kiểm tra kết nối rồi thử lại từ màn hình cập nhật. Việc xác minh tệp tải xuống và chữ ký vẫn giữ nguyên.
- **Cập nhật (`broomie update`)**: Bắt buộc khớp SHA-256 từ GitHub Releases (`verify_sha256_bytes`), chặn zip bomb, `..`, đường dẫn tuyệt đối/bắt đầu bằng `-`, symlink/hardlink trong gói nén và từ chối ghi đè nếu tệp thực thi đang là symlink.
- **Gói `.app` trên macOS**: Chỉ chấp nhận asset `broomie-gui-*<triple>*.dmg`, **không bao giờ** rơi về `.tar.xz` độc lập; khi bản phát hành thiếu DMG, bộ cập nhật đóng lỗi và nêu rõ URL trang phát hành để tải thủ công. Việc đóng gói DMG cũng không còn được phép bỏ qua: bước `package-macos-dmg.sh` luôn tạo `.dmg` (ký ad-hoc nếu thiếu chứng chỉ) và workflow kiểm tra sự tồn tại của tệp trước khi phát hành.
- **`broomie-helper` & `broomie-mcp`**: `broomie-mcp` chứa 66 công cụ chỉ đọc, **0** phụ thuộc vào `broomie-helper`, `RealCoreBackend::new_read_only_with_paths` trả về `BroomieError::ReadOnly` với mọi lệnh ghi/giải mã. `broomie-helper` chỉ cung cấp 4 RPC + `Ping`, từ chối mọi op lạ (`OutOfScopeRpc`), từ chối nâng mức ưu tiên CPU (`cpu_nice < current_nice` hoặc ngoài `0..=19`) và bảo vệ PID hệ thống.
- **`broomie secret-run`**: Bỏ qua daemon IPC và thông báo cập nhật để giữ nguyên luồng stdio JSON-RPC, chỉ tiêm bí mật qua biến môi trường của tiến trình con (không bao giờ truyền qua tham số dòng lệnh hay ghi log), kiểm tra chặt tên biến `[A-Za-z_][A-Za-z0-9_]*` và không chứa `\0`, tự động xóa `Zeroizing<String>` ngay sau khi khởi chạy tiến trình con. Hỗ trợ thêm `--sandbox` và `--flight` để xâu chuỗi điểm khôi phục CoW `Agent Flight Recorder`, tiêm khóa OS Keychain và hộp cát gốc hệ điều hành trong một lệnh duy nhất.
- **`broomie sandbox-run` (Hộp cát gốc OS không đặc quyền)**: Hoạt động 100% không cần đặc quyền, **không** phụ thuộc `broomie-helper` và **không** cài driver tường lửa nhân. Tự động dẫn xuất chính sách chặn mặc định từ danh sách đường dẫn nhạy cảm của `SafetyGuard` (`~/.ssh`, `~/.aws`, `~/.gnupg`, `~/.kube`, `~/.mcp.json`, các tệp dotfile chứa khóa, thư mục cấu hình/kho của Broomie và thư mục gốc hệ điều hành), chỉ cấp quyền ghi chặt chẽ cho `cwd` / git worktree đang hoạt động cùng `--allow-write` / `--allow-read` hợp lệ (và đường dẫn từ `McpDeclaredCapabilityProfile` tùy chọn):
  - **Linux**: Gọi trực tiếp lời gọi hệ thống Landlock LSM (`landlock_create_ruleset`, `landlock_add_rule`, `landlock_restrict_self` + `PR_SET_NO_NEW_PRIVS`) và tự động chuyển dự phòng sang `bubblewrap` (`bwrap`) khi nhân không hỗ trợ Landlock.
  - **macOS**: Tổng hợp hồ sơ Seatbelt SBPL động với khối `(deny ...)` khóa nhạy cảm đặt cuối và thực thi qua `/usr/bin/sandbox-exec -p`.
  - **Windows**: `CreateRestrictedToken` (`DISABLE_MAX_PRIVILEGE | LUA_TOKEN`) + Job Object (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` và `JOBOBJECT_BASIC_UI_RESTRICTIONS`) + thực thi tiến trình con hạn chế qua `CreateProcessAsUserW`.
- **Homelab (`analyze ssh://`, `upgrade --remote`, `network ecmp`, `--prometheus`)**: Gọi thẳng `Command::new("ssh")` không qua shell với `-o BatchMode=yes -o ConnectTimeout=10 -o ClearAllForwardings=yes`, giữ nguyên kiểm tra khóa máy chủ nghiêm ngặt (**không bao giờ** truyền `StrictHostKeyChecking=no`), từ chối tiêm tham số `-...`, ký tự trắng và metacharacter shell. Prometheus `/metrics` tắt mặc định và chuyển `:9100`/`9100` về `127.0.0.1:9100` (chỉ phục vụ `GET /metrics`).

---

## 9. 7 Điều khoản Anti-Scope Tuyệt đối Cấm

Các giới hạn này được kiểm chứng bằng bộ kiểm thử tự động `v100_ia_antiscope_audit` và `v100_security_audit` trên toàn bộ mã nguồn workspace:

1. **KHÔNG** có trình dọn Registry hù dọa (scareware registry cleaner) hay công cụ tăng tốc RAM / "PC Speedup 1-Click" giả tạo.
2. **KHÔNG** có trình cập nhật driver thương mại.
3. **KHÔNG** có trình quản lý điện thoại USB MTP / ADB / iOS `usbmuxd` / `AFC`.
4. **KHÔNG** có bất kỳ công cụ ghi/sửa đổi nào trong `broomie-mcp` (cố định **66** công cụ chỉ đọc).
5. **KHÔNG** có trình diệt virus nhân hệ điều hành thời gian thực hay tường lửa nhân chặn kết nối ra ngoài.
6. **KHÔNG** có thanh bên chatbot AI ép buộc, tường đăng nhập tài khoản đám mây hay thu thập telemetry gửi về máy chủ ngoài.
7. **KHÔNG** có nền tảng giao diện thứ 3 (như Web UI) và **KHÔNG** phá vỡ cấu trúc điều hướng đã khóa: cả `broomie-gui` (`15` `GuiSection`) và `broomie-tui` (`14` `TabId` + lớp phủ `[L]`/`F9`) đều giữ kiến trúc **Sidebar 5 Nhóm IA** (`Overview` + 5 nhóm `Clean & Storage`, `Apps & Tune`, `Safety & Recovery`, `Monitor & AI`, `App & System` gồm `Schedules`, `Apps & Uninstaller`, `Update` và `About` độc lập, tách biệt hoàn toàn **`Clean & Storage` khỏi `Safety & Recovery`**). (Các tính năng mở rộng như dọn đám mây BYO OAuth hay `CompareView` đối chiếu hai khung được hoãn sang `v1.x`.)
