# Hướng dẫn Khôi phục Dữ liệu (A/B/C) & Tiện ích Homelab (`v1.6.1`)

Tài liệu này hướng dẫn quy trình thực hành an toàn cho **Bộ Khôi phục Dữ liệu Chuyên sâu 4 tầng (Giai đoạn A/B/C)** và bộ công cụ **Tiện ích Homelab** trong Broomie.

---

## 1. Nguyên tắc Vàng Trước khi Khôi phục Dữ liệu

1. **Không bao giờ ghi lên ổ nguồn**: Broomie luôn mở thiết bị/ảnh đĩa nguồn ở chế độ `O_RDONLY` (0 byte ghi nguồn), không tự động mount hay chạy `fsck`/`chkdsk`.
2. **Sao chép sang một ổ đĩa vật lý khác**: `Different-Volume Guard` chặn cứng (`SameDrive`) nếu bạn chọn đích xuất tệp hoặc tệp `.img` nằm trên cùng ổ đĩa vật lý đang cần cứu.
3. **Kiểm tra S.M.A.R.T. & SSD TRIM trước**: Nếu ổ đĩa báo `Warning`/`Failing`, hãy tạo ảnh đĩa hoặc chạy **Di tản Khẩn cấp** ngay thay vì quét sâu nhiều lượt. Lưu ý rằng dữ liệu bị xóa trên SSD có bật `TRIM`/`UNMAP` có thể đã bị bộ điều khiển xóa về toàn byte `0` (`TrimSuspected`).

---

## 2. Bộ Khôi phục Dữ liệu theo 3 Giai đoạn (A / B / C)

### Giai đoạn A — Hoàn tác, Bản chụp, Tạo ảnh `ddrescue` & Khắc thô 79+ Định dạng

1. **Tầng 1 (Hoàn tác 1-Click, OS Trash & Kho CoW Hardlink)**:
   ```bash
   broomie recover undo --dry-run
   broomie recover trash --search "hop-dong"
   broomie vault list
   ```
   Kho bảo vệ hỗ trợ nhân bản CoW (`FICLONE`/`clonefile`) cùng chế độ **liên kết cứng cùng ổ đĩa** tùy chọn (`allow_hardlink_mode`) trên hệ tập tin không hỗ trợ CoW (ext4/NTFS), chặn tuyệt đối fallback khác ổ đĩa và hỗ trợ xem trước hạn mức (`vault_preview_thinning`).
   - **Diễn tập Khôi phục Sao lưu & Kiểm toán Độ phủ 3-2-1 (`broomie backup`)**:
     ```bash
     broomie backup status
     broomie backup audit
     broomie backup drill --tool restic --repo /mnt/backups/restic --dry-run
     ```
     Nhận diện thêm Timeshift, Carbon Copy Cloner, Duplicacy, Duplicati, Windows File History và Backblaze; đối chiếu quy tắc loại trừ với tài sản quan trọng (`~/.ssh`, `~/.gnupg`, kho Git chưa push, CSDL SQLite, Docker volume); và chạy diễn tập khôi phục trong thư mục hộp cát `0o700` kiểm chứng BLAKE3, đo RTO, tự dọn sạch và lưu vào `backup_drill_runs` (`SCHEMA_V15`) mà **không ghi 1 byte nào lên kho nguồn**.
   - **Thao tác nhanh Dọn Thùng rác (GUI & TUI)**: Các màn hình hỗ trợ chuyển vào Thùng rác (`Cleaner`, `Disk` `Large & Old` / `Duplicates & Media` / `Collector Basket`, `Apps & Startup` `Uninstaller` / `Orphans`, `DevCaches > Git Hygiene`; và `JunkRadar` trên TUI — ẩn khỏi các tab chỉ xóa vĩnh viễn Dev/AI/Agent) hiển thị nút/nhãn `Dọn Thùng rác` (quét theo yêu cầu hoặc bước kiểm đếm trước xác nhận trên GUI để chuyển tab không tự động quét; quét nền trên TUI) (`[E]` trên `Cleaner` / `Recovery`, `[X]` hoặc `[Alt+E]` không xung đột trên các tab dọn dẹp khác, giữ `[E]` là xuất `ncdu` trên `Disk`). Hộp thoại xác nhận luôn kiểm đếm trước nếu chưa tải, cảnh báo rõ **TOÀN BỘ tệp trong Thùng rác HĐH (kể cả tệp xóa ngoài Broomie)** sẽ bị xóa vĩnh viễn, yêu cầu ô tick/`[Space]` cùng đếm ngược 5 giây trên GUI trước khi chạy `EmptyTrash` (ghi cả `operations.log` lẫn SQLite `recovery.empty_trash`), chặn trong chế độ chỉ đọc và hỗ trợ chạy thử `DryRun`.
2. **Tầng 2 (Bản chụp CoW / Shadow Copy, Lịch sử Hợp nhất & Snapper)**:
   ```bash
   broomie recover snapshots list
   broomie recover snapshot-history "*.conf" --diff-base snapper:41 --diff-target snapper:42
   broomie recover snapper diff --config root 41 42
   broomie recover snapshots restore snapper:42 home/user/doc.pdf --dest /mnt/safe-drive
   ```
   Trên macOS, **Khôi phục → Bản chụp** dùng điểm gắn chỉ đọc có sẵn hoặc thử gắn bản chụp
   Time Machine cục bộ ở chế độ chỉ đọc, không yêu cầu quyền quản trị. Nếu macOS từ chối,
   kiểm tra quyền Truy cập Toàn bộ Ổ đĩa của Broomie và daemon hoặc dùng Time Machine.
   Nếu bản chụp đã bị xóa, hãy làm mới danh sách.
3. **Tạo ảnh đĩa chống sector lỗi 4 pha (`GNU ddrescue -m`, Tạm dừng Nhiệt & `--fill-mode`)**:
   - Hỗ trợ bản đồ miền `-m` (`--domain-map` hoặc `--allocated-only` tự trích từ bitmap phân bổ của hệ tập tin) để chỉ cứu các vùng có dữ liệu trước.
   - Tự động tạm dừng và lưu checkpoint `.map` khi nhiệt độ ổ đĩa vượt ngưỡng (`--thermal-pause`, mặc định `55°C`) và tiếp tục khi nguội xuống (`--thermal-resume`, mặc định `48°C`).
   - Hỗ trợ `--fill-mode` ghi dấu ASCII đánh dấu các sector hỏng **chỉ trên tệp `.img` đích** (từ chối ghi lên thiết bị khối thô hoặc tệp nguồn).
   ```bash
   broomie recover image /dev/sdb \
     --out /mnt/backup/sdb.img \
     --map /mnt/backup/sdb.map \
     --ddrescue --allocated-only \
     --thermal-pause 55 --thermal-resume 48 \
     --detach
   ```
4. **Sửa Video MP4/MOV Hỏng (`repair-mp4` / `untrunc`)**:
   - Tái tạo bảng `moov`/`co64` bằng tệp mẫu khỏe mạnh từ cùng máy quay/thiết bị, hỗ trợ các chiến lược `strict`, `interleaved` (luồng A/V xen kẽ) và `headerless`.
   ```bash
   broomie recover repair-mp4 \
     --broken /mnt/backup/corrupt.mp4 \
     --reference /mnt/backup/good-sample.mp4 \
     --out /mnt/backup/repaired.mp4 \
     --strategy interleaved
   ```
5. **Điều tra MACB, Tìm kiếm Vùng chưa Phân bổ, NSRL & Khắc thô 79+ Định dạng**:
   ```bash
   # Dòng thời gian SleuthKit mactime-compatible MACB
   broomie recover macb /mnt/backup/sdb.img --csv > timeline.csv

   # Tìm kiếm từ khóa / regex trong vùng chưa phân bổ
   broomie recover search /mnt/backup/sdb.img -p "API_KEY" -p "BEGIN PRIVATE" -i

   # Quét sâu vùng trống (mặc định UnusedOnly, tự động bỏ qua tệp hệ thống nếu có NSRL Bloom)
   broomie recover scan /mnt/backup/sdb.img --mode unused --types image,doc --detach
   broomie recover export <SESSION_ID> --dest /mnt/safe-drive/out
   ```

### Giai đoạn B — Phân tích 7 Họ Hệ tập tin & Mở khóa Mã hóa Hoàn toàn trong RAM

- **7 họ hệ tập tin được hỗ trợ (`fs_meta`)**: `NTFS` (`$MFT` + `$Bitmap`), `FAT12/16/32`/`exFAT`, `ext2`–`ext4` (gồm JBD2 & HTree), `HFS+`/`HFSX` (Catalog B-tree), `APFS` (`NXSB`/`APSB`), `Btrfs` (`_BHRfS_M`), và `XFS` (`XFSB` AG/B+tree) — dựng lại cây thư mục ảo `[Orphaned Files]` kèm điểm khả năng khôi phục (`High`, `Partial`, `Overwritten`, `TrimSuspected`, `Unverified`).
- **Mở khóa `BitLocker` (gồm cả AES-CBC + Elephant Diffuser), `LUKS1`/`LUKS2`, `FileVault` & `CoreStorage` Chỉ trong RAM (`O_RDONLY`)**:
  - Giải mã thuần Rust hoàn toàn trong bộ nhớ RAM qua `UnlockedVolumeReadAt` (hỗ trợ cả BitLocker AES-XTS và AES-CBC-128/256 + **Elephant Diffuser** `AesCbcBitlockerElephant`), không ghi khóa hay dữ liệu giải mã xuống đĩa.
  - Nhận mật khẩu hoặc khóa khôi phục **chỉ qua `stdin`** (`--passphrase-stdin` hoặc `--recovery-key-stdin`), bảo vệ bằng `SecretRecoveryKey` (`ZeroizeOnDrop`) và giới hạn tham số KDF/AF chống DoS.
  ```bash
  # Mở khóa LUKS2/BitLocker/FileVault trong RAM và quét chỉ đọc ngay lập tức
  printf '%s\n' "$PASS" | broomie recover unlock /mnt/backup/encrypted.img --kind luks2 --passphrase-stdin --scan
  ```

### Giai đoạn C — ACR Video Stitcher & Virtual Software RAID / NAS

- **ACR Video Stitcher (Không cần tệp mẫu)**: Tự động ghép các mảnh video bị phân mảnh của camera hành trình/flycam (GoPro, DJI, Sony, Insta360) bằng cách giải mã SPS/PPS thành `avcC`/`hvcC` và tách luồng xem trước LRV:
  ```bash
  broomie recover acr-stitch /mnt/backup/sdcard.img --out /mnt/safe-drive/videos
  ```
- **Virtual Software RAID / NAS & Hệ thống Tệp Chuyên sâu (`raid-scan`, `raid-solve`, `session`, `remote-scan`)**: Lắp ghép hoàn toàn chỉ đọc cho `RAID 0/1/5/6/10`, `ZFS RAID-Z1/2/3` (tái tạo tối đa 3 ổ lỗi bằng `GF(2^8)`), `LVM2 thin-pool` (`dm-thin`), `Windows Storage Spaces` (`SDBC` Simple/Mirror/Parity), tự đọc siêu khối `mdadm` v1.2, `Synology SHR`, cùng phân tích siêu dữ liệu chỉ đọc cho **ZFS raw pool** (uberblock hiện tại & lịch sử `txg`, giải nén LZ4/LZJB), **ReFS v3.x**, **F2FS**, và **XFS `nrext64`**:
  ```bash
  # Thử nghiệm RAID-5 bị mất 1 ổ đĩa ("missing") chỉ đọc
  broomie recover raid-scan \
    --level raid5 \
    --layout left-symmetric \
    --chunk-size 64K \
    --disk /mnt/backup/disk0.img \
    --disk missing \
    --disk /mnt/backup/disk2.img
  # Tự động giải mã cấu trúc RAID khi siêu khối mdadm/LVM đã bị xóa
  broomie recover raid-solve --disk d_a.img --disk d_b.img --disk d_c.img
  # Xuất/nhập phiên quét di động .bscan có xác thực BLAKE3 (không kèm khóa giải mã RAM)
  broomie recover session export <SESSION_ID> --out /mnt/safe/scan.bscan
  broomie recover session import /mnt/safe/scan.bscan
  # Quét luồng khối NAS từ xa chỉ đọc qua ssh:// (StrictHostKeyChecking=yes, xuất cục bộ)
  broomie recover remote-scan ssh://admin@nas.lan/dev/md0 --export-to /mnt/local_safe
  ```

---

## 3. DriveDx S.M.A.R.T., Gói Chẩn đoán RMA PDF & Di tản Khẩn cấp

- **Diễn giải S.M.A.R.T., Chuỗi thời gian, NVMe 2.0, Quét độ trễ Bề mặt `O_RDONLY` & Cụm Lưu trữ Homelab**:
  ```bash
  broomie smart story --device /dev/nvme0n1
  broomie smart history --device /dev/nvme0n1
  broomie smart surface-scan /dev/nvme0n1 --bins 64
  broomie smart trim-bench --device /dev/nvme0n1 --benchmark-dir /tmp
  ```
  - Lưu chuỗi thời gian S.M.A.R.T. vào `smart_history_samples` (`SCHEMA_V15`) để tính tốc độ tăng nhiệt/hao mòn/TBW nhiều tháng và ước lượng số ngày tuổi thọ còn lại.
  - Phân tích JSON `smartctl -l error` và `smartctl -l selftest` chỉ đọc (smartmontools 7.5 / NVMe 2.0) cùng chẩn đoán cầu nối USB UASP với gợi ý `-d sat` (tuyệt đối **không** kích hoạt tự kiểm tra ghi `smartctl -t`).
  - `broomie smart surface-scan` mở thiết bị/ảnh đĩa ở chế độ tuyệt đối `O_RDONLY`, phân nhóm độ trễ đọc (`<50ms` tốt, `50-200ms` trung bình, `200ms-1s` chậm/yếu, `>1s`/EIO nguy cấp) kèm tạm dừng nhiệt bắt buộc (`>55°C` / `<=48°C`) và hủy tức thời.
  - `Monitor -> Automation -> Homelab & Fleet` tổng hợp tình trạng SMART, pool ZFS/Btrfs và diễn tập sao lưu từ xa kèm nút Tắt cảnh báo / Lưu trữ từng ổ đĩa.
  *(Lưu ý: `trim-bench` luôn từ chối chạy bài kiểm tra ghi nếu ổ đĩa đang ở trạng thái `Warning` hoặc `Failing`.)*
- **Xuất Gói Chẩn đoán RMA (`.zip`, `.pdf` 1.4, `.md`, `.json`)**:
  ```bash
  broomie smart rma-bundle /mnt/safe-drive/nvme0n1-rma.zip --device /dev/nvme0n1
  ```
- **Di tản Khẩn cấp Trước khi Hỏng Ổ (`smart evacuate`)**:
  Khi S.M.A.R.T. chuyển từ `Healthy` sang `Warning`/`Failing`, GUI tự động bật biểu ngữ Hướng dẫn Di tản. Ở CLI, Broomie đọc nguồn tuyệt đối `O_RDONLY`, ưu tiên cứu khóa SSH/GPG và kho Git chưa push trước tài liệu thông thường, và chặn cứng `SameDrive`:
  ```bash
  broomie smart evacuate --source /mnt/failing-ssd --dest /mnt/healthy-hdd/evac --dry-run
  broomie smart evacuate --source /mnt/failing-ssd --dest /mnt/healthy-hdd/evac --include-disk-image-fallback
  ```

---

## 4. Tiện ích Homelab & Mạng Nâng cao

### Phân tích Ổ đĩa Từ xa Chỉ đọc (`broomie analyze ssh://`)
Sử dụng trực tiếp `Command::new("ssh")` (không qua shell) với `-o BatchMode=yes -o ConnectTimeout=10 -o ClearAllForwardings=yes`, giữ nguyên xác thực khóa máy chủ nghiêm ngặt (không dùng `StrictHostKeyChecking=no`) và giới hạn payload 64 MiB:
```bash
broomie analyze ssh://admin@nas.local:2222/srv/storage --top 30 --flat
```

### Nâng cấp Cụm Homelab Từ xa (`broomie upgrade --remote`)
Luôn thăm dò ở chế độ chỉ đọc trên từng máy chủ trước, từ chối mọi tham số tiêm `-` hoặc metacharacter shell trong host/hook, và yêu cầu xác nhận trước khi áp dụng:
```bash
# Xem trước bản cập nhật trên cụm máy chủ
broomie upgrade --remote web1.lan db1.lan

# Áp dụng kèm hook không qua shell
broomie upgrade --remote admin@nas.local:2222 --apply --pre-hook "/usr/local/bin/pre-snapshot"
```

### Xuất Prometheus `/metrics`, Đẩy OTLP & Kênh Cảnh báo (`alert_sinks`)
Tắt mặc định. Khi bật với `:9100` hoặc `9100`, tự động chuẩn hóa về `127.0.0.1:9100` (không bao giờ mở ra `0.0.0.0` trừ khi bạn chỉ định tường minh) và chỉ phục vụ `GET /metrics` (trả `405` cho `POST`):
```bash
broomie status --prometheus :9100
# Kiểm tra: curl -s http://127.0.0.1:9100/metrics | head
```
Trong cả GUI (`Automation & Boot -> Exporters` / `Triggers`) và TUI (`Monitor -> Automation`, phím `[O]` / `[W]`), cấu hình OpenTelemetry (`[otlp]`) và các kênh `[[alert_sinks]]` (ntfy, Gotify, Slack, Discord, Telegram, webhook) hỗ trợ đẩy/gửi thử trực tiếp mà luôn che giấu token/mật khẩu nhúng.

### Dò Đa đường ECMP, Giao diện Mạng, Cổng Lắng nghe & Chỉ số Năng lượng (`PowerScore`)
- **Dò định tuyến đa đường ECMP, Linux `NETLINK_SOCK_DIAG`, PCAP Tóm tắt Luồng Tổng hợp, Wi-Fi, Giao diện Mạng & Trình duyệt Cổng Dev**: Thử nhiều luồng 5-tuple qua `paris-traceroute`/`traceroute`/`mtr`/`tracert` để phát hiện phân nhánh mạng, hoặc tự lùi trung thực về `SingleHopTcpFallback` (chỉ đo RTT TCP trực tiếp tới đích, không giả lập chặng trung gian) khi thiếu công cụ traceroute ngoài. Trên Linux, giám sát socket và băng thông truy vấn nhân trực tiếp qua `NETLINK_SOCK_DIAG` (`AF_NETLINK`, `NETLINK_INET_DIAG`) cho IPv4/IPv6 TCP + UDP (gồm QUIC/HTTP3/DNS, không tạo tiến trình `ss` mỗi nhịp; có dự phòng `ss -tinp` trong sandbox). Tab `Monitor -> Network` và Thanh tra Tiến trình gắn nhãn dịch vụ 6.000+ cổng cùng Quốc gia/ASN `.mmdb`, Wi-Fi SSID/RSSI/kênh, thiết bị LAN, thẻ giao diện mạng (IPv4/IPv6/gateway/DNS/tốc độ), bảng **Cổng đang lắng nghe** (`Copy URL`, lọc `:port`, dừng an toàn có xác nhận) và **Kết nối Socket đang mở** (`All | Listen | Established`) chỉ quét khi mở tab Mạng (`[L]`/`[s]`/`[y]`/`[x]` trong TUI):
  ```bash
  broomie network ecmp 1.1.1.1 --max-hops 24 --flows 4
  ```
  Kèm cấu hình phần cứng & thời gian chạy hệ thống, nhịp phân trang VM/swap-in, tiến trình chặn ngủ máy (`pmset`/`systemd-inhibit`/`powercfg`), công suất pin (`W`) & thời gian còn lại, ghim tiến trình `★` (`*`/`M`), thẻ dự báo số ngày còn lại của ổ đĩa, dòng thời gian Tự động & Cảnh báo nối sang `Causal Forensics`, so sánh `+ms/-ms` & xuất CSV hồ sơ khởi động (`[X]`), bảng Top tiến trình tiêu thụ năng lượng (`PowerScore`), và đo tốc độ đọc SSD an toàn (`[B]`).
- **Network Time Machine, GeoIP & PCAP Tóm tắt Luồng Tổng hợp**:
  ```bash
  broomie network timeline --since 7d --country US
  broomie network anomalies
  broomie network pcap-export /tmp/capture.pcap --max-packets 500
  ```
  Lưu ý: `broomie network pcap-export` xuất tệp **`.pcap` tóm tắt luồng tổng hợp** chứa siêu dữ liệu thống kê từ bộ đếm socket (không phải bản ghi bắt gói thô trên dây).
- **Pin Thiết bị Bluetooth & Năng lượng Tiến trình (`PowerScore`)**: Thu thập tự động trong `broomie status --sensors --json` và hiển thị trực tiếp trong mục **Giám sát → Phần cứng / Tiến trình** của GUI và TUI.

## Xem trước Không ghi Đĩa, Trình thanh tra Hex/Cấu trúc, Đĩa Ảo & Cứu hộ SQLite/Git

- **Xem trước Đa định dạng & Xem trước Trực tiếp (`O_RDONLY`)**:
  Tận dụng `ReadAt` độc lập con trỏ để xem trước tệp ngay trong khi Quét sâu đang chạy: trích xuất ảnh JPEG nhúng của Camera RAW (`CR3`/`CR2`/`NEF`/`ARW`/`DNG`) kèm EXIF, liệt kê tệp trong `ZIP`/`TAR`/OOXML (`.docx`/`.xlsx`/`.pptx`) kèm đoạn văn bản, tóm tắt trang/văn bản PDF, lược đồ & dòng mẫu SQLite 3 thuần Rust chỉ đọc (không mở nguồn bằng `rusqlite`), và siêu dữ liệu codec âm thanh/video (`MP4`/`MOV`/`MKV`/`MP3`/`FLAC`/`WAV`/`AVI`/`OGG`).
- **Giao diện Phân loại "Chuyện gì đã xảy ra?", Bản đồ Nhiệt, Mở khóa RAM & Hồ sơ Bằng chứng**:
  Mở đầu bằng 4 thẻ tình huống dẫn thẳng tới quy trình an toàn nhất trong khi vẫn giữ đủ 6 tab Khôi phục và tách biệt hoàn toàn với Dọn dẹp. Nhấn ô trên Bản đồ nhiệt Sector lỗi để gọi `analyze_bad_sector_impact` liệt kê các tệp bị ảnh hưởng; ngăn mở khóa trực tiếp trên RAM xuất hiện khi phát hiện phân vùng mã hóa; bộ lọc 1 chạm *"Ẩn tệp rác OS/NSRL & hỏng >50%"*; và cờ `--manifest` (hoặc ô chọn trong GUI) xuất `recovery_manifest.json` gồm băm BLAKE3, vùng dữ liệu và chứng nhận chỉ đọc `O_RDONLY`.
- **Trình thanh tra Hex & Cấu trúc Chỉ đọc (`broomie recover hex-inspect`)**:
  ```bash
  broomie recover hex-inspect ./evidence.vhd --offset 0 --length 512 --search-hex "50 4B 03 04"
  ```
  Tính biểu đồ entropy byte (phân biệt vùng mã hóa/nén với vùng 0/TRIM) và giải mã trực tiếp MBR, GPT, bản ghi NTFS MFT, inode/superblock ext4, ZIP, MP4 và SQLite.
- **Đọc Đĩa Ảo Thuần Rust (`O_RDONLY`) & Giải nén Btrfs Dạng luồng**:
  Tự động nhận diện **VHD** (fixed/dynamic), **VHDX**, **QCOW2**, **VMDK**, **macOS DMG (`koly`) & `.sparsebundle`**, **ảnh chia mảnh (`.001`, `.002`...)** và **E01** xuyên suốt Tier 3/4/RAID/Unlock/Preview/Hex. Tệp Btrfs nén (`ZLIB`/`LZO`/`ZSTD`) giải nén theo luồng với bộ đệm hằng số (`<= 4 MiB`), không còn giới hạn RAM 16 MiB.
- **Cứu hộ SQLite & Git Thuần Rust Chỉ đọc**:
  ```bash
  broomie recover sqlite ./corrupt.db --out /mnt/separate/salvaged.sqlite
  broomie recover git-salvage ./deleted_repo.img --out /mnt/separate/git_out
  ```
  `recover sqlite` đọc trang B-tree hỏng, freelist và `-wal`/`-shm` ở chế độ chỉ đọc tuyệt đối (không bao giờ checkpoint tệp nguồn) để xuất `.sqlite` hoặc `.sql` sang ổ đĩa tách biệt (chặn cứng `SameDrive`). `recover git-salvage` tách đối tượng zlib rời và luồng `.pack` v2/v3 (gồm `OFS_DELTA`/`REF_DELTA`) và tái dựng cây làm việc an toàn sang ổ đĩa khác.
