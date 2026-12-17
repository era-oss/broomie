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

1. **Tầng 1 (Hoàn tác 1-Click, OS Trash & Kho CoW)**:
   ```bash
   broomie recover undo --dry-run
   broomie recover trash --search "hop-dong"
   broomie vault list
   ```
   - **Thao tác nhanh Dọn Thùng rác (GUI & TUI)**: Các màn hình hỗ trợ chuyển vào Thùng rác (`Cleaner`, `Disk` `Large & Old` / `Duplicates & Media` / `Collector Basket`, `Apps & Startup` `Uninstaller` / `Orphans`, `DevCaches > Git Hygiene`; và `JunkRadar` trên TUI — ẩn khỏi các tab chỉ xóa vĩnh viễn Dev/AI/Agent) hiển thị nút/nhãn `Dọn Thùng rác` (quét theo yêu cầu hoặc bước kiểm đếm trước xác nhận trên GUI để chuyển tab không tự động quét; quét nền trên TUI) (`[E]` trên `Cleaner` / `Recovery`, `[X]` hoặc `[Alt+E]` không xung đột trên các tab dọn dẹp khác, giữ `[E]` là xuất `ncdu` trên `Disk`). Hộp thoại xác nhận luôn kiểm đếm trước nếu chưa tải, cảnh báo rõ **TOÀN BỘ tệp trong Thùng rác HĐH (kể cả tệp xóa ngoài Broomie)** sẽ bị xóa vĩnh viễn, yêu cầu ô tick/`[Space]` cùng đếm ngược 5 giây trên GUI trước khi chạy `EmptyTrash` (ghi cả `operations.log` lẫn SQLite `recovery.empty_trash`), chặn trong chế độ chỉ đọc và hỗ trợ chạy thử `DryRun`.
2. **Tầng 2 (Bản chụp CoW / Shadow Copy & Snapper)**:
   ```bash
   broomie recover snapshots list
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
- **Virtual Software RAID / NAS (`raid-scan`)**: Lắp ghép hoàn toàn chỉ đọc cho `RAID 0`, `RAID 1`, `RAID 5`, `RAID 6` (tái tạo 2 lỗi song song bằng Reed-Solomon GF(2^8)), `RAID 10`, tự đọc siêu khối `mdadm` v1.2 và ghép tầng `Synology SHR`:
  ```bash
  # Thử nghiệm RAID-5 bị mất 1 ổ đĩa ("missing") chỉ đọc
  broomie recover raid-scan \
    --level raid5 \
    --layout left-symmetric \
    --chunk-size 64K \
    --disk /mnt/backup/disk0.img \
    --disk missing \
    --disk /mnt/backup/disk2.img
  ```

---

## 3. DriveDx S.M.A.R.T., Gói Chẩn đoán RMA PDF & Di tản Khẩn cấp

- **Diễn giải S.M.A.R.T. & Ước lượng Tuổi thọ SSD**:
  ```bash
  broomie smart story --device /dev/nvme0n1
  broomie smart trim-bench --device /dev/nvme0n1 --benchmark-dir /tmp
  ```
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
