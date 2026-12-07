# Tham chiếu Dòng lệnh CLI (`broomie v1.0.0`)

Nhị phân `broomie` cung cấp TUI 10 tab + lớp phủ khi chạy không có lệnh con, đồng thời cung cấp đầy đủ các lệnh con CLI có thể kịch bản hóa với `--json`, `--dry-run`, và `--standalone`.

---

## 1. Cú pháp Tổng quát & Cờ Toàn cục

```bash
broomie [CỜ TOÀN CỤC] [LỆNH CON]
```

| Cờ / Biến môi trường | Mô tả |
| :--- | :--- |
| `--standalone` / `BROOMIE_NO_DAEMON=1` | Bỏ qua daemon nền và chạy trực tiếp trong tiến trình hiện tại. |
| `-V`, `--version` | In phiên bản chính xác (`broomie 1.0.0`). |
| `-h`, `--help` | Hiển thị trợ giúp cho bất kỳ lệnh hoặc lệnh con nào. |

---

## 2. Dọn dẹp, Lập kế hoạch & Quy tắc

| Lệnh | Mô tả & Tùy chọn Chính |
| :--- | :--- |
| `broomie care` | Đánh giá **Smart Care 1-Click** (`--apply`, `--dry-run`, `--check-context` kiểm tra pin/giờ yên tĩnh/agent đang chạy, `-y`, `--json`). |
| `broomie scan` | Quét cache và rác chỉ đọc (`--profile <quick\|dev\|deep>`, `--detach`, `--json`). |
| `broomie clean` | Dọn mục rác (mặc định chuyển vào **Thùng rác**; `--dry-run`, `--permanent`, `--shred`, `--only <ID>`, `--profile`, `--elevate`, `--password-stdin`, `--external <PATH>`, `--report-file <PATH>`, `--apply-plan <FILE> --verify-sha256 <HEX>`, **`--emit-script <PATH>`** xuất tệp `.sh`/`.ps1` mà không xóa). |
| `broomie dev` | Quét/dọn toolchain & dự án (`--idle-days <N>`, `--sweep-days <N>`, `--all`, `--clean`, `--dry-run`). Lệnh con: `models`, `agent-storage`, `git`, `infra`, `worktree-dedupe`, `worktree-create`, `worktree-prune`. |
| `broomie plan` | Sinh kế hoạch dọn dẹp (`--profile`, `--mode <dry-run\|trash\|permanent\|shred>`, `--out <FILE>`, `--json`). Lệnh con tiêu thụ đề xuất ký mật mã `broomie://plan/<hash>`: `plan verify <TARGET> [--file <FILE>]` và `plan apply <TARGET> [--dry-run] [-y]`. |
| `broomie installers` | Quét/dọn bộ cài đặt đã tải (`.dmg`, `.pkg`, `.deb`, `.AppImage`, `.msi`; `--clean`, `--dry-run`). |
| `broomie hygiene` | Quản lý hồ sơ tự động vệ sinh định kỳ: `list`, `run [PROFILE] [--dry-run]`, `install-timer`, `uninstall-timer`, `status`. |
| `broomie hygiene-deep` | Gói vệ sinh sâu Dev & Media: `sanitize-names <PATH> [--apply]`, `scan-media-elf <PATH>`, `wipe-free <DIR> [--max-mb <N>] [--zero-fill] [--dry-run]`. |
| `broomie rules` | Nhập & kiểm lỗi quy tắc: `import-cleanerml <XML>`, `install <TOML> [--dry-run]`, **`import-winapp2 <INI> [--sha256 <HEX>] [--dry-run]`**. |
| `broomie analytics` | Thống kê dung lượng đã thu hồi theo chuỗi thời gian (`--days <N>`, `--json`). |
| `broomie history` | Xem nhật ký kiểm toán dọn dẹp & tối ưu từ `telemetry.db` (`--limit <N>`, `--json`). |

### Ví dụ nhanh: Xuất kịch bản và Kế hoạch Ký mật mã

```bash
# Xuất kịch bản POSIX .sh để kiểm tra thủ công, không xóa tệp nào
broomie clean --profile quick --emit-script /tmp/broomie-preview.sh

# Kiểm tra và thực thi đề xuất ký mật mã từ broomie-mcp
broomie plan verify broomie://plan/<hash> --file /tmp/proposal.json
broomie plan apply /tmp/proposal.json --dry-run
```

---

## 3. Bảo mật, Khóa bí mật & Kho Cách ly

| Lệnh | Mô tả & Tùy chọn Chính |
| :--- | :--- |
| `broomie secret-run` | Chạy lệnh độc lập tiền-runtime (bỏ qua daemon IPC & thông báo cập nhật), đọc bí mật từ OS Keychain và tiêm duy nhất qua biến môi trường tiến trình con:<br>`broomie secret-run --service <S> --key <K> [--env <VAR>] -- <LỆNH> [THAM_SỐ...]` |
| `broomie audit` | Kiểm toán bảo mật & quyền riêng tư:<br>• `audit persistence [--all] [--vt-lookup <SHA256>]`<br>• `audit secrets [--max-files <N>] [--fix-ssh <PATH>] [--filter <CEL>] [--verify-live] [--dry-run]`<br>• `audit mcp [--probe-live] [--pin <SERVER_ID>] [--project-root <DIR>]`<br>• `audit permissions` |
| `broomie quarantine` | Trình quét PUP/adware ngoại tuyến & Kho Cách ly mã hóa `.bqv` (ChaCha20-Poly1305):<br>• `quarantine list [--status <quarantined\|restored\|purged>] [--limit <N>]`<br>• `quarantine scan [PATH...]`<br>• `quarantine restore <ID> [--dest <DIR>] [--conflict <rename\|skip>] [--dry-run] [-y]`<br>• `quarantine purge <ID> [-y]` |
| `broomie scrub` | Kiểm tra hoặc xóa sạch siêu dữ liệu nhúng (EXIF/XMP/PDF) không mất chất lượng (`<PATHS...>`, `--inspect`, `--dry-run`). |
| `broomie sanitize probe <PATH>` | Thăm dò loại phương tiện lưu trữ (SSD wear-leveling, CoW) và hướng dẫn xóa theo NIST SP 800-88 Rev. 2. |

---

## 4. Phân tích Ổ đĩa, Trùng lặp & Ứng dụng / Nâng cấp

| Lệnh | Mô tả & Tùy chọn Chính |
| :--- | :--- |
| `broomie analyze [PATH\|URI]` | Phân tích cây ổ đĩa cục bộ hoặc **từ xa chỉ đọc qua `ssh://[user@]host[:port]/path`**: `--top`, `--large <SIZE>`, `--age-days`, `--basis <allocated\|apparent>`, `--flat`, `--extensions`, `--age-matrix`, `--breakdown`, `--color-by`, `--save-snapshot`, `--list-snapshots`, `--diff`, `--export-ncdu`, `--export-ncdu2`, `--import-ncdu2`, `--btrfs-compsize`, `--btrfs-qgroups`, `--packages`, `--detach`. |
| `broomie dupes [PATH]` | Tìm tệp trùng lặp BLAKE3, media cảm nhận (`--media --max-distance <N> --include-video`), tệp hỏng (`--broken-files`), sai đuôi mở rộng (`--bad-extensions`), thư mục rỗng (`--empty`), symlink gãy (`--broken-symlinks`); hành động: `--action <trash\|reflink\|hardlink\|extent-dedupe>`, `--emit-script`, `--detach`. |
| `broomie uninstall [APP]` | Gỡ ứng dụng & tàn dư (`--remnants-only`, `--keep-data`, `--orphans`, `--reset`, `--force <PATH>`). Lệnh con: `uninstall trace {start,diff,list,delete}`. |
| `broomie outdated` | Kiểm tra gói lỗi thời qua hơn 20 trình quản lý gói. |
| `broomie upgrade` | Nâng cấp đồng bộ cục bộ (`--apply`, `--dry-run`, `--manager`, `--exclude-manager`, `--pin`, `--min-age-days`, `--snapshot`) hoặc **nâng cấp cụm Homelab từ xa (`--remote <HOST_SPEC>... [--pre-hook <CMD>] [--post-hook <CMD>]`)**. |
| `broomie bundle` | Quản lý cấu hình máy khai báo: `bundle export [--out <FILE>]`, `bundle diff <FILE>`, `bundle verify <FILE>`. |

---

## 5. Giám sát, Coding Agents & Homelab

| Lệnh | Mô tả & Tùy chọn Chính |
| :--- | :--- |
| `broomie status` | Telemetry trực tiếp & máy chủ Prometheus: `--json`, `--watch --interval <S> --count <N>`, `--bandwidth [--packet-probe]`, `--sensors`, `--boot`, **`--prometheus [ADDR]`** (mặc định `:9100` → `127.0.0.1:9100`). |
| `broomie telemetry` | Thăm dò trực tiếp: `bandwidth [--packet-probe]`, `sensors`, `boot`. |
| `broomie monitor` | Mở thẳng tab Giám sát của TUI, hoặc kiểm tra khóa tệp không giao diện bằng **`broomie monitor --locks <PATH>... [--json]`**. |
| `broomie smart` | S.M.A.R.T. dự đoán & phần cứng: `smart` (mặc định), `smart story [--device <DEV>]`, `smart trim-bench [--benchmark-dir <DIR>]`, `smart rma-bundle <OUT_PATH>`, **`smart evacuate --source <DIR> --dest <DIR> [--allow-unknown-dest] [--dry-run]`**. |
| `broomie network` | Network Time Machine & Homelab: `timeline [--since <DUR>] [--country <CC>] [--process <NAME>]`, `anomalies`, `pcap-export <OUT> [--max-packets <N>]`, `pcap-inspect <PATH>`, **`ecmp <TARGET> [--max-hops <N>] [--flows <N>]`**. |
| `broomie agents` | Quản lý 40+ coding agent: `list [--anomalies-only] [--duplicates]`, `reap [PID] [--force] [--tree]`, **`usage [--statusline] [--harness <ID>]`**, **`flight {list,rewind <SESSION_ID> [--terminate]}`**. |
| `broomie sleep` | Tạm ngủ ứng dụng có hoàn tác: `list`, `sleep <APP_ID> [--pid <PID>...]`, `wake <APP_ID>`. |
| `broomie triggers` | Quy tắc kích hoạt theo telemetry: `list`, `evaluate`, `add --name ... --metric ... --threshold ...`, `remove <ID>`. |
| `broomie report` / `radar` | Báo cáo Junk Radar (`--since <7d> --format <table\|json\|md>`) và chụp định kỳ (`radar snapshot`, `radar install-timer`). |
| `broomie sentinel` | Sentinel chỉ đọc theo dõi thùng rác/gỡ ứng dụng: `run`, `status`, `events`, `install`, `uninstall`, `clean <EVENT_ID>`. |
| `broomie cloud` / `privacy` / `extensions` | `cloud {summary,dehydrate}`, `privacy {domains,traces}`, `extensions list`. |

---

## 6. Khôi phục Dữ liệu (`recover`) & Kho CoW (`vault`)

| Lệnh | Mô tả & Tùy chọn Chính |
| :--- | :--- |
| `broomie vault` | Kho bảo vệ CoW (`FICLONE`/`clonefile`): `protect <PATH>`, `list`, `restore <ID> [--dest <PATH>]`, `prune`. |
| `broomie recover undo` | Hoàn tác 1-click phiên dọn rác gần nhất (`--session <ID>`, `--dry-run`). |
| `broomie recover trash` | Tìm kiếm, khôi phục hoặc dọn OS Trash (`--search`, `--restore <IDS>`, `--dest`, `--empty`). |
| `broomie recover snapshots` | `list`, `browse <ID> [REL_PATH]`, `restore <ID> <REL_PATHS...> --dest <DIR>`. |
| `broomie recover snapper` | `diff [--config <NAME>] <PRE> <POST>`, `rollback [--config <NAME>] <ID> [--dry-run]`. |
| `broomie recover drives` | Liệt kê ổ đĩa hoặc kiểm tra chi tiết (`--inspect <DEV\|IMG>`, `--unlocked-session <ID>`). |
| `broomie recover partitions` | Tìm phân vùng đã xóa / GPT dự phòng hoặc quét phân vùng (`<SOURCE>`, `--scan-partition <INDEX>`). |
| `broomie recover scan` | Quét sâu (`<SOURCE>`, `--mode <unused\|full>`, `--types`, `--resume`, `--unlocked-session`, `--detach`). |
| `broomie recover export` | Xuất kết quả sang ổ vật lý khác (`<SESSION_ID> --dest <DIR> [--ids ...] [--allow-unknown-dest]`). |
| `broomie recover image` / `ddrescue` | Tạo/tiếp tục ảnh đĩa `.img` + `.map` (`--ddrescue`, `--domain-map <MAP>`, `--allocated-only`, `--fill-mode <MARKER>`, `--thermal-pause <C>`, `--thermal-resume <C>`, `--detach`). |
| `broomie recover repair-mp4` | Sửa MP4/MOV hỏng (`--broken <FILE> --reference <FILE> --out <FILE> [--strategy <strict\|interleaved\|headerless>]`). |
| `broomie recover macb` | Dựng dòng thời gian SleuthKit `mactime` MACB (`<SOURCE>`, `--csv`, `--cluster-window-secs`). |
| `broomie recover search` | Tìm kiếm từ khóa/regex trong vùng chưa phân bổ (`<SOURCE> -p <PATTERN> [--regex] [-i] [--raw]`). |
| `broomie recover unlock` | Mở khóa `luks2` / `bitlocker` / `filevault` chỉ trong RAM (`<SOURCE> --passphrase-stdin \| --recovery-key-stdin [--scan]`). |
| `broomie recover acr-stitch` | Ghép video camera GoPro/DJI/Sony/Insta360 không cần tệp mẫu (`<SOURCE> --out <DIR> [--include-lrv]`). |
| `broomie recover raid-scan` | Lắp ghép Virtual RAID chỉ đọc (`--level <raid0\|raid1\|raid5\|raid6\|raid10> --disk <PATH\|missing>... [--inspect-only]`). |
| `broomie recover sessions` | Quản lý phiên đã lưu: `list`, `show <ID>`, `delete <ID>`. |

---

## 7. Hệ thống, Tối ưu, MCP, Helper, Completions & Manpage

| Lệnh | Mô tả & Tùy chọn Chính |
| :--- | :--- |
| `broomie doctor` | Kiểm tra OS, kiến trúc, quyền, trình quản lý gói, toolchain và `StandardPaths`. |
| `broomie optimize` | Quét tối ưu hóa hệ thống; `optimize apply <ID> [--dry-run] [--elevate]`; `optimize wsl-compact` (Windows). |
| `broomie touchid` / `slim` | macOS: cấu hình Touch ID sudo (`status\|enable\|disable`) và thu gọn nhị phân Universal ARM64. |
| `broomie startup` / `autostart` | Quản lý ứng dụng khởi động OS (`startup {list,enable,disable}`) và tự chạy Broomie (`autostart enable --mode <daemon\|gui\|sentinel>`). |
| `broomie update` | Kiểm tra/cài đặt phát hành mới từ GitHub có xác minh SHA-256 (`--check`, `--apply`, `--force`). |
| `broomie mcp` | Khởi chạy máy chủ MCP chỉ đọc (41 công cụ) qua stdio JSON-RPC 2.0. |
| `broomie helper` | Quản lý dịch vụ tùy chọn tối giản quyền `broomie-helper`: `install [--dry-run]`, `uninstall [--dry-run]`, `status`. |
| `broomie daemon` | Quản lý daemon nền: `run`, `start`, `stop [--force]`, `status`, `jobs`, `attach <JOB_ID>`, `cancel <JOB_ID>`, `schema`. |
| `broomie completions <SHELL>` | Sinh script tự động hoàn thành lệnh cho `bash`, `zsh`, `fish`, `powershell`, `elvish`. |
| `broomie manpage` | Sinh trang hướng dẫn `man(1)` roff xác định (không phụ thuộc ngày hiện tại, không kèm thông báo cập nhật). |

```bash
# Tạo tệp manpage và shell completions cục bộ
broomie manpage > /usr/local/share/man/man1/broomie.1
broomie completions zsh > "${fpath[1]}/_broomie"
```
