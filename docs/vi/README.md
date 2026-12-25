<div align="center">

<img src="../../assets/icons/broomie.svg" width="96" alt="Broomie" />

# Broomie

**Bộ công cụ Rust đa nền tảng để dọn dẹp hệ thống & cache lập trình viên, khôi phục dữ liệu 4 tầng (Giai đoạn A/B/C), giám sát tài nguyên trực tiếp, xử lý tiến trình coding agent treo, phân tích ổ đĩa, tiện ích Homelab và máy chủ MCP chỉ đọc an toàn — đi kèm GUI GPU bản địa, TUI và CLI.**

[![CI](https://github.com/era-oss/broomie/actions/workflows/ci.yml/badge.svg)](https://github.com/era-oss/broomie/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/era-oss/broomie)](https://github.com/era-oss/broomie/releases/latest)
[![License](https://img.shields.io/badge/license-GPLv3-blue)](../../LICENSE)
[![Rust Edition](https://img.shields.io/badge/rust-Edition%202024-orange)](architecture.md)
[![Platforms](https://img.shields.io/badge/platforms-Linux%20%C2%B7%20macOS%20%C2%B7%20Windows-informational)](#cài-đặt)

[English README](../../README.md) · [Tính năng nổi bật](#tính-năng-nổi-bật-v0100--v200) · [Cài đặt](#cài-đặt) · [Kiến trúc 13 Crate](architecture.md) · [Mô hình An toàn](safety-model.md) · [Tham chiếu CLI](cli-reference.md)

</div>

---

## Tổng quan Giao diện

Broomie kết hợp một lõi Rust độc lập giao diện (`broomie-core` trong không gian làm việc **13 crate**) với bốn giao diện chuyên biệt:

| Giao diện | Tệp nhị phân | Công nghệ | Điểm nổi bật |
| :--- | :--- | :--- | :--- |
| **Desktop GUI** | `broomie-gui` | `anomalyco/rune` + `rune-kit` | Ứng dụng GPU bản địa · **Kiến trúc Sidebar 5 Nhóm** (15 mục: `Tổng quan` + 5 nhóm `Dọn dẹp & Lưu trữ`, `Ứng dụng & Tối ưu`, `An toàn & Khôi phục`, `Giám sát & AI`, `Hệ thống & Ứng dụng` gồm mục riêng `Lịch dọn dẹp`, `Ứng dụng & Gỡ bỏ`, `Cập nhật`, `Thông tin` + chân trang ghim `Nhật ký & Lỗi`, tách biệt hoàn toàn `Dọn dẹp` & `Khôi phục`) · Space Lens 3.0 (4 chế độ xem: `Treemap`, `Sunburst`, `Miller Columns`, `Flat Files`) · Tray Live Popover & Lau màn hình 15s · 8 giao diện · 7 ngôn ngữ (EN/VI/JA/zh-CN/DE/FR/ES) |
| **Terminal UI** | `broomie` | `ratatui` + `crossterm` | **TUI 5 Nhóm / 14 mục + lớp phủ `Nhật ký & Tác vụ`** đồng bộ 1:1 với Desktop GUI · Điều hướng Vim & chuột · Đồ thị Unicode Braille · Command Palette (`Ctrl+P`) · Thích ứng `80×24` · 8 giao diện · 7 ngôn ngữ (EN/VI/JA/zh-CN/DE/FR/ES) |
| **CLI** | `broomie <lệnh>` | `clap` | Đầy đủ lệnh kịch bản hóa (`care`, `clean --emit-script`, `dev`, `analyze ssh://`, `dupes`, `agents`, `recover`, `vault`, `quarantine`, `secret-run`, `plan`, `smart`, `network`, `upgrade --remote`, `status --prometheus`, `completions`, `manpage`) · `--json` · `--dry-run` |
| **MCP Server** | `broomie mcp` | stdio JSON-RPC 2.0 | **66 công cụ chỉ đọc tuyệt đối** (`--profile core\|dev\|security\|recovery\|full`, `broomie mcp install`, `readOnlyHint: true`, `destructiveHint: false`) · Cô lập hoàn toàn khỏi daemon và `broomie-helper` · Không ghi 1 byte nào lên đĩa |

---

## Kiến trúc 13 Crate & Giao diện Sidebar 5 Nhóm

Không gian làm việc Rust Edition 2024 (`resolver = "3"`, phiên bản `2.8.1`, giấy phép `GPL-3.0-only`) gồm **13 crate** sắp xếp theo đồ thị không chu trình (DAG):

- **Tầng 0**: `broomie-platform` (đường dẫn `StandardPaths`, nâng quyền cục bộ, tiến trình, CoW `try_cow_clone_file`, Keychain OS, SHA-256) · `broomie-storage` (SQLite nhúng `SCHEMA_V15`, WAL + `ReaderPool`, `query_only = ON` khi chỉ đọc).
- **Tầng 0.5**: `broomie-helper` (daemon tối giản quyền **tùy chọn 100%**, xác thực ngang hàng `SO_PEERCRED`/`LOCAL_PEERCRED` và SDDL Windows, đúng 4 RPC hẹp + `Ping`, kiểm tra tải thử eBPF trên Linux + dự phòng `/proc` `UserSpaceFallback`).
- **Tầng 1**: `broomie-cleaners` · `broomie-monitor` · `broomie-analyzer` · `broomie-recovery`.
- **Tầng 2**: `broomie-core` (`SafetyGuard`, `SignedCleanupProposal`, `DaemonControl`, cầu nối khôi phục, `--emit-script`, di tản khẩn cấp).
- **Tầng 2.5**: `broomie-i18n` (7 ngôn ngữ `EN`/`VI`/`JA`/`zh-CN`/`DE`/`FR`/`ES`, đồng bộ 100% khóa cho GUI, TUI và CLI).
- **Tầng 3**: `broomie-mcp` · `broomie-tui` · `broomie-gui` · `broomie-cli`.

### Cấu trúc Sidebar 5 Nhóm đồng bộ giữa `broomie-gui` (15 mục) & `broomie-tui` (14 mục + lớp phủ)

- **Sidebar 5 Nhóm GUI (15 `GuiSection`: mỏ neo đầu `Tổng quan` + 5 nhóm + chân trang ghim `Nhật ký & Lỗi`, không có hàng tab phụ `hub-section-tabs`, giữ nguyên cả 14 mục điều hướng giữa `Tiêu chuẩn` / `Nâng cao`)**:
  - **Tổng quan (`Overview`)**: `Tổng quan` (`Dashboard`) — điểm sức khỏe 0–100 (tích hợp nút xuất SVG/PNG), Smart Care 1-Click, xu hướng dung lượng đã giải phóng, cảnh báo ổ đĩa & S.M.A.R.T.
  1. **Dọn dẹp & Lưu trữ (`Clean & Storage`)**: `Hệ thống & Riêng tư` (`Cleaner`), `Cache Dev & AI` (`DevCaches` — toolchain, mô hình AI, kho lưu trữ agent, Git Worktree CoW, **Docker & Containers** đa ngữ cảnh `docker`/`podman`/Apple `container`/`nerdctl`/`finch` với xác nhận volume nghiêm ngặt, dọn Dev mặc định Xóa vĩnh viễn nhanh với tùy chọn `--trash`), `Ổ đĩa & Space Lens` (`Disk` — Space Lens 3.0 `Treemap`, `Sunburst`, `Miller Columns`, `Flat Files`, Media Dupes 2.0, kiểm tra tệp lỗi, ảnh chụp đĩa), và `Lịch dọn dẹp` (`Schedules` — bố cục Master–Detail 2 cột đồng nhất GUI/TUI với 1 công tắc tự lưu cho mỗi hồ sơ, hẹn giờ cố định theo giờ/thứ hoặc chu kỳ tương đối, điều kiện tạm hoãn Smart Care áp dụng cho `--scheduled`, và cảnh báo lệch trạng thái OS timer).
  2. **Ứng dụng & Tối ưu (`Apps & Tune`)**: `Ứng dụng & Gỡ bỏ` (`AppsStartup` — Uninstaller 2.0, Dữ liệu mồ côi, Cập nhật ứng dụng & gói, Quản lý khởi động, cùng Extension trình duyệt & Kiểm tra tiến trình nền ở chế độ Nâng cao) và `Tối ưu hóa` (`Optimize` — bộ tối ưu 36 quy tắc, Secret Hygiene 2.0, Quyền riêng tư, System Doctor).
  3. **An toàn & Khôi phục (`Safety & Recovery`)**: `Khôi phục` (`Recovery`) — tách biệt hoàn toàn khỏi `Dọn dẹp & Lưu trữ`, gồm 6 tab con lọc theo chế độ (`Thùng rác & Hoàn tác`, `Kho bảo vệ CoW`, `Bản chụp nhanh`, + Nâng cao: `Kho Cách ly .bqv`, `Quét sâu & Khôi phục thô`, `Ảnh đĩa & Phiên làm việc`).
  4. **Giám sát & AI (`Monitor & AI`)**: `Giám sát hệ thống` (`Monitor` với 5 mục con đồng bộ 1:1 GUI/TUI: `Overview`, `Processes`, `Hardware & Sensors`, `Network`, và `Automation & Boot` ở chế độ Nâng cao — dải thông số CPU/OS/uptime, nhịp phân trang VM/swap-in, huy hiệu dự báo ngày còn lại của ổ đĩa, biểu đồ 900 mẫu `1m|5m|15m`, cụm nhân P/E, cấu phần RAM, ghim tiến trình `★` nổi lên đầu, tiến trình chặn ngủ máy & công suất/ETA pin, giao diện mạng trực tiếp + Dev Listening Ports (`Copy URL`, lọc `:port`, dừng an toàn) + Active Socket Inspector (`[L]`/`[s]`), Top tiến trình tiêu thụ năng lượng, đo tốc độ đọc SSD an toàn, Wi-Fi trực tiếp & láng giềng LAN, gắn nhãn dịch vụ/GeoIP/ASN trên kết nối xa, dòng thời gian Tự động & Cảnh báo liên kết sang `Causal Forensics`, so sánh `+ms/-ms` & xuất CSV hồ sơ khởi động (`[X]`), gửi thử Alert Sinks & đẩy thử OTLP, cây tiến trình, thanh tra PID & rào chắn thoát an toàn, cảm biến quạt/nhiệt/GPU và xuất JSON/Markdown), `Coding Agent` (`Agents`), `Radar Rác` (`JunkRadar`).
  5. **Hệ thống & Ứng dụng (`App & System`)**: `Cài đặt` (`Settings` với 7 tab con: 5 ở Tiêu chuẩn + `Bộ dữ liệu` & `Dịch vụ Hỗ trợ` ở Nâng cao), `Cập nhật` (`Update` — trang cập nhật phần mềm riêng có Ghi chú phát hành lên cao và lưu tức thì tùy chọn tự kiểm tra), và `Thông tin` (`About` — Brand Hero, sao chép thông tin hệ thống, cam kết an toàn, giấy phép & kho mã nguồn).
  - **Ghim cuối thanh bên**: `Nhật ký & Lỗi` (`Logs`), nút chuyển `Tiêu chuẩn | Nâng cao` & nút `Độc lập / Daemon` mở ngăn kéo `Tác vụ nền`.
- **TUI 5 Nhóm / 14 Mục + Lớp phủ `[L]`/`F9`**: `[1] Tổng quan`, nhóm `Dọn dẹp & Lưu trữ` (`[2] Dọn rác`, `[3] Dọn dẹp Developer`, `[4] Ổ đĩa` tích hợp Trùng lặp, `Lịch dọn dẹp`), nhóm `Ứng dụng & Tối ưu` (`[5] Ứng dụng & Gỡ bỏ`, `[6] Tối ưu`), nhóm `An toàn & Khôi phục` (`[7]`/`[R] Khôi phục` tách biệt hoàn toàn), nhóm `Giám sát & AI` (`[8] Giám sát`, `[9] Agent AI`, `Radar Rác` độc lập), nhóm `Hệ thống & Ứng dụng` (`[0]`/`,`/`Alt+,` `Cài đặt`, `Cập nhật`, `Thông tin`), cùng lớp phủ `[L]`/`F9` (`Nhật ký & Tác vụ`).

---

## Tính năng nổi bật (`v0.10.0` – `v2.8.1`)

### Dọn dẹp Thông minh, Dữ liệu Lai & Bảo mật Quy tắc
- **Smart Care & Dọn dẹp Lai**: Kết hợp mô-đun Rust với quy tắc TOML (`rules/`) và bộ kiểm lỗi **`Winapp2.ini` nghiêm ngặt** (kiểm tra SHA-256 tùy chọn, **không bao giờ** chuyển `RegKey#` thành công cụ dọn registry, chặn mẫu đường dẫn người dùng quá rộng như `C:\Users\*`, `$HOME/*`).
- **`--emit-script` & Đề xuất Ký mật mã**: Xuất kịch bản `.sh`/`.ps1` có thể kiểm toán trước khi xóa (`--emit-script`), hoặc lập kế hoạch qua `SignedCleanupProposal` (`broomie://plan/<hash>`) sử dụng BLAKE3 MAC.
- **Tạm ngủ ứng dụng (`Sleep Mode`) & `WipeFreeSpace`**: Tạm dừng tiến trình nền nặng (`SIGSTOP`/`SIGCONT`, `NtSuspendProcess`/`NtResumeProcess`) có hoàn tác, và xóa vùng trống có giới hạn kèm cảnh báo hao mòn SSD/NVMe TRIM.
- **Trình gỡ cài đặt 2.0 & Kho Cách ly `.bqv`**: Hơn 300 bản thiết kế ứng dụng (`app_blueprints.toml`), theo dõi cài đặt trước/sau (`uninstall trace`), phân loại tàn dư 4 mức tin cậy, trình quét PUP/Adware ngoại tuyến và Kho Cách ly mã hóa **ChaCha20-Poly1305 AEAD** (`.bqv`).

### Space Lens 3.0, Media Dupes 2.0 & Vệ sinh Chuyên sâu
- **Space Lens 3.0 (4 chế độ xem: `Treemap`, `Sunburst`, `Miller Columns`, `Flat Files`)**: Hỗ trợ biểu đồ phân bổ `Treemap` vuông hóa, `Sunburst` đồng tâm, `Miller Columns` nhiều cột, và danh sách `Flat Files` phẳng (kèm cây tỷ lệ kiểu `dust`, ma trận tuổi tệp Năm × Tháng, phân loại MIME/phần mở rộng), NTFS `$MFT`, Btrfs `compsize`/`qgroup`, `ncdu` JSON & `ncdu 2.6+` Zstd nhị phân, cùng Rổ thu thập (`Collector Basket`) có rà soát rủi ro.
- **Media Dupes 2.0 & Vệ sinh Dev/Media (`hygiene-deep`)**: Khử trùng lặp chính xác BLAKE3 hai pha, khử trùng lặp cảm nhận ảnh/âm thanh/video (`ffmpeg`), lọc tệp hỏng/sai đuôi mở rộng, chuẩn hóa tên tệp (loại bỏ ký tự Bidi ẩn), phát hiện video lỗi và tệp ELF chưa strip.
- **Khử trùng lặp Worktree bằng CoW (`worktree-dedupe`)**: Dùng `FICLONE`/`clonefile` chia sẻ khối dữ liệu `node_modules`, `.venv`, `target` giữa các Git worktree mà không dùng hardlink.

### Trung tâm Coding Agent 2.0, `ccusage`, `secret-run` & Ambient Tray
- **40+ Coding Agent & Kiểm toán MCP 2.0**: Phát hiện cây tiến trình Claude Code, Codex, Gemini CLI, Cursor, Windsurf, Zed, Antigravity, OpenCode, Cline, Roo, Aider, Copilot...; phát hiện bão MCP trùng lặp; ghim baseline BLAKE3 schema MCP và kiểm tra luồng dữ liệu độc hại.
- **Theo dõi `ccusage` & Agent Flight Recorder**: Đọc tăng dần tệp JSONL (hơn 500 MiB trong `< 50ms`) để tính token/prompt-cache/chi phí USD; tạo điểm khôi phục CoW cho phiên agent tự trị cao (`agents flight rewind`).
- **`broomie secret-run` & Di trú OS Keychain**: Di chuyển khóa bí mật ra khỏi cấu hình JSON/TOML văn bản thuần vào OS Keychain (`security`, `secret-tool`, Win32 Credential Vault) kèm bản sao lưu CoW, và tiêm bí mật trực tiếp qua biến môi trường tiến trình con mà không lộ ra tham số dòng lệnh hay nhật ký.
- **Ambient Tray Popover & Chế độ lau màn hình 15 giây**: Cửa sổ bật lên khay hệ thống dựng sẵn (`< 80ms`), mini-widget nổi và khóa lau bàn phím/màn hình 15 giây.

### Giám sát Trực tiếp, Network Time Machine & Tiện ích Homelab
- **DriveDx S.M.A.R.T., Gói RMA PDF & Di tản Khẩn cấp**: Diễn giải S.M.A.R.T. bằng ngôn ngữ tự nhiên, ước lượng tuổi thọ SSD, xuất gói chẩn đoán RMA (`.pdf` 1.4, `.md`, `.json`, `.zip`), và tự động bật trình hướng dẫn di tản chỉ đọc khi ổ chuyển từ `Healthy` sang `Warning`/`Failing`.
- **Network Time Machine, GeoIP & Cảnh báo Bất thường**: Giám sát socket/băng thông Linux trực tiếp qua `NETLINK_SOCK_DIAG` (IPv4/IPv6 TCP + UDP gồm QUIC/HTTP3/DNS, không tạo tiến trình `ss` mỗi nhịp; có dự phòng `ss -tinp` trong sandbox), tổng hợp lưu lượng lịch sử phân tầng 24h / 30 ngày / 365 ngày (`SCHEMA_V15`), bộ đọc `.mmdb` thuần Rust ngoại tuyến, xuất/kiểm tra **`.pcap` tóm tắt luồng tổng hợp** có giới hạn (siêu dữ liệu luồng, không phải bắt gói thô trên dây), cảnh báo tiến trình lạ/Wi-Fi Evil-Twin/thiết bị LAN mới, danh mục 6.000+ cổng dịch vụ.
- **Tiện ích Homelab**: Phân tích ổ đĩa từ xa chỉ đọc (`broomie analyze ssh://`), nâng cấp cụm từ xa (`broomie upgrade --remote` có kiểm tra trước), xuất OpenMetrics/Prometheus `/metrics` mặc định `127.0.0.1` (`broomie status --prometheus`), dò đa đường ECMP (`broomie network ecmp`, tự động lùi minh bạch về `SingleHopTcpFallback` khi thiếu công cụ traceroute ngoài), pin thiết bị Bluetooth, và chỉ số năng lượng tiến trình (`PowerScore`).

### Bộ Khôi phục Dữ liệu Chuyên sâu (Giai đoạn A / B / C)
- **Tuyệt đối `O_RDONLY` (0 byte ghi lên nguồn)**:
  - **Giai đoạn A**: Hoàn tác Thùng rác 1-Click, bản chụp CoW/VSS (`snapper diff`/rollback), `ddrescue -m` kèm bản đồ miền phân bổ, `--fill-mode` chỉ ghi vào tệp đích `.img`, tạm dừng bảo vệ nhiệt (`> 55°C` / tiếp tục `<= 48°C`), sửa MP4/MOV `moov` kiểu `untrunc`, dòng thời gian MACB `mactime`, tìm kiếm vùng chưa phân bổ, lọc NSRL Bloom `BNSRLB01`, khắc thô 79+ định dạng.
  - **Giai đoạn B**: Phân tích siêu dữ liệu **7 họ hệ tập tin** (`NTFS`, `FAT`/`exFAT`, `ext2`–`ext4`, `HFS+`/`HFSX`, `APFS`, `Btrfs`, `XFS`) dựng lại cây thư mục ảo & điểm khả năng khôi phục; **mở khóa hoàn toàn trong RAM** cho `BitLocker`, `LUKS2`, `FileVault` với `ZeroizeOnDrop`.
  - **Giai đoạn C**: Ghép video camera không cần tệp mẫu (`ACR Stitcher` cho GoPro/DJI/Sony/Insta360) và lắp ghép **Virtual Software RAID / NAS** chỉ đọc (`RAID 0/1/5/6/10`, `mdadm` v1.2, `Synology SHR`).

---

## Cài đặt

### 1. Script Cài đặt Nhanh (CLI, TUI & Desktop GUI)

Mỗi bản phát hành trên GitHub đều kiểm tra hàm băm SHA-256 bắt buộc:

```bash
# Linux & macOS — Cài đặt CLI + TUI (broomie) bản mới nhất
curl -fsSL https://raw.githubusercontent.com/era-oss/broomie/main/scripts/install.sh | sh

# Linux & macOS — Cài đặt cả Desktop GUI (broomie-gui) hoặc opt-in Helper (broomie-helper)
curl -fsSL https://raw.githubusercontent.com/era-oss/broomie/main/scripts/install.sh | sh -s -- --gui
curl -fsSL https://raw.githubusercontent.com/era-oss/broomie/main/scripts/install.sh | sh -s -- --cli --helper

# Ghim phiên bản cụ thể
curl -fsSL https://raw.githubusercontent.com/era-oss/broomie/main/scripts/install.sh | sh -s -- --version v2.8.1
```

```powershell
# Windows (PowerShell) — Cài đặt CLI + TUI
irm https://raw.githubusercontent.com/era-oss/broomie/main/scripts/install.ps1 | iex

# Hoặc trình cài đặt cargo-dist cho Desktop GUI
powershell -ExecutionPolicy ByPass -c "irm https://github.com/era-oss/broomie/releases/latest/download/broomie-gui-installer.ps1 | iex"
```

### 2. Trình quản lý gói theo Hệ điều hành

| Nền tảng | Kênh cài đặt | Lệnh / Gói cài đặt |
| :--- | :--- | :--- |
| **Linux (Arch / AUR)** | `PKGBUILD` (`broomie` & `broomie-gui`) | `packaging/linux/aur/PKGBUILD` (cài đặt tệp nhị phân, `.desktop`, `metainfo.xml`, `broomie.1`, completions) |
| **Linux (AppImage / Flatpak)** | Gói di động / Sandbox | `broomie-gui-<tag>-<target>.AppImage` (`chmod +x`) hoặc `packaging/linux/flatpak/dev.broomie.app.yml` |
| **Linux (Debian / Fedora)** | `.deb` / `.rpm` / `systemd` | `packaging/linux/deb/control`, `packaging/linux/rpm/broomie.spec`, `packaging/linux/broomie.service` |
| **macOS** | Homebrew Formula & Cask / `.dmg` | `brew install` qua `packaging/macos/Formula/broomie.rb` & `Casks/broomie.rb`, hoặc mở `.dmg` kéo `Broomie.app` vào `Applications` |
| **Windows** | WinGet / Scoop / `.msi` | `winget install EraOss.Broomie` (`packaging/windows/winget/`), `scoop install` (`packaging/windows/scoop/broomie.json`), hoặc trình cài `.msi` |

### 3. Biên dịch từ Mã nguồn (Offline / Cargo)

Trên Debian/Ubuntu, cài đặt thư viện hệ thống cho `rune` và `arboard` trước khi biên dịch `broomie-gui`:

```bash
sudo apt-get update && sudo apt-get install -y --no-install-recommends \
  libxkbcommon-dev libwayland-dev libx11-dev libxcb1-dev libxcb-render0-dev \
  libxcb-shape0-dev libxcb-xfixes0-dev libfontconfig1-dev pkg-config

# CLI + TUI (5 nhóm / 14 mục + lớp phủ)
cargo build --release -p broomie-cli

# Desktop GUI bản địa
cargo build --release -p broomie-gui
```

---

## Hệ thống Tài liệu

### Tài liệu Tiếng Việt (`docs/vi/`)
- [Kiến trúc Hệ thống (13 Crate & Sidebar 5 Nhóm IA)](architecture.md)
- [Mô hình An toàn & 7 Điều khoản Anti-Scope](safety-model.md)
- [Tham chiếu Đầy đủ Dòng lệnh CLI (`broomie`)](cli-reference.md)
- [Hướng dẫn Máy chủ MCP (66 Công cụ), `broomie-helper` & `secret-run`](mcp-and-helper-guide.md)
- [Hướng dẫn Khôi phục Dữ liệu (A/B/C) & Tiện ích Homelab](recovery-and-homelab-guide.md)
- [Benchmark Phát hành & Ma trận Kiểm chứng Đa Hệ điều hành](benchmarks.md)
- [Quy trình Ký Phát hành & Xuất bản Kho Gói Thượng nguồn](release-signing.md)
- [Hướng dẫn Viết Bộ dọn dẹp (Cleaner) & Quy tắc TOML](writing-a-cleaner.md)

### Tài liệu Tiếng Anh (`docs/` & Gốc)
- [English README (`../../README.md`)](../../README.md)
- [Architecture (`../architecture.md`)](../architecture.md)
- [Safety Model (`../safety-model.md`)](../safety-model.md)
- [CLI Reference (`../cli-reference.md`)](../cli-reference.md)
- [MCP & Helper Guide (`../mcp-and-helper-guide.md`)](../mcp-and-helper-guide.md)
- [Recovery & Homelab Guide (`../recovery-and-homelab-guide.md`)](../recovery-and-homelab-guide.md)
- [Benchmarks (`../benchmarks.md`)](../benchmarks.md)
- [Release Signing & Registry Runbook (`../release-signing.md`)](../release-signing.md)
- [Writing a Cleaner (`../writing-a-cleaner.md`)](../writing-a-cleaner.md)

---

## Giấy phép

Phát hành theo giấy phép [GNU General Public License v3.0](../../LICENSE) (`GPL-3.0-only`).

Một số thuật toán trong [`broomie-recovery`](../../crates/broomie-recovery) (khắc thô vùng trống, phân tích cấu trúc hệ tập tin NTFS/FAT/exFAT/ext/HFS+, đọc chống lỗi theo sector, bảo vệ ổ đĩa đích khác ổ nguồn, kiểm tra phân vùng và chuẩn hóa tên `portable_name`) được chuyển thể từ [`sudo-py-dev/reclaim`](https://github.com/sudo-py-dev/reclaim) (giấy phép MIT) dưới giấy phép `GPL-3.0-only` của Broomie; xem [`crates/broomie-recovery/NOTICE`](../../crates/broomie-recovery/NOTICE).
