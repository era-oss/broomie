# Tham chiếu Dòng lệnh CLI (`broomie`)

Chạy `broomie` không kèm lệnh con sẽ mở giao diện **TUI 5 Nhóm / 14 mục + lớp phủ `Nhật ký` / `Tác vụ`** tương tác đồng bộ với Desktop GUI. Khi cung cấp lệnh con, `broomie` chạy ở chế độ CLI kịch bản hóa thông qua daemon nền dùng chung theo người dùng (hoặc chạy trực tiếp trong tiến trình với `--standalone` / `BROOMIE_NO_DAEMON=1`).

---

## Tùy chọn Toàn cục & Quy ước Chung

```text
broomie [--standalone] [--json] [-q|--quiet] [-v...] [--no-color] [LỆNH]
```

> **Cờ Toàn cục Cấp cao nhất vs. Cờ Cấp Lệnh con:** `--standalone`, `--json`, `-q`/`--quiet`, `-v`/`--verbose`, và `--no-color` là các cờ **toàn cục thực sự** ở cấp cao nhất, được chấp nhận ở mọi vị trí (trước hoặc sau tên lệnh con), ngoại trừ `--json` xung đột với `status --prometheus`. Các cờ quy ước dùng chung khác (`--dry-run`, `-y`/`--yes`, `--paths-from`, v.v.) được khai báo trên từng lệnh con hoặc nhóm lệnh tương ứng.

| Cờ / Mẫu | Phạm vi & Hành vi |
| :--- | :--- |
| `--standalone` | *(Toàn cục cấp cao nhất)* Bỏ qua daemon nền và thực thi trực tiếp trong tiến trình cho lần gọi này. |
| `--json` | *(Toàn cục cấp cao nhất)* Xuất JSON cho máy đọc (hoặc NDJSON với `status --watch`, `sentinel run`, và `daemon attach`). Ẩn thông báo cập nhật CLI trên stderr và xuất phong bì lỗi JSON ra stderr khi thất bại. |
| `-q`, `--quiet` | *(Toàn cục cấp cao nhất)* Ẩn các thông báo không thiết yếu và giới hạn log `tracing` ra stderr ở mức lỗi. |
| `-v`, `--verbose` | *(Toàn cục cấp cao nhất)* Tăng độ chi tiết log chẩn đoán ra stderr (lặp lại được: `-v` info, `-vv` debug, `-vvv` trace). |
| `--no-color` | *(Toàn cục cấp cao nhất)* Tắt xuất màu ANSI trên stdout/stderr và trong `--help` (cũng tuân theo biến môi trường `NO_COLOR`). |
| `--dry-run` | *(Quy ước lệnh con)* Mô phỏng thao tác dọn dẹp, xuất khôi phục, nâng cấp, cài đặt helper, cấu hình hoặc vệ sinh mà không thay đổi đĩa hay chạy công cụ phá hủy. |
| `-y`, `--yes` | *(Quy ước lệnh con)* Bỏ qua lời nhắc xác nhận tương tác (bắt buộc với các lệnh thay đổi dữ liệu chạy không qua TTY trừ khi đặt `--dry-run`). |
| `--elevate` | *(Quy ước lệnh con)* Bao gồm các mục cần quyền quản trị và nhắc nâng quyền cục bộ (`pkexec`/`sudo`/`osascript`/UAC). Lưu ý: `clean --elevate -y` không kèm `--permanent`/`--shred` vẫn đóng lỗi an toàn với mục cần nâng quyền ở chế độ Thùng rác. |
| `--password-stdin` | *(Quy ước lệnh con)* Đọc mật khẩu quản trị từ stdin (yêu cầu `-y` trừ khi đặt `--dry-run`). |
| `--paths-from <FILE\|->` | *(Lệnh nhận danh sách đường dẫn)* Đọc danh sách tệp/thư mục mục tiêu từ `FILE` hoặc `-` (stdin); kết hợp với `-0`/`--null` cho đường dẫn phân tách bằng byte NUL (`\0`). |
| `--emit-script <PATH>` | *(Quy ước lệnh con)* Ghi kịch bản `.sh` hoặc `.ps1` có thể kiểm toán mà không thực hiện xóa (`clean`, `dupes`). |
| `--detach` | *(Quy ước lệnh con)* Đẩy tác vụ quét/tạo ảnh đĩa chạy lâu (`scan`, `analyze`, `dupes`, `recover scan`, `recover image`, `recover ddrescue`) sang daemon nền và trả về ngay ID `job-N`. |
| `-h`, `--help` | In hướng dẫn sử dụng của lệnh (các lệnh con cấp cao nhất được phân thành 7 nhóm: **Clean & Storage**, **Apps & Tune**, **Safety & Recovery**, **Monitor & AI Agents**, **Homelab & Fleet**, **Policy & Automation**, và **System & Config**). |
| `-V`, `--version` | In phiên bản `broomie` (`broomie 1.1.0`). |

### Mã Thoát Ngữ nghĩa & Phong bì Lỗi JSON

| Mã thoát | Ý nghĩa |
| :--- | :--- |
| `0` | Thành công (bao gồm chạy thử `--dry-run` sạch và kiểm tra không có phát hiện lỗi). |
| `1` | Lỗi runtime, I/O, hàng rào `SafetyGuard`, nâng quyền hoặc giao tiếp daemon. |
| `2` | Lỗi cú pháp hoặc tham số dòng lệnh, hoặc thiếu xác nhận bắt buộc ở môi trường không có TTY (`-y` / `--dry-run`). |
| `3` | Phát hiện kết quả kiểm tra/sai lệch/kiểm toán khác rỗng (`bundle verify` lệch chuẩn, `config validate` có lỗi, `outdated --exit-code` có bản mới, `audit --fail-on-findings` có phát hiện). |
| `4` | Thao tác bị người dùng hủy hoặc từ chối xác nhận. |
| `5` | Không tìm thấy thực thể mục tiêu, ID tác vụ, bản chụp, phiên hoặc đường dẫn (`daemon cancel`, `analyze --delete-snapshot`, `recover sessions show/delete/lock`, `uninstall trace delete`, `quarantine add`, `startup enable/disable`, `optimize apply`). |

Khi `--json` được bật và bất kỳ lệnh nào thất bại (kể cả lỗi phân tích tham số `clap`), `broomie` ghi một dòng phong bì lỗi JSON gọn ra **stderr**:

```json
{"error":"...","code":"usage_error|findings|cancelled|not_found|runtime_error|...","exit_code":2}
```

### Biến Môi trường

| Biến | Mục đích |
| :--- | :--- |
| `NO_COLOR` | Khi đặt giá trị khác rỗng, tắt màu ANSI trên stdout/stderr (tương đương `--no-color`). |
| `BROOMIE_HOME` | Ghi đè thư mục gốc dùng để phân giải các đường dẫn config, data, cache và state (`StandardPaths`). |
| `BROOMIE_NO_DAEMON` | Khi có giá trị đúng (`1`, `true`, `yes`), bỏ qua daemon nền và chạy trực tiếp trong tiến trình. |
| `BROOMIE_DAEMON_SOCKET` | Ghi đè đường dẫn Unix domain socket hoặc Windows Named Pipe cho daemon nền. |
| `BROOMIE_HELPER_SOCKET` | Ghi đè điểm cuối Unix domain socket hoặc Windows Named Pipe cho dịch vụ tùy chọn `broomie-helper`. |
| `BROOMIE_NO_UPDATE_CHECK` | Tắt kiểm tra phát hành GitHub nền và thông báo cập nhật trên stderr khi mang giá trị đúng. |
| `RUST_LOG` | Điều khiển mức chi tiết log `tracing` ghi vào `broomie.log` hoặc stderr. |

> **Lệnh Tiền-Runtime:** `broomie completions`, `broomie manpage`, `broomie sandbox-run`, và `broomie secret-run` chạy trước khi khởi tạo daemon/telemetry/tracing, không bao giờ phát thông báo cập nhật hay ghi `telemetry.db` mặc định (`sandbox-run` và `secret-run` chỉ dựng một Tokio runtime `current_thread` nhẹ để chuyển tiếp tín hiệu, và chỉ ghi `flight_vault`/`telemetry.db` khi bật tường minh `--flight`).

---

## Smart Care, Dọn dẹp & Quy tắc

### `broomie care`
Chạy quét Smart Care 1-Click (chỉ các mục `Safe`, không cần nâng quyền, không thuộc tiến trình đang chạy) hoặc áp dụng dọn dẹp an toàn.
- `broomie care [--apply] [--check-context] [--dry-run] [-y]`
- `broomie analytics [--days 30]`

### `broomie hygiene`
Quản lý các hồ sơ tự động vệ sinh định kỳ (`daily-safe`, `weekly-dev`, `dev-cache-sweep`, `privacy-safe`).
- `broomie hygiene list`
- `broomie hygiene run [PROFILE] [--profile <NAME>] [--dry-run] [-y] [--scheduled]` *(mặc định `daily-safe`; `--scheduled` áp dụng điều kiện tạm hoãn Smart Care cho lần chạy tự động từ OS timer)*
- `broomie hygiene install-timer [--profile <NAME>] [--interval-hours <H>] [--stale-days <D>] [--at-hour <0..=23>] [--weekday <1..=7>] [--dry-run] [-y]` *(mặc định `daily-safe`)*
- `broomie hygiene uninstall-timer [--profile <NAME>] [--dry-run] [-y]` *(mặc định `daily-safe`)*
- `broomie hygiene status [--profile <NAME>]` *(mặc định `dev-cache-sweep`)*
- Mọi lần chạy định kỳ chỉ chọn các mục `Safe`, không cần nâng quyền, không đang hoạt động. Nhóm riêng cho từng hồ sơ (`System`, `Browser`, `App`, `DevGlobal`, `DevProject`, `Privacy`, `AiAgent`) được cấu hình trong GUI (`Optimize -> Hygiene`) hoặc TUI (`Optimize`, `h`/`l` di chuyển, `c` bật/tắt) và lưu qua `CoreCommand::SetHygieneProfileCategories`; `dev-cache-sweep` dọn `mise prune`, cache Go, cache dự án an toàn cũ (`.zig-cache`, `.moon/cache`, `.nx`, `.turbo/cache`) và scratch AI Agent cũ (>24g), không bao giờ xóa artifact `target/` Rust mức `Moderate`.

### `broomie rules`
Nhập định nghĩa CleanerML XML, gói TOML cộng đồng hoặc gói `Winapp2.ini`.
- `broomie rules import-cleanerml <XML_FILE>` — Chỉ phân tích tĩnh + xem trước kiểm lỗi an toàn.
- `broomie rules install <TOML_FILE> [--dry-run] [-y]` — Kiểm tra & cài đặt gói quy tắc TOML cộng đồng.
- `broomie rules import-winapp2 <INI_FILE> [--sha256 <HEX>] [--dry-run] [--trim-installed] [-y]` — Chuyển đổi & kiểm lỗi nghiêm ngặt `Winapp2.ini` (chặn mẫu glob thư mục người dùng quá rộng, đường dẫn UNC, `CurDir`, và trình dọn registry `RegKey#`; `--trim-installed` tự động lọc các mục theo ứng dụng đã cài trên máy).

### `broomie scan` & `broomie clean`
- `broomie scan [--profile quick|dev|deep] [--detach]`
- `broomie clean [--dry-run] [--permanent | --trash | --shred] [--only <ID,...>] [--profile quick|dev|deep] [-y] [--elevate] [--password-stdin] [--paths-from <FILE|-> [-0|--null]] [--external <PATH>] [--report-file <PATH>] [--apply-plan <FILE> [--verify-sha256 <HEX>]] [--emit-script <PATH>]` *(mặc định `Trash` cho `quick`/`deep`, mặc định `Permanent` cho `--profile dev` trừ khi chỉ định `--trash`)*

### `broomie plan`
Sinh payload `CleanupPlan` xác định (được `broomie clean --apply-plan` tiêu thụ) hoặc xác thực/áp dụng bàn giao `SignedCleanupProposal` (`broomie://plan/<hash>` hoặc tệp JSON đề xuất).
- `broomie plan [--profile quick|dev|deep] [--mode dry-run|trash|permanent|shred] [--out <FILE>]` — Sinh JSON `CleanupPlan` xác định (áp dụng qua `broomie clean --apply-plan <FILE>`).
- `broomie plan verify <TARGET> [--file <FILE>]` — Kiểm chứng tệp JSON `SignedCleanupProposal`, mã băm BLAKE3, hoặc URI `broomie://plan/<hash>` đã lưu cục bộ.
- `broomie plan apply <TARGET> [--dry-run] [-y]` — Kiểm chứng đóng khi lỗi `SignedCleanupProposal` và thực thi sau khi có xác nhận tường minh của con người (đề xuất MCP chưa lưu đĩa phải truyền qua tệp JSON đã lưu thay vì URI).

### `broomie installers`
Quét hoặc dọn các gói cài đặt hệ điều hành đã tải (`.dmg`, `.pkg`, `.deb`, `.AppImage`, `.msi`, v.v.).
- `broomie installers [--clean] [--dry-run] [-y]`

### `broomie scrub` & `broomie sanitize`
- `broomie scrub [PATH...] [--paths-from <FILE|-> [-0|--null]] [--inspect] [--dry-run] [-y]` — Kiểm tra hoặc xóa sạch không mất chất lượng siêu dữ liệu EXIF/XMP/PDF nhúng (JPEG, PNG, WebP, PDF).
- `broomie sanitize probe <PATH>` — Thăm dò thiết bị lưu trữ nền về cân bằng hao mòn SSD, hệ tập tin CoW và khuyến nghị xóa dữ liệu theo NIST SP 800-88 Rev. 2.

---

## Cache Developer, Worktree & Vệ sinh Chuyên sâu

### `broomie dev`
Quét và dọn dẹp toolchain lập trình, build artifact dự án trong `$HOME`, mô hình AI cục bộ, bộ nhớ coding agent, phình to `.git` và CoW worktree.
- `broomie dev [--idle-days <N>] [--sweep-days <DAYS>] [--all] [--clean] [--dry-run] [--trash] [-y]` *(mặc định xóa vĩnh viễn cache dev có thể tạo lại; truyền `--trash` nếu muốn chuyển vào Thùng rác)*
- `broomie dev models` — Mô hình AI/LLM cục bộ (Ollama, HuggingFace, LM Studio, llama.cpp, vLLM), blob mồ côi & bản trùng lặp giữa các runtime.
- `broomie dev agent-storage [--clean] [--dry-run] [--trash] [-y]` — Bộ nhớ lưu trữ của coding agent (mặc định `Permanent` khi dùng `--clean`; tùy chọn `--trash`) & nén SQLite `VACUUM` an toàn. Hội thoại Antigravity CLI được dọn bằng cách gọi `agy conversations clean --older-than 7d --keep-recent 10 --yes` (Broomie không tự xóa các kho này); phiên đang mở do presence lock của Antigravity tự bỏ qua.
- `broomie dev git [--root <DIR>...] [--optimize [--preset standard-safe|deep-repack|lfs-prune] [--dry-run] [-y]]` — Kiểm tra phình to `.git/objects` & worktree mồ côi, hoặc tối ưu repo an toàn theo lựa chọn.
- `broomie dev infra` — Xcode, Android/Gradle, kho toolchain, container, đĩa máy ảo VM.
- `broomie dev worktree-dedupe [--repo <PATH>] [--dry-run] [-y]` — Khử trùng lặp bằng CoW-reflink cho `node_modules`, `.venv`, và `target` giống nhau giữa các worktree anh em (không bao giờ hạ cấp sang hardlink).
- `broomie dev worktree-create <REPO> <BRANCH> [--path <DIR>] [--base <REF>] [--existing-branch] [--no-cow]` — Tạo Git worktree cô lập cho AI agent có gieo phụ thuộc qua CoW.
- `broomie dev worktree-prune <REPO> [--dry-run] [-y]` — Dọn an toàn worktree cũ/mồ côi (bảo vệ worktree chính, bị khóa, có thay đổi chưa commit, chưa push hoặc đang hoạt động).
- `broomie dev llm-status [--json]` — Kiểm tra theo yêu cầu các mô hình LLM cục bộ đang nạp (`ollama ps`, `lms ps`, `docker model ps`, `llama-server`, `vllm`, `mlx_lm.server`): VRAM đang giữ, tỉ lệ GPU/CPU, `keep_alive` TTL và thời gian rảnh.
- `broomie dev llm-unload <ollama|lms> <MODEL> [--dry-run]` — Gỡ nạp an toàn mô hình LLM đang nạp (`ollama stop` / `lms unload`) với kiểm tra tên mô hình chặt chẽ, không qua shell.
- `broomie dev vram-advisor <PATH> [--ctx 8192|32768|131072] [--kv-quant fp16|q8_0|q4_0] [--parallel <N>] [--json]` — Ước tính mức VRAM cho GGUF v2/v3 hoặc Apple Silicon MLX (`config.json` + `*.safetensors`) theo ngữ cảnh, lượng tử hóa KV-cache, số luồng song song và dư địa unified wired.

### `broomie hygiene-deep`
Gói vệ sinh chuyên sâu cho lập trình viên và media.
- `broomie hygiene-deep sanitize-names <PATH> [--apply] [--dry-run] [-y]` — Phát hiện và đổi tên an toàn các tên tệp chứa ký tự Bidi/điều khiển, khoảng trắng lặp hoặc đuôi tệp media viết hoa.
- `broomie hygiene-deep scan-media-elf <PATH> [--min-elf-bytes <N>]` — Quét video hỏng (`ffprobe` khi sẵn có) và tệp nhị phân ELF32/ELF64 chưa strip bằng bộ phân tích thuần Rust.
- `broomie hygiene-deep wipe-free <DIR> [--max-mb <N>] [--zero-fill] [--dry-run] [-y]` — Xóa vùng trống có giới hạn, hủy được giữa chừng kèm cảnh báo bắt buộc về SSD/NVMe TRIM & hao mòn.

---

## Space Lens 3.0, Khử trùng lặp & Phân tích Từ xa

### `broomie analyze`
Phân tích cây dung lượng ổ đĩa, phân bổ dung lượng volume, bản chụp, `ncdu2`, Btrfs, gói phần mềm Linux hoặc mục tiêu SSH từ xa.
- `broomie analyze [PATH_OR_SSH_URI] [OPTIONS]`
  - Chấp nhận đường dẫn cục bộ, `ssh://[user@]host[:port]/remote/path` (`ssh -o BatchMode=yes -o ConnectTimeout=10 -o ClearAllForwardings=yes` không qua shell, kiểm tra chặt chẽ host key), hoặc `rclone:<remote>/<path>` chỉ đọc (`rclone lsjson --recursive --no-mimetype --fast-list` không qua shell, không lưu token OAuth, không ghi/xóa từ xa).
  - `--top <N>` (mặc định `20`), `--large <SIZE>` (mặc định `100M`), `--age-days <DAYS>`, `--depth <N>` (`0` là không giới hạn; mặc định `3`), `--basis <allocated|apparent>` (mặc định `allocated`), `--flat`, `--extensions`, `--age-matrix`, `--breakdown`, `--color-by <type|age|size>` *(hiển thị nhãn văn bản trong ngoặc)*.
  - Bản chụp: `--save-snapshot [LABEL]`, `--list-snapshots`, `--diff <BEFORE_ID> [--after <AFTER_ID>]`, `--delete-snapshot <ID>`.
  - Xuất/nhập `ncdu`: `--export-ncdu <PATH> [--snapshot <ID>]`, `--export-ncdu2 <PATH>`, `--import-ncdu2 <PATH>`.
  - Đặc thù Linux: `--btrfs-compsize`, `--btrfs-qgroups`, `--packages [--max-files <N>]`.
  - Thực thi: `--detach` *(không thể kết hợp với bản chụp, `ncdu`, `--packages`, `--btrfs-*`, hoặc các cờ chế độ xem/lọc)*.

### `broomie dupes`
Tìm tệp trùng lặp BLAKE3 chính xác, trùng lặp media cảm nhận, tệp hỏng, sai đuôi mở rộng, thư mục rỗng và symlink gãy.
- `broomie dupes [PATH] [--min-size <SIZE>] [--empty] [--broken-symlinks] [--media [--max-distance <N>] [--include-video] [--strategy <lowest-resolution|smallest-size|oldest-modified|newest-modified|path-priority>]] [--broken-files] [--bad-extensions] [--clean] [--action <trash|reflink|hardlink|extent-dedupe>] [--dry-run] [-y] [--detach] [--emit-script <PATH>]` *(`--mode` là bí danh cho `--action`; kết quả media cảm nhận không bao giờ tự chọn khi thiếu `--clean`, và `--media --clean` chỉ áp dụng chọn mục giữ bản gốc theo lựa chọn chủ động).*

---

## Telemetry Trực tiếp, Mạng, Homelab & Quy tắc Kích hoạt

### `broomie status` & `broomie telemetry`
- `broomie status [--json] [--watch [--interval <SECS>] [--count <N>]] [--bandwidth [--packet-probe]] [--sensors] [--boot] [--prometheus [ADDR]]`
  - `--prometheus [ADDR]`: Chạy máy chủ HTTP OpenMetrics `/metrics` chỉ đọc ở tiền cảnh (`:9100` hoặc `9100` được chuẩn hóa chặt thành `127.0.0.1:9100`). Chấp nhận `--interval`, và xung đột với `--json`, `--watch`, `--count`, `--bandwidth`, `--packet-probe`, `--sensors`, và `--boot`.
- `broomie telemetry bandwidth [--packet-probe]` — Lấy mẫu bộ đếm socket theo tiến trình và máy chủ (Linux dùng trực tiếp `NETLINK_SOCK_DIAG` cho IPv4/IPv6 TCP + UDP kèm dự phòng `ss -tinp`, macOS dùng `nettop` + `libproc`, Windows dùng IP Helper EStats); `--packet-probe` bổ sung ghi chú chẩn đoán xác nhận chế độ đếm socket nhân không cần driver (không bắt gói thô trên dây).
- `broomie telemetry sensors` — Cảm biến không cần root trên Apple Silicon, Linux PSI, GPU/VRAM, NPU.
- `broomie telemetry boot` — Biểu đồ pha thời gian khởi động OS và đường găng tới hạn.

### `broomie monitor`
Mở trực tiếp TUI tại tab `[8] Monitor`, hoặc kiểm tra các tay cầm/khóa tệp mở không giao diện (`File Locksmith`):
- `broomie monitor [--locks <PATH...>]`

### `broomie network`
Tổng hợp Network Time Machine, phát hiện bất thường mạng, xuất/kiểm tra `.pcap` tóm tắt luồng tổng hợp có giới hạn và traceroute đa luồng ECMP.
- `broomie network timeline [--since <DUR>] [--country <CC>] [--process <NAME>] [--bucket-secs <SECS>]`
- `broomie network anomalies` — Cảnh báo nhị phân xuất ngoại lần đầu, Wi-Fi Evil-Twin/hạ cấp bảo mật và thiết bị LAN mới.
- `broomie network pcap-export <OUT_PATH> [--max-packets <N>]` — Xuất tệp **`.pcap` tóm tắt luồng tổng hợp** có giới hạn từ siêu dữ liệu socket (không phải bắt gói thô trên dây).
- `broomie network pcap-inspect <PATH> [--limit <N>]`
- `broomie network ecmp <TARGET> [--max-hops <N>] [--flows <N>] [--timeout-ms <MS>]` — Thăm dò phân kỳ đường đi đa luồng ECMP (`paris-traceroute`/`traceroute`/`mtr`/`tracert`), hoặc tự lùi trung thực về `SingleHopTcpFallback` (chỉ đo RTT TCP trực tiếp tới đích) khi thiếu công cụ traceroute ngoài.

### `broomie sleep` & `broomie triggers`
- `broomie sleep [--dry-run] [-y] list`
- `broomie sleep [--dry-run] [-y] sleep <APP_ID> [--pid <PID>...] [--name <NAME>] [--unit <UNIT>...]` — Tạm dừng các PID và/hoặc dịch vụ nền OS không thiết yếu (`systemd --user`, `launchd` user agent, dịch vụ Windows) với danh sách chặn dịch vụ hệ thống nghiêm ngặt và lưu trạng thái `app_sleep_units`.
- `broomie sleep [--dry-run] [-y] wake <APP_ID>`
- `broomie sleep [--dry-run] [-y] restore-all` — Khôi phục tất cả ứng dụng và dịch vụ nền OS đang ngủ ngay cả sau khi khởi động lại.
### `broomie triggers`
- `broomie triggers list`
- `broomie triggers evaluate`
- `broomie triggers add [--id <ID>] --name <NAME> --metric <METRIC> [--comparator gt|gte|lt|lte|changed] --threshold <VAL> [--sustained-secs <S>] [--action <KIND>] [--target <TARGET>] [--cooldown-secs <S>] [--disabled] [--dry-run] [-y]`
- `broomie triggers remove <ID> [--dry-run] [-y]`

### `broomie report`, `broomie radar` & `broomie sentinel`
- `broomie report [--since 7d] [--format table|json|md]` — Báo cáo Junk Radar.
- `broomie radar {snapshot | status | install-timer [--interval 60] [--uninstall] [--dry-run] [-y]}`
- `broomie sentinel {run [--no-notify] | status | events [--limit 20] | ack <ID> | install [--dry-run] [-y] | uninstall [--dry-run] [-y] | clean <EVENT_ID> [--dry-run] [-y]}`

### `broomie probalance`, `broomie forensics`, `broomie explain` & `broomie disk`
- `broomie probalance [--dry-run] [-y]` — Đánh giá hoặc áp dụng kiềm chế ưu tiên CPU ProBalance tùy chọn cho các tiến trình nền chạy quá tải.
- `broomie forensics [--since 24h]` — Xây dựng đồ thị nhân quả sự cố pháp y tương quan từ telemetry, Sentinel và nhật ký kiểm toán.
- `broomie explain <process|persistence|cleaner> <ID> [--detail <TEXT>] [--ai]` — Trình giải thích an toàn/bảo mật ngoại tuyến (tùy chọn `--ai` dùng Ollama cục bộ/BYOK khi đã cấu hình).
- `broomie disk hook <NAME> [TARGET] [--dry-run] [-y]` — Thực thi hook thao tác đĩa tùy chỉnh không qua shell đã đăng ký trong `config.custom_disk_hooks`.

---

## Coding Agents, Kiểm toán Bảo mật & Kho Cách ly

### `broomie agents`
- `broomie agents list [--anomalies-only] [--duplicates]` — Kiểm tra cây tiến trình của 40+ coding agent & phát hiện bão MCP trùng lặp.
- `broomie agents reap [PID] [--dry-run] [--force] [--tree] [--allow-non-agent] [-y]`
- `broomie agents usage [--statusline] [--harness <ID>]` — Telemetry tăng dần `ccusage` về token, tỷ lệ trúng cache, tốc độ tiêu thụ 5 giờ và chi phí USD.
- `broomie agents flight [list [--limit 25] | rewind <SESSION_ID> [--terminate] [--dry-run] [-y]]` — Kiểm tra hoặc tua lại điểm khôi phục CoW trong `flight_vault`.
- `broomie agents quotas` — Đánh giá chỉ đọc hạn mức lưu trữ coding agent, ứng viên worktree nhàn rỗi và bảo vệ PID hoạt động/Git bẩn.
- `broomie agents firewall` — Lấy mẫu chỉ đọc tường lửa hành vi thời gian chạy MCP (đọc thông tin xác thực nhạy cảm, socket ra ngoài công khai bất thường và khởi chạy shell bất thường; hỗ trợ `--json`).
- `broomie agents ingest [--port 43180] [--bind 127.0.0.1]` — Máy chủ thu nhận OTLP JSON (`/v1/traces`) & hook vòng đời (`/v1/hooks`) tùy chọn chỉ gắn loopback (`127.0.0.1` / `::1`), giới hạn thân `<= 2 MiB`, giới hạn tần suất và phát hiện vòng lặp Agent bị kẹt.
- `broomie agents sessions [--limit 25]` — Kiểm tra phiên telemetry agent đã lưu, phân bổ USD theo repo/nhánh, bão hòa cửa sổ ngữ cảnh và cảnh báo vòng lặp kẹt (`--json`).

### `broomie audit`
- `broomie audit [--fail-on-findings] persistence [--all] [--vt-lookup <SHA256>]`
- `broomie audit [--fail-on-findings] secrets [--max-files 500] [--fix-ssh <PATH>] [--filter <CEL_EXPR>] [--verify-live] [--dry-run] [-y]` *(`--fix-ssh` xung đột với `--max-files`, `--filter`, và `--verify-live`)*
- `broomie audit [--fail-on-findings] mcp [--probe-live] [--pin <SERVER_ID>] [--project-root <DIR>...]`
- `broomie audit [--fail-on-findings] permissions`

### `broomie quarantine`
Trình quét điểm nóng PUP/adware cục bộ và kho cách ly mã hóa ChaCha20-Poly1305 `.bqv`.
- `broomie quarantine list [--status quarantined|restored|purged] [--limit 50]`
- `broomie quarantine scan [PATH...]`
- `broomie quarantine add <PATH> [--reason <TEXT>] [--rule <ID>] [--severity Low|Medium|High|Critical] [--dry-run] [-y]`
- `broomie quarantine restore <ID> [--dest <DIR>] [--conflict rename|skip] [--dry-run] [-y]`
- `broomie quarantine purge <ID> [-y]`

---

## Cấu hình, Chẩn đoán & Bộ dữ liệu

- `broomie config show` — Hiển thị `BroomieConfig` hiệu lực (bí mật keychain và thông tin xác thực/header của `alert_sinks` luôn được che giấu).
- `broomie config get <KEY>` — Đọc giá trị cấu hình theo ký pháp dấu chấm (ví dụ `idle_days`, `probalance_policy.enabled`).
- `broomie config set <KEY> <VALUE> [--dry-run]` — Cập nhật khóa cấu hình và lưu qua `SaveConfig`.
- `broomie config reset [--dry-run] [-y]` — Đặt lại cấu hình về mặc định qua `SaveConfig`.
- `broomie config validate` — Kiểm tra tính hợp lệ của `config.toml`, ngưỡng chính sách và danh sách trắng `SafetyGuard` (trả về mã thoát `3` nếu có lỗi).
- `broomie config whitelist {list | add <ENTRY> [--domain] [--dry-run] | remove <ENTRY> [--domain] [--dry-run] | clear [--domain] [--dry-run] [-y]}`
- `broomie diagnostics {list [--limit 50] [--level <LEVEL>] | clear [--dry-run] [-y] | bundle [--out <PATH>] [--limit 200]}`
- `broomie datasets {list | install <geoip-country-mmdb|geoip-asn-mmdb|winapp2-ini|nsrl-bloom-filter> (--path <FILE> | --url <HTTPS_URL> --sha256 <HEX>) [-y]}`

---

## Ứng dụng, Nâng cấp, Bundle & Tiện ích Hệ thống

- `broomie doctor`
- `broomie history [--limit 30] [--cleaner <ID>] [--outcome <OUTCOME>] [--mode <MODE>] [--session <ID>] [--verify-chain]` *(với `--verify-chain`, kiểm tra toàn vẹn chuỗi băm BLAKE3 của sổ cái audit và thoát mã khác 0 nếu bị sửa đổi)*
- `broomie optimize` / `broomie optimize apply <ID> [--dry-run] [--elevate] [--password-stdin] [-y]` / `broomie optimize wsl-compact [--prune-docker] [--distro <NAME>...] [-y]`
- `broomie uninstall [APP] [--remnants-only] [--keep-data] [--orphans] [--reset] [--force <PATH>] [--dry-run] [-y]`
- `broomie uninstall trace {start <LABEL> [--root <DIR>...] [--out <FILE>] | diff <APP_NAME> --baseline <FILE> | list [--limit 25] | delete <ID>}`
- `broomie outdated [--exit-code]`
- `broomie upgrade [--apply] [--dry-run] [-y] [--manager <M>...] [--exclude-manager <M>...] [--pin <PKG>...] [--skip-version <PKG@VER>...] [--include-skipped] [--min-age-days <N>] [--snapshot] [--remote <HOST_SPEC>... [--pre-hook <HOOK>] [--post-hook <HOOK>]]`
- `broomie bundle {export [--out <FILE>] | diff <BASELINE_FILE> | verify <BASELINE_JSON>}`
- `broomie startup {list | enable <ID> [--dry-run] [-y] | disable <ID> [--dry-run] [-y]}`
- `broomie autostart {status | enable [--mode daemon|gui|sentinel] [--dry-run] [-y] | disable [--dry-run] [-y]}`
- `broomie cloud {summary | dehydrate [--dry-run] [-y]}`
- `broomie privacy {domains | traces [--clean] [--dry-run] [-y]}`
- `broomie extensions list`
- `broomie update [--check | --apply] [--force] [-y] [--repo era-oss/broomie]`
- `broomie touchid [status|enable|disable] [--dry-run] [--elevate] [--password-stdin] [-y]` *(macOS)*
- `broomie slim [PATH] [--apply] [--dry-run] [--password-stdin] [-y]` *(macOS Apple Silicon)*
- `broomie permissions {status [--path <PATH>] | stabilize-signing [--path <PATH>] [--trust-codesign] [--reset-tcc] [-y]}` *(Quyền TCC trên macOS & ổn định danh tính ký mã bền vững)*

---

## Khôi phục Dữ liệu Chuyên sâu (`broomie recover`), `vault` & `smart`

### `broomie smart`
- `broomie smart` — Lấy mẫu sức khỏe S.M.A.R.T. dự đoán, các bộ đếm Backblaze và xu hướng.
- `broomie smart story [--device <DEVICE>]` — Tường thuật DriveDx bằng ngôn ngữ tự nhiên & ước tính tuổi thọ SSD còn lại.
- `broomie smart trim-bench [--device <DEVICE>] [--benchmark-dir <DIR>]` — Thăm dò TRIM/discard + benchmark tuần tự chỉ chạy trên ổ khỏe mạnh.
- `broomie smart rma-bundle <OUT_PATH> [--device <DEVICE>]` — Xuất gói chẩn đoán RMA (`.zip`, `.pdf` 1.4, `.md`, hoặc `.json`).
- `broomie smart evacuate --source <DIR> --dest <DIR> [--device <DEVICE>] [--allow-unknown-dest] [--include-disk-image-fallback] [--dry-run] [-y]` — Di tản nguồn tuyệt đối `O_RDONLY` sang một ổ đĩa riêng biệt.
- `broomie smart history [--device <DEVICE>] [--limit 90]` — Truy vấn lịch sử chuỗi thời gian S.M.A.R.T., tốc độ hao mòn, ước lượng tuổi thọ còn lại (ngày), nhật ký `smartctl -l error` / `-l selftest` chỉ đọc (NVMe 2.0 / smartmontools 7.5) và chẩn đoán cầu nối USB UASP (`-d sat`).
- `broomie smart surface-scan <SOURCE> [--chunk-bytes 1048576] [--bins 64] [--max-bytes <B>] [--start-offset 0]` — Đo độ trễ đọc tuần tự bề mặt tuyệt đối `O_RDONLY` (`<50ms` tốt, `50-200ms` trung bình, `200ms-1s` chậm/yếu, `>1s`/EIO nguy cấp) kèm tạm dừng nhiệt bắt buộc (`>55°C` dừng / `<=48°C` tiếp tục).
- `broomie backups status` *(bí danh `broomie backup`)* / `broomie backup drill --tool <...> --repo <...> [--dry-run] [-y]` / `broomie backup audit` — Kiểm toán sao lưu đa nền tảng, diễn tập khôi phục hộp cát BLAKE3 và kiểm toán độ phủ 3-2-1.

### `broomie vault`
- `broomie vault protect <PATH> [--watched-root <DIR>]`
- `broomie vault list [--limit 25]`
- `broomie vault restore <ENTRY_ID> [--dest <PATH>] [--conflict rename|skip] [--dry-run] [-y]`
- `broomie vault prune [-y]`

### `broomie recover`
Tất cả 21 lệnh con khôi phục đều thao tác tuyệt đối `O_RDONLY` trên phương tiện nguồn (`unlock` và các cờ `--unlock-*` nội tuyến luôn chạy trong tiến trình với cam kết đóng phiên mở khóa khi thoát để khóa bí mật không bao giờ đi qua daemon IPC):

| Lệnh con | Mục đích & Cờ Chính |
| :--- | :--- |
| `snapshots` | `{list \| browse <ID> [REL] \| restore <ID> <PATHS...> --dest <DIR>}` — Duyệt & khôi phục ảnh chụp chỉ đọc (Snapper, Timeshift, ZFS, APFS, VSS). |
| `snapshot-history` | `[PATTERN] [--regex] [--provider snapper\|timeshift\|zfs\|apfs\|vss] [--limit 100] [--diff-base <ID> --diff-target <ID>]` — Tìm lịch sử tệp hợp nhất & so sánh chéo ảnh chụp. |
| `trash` | `[--search <Q>] [--empty] [--restore <ID,...>] [--dest <DIR>] [--conflict rename\|skip] [--dry-run] [-y]` |
| `snapshots list` | Liệt kê các bản chụp Btrfs/Snapper/Timeshift, ZFS, APFS (`tmutil`), và VSS. |
| `snapshots browse` | `<SNAPSHOT_ID> [REL_PATH]` |
| `snapshots restore` | `<SNAPSHOT_ID> <REL_PATHS...> --dest <DIR> [--conflict rename\|skip] [--dry-run] [-y]` |
| `drives` | `[--inspect <PATH>] [--unlocked-session <ID>] [--unlock-passphrase-stdin \| --unlock-recovery-key-stdin \| --unlock-key-file <FILE>] [--unlock-kind ...] [--unlock-offset <B>] [--unlock-length <B>]` |
| `scan` | `<SOURCE> [--mode unused\|full] [--types image,doc,archive,audio,video,db,other] [--resume <ID>] [--allow-failing-drive] [--nsrl-bloom] [--unlocked-session <ID>] [--unlock-*] [--detach]` *(bí danh: `document`, `database`)* |
| `export` | `<SESSION_ID> --dest <DIR> [--ids <ID,...>] [--conflict rename\|skip] [--allow-unknown-dest] [--unlocked-session <ID>] [--dry-run] [-y]` |
| `image` / `ddrescue` | `<SOURCE> --out <IMG> [--map <MAP>] [--ddrescue] [--domain-map <MAPFILE>] [--allocated-only] [--fill-mode <MARKER>] [--thermal-pause <C>] [--thermal-resume <C>] [--retries <N>] [--skip-size <B>] [--block-size <B>] [--allow-unknown-dest] [--force] [--dry-run] [-y] [--detach]` |
| `partitions` | `<SOURCE> [--scan-partition <INDEX>] [--mode unused\|full] [--unlocked-session <ID>] [--unlock-*]` |
| `sessions` | `{list [--limit 25] | show <ID> [--category <CAT>] [--recoverability <LEVEL>] [--search <QUERY>] [--limit 100] [--offset 0] | delete <ID> [--dry-run] [-y]}` |
| `repair-mp4` *(bí danh `untrunc`)* | `--broken <FILE> --reference <FILE> --out <FILE> [--strategy strict\|interleaved\|headerless] [--dry-run] [-y]` |
| `macb` | `<SOURCE> [--cluster-window-secs 300] [--csv] [--unlocked-session <ID>] [--unlock-*] [--allow-failing-drive]` |
| `search` | `<SOURCE> --pattern <PAT>... [--regex] [-i] [--context-bytes 32] [--max-hits 200] [--raw] [--unlocked-session <ID>] [--unlock-*]` |
| `snapper` | `{diff [--config root] <PRE> <POST> | rollback [--config root] <ID> [--dry-run] [-y]}` |
| `unlock` | `<SOURCE> [--kind luks2\|bitlocker\|filevault] (--passphrase-stdin \| --recovery-key-stdin \| --key-file <FILE>) [--offset <B>] [--length <B>] [--scan [--mode unused\|full] [--nsrl-bloom]] [--exec-partitions] [--exec-search <PAT>... [--exec-regex] [--exec-ignore-case]] [--exec-macb] [--exec-hex [--hex-offset <B>] [--hex-length <N>]]` |
| `lock` | `<SESSION_ID>` — Đóng một phiên ổ đĩa khôi phục đã mở khóa trong RAM theo ID phiên. |
| `hex` | `<SOURCE> [--offset <B>] [--length <N>] [--unlocked-session <ID>] [--unlock-*]` — Đọc các byte hex giới hạn ở chế độ chỉ đọc. |
| `check-dest` | `<SOURCE> <DEST_DIR> [--unlocked-session <ID>] [--unlock-*]` — Kiểm tra tách biệt ổ đĩa vật lý giữa nguồn và đích. |
| `reload-rules` | `[--path <FILE>]` — Nạp lại quy tắc chữ ký khắc thô tùy chỉnh bên ngoài. |
| `acr-stitch` | `<SOURCE> --out <DIR> [--include-lrv] [--allow-unknown-dest] [--max-gap-bytes 16M] [--fps 30] [--unlocked-session <ID>] [--dry-run] [-y]` |
| `raid-scan` | `--level <raid0\|raid1\|raid5\|raid6\|raid10> --disk <PATH_OR_MISSING>... [--layout <LAYOUT>] [--chunk-size 64K] [--sector-size 512] [--data-offset 0] [--raid10-copies 2] [--mode unused\|full] [--types ...] [--inspect-only] [--unlocked-session <ID>]` *(`--level` chấp nhận bí danh `0\|1\|5\|6\|10`; `--disk` nhận `none`/`-` cho khe đĩa thiếu)* |
| `raid-solve` | `--disk <PATH>... [--chunk-sizes 16K,64K,...] [--data-offset 0] [--max-permutations 720] [--top 5] [--sector-size 512]` — Tự động xếp hạng cấu trúc RAID ứng viên (mức, bố cục xoay chẵn lẻ, kích thước khối, thứ tự đĩa) khi siêu khối `mdadm`/LVM đã bị xóa. |
| `session` | `{export <SESSION_OR_JSON> --out <FILE.bscan> \| import <FILE.bscan> [--out-json <FILE>] [--limit 50]}` — Xuất/nhập gói phiên quét di động `.bscan` có xác thực BLAKE3 (tuyệt đối loại trừ mọi khóa giải mã trong RAM). |
| `remote-scan` | `<SSH_URI> [--mode unused\|full] [--types ...] [--identity <KEY_FILE>] [--chunk-size 1M] [--connect-timeout 15] [--max-candidates <N>] [--export-to <LOCAL_DIR>] [--save-bscan <FILE.bscan>] [--dry-run] [-y]` — Quét luồng khối NAS từ xa chỉ đọc qua `ssh://` đã tăng cường (`StrictHostKeyChecking=yes`, chỉ cho phép xuất cục bộ). |

---

## MCP, Trình bọc Bí mật, Helper, Daemon & Công cụ Shell

- `broomie mcp [--profile core|dev|security|recovery|full] [--transport stdio|streamable-http] [--bind 127.0.0.1:8787] [--bearer-token-env BROOMIE_MCP_TOKEN] [--allowed-origin <ORIGIN>...]` — Chạy máy chủ MCP chỉ đọc tuyệt đối gồm 66 công cụ qua stdio JSON-RPC 2.0 hoặc Streamable HTTP.
- `broomie mcp install [--client all|claude|cursor|codex|windsurf|zed|antigravity] [--profile core|dev|security|recovery|full] [--dry-run] [--uninstall]` — Cấu hình hoặc gỡ máy chủ MCP chỉ đọc của Broomie trong các AI coding agent đã phát hiện kèm sao lưu CoW.
- `broomie sandbox-run [--allow-read <PATH>] [--allow-write <PATH>] [--flight] [--deny-network] [--dry-run] [--json] -- <COMMAND> [ARGS...]` — Chạy lệnh trong hộp cát gốc hệ điều hành không đặc quyền của Broomie (Linux Landlock LSM / dự phòng `bwrap`, macOS Seatbelt SBPL, Windows Restricted Token + Job Object) với cơ chế chặn mặc định tệp khóa nhạy cảm và tùy chọn chụp điểm khôi phục CoW `Agent Flight Recorder` (`--flight`).
- `broomie secret-run --service <S> --key <K> [--env <VAR>] [--sandbox] [--flight] [--allow-read <PATH>] [--allow-write <PATH>] -- <COMMAND> [ARGS...]` — Tiêm bí mật tiền-runtime từ OS Keychain qua biến môi trường tiến trình con, có thể xâu chuỗi với điểm khôi phục CoW `Agent Flight Recorder` (`--flight`) và hộp cát gốc OS (`--sandbox`).
- `broomie helper {status | install [--dry-run] [-y] | uninstall [--dry-run] [-y]}` — Quản lý dịch vụ tùy chọn tối giản quyền `broomie-helper`.
- `broomie daemon {run [--idle-timeout <S> | --no-idle-exit] [--embed-sentinel] [--headless] | start [--idle-timeout <S> | --no-idle-exit] [--embed-sentinel] [--headless] | stop [--force] | status | jobs | attach <JOB_ID> | cancel <JOB_ID> | schema}` *(lưu ý: `daemon attach --json` truyền dòng NDJSON tức thì từng sự kiện một)*
- `broomie integrations context-menu {status | install [--dry-run] | uninstall [--dry-run]}` — Kiểm tra, cài đặt hoặc gỡ bỏ menu ngữ cảnh trình quản lý tệp ở phạm vi người dùng (macOS Finder Quick Actions, Linux Dolphin/Nautilus, Windows Explorer `HKCU`).
- `broomie completions <bash|zsh|fish|powershell|elvish>` — Sinh script tự động hoàn thành lệnh cho shell.
- `broomie manpage` — Sinh trang hướng dẫn `man(1)` roff xác định ra stdout.

## Tài liệu Liên quan

- [Tích hợp Trình khởi chạy & Menu Ngữ cảnh](integrations.md) · [Hướng dẫn MCP & Helper](mcp-and-helper-guide.md) · [Hướng dẫn Khôi phục & Homelab](recovery-and-homelab-guide.md) · [Mô hình An toàn](safety-model.md) · [English CLI Reference](../cli-reference.md)
