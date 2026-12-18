# Hướng dẫn Viết Bộ dọn dẹp (Cleaner)

`broomie-cleaners` sử dụng kiến trúc lai kết hợp quy tắc TOML khai báo (`rules/`) và các gói cộng đồng (`CleanerML`, `Winapp2.ini`) cho các đường dẫn cache chuẩn cùng các triển khai trait Rust `CleanerModule` cho logic khám phá phức tạp hoặc dọn dẹp ủy quyền qua công cụ hệ thống.

## Tùy chọn 1: Quy tắc TOML Khai báo

Các quy tắc cache trình duyệt, ứng dụng và coding agent nằm trong `rules/browsers/*.toml`, `rules/apps/*.toml` và `rules/agents/*.toml`, còn quy tắc ghi đè của người dùng nằm trong `~/.config/broomie/rules/` (hoặc `StandardPaths::config_dir/rules/` theo chuẩn từng hệ điều hành).

```toml
id = "browser.firefox"
name = "Firefox Caches"
description = "Firefox cache2, startupCache, and shader caches"
category = "Browser"
risk = "Safe"
os = ["linux", "macos", "windows"]
process_names = ["firefox", "firefox-esr", "firefox.exe"]

[[targets]]
label = "Firefox Cache2"
paths = [
  "$XDG_CACHE_HOME/mozilla/firefox/*/cache2",
  "~/Library/Caches/Firefox/Profiles/*/cache2",
  "%LOCALAPPDATA%/Mozilla/Firefox/Profiles/*/cache2",
]
risk = "Safe"
```

### Biến Mẫu Đường dẫn

`StandardPaths::expand_template` mở rộng (và từ chối các token `$VAR` / `%VAR%` không phân giải được):
- `~` / `$HOME` / `${HOME}`
- `$XDG_CONFIG_HOME`, `$XDG_DATA_HOME`, `$XDG_CACHE_HOME`, `$XDG_STATE_HOME` (cùng dạng có ngoặc nhọn `${...}`)
- `$TMPDIR` / `${TMPDIR}`
- `%APPDATA%`, `%LOCALAPPDATA%`, `%TEMP%`, `%TMP%`, `%USERPROFILE%`

### Tệp TOML Siêu dữ liệu Không phải Cleaner & Ngân sách Dữ liệu `< 2 MiB`

Các tệp siêu dữ liệu và tập dữ liệu tuyển chọn không phải cleaner được miễn trừ tường minh khỏi trình phân tích quy tắc cleaner thông qua `rule_engine::is_non_cleaner_metadata_toml`. Cụ thể, engine sẽ bỏ qua:
- **Toàn bộ thư mục `rules/data/`**: `app_blueprints.toml`, `explainer.toml`, `pup_signatures.toml`, `carving_rules.toml`, `services_ports.tsv`, và mọi tệp khác nằm dưới `rules/data/`.
- **Các tệp siêu dữ liệu không phải cleaner dưới `rules/agents/`**: `rules/agents/signatures.toml`, `rules/agents/pricing.toml`, và `rules/agents/mcp_poisoning.toml`.
- **Các tên tệp siêu dữ liệu dành riêng** tại bất kỳ vị trí nào trong `rules/` hoặc thư mục quy tắc người dùng: `signatures.toml`, `pricing.toml`, `mcp_poisoning.toml`, `app_blueprints.toml`, `explainer.toml`, `pup_signatures.toml`, `triggers.toml`, và `carving_rules.toml`.

Toàn bộ quy tắc và tập dữ liệu nhúng dưới `rules/` phải luôn nhỏ hơn nghiêm ngặt `2 MiB` tổng dung lượng và không thực hiện bất kỳ cuộc gọi mạng nào khi khởi động.

## Tùy chọn 2: Mô-đun Rust `CleanerModule`

Triển khai trait `broomie_cleaners::CleanerModule`:

1. `fn meta(&self) -> CleanerMeta` — `id` duy nhất, tên hiển thị `name`, mô tả `description`, `CleanerCategory`, và `RiskLevel` mặc định.
2. `fn support_status(&self, profile: &PlatformProfile) -> SupportStatus` — kiểm tra OS, trình quản lý gói, toolchain lập trình hoặc mức đặc quyền (`Supported`, `Unavailable { reason }`, hoặc `NeedsElevation(ElevationPlan)`).
3. `async fn scan(&self, ctx: &ScanContext<'_>, cancel: &CancellationToken) -> Result<Vec<CleanItem>, CleanerError>` — thực hiện khám phá chỉ đọc, phát tiến trình `CleanerProgress`, gắn `allowed_root` để ràng buộc chống thoát symlink, tôn trọng tệp loại trừ văn bản thuần `whitelist` qua `StandardPaths` (`paths.config_dir.join("whitelist")`), và đính kèm `ElevationPlan` nếu cần quyền quản trị.

Tuyệt đối không làm thay đổi hệ thống tệp bên trong `scan()`. Mọi thao tác xóa đều được thực thi qua `SafetyGuard` trong `broomie-core`.

## Tùy chọn 3: Gói Cộng đồng (`CleanerML` & `Winapp2.ini`)

- **CleanerML XML (`broomie rules import-cleanerml <XML_FILE>`)**: Phân tích tĩnh và kiểm định bằng `lint_rule_definition` mà không thực thi lệnh shell hay ghi tệp ra đĩa.
- **`Winapp2.ini` (`broomie rules import-winapp2 <INI_FILE> [--sha256 <HEX>] [--trim-installed]`)**: Chuyển đổi kèm xác minh SHA-256 FIPS 180-4 tùy chọn, tự động lọc theo ứng dụng đã cài, và bộ kiểm lỗi an toàn nghiêm ngặt (`winapp2.rs`):
  - **Không bao giờ** chuyển đổi các mục `RegKey#` thành công cụ dọn registry.
  - Từ chối các mẫu glob quá rộng hoặc không neo vào thư mục con ứng dụng (`C:\Users\*`, `%UserProfile%\*.*`, `$HOME/*`, `~/*`, `%UserProfile%\Documents\*`, `%UserProfile%\Desktop\*`), đường dẫn mạng UNC (`\\server\share\*`), và mục tiêu `CurDir`.
  - Yêu cầu tính cụ thể của thư mục con ứng dụng/cache trước khi xuất quy tắc vào `paths.data_dir`.
  - Hỗ trợ tự động lọc ứng dụng đã cài theo phong cách `winapp2ool` (`Winapp2ImportOptions { trim_installed: true }`) để chỉ giữ lại các mục có đường dẫn `DetectFile#` hoặc `FileKey#` tồn tại trên máy mà vẫn giữ nguyên bất biến không tạo mục `RegKey#`.
- **Gói Blueprint Homebrew Cask `zap` (`homebrew_zap.rs` / `DatasetPackKind::HomebrewCaskZap`)**: Biên dịch các mục `zap` `trash:` / `rmdir:` từ Homebrew Cask JSON qua `SafetyGuard` (từ chối `$HOME`, `~`, glob quá rộng và thư mục cá nhân/khóa bí mật) thành gói `[[app]]` tùy chọn dưới `paths.data_dir`.

## Tài liệu Liên quan

- **Tiếng Việt**: [Tổng quan](README.md) · [Kiến trúc](architecture.md) · [Mô hình An toàn](safety-model.md) · [Tham chiếu CLI](cli-reference.md) · [Hướng dẫn MCP & Helper](mcp-and-helper-guide.md)
- **English**: [Writing a Cleaner](../writing-a-cleaner.md) · [Architecture](../architecture.md) · [Safety Model](../safety-model.md) · [CLI Reference](../cli-reference.md)
