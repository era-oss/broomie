# Hệ sinh thái Trình khởi chạy Chính thức & Menu Ngữ cảnh Hệ điều hành

Broomie cung cấp các plugin trình khởi chạy gọn nhẹ sử dụng `broomie --json` và daemon IPC, cùng tùy chọn cài đặt menu ngữ cảnh trình quản lý tệp hoàn toàn ở phạm vi người dùng (không cần quyền root hay quản trị viên).

---

## Plugin Trình khởi chạy (`integrations/`)

| Nền tảng | Trình khởi chạy | Vị trí | Lệnh hỗ trợ |
| :--- | :--- | :--- | :--- |
| macOS | **Raycast** | [`integrations/raycast/`](../../integrations/raycast/) | Smart Care, Space Lens, Gỡ ứng dụng, Dev Purge, AI Burn Status, Sức khỏe hệ thống |
| macOS | **Alfred 5** | [`integrations/alfred/`](../../integrations/alfred/) | Script Filter (`broomie`) + điều hướng Terminal |
| Windows | **PowerToys Run** | [`integrations/powertoys-run/`](../../integrations/powertoys-run/) | Từ khóa `br` + cầu nối PowerShell `--json` |
| Linux | **KDE KRunner / Walker / Vicinae** | [`integrations/linux-launchers/`](../../integrations/linux-launchers/) | Hành động `.desktop` chuẩn freedesktop + script JSON/TSV |

Mọi plugin đều gọi `broomie` bằng mảng tham số rõ ràng (không nội suy chuỗi shell) và dùng lược đồ JSON ổn định được kiểm chứng bởi `crates/broomie-cli/tests/launcher_json_contract.rs`.

---

## Menu Ngữ cảnh Trình quản lý Tệp (Phạm vi Người dùng)

Broomie tuyệt đối không chạm vào khóa hệ thống (`HKLM`), `/Library/Services`, hay `/usr/share/kio/servicemenus`. Cả 3 hành động chuột phải đều chỉ cài đặt trong tài khoản người dùng hiện tại:

1. **Deep Uninstall with Broomie** — `broomie uninstall --force <target>`
2. **Inspect in Space Lens** — `broomie analyze <dir>`
3. **Dedupe Folder** — `broomie dupes <dir>`

### Vị trí lưu theo Hệ điều hành

- **macOS (Finder Quick Actions):** `~/Library/Services/Broomie-Deep-Uninstall.workflow`, `~/Library/Services/Broomie-Inspect-Space-Lens.workflow`, `~/Library/Services/Broomie-Dedupe-Folder.workflow` (`Info.plist` + `document.wflow`)
- **Linux (Dolphin & Nautilus):**
  - Dolphin KIO ServiceMenu: `~/.local/share/kio/servicemenus/broomie.desktop`
  - Nautilus Scripts: `~/.local/share/nautilus/scripts/Broomie-*` (`chmod 0755`)
- **Windows (Explorer HKCU):**
  - `HKCU\Software\Classes\Directory\shell\BroomieDeepUninstall`
  - `HKCU\Software\Classes\*\shell\BroomieDeepUninstall`
  - `HKCU\Software\Classes\Directory\shell\BroomieSpaceLens`
  - `HKCU\Software\Classes\Directory\shell\BroomieDedupeFolder`

### Sử dụng qua CLI & GUI

```bash
# Kiểm tra trạng thái cài đặt hiện tại
broomie integrations context-menu status [--json]

# Xem trước các đích cài đặt mà không ghi tệp hay khóa HKCU
broomie integrations context-menu install --dry-run [--json]

# Cài đặt menu ngữ cảnh phạm vi người dùng
broomie integrations context-menu install [--json]

# Gỡ bỏ các menu ngữ cảnh phạm vi người dùng của Broomie
broomie integrations context-menu uninstall [--dry-run] [--json]
```

Trong giao diện đồ họa, bật/tắt mục **Menu ngữ cảnh phạm vi người dùng** tại **Cài đặt -> Daemon & Khởi động**.
