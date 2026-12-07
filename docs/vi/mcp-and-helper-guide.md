# Hướng dẫn MCP Server (41 Công cụ), `broomie-helper` & `secret-run` (`v1.0.0 GA`)

Tài liệu này mô tả 3 thành phần tích hợp chuyên biệt của Broomie trong môi trường tự động hóa AI và hệ thống đa người dùng:
1. **`broomie mcp`** — Máy chủ Model Context Protocol (MCP) chỉ đọc tuyệt đối với **41 công cụ**.
2. **`broomie-helper`** — Dịch vụ tối giản quyền tùy chọn 100% (cô lập hoàn toàn khỏi MCP).
3. **`broomie secret-run`** — Trình bọc thực thi an toàn lấy khóa bí mật từ OS Keychain.

---

## 1. Máy chủ MCP Chỉ đọc (`broomie mcp`)

Chạy `broomie mcp` để khởi động máy chủ JSON-RPC 2.0 qua stdio (`MCP_PROTOCOL_VERSION`).

### Bảo chứng Cô lập & An toàn

- **Đúng 41 công cụ chỉ đọc**: Mọi công cụ trả về từ `tools/list` đều gắn `readOnlyHint: true`, `destructiveHint: false`, `idempotentHint: true`, `openWorldHint: false`, và `additionalProperties: false`.
- **Không phụ thuộc `broomie-helper`**: `crates/broomie-mcp/Cargo.toml` có **0** phụ thuộc vào `broomie-helper`; máy chủ MCP không bao giờ kết nối IPC tới `broomie-helper` hay daemon `broomie`.
- **0 Byte Ghi lên Đĩa**: Chạy trên `RealCoreBackend::new_read_only_with_paths` (`read_only == true`). Không tạo hay sửa `telemetry.db`, `operations.log`, `quarantine/`, hoặc `proposal.key`.
- **Kiểm soát Nghiêm ngặt Đầu vào**: Mọi tham số sai kiểu, ngoài giới hạn phân trang (`limit`/`offset`) hoặc trường thừa đều bị từ chối với mã lỗi JSON-RPC `-32602` (`InvalidParams`). Không bao giờ cho phép `verify_live` hoặc `probe_live_schemas: true`.

### Danh mục 41 Công cụ MCP Chỉ đọc

| Nhóm chức năng | Tên Công cụ (`tools/list`) |
| :--- | :--- |
| **Sức khỏe & Telemetry (7)** | `broomie_system_health`, `broomie_smart_care`, `broomie_smart_care_context`, `broomie_space_reclaimed_analytics`, `broomie_sample_process_bandwidth`, `broomie_sample_deep_sensors`, `broomie_profile_boot_time` |
| **Dọn dẹp, Quy tắc & Đề xuất (5)** | `broomie_scan_junk`, `broomie_junk_report`, `broomie_plan_cleanup`, **`broomie_propose_cleanup_plan`**, `broomie_lint_cleanerml` |
| **Tối ưu & Phân tích Lưu trữ (7)** | `scan_optimizations`, `find_large_files`, `scan_media_duplicates`, `scan_broken_files`, `broomie_volume_space_breakdown`, `broomie_cloud_storage_summary`, `broomie_diff_disk_snapshots` |
| **Gói & Khóa Tệp (2)** | `broomie_package_disk_ownership`, **`broomie_file_locks`** |
| **Coding Agents & Dev (6)** | `broomie_list_agents`, `broomie_scan_agent_storage`, `broomie_list_ai_models`, `broomie_list_git_worktrees`, `broomie_dev_infra_summary`, **`broomie_agent_usage_summary`** |
| **Ứng dụng, Bảo mật & Mạng (8)** | `broomie_list_browser_extensions`, `broomie_list_install_traces`, `broomie_plan_universal_upgrade`, `broomie_export_machine_bundle`, `broomie_audit_persistence`, `broomie_audit_secret_hygiene`, `broomie_audit_permissions`, **`broomie_mcp_security_audit`** |
| **Mạng & Kho Cách ly (2)** | **`broomie_network_timeline_summary`**, **`broomie_quarantine_list`** *(chỉ liệt kê siêu dữ liệu, không giải mã `.bqv`)* |
| **Khám phá Khôi phục (4)** | `broomie_list_trash`, `broomie_list_snapshots`, `broomie_list_vault_entries`, `broomie_search_lost_partitions` |

### Quy trình Bàn giao Đề xuất Ký (`broomie_propose_cleanup_plan`)

1. Trợ lý AI gọi `broomie_propose_cleanup_plan` với chế độ `trash` hoặc `dry_run` (tuyệt đối từ chối `permanent` và `shred` với `-32602`).
2. Công cụ ép `persist: false`, không ghi `proposal.key` hay `telemetry.db`, và trả về JSON `SignedCleanupProposal` cùng URI `broomie://plan/<hash>`.
3. Người dùng kiểm tra kế hoạch và xác nhận thực thi thủ công bằng CLI (`broomie plan verify ...` / `broomie plan apply ...`) hoặc qua giao diện GUI/TUI.

### Ví dụ Cấu hình MCP Client

```json
{
  "mcpServers": {
    "broomie": {
      "command": "broomie",
      "args": ["mcp"]
    }
  }
}
```

---

## 2. Dịch vụ Tối giản Quyền Tùy chọn (`broomie-helper`)

`broomie-helper` là dịch vụ hệ thống **tùy chọn 100%** (không tự cài đặt, không bắt buộc). Khi không có `broomie-helper`, mọi tính năng của Broomie vẫn chạy mượt mà bằng cơ chế không gian người dùng (`UserSpaceFallback`).

### Kiến trúc Bảo mật của `broomie-helper`

- **Đúng 4 RPC Nghiệp vụ + `Ping`**:
  1. `Ping` — Kiểm tra phiên bản giao thức (`HELPER_PROTOCOL_VERSION`) và khả năng eBPF.
  2. `StreamEbpfEvents` — Đọc luồng sự kiện Linux CO-RE eBPF (`sched_process_exec`, `sys_enter_openat`, `inet_sock_set_state`) hoặc trả về `UserSpaceFallback` khi thiếu BTF/`CAP_BPF`.
  3. `InspectSystemLocks` — Kiểm tra tiến trình đang giữ khóa tệp ở cấp hệ thống (chỉ đọc).
  4. `AdjustPrioritySafe` — Chỉ hạ mức ưu tiên CPU (`cpu_nice >= current_nice`, kẹp trong `0..=19`) và **từ chối tuyệt đối** nâng ưu tiên, cross-UID (trừ `peer_uid == 0`), sai `start_time_secs` (chống tái sử dụng PID), `pid <= 1`, tiến trình chính mình/tiến trình cha, realtime, âm thanh hoặc compositor.
  5. `ReadPrivilegedSensors` — Đọc cảm biến phần cứng đặc quyền (chỉ đọc).
- **Chặn Lệnh Lạ & Giới hạn Tải**:
  - Mọi tên `"op"` ngoài danh sách trên (`KillProcess`, `SendSignal`, `DeleteFile`, `RunShell`, v.v.) bị từ chối bằng `HelperRejectCode::OutOfScopeRpc`.
  - Áp dụng `#[serde(deny_unknown_fields)]` trên tất cả cấu trúc yêu cầu và giới hạn cứng: `MAX_HELPER_FRAME_BYTES = 4 MiB`, `MAX_EBPF_EVENTS_PER_CALL = 4096`, `MAX_EBPF_TIMEOUT_MS = 30_000`, `MAX_LOCK_TARGET_PATHS = 256`.
- **Xác thực Ngang hàng Trước khi Phân tích Payload**:
  - **Linux / macOS**: Kiểm tra quyền thư mục `0o700` và socket `0o600`, đối chiếu UID bằng `SO_PEERCRED` / `LOCAL_PEERCRED` (`validate_helper_socket_override` chặn ghi đè đường dẫn không an toàn).
  - **Windows**: Named Pipe dựng SDDL DACL (`build_helper_pipe_sddl`) giới hạn nghiêm ngặt theo User SID kết nối + `SY` (`LocalSystem`).

### Quản lý `broomie-helper` qua CLI

```bash
# Xem trạng thái cài đặt, endpoint và chế độ eBPF (chạy hoàn toàn không cần root)
broomie helper status

# Xem trước tệp cấu hình systemd / LaunchDaemon / Windows Service
broomie helper install --dry-run

# Cài đặt (yêu cầu xác nhận) hoặc gỡ bỏ
broomie helper install
broomie helper uninstall
```

---

## 3. Thực thi An toàn với OS Keychain (`broomie secret-run`)

Khi chạy các MCP server hoặc công cụ cần API key, thay vì lưu khóa bí mật dạng chữ thuần trong `.mcp.json` hay biến môi trường toàn cục, hãy di trú khóa vào OS Keychain (hỗ trợ qua `broomie audit secrets` hoặc tab Kiểm toán Bí mật trong GUI) và khởi chạy bằng `broomie secret-run`:

```bash
broomie secret-run --service "broomie-mcp" --key "OPENAI_API_KEY" -- npx -y my-mcp-server
```

### Bảo đảm Kỹ thuật của `secret-run`

1. **Thực thi Tiền-Runtime (Pre-Runtime)**: Chạy trực tiếp trước khi khởi tạo daemon IPC hay kiểm tra cập nhật — không bao giờ phát biểu ngữ văn bản ra `stdout` làm hỏng luồng JSON-RPC.
2. **Kiểm tra Đầu vào Nghiêm ngặt**: `--service` và `--key` giới hạn `1..=128` ký tự ASCII `[A-Za-z0-9._:/-]`; `--env` phải khớp `[A-Za-z_][A-Za-z0-9_]*`; từ chối ngay bí mật chứa byte `\0`.
3. **Truyền Nguyên vẹn Stdio & Không Rò rỉ Tham số**: Chỉ tiêm bí mật qua `Command::env` cho tiến trình con (không xuất hiện trong `argv` của tiến trình con hay nhật ký `telemetry.db`/`broomie.log`), giữ nguyên từng byte của `stdin`/`stdout`/`stderr`, và xóa sạch `Zeroizing<String>` ngay sau khi spawn.
