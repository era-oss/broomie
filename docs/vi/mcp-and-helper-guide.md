# Hướng dẫn MCP Server (66 Công cụ), `broomie-helper` & `secret-run`

Tài liệu này mô tả 3 thành phần tích hợp chuyên biệt của Broomie trong môi trường tự động hóa AI và hệ thống đa người dùng:
1. **`broomie mcp`** — Máy chủ Model Context Protocol (MCP) chỉ đọc tuyệt đối với **66 công cụ**, hỗ trợ hồ sơ `--profile` và cài đặt 1-chạm `broomie mcp install`.
2. **`broomie-helper`** — Dịch vụ tối giản quyền tùy chọn 100% (cô lập hoàn toàn khỏi MCP).
3. **`broomie secret-run`** — Trình bọc thực thi an toàn lấy khóa bí mật từ OS Keychain.

---

## 1. Máy chủ MCP Chỉ đọc (`broomie mcp`)

Chạy `broomie mcp` để khởi động máy chủ JSON-RPC 2.0 qua stdio (`MCP_PROTOCOL_VERSION`).

### Bảo chứng Cô lập & An toàn

- **Đúng 66 công cụ chỉ đọc**: Mọi công cụ trả về từ `tools/list` đều gắn `readOnlyHint: true`, `destructiveHint: false`, `idempotentHint: true`, `openWorldHint: false`, và `additionalProperties: false`.
- **Không phụ thuộc `broomie-helper`**: `crates/broomie-mcp/Cargo.toml` có **0** phụ thuộc vào `broomie-helper`; máy chủ MCP không bao giờ kết nối IPC tới `broomie-helper` hay daemon `broomie`.
- **0 Byte Ghi lên Đĩa**: Chạy trên `RealCoreBackend::new_read_only_with_paths` (`read_only == true`). Không tạo hay sửa `telemetry.db`, `operations.log`, `quarantine/`, hoặc `proposal.key`.
- **Kiểm soát Nghiêm ngặt Đầu vào**: Mọi tham số sai kiểu, ngoài giới hạn phân trang (`limit`/`offset`) hoặc trường thừa đều bị từ chối với mã lỗi JSON-RPC `-32602` (`InvalidParams`). Không bao giờ cho phép `verify_live` hoặc `probe_live_schemas: true`.

### Hồ sơ Công cụ (`--profile`) & Cài đặt 1-Chạm (`broomie mcp install`)

Để giữ cửa sổ ngữ cảnh của AI agent gọn nhẹ, `broomie mcp` hỗ trợ `--profile <core|dev|security|recovery|full>` trên cả stdio và Streamable HTTP (mặc định `full` để tương thích ngược 100%):

| Hồ sơ | Số công cụ | Trọng tâm |
| :--- |---:| :--- |
| `core` | 12 | Sức khỏe hệ thống, quét rác/Smart Care, lập kế hoạch dọn dẹp, cây thư mục, tệp lớn, tối ưu hóa, giải thích offline, kiểm tra PID, tác nhân chặn sleep |
| `dev` | 15 | Coding agent, token/lưu trữ/hạn ngạch, Git worktree, hạ tầng dev, mô hình AI/VRAM, Nix GC root, socket/cổng dev, khóa tệp, xem trước nâng cấp |
| `security` | 14 | Persistence, bí mật, quyền riêng tư, bảo mật & firewall MCP, kho cách ly, chuỗi kiểm toán, pháp chứng nhân quả, dòng thời gian mạng, kiểm tra policy, quét PUP, mục khởi động |
| `recovery` | 12 | Thùng rác OS, snapshot CoW & diff, Recovery Vault, phân vùng mất, S.M.A.R.T., sức khỏe backup, pool ZFS/Btrfs, dự báo đĩa, phân tích dung lượng, tệp hỏng, vết cài đặt |
| `full` | 66 | Toàn bộ công cụ MCP chỉ đọc (mặc định) |

Cấu hình các AI coding agent trong 1 lệnh với kiểm tra `SafetyGuard` và sao lưu Copy-on-Write gắn dấu thời gian:

```bash
broomie mcp install --dry-run                             # Xem trước thay đổi trên các client đã phát hiện
broomie mcp install --client cursor --profile dev         # Cài hồ sơ dev cho Cursor
broomie mcp install --client all --profile core           # Cài hồ sơ core cho mọi client đã phát hiện
broomie mcp install --client cursor --uninstall           # Gỡ mục Broomie (có sao lưu CoW trước)
```

Các `--client` được hỗ trợ: `claude`, `cursor`, `codex`, `windsurf`, `zed`, `antigravity`, và `all`.

### Danh mục 66 Công cụ MCP Chỉ đọc

41 công cụ gốc vẫn tương thích 100%. Bốn công cụ cũ không tiền tố (`find_large_files`, `scan_optimizations`, `scan_media_duplicates`, `scan_broken_files`) giữ nguyên tên chuẩn trong `tools/list` và cũng chấp nhận alias có tiền tố `broomie_` (`broomie_find_large_files`, `broomie_scan_optimizations`, `broomie_scan_media_duplicates`, `broomie_scan_broken_files`) trong `tools/call`:

| # | Tên Công cụ | Nhóm | Mô tả & Giới hạn |
|---:| :--- | :--- | :--- |
| 1 | `broomie_system_health` | Sức khỏe & Telemetry | Hồ sơ nền tảng, telemetry CPU/RAM/swap/đĩa/mạng/nhiệt độ, cảnh báo ngưỡng sức khỏe, thông tin ẩn dung lượng đĩa, phần cứng/S.M.A.R.T. dự đoán, socket tiến trình, Sentinel, autostart. |
| 2 | `broomie_smart_care` | Sức khỏe & Telemetry | Đánh giá Smart Care chỉ đọc (mục `Safe`, tối ưu hóa, bất thường agent, `SystemHealthScore`). |
| 3 | `broomie_smart_care_context` | Sức khỏe & Telemetry | Đánh giá pin, giờ yên tĩnh, coding agent đang hoạt động và cảnh báo ổ đĩa gần đầy (`policy_override` tùy chọn). |
| 4 | `broomie_space_reclaimed_analytics` | Sức khỏe & Telemetry | Tổng hợp dung lượng thu hồi theo ngày và theo từng bộ dọn (`days`: `1..=365`, mặc định `30`). |
| 5 | `broomie_sample_process_bandwidth` | Sức khỏe & Telemetry | Băng thông theo tiến trình và theo host không cần driver (`top`: `1..=100`, mặc định `15`; `enable_packet_probe: false`). |
| 6 | `broomie_sample_deep_sensors` | Sức khỏe & Telemetry | Cảm biến rootless Apple Silicon, PSI stall Linux, telemetry GPU/VRAM & NPU. |
| 7 | `broomie_profile_boot_time` | Sức khỏe & Telemetry | Các pha khởi động firmware/loader/kernel/userspace, dịch vụ chậm nhất & đường dẫn tới hạn. |
| 8 | `broomie_smart_story` | Sức khỏe & Telemetry | Diễn giải sức khỏe S.M.A.R.T. bằng ngôn ngữ đơn giản & chẩn đoán nhiệt (`device_id` tùy chọn, `run_benchmark: false`). |
| 9 | `broomie_backup_health` | Sức khỏe & Telemetry | Kiểm kê nhà cung cấp backup chỉ đọc, độ mới, khóa cũ và báo cáo mức sẵn sàng (`BackupHealthReport`). |
| 10 | `broomie_scan_junk` | Dọn dẹp & Quy tắc | Quét rác chỉ đọc (`profile`: `quick\|dev\|deep\|privacy`; `limit`: `1..=1000`, `offset`: `>= 0`). |
| 11 | `broomie_junk_report` | Dọn dẹp & Quy tắc | Junk Radar: các tác nhân ghi đĩa nhiều nhất & tăng trưởng thư mục nóng (`since`: `24h\|7d\|30d`; `limit`/`offset`). |
| 12 | `broomie_plan_cleanup` | Dọn dẹp & Quy tắc | `CleanupPlan` SHA-256 xác định (`profile`: `quick\|deep\|dev\|privacy`; `deletion_mode`: chỉ `trash\|dry_run`). |
| 13 | `broomie_propose_cleanup_plan` | Dọn dẹp & Quy tắc | `SignedCleanupProposal` chỉ đọc (`profile`: `quick\|deep\|dev\|privacy`, chỉ `trash\|dry_run`, `persisted: false`, `uri_resolvable: false`, `handoff_mode: "file"`, không bao giờ tạo `proposal.key`). |
| 14 | `broomie_lint_cleanerml` | Dọn dẹp & Quy tắc | Bộ phân tích & kiểm lỗi an toàn XML CleanerML tĩnh (`xml` <= `256 KiB`, không ghi đĩa). |
| 15 | `scan_optimizations` | Dọn dẹp & Quy tắc | Phát hiện tối ưu hệ thống/lưu trữ theo host (`alias`: `broomie_scan_optimizations`). |
| 16 | `find_large_files` | Đĩa & Đám mây | Tệp lớn & tùy chọn cũ (`min_size_mb`, `min_age_days`, `top`: `1..=200`; `alias`: `broomie_find_large_files`). |
| 17 | `scan_media_duplicates` | Đĩa & Đám mây | Quét trùng ảnh/âm thanh/video theo cảm nhận (`max_hamming_distance`: `0..=16`, `include_video`, `limit`/`offset`, `total`/`has_more`; `alias`: `broomie_scan_media_duplicates`). |
| 18 | `scan_broken_files` | Đĩa & Đám mây | Tệp hỏng cấu trúc PNG/JPEG/ZIP/PDF & sai lệch magic-byte phần mở rộng (`limit`/`offset`, `total`/`has_more`; `alias`: `broomie_scan_broken_files`). |
| 19 | `broomie_scan_disk_tree` | Đĩa & Đám mây | Đo kích thước cây thư mục đệ quy chỉ đọc (`root` tùy chọn, `max_depth`: `1..=64`, mặc định `4`, stream tiến độ). |
| 20 | `broomie_find_exact_duplicates` | Đĩa & Đám mây | Nhóm trùng lặp chính xác theo hash nội dung BLAKE3 (`root` tùy chọn, `min_bytes`, `limit`/`offset`, `total`/`has_more`). |
| 21 | `broomie_volume_space_breakdown` | Đĩa & Đám mây | Tổng/đã dùng/khả dụng/có thể thanh tẩy, snapshot APFS/sibling, đối soát không gian ẩn, qgroup Btrfs. |
| 22 | `broomie_cloud_storage_summary` | Đĩa & Đám mây | Byte/đếm đã hydrate & placeholder dataless trên iCloud, Dropbox, OneDrive, Google Drive. |
| 23 | `broomie_diff_disk_snapshots` | Đĩa & Đám mây | Liệt kê snapshot đã lưu hoặc diff `before_id`/`after_id`/thư mục trực tiếp (`limit`/`max_entries`: `1..=200`). |
| 24 | `broomie_package_disk_ownership` | Đĩa & Đám mây | Ánh xạ tệp dưới `root` sang gói OS sở hữu (`pacman`/`dpkg`/`rpm`) so với chưa đóng gói (`max_files`: `1..=50000`). |
| 25 | `broomie_causal_forensics` | Đĩa & Đám mây | Đồ thị tương quan pháp chứng nhân quả chỉ đọc trên tăng trưởng lưu trữ, tiến trình & sự kiện (`since_hours`: `1..=720`, mặc định `24`). |
| 26 | `broomie_list_agents` | Coding Agents | Liệt kê 40+ cây tiến trình harness coding agent (`anomalies_only`, `limit`/`offset`). |
| 27 | `broomie_agent_usage_summary` | Coding Agents | Tóm tắt token `ccusage`, tỷ lệ hit prompt-cache, burn-rate 5h & USD chỉ đọc mà không ghi offset. |
| 28 | `broomie_scan_agent_storage` | Coding Agents | Dấu chân lưu trữ coding agent (Cursor, Claude, Cline, Roo) & khuyến nghị dọn dẹp. |
| 29 | `broomie_agent_flight_sessions` | Coding Agents | Tóm tắt phiên flight-recorder của AI agent chỉ đọc (`limit`: `1..=500`, `offset`, `total`/`has_more`). |
| 30 | `broomie_agent_quotas` | Coding Agents | Đánh giá chỉ đọc hạn ngạch lưu trữ & tiến trình AI agent đã cấu hình (`EvaluateAgentQuotas`). |
| 31 | `broomie_list_ai_models` | Coding Agents | Trọng số LLM cục bộ (Ollama, HuggingFace, LM Studio, llama.cpp, vLLM), blob mồ côi & trùng (`limit`/`offset`). |
| 32 | `broomie_gguf_vram_advisor` | Coding Agents | Đánh giá chỉ đọc mức phù hợp RAM/VRAM cho mô hình GGUF/AI cục bộ (`AssessAiModelsVramFit`). |
| 33 | `broomie_list_git_worktrees` | Coding Agents | Worktree Git mồ côi & phình `.git/objects` dưới `roots` (`limit`/`offset`, `total`/`has_more`). |
| 34 | `broomie_dev_infra_summary` | Coding Agents | Xcode/simulator, Android/Gradle, toolchain store, container & dung lượng VM. |
| 35 | `broomie_list_apps` | Ứng dụng, Mạng & Khóa | Kiểm kê ứng dụng đã cài và kích thước (`limit`/`offset`, `total`/`has_more`). |
| 36 | `broomie_list_browser_extensions` | Ứng dụng, Mạng & Khóa | Tiện ích trình duyệt đã cài + cờ rủi ro quyền (`include_domains`, `limit`/`offset`/`total`/`has_more` trên tiện ích & domain). |
| 37 | `broomie_list_install_traces` | Ứng dụng, Mạng & Khóa | Bản ghi vết hệ thống tệp trước/sau cài đặt đã lưu (`limit`: `1..=200`, `offset`, `total`/`has_more`). |
| 38 | `broomie_plan_universal_upgrade` | Ứng dụng, Mạng & Khóa | Xem trước nâng cấp phổ quát tôn trọng `managers`, `pinned_packages` & `min_release_age_days`. |
| 39 | `broomie_export_machine_bundle` | Ứng dụng, Mạng & Khóa | `MachineBundle` JSON khai báo trả về trong phản hồi mà không ghi đĩa. |
| 40 | `broomie_file_locks` | Ứng dụng, Mạng & Khóa | Kiểm tra File Locksmith không gian người dùng cho `target_paths` (`1..=256` đường dẫn; không bao giờ kết nối `broomie-helper`). |
| 41 | `broomie_network_timeline_summary` | Ứng dụng, Mạng & Khóa | Tổng hợp Network Time Machine & cảnh báo bất thường (`since_hours`: `1..=720`, `bucket_secs`: `60..=86400`). |
| 42 | `broomie_audit_persistence` | Bảo mật & Cách ly | Kiểm toán persistence OS cục bộ & tin cậy chữ ký mã/chủ sở hữu gói (`limit`/`offset`, `total`/`has_more`; không bao giờ gọi VirusTotal). |
| 43 | `broomie_audit_secret_hygiene` | Bảo mật & Cách ly | Kiểm toán bí mật đã che & quyền SSH yếu (`max_files`: `1..=2000`, `limit`/`offset`, `total`/`has_more`; `verify_live` không bao giờ được phép). |
| 44 | `broomie_audit_permissions` | Bảo mật & Cách ly | Kiểm toán quyền riêng tư OS (`limit`/`offset`, `total`/`has_more`; TCC, ConsentStore, Flatpak overrides). |
| 45 | `broomie_mcp_security_audit` | Bảo mật & Cách ly | Kiểm toán offline pinning BLAKE3 MCP, prompt-injection/steganography & toxic-flow (`probe_live_schemas: false`). |
| 46 | `broomie_mcp_firewall` | Bảo mật & Cách ly | Báo cáo drift tiến trình/cấu hình MCP runtime & cảnh báo firewall (`SampleMcpFirewall`). |
| 47 | `broomie_helper_status` | Bảo mật & Cách ly | Trạng thái opt-in helper chỉ đọc (`mcp_isolated: true, connected: false`; không bao giờ kết nối `broomie-helper`). |
| 48 | `broomie_list_audit_logs` | Bảo mật & Cách ly | Bản ghi kiểm toán dọn dẹp/an toàn chỉ đọc từ `telemetry.db` (`limit`/`offset`, `total`/`has_more`). |
| 49 | `broomie_verify_audit_chain` | Bảo mật & Cách ly | Báo cáo xác minh chuỗi kiểm toán chống giả mạo mật mã (`VerifyAuditChain`). |
| 50 | `broomie_quarantine_list` | Bảo mật & Cách ly | Chỉ siêu dữ liệu kho cách ly (`status_filter`, `limit`: `1..=500`, `offset`, `total`/`has_more`; không bao giờ giải mã `.bqv`). |
| 51 | `broomie_list_trash` | Khám phá Khôi phục | Mục Thùng rác OS / Recycle Bin + phiên Broomie có thể hoàn tác (`limit`: `1..=1000`, `offset`). |
| 52 | `broomie_list_snapshots` | Khám phá Khôi phục | Snapshot CoW/shadow phát hiện được (Btrfs, ZFS, APFS, VSS, phân trang). |
| 53 | `broomie_list_vault_entries` | Khám phá Khôi phục | Mục CoW Recovery Vault & siêu dữ liệu hết hạn (`limit`: `1..=500`, `offset`, `total`/`has_more`). |
| 54 | `broomie_search_lost_partitions` | Khám phá Khôi phục | Phát hiện chữ ký GPT, backup GPT, MBR & boot-sector chỉ đọc (`source_path` bắt buộc). |
| 55 | `broomie_forecast_disk` | Sức khỏe & Telemetry | ETA cạn đĩa dự đoán (Theil-Sen + EWMA), độ tin cậy, thủ phạm Junk Radar & tác động Buy +N Days (`mount`, `lookback_days`: `1..=365`). |
| 56 | `broomie_pool_health` | Sức khỏe & Telemetry | Trạng thái pool ZFS & Btrfs chỉ đọc, dung lượng, tuổi scrub, bộ đếm lỗi, thống kê ARC & khuyến nghị lưu giữ snapshot (`InspectStoragePools`). |
| 57 | `broomie_fleet_status` | Homelab & Chính sách | Trạng thái fleet homelab SSH không cổng chỉ đọc trên các mục tiêu đã cấu hình (`inventory_path`, `tag`). |
| 58 | `broomie_policy_validate` | Homelab & Chính sách | Trình kiểm tra Policy-as-Code không bí mật (`policy.toml` / `.broomie.toml`) (`path` bắt buộc, `repo_root` tùy chọn). |
| 59 | `broomie_nix_gcroots` | Coding Agents | Gán pin GC-root chỉ đọc `/nix/var/nix/gcroots/auto` (`.direnv`, `.devenv`, `.devbox`, `lorri`, `result`) & kích thước store. |
| 60 | `broomie_list_policy_envelopes` | Homelab & Chính sách | Trình kiểm tra chỉ đọc các envelope chính sách Hai tầng đã ký cục bộ, xác minh Ed25519/hết hạn/thu hồi, danh mục cho phép & ngân sách thu hồi hàng ngày. |
| 61 | `broomie_list_startup` | Ứng dụng, Mạng & Khóa | Kiểm kê chỉ đọc các mục khởi động khi đăng nhập OS và dịch vụ nền người dùng (`limit`/`offset`, `total`/`has_more`). |
| 62 | `broomie_sample_sockets` | Coding Agents | Ảnh chụp trực tiếp socket TCP/UDP, cổng dev đang lắng nghe và ngữ cảnh mạng cục bộ tùy chọn (`include_network_context`, `limit`/`offset`). |
| 63 | `broomie_sample_sleep_blockers` | Sức khỏe & Telemetry | Các assertion nguồn OS đang chặn hệ thống vào chế độ sleep (`limit`/`offset`, `total`/`has_more`). |
| 64 | `broomie_inspect_process` | Ứng dụng, Mạng & Khóa | Kiểm tra sâu một tiến trình theo `pid` (dòng lệnh, tệp thực thi, thư mục làm việc, CPU/RAM/disk I/O, cổng lắng nghe, endpoint từ xa). |
| 65 | `broomie_explain_entity` | Dọn dẹp & Quy tắc | Tra cứu từ điển `explainer.toml` hoàn toàn offline (`kind`: `process\|persistence\|cleaner`, bắt buộc `identifier`; không gọi mạng/LLM). |
| 66 | `broomie_scan_pup` | Bảo mật & Cách ly | Quét offline các điểm nóng PUP/adware cục bộ & tiện ích trình duyệt (`custom_roots` tùy chọn, `limit`/`offset`, `total`/`has_more`). |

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
      "args": ["mcp", "--profile", "full"]
    }
  }
}
```

---

## 2. Dịch vụ Tối giản Quyền Tùy chọn (`broomie-helper`)

`broomie-helper` là dịch vụ hệ thống **tùy chọn 100%** (không tự cài đặt, không bắt buộc). Khi không có `broomie-helper`, mọi tính năng của Broomie vẫn chạy mượt mà bằng cơ chế không gian người dùng (`UserSpaceFallback`).

### Kiến trúc Bảo mật của `broomie-helper`

- **Đúng 4 RPC Nghiệp vụ + `Ping`**:
  1. `Ping` — Kiểm tra phiên bản giao thức (`HELPER_PROTOCOL_VERSION`) và khả năng eBPF/ETW.
  2. `StreamEbpfEvents` — Đọc luồng sự kiện runtime chỉ đọc có giới hạn (`ProcessExec`, `FileOpen`, `SocketConnect`; `max_events <= 4096`, `timeout_ms <= 30_000`):
     - **Linux (`>= 5.8` + BTF + `CAP_BPF`/`CAP_PERFMON` hoặc `CAP_SYS_ADMIN`)**: chương trình `BPF_PROG_TYPE_TRACEPOINT` CO-RE thuần Rust (`sched:sched_process_exec`, `syscalls:sys_enter_openat`, `sock:inet_sock_set_state`) dùng `BPF_MAP_TYPE_RINGBUF` (`bpf(BPF_MAP_CREATE)` + `BPF_PROG_LOAD` + `perf_event_open` / `BPF_LINK_CREATE` / `PERF_EVENT_IOC_SET_BPF`) và đọc ringbuf `mmap` không chặn (`EbpfProbeMode::CoreEbpfActive`).
     - **Windows (Ngữ cảnh Đặc quyền / Dịch vụ)**: phiên tiêu thụ ETW thời gian thực chỉ đọc (`StartTraceW` / `EnableTraceEx2` / `OpenTraceW` / `ProcessTrace`, dừng sạch bằng `ControlTraceW(EVENT_TRACE_CONTROL_STOP)` khi đóng) đăng ký `Microsoft-Windows-Kernel-Network` và `Microsoft-Windows-Kernel-File` (`EbpfProbeMode::CoreEbpfActive`), đồng thời cấp dữ liệu mở tệp và kết nối mạng ngắn hạn cho MCP Firewall và telemetry Mạng.
     - **Tự động `UserSpaceFallback`**: hạ cấp mượt mà không lỗi sang `/proc` + `NETLINK_SOCK_DIAG` (Linux), `libproc`/`lsof` (macOS), hoặc IP Helper / kiểm tra handle (Windows không quyền Admin) khi thiếu `CAP_BPF`/`CAP_PERFMON`, kernel `< 5.8`, bị chặn gắn tracepoint hoặc thiếu quyền ETW.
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
broomie secret-run --service "broomie-mcp" --key "OPENAI_API_KEY" --redact-output -- npx -y my-mcp-server
```

### Bảo đảm Kỹ thuật của `secret-run`

1. **Thực thi Tiền-Runtime (Pre-Runtime)**: Chạy trực tiếp trước khi khởi tạo daemon IPC hay kiểm tra cập nhật — không bao giờ phát biểu ngữ văn bản ra `stdout` làm hỏng luồng JSON-RPC.
2. **Kiểm tra Đầu vào Nghiêm ngặt**: `--service` và `--key` giới hạn `1..=128` ký tự ASCII `[A-Za-z0-9._:/-]`; `--env` phải khớp `[A-Za-z_][A-Za-z0-9_]*`; từ chối ngay bí mật chứa byte `\0`.
3. **Truyền Nguyên vẹn Stdio & Không Rò rỉ Tham số**: Chỉ tiêm bí mật qua `Command::env` cho tiến trình con (không xuất hiện trong `argv` của tiến trình con hay nhật ký `telemetry.db`/`broomie.log`), giữ nguyên từng byte của `stdin`/`stdout`/`stderr`, và xóa sạch `Zeroizing<String>` ngay sau khi spawn.
4. **Che Bí mật Luồng Xuất (`--redact-output`)**: Bộ lọc `aho-corasick` + `zeroize` thuần Rust với bộ đệm trượt theo dõi biên đoạn đọc tự động thay thế bí mật dạng thuần, Base64 và URL-encoded (từ 4 ký tự trở lên) thành `[REDACTED]` trên `stdout`/`stderr`.

---

## 4. Proxy Bảo mật Stdio MCP (`broomie mcp-guard`) & Bộ đo Thuế Ngữ cảnh MCP

Bọc các máy chủ MCP stdio bên thứ 3 một cách tách biệt hoàn toàn khỏi vùng chỉ đọc `broomie mcp`:

```bash
broomie mcp-guard --pin github --block-toxic-flow --audit -- npx -y @modelcontextprotocol/server-github
broomie mcp-guard --pin custom-srv --pin-file ~/.config/broomie/mcp_pins.json --dry-run -- node server.js
```

- **Chống Rug-Pull BLAKE3 Trực tiếp**: Tính hash chuẩn `tools/list` khi bắt tay và đối chiếu với `--pin-file`, bảng `mcp_baselines` trong `telemetry.db` hoặc digest BLAKE3 64 ký tự hex; chặn ngay phản hồi sai lệch bằng mã JSON-RPC `-32001`.
- **Quét Prompt-Injection & Steganography Unicode**: Kiểm tra kết quả `tools/call` và manifest bằng `McpPoisoningRuleset` và `detect_unicode_steganography`, chặn khung độc hại với mã `-32002`.
- **Chặn Luồng Dữ liệu Độc hại (`--block-toxic-flow`) & Kiểm toán (`--audit`)**: Chặn gọi công cụ `DangerousSink`/`SensitiveRead` sau đầu vào không tin cậy hoặc bị đầu độc (`-32003`) và ghi siêu dữ liệu kiểm toán vào `telemetry.db` (tắt khi `--dry-run`).
- **Bộ đo Thuế Ngữ cảnh MCP Lượt 1**: `broomie agents usage` (và bảng điều khiển Agents GUI/TUI) phân bổ số token lược đồ công cụ Lượt 1 và ước tính chi phí USD/tuần cho từng MCP server trên Claude, Cursor, Zed, Codex, Windsurf và Antigravity.
