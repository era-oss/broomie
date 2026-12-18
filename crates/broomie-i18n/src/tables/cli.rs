crate::i18n_table! {
    // ── Common CLI Tokens & Modes ──
    "cli.common.error_prefix" => { en: "Error", vi: "Lỗi" },
    "cli.common.signal" => { en: "signal", vi: "tín hiệu" },
    "cli.common.yes" => { en: "yes", vi: "có" },
    "cli.common.no" => { en: "no", vi: "không" },
    "cli.common.enabled" => { en: "enabled", vi: "bật" },
    "cli.common.disabled" => { en: "disabled", vi: "tắt" },
    "cli.common.none" => { en: "none", vi: "không có" },
    "cli.common.available" => { en: "available", vi: "khả dụng" },
    "cli.common.unavailable" => { en: "unavailable", vi: "không khả dụng" },
    "cli.common.missing_backend_event" => {
        en: "backend did not emit {event} event",
        vi: "backend không phát sự kiện {event}"
    },
    "cli.common.mode_trash" => { en: "Trash", vi: "Thùng rác" },
    "cli.common.mode_permanent" => { en: "Permanent", vi: "Vĩnh viễn" },
    "cli.common.mode_shred" => { en: "Shred", vi: "Hủy dữ liệu (Shred)" },
    "cli.common.mode_dry_run" => { en: "DryRun", vi: "Chạy thử" },
    "cli.common.dry_run_tag" => { en: " [DRY-RUN]", vi: " [CHẠY THỬ]" },
    "cli.common.pass_stdin_requires_y" => {
        en: "--password-stdin requires -y/--yes because stdin is consumed for the password",
        vi: "--password-stdin cần -y/--yes vì stdin được dùng để đọc mật khẩu"
    },
    "cli.common.age_secs" => { en: "{secs}s", vi: "{secs}g" },
    "cli.common.age_mins" => { en: "{mins}m{secs}s", vi: "{mins}p{secs}g" },
    "cli.common.age_hours" => { en: "{hours}h{mins}m", vi: "{hours}g{mins}p" },
    "cli.common.age_days" => { en: "{days}d{hours}h", vi: "{days}n{hours}g" },
    "cli.common.risk_safe" => { en: "Safe", vi: "An toàn" },
    "cli.common.risk_moderate" => { en: "Moderate", vi: "Trung bình" },
    "cli.common.risk_caution" => { en: "Caution", vi: "Cẩn trọng" },
    "cli.common.sev_low" => { en: "Low", vi: "Thấp" },
    "cli.common.sev_medium" => { en: "Medium", vi: "Trung bình" },
    "cli.common.sev_high" => { en: "High", vi: "Cao" },
    "cli.common.sev_critical" => { en: "Critical", vi: "Nghiêm trọng" },
    "cli.common.sev_info" => { en: "Info", vi: "Thông tin" },
    "cli.common.sev_warning" => { en: "Warning", vi: "Cảnh báo" },
    "cli.common.cat_system" => { en: "System", vi: "Hệ thống" },
    "cli.common.cat_browser" => { en: "Browser", vi: "Trình duyệt" },
    "cli.common.cat_app" => { en: "App", vi: "Ứng dụng" },
    "cli.common.cat_dev_global" => { en: "DevGlobal", vi: "Dev toàn cục" },
    "cli.common.cat_dev_project" => { en: "DevProject", vi: "Dev dự án" },
    "cli.common.cat_privacy" => { en: "Privacy", vi: "Riêng tư" },
    "cli.common.cat_ai_agent" => { en: "AiAgent", vi: "Tác nhân AI" },
    "cli.common.cat_remnant" => { en: "Remnant", vi: "Tàn dư" },
    "cli.common.cat_duplicate" => { en: "Duplicate", vi: "Trùng lặp" },
    "cli.common.cat_disk" => { en: "Disk", vi: "Ổ đĩa" },
    "cli.common.outcome_succeeded" => { en: "succeeded", vi: "thành công" },
    "cli.common.outcome_skipped" => { en: "skipped", vi: "bỏ qua" },
    "cli.common.outcome_failed" => { en: "failed", vi: "thất bại" },
    "cli.common.outcome_dry_run" => { en: "dry_run", vi: "chạy thử" },

    // ── CLI Runner, Prompts & Privilege Elevation ──
    "cli.mod.action_trash_clean" => { en: "Trash clean", vi: "dọn dẹp vào Thùng rác" },
    "cli.mod.action_permanent_clean" => { en: "Permanent clean", vi: "xóa vĩnh viễn" },
    "cli.mod.action_shred_clean" => { en: "Shred clean", vi: "xóa hủy dữ liệu (Shred)" },
    "cli.mod.action_dry_run_clean" => { en: "DryRun clean", vi: "chạy thử dọn dẹp" },
    "cli.mod.refuse_non_interactive" => {
        en: "refusing non-interactive {action} without -y or --dry-run",
        vi: "từ chối thực hiện {action} không tương tác khi thiếu -y hoặc --dry-run"
    },
    "cli.mod.elevate_requires_tty_or_stdin" => {
        en: "--elevate requires an interactive terminal or --password-stdin",
        vi: "--elevate yêu cầu terminal tương tác hoặc --password-stdin"
    },
    "cli.mod.elevation_auth_cancelled" => {
        en: "elevation authentication cancelled",
        vi: "đã hủy xác thực nâng quyền"
    },
    "cli.mod.detach_unsupported" => {
        en: "command does not support --detach",
        vi: "lệnh này không hỗ trợ --detach"
    },
    "cli.mod.json_requires_subcommand" => {
        en: "--json requires a non-interactive CLI subcommand",
        vi: "--json yêu cầu một lệnh con CLI không tương tác"
    },
    "cli.mod.monitor_json_requires_locks" => {
        en: "--json requires --locks <PATH...> on `broomie monitor`",
        vi: "--json yêu cầu --locks <PATH...> khi dùng `broomie monitor`"
    },
    "cli.mod.wrapped_cmd_exited" => {
        en: "wrapped command exited with status {status}",
        vi: "lệnh được bọc đã thoát với mã trạng thái {status}"
    },
    "cli.mod.elevation_auth_failed" => {
        en: "elevation authentication failed: {reason}",
        vi: "xác thực nâng quyền thất bại: {reason}"
    },
    "cli.mod.auth_retry_prompt" => {
        en: "Authentication failed ({reason}); please try again.",
        vi: "Xác thực thất bại ({reason}); vui lòng thử lại."
    },
    "cli.mod.elevation_auth_failed_attempts" => {
        en: "elevation authentication failed after {attempts} attempts: {reason}",
        vi: "xác thực nâng quyền thất bại sau {attempts} lần thử: {reason}"
    },
    "cli.mod.elevation_auth_failed_max" => {
        en: "elevation authentication failed after {attempts} attempts",
        vi: "xác thực nâng quyền thất bại sau {attempts} lần thử"
    },
    "cli.mod.stdin_paths_too_large" => {
        en: "stdin --paths-from input exceeds 16 MiB limit",
        vi: "dữ liệu --paths-from từ stdin vượt quá giới hạn 16 MiB"
    },
    "cli.mod.paths_target_is_dir" => {
        en: "--paths-from target '{path}' is a directory",
        vi: "đối tượng --paths-from '{path}' là một thư mục"
    },
    "cli.mod.paths_file_too_large" => {
        en: "--paths-from file '{path}' exceeds 16 MiB limit",
        vi: "tệp --paths-from '{path}' vượt quá giới hạn 16 MiB"
    },
    "cli.mod.empty_paths_input" => {
        en: "--paths-from produced no file or directory paths",
        vi: "--paths-from không tạo ra đường dẫn tệp hoặc thư mục nào"
    },
    "cli.mod.non_utf8_nul_path" => {
        en: "non-UTF-8 path entry in NUL stream: {error}",
        vi: "mục đường dẫn không phải UTF-8 trong luồng phân tách NUL: {error}"
    },
    "cli.mod.paths_must_be_utf8" => {
        en: "--paths-from input must be valid UTF-8 unless -0 is set: {error}",
        vi: "đầu vào --paths-from phải là UTF-8 hợp lệ trừ khi bật -0: {error}"
    },

    // ── Analytics ──
    "cli.analytics.title" => {
        en: "Space Reclaimed Analytics (window: {window}, total: {total}, items: {items})",
        vi: "Phân tích dung lượng đã thu hồi (khung thời gian: {window}, tổng: {total}, số mục: {items})"
    },
    "cli.analytics.daily_heading" => {
        en: "== Daily Reclaimed Breakdown ==",
        vi: "== Chi tiết thu hồi theo ngày =="
    },
    "cli.analytics.daily_empty" => {
        en: "(no reclaimed entries in this window)",
        vi: "(không có dữ liệu thu hồi trong khung thời gian này)"
    },
    "cli.analytics.col_date" => { en: "DATE", vi: "NGÀY" },
    "cli.analytics.col_items" => { en: "ITEMS", vi: "MỤC" },
    "cli.analytics.col_reclaimed" => { en: "RECLAIMED", vi: "ĐÃ THU HỒI" },
    "cli.analytics.cleaner_heading" => {
        en: "== Per-Cleaner Breakdown ==",
        vi: "== Chi tiết theo trình dọn =="
    },
    "cli.analytics.cleaner_empty" => {
        en: "(no cleaner activity recorded)",
        vi: "(chưa ghi nhận hoạt động dọn dẹp nào)"
    },
    "cli.analytics.col_cleaner" => { en: "CLEANER", vi: "TRÌNH DỌN" },

    // ── Doctor ──
    "cli.doctor.title" => { en: "broomie doctor", vi: "broomie doctor (Chẩn đoán hệ thống)" },
    "cli.doctor.os_distro" => { en: "OS / Distro:", vi: "Hệ điều hành:" },
    "cli.doctor.arch" => { en: "Architecture:", vi: "Kiến trúc:" },
    "cli.doctor.hostname" => { en: "Hostname:", vi: "Tên máy:" },
    "cli.doctor.env" => { en: "Environment:", vi: "Môi trường:" },
    "cli.doctor.env_value" => {
        en: "wsl={wsl}, container={container}",
        vi: "wsl={wsl}, container={container}"
    },
    "cli.doctor.desktop_session" => { en: "Desktop Session:", vi: "Phiên đồ họa:" },
    "cli.doctor.privilege" => { en: "Privilege:", vi: "Quyền hạn:" },
    "cli.doctor.priv_user" => { en: "User", vi: "Người dùng" },
    "cli.doctor.priv_root" => { en: "Root", vi: "Root" },
    "cli.doctor.priv_admin" => { en: "Administrator", vi: "Quản trị viên" },
    "cli.doctor.pkg_managers" => { en: "Package Managers:", vi: "Quản lý gói:" },
    "cli.doctor.dev_toolchains" => { en: "Dev Toolchains:", vi: "Bộ công cụ dev:" },
    "cli.doctor.elev_tools" => { en: "Elevation Tools:", vi: "Công cụ sudo:" },
    "cli.doctor.paths_heading" => { en: "Standard Paths", vi: "Đường dẫn chuẩn" },
    "cli.doctor.home" => { en: "Home:", vi: "Thư mục chính:" },
    "cli.doctor.config_file" => { en: "Config File:", vi: "Tệp cấu hình:" },
    "cli.doctor.config_present" => { en: "present", vi: "hiện có" },
    "cli.doctor.config_defaults" => { en: "using defaults", vi: "dùng mặc định" },
    "cli.doctor.user_rules_dir" => { en: "User Rules Dir:", vi: "Quy tắc riêng:" },
    "cli.doctor.telemetry_db" => { en: "Telemetry DB:", vi: "CSDL đo đạc:" },
    "cli.doctor.log_file" => { en: "Log File:", vi: "Tệp nhật ký:" },
    "cli.doctor.cache_dir" => { en: "Cache Dir:", vi: "Thư mục đệm:" },
    "cli.doctor.temp_dir" => { en: "Temp Dir:", vi: "Thư mục tạm:" },
    "cli.doctor.macos_signing_heading" => { en: "macOS Code Signing", vi: "Ký mã macOS" },
    "cli.doctor.signing_mode" => { en: "Signing Mode:", vi: "Chế độ ký:" },
    "cli.doctor.authority" => { en: "Authority:", vi: "Tổ chức cấp:" },
    "cli.doctor.team_id" => { en: "Team ID:", vi: "Team ID:" },
    "cli.doctor.cert_sha1" => { en: "Cert SHA-1:", vi: "Cert SHA-1:" },
    "cli.doctor.designated_req" => { en: "Designated Req:", vi: "Yêu cầu ký:" },
    "cli.doctor.tcc_persists" => {
        en: "tcc_persists_across_updates: {value}",
        vi: "Giữ quyền TCC qua các bản cập nhật: {value}"
    },

    // ── History ──
    "cli.history.empty" => { en: "(no audit records found)", vi: "(không có bản ghi lịch sử nào)" },
    "cli.history.col_timestamp" => { en: "TIMESTAMP", vi: "THỜI GIAN" },
    "cli.history.col_mode" => { en: "MODE", vi: "CHẾ ĐỘ" },
    "cli.history.col_outcome" => { en: "OUTCOME", vi: "KẾT QUẢ" },
    "cli.history.col_size" => { en: "SIZE", vi: "KÍCH THƯỚC" },
    "cli.history.col_cleaner" => { en: "CLEANER/RULE", vi: "TRÌNH DỌN/QUY TẮC" },
    "cli.history.col_path" => { en: "PATH", vi: "ĐƯỜNG DẪN" },

    // ── Explain ──
    "cli.explain.category" => { en: "  Category:     {value}", vi: "  Phân loại:    {value}" },
    "cli.explain.safe_action" => {
        en: "  Safe Action:  {value}",
        vi: "  Hành động an toàn: {value}"
    },
    "cli.explain.safe_yes" => {
        en: "yes (safe to disable or clean)",
        vi: "có (an toàn để tắt hoặc dọn dẹp)"
    },
    "cli.explain.safe_caution" => {
        en: "caution (review safety notes)",
        vi: "cẩn trọng (hãy xem lưu ý an toàn)"
    },
    "cli.explain.source" => {
        en: "  Source:       {source} (network={network})",
        vi: "  Nguồn:        {source} (dùng mạng={network})"
    },
    "cli.explain.summary" => { en: "  Summary:      {value}", vi: "  Tóm tắt:      {value}" },
    "cli.explain.safety_notes" => {
        en: "  Safety Notes: {value}",
        vi: "  Lưu ý an toàn: {value}"
    },
    "cli.explain.ai_note" => { en: "  AI Note:      {value}", vi: "  Ghi chú AI:   {value}" },

    // ── Forensics ──
    "cli.forensics.header" => {
        en: "Causal Disk & Bandwidth Forensics Graph (window: {window}h, nodes: {nodes}, edges: {edges}, spikes: {spikes}, attributed growth: {growth})",
        vi: "Đồ thị truy vết nguyên nhân đĩa & băng thông (khung: {window} giờ, nút: {nodes}, cạnh: {edges}, đột biến: {spikes}, mức tăng quy kết: {growth})"
    },
    "cli.forensics.spikes_heading" => {
        en: "== Attributed Spikes ({count}) ==",
        vi: "== Các đợt tăng đột biến được quy kết ({count}) =="
    },
    "cli.forensics.spike_line" => {
        en: "  [{id}] {start}..{end} | write={write} | net_rx={rx}/s | conf={conf}%",
        vi: "  [{id}] {start}..{end} | ghi={write} | tải={rx}/g | tin cậy={conf}%"
    },
    "cli.forensics.nodes_heading" => {
        en: "== Top Nodes ({count}) ==",
        vi: "== Các nút ảnh hưởng hàng đầu ({count}) =="
    },
    "cli.forensics.col_kind" => { en: "KIND", vi: "LOẠI" },
    "cli.forensics.col_label" => { en: "LABEL", vi: "NHÃN" },
    "cli.forensics.col_impact" => { en: "IMPACT", vi: "ẢNH HƯỞNG" },
    "cli.forensics.col_rate" => { en: "RATE/S", vi: "TỐC ĐỘ/G" },
    "cli.forensics.col_id" => { en: "ID", vi: "ID" },
    "cli.forensics.kind_process" => { en: "Process", vi: "Tiến trình" },
    "cli.forensics.kind_directory" => { en: "Directory", vi: "Thư mục" },
    "cli.forensics.kind_remote_host" => { en: "RemoteHost", vi: "Máy từ xa" },
    "cli.forensics.kind_agent_session" => { en: "AgentSession", vi: "Phiên Agent" },
    "cli.forensics.kind_disk_volume" => { en: "DiskVolume", vi: "Ổ đĩa" },
    "cli.forensics.kind_audit_action" => { en: "AuditAction", vi: "Tác vụ kiểm tra" },
    "cli.forensics.empty" => {
        en: "(no causal disk or bandwidth anomalies recorded in window)",
        vi: "(không ghi nhận bất thường nhân quả nào về đĩa hay băng thông)"
    },

    // ── Monitor (File Locksmith) ──
    "cli.monitor.header" => {
        en: "File Locksmith Report (targets: {targets}, holders: {holders}, helper: {helper})",
        vi: "Báo cáo File Locksmith (mục tiêu: {targets}, tiến trình giữ: {holders}, helper: {helper})"
    },
    "cli.monitor.warning" => { en: "Warning: {warning}", vi: "Cảnh báo: {warning}" },
    "cli.monitor.empty" => {
        en: "(no open file handles or locks detected)",
        vi: "(không phát hiện tay nắm tệp hoặc khóa tệp nào đang mở)"
    },
    "cli.monitor.col_pid" => { en: "PID", vi: "PID" },
    "cli.monitor.col_process" => { en: "PROCESS", vi: "TIẾN TRÌNH" },
    "cli.monitor.col_mode" => { en: "MODE", vi: "CHẾ ĐỘ" },
    "cli.monitor.col_handle" => { en: "HANDLE", vi: "TAY NẮM" },
    "cli.monitor.col_elev" => { en: "ELEV", vi: "QUYỀN CAO" },
    "cli.monitor.col_matched_path" => { en: "MATCHED PATH", vi: "ĐƯỜNG DẪN KHỚP" },
    "cli.monitor.note" => { en: "Note: {note}", vi: "Lưu ý: {note}" },

    // ── ProBalance ──
    "cli.probalance.confirm_prompt" => {
        en: "Run a live ProBalance-Lite CPU/nice restraint pass against sustained background CPU hogs?",
        vi: "Chạy lượt kiềm chế CPU/nice ProBalance-Lite trực tiếp với các tiến trình nền chiếm CPU kéo dài?"
    },
    "cli.probalance.confirm_action" => {
        en: "ProBalance restraint pass",
        vi: "lượt kiềm chế ProBalance"
    },
    "cli.probalance.aborted" => {
        en: "ProBalance restraint pass aborted by user",
        vi: "lượt kiềm chế ProBalance đã bị người dùng hủy"
    },
    "cli.probalance.dry_run_tag" => { en: " [DRY-RUN]", vi: " [CHẠY THỬ]" },
    "cli.probalance.header" => {
        en: "ProBalance-Lite Pass{mode_tag} (enabled: {enabled}, candidates: {candidates}, outcomes: {outcomes}, skipped_protected: {skipped})",
        vi: "Lượt ProBalance-Lite{mode_tag} (bật: {enabled}, ứng viên: {candidates}, kết quả: {outcomes}, bỏ qua được bảo vệ: {skipped})"
    },
    "cli.probalance.col_pid" => { en: "PID", vi: "PID" },
    "cli.probalance.col_process" => { en: "PROCESS", vi: "TIẾN TRÌNH" },
    "cli.probalance.col_cpu" => { en: "CPU%", vi: "CPU%" },
    "cli.probalance.col_sust" => { en: "SUST_S", vi: "DUY_TRÌ" },
    "cli.probalance.col_nice" => { en: "NICE", vi: "NICE" },
    "cli.probalance.col_reason" => { en: "REASON", vi: "LÝ DO" },
    "cli.probalance.outcomes_heading" => { en: "== Outcomes ==", vi: "== Kết quả ==" },
    "cli.probalance.status_restrained" => {
        en: "restrained nice={nice}",
        vi: "đã kiềm chế nice={nice}"
    },
    "cli.probalance.status_dry_run" => { en: "dry-run", vi: "chạy thử" },
    "cli.probalance.status_unchanged" => { en: "unchanged", vi: "không đổi" },
    "cli.probalance.outcome_line" => {
        en: "  pid={pid} {process} [{status}]: {note}",
        vi: "  pid={pid} {process} [{status}]: {note}"
    },
    "cli.probalance.empty" => {
        en: "(no sustained CPU hogs requiring restraint detected)",
        vi: "(không phát hiện tiến trình ngốn CPU kéo dài cần kiềm chế)"
    },

    // ── Helper ──
    "cli.helper.install_prompt" => {
        en: "Install and enable the opt-in minimal-privilege broomie-helper service? [Admin Required]",
        vi: "Cài đặt và bật dịch vụ broomie-helper tối thiểu quyền theo lựa chọn? [Cần Quản trị]"
    },
    "cli.helper.install_action" => { en: "helper install", vi: "cài đặt helper" },
    "cli.helper.install_aborted" => {
        en: "helper install aborted by user",
        vi: "cài đặt helper đã bị người dùng hủy"
    },
    "cli.helper.uninstall_prompt" => {
        en: "Disable and remove the broomie-helper privileged service? [Admin Required]",
        vi: "Tắt và gỡ bỏ dịch vụ đặc quyền broomie-helper? [Cần Quản trị]"
    },
    "cli.helper.uninstall_action" => { en: "helper uninstall", vi: "gỡ bỏ helper" },
    "cli.helper.uninstall_aborted" => {
        en: "helper uninstall aborted by user",
        vi: "gỡ bỏ helper đã bị người dùng hủy"
    },
    "cli.helper.title" => {
        en: "Broomie Helper Service (opt-in minimal-privilege)",
        vi: "Dịch vụ Broomie Helper (tối thiểu quyền theo lựa chọn)"
    },
    "cli.helper.opt_in_enabled" => {
        en: "  Opt-in enabled:    {value}",
        vi: "  Đã bật tự nguyện:  {value}"
    },
    "cli.helper.installed" => {
        en: "  Installed:         {value}",
        vi: "  Đã cài đặt:        {value}"
    },
    "cli.helper.running" => {
        en: "  Running:           {value}",
        vi: "  Đang chạy:         {value}"
    },
    "cli.helper.service_name" => {
        en: "  Service name:      {value}",
        vi: "  Tên dịch vụ:       {value}"
    },
    "cli.helper.socket_endpoint" => {
        en: "  Socket endpoint:   {value}",
        vi: "  Điểm cuối socket:  {value}"
    },
    "cli.helper.binary_path" => {
        en: "  Binary path:       {value}",
        vi: "  Tệp thực thi:      {value}"
    },
    "cli.helper.not_found_paren" => { en: "(not found)", vi: "(không tìm thấy)" },
    "cli.helper.protocol_version" => {
        en: "  Protocol version:  {value}",
        vi: "  Phiên bản giao thức: {value}"
    },
    "cli.helper.ebpf_mode" => {
        en: "  eBPF mode:         {value}",
        vi: "  Chế độ eBPF:       {value}"
    },
    "cli.helper.capabilities" => {
        en: "  Capabilities:      {value}",
        vi: "  Năng lực (Caps):   {value}"
    },
    "cli.helper.notes_heading" => { en: "== Notes ==", vi: "== Ghi chú ==" },
    "cli.helper.template_heading" => {
        en: "== Rendered Service Template ==",
        vi: "== Mẫu cấu hình dịch vụ đã tạo =="
    },

    // ── Autostart ──
    "cli.autostart.dry_run_enable" => {
        en: "Dry-run preview: would enable autostart ({mode}) — {detail}",
        vi: "Xem trước chạy thử: sẽ bật tự khởi động ({mode}) — {detail}"
    },
    "cli.autostart.enable_prompt" => {
        en: "Enable Broomie auto-start ({mode})?",
        vi: "Bật tự khởi động Broomie ({mode})?"
    },
    "cli.autostart.enable_action" => { en: "autostart enable", vi: "bật tự khởi động" },
    "cli.autostart.enable_aborted" => {
        en: "autostart enable aborted by user",
        vi: "bật tự khởi động đã bị người dùng hủy"
    },
    "cli.autostart.dry_run_disable" => {
        en: "Dry-run preview: would disable autostart — {detail}",
        vi: "Xem trước chạy thử: sẽ tắt tự khởi động — {detail}"
    },
    "cli.autostart.disable_prompt" => {
        en: "Disable Broomie auto-start?",
        vi: "Tắt tự khởi động Broomie?"
    },
    "cli.autostart.disable_action" => { en: "autostart disable", vi: "tắt tự khởi động" },
    "cli.autostart.disable_aborted" => {
        en: "autostart disable aborted by user",
        vi: "tắt tự khởi động đã bị người dùng hủy"
    },
    "cli.autostart.backend_linux_xdg" => {
        en: "Linux XDG Autostart",
        vi: "Linux XDG Autostart"
    },
    "cli.autostart.backend_linux_systemd" => {
        en: "Linux systemd --user",
        vi: "Linux systemd --user"
    },
    "cli.autostart.backend_macos" => { en: "macOS LaunchAgent", vi: "macOS LaunchAgent" },
    "cli.autostart.backend_windows" => {
        en: "Windows Registry Run",
        vi: "Windows Registry Run"
    },
    "cli.autostart.mode_daemon" => { en: "Daemon (Background)", vi: "Daemon (Chạy nền)" },
    "cli.autostart.mode_gui" => { en: "GUI", vi: "Giao diện (GUI)" },
    "cli.autostart.mode_sentinel" => { en: "Sentinel", vi: "Giám sát (Sentinel)" },
    "cli.autostart.title" => {
        en: "Broomie Auto-Start Status",
        vi: "Trạng thái tự khởi động Broomie"
    },
    "cli.autostart.status_enabled" => { en: "Enabled", vi: "Đã bật" },
    "cli.autostart.status_disabled" => { en: "Disabled", vi: "Đã tắt" },
    "cli.autostart.field_status" => { en: "  Status:   {value}", vi: "  Trạng thái: {value}" },
    "cli.autostart.field_backend" => { en: "  Backend:  {value}", vi: "  Nền tảng:   {value}" },
    "cli.autostart.field_mode" => { en: "  Mode:     {value}", vi: "  Chế độ:     {value}" },
    "cli.autostart.field_location" => { en: "  Location: {value}", vi: "  Vị trí:     {value}" },
    "cli.autostart.field_command" => { en: "  Command:  {value}", vi: "  Lệnh:       {value}" },
    "cli.autostart.command_none" => { en: "(none)", vi: "(không có)" },
    "cli.autostart.field_detail" => { en: "  Detail:   {value}", vi: "  Chi tiết:   {value}" },

    // ── Datasets ──
    "cli.datasets.list_heading" => {
        en: "Optional Offline Datasets",
        vi: "Bộ dữ liệu ngoại tuyến tùy chọn"
    },
    "cli.datasets.updated_heading" => {
        en: "Updated Offline Datasets",
        vi: "Bộ dữ liệu ngoại tuyến đã cập nhật"
    },
    "cli.datasets.require_source" => {
        en: "datasets install requires either --path <FILE> or --url <HTTPS_URL>",
        vi: "lệnh datasets install yêu cầu --path <FILE> hoặc --url <HTTPS_URL>"
    },
    "cli.datasets.require_sha256" => {
        en: "--sha256 <HEX> is mandatory when installing a dataset pack from --url",
        vi: "--sha256 <HEX> là bắt buộc khi cài đặt gói dữ liệu từ --url"
    },
    "cli.datasets.install_prompt" => {
        en: "Install dataset pack `{pack}` from `{source}`?",
        vi: "Cài đặt gói dữ liệu `{pack}` từ `{source}`?"
    },
    "cli.datasets.install_action" => { en: "dataset install", vi: "cài đặt gói dữ liệu" },
    "cli.datasets.install_aborted" => {
        en: "dataset install aborted by user",
        vi: "cài đặt gói dữ liệu đã bị người dùng hủy"
    },
    "cli.datasets.heading_count" => { en: "{heading} ({count})", vi: "{heading} ({count})" },
    "cli.datasets.empty" => {
        en: "(no dataset entries reported)",
        vi: "(chưa có mục dữ liệu nào được báo cáo)"
    },
    "cli.datasets.col_pack" => { en: "PACK", vi: "GÓI" },
    "cli.datasets.col_state" => { en: "STATE", vi: "TRẠNG THÁI" },
    "cli.datasets.col_size" => { en: "SIZE", vi: "KÍCH THƯỚC" },
    "cli.datasets.col_name" => { en: "NAME", vi: "TÊN" },
    "cli.datasets.col_path" => { en: "PATH", vi: "ĐƯỜNG DẪN" },
    "cli.datasets.state_installed" => { en: "installed", vi: "đã cài" },
    "cli.datasets.state_missing" => { en: "missing", vi: "thiếu" },

    // ── Cloud ──
    "cli.cloud.dehydrate_action" => { en: "cloud dehydration", vi: "giải phóng tệp đám mây" },
    "cli.cloud.dehydrate_aborted" => {
        en: "cloud dehydration aborted by user",
        vi: "giải phóng tệp đám mây đã bị người dùng hủy"
    },
    "cli.cloud.summary_header" => {
        en: "Cloud Storage Summary (providers: {providers}, hydrated: {hydrated} across {files}, placeholders: {placeholders}, internal caches: {cache})",
        vi: "Tóm tắt lưu trữ đám mây (nhà cung cấp: {providers}, đã tải cục bộ: {hydrated} trên {files}, tệp giữ chỗ: {placeholders}, bộ nhớ đệm nội bộ: {cache})"
    },
    "cli.cloud.empty" => {
        en: "(no cloud storage sync roots detected)",
        vi: "(không phát hiện thư mục đồng bộ đám mây nào)"
    },
    "cli.cloud.col_provider" => { en: "PROVIDER", vi: "NHÀ CUNG CẤP" },
    "cli.cloud.col_hydrated" => { en: "HYDRATED", vi: "ĐÃ TẢI" },
    "cli.cloud.col_files" => { en: "FILES", vi: "TỆP" },
    "cli.cloud.col_placeholders" => { en: "PLACEHOLDERS", vi: "CHỖ GIỮ" },
    "cli.cloud.col_cache" => { en: "CACHE", vi: "ĐỆM" },
    "cli.cloud.col_roots" => { en: "ROOTS", vi: "THƯ MỤC GỐC" },

    // ── Disk Hooks ──
    "cli.disk.hook_not_found" => {
        en: "custom disk hook '{needle}' is not registered in config.custom_disk_hooks",
        vi: "hook đĩa tùy chỉnh '{needle}' chưa được đăng ký trong config.custom_disk_hooks"
    },
    "cli.disk.dry_run_preview" => {
        en: "[DRY-RUN] Custom disk hook '{id}' ({label}) -> {program} {args} (target: {target})",
        vi: "[CHẠY THỬ] Hook đĩa tùy chỉnh '{id}' ({label}) -> {program} {args} (đích: {target})"
    },
    "cli.disk.run_prompt" => {
        en: "Run custom disk hook `{id}` (`{program} {args}`) against `{target}`?",
        vi: "Chạy hook đĩa tùy chỉnh `{id}` (`{program} {args}`) trên `{target}`?"
    },
    "cli.disk.run_action" => { en: "disk hook execution", vi: "thực thi hook đĩa" },
    "cli.disk.run_aborted" => {
        en: "custom disk hook execution aborted by user",
        vi: "thực thi hook đĩa tùy chỉnh đã bị người dùng hủy"
    },
    "cli.disk.completed_header" => {
        en: "Custom Disk Hook '{id}' (target: {target}, exit: {exit}, truncated: {truncated})",
        vi: "Hook đĩa tùy chỉnh '{id}' (đích: {target}, mã thoát: {exit}, bị cắt bớt: {truncated})"
    },
    "cli.disk.stderr_line" => { en: "STDERR: {text}", vi: "STDERR: {text}" },
    "cli.disk.non_zero_exit" => {
        en: "custom disk hook '{id}' exited with code {code}",
        vi: "hook đĩa tùy chỉnh '{id}' đã thoát với mã {code}"
    },

    // ── Junk Radar ──
    "cli.radar.dry_run_uninstall" => {
        en: "Dry-run preview: would uninstall Junk Radar timer — {detail}",
        vi: "Xem trước chạy thử: sẽ gỡ bộ hẹn giờ Junk Radar — {detail}"
    },
    "cli.radar.dry_run_install" => {
        en: "Dry-run preview: would install {interval}m Junk Radar timer — {detail}",
        vi: "Xem trước chạy thử: sẽ cài bộ hẹn giờ Junk Radar chu kỳ {interval} phút — {detail}"
    },
    "cli.radar.uninstall_prompt" => {
        en: "Uninstall the Junk Radar background timer?",
        vi: "Gỡ cài đặt bộ hẹn giờ nền Junk Radar?"
    },
    "cli.radar.uninstall_action" => {
        en: "radar timer uninstall",
        vi: "gỡ bộ hẹn giờ Junk Radar"
    },
    "cli.radar.install_prompt" => {
        en: "Install the Junk Radar background timer ({interval}m)?",
        vi: "Cài đặt bộ hẹn giờ nền Junk Radar (chu kỳ {interval} phút)?"
    },
    "cli.radar.install_action" => {
        en: "radar timer install",
        vi: "cài bộ hẹn giờ Junk Radar"
    },
    "cli.radar.timer_aborted" => {
        en: "{scope} aborted by user",
        vi: "{scope} đã bị người dùng hủy"
    },
    "cli.radar.timer_title" => {
        en: "Junk Radar Timer Status",
        vi: "Trạng thái bộ hẹn giờ Junk Radar"
    },
    "cli.radar.field_installed" => { en: "  Installed: {value}", vi: "  Đã cài:    {value}" },
    "cli.radar.field_active" => { en: "  Active:    {value}", vi: "  Đang chạy: {value}" },
    "cli.radar.field_backend" => { en: "  Backend:   {value}", vi: "  Nền tảng:  {value}" },
    "cli.radar.field_interval" => { en: "  Interval:  {mins}m", vi: "  Chu kỳ:    {mins} phút" },
    "cli.radar.field_last_run" => { en: "  Last Run:  {value}", vi: "  Chạy cuối: {value}" },
    "cli.radar.field_next_run" => { en: "  Next Run:  {value}", vi: "  Chạy tiếp: {value}" },
    "cli.radar.field_unit_path" => { en: "  Unit Path: {value}", vi: "  Tệp unit:  {value}" },
    "cli.radar.field_detail" => { en: "  Detail:    {value}", vi: "  Chi tiết:  {value}" },

    // ── App Sleep ──
    "cli.sleep.sleep_prompt" => {
        en: "Pause application `{name}` (app_id: `{id}`, pids: {pids}) using reversible sleep?",
        vi: "Tạm ngủ ứng dụng `{name}` (app_id: `{id}`, pids: {pids}) bằng chế độ ngủ có thể khôi phục?"
    },
    "cli.sleep.sleep_action" => { en: "app sleep", vi: "cho ứng dụng ngủ" },
    "cli.sleep.sleep_aborted" => {
        en: "app sleep aborted by user",
        vi: "thao tác cho ứng dụng ngủ đã bị người dùng hủy"
    },
    "cli.sleep.wake_prompt" => {
        en: "Resume sleeping application `{id}`?",
        vi: "Đánh thức lại ứng dụng đang ngủ `{id}`?"
    },
    "cli.sleep.wake_action" => { en: "app wake", vi: "đánh thức ứng dụng" },
    "cli.sleep.wake_aborted" => {
        en: "app wake aborted by user",
        vi: "thao tác đánh thức ứng dụng đã bị người dùng hủy"
    },
    "cli.sleep.record_line" => {
        en: "App Sleep: {name} ({id}) | state={state} | platform={platform} | est_ram={ram} | pids={pids}",
        vi: "Ngủ ứng dụng: {name} ({id}) | trạng_thái={state} | nền_tảng={platform} | ram_ước_tính={ram} | pids={pids}"
    },
    "cli.sleep.list_title" => {
        en: "Application Sleep States ({count})",
        vi: "Trạng thái ngủ ứng dụng ({count})"
    },
    "cli.sleep.list_empty" => {
        en: "(no sleeping or woken application records)",
        vi: "(không có bản ghi ứng dụng đang ngủ hay vừa đánh thức)"
    },
    "cli.sleep.col_app_id" => { en: "APP ID", vi: "MÃ ỨNG DỤNG" },
    "cli.sleep.col_display_name" => { en: "DISPLAY NAME", vi: "TÊN HIỂN THỊ" },
    "cli.sleep.col_state" => { en: "STATE", vi: "TRẠNG THÁI" },
    "cli.sleep.col_est_ram" => { en: "EST RAM", vi: "RAM ƯỚC TÍNH" },
    "cli.sleep.col_pids" => { en: "PIDS", vi: "PIDS" },
    "cli.sleep.restore_all_prompt" => {
        en: "Restore all slept apps and OS background services?",
        vi: "Khôi phục tất cả ứng dụng và dịch vụ nền OS đang ngủ?"
    },
    "cli.sleep.restore_all_action" => { en: "restore all slept apps", vi: "khôi phục toàn bộ ứng dụng ngủ" },
    "cli.sleep.restore_all_aborted" => {
        en: "Restore-all aborted by user.",
        vi: "Người dùng đã hủy khôi phục tất cả."
    },
    "cli.sleep.restore_all_summary" => {
        en: "App Sleep Restore All: apps={apps} units={units} failures={failures}",
        vi: "Khôi phục App Sleep: ứng dụng={apps} dịch vụ={units} lỗi={failures}"
    },

    // ── CoW Vault ──
    "cli.vault.cow_reflink" => { en: "[CoW Reflink]", vi: "[Liên kết CoW]" },
    "cli.vault.copy_fallback" => { en: "[Copy Fallback]", vi: "[Sao chép dự phòng]" },
    "cli.vault.protected" => {
        en: "Vault Protected {badge} -> id={id} ({bytes}, {path})",
        vi: "Đã bảo vệ trong Kho {badge} -> id={id} ({bytes}, {path})"
    },
    "cli.vault.path_expires" => {
        en: "  Vault Path: {path} | Expires: {expires}",
        vi: "  Đường dẫn Kho: {path} | Hết hạn: {expires}"
    },
    "cli.vault.list_title" => {
        en: "Recovery Vault Entries ({count})",
        vi: "Các mục trong Kho khôi phục ({count})"
    },
    "cli.vault.list_empty" => {
        en: "(no vault snapshots stored)",
        vi: "(chưa có bản chụp nào trong Kho)"
    },
    "cli.vault.col_id" => { en: "ID", vi: "ID" },
    "cli.vault.col_mode" => { en: "MODE", vi: "CHẾ ĐỘ" },
    "cli.vault.col_size" => { en: "SIZE", vi: "KÍCH THƯỚC" },
    "cli.vault.col_expires" => { en: "EXPIRES", vi: "HẾT HẠN" },
    "cli.vault.col_original_path" => { en: "ORIGINAL PATH", vi: "ĐƯỜNG DẪN GỐC" },
    "cli.vault.original_location" => { en: "original location", vi: "vị trí ban đầu" },
    "cli.vault.restore_prompt" => {
        en: "Restore recovery vault entry `{id}` to `{dest}`?",
        vi: "Khôi phục mục Kho khôi phục `{id}` về `{dest}`?"
    },
    "cli.vault.restore_action" => { en: "vault restore", vi: "khôi phục từ Kho" },
    "cli.vault.restore_aborted" => {
        en: "vault restore aborted by user",
        vi: "khôi phục từ Kho đã bị người dùng hủy"
    },
    "cli.vault.restore_line" => {
        en: "Vault Restore{mode_tag}: {id} -> {dest} ({bytes})",
        vi: "Khôi phục Kho{mode_tag}: {id} -> {dest} ({bytes})"
    },
    "cli.vault.prune_prompt" => {
        en: "Prune expired and over-quota recovery vault snapshots?",
        vi: "Dọn tỉa các bản chụp Kho khôi phục đã hết hạn hoặc vượt hạn mức?"
    },
    "cli.vault.prune_action" => { en: "vault prune", vi: "dọn tỉa Kho" },
    "cli.vault.prune_aborted" => {
        en: "vault prune aborted by user",
        vi: "dọn tỉa Kho đã bị người dùng hủy"
    },

    // ── Signed Cleanup Plan ──
    "cli.plan.read_file_failed" => {
        en: "failed to read proposal JSON file '{path}': {error}",
        vi: "không đọc được tệp JSON đề xuất '{path}': {error}"
    },
    "cli.plan.file_not_exists" => {
        en: "proposal JSON file '{path}' does not exist",
        vi: "tệp JSON đề xuất '{path}' không tồn tại"
    },
    "cli.plan.status_verified" => { en: "Verified", vi: "Đã xác minh" },
    "cli.plan.status_unsigned" => {
        en: "UnsignedNoDeviceKey",
        vi: "Chưa ký (thiếu khóa thiết bị)"
    },
    "cli.plan.status_sig_mismatch" => { en: "SignatureMismatch", vi: "Sai chữ ký" },
    "cli.plan.status_hash_mismatch" => { en: "HashMismatch", vi: "Sai mã băm" },
    "cli.plan.status_expired" => { en: "Expired", vi: "Đã hết hạn" },
    "cli.plan.refuse_invalid" => {
        en: "refusing to apply cleanup proposal '{hash}': status={status} ({warnings})",
        vi: "từ chối áp dụng đề xuất dọn dẹp '{hash}': trạng_thái={status} ({warnings})"
    },
    "cli.plan.refuse_unverified" => {
        en: "refusing to apply cleanup proposal '{hash}': status={status}, hard_blocked={blocked}, warnings=[{warnings}]",
        vi: "từ chối áp dụng đề xuất dọn dẹp '{hash}': trạng_thái={status}, bị_chặn_cứng={blocked}, cảnh_báo=[{warnings}]"
    },
    "cli.plan.apply_prompt" => {
        en: "Apply signed cleanup proposal {uri} ({items}, {bytes}, mode={mode})?",
        vi: "Áp dụng đề xuất dọn dẹp đã ký {uri} ({items}, {bytes}, chế độ={mode})?"
    },
    "cli.plan.apply_aborted" => {
        en: "proposal apply aborted by user",
        vi: "áp dụng đề xuất đã bị người dùng hủy"
    },
    "cli.plan.insp_header" => {
        en: "Signed Cleanup Proposal Inspection (status: {status}, mac_verified: {mac}, expired: {expired}, can_apply: {can_apply})",
        vi: "Kiểm tra đề xuất dọn dẹp đã ký (trạng thái: {status}, xác minh MAC: {mac}, hết hạn: {expired}, áp dụng được: {can_apply})"
    },
    "cli.plan.field_uri" => { en: "  URI:           {value}", vi: "  URI:           {value}" },
    "cli.plan.field_hash" => {
        en: "  Proposal Hash: {value}",
        vi: "  Mã băm đề xuất: {value}"
    },
    "cli.plan.field_sha256" => {
        en: "  Plan SHA-256:  {value}",
        vi: "  SHA-256 kế hoạch: {value}"
    },
    "cli.plan.field_source" => {
        en: "  Source Tool:   {value}",
        vi: "  Công cụ nguồn: {value}"
    },
    "cli.plan.field_sig" => { en: "  Signature:     {value}", vi: "  Chữ ký:        {value}" },
    "cli.plan.field_mode" => {
        en: "  Deletion Mode: {value}",
        vi: "  Chế độ xóa:    {value}"
    },
    "cli.plan.field_items" => {
        en: "  Items:         {count} ({bytes} selected)",
        vi: "  Mục chọn:      {count} ({bytes} đã chọn)"
    },
    "cli.plan.field_safety" => {
        en: "  SafetyGuard:   hard_blocked={blocked}, nested_markers={nested}",
        vi: "  SafetyGuard:   chặn_cứng={blocked}, dấu_lồng={nested}"
    },
    "cli.plan.field_summary" => {
        en: "  Summary:       {value}",
        vi: "  Tóm tắt:       {value}"
    },
    "cli.plan.warnings_heading" => { en: "== Warnings ==", vi: "== Cảnh báo ==" },

    // ── Diagnostics ──
    "cli.diagnostics.invalid_level" => {
        en: "unknown diagnostic level '{value}'; expected error, warn, or info",
        vi: "mức chẩn đoán không hợp lệ '{value}'; cần error, warn hoặc info"
    },
    "cli.diagnostics.list_title" => {
        en: "Diagnostic Log Entries ({count})",
        vi: "Nhật ký chẩn đoán ({count})"
    },
    "cli.diagnostics.empty" => {
        en: "(no diagnostic entries recorded)",
        vi: "(không có bản ghi chẩn đoán nào)"
    },
    "cli.diagnostics.col_timestamp" => { en: "TIMESTAMP", vi: "THỜI GIAN" },
    "cli.diagnostics.col_level" => { en: "LEVEL", vi: "MỨC" },
    "cli.diagnostics.col_source" => { en: "SOURCE", vi: "NGUỒN" },
    "cli.diagnostics.col_message" => { en: "MESSAGE", vi: "NỘI DUNG" },
    "cli.diagnostics.clear_prompt" => {
        en: "Clear persisted and in-memory diagnostic logs?",
        vi: "Xóa toàn bộ nhật ký chẩn đoán trên đĩa và trong bộ nhớ?"
    },
    "cli.diagnostics.clear_action" => {
        en: "diagnostics clear",
        vi: "xóa nhật ký chẩn đoán"
    },
    "cli.diagnostics.clear_aborted" => {
        en: "diagnostics clear aborted by user",
        vi: "xóa nhật ký chẩn đoán đã bị người dùng hủy"
    },
    "cli.diagnostics.clear_dry_run" => {
        en: "[DRY-RUN] Would clear diagnostic logs.",
        vi: "[CHẠY THỬ] Sẽ xóa nhật ký chẩn đoán."
    },
    "cli.diagnostics.cleared" => {
        en: "Diagnostic logs cleared.",
        vi: "Đã xóa nhật ký chẩn đoán."
    },
    "cli.diagnostics.refuse_symlink" => {
        en: "refusing to overwrite symlinked diagnostic bundle path '{path}'",
        vi: "từ chối ghi đè đường dẫn liên kết tượng trưng cho gói chẩn đoán '{path}'"
    },
    "cli.diagnostics.bundle_saved" => {
        en: "Saved redacted diagnostic bundle ({entries}, {bytes}) to {path}",
        vi: "Đã lưu gói chẩn đoán đã ẩn thông tin nhạy cảm ({entries}, {bytes}) tới {path}"
    },

    // ── Permissions ──
    "cli.permissions.macos_only_status" => {
        en: "macOS code-signing status is only applicable on macOS.",
        vi: "Trạng thái ký mã macOS chỉ áp dụng trên hệ điều hành macOS."
    },
    "cli.permissions.unsupported_os" => {
        en: "Unsupported OS",
        vi: "Hệ điều hành không được hỗ trợ"
    },
    "cli.permissions.tcc_stable" => {
        en: "Code signature is stable — macOS TCC permissions persist across updates.",
        vi: "Chữ ký mã ổn định — quyền TCC macOS sẽ được giữ nguyên sau khi cập nhật."
    },
    "cli.permissions.tcc_unstable" => {
        en: "Ad-hoc or unsigned build — macOS resets TCC grants on update. Run `broomie permissions stabilize-signing` to stabilize.",
        vi: "Bản dựng Ad-hoc hoặc chưa ký — macOS sẽ đặt lại quyền TCC khi cập nhật. Chạy `broomie permissions stabilize-signing` để ổn định."
    },
    "cli.permissions.macos_only_stabilize" => {
        en: "`broomie permissions stabilize-signing` is only supported on macOS",
        vi: "`broomie permissions stabilize-signing` chỉ được hỗ trợ trên macOS"
    },
    "cli.permissions.target_unresolved" => {
        en: "could not determine target .app bundle or binary; pass --path",
        vi: "không xác định được gói .app hoặc tệp nhị phân mục tiêu; hãy truyền --path"
    },
    "cli.permissions.reset_tcc_clause" => {
        en: " and reset macOS TCC grants (`tccutil reset All`) for a clean one-time re-grant",
        vi: " và đặt lại quyền TCC macOS (`tccutil reset All`) để cấp lại một lần duy nhất"
    },
    "cli.permissions.stabilize_prompt" => {
        en: "Sign `{target}` inside-out with persistent local certificate `Broomie Local Code Signing`{reset}?",
        vi: "Ký từ trong ra ngoài cho `{target}` bằng chứng chỉ cục bộ bền vững `Broomie Local Code Signing`{reset}?"
    },
    "cli.permissions.stabilize_action" => {
        en: "permissions stabilize-signing",
        vi: "ổn định chữ ký quyền"
    },
    "cli.permissions.stabilize_aborted" => {
        en: "signing stabilization aborted by user",
        vi: "ổn định chữ ký đã bị người dùng hủy"
    },
    "cli.permissions.signing_failed" => {
        en: "signing task failed: {error}",
        vi: "tác vụ ký mã thất bại: {error}"
    },
    "cli.permissions.field_target" => {
        en: "Target:                    {value}",
        vi: "Mục tiêu:                  {value}"
    },
    "cli.permissions.field_signing_mode" => {
        en: "Signing Mode:              {value}",
        vi: "Chế độ ký:                 {value}"
    },
    "cli.permissions.field_identifier" => {
        en: "Identifier:                {value}",
        vi: "Định danh:                 {value}"
    },
    "cli.permissions.field_authority" => {
        en: "Authority:                 {value}",
        vi: "Tổ chức cấp:               {value}"
    },
    "cli.permissions.field_team_id" => {
        en: "Team ID:                   {value}",
        vi: "Team ID:                   {value}"
    },
    "cli.permissions.field_cert_sha1" => {
        en: "Certificate SHA-1:         {value}",
        vi: "SHA-1 chứng chỉ:           {value}"
    },
    "cli.permissions.field_dr" => {
        en: "Designated Requirement:    {value}",
        vi: "Yêu cầu chỉ định:          {value}"
    },
    "cli.permissions.field_tcc_persists" => {
        en: "TCC Persists On Update:    {value}",
        vi: "Giữ TCC khi cập nhật:      {value}"
    },
    "cli.permissions.field_note" => {
        en: "Note:                      {value}",
        vi: "Ghi chú:                   {value}"
    },
    "cli.permissions.stabilized_header" => {
        en: "Stabilized macOS signing for {target}",
        vi: "Đã ổn định chữ ký macOS cho {target}"
    },
    "cli.permissions.field_prev_mode" => {
        en: "Previous Mode:             {value}",
        vi: "Chế độ trước:              {value}"
    },
    "cli.permissions.field_curr_mode" => {
        en: "Current Mode:              {value}",
        vi: "Chế độ hiện tại:           {value}"
    },
    "cli.permissions.field_identity_sha1" => {
        en: "Identity SHA-1:            {value}",
        vi: "SHA-1 danh tính:           {value}"
    },
    "cli.permissions.field_trust_added" => {
        en: "CodeSign Trust Added:      {value}",
        vi: "Đã tin cậy CodeSign:       {value}"
    },
    "cli.permissions.field_tcc_reset" => {
        en: "TCC Reset Executed:        {value}",
        vi: "Đã chạy đặt lại TCC:       {value}"
    },
    "cli.permissions.swap_privileged" => {
        en: "Swap Mode:                 privileged (App Management / root fallback)",
        vi: "Chế độ thay thế:           đặc quyền (App Management / root dự phòng)"
    },
    "cli.permissions.tcc_next_step" => {
        en: "\nNext step: Restart Broomie and confirm macOS permissions once in System Settings -> Privacy & Security (future in-app updates will preserve them automatically).",
        vi: "\nBước tiếp theo: Khởi động lại Broomie và xác nhận quyền macOS một lần trong Cài đặt hệ thống -> Quyền riêng tư & Bảo mật (các bản cập nhật sau sẽ tự động giữ nguyên)."
    },

    // ── Rules Import ──
    "cli.rules.invalid_utf8_filename" => {
        en: "rule pack path '{path}' has no valid UTF-8 filename",
        vi: "đường dẫn gói quy tắc '{path}' không có tên tệp UTF-8 hợp lệ"
    },
    "cli.rules.install_prompt" => {
        en: "Validate and install community rule pack `{filename}`?",
        vi: "Kiểm tra hợp lệ và cài đặt gói quy tắc cộng đồng `{filename}`?"
    },
    "cli.rules.install_action" => {
        en: "community rule install",
        vi: "cài đặt quy tắc cộng đồng"
    },
    "cli.rules.install_aborted" => {
        en: "community rule install aborted by user",
        vi: "cài đặt quy tắc cộng đồng đã bị người dùng hủy"
    },
    "cli.rules.community_installed" => {
        en: "Community Rule Pack{mode_tag}: {rule_id} -> {path}",
        vi: "Gói quy tắc cộng đồng{mode_tag}: {rule_id} -> {path}"
    },
    "cli.rules.lint_warnings_zero" => {
        en: "Lint Warnings: 0",
        vi: "Cảnh báo kiểm tra: 0"
    },
    "cli.rules.lint_warnings_count" => {
        en: "Lint Warnings ({count}):",
        vi: "Cảnh báo kiểm tra ({count}):"
    },
    "cli.rules.winapp2_prompt" => {
        en: "Transpile, lint, and install Winapp2.ini rule pack `{label}`?",
        vi: "Chuyển đổi, kiểm tra và cài đặt gói quy tắc Winapp2.ini `{label}`?"
    },
    "cli.rules.winapp2_action" => { en: "winapp2 import", vi: "nhập Winapp2.ini" },
    "cli.rules.winapp2_aborted" => {
        en: "winapp2 import aborted by user",
        vi: "nhập Winapp2.ini đã bị người dùng hủy"
    },
    "cli.rules.winapp2_header" => {
        en: "Winapp2.ini Import ({source}){mode_tag}: rules={rules}, skipped_regkeys={skipped}, warnings={warnings}, rejected={rejected}",
        vi: "Winapp2.ini Import ({source}){mode_tag}: quy tắc={rules}, khóa reg bỏ qua={skipped}, cảnh báo={warnings}, bị từ chối={rejected}"
    },
    "cli.rules.winapp2_trimmed" => {
        en: "trimmed (not installed on host): {count}",
        vi: "đã lọc bỏ (không cài trên máy): {count}"
    },
    "cli.rules.cleanerml_header" => {
        en: "CleanerML Import ({source}): parsed={parsed}, warnings={warnings}, rejected={rejected}",
        vi: "CleanerML Import ({source}): đã phân tích={parsed}, cảnh báo={warnings}, bị từ chối={rejected}"
    },
    "cli.rules.empty_imported" => {
        en: "(no valid rules imported)",
        vi: "(không có quy tắc hợp lệ nào được nhập)"
    },
    "cli.rules.col_rule_id" => { en: "RULE ID", vi: "MÃ QUY TẮC" },
    "cli.rules.col_name" => { en: "NAME", vi: "TÊN" },
    "cli.rules.col_risk" => { en: "RISK", vi: "RỦI RO" },
    "cli.rules.col_targets" => { en: "TARGETS", vi: "MỤC TIÊU" },
    "cli.rules.warnings_heading" => {
        en: "== Lint Warnings ({count}) ==",
        vi: "== Cảnh báo kiểm tra ({count}) =="
    },
    "cli.rules.rejected_heading" => {
        en: "== Rejected Patterns / Entries ({count}) ==",
        vi: "== Mẫu / Mục bị từ chối ({count}) =="
    },

    // ── Telemetry Triggers ──
    "cli.triggers.list_heading" => { en: "Trigger Rules", vi: "Quy tắc kích hoạt" },
    "cli.triggers.updated_heading" => {
        en: "Updated Trigger Rules",
        vi: "Quy tắc kích hoạt đã cập nhật"
    },
    "cli.triggers.remaining_heading" => {
        en: "Remaining Trigger Rules",
        vi: "Quy tắc kích hoạt còn lại"
    },
    "cli.triggers.empty_name" => {
        en: "trigger rule --name must not be empty",
        vi: "--name của quy tắc kích hoạt không được để trống"
    },
    "cli.triggers.invalid_threshold" => {
        en: "trigger rule --threshold must be a finite number",
        vi: "--threshold của quy tắc kích hoạt phải là một số hữu hạn"
    },
    "cli.triggers.unknown_metric" => {
        en: "unknown trigger metric '{value}'",
        vi: "chỉ số kích hoạt không hợp lệ '{value}'"
    },
    "cli.triggers.unknown_comparator" => {
        en: "unknown trigger comparator '{value}'",
        vi: "toán tử so sánh không hợp lệ '{value}'"
    },
    "cli.triggers.unknown_action" => {
        en: "unknown trigger action '{value}'",
        vi: "hành động kích hoạt không hợp lệ '{value}'"
    },
    "cli.triggers.empty_id" => {
        en: "trigger rule --id must not be empty",
        vi: "--id của quy tắc kích hoạt không được để trống"
    },
    "cli.triggers.dry_run_add" => {
        en: "Dry-run preview: would save trigger rule '{id}' ({metric} {cmp} {thresh} for {sust}s -> {action})",
        vi: "Xem trước chạy thử: sẽ lưu quy tắc kích hoạt '{id}' ({metric} {cmp} {thresh} trong {sust}g -> {action})"
    },
    "cli.triggers.add_prompt" => {
        en: "Save telemetry trigger rule '{name}' ({id})?",
        vi: "Lưu quy tắc kích hoạt đo đạc '{name}' ({id})?"
    },
    "cli.triggers.add_action" => { en: "triggers add", vi: "thêm quy tắc kích hoạt" },
    "cli.triggers.add_aborted" => {
        en: "triggers add aborted by user",
        vi: "thêm quy tắc kích hoạt đã bị người dùng hủy"
    },
    "cli.triggers.dry_run_remove" => {
        en: "Dry-run preview: would remove trigger rule '{id}'.",
        vi: "Xem trước chạy thử: sẽ xóa quy tắc kích hoạt '{id}'."
    },
    "cli.triggers.remove_prompt" => {
        en: "Remove telemetry trigger rule '{id}'?",
        vi: "Xóa quy tắc kích hoạt đo đạc '{id}'?"
    },
    "cli.triggers.remove_action" => { en: "triggers remove", vi: "xóa quy tắc kích hoạt" },
    "cli.triggers.remove_aborted" => {
        en: "triggers remove aborted by user",
        vi: "xóa quy tắc kích hoạt đã bị người dùng hủy"
    },
    "cli.triggers.heading_count" => { en: "{heading} ({count})", vi: "{heading} ({count})" },
    "cli.triggers.empty" => {
        en: "(no trigger rules configured)",
        vi: "(chưa cấu hình quy tắc kích hoạt nào)"
    },
    "cli.triggers.col_id" => { en: "ID", vi: "ID" },
    "cli.triggers.col_name" => { en: "NAME", vi: "TÊN" },
    "cli.triggers.col_state" => { en: "STATE", vi: "TRẠNG THÁI" },
    "cli.triggers.col_metric" => { en: "METRIC", vi: "CHỈ SỐ" },
    "cli.triggers.col_cmp" => { en: "CMP", vi: "SO SÁNH" },
    "cli.triggers.col_thresh" => { en: "THRESH", vi: "NGƯỠNG" },
    "cli.triggers.col_sust" => { en: "SUST_S", vi: "DUY_TRÌ" },
    "cli.triggers.col_action" => { en: "ACTION", vi: "HÀNH ĐỘNG" },
    "cli.triggers.alerts_header" => {
        en: "Evaluated Trigger Alerts ({count})",
        vi: "Cảnh báo kích hoạt đã đánh giá ({count})"
    },
    "cli.triggers.alerts_empty" => {
        en: "(no trigger rules fired)",
        vi: "(không có quy tắc nào được kích hoạt)"
    },
    "cli.triggers.action_os_notification" => {
        en: "OsNotification",
        vi: "Thông báo hệ thống"
    },
    "cli.triggers.action_dry_run_preview" => {
        en: "DryRunCleanPreview",
        vi: "Xem trước dọn chạy thử"
    },
    "cli.triggers.action_suggest_sleep" => {
        en: "SuggestAppSleep",
        vi: "Đề xuất cho ứng dụng ngủ"
    },
    "cli.triggers.action_probalance" => {
        en: "ProBalanceRestrain",
        vi: "Kiềm chế ProBalance"
    },
    "cli.triggers.action_hook" => { en: "Hook", vi: "Hook tùy chỉnh" },
    "cli.triggers.action_webhook" => { en: "Webhook", vi: "Webhook" },

    // ── Deep Hygiene ──
    "cli.hygiene.sanitize_action" => {
        en: "filename sanitization",
        vi: "chuẩn hóa tên tệp"
    },
    "cli.hygiene.sanitize_aborted" => {
        en: "filename sanitization aborted by user",
        vi: "chuẩn hóa tên tệp đã bị người dùng hủy"
    },
    "cli.hygiene.default_wipe_cap" => {
        en: "available - 512 MiB headroom",
        vi: "dung lượng trống trừ 512 MiB dự phòng"
    },
    "cli.hygiene.wipe_prompt" => {
        en: "Wipe free space in `{path}` (cap: {cap}, zero_fill: {zero})?",
        vi: "Xóa trắng vùng trống trong `{path}` (giới hạn: {cap}, ghi số không: {zero})?"
    },
    "cli.hygiene.wipe_action" => { en: "wipe free space", vi: "xóa trắng vùng trống" },
    "cli.hygiene.wipe_aborted" => {
        en: "free-space wipe aborted by user",
        vi: "xóa trắng vùng trống đã bị người dùng hủy"
    },
    "cli.hygiene.sanitize_scan_header" => {
        en: "Filename Sanitize Scan: {root} (scanned: {scanned}, candidates: {candidates}, collisions: {collisions})",
        vi: "Quét chuẩn hóa tên tệp: {root} (đã quét: {scanned}, ứng viên: {candidates}, trùng tên: {collisions})"
    },
    "cli.hygiene.sanitize_empty" => {
        en: "(no filenames needing sanitization)",
        vi: "(không có tên tệp nào cần chuẩn hóa)"
    },
    "cli.hygiene.tag_collision" => { en: "[COLLISION]", vi: "[TRÙNG TÊN]" },
    "cli.hygiene.tag_ready" => { en: "[READY]", vi: "[SẴN SÀNG]" },
    "cli.hygiene.apply_header" => {
        en: "Filename Sanitize Apply{mode_tag}: renamed={renamed}, skipped_collisions={skipped}, failed={failed}",
        vi: "Áp dụng chuẩn hóa tên tệp{mode_tag}: đã đổi tên={renamed}, bỏ qua trùng={skipped}, thất bại={failed}"
    },
    "cli.hygiene.status_renamed" => { en: "RENAMED", vi: "ĐÃ ĐỔI" },
    "cli.hygiene.status_dry_run" => { en: "DRY-RUN", vi: "CHẠY THỬ" },
    "cli.hygiene.status_skipped" => { en: "SKIPPED", vi: "BỎ QUA" },
    "cli.hygiene.video_header" => {
        en: "Corrupted Video Scan: {root} (ffprobe: {ffprobe}, scanned: {scanned}, corrupted: {corrupted})",
        vi: "Quét video lỗi: {root} (ffprobe: {ffprobe}, đã quét: {scanned}, bị hỏng: {corrupted})"
    },
    "cli.hygiene.video_note" => { en: "  Note: {note}", vi: "  Ghi chú: {note}" },
    "cli.hygiene.elf_header" => {
        en: "Non-Stripped ELF Scan: {root} (elf_files: {total}, non_stripped: {non_stripped}, strippable: {strippable})",
        vi: "Quét tệp ELF chưa strip: {root} (tệp ELF: {total}, chưa strip: {non_stripped}, có thể cắt: {strippable})"
    },
    "cli.hygiene.col_arch" => { en: "ARCH", vi: "KIẾN TRÚC" },
    "cli.hygiene.col_size" => { en: "SIZE", vi: "KÍCH THƯỚC" },
    "cli.hygiene.col_strippable" => { en: "STRIPPABLE", vi: "CÓ THỂ CẮT" },
    "cli.hygiene.col_sections" => { en: "SECTIONS", vi: "PHÂN ĐOẠN" },
    "cli.hygiene.col_path" => { en: "PATH", vi: "ĐƯỜNG DẪN" },
    "cli.hygiene.wipe_header" => {
        en: "Wipe Free Space{mode_tag}: {dir} (fs={fs}, ssd_or_trim={ssd}, bytes_written={bytes}, cancelled={cancelled}, temp_cleaned={cleaned})",
        vi: "Xóa trắng vùng trống{mode_tag}: {dir} (fs={fs}, ssd_hoặc_trim={ssd}, đã_ghi={bytes}, đã_hủy={cancelled}, đã_dọn_tệp_tạm={cleaned})"
    },
    "cli.hygiene.ssd_warning" => { en: "WARNING: {warn}", vi: "CẢNH BÁO: {warn}" },

    // ── Secret Run ──
    "cli.secret_run.empty_env_name" => {
        en: "environment variable name cannot be empty",
        vi: "tên biến môi trường không được để trống"
    },
    "cli.secret_run.invalid_env_name" => {
        en: "invalid environment variable name '{name}': must match [A-Za-z_][A-Za-z0-9_]*",
        vi: "tên biến môi trường không hợp lệ '{name}': phải khớp [A-Za-z_][A-Za-z0-9_]*"
    },
    "cli.secret_run.wait_panicked" => {
        en: "secret-run wait task panicked: {error}",
        vi: "tác vụ chờ của secret-run gặp sự cố panic: {error}"
    },
    "cli.secret_run.invalid_service" => {
        en: "invalid --service identifier: {error}",
        vi: "định danh --service không hợp lệ: {error}"
    },
    "cli.secret_run.invalid_key" => {
        en: "invalid --key identifier: {error}",
        vi: "định danh --key không hợp lệ: {error}"
    },
    "cli.secret_run.missing_command" => {
        en: "secret-run requires a target command after `--`",
        vi: "secret-run yêu cầu lệnh đích sau `--`"
    },
    "cli.secret_run.lookup_failed" => {
        en: "keychain lookup failed for service '{service}' key '{key}': {error}",
        vi: "tra cứu keychain thất bại cho dịch vụ '{service}' khóa '{key}': {error}"
    },
    "cli.secret_run.not_found" => {
        en: "no secret found in keychain for service '{service}' key '{key}'",
        vi: "không tìm thấy bí mật trong keychain cho dịch vụ '{service}' khóa '{key}'"
    },
    "cli.secret_run.invalid_nul_byte" => {
        en: "keychain secret for service '{service}' key '{key}' contains an invalid NUL byte",
        vi: "bí mật keychain cho dịch vụ '{service}' khóa '{key}' chứa ký tự NUL không hợp lệ"
    },
    "cli.secret_run.spawn_failed" => {
        en: "failed to spawn wrapped command '{program}': {error}",
        vi: "không khởi chạy được lệnh được bọc '{program}': {error}"
    },
    "cli.secret_run.flight_failed" => {
        en: "failed to capture pre-session Agent Flight Recorder checkpoint: {error}",
        vi: "không chụp được điểm khôi phục Agent Flight Recorder trước phiên: {error}"
    },

    // ── Sandbox Run ──
    "cli.sandbox_run.missing_command" => {
        en: "sandbox-run requires a target command after `--`",
        vi: "sandbox-run yêu cầu lệnh đích sau `--`"
    },
    "cli.sandbox_run.cwd_failed" => {
        en: "failed to resolve current working directory for sandbox-run: {error}",
        vi: "không xác định được thư mục làm việc hiện tại cho sandbox-run: {error}"
    },
    "cli.sandbox_run.paths_failed" => {
        en: "failed to resolve user home/standard paths for sandbox-run: {error}",
        vi: "không xác định được đường dẫn chuẩn của người dùng cho sandbox-run: {error}"
    },
    "cli.sandbox_run.policy_failed" => {
        en: "sandbox policy rejected: {error}",
        vi: "chính sách sandbox bị từ chối: {error}"
    },
    "cli.sandbox_run.flight_failed" => {
        en: "failed to capture pre-session Agent Flight Recorder checkpoint: {error}",
        vi: "không chụp được điểm khôi phục Agent Flight Recorder trước phiên: {error}"
    },
    "cli.sandbox_run.spawn_failed" => {
        en: "failed to spawn sandboxed command '{program}': {error}",
        vi: "không khởi chạy được lệnh trong sandbox '{program}': {error}"
    },
    "cli.sandbox_run.wait_panicked" => {
        en: "sandbox-run wait task panicked: {error}",
        vi: "tác vụ chờ của sandbox-run gặp sự cố panic: {error}"
    },
    "cli.sandbox_run.dry_run_header" => {
        en: "Sandbox Dry-Run Plan ({backend} on {os})",
        vi: "Kế hoạch Chạy thử Sandbox ({backend} trên {os})"
    },
    "cli.sandbox_run.dry_run_cwd" => {
        en: "  Working dir (RW) : {cwd}",
        vi: "  Thư mục làm việc (Đọc/Ghi) : {cwd}"
    },
    "cli.sandbox_run.dry_run_worktree" => {
        en: "  Git worktree (RW): {path}",
        vi: "  Git worktree (Đọc/Ghi)     : {path}"
    },
    "cli.sandbox_run.dry_run_write_paths" => {
        en: "  Allowed write    : {count}",
        vi: "  Cho phép ghi     : {count}"
    },
    "cli.sandbox_run.dry_run_read_paths" => {
        en: "  Allowed read     : {count} explicit (+ system runtime)",
        vi: "  Cho phép đọc     : {count} tường minh (+ runtime hệ thống)"
    },
    "cli.sandbox_run.dry_run_denied_paths" => {
        en: "  Denied sensitive : {count} protected",
        vi: "  Chặn nhạy cảm    : {count} được bảo vệ"
    },
    "cli.sandbox_run.dry_run_flight" => {
        en: "  Flight checkpoint: enabled (would snapshot workspace before spawn)",
        vi: "  Hộp đen (Flight) : đã bật (sẽ chụp điểm khôi phục thư mục trước khi chạy)"
    },
    "cli.sandbox_run.dry_run_command" => {
        en: "  Command          : {command}",
        vi: "  Lệnh thực thi    : {command}"
    },

    // ── Touch ID (macOS sudo) ──
    "cli.touchid.unsupported_note" => {
        en: "Touch ID for sudo is macOS-only (current host OS: {os}).",
        vi: "Touch ID cho sudo chỉ hỗ trợ trên macOS (hệ điều hành hiện tại: {os})."
    },
    "cli.touchid.unsupported_msg" => {
        en: "Touch ID for sudo is macOS-only (current host OS: {os}); no changes applied.",
        vi: "Touch ID cho sudo chỉ hỗ trợ trên macOS (hệ điều hành hiện tại: {os}); không có thay đổi nào."
    },
    "cli.touchid.pam_read_failed" => {
        en: "refusing to modify {path}: failed to read existing PAM file ({error})",
        vi: "từ chối sửa {path}: không đọc được tệp PAM hiện có ({error})"
    },
    "cli.touchid.plan_failed" => {
        en: "unable to construct Touch ID elevation plan on this host profile",
        vi: "không tạo được kế hoạch nâng quyền Touch ID trên cấu hình máy này"
    },
    "cli.touchid.action_enable" => { en: "enable", vi: "bật" },
    "cli.touchid.action_disable" => { en: "disable", vi: "tắt" },
    "cli.touchid.action_done_enable" => { en: "enabled", vi: "đã bật" },
    "cli.touchid.action_done_disable" => { en: "disabled", vi: "đã tắt" },
    "cli.touchid.dry_run_msg" => {
        en: "Dry-run preview: would {verb} Touch ID for sudo in {path}.",
        vi: "Xem trước chạy thử: sẽ {verb} Touch ID cho sudo trong {path}."
    },
    "cli.touchid.confirm_prompt" => {
        en: "Proceed to {verb} Touch ID for sudo in {path} (`{cmd}`)? [Admin Required]",
        vi: "Tiếp tục {verb} Touch ID cho sudo trong {path} (`{cmd}`)? [Cần Quản trị]"
    },
    "cli.touchid.confirm_action" => { en: "touchid {verb}", vi: "touchid {verb}" },
    "cli.touchid.aborted" => {
        en: "touchid {verb} aborted by user",
        vi: "thao tác touchid {verb} đã bị người dùng hủy"
    },
    "cli.touchid.failed" => {
        en: "failed to {verb} Touch ID: {error}",
        vi: "không thể {verb} Touch ID: {error}"
    },
    "cli.touchid.success_msg" => {
        en: "Successfully updated {path} ({done} Touch ID for sudo).",
        vi: "Đã cập nhật thành công {path} ({done} Touch ID cho sudo)."
    },
    "cli.touchid.sudo_prompt" => {
        en: "[sudo] Admin password for Touch ID ({verb}): ",
        vi: "[sudo] Mật khẩu quản trị cho Touch ID ({verb}): "
    },
    "cli.touchid.requires_admin" => {
        en: "touchid {verb} requires administrator privileges; run in an interactive terminal or use --password-stdin -y",
        vi: "touchid {verb} yêu cầu quyền quản trị; hãy chạy trong terminal tương tác hoặc dùng --password-stdin -y"
    },
    "cli.touchid.no_changes" => { en: "(no changes)", vi: "(không có thay đổi)" },
    "cli.touchid.title" => { en: "Touch ID for sudo", vi: "Touch ID cho sudo" },
    "cli.touchid.status_line" => { en: "  Status: {note}", vi: "  Trạng thái: {note}" },
    "cli.touchid.status_macos_only" => {
        en: "  Status: macOS-only (not supported on this host)",
        vi: "  Trạng thái: chỉ hỗ trợ trên macOS (không hỗ trợ trên máy này)"
    },
    "cli.touchid.enabled_line" => {
        en: "  Enabled:              {value}",
        vi: "  Đã bật:               {value}"
    },
    "cli.touchid.sudo_local_line" => {
        en: "  sudo_local path:      {value}",
        vi: "  Đường dẫn sudo_local: {value}"
    },
    "cli.touchid.legacy_tid_line" => {
        en: "  Legacy sudo pam_tid:  {value}",
        vi: "  sudo pam_tid cũ:      {value}"
    },
    "cli.touchid.pam_diff_heading" => { en: "== PAM Diff ==", vi: "== Khác biệt PAM ==" },
    "cli.touchid.elev_cmd" => {
        en: "Elevation Command: {cmd}",
        vi: "Lệnh nâng quyền: {cmd}"
    },

    // ── Quarantine & PUP Scan ──
    "cli.quarantine.source_not_found" => {
        en: "quarantine target `{path}` does not exist",
        vi: "mục tiêu cách ly `{path}` không tồn tại"
    },
    "cli.quarantine.stat_failed" => {
        en: "failed to stat `{path}`: {error}",
        vi: "không thể đọc thông tin `{path}`: {error}"
    },
    "cli.quarantine.add_dry_run" => {
        en: "Quarantine Add [DRY-RUN]: `{path}` ({bytes}, rule: {rule}, severity: {severity}, reason: {reason})",
        vi: "Thêm vào cách ly [CHẠY THỬ]: `{path}` ({bytes}, quy tắc: {rule}, mức độ: {severity}, lý do: {reason})"
    },
    "cli.quarantine.add_prompt" => {
        en: "Encrypt and quarantine `{path}` ({bytes}, severity: {severity}) into vault?",
        vi: "Mã hóa và đưa `{path}` ({bytes}, mức độ: {severity}) vào khu cách ly?"
    },
    "cli.quarantine.add_aborted" => {
        en: "quarantine add aborted by user",
        vi: "thêm vào khu cách ly đã bị người dùng hủy"
    },
    "cli.quarantine.added_line" => {
        en: "Quarantined `{orig}` -> entry '{id}' (vault: {vault}, sha/blake3: {hash})",
        vi: "Đã cách ly `{orig}` -> mục '{id}' (kho: {vault}, sha/blake3: {hash})"
    },
    "cli.quarantine.restore_prompt" => {
        en: "Decrypt and restore quarantined entry `{id}` to `{dest}`?",
        vi: "Giải mã và khôi phục mục cách ly `{id}` về `{dest}`?"
    },
    "cli.quarantine.restore_action" => {
        en: "quarantine restore",
        vi: "khôi phục từ cách ly"
    },
    "cli.quarantine.restore_aborted" => {
        en: "quarantine restore aborted by user",
        vi: "khôi phục từ cách ly đã bị người dùng hủy"
    },
    "cli.quarantine.restore_skipped" => {
        en: "Quarantine Restore{mode_tag}: {id} skipped (destination {dest} already exists)",
        vi: "Khôi phục cách ly{mode_tag}: đã bỏ qua {id} (đích {dest} đã tồn tại)"
    },
    "cli.quarantine.restore_done" => {
        en: "Quarantine Restore{mode_tag}: {id} -> {dest} ({bytes})",
        vi: "Khôi phục cách ly{mode_tag}: {id} -> {dest} ({bytes})"
    },
    "cli.quarantine.purge_prompt" => {
        en: "Permanently purge encrypted quarantine entry `{id}`? This cannot be undone.",
        vi: "Xóa vĩnh viễn mục cách ly đã mã hóa `{id}`? Hành động này không thể hoàn tác."
    },
    "cli.quarantine.purge_action" => { en: "quarantine purge", vi: "xóa vĩnh viễn cách ly" },
    "cli.quarantine.purge_aborted" => {
        en: "quarantine purge aborted by user",
        vi: "xóa vĩnh viễn mục cách ly đã bị người dùng hủy"
    },
    "cli.quarantine.purged_line" => {
        en: "Purged quarantine entry '{id}'.",
        vi: "Đã xóa vĩnh viễn mục cách ly '{id}'."
    },
    "cli.quarantine.list_title" => {
        en: "Quarantine Vault Entries ({count})",
        vi: "Các mục trong Kho cách ly ({count})"
    },
    "cli.quarantine.list_empty" => {
        en: "(no quarantine entries recorded)",
        vi: "(chưa có mục cách ly nào được ghi nhận)"
    },
    "cli.quarantine.col_id" => { en: "ID", vi: "ID" },
    "cli.quarantine.col_status" => { en: "STATUS", vi: "TRẠNG THÁI" },
    "cli.quarantine.col_severity" => { en: "SEVERITY", vi: "MỨC ĐỘ" },
    "cli.quarantine.col_size" => { en: "SIZE", vi: "KÍCH THƯỚC" },
    "cli.quarantine.col_rule" => { en: "RULE", vi: "QUY TẮC" },
    "cli.quarantine.col_orig_path" => { en: "ORIGINAL PATH", vi: "ĐƯỜNG DẪN GỐC" },
    "cli.quarantine.scan_title" => {
        en: "Local PUP/Adware Scan (rules: {rules}, files: {files}, extensions: {exts}, findings: {findings}, cancelled: {cancelled})",
        vi: "Quét PUP/Adware cục bộ (quy tắc: {rules}, tệp: {files}, tiện ích mở rộng: {exts}, phát hiện: {findings}, đã hủy: {cancelled})"
    },
    "cli.quarantine.scan_empty" => {
        en: "(no PUP, adware, or dropper findings detected)",
        vi: "(không phát hiện PUP, adware hay tệp thả cài đặt nào)"
    },
    "cli.quarantine.col_rule_id" => { en: "RULE ID", vi: "MÃ QUY TẮC" },
    "cli.quarantine.col_name" => { en: "NAME", vi: "TÊN" },
    "cli.quarantine.col_path" => { en: "PATH", vi: "ĐƯỜNG DẪN" },
    "cli.quarantine.finding_detail" => {
        en: "  Reason: {reason} | Action: {action}",
        vi: "  Lý do: {reason} | Hành động: {action}"
    },

    // ── Telemetry (Bandwidth, Sensors, Boot Gantt) ──
    "cli.telemetry.missing_trim_report" => {
        en: "backend did not emit SSD TRIM/benchmark report",
        vi: "backend không phát báo cáo TRIM/đo hiệu năng SSD"
    },
    "cli.telemetry.mode_kernel" => {
        en: "Zero-Driver Kernel Mode",
        vi: "Chế độ Kernel không cần Driver"
    },
    "cli.telemetry.mode_unavailable" => { en: "Unavailable", vi: "Không khả dụng" },
    "cli.telemetry.bandwidth_title" => {
        en: "Live Process Bandwidth ({ts} | mode: {mode})",
        vi: "Live Process Bandwidth ({ts} | chế độ: {mode})"
    },
    "cli.telemetry.throughput_line" => {
        en: "Total Throughput: RX {rx}/s | TX {tx}/s",
        vi: "Tổng thông lượng: Nhận {rx}/g | Gửi {tx}/g"
    },
    "cli.telemetry.note_line" => { en: "Note: {note}", vi: "Ghi chú: {note}" },
    "cli.telemetry.processes_heading" => {
        en: "== Processes ({count}) ==",
        vi: "== Tiến trình ({count}) =="
    },
    "cli.telemetry.processes_empty" => {
        en: "  (no active process bandwidth samples)",
        vi: "  (chưa có mẫu băng thông tiến trình nào đang hoạt động)"
    },
    "cli.telemetry.col_pid" => { en: "PID", vi: "PID" },
    "cli.telemetry.col_process" => { en: "PROCESS", vi: "TIẾN TRÌNH" },
    "cli.telemetry.col_rx_s" => { en: "RX/s", vi: "NHẬN/g" },
    "cli.telemetry.col_tx_s" => { en: "TX/s", vi: "GỬI/g" },
    "cli.telemetry.col_rx_total" => { en: "RX TOTAL", vi: "TỔNG NHẬN" },
    "cli.telemetry.col_tx_total" => { en: "TX TOTAL", vi: "TỔNG GỬI" },
    "cli.telemetry.col_sockets" => { en: "SOCKETS", vi: "SOCKET" },
    "cli.telemetry.col_top_hosts" => { en: "TOP HOSTS", vi: "MÁY CHỦ HÀNG ĐẦU" },
    "cli.telemetry.top_hosts_heading" => {
        en: "== Top Remote Hosts ({count}) ==",
        vi: "== Máy chủ từ xa hàng đầu ({count}) =="
    },
    "cli.telemetry.col_host" => { en: "HOST", vi: "MÁY CHỦ" },
    "cli.telemetry.col_port" => { en: "PORT", vi: "CỔNG" },
    "cli.telemetry.col_conns" => { en: "CONNS", vi: "KẾT NỐI" },
    "cli.telemetry.psi_some" => {
        en: "  {sub} some: avg10={a10}% avg60={a60}% avg300={a300}% total={total}us",
        vi: "  {sub} một phần: tb10={a10}% tb60={a60}% tb300={a300}% tổng={total}us"
    },
    "cli.telemetry.psi_full" => {
        en: "  {sub} full: avg10={a10}% avg60={a60}% avg300={a300}% total={total}us",
        vi: "  {sub} toàn phần: tb10={a10}% tb60={a60}% tb300={a300}% tổng={total}us"
    },
    "cli.telemetry.sensors_title" => {
        en: "Deep Platform Sensors (platform: {platform}, {ts})",
        vi: "Deep Platform Sensors (nền tảng: {platform}, {ts})"
    },
    "cli.telemetry.apple_silicon_heading" => {
        en: "\n== Apple Silicon Telemetry ==",
        vi: "\n== Đo đạc Apple Silicon =="
    },
    "cli.telemetry.nvme_wear" => {
        en: " (NVMe wear: {pct}%)",
        vi: " (hao mòn NVMe: {pct}%)"
    },
    "cli.telemetry.power_line" => {
        en: "  Power: package={pkg} cpu={cpu} gpu={gpu} ane={ane}",
        vi: "  Công suất: gói={pkg} cpu={cpu} gpu={gpu} ane={ane}"
    },
    "cli.telemetry.thermals_line" => {
        en: "  Thermals: cpu={cpu} gpu={gpu} nvme={nvme}{wear}",
        vi: "  Nhiệt độ: cpu={cpu} gpu={gpu} nvme={nvme}{wear}"
    },
    "cli.telemetry.mem_pressure_unknown" => { en: "unknown", vi: "không rõ" },
    "cli.telemetry.mem_pressure_line" => {
        en: "  Memory Pressure: {level} (free: {free})",
        vi: "  Áp lực bộ nhớ: {level} (trống: {free})"
    },
    "cli.telemetry.zone_line" => {
        en: "  Zone {label}: {temp}°C",
        vi: "  Vùng {label}: {temp}°C"
    },
    "cli.telemetry.psi_heading" => {
        en: "\n== Linux PSI (Pressure Stall Information) ==",
        vi: "\n== Linux PSI (Thông tin nghẽn áp lực tài nguyên) =="
    },
    "cli.telemetry.gpu_heading" => {
        en: "\n== GPU Telemetry ({count}) ==",
        vi: "\n== Đo đạc GPU ({count}) =="
    },
    "cli.telemetry.gpu_empty" => {
        en: "  (no GPU telemetry reported)",
        vi: "  (không có dữ liệu đo đạc GPU)"
    },
    "cli.telemetry.col_card" => { en: "CARD", vi: "THẺ" },
    "cli.telemetry.col_vendor" => { en: "VENDOR", vi: "HÃNG" },
    "cli.telemetry.col_busy" => { en: "BUSY", vi: "BẬN" },
    "cli.telemetry.col_vram" => { en: "VRAM", vi: "VRAM" },
    "cli.telemetry.col_temp" => { en: "TEMP", vi: "NHIỆT" },
    "cli.telemetry.gpu_proc_heading" => {
        en: "\n== Per-Process GPU Usage ({count}) ==",
        vi: "\n== Mức dùng GPU theo tiến trình ({count}) =="
    },
    "cli.telemetry.col_driver" => { en: "DRIVER", vi: "TRÌNH ĐIỀU KHIỂN" },
    "cli.telemetry.col_engine" => { en: "ENGINE", vi: "ENGINE" },
    "cli.telemetry.col_gtt" => { en: "GTT", vi: "GTT" },
    "cli.telemetry.boot_firmware" => { en: "Firmware", vi: "Phần sụn (Firmware)" },
    "cli.telemetry.boot_bootloader" => { en: "Bootloader", vi: "Trình nạp khởi động" },
    "cli.telemetry.boot_kernel" => { en: "Kernel", vi: "Nhân hệ điều hành" },
    "cli.telemetry.boot_initrd" => { en: "Initrd", vi: "Initrd" },
    "cli.telemetry.boot_userspace" => { en: "Userspace", vi: "Không gian người dùng" },
    "cli.telemetry.boot_service" => { en: "Service", vi: "Dịch vụ" },
    "cli.telemetry.boot_graphical" => { en: "Graphical", vi: "Đồ họa" },
    "cli.telemetry.boot_other" => { en: "Other", vi: "Khác" },
    "cli.telemetry.boot_title" => {
        en: "Boot-Time Gantt Profiler (platform: {platform}, total: {total})",
        vi: "Boot-Time Gantt Profiler (nền tảng: {platform}, tổng: {total})"
    },
    "cli.telemetry.boot_stages" => {
        en: "Stages: firmware={fw} | loader={loader} | kernel={kernel} | userspace={userspace}",
        vi: "Giai đoạn: firmware={fw} | trình nạp={loader} | kernel={kernel} | không gian người dùng={userspace}"
    },
    "cli.telemetry.boot_gantt_heading" => {
        en: "\n== Boot Phases Gantt ==",
        vi: "\n== Boot Phases Gantt (Biểu đồ giai đoạn khởi động) =="
    },
    "cli.telemetry.slowest_services_heading" => {
        en: "\n== Slowest Services ({count}) ==",
        vi: "\n== Các dịch vụ chậm nhất ({count}) =="
    },
    "cli.telemetry.boot_critical_tag" => { en: " [critical]", vi: " [đường găng]" },
    "cli.telemetry.critical_chain_heading" => {
        en: "\n== Critical Chain ==",
        vi: "\n== Chuỗi găng khởi động =="
    },

    // ── Network ──
    "cli.network.pcap_exported" => {
        en: "Exported Synthetic Flow-Summary PCAP: {path} (records: {packets}, bytes: {bytes})",
        vi: "Đã xuất tệp PCAP Tóm tắt Luồng Tổng hợp: {path} (bản ghi: {packets}, dung lượng: {bytes})"
    },
    "cli.network.ecmp_header" => {
        en: "ECMP Multi-Path Traceroute: {target} (tool: {tool}, flows: {flows}, distinct paths: {paths}, ECMP detected: {detected})",
        vi: "Truy vết đa đường ECMP: {target} (công cụ: {tool}, luồng: {flows}, số đường riêng biệt: {paths}, phát hiện ECMP: {detected})"
    },
    "cli.network.divergent_hops" => {
        en: "Divergent Hops (TTL): {hops}",
        vi: "Các chặng phân nhánh (TTL): {hops}"
    },
    "cli.network.no_hops" => {
        en: "(no hop responses recorded)",
        vi: "(không ghi nhận phản hồi nào từ các chặng)"
    },
    "cli.network.col_ttl" => { en: "TTL", vi: "TTL" },
    "cli.network.col_ecmp" => { en: "ECMP", vi: "ECMP" },
    "cli.network.col_avg_rtt" => { en: "AVG_RTT", vi: "RTT_TB" },
    "cli.network.col_minmax" => { en: "MIN/MAX", vi: "NHỎ/LỚN" },
    "cli.network.col_loss" => { en: "LOSS", vi: "MẤT" },
    "cli.network.col_responders" => { en: "RESPONDERS", vi: "ĐIỂM PHẢN HỒI" },
    "cli.network.ecmp_yes" => { en: "YES", vi: "CÓ" },
    "cli.network.flow_paths_heading" => {
        en: "\n== Flow Path Signatures ({count}) ==",
        vi: "\n== Chữ ký đường đi luồng ({count}) =="
    },
    "cli.network.flow_path_line" => {
        en: "  flow #{id}: {sig}",
        vi: "  luồng #{id}: {sig}"
    },
    "cli.network.timeline_header" => {
        en: "Network Time Machine (window: {window}h, bucket: {bucket}s, records: {records}, RX: {rx}, TX: {tx})",
        vi: "Cỗ máy thời gian mạng (khung: {window} giờ, khoảng: {bucket}g, bản ghi: {records}, Nhận: {rx}, Gửi: {tx})"
    },
    "cli.network.timeline_empty" => {
        en: "(no recorded network flow rollups in window)",
        vi: "(không có tổng hợp luồng mạng nào trong khung thời gian)"
    },
    "cli.network.buckets_heading" => {
        en: "\n== Timeline Buckets ({count}) ==",
        vi: "\n== Các mốc thời gian ({count}) =="
    },
    "cli.network.col_bucket_start" => { en: "BUCKET START", vi: "BẮT ĐẦU" },
    "cli.network.col_rx" => { en: "RX", vi: "NHẬN" },
    "cli.network.col_tx" => { en: "TX", vi: "GỬI" },
    "cli.network.col_total" => { en: "TOTAL", vi: "TỔNG" },
    "cli.network.col_flows" => { en: "FLOWS", vi: "LUỒNG" },
    "cli.network.top_apps_heading" => {
        en: "\n== Top Apps ({count}) ==",
        vi: "\n== Ứng dụng hàng đầu ({count}) =="
    },
    "cli.network.col_app_group" => { en: "APP GROUP", vi: "NHÓM ỨNG DỤNG" },
    "cli.network.col_process" => { en: "PROCESS", vi: "TIẾN TRÌNH" },
    "cli.network.top_countries_heading" => {
        en: "\n== Top Countries ({count}) ==",
        vi: "\n== Quốc gia hàng đầu ({count}) =="
    },
    "cli.network.top_asns_heading" => {
        en: "\n== Top ASNs ({count}) ==",
        vi: "\n== ASN hàng đầu ({count}) =="
    },
    "cli.network.country_line" => {
        en: "  {code} RX {rx} | TX {tx} | Total {total}",
        vi: "  {code} Nhận {rx} | Gửi {tx} | Tổng {total}"
    },
    "cli.network.asn_line" => {
        en: "  {asn} {org} Total {total}",
        vi: "  {asn} {org} Tổng {total}"
    },
    "cli.network.anomalies_header" => {
        en: "Network Anomaly Alerts ({count})",
        vi: "Cảnh báo bất thường mạng ({count})"
    },
    "cli.network.anomalies_empty" => {
        en: "(no network anomalies detected)",
        vi: "(không phát hiện bất thường mạng nào)"
    },
    "cli.network.silent_suppressed" => {
        en: " [SilentSuppressed]",
        vi: " [Đã nén chế độ im lặng]"
    },
    "cli.network.kind_first_seen_binary" => {
        en: "FirstSeenBinaryOutbound",
        vi: "Tệp thực thi lạ kết nối ra ngoài"
    },
    "cli.network.kind_wifi_evil_twin" => {
        en: "WifiEvilTwinOrDowngrade",
        vi: "Wi-Fi giả mạo hoặc hạ cấp bảo mật"
    },
    "cli.network.kind_new_lan_device" => {
        en: "NewLanDevice",
        vi: "Thiết bị LAN mới"
    },
    "cli.network.pcap_inspect_header" => {
        en: "PCAP Inspect: magic={magic} v{maj}.{min} snaplen={snap} linktype={link} packets={packets} size={size} truncated={truncated}",
        vi: "Kiểm tra PCAP: magic={magic} v{maj}.{min} snaplen={snap} linktype={link} gói={packets} dung lượng={size} bị cắt={truncated}"
    },
    "cli.network.pcap_empty" => {
        en: "(no packet records)",
        vi: "(không có bản ghi gói tin nào)"
    },
    "cli.network.col_timestamp" => { en: "TIMESTAMP", vi: "MỐC THỜI GIAN" },
    "cli.network.col_len" => { en: "LEN", vi: "DÀI" },
    "cli.network.col_proto" => { en: "PROTO", vi: "GIAO THỨC" },
    "cli.network.col_src" => { en: "SRC", vi: "NGUỒN" },
    "cli.network.col_dst" => { en: "DST", vi: "ĐÍCH" },

    // ── Sentinel ──
    "cli.sentinel.ack_done" => {
        en: "Acknowledged Sentinel event #{id}.",
        vi: "Đã xác nhận sự kiện Sentinel #{id}."
    },
    "cli.sentinel.dry_run_install" => {
        en: "Dry-run preview: would install Sentinel background service — {detail}",
        vi: "Xem trước chạy thử: sẽ cài đặt dịch vụ nền Sentinel — {detail}"
    },
    "cli.sentinel.install_prompt" => {
        en: "Install and enable the opt-in Sentinel background service?",
        vi: "Cài đặt và bật dịch vụ nền Sentinel tự nguyện?"
    },
    "cli.sentinel.install_action" => {
        en: "sentinel install",
        vi: "cài đặt Sentinel"
    },
    "cli.sentinel.install_aborted" => {
        en: "sentinel install aborted by user",
        vi: "cài đặt Sentinel đã bị người dùng hủy"
    },
    "cli.sentinel.dry_run_uninstall" => {
        en: "Dry-run preview: would uninstall Sentinel background service — {detail}",
        vi: "Xem trước chạy thử: sẽ gỡ dịch vụ nền Sentinel — {detail}"
    },
    "cli.sentinel.uninstall_prompt" => {
        en: "Disable and remove the Sentinel background service?",
        vi: "Tắt và gỡ bỏ dịch vụ nền Sentinel?"
    },
    "cli.sentinel.uninstall_action" => {
        en: "sentinel uninstall",
        vi: "gỡ Sentinel"
    },
    "cli.sentinel.uninstall_aborted" => {
        en: "sentinel uninstall aborted by user",
        vi: "gỡ Sentinel đã bị người dùng hủy"
    },
    "cli.sentinel.clean_aborted" => {
        en: "sentinel clean aborted by user",
        vi: "dọn dẹp Sentinel đã bị người dùng hủy"
    },
    "cli.sentinel.clean_header" => {
        en: "Sentinel Leftover Clean (event #{id})",
        vi: "Dọn tàn dư Sentinel (sự kiện #{id})"
    },
    "cli.sentinel.watcher_join_err" => {
        en: "sentinel watcher join error: {error}",
        vi: "lỗi tiến trình theo dõi Sentinel: {error}"
    },
    "cli.sentinel.banner_started" => {
        en: "Broomie Sentinel started (strictly read-only: notifications only, never auto-deletes or auto-trashes).",
        vi: "Broomie Sentinel đã khởi động (strictly read-only: chỉ thông báo, never auto-deletes hay tự đưa vào Thùng rác)."
    },
    "cli.sentinel.banner_notifications" => {
        en: "  Notifications: {value}",
        vi: "  Thông báo: {value}"
    },
    "cli.sentinel.notify_disabled" => {
        en: "disabled (--no-notify)",
        vi: "đã tắt (--no-notify)"
    },
    "cli.sentinel.watch_dirs_header" => {
        en: "  Watch Dirs ({count}):",
        vi: "  Thư mục theo dõi ({count}):"
    },
    "cli.sentinel.watch_dirs_empty" => {
        en: "    (no existing sentinel watch directories found on this host)",
        vi: "    (không có thư mục theo dõi Sentinel nào hiện có trên máy này)"
    },
    "cli.sentinel.press_ctrl_c" => {
        en: "  Press Ctrl+C to stop.",
        vi: "  Nhấn Ctrl+C để dừng."
    },
    "cli.sentinel.live_event_line" => {
        en: "[{ts}] {app} ({kind}) - {remnants}, {bytes} - trigger: {trigger}",
        vi: "[{ts}] {app} ({kind}) - {remnants}, {bytes} - kích hoạt: {trigger}"
    },
    "cli.sentinel.review_hint" => {
        en: "  Review with: broomie uninstall \"{app}\" --remnants-only",
        vi: "  Xem lại bằng: broomie uninstall \"{app}\" --remnants-only"
    },
    "cli.sentinel.status_title" => {
        en: "Sentinel Service Status",
        vi: "Sentinel Service Status (Trạng thái dịch vụ Sentinel)"
    },
    "cli.sentinel.field_backend" => { en: "  Backend:   {value}", vi: "  Nền tảng:  {value}" },
    "cli.sentinel.field_installed" => {
        en: "  Installed: {value}",
        vi: "  Đã cài:    {value}"
    },
    "cli.sentinel.field_unit_path" => {
        en: "  Unit Path: {value}",
        vi: "  Tệp unit:  {value}"
    },
    "cli.sentinel.field_detail" => { en: "  Detail:    {value}", vi: "  Chi tiết:  {value}" },
    "cli.sentinel.field_safety" => {
        en: "  Safety:    Opt-in read-only watcher (notifications only, never auto-deletes)",
        vi: "  An toàn:   Trình theo dõi chỉ đọc tự nguyện (chỉ thông báo, không bao giờ tự xóa)"
    },
    "cli.sentinel.empty_watch" => { en: "    (none)", vi: "    (không có)" },
    "cli.sentinel.events_empty" => {
        en: "(no sentinel events recorded)",
        vi: "(chưa có sự kiện Sentinel nào được ghi nhận)"
    },
    "cli.sentinel.col_captured" => { en: "CAPTURED AT", vi: "THỜI ĐIỂM" },
    "cli.sentinel.col_app" => { en: "APP", vi: "ỨNG DỤNG" },
    "cli.sentinel.col_event_kind" => { en: "EVENT KIND", vi: "LOẠI SỰ KIỆN" },
    "cli.sentinel.col_remnants" => { en: "REMNANTS", vi: "TÀN DƯ" },
    "cli.sentinel.col_size" => { en: "SIZE", vi: "KÍCH THƯỚC" },
    "cli.sentinel.col_trigger_path" => { en: "TRIGGER PATH", vi: "ĐƯỜNG DẪN KÍCH HOẠT" },

    // ── SMART Health & Evacuation ──
    "cli.smart.grade_degraded_alert" => {
        en: "ALERT: `{dev}` SMART grade degraded {prev} -> {next} ({reasons})",
        vi: "CẢNH BÁO: Hạng S.M.A.R.T của `{dev}` giảm từ {prev} -> {next} ({reasons})"
    },
    "cli.smart.rma_exported" => {
        en: "Exported RMA diagnostic bundle to {path} ({drives})",
        vi: "Đã xuất gói chẩn đoán RMA tới {path} ({drives})"
    },
    "cli.smart.refused_same_drive" => {
        en: "refused emergency evacuation: destination `{dest}` is on the same drive as source `{src}`",
        vi: "từ chối sơ tán khẩn cấp: thư mục đích `{dest}` nằm trên cùng ổ đĩa với nguồn `{src}`"
    },
    "cli.smart.evacuate_prompt" => {
        en: "Evacuate {files} ({bytes}, critical={crit}, docs={docs}) from `{src}` to `{dest}`?",
        vi: "Sơ tán {files} ({bytes}, quan trọng={crit}, tài liệu={docs}) từ `{src}` sang `{dest}`?"
    },
    "cli.smart.evacuate_action" => {
        en: "emergency evacuation",
        vi: "sơ tán dữ liệu khẩn cấp"
    },
    "cli.smart.evacuate_aborted" => {
        en: "emergency evacuation aborted by user",
        vi: "sơ tán khẩn cấp đã bị người dùng hủy"
    },
    "cli.smart.grade_healthy" => { en: "Healthy", vi: "Tốt" },
    "cli.smart.grade_warning" => { en: "Warning", vi: "Cảnh báo" },
    "cli.smart.grade_failing" => { en: "FAILING", vi: "SẮP HỎNG" },
    "cli.smart.predictive_title" => {
        en: "Predictive S.M.A.R.T. Health ({drives})",
        vi: "Sức khỏe S.M.A.R.T. dự báo ({drives})"
    },
    "cli.smart.no_drives" => {
        en: "(no S.M.A.R.T.-capable drives detected)",
        vi: "(không phát hiện ổ đĩa nào hỗ trợ S.M.A.R.T.)"
    },
    "cli.smart.col_device" => { en: "DEVICE", vi: "THIẾT BỊ" },
    "cli.smart.col_model" => { en: "MODEL", vi: "MẪU Ổ" },
    "cli.smart.col_proto" => { en: "PROTO", vi: "GIAO THỨC" },
    "cli.smart.col_grade" => { en: "GRADE", vi: "HẠNG" },
    "cli.smart.col_temp" => { en: "TEMP", vi: "NHIỆT" },
    "cli.smart.col_wear" => { en: "WEAR", vi: "HAO MÒN" },
    "cli.smart.col_realloc" => { en: "REALLOC", vi: "CẤP LẠI" },
    "cli.smart.col_uncorr" => { en: "UNCORR", vi: "LỖI UNC" },
    "cli.smart.col_tmout" => { en: "TMOUT", vi: "QUÁ GIỜ" },
    "cli.smart.col_pend" => { en: "PEND", vi: "CHỜ XỬ LÝ" },
    "cli.smart.col_offline" => { en: "OFFLINE", vi: "NGOẠI TUYẾN" },
    "cli.smart.col_nvme_err" => { en: "NVME_ERR", vi: "LỖI NVME" },
    "cli.smart.col_trend" => { en: "TREND", vi: "XU HƯỚNG" },
    "cli.smart.reason_line" => { en: "  Reason: {reason}", vi: "  Lý do: {reason}" },
    "cli.smart.warn_image_first" => {
        en: "  WARNING [IMAGE FIRST]: `{dev}` shows failing S.M.A.R.T. indicators. Create a byte-to-byte image (`broomie recover image {dev} --out <separate-drive.img>`) before scanning or attempting recovery.",
        vi: "  CẢNH BÁO [SAO LƯU ẢNH ĐĨA TRƯỚC]: `{dev}` có dấu hiệu S.M.A.R.T. sắp hỏng. Hãy tạo ảnh đĩa từng byte (`broomie recover image {dev} --out <separate-drive.img>`) trước khi quét hoặc khôi phục."
    },
    "cli.smart.story_title" => {
        en: "DriveDx S.M.A.R.T. Story ({drives})",
        vi: "Chi tiết S.M.A.R.T. DriveDx ({drives})"
    },
    "cli.smart.story_header" => {
        en: "\n{dev} ({model}) — Grade: {grade} | Wear: {wear} | POH: {poh} | TBW: {tbw} | Est. Lifetime: {life}",
        vi: "\n{dev} ({model}) — Hạng: {grade} | Hao mòn: {wear} | Giờ bật: {poh} | Đã ghi TBW: {tbw} | Tuổi thọ ước tính: {life}"
    },
    "cli.smart.story_summary" => { en: "  Story: {story}", vi: "  Tóm tắt: {story}" },
    "cli.smart.story_attr" => {
        en: "  - [{sev}] {name} ({id}) = {raw} — {meaning} (Action: {action})",
        vi: "  - [{sev}] {name} ({id}) = {raw} — {meaning} (Hành động: {action})"
    },
    "cli.smart.trim_supported" => { en: "Supported / Enabled", vi: "Được hỗ trợ / Đã bật" },
    "cli.smart.trim_unsupported" => {
        en: "Unsupported / Disabled",
        vi: "Không hỗ trợ / Đã tắt"
    },
    "cli.smart.trim_header" => {
        en: "SSD TRIM & Benchmark: {dev}",
        vi: "SSD TRIM & Đo hiệu năng: {dev}"
    },
    "cli.smart.trim_line" => {
        en: "  TRIM:   {label} ({detail})",
        vi: "  TRIM:   {label} ({detail})"
    },
    "cli.smart.dir_line" => { en: "  Dir:    {dir}", vi: "  Thư mục: {dir}" },
    "cli.smart.bench_skipped" => {
        en: "  Bench:  SKIPPED — {reason}",
        vi: "  Đo tốc độ: BỎ QUA — {reason}"
    },
    "cli.smart.bench_line" => {
        en: "  Bench:  Sequential Read {read} MB/s | Sequential Write {write} MB/s",
        vi: "  Đo tốc độ: Đọc tuần tự {read} MB/s | Ghi tuần tự {write} MB/s"
    },
    "cli.smart.evac_header" => {
        en: "Emergency Pre-Failure Evacuation{mode_tag}: {src} -> {dest} (device: {dev})",
        vi: "Sơ tán khẩn cấp trước khi hỏng ổ{mode_tag}: {src} -> {dest} (thiết bị: {dev})"
    },
    "cli.smart.evac_stats" => {
        en: "  Files: copied={copied}, skipped={skipped}, failed={failed}, bytes={bytes}",
        vi: "  Tệp: đã chép={copied}, bỏ qua={skipped}, thất bại={failed}, dung lượng={bytes}"
    },
    "cli.smart.evac_note_err" => {
        en: "  Note/Error: {err}",
        vi: "  Ghi chú/Lỗi: {err}"
    },

    // ── System Optimizations ──
    "cli.optimize.paccache_dry_run_preview" => {
        en: "Dry-run (`paccache {flag}`, no sudo): {candidates}, {size} reclaimable; live command: `{cmd}`",
        vi: "Chạy thử (`paccache {flag}`, không cần sudo): {candidates}, thu hồi được {size}; lệnh thật: `{cmd}`"
    },
    "cli.optimize.paccache_dry_run_line" => {
        en: "Dry-run (`paccache {flag}`, no sudo): {line}; live command: `{cmd}`",
        vi: "Chạy thử (`paccache {flag}`, không cần sudo): {line}; lệnh thật: `{cmd}`"
    },
    "cli.optimize.paccache_dry_run_would" => {
        en: "Dry-run: would execute `{cmd}` (`paccache {flag}` runs without sudo)",
        vi: "Chạy thử: sẽ thực thi `{cmd}` (`paccache {flag}` chạy không cần sudo)"
    },
    "cli.optimize.btrfs_meta_balance_dry" => {
        en: "Dry-run (manual-only light metadata balance): would execute `{cmd}` after `btrfs balance status {mp}` pre-flight check",
        vi: "Chạy thử (manual-only cân bằng siêu dữ liệu nhẹ): sẽ chạy `{cmd}` sau bước kiểm tra trước `btrfs balance status {mp}`"
    },
    "cli.optimize.btrfs_health_dry" => {
        en: "Dry-run (heavy-I/O filtered data+metadata balance): would execute `{cmd}` after `btrfs balance status {mp}` pre-flight check",
        vi: "Chạy thử (heavy-I/O cân bằng dữ liệu+siêu dữ liệu có lọc): sẽ chạy `{cmd}` sau bước kiểm tra trước `btrfs balance status {mp}`"
    },
    "cli.optimize.btrfs_resize_dry" => {
        en: "Dry-run (online Btrfs resize max): would check `btrfs balance status {mp}`, execute `{cmd}`, and follow with discrete `fstrim -v {mp}` if discard is supported",
        vi: "Chạy thử (mở rộng Btrfs tối đa trực tuyến): sẽ kiểm tra `btrfs balance status {mp}`, chạy `{cmd}`, rồi chạy tiếp `fstrim -v {mp}` nếu hỗ trợ discard"
    },
    "cli.optimize.generic_dry" => {
        en: "Dry-run: would execute `{cmd}`",
        vi: "Chạy thử: sẽ thực thi `{cmd}`"
    },
    "cli.optimize.wsl_prune_note" => {
        en: " (after `docker system prune -f`)",
        vi: " (sau khi chạy `docker system prune -f`)"
    },
    "cli.optimize.wsl_prompt" => {
        en: "Shut down WSL2 (`wsl --shutdown`) and compact WSL/Docker `.vhdx` virtual disks{note}?",
        vi: "Tắt WSL2 (`wsl --shutdown`) và nén đĩa ảo `.vhdx` của WSL/Docker{note}?"
    },
    "cli.optimize.wsl_action" => { en: "wsl vhdx compact", vi: "nén đĩa ảo WSL VHDX" },
    "cli.optimize.wsl_aborted" => {
        en: "WSL VHDX compaction aborted by user",
        vi: "nén đĩa ảo WSL VHDX đã bị người dùng hủy"
    },
    "cli.optimize.wsl_title" => {
        en: "WSL2 / Docker VHDX Compaction",
        vi: "Nén đĩa ảo WSL2 / Docker VHDX"
    },
    "cli.optimize.wsl_docker_pruned" => {
        en: "Docker Pruned:      {value}",
        vi: "Đã dọn Docker:      {value}"
    },
    "cli.optimize.wsl_shutdown" => {
        en: "WSL Shutdown:       {value}",
        vi: "Đã tắt WSL:         {value}"
    },
    "cli.optimize.wsl_sparse" => {
        en: "Sparse VHD Config:  {value}",
        vi: "Cấu hình Sparse VHD: {value}"
    },
    "cli.optimize.unchanged" => { en: "unchanged", vi: "không đổi" },
    "cli.optimize.wsl_est_savings" => {
        en: "Estimated Savings:  {value}",
        vi: "Tiết kiệm ước tính: {value}"
    },
    "cli.optimize.wsl_compacted" => {
        en: "Compacted VHDXs:    {value}",
        vi: "Số tệp VHDX đã nén: {value}"
    },
    "cli.optimize.not_found_empty" => {
        en: "optimization '{id}' not found (no actionable recommendations detected)",
        vi: "không tìm thấy tối ưu '{id}' (chưa phát hiện khuyến nghị khả thi nào)"
    },
    "cli.optimize.not_found_avail" => {
        en: "optimization '{id}' not found; available IDs: {ids}",
        vi: "không tìm thấy tối ưu '{id}'; các ID khả dụng: {ids}"
    },
    "cli.optimize.advisory_detail" => {
        en: "Advisory optimization requires manual steps; not executed automatically.",
        vi: "Tối ưu dạng khuyến cáo cần thực hiện thủ công; không tự động chạy."
    },
    "cli.optimize.admin_tag" => { en: " [Admin Required]", vi: " [Cần Quản trị]" },
    "cli.optimize.apply_prompt" => {
        en: "Proceed to apply optimization '{id}' (`{cmd}`){elev}?",
        vi: "Tiếp tục áp dụng tối ưu '{id}' (`{cmd}`){elev}?"
    },
    "cli.optimize.apply_action" => { en: "optimization apply", vi: "áp dụng tối ưu" },
    "cli.optimize.aborted" => {
        en: "optimization aborted by user",
        vi: "tác vụ tối ưu đã bị người dùng hủy"
    },
    "cli.optimize.failed" => {
        en: "optimization '{id}' failed: {detail}",
        vi: "tối ưu '{id}' thất bại: {detail}"
    },
    "cli.optimize.native_notice" => {
        en: "Requesting administrator privileges via system prompt for optimization '{id}'...",
        vi: "Đang yêu cầu quyền quản trị qua hộp thoại hệ thống cho tối ưu '{id}'..."
    },
    "cli.optimize.sudo_prompt" => {
        en: "[sudo] Admin password for optimization '{id}': ",
        vi: "[sudo] Mật khẩu quản trị cho tối ưu '{id}': "
    },
    "cli.optimize.requires_admin" => {
        en: "optimization '{id}' requires administrator privileges; run in an interactive terminal or use --password-stdin -y",
        vi: "tối ưu '{id}' yêu cầu quyền quản trị; hãy chạy trong terminal tương tác hoặc dùng --password-stdin -y"
    },
    "cli.optimize.root_cause" => {
        en: "  Root Cause:       {value}",
        vi: "  Root Cause (Nguyên nhân): {value}"
    },
    "cli.optimize.evidence" => {
        en: "  Evidence:",
        vi: "  Evidence (Bằng chứng):"
    },
    "cli.optimize.why_matters" => {
        en: "  Why It Matters:   {value}",
        vi: "  Why It Matters (Tác động): {value}"
    },
    "cli.optimize.expected_outcome" => {
        en: "  Expected Outcome: {value}",
        vi: "  Expected Outcome (Kết quả): {value}"
    },
    "cli.optimize.rollback_note" => {
        en: "  Rollback Note:    {value}",
        vi: "  Rollback Note (Khôi phục): {value}"
    },
    "cli.optimize.scan_header" => {
        en: "System Optimizations ({recs}, {rules} scanned in {ms}ms)",
        vi: "Tối ưu hệ thống ({recs}, đã quét {rules} trong {ms}ms)"
    },
    "cli.optimize.scan_empty" => {
        en: "(no actionable optimizations detected)",
        vi: "(không phát hiện tối ưu nào cần xử lý)"
    },
    "cli.optimize.cat_storage" => { en: "Storage", vi: "Lưu trữ" },
    "cli.optimize.cat_filesystem" => { en: "Filesystem", vi: "Hệ thống tệp" },
    "cli.optimize.cat_virtualization" => { en: "Virtualization", vi: "Ảo hóa" },
    "cli.optimize.cat_system" => { en: "System", vi: "Hệ thống" },
    "cli.optimize.cat_memory" => { en: "Memory", vi: "Bộ nhớ" },
    "cli.optimize.cat_container" => { en: "Container", vi: "Container" },
    "cli.optimize.cat_developer" => { en: "Developer", vi: "Lập trình" },
    "cli.optimize.outcome_applied" => { en: "Applied", vi: "Đã áp dụng" },
    "cli.optimize.outcome_dry_run" => { en: "DryRun", vi: "Chạy thử" },
    "cli.optimize.outcome_unchanged" => { en: "Unchanged", vi: "Không đổi" },
    "cli.optimize.outcome_skipped" => { en: "Skipped", vi: "Đã bỏ qua" },
    "cli.optimize.outcome_unavailable" => { en: "Unavailable", vi: "Không khả dụng" },
    "cli.optimize.outcome_attention" => { en: "Attention", vi: "Attention (Cần chú ý)" },
    "cli.optimize.outcome_failed" => { en: "Failed", vi: "Thất bại" },
    "cli.optimize.field_id" => { en: "  ID:               {value}", vi: "  Mã:               {value}" },
    "cli.optimize.field_cat_risk" => {
        en: "  Category / Risk:  {cat} / {risk} (reversible: {rev})",
        vi: "  Phân loại / Rủi ro: {cat} / {risk} (hoàn tác được: {rev})"
    },
    "cli.optimize.action_cmd" => {
        en: "  Action:           Command: {cmd}{admin}",
        vi: "  Hành động:        Lệnh: {cmd}{admin}"
    },
    "cli.optimize.action_advisory" => {
        en: "  Action:           Advisory — Manual Steps:",
        vi: "  Hành động:        Khuyến cáo — Các bước thủ công:"
    },
    "cli.optimize.docs_hint" => {
        en: "  Docs Hint:        {value}",
        vi: "  Gợi ý tài liệu:   {value}"
    },
    "cli.optimize.apply_hint" => {
        en: "  Apply Hint:       Run: broomie optimize apply {id}",
        vi: "  Gợi ý áp dụng:    Chạy: broomie optimize apply {id}"
    },
    "cli.optimize.exact_cmd" => {
        en: "  Exact Command:    {cmd}{admin}",
        vi: "  Lệnh chính xác:   {cmd}{admin}"
    },
    "cli.optimize.manual_steps" => {
        en: "  Manual Steps:",
        vi: "  Các bước thủ công:"
    },
    "cli.optimize.field_outcome" => {
        en: "  Outcome:          {value}",
        vi: "  Kết quả:          {value}"
    },
    "cli.optimize.field_detail" => {
        en: "  Detail:           {value}",
        vi: "  Chi tiết:         {value}"
    },
    "cli.optimize.result_dry_tag" => { en: " (dry-run)", vi: " (chạy thử)" },
    "cli.optimize.result_title" => {
        en: "Optimization Result",
        vi: "Kết quả tối ưu hóa"
    },
    "cli.optimize.res_id" => { en: "ID:               {value}", vi: "Mã:               {value}" },
    "cli.optimize.res_title" => {
        en: "Title:            {value}",
        vi: "Tiêu đề:          {value}"
    },
    "cli.optimize.res_outcome" => {
        en: "Outcome:          {outcome}{mode_tag}",
        vi: "Kết quả:          {outcome}{mode_tag}"
    },
    "cli.optimize.res_detail" => {
        en: "Detail:           {value}",
        vi: "Chi tiết:         {value}"
    },
    "cli.optimize.res_expected" => {
        en: "Expected Outcome: {value}",
        vi: "Kết quả kỳ vọng:  {value}"
    },

    // ── Security & Privacy Audit ──
    "cli.audit.persistence_findings" => {
        en: "persistence audit detected {unsigned} unsigned and {invalid}",
        vi: "kiểm tra tự khởi động phát hiện {unsigned} chưa ký và {invalid}"
    },
    "cli.audit.scope_user" => { en: "User", vi: "Người dùng" },
    "cli.audit.scope_system" => { en: "System", vi: "Hệ thống" },
    "cli.audit.trust_verified_os" => { en: "VerifiedOs", vi: "HĐH xác thực" },
    "cli.audit.trust_verified_3p" => {
        en: "VerifiedThirdParty",
        vi: "Bên thứ 3 xác thực"
    },
    "cli.audit.trust_unsigned" => { en: "Unsigned", vi: "Chưa ký" },
    "cli.audit.trust_invalid" => { en: "InvalidSignature", vi: "Chữ ký lỗi" },
    "cli.audit.trust_missing" => { en: "MissingBinary", vi: "Thiếu tệp chạy" },
    "cli.audit.pers_all_hidden" => {
        en: "; VerifiedOs hidden, pass --all to show",
        vi: "; Đã ẩn VerifiedOs, truyền --all để hiển thị"
    },
    "cli.audit.pers_header" => {
        en: "Persistence & Signature Audit (shown: {shown}, total: {total}, verified_os: {vos}, third_party: {tp}, unsigned: {unsigned}, invalid_sig: {invalid}, missing_bin: {missing}{hidden})",
        vi: "Kiểm tra Tự khởi động & Chữ ký (hiển thị: {shown}, tổng: {total}, HĐH: {vos}, bên thứ 3: {tp}, chưa ký: {unsigned}, lỗi chữ ký: {invalid}, thiếu tệp: {missing}{hidden})"
    },
    "cli.audit.pers_empty" => {
        en: "(no persistence entries to display)",
        vi: "(không có mục tự khởi động nào để hiển thị)"
    },
    "cli.audit.col_scope" => { en: "SCOPE", vi: "PHẠM VI" },
    "cli.audit.col_category" => { en: "CATEGORY", vi: "DANH MỤC" },
    "cli.audit.col_trust" => { en: "TRUST", vi: "TIN CẬY" },
    "cli.audit.col_name" => { en: "NAME", vi: "TÊN" },
    "cli.audit.col_executable" => { en: "EXECUTABLE", vi: "TỆP THỰC THI" },
    "cli.audit.col_risk_notes" => { en: "RISK NOTES", vi: "LƯU Ý RỦI RO" },
    "cli.audit.vt_heading" => {
        en: "== VirusTotal SHA-256 Lookup ==",
        vi: "== Tra cứu VirusTotal SHA-256 =="
    },
    "cli.audit.vt_verdict" => {
        en: "  Verdict:    malicious={mal}, suspicious={susp}, harmless={harm}, undetected={undetected}",
        vi: "  Kết luận:   độc hại={mal}, đáng ngờ={susp}, an toàn={harm}, chưa phát hiện={undetected}"
    },
    "cli.audit.vt_detail" => { en: "  Detail:     {value}", vi: "  Chi tiết:   {value}" },
    "cli.audit.vt_permalink" => {
        en: "  Permalink:  {value}",
        vi: "  Liên kết:   {value}"
    },
    "cli.audit.fix_ssh_conflict" => {
        en: "--fix-ssh cannot be combined with --max-files, --filter, or --verify-live",
        vi: "không thể kết hợp --fix-ssh với --max-files, --filter hoặc --verify-live"
    },
    "cli.audit.fix_ssh_prompt" => {
        en: "Set permissions to 0600 on private SSH key '{path}'?",
        vi: "Đặt quyền 0600 cho khóa SSH riêng '{path}'?"
    },
    "cli.audit.fix_ssh_action" => {
        en: "ssh key permission fix",
        vi: "sửa quyền khóa SSH"
    },
    "cli.audit.fix_ssh_aborted" => {
        en: "ssh key permission fix aborted by user",
        vi: "sửa quyền khóa SSH đã bị người dùng hủy"
    },
    "cli.audit.secrets_findings_err" => {
        en: "secret hygiene audit detected {findings}",
        vi: "kiểm tra vệ sinh bí mật phát hiện {findings}"
    },
    "cli.audit.mcp_pinned" => { en: "pinned", vi: "đã ghim" },
    "cli.audit.mcp_unpinned" => { en: "unpinned", vi: "đã bỏ ghim" },
    "cli.audit.mcp_baseline_line" => {
        en: "MCP baseline {state}: {id}",
        vi: "Mốc chuẩn MCP {state}: {id}"
    },
    "cli.audit.mcp_findings_err" => {
        en: "MCP security audit detected {findings} and {flows}",
        vi: "kiểm tra bảo mật MCP phát hiện {findings} và {flows}"
    },
    "cli.audit.mcp_header" => {
        en: "MCP Supply-Chain Security Audit (configs: {configs}, servers: {servers}, skill_files: {skills}, findings: {findings} [crit={crit}, high={high}, med={med}, low={low}], toxic_flows: {flows})",
        vi: "Kiểm tra bảo mật chuỗi cung ứng MCP (cấu hình: {configs}, máy chủ: {servers}, tệp skill: {skills}, phát hiện: {findings} [nghiêm trọng={crit}, cao={high}, tb={med}, thấp={low}], luồng độc hại: {flows})"
    },
    "cli.audit.mcp_servers_heading" => {
        en: "== Discovered MCP Servers ({count}) ==",
        vi: "== Máy chủ MCP phát hiện được ({count}) =="
    },
    "cli.audit.col_server_id" => { en: "SERVER_ID", vi: "MÃ MÁY CHỦ" },
    "cli.audit.col_harness" => { en: "HARNESS", vi: "HARNESS" },
    "cli.audit.col_transport" => { en: "TRANSPORT", vi: "GIAO THỨC" },
    "cli.audit.col_baseline" => { en: "BASELINE", vi: "MỐC CHUẨN" },
    "cli.audit.col_tools" => { en: "TOOLS", vi: "CÔNG CỤ" },
    "cli.audit.col_entrypoint" => { en: "ENTRYPOINT", vi: "ĐIỂM VÀO" },
    "cli.audit.baseline_unpinned" => { en: "Unpinned", vi: "Chưa ghim" },
    "cli.audit.baseline_pinned" => { en: "PinnedMatch", vi: "Khớp mốc" },
    "cli.audit.baseline_drifted" => { en: "Drifted", vi: "Bị lệch mốc" },
    "cli.audit.mcp_findings_heading" => {
        en: "== Security Findings ({count}) ==",
        vi: "== Phát hiện bảo mật ({count}) =="
    },
    "cli.audit.mcp_cat_rug_pull" => { en: "RugPullDrift", vi: "Biến đổi Rug-Pull" },
    "cli.audit.mcp_cat_unpinned" => {
        en: "UnpinnedDynamicLauncher",
        vi: "Trình khởi chạy động chưa ghim"
    },
    "cli.audit.mcp_cat_tool_poison" => { en: "ToolPoisoning", vi: "Nhiễm độc công cụ" },
    "cli.audit.mcp_cat_unicode_steg" => {
        en: "UnicodeSteganography",
        vi: "Ẩn ký tự Unicode"
    },
    "cli.audit.mcp_cat_skill_poison" => { en: "SkillPoisoning", vi: "Nhiễm độc Skill" },
    "cli.audit.mcp_cat_toxic_flow" => {
        en: "ToxicDataFlowAlert",
        vi: "Cảnh báo luồng dữ liệu độc hại"
    },
    "cli.audit.mcp_cat_plaintext" => {
        en: "PlaintextSecretInConfig",
        vi: "Bí mật dạng văn bản thuần trong cấu hình"
    },
    "cli.audit.mcp_finding_line" => {
        en: "  [{sev}] {cat} ({rule}) {path} — {detail} (fix: {fix})",
        vi: "  [{sev}] {cat} ({rule}) {path} — {detail} (khắc phục: {fix})"
    },
    "cli.audit.mcp_findings_empty" => {
        en: "(no MCP supply-chain security findings detected)",
        vi: "(không phát hiện vấn đề bảo mật chuỗi cung ứng MCP nào)"
    },
    "cli.audit.toxic_flows_heading" => {
        en: "== Toxic Data-Flow Alerts ({count}) ==",
        vi: "== Cảnh báo luồng dữ liệu độc hại ({count}) =="
    },
    "cli.audit.toxic_flow_line" => {
        en: "  [{sev}] scope={scope} — {summary} (fix: {fix})",
        vi: "  [{sev}] phạm_vi={scope} — {summary} (khắc phục: {fix})"
    },
    "cli.audit.secrets_header" => {
        en: "Secret & Credential Hygiene Audit (scanned_files: {scanned}, findings: {findings}, high: {high}, medium: {med}, low: {low})",
        vi: "Kiểm tra vệ sinh bí mật & thông tin xác thực (tệp đã quét: {scanned}, phát hiện: {findings}, cao: {high}, tb: {med}, thấp: {low})"
    },
    "cli.audit.secrets_empty" => {
        en: "(no secret hygiene issues detected)",
        vi: "(không phát hiện vấn đề rò rỉ bí mật nào)"
    },
    "cli.audit.col_sev" => { en: "SEVERITY", vi: "MỨC ĐỘ" },
    "cli.audit.col_kind" => { en: "KIND", vi: "LOẠI" },
    "cli.audit.col_rule" => { en: "RULE", vi: "QUY TẮC" },
    "cli.audit.col_preview" => { en: "PREVIEW", vi: "XEM TRƯỚC" },
    "cli.audit.col_location" => { en: "LOCATION", vi: "VỊ TRÍ" },
    "cli.audit.col_remediation" => { en: "REMEDIATION", vi: "KHẮC PHỤC" },
    "cli.audit.perm_findings_err" => {
        en: "privacy permissions audit found {granted}",
        vi: "kiểm tra quyền riêng tư phát hiện {granted}"
    },
    "cli.audit.perm_header" => {
        en: "Application Privacy Permissions ({entries})",
        vi: "Quyền riêng tư ứng dụng ({entries})"
    },
    "cli.audit.perm_empty" => {
        en: "(no application privacy permissions detected)",
        vi: "(không phát hiện quyền riêng tư ứng dụng nào)"
    },
    "cli.audit.col_app" => { en: "APP", vi: "ỨNG DỤNG" },
    "cli.audit.col_granted" => { en: "GRANTED", vi: "ĐÃ CẤP" },
    "cli.audit.col_source" => { en: "SOURCE", vi: "NGUỒN" },
    "cli.audit.col_detail" => { en: "DETAIL", vi: "CHI TIẾT" },
    "cli.audit.perm_fda" => { en: "FullDiskAccess", vi: "Toàn bộ ổ đĩa" },
    "cli.audit.perm_camera" => { en: "Camera", vi: "Máy ảnh" },
    "cli.audit.perm_mic" => { en: "Microphone", vi: "Micrô" },
    "cli.audit.perm_screen" => { en: "ScreenRecording", vi: "Ghi màn hình" },
    "cli.audit.perm_access" => { en: "Accessibility", vi: "Trợ năng" },
    "cli.audit.perm_location" => { en: "Location", vi: "Vị trí" },
    "cli.audit.perm_files" => { en: "FilesAndFolders", vi: "Tệp & Thư mục" },
    "cli.audit.perm_network" => { en: "Network", vi: "Mạng" },
    "cli.audit.perm_bg" => { en: "Background", vi: "Chạy nền" },
    "cli.audit.source_notes_heading" => {
        en: "== Source Notes ==",
        vi: "== Ghi chú nguồn dữ liệu =="
    },

    // ── Universal Upgrade & Machine Bundle ──
    "cli.upgrade.confirm_action" => { en: "universal upgrade", vi: "nâng cấp toàn hệ thống" },
    "cli.upgrade.aborted" => {
        en: "universal upgrade aborted by user",
        vi: "nâng cấp toàn hệ thống đã bị người dùng hủy"
    },
    "cli.upgrade.failed_all" => {
        en: "universal upgrade failed for all {items} (failed={failed}, skipped={skipped})",
        vi: "nâng cấp toàn hệ thống thất bại cho tất cả {items} (thất bại={failed}, bỏ qua={skipped})"
    },
    "cli.upgrade.remote_action" => { en: "remote upgrade", vi: "nâng cấp từ xa" },
    "cli.upgrade.remote_aborted" => {
        en: "remote upgrade aborted by user",
        vi: "nâng cấp từ xa đã bị người dùng hủy"
    },
    "cli.upgrade.remote_failed" => {
        en: "remote upgrade failed on {failed}/{hosts} (succeeded={succeeded}, skipped={skipped})",
        vi: "nâng cấp từ xa thất bại trên {failed}/{hosts} (thành công={succeeded}, bỏ qua={skipped})"
    },
    "cli.upgrade.mode_plan" => { en: "Plan", vi: "Kế hoạch" },
    "cli.upgrade.mode_preview" => { en: "Preview (read-only)", vi: "Xem trước (chỉ đọc)" },
    "cli.upgrade.remote_plan_header" => {
        en: "Remote Cascading Upgrade {mode}: {hosts}",
        vi: "Nâng cấp phân tầng từ xa — {mode}: {hosts}"
    },
    "cli.upgrade.pre_hook" => { en: "Pre-hook:  {value}", vi: "Tiền xử lý: {value}" },
    "cli.upgrade.post_hook" => { en: "Post-hook: {value}", vi: "Hậu xử lý:  {value}" },
    "cli.upgrade.warning" => { en: "WARNING: {value}", vi: "CẢNH BÁO: {value}" },
    "cli.upgrade.col_host" => { en: "HOST", vi: "MÁY CHỦ" },
    "cli.upgrade.col_reachable" => { en: "REACHABLE", vi: "KẾT NỐI ĐƯỢC" },
    "cli.upgrade.col_manager" => { en: "MANAGER", vi: "TRÌNH QUẢN LÝ" },
    "cli.upgrade.col_pending" => { en: "PENDING", vi: "CHỜ CẬP NHẬT" },
    "cli.upgrade.col_command" => { en: "COMMAND", vi: "LỆNH" },
    "cli.upgrade.remote_apply_hint" => {
        en: "\nRun with `--apply -y` (or `--apply --dry-run`) to execute cascading remote upgrades.",
        vi: "\nChạy với `--apply -y` (hoặc `--apply --dry-run`) để thực thi nâng cấp phân tầng từ xa."
    },
    "cli.upgrade.remote_exec_header" => {
        en: "== Remote Upgrade Execution{mode_tag}: total={total}, succeeded={succeeded}, failed={failed}, skipped={skipped} ==",
        vi: "== Thực thi nâng cấp từ xa{mode_tag}: tổng={total}, thành công={succeeded}, thất bại={failed}, bỏ qua={skipped} =="
    },
    "cli.upgrade.status_skipped" => { en: "SKIPPED: {reason}", vi: "BỎ QUA: {reason}" },
    "cli.upgrade.status_dry_run" => { en: "DRY-RUN", vi: "CHẠY THỬ" },
    "cli.upgrade.status_ok" => { en: "OK", vi: "THÀNH CÔNG" },
    "cli.upgrade.status_failed" => { en: "FAILED", vi: "THẤT BẠI" },
    "cli.upgrade.dec_ready" => { en: "Ready", vi: "Sẵn sàng" },
    "cli.upgrade.dec_pinned" => { en: "Pinned", vi: "Đã ghim" },
    "cli.upgrade.dec_cooldown" => {
        en: "Cooldown({age}d/{req}d)",
        vi: "Chờ({age}n/{req}n)"
    },
    "cli.upgrade.dec_filtered" => { en: "Filtered", vi: "Đã lọc" },
    "cli.upgrade.dec_skipped_version" => { en: "Skipped ({version})", vi: "Đã bỏ qua ({version})" },
    "cli.upgrade.dec_manual" => { en: "ManualOnly", vi: "Chỉ thủ công" },
    "cli.upgrade.plan_header" => {
        en: "Universal Upgrade {mode}: {items} (ready={ready}, pinned={pinned}, cooldown={cooldown}, manual_only={manual})",
        vi: "Nâng cấp toàn hệ thống — {mode}: {items} (sẵn sàng={ready}, đã ghim={pinned}, chờ={cooldown}, chỉ thủ công={manual})"
    },
    "cli.upgrade.checked_managers" => {
        en: "Checked managers: {list}",
        vi: "Trình quản lý đã kiểm tra: {list}"
    },
    "cli.upgrade.policy_line" => {
        en: "Policy: min_release_age_days={age}, pre_upgrade_snapshot={snap}, pinned={pinned}",
        vi: "Chính sách: tuổi phát hành tối thiểu={age} ngày, chụp trước nâng cấp={snap}, đã ghim={pinned}"
    },
    "cli.upgrade.plan_empty" => {
        en: "(no outdated packages or Sparkle app updates found)",
        vi: "(không tìm thấy gói lỗi thời hoặc bản cập nhật Sparkle nào)"
    },
    "cli.upgrade.col_package" => { en: "PACKAGE", vi: "GÓI" },
    "cli.upgrade.col_version" => { en: "VERSION", vi: "PHIÊN BẢN" },
    "cli.upgrade.col_decision" => { en: "DECISION", vi: "QUYẾT ĐỊNH" },
    "cli.upgrade.note_line" => { en: "  Note: {note}", vi: "  Ghi chú: {note}" },
    "cli.upgrade.local_apply_hint" => {
        en: "\nRun `broomie upgrade --apply` (or `--apply --dry-run`) to execute {items}.",
        vi: "\nChạy `broomie upgrade --apply` (hoặc `--apply --dry-run`) để thực thi {items}."
    },
    "cli.upgrade.exec_header" => {
        en: "== Upgrade Execution:{mode_tag} attempted={attempted}, succeeded={succeeded}, failed={failed}, skipped={skipped} ==",
        vi: "== Thực thi nâng cấp:{mode_tag} đã thử={attempted}, thành công={succeeded}, thất bại={failed}, bỏ qua={skipped} =="
    },
    "cli.upgrade.pre_snapshot_line" => {
        en: "Pre-upgrade snapshot ({provider}): attempted={attempted}, succeeded={succeeded} — {detail}",
        vi: "Bản chụp trước nâng cấp ({provider}): đã thử={attempted}, thành công={succeeded} — {detail}"
    },
    "cli.upgrade.skipped_version_saved" => {
        en: "Persisted skipped package version: {spec}",
        vi: "Đã lưu phiên bản gói bị bỏ qua: {spec}"
    },
    "cli.upgrade.invalid_skip_spec" => {
        en: "invalid --skip-version spec '{spec}'; expected <pkg>@<version> or <manager>:<pkg>@<version>",
        vi: "tham số --skip-version '{spec}' không hợp lệ; cần dạng <pkg>@<version> hoặc <manager>:<pkg>@<version>"
    },
    "cli.upgrade.locksmith_line" => {
        en: "  Locksmith [{manager}:{name}] locked by: {holders}",
        vi: "  Locksmith [{manager}:{name}] đang bị khóa bởi: {holders}"
    },
    "cli.upgrade.release_notes_line" => {
        en: "  Release notes: {notes}",
        vi: "  Ghi chú phát hành: {notes}"
    },
    "cli.bundle.drift_err" => {
        en: "machine bundle drift detected: {added} added, {removed} removed, {changed} changed",
        vi: "phát hiện sai lệch gói máy: {added} thêm mới, {removed} đã gỡ, {changed} thay đổi"
    },
    "cli.bundle.verify_clean" => {
        en: "CLEAN (matches baseline)",
        vi: "SẠCH (khớp mốc chuẩn)"
    },
    "cli.bundle.verify_drift" => { en: "DRIFT DETECTED", vi: "PHÁT HIỆN SAI LỆCH" },
    "cli.bundle.verify_header" => {
        en: "Machine Bundle Verify: {status}",
        vi: "Xác minh gói máy: {status}"
    },
    "cli.bundle.export_header" => {
        en: "Machine Bundle (schema v{ver}, host={host}, os={os}, arch={arch})",
        vi: "Gói cấu hình máy (schema v{ver}, máy={host}, hđh={os}, kiến_trúc={arch})"
    },
    "cli.bundle.saved_to" => { en: "Saved to: {path}", vi: "Đã lưu tại: {path}" },
    "cli.bundle.managers_line" => {
        en: "Managers ({count}): {list}",
        vi: "Trình quản lý ({count}): {list}"
    },
    "cli.bundle.counts_line" => {
        en: "Packages: {pkgs} | Sparkle Apps: {apps}",
        vi: "Gói: {pkgs} | Ứng dụng Sparkle: {apps}"
    },
    "cli.bundle.sparkle_heading" => {
        en: "== Sparkle Apps ({count}) ==",
        vi: "== Ứng dụng Sparkle ({count}) =="
    },
    "cli.bundle.diff_header" => {
        en: "Machine Bundle Diff: added={added}, removed={removed}, changed={changed}, unchanged={unchanged}",
        vi: "So sánh gói máy: thêm={added}, gỡ={removed}, đổi={changed}, giữ nguyên={unchanged}"
    },
    "cli.bundle.added_heading" => {
        en: "\n== Added ({count}) ==",
        vi: "\n== Đã thêm ({count}) =="
    },
    "cli.bundle.removed_heading" => {
        en: "\n== Removed ({count}) ==",
        vi: "\n== Đã gỡ ({count}) =="
    },
    "cli.bundle.changed_heading" => {
        en: "\n== Version Changed ({count}) ==",
        vi: "\n== Đổi phiên bản ({count}) =="
    },
    "cli.bundle.none_paren" => { en: "(none)", vi: "(không có)" },

    // ── Smart Care & Auto-Hygiene ──
    "cli.care.apply_aborted" => {
        en: "smart care apply aborted by user",
        vi: "áp dụng Smart Care đã bị người dùng hủy"
    },
    "cli.care.hygiene_prompt" => {
        en: "Run auto-hygiene profile '{profile}'?",
        vi: "Chạy hồ sơ tự dọn '{profile}'?"
    },
    "cli.care.hygiene_action" => { en: "hygiene run", vi: "chạy tự dọn" },
    "cli.care.hygiene_aborted" => {
        en: "hygiene run aborted by user",
        vi: "chạy tự dọn đã bị người dùng hủy"
    },
    "cli.care.unknown_profile" => {
        en: "unknown hygiene profile '{profile}'; valid configured profiles: {avail}",
        vi: "hồ sơ tự dọn không tồn tại '{profile}'; các hồ sơ hợp lệ: {avail}"
    },
    "cli.care.dry_run_install_timer" => {
        en: "Dry-run preview: would install {hours}h timer for profile '{profile}' — {detail}",
        vi: "Xem trước chạy thử: sẽ cài bộ hẹn giờ {hours} giờ cho hồ sơ '{profile}' — {detail}"
    },
    "cli.care.install_timer_prompt" => {
        en: "Install auto-hygiene background timer ({hours}h) for '{profile}'?",
        vi: "Cài đặt bộ hẹn giờ nền tự dọn ({hours} giờ) cho '{profile}'?"
    },
    "cli.care.install_timer_action" => {
        en: "hygiene install-timer",
        vi: "cài bộ hẹn giờ tự dọn"
    },
    "cli.care.install_timer_aborted" => {
        en: "hygiene timer install aborted by user",
        vi: "cài bộ hẹn giờ tự dọn đã bị người dùng hủy"
    },
    "cli.care.dry_run_uninstall_timer" => {
        en: "Dry-run preview: would uninstall timer for profile '{profile}' — {detail}",
        vi: "Xem trước chạy thử: sẽ gỡ bộ hẹn giờ cho hồ sơ '{profile}' — {detail}"
    },
    "cli.care.uninstall_timer_prompt" => {
        en: "Uninstall auto-hygiene background timer for '{profile}'?",
        vi: "Gỡ bộ hẹn giờ nền tự dọn cho '{profile}'?"
    },
    "cli.care.uninstall_timer_action" => {
        en: "hygiene uninstall-timer",
        vi: "gỡ bộ hẹn giờ tự dọn"
    },
    "cli.care.uninstall_timer_aborted" => {
        en: "hygiene timer uninstall aborted by user",
        vi: "gỡ bộ hẹn giờ tự dọn đã bị người dùng hủy"
    },
    "cli.care.context_header" => {
        en: "Smart Care Context Evaluation (should_run: {run}, evaluated_at: {ts})",
        vi: "Đánh giá ngữ cảnh Smart Care (nên_chạy: {run}, đánh_giá_lúc: {ts})"
    },
    "cli.care.status_ok" => { en: "ok", vi: "ổn" },
    "cli.care.deferred_battery_pct" => {
        en: "deferred ({pct}% battery)",
        vi: "hoãn ({pct}% pin)"
    },
    "cli.care.deferred_battery" => {
        en: "deferred (on battery)",
        vi: "hoãn (đang dùng pin)"
    },
    "cli.care.deferred_quiet" => {
        en: "deferred (hour {cur}:00 in {start}:00..{end}:00)",
        vi: "hoãn (giờ {cur}:00 thuộc khung yên tĩnh {start}:00..{end}:00)"
    },
    "cli.care.deferred_agents" => {
        en: "deferred ({count} active: {list})",
        vi: "hoãn ({count} đang chạy: {list})"
    },
    "cli.care.guard_battery" => {
        en: "  Battery Guard:          {value}",
        vi: "  Bảo vệ Pin:             {value}"
    },
    "cli.care.guard_quiet" => {
        en: "  Quiet Hours Guard:      {value}",
        vi: "  Bảo vệ Giờ yên tĩnh:    {value}"
    },
    "cli.care.guard_agents" => {
        en: "  Active Agents Guard:    {value}",
        vi: "  Bảo vệ Agent đang chạy: {value}"
    },
    "cli.care.deferrals_none" => {
        en: "  Deferral Reasons:       none",
        vi: "  Lý do tạm hoãn:         không có"
    },
    "cli.care.deferrals_count" => {
        en: "  Deferral Reasons ({count}):",
        vi: "  Lý do tạm hoãn ({count}):"
    },
    "cli.care.reason_battery_pct" => {
        en: "    - On battery power ({pct}%)",
        vi: "    - Đang dùng pin ({pct}%)"
    },
    "cli.care.reason_battery" => {
        en: "    - On battery power",
        vi: "    - Đang dùng nguồn pin"
    },
    "cli.care.reason_quiet" => {
        en: "    - Quiet hours active (current hour {cur}:00 within {start}:00-{end}:00)",
        vi: "    - Đang trong giờ yên tĩnh (hiện tại {cur}:00 trong khung {start}:00-{end}:00)"
    },
    "cli.care.low_disk_none" => {
        en: "  Low-Disk Alerts:        none",
        vi: "  Cảnh báo đầy đĩa:       không có"
    },
    "cli.care.low_disk_count" => {
        en: "  Low-Disk Alerts ({count}):",
        vi: "  Cảnh báo đầy đĩa ({count}):"
    },
    "cli.care.low_disk_line" => {
        en: "    - {mount} free={free}% (threshold <= {thresh}%, avail={avail} / {total})",
        vi: "    - {mount} trống={free}% (ngưỡng <= {thresh}%, còn={avail} / {total})"
    },
    "cli.care.grade_healthy" => { en: "Healthy", vi: "Tốt" },
    "cli.care.grade_fair" => { en: "Fair", vi: "Khá" },
    "cli.care.grade_warning" => { en: "Warning", vi: "Cảnh báo" },
    "cli.care.grade_critical" => { en: "Critical", vi: "Nghiêm trọng" },
    "cli.care.scan_header" => {
        en: "Broomie Smart Care Scan (duration: {ms}ms)",
        vi: "Quét Broomie Smart Care (thời gian: {ms}ms)"
    },
    "cli.care.pre_health" => {
        en: "  Pre-Health Score:       {value}",
        vi: "  Điểm sức khỏe trước:    {value}"
    },
    "cli.care.safe_reclaimable" => {
        en: "  Safe Reclaimable:       {items} ({bytes})",
        vi: "  Thu hồi an toàn:        {items} ({bytes})"
    },
    "cli.care.skipped_non_safe" => {
        en: "  Skipped (Non-Safe):     {items}",
        vi: "  Bỏ qua (Chưa an toàn):  {items}"
    },
    "cli.care.optimizations_line" => {
        en: "  Optimizations:          {recs}",
        vi: "  Tối ưu hóa:             {recs}"
    },
    "cli.care.agent_anomalies" => {
        en: "  Agent Anomalies:        {value}",
        vi: "  Bất thường Agent:       {value}"
    },
    "cli.care.hygiene_items" => {
        en: "  Hygiene Items:          {value}",
        vi: "  Mục vệ sinh:            {value}"
    },
    "cli.care.col_id" => { en: "ID", vi: "MÃ" },
    "cli.care.col_category" => { en: "CATEGORY", vi: "DANH MỤC" },
    "cli.care.col_size" => { en: "SIZE", vi: "KÍCH THƯỚC" },
    "cli.care.col_path" => { en: "PATH", vi: "ĐƯỜNG DẪN" },
    "cli.care.apply_hint" => {
        en: "Run `broomie care --apply` to safely move these items to Trash (or `--apply --dry-run` to preview).",
        vi: "Chạy `broomie care --apply` để chuyển an toàn các mục này vào Thùng rác (hoặc `--apply --dry-run` để xem trước)."
    },
    "cli.care.apply_header" => {
        en: "Broomie Smart Care Apply (mode: {mode}, dry-run: {dry}, session: {session})",
        vi: "Áp dụng Broomie Smart Care (chế độ: {mode}, chạy thử: {dry}, phiên: {session})"
    },
    "cli.care.health_score" => {
        en: "  Health Score:           {pre} -> {post}",
        vi: "  Điểm sức khỏe:          {pre} -> {post}"
    },
    "cli.care.freed_bytes" => {
        en: "  Freed Bytes:            {value}",
        vi: "  Dung lượng giải phóng:  {value}"
    },
    "cli.care.succeeded_failed" => {
        en: "  Succeeded / Failed:     {ok} / {fail}",
        vi: "  Thành công / Thất bại:  {ok} / {fail}"
    },
    "cli.care.skipped_count" => {
        en: "  Skipped Count:          {value}",
        vi: "  Số mục bỏ qua:          {value}"
    },
    "cli.care.col_outcome" => { en: "OUTCOME", vi: "KẾT QUẢ" },
    "cli.care.hygiene_list_header" => {
        en: "Auto-Hygiene Profiles ({count})",
        vi: "Hồ sơ Tự dọn ({count})"
    },
    "cli.care.hygiene_list_empty" => {
        en: "(no hygiene profiles configured)",
        vi: "(chưa cấu hình hồ sơ tự dọn nào)"
    },
    "cli.care.col_name" => { en: "NAME", vi: "TÊN" },
    "cli.care.col_enabled" => { en: "ENABLED", vi: "BẬT" },
    "cli.care.col_interval" => { en: "INTERVAL", vi: "CHU KỲ" },
    "cli.care.col_mode" => { en: "MODE", vi: "CHẾ ĐỘ" },
    "cli.care.col_dry_only" => { en: "DRY_RUN_ONLY", vi: "CHỈ CHẠY THỬ" },
    "cli.care.col_max_bytes" => { en: "MAX_BYTES", vi: "GIỚI HẠN" },
    "cli.care.col_categories" => { en: "CATEGORIES", vi: "DANH MỤC" },
    "cli.care.unlimited" => { en: "unlimited", vi: "không giới hạn" },
    "cli.care.hygiene_run_header" => {
        en: "Hygiene Profile '{name}' (mode: {mode}, freed: {freed}, succeeded: {ok}, skipped: {skip}, failed: {fail})",
        vi: "Hồ sơ tự dọn '{name}' (chế độ: {mode}, đã giải phóng: {freed}, thành công: {ok}, bỏ qua: {skip}, thất bại: {fail})"
    },
    "cli.care.hygiene_run_empty" => {
        en: "(no matching safe hygiene items found)",
        vi: "(không tìm thấy mục tự dọn an toàn nào phù hợp)"
    },
    "cli.care.timer_header" => {
        en: "Auto-Hygiene Timer Status ({name})",
        vi: "Trạng thái bộ hẹn giờ Tự dọn ({name})"
    },
    "cli.care.field_installed" => { en: "  Installed: {value}", vi: "  Đã cài:    {value}" },
    "cli.care.field_active" => { en: "  Active:    {value}", vi: "  Đang chạy: {value}" },
    "cli.care.field_backend" => { en: "  Backend:   {value}", vi: "  Nền tảng:  {value}" },
    "cli.care.field_interval" => {
        en: "  Interval:  {hours}h ({mins}m)",
        vi: "  Chu kỳ:    {hours} giờ ({mins} phút)"
    },
    "cli.care.field_last_run" => { en: "  Last Run:  {value}", vi: "  Chạy cuối: {value}" },
    "cli.care.field_next_run" => { en: "  Next Run:  {value}", vi: "  Chạy tiếp: {value}" },
    "cli.care.field_unit_path" => { en: "  Unit Path: {value}", vi: "  Tệp unit:  {value}" },
    "cli.care.field_detail" => { en: "  Detail:    {value}", vi: "  Chi tiết:  {value}" },
    "cli.care.profile_status_header" => {
        en: "Auto-Hygiene Profile Status ({name})",
        vi: "Trạng thái hồ sơ Tự dọn ({name})"
    },
    "cli.care.field_enabled" => { en: "  Enabled:       {value}", vi: "  Đã bật:        {value}" },
    "cli.care.field_cadence" => { en: "  Cadence:       {hours}h", vi: "  Tần suất:      {hours} giờ" },
    "cli.care.field_del_mode" => { en: "  Deletion Mode: {value}", vi: "  Chế độ xóa:    {value}" },
    "cli.care.field_stale_win" => { en: "  Stale Window:  {days}d", vi: "  Ngưỡng cũ:     {days} ngày" },
    "cli.care.steps_header" => {
        en: "  Included Steps ({count}):",
        vi: "  Các bước bao gồm ({count}):"
    },
    "cli.care.step_ready" => { en: "ready", vi: "sẵn sàng" },
    "cli.care.step_absent" => {
        en: "tool absent (skips safely)",
        vi: "thiếu công cụ (bỏ qua an toàn)"
    },
    "cli.care.step_native" => { en: "native scan", vi: "quét tích hợp" },

    // ── Universal Binary Slimmer ──
    "cli.slim.unsupported_msg" => {
        en: "Universal binary slimming is only supported on Apple Silicon (macOS arm64; current host: {os} {arch}).",
        vi: "Thu gọn tệp nhị phân Universal chỉ hỗ trợ trên Apple Silicon (macOS arm64; máy hiện tại: {os} {arch})."
    },
    "cli.slim.readonly_msg" => {
        en: "Host is not Apple Silicon (macOS arm64); showing read-only bundle inspection.",
        vi: "Máy hiện tại không phải Apple Silicon (macOS arm64); đang hiển thị chế độ kiểm tra chỉ đọc."
    },
    "cli.slim.requires_arm64" => {
        en: "--apply requires an Apple Silicon (macOS arm64) host with `lipo` and `codesign`",
        vi: "--apply yêu cầu máy Apple Silicon (macOS arm64) có sẵn `lipo` và `codesign`"
    },
    "cli.slim.no_actionable" => {
        en: "No actionable universal app bundles to slim.",
        vi: "Không có gói ứng dụng Universal nào khả thi để thu gọn."
    },
    "cli.slim.confirm_action" => { en: "slim apply", vi: "thu gọn ứng dụng" },
    "cli.slim.aborted" => {
        en: "slim aborted by user",
        vi: "thu gọn ứng dụng đã bị người dùng hủy"
    },
    "cli.slim.step_exit_err" => {
        en: "{step} exited with status {status}",
        vi: "{step} thoát với mã trạng thái {status}"
    },
    "cli.slim.step_exec_err" => {
        en: "failed to execute {step}: {error}",
        vi: "không chạy được {step}: {error}"
    },
    "cli.slim.no_elev_plan" => {
        en: "root-owned bundle requires elevation, but no ElevationPlan could be built",
        vi: "gói ứng dụng thuộc quyền root cần nâng quyền, nhưng không tạo được ElevationPlan"
    },
    "cli.slim.header" => {
        en: "Universal Binary Slimmer (supported: {supported}, dry-run: {dry}, candidates: {candidates}, reclaimable: {reclaimable})",
        vi: "Trình thu gọn nhị phân Universal (hỗ trợ: {supported}, chạy thử: {dry}, ứng viên: {candidates}, thu hồi được: {reclaimable})"
    },
    "cli.slim.note_line" => { en: "  Note: {note}", vi: "  Ghi chú: {note}" },
    "cli.slim.empty" => {
        en: "(no universal arm64+x86_64 app bundles detected)",
        vi: "(không phát hiện gói ứng dụng Universal arm64+x86_64 nào)"
    },
    "cli.slim.col_app" => { en: "APP", vi: "ỨNG DỤNG" },
    "cli.slim.col_reclaim" => { en: "RECLAIM", vi: "THU HỒI" },
    "cli.slim.col_bins" => { en: "BINS", vi: "NHỊ PHÂN" },
    "cli.slim.col_status" => { en: "STATUS", vi: "TRẠNG THÁI" },
    "cli.slim.col_bundle" => { en: "BUNDLE", vi: "GÓI ỨNG DỤNG" },
    "cli.slim.status_skipped" => { en: "Skipped", vi: "Bỏ qua" },
    "cli.slim.status_actionable" => { en: "Actionable", vi: "Khả thi" },
    "cli.slim.skip_reason" => {
        en: "  Skip Reason: {reason}",
        vi: "  Lý do bỏ qua: {reason}"
    },
    "cli.slim.planned_heading" => {
        en: "== Planned Commands (dry-run preview) ==",
        vi: "== Các lệnh dự kiến (xem trước chạy thử) =="
    },
    "cli.slim.pipeline_heading" => {
        en: "== Hardened Slimming Pipeline ==",
        vi: "== Quy trình thu gọn an toàn =="
    },
    "cli.slim.results_heading" => { en: "== Slim Results ==", vi: "== Kết quả thu gọn ==" },
    "cli.slim.res_slimmed" => { en: "Slimmed", vi: "Đã thu gọn" },
    "cli.slim.res_rolled_back" => { en: "RolledBack", vi: "Đã hoàn tác" },
    "cli.slim.res_failed" => { en: "Failed", vi: "Thất bại" },
    "cli.slim.result_line" => {
        en: "  [{status}] {app} ({bins}, codesign_verified={verified}, rolled_back={rb}, backup_trashed={trashed}, backup={backup}): {bundle}{err}",
        vi: "  [{status}] {app} ({bins}, đã_xác_minh_ký={verified}, đã_hoàn_tác={rb}, đã_xóa_bản_sao={trashed}, bản_sao={backup}): {bundle}{err}"
    },
    "cli.care.safe_clean_prompt" => {
        en: "Proceed to safely move {items} ({bytes}) to Trash?",
        vi: "Tiếp tục chuyển an toàn {items} ({bytes}) vào Thùng rác?"
    },
    "cli.agents.not_detected_pid" => {
        en: "PID {pid} is not a detected coding-agent process; pass --allow-non-agent to target it anyway",
        vi: "PID {pid} không phải tiến trình tác tử lập trình đã phát hiện; truyền --allow-non-agent để vẫn xử lý"
    },
    "cli.agents.prompt_graceful" => {
        en: "Gracefully terminate PID {pid}?",
        vi: "Kết thúc êm PID {pid}?"
    },
    "cli.agents.prompt_force_tree" => {
        en: "Forcefully terminate PID {pid} and its descendant subtree?",
        vi: "Buộc kết thúc PID {pid} và toàn bộ cây tiến trình con?"
    },
    "cli.agents.prompt_zombie_force" => {
        en: "Signal parent PID {parent_pid} (and terminate if needed) to reap zombie PID {zombie_pid}?",
        vi: "Gửi tín hiệu tới tiến trình cha PID {parent_pid} (và kết thúc nếu cần) để thu dọn tiến trình ma PID {zombie_pid}?"
    },
    "cli.agents.prompt_zombie_soft" => {
        en: "Send SIGCHLD to parent PID {parent_pid} to reap zombie PID {zombie_pid}?",
        vi: "Gửi SIGCHLD tới tiến trình cha PID {parent_pid} để thu dọn tiến trình ma PID {zombie_pid}?"
    },
    "cli.agents.prompt_orphans_force" => {
        en: "Forcefully terminate all orphaned coding-agent helper subtrees?",
        vi: "Buộc kết thúc toàn bộ cây tiến trình trợ lý tác tử lập trình mồ côi?"
    },
    "cli.agents.prompt_orphans_soft" => {
        en: "Gracefully terminate all orphaned coding-agent helper processes?",
        vi: "Kết thúc êm toàn bộ tiến trình trợ lý tác tử lập trình mồ côi?"
    },
    "cli.agents.reap_aborted" => {
        en: "agent reap aborted by user",
        vi: "người dùng đã hủy thu dọn tác tử"
    },
    "cli.agents.reap_failed_all" => {
        en: "agent reap failed for all {pids}",
        vi: "thu dọn tác tử thất bại cho toàn bộ {pids}"
    },
    "cli.agents.role_harness" => { en: "Harness", vi: "Trình điều phối" },
    "cli.agents.role_mcp" => { en: "MCP Server", vi: "Máy chủ MCP" },
    "cli.agents.role_browser" => { en: "Headless Browser", vi: "Trình duyệt ẩn" },
    "cli.agents.role_lsp" => { en: "LSP", vi: "LSP" },
    "cli.agents.role_dev_server" => { en: "Dev Server", vi: "Máy chủ dev" },
    "cli.agents.role_helper" => { en: "Helper", vi: "Trợ lý" },
    "cli.agents.role_acp" => { en: "ACP Adapter", vi: "Bộ chuyển đổi ACP" },
    "cli.agents.role_sandbox" => { en: "Sandbox Runtime", vi: "Môi trường hộp cát" },
    "cli.agents.role_daemon" => { en: "Agent Daemon", vi: "Tiến trình nền tác tử" },
    "cli.agents.state_active" => { en: "Active", vi: "Đang chạy" },
    "cli.agents.state_zombie" => { en: "TrueZombie", vi: "Tiến trình ma" },
    "cli.agents.state_orphan" => { en: "OrphanedHelper", vi: "Trợ lý mồ côi" },
    "cli.agents.state_runaway" => { en: "Runaway", vi: "Quá tải" },
    "cli.agents.no_mcp_storms" => {
        en: "(no duplicate MCP server storms detected)",
        vi: "(không phát hiện bão máy chủ MCP trùng lặp)"
    },
    "cli.agents.mcp_storms_header" => {
        en: "== Duplicate MCP Server Storm Alerts ({count}) ==",
        vi: "== Cảnh báo bão máy chủ MCP trùng lặp ({count}) =="
    },
    "cli.agents.mcp_storm_line" => {
        en: "  [STORM] {sig} ({instances}, rss={rss}, pids={pids}, harnesses={harnesses})",
        vi: "  [BÃO] {sig} ({instances}, rss={rss}, pids={pids}, tác_tử={harnesses})"
    },
    "cli.agents.summary_header" => {
        en: "Coding Agents (total: {total}, active: {active}, zombie: {zombie}, orphan: {orphan}, runaway: {runaway}, dup_mcp_storms: {storms}){filter}",
        vi: "Tác tử lập trình (tổng: {total}, chạy: {active}, ma: {zombie}, mồ côi: {orphan}, quá tải: {runaway}, bão MCP trùng: {storms}){filter}"
    },
    "cli.agents.anomalies_only_tag" => { en: " [anomalies only]", vi: " [chỉ bất thường]" },
    "cli.agents.no_processes" => {
        en: "(no matching coding-agent processes detected)",
        vi: "(không phát hiện tiến trình tác tử lập trình phù hợp)"
    },
    "cli.agents.git_worktree_suffix" => {
        en: " git={branch} [worktree]",
        vi: " git={branch} [worktree]"
    },
    "cli.agents.git_suffix" => { en: " git={branch}", vi: " git={branch}" },
    "cli.agents.ports_suffix" => { en: " ports={ports}", vi: " cổng={ports}" },
    "cli.agents.cwd_suffix" => { en: " cwd={cwd}", vi: " thư_mục={cwd}" },
    "cli.agents.node_line" => {
        en: "{indent}{prefix}[{state}] pid={pid} {name} ({harness}, {role}) cpu={cpu}% mem={mem} age={age}{git}{ports}{cwd} — {reason}",
        vi: "{indent}{prefix}[{state}] pid={pid} {name} ({harness}, {role}) cpu={cpu}% mem={mem} tuổi={age}{git}{ports}{cwd} — {reason}"
    },
    "cli.agents.reap_report_header" => {
        en: "Agent Reap Report (dry_run: {dry_run})",
        vi: "Báo cáo thu dọn tác tử (chạy_thử: {dry_run})"
    },
    "cli.agents.reap_attempted" => {
        en: "Attempted PIDs:         {pids}",
        vi: "PID đã thử:             {pids}"
    },
    "cli.agents.reap_reaped" => {
        en: "Reaped PIDs:            {pids}",
        vi: "PID đã thu dọn:         {pids}"
    },
    "cli.agents.reap_skipped_protected" => {
        en: "Skipped Protected PIDs: {pids}",
        vi: "PID được bảo vệ bỏ qua:  {pids}"
    },
    "cli.agents.reap_failures_zero" => {
        en: "Failures:               0",
        vi: "Lỗi:                    0"
    },
    "cli.agents.reap_failures_header" => {
        en: "Failures ({count}):",
        vi: "Lỗi ({count}):"
    },
    "cli.agents.reap_failure_line" => {
        en: "  - pid {pid}: {err}",
        vi: "  - pid {pid}: {err}"
    },
    "cli.agents.usage_filter_tag" => {
        en: " [harness: {harness}]",
        vi: " [trình_chạy: {harness}]"
    },
    "cli.agents.usage_header_filtered" => {
        en: "AI Coding Agent Usage & Cost Telemetry{filter} ({files})",
        vi: "Thống kê sử dụng & chi phí tác tử lập trình AI{filter} ({files})"
    },
    "cli.agents.usage_header" => {
        en: "AI Coding Agent Usage & Cost Telemetry ({files}, cache_hits: {hits}, unpriced_models: {unpriced})",
        vi: "Thống kê sử dụng & chi phí tác tử lập trình AI ({files}, trúng_cache: {hits}, mô_hình_chưa_giá: {unpriced})"
    },
    "cli.agents.usage_totals" => {
        en: "  Totals:         {total} tokens (in={in_tok}, out={out_tok}, cache_create={cc}, cache_read={cr}) | cache_hit={hit}% | est=${usd}",
        vi: "  Tổng cộng:      {total} token (vào={in_tok}, ra={out_tok}, tạo_cache={cc}, đọc_cache={cr}) | trúng_cache={hit}% | ước_tính=${usd}"
    },
    "cli.agents.usage_window_unavail" => {
        en: "  {hours}h Window:      unavailable when --harness filter is active (run without --harness for cross-harness 5h window)",
        vi: "  Cửa sổ {hours}g:   không khả dụng khi lọc --harness (chạy không --harness để xem cửa sổ 5g liên hợp)"
    },
    "cli.agents.usage_window" => {
        en: "  {hours}h Window:      {tokens} tokens | ${usd} | burn=${burn}/h ({rate} tok/min)",
        vi: "  Cửa sổ {hours}g:   {tokens} token | ${usd} | tiêu_thụ=${burn}/g ({rate} tok/phút)"
    },
    "cli.agents.usage_statusline" => {
        en: "  Statusline:     {line}",
        vi: "  Dòng trạng thái: {line}"
    },
    "cli.agents.usage_by_harness" => {
        en: "== By Harness ==",
        vi: "== Theo trình chạy =="
    },
    "cli.agents.usage_col_harness" => { en: "HARNESS", vi: "TRÌNH CHẠY" },
    "cli.agents.usage_col_tokens" => { en: "TOKENS", vi: "TOKEN" },
    "cli.agents.usage_col_cache_hit" => { en: "CACHE_HIT", vi: "TRÚNG_CACHE" },
    "cli.agents.usage_col_usd" => { en: "USD", vi: "USD" },
    "cli.agents.usage_col_cache_rd" => { en: "CACHE_RD", vi: "ĐỌC_CACHE" },
    "cli.agents.usage_col_files" => { en: "FILES", vi: "TỆP" },
    "cli.agents.usage_top_projects" => {
        en: "== Top Projects ==",
        vi: "== Dự án hàng đầu =="
    },
    "cli.agents.usage_bloat_header" => {
        en: "== MCP Context Bloat Alerts ({count}) ==",
        vi: "== Cảnh báo phình ngữ cảnh MCP ({count}) =="
    },
    "cli.agents.usage_bloat_line" => {
        en: "  [BLOAT] {harness} session={session} context={ctx} cache_create={cc} — {reason}",
        vi: "  [PHÌNH] {harness} phiên={session} ngữ_cảnh={ctx} tạo_cache={cc} — {reason}"
    },
    "cli.agents.usage_mcp_tax_header" => {
        en: "== Per-Server Turn-1 MCP Context Tax ==",
        vi: "== Chi phí ngữ cảnh MCP Lượt 1 theo Server =="
    },
    "cli.agents.flight_terminate_note" => {
        en: " and terminate agent subtree",
        vi: " và kết thúc cây tiến trình tác tử"
    },
    "cli.agents.flight_rewind_prompt" => {
        en: "Rewind Agent Flight session '{session_id}' (restore checkpointed files{term_note})?",
        vi: "Tua lại phiên Agent Flight '{session_id}' (khôi phục tệp tại điểm lưu{term_note})?"
    },
    "cli.agents.flight_rewind_aborted" => {
        en: "agent flight rewind aborted by user",
        vi: "người dùng đã hủy tua lại Agent Flight"
    },
    "cli.agents.flight_sessions_header" => {
        en: "Agent Flight Recorder Sessions ({count})",
        vi: "Các phiên ghi hành trình Agent Flight ({count})"
    },
    "cli.agents.flight_sessions_empty" => {
        en: "(no recorded high-autonomy flight sessions)",
        vi: "(chưa có phiên tự chủ cao nào được ghi lại)"
    },
    "cli.agents.flight_col_session" => { en: "SESSION_ID", vi: "MÃ_PHIÊN" },
    "cli.agents.flight_col_pid" => { en: "PID", vi: "PID" },
    "cli.agents.flight_col_harness" => { en: "HARNESS", vi: "TRÌNH_CHẠY" },
    "cli.agents.flight_col_status" => { en: "STATUS", vi: "TRẠNG_THÁI" },
    "cli.agents.flight_col_files" => { en: "FILES", vi: "TỆP" },
    "cli.agents.flight_col_disk_wr" => { en: "DISK_WR", vi: "GHI_ĐĨA" },
    "cli.agents.flight_col_cwd" => { en: "CWD", vi: "THƯ_MỤC" },
    "cli.agents.flight_flags_line" => { en: "    flags: {flags}", vi: "    cờ: {flags}" },
    "cli.agents.flight_rewind_header" => {
        en: "Agent Flight Rewind (session: {session_id}, dry_run: {dry_run}, terminated_agent: {terminated})",
        vi: "Tua lại Agent Flight (phiên: {session_id}, chạy_thử: {dry_run}, đã_kết_thúc_tác_tử: {terminated})"
    },
    "cli.agents.flight_restored_files" => {
        en: "  Restored files: {count}",
        vi: "  Tệp đã khôi phục: {count}"
    },
    "cli.agents.flight_skipped_files" => {
        en: "  Skipped/blocked: {count}",
        vi: "  Đã bỏ qua/chặn: {count}"
    },
    "cli.agents.flight_blocked_line" => {
        en: "  ! blocked: {path}",
        vi: "  ! bị chặn: {path}"
    },
    "cli.agents.flight_note_line" => {
        en: "  note: {note}",
        vi: "  ghi chú: {note}"
    },
    "cli.agents.ingest_readonly_blocked" => {
        en: "agent telemetry ingest is disabled in read-only mode",
        vi: "thu nhận telemetry tác tử bị tắt ở chế độ chỉ đọc"
    },
    "cli.agents.ingest_listening" => {
        en: "Broomie Agent Telemetry Ingest listening on loopback http://{addr}",
        vi: "Broomie Agent Telemetry Ingest đang lắng nghe trên loopback http://{addr}"
    },
    "cli.agents.ingest_endpoints" => {
        en: "  Endpoints: POST /v1/traces (OTLP JSON), POST /v1/hooks (lifecycle hooks), GET /healthz",
        vi: "  Điểm cuối: POST /v1/traces (OTLP JSON), POST /v1/hooks (hook vòng đời), GET /healthz"
    },
    "cli.agents.sessions_header" => {
        en: "Ingested Agent Sessions ({sessions}) — {tokens} tokens, ${usd}, stuck-loop alerts: {alerts}",
        vi: "Phiên Agent đã thu nhận ({sessions}) — {tokens} token, ${usd}, cảnh báo kẹt vòng lặp: {alerts}"
    },
    "cli.agents.sessions_empty" => {
        en: "(no ingested agent telemetry sessions recorded yet)",
        vi: "(chưa có phiên telemetry agent nào được ghi nhận)"
    },
    "cli.agents.sessions_repo_header" => {
        en: "Per-Repo / Branch USD Attribution:",
        vi: "Phân bổ USD theo Repo / Nhánh:"
    },
    "cli.agents.sessions_alerts_header" => {
        en: "Active Stuck-Agent Loop Alerts:",
        vi: "Cảnh báo vòng lặp Agent bị kẹt:"
    },
    "cli.config.invalid_key" => {
        en: "invalid config key '{key}'",
        vi: "khóa cấu hình không hợp lệ '{key}'"
    },
    "cli.config.key_not_found" => {
        en: "configuration key '{key}' not found",
        vi: "không tìm thấy khóa cấu hình '{key}'"
    },
    "cli.config.err_runaway_cpu" => {
        en: "runaway_cpu_percent must be a positive finite number",
        vi: "runaway_cpu_percent phải là một số hữu hạn dương"
    },
    "cli.config.err_runaway_rss" => {
        en: "runaway_rss_mb must be >= 1",
        vi: "runaway_rss_mb phải >= 1"
    },
    "cli.config.err_radar_interval" => {
        en: "radar_interval_minutes must be >= 1",
        vi: "radar_interval_minutes phải >= 1"
    },
    "cli.config.err_ollama_endpoint" => {
        en: "explainer_ollama_endpoint must start with http:// or https://",
        vi: "explainer_ollama_endpoint phải bắt đầu bằng http:// hoặc https://"
    },
    "cli.config.err_empty_hook_id" => {
        en: "custom_disk_hooks entry has an empty id",
        vi: "mục custom_disk_hooks có id rỗng"
    },
    "cli.config.err_invalid_hook" => {
        en: "custom disk hook '{id}' invalid: {err}",
        vi: "hook ổ đĩa tùy chỉnh '{id}' không hợp lệ: {err}"
    },
    "cli.config.warn_thermal_range" => {
        en: "ddrescue_thermal_pause_celsius={c} is outside typical 20..=110°C operating range",
        vi: "ddrescue_thermal_pause_celsius={c} nằm ngoài dải hoạt động thông thường 20..=110°C"
    },
    "cli.config.err_whitelist_symlink" => {
        en: "whitelist file '{path}' must not be a symlink (skipped by SafetyGuard)",
        vi: "tệp danh sách trắng '{path}' không được là liên kết tượng trưng (bị SafetyGuard bỏ qua)"
    },
    "cli.config.err_whitelist_too_big" => {
        en: "whitelist file '{path}' exceeds 1 MiB safety limit",
        vi: "tệp danh sách trắng '{path}' vượt quá giới hạn an toàn 1 MiB"
    },
    "cli.config.show_header" => {
        en: "Broomie Configuration ({path})",
        vi: "Cấu hình Broomie ({path})"
    },
    "cli.config.invalid_render" => { en: "<invalid>", vi: "<không hợp lệ>" },
    "cli.config.secret_forbidden" => {
        en: "API keys and webhook tokens must not be passed via `broomie config set` arguments; use OS keychain or interactive settings",
        vi: "Không được truyền khóa API và token webhook qua tham số `broomie config set`; hãy dùng chuỗi khóa hệ điều hành hoặc cài đặt tương tác"
    },
    "cli.config.invalid_value" => {
        en: "invalid value for '{key}': {err}",
        vi: "giá trị không hợp lệ cho '{key}': {err}"
    },
    "cli.config.invalid_after_set" => {
        en: "invalid configuration after setting '{key}': {errors}",
        vi: "cấu hình không hợp lệ sau khi đặt '{key}': {errors}"
    },
    "cli.config.updated_line" => {
        en: "Configuration updated{mode_tag}: {key} -> {path}",
        vi: "Đã cập nhật cấu hình{mode_tag}: {key} -> {path}"
    },
    "cli.config.reset_prompt" => {
        en: "Reset configuration `{path}` to default settings?",
        vi: "Đặt lại cấu hình `{path}` về mặc định?"
    },
    "cli.config.reset_aborted" => {
        en: "config reset aborted by user",
        vi: "người dùng đã hủy đặt lại cấu hình"
    },
    "cli.config.reset_line" => {
        en: "Reset configuration{mode_tag} at {path}.",
        vi: "Đã đặt lại cấu hình{mode_tag} tại {path}."
    },
    "cli.config.warn_missing_file" => {
        en: "config file `{path}` does not exist yet (defaults active)",
        vi: "tệp cấu hình `{path}` chưa tồn tại (đang dùng mặc định)"
    },
    "cli.config.status_valid" => { en: "VALID", vi: "HỢP LỆ" },
    "cli.config.status_invalid" => { en: "INVALID", vi: "KHÔNG HỢP LỆ" },
    "cli.config.validate_header" => {
        en: "Config Validation ({path}): {status}",
        vi: "Kiểm tra cấu hình ({path}): {status}"
    },
    "cli.config.validate_warn" => { en: "  WARN:  {msg}", vi: "  CẢNH BÁO: {msg}" },
    "cli.config.validate_err" => { en: "  ERROR: {msg}", vi: "  LỖI:      {msg}" },
    "cli.config.validate_failed" => {
        en: "configuration validation failed with {errors}",
        vi: "kiểm tra cấu hình thất bại với {errors}"
    },
    "cli.config.wl_refuse_symlink" => {
        en: "refusing to read/modify symlinked whitelist file '{path}'",
        vi: "từ chối đọc/sửa tệp danh sách trắng là liên kết tượng trưng '{path}'"
    },
    "cli.config.wl_not_regular" => {
        en: "whitelist path '{path}' is not a regular file",
        vi: "đường dẫn danh sách trắng '{path}' không phải tệp thông thường"
    },
    "cli.config.wl_exceeds_limit" => {
        en: "whitelist file '{path}' exceeds 1 MiB limit",
        vi: "tệp danh sách trắng '{path}' vượt quá giới hạn 1 MiB"
    },
    "cli.config.wl_refuse_overwrite" => {
        en: "refusing to overwrite symlinked whitelist file '{path}'",
        vi: "từ chối ghi đè tệp danh sách trắng là liên kết tượng trưng '{path}'"
    },
    "cli.config.wl_invalid_path" => {
        en: "invalid whitelist path",
        vi: "đường dẫn danh sách trắng không hợp lệ"
    },
    "cli.config.wl_list_header" => {
        en: "Whitelist ({path}): {paths}, {domains}, {excludes}",
        vi: "Danh sách trắng ({path}): {paths}, {domains}, {excludes}"
    },
    "cli.config.wl_tag_path" => { en: "[path]", vi: "[đường dẫn]" },
    "cli.config.wl_tag_domain" => { en: "[domain]", vi: "[tên miền]" },
    "cli.config.wl_tag_exclude" => { en: "[exclude]", vi: "[loại trừ]" },
    "cli.config.wl_invalid_entry" => {
        en: "whitelist entry must be a single non-empty line",
        vi: "mục danh sách trắng phải là một dòng duy nhất không rỗng"
    },
    "cli.config.wl_added" => { en: "added", vi: "đã thêm" },
    "cli.config.wl_already_present" => { en: "already present", vi: "đã tồn tại" },
    "cli.config.wl_domain_add_line" => {
        en: "Domain whitelist{mode_tag}: {entry} ({status})",
        vi: "Danh sách trắng tên miền{mode_tag}: {entry} ({status})"
    },
    "cli.config.wl_path_add_line" => {
        en: "Path whitelist{mode_tag}: {entry} ({status})",
        vi: "Danh sách trắng đường dẫn{mode_tag}: {entry} ({status})"
    },
    "cli.config.wl_domain_not_found" => {
        en: "domain whitelist entry '{entry}' not found",
        vi: "không tìm thấy mục tên miền trong danh sách trắng '{entry}'"
    },
    "cli.config.wl_domain_removed_line" => {
        en: "Removed domain whitelist entry{mode_tag} '{entry}'.",
        vi: "Đã gỡ mục tên miền khỏi danh sách trắng{mode_tag} '{entry}'."
    },
    "cli.config.wl_path_not_found" => {
        en: "path whitelist entry '{entry}' not found",
        vi: "không tìm thấy mục đường dẫn trong danh sách trắng '{entry}'"
    },
    "cli.config.wl_path_removed_line" => {
        en: "Removed path whitelist entry{mode_tag} '{entry}'.",
        vi: "Đã gỡ mục đường dẫn khỏi danh sách trắng{mode_tag} '{entry}'."
    },
    "cli.config.wl_clear_domains_prompt" => {
        en: "Clear all whitelist domains?",
        vi: "Xóa toàn bộ tên miền trong danh sách trắng?"
    },
    "cli.config.wl_clear_paths_prompt" => {
        en: "Clear all whitelist paths?",
        vi: "Xóa toàn bộ đường dẫn trong danh sách trắng?"
    },
    "cli.config.wl_clear_aborted" => {
        en: "whitelist clear aborted by user",
        vi: "người dùng đã hủy xóa danh sách trắng"
    },
    "cli.config.wl_domain_cleared_line" => {
        en: "Cleared domain whitelist{mode_tag}.",
        vi: "Đã xóa sạch danh sách trắng tên miền{mode_tag}."
    },
    "cli.config.wl_path_cleared_line" => {
        en: "Cleared path whitelist{mode_tag}.",
        vi: "Đã xóa sạch danh sách trắng đường dẫn{mode_tag}."
    },
    "cli.daemon.detach_requires_daemon" => {
        en: "--detach requires the background daemon (remove --standalone / BROOMIE_NO_DAEMON)",
        vi: "--detach yêu cầu tiến trình nền (bỏ --standalone / BROOMIE_NO_DAEMON)"
    },
    "cli.daemon.idle_disabled" => { en: "disabled", vi: "tắt" },
    "cli.daemon.idle_disabled_persistent" => {
        en: "disabled (persistent)",
        vi: "tắt (liên tục)"
    },
    "cli.daemon.idle_persistent_desc" => {
        en: "persistent (no idle exit)",
        vi: "liên tục (không tự thoát khi rảnh)"
    },
    "cli.daemon.mismatch_no_idle_exit" => {
        en: "--no-idle-exit requested, but running daemon has idle timeout {running}",
        vi: "đã yêu cầu --no-idle-exit, nhưng tiến trình nền đang chạy có thời gian chờ rảnh {running}"
    },
    "cli.daemon.mismatch_idle_timeout" => {
        en: "--idle-timeout {req} ({req_desc}) requested, but running daemon is {running}",
        vi: "đã yêu cầu --idle-timeout {req} ({req_desc}), nhưng tiến trình nền đang chạy ở chế độ {running}"
    },
    "cli.daemon.mismatch_sentinel" => {
        en: "--embed-sentinel requested, but running daemon does not have sentinel embedded",
        vi: "đã yêu cầu --embed-sentinel, nhưng tiến trình nền đang chạy chưa nhúng sentinel"
    },
    "cli.daemon.warn_already_running" => {
        en: "Warning: connected to already-running daemon (pid {pid}); requested flags differ and were not applied: {mismatches}. Restart the daemon (`broomie daemon stop && broomie daemon start ...`) to apply new flags.",
        vi: "Cảnh báo: đã kết nối tới tiến trình nền đang chạy (pid {pid}); các cờ yêu cầu khác biệt và chưa được áp dụng: {mismatches}. Khởi động lại tiến trình nền (`broomie daemon stop && broomie daemon start ...`) để áp dụng cờ mới."
    },
    "cli.daemon.not_running" => {
        en: "Broomie daemon is not running.",
        vi: "Tiến trình nền Broomie hiện không chạy."
    },
    "cli.daemon.not_running_socket" => {
        en: "Broomie daemon is not running (socket: {socket})",
        vi: "Tiến trình nền Broomie hiện không chạy (socket: {socket})"
    },
    "cli.daemon.socket_line" => { en: "  Socket: {socket}", vi: "  Socket: {socket}" },
    "cli.daemon.job_not_found" => {
        en: "Background job '{job_id}' was not running or does not exist.",
        vi: "Tác vụ nền '{job_id}' hiện không chạy hoặc không tồn tại."
    },
    "cli.daemon.job_not_found_err" => {
        en: "background job '{job_id}' was not running or does not exist",
        vi: "tác vụ nền '{job_id}' hiện không chạy hoặc không tồn tại"
    },
    "cli.daemon.cancel_requested" => {
        en: "Cancellation requested for background job '{job_id}'.",
        vi: "Đã gửi yêu cầu hủy tác vụ nền '{job_id}'."
    },
    "cli.daemon.attaching" => {
        en: "Attaching to background job '{job_id}' (press Ctrl+C to detach without cancelling)...",
        vi: "Đang gắn vào tác vụ nền '{job_id}' (nhấn Ctrl+C để tách ra mà không hủy)..."
    },
    "cli.daemon.job_finished" => {
        en: "Job '{job_id}' ({label}) finished: {state} ({events})",
        vi: "Tác vụ '{job_id}' ({label}) đã kết thúc: {state} ({events})"
    },
    "cli.daemon.error_line" => { en: "  Error: {err}", vi: "  Lỗi:   {err}" },
    "cli.daemon.detached" => {
        en: "\nDetached from job '{job_id}' (still running in background).",
        vi: "\nĐã tách khỏi tác vụ '{job_id}' (vẫn tiếp tục chạy ngầm)."
    },
    "cli.daemon.ev_progress" => {
        en: "  [progress] {module}: {files}, {bytes}",
        vi: "  [tiến độ] {module}: {files}, {bytes}"
    },
    "cli.daemon.ev_scan_summary" => {
        en: "  [summary] Cleaner scan ({profile}): {items}, {total} total ({selected} selected) in {ms}ms",
        vi: "  [tóm tắt] Quét dọn dẹp ({profile}): {items}, tổng {total} ({selected} đã chọn) trong {ms}ms"
    },
    "cli.daemon.ev_disk_tree" => {
        en: "  [summary] Disk tree '{path}': {bytes} ({files}, {dirs})",
        vi: "  [tóm tắt] Cây đĩa '{path}': {bytes} ({files}, {dirs})"
    },
    "cli.daemon.ev_large_old" => {
        en: "  [summary] Large/old files: {matches}",
        vi: "  [tóm tắt] Tệp lớn/cũ: {matches}"
    },
    "cli.daemon.ev_duplicates" => {
        en: "  [summary] Duplicates: {groups}, {wasted} wasted across {files}; {dirs}, {symlinks}",
        vi: "  [tóm tắt] Tệp trùng: {groups}, lãng phí {wasted} trên {files}; {dirs}, {symlinks}"
    },
    "cli.daemon.ev_media_dups" => {
        en: "  [summary] Media duplicates: {groups}, {wasted} wasted (images: {images}, audio: {audio}, video: {video})",
        vi: "  [tóm tắt] Đa phương tiện trùng: {groups}, lãng phí {wasted} (ảnh: {images}, âm thanh: {audio}, video: {video})"
    },
    "cli.daemon.ev_broken" => {
        en: "  [summary] Broken/mismatched files: scanned {scanned}, broken {broken}, mismatched {mismatched}",
        vi: "  [tóm tắt] Tệp hỏng/sai phần mở rộng: đã quét {scanned}, hỏng {broken}, sai đuôi {mismatched}"
    },
    "cli.daemon.ev_error" => { en: "  [error] {msg}", vi: "  [lỗi] {msg}" },
    "cli.daemon.ev_other" => { en: "  [event] {ev}", vi: "  [sự kiện] {ev}" },
    "cli.daemon.state_running" => { en: "running", vi: "đang chạy" },
    "cli.daemon.state_completed" => { en: "completed", vi: "hoàn tất" },
    "cli.daemon.state_failed" => { en: "failed", vi: "thất bại" },
    "cli.daemon.state_cancelled" => { en: "cancelled", vi: "đã hủy" },
    "cli.daemon.job_submitted" => {
        en: "Detached background job submitted",
        vi: "Đã gửi tác vụ nền chạy tách rời"
    },
    "cli.daemon.job_id_field" => { en: "  Job ID:  {id}", vi: "  Mã tác vụ:  {id}" },
    "cli.daemon.job_label_field" => { en: "  Label:   {label}", vi: "  Nhãn:       {label}" },
    "cli.daemon.job_state_field" => { en: "  State:   {state}", vi: "  Trạng thái: {state}" },
    "cli.daemon.follow_hint" => {
        en: "Follow progress or inspect status:",
        vi: "Theo dõi tiến độ hoặc kiểm tra trạng thái:"
    },
    "cli.daemon.status_running_header" => {
        en: "Broomie Daemon Status (running)",
        vi: "Trạng thái tiến trình nền Broomie (đang chạy)"
    },
    "cli.daemon.status_pid" => { en: "  PID:             {pid}", vi: "  PID:             {pid}" },
    "cli.daemon.status_version" => {
        en: "  Version:         {ver} (protocol v{proto})",
        vi: "  Phiên bản:       {ver} (giao thức v{proto})"
    },
    "cli.daemon.status_build_id" => {
        en: "  Build ID:        {build_id}",
        vi: "  Mã bản dựng:     {build_id}"
    },
    "cli.daemon.status_uptime" => {
        en: "  Uptime:          {uptime}",
        vi: "  Thời gian chạy:  {uptime}"
    },
    "cli.daemon.status_clients" => {
        en: "  Clients:         {clients}",
        vi: "  Máy khách:       {clients}"
    },
    "cli.daemon.status_active_work" => {
        en: "  Active Work:     {cmds}, {jobs} ({total} total retained)",
        vi: "  Đang xử lý:      {cmds}, {jobs} (giữ lại tổng {total})"
    },
    "cli.daemon.status_idle" => { en: "  Idle Timeout:    {desc}", vi: "  Chờ rảnh:        {desc}" },
    "cli.daemon.warm_ready" => { en: "ready", vi: "sẵn sàng" },
    "cli.daemon.warm_warming" => { en: "warming", vi: "đang khởi tạo" },
    "cli.daemon.status_warm" => {
        en: "  Warm Telemetry:  {state}",
        vi: "  Đo lường nóng:   {state}"
    },
    "cli.daemon.sentinel_embedded" => { en: "embedded", vi: "đã nhúng" },
    "cli.daemon.sentinel_not_embedded" => { en: "not embedded", vi: "chưa nhúng" },
    "cli.daemon.status_sentinel" => {
        en: "  Sentinel:        {state}",
        vi: "  Sentinel:        {state}"
    },
    "cli.daemon.status_socket" => {
        en: "  Socket:          {socket}",
        vi: "  Socket:          {socket}"
    },
    "cli.daemon.no_jobs" => { en: "No background jobs.", vi: "Không có tác vụ nền nào." },
    "cli.daemon.col_job_id" => { en: "JOB ID", vi: "MÃ TÁC VỤ" },
    "cli.daemon.col_state" => { en: "STATE", vi: "TRẠNG THÁI" },
    "cli.daemon.col_events" => { en: "EVENTS", vi: "SỰ KIỆN" },
    "cli.daemon.col_started" => { en: "STARTED AT", vi: "BẮT ĐẦU LÚC" },
    "cli.daemon.col_label" => { en: "LABEL", vi: "NHÃN" },
    "cli.daemon.jobs_error_line" => {
        en: "            Error: {err}",
        vi: "            Lỗi:   {err}"
    },
    "cli.daemon.stopped_line" => {
        en: "Broomie daemon stopped ({reason}).",
        vi: "Đã dừng tiến trình nền Broomie ({reason})."
    },
    "cli.daemon.stop_refused" => {
        en: "daemon refused shutdown: {reason} (use --force to stop anyway)",
        vi: "tiến trình nền từ chối tắt: {reason} (dùng --force để vẫn dừng)"
    },
    "cli.dev.models_header" => {
        en: "Local AI/LLM Models ({models}, total: {total}, orphans: {orphans} [{orphan_bytes}], duplicate reclaimable: {dup_bytes})",
        vi: "Mô hình AI/LLM cục bộ ({models}, tổng: {total}, mồ côi: {orphans} [{orphan_bytes}], trùng có thể thu hồi: {dup_bytes})"
    },
    "cli.dev.models_empty" => {
        en: "(no local AI models or blobs detected)",
        vi: "(không phát hiện mô hình hoặc blob AI cục bộ nào)"
    },
    "cli.dev.col_runtime" => { en: "RUNTIME", vi: "NỀN TẢNG" },
    "cli.dev.col_model" => { en: "MODEL", vi: "MÔ HÌNH" },
    "cli.dev.col_quant" => { en: "QUANT", vi: "LƯỢNG TỬ" },
    "cli.dev.col_size" => { en: "SIZE", vi: "DUNG LƯỢNG" },
    "cli.dev.col_path" => { en: "PATH", vi: "ĐƯỜNG DẪN" },
    "cli.dev.col_blob" => { en: "BLOB", vi: "BLOB" },
    "cli.dev.orphan_blobs_header" => {
        en: "== Orphaned Model Blobs ({count}, {bytes}) ==",
        vi: "== Blob mô hình mồ côi ({count}, {bytes}) =="
    },
    "cli.dev.dup_clusters_header" => {
        en: "== Cross-Runtime Duplicate Clusters ({count}, reclaimable: {bytes}) ==",
        vi: "== Cụm trùng lặp liên nền tảng ({count}, có thể thu hồi: {bytes}) =="
    },
    "cli.dev.dup_cluster_line" => {
        en: "  Cluster {key} ({copies}, {each} each, reclaimable: {reclaimable})",
        vi: "  Cụm {key} ({copies}, mỗi bản {each}, có thể thu hồi: {reclaimable})"
    },
    "cli.dev.agent_storage_clean_prompt" => {
        en: "Proceed to clean/vacuum AI coding agent storage: {items} ({bytes})?",
        vi: "Tiếp tục dọn/thu gọn lưu trữ tác tử lập trình AI: {items} ({bytes})?"
    },
    "cli.dev.agent_storage_aborted" => {
        en: "agent-storage clean aborted by user",
        vi: "người dùng đã hủy dọn lưu trữ tác tử"
    },
    "cli.dev.agent_storage_header" => {
        en: "AI Coding Agent Storage ({entries}, total: {total})",
        vi: "Lưu trữ tác tử lập trình AI ({entries}, tổng: {total})"
    },
    "cli.dev.agent_storage_empty" => {
        en: "(no AI coding agent storage artifacts detected)",
        vi: "(không phát hiện dữ liệu lưu trữ tác tử lập trình AI nào)"
    },
    "cli.dev.col_agent" => { en: "AGENT", vi: "TÁC TỬ" },
    "cli.dev.col_kind" => { en: "KIND", vi: "LOẠI" },
    "cli.dev.col_age" => { en: "AGE", vi: "TUỔI" },
    "cli.dev.col_safe_action" => { en: "SAFE ACTION", vi: "HÀNH ĐỘNG AN TOÀN" },
    "cli.dev.advisories_header" => { en: "== Advisories ==", vi: "== Khuyến nghị ==" },
    "cli.dev.git_optimize_prompt" => {
        en: "Optimize {repos} using {preset} preset?",
        vi: "Tối ưu hóa {repos} với cấu hình mẫu {preset}?"
    },
    "cli.dev.git_optimize_aborted" => {
        en: "git optimize aborted by user",
        vi: "người dùng đã hủy tối ưu hóa Git"
    },
    "cli.dev.git_opt_header" => {
        en: "Git Repository Optimization{mode_tag}: attempted={attempted}, succeeded={succeeded}, skipped={skipped}, failed={failed}, before={before}, after={after}, reclaimed={reclaimed}",
        vi: "Tối ưu hóa kho lưu trữ Git{mode_tag}: đã thử={attempted}, thành công={succeeded}, bỏ qua={skipped}, thất bại={failed}, trước={before}, sau={after}, thu hồi={reclaimed}"
    },
    "cli.dev.git_opt_skipped" => { en: "skipped: {reason}", vi: "đã bỏ qua: {reason}" },
    "cli.dev.git_opt_failed" => { en: "failed: {err}", vi: "thất bại: {err}" },
    "cli.dev.git_opt_reclaimed" => { en: "reclaimed {bytes}", vi: "đã thu hồi {bytes}" },
    "cli.dev.git_opt_unchanged" => { en: "unchanged", vi: "không đổi" },
    "cli.dev.git_hygiene_header" => {
        en: "Git Repository & Worktree Hygiene (repos: {repos}, bloated .git: {bloated}, worktrees: {worktrees}, orphaned worktrees: {orphans})",
        vi: "Vệ sinh kho lưu trữ & worktree Git (kho: {repos}, .git phình to: {bloated}, worktree: {worktrees}, worktree mồ côi: {orphans})"
    },
    "cli.dev.git_hygiene_empty" => {
        en: "(no bloated repositories or worktrees detected)",
        vi: "(không phát hiện kho lưu trữ hay worktree phình to nào)"
    },
    "cli.dev.worktrees_header" => {
        en: "== Git Worktrees ({count}) ==",
        vi: "== Git Worktree ({count}) =="
    },
    "cli.dev.col_status" => { en: "STATUS", vi: "TRẠNG THÁI" },
    "cli.dev.col_name" => { en: "NAME", vi: "TÊN" },
    "cli.dev.col_branch" => { en: "BRANCH", vi: "NHÁNH" },
    "cli.dev.col_wt_path" => { en: "WORKTREE PATH", vi: "ĐƯỜNG DẪN WORKTREE" },
    "cli.dev.wt_orphaned" => { en: "ORPHANED", vi: "MỒ CÔI" },
    "cli.dev.wt_prunable" => { en: "PRUNABLE", vi: "CẮT TỈA ĐƯỢC" },
    "cli.dev.wt_active" => { en: "active", vi: "đang dùng" },
    "cli.dev.wt_stale_agent" => { en: " [stale-agent]", vi: " [tác-tử-cũ]" },
    "cli.dev.repos_header" => {
        en: "== Git Repositories ({count}) ==",
        vi: "== Kho lưu trữ Git ({count}) =="
    },
    "cli.dev.col_state" => { en: "STATE", vi: "TRẠNG THÁI" },
    "cli.dev.col_objects" => { en: "OBJECTS", vi: "ĐỐI TƯỢNG" },
    "cli.dev.col_loose" => { en: "LOOSE", vi: "RỜI" },
    "cli.dev.col_repo_root" => { en: "REPO ROOT", vi: "GỐC KHO LƯU TRỮ" },
    "cli.dev.repo_dirty" => { en: "dirty", vi: "chưa sạch" },
    "cli.dev.repo_clean" => { en: "clean", vi: "sạch" },
    "cli.dev.infra_header" => {
        en: "Developer Infrastructure Inventory",
        vi: "Kiểm kê hạ tầng lập trình viên"
    },
    "cli.dev.xcode_header" => {
        en: "== Xcode & CoreSimulator (total: {total}, reclaimable: {reclaimable}, unavailable sims: {sims}, runtime DMGs: {dmgs}) ==",
        vi: "== Xcode & CoreSimulator (tổng: {total}, có thể thu hồi: {reclaimable}, mô phỏng không khả dụng: {sims}, DMG nền tảng: {dmgs}) =="
    },
    "cli.dev.xcode_empty" => {
        en: "(no Xcode artifacts detected)",
        vi: "(không phát hiện dữ liệu thừa Xcode)"
    },
    "cli.dev.android_header" => {
        en: "== Android SDK / NDK / AVD / Gradle (total: {total}, NDK count: {ndks}, AVD count: {avds}, Gradle dists: {gradle}) ==",
        vi: "== Android SDK / NDK / AVD / Gradle (tổng: {total}, số NDK: {ndks}, số AVD: {avds}, gói Gradle: {gradle}) =="
    },
    "cli.dev.android_empty" => {
        en: "(no Android/Gradle artifacts detected)",
        vi: "(không phát hiện dữ liệu thừa Android/Gradle)"
    },
    "cli.dev.toolchains_header" => {
        en: "== Toolchains & Hardlink CAS (apparent: {apparent}, dedup: {dedup}, hardlink saved: {saved}) ==",
        vi: "== Bộ công cụ & Hardlink CAS (biểu kiến: {apparent}, khử trùng: {dedup}, tiết kiệm hardlink: {saved}) =="
    },
    "cli.dev.toolchains_empty" => {
        en: "(no toolchain stores detected)",
        vi: "(không phát hiện kho bộ công cụ nào)"
    },
    "cli.dev.col_store" => { en: "STORE", vi: "KHO" },
    "cli.dev.col_apparent" => { en: "APPARENT", vi: "BIỂU KIẾN" },
    "cli.dev.col_dedup" => { en: "DEDUP", vi: "KHỬ TRÙNG" },
    "cli.dev.col_saved" => { en: "SAVED", vi: "TIẾT KIỆM" },
    "cli.dev.col_cas" => { en: "CAS", vi: "CAS" },
    "cli.dev.containers_header" => {
        en: "== Containers (runtime: {runtime}, total reclaimable: {reclaimable}) ==",
        vi: "== Container (nền tảng: {runtime}, tổng có thể thu hồi: {reclaimable}) =="
    },
    "cli.dev.containers_breakdown" => {
        en: "  Images: {images} | Containers: {containers} | Volumes: {volumes} | BuildKit: {buildkit} | Inactive builders: {builders}",
        vi: "  Image: {images} | Container: {containers} | Volume: {volumes} | BuildKit: {buildkit} | Trình dựng rảnh: {builders}"
    },
    "cli.dev.note_line" => { en: "  Note: {note}", vi: "  Ghi chú: {note}" },
    "cli.dev.vm_header" => {
        en: "== VM Virtual Disks (apparent: {apparent}, physical: {physical}) ==",
        vi: "== Đĩa ảo VM (biểu kiến: {apparent}, vật lý: {physical}) =="
    },
    "cli.dev.vm_empty" => {
        en: "(no VM virtual disk images detected)",
        vi: "(không phát hiện tệp đĩa ảo VM nào)"
    },
    "cli.dev.vm_disk_line" => {
        en: "  [{runtime}] {label} apparent={apparent} physical={physical} reclaimable~={reclaimable}",
        vi: "  [{runtime}] {label} biểu_kiến={apparent} vật_lý={physical} có_thể_thu_hồi~={reclaimable}"
    },
    "cli.dev.vm_path_line" => { en: "    Path: {path}", vi: "    Đường dẫn: {path}" },
    "cli.dev.vm_compaction_line" => {
        en: "    Compaction ({tool}, shutdown_required={shutdown}): {note}",
        vi: "    Nén lại ({tool}, cần_tắt={shutdown}): {note}"
    },
    "cli.dev.advisory_line" => { en: "  Advisory: {adv}", vi: "  Khuyến nghị: {adv}" },
    "cli.dev.dedupe_scope_discovered" => {
        en: "discovered Git repositories",
        vi: "các kho lưu trữ Git đã phát hiện"
    },
    "cli.dev.dedupe_prompt" => {
        en: "CoW-reflink deduplicate identical node_modules/.venv/target files across sibling worktrees in {scope}?",
        vi: "Khử trùng bằng CoW-reflink các tệp node_modules/.venv/target giống hệt nhau giữa các worktree cùng kho trong {scope}?"
    },
    "cli.dev.dedupe_aborted" => {
        en: "worktree-dedupe aborted by user",
        vi: "người dùng đã hủy khử trùng worktree"
    },
    "cli.dev.dedupe_header" => {
        en: "Worktree CoW Reflink Deduplication (dry_run: {dry_run}, worktrees_scanned: {scanned}, deduped_files: {deduped}, already_shared: {shared}, unsupported: {unsupported}, failed: {failed}, reclaimed: {reclaimed})",
        vi: "Khử trùng CoW Reflink Worktree (chạy_thử: {dry_run}, worktree_đã_quét: {scanned}, tệp_khử_trùng: {deduped}, đã_chia_sẻ: {shared}, không_hỗ_trợ: {unsupported}, thất_bại: {failed}, đã_thu_hồi: {reclaimed})"
    },
    "cli.dev.dedupe_repo_line" => {
        en: "  Repo: {repo} (worktrees: {inspected}, eligible: {eligible}, deduped: {deduped}, reclaimed: {reclaimed})",
        vi: "  Kho: {repo} (worktree: {inspected}, hợp_lệ: {eligible}, khử_trùng: {deduped}, thu_hồi: {reclaimed})"
    },
    "cli.dev.dedupe_skipped_wt" => {
        en: "    skipped {path}: {reason}",
        vi: "    đã bỏ qua {path}: {reason}"
    },
    "cli.dev.dedupe_skipped_top" => {
        en: "  skipped {path}: {reason}",
        vi: "  đã bỏ qua {path}: {reason}"
    },
    "cli.dev.dedupe_warning" => { en: "  warning: {warn}", vi: "  cảnh báo: {warn}" },
    "cli.dev.wt_create_failed" => {
        en: "worktree creation failed",
        vi: "tạo worktree thất bại"
    },
    "cli.dev.wt_create_header" => {
        en: "Agent Git Worktree Create (succeeded: {succeeded}, branch: {branch})",
        vi: "Tạo Git Worktree cho tác tử (thành công: {succeeded}, nhánh: {branch})"
    },
    "cli.dev.wt_create_repo" => { en: "  Repo:        {repo}", vi: "  Kho:         {repo}" },
    "cli.dev.wt_create_target" => { en: "  Target:      {target}", vi: "  Đích:        {target}" },
    "cli.dev.wt_create_cow" => {
        en: "  CoW seeded:  {files}, {bytes}",
        vi: "  Gieo CoW:    {files}, {bytes}"
    },
    "cli.dev.wt_create_err" => { en: "  Error:       {err}", vi: "  Lỗi:         {err}" },
    "cli.dev.wt_prune_prompt" => {
        en: "Prune {worktrees} ({bytes})?",
        vi: "Cắt tỉa {worktrees} ({bytes})?"
    },
    "cli.dev.wt_prune_aborted" => {
        en: "worktree-prune aborted by user",
        vi: "người dùng đã hủy cắt tỉa worktree"
    },
    "cli.dev.wt_prune_header" => {
        en: "Agent Git Worktree Prune (repo: {repo}, dry_run: {dry_run}, prunable: {prunable}, protected: {protected}, reclaimable: {reclaimable})",
        vi: "Cắt tỉa Git Worktree tác tử (kho: {repo}, chạy_thử: {dry_run}, cắt_được: {prunable}, được_bảo_vệ: {protected}, thu_hồi: {reclaimable})"
    },
    "cli.dev.wt_tag_prune" => { en: "[PRUNE]", vi: "[CẮT]" },
    "cli.dev.wt_tag_keep" => { en: "[KEEP]", vi: "[GIỮ]" },
    "cli.dev.wt_eligible" => { en: "eligible", vi: "đủ điều kiện" },
    "cli.dev.kind_cursor" => { en: "CursorStateDb", vi: "CSDL trạng thái Cursor" },
    "cli.dev.kind_claude_transcripts" => { en: "ClaudeTranscripts", vi: "Nhật ký hội thoại Claude" },
    "cli.dev.kind_claude_history" => { en: "ClaudeFileHistory", vi: "Lịch sử tệp Claude" },
    "cli.dev.kind_cline" => { en: "ClineCheckpoints", vi: "Điểm lưu Cline" },
    "cli.dev.kind_roo" => { en: "RooCheckpoints", vi: "Điểm lưu Roo" },
    "cli.dev.kind_codex" => { en: "CodexLogs", vi: "Nhật ký Codex" },
    "cli.dev.kind_aider" => { en: "AiderCache", vi: "Bộ đệm Aider" },
    "cli.dev.kind_other" => { en: "Other", vi: "Khác" },
    "cli.dev.preset_safe" => { en: "StandardSafe", vi: "An toàn chuẩn" },
    "cli.dev.preset_deep" => { en: "DeepRepack", vi: "Đóng gói sâu" },
    "cli.dev.preset_lfs" => { en: "LfsPrune", vi: "Dọn Git LFS" },
    "cli.dev.age_days_compact" => { en: "{days}d", vi: "{days}n" },
    "cli.scan.heading_summary" => { en: "Scan Summary", vi: "Tóm tắt quét" },
    "cli.scan.heading_dev" => { en: "Developer Cache Scan", vi: "Quét bộ nhớ đệm lập trình" },
    "cli.scan.heading_installers" => { en: "Installer Packages Scan", vi: "Quét gói cài đặt" },
    "cli.scan.profile_quick" => { en: "Quick", vi: "Nhanh" },
    "cli.scan.profile_dev" => { en: "Dev", vi: "Lập trình" },
    "cli.scan.profile_deep" => { en: "Deep", vi: "Sâu" },
    "cli.scan.plan_header" => {
        en: "Verified Cleanup Plan (v{ver}, profile: {profile}, mode: {mode}, {items}, total: {total}, selected: {selected})",
        vi: "Kế hoạch dọn dẹp đã xác minh (v{ver}, hồ sơ: {profile}, chế độ: {mode}, {items}, tổng: {total}, đã chọn: {selected})"
    },
    "cli.scan.plan_empty" => {
        en: "(no reclaimable items in plan)",
        vi: "(không có mục nào thu hồi được trong kế hoạch)"
    },
    "cli.scan.col_sel" => { en: "SEL", vi: "CHỌN" },
    "cli.scan.col_id" => { en: "ID", vi: "MÃ" },
    "cli.scan.col_category" => { en: "CATEGORY", vi: "DANH MỤC" },
    "cli.scan.col_risk" => { en: "RISK", vi: "RỦI RO" },
    "cli.scan.col_size" => { en: "SIZE", vi: "DUNG LƯỢNG" },
    "cli.scan.col_status" => { en: "STATUS", vi: "TRẠNG THÁI" },
    "cli.scan.col_path" => { en: "PATH", vi: "ĐƯỜNG DẪN" },
    "cli.scan.col_outcome" => { en: "OUTCOME", vi: "KẾT QUẢ" },
    "cli.scan.err_conflicting_paths_from" => {
        en: "--paths-from cannot be combined with --apply-plan or --external",
        vi: "--paths-from không thể dùng chung với --apply-plan hoặc --external"
    },
    "cli.scan.err_conflicting_stdin" => {
        en: "--paths-from - and --password-stdin cannot both consume stdin",
        vi: "--paths-from - và --password-stdin không thể cùng đọc stdin"
    },
    "cli.scan.err_only_empty" => {
        en: "--only requires at least one non-empty item or cleaner ID",
        vi: "--only yêu cầu ít nhất một mã mục hoặc mã trình dọn không rỗng"
    },
    "cli.scan.emitted_script" => {
        en: "Emitted auditable cleanup script (no deletions executed): {path} ({actions}, format: {format})",
        vi: "Đã xuất kịch bản dọn dẹp kiểm chứng được (chưa xóa gì): {path} ({actions}, định dạng: {format})"
    },
    "cli.scan.includes_admin" => {
        en: " (includes {items})",
        vi: " (bao gồm {items})"
    },
    "cli.scan.trash_elev_suffix" => {
        en: " (Elevated system items cannot move to Trash and will be permanently removed.)",
        vi: " (Các mục hệ thống đặc quyền không thể chuyển vào Thùng rác và sẽ bị xóa vĩnh viễn.)"
    },
    "cli.scan.clean_confirm_prompt" => {
        en: "Proceed to clean {items} ({bytes}){elev} using {mode} mode?{trash_elev}",
        vi: "Tiếp tục dọn {items} ({bytes}){elev} bằng chế độ {mode}?{trash_elev}"
    },
    "cli.scan.clean_aborted" => {
        en: "clean aborted by user",
        vi: "người dùng đã hủy dọn dẹp"
    },
    "cli.scan.native_notice" => {
        en: "Requesting administrator privileges via system prompt for {items}...",
        vi: "Đang yêu cầu quyền quản trị qua hộp thoại hệ thống cho {items}..."
    },
    "cli.scan.sudo_prompt" => {
        en: "[sudo] Admin password for cleaning {items}: ",
        vi: "[sudo] Mật khẩu quản trị để dọn {items}: "
    },
    "cli.scan.elevate_requires_tty" => {
        en: "--elevate requires an interactive terminal or --password-stdin",
        vi: "--elevate yêu cầu terminal tương tác hoặc --password-stdin"
    },
    "cli.scan.dev_clean_prompt" => {
        en: "Move selected developer cache ({items}, {bytes}) to Trash?",
        vi: "Chuyển bộ nhớ đệm lập trình đã chọn ({items}, {bytes}) vào Thùng rác?"
    },
    "cli.scan.dev_clean_aborted" => {
        en: "dev clean aborted by user",
        vi: "người dùng đã hủy dọn bộ nhớ đệm lập trình"
    },
    "cli.scan.installers_clean_prompt" => {
        en: "Move {items} ({bytes}) to Trash?",
        vi: "Chuyển {items} ({bytes}) vào Thùng rác?"
    },
    "cli.scan.installers_clean_aborted" => {
        en: "installers clean aborted by user",
        vi: "người dùng đã hủy dọn gói cài đặt"
    },
    "cli.scan.clean_failed_all" => {
        en: "clean failed for all {items} (session: {session})",
        vi: "dọn dẹp thất bại cho toàn bộ {items} (phiên: {session})"
    },
    "cli.scan.badge_stale" => { en: "Stale {days}d", vi: "Cũ {days}n" },
    "cli.scan.badge_recent" => { en: "Recent {days}d", vi: "Mới {days}n" },
    "cli.scan.badge_active" => { en: "Active pids={pids}", vi: "Đang chạy pid={pids}" },
    "cli.scan.badge_running" => { en: "Running pids={pids}", vi: "Chạy pid={pids}" },
    "cli.scan.badge_elevated" => { en: "Elevated", vi: "Đặc quyền" },
    "cli.scan.scan_header" => {
        en: "{heading} (profile: {profile}, {items}, total: {total}, selected: {selected}, duration: {ms}ms)",
        vi: "{heading} (hồ sơ: {profile}, {items}, tổng: {total}, đã chọn: {selected}, thời lượng: {ms}ms)"
    },
    "cli.scan.scan_empty" => {
        en: "(no reclaimable items found)",
        vi: "(không tìm thấy mục nào có thể thu hồi)"
    },
    "cli.scan.clean_summary_header" => {
        en: "Clean Summary (session: {session}, mode: {mode}, freed: {freed}, succeeded: {succeeded}, skipped: {skipped}, failed: {failed})",
        vi: "Tóm tắt dọn dẹp (phiên: {session}, chế độ: {mode}, giải phóng: {freed}, thành công: {succeeded}, bỏ qua: {skipped}, thất bại: {failed})"
    },
    "cli.scan.clean_empty" => {
        en: "(no items selected for cleaning)",
        vi: "(không có mục nào được chọn để dọn)"
    },
    "cli.status.prometheus_conflict" => {
        en: "--prometheus cannot be combined with --json, --watch, --count, --bandwidth, --packet-probe, --sensors, or --boot",
        vi: "--prometheus không thể dùng chung với --json, --watch, --count, --bandwidth, --packet-probe, --sensors hoặc --boot"
    },
    "cli.status.tick_suffix" => { en: " [tick #{tick}]", vi: " [nhịp #{tick}]" },
    "cli.status.header_line" => {
        en: "broomie status{tick}  ({ts})",
        vi: "trạng thái broomie{tick}  ({ts})"
    },
    "cli.status.health_score" => {
        en: "Health Score:  {score}/100 ({grade})",
        vi: "Điểm sức khỏe: {score}/100 ({grade})"
    },
    "cli.status.warnings_heading" => { en: "Warnings:", vi: "Cảnh báo:" },
    "cli.status.cpu_temp_both" => {
        en: ", CPU {cpu}°C, GPU {gpu}°C",
        vi: ", CPU {cpu}°C, GPU {gpu}°C"
    },
    "cli.status.cpu_temp_cpu" => { en: ", CPU {cpu}°C", vi: ", CPU {cpu}°C" },
    "cli.status.cpu_temp_gpu" => { en: ", GPU {gpu}°C", vi: ", GPU {gpu}°C" },
    "cli.status.cpu_line" => {
        en: "CPU:           {pct}% (load: {l1}, {l2}, {l3}{temp})",
        vi: "CPU:           {pct}% (tải: {l1}, {l2}, {l3}{temp})"
    },
    "cli.status.ram_line" => {
        en: "RAM:           {used} / {total} ({pct}%)",
        vi: "RAM:           {used} / {total} ({pct}%)"
    },
    "cli.status.swap_line" => {
        en: "Swap:          {used} / {total} ({pct}%)",
        vi: "Swap:          {used} / {total} ({pct}%)"
    },
    "cli.status.swap_none" => { en: "Swap:          none", vi: "Swap:          không có" },
    "cli.status.net_io_line" => {
        en: "Net I/O:       rx {rx}/s, tx {tx}/s",
        vi: "Mạng I/O:      nhận {rx}/s, gửi {tx}/s"
    },
    "cli.status.battery_line" => { en: "Battery:       {detail}", vi: "Pin:           {detail}" },
    "cli.status.smart_disks_header" => {
        en: "SMART Disks ({count}):",
        vi: "Ổ đĩa SMART ({count}):"
    },
    "cli.status.agents_line" => {
        en: "Agents:        total={total}, active={active}, anomalies={anomalies} (zombie={zombie}, orphan={orphan}, runaway={runaway})",
        vi: "Tác tử:        tổng={total}, chạy={active}, bất thường={anomalies} (ma={zombie}, mồ côi={orphan}, quá tải={runaway})"
    },
    "cli.status.top_net_header" => {
        en: "Top Networked Processes ({count}):",
        vi: "Tiến trình dùng mạng nhiều nhất ({count}):"
    },
    "cli.status.top_net_empty" => {
        en: "  (no active process sockets detected)",
        vi: "  (không phát hiện socket tiến trình hoạt động nào)"
    },
    "cli.status.col_pid" => { en: "PID", vi: "PID" },
    "cli.status.col_process" => { en: "PROCESS", vi: "TIẾN TRÌNH" },
    "cli.status.col_estab" => { en: "ESTAB", vi: "KẾT NỐI" },
    "cli.status.col_listen" => { en: "LISTEN", vi: "LẮNG NGHE" },
    "cli.status.col_udp" => { en: "UDP", vi: "UDP" },
    "cli.status.col_ports_remotes" => { en: "PORTS / REMOTES", vi: "CỔNG / ĐẦU XA" },
    "cli.status.prometheus_serving" => {
        en: "Serving Prometheus /metrics on http://{addr}/metrics (Ctrl+C to stop)",
        vi: "Đang phục vụ Prometheus /metrics tại http://{addr}/metrics (Ctrl+C để dừng)"
    },
    "cli.status.unsupported_arch" => {
        en: "unsupported CPU architecture `{arch}` for self-update",
        vi: "kiến trúc CPU `{arch}` không được hỗ trợ cho tự cập nhật"
    },
    "cli.status.daemon_busy_hint" => {
        en: "{err} (re-run `broomie update --apply --force` to stop background daemon jobs and apply update)",
        vi: "{err} (chạy lại `broomie update --apply --force` để dừng tác vụ nền và áp dụng cập nhật)"
    },
    "cli.status.update_check_apply_conflict" => {
        en: "--check and --apply cannot be used together",
        vi: "--check và --apply không thể dùng cùng lúc"
    },
    "cli.status.update_check_task_failed" => {
        en: "update check task failed: {err}",
        vi: "tác vụ kiểm tra cập nhật thất bại: {err}"
    },
    "cli.status.update_prompt" => {
        en: "Upgrade broomie {cur} -> {latest} with SHA-256 verification at {exe}?",
        vi: "Nâng cấp broomie {cur} -> {latest} có xác minh SHA-256 tại {exe}?"
    },
    "cli.status.update_aborted" => {
        en: "update aborted by user",
        vi: "người dùng đã hủy cập nhật"
    },
    "cli.status.update_apply_task_failed" => {
        en: "update apply task failed: {err}",
        vi: "tác vụ áp dụng cập nhật thất bại: {err}"
    },
    "cli.status.update_plan_header" => {
        en: "broomie update plan: {cur} -> {latest}",
        vi: "kế hoạch cập nhật broomie: {cur} -> {latest}"
    },
    "cli.status.update_target_bin" => {
        en: "  Target binary: {path}",
        vi: "  Tệp nhị phân đích: {path}"
    },
    "cli.status.update_release_asset" => {
        en: "  Release asset: {name}",
        vi: "  Tệp phát hành:     {name}"
    },
    "cli.status.update_download_url" => {
        en: "  Download URL:  {url}",
        vi: "  URL tải xuống:     {url}"
    },
    "cli.status.update_sha_unavailable" => { en: "(unavailable)", vi: "(không khả dụng)" },
    "cli.status.update_sha_plan" => {
        en: "  SHA-256 plan:  Verify digest from {url} before atomic swap",
        vi: "  Kế hoạch SHA-256: Xác minh mã băm từ {url} trước khi tráo đổi nguyên tử"
    },
    "cli.status.update_applied_header" => {
        en: "broomie update applied",
        vi: "đã áp dụng cập nhật broomie"
    },
    "cli.status.update_prev_ver" => {
        en: "Previous version: {ver}",
        vi: "Phiên bản trước:  {ver}"
    },
    "cli.status.update_new_ver" => {
        en: "New version:      {ver}",
        vi: "Phiên bản mới:    {ver}"
    },
    "cli.status.update_bin_path" => {
        en: "Binary path:      {path}",
        vi: "Đường dẫn tệp:    {path}"
    },
    "cli.status.update_sha_verified" => {
        en: "SHA-256 verified: {verified}",
        vi: "Xác minh SHA-256: {verified}"
    },
    "cli.status.update_backup_path" => {
        en: "Backup path:      {path}",
        vi: "Đường dẫn sao lưu: {path}"
    },
    "cli.status.update_check_header" => {
        en: "broomie update check",
        vi: "kiểm tra cập nhật broomie"
    },
    "cli.status.update_cur_ver" => {
        en: "Current version: {ver}",
        vi: "Phiên bản hiện tại: {ver}"
    },
    "cli.status.update_latest_ver" => {
        en: "Latest version:  {ver}",
        vi: "Phiên bản mới nhất: {ver}"
    },
    "cli.status.update_status_avail" => { en: "Update available", vi: "Có bản cập nhật" },
    "cli.status.update_status_uptodate" => { en: "Up to date", vi: "Đã mới nhất" },
    "cli.status.update_status_line" => {
        en: "Status:          {status}",
        vi: "Trạng thái:         {status}"
    },
    "cli.status.update_release_url" => {
        en: "Release URL:     {url}",
        vi: "URL phát hành:      {url}"
    },
    "cli.status.update_src_cached" => {
        en: "Cached (12h limit)",
        vi: "Từ bộ đệm (giới hạn 12g)"
    },
    "cli.status.update_src_live" => { en: "Checked live", vi: "Kiểm tra trực tiếp" },
    "cli.status.update_last_checked" => {
        en: "Last checked:    {ts} ({source})",
        vi: "Kiểm tra lần cuối:  {ts} ({source})"
    },
    "cli.status.update_next_check" => {
        en: "Next auto-check: {when}",
        vi: "Kiểm tra tự động:   {when}"
    },
    "cli.status.update_force_tip" => {
        en: "Tip:             Run `broomie update --force` to query GitHub Releases live now.",
        vi: "Mẹo:                Chạy `broomie update --force` để truy vấn GitHub Releases ngay bây giờ."
    },
    "cli.status.update_match_both" => {
        en: "Matching asset:  {name} ({url})",
        vi: "Tệp khớp:           {name} ({url})"
    },
    "cli.status.update_match_one" => {
        en: "Matching asset:  {val}",
        vi: "Tệp khớp:           {val}"
    },
    "cli.status.update_sha_url" => {
        en: "SHA-256 URL:     {url}",
        vi: "URL SHA-256:        {url}"
    },
    "cli.status.update_release_notes" => {
        en: "Release notes:",
        vi: "Ghi chú phát hành:"
    },
    "cli.status.eta_now" => { en: "now", vi: "ngay bây giờ" },
    "cli.status.eta_hm" => { en: "in {hours}h {mins}m", vi: "sau {hours}g {mins}p" },
    "cli.status.eta_m" => { en: "in {mins}m", vi: "sau {mins}p" },
    "cli.status.eta_s" => { en: "in {secs}s", vi: "sau {secs}g" },
    "cli.status.update_notice" => {
        en: "Update available: broomie v{latest} (current v{current}) — run `broomie update --apply` or open Settings -> Updates.",
        vi: "Có bản cập nhật: broomie v{latest} (hiện tại v{current}) — chạy `broomie update --apply` hoặc mở Cài đặt -> Cập nhật."
    },
    "cli.status.outdated_detected" => {
        en: "{packages} detected",
        vi: "phát hiện {packages}"
    },
    "cli.status.outdated_header" => {
        en: "Outdated Packages ({count} across [{managers}], {ms}ms)",
        vi: "Gói lỗi thời ({count} trên [{managers}], {ms}ms)"
    },
    "cli.status.outdated_empty" => {
        en: "(no outdated packages detected)",
        vi: "(không phát hiện gói lỗi thời nào)"
    },
    "cli.status.outdated_col_manager" => { en: "MANAGER", vi: "TRÌNH Q.LÝ" },
    "cli.status.outdated_col_package" => { en: "PACKAGE", vi: "GÓI" },
    "cli.status.outdated_col_current" => { en: "CURRENT", vi: "HIỆN TẠI" },
    "cli.status.outdated_col_latest" => { en: "LATEST", vi: "MỚI NHẤT" },
    "cli.status.outdated_col_cmd" => { en: "UPDATE CMD", vi: "LỆNH CẬP NHẬT" },
    "cli.tools.startup_not_found" => {
        en: "startup entry '{id}' not found",
        vi: "không tìm thấy mục khởi động '{id}'"
    },
    "cli.tools.startup_dry_preview" => {
        en: "Dry-run preview: startup entry '{id}' would be {state}.",
        vi: "Xem trước chạy thử: mục khởi động '{id}' sẽ chuyển sang {state}."
    },
    "cli.tools.startup_enable_prompt" => {
        en: "Enable startup entry '{name}' ({id})?",
        vi: "Bật mục khởi động '{name}' ({id})?"
    },
    "cli.tools.startup_disable_prompt" => {
        en: "Disable startup entry '{name}' ({id})?",
        vi: "Tắt mục khởi động '{name}' ({id})?"
    },
    "cli.tools.startup_enable_aborted" => {
        en: "startup enable aborted by user",
        vi: "người dùng đã hủy bật mục khởi động"
    },
    "cli.tools.startup_disable_aborted" => {
        en: "startup disable aborted by user",
        vi: "người dùng đã hủy tắt mục khởi động"
    },
    "cli.tools.startup_now_state" => {
        en: "Startup entry '{id}' is now {state}.",
        vi: "Mục khởi động '{id}' hiện đang {state}."
    },
    "cli.tools.reset_requires_app" => {
        en: "--reset requires an application name or identifier",
        vi: "--reset yêu cầu tên hoặc mã định danh ứng dụng"
    },
    "cli.tools.no_matching_app" => {
        en: "No matching app or remnants found for '{app}'.",
        vi: "Không tìm thấy ứng dụng hoặc tàn dư nào khớp với '{app}'."
    },
    "cli.tools.scope_remnants_keep" => {
        en: "remnants only, keeping personal data",
        vi: "chỉ tàn dư, giữ dữ liệu cá nhân"
    },
    "cli.tools.scope_remnants" => { en: "remnants only", vi: "chỉ tàn dư" },
    "cli.tools.scope_app_keep" => {
        en: "application and remnants, keeping personal data",
        vi: "ứng dụng và tàn dư, giữ dữ liệu cá nhân"
    },
    "cli.tools.scope_app" => {
        en: "application and remnants",
        vi: "ứng dụng và tàn dư"
    },
    "cli.tools.uninstall_prompt" => {
        en: "Proceed to uninstall '{app}' ({scope})?",
        vi: "Tiếp tục gỡ cài đặt '{app}' ({scope})?"
    },
    "cli.tools.uninstall_aborted" => {
        en: "uninstall aborted by user",
        vi: "người dùng đã hủy gỡ cài đặt"
    },
    "cli.tools.warning_prefix" => { en: "WARNING: {warning}", vi: "CẢNH BÁO: {warning}" },
    "cli.tools.uninstall_summary" => {
        en: "Uninstall Summary (session: {session}, mode: {mode}, freed: {freed}, succeeded: {succeeded}, skipped: {skipped}, failed: {failed})",
        vi: "Tóm tắt gỡ cài đặt (phiên: {session}, chế độ: {mode}, giải phóng: {freed}, thành công: {succeeded}, bỏ qua: {skipped}, thất bại: {failed})"
    },
    "cli.tools.post_uninstall_refs" => {
        en: "== Post-Uninstall Config References ({count}) ==",
        vi: "== Tham chiếu cấu hình còn lại sau gỡ cài đặt ({count}) =="
    },
    "cli.tools.ref_matched_line" => {
        en: "  {file}:{line} (matched: {token})",
        vi: "  {file}:{line} (khớp: {token})"
    },
    "cli.tools.baseline_captured" => {
        en: "Install Baseline Captured: id={id} label={label} entries={entries} roots={roots} truncated={truncated}",
        vi: "Đã chụp mốc cài đặt: id={id} nhãn={label} mục={entries} gốc={roots} bị_cắt={truncated}"
    },
    "cli.tools.saved_baseline_json" => {
        en: "  Saved baseline JSON: {path}",
        vi: "  Đã lưu JSON mốc chuẩn: {path}"
    },
    "cli.tools.trace_not_found" => {
        en: "Install trace '{id}' was not found.",
        vi: "Không tìm thấy dấu vết cài đặt '{id}'."
    },
    "cli.tools.trace_not_found_err" => {
        en: "install trace '{id}' was not found",
        vi: "không tìm thấy dấu vết cài đặt '{id}'"
    },
    "cli.tools.trace_deleted" => {
        en: "Deleted install trace '{id}'.",
        vi: "Đã xóa dấu vết cài đặt '{id}'."
    },
    "cli.tools.install_diff_header" => {
        en: "Install Trace Diff: {app} (trace_id: {id}, added: {added}, modified: {modified}, total_added: {bytes})",
        vi: "So sánh dấu vết cài đặt: {app} (trace_id: {id}, đã thêm: {added}, đã sửa: {modified}, tổng thêm: {bytes})"
    },
    "cli.tools.added_paths_header" => {
        en: "  Added Paths ({count}):",
        vi: "  Đường dẫn đã thêm ({count}):"
    },
    "cli.tools.modified_paths_header" => {
        en: "  Modified Paths ({count}):",
        vi: "  Đường dẫn đã sửa ({count}):"
    },
    "cli.tools.tag_dir" => { en: "DIR ", vi: "THƯM" },
    "cli.tools.tag_file" => { en: "FILE", vi: "TỆP " },
    "cli.tools.traces_list_header" => {
        en: "Saved Install Traces ({count})",
        vi: "Dấu vết cài đặt đã lưu ({count})"
    },
    "cli.tools.traces_empty" => {
        en: "(no install traces recorded)",
        vi: "(chưa có dấu vết cài đặt nào được ghi lại)"
    },
    "cli.tools.col_trace_id" => { en: "TRACE ID", vi: "MÃ DẤU VẾT" },
    "cli.tools.col_app_name" => { en: "APP NAME", vi: "TÊN ỨNG DỤNG" },
    "cli.tools.col_added" => { en: "ADDED", vi: "ĐÃ THÊM" },
    "cli.tools.col_modified" => { en: "MODIFIED", vi: "ĐÃ SỬA" },
    "cli.tools.col_added_bytes" => { en: "ADDED BYTES", vi: "DUNG LƯỢNG THÊM" },
    "cli.tools.col_created" => { en: "CREATED", vi: "TẠO LÚC" },
    "cli.tools.startup_header" => {
        en: "Startup Applications & Services ({count})",
        vi: "Ứng dụng & dịch vụ khởi động ({count})"
    },
    "cli.tools.startup_empty" => {
        en: "(no startup entries detected)",
        vi: "(không phát hiện mục khởi động nào)"
    },
    "cli.tools.col_state" => { en: "STATE", vi: "TRẠNG THÁI" },
    "cli.tools.col_name" => { en: "NAME", vi: "TÊN" },
    "cli.tools.col_backend" => { en: "BACKEND", vi: "HỆ NỀN" },
    "cli.tools.col_command" => { en: "COMMAND", vi: "LỆNH" },
    "cli.tools.apps_header" => {
        en: "== Installed Applications ({count}) ==",
        vi: "== Ứng dụng đã cài đặt ({count}) =="
    },
    "cli.tools.none_detected" => { en: "(none detected)", vi: "(không phát hiện)" },
    "cli.tools.col_identifier" => { en: "IDENTIFIER", vi: "MÃ ĐỊNH DANH" },
    "cli.tools.col_source" => { en: "SOURCE", vi: "NGUỒN" },
    "cli.tools.col_version" => { en: "VERSION", vi: "PHIÊN BẢN" },
    "cli.tools.remnants_header" => {
        en: "== Detected Remnants ({count}) ==",
        vi: "== Tàn dư đã phát hiện ({count}) =="
    },
    "cli.tools.col_app" => { en: "APP", vi: "ỨNG DỤNG" },
    "cli.tools.col_kind" => { en: "KIND", vi: "LOẠI" },
    "cli.tools.conf_definite" => { en: "[Definite]", vi: "[Chắc chắn]" },
    "cli.tools.conf_high" => { en: "[High]", vi: "[Cao]" },
    "cli.tools.conf_medium" => { en: "[Medium]", vi: "[Trung bình]" },
    "cli.tools.conf_low" => { en: "[Low]", vi: "[Thấp]" },
    "cli.tools.orphaned_header" => {
        en: "== Orphaned App Data ({count}, total: {total}) ==",
        vi: "== Dữ liệu ứng dụng mồ côi ({count}, tổng: {total}) =="
    },
    "cli.tools.orphaned_empty" => {
        en: "(no orphaned app data detected)",
        vi: "(không phát hiện dữ liệu ứng dụng mồ côi nào)"
    },
    "cli.tools.col_confidence" => { en: "CONFIDENCE", vi: "ĐỘ TIN CẬY" },
    "cli.tools.col_reason" => { en: "REASON", vi: "LÝ DO" },
    "cli.tools.scope_factory_reset" => {
        en: "factory reset remnants for '{app}'",
        vi: "khôi phục gốc tàn dư cho '{app}'"
    },
    "cli.tools.factory_reset_header" => {
        en: "App Factory Reset: {app} ({remnants})",
        vi: "Khôi phục gốc ứng dụng: {app} ({remnants})"
    },
    "cli.tools.scope_force_uninstall" => {
        en: "force-uninstall '{target}'",
        vi: "buộc gỡ cài đặt '{target}'"
    },
    "cli.tools.forced_uninstall_header" => {
        en: "Forced Uninstall: {target} (targets: {count})",
        vi: "Buộc gỡ cài đặt: {target} (mục tiêu: {count})"
    },
    "cli.tools.remnant_trash_prompt" => {
        en: "Proceed to {scope} — move {items} ({bytes}) to Trash?",
        vi: "Tiếp tục {scope} — chuyển {items} ({bytes}) vào Thùng rác?"
    },
    "cli.tools.scope_aborted" => {
        en: "{scope} aborted by user",
        vi: "người dùng đã hủy {scope}"
    },
    "cli.tools.remnant_preview_empty" => {
        en: "(no matching remnants found)",
        vi: "(không tìm thấy tàn dư phù hợp)"
    },
    "cli.tools.traces_clean_prompt" => {
        en: "Move OS activity trace {items} ({bytes}) to Trash?",
        vi: "Chuyển dấu vết hoạt động HĐH ({items}, {bytes}) vào Thùng rác?"
    },
    "cli.tools.traces_aborted" => {
        en: "privacy traces clean aborted by user",
        vi: "người dùng đã hủy dọn dấu vết riêng tư"
    },
    "cli.tools.os_traces_header" => {
        en: "OS Activity Traces ({entries})",
        vi: "Dấu vết hoạt động HĐH ({entries})"
    },
    "cli.tools.os_traces_empty" => {
        en: "(no OS activity traces detected)",
        vi: "(không phát hiện dấu vết hoạt động HĐH nào)"
    },
    "cli.tools.col_cleanable" => { en: "CLEANABLE", vi: "DỌN ĐƯỢC" },
    "cli.tools.audit_only" => { en: "audit-only", vi: "chỉ kiểm toán" },
    "cli.tools.note_indent" => { en: "           Note: {note}", vi: "           Ghi chú: {note}" },
    "cli.tools.scrub_missing_paths" => {
        en: "no target paths provided (pass positional <PATHS>... or non-empty --paths-from)",
        vi: "chưa cung cấp đường dẫn đích (truyền <PATHS>... hoặc --paths-from không rỗng)"
    },
    "cli.tools.scrub_prompt" => {
        en: "Losslessly scrub embedded metadata from {files}?",
        vi: "Xóa sạch siêu dữ liệu nhúng không suy giảm chất lượng khỏi {files}?"
    },
    "cli.tools.scrub_aborted" => {
        en: "metadata scrub aborted by user",
        vi: "người dùng đã hủy xóa siêu dữ liệu"
    },
    "cli.tools.inspect_header" => {
        en: "Embedded File Metadata Inspection ({files})",
        vi: "Kiểm tra siêu dữ liệu tệp nhúng ({files})"
    },
    "cli.tools.inspect_file_line" => {
        en: "  {path} [{format}, gps={gps}, removable={removable}, scrub_supported={supported}]",
        vi: "  {path} [{format}, gps={gps}, xóa_được={removable}, hỗ_trợ_xóa={supported}]"
    },
    "cli.tools.inspect_empty" => {
        en: "    (no embedded metadata findings)",
        vi: "    (không phát hiện siêu dữ liệu nhúng nào)"
    },
    "cli.tools.tag_sensitive" => { en: "[SENSITIVE] ", vi: "[NHẠY CẢM] " },
    "cli.tools.scrub_header" => {
        en: "File Metadata Scrub ({files})",
        vi: "Xóa siêu dữ liệu tệp ({files})"
    },
    "cli.tools.scrub_status_dry" => { en: "DryRun", vi: "Chạy thử" },
    "cli.tools.scrub_status_ok" => { en: "Scrubbed", vi: "Đã xóa" },
    "cli.tools.scrub_status_skip" => { en: "Skipped", vi: "Đã bỏ qua" },
    "cli.tools.scrub_result_line" => {
        en: "  [{status}] [{format}] {before} -> {after} (chunks removed: {chunks}) {path} ({note})",
        vi: "  [{status}] [{format}] {before} -> {after} (khối đã xóa: {chunks}) {path} ({note})"
    },
    "cli.tools.ssd_yes" => { en: "yes (SSD/NVMe)", vi: "có (SSD/NVMe)" },
    "cli.tools.ssd_no" => { en: "no (rotational HDD)", vi: "không (HDD cơ)" },
    "cli.tools.sanitize_header" => {
        en: "Volume Sanitization Probe: {path}",
        vi: "Kiểm tra khả năng xóa sạch phân vùng: {path}"
    },
    "cli.tools.sanitize_fs" => {
        en: "  Filesystem:    {fs}",
        vi: "  Hệ thống tệp:  {fs}"
    },
    "cli.tools.sanitize_ssd" => { en: "  Solid-State:   {ssd}", vi: "  Ổ thể rắn:     {ssd}" },
    "cli.tools.sanitize_cow" => { en: "  Copy-on-Write: {cow}", vi: "  Copy-on-Write: {cow}" },
    "cli.tools.sanitize_nist" => {
        en: "  NIST Guidance: {guidance}",
        vi: "  Hướng dẫn NIST: {guidance}"
    },
    "cli.tools.domains_header" => {
        en: "Browser Domain Storage ({domains})",
        vi: "Lưu trữ tên miền trình duyệt ({domains})"
    },
    "cli.tools.domains_empty" => {
        en: "(no browser domain storage found)",
        vi: "(không tìm thấy dữ liệu tên miền trình duyệt nào)"
    },
    "cli.tools.col_domain" => { en: "DOMAIN", vi: "TÊN MIỀN" },
    "cli.tools.col_browsers" => { en: "BROWSERS", vi: "TRÌNH DUYỆT" },
    "cli.tools.col_cookies" => { en: "COOKIES", vi: "COOKIE" },
    "cli.tools.col_storage" => { en: "STORAGE", vi: "LƯU TRỮ" },
    "cli.tools.col_allowlisted" => { en: "ALLOWLISTED", vi: "DANH SÁCH TRẮNG" },
    "cli.tools.col_login" => { en: "SUGGESTED LOGIN", vi: "GỢI Ý ĐĂNG NHẬP" },
    "cli.tools.extensions_header" => {
        en: "Browser Extensions ({extensions})",
        vi: "Tiện ích mở rộng trình duyệt ({extensions})"
    },
    "cli.tools.extensions_empty" => {
        en: "(no browser extensions detected)",
        vi: "(không phát hiện tiện ích mở rộng nào)"
    },
    "cli.tools.col_browser" => { en: "BROWSER", vi: "TRÌNH DUYỆT" },
    "cli.tools.col_profile" => { en: "PROFILE", vi: "HỒ SƠ" },
    "cli.tools.col_risk_flags" => { en: "HIGH-RISK FLAGS", vi: "CỜ RỦI RO CAO" },
    "cli.tools.src_pacman" => { en: "Pacman", vi: "Pacman" },
    "cli.tools.src_apt" => { en: "Apt", vi: "Apt" },
    "cli.tools.src_dnf" => { en: "Dnf", vi: "Dnf" },
    "cli.tools.src_flatpak" => { en: "Flatpak", vi: "Flatpak" },
    "cli.tools.src_brew" => { en: "Brew", vi: "Brew" },
    "cli.tools.src_mac_app" => { en: "MacAppBundle", vi: "Gói .app macOS" },
    "cli.tools.src_win_uninst" => { en: "WindowsUninstall", vi: "Gỡ cài đặt Windows" },
    "cli.tools.src_other" => { en: "Other", vi: "Khác" },
    "cli.tools.rem_config" => { en: "Config", vi: "Cấu hình" },
    "cli.tools.rem_cache" => { en: "Cache", vi: "Bộ đệm" },
    "cli.tools.rem_data" => { en: "Data", vi: "Dữ liệu" },
    "cli.tools.rem_log" => { en: "Log", vi: "Nhật ký" },
    "cli.tools.rem_launch_agent" => { en: "LaunchAgent", vi: "LaunchAgent" },
    "cli.tools.trace_xbel" => { en: "RecentFilesXbel", vi: "Tệp gần đây XBEL" },
    "cli.tools.trace_mac_recent" => { en: "MacOsRecentItems", vi: "Mục gần đây macOS" },
    "cli.tools.trace_win_jump" => { en: "WindowsJumpLists", vi: "JumpList Windows" },
    "cli.tools.trace_win_docs" => { en: "WindowsRecentDocs", vi: "Tài liệu gần đây Windows" },
    "cli.tools.trace_shell" => { en: "ShellHistoryAuditNote", vi: "Ghi chú lịch sử Shell" },
    "cli.tools.startup_systemd" => { en: "SystemdUser", vi: "Systemd User" },
    "cli.tools.startup_xdg" => { en: "XdgAutostart", vi: "XDG Autostart" },
    "cli.tools.startup_launch" => { en: "LaunchAgent", vi: "LaunchAgent" },
    "cli.tools.startup_win_run" => { en: "WindowsRunKey", vi: "Khóa Run Windows" },
    "cli.tools.startup_win_folder" => { en: "WindowsStartupFolder", vi: "Thư mục Startup Windows" },
    "cli.analyze.detach_conflict" => {
        en: "--detach cannot be combined with snapshot, --export-ncdu, --export-ncdu2, --import-ncdu2, --packages, --btrfs-*, or view/filter flags (--top, --large, --age-days, --basis, --flat, --extensions, --age-matrix, --breakdown, --color-by)",
        vi: "--detach không thể dùng chung với snapshot, --export-ncdu, --export-ncdu2, --import-ncdu2, --packages, --btrfs-* hoặc các cờ xem/lọc (--top, --large, --age-days, --basis, --flat, --extensions, --age-matrix, --breakdown, --color-by)"
    },
    "cli.analyze.multi_snapshot_mode" => {
        en: "use only one mode at a time (--save-snapshot, --list-snapshots, --diff, --delete-snapshot, --export-ncdu, --export-ncdu2, --import-ncdu2, or --packages)",
        vi: "chỉ sử dụng một chế độ mỗi lần (--save-snapshot, --list-snapshots, --diff, --delete-snapshot, --export-ncdu, --export-ncdu2, --import-ncdu2 hoặc --packages)"
    },
    "cli.analyze.ssh_conflict" => {
        en: "remote ssh:// analysis cannot be combined with local snapshot, --packages, --breakdown, or --btrfs-* flags",
        vi: "phân tích ssh:// từ xa không thể dùng chung với snapshot cục bộ, --packages, --breakdown hoặc --btrfs-*"
    },
    "cli.analyze.snapshot_not_found" => {
        en: "Disk snapshot '{id}' was not found.",
        vi: "Không tìm thấy bản chụp đĩa '{id}'."
    },
    "cli.analyze.snapshot_not_found_err" => {
        en: "disk snapshot '{id}' was not found",
        vi: "không tìm thấy bản chụp đĩa '{id}'"
    },
    "cli.analyze.snapshot_deleted" => {
        en: "Deleted disk snapshot '{id}'.",
        vi: "Đã xóa bản chụp đĩa '{id}'."
    },
    "cli.analyze.exported_ncdu" => {
        en: "Exported ncdu JSON to {path} ({bytes})",
        vi: "Đã xuất ncdu JSON ra {path} ({bytes})"
    },
    "cli.analyze.exported_ncdu2" => {
        en: "Exported ncdu 2.6+ Zstd snapshot to {path} ({bytes})",
        vi: "Đã xuất bản chụp ncdu 2.6+ Zstd ra {path} ({bytes})"
    },
    "cli.analyze.import_ncdu2_err" => {
        en: "failed to import ncdu2 snapshot {path}: {err}",
        vi: "không thể nhập bản chụp ncdu2 {path}: {err}"
    },
    "cli.analyze.basis_allocated" => { en: "allocated", vi: "đã cấp phát" },
    "cli.analyze.basis_apparent" => { en: "apparent", vi: "biểu kiến" },
    "cli.analyze.remote_ssh_header" => {
        en: "Remote SSH Analysis: {uri} (entries: {entries}, total: {total}, apparent: {apparent}, basis: {basis}, {files}, {dirs})",
        vi: "Phân tích SSH từ xa: {uri} (mục: {entries}, tổng: {total}, biểu kiến: {apparent}, cơ sở: {basis}, {files}, {dirs})"
    },
    "cli.analyze.rclone_conflict" => {
        en: "remote rclone: analysis cannot be combined with local snapshot, --packages, --breakdown, or --btrfs-* flags",
        vi: "phân tích rclone: từ xa không thể dùng chung với snapshot cục bộ, --packages, --breakdown hoặc --btrfs-*"
    },
    "cli.analyze.rclone_header" => {
        en: "Remote rclone Analysis (read-only): {uri} (total: {total}, apparent: {apparent}, basis: {basis}, {files}, {dirs})",
        vi: "Phân tích rclone từ xa (chỉ đọc): {uri} (tổng: {total}, biểu kiến: {apparent}, cơ sở: {basis}, {files}, {dirs})"
    },
    "cli.analyze.rclone_truncated" => {
        en: "Warning: rclone lsjson output reached the {limit} safety cap and was truncated.",
        vi: "Cảnh báo: đầu ra rclone lsjson đã chạm ngưỡng an toàn {limit} và bị cắt bớt."
    },
    "cli.analyze.vis_media" => { en: "Media", vi: "Đa phương tiện" },
    "cli.analyze.vis_archive" => { en: "Archive", vi: "Nén" },
    "cli.analyze.vis_code" => { en: "Code", vi: "Mã nguồn" },
    "cli.analyze.vis_document" => { en: "Document", vi: "Tài liệu" },
    "cli.analyze.vis_app_bin" => { en: "App/Bin", vi: "Ứng dụng/Nhị phân" },
    "cli.analyze.vis_sys_cache" => { en: "System/Cache", vi: "Hệ thống/Đệm" },
    "cli.analyze.vis_other" => { en: "Other", vi: "Khác" },
    "cli.analyze.dupes_detach_conflict" => {
        en: "--detach cannot be combined with --clean or --action",
        vi: "--detach không thể dùng chung với --clean hoặc --action"
    },
    "cli.analyze.dupes_detach_multi_mode" => {
        en: "--detach supports one scan mode per job (use exact/hygiene, --media, or --broken-files/--bad-extensions separately)",
        vi: "--detach chỉ hỗ trợ một chế độ quét mỗi tác vụ (dùng riêng bản trùng/vệ sinh, --media hoặc --broken-files/--bad-extensions)"
    },
    "cli.analyze.dupes_emit_script_exact" => {
        en: "--emit-script only applies to exact duplicate groups (omit --media/--broken-files/--bad-extensions)",
        vi: "--emit-script chỉ áp dụng cho nhóm tệp trùng chính xác (bỏ --media/--broken-files/--bad-extensions)"
    },
    "cli.analyze.dupes_action_invalid" => {
        en: "--clean/--action only applies to exact duplicate groups or `--media --clean` (Trash mode)",
        vi: "--clean/--action chỉ áp dụng cho nhóm tệp trùng chính xác hoặc `--media --clean` (chế độ Thùng rác)"
    },
    "cli.analyze.prompt_hardlink" => {
        en: "WARNING: Hardlinking merges duplicate files onto a single shared inode (editing one path mutates all hardlinked copies). Replace {files} ({bytes}) across {groups} with hardlinks?",
        vi: "CẢNH BÁO: Liên kết cứng gộp các tệp trùng vào chung một inode (sửa một tệp sẽ làm thay đổi mọi bản sao). Thay thế {files} ({bytes}) trên {groups} bằng liên kết cứng?"
    },
    "cli.analyze.prompt_reflink" => {
        en: "Replace {files} ({bytes}) across {groups} with copy-on-write reflinks?",
        vi: "Thay thế {files} ({bytes}) trên {groups} bằng copy-on-write reflink?"
    },
    "cli.analyze.prompt_trash_dupes" => {
        en: "Move {files} ({bytes}) across {groups} to Trash?",
        vi: "Chuyển {files} ({bytes}) trên {groups} vào Thùng rác?"
    },
    "cli.analyze.prompt_extent_dedupe" => {
        en: "Run Linux FIDEDUPERANGE in-place extent deduplication across {files} ({bytes}) in {groups}?",
        vi: "Chạy khử trùng extent tại chỗ FIDEDUPERANGE của Linux trên {files} ({bytes}) thuộc {groups}?"
    },
    "cli.analyze.dupes_aborted" => {
        en: "duplicate cleanup aborted by user",
        vi: "người dùng đã hủy dọn tệp trùng"
    },
    "cli.analyze.media_clean_prompt" => {
        en: "Move selected similar media ({files}, {bytes}) to Trash (strategy: {strategy})?",
        vi: "Chuyển phương tiện tương tự đã chọn ({files}, {bytes}) vào Thùng rác (chiến lược: {strategy})?"
    },
    "cli.analyze.media_aborted" => {
        en: "media duplicate cleanup aborted by user",
        vi: "người dùng đã hủy dọn đa phương tiện trùng"
    },
    "cli.analyze.dedupe_failed_all" => {
        en: "deduplication ({action}) failed for all {targets} (skipped unsupported: {unsupported}, failed: {failed})",
        vi: "khử trùng ({action}) thất bại cho toàn bộ {targets} (bỏ qua không hỗ trợ: {unsupported}, thất bại: {failed})"
    },
    "cli.analyze.action_trash" => { en: "Trash", vi: "Thùng rác" },
    "cli.analyze.action_reflink" => { en: "Reflink", vi: "Reflink" },
    "cli.analyze.action_hardlink" => { en: "Hardlink", vi: "Liên kết cứng" },
    "cli.analyze.action_extent" => { en: "ExtentDedupe", vi: "Khử trùng extent" },
    "cli.analyze.disk_header" => {
        en: "Disk Analysis: {root} (total: {total}, apparent: {apparent}, basis: {basis}, {files}, {dirs})",
        vi: "Phân tích ổ đĩa: {root} (tổng: {total}, biểu kiến: {apparent}, cơ sở: {basis}, {files}, {dirs})"
    },
    "cli.analyze.vol_breakdown_header" => {
        en: "== Volume Space Breakdown ==",
        vi: "== Phân rã dung lượng phân vùng =="
    },
    "cli.analyze.vol_mount" => {
        en: "Mount: {mount} (filesystem: {fs})",
        vi: "Điểm gắn: {mount} (hệ thống tệp: {fs})"
    },
    "cli.analyze.vol_capacity" => {
        en: "Capacity: total={total} | used={used} | available={avail}",
        vi: "Dung lượng: tổng={total} | đã dùng={used} | khả dụng={avail}"
    },
    "cli.analyze.vol_accounting" => {
        en: "Accounting: scanned={scanned} | purgeable={purgeable} | apfs-local-snapshots={apfs} ({snaps}) | other-container-volumes={other} | unreadable-or-hidden={hidden}",
        vi: "Hạch toán: đã quét={scanned} | giải phóng được={purgeable} | apfs-local-snapshots={apfs} ({snaps}) | phân vùng khác={other} | unreadable-or-hidden={hidden}"
    },
    "cli.analyze.cloud_placeholders" => {
        en: "Cloud Placeholders (apparent): {bytes}",
        vi: "Tệp giữ chỗ đám mây (biểu kiến): {bytes}"
    },
    "cli.analyze.snapshot_line" => {
        en: "  Snapshot: {name}{size}",
        vi: "  Bản chụp: {name}{size}"
    },
    "cli.analyze.reconciliation" => {
        en: "Reconciliation: {pct}% reconciled | volume-used={used} | scanned-alloc={alloc} | scanned-apparent={app} | os-snapshots={snaps} | purgeable={purge} | other-vols={other} | perm-denied={denied} ({denied_bytes}) | sparse/clone-delta={delta} | unexplained={unexp}",
        vi: "Đối soát: khớp {pct}% | phân vùng đã dùng={used} | quét cấp phát={alloc} | quét biểu kiến={app} | bản chụp HĐH={snaps} | giải phóng được={purge} | phân vùng khác={other} | từ chối quyền={denied} ({denied_bytes}) | chênh lệch thưa/nhân bản={delta} | chưa giải thích={unexp}"
    },
    "cli.analyze.btrfs_audit_header" => {
        en: "  Btrfs & Snapper Audit:",
        vi: "  Kiểm toán Btrfs & Snapper:"
    },
    "cli.analyze.btrfs_meta" => {
        en: "    Metadata ({label}): {used} used / {total} allocated ({pct}%, {sparse} sparse)",
        vi: "    Siêu dữ liệu ({label}): đã dùng {used} / cấp phát {total} ({pct}%, thưa {sparse})"
    },
    "cli.analyze.btrfs_phys" => {
        en: "    Physical Impact ({label} {mult}x): {used} used / {total} allocated ({sparse} sparse physical)",
        vi: "    Tác động vật lý ({label} {mult}x): đã dùng {used} / cấp phát {total} ({sparse} thưa vật lý)"
    },
    "cli.analyze.btrfs_exclusive" => {
        en: "    Exclusive Operation / Balance: {op}",
        vi: "    Thao tác độc quyền / Cân bằng: {op}"
    },
    "cli.analyze.btrfs_snapper" => {
        en: "    Snapper Configs: {cfgs}",
        vi: "    Cấu hình Snapper: {cfgs}"
    },
    "cli.analyze.btrfs_snaps_visible" => {
        en: "    Snapshots Visible: {cnt} (subvolumes: {subvols})",
        vi: "    Bản chụp hiển thị: {cnt} (subvolume: {subvols})"
    },
    "cli.analyze.btrfs_snaps_root" => {
        en: "    Snapshots: Root privileges required to enumerate subvolumes/snapshots",
        vi: "    Bản chụp: Cần quyền root để liệt kê subvolume/bản chụp"
    },
    "cli.analyze.btrfs_qgroups_hdr" => {
        en: "    Qgroups ({count}):",
        vi: "    Qgroup ({count}):"
    },
    "cli.analyze.btrfs_hint" => { en: "    Hint: {hint}", vi: "    Gợi ý: {hint}" },
    "cli.analyze.note_indent" => { en: "  Note: {note}", vi: "  Ghi chú: {note}" },
    "cli.analyze.note_plain" => { en: "Note: {note}", vi: "Ghi chú: {note}" },
    "cli.analyze.btrfs_compsize_header" => {
        en: "== Btrfs Compression (compsize: {path}, source: {source}) ==",
        vi: "== Nén Btrfs (compsize: {path}, nguồn: {source}) =="
    },
    "cli.analyze.btrfs_compsize_summary" => {
        en: "  Uncompressed: {uncomp} | Disk Compressed: {comp} | Referenced: {refr} | Ratio: {ratio}%",
        vi: "  Chưa nén: {uncomp} | Đã nén trên đĩa: {comp} | Đang tham chiếu: {refr} | Tỉ lệ: {ratio}%"
    },
    "cli.analyze.btrfs_codec_line" => {
        en: "    - {codec} disk={comp}  uncompressed={uncomp}  referenced={refr}",
        vi: "    - {codec} trên đĩa={comp}  chưa nén={uncomp}  tham chiếu={refr}"
    },
    "cli.analyze.btrfs_qgroups_section" => {
        en: "== Btrfs Qgroups ({count}) ==",
        vi: "== Btrfs Qgroup ({count}) =="
    },
    "cli.analyze.col_subvol" => { en: "SUBVOLUME", vi: "SUBVOLUME" },
    "cli.analyze.large_header" => {
        en: "== Large Files (>= {size}) ==",
        vi: "== Tệp lớn (>= {size}) =="
    },
    "cli.analyze.large_empty" => {
        en: "(no matching large files found)",
        vi: "(không tìm thấy tệp lớn phù hợp)"
    },
    "cli.analyze.col_size" => { en: "SIZE", vi: "DUNG LƯỢNG" },
    "cli.analyze.col_age" => { en: "AGE", vi: "TUỔI" },
    "cli.analyze.col_path" => { en: "PATH", vi: "ĐƯỜNG DẪN" },
    "cli.analyze.hidden_insights_header" => {
        en: "== Hidden Space Insights ==",
        vi: "== Phân tích dung lượng ẩn =="
    },
    "cli.analyze.col_insight" => { en: "INSIGHT", vi: "PHÁT HIỆN" },
    "cli.analyze.hidden_hint" => { en: "              Hint: {hint}", vi: "              Gợi ý: {hint}" },
    "cli.analyze.pkg_header" => {
        en: "Package Disk Ownership Lens: {root} (manager: {mgr}, {files})",
        vi: "Phân tích quyền sở hữu gói trên đĩa: {root} (trình q.lý: {mgr}, {files})"
    },
    "cli.analyze.pkg_packaged" => {
        en: "  Packaged:   {files} ({bytes})",
        vi: "  Thuộc gói:  {files} ({bytes})"
    },
    "cli.analyze.pkg_unpackaged" => {
        en: "  Unpackaged: {files} ({bytes})",
        vi: "  Ngoài gói:  {files} ({bytes})"
    },
    "cli.analyze.pkg_buckets_header" => {
        en: "== Top Package-Owned Buckets ({count}) ==",
        vi: "== Nhóm thuộc gói chiếm nhiều dung lượng nhất ({count}) =="
    },
    "cli.analyze.pkg_buckets_empty" => {
        en: "(no package-owned buckets)",
        vi: "(không có nhóm thuộc gói nào)"
    },
    "cli.analyze.col_package" => { en: "PACKAGE", vi: "GÓI" },
    "cli.analyze.col_manager" => { en: "MANAGER", vi: "TRÌNH Q.LÝ" },
    "cli.analyze.col_files" => { en: "FILES", vi: "TỆP" },
    "cli.analyze.pkg_unpackaged_header" => {
        en: "== Top Unpackaged Files ({count}) ==",
        vi: "== Tệp ngoài gói lớn nhất ({count}) =="
    },
    "cli.analyze.pkg_unpackaged_empty" => {
        en: "(no unpackaged files)",
        vi: "(không có tệp ngoài gói nào)"
    },
    "cli.analyze.dupes_header" => {
        en: "Duplicate Scan: {root} (min-size: {min}, scanned: {files}, {groups}, wasted: {wasted})",
        vi: "Quét tệp trùng: {root} (cỡ tối thiểu: {min}, đã quét: {files}, {groups}, lãng phí: {wasted})"
    },
    "cli.analyze.dupes_empty" => {
        en: "(no duplicate files found)",
        vi: "(không tìm thấy tệp trùng nào)"
    },
    "cli.analyze.dupes_group_line" => {
        en: "\nGroup #{idx} [blake3:{hash}] size={size} wasted={wasted} ({files}):",
        vi: "\nNhóm #{idx} [blake3:{hash}] kích thước={size} lãng phí={wasted} ({files}):"
    },
    "cli.analyze.empty_dirs_header" => {
        en: "\n== Empty Directories ({count}) ==",
        vi: "\n== Thư mục rỗng ({count}) =="
    },
    "cli.analyze.broken_symlinks_header" => {
        en: "\n== Broken Symlinks ({count}) ==",
        vi: "\n== Liên kết tượng trưng hỏng ({count}) =="
    },
    "cli.analyze.media_cleanup_header" => {
        en: "== Media Duplicate Cleanup ==",
        vi: "== Dọn đa phương tiện trùng =="
    },
    "cli.analyze.emitted_dupes_script" => {
        en: "Emitted auditable deduplication script (no deletions executed): {path}",
        vi: "Đã xuất kịch bản khử trùng kiểm chứng được (chưa xóa gì): {path}"
    },
    "cli.analyze.dedupe_summary_header" => {
        en: "== Deduplication Summary (action: {action}, dry_run: {dry_run}, groups: {groups}, attempted: {attempted}, succeeded: {succeeded}, skipped_unsupported: {unsupported}, failed: {failed}, reclaimed: {reclaimed}) ==",
        vi: "== Tóm tắt khử trùng (hành động: {action}, chạy_thử: {dry_run}, nhóm: {groups}, đã thử: {attempted}, thành công: {succeeded}, không hỗ trợ: {unsupported}, thất bại: {failed}, thu hồi: {reclaimed}) =="
    },
    "cli.analyze.dedupe_empty" => {
        en: "(no duplicate groups to process)",
        vi: "(không có nhóm tệp trùng nào để xử lý)"
    },
    "cli.analyze.dedupe_keep" => { en: "  Keep: {path}", vi: "  Giữ lại: {path}" },
    "cli.analyze.status_dry_run" => { en: "DryRun", vi: "Chạy thử" },
    "cli.analyze.status_ok" => { en: "OK", vi: "ỔN" },
    "cli.analyze.status_skipped" => { en: "Skipped", vi: "Bỏ qua" },
    "cli.analyze.status_failed" => { en: "Failed", vi: "Thất bại" },
    "cli.analyze.snap_saved" => {
        en: "Saved Disk Snapshot: {id} (root: {root}, label: {label}, size: {size}, {files}, {dirs})",
        vi: "Đã lưu bản chụp đĩa: {id} (gốc: {root}, nhãn: {label}, dung lượng: {size}, {files}, {dirs})"
    },
    "cli.analyze.snaps_list_header" => {
        en: "Saved Disk Snapshots ({count})",
        vi: "Bản chụp đĩa đã lưu ({count})"
    },
    "cli.analyze.snaps_empty" => {
        en: "(no saved disk snapshots)",
        vi: "(không có bản chụp đĩa nào đã lưu)"
    },
    "cli.analyze.col_snap_id" => { en: "SNAPSHOT ID", vi: "MÃ BẢN CHỤP" },
    "cli.analyze.col_dirs" => { en: "DIRS", vi: "THƯ MỤC" },
    "cli.analyze.col_label" => { en: "LABEL", vi: "NHÃN" },
    "cli.analyze.col_root" => { en: "ROOT", vi: "GỐC" },
    "cli.analyze.col_delta" => { en: "DELTA", vi: "CHÊNH LỆCH" },
    "cli.analyze.col_before" => { en: "BEFORE", vi: "TRƯỚC" },
    "cli.analyze.col_after" => { en: "AFTER", vi: "SAU" },
    "cli.analyze.col_type" => { en: "TYPE", vi: "LOẠI" },
    "cli.analyze.type_dir" => { en: "dir", vi: "thư mục" },
    "cli.analyze.type_file" => { en: "file", vi: "tệp" },
    "cli.analyze.snap_diff_header" => {
        en: "Disk Snapshot Diff (before: {before}, after: {after}, net delta: {delta})",
        vi: "So sánh bản chụp đĩa (trước: {before}, sau: {after}, chênh lệch ròng: {delta})"
    },
    "cli.analyze.diff_grew" => { en: "Top Growing Paths", vi: "Đường dẫn tăng nhiều nhất" },
    "cli.analyze.diff_shrunk" => { en: "Top Shrinking Paths", vi: "Đường dẫn giảm nhiều nhất" },
    "cli.analyze.diff_added" => { en: "Added Paths", vi: "Đường dẫn đã thêm" },
    "cli.analyze.diff_removed" => { en: "Removed Paths", vi: "Đường dẫn đã xóa" },
    "cli.analyze.kind_image" => { en: "image", vi: "ảnh" },
    "cli.analyze.kind_audio" => { en: "audio", vi: "âm thanh" },
    "cli.analyze.kind_video" => { en: "video", vi: "video" },
    "cli.analyze.lossless" => { en: "lossless", vi: "không nén" },
    "cli.analyze.media_dupes_header" => {
        en: "Media Duplicate Scan: {root} (images: {images}, audio: {audio}, video: {video}, cache_hits: {hits}, {groups}, wasted: {wasted})",
        vi: "Quét đa phương tiện trùng: {root} (ảnh: {images}, âm thanh: {audio}, video: {video}, trúng đệm: {hits}, {groups}, lãng phí: {wasted})"
    },
    "cli.analyze.media_no_ffmpeg" => {
        en: "  Hint: video scanning was skipped because `ffmpeg` was not found in PATH.",
        vi: "  Gợi ý: đã bỏ qua quét video vì không tìm thấy `ffmpeg` trong PATH."
    },
    "cli.analyze.media_empty" => {
        en: "(no media duplicate groups found)",
        vi: "(không tìm thấy nhóm đa phương tiện trùng nào)"
    },
    "cli.analyze.media_group_line" => {
        en: "\nGroup #{idx} [{kind}] key={key} distance={dist} wasted={wasted} ({items}):",
        vi: "\nNhóm #{idx} [{kind}] khóa={key} khoảng cách={dist} lãng phí={wasted} ({items}):"
    },
    "cli.analyze.media_keep_badge" => { en: "[Keep] ", vi: "[Giữ] " },
    "cli.analyze.broken_header" => {
        en: "Broken & Mismatched Files Scan: {root} (scanned: {files}, broken: {broken}, mismatched: {mismatched})",
        vi: "Quét tệp hỏng & sai phần mở rộng: {root} (đã quét: {files}, hỏng: {broken}, sai đuôi: {mismatched})"
    },
    "cli.analyze.broken_section" => {
        en: "\n== Broken Files ({count}) ==",
        vi: "\n== Tệp bị hỏng ({count}) =="
    },
    "cli.analyze.mismatched_section" => {
        en: "\n== Mismatched Extensions ({count}) ==",
        vi: "\n== Phần mở rộng không khớp ({count}) =="
    },
    "cli.analyze.emit_script_extent_err" => {
        en: "--emit-script is not supported with --action extent-dedupe (Linux FIDEDUPERANGE ioctl has no portable shell command); run `broomie dupes --action extent-dedupe` directly (add `--dry-run` to preview)",
        vi: "--emit-script không được hỗ trợ với --action extent-dedupe (ioctl FIDEDUPERANGE của Linux không có lệnh shell khả chuyển); chạy trực tiếp `broomie dupes --action extent-dedupe` (thêm `--dry-run` để xem trước)"
    },
    "cli.analyze.emit_script_reflink_ps1_err" => {
        en: "--emit-script .ps1 is not supported with --action reflink; emit a .sh script on Linux/macOS or use `--action hardlink`",
        vi: "--emit-script .ps1 không hỗ trợ --action reflink; hãy xuất kịch bản .sh trên Linux/macOS hoặc dùng `--action hardlink`"
    },
    "cli.analyze.color_by_type" => { en: ", color-by: type", vi: ", tô màu: type" },
    "cli.analyze.color_by_age" => { en: ", color-by: age", vi: ", tô màu: age" },
    "cli.analyze.color_by_size" => { en: ", color-by: size", vi: ", tô màu: size" },
    "cli.analyze.top_entries_header" => {
        en: "== Top Entries (limit {top}{color}) ==",
        vi: "== Mục lớn nhất (giới hạn {top}{color}) =="
    },
    "cli.analyze.no_children" => { en: "(no child entries)", vi: "(không có mục con)" },
    "cli.analyze.col_tag" => { en: "TAG", vi: "NHÃN" },
    "cli.analyze.flat_header" => {
        en: "== Global Flat Top Files ({count}, basis: {basis}) ==",
        vi: "== Tệp phẳng lớn nhất toàn cục ({count}, cơ sở: {basis}) =="
    },
    "cli.analyze.col_allocated" => { en: "ALLOCATED", vi: "ĐÃ CẤP PHÁT" },
    "cli.analyze.col_apparent" => { en: "APPARENT", vi: "BIỂU KIẾN" },
    "cli.analyze.col_ext" => { en: "EXT", vi: "ĐUÔI" },
    "cli.analyze.ext_header" => {
        en: "== Extension Breakdown ({count}, basis: {basis}) ==",
        vi: "== Phân rã theo phần mở rộng ({count}, cơ sở: {basis}) =="
    },
    "cli.analyze.col_share" => { en: "SHARE", vi: "TỈ LỆ" },
    "cli.analyze.col_category" => { en: "CATEGORY", vi: "DANH MỤC" },
    "cli.analyze.age_mime_header" => {
        en: "== Age Matrix & MIME Histogram (basis: {basis}) ==",
        vi: "== Ma trận tuổi tệp & Biểu đồ MIME (cơ sở: {basis}) =="
    },
    "cli.recover.fill_mode_empty" => {
        en: "--fill-mode marker must not be empty",
        vi: "ký hiệu --fill-mode không được để trống"
    },
    "cli.recover.overwrite_refused" => {
        en: "refusing to overwrite existing output image `{path}` without --force or --map resume",
        vi: "từ chối ghi đè ảnh đĩa đích đã tồn tại `{path}` khi không có --force hoặc --map để tiếp tục"
    },
    "cli.recover.image_dry_run" => {
        en: "[DRY-RUN] Would create disk image: {src} -> {img} (map: {map}, resume: {resume}, force: {force})",
        vi: "[CHẠY THỬ] Sẽ tạo ảnh đĩa: {src} -> {img} (bản đồ: {map}, tiếp tục: {resume}, ghi đè: {force})"
    },
    "cli.recover.note_resume_map" => {
        en: " (resuming with map)",
        vi: " (tiếp tục bằng tệp bản đồ)"
    },
    "cli.recover.note_force_overwrite" => {
        en: " (--force overwrite)",
        vi: " (ghi đè --force)"
    },
    "cli.recover.mode_ddrescue" => {
        en: "4-phase ddrescue disk image",
        vi: "ảnh đĩa ddrescue 4 pha"
    },
    "cli.recover.mode_disk_image" => { en: "disk image", vi: "ảnh đĩa" },
    "cli.recover.confirm_image" => {
        en: "Create {mode} `{src}` -> `{dst}`{note}?",
        vi: "Tạo {mode} `{src}` -> `{dst}`{note}?"
    },
    "cli.recover.image_aborted" => {
        en: "disk image aborted by user",
        vi: "người dùng đã hủy tạo ảnh đĩa"
    },
    "cli.recover.missing_ddrescue_opts" => {
        en: "missing ddrescue options",
        vi: "thiếu tùy chọn ddrescue"
    },
    "cli.recover.detach_with_unlock" => {
        en: "--detach cannot be combined with --unlock-* (unlock credentials never cross daemon IPC)",
        vi: "--detach không thể dùng chung với --unlock-* (khóa mở mã hóa không bao giờ đi qua IPC tiến trình nền)"
    },
    "cli.recover.detach_unsupported" => {
        en: "command does not support --detach",
        vi: "lệnh không hỗ trợ --detach"
    },
    "cli.recover.snap_restore_prompt" => {
        en: "Restore {paths} from snapshot `{id}` to `{dest}`?",
        vi: "Khôi phục {paths} từ bản chụp `{id}` tới `{dest}`?"
    },
    "cli.recover.snap_restore_aborted" => {
        en: "snapshot restore aborted by user",
        vi: "người dùng đã hủy khôi phục bản chụp"
    },
    "cli.recover.title_snap_restore" => { en: "Snapshot Restore", vi: "Khôi phục bản chụp" },
    "cli.recover.title_undo" => { en: "1-Click Undo", vi: "Hoàn tác 1 chạm" },
    "cli.recover.title_trash_restore" => { en: "Trash Restore", vi: "Khôi phục Thùng rác" },
    "cli.recover.title_export" => { en: "Recovery Export", vi: "Xuất dữ liệu khôi phục" },
    "cli.recover.undo_session_not_found" => {
        en: "undo session '{id}' not found in live Trash",
        vi: "không tìm thấy phiên hoàn tác '{id}' trong Thùng rác hiện tại"
    },
    "cli.recover.no_undo_sessions" => {
        en: "no reversible Broomie clean sessions found",
        vi: "không tìm thấy phiên dọn dẹp Broomie nào có thể hoàn tác"
    },
    "cli.recover.undo_cannot_match" => {
        en: "clean session '{id}' cannot match items in {path}: {hint}",
        vi: "phiên dọn '{id}' không thể khớp mục trong {path}: {hint}"
    },
    "cli.recover.undo_no_items" => {
        en: "clean session '{id}' has no matched items remaining in Trash",
        vi: "phiên dọn '{id}' không còn mục khớp nào trong Thùng rác"
    },
    "cli.recover.undo_prompt" => {
        en: "Undo clean session `{id}` ({items}, {bytes})?",
        vi: "Hoàn tác phiên dọn `{id}` ({items}, {bytes})?"
    },
    "cli.recover.undo_cancelled_line" => {
        en: "Recovery undo cancelled.",
        vi: "Đã hủy hoàn tác khôi phục."
    },
    "cli.recover.undo_aborted" => {
        en: "recovery undo aborted by user",
        vi: "người dùng đã hủy hoàn tác khôi phục"
    },
    "cli.recover.empty_trash_prompt" => {
        en: "Permanently empty OS Trash / Recycle Bin? This permanently deletes all trashed items and cannot be undone.",
        vi: "Dọn sạch vĩnh viễn Thùng rác hệ điều hành? Thao tác này xóa vĩnh viễn mọi mục trong thùng rác và không thể hoàn tác."
    },
    "cli.recover.empty_trash_aborted" => {
        en: "empty trash aborted by user",
        vi: "người dùng đã hủy dọn sạch Thùng rác"
    },
    "cli.recover.dest_to_suffix" => { en: " to `{dest}`", vi: " tới `{dest}`" },
    "cli.recover.trash_restore_prompt" => {
        en: "Restore {items} from Trash{dest}?",
        vi: "Khôi phục {items} từ Thùng rác{dest}?"
    },
    "cli.recover.trash_restore_aborted" => {
        en: "trash restore aborted by user",
        vi: "người dùng đã hủy khôi phục từ Thùng rác"
    },
    "cli.recover.notice_line" => {
        en: "Notice ({path}): {hint}",
        vi: "Thông báo ({path}): {hint}"
    },
    "cli.recover.reversible_sessions" => {
        en: "Reversible Broomie Sessions: {count}",
        vi: "Phiên Broomie có thể hoàn tác: {count}"
    },
    "cli.recover.session_summary_line" => {
        en: "  {id}  {items}  {bytes}",
        vi: "  {id}  {items}  {bytes}"
    },
    "cli.recover.os_trash_items" => {
        en: "\nOS Trash Items: {count}",
        vi: "\nMục trong Thùng rác HĐH: {count}"
    },
    "cli.recover.col_orig_path" => { en: "ORIGINAL PATH", vi: "ĐƯỜNG DẪN GỐC" },
    "cli.recover.no_snapshots" => {
        en: "No read-only snapshots found.",
        vi: "Không tìm thấy bản chụp chỉ đọc nào."
    },
    "cli.recover.col_provider" => { en: "PROVIDER", vi: "NHÀ CUNG CẤP" },
    "cli.recover.col_volume" => { en: "VOLUME", vi: "PHÂN VÙNG" },
    "cli.recover.snap_browse_header" => {
        en: "Snapshot {id} ({rel}): {entries}",
        vi: "Bản chụp {id} ({rel}): {entries}"
    },
    "cli.recover.inspect_source_line" => {
        en: "Source: {path} ({bytes})",
        vi: "Nguồn: {path} ({bytes})"
    },
    "cli.recover.inspect_fs_line" => {
        en: "Filesystem: {fs} | Scheme: {scheme} | Encryption: {enc}",
        vi: "Hệ thống tệp: {fs} | Lược đồ: {scheme} | Mã hóa: {enc}"
    },
    "cli.recover.perm_denied" => { en: "permission denied", vi: "bị từ chối quyền" },
    "cli.recover.inspect_notice" => {
        en: "NOTICE: {reason} ({hint})",
        vi: "THÔNG BÁO: {reason} ({hint})"
    },
    "cli.recover.warning_line" => { en: "WARNING: {msg}", vi: "CẢNH BÁO: {msg}" },
    "cli.recover.warning_indent" => { en: "  WARNING: {msg}", vi: "  CẢNH BÁO: {msg}" },
    "cli.recover.partitions_count" => {
        en: "Partitions: {count}",
        vi: "Phân vùng: {count}"
    },
    "cli.recover.partition_line" => {
        en: "  #{idx} {ptype} offset={offset} size={size}",
        vi: "  #{idx} {ptype} vị trí={offset} dung lượng={size}"
    },
    "cli.recover.unlock_requires_inspect" => {
        en: "--unlock-* on `recover drives` requires `--inspect <SOURCE>`",
        vi: "--unlock-* trên `recover drives` yêu cầu `--inspect <NGUỒN>`"
    },
    "cli.recover.no_drives" => {
        en: "No drives or volumes detected.",
        vi: "Không phát hiện ổ đĩa hoặc phân vùng nào."
    },
    "cli.recover.col_device" => { en: "DEVICE", vi: "THIẾT BỊ" },
    "cli.recover.col_fs" => { en: "FS", vi: "HỆ TỆP" },
    "cli.recover.col_flags" => { en: "FLAGS", vi: "CỜ" },
    "cli.recover.flag_system" => { en: "SYSTEM", vi: "HỆ THỐNG" },
    "cli.recover.scan_session_header" => {
        en: "Recovery Scan Session: {id} (FS: {fs}, Scanned: {scanned} / {total}, Carver Catalog: {formats} supported carving formats)",
        vi: "Phiên quét khôi phục: {id} (Hệ tệp: {fs}, Đã quét: {scanned} / {total}, Danh mục nhận diện: {formats} định dạng hỗ trợ)"
    },
    "cli.recover.candidates_found" => {
        en: "Candidates found: {count}",
        vi: "Ứng viên tìm thấy: {count}"
    },
    "cli.recover.export_prompt" => {
        en: "Export {candidates} from session `{id}` to `{dest}`?",
        vi: "Xuất {candidates} từ phiên `{id}` tới `{dest}`?"
    },
    "cli.recover.export_aborted" => {
        en: "recovery export aborted by user",
        vi: "người dùng đã hủy xuất dữ liệu khôi phục"
    },
    "cli.recover.disk_image_header" => {
        en: "Disk Image: {src} -> {img}",
        vi: "Ảnh đĩa: {src} -> {img}"
    },
    "cli.recover.disk_image_stats" => {
        en: "Map: {map} | Written: {written} / {total} | Bad sectors: {bad} ({unreadable} bytes)",
        vi: "Bản đồ: {map} | Đã ghi: {written} / {total} | Sector lỗi: {bad} ({unreadable} byte)"
    },
    "cli.recover.heatmap_empty" => { en: "(empty)", vi: "(rỗng)" },
    "cli.recover.ddrescue_header" => {
        en: "ddrescue Image: {src} -> {img}",
        vi: "Ảnh ddrescue: {src} -> {img}"
    },
    "cli.recover.phase_copy" => { en: "Copy", vi: "Sao chép" },
    "cli.recover.phase_trim" => { en: "Trim", vi: "Cắt tỉa" },
    "cli.recover.phase_scrape" => { en: "Scrape", vi: "Thu vét" },
    "cli.recover.phase_retry" => { en: "Retry", vi: "Thử lại" },
    "cli.recover.ddrescue_phases" => {
        en: "Phases: {chain} (retries: {retries}, completed: {completed}, cancelled: {cancelled})",
        vi: "Pha: {chain} (thử lại: {retries}, hoàn tất: {completed}, đã hủy: {cancelled})"
    },
    "cli.recover.ddrescue_mapfile" => {
        en: "Mapfile (GNU): {path}",
        vi: "Tệp ánh xạ (GNU): {path}"
    },
    "cli.recover.ddrescue_rescued" => {
        en: "Rescued: {rescued} / {total} | Bad: {bad} ({ranges}) | Remaining: non-trimmed={nt}, non-scraped={ns}, non-tried={nu}",
        vi: "Đã cứu: {rescued} / {total} | Lỗi: {bad} ({ranges}) | Còn lại: chưa tỉa={nt}, chưa vét={ns}, chưa thử={nu}"
    },
    "cli.recover.heatmap_header" => {
        en: "Bad-Sector Heatmap ({bins}):",
        vi: "Bản đồ nhiệt sector lỗi ({bins}):"
    },
    "cli.recover.heatmap_legend" => {
        en: "  Legend: [+] Rescued  [-] Bad  [*] Non-trimmed  [/] Non-scraped  [?] Untried",
        vi: "  Chú giải: [+] Đã cứu  [-] Lỗi  [*] Chưa tỉa  [/] Chưa vét  [?] Chưa thử"
    },
    "cli.recover.bad_range_line" => {
        en: "  Bad range: offset={offset} len={len}",
        vi: "  Dải lỗi: vị trí={offset} dài={len}"
    },
    "cli.recover.part_not_found" => {
        en: "partition index {idx} not found in `{path}` (discovered: {discovered})",
        vi: "không tìm thấy phân vùng chỉ mục {idx} trong `{path}` (đã phát hiện: {discovered})"
    },
    "cli.recover.disc_primary_gpt" => { en: "PrimaryGPT", vi: "GPT Chính" },
    "cli.recover.disc_backup_gpt" => { en: "BackupGPT", vi: "GPT Dự phòng" },
    "cli.recover.disc_mbr" => { en: "MBR", vi: "MBR" },
    "cli.recover.disc_sig_scan" => { en: "SigScan", vi: "Quét chữ ký" },
    "cli.recover.part_existing" => { en: "Existing", vi: "Hiện có" },
    "cli.recover.part_deleted" => { en: "DeletedOrLost", vi: "Đã xóa/mất" },
    "cli.recover.part_backup_rec" => { en: "BackupRecovered", vi: "Khôi phục từ bản dự phòng" },
    "cli.recover.conf_high" => { en: "High", vi: "Cao" },
    "cli.recover.conf_medium" => { en: "Medium", vi: "Trung bình" },
    "cli.recover.conf_low" => { en: "Low", vi: "Thấp" },
    "cli.recover.read_only_line" => {
        en: "[READ-ONLY] {notice}",
        vi: "[CHỈ ĐỌC] {notice}"
    },
    "cli.recover.lost_part_header" => {
        en: "Lost Partition Search: {path} (size: {size}, sector: {sector} B, primary: {scheme}, backup_gpt_valid: {backup})",
        vi: "Tìm phân vùng bị mất: {path} (dung lượng: {size}, sector: {sector} B, chính: {scheme}, backup_gpt_hợp_lệ: {backup})"
    },
    "cli.recover.no_partitions" => {
        en: "(no partitions discovered)",
        vi: "(không phát hiện phân vùng nào)"
    },
    "cli.recover.col_index" => { en: "INDEX", vi: "CHỈ MỤC" },
    "cli.recover.col_offset" => { en: "OFFSET", vi: "VỊ TRÍ" },
    "cli.recover.col_confidence" => { en: "CONFIDENCE", vi: "ĐỘ TIN CẬY" },
    "cli.recover.virt_part_scan" => {
        en: "== Virtual Partition #{idx} Scan (strictly read-only SliceReadAt) ==",
        vi: "== Quét phân vùng ảo #{idx} (chỉ đọc nghiêm ngặt SliceReadAt) =="
    },
    "cli.recover.no_sessions" => {
        en: "No saved recovery sessions.",
        vi: "Không có phiên khôi phục nào đã lưu."
    },
    "cli.recover.col_session_id" => { en: "SESSION ID", vi: "MÃ PHIÊN" },
    "cli.recover.col_candidates" => { en: "CANDIDATES", vi: "ỨNG VIÊN" },
    "cli.recover.col_scanned" => { en: "SCANNED", vi: "ĐÃ QUÉT" },
    "cli.recover.session_detail_header" => {
        en: "Session: {id} ({status}, FS: {fs}, Mode: {mode})",
        vi: "Phiên: {id} ({status}, Hệ tệp: {fs}, Chế độ: {mode})"
    },
    "cli.recover.candidates_shown" => {
        en: "Candidates shown: {count}",
        vi: "Ứng viên hiển thị: {count}"
    },
    "cli.recover.session_del_dry" => {
        en: "[DRY-RUN] Would delete recovery session '{id}'.",
        vi: "[CHẠY THỬ] Sẽ xóa phiên khôi phục '{id}'."
    },
    "cli.recover.session_del_prompt" => {
        en: "Delete saved recovery session `{id}`?",
        vi: "Xóa phiên khôi phục đã lưu `{id}`?"
    },
    "cli.recover.session_del_aborted" => {
        en: "recovery session delete aborted by user",
        vi: "người dùng đã hủy xóa phiên khôi phục"
    },
    "cli.recover.session_not_found" => {
        en: "Recovery session '{id}' not found.",
        vi: "Không tìm thấy phiên khôi phục '{id}'."
    },
    "cli.recover.session_not_found_err" => {
        en: "recovery session '{id}' was not found",
        vi: "không tìm thấy phiên khôi phục '{id}'"
    },
    "cli.recover.session_deleted" => {
        en: "Deleted recovery session '{id}'.",
        vi: "Đã xóa phiên khôi phục '{id}'."
    },
    "cli.recover.mp4_prompt" => {
        en: "Repair broken MP4 `{broken}` using reference `{reference}` into `{out}`?",
        vi: "Sửa tệp MP4 hỏng `{broken}` dựa theo tệp mẫu `{reference}` vào `{out}`?"
    },
    "cli.recover.mp4_aborted" => {
        en: "MP4 repair aborted by user",
        vi: "người dùng đã hủy sửa MP4"
    },
    "cli.recover.macb_header" => {
        en: "Forensic MACB Timeline: {events}, {clusters} (window: {window}s)",
        vi: "Dòng thời gian pháp y MACB: {events}, {clusters} (cửa sổ: {window}g)"
    },
    "cli.recover.macb_empty" => {
        en: "(no timestamped recovery entries)",
        vi: "(không có mục khôi phục nào có dấu thời gian)"
    },
    "cli.recover.col_timestamp" => { en: "TIMESTAMP (UTC)", vi: "DẤU THỜI GIAN" },
    "cli.recover.missing_pattern" => {
        en: "at least one non-empty --pattern must be provided",
        vi: "phải cung cấp ít nhất một --pattern không rỗng"
    },
    "cli.recover.search_header" => {
        en: "Keyword Search: scanned {bytes} | hits: {hits} (truncated: {truncated}, cancelled: {cancelled})",
        vi: "Tìm kiếm từ khóa: đã quét {bytes} | khớp: {hits} (bị cắt: {truncated}, đã hủy: {cancelled})"
    },
    "cli.recover.zone_unalloc" => { en: "unalloc", vi: "chưa cấp phát" },
    "cli.recover.zone_raw" => { en: "raw", vi: "thô" },
    "cli.recover.search_hit_line" => {
        en: "  @0x{offset} [{zone}] pattern='{pattern}' match='{matched}' preview='{preview}'",
        vi: "  @0x{offset} [{zone}] mẫu='{pattern}' khớp='{matched}' xem trước='{preview}'"
    },
    "cli.recover.snapper_diff_header" => {
        en: "Snapper Diff ({cfg} {pre}..{post}): created={created}, deleted={deleted}, modified={modified}",
        vi: "So sánh Snapper ({cfg} {pre}..{post}): tạo mới={created}, đã xóa={deleted}, đã sửa={modified}"
    },
    "cli.recover.snapper_rollback_prompt" => {
        en: "Roll back Snapper config `{cfg}` to snapshot #{id}?",
        vi: "Hoàn nguyên cấu hình Snapper `{cfg}` về bản chụp #{id}?"
    },
    "cli.recover.snapper_rollback_aborted" => {
        en: "snapper rollback aborted by user",
        vi: "người dùng đã hủy hoàn nguyên Snapper"
    },
    "cli.recover.snapper_rollback_line" => {
        en: "Snapper Rollback{mode_tag} ({cfg} -> #{id}): succeeded={succeeded} | cmd: `{cmd}`",
        vi: "Hoàn nguyên Snapper{mode_tag} ({cfg} -> #{id}): thành công={succeeded} | lệnh: `{cmd}`"
    },
    "cli.recover.unlock_key_missing" => {
        en: "unlock key file `{path}` does not exist",
        vi: "tệp khóa giải mã `{path}` không tồn tại"
    },
    "cli.recover.unlock_key_stat" => {
        en: "failed to stat unlock key file `{path}`: {err}",
        vi: "không thể đọc thông tin tệp khóa `{path}`: {err}"
    },
    "cli.recover.unlock_key_symlink" => {
        en: "refusing symbolic link unlock key file `{path}`",
        vi: "từ chối tệp khóa giải mã là liên kết tượng trưng `{path}`"
    },
    "cli.recover.unlock_key_not_regular" => {
        en: "unlock key file `{path}` must be a regular file",
        vi: "tệp khóa giải mã `{path}` phải là tệp thông thường"
    },
    "cli.recover.unlock_key_too_large" => {
        en: "unlock key file `{path}` exceeds {max} bytes",
        vi: "tệp khóa giải mã `{path}` vượt quá {max} byte"
    },
    "cli.recover.unlock_key_invalid_utf8" => {
        en: "unlock key file `{path}` is not valid UTF-8",
        vi: "tệp khóa giải mã `{path}` không phải UTF-8 hợp lệ"
    },
    "cli.recover.unlock_key_empty_file" => {
        en: "unlock secret read from `{path}` must not be empty",
        vi: "khóa giải mã đọc từ `{path}` không được rỗng"
    },
    "cli.recover.unlock_secret_source_missing" => {
        en: "unlock secrets are accepted via stdin or key file only: pass {flags}",
        vi: "chỉ chấp nhận khóa giải mã qua stdin hoặc tệp khóa: truyền {flags}"
    },
    "cli.recover.unlock_secret_empty_stdin" => {
        en: "unlock secret read from stdin must not be empty",
        vi: "khóa giải mã đọc từ stdin không được rỗng"
    },
    "cli.recover.unlock_kind_mismatch" => {
        en: "unlocked container kind mismatch: requested {requested}, detected {detected}",
        vi: "loại vùng chứa giải mã không khớp: yêu cầu {requested}, phát hiện {detected}"
    },
    "cli.recover.exec_search_empty" => {
        en: "--exec-search requires at least one non-empty pattern",
        vi: "--exec-search yêu cầu ít nhất một mẫu không rỗng"
    },
    "cli.recover.unlock_ram_header" => {
        en: "Unlocked in RAM [READ-ONLY]: session={session} | kind={kind} | cipher={cipher} ({bits}-bit) | sector={sector} B | size={size} | session_closed={closed}",
        vi: "Đã mở khóa trong RAM [CHỈ ĐỌC]: phiên={session} | loại={kind} | thuật toán={cipher} ({bits}-bit) | sector={sector} B | dung lượng={size} | đã_đóng={closed}"
    },
    "cli.recover.unlock_ram_note" => {
        en: "  Note: In-RAM unlocked sessions exist only for the lifetime of this process and have now been closed. Pass `--scan`, `--exec-partitions`, `--exec-search`, `--exec-macb`, or `--exec-hex` (or `--unlock-*` on `recover {drives,scan,partitions,macb,search,hex,check-dest}`) to operate inside the RAM session before closing.",
        vi: "  Ghi chú: Phiên mở khóa trong RAM chỉ tồn tại trong thời gian chạy của tiến trình này và hiện đã được đóng. Hãy truyền `--scan`, `--exec-partitions`, `--exec-search`, `--exec-macb` hoặc `--exec-hex` (hoặc `--unlock-*` trên `recover {drives,scan,partitions,macb,search,hex,check-dest}`) để thao tác trước khi đóng."
    },
    "cli.recover.session_closed_line" => {
        en: "Closed unlocked recovery session '{id}'.",
        vi: "Đã đóng phiên khôi phục đã mở khóa '{id}'."
    },
    "cli.recover.hex_header" => {
        en: "Recovery Source Hex [READ-ONLY]: {path} (offset: 0x{offset}, {bytes})",
        vi: "Mã Hex nguồn khôi phục [CHỈ ĐỌC]: {path} (vị trí: 0x{offset}, {bytes})"
    },
    "cli.recover.check_dest_header" => {
        en: "Destination Isolation Check: {src} -> {dest}",
        vi: "Kiểm tra tách biệt ổ đĩa đích: {src} -> {dest}"
    },
    "cli.recover.dest_separate" => {
        en: "  Status: SEPARATE (safe target volume)",
        vi: "  Trạng thái: RIÊNG Ổ (phân vùng đích an toàn)"
    },
    "cli.recover.dest_same" => {
        en: "  Status: SAME_DRIVE (blocked: {reason})",
        vi: "  Trạng thái: CÙNG Ổ (bị chặn: {reason})"
    },
    "cli.recover.dest_unknown" => {
        en: "  Status: UNKNOWN ({reason}; pass --allow-unknown-dest if intentional)",
        vi: "  Trạng thái: KHÔNG RÕ ({reason}; truyền --allow-unknown-dest nếu cố ý)"
    },
    "cli.recover.reloaded_rules_with_path" => {
        en: "Reloaded {rules} (with `{path}`).",
        vi: "Đã nạp lại {rules} (cùng với `{path}`)."
    },
    "cli.recover.reloaded_rules" => {
        en: "Reloaded {rules}.",
        vi: "Đã nạp lại {rules}."
    },
    "cli.recover.acr_prompt" => {
        en: "Stitch fragmented camera video from `{src}` into `{out}`?",
        vi: "Ghép nối video máy quay bị phân mảnh từ `{src}` vào `{out}`?"
    },
    "cli.recover.acr_aborted" => {
        en: "ACR camera video stitch aborted by user",
        vi: "người dùng đã hủy ghép video máy quay ACR"
    },
    "cli.recover.acr_header" => {
        en: "ACR Camera Video Stitch{mode_tag}: {src} -> {out}",
        vi: "Ghép video máy quay ACR{mode_tag}: {src} -> {out}"
    },
    "cli.recover.acr_stats" => {
        en: "  Video frames: {vf} | Audio frames: {af} | GOP clusters: {gop} | LRV skipped: {lrv} | Telemetry packets: {tel} | Written: {written}",
        vi: "  Khung hình video: {vf} | Khung âm thanh: {af} | Cụm GOP: {gop} | Bỏ qua LRV: {lrv} | Gói telemetry: {tel} | Đã ghi: {written}"
    },
    "cli.recover.acr_output_line" => { en: "  Output: {path}", vi: "  Đầu ra: {path}" },
    "cli.recover.raid_header" => {
        en: "Virtual RAID [READ-ONLY]: session={session} | level={level} | layout={layout} | chunk={chunk} | members={present}/{total} | degraded={degraded} | reconstructable={recon} | logical={logical}",
        vi: "RAID ảo [CHỈ ĐỌC]: phiên={session} | mức={level} | bố cục={layout} | khối={chunk} | thành viên={present}/{total} | suy giảm={degraded} | tái tạo được={recon} | logic={logical}"
    },
    "cli.recover.raid_missing_slots" => {
        en: "  Missing slots: {slots}",
        vi: "  Khe thiếu: {slots}"
    },
    "cli.recover.raid_solve_header" => {
        en: "Blind RAID Solver [READ-ONLY]: disks={disks} | evaluated={evaluated} | top={shown}",
        vi: "Giải mã RAID mù [CHỈ ĐỌC]: ổ đĩa={disks} | đã thử={evaluated} | hàng đầu={shown}"
    },
    "cli.recover.raid_solve_empty" => {
        en: "No candidate RAID geometries could be ranked.",
        vi: "Không xếp hạng được cấu trúc RAID ứng viên nào."
    },
    "cli.recover.raid_solve_row" => {
        en: "  #{rank} [{conf}%] level={level} layout={layout} chunk={chunk} order={order} parity={parity}% continuity={cont}% fs={fs}",
        vi: "  #{rank} [{conf}%] mức={level} bố cục={layout} khối={chunk} thứ tự={order} chẵn lẻ={parity}% liên tục={cont}% fs={fs}"
    },
    "cli.recover.raid_solve_cmd" => {
        en: "      run: {cmd}",
        vi: "      chạy: {cmd}"
    },
    "cli.recover.bscan_exported" => {
        en: "Portable .bscan exported [0o600]: {path} | candidates={count} | resume_offset={offset} | blake3={blake3}",
        vi: "Đã xuất tệp .bscan di động [0o600]: {path} | ứng viên={count} | vị trí tiếp tục={offset} | blake3={blake3}"
    },
    "cli.recover.bscan_redacted" => {
        en: "  Notice: sensitive in-RAM unlock/key fields were excluded from the portable .bscan bundle.",
        vi: "  Lưu ý: các trường khóa/mở khóa nhạy cảm trong RAM đã được loại bỏ khỏi gói .bscan di động."
    },
    "cli.recover.bscan_imported" => {
        en: "Portable .bscan verified [BLAKE3 OK]: session={session} | fs={fs} | candidates={count} | scanned={scanned}/{total} | resume_offset={offset}",
        vi: "Đã xác minh .bscan di động [BLAKE3 OK]: phiên={session} | fs={fs} | ứng viên={count} | đã quét={scanned}/{total} | vị trí tiếp tục={offset}"
    },
    "cli.recover.remote_scan_header" => {
        en: "Remote SSH NAS Scan [READ-ONLY]: uri={uri} | fs={fs} | size={size} | candidates={count}",
        vi: "Quét NAS SSH từ xa [CHỈ ĐỌC]: uri={uri} | fs={fs} | kích thước={size} | ứng viên={count}"
    },
    "cli.recover.remote_export_done" => {
        en: "Remote SSH Local Extraction: exported={ok} skipped={skip} failed={fail} bytes={bytes} -> {dest}",
        vi: "Xuất cục bộ từ SSH từ xa: thành công={ok} bỏ qua={skip} thất bại={fail} dung lượng={bytes} -> {dest}"
    },
    "cli.recover.mp4_header" => {
        en: "MP4 Repair{mode_tag}: {broken} -> {out}",
        vi: "Sửa MP4{mode_tag}: {broken} -> {out}"
    },
    "cli.recover.mp4_ref_line" => {
        en: "  Reference: {path} ({tracks})",
        vi: "  Tệp mẫu:   {path} ({tracks})"
    },
    "cli.recover.mp4_samples" => {
        en: "  Samples:   video={vid} | audio={aud} | est. duration={dur}s | strategy={strategy} | drift_comp={drift}ms",
        vi: "  Mẫu:       video={vid} | âm thanh={aud} | thời lượng={dur}s | chiến lược={strategy} | bù trôi={drift}ms"
    },
    "cli.recover.mp4_payload" => {
        en: "  Payload:   mdat offset={offset} size={size} | written={written}",
        vi: "  Dữ liệu:   mdat vị trí={offset} kích thước={size} | đã ghi={written}"
    },
    "cli.recover.empty_trash_dry" => {
        en: "Dry-run: would permanently delete {items} from OS Trash ({bytes}).",
        vi: "Chạy thử: sẽ xóa vĩnh viễn {items} khỏi Thùng rác HĐH ({bytes})."
    },
    "cli.recover.empty_trash_already" => {
        en: "OS Trash is already empty.",
        vi: "Thùng rác hệ điều hành đã trống."
    },
    "cli.recover.empty_trash_done" => {
        en: "Emptied OS Trash: {items} permanently deleted ({freed} freed, {failed} failed).",
        vi: "Đã dọn sạch Thùng rác HĐH: xóa vĩnh viễn {items} (giải phóng {freed}, thất bại {failed})."
    },
    "cli.recover.error_path_line" => {
        en: "  ERROR {path}: {err}",
        vi: "  LỖI {path}: {err}"
    },
    "cli.recover.export_summary_header" => {
        en: "{title}{mode_tag}: requested={req} succeeded={ok} skipped={skip} failed={fail} bytes={bytes}",
        vi: "{title}{mode_tag}: yêu cầu={req} thành công={ok} bỏ qua={skip} thất bại={fail} dung lượng={bytes}"
    },
    "cli.recover.exp_failed" => { en: "FAILED", vi: "THẤT BẠI" },
    "cli.recover.exp_skipped" => { en: "SKIPPED", vi: "BỎ QUA" },
    "cli.recover.exp_would_write" => { en: "WOULD-WRITE", vi: "SẼ GHI" },
    "cli.recover.exp_restored" => { en: "RESTORED", vi: "ĐÃ KHÔI PHỤC" },
    "cli.recover.exp_err_line" => { en: "    error: {err}", vi: "    lỗi: {err}" },
    "cli.recover.enc_unencrypted" => { en: "Unencrypted", vi: "Không mã hóa" },
    "cli.recover.rec_high" => { en: "High", vi: "Cao" },
    "cli.recover.rec_partial" => { en: "Partial ({pct}%)", vi: "Một phần ({pct}%)" },
    "cli.recover.rec_overwritten" => { en: "Overwritten", vi: "Bị ghi đè" },
    "cli.recover.rec_trim" => { en: "TRIM?", vi: "TRIM?" },
    "cli.recover.rec_unverified" => { en: "Unverified", vi: "Chưa xác minh" },

    // ── M3 Update Progress, Handoff & Trampoline ──
    "cli.status.update_stage_checking" => { en: "Checking", vi: "Đang kiểm tra" },
    "cli.status.update_stage_downloading" => { en: "Downloading", vi: "Đang tải xuống" },
    "cli.status.update_stage_verifying" => { en: "Verifying", vi: "Đang xác minh" },
    "cli.status.update_stage_installing" => { en: "Installing", vi: "Đang cài đặt" },
    "cli.status.update_stage_finalizing" => { en: "Finalizing", vi: "Đang hoàn tất" },
    "cli.status.update_stage_completed" => { en: "Completed", vi: "Hoàn thành" },
    "cli.status.update_sig_verified" => {
        en: "Signature verified: {verified}",
        vi: "Đã xác minh chữ ký: {verified}"
    },
    "cli.status.update_handoff_status" => {
        en: "Handoff status: {status}",
        vi: "Trạng thái bàn giao: {status}"
    },
    "cli.status.update_staged_manifest" => {
        en: "Staged manifest: {path}",
        vi: "Tệp kê khai đã chuẩn bị: {path}"
    },

    // ── M3 BYOK LLM Config ──
    "cli.llm.key_status_none" => { en: "none", vi: "không cần" },
    "cli.llm.key_status_keychain" => { en: "keychain", vi: "keychain" },
    "cli.llm.key_status_env" => { en: "env", vi: "biến môi trường" },
    "cli.llm.key_status_missing" => { en: "missing", vi: "thiếu khóa" },
    "cli.llm.list_header" => {
        en: "BYOK LLM ({enabled}, active: {active}, profiles: {count})",
        vi: "BYOK LLM ({enabled}, đang chọn: {active}, hồ sơ: {count})"
    },
    "cli.llm.list_empty" => {
        en: "(no BYOK LLM profiles configured)",
        vi: "(chưa cấu hình hồ sơ BYOK LLM nào)"
    },
    "cli.llm.col_id" => { en: "PROFILE", vi: "HỒ SƠ" },
    "cli.llm.col_protocol" => { en: "PROTOCOL", vi: "GIAO THỨC" },
    "cli.llm.col_model" => { en: "MODEL", vi: "MÔ HÌNH" },
    "cli.llm.col_key" => { en: "KEY", vi: "KHÓA" },
    "cli.llm.col_endpoint" => { en: "ENDPOINT", vi: "ĐIỂM CUỐI" },
    "cli.llm.presets_line" => {
        en: "Available presets: {presets}",
        vi: "Mẫu cài sẵn khả dụng: {presets}"
    },
    "cli.llm.unknown_preset" => {
        en: "unknown LLM preset '{preset}'; available: {available}",
        vi: "mẫu LLM '{preset}' không hợp lệ; các mẫu khả dụng: {available}"
    },
    "cli.llm.invalid_base_url" => {
        en: "--base-url must start with http:// or https://",
        vi: "--base-url phải bắt đầu bằng http:// hoặc https://"
    },
    "cli.llm.added_line" => {
        en: "Saved LLM profile '{id}' (preset: {preset}).",
        vi: "Đã lưu hồ sơ LLM '{id}' (mẫu: {preset})."
    },
    "cli.llm.profile_not_found" => {
        en: "LLM profile '{id}' not found",
        vi: "không tìm thấy hồ sơ LLM '{id}'"
    },
    "cli.llm.key_cleared" => {
        en: "Cleared stored OS keychain key for LLM profile '{id}'.",
        vi: "Đã xóa khóa OS keychain cho hồ sơ LLM '{id}'."
    },
    "cli.llm.env_var_missing" => {
        en: "environment variable '{var}' is not set",
        vi: "biến môi trường '{var}' chưa được thiết lập"
    },
    "cli.llm.empty_api_key" => {
        en: "API key must not be empty",
        vi: "khóa API không được để trống"
    },
    "cli.llm.key_requires_tty_or_flag" => {
        en: "set-key requires an interactive terminal, --stdin, or --from-env <VAR>",
        vi: "set-key yêu cầu terminal tương tác, --stdin hoặc --from-env <VAR>"
    },
    "cli.llm.prompt_api_key" => {
        en: "Enter API key for LLM profile '{id}': ",
        vi: "Nhập khóa API cho hồ sơ LLM '{id}': "
    },
    "cli.llm.key_stored" => {
        en: "Stored API key in OS keychain for LLM profile '{id}' (source: {source}).",
        vi: "Đã lưu khóa API vào OS keychain cho hồ sơ LLM '{id}' (nguồn: {source})."
    },
    "cli.llm.selected_line" => {
        en: "Active LLM profile set to '{id}' ({enabled}).",
        vi: "Đã chọn hồ sơ LLM mặc định '{id}' ({enabled})."
    },
    "cli.llm.enabled_line" => {
        en: "External BYOK LLM explanations enabled.",
        vi: "Đã bật giải thích qua BYOK LLM bên ngoài."
    },
    "cli.llm.disabled_line" => {
        en: "External BYOK LLM explanations disabled.",
        vi: "Đã tắt giải thích qua BYOK LLM bên ngoài."
    },
    "cli.llm.models_header" => {
        en: "Models advertised by '{id}' ({count}):",
        vi: "Các mô hình từ hồ sơ '{id}' ({count}):"
    },
    "cli.llm.models_empty" => {
        en: "(no models returned by endpoint)",
        vi: "(điểm cuối không trả về mô hình nào)"
    },
    "cli.llm.test_ok" => { en: "OK", vi: "ĐẠT" },
    "cli.llm.test_failed" => { en: "FAILED", vi: "THẤT BẠI" },
    "cli.llm.test_header" => {
        en: "LLM profile '{id}' probe: {status}",
        vi: "Kiểm tra hồ sơ LLM '{id}': {status}"
    },
    "cli.llm.test_details" => {
        en: "  protocol={protocol} | model={model} | latency={ms}ms | structured={structured}",
        vi: "  giao thức={protocol} | mô hình={model} | độ trễ={ms}ms | JSON cấu trúc={structured}"
    },
    "cli.llm.probe_failed_err" => {
        en: "LLM profile '{id}' probe failed: {detail}",
        vi: "kiểm tra hồ sơ LLM '{id}' thất bại: {detail}"
    },
    "cli.llm.removed_line" => {
        en: "Removed LLM profile '{id}'.",
        vi: "Đã xóa hồ sơ LLM '{id}'."
    },

    // ── M3 Skill Installer ──
    "cli.skill.symlink_refused" => {
        en: "refusing symlink target '{path}'",
        vi: "từ chối đích là liên kết tượng trưng '{path}'"
    },
    "cli.skill.install_header" => {
        en: "Broomie Agent Skill install{mode_tag}: {count} target destinations ({bytes})",
        vi: "Cài đặt Agent Skill Broomie{mode_tag}: {count} đích ({bytes})"
    },
    "cli.skill.status_dry_run" => { en: "WOULD-WRITE", vi: "SẼ GHI" },
    "cli.skill.status_installed" => { en: "INSTALLED", vi: "ĐÃ CÀI" },

    // ── M3 Backups Status ──
    "cli.backups.status_header" => {
        en: "Backup Readiness Score: {score}/100 | Freshest backup age: {freshest} | Stale locks: {stale_locks} | Oversized caches: {oversized_caches}",
        vi: "Điểm sẵn sàng sao lưu: {score}/100 | Tuổi sao lưu mới nhất: {freshest} | Khóa cũ: {stale_locks} | Bộ nhớ đệm quá lớn: {oversized_caches}"
    },
    "cli.backups.warning_line" => {
        en: "Warning: {warning}",
        vi: "Cảnh báo: {warning}"
    },
    "cli.backups.col_provider" => { en: "PROVIDER", vi: "NHÀ CUNG CẤP" },
    "cli.backups.col_status" => { en: "STATUS", vi: "TRẠNG THÁI" },
    "cli.backups.col_age" => { en: "AGE", vi: "TUỔI" },
    "cli.backups.col_cache" => { en: "CACHE", vi: "BỘ ĐỆM" },
    "cli.backups.col_last_backup" => { en: "LAST BACKUP", vi: "SAO LƯU GẦN NHẤT" },
    "cli.backups.state_not_found" => { en: "not detected", vi: "chưa phát hiện" },
    "cli.backups.state_stale" => { en: "stale", vi: "cũ" },
    "cli.backups.state_fresh" => { en: "fresh", vi: "mới" },
    "cli.backups.stale_locks_header" => {
        en: "Stale Backup Locks ({count}):",
        vi: "Các tệp khóa sao lưu bị kẹt ({count}):"
    },
    "cli.backups.drill_prompt" => {
        en: "Run sandboxed restore drill via {tool} on {repo} (0 writes to source)? [y/N]: ",
        vi: "Chạy diễn tập khôi phục hộp cát qua {tool} trên {repo} (0 ghi vào nguồn)? [y/N]: "
    },
    "cli.backups.drill_aborted" => {
        en: "backup restore drill aborted",
        vi: "đã hủy diễn tập khôi phục sao lưu"
    },
    "cli.backups.drill_header" => {
        en: "Backup Restore Drill{mode_tag} [{tool}] {repo} -> {status} (RTO {rto}ms, verified={verified}, blake3={blake3})",
        vi: "Diễn tập khôi phục sao lưu{mode_tag} [{tool}] {repo} -> {status} (RTO {rto}ms, đã xác minh={verified}, blake3={blake3})"
    },
    "cli.backups.key_ready" => {
        en: "Decryption key ready",
        vi: "Khóa giải mã đã sẵn sàng"
    },
    "cli.backups.key_not_ready" => {
        en: "Decryption key NOT ready",
        vi: "Khóa giải mã CHƯA sẵn sàng"
    },
    "cli.backups.coverage_header" => {
        en: "3-2-1 Coverage Audit: {status} · copies={copies} · media_types={media} · offsite={offsite} · gaps={gaps}",
        vi: "Kiểm toán độ phủ 3-2-1: {status} · bản sao={copies} · loại lưu trữ={media} · ngoài vị trí={offsite} · lỗ hổng={gaps}"
    },
    "cli.backups.compliant" => { en: "COMPLIANT", vi: "TUÂN THỦ" },
    "cli.backups.non_compliant" => { en: "NON-COMPLIANT", vi: "CHƯA TUÂN THỦ" },
    "cli.smart.history_header" => {
        en: "S.M.A.R.T. Time-Series History: samples={samples}, drives={drives}, extended={extended}",
        vi: "Lịch sử chuỗi thời gian S.M.A.R.T.: mẫu={samples}, ổ đĩa={drives}, mở rộng={extended}"
    },
    "cli.smart.surface_header" => {
        en: "O_RDONLY Surface Latency [{source}]: {scanned}/{total} · healthy={healthy} · moderate={moderate} · slow={slow} · critical={critical} · max={max_ms}ms · thermal_pauses={pauses}",
        vi: "Độ trễ bề mặt O_RDONLY [{source}]: {scanned}/{total} · tốt={healthy} · trung bình={moderate} · chậm={slow} · nguy cấp={critical} · tối đa={max_ms}ms · tạm dừng nhiệt={pauses}"
    },
    "cli.recover.snapshot_history_header" => {
        en: "Unified Snapshot History \"{pattern}\": versions={versions}, snapshots={snapshots}",
        vi: "Lịch sử ảnh chụp hợp nhất \"{pattern}\": phiên bản={versions}, ảnh chụp={snapshots}"
    },

    // ── M3 History Chain Verification ──
    "cli.history.chain_valid" => { en: "VALID", vi: "HỢP LỆ" },
    "cli.history.chain_tampered" => { en: "TAMPERED", vi: "BỊ CAN THIỆP" },
    "cli.history.chain_header" => {
        en: "BLAKE3 Audit Chain: {status} (verified entries: {verified}, legacy unhashed: {legacy})",
        vi: "Chuỗi kiểm toán BLAKE3: {status} (mục đã xác minh: {verified}, mục cũ chưa băm: {legacy})"
    },
    "cli.history.chain_broken_id" => {
        en: "  First broken row ID: {id}",
        vi: "  ID dòng bị lỗi đầu tiên: {id}"
    },
    "cli.history.chain_reason" => {
        en: "  Reason: {reason}",
        vi: "  Lý do: {reason}"
    },
    "cli.history.chain_failed_err" => {
        en: "audit log hash chain verification failed: {reason}",
        vi: "xác minh chuỗi băm nhật ký kiểm toán thất bại: {reason}"
    },

    // ── M3 Dev Models VRAM Fit & Dedupe ──
    "cli.dev.models_dedupe_prompt" => {
        en: "Deduplicate identical AI model weights via zero-copy CoW reflinks?",
        vi: "Khử trùng lặp tệp trọng số mô hình AI giống nhau bằng CoW reflink không sao chép dữ liệu?"
    },
    "cli.dev.models_dedupe_aborted" => {
        en: "AI model weight deduplication aborted",
        vi: "đã hủy khử trùng lặp trọng số mô hình AI"
    },
    "cli.dev.vram_fit_ok" => { en: "Fits in VRAM", vi: "Vừa VRAM" },
    "cli.dev.vram_fit_partial" => { en: "Partial Offload", vi: "Chia tải CPU" },
    "cli.dev.vram_fit_oversized" => { en: "Oversized", vi: "Quá kích thước" },
    "cli.dev.vram_fit_unknown" => { en: "Indeterminate", vi: "Chưa xác định" },
    "cli.dev.vram_header" => {
        en: "GGUF VRAM Fit Assessment (VRAM: {vram}, RAM: {ram}, unified: {unified}, models: {count})",
        vi: "Đánh giá tương thích VRAM GGUF (VRAM: {vram}, RAM: {ram}, bộ nhớ hợp nhất: {unified}, mô hình: {count})"
    },
    "cli.dev.vram_empty" => {
        en: "(no GGUF model files found)",
        vi: "(không tìm thấy tệp mô hình GGUF nào)"
    },
    "cli.dev.col_fit" => { en: "VRAM FIT", vi: "TƯƠNG THÍCH" },
    "cli.dev.col_weights" => { en: "WEIGHTS", vi: "TRỌNG SỐ" },
    "cli.dev.col_est_mem" => { en: "EST. MEM", vi: "DỰ KIẾN" },
    "cli.dev.redundant_quants_header" => {
        en: "Redundant Quantizations Detected ({count}):",
        vi: "Phát hiện bản lượng tử hóa dư thừa ({count}):"
    },
    "cli.dev.reflink_cloned" => { en: "COW-CLONED", vi: "ĐÃ REFLINK" },
    "cli.dev.reflink_dry_run" => { en: "VERIFIED", vi: "ĐÃ KIỂM TRA" },
    "cli.dev.reflink_already_linked" => { en: "ALREADY-LINKED", vi: "ĐÃ LIÊN KẾT" },
    "cli.dev.reflink_digest_mismatch" => { en: "MISMATCH", vi: "KHÁC BĂM" },
    "cli.dev.reflink_unsupported" => { en: "NO-COW", vi: "KHÔNG HỖ TRỢ COW" },
    "cli.dev.reflink_protected" => { en: "PROTECTED", vi: "ĐƯỢC BẢO VỆ" },
    "cli.dev.reflink_cancelled" => { en: "CANCELLED", vi: "ĐÃ HỦY" },
    "cli.dev.models_dedupe_header" => {
        en: "AI Model Weight Reflink Dedupe{mode_tag}: clusters={clusters}, cloned={cloned}, verified={verified}, skipped={skipped}, failed={failed}, reclaimed={reclaimed}",
        vi: "Khử trùng lặp trọng số AI bằng reflink{mode_tag}: cụm={clusters}, đã clone={cloned}, đã kiểm={verified}, bỏ qua={skipped}, lỗi={failed}, thu hồi={reclaimed}"
    },

    // ── M3 Agent Quotas ──
    "cli.agents.quota_kind_worktrees" => { en: "Idle Worktrees", vi: "Worktree nhàn rỗi" },
    "cli.agents.quota_kind_transcripts" => { en: "Transcripts", vi: "Bản ghi hội thoại" },
    "cli.agents.quota_kind_flight_vault" => { en: "Flight Vault", vi: "Kho Flight" },
    "cli.agents.quota_kind_sandboxes" => { en: "Sandboxes", vi: "Sandbox" },
    "cli.agents.quota_kind_caches" => { en: "Agent Caches", vi: "Bộ đệm tác nhân" },
    "cli.agents.quotas_header" => {
        en: "Agent Storage Quotas (harnesses: {harnesses}, violations: {violations}, candidates: {candidates}, protected: {protected}, reclaimable: {reclaimable})",
        vi: "Hạn mức lưu trữ tác nhân AI (nền tảng: {harnesses}, vi phạm: {violations}, ứng viên: {candidates}, được bảo vệ: {protected}, có thể thu hồi: {reclaimable})"
    },
    "cli.agents.quotas_alert" => {
        en: "Alert: {summary}",
        vi: "Cảnh báo: {summary}"
    },
    "cli.agents.col_harness" => { en: "HARNESS", vi: "NỀN TẢNG" },
    "cli.agents.col_worktrees" => { en: "WORKTREES", vi: "WORKTREE" },
    "cli.agents.col_protected" => { en: "PROTECTED", vi: "BẢO VỆ" },
    "cli.agents.col_transcripts" => { en: "TRANSCRIPTS", vi: "HỘI THOẠI" },
    "cli.agents.col_vault" => { en: "VAULT", vi: "KHO VAULT" },
    "cli.agents.col_caches" => { en: "CACHES", vi: "BỘ ĐỆM" },
    "cli.agents.quotas_violations_header" => {
        en: "Quota Violations ({count}):",
        vi: "Các vi phạm hạn mức ({count}):"
    },

    // ── M2 MCP Runtime Firewall (`broomie agents firewall`) ──
    "cli.agents.firewall_header" => {
        en: "MCP Runtime Firewall (inspected MCP servers: {inspected}, alerts: {alerts}, telemetry: {mode})",
        vi: "Tường lửa hành vi MCP (máy chủ MCP đã kiểm: {inspected}, cảnh báo: {alerts}, nguồn đo: {mode})"
    },
    "cli.agents.firewall_no_alerts" => {
        en: "No MCP behavioral violations detected.",
        vi: "Không phát hiện vi phạm hành vi MCP nào."
    },
    "cli.agents.firewall_alert_row" => {
        en: "[{severity}] {server} (pid {pid}, offending pid {offending}, harness {harness}) {violation}: {target}",
        vi: "[{severity}] {server} (pid {pid}, pid vi phạm {offending}, nền tảng {harness}) {violation}: {target}"
    },
    "cli.agents.firewall_alert_detail" => {
        en: "{detail} | hint: {hint} | source: {source}",
        vi: "{detail} | gợi ý: {hint} | nguồn: {source}"
    },
    "cli.agents.firewall_kind_credential_read" => {
        en: "Sensitive credential read",
        vi: "Đọc thông tin xác thực nhạy cảm"
    },
    "cli.agents.firewall_kind_public_socket" => {
        en: "Unexpected public outbound socket",
        vi: "Kết nối ra ngoài công khai bất thường"
    },
    "cli.agents.firewall_kind_shell_spawn" => {
        en: "Unexpected shell spawn",
        vi: "Khởi chạy shell bất thường"
    },

    // ── M3 Pre-Mutation Snapshot Rollback ──
    "cli.recover.snapshot_ref_not_found" => {
        en: "snapshot ref file '{ref}' not found",
        vi: "không tìm thấy tệp tham chiếu bản chụp '{ref}'"
    },
    "cli.recover.snapshot_ref_invalid" => {
        en: "invalid SnapshotRef JSON: {err}",
        vi: "JSON SnapshotRef không hợp lệ: {err}"
    },
    "cli.recover.rollback_snapshot_prompt" => {
        en: "Roll back pre-mutation snapshot ({provider} id={id}, root={root})?",
        vi: "Khôi phục bản chụp trước đột biến ({provider} id={id}, gốc={root})?"
    },
    "cli.recover.rollback_snapshot_aborted" => {
        en: "pre-mutation snapshot rollback aborted",
        vi: "đã hủy khôi phục bản chụp trước đột biến"
    },
    "cli.recover.rollback_snapshot_header" => {
        en: "Pre-mutation snapshot rollback ({provider} id={id}): {status}",
        vi: "Khôi phục bản chụp trước đột biến ({provider} id={id}): {status}"
    },

    // ── M4 Track C & D: Forecast, Pools, Rules Repo Sync, Policy, CI Clean, Fleet, Nix Pins, 3-OS Space Lens ──
    "cli.forecast.header" => {
        en: "Disk Exhaustion Forecast (volumes: {count}, soonest: {soonest}, min ETA: {min_days})",
        vi: "Dự báo cạn dung lượng ổ đĩa (phân vùng: {count}, sớm nhất: {soonest}, ETA nhỏ nhất: {min_days})"
    },
    "cli.forecast.empty" => {
        en: "(no volume telemetry points recorded yet)",
        vi: "(chưa có dữ liệu lịch sử phân vùng nào được ghi nhận)"
    },
    "cli.forecast.stable" => { en: "stable/shrinking", vi: "ổn định/đang giảm" },
    "cli.forecast.conf_low" => { en: "low", vi: "thấp" },
    "cli.forecast.conf_medium" => { en: "medium", vi: "trung bình" },
    "cli.forecast.conf_high" => { en: "high", vi: "cao" },
    "cli.forecast.vol_line" => {
        en: "  {mount}: used={used}/{total} (free={free}) | rate={growth} | ETA={eta} | confidence={conf} ({samples} samples over {span}d)",
        vi: "  {mount}: đã dùng={used}/{total} (trống={free}) | tốc độ={growth} | ETA={eta} | độ tin cậy={conf} ({samples} mẫu trong {span} ngày)"
    },
    "cli.forecast.slopes_line" => {
        en: "    Theil-Sen={theil} | EWMA={ewma}",
        vi: "    Theil-Sen={theil} | EWMA={ewma}"
    },
    "cli.forecast.culprits_header" => {
        en: "    Top Growing Culprits:",
        vi: "    Thư mục tăng trưởng nhanh nhất:"
    },
    "cli.forecast.culprit_line" => {
        en: "      - {path} [{cat}] size={size} delta={delta} rate={rate} share={share}",
        vi: "      - {path} [{cat}] kích thước={size} thay đổi={delta} tốc độ={rate} tỷ trọng={share}"
    },
    "cli.forecast.buy_days_line" => {
        en: "    Buy +N Days: reclaiming {reclaim} buys +{extra}d (projected ETA: {projected}d)",
        vi: "    Mua thêm ngày: dọn {reclaim} kéo dài thêm +{extra} ngày (ETA dự kiến: {projected} ngày)"
    },
    "cli.forecast.buy_days_stable" => {
        en: "    Buy +N Days: {reclaim} candidate reclaimable (volume is stable/shrinking)",
        vi: "    Mua thêm ngày: {reclaim} có thể thu hồi (phân vùng đang ổn định/giảm)"
    },
    "cli.pools.header" => {
        en: "Storage Pools (pools: {count}, retention advisories: {advisories})",
        vi: "Nhóm lưu trữ (nhóm: {count}, khuyến nghị lưu giữ: {advisories})"
    },
    "cli.pools.empty" => {
        en: "(no ZFS or Btrfs storage pools detected)",
        vi: "(không phát hiện nhóm lưu trữ ZFS hoặc Btrfs nào)"
    },
    "cli.pools.arc_line" => {
        en: "  ZFS ARC: hit_ratio={hit_ratio}% (hits={hits}, misses={misses}) size={size} max={max}",
        vi: "  ZFS ARC: tỷ_lệ_trúng={hit_ratio}% (trúng={hits}, trượt={misses}) kích_thước={size} tối_đa={max}"
    },
    "cli.pools.pool_line" => {
        en: "  {name} [{kind}] status={status} used={used}/{total} free={free} errors={errors}",
        vi: "  {name} [{kind}] trạng_thái={status} đã_dùng={used}/{total} trống={free} lỗi={errors}"
    },
    "cli.pools.scrub_line" => {
        en: "    scrub: age={age}, state={state}, errors={errs}",
        vi: "    scrub: tuổi={age}, trạng_thái={state}, lỗi={errs}"
    },
    "cli.pools.scrub_active" => { en: "in_progress", vi: "đang chạy" },
    "cli.pools.scrub_idle" => { en: "idle", vi: "nhàn rỗi" },
    "cli.pools.btrfs_unalloc_line" => {
        en: "    btrfs unallocated: {bytes} ({pct}){warn}",
        vi: "    btrfs chưa cấp phát: {bytes} ({pct}){warn}"
    },
    "cli.pools.unalloc_warn_tag" => { en: " [LOW UNALLOCATED SPACE]", vi: " [KHÔNG GIAN CHƯA CẤP PHÁT THẤP]" },
    "cli.pools.zfs_metrics_line" => {
        en: "    zfs metrics: frag={frag}, dedup={dedup}",
        vi: "    chỉ số zfs: phân_mảnh={frag}, khử_trùng={dedup}"
    },
    "cli.pools.btrfs_ratios_line" => {
        en: "    btrfs ratios: data={data}, metadata={meta}, meta/data={ratio}",
        vi: "    tỷ lệ btrfs: dữ_liệu={data}, siêu_dữ_liệu={meta}, siêu/dữ={ratio}"
    },
    "cli.pools.advisories_header" => {
        en: "Snapshot Retention Advisories:",
        vi: "Khuyến nghị lưu giữ bản chụp:"
    },
    "cli.pools.advisory_line" => {
        en: "  - {pool}: snapshots={count} (excess={excess}) policy=`{policy}` — {summary}",
        vi: "  - {pool}: bản_chụp={count} (vượt={excess}) chính_sách=`{policy}` — {summary}"
    },
    "cli.pools.notes_header" => {
        en: "Diagnostic Notes:",
        vi: "Ghi chú chẩn đoán:"
    },
    "cli.rules.repo_sync_header" => {
        en: "Community Rule Pack Sync{mode_tag}: {id} ({name} v{version}) — {rules} rules verified (Ed25519/Minisign verified, hard-capped at Caution risk)",
        vi: "Đồng bộ gói quy tắc cộng đồng{mode_tag}: {id} ({name} v{version}) — đã xác minh {rules} quy tắc (đã xác thực Ed25519/Minisign, giới hạn tối đa ở mức Cẩn trọng)"
    },
    "cli.rules.repo_sync_verify" => {
        en: "  author={author} | license={license} | sha256={sha256}",
        vi: "  tác_giả={author} | giấy_phép={license} | sha256={sha256}"
    },
    "cli.rules.repo_sync_installed" => {
        en: "  Installed to: {path}",
        vi: "  Đã cài vào: {path}"
    },
    "cli.rules.repo_sync_dry_run" => {
        en: "  [DRY-RUN] Verified signature and linted rules without writing to disk.",
        vi: "  [CHẠY THỬ] Đã xác minh chữ ký và kiểm tra quy tắc mà không ghi xuống đĩa."
    },
    "cli.policy.scope_machine" => { en: "machine", vi: "máy" },
    "cli.policy.scope_repo" => { en: "repo", vi: "kho mã" },
    "cli.policy.validate_header" => {
        en: "Policy Validation [{scope}] ({path}): {status}",
        vi: "Xác thực chính sách [{scope}] ({path}): {status}"
    },
    "cli.policy.status_valid" => { en: "VALID", vi: "HỢP LỆ" },
    "cli.policy.status_invalid" => { en: "INVALID", vi: "KHÔNG HỢP LỆ" },
    "cli.policy.effective_summary" => {
        en: "  version={version} | risk_ceiling={risk} | effective_categories=[{cats}]",
        vi: "  phiên_bản={version} | trần_rủi_ro={risk} | danh_mục_hiệu_lực=[{cats}]"
    },
    "cli.policy.validate_failed" => {
        en: "policy validation failed with {errors}",
        vi: "xác thực chính sách thất bại với {errors}"
    },
    "cli.policy.diff_none" => {
        en: "(no effective policy differences vs active configuration)",
        vi: "(không có khác biệt hiệu lực so với cấu hình hiện hành)"
    },
    "cli.policy.col_field" => { en: "FIELD", vi: "TRƯỜNG" },
    "cli.policy.col_current" => { en: "CURRENT", vi: "HIỆN TẠI" },
    "cli.policy.col_proposed" => { en: "PROPOSED", vi: "ĐỀ XUẤT" },
    "cli.policy.diff_invalid" => {
        en: "policy diff found validation failure ({errors})",
        vi: "so sánh chính sách phát hiện lỗi xác thực ({errors})"
    },
    "cli.ci_clean.invalid_target_gb" => {
        en: "invalid --target-free-gb '{val}': must be finite and >= 0",
        vi: "--target-free-gb '{val}' không hợp lệ: phải là số hữu hạn và >= 0"
    },
    "cli.ci_clean.header" => {
        en: "CI Runner Reclaim{mode_tag}: target={target} | initial={initial} | final={final_free} | reclaimed={reclaimed} | target_met={met}",
        vi: "Thu hồi dung lượng CI{mode_tag}: mục_tiêu={target} | ban_đầu={initial} | sau_cùng={final_free} | đã_thu_hồi={reclaimed} | đạt_mục_tiêu={met}"
    },
    "cli.ci_clean.counts_line" => {
        en: "  scanned={scanned} | cleaned={cleaned} | skipped={skipped} | failed={failed} | max_risk={risk}",
        vi: "  đã_quét={scanned} | đã_dọn={cleaned} | bỏ_qua={skipped} | thất_bại={failed} | rủi_ro_tối_đa={risk}"
    },
    "cli.ci_clean.empty" => {
        en: "(no items cleaned)",
        vi: "(không có mục nào được dọn)"
    },
    "cli.ci_clean.col_cleaner" => { en: "CLEANER", vi: "BỘ DỌN" },
    "cli.ci_clean.col_category" => { en: "CATEGORY", vi: "DANH MỤC" },
    "cli.ci_clean.col_reclaimed" => { en: "RECLAIMED", vi: "ĐÃ THU HỒI" },
    "cli.ci_clean.col_path" => { en: "PATH", vi: "ĐƯỜNG DẪN" },
    "cli.ci_clean.summary_written" => {
        en: "Appended GitHub Step Summary Markdown to {path}",
        vi: "Đã ghi nối Markdown tóm tắt bước GitHub vào {path}"
    },
    "cli.fleet.status_header" => {
        en: "Homelab Fleet Status: total={total}, reachable={reachable} (json={json_hosts}, agentless={fallback}), unreachable={unreachable}",
        vi: "Trạng thái đội máy Homelab: tổng={total}, kết_nối_được={reachable} (json={json_hosts}, không_cần_agent={fallback}), mất_kết_nối={unreachable}"
    },
    "cli.fleet.status_empty" => {
        en: "(no matching fleet hosts in inventory)",
        vi: "(không có máy chủ nào khớp trong danh mục đội máy)"
    },
    "cli.fleet.col_host" => { en: "HOST", vi: "MÁY CHỦ" },
    "cli.fleet.col_target" => { en: "SSH TARGET", vi: "ĐÍCH SSH" },
    "cli.fleet.col_state" => { en: "STATE", vi: "TRẠNG THÁI" },
    "cli.fleet.col_transport" => { en: "TRANSPORT", vi: "GIAO THỨC" },
    "cli.fleet.col_health" => { en: "HEALTH", vi: "SỨC KHỎE" },
    "cli.fleet.col_etas" => { en: "ETAS", vi: "ETA" },
    "cli.fleet.col_proposals" => { en: "PROPOSALS", vi: "ĐỀ XUẤT" },
    "cli.fleet.state_reachable" => { en: "reachable", vi: "kết nối được" },
    "cli.fleet.state_unreachable" => { en: "unreachable", vi: "không kết nối" },
    "cli.fleet.transport_json" => { en: "json", vi: "json" },
    "cli.fleet.transport_agentless" => { en: "agentless", vi: "không agent" },
    "cli.fleet.proposals_empty" => {
        en: "(no fleet cleanup proposals returned)",
        vi: "(không có đề xuất dọn dẹp nào từ đội máy)"
    },
    "cli.fleet.proposal_line" => {
        en: "  - [{host}] {reclaim} ({items} items, sig={sig}) {uri} — {summary}",
        vi: "  - [{host}] {reclaim} ({items} mục, chữ_ký={sig}) {uri} — {summary}"
    },
    "cli.fleet.node_errors_header" => {
        en: "Node Errors:",
        vi: "Lỗi theo máy:"
    },
    "cli.fleet.import_empty" => {
        en: "(no new hosts imported)",
        vi: "(không có máy chủ mới nào được nhập)"
    },
    "cli.dev.nix_pins_header" => {
        en: "Nix GC-Root Pins ({dir}): {count} pins, {bytes} pinned store total, {dangling} dangling",
        vi: "Chân giữ Nix GC-Root ({dir}): {count} chân giữ, tổng store={bytes}, đứt_gãy={dangling}"
    },
    "cli.dev.nix_pins_empty" => {
        en: "(no Nix auto GC-root pins found)",
        vi: "(không tìm thấy chân giữ Nix GC-root tự động nào)"
    },
    "cli.dev.nix_pin_dangling_tag" => { en: " [DANGLING]", vi: " [ĐỨT GÃY]" },
    "cli.dev.nix_col_kind" => { en: "KIND", vi: "LOẠI" },
    "cli.dev.nix_col_size" => { en: "STORE SIZE", vi: "DUNG LƯỢNG" },
    "cli.dev.nix_col_project" => { en: "PROJECT / TARGET", vi: "DỰ ÁN / ĐÍCH" },
    "cli.dev.nix_col_store" => { en: "STORE PATH", vi: "ĐƯỜNG DẪN STORE" },
    "cli.analyze.zfs_audit_header" => {
        en: "  ZFS Audit (dataset={dataset}, pool={pool}):",
        vi: "  Kiểm toán ZFS (dataset={dataset}, pool={pool}):"
    },
    "cli.analyze.zfs_audit_stats" => {
        en: "    used={used} | referenced={ref} | snapshots={snaps} | children={children} | avail={avail} | siblings={siblings}",
        vi: "    đã_dùng={used} | tham_chiếu={ref} | bản_chụp={snaps} | con={children} | khả_dụng={avail} | anh_em={siblings}"
    },
    "cli.analyze.zfs_audit_clone" => {
        en: "    clone origin={origin} | shared={shared}",
        vi: "    bản_nhân gốc={origin} | dùng_chung={shared}"
    },
    "cli.analyze.zfs_audit_arc" => {
        en: "    ZFS ARC: size={size}/{max} (hit_ratio={hit}%)",
        vi: "    ZFS ARC: kích_thước={size}/{max} (tỷ_lệ_trúng={hit}%)"
    },
    "cli.analyze.lvm_audit_header" => {
        en: "  LVM Thin Audit (vg={vg}, lv={lv}, pool={pool}):",
        vi: "  Kiểm toán LVM Thin (vg={vg}, lv={lv}, pool={pool}):"
    },
    "cli.analyze.lvm_audit_stats" => {
        en: "    virtual={virt} | lv_alloc={lv_alloc} | pool_alloc={pool_alloc}/{pool_cap} | overcommit={ratio}x | unmapped_slack={slack}",
        vi: "    ảo={virt} | cấp_lv={lv_alloc} | cấp_pool={pool_alloc}/{pool_cap} | cam_kết_vượt={ratio}x | dư_chưa_ánh_xạ={slack}"
    },
    "cli.analyze.lvm_overcommitted_tag" => { en: " [OVERCOMMITTED]", vi: " [CAM KẾT VƯỢT MỨC]" },
    "cli.analyze.win_audit_header" => {
        en: "  Windows Volume Accounting ({fs}):",
        vi: "  Hạch toán phân vùng Windows ({fs}):"
    },
    "cli.analyze.win_audit_stats" => {
        en: "    vss_used={vss_used} | vss_alloc={vss_alloc} | pagefile={pagefile} | hiberfil={hiberfil} | swapfile={swapfile} | unaccounted={unaccounted}",
        vi: "    vss_dùng={vss_used} | vss_cấp={vss_alloc} | pagefile={pagefile} | hiberfil={hiberfil} | swapfile={swapfile} | chưa_hạch_toán={unaccounted}"
    },
    "cli.mcp.invalid_bind" => {
        en: "invalid --bind address '{bind}': {err}",
        vi: "địa chỉ --bind '{bind}' không hợp lệ: {err}"
    },
    "cli.envelope.invalid_max_gb" => {
        en: "invalid --max-gb-per-day '{val}': must be finite and > 0",
        vi: "--max-gb-per-day '{val}' không hợp lệ: phải là số hữu hạn và > 0"
    },
    "cli.envelope.list_header" => {
        en: "Policy Envelopes (default={mode}, active_autonomous={active}, reclaimed_today={reclaimed}):",
        vi: "Phong bì chính sách (mặc_định={mode}, tự_động_hoạt_động={active}, đã_thu_hồi_hôm_nay={reclaimed}):"
    },
    "cli.envelope.list_empty" => {
        en: "(no signed policy envelopes configured; headless daemon runs strictly in Propose & Notify mode)",
        vi: "(chưa cấu hình phong bì chính sách nào; daemon chạy ngầm chỉ hoạt động ở chế độ Đề xuất & Thông báo)"
    },
    "cli.envelope.col_id" => { en: "ID", vi: "ID" },
    "cli.envelope.col_status" => { en: "STATUS", vi: "TRẠNG THÁI" },
    "cli.envelope.col_risk" => { en: "RISK", vi: "RỦI RO" },
    "cli.envelope.col_budget" => { en: "MAX/DAY", vi: "TỐI ĐA/NGÀY" },
    "cli.envelope.col_expires" => { en: "EXPIRES (UTC)", vi: "HẾT HẠN (UTC)" },
    "cli.envelope.col_categories" => { en: "CATEGORIES", vi: "DANH MỤC" },
    "cli.envelope.status_active" => { en: "active", vi: "hoạt động" },
    "cli.envelope.status_disabled" => { en: "disabled", vi: "đã tắt" },
    "cli.envelope.status_expired" => { en: "expired", vi: "hết hạn" },
    "cli.envelope.status_revoked" => { en: "revoked", vi: "đã thu hồi" },
    "cli.envelope.status_sig_invalid" => { en: "sig_invalid", vi: "chữ ký sai" },
    "cli.envelope.status_policy_violation" => { en: "policy_violation", vi: "vi phạm chính sách" },
    "cli.envelope.signed" => {
        en: "Signed policy envelope '{id}' (risk=Safe, max/day={budget}, snapshot_required={snapshot}, expires={expires}, pubkey={pubkey})",
        vi: "Đã ký phong bì chính sách '{id}' (rủi_ro=Safe, tối_đa/ngày={budget}, cần_bản_chụp={snapshot}, hết_hạn={expires}, khóa_công_khai={pubkey})"
    },
    "cli.envelope.verify_header" => {
        en: "Envelope Verification ({id}): status={status} | signature_valid={sig} | expired={expired} | revoked={revoked}",
        vi: "Xác minh phong bì ({id}): trạng_thái={status} | chữ_ký_hợp_lệ={sig} | hết_hạn={expired} | đã_thu_hồi={revoked}"
    },
    "cli.envelope.verify_failed" => {
        en: "policy envelope '{id}' is not active/valid (status={status})",
        vi: "phong bì chính sách '{id}' không hợp lệ hoặc không hoạt động (trạng_thái={status})"
    },
    "cli.envelope.dry_run_header" => {
        en: "Envelope Dry-Run ({id}): status={status} | candidates={candidates} | eligible={eligible} | rejected={rejected} | remaining_budget={budget}",
        vi: "Chạy thử phong bì ({id}): trạng_thái={status} | ứng_viên={candidates} | đủ_điều_kiện={eligible} | bị_từ_chối={rejected} | ngân_sách_còn={budget}"
    },
    "cli.envelope.dry_run_empty" => {
        en: "(no cleanup candidates evaluated)",
        vi: "(không có mục dọn dẹp nào được đánh giá)"
    },
    "cli.envelope.item_eligible" => {
        en: "  [ELIGIBLE] {id} ({cat}, {size}) -> {path}",
        vi: "  [ĐỦ ĐIỀU KIỆN] {id} ({cat}, {size}) -> {path}"
    },
    "cli.envelope.item_rejected" => {
        en: "  [REJECTED] {id} ({cat}, {size}) -> {path} ({reason})",
        vi: "  [TỪ CHỐI] {id} ({cat}, {size}) -> {path} ({reason})"
    },
    "cli.envelope.revoked" => {
        en: "Revoked policy envelope '{id}'.",
        vi: "Đã thu hồi phong bì chính sách '{id}'."
    },
    "cli.integrations.title" => {
        en: "User-Scope File-Manager Context Menus{mode_tag}",
        vi: "Menu ngữ cảnh trình quản lý tệp (Phạm vi người dùng){mode_tag}"
    },
    "cli.integrations.field_os" => {
        en: "  OS:       {value}",
        vi: "  HĐH:      {value}"
    },
    "cli.integrations.field_status" => {
        en: "  Status:   {value}",
        vi: "  Trạng thái: {value}"
    },
    "cli.integrations.field_exe" => {
        en: "  Binary:   {value}",
        vi: "  Tệp chạy: {value}"
    },
    "cli.integrations.field_detail" => {
        en: "  Detail:   {value}",
        vi: "  Chi tiết: {value}"
    },
    "cli.integrations.status_installed" => { en: "installed", vi: "đã cài đặt" },
    "cli.integrations.status_partial" => { en: "partially installed", vi: "cài đặt một phần" },
    "cli.integrations.status_disabled" => { en: "not installed", vi: "chưa cài đặt" },
    "cli.integrations.read_only_refused" => {
        en: "cannot modify context menus in read-only mode (re-run with --dry-run)",
        vi: "không thể chỉnh sửa menu ngữ cảnh ở chế độ chỉ đọc (hãy chạy lại với --dry-run)"
    }
}

crate::i18n_plural_table! {
    "cli.unit.days" => {
        one: "1 day",
        other: "{count} days",
        vi: "{count} ngày"
    },
    "cli.unit.items" => {
        one: "1 item",
        other: "{count} items",
        vi: "{count} mục"
    },
    "cli.unit.files" => {
        one: "1 file",
        other: "{count} files",
        vi: "{count} tệp"
    },
    "cli.unit.entries" => {
        one: "1 entry",
        other: "{count} entries",
        vi: "{count} mục"
    },
    "cli.unit.bytes" => {
        one: "1 byte",
        other: "{count} bytes",
        vi: "{count} byte"
    },
    "cli.history.title" => {
        one: "Audit History (1 record, limit: {limit})",
        other: "Audit History ({count} records, limit: {limit})",
        vi: "Lịch sử kiểm tra ({count} bản ghi, giới hạn: {limit})"
    },
    "cli.cloud.dehydrate_prompt" => {
        one: "Dehydrate 1 local cloud file ({bytes}) to evict local SSD blocks while keeping cloud copies intact?",
        other: "Dehydrate {count} local cloud files ({bytes}) to evict local SSD blocks while keeping cloud copies intact?",
        vi: "Giải phóng cục bộ {count} tệp đám mây ({bytes}) để thu hồi dung lượng SSD mà vẫn giữ bản sao trên đám mây?"
    },
    "cli.radar.snapshots_captured" => {
        one: "Captured 1 hot-directory snapshot.",
        other: "Captured {count} hot-directory snapshots.",
        vi: "Đã chụp {count} ảnh nhanh thư mục tăng trưởng nóng."
    },
    "cli.vault.quota_eviction" => {
        one: "  Quota Eviction: 1 entry ({bytes})",
        other: "  Quota Eviction: {count} entries ({bytes})",
        vi: "  Loại bỏ vượt hạn mức: {count} mục ({bytes})"
    },
    "cli.vault.pruned" => {
        one: "Vault Pruned: removed 1 snapshot, freed {bytes}",
        other: "Vault Pruned: removed {count} snapshots, freed {bytes}",
        vi: "Đã tỉa Kho sao lưu: xóa {count} bản chụp, giải phóng {bytes}"
    },
    "cli.hygiene.rename_prompt" => {
        one: "Rename 1 non-colliding file under `{path}`?",
        other: "Rename {count} non-colliding files under `{path}`?",
        vi: "Đổi tên {count} tệp không trùng lặp trong `{path}`?"
    },
    "cli.sentinel.clean_prompt" => {
        one: "Move 1 Sentinel leftover item ({bytes}) for event #{id} to Trash?",
        other: "Move {count} Sentinel leftover items ({bytes}) for event #{id} to Trash?",
        vi: "Chuyển {count} mục tàn dư Sentinel ({bytes}) của sự kiện #{id} vào Thùng rác?"
    },
    "cli.sentinel.remnants" => {
        one: "1 remnant",
        other: "{count} remnants",
        vi: "{count} tàn dư"
    },
    "cli.sentinel.events_title" => {
        one: "Sentinel Events (1 record, limit: {limit})",
        other: "Sentinel Events ({count} records, limit: {limit})",
        vi: "Sentinel Events ({count} bản ghi, giới hạn: {limit})"
    },
    "cli.unit.drives" => {
        one: "1 drive",
        other: "{count} drives",
        vi: "{count} ổ đĩa"
    },
    "cli.unit.candidates" => {
        one: "1 candidate",
        other: "{count} candidates",
        vi: "{count} ứng viên"
    },
    "cli.unit.recommendations" => {
        one: "1 recommendation",
        other: "{count} recommendations",
        vi: "{count} khuyến nghị"
    },
    "cli.unit.rules" => {
        one: "1 rule",
        other: "{count} rules",
        vi: "{count} quy tắc"
    },
    "cli.unit.findings" => {
        one: "1 finding",
        other: "{count} findings",
        vi: "{count} phát hiện"
    },
    "cli.unit.toxic_flows" => {
        one: "1 toxic flow",
        other: "{count} toxic flows",
        vi: "{count} luồng độc hại"
    },
    "cli.unit.granted_perms" => {
        one: "1 granted permission",
        other: "{count} granted permissions",
        vi: "{count} quyền đã cấp"
    },
    "cli.unit.hosts" => {
        one: "1 host",
        other: "{count} hosts",
        vi: "{count} máy chủ"
    },
    "cli.unit.ready_upgrades_cap" => {
        one: "1 Ready upgrade",
        other: "{count} Ready upgrades",
        vi: "{count} bản nâng cấp Sẵn sàng"
    },
    "cli.unit.attempted_items" => {
        one: "1 attempted item",
        other: "{count} attempted items",
        vi: "{count} mục đã thử"
    },
    "cli.unit.active_agents" => {
        one: "    - 1 active coding agent: {list}",
        other: "    - {count} active coding agents: {list}",
        vi: "    - {count} coding agent đang chạy: {list}"
    },
    "cli.unit.binaries" => {
        one: "1 binary",
        other: "{count} binaries",
        vi: "{count} tệp nhị phân"
    },
    "cli.upgrade.confirm_prompt" => {
        one: "Apply 1 ready upgrade (checked managers: {managers})?",
        other: "Apply {count} ready upgrades (checked managers: {managers})?",
        vi: "Áp dụng {count} bản nâng cấp sẵn sàng (trình quản lý đã kiểm tra: {managers})?"
    },
    "cli.upgrade.remote_confirm_prompt" => {
        one: "Apply cascading remote upgrade across 1 host?",
        other: "Apply cascading remote upgrade across {count} hosts?",
        vi: "Áp dụng nâng cấp phân tầng từ xa trên {count} máy chủ?"
    },
    "cli.slim.elev_note" => {
        one: " (1 root-owned bundle requires admin privileges)",
        other: " ({count} root-owned bundles require admin privileges)",
        vi: " ({count} gói thuộc quyền root cần quyền quản trị)"
    },
    "cli.slim.confirm_prompt" => {
        one: "Proceed to slim 1 universal app bundle (~{bytes} reclaimable) to arm64{elev}?",
        other: "Proceed to slim {count} universal app bundles (~{bytes} reclaimable) to arm64{elev}?",
        vi: "Tiếp tục thu gọn {count} gói ứng dụng Universal (thu hồi ~{bytes}) sang arm64{elev}?"
    },
    "cli.slim.failed_all" => {
        one: "slim failed for all 1 attempted app bundle",
        other: "slim failed for all {count} attempted app bundles",
        vi: "thu gọn thất bại cho tất cả {count} gói ứng dụng đã thử"
    },
    "cli.slim.native_notice" => {
        one: "Requesting administrator privileges via system prompt for 1 root-owned bundle...",
        other: "Requesting administrator privileges via system prompt for {count} root-owned bundles...",
        vi: "Đang yêu cầu quyền quản trị qua hộp thoại hệ thống cho {count} gói thuộc quyền root..."
    },
    "cli.audit.invalid_sig_entries" => {
        one: "1 invalid-signature entry",
        other: "{count} invalid-signature entries",
        vi: "{count} mục chữ ký không hợp lệ"
    },
    "cli.slim.sudo_prompt" => {
        one: "[sudo] Admin password for slimming 1 root-owned bundle: ",
        other: "[sudo] Admin password for slimming {count} root-owned bundles: ",
        vi: "[sudo] Mật khẩu quản trị để thu gọn {count} gói thuộc quyền root: "
    },
    "cli.slim.requires_admin" => {
        one: "slim --apply on 1 root-owned bundle requires administrator privileges; run in an interactive terminal or use --password-stdin -y",
        other: "slim --apply on {count} root-owned bundles requires administrator privileges; run in an interactive terminal or use --password-stdin -y",
        vi: "slim --apply trên {count} gói thuộc quyền root yêu cầu quyền quản trị; hãy chạy trong terminal tương tác hoặc dùng --password-stdin -y"
    },
    "cli.unit.attempted_pids" => {
        one: "1 attempted PID",
        other: "{count} attempted PIDs",
        vi: "{count} PID đã thử"
    },
    "cli.unit.events" => {
        one: "1 event",
        other: "{count} events",
        vi: "{count} sự kiện"
    },
    "cli.unit.matches" => {
        one: "1 match",
        other: "{count} matches",
        vi: "{count} kết quả khớp"
    },
    "cli.unit.groups" => {
        one: "1 group",
        other: "{count} groups",
        vi: "{count} nhóm"
    },
    "cli.unit.dirs" => {
        one: "1 dir",
        other: "{count} dirs",
        vi: "{count} thư mục"
    },
    "cli.unit.empty_dirs" => {
        one: "1 empty dir",
        other: "{count} empty dirs",
        vi: "{count} thư mục rỗng"
    },
    "cli.unit.broken_symlinks" => {
        one: "1 broken symlink",
        other: "{count} broken symlinks",
        vi: "{count} liên kết tượng trưng hỏng"
    },
    "cli.unit.commands" => {
        one: "1 command",
        other: "{count} commands",
        vi: "{count} lệnh"
    },
    "cli.unit.jobs" => {
        one: "1 job",
        other: "{count} jobs",
        vi: "{count} tác vụ"
    },
    "cli.unit.models" => {
        one: "1 model",
        other: "{count} models",
        vi: "{count} mô hình"
    },
    "cli.unit.repos" => {
        one: "1 Git repository",
        other: "{count} Git repositories",
        vi: "{count} kho lưu trữ Git"
    },
    "cli.unit.paths" => {
        one: "1 path",
        other: "{count} paths",
        vi: "{count} đường dẫn"
    },
    "cli.unit.domains" => {
        one: "1 domain",
        other: "{count} domains",
        vi: "{count} tên miền"
    },
    "cli.unit.excludes" => {
        one: "1 config exclude",
        other: "{count} config excludes",
        vi: "{count} mục loại trừ cấu hình"
    },
    "cli.unit.errors" => {
        one: "1 error",
        other: "{count} errors",
        vi: "{count} lỗi"
    },
    "cli.unit.worktrees" => {
        one: "1 stale/orphaned Git worktree",
        other: "{count} stale/orphaned Git worktrees",
        vi: "{count} worktree Git cũ/mồ côi"
    },
    "cli.unit.copies" => {
        one: "1 copy",
        other: "{count} copies",
        vi: "{count} bản sao"
    },
    "cli.unit.instances" => {
        one: "1 instance",
        other: "{count} instances",
        vi: "{count} thực thể"
    },
    "cli.unit.actions" => {
        one: "1 action",
        other: "{count} actions",
        vi: "{count} hành động"
    },
    "cli.unit.admin_items" => {
        one: "1 admin-required item",
        other: "{count} admin-required items",
        vi: "{count} mục cần quyền quản trị"
    },
    "cli.unit.elevated_items" => {
        one: "1 elevated item",
        other: "{count} elevated items",
        vi: "{count} mục đặc quyền"
    },
    "cli.unit.outdated_packages" => {
        one: "1 outdated package",
        other: "{count} outdated packages",
        vi: "{count} gói lỗi thời"
    },
    "cli.unit.remnants" => {
        one: "1 remnant",
        other: "{count} remnants",
        vi: "{count} tàn dư"
    },
    "cli.unit.extensions" => {
        one: "1 extension",
        other: "{count} extensions",
        vi: "{count} tiện ích mở rộng"
    },
    "cli.unit.packages_dev" => {
        one: "1 installer package",
        other: "{count} installer packages",
        vi: "{count} gói cài đặt"
    },
    "cli.unit.file_noun" => {
        one: "file",
        other: "files",
        vi: "tệp"
    },
    "cli.unit.snapshots" => {
        one: "1 snapshot",
        other: "{count} snapshots",
        vi: "{count} bản chụp"
    },
    "cli.unit.ranges" => {
        one: "1 range",
        other: "{count} ranges",
        vi: "{count} dải"
    },
    "cli.unit.bins" => {
        one: "1 bin",
        other: "{count} bins",
        vi: "{count} vùng"
    },
    "cli.unit.tracks" => {
        one: "1 track",
        other: "{count} tracks",
        vi: "{count} rãnh"
    },
    "cli.unit.attempted_targets" => {
        one: "1 attempted target",
        other: "{count} attempted targets",
        vi: "{count} mục tiêu đã thử"
    },
    "cli.unit.external_rules" => {
        one: "1 external carving rule",
        other: "{count} external carving rules",
        vi: "{count} quy tắc khôi phục ngoài"
    },
    "cli.unit.clusters" => {
        one: "1 cluster",
        other: "{count} clusters",
        vi: "{count} cụm"
    },
    "cli.policy.diff_header" => {
        one: "Policy Diff [{scope}] ({path}): 1 effective change",
        other: "Policy Diff [{scope}] ({path}): {count} effective changes",
        vi: "So sánh chính sách [{scope}] ({path}): {count} thay đổi hiệu lực"
    },
    "cli.fleet.proposals_header" => {
        one: "Fleet Cleanup Proposals: 1 proposal from {reachable}/{total} hosts",
        other: "Fleet Cleanup Proposals: {count} proposals from {reachable}/{total} hosts",
        vi: "Đề xuất dọn dẹp đội máy: {count} đề xuất từ {reachable}/{total} máy chủ"
    },
    "cli.fleet.import_header" => {
        one: "Fleet Inventory Import: imported 1 host (total={total}) -> {path}",
        other: "Fleet Inventory Import: imported {count} hosts (total={total}) -> {path}",
        vi: "Nhập danh mục đội máy: đã nhập {count} máy (tổng={total}) -> {path}"
    }
}
