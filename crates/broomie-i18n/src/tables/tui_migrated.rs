//! TUI localization and pluralization entries migrated from inline strings.

crate::i18n_table! {
    // === Components & Widgets ===
    "tui_m.cat_browser" => { en: "Browser", vi: "Trình duyệt" },
    "tui_m.cat_app" => { en: "Application", vi: "Ứng dụng" },
    "tui_m.method_trash_delete" => { en: "Move to Trash / Delete", vi: "Chuyển Thùng rác / Xóa" },
    "tui_m.profile_quick" => { en: "Quick", vi: "Nhanh" },
    "tui_m.profile_dev" => { en: "Developer", vi: "Nhà phát triển" },
    "tui_m.profile_deep" => { en: "Deep", vi: "Quét sâu" },
    "tui_m.mode_shred_short" => { en: "Shred", vi: "Hủy an toàn" },
    "tui_m.remnant_config" => { en: "Config", vi: "Cấu hình" },
    "tui_m.remnant_cache" => { en: "Cache", vi: "Bộ nhớ đệm" },
    "tui_m.remnant_data" => { en: "Data", vi: "Dữ liệu" },
    "tui_m.remnant_log" => { en: "Log", vi: "Nhật ký" },
    "tui_m.opt_cat_storage" => { en: "Storage", vi: "Lưu trữ" },
    "tui_m.risk_moderate" => { en: "Moderate", vi: "Trung bình" },
    "tui_m.risk_caution" => { en: "Caution", vi: "Thận trọng" },
    "tui_m.pb_on" => { en: "PB:ON", vi: "PB:BẬT" },
    "tui_m.pb_off" => { en: "PB:OFF", vi: "PB:TẮT" },
    "tui_m.probalance_on" => { en: "ProBalance:ON", vi: "ProBalance:BẬT" },
    "tui_m.key_empty_trash" => { en: "Empty Trash", vi: "Dọn Thùng rác" },
    "tui_m.daemon_pid_badge" => { en: " Daemon #{pid} ", vi: " Daemon #{pid} " },
    "tui_m.elev_trash_mixed_warning_join" => { en: "{elev_clause}; {user_clause}", vi: "{elev_clause}; {user_clause}" },
    "tui_m.help_logs_overlay" => { en: "  [y] Copy Report  [Y] Copy All  [e] Save Report  [f/o] Filter  [h/l] Cycle  [x] Clear  [Tab] Jobs  [L/F9/Esc] Close", vi: "  [y] Chép Báo cáo  [Y] Chép Tất cả  [e] Lưu  [f/o] Lọc  [h/l] Đổi  [x] Xóa  [Tab] Tác vụ  [L/F9/Esc] Đóng" },
    "tui_m.help_jobs_overlay" => { en: "  [j/k] Navigate jobs  [x] Cancel job  [X] Shutdown daemon  [r] Refresh  [Tab] Logs  [L/F9/Esc] Close", vi: "  [j/k] Di chuyển  [x] Hủy tác vụ  [X] Tắt Daemon  [r] Nạp lại  [Tab] Nhật ký  [L/F9/Esc] Đóng" },
    "tui_m.help_tab_disk" => { en: "  [Enter/Bksp] Drill  [a/B/X] Basket stage/clean/clear  [b/c] Bars/Color  [h/l] Subview (Tree/Large/Basket/Insights)", vi: "  [Enter/Bksp] Mở thư mục  [a/B/X] Thêm/Dọn/Xóa Giỏ  [b/c] Thanh/Màu  [h/l] Mục con (Cây/Tệp lớn/Giỏ/Phân tích)" },
    "tui_m.help_tab_dupes" => { en: "  [m] Media/Exact  [Space/c] Select/Trash  [f/H] Reflink/Hardlink  [w] Broken & Extensions Hygiene", vi: "  [m] Media/Chính xác  [Space/c] Chọn/Thùng rác  [f/H] Reflink/Hardlink  [w] Vệ sinh tệp lỗi & đuôi xấu" },
    "tui_m.help_tab_recovery" => { en: "  [ / ] Subview  [u] 1-Click Undo  [E] Empty Trash  [Space/c] Select/Export  [s/m/p] Scan/Mode/Preview", vi: "  [ / ] Mục  [u] Hoàn tác 1 chạm  [E] Dọn sạch Thùng rác  [Space/c] Chọn/Xuất  [s/m/p] Quét/Chế độ/Xem trước" },
    "tui_m.help_nav_tabs" => { en: "  1 - 9, 0 / R      Switch between 10 tabs (L/F9: Logs & Jobs / Active Jobs)", vi: "  1 - 9, 0 / R      Chuyển giữa 10 thẻ (L/F9: Nhật ký & Tác vụ)" },
    "tui_m.help_ops_logs_jobs" => { en: "  Logs & Jobs      [L/F9] Overlay (F9->Jobs if active)  [Tab] Logs/Jobs  [f/o] Filter  [y/Y] Report/All  [e] Save  [x] Clear/Cancel  [d] Toasts", vi: "  Nhật ký & Tác vụ [L/F9] Bảng nổi (F9->Tác vụ)  [Tab] Nhật ký/Tác vụ  [f/o] Lọc  [y/Y] Báo cáo/Tất cả  [e] Lưu  [x] Xóa/Hủy  [d] Toast" },
    "tui_m.overlay_footer_logs" => { en: " [Tab] Logs/Jobs  [f/o] Filter  [y/Y] Copy  [e] Save  [x] Clear  [Esc/L] Close ", vi: " [Tab] Nhật ký/Tác vụ  [f/o] Lọc  [y/Y] Chép  [e] Lưu  [x] Xóa  [Esc/L] Đóng " },
    "tui_m.overlay_footer_jobs" => { en: " [Tab] Logs/Jobs  [j/k] Navigate  [x] Cancel Job  [X] Shutdown Daemon  [r] Refresh  [Esc/L] Close ", vi: " [Tab] Nhật ký/Tác vụ  [j/k] Di chuyển  [x] Hủy tác vụ  [X] Tắt Daemon  [r] Nạp lại  [Esc/L] Đóng " },
    "tui_m.col_kind" => { en: "Kind", vi: "Loại" },
    "tui_m.col_state" => { en: "State", vi: "Trạng thái" },
    "tui_m.col_started" => { en: "Started", vi: "Bắt đầu" },
    "tui_m.job_inspector_title" => { en: "Job Inspector", vi: "Chi tiết tác vụ" },
    "tui_m.field_label" => { en: "Label", vi: "Nhãn" },
    "tui_m.field_progress" => { en: "Progress", vi: "Tiến độ" },
    "tui_m.field_elapsed" => { en: "Elapsed", vi: "Thời gian" },
    "tui_m.field_events" => { en: "Events", vi: "Sự kiện" },
    "tui_m.field_error" => { en: "Error", vi: "Lỗi" },
    "tui_m.field_finished" => { en: "Finished", vi: "Kết thúc" },
    "tui_m.toast_error" => { en: "ERROR", vi: "LỖI" },
    "tui_m.toast_warn" => { en: "WARN", vi: "CẢNH BÁO" },
    "tui_m.toast_ok" => { en: "OK", vi: "ỔN" },
    "tui_m.toast_info" => { en: "INFO", vi: "THÔNG TIN" },
    // === Runtime, Permissions & Diagnostics ===
    "tui_m.perm_signing_target_missing" => { en: "Could not determine Broomie.app or executable path", vi: "Không thể xác định đường dẫn Broomie.app hoặc tệp thực thi" },
    "tui_m.diag_filter_summary" => { en: "Severity={severity}, Session={session}", vi: "Mức độ={severity}, Phiên={session}" },
    "tui_m.diag_filter_summary_search" => { en: "Severity={severity}, Session={session}, Search=\"{search}\"", vi: "Mức độ={severity}, Phiên={session}, Tìm=\"{search}\"" },
    "tui_m.basket_risk_incomplete" => { en: "Basket risk inspection did not complete", vi: "Kiểm tra rủi ro Giỏ thu gom chưa hoàn tất" },
    "tui_m.clean_report_title" => { en: "# Broomie Clean Summary Report", vi: "# Báo cáo Tóm tắt Dọn dẹp Broomie" },
    "tui_m.clean_report_generated" => { en: "- Generated: {ts}", vi: "- Thời điểm tạo: {ts}" },
    "tui_m.clean_report_deletion_mode" => { en: "- Deletion mode: {mode}", vi: "- Chế độ xóa: {mode}" },
    "tui_m.clean_report_session" => { en: "- Session: `{id}`", vi: "- Phiên: `{id}`" },
    "tui_m.clean_report_freed_bytes" => { en: "- Freed bytes: `{bytes}` ({human})", vi: "- Dung lượng giải phóng: `{bytes}` ({human})" },
    "tui_m.clean_report_outcomes_summary" => { en: "- Outcomes: {ok} succeeded, {failed} failed, {skipped} skipped", vi: "- Kết quả: {ok} thành công, {failed} lỗi, {skipped} bỏ qua" },
    "tui_m.clean_report_outcomes_header" => { en: "## Outcomes", vi: "## Chi tiết kết quả" },
    "tui_m.clean_report_pending_items" => { en: "- Pending scan items: {count}", vi: "- Mục đang chờ quét: {count}" },
    "tui_m.clean_report_total_reclaimable" => { en: "- Total reclaimable bytes: {bytes} ({human})", vi: "- Tổng dung lượng có thể thu hồi: {bytes} ({human})" },
    "tui_m.clean_report_empty" => { en: "- No scan or clean batch recorded yet.", vi: "- Chưa ghi nhận lượt quét hoặc dọn dẹp nào." },
    "tui_m.safety_violation" => { en: "Safety violation: {err}", vi: "Vi phạm an toàn: {err}" },
    "tui_m.task_failed_unexpectedly" => { en: "[{module} / {feature}] Background task failed unexpectedly: {err}", vi: "[{module} / {feature}] Tác vụ nền thất bại bất ngờ: {err}" },
    "tui_m.elevated_cmd_succeeded" => { en: "Elevated command succeeded: {cmd}", vi: "Lệnh nâng quyền thành công: {cmd}" },
    "tui_m.elevated_cmd_nonzero" => { en: "Elevated command exited non-zero: {cmd}", vi: "Lệnh nâng quyền thoát với mã lỗi: {cmd}" },
    "tui_m.elevated_cmd_launch_failed" => { en: "Failed to launch elevated command: {err}", vi: "Không thể khởi chạy lệnh nâng quyền: {err}" },
    "tui_m.elevated_task_failed" => { en: "elevated command task failed: {err}", vi: "tác vụ lệnh nâng quyền thất bại: {err}" },
    "tui_m.signing_join_error" => { en: "signing join error: {err}", vi: "lỗi tác vụ ký số: {err}" },
    "tui_m.task_panicked_read" => { en: "read task panicked: {err}", vi: "tác vụ đọc bị gián đoạn: {err}" },
    "tui_m.task_panicked_write" => { en: "write task panicked: {err}", vi: "tác vụ ghi bị gián đoạn: {err}" },
    "tui_m.task_panicked_verify" => { en: "verify task panicked: {err}", vi: "tác vụ xác minh bị gián đoạn: {err}" },
    "tui_m.task_panicked_script" => { en: "script emit task panicked: {err}", vi: "tác vụ xuất script bị gián đoạn: {err}" },
    "tui_m.serialize_failed" => { en: "Serialize failed: {err}", vi: "Lỗi tuần tự hóa: {err}" },
    "tui_m.write_failed" => { en: "Write failed: {err}", vi: "Lỗi ghi tệp: {err}" },
    "tui_m.emit_script_header" => { en: "Cleaner ({mode})", vi: "Trình dọn dẹp ({mode})" },
    "tui_m.failed_to_read_file" => { en: "Failed to read {path}: {err}", vi: "Không thể đọc {path}: {err}" },
    "tui_m.export_failed" => { en: "Export failed: {err}", vi: "Xuất thất bại: {err}" },
    "tui_m.saved_cleanup_plan_json" => { en: "Saved Cleanup Plan JSON to {path}", vi: "Đã lưu Kế hoạch Dọn dẹp JSON tại {path}" },
    "tui_m.plan_verification_failed" => { en: "Plan verification failed: {err}", vi: "Xác minh kế hoạch thất bại: {err}" },
    "tui_m.invalid_plan_json" => { en: "Invalid plan JSON: {err}", vi: "Tệp JSON kế hoạch không hợp lệ: {err}" },
    "tui_m.skipped_suffix" => { en: " ({count} skipped)", vi: " (bỏ qua {count})" },
    "tui_m.timed_out_daemon_jobs" => { en: "Timed out querying daemon background jobs", vi: "Hết thời gian chờ truy vấn tác vụ nền daemon" },
    "tui_m.cancelled_daemon_job" => { en: "Cancelled daemon job {id}", vi: "Đã hủy tác vụ daemon {id}" },
    "tui_m.daemon_job_already_finished" => { en: "Job {id} already finished or missing", vi: "Tác vụ {id} đã kết thúc hoặc không tồn tại" },
    "tui_m.running_elevated_cmd" => { en: "\n[broomie] Running elevated command: {cmd}\n", vi: "\n[broomie] Đang chạy lệnh nâng quyền: {cmd}\n" },
    "tui_m.running_elevated_op" => { en: "\n[broomie] Running elevated operation...\n", vi: "\n[broomie] Đang chạy tác vụ nâng quyền...\n" },
    // === App State ===
    "tui_m.status_failed" => { en: "Failed", vi: "Lỗi" },
    "tui_m.status_disabled" => { en: "Disabled", vi: "Đã tắt" },
    "tui_m.category_short" => { en: "Category", vi: "Nhóm" },
    "tui_m.smart_care_confirm_msg" => { en: "Safely move {safe_clause} ({size}) to Trash?\n{skipped_clause}", vi: "Chuyển an toàn {safe_clause} ({size}) vào Thùng rác?\n{skipped_clause}" },
    "tui_m.clean_safe_confirm_msg" => { en: "Move {safe_clause} ({size}) to Trash?", vi: "Chuyển {safe_clause} ({size}) vào Thùng rác?" },
    "tui_m.broken_file_tag" => { en: "[BROKEN {fmt}] {reason}", vi: "[TỆP HỎNG {fmt}] {reason}" },
    "tui_m.bad_ext_tag" => { en: "[BAD EXT .{cur} != .{det}]", vi: "[SAI ĐUÔI .{cur} != .{det}]" },
    "tui_m.mode_shred_short_plain" => { en: "Shred", vi: "Hủy" },
    "tui_m.enable_touchid_sudo" => { en: "Enable Touch ID for sudo (/etc/pam.d/sudo_local)", vi: "Bật Touch ID cho sudo (/etc/pam.d/sudo_local)" },
    "tui_m.disable_touchid_sudo" => { en: "Disable Touch ID for sudo (/etc/pam.d/sudo_local)", vi: "Tắt Touch ID cho sudo (/etc/pam.d/sudo_local)" },
    "tui_m.palette_cleaner_sort_size" => { en: "Cleaner: Sort by Size (Largest First)", vi: "Dọn rác: Sắp xếp theo Dung lượng (Lớn nhất trước)" },
    "tui_m.palette_domains_sort_size" => { en: "Browser Domains: Sort by Size (Largest First)", vi: "Tên miền trình duyệt: Sắp xếp theo Dung lượng (Lớn nhất trước)" },
    "tui_m.palette_orphans_sort_size" => { en: "Orphaned App Data: Sort by Size (Largest First)", vi: "Dữ liệu mồ côi: Sắp xếp theo Dung lượng (Lớn nhất trước)" },
    "tui_m.palette_agents_sub_usage" => { en: "Agents: Switch to Usage & Cost", vi: "Coding Agent: Chuyển tới Chi phí & Token" },
    "tui_m.palette_agents_sub_mcp" => { en: "Agents: Switch to MCP Security", vi: "Coding Agent: Chuyển tới Bảo mật MCP" },
    "tui_m.recovery_export_unknown_drive_msg" => { en: "{warn}\n\n{reason}\n-> {dest} ({items})", vi: "{warn}\n\n{reason}\n-> {dest} ({items})" },
    // === App Actions ===
    "tui_m.reap_zombie_parent_pid" => { en: "Send SIGCHLD / reap parent PID {parent_pid} for zombie PID {zombie_pid}?", vi: "Gửi SIGCHLD / thu hồi tiến trình cha PID {parent_pid} cho zombie PID {zombie_pid}?" },
    "tui_m.quick_cleanup_proposal" => { en: "TUI quick cleanup proposal", vi: "Đề xuất dọn dẹp nhanh từ TUI" },
    "tui_m.causal_forensics_worktree_prune" => { en: "Causal Forensics worktree prune", vi: "Dọn worktree theo truy vết nhân quả" },
    "tui_m.daemon_shutdown_title" => { en: "Daemon Shutdown", vi: "Tắt Daemon" },
    "tui_m.scan_external_volume_title" => { en: "Scan External Volume", vi: "Quét Ổ đĩa Ngoài" },
    "tui_m.clean_mixed_trash_prompt" => { en: "Process {selected} ({size}): {trash_count} to Trash, {dehydrate_count} Cloud Dehydrate?{elev_note}", vi: "Xử lý {selected} ({size}): {trash_count} vào Thùng rác, {dehydrate_count} giải phóng đám mây?{elev_note}" },
    "tui_m.clean_mixed_perm_prompt" => { en: "PERMANENTLY DELETE {clean_items} and Cloud Dehydrate {cloud_items} ({size})?{elev_note}\n\n{warn}", vi: "XÓA VĨNH VIỄN {clean_items} và giải phóng đám mây {cloud_items} ({size})?{elev_note}\n\n{warn}" },
    "tui_m.clean_mixed_shred_prompt" => { en: "SHRED {clean_items} and Cloud Dehydrate {cloud_items} ({size})?{elev_note}{warn}", vi: "HỦY AN TOÀN {clean_items} và giải phóng đám mây {cloud_items} ({size})?{elev_note}{warn}" },
    "tui_m.clean_mixed_dryrun_prompt" => { en: "[Dry-Run] Simulate {selected} ({size}): {non_cloud} clean, {dehydrate_count} Cloud Dehydrate? No files will be deleted.{elev_note}", vi: "[Chạy thử] Mô phỏng {selected} ({size}): {non_cloud} dọn, {dehydrate_count} giải phóng đám mây? Sẽ không có tệp nào bị xóa.{elev_note}" },
    "tui_m.elev_trash_mixed_prompt" => { en: "Clean {selected} ({size}): move {user} to Trash and permanently remove {admin}?", vi: "Dọn {selected} ({size}): chuyển {user} vào Thùng rác và xóa vĩnh viễn {admin}?" },
    "tui_m.elev_trash_only_prompt" => { en: "Permanently clean {admin} ({size}) via elevation?", vi: "Dọn vĩnh viễn {admin} ({size}) bằng quyền quản trị?" },
    "tui_m.elev_confirm_body_join" => { en: "{prompt}\n{elev_note}\n\n{warn}", vi: "{prompt}\n{elev_note}\n\n{warn}" },
    "tui_m.del_confirm_trash" => { en: "Move {subject} ({size}) to Trash?{elev_note}{suffix}", vi: "Chuyển {subject} ({size}) vào Thùng rác?{elev_note}{suffix}" },
    "tui_m.del_confirm_perm_dev" => { en: "Permanently delete {subject} ({size})?{elev_note}\n\nReclaims disk space immediately instead of moving gigabytes of regenerable dev caches to OS Trash.{suffix}", vi: "Xóa vĩnh viễn {subject} ({size})?{elev_note}\n\nGiải phóng dung lượng ổ đĩa ngay lập tức thay vì đẩy hàng GB cache phát triển (có thể tạo lại) vào Thùng rác.{suffix}" },
    "tui_m.del_confirm_perm" => { en: "PERMANENTLY DELETE {subject} ({size})?{elev_note}\n\n{warn}{suffix}", vi: "XÓA VĨNH VIỄN {subject} ({size})?{elev_note}\n\n{warn}{suffix}" },
    "tui_m.del_confirm_shred" => { en: "SHRED {subject} ({size})?{elev_note}{warn}{suffix}", vi: "HỦY AN TOÀN {subject} ({size})?{elev_note}{warn}{suffix}" },
    "tui_m.del_confirm_dryrun" => { en: "[Dry-Run] Simulate cleaning {subject} ({size})? No files will be deleted.{elev_note}{suffix}", vi: "[Chạy thử] Mô phỏng dọn {subject} ({size})? Sẽ không có tệp nào bị xóa.{elev_note}{suffix}" },
    "tui_m.state_on" => { en: "ON", vi: "BẬT" },
    "tui_m.state_off" => { en: "OFF", vi: "TẮT" },
    "tui_m.insight_action_confirm" => { en: "{label} ({size})\nCommand: {cmd}\n\n{impact}", vi: "{label} ({size})\nLệnh: {cmd}\n\n{impact}" },
    "tui_m.bounce_dev" => { en: "Dev", vi: "Dev" },
    "tui_m.bounce_recovery" => { en: "Recovery", vi: "Khôi phục" },
    "tui_m.bounce_monitor" => { en: "Monitor", vi: "Giám sát" },
    "tui_m.bounce_agents" => { en: "Agents", vi: "Agent" },
    "tui_m.bounce_space_lens" => { en: "Space Lens", vi: "Space Lens" },
    "tui_m.bounce_tools" => { en: "Tools", vi: "Công cụ" },
    "tui_m.trigger_rule_hint" => { en: "name|metric|comparator|threshold|action (e.g. High CPU|cpu_percent|gt|90|os_notification)", vi: "ten|chi_so|so_sanh|nguong|hanh_dong (vd: High CPU|cpu_percent|gt|90|os_notification)" },
    "tui_m.invalid_hex_decimal_offset" => { en: "Invalid hex/decimal offset", vi: "Offset hex/thập phân không hợp lệ" },
    "tui_m.os_trash_already_empty" => { en: "OS Trash is already empty.", vi: "Thùng rác HĐH hiện đang trống." },
    "tui_m.empty_os_trash_title" => { en: "Empty OS Trash", vi: "Dọn sạch Thùng rác HĐH" },
    "tui_m.empty_trash_confirm_pending" => { en: "PERMANENTLY EMPTY OS Trash (at least {size} moved to Trash)?\n\nAll trashed files and folders will be permanently deleted and cannot be undone.", vi: "DỌN SẠCH VĨNH VIỄN Thùng rác HĐH (ít nhất {size} vừa chuyển vào Thùng rác)?\n\nToàn bộ tệp và thư mục trong Thùng rác sẽ bị xóa vĩnh viễn và không thể hoàn tác." },
    "tui_m.empty_trash_confirm_generic" => { en: "PERMANENTLY EMPTY OS Trash?\n\nAll accessible items currently in OS Trash / Recycle Bin will be permanently deleted and cannot be undone.", vi: "DỌN SẠCH VĨNH VIỄN Thùng rác HĐH?\n\nTất cả mục có thể truy cập trong Thùng rác HĐH sẽ bị xóa vĩnh viễn và không thể hoàn tác." },
    "tui_m.restore_vault_snapshot" => { en: "Restore vault snapshot [{badge}] ({size}) to:\n{dest}", vi: "Khôi phục bản sao Kho [{badge}] ({size}) về:\n{dest}" },
    "tui_m.prune_expired_vault_entries" => { en: "Prune expired Recovery Vault entries ({expired} expired of {total} total)?", vi: "Dọn các mục Kho khôi phục đã hết hạn ({expired} hết hạn / {total} tổng)?" },
    "tui_m.plan_verification_warning" => { en: "Plan verification warning: {err}", vi: "Cảnh báo xác minh kế hoạch: {err}" },
    "tui_m.unpinned_pkg" => { en: "Unpinned {scoped}", vi: "Đã bỏ ghim {scoped}" },
    "tui_m.pinned_pkg" => { en: "Pinned {scoped}", vi: "Đã ghim {scoped}" },
    "tui_m.hygiene_profile_banner" => { en: "Hygiene Profile: {name}", vi: "Hồ sơ Vệ sinh: {name}" },
    "tui_m.hygiene_cadence_hours" => { en: "{hours}h", vi: "{hours}g" },
    "tui_m.touchid_sudo_title" => { en: "Touch ID sudo", vi: "Touch ID sudo" },
    "tui_m.confirm_enable_touchid_pam" => { en: "Enable Touch ID (pam_tid.so) in /etc/pam.d/sudo_local?", vi: "Bật Touch ID (pam_tid.so) trong /etc/pam.d/sudo_local?" },
    "tui_m.confirm_disable_touchid_pam" => { en: "Disable Touch ID (pam_tid.so) in /etc/pam.d/sudo_local?", vi: "Tắt Touch ID (pam_tid.so) trong /etc/pam.d/sudo_local?" },
    "tui_m.press_z_scan_universal" => { en: "Press [z] first to scan Universal .app bundles.", vi: "Nhấn [z] trước để quét các gói Universal .app." },
    "tui_m.universal_slimmer_title" => { en: "Universal App Slimmer", vi: "Thu gọn Universal App" },
    "tui_m.scan_universal_title" => { en: "Scan Universal .app Bundles", vi: "Quét Gói Universal .app" },
    "tui_m.scan_universal_hint" => { en: "Enter root directory path (empty = /Applications):", vi: "Nhập đường dẫn thư mục gốc (để trống = /Applications):" },
    "tui_m.dry_run_opt_label" => { en: "Dry-run: {title}", vi: "Chạy thử: {title}" },
    "tui_m.apply_ready_upgrades_body" => { en: "{head} ({pinned} pinned, {cooldown} cooldown, {manual} manual skipped)?\n{preview}{extra}{snap_note}", vi: "{head} (bỏ qua {pinned} đã ghim, {cooldown} chờ nguội, {manual} thủ công)?\n{preview}{extra}{snap_note}" },
    "tui_m.subview_agents" => { en: "Agents", vi: "Coding Agent" },
    "tui_m.subview_usage_cost" => { en: "Usage & Cost", vi: "Chi phí & Token" },
    "tui_m.subview_mcp_security" => { en: "MCP Security", vi: "Bảo mật MCP" },
    "tui_m.subview_flight_recorder" => { en: "Flight Recorder", vi: "Hộp đen" },
    "tui_m.subview_proposals" => { en: "Proposals", vi: "Đề xuất" },
    "tui_m.subview_junk_radar" => { en: "Junk Radar", vi: "Radar Rác" },
    "tui_m.subview_overview" => { en: "Overview", vi: "Tổng quan" },
    "tui_m.subview_bandwidth" => { en: "Bandwidth", vi: "Băng thông" },
    "tui_m.subview_sensors" => { en: "Sensors", vi: "Cảm biến" },
    "tui_m.subview_boot" => { en: "Boot", vi: "Khởi động" },
    "tui_m.subview_net_intel" => { en: "Network Intel", vi: "Mạng & Cổng" },
    "tui_m.subview_triggers_locks" => { en: "Triggers & Locks", vi: "Cảnh báo & Khóa" },
    "tui_m.subview_optimize" => { en: "Optimize", vi: "Tối ưu" },
    "tui_m.subview_persistence" => { en: "Persistence", vi: "Tiến trình nền" },
    "tui_m.subview_secrets" => { en: "Secrets", vi: "Bí mật" },
    "tui_m.subview_privacy" => { en: "Privacy", vi: "Riêng tư" },
    "tui_m.subview_upgrades" => { en: "Upgrades", vi: "Nâng cấp" },
    "tui_m.subview_orphans" => { en: "Orphans", vi: "Mồ côi" },
    "tui_m.subview_extensions" => { en: "Extensions", vi: "Tiện ích" },
    "tui_m.subview_permissions" => { en: "Permissions", vi: "Quyền hạn" },
    // === App Events ===
    "tui_m.clean_skipped_item" => { en: "Skipped item", vi: "Mục đã bỏ qua" },
    "tui_m.clean_failed_item" => { en: "Failed to clean item", vi: "Không thể dọn mục" },
    "tui_m.clean_moved_to_trash_note" => { en: " — moved to OS Trash; empty Trash ([E]) to reclaim disk space", vi: " — đã chuyển vào Thùng rác; dọn Thùng rác ([E]) để giải phóng ổ đĩa" },
    "tui_m.cleaned_summary_with_err" => { en: "{cleaned} — {freed} freed{trash_note} ({skipped} skipped, {failed} failed: {err})", vi: "{cleaned} — đã giải phóng {freed}{trash_note} (bỏ qua {skipped}, lỗi {failed}: {err})" },
    "tui_m.cleaned_summary_no_err" => { en: "{cleaned} — {freed} freed{trash_note} ({skipped} skipped, {failed} failed)", vi: "{cleaned} — đã giải phóng {freed}{trash_note} (bỏ qua {skipped}, lỗi {failed})" },
    "tui_m.hidden_space_cleanup_ok" => { en: "Hidden space cleanup succeeded: {cmd}", vi: "Dọn không gian ẩn thành công: {cmd}" },
    "tui_m.hidden_space_cleanup_failed" => { en: "Hidden space cleanup failed", vi: "Dọn không gian ẩn thất bại" },
    "tui_m.smart_care_moved_to_trash_note" => { en: " (moved to Trash; empty Trash to reclaim space)", vi: " (đã chuyển vào Thùng rác; dọn Thùng rác để giải phóng ổ đĩa)" },
    "tui_m.smart_care_cleaned_with_fail" => { en: "{head} ({freed}, {failed} failed){trash_note} | Health {pre} -> {post}", vi: "{head} ({freed}, {failed} lỗi){trash_note} | Sức khỏe {pre} -> {post}" },
    "tui_m.smart_care_cleaned_ok" => { en: "{head} ({freed}){trash_note} | Health {pre} -> {post}", vi: "{head} ({freed}){trash_note} | Sức khỏe {pre} -> {post}" },
    "tui_m.hygiene_finished_with_fail" => { en: "Hygiene '{profile}' finished: {count} ({freed}, {failed} failed)", vi: "Hồ sơ '{profile}' hoàn tất: {count} ({freed}, {failed} lỗi)" },
    "tui_m.hygiene_dry_run_done" => { en: "Hygiene '{profile}' dry-run: {count} ({freed})", vi: "Hồ sơ '{profile}' chạy thử: {count} ({freed})" },
    "tui_m.hygiene_completed_done" => { en: "Hygiene '{profile}' completed: {count} ({freed} freed)", vi: "Hồ sơ '{profile}' hoàn tất: {count} (giải phóng {freed})" },
    "tui_m.external_vol_scan_done" => { en: "External volume {root}: {items}, {bytes} ({ms}ms)", vi: "Ổ ngoài {root}: {items}, {bytes} ({ms}ms)" },
    "tui_m.zero_loss_dedupe_summary" => { en: "{label}: {reclaimed} ({ok} succeeded, {skipped} skipped, {failed} failed)", vi: "{label}: {reclaimed} ({ok} thành công, {skipped} bỏ qua, {failed} lỗi)" },
    "tui_m.snapshot_not_found" => { en: "Snapshot {id} not found", vi: "Không tìm thấy bản chụp {id}" },
    "tui_m.cleanup_plan_ready_verified" => { en: "{label}: {items} ({size}) · sha256:{sha}", vi: "{label}: {items} ({size}) · sha256:{sha}" },
    "tui_m.cleanerml_imported_rejected" => { en: "{label}: {src} ({imported} {items_lbl}, {rejected} rejected)", vi: "{label}: {src} ({imported} {items_lbl}, từ chối {rejected})" },
    "tui_m.cleanerml_imported_rules" => { en: "{label}: {src} ({rules})", vi: "{label}: {src} ({rules})" },
    "tui_m.community_rule_installed_banner" => { en: "{label}: {rule_id} -> {path} ({warns})", vi: "{label}: {rule_id} -> {path} ({warns})" },
    "tui_m.hook_exit_status" => { en: "{hook_id}: exit {code}", vi: "{hook_id}: mã thoát {code}" },
    "tui_m.hook_exit_status_preview" => { en: "{hook_id}: exit {code} ({preview})", vi: "{hook_id}: mã thoát {code} ({preview})" },
    "tui_m.reaped_pids_failed_skipped" => { en: "Reaped PIDs: {reaped} ({failed} failed, protected skipped: {skipped})", vi: "Đã xử lý PID: {reaped} ({failed} lỗi, giữ an toàn: {skipped})" },
    "tui_m.ddrescue_completed_banner" => { en: "{title}: {rescued} rescued, {bad} bad ({mapfile})", vi: "{title}: cứu được {rescued}, lỗi {bad} ({mapfile})" },
    "tui_m.lost_partitions_found_banner" => { en: "{title}: {parts} — {guard}", vi: "{title}: {parts} — {guard}" },
    "tui_m.ddrescue_domain_map_banner" => { en: "{label}: {path} ({ranges} · {domain} / {total})", vi: "{label}: {path} ({ranges} · {domain} / {total})" },
    "tui_m.mcp_sec_audit_done" => { en: "MCP Security audit: {servers}, {findings}.", vi: "Kiểm tra MCP: {servers}, {findings}." },
    "tui_m.causal_forensics_graph_done" => { en: "Causal Forensics graph: {nodes}, {spikes}.", vi: "Đồ thị truy vết: {nodes}, {spikes}." },
    "tui_m.locks_unknown_proc" => { en: "unknown", vi: "không rõ" },
    "tui_m.locks_modal_body_split" => { en: "Operation `{op}` failed because `{name}` (PID {pid}) and {holders} still lock {targets}. Close blocking processes and retry?", vi: "Thao tác `{op}` thất bại do `{name}` (PID {pid}) cùng {holders} vẫn đang giữ khóa {targets}. Đóng các tiến trình đang chặn và thử lại?" },
    "tui_m.acr_gops_stitched_join" => { en: "Stitched {gops} into {streams}", vi: "Đã ghép {gops} thành {streams}" },
    "tui_m.startup_entry_enabled" => { en: "Startup entry {id} -> enabled={state}", vi: "Mục khởi động {id} -> {state}" },
    "tui_m.startup_state_true" => { en: "true", vi: "Đã bật" },
    "tui_m.startup_state_false" => { en: "false", vi: "Đã tắt" },
    "tui_m.slim_candidates_banner" => { en: "Universal App Slimmer: {apps}, {bytes}", vi: "Thu gọn Universal App: {apps}, {bytes}" },
    "tui_m.ai_models_summary_banner" => { en: "{title}: {models} · {orphans} · {clusters}", vi: "{title}: {models} · {orphans} · {clusters}" },
    "tui_m.git_hygiene_summary_banner" => { en: "{title}: {repos} · {worktrees}", vi: "{title}: {repos} · {worktrees}" },
    "tui_m.dev_infra_summary_banner" => { en: "Dev Infra: {xcode} Xcode · {android} Android/Gradle · {toolchains} Toolchains · {vms} VMs", vi: "Hạ tầng Dev: {xcode} Xcode · {android} Android/Gradle · {toolchains} Toolchains · {vms} VM" },
    "tui_m.persistence_audit_banner" => { en: "{title}: {shown} shown / {total} total ({unsigned} unsigned, {invalid} invalid)", vi: "{title}: hiển thị {shown} / {total} tổng ({unsigned} chưa ký, {invalid} chữ ký lỗi)" },
    "tui_m.metadata_findings_banner" => { en: "{title}: {path} ({findings})", vi: "{title}: {path} ({findings})" },
    "tui_m.metadata_scrub_done" => { en: "Metadata scrub: {files}, {chunks} removed", vi: "Xóa siêu dữ liệu: {files}, đã gỡ {chunks}" },
    "tui_m.title_count_banner" => { en: "{title}: {count_lbl}", vi: "{title}: {count_lbl}" },
    "tui_m.secret_hygiene_banner" => { en: "{title}: {findings} ({high} high, {med} med) — {note}", vi: "{title}: {findings} ({high} cao, {med} trung bình) — {note}" },
    "tui_m.upgrade_plan_ready_banner" => { en: "{title}: {ready} ready · {pinned} pinned · {cooldown} cooldown · {manual} manual", vi: "{title}: {ready} sẵn sàng · {pinned} ghim · {cooldown} chờ nguội · {manual} thủ công" },
    "tui_m.machine_bundle_ready_banner" => { en: "{title}: {pkgs} ({managers}){path_part}", vi: "{title}: {pkgs} ({managers}){path_part}" },
    "tui_m.machine_bundle_diff_banner" => { en: "{title}: +{added} -{removed} ~{changed} (={unchanged} unchanged)", vi: "{title}: +{added} -{removed} ~{changed} (={unchanged} không đổi)" },
    "tui_m.install_baseline_ready_banner" => { en: "{title}: {label} ({items})", vi: "{title}: {label} ({items})" },
    "tui_m.install_trace_not_found" => { en: "Trace {id} not found", vi: "Không tìm thấy dấu vết {id}" },
    "tui_m.pup_results_summary_join" => { en: "Found {findings} across {scanned}.", vi: "Phát hiện {findings} trên {scanned} đã quét." },
    // === Views F1 (Dashboard, Junk Radar, Logs, Update, Agents) ===
    "tui_m.dash_low_disk_alert" => { en: "{mount} ({free_pct}% free <= {thresh}%, {avail} free){extra}", vi: "{mount} ({free_pct}% trống <= {thresh}%, còn {avail}){extra}" },
    "tui_m.dash_cpu_compact" => { en: "{pct}% (L {load})", vi: "{pct}% (Tải {load})" },
    "tui_m.dash_cpu_full" => { en: "{pct}%  (Load {load})", vi: "{pct}%  (Tải {load})" },
    "tui_m.dash_last_clean_line" => { en: "{label} ({mode}): {bytes} ({ok} ok, {skip} skip)", vi: "{label} ({mode}): {bytes} ({ok} xong, {skip} bỏ qua)" },
    "tui_m.days_short" => { en: "{days}d", vi: "{days}ng" },
    "tui_m.dash_agent_cost_core" => { en: "{title}: ${win} · {cache}% · ${rate}/h · {bloat}", vi: "{title}: ${win} · {cache}% · ${rate}/giờ · {bloat}" },
    "tui_m.dash_quiet_hours" => { en: "{label} ({cur}h / {start}–{end})", vi: "{label} ({cur}g / {start}–{end})" },
    "tui_m.radar_remediate" => { en: "Remediate", vi: "Khắc phục" },
    "tui_m.forensics_graph_summary" => { en: "{nodes} · {edges} · {bytes} ({hours}h)", vi: "{nodes} · {edges} · {bytes} ({hours}g)" },
    "tui_m.logs_session_schema" => { en: "{sess} · v{ver} · schema {sch}", vi: "{sess} · v{ver} · lược đồ {sch}" },
    "tui_m.update_dur_hm" => { en: "{h}h {m}m", vi: "{h}g {m}p" },
    "tui_m.update_dur_m" => { en: "{m}m", vi: "{m}p" },
    "tui_m.update_dur_s" => { en: "{s}s", vi: "{s} giây" },
    "tui_m.agents_header_summary" => { en: " {title} ({total_val} {total_lbl} · A:{a} Z:{z} O:{o} R:{r}) [g] {catalog} [D] {dry_reap} ", vi: " {title} ({total_val} {total_lbl} · A:{a} Z:{z} O:{o} R:{r}) [g] {catalog} [D] {dry_reap} " },
    "tui_m.agents_catalog" => { en: "Catalog", vi: "Danh mục" },
    "tui_m.agents_dry_reap" => { en: "Dry-Reap", vi: "Dọn thử" },
    "tui_m.agents_pid_ppid_label" => { en: "PID / PPID: ", vi: "PID / Cha:  " },
    "tui_m.agents_cwd_label" => { en: "CWD:        ", vi: "Thư mục:    " },
    "tui_m.agents_git_label" => { en: "Git:        ", vi: "Git:        " },
    "tui_m.agents_res_line" => { en: "{cpu}% CPU · {mem} · {age_lbl} {secs}s", vi: "{cpu}% CPU · {mem} · {age_lbl} {secs} giây" },
    "tui_m.agents_run_tag" => { en: "[RUN {count}] ", vi: "[CHẠY {count}] " },
    "tui_m.agents_rolling_window_line" => { en: "${win} (${usd_hr}/hr, {tok_min} tok/min)", vi: "${win} (${usd_hr}/giờ, {tok_min} tok/phút)" },
    "tui_m.agents_harness_usage_stats" => { en: "· {tok} tok · {cache}% cache · {files}", vi: "· {tok} tok · {cache}% cache · {files}" },
    "tui_m.agents_eta_mins" => { en: "{m} min", vi: "{m} phút" },
    "tui_m.agents_project_usage_line" => { en: "  {path} [{harness}] — ${usd} ({tok} tok)", vi: "  {path} [{harness}] — ${usd} ({tok} tok)" },
    "tui_m.agents_day_usage_line" => { en: "  {day} — ${usd} ({tok} tok, {cache}% cache)", vi: "  {day} — ${usd} ({tok} tok, {cache}% cache)" },
    "tui_m.mcp_sev_crit" => { en: "CRIT", vi: "N.TRỌNG" },
    "tui_m.mcp_sev_high" => { en: "HIGH", vi: "CAO" },
    "tui_m.mcp_sev_med" => { en: "MED", vi: "TB" },
    "tui_m.mcp_sev_low" => { en: "LOW", vi: "THẤP" },
    "tui_m.mcp_server_tools_line" => { en: " {name} ({source}) — {tools}", vi: " {name} ({source}) — {tools}" },
    "tui_m.flight_session_row" => { en: "{harness} (PID {pid}) · {files} ({bytes}) · ${usd}", vi: "{harness} (PID {pid}) · {files} ({bytes}) · ${usd}" },
    "tui_m.proposal_row" => { en: "{uri} ({items}, {bytes}) — {summary}", vi: "{uri} ({items}, {bytes}) — {summary}" },
    "tui_m.proposal_expires_line" => { en: "{label}: {exp} · {items} ({bytes})", vi: "{label}: {exp} · {items} ({bytes})" },
    // === Views F2 (Cleaner & Dev Caches) ===
    "tui_m.cleaner_sub_domain_privacy" => { en: "Domain Privacy", vi: "Riêng tư tên miền" },
    "tui_m.cleaner_sub_cloud_storage" => { en: "Cloud Storage", vi: "Đám mây" },
    "tui_m.cleaner_sub_external_long" => { en: "External", vi: "Ổ đĩa ngoài" },
    "tui_m.cleaner_trash_pill" => { en: " Trash ", vi: " Thùng rác " },
    "tui_m.cleaner_shred_nist_title" => { en: "{label} — NIST SP 800-88 Rev. 2", vi: "{label} — NIST SP 800-88 Rev. 2" },
    "tui_m.cleaner_vol_unknown" => { en: "unknown", vi: "không rõ" },
    "tui_m.cleaner_vol_sanitize_info" => { en: "Volume: fs={fs}, media={media}, CoW={cow}", vi: "Ổ đĩa: fs={fs}, loại={media}, CoW={cow}" },
    "tui_m.cleaner_winapp2_rules_line" => { en: "{title}: {rules}", vi: "{title}: {rules}" },
    "tui_m.cleaner_audit_badge" => { en: "Audit", vi: "Kiểm tra" },
    "tui_m.cleaner_external_master_title" => { en: " External ({root}) · {count} · [M] {mode} ", vi: " Ổ ngoài ({root}) · {count} · [M] {mode} " },
    "tui_m.dev_sub_agents_data" => { en: "Agents Data", vi: "Dữ liệu Agent" },
    "tui_m.dev_runtime_label" => { en: "Runtime", vi: "Trình chạy" },
    "tui_m.dev_claude_transcripts" => { en: "Claude Transcripts", vi: "Nhật ký hội thoại Claude" },
    "tui_m.dev_agent_storage_lbl" => { en: "Agent Storage", vi: "Lưu trữ Agent" },
    "tui_m.dev_admin_lbl" => { en: "Admin", vi: "Quản trị" },
    "tui_m.dev_badge_for_ms" => { en: " [f]{eco} [i]{idle}d [W]{sweep} [M]{mode} ", vi: " [f]{eco} [i]{idle}ng [W]{sweep} [M]{mode} " },
    "tui_m.dev_agent_storage_row_meta" => { en: "{bytes} · {age}d · {action}", vi: "{bytes} · {age}ng · {action}" },
    "tui_m.dev_agent_storage_detail_size" => { en: "{label}: {bytes} ({items}, {age}d)", vi: "{label}: {bytes} ({items}, {age}ng)" },
    "tui_m.dev_wt_detached" => { en: "detached", vi: "tách nhánh" },
    "tui_m.dev_repo_dirty_badge" => { en: "[DIRTY] ", vi: "[CHƯA SẠCH] " },
    "tui_m.dev_repo_git_loose" => { en: "(.git {bytes}, {loose} loose)", vi: "(.git {bytes}, {loose} rời)" },
    "tui_m.dev_repo_git_detail" => { en: ".git: {git} (objects {obj}, LFS {lfs}, loose {loose})", vi: ".git: {git} (đối tượng {obj}, LFS {lfs}, rời {loose})" },
    "tui_m.dev_repo_root_line" => { en: "Repo: {path}", vi: "Kho: {path}" },
    "tui_m.dev_repo_branch_line" => { en: "Branch: {branch}", vi: "Nhánh: {branch}" },
    "tui_m.dev_repo_untracked_stashes" => { en: "Untracked: {untracked} · Stashes: {stashes}", vi: "Chưa theo dõi: {untracked} · Stash: {stashes}" },
    "tui_m.dev_container_reclaim" => { en: "{rt}: {bytes} reclaimable", vi: "{rt}: có thể thu hồi {bytes}" },
    "tui_m.dev_container_img_tag" => { en: "[Image] ", vi: "[Ảnh] " },
    "tui_m.dev_container_vol_tag" => { en: "[Volume] ", vi: "[Volume] " },
    "tui_m.dev_container_vol_row" => { en: "{name} ({bytes}, links={links})", vi: "{name} ({bytes}, liên kết={links})" },
    "tui_m.dev_vm_phys_virt_row" => { en: "{label}: phys {phys} / virt {virt}", vi: "{label}: vật lý {phys} / ảo {virt}" },
    "tui_m.dev_size_with_files" => { en: "{label}: {bytes} ({files})", vi: "{label}: {bytes} ({files})" },
    "tui_m.dev_image_id_line" => { en: "Image ID: {id}", vi: "ID Ảnh: {id}" },
    "tui_m.dev_driver_line" => { en: "Driver: {driver}", vi: "Trình điều khiển: {driver}" },
    "tui_m.dev_ai_quant_line" => { en: "Quant: {q}", vi: "Lượng tử: {q}" },
    "tui_m.dev_ai_blob_line" => { en: "Blob: {name}", vi: "Blob: {name}" },
    // === Views F3 (Monitor & Disk) ===
    "tui_m.monitor_sub_boot" => { en: "Boot", vi: "Khởi động" },
    "tui_m.boot_phase_firmware" => { en: "Firmware", vi: "Firmware" },
    "tui_m.boot_phase_loader" => { en: "Loader", vi: "Nạp khởi động" },
    "tui_m.boot_phase_kernel" => { en: "Kernel", vi: "Nhân HĐH" },
    "tui_m.boot_phase_initrd" => { en: "Initrd", vi: "Initrd" },
    "tui_m.boot_phase_userspace" => { en: "Userspace", vi: "Không gian người dùng" },
    "tui_m.boot_phase_service" => { en: "Service", vi: "Dịch vụ" },
    "tui_m.boot_phase_graphical" => { en: "Graphical", vi: "Đồ họa" },
    "tui_m.boot_phase_other" => { en: "Other", vi: "Khác" },
    "tui_m.monitor_pcap_inspect_summary" => { en: "{magic} · {pkts} · {bytes}", vi: "{magic} · {pkts} · {bytes}" },
    "tui_m.monitor_remote_upgrade_hosts" => { en: "  {title}: {hosts}", vi: "  {title}: {hosts}" },
    "tui_m.monitor_boot_total_ms" => { en: "{secs}s ({ms} ms)", vi: "{secs} giây ({ms} ms)" },
    "tui_m.monitor_probalance_nice_row" => { en: "  PID {pid} {name} -> nice {nice} ({note})", vi: "  PID {pid} {name} -> nice {nice} ({note})" },
    "tui_m.disk_sub_basket_short" => { en: "Basket", vi: "Giỏ thu" },
    "tui_m.disk_sub_tree_short" => { en: "Tree", vi: "Cây đĩa" },
    "tui_m.disk_large_cloud_flag" => { en: "Cloud:{flag}", vi: "Đám mây:{flag}" },
    "tui_m.disk_vid_flag" => { en: "Vid:{flag}", vi: "Video:{flag}" },
    "tui_m.disk_ro_flag" => { en: " │ [Y] RO", vi: " │ [Y] Chỉ đọc" },
    "tui_m.disk_child_file_summary" => { en: "{path}\n{bytes} ({files})", vi: "{path}\n{bytes} ({files})" },
    "tui_m.disk_wt_dry_run" => { en: "dry-run", vi: "chạy thử" },
    "tui_m.disk_wt_applied" => { en: "applied", vi: "đã áp dụng" },
    "tui_m.disk_basket_bar" => { en: "{title}: {items} • {bytes}", vi: "{title}: {items} • {bytes}" },
    "tui_m.disk_vol_used_avail" => { en: "  {mount} ({fs}) — {used} / {avail} {free}", vi: "  {mount} ({fs}) — {used} / {avail} {free}" },
    "tui_m.btrfs_meta_dup_vals" => { en: "{used} / {total} ({mult}x, {sparse} sparse physical)", vi: "{used} / {total} ({mult}x, {sparse} vật lý thưa)" },
    "tui_m.btrfs_subvolumes_cnt" => { en: "{cnt} (subvolumes: {subs})", vi: "{cnt} (subvolume: {subs})" },
    "tui_m.btrfs_root_required" => { en: "Root privileges required", vi: "Cần quyền root" },
    "tui_m.pkg_files_bytes" => { en: "{files} ({bytes})", vi: "{files} ({bytes})" },
    "tui_m.disk_snap_actions" => { en: "[n] {save} · [N] Label · [D] {diff} · [g] Diff Pair · [x] Del · [E]{j_tag} {export}", vi: "[n] {save} · [N] Nhãn · [D] {diff} · [g] So cặp · [x] Xóa · [E]{j_tag} {export}" },
    "tui_m.disk_btrfs_compsize" => { en: "Btrfs compsize ({pct}%)", vi: "Nén Btrfs ({pct}%)" },
    "tui_m.disk_cat_disk_image" => { en: "Disk Image", vi: "Ảnh đĩa" },
    "tui_m.disk_cat_archive" => { en: "Archive", vi: "Lưu trữ" },
    "tui_m.ssh_entries_line" => { en: "  ssh://{user}{host}{port}{path} — {entries} ({bytes})", vi: "  ssh://{user}{host}{port}{path} — {entries} ({bytes})" },
    "tui_m.btrfs_meta_alloc_vals" => { en: "{used} / {total} ({pct}%, {sparse} sparse — {profile})", vi: "{used} / {total} ({pct}%, {sparse} thưa — {profile})" },
    "tui_m.pkg_lens_root_summary" => { en: "  {root} ({mgr} · {files})", vi: "  {root} ({mgr} · {files})" },
    "tui_m.disk_cloud_lbl" => { en: "Cloud", vi: "Đám mây" },
    "tui_m.rec_sub_snapshots" => { en: "Snapshots", vi: "Bản chụp" },
    "tui_m.rec_sel_prefix" => { en: "{count} sel · ", vi: "{count} chọn · " },
    "tui_m.rec_ladder_1_trash" => { en: "1 Trash", vi: "1 Thùng rác" },
    "tui_m.rec_ladder_2_vault" => { en: "2 Vault", vi: "2 Kho bảo vệ" },
    "tui_m.rec_empty_trash_btn_empty" => { en: "[E] {empty} (Empty)", vi: "[E] {empty} (Trống)" },
    "tui_m.rec_ddrescue_alloc_fill" => { en: "{lbl}: {thermal} · AllocOnly: {alloc} · Fill: `{fill}`", vi: "{lbl}: {thermal} · Chỉ vùng cấp phát: {alloc} · Điền dấu: `{fill}`" },
    "tui_m.rec_ddrescue_stats" => { en: "+Rescued: {rescued} / {total}  ·  -Bad: {bad}  ·  *Trim: {trim}  ·  /Scrape: {scrape}  ·  ?Untried: {untried}", vi: "+Đã cứu: {rescued} / {total}  ·  -Lỗi: {bad}  ·  *Cắt tỉa: {trim}  ·  /Vét: {scrape}  ·  ?Chưa thử: {untried}" },
    "tui_m.rec_ddrescue_done_stats" => { en: "+Rescued: {rescued} / {total}  ·  -Bad: {bad}  ·  Retries: {retries}", vi: "+Đã cứu: {rescued} / {total}  ·  -Lỗi: {bad}  ·  Thử lại: {retries}" },
    "tui_m.rec_ddrescue_legend_good" => { en: "+ good ", vi: "+ tốt " },
    "tui_m.rec_ddrescue_legend_bad" => { en: "- bad ", vi: "- lỗi " },
    "tui_m.rec_ddrescue_legend_trim" => { en: "* trim ", vi: "* cắt " },
    "tui_m.rec_ddrescue_legend_scrape" => { en: "/ scrape ", vi: "/ vét " },
    "tui_m.rec_ddrescue_legend_untried" => { en: "? untried", vi: "? chưa thử" },
    "tui_m.rec_ddrescue_idle_hint" => { en: "[D] {title} · [K] Retries: {retries} · [O] Mapfile", vi: "[D] {title} · [K] Thử lại: {retries} · [O] Tệp bản đồ" },
    "tui_m.rec_ddrescue_domain_summary" => { en: "  {lbl}: {path} ({ranges} · {dom} / {total})", vi: "  {lbl}: {path} ({ranges} · {dom} / {total})" },
    "tui_m.rec_conf_med" => { en: "Med", vi: "TB" },
    "tui_m.rec_col_size_short" => { en: "Size", vi: "Cỡ" },
    "tui_m.rec_mp4_repaired_row" => { en: "  -> {out} ({tracks} tracks, {v}v/{a}a, {secs}s, {bytes}, {streams}, {drift})", vi: "  -> {out} ({tracks} rãnh, {v}v/{a}a, {secs} giây, {bytes}, {streams}, {drift})" },
    "tui_m.rec_raid_session" => { en: "  {lbl}: {sid}", vi: "  {lbl}: {sid}" },
    "tui_m.rec_exp_short" => { en: "exp", vi: "hết hạn" },
    "tui_m.rec_tier_vault" => { en: "Vault", vi: "Kho bảo vệ" },
    "tui_m.rec_quarantine_size_rule" => { en: "{size_lbl}: {bytes} · {rule_lbl}: {rule} ({sev})", vi: "{size_lbl}: {bytes} · {rule_lbl}: {rule} ({sev})" },
    "tui_m.rec_quarantine_blob_line" => { en: "Blob: {path}", vi: "Khối mã hóa: {path}" },
    "tui_m.rec_quarantine_field_line" => { en: "{lbl}: {val}", vi: "{lbl}: {val}" },
    "tui_m.tools_pers_exe" => { en: "Exe: {path}", vi: "Thực thi: {path}" },
    "tui_m.tools_pers_unit" => { en: "Unit: {path}", vi: "Tệp unit: {path}" },
    "tui_m.tools_pers_cmd" => { en: "Cmd: {cmd}", vi: "Lệnh: {cmd}" },
    "tui_m.tools_pers_publisher" => { en: "Publisher: {name}", vi: "Nhà phát hành: {name}" },
    "tui_m.tools_pers_trust" => { en: "Trust: {detail}", vi: "Tin cậy: {detail}" },
    "tui_m.tools_secret_line" => { en: "Line: {ln}", vi: "Dòng: {ln}" },
    "tui_m.tools_secret_preview" => { en: "Preview: {preview}", vi: "Xem trước: {preview}" },
    "tui_m.tools_secret_remediation" => { en: "Remediation: {rem}", vi: "Khắc phục: {rem}" },
    "tui_m.tools_ssh_fix_line" => { en: "SSH Fix ({path}): {detail}", vi: "Sửa SSH ({path}): {detail}" },
    "tui_m.tools_perm_app_id" => { en: "App ID: {id}", vi: "Mã App: {id}" },
    "tui_m.tools_perm_detail" => { en: "Detail: {detail}", vi: "Chi tiết: {detail}" },
    "tui_m.tools_sanitizer_row" => { en: "  {candidates} (collisions: {collisions})", vi: "  {candidates} (trùng tên: {collisions})" },
    "tui_m.tools_video_elf_probe" => { en: "[V] Corrupted Video & ELF Strip Probe", vi: "[V] Kiểm tra Video lỗi & Gỡ ký hiệu ELF" },
    "tui_m.tools_video_scan_summary" => { en: "  Videos: {corrupt} corrupted / {scanned} scanned · {elf}", vi: "  Video: {corrupt} lỗi / {scanned} đã quét · {elf}" },
    "tui_m.tools_hours_short" => { en: "{hours}h", vi: "{hours}g" },
    "tui_m.tools_job_running" => { en: "RUNNING", vi: "ĐANG CHẠY" },
    "tui_m.tools_job_ok" => { en: "OK", vi: "XONG" },
    "tui_m.tools_job_fail" => { en: "FAIL", vi: "LỖI" },
    "tui_m.tools_job_cancelled" => { en: "CANCELLED", vi: "ĐÃ HỦY" },
    "tui_m.tools_pre_upgrade_snapshot_hook" => { en: "Pre-Upgrade Snapshot Hook", vi: "Snapshot trước nâng cấp" },
    "tui_m.tools_bundle_pkgs_mgrs" => { en: "{host} · {os} ({pkgs}, {mgrs})", vi: "{host} · {os} ({pkgs}, {mgrs})" },
    "tui_m.tools_unchanged_word" => { en: "unchanged", vi: "không đổi" },
    "tui_m.tools_ext_id_profile" => { en: "ID: {id} · Profile: {profile}", vi: "ID: {id} · Hồ sơ: {profile}" },
    "tui_m.tools_field_line" => { en: "{lbl}: {val}", vi: "{lbl}: {val}" },
    "tui_m.tools_verify_bundle_btn" => { en: "Verify Bundle", vi: "Kiểm tra Gói" },

    // Milestone M3 Wave 3C: Updater Trampoline, BYOK LLM & Track A/B Surfaces
    "tui_m.update.update_and_restart" => { en: "Update & Restart", vi: "Cập nhật & Khởi động lại" },
    "tui_m.update.restart_now" => { en: "Restart Now", vi: "Khởi động lại ngay" },
    "tui_m.update.channel_label" => { en: "Channel", vi: "Kênh" },
    "tui_m.update.channel_stable" => { en: "Stable", vi: "Ổn định" },
    "tui_m.update.channel_beta" => { en: "Beta", vi: "Beta" },
    "tui_m.update.updated_toast" => { en: "Updated to v{ver} — ready", vi: "Đã cập nhật lên v{ver} — sẵn sàng" },
    "tui_m.update.rollback_banner" => { en: "Update v{ver} rolled back safely: {reason}", vi: "Bản cập nhật v{ver} đã hoàn tác an toàn: {reason}" },
    "tui_m.llm.overlay_title" => { en: "External AI / LLM Profiles (BYOK)", vi: "Hồ sơ AI / LLM bên ngoài (BYOK)" },
    "tui_m.llm.preset_picker_title" => { en: "Select Provider Preset (15)", vi: "Chọn Mẫu nhà cung cấp (15)" },
    "tui_m.llm.models_picker_title" => { en: "Fetched Models", vi: "Danh sách mô hình đã tải" },
    "tui_m.llm.overlay_footer" => { en: " [o] Opt-in  [j/k] Select  [Enter] Default  [a] Add Preset  [K] Keychain Key  [m] Fetch Models  [t] Test  [d] Delete  [Esc] Close ", vi: " [o] Bật/Tắt  [j/k] Chọn  [Enter] Mặc định  [a] Thêm mẫu  [K] Khóa Keychain  [m] Tải mô hình  [t] Kiểm tra  [d] Xóa  [Esc] Đóng " },
    "tui_m.llm.key_prompt_title" => { en: "LLM Profile API Key (OS Keychain)", vi: "Khóa API cho hồ sơ LLM (OS Keychain)" },
    "tui_m.llm.key_prompt_hint" => { en: "Stored directly in OS Keychain; empty clears stored secret.", vi: "Lưu trực tiếp vào OS Keychain; để trống sẽ xóa khóa đã lưu." },
    "tui_m.llm.no_profiles" => { en: "No BYOK LLM profiles configured. Press [a] to add a preset.", vi: "Chưa cấu hình hồ sơ LLM BYOK. Nhấn [a] để thêm từ mẫu." },
    "tui_m.llm.default_badge" => { en: "DEFAULT", vi: "MẶC ĐỊNH" },
    "tui_m.llm.key_saved" => { en: "Saved API key for '{id}' to OS Keychain.", vi: "Đã lưu khóa API cho '{id}' vào OS Keychain." },
    "tui_m.llm.key_cleared" => { en: "Cleared API key for '{id}' from OS Keychain.", vi: "Đã xóa khóa API cho '{id}' khỏi OS Keychain." },
    "tui_m.llm.probe_result" => { en: "LLM probe '{id}': ok={ok}, {ms}ms, {detail}", vi: "Kiểm tra LLM '{id}': ok={ok}, {ms}ms, {detail}" },
    "tui_m.pm.policy_badge" => { en: "Snapshot Guard", vi: "Bảo vệ Snapshot" },
    "tui_m.pm.mode_smart" => { en: "SmartDefault", vi: "Mặc định thông minh" },
    "tui_m.pm.mode_force" => { en: "ForceSnapshot", vi: "Luôn chụp (--snapshot)" },
    "tui_m.pm.mode_none" => { en: "NoSnapshot", vi: "Bỏ qua (--no-snapshot)" },
    "tui_m.pm.rollback_btn" => { en: "Rollback Pre-Mutation Snapshot", vi: "Hoàn tác Snapshot trước thay đổi" },
    "tui_m.pm.rollback_done" => { en: "Rolled back snapshot {id} ({provider})", vi: "Đã hoàn tác snapshot {id} ({provider})" },
    "tui_m.audit.verify_chain" => { en: "Verify Chain", vi: "Xác minh chuỗi" },
    "tui_m.audit.chain_valid" => { en: "BLAKE3 Valid ({count})", vi: "BLAKE3 Hợp lệ ({count})" },
    "tui_m.audit.chain_broken" => { en: "Broken #{id}", vi: "Lỗi chuỗi #{id}" },
    "tui_m.backup.readiness" => { en: "Backup Readiness", vi: "Sẵn sàng Sao lưu" },
    "tui_m.backup.score" => { en: "Score {score}/100", vi: "Điểm {score}/100" },
    "tui_m.backup.warn_prefix" => { en: "Stale Backup Warning", vi: "Cảnh báo Sao lưu cũ" },
    "tui_m.ai.vram_fits" => { en: "VRAM:Fits", vi: "VRAM:Vừa" },
    "tui_m.ai.vram_partial" => { en: "VRAM:CPU-Offload", vi: "VRAM:Chia CPU" },
    "tui_m.ai.vram_oversized" => { en: "VRAM:Oversized", vi: "VRAM:Quá tải" },
    "tui_m.ai.vram_unknown" => { en: "VRAM:Unknown", vi: "VRAM:Chưa rõ" },
    "tui_m.ai.dedupe_weights" => { en: "CoW Reflink Dedupe", vi: "Gộp CoW Reflink" },
    "tui_m.ai.dedupe_done" => { en: "CoW dedupe: {cloned} cloned, {saved} saved", vi: "Gộp CoW: {cloned} clone, tiết kiệm {saved}" },
    "tui_m.ai.redundant_quant_warn" => { en: "Redundant quantizations: {key} ({saved} reclaimable)", vi: "Trùng lượng tử hóa: {key} (thu hồi {saved})" },
    "tui_m.quota.title" => { en: "Agent Quota Guard", vi: "Giám sát Hạn mức Agent" },
    "tui_m.quota.protected_label" => { en: "Protected", vi: "Được bảo vệ" },
    // === M4 Wave 4C: Forecast, Pool Care, Fleet, 3-OS Space Lens, Nix GC Roots ===
    "tui_m.forecast.title" => { en: "Disk Exhaustion Forecast", vi: "Dự báo đầy ổ đĩa" },
    "tui_m.forecast.eta_days" => { en: "~{days}d remaining", vi: "Còn ~{days} ngày" },
    "tui_m.forecast.stable" => { en: "Stable / Shrinking", vi: "Ổn định / Đang giảm" },
    "tui_m.forecast.conf_high" => { en: "High", vi: "Cao" },
    "tui_m.forecast.conf_medium" => { en: "Medium", vi: "Trung bình" },
    "tui_m.forecast.conf_low" => { en: "Low", vi: "Thấp" },
    "tui_m.forecast.buy_days" => { en: "Buy +{days}d (reclaim {bytes})", vi: "Thêm +{days} ngày (thu hồi {bytes})" },
    "tui_m.forecast.culprits" => { en: "Top Growing Directories", vi: "Thư mục tăng nhanh nhất" },
    "tui_m.forecast.empty" => { en: "Press [D] or [F] to run predictive disk-exhaustion forecast", vi: "Nhấn [D] hoặc [F] để chạy dự báo đầy ổ đĩa" },
    "tui_m.forecast.soonest" => { en: "Soonest: {mount} (~{days}d)", vi: "Sớm nhất: {mount} (~{days} ngày)" },
    "tui_m.pools.title" => { en: "Storage Pools (ZFS & Btrfs)", vi: "Pool Lưu trữ (ZFS & Btrfs)" },
    "tui_m.pools.empty" => { en: "No ZFS/Btrfs pools detected (press [Z] or [C] to inspect)", vi: "Chưa phát hiện pool ZFS/Btrfs (nhấn [Z] hoặc [C] để kiểm tra)" },
    "tui_m.pools.scrub_days" => { en: "Scrub {days}d ago", vi: "Scrub {days} ngày trước" },
    "tui_m.pools.scrub_active" => { en: "Scrubbing", vi: "Đang scrub" },
    "tui_m.pools.arc_stats" => { en: "ZFS ARC: {hit}% hit · {size}", vi: "ZFS ARC: {hit}% trúng · {size}" },
    "tui_m.pools.advisories" => { en: "Snapshot Retention Advisories (Read-Only)", vi: "Khuyến nghị lưu giữ Snapshot (Chỉ đọc)" },
    "tui_m.fleet.title" => { en: "Multi-Host Fleet Overview", vi: "Tổng quan Fleet đa máy chủ" },
    "tui_m.fleet.empty" => { en: "Press [Y] for Fleet Status or [Q] for Fleet Proposals", vi: "Nhấn [Y] để xem Fleet Status hoặc [Q] xem Đề xuất Fleet" },
    "tui_m.fleet.summary" => { en: "{reachable}/{total} reachable ({json} SSH-JSON · {agentless} Agentless)", vi: "{reachable}/{total} kết nối được ({json} SSH-JSON · {agentless} Không agent)" },
    "tui_m.fleet.mode_json" => { en: "SSH-JSON", vi: "SSH-JSON" },
    "tui_m.fleet.mode_agentless" => { en: "Agentless", vi: "Không agent" },
    "tui_m.fleet.proposals_title" => { en: "Pending Fleet Proposals ({count})", vi: "Đề xuất Fleet đang chờ ({count})" },
    "tui_m.fleet.proposals_action" => { en: "Collect Fleet Cleanup Proposals", vi: "Thu thập Đề xuất Dọn dẹp Fleet" },
    "tui_m.fleet.backup_stale" => { en: "Backup stale", vi: "Sao lưu cũ" },
    "tui_m.fleet.backup_fresh" => { en: "Backup fresh", vi: "Sao lưu mới" },
    "tui_m.space_lens.zfs_title" => { en: "ZFS Dataset & ARC Audit", vi: "Kiểm toán Dataset & ARC ZFS" },
    "tui_m.space_lens.lvm_title" => { en: "LVM Thin Pool Audit", vi: "Kiểm toán LVM Thin Pool" },
    "tui_m.space_lens.win_title" => { en: "Windows Volume Accounting", vi: "Thống kê Ổ đĩa Windows" },
    "tui_m.nix.title" => { en: "Nix GC-Root Attribution", vi: "Truy vết Nix GC-Root" },
    "tui_m.nix.summary" => { en: "{count} pins · {bytes} pinned ({dangling} dangling)", vi: "{count} ghim · {bytes} đang giữ ({dangling} treo)" },
    "tui_m.nix.empty" => { en: "Press [N] to inspect Nix auto GC roots", vi: "Nhấn [N] để kiểm tra Nix auto GC roots" },
    "tui_m.nix.dangling" => { en: "dangling", vi: "treo" },
    "tui_m.triggers.disk_days_remaining" => { en: "Disk ETA (days)", vi: "Số ngày còn lại của ổ đĩa" },
    "tui_m.settings.reduced_motion" => { en: "Reduce Motion (BROOMIE_REDUCED_MOTION)", vi: "Giảm chuyển động (BROOMIE_REDUCED_MOTION)" },
    "tui_m.export.svg_saved" => { en: "SVG snapshot saved: {path}", vi: "Đã lưu ảnh chụp SVG: {path}" },
    "tui_m.export.svg_failed" => { en: "SVG export failed: {err}", vi: "Xuất SVG thất bại: {err}" },
    "tui_m.key.export_svg" => { en: "Export SVG", vi: "Xuất SVG" },
    "tui_m.envelope.setting_label" => { en: "Policy Envelopes", vi: "Policy Envelopes" },
    "tui_m.envelope.overlay_title" => { en: "Policy Envelopes (Ed25519 Guard)", vi: "Policy Envelopes (Bảo vệ Ed25519)" },
    "tui_m.envelope.mode_autonomous" => { en: "Autonomous Active", vi: "Tự động đang bật" },
    "tui_m.envelope.mode_propose_only" => { en: "Propose & Notify Only", vi: "Chỉ Đề xuất & Thông báo" },
    "tui_m.envelope.empty" => { en: "No signed policy envelopes. Press [r] to inspect or use `broomie envelope sign`.", vi: "Chưa có phong bì chính sách. Nhấn [r] để kiểm tra hoặc dùng `broomie envelope sign`." },
    "tui_m.envelope.footer_hint" => { en: "[r] Inspect · [d/Enter] Dry-Run · [x] Revoke · [↑/↓] Select · [Esc] Close", vi: "[r] Kiểm tra · [d/Enter] Chạy thử · [x] Thu hồi · [↑/↓] Chọn · [Esc] Đóng" },
    "tui_m.envelope.sig_valid" => { en: "Ed25519 OK", vi: "Ed25519 OK" },
    "tui_m.envelope.sig_invalid" => { en: "Sig Invalid", vi: "Chữ ký lỗi" },
    "tui_m.envelope.listed_status" => { en: "Policy envelopes: {count} ({mode})", vi: "Policy envelopes: {count} ({mode})" },
    "tui_m.envelope.dry_run_status" => { en: "Envelope '{id}' dry-run: {eligible}/{candidates} eligible ({remaining} left)", vi: "Chạy thử '{id}': {eligible}/{candidates} hợp lệ (còn {remaining})" },
    "tui_m.envelope.revoked_status" => { en: "Revoked policy envelope '{id}'", vi: "Đã thu hồi phong bì '{id}'" },
    "tui_m.envelope.reclaimed_today" => { en: "Reclaimed today: {bytes}", vi: "Đã thu hồi hôm nay: {bytes}" },
}

crate::i18n_plural_table! {
    // === Components & Modals Plural Entries ===
    "tui_p.sqlite_domain_prune_tables" => {
        one: "SQLite domain prune ({count} table)",
        other: "SQLite domain prune ({count} tables)",
        vi: "Lọc miền SQLite ({count} bảng)"
    },
    "tui_p.daemon_badge_jobs" => {
        one: " Daemon #{pid} • {count} job ",
        other: " Daemon #{pid} • {count} jobs ",
        vi: " Daemon #{pid} • {count} tác vụ "
    },
    "tui_p.running_app_pids" => {
        one: "{name} ({count} PID · {bytes}){note}",
        other: "{name} ({count} PIDs · {bytes}){note}",
        vi: "{name} ({count} PID · {bytes}){note}"
    },
    "tui_p.cloud_placeholder_title" => {
        one: "Cloud-Only Placeholder Selected (0 B Local)",
        other: "Cloud-Only Placeholders Selected (0 B Local)",
        vi: "Đã chọn mục giữ chỗ chỉ trên đám mây (0 B cục bộ)"
    },
    "tui_p.cloud_placeholder_note" => {
        one: "Staged cloud-only item occupies 0 B on this disk and will NOT be downloaded. Deleting it removes the synced copy in your cloud provider (reversible via Trash / provider Recycle Bin when using Trash mode).",
        other: "Staged cloud-only items occupy 0 B on this disk and will NOT be downloaded. Deleting them removes the synced copy in your cloud provider (reversible via Trash / provider Recycle Bin when using Trash mode).",
        vi: "Các mục chỉ trên đám mây chiếm 0 B trên ổ đĩa này và sẽ KHÔNG bị tải xuống. Xóa chúng sẽ xóa bản đồng bộ trên dịch vụ đám mây (có thể khôi phục từ Thùng rác / Recycle Bin của nhà cung cấp khi dùng chế độ Thùng rác)."
    },
    "tui_p.elev_trash_only_warning" => {
        one: "{count} admin/system item cannot be moved to Trash and will be permanently removed via elevation.",
        other: "{count} admin/system items cannot be moved to Trash and will be permanently removed via elevation.",
        vi: "{count} mục quản trị/hệ thống không thể chuyển vào Thùng rác và sẽ bị xóa vĩnh viễn qua nâng quyền."
    },
    "tui_p.elev_trash_mixed_elev_clause" => {
        one: "{count} admin/system item cannot be moved to Trash and will be permanently removed via elevation",
        other: "{count} admin/system items cannot be moved to Trash and will be permanently removed via elevation",
        vi: "{count} mục quản trị/hệ thống không thể chuyển vào Thùng rác và sẽ bị xóa vĩnh viễn qua nâng quyền"
    },
    "tui_p.elev_trash_mixed_user_clause" => {
        one: "{count} user item will still move to Trash.",
        other: "{count} user items will still move to Trash.",
        vi: "{count} mục người dùng vẫn được chuyển vào Thùng rác."
    },
    "tui_p.verified_cleanup_plan" => {
        one: "Verified CleanupPlan ({sha}, {count} item)",
        other: "Verified CleanupPlan ({sha}, {count} items)",
        vi: "Đã xác minh CleanupPlan ({sha}, {count} mục)"
    },
    // === App State Plural Entries ===
    "tui_p.safe_non_elev_items" => {
        one: "{count} Safe non-elevated item",
        other: "{count} Safe non-elevated items",
        vi: "{count} mục An toàn không cần quyền quản trị"
    },
    "tui_p.non_safe_or_elev_untouched" => {
        one: "{count} non-safe or elevated item will remain untouched.",
        other: "{count} non-safe or elevated items will remain untouched.",
        vi: "{count} mục không an toàn hoặc cần quyền cao sẽ được giữ nguyên."
    },
    "tui_p.slim_universal_app_bundles" => {
        one: "Slim {count} Universal .app bundle",
        other: "Slim {count} Universal .app bundles",
        vi: "Thu gọn {count} gói Universal .app"
    },
    "tui_p.update_bg_local_tasks" => {
        one: "{count} in-app task",
        other: "{count} in-app tasks",
        vi: "{count} tác vụ trong ứng dụng"
    },
    "tui_p.update_bg_daemon_jobs" => {
        one: "{count} daemon job",
        other: "{count} daemon jobs",
        vi: "{count} tác vụ daemon"
    },
    "tui_p.update_bg_daemon_jobs_preview" => {
        one: "{count} daemon job ({preview}{suffix})",
        other: "{count} daemon jobs ({preview}{suffix})",
        vi: "{count} tác vụ daemon ({preview}{suffix})"
    },
    "tui_p.count_jobs" => {
        one: "{count} job",
        other: "{count} jobs",
        vi: "{count} tác vụ"
    },
    "tui_p.count_items" => {
        one: "{count} item",
        other: "{count} items",
        vi: "{count} mục"
    },
    "tui_p.export_recovered_files_to" => {
        one: "Export {count} recovered file to:\n{dest}",
        other: "Export {count} recovered files to:\n{dest}",
        vi: "Xuất {count} tệp đã khôi phục tới:\n{dest}"
    },
    // === App Actions Plural Entries ===
    "tui_p.elev_require_admin_note" => {
        one: "({count} item requires admin elevation)",
        other: "({count} items require admin elevation)",
        vi: "({count} mục cần quyền quản trị viên)"
    },
    "tui_p.elev_prompt_user_trash" => {
        one: "{count} user item",
        other: "{count} user items",
        vi: "{count} mục người dùng"
    },
    "tui_p.elev_prompt_admin_system" => {
        one: "{count} admin/system item",
        other: "{count} admin/system items",
        vi: "{count} mục quản trị/hệ thống"
    },
    "tui_p.subj_large_files" => {
        one: "{count} selected large file",
        other: "{count} selected large files",
        vi: "{count} tệp lớn đã chọn"
    },
    "tui_p.subj_dupes_hygiene" => {
        one: "{count} selected duplicate/hygiene item",
        other: "{count} selected duplicate/hygiene items",
        vi: "{count} mục trùng lặp/vệ sinh đã chọn"
    },
    "tui_p.subj_selected_items" => {
        one: "{count} selected item",
        other: "{count} selected items",
        vi: "{count} mục đã chọn"
    },
    "tui_p.subj_broken_bad_ext" => {
        one: "{count} broken / mismatched-extension file",
        other: "{count} broken / mismatched-extension files",
        vi: "{count} tệp hỏng / sai phần mở rộng"
    },
    "tui_p.subj_selected_broken_bad_ext" => {
        one: "{count} selected broken/mismatched file",
        other: "{count} selected broken/mismatched files",
        vi: "{count} tệp hỏng / sai phần mở rộng đã chọn"
    },
    "tui_p.subj_ai_orphans" => {
        one: "{count} orphaned AI model blob",
        other: "{count} orphaned AI model blobs",
        vi: "{count} mảnh mô hình AI mồ côi"
    },
    "tui_p.subj_agent_storage" => {
        one: "{count} coding agent storage item",
        other: "{count} coding agent storage items",
        vi: "{count} mục lưu trữ Coding Agent"
    },
    "tui_p.subj_git_worktrees" => {
        one: "{count} selected Git worktree",
        other: "{count} selected Git worktrees",
        vi: "{count} Git worktree đã chọn"
    },
    "tui_p.subj_external_volume" => {
        one: "{count} external volume item",
        other: "{count} external volume items",
        vi: "{count} mục trên ổ đĩa ngoài"
    },
    "tui_p.subj_browser_privacy_db" => {
        one: "{count} browser privacy database",
        other: "{count} browser privacy databases",
        vi: "{count} cơ sở dữ liệu riêng tư trình duyệt"
    },
    "tui_p.subj_cloud_cache" => {
        one: "{count} cloud cache item",
        other: "{count} cloud cache items",
        vi: "{count} mục cache đám mây"
    },
    "tui_p.subj_os_trace_files" => {
        one: "{count} OS trace file",
        other: "{count} OS trace files",
        vi: "{count} tệp dấu vết HĐH"
    },
    "tui_p.subj_staged_basket_items" => {
        one: "{count} staged Collector Basket item",
        other: "{count} staged Collector Basket items",
        vi: "{count} mục trong Giỏ thu gom"
    },
    "tui_p.subj_orphaned_app_data" => {
        one: "{count} orphaned app data item",
        other: "{count} orphaned app data items",
        vi: "{count} mục dữ liệu ứng dụng mồ côi"
    },
    "tui_p.subj_traced_items_by" => {
        one: "{count} traced item installed by '{app}'",
        other: "{count} traced items installed by '{app}'",
        vi: "{count} mục đã cài đặt bởi '{app}'"
    },
    "tui_p.restore_selected_trash_items" => {
        one: "Restore {count} selected Trash item?",
        other: "Restore {count} selected Trash items?",
        vi: "Khôi phục {count} mục Thùng rác đã chọn?"
    },
    "tui_p.restore_snapshot_items_to" => {
        one: "Restore {count} snapshot item to:\n{dest}",
        other: "Restore {count} snapshot items to:\n{dest}",
        vi: "Khôi phục {count} mục bản chụp tới:\n{dest}"
    },
    "tui_p.dryrun_dehydrate_cloud_files" => {
        one: "[Dry-Run] Simulate dehydrating {count} local cloud file ({size})? No blocks will be evicted.",
        other: "[Dry-Run] Simulate dehydrating {count} local cloud files ({size})? No blocks will be evicted.",
        vi: "[Chạy thử] Mô phỏng giải phóng bản cục bộ {count} tệp đám mây ({size})? Sẽ không có dữ liệu nào bị xóa."
    },
    "tui_p.confirm_dehydrate_cloud_files" => {
        one: "Dehydrate {count} local cloud file ({size})?\nLocal SSD blocks will be evicted while cloud copies remain intact.",
        other: "Dehydrate {count} local cloud files ({size})?\nLocal SSD blocks will be evicted while cloud copies remain intact.",
        vi: "Giải phóng bản cục bộ {count} tệp đám mây ({size})?\nDữ liệu trên đám mây vẫn được giữ nguyên."
    },
    "tui_p.git_confirm_dirty_warn" => {
        one: "Warning: selected dirty worktree contains uncommitted changes that will be permanently discarded by `git worktree remove --force`:",
        other: "Warning: selected dirty worktrees contain uncommitted changes that will be permanently discarded by `git worktree remove --force`:",
        vi: "Cảnh báo: worktree chưa commit được chọn có thay đổi chưa lưu và sẽ bị hủy vĩnh viễn bởi `git worktree remove --force`:"
    },
    "tui_p.git_confirm_unmerged_warn" => {
        one: "Notice: selected worktree contains commits not merged into HEAD/main/master:",
        other: "Notice: selected worktrees contain commits not merged into HEAD/main/master:",
        vi: "Lưu ý: worktree được chọn có commit chưa được merge vào HEAD/main/master:"
    },
    "tui_p.allowlisted_domains_preserved" => {
        one: "{count} allowlisted domain will be preserved.",
        other: "{count} allowlisted domains will be preserved.",
        vi: "{count} tên miền được bảo vệ sẽ được giữ lại."
    },
    "tui_p.local_hydrated_files_intact" => {
        one: "({count} local hydrated file will keep its cloud copy intact.)",
        other: "({count} local hydrated files will keep their cloud copies intact.)",
        vi: "({count} tệp cục bộ sẽ giữ nguyên bản gốc trên đám mây.)"
    },
    "tui_p.dryrun_dehydrate_cloud_cache" => {
        one: "[Dry-Run] Simulate dehydrating / cleaning {count} cloud cache item ({size})? No blocks or files will be removed.\n{note}",
        other: "[Dry-Run] Simulate dehydrating / cleaning {count} cloud cache items ({size})? No blocks or files will be removed.\n{note}",
        vi: "[Chạy thử] Mô phỏng giải phóng / dọn {count} mục cache đám mây ({size})? Sẽ không có dữ liệu nào bị xóa.\n{note}"
    },
    "tui_p.confirm_dehydrate_cloud_cache" => {
        one: "Dehydrate / clean {count} cloud cache item ({size})?\n{note}",
        other: "Dehydrate / clean {count} cloud cache items ({size})?\n{note}",
        vi: "Giải phóng / dọn {count} mục cache đám mây ({size})?\n{note}"
    },
    "tui_p.sanitizer_candidates" => {
        one: "{count} candidate",
        other: "{count} candidates",
        vi: "{count} mục cần sửa"
    },
    "tui_p.media_similars_selected_notice" => {
        one: "Selected {count} similar media item using {strategy} (keepers preserved)",
        other: "Selected {count} similar media items using {strategy} (keepers preserved)",
        vi: "Đã chọn {count} tệp phương tiện tương tự theo {strategy} (giữ lại bản gốc)"
    },
    "tui_p.dedupe_confirm_desc" => {
        one: "{desc}\n\nKeep: {keep}\nTargets: {count} file ({size})",
        other: "{desc}\n\nKeep: {keep}\nTargets: {count} files ({size})",
        vi: "{desc}\n\nGiữ gốc: {keep}\nMục tiêu: {count} tệp ({size})"
    },
    "tui_p.dedupe_confirm_hardlink_warn" => {
        one: "WARNING: {warn}\n\nKeep: {keep}\nTargets: {count} file ({size})",
        other: "WARNING: {warn}\n\nKeep: {keep}\nTargets: {count} files ({size})",
        vi: "CẢNH BÁO: {warn}\n\nGiữ gốc: {keep}\nMục tiêu: {count} tệp ({size})"
    },
    "tui_p.dedupe_move_files_trash" => {
        one: "Move {count} file ({size}) to Trash?",
        other: "Move {count} files ({size}) to Trash?",
        vi: "Chuyển {count} tệp ({size}) vào Thùng rác?"
    },
    "tui_p.basket_replaced_children" => {
        one: "{action}: {path} (replaced {count} child entry)",
        other: "{action}: {path} (replaced {count} child entries)",
        vi: "{action}: {path} (đã thay thế {count} mục con)"
    },
    "tui_p.copied_diag_logs_saved" => {
        one: "Copied {count} diagnostic log & saved: {path_disp}",
        other: "Copied {count} diagnostic logs & saved: {path_disp}",
        vi: "Đã sao chép {count} mục nhật ký chẩn đoán & lưu tại: {path_disp}"
    },
    "tui_p.copied_diag_logs_clipboard" => {
        one: "Copied {count} diagnostic log to clipboard.",
        other: "Copied {count} diagnostic logs to clipboard.",
        vi: "Đã sao chép {count} mục nhật ký chẩn đoán vào clipboard."
    },
    "tui_p.undo_clean_session_confirm" => {
        one: "1-Click Undo clean session `{id}` ({count} item, {size})?",
        other: "1-Click Undo clean session `{id}` ({count} items, {size})?",
        vi: "Hoàn tác phiên dọn `{id}` ({count} mục, {size})?"
    },
    "tui_p.empty_trash_confirm_count" => {
        one: "PERMANENTLY EMPTY OS Trash ({count} item, {size})?\n\nAll trashed files and folders will be permanently deleted and cannot be undone.",
        other: "PERMANENTLY EMPTY OS Trash ({count} items, {size})?\n\nAll trashed files and folders will be permanently deleted and cannot be undone.",
        vi: "DỌN SẠCH VĨNH VIỄN Thùng rác HĐH ({count} mục, {size})?\n\nToàn bộ tệp và thư mục trong Thùng rác sẽ bị xóa vĩnh viễn và không thể hoàn tác."
    },
    "tui_p.evac_confirm" => {
        one: "Copy {count} prioritized asset ({bytes}) to `{dest}`? Source drive stays strictly read-only.",
        other: "Copy {count} prioritized assets ({bytes}) to `{dest}`? Source drive stays strictly read-only.",
        vi: "Sao chép {count} tài sản ưu tiên ({bytes}) tới `{dest}`? Ổ nguồn giữ nguyên chế độ chỉ đọc tuyệt đối."
    },
    "tui_p.selected_safe_os_traces" => {
        one: "Selected {count} safe OS trace.",
        other: "Selected {count} safe OS traces.",
        vi: "Đã chọn {count} dấu vết HĐH an toàn."
    },
    "tui_p.selected_safe_git_worktrees" => {
        one: "Selected {count} safe Git worktree.",
        other: "Selected {count} safe Git worktrees.",
        vi: "Đã chọn {count} Git worktree an toàn."
    },
    "tui_p.selected_unprotected_domains" => {
        one: "Selected {count} unprotected domain.",
        other: "Selected {count} unprotected domains.",
        vi: "Đã chọn {count} tên miền chưa bảo vệ."
    },
    "tui_p.selected_dehydrate_safe_cloud" => {
        one: "Selected {count} dehydrate-safe cloud cache item.",
        other: "Selected {count} dehydrate-safe cloud cache items.",
        vi: "Đã chọn {count} mục cache đám mây an toàn giải phóng."
    },
    "tui_p.selected_safe_external_items" => {
        one: "Selected {count} safe external volume item.",
        other: "Selected {count} safe external volume items.",
        vi: "Đã chọn {count} mục trên ổ đĩa ngoài an toàn."
    },
    "tui_p.selected_high_conf_orphans" => {
        one: "Selected {count} high-confidence orphan.",
        other: "Selected {count} high-confidence orphans.",
        vi: "Đã chọn {count} mục mồ côi độ tin cậy cao."
    },
    "tui_p.selected_safe_agent_storage" => {
        one: "Selected {count} safe stale agent storage item.",
        other: "Selected {count} safe stale agent storage items.",
        vi: "Đã chọn {count} mục lưu trữ Agent cũ an toàn."
    },
    "tui_p.selected_safe_stale_items" => {
        one: "Selected {count} safe/stale item.",
        other: "Selected {count} safe/stale items.",
        vi: "Đã chọn {count} mục an toàn/cũ."
    },
    "tui_p.plan_verified_simulating" => {
        one: "Plan verified ({sha}, {count} item) — simulating dry-run",
        other: "Plan verified ({sha}, {count} items) — simulating dry-run",
        vi: "Đã xác minh kế hoạch ({sha}, {count} mục) — đang mô phỏng chạy thử"
    },
    "tui_p.apply_ready_upgrades_head" => {
        one: "Apply {count} ready upgrade",
        other: "Apply {count} ready upgrades",
        vi: "Thực hiện {count} bản nâng cấp sẵn sàng"
    },
    "tui_p.confirm_strip_universal_x86" => {
        one: "Strip x86_64 slices from {count} Universal .app bundle? (backup cloned before lipo)",
        other: "Strip x86_64 slices from {count} Universal .app bundles? (backup cloned before lipo)",
        vi: "Cắt bỏ phần x86_64 khỏi {count} gói Universal .app? (tự động sao lưu trước khi lipo)"
    },
    "tui_p.dedupe_reflink_reclaimable" => {
        one: "{desc}\n\nKeep: {keep}\nTargets: {count} file ({size} reclaimable)",
        other: "{desc}\n\nKeep: {keep}\nTargets: {count} files ({size} reclaimable)",
        vi: "{desc}\n\nGiữ gốc: {keep}\nMục tiêu: {count} tệp (tiết kiệm {size})"
    },
    "tui_p.delete_saved_install_trace" => {
        one: "Delete saved install trace for '{app}' ({count} added path)?",
        other: "Delete saved install trace for '{app}' ({count} added paths)?",
        vi: "Xóa bản theo dõi cài đặt đã lưu của '{app}' ({count} đường dẫn)?"
    },
    // === App Events Plural Entries ===
    "tui_p.scan_complete_items_found_ms" => {
        one: "Scan complete: {count} item found ({ms} ms)",
        other: "Scan complete: {count} items found ({ms} ms)",
        vi: "Quét hoàn tất: tìm thấy {count} mục ({ms} ms)"
    },
    "tui_p.cleaned_items_prefix" => {
        one: "Cleaned {count} item",
        other: "Cleaned {count} items",
        vi: "Đã dọn {count} mục"
    },
    "tui_p.smart_care_ready_items" => {
        one: "Smart Care ready: {count} Safe item ({bytes}), {skipped} kept untouched",
        other: "Smart Care ready: {count} Safe items ({bytes}), {skipped} kept untouched",
        vi: "Smart Care sẵn sàng: {count} mục an toàn ({bytes}), giữ nguyên {skipped} mục"
    },
    "tui_p.smart_care_cleaned_head" => {
        one: "Smart Care cleaned {count} item",
        other: "Smart Care cleaned {count} items",
        vi: "Smart Care đã dọn {count} mục"
    },
    "tui_p.cleaner_rules_count" => {
        one: "{count} rule",
        other: "{count} rules",
        vi: "{count} quy tắc"
    },
    "tui_p.warning_count" => {
        one: "{count} warning",
        other: "{count} warnings",
        vi: "{count} cảnh báo"
    },
    "tui_p.wsl_compact_done" => {
        one: "WSL VHDX compaction finished: {count} disk, ~{bytes} reclaimed",
        other: "WSL VHDX compaction finished: {count} disks, ~{bytes} reclaimed",
        vi: "Đã nén WSL VHDX: {count} đĩa, thu hồi ~{bytes}"
    },
    "tui_p.winapp2_linter_rejected" => {
        one: "Safety Linter rejected {count} overly broad or unsafe pattern.",
        other: "Safety Linter rejected {count} overly broad or unsafe patterns.",
        vi: "Bộ kiểm tra an toàn đã từ chối {count} mẫu đường dẫn quá rộng hoặc không an toàn."
    },
    "tui_p.winapp2_installed_status" => {
        one: "Installed {count} safe Winapp2 rule (SHA-256 {sha256}).",
        other: "Installed {count} safe Winapp2 rules (SHA-256 {sha256}).",
        vi: "Đã cài đặt {count} quy tắc Winapp2 an toàn (SHA-256 {sha256})."
    },
    "tui_p.captured_dir_snapshots" => {
        one: "Captured {count} directory snapshot.",
        other: "Captured {count} directory snapshots.",
        vi: "Đã chụp mốc {count} thư mục."
    },
    "tui_p.dryrun_trash_empty_items" => {
        one: "Dry-run: would permanently delete {count} Trash item ({freed})",
        other: "Dry-run: would permanently delete {count} Trash items ({freed})",
        vi: "Chạy thử: sẽ xóa vĩnh viễn {count} mục trong Thùng rác ({freed})"
    },
    "tui_p.emptied_trash_failed" => {
        one: "Emptied OS Trash: {count} item removed ({freed}), {failed} failed{err_detail}",
        other: "Emptied OS Trash: {count} items removed ({freed}), {failed} failed{err_detail}",
        vi: "Đã dọn Thùng rác: xóa {count} mục ({freed}), {failed} lỗi{err_detail}"
    },
    "tui_p.emptied_trash_done" => {
        one: "Emptied OS Trash: {count} item permanently deleted ({freed} freed)",
        other: "Emptied OS Trash: {count} items permanently deleted ({freed} freed)",
        vi: "Đã dọn sạch Thùng rác: xóa vĩnh viễn {count} mục (giải phóng {freed})"
    },
    "tui_p.recovery_scan_finished" => {
        one: "Recovery scan finished: {count} candidate found.",
        other: "Recovery scan finished: {count} candidates found.",
        vi: "Quét khôi phục hoàn tất: tìm thấy {count} mục."
    },
    "tui_p.disk_image_bad_sectors" => {
        one: "Disk image complete ({count} bad sector range).",
        other: "Disk image complete ({count} bad sector ranges).",
        vi: "Tạo ảnh đĩa hoàn tất ({count} vùng sector lỗi)."
    },
    "tui_p.recovery_export_dryrun_summary" => {
        one: "Dry-run verified {count} item ({failed} failed).",
        other: "Dry-run verified {count} items ({failed} failed).",
        vi: "Chạy thử hợp lệ {count} mục ({failed} lỗi)."
    },
    "tui_p.recovery_export_done_summary" => {
        one: "Recovered {count} item ({failed} failed).",
        other: "Recovered {count} items ({failed} failed).",
        vi: "Đã khôi phục {count} mục ({failed} lỗi)."
    },
    "tui_p.loaded_session_candidates" => {
        one: "Loaded session {id} ({count} candidate).",
        other: "Loaded session {id} ({count} candidates).",
        vi: "Đã nạp phiên {id} ({count} mục)."
    },
    "tui_p.move_sentinel_leftover_files" => {
        one: "Move {count} Sentinel leftover file ({size}) to Trash?\n{preview}{extra}",
        other: "Move {count} Sentinel leftover files ({size}) to Trash?\n{preview}{extra}",
        vi: "Chuyển {count} tệp còn sót do Sentinel phát hiện ({size}) vào Thùng rác?\n{preview}{extra}"
    },
    "tui_p.count_partitions" => {
        one: "{count} partition",
        other: "{count} partitions",
        vi: "{count} phân vùng"
    },
    "tui_p.count_ranges" => {
        one: "{count} range",
        other: "{count} ranges",
        vi: "{count} vùng"
    },
    "tui_p.count_files" => {
        one: "{count} file",
        other: "{count} files",
        vi: "{count} tệp"
    },
    "tui_p.count_servers" => {
        one: "{count} server",
        other: "{count} servers",
        vi: "{count} máy chủ"
    },
    "tui_p.count_findings" => {
        one: "{count} finding",
        other: "{count} findings",
        vi: "{count} phát hiện"
    },
    "tui_p.count_nodes" => {
        one: "{count} node",
        other: "{count} nodes",
        vi: "{count} nút"
    },
    "tui_p.count_spikes" => {
        one: "{count} spike",
        other: "{count} spikes",
        vi: "{count} đột biến"
    },
    "tui_p.agent_usage_updated" => {
        one: "Agent usage updated ({count} file, ~${usd}).",
        other: "Agent usage updated ({count} files, ~${usd}).",
        vi: "Đã cập nhật mức dùng Agent ({count} tệp, ~${usd})."
    },
    "tui_p.mcp_firewall_sampled" => {
        one: "MCP Behavioral Firewall sampled: {count} alert.",
        other: "MCP Behavioral Firewall sampled: {count} alerts.",
        vi: "Đã quét Tường lửa hành vi MCP: {count} cảnh báo."
    },
    "tui_p.loaded_flight_sessions" => {
        one: "Loaded {count} Agent Flight Recorder session.",
        other: "Loaded {count} Agent Flight Recorder sessions.",
        vi: "Đã nạp {count} phiên Hộp đen Agent."
    },
    "tui_p.flight_rewind_done" => {
        one: "Rewound session {id}: restored {count} file.",
        other: "Rewound session {id}: restored {count} files.",
        vi: "Đã tua lại phiên {id}: khôi phục {count} tệp."
    },
    "tui_p.worktree_dedupe_done" => {
        one: "Deduplicated {count} file across worktrees, saving {bytes}.",
        other: "Deduplicated {count} files across worktrees, saving {bytes}.",
        vi: "Đã khử trùng {count} tệp trên các worktree, tiết kiệm {bytes}."
    },
    "tui_p.applied_signed_proposal" => {
        one: "Applied signed proposal: {count} item, reclaimed {freed}.",
        other: "Applied signed proposal: {count} items, reclaimed {freed}.",
        vi: "Đã thực thi đề xuất: {count} mục, thu hồi {freed}."
    },
    "tui_p.locks_holders" => {
        one: "{count} holder",
        other: "{count} holders",
        vi: "{count} tiến trình"
    },
    "tui_p.locks_target_paths" => {
        one: "target path",
        other: "target paths",
        vi: "mục tiêu"
    },
    "tui_p.probalance_status_active" => {
        one: "Active · {count} restraint",
        other: "Active · {count} restraints",
        vi: "Đang bật · {count} tiến trình đang hãm"
    },
    "tui_p.pcap_exported_status" => {
        one: "Exported {count} packet ({bytes}) to {path}",
        other: "Exported {count} packets ({bytes}) to {path}",
        vi: "Đã xuất {count} gói tin ({bytes}) tới {path}"
    },
    "tui_p.pcap_inspected_status" => {
        one: "Parsed {count} packet from {path}",
        other: "Parsed {count} packets from {path}",
        vi: "Đã đọc {count} gói tin từ {path}"
    },
    "tui_p.ddrescue_fill_mode_done" => {
        one: "Filled {count} bad-sector range in destination image",
        other: "Filled {count} bad-sector ranges in destination image",
        vi: "Đã điền dấu vào {count} vùng sector lỗi trong ảnh đĩa đích"
    },
    "tui_p.forensics_keyword_hits" => {
        one: "{count} hit across {bytes} searched",
        other: "{count} hits across {bytes} searched",
        vi: "{count} kết quả khớp trong {bytes} đã quét"
    },
    "tui_p.carver_rules_custom_count" => {
        one: "{count} custom rule active",
        other: "{count} custom rules active",
        vi: "{count} quy tắc tùy chỉnh đang bật"
    },
    "tui_p.evac_done" => {
        one: "Evacuated {count} asset ({bytes}) to {dest}",
        other: "Evacuated {count} assets ({bytes}) to {dest}",
        vi: "Đã sơ tán {count} tài sản ({bytes}) tới {dest}"
    },
    "tui_p.acr_gop_clusters" => {
        one: "{count} GOP cluster",
        other: "{count} GOP clusters",
        vi: "{count} cụm GOP"
    },
    "tui_p.acr_output_files" => {
        one: "{count} output file",
        other: "{count} output files",
        vi: "{count} tệp đầu ra"
    },
    "tui_p.ecmp_divergent_paths" => {
        one: "{count} distinct path detected",
        other: "{count} distinct paths detected",
        vi: "Phát hiện {count} tuyến đường khác nhau"
    },
    "tui_p.nsrl_skipped_count" => {
        one: "Skipped {count} known-good NSRL file",
        other: "Skipped {count} known-good NSRL files",
        vi: "Đã bỏ qua {count} tệp sạch theo NSRL"
    },
    "tui_p.leftover_config_refs" => {
        one: "{count} leftover shell/AI config reference found for {app}: {preview}{extra}",
        other: "{count} leftover shell/AI config references found for {app}: {preview}{extra}",
        vi: "Tìm thấy {count} liên kết cấu hình shell/AI còn sót cho {app}: {preview}{extra}"
    },
    "tui_p.count_apps" => {
        one: "{count} app",
        other: "{count} apps",
        vi: "{count} ứng dụng"
    },
    "tui_p.slimmed_bundles" => {
        one: "Slimmed {count} bundle ({failed} failed)",
        other: "Slimmed {count} bundles ({failed} failed)",
        vi: "Đã thu gọn {count} gói ({failed} lỗi)"
    },
    "tui_p.factory_reset_moves_items" => {
        one: "Factory reset `{app}`? This moves {count} config/cache/state item ({bytes}) to Trash while keeping the app binary:\n{preview}{extra}",
        other: "Factory reset `{app}`? This moves {count} config/cache/state items ({bytes}) to Trash while keeping the app binary:\n{preview}{extra}",
        vi: "Đặt lại cấu hình `{app}`? Thao tác này chuyển {count} mục cấu hình/cache ({bytes}) vào Thùng rác và giữ lại ứng dụng:\n{preview}{extra}"
    },
    "tui_p.forced_uninstall_remnants" => {
        one: "Move {count} forced-uninstall remnant ({bytes}) for `{target}` to Trash?\n{preview}{extra}",
        other: "Move {count} forced-uninstall remnants ({bytes}) for `{target}` to Trash?\n{preview}{extra}",
        vi: "Chuyển {count} mục dữ liệu thừa gỡ cưỡng bức ({bytes}) của `{target}` vào Thùng rác?\n{preview}{extra}"
    },
    "tui_p.count_models" => {
        one: "{count} model",
        other: "{count} models",
        vi: "{count} mô hình"
    },
    "tui_p.count_orphans" => {
        one: "{count} orphan",
        other: "{count} orphans",
        vi: "{count} mảnh mồ côi"
    },
    "tui_p.count_dup_clusters" => {
        one: "{count} dup cluster",
        other: "{count} dup clusters",
        vi: "{count} cụm trùng"
    },
    "tui_p.count_repos" => {
        one: "{count} repo",
        other: "{count} repos",
        vi: "{count} repo"
    },
    "tui_p.count_orphaned_worktrees" => {
        one: "{count} orphaned worktree",
        other: "{count} orphaned worktrees",
        vi: "{count} worktree mồ côi"
    },
    "tui_p.metadata_scrub_chunks" => {
        one: "{count} chunk",
        other: "{count} chunks",
        vi: "{count} khối"
    },
    "tui_p.count_entries" => {
        one: "{count} entry",
        other: "{count} entries",
        vi: "{count} mục"
    },
    "tui_p.count_pkgs" => {
        one: "{count} pkg",
        other: "{count} pkgs",
        vi: "{count} gói"
    },
    "tui_p.count_managers" => {
        one: "{count} manager",
        other: "{count} managers",
        vi: "{count} trình quản lý"
    },
    "tui_p.pup_findings_clause" => {
        one: "{count} potential PUP/adware finding",
        other: "{count} potential PUP/adware findings",
        vi: "{count} nghi vấn PUP/adware"
    },
    "tui_p.mcp_bloat_alerts" => {
        one: "{count} MCP Bloat Alert",
        other: "{count} MCP Bloat Alerts",
        vi: "{count} cảnh báo phình MCP"
    },
    "tui_p.unpriced_models_count" => {
        one: "{count} Unpriced Model",
        other: "{count} Unpriced Models",
        vi: "{count} mô hình chưa có bảng giá"
    },
    "tui_p.count_edges" => {
        one: "{count} edge",
        other: "{count} edges",
        vi: "{count} cạnh"
    },
    "tui_p.count_tools" => {
        one: "{count} tool",
        other: "{count} tools",
        vi: "{count} công cụ"
    },
    "tui_p.cloud_placeholders" => {
        one: "{count} placeholder",
        other: "{count} placeholders",
        vi: "{count} tệp giữ chỗ đám mây"
    },
    "tui_p.count_rules" => {
        one: "{count} rule",
        other: "{count} rules",
        vi: "{count} quy tắc"
    },
    "tui_p.count_cookies" => {
        one: "{count} cookie",
        other: "{count} cookies",
        vi: "{count} cookie"
    },
    "tui_p.count_packets" => {
        one: "{count} pkt",
        other: "{count} pkts",
        vi: "{count} gói tin"
    },
    "tui_p.count_hosts" => {
        one: "{count} host",
        other: "{count} hosts",
        vi: "{count} máy chủ"
    },
    "tui_p.sleep_confirm" => {
        one: "Pause `{name}` ({count} process) to reclaim active CPU & swap pressure? Wake anytime.",
        other: "Pause `{name}` ({count} processes) to reclaim active CPU & swap pressure? Wake anytime.",
        vi: "Tạm dừng `{name}` ({count} tiến trình) để giảm tải CPU & RAM? Có thể đánh thức lại bất kỳ lúc nào."
    },
    "tui_p.locks_modal_title_multi" => {
        one: "Locked by {count} Process — Close & Retry",
        other: "Locked by {count} Processes — Close & Retry",
        vi: "Đang bị khóa bởi {count} tiến trình — Đóng & Thử lại"
    },
    "tui_p.hygiene_elf_savings" => {
        one: "{count} binary · ~{bytes} strippable debug symbols",
        other: "{count} binaries · ~{bytes} strippable debug symbols",
        vi: "{count} tệp nhị phân · ~{bytes} ký hiệu debug có thể lược bỏ"
    },
    "tui_p.tools_hygiene_last" => {
        one: "  Last ({prof}): {count} item · {bytes}",
        other: "  Last ({prof}): {count} items · {bytes}",
        vi: "  Gần nhất ({prof}): {count} mục · {bytes}"
    },
    "tui_p.tools_slim_candidates" => {
        one: "  {count} candidate · ~{bytes} reclaimable",
        other: "  {count} candidates · ~{bytes} reclaimable",
        vi: "  {count} ứng dụng · có thể thu hồi ~{bytes}"
    },
    "tui_p.count_binaries" => {
        one: "{count} binary",
        other: "{count} binaries",
        vi: "{count} tệp nhị phân"
    },
    "tui_p.tools_slimmed_apps" => {
        one: "  Slimmed {count} app ({bins})",
        other: "  Slimmed {count} apps ({bins})",
        vi: "  Đã thu gọn {count} app ({bins})"
    },
    "tui_p.tools_rules_hint" => {
        one: "{count} rule ([Enter] + / CLEAR)",
        other: "{count} rules ([Enter] + / CLEAR)",
        vi: "{count} quy tắc ([Enter] + / CLEAR)"
    },
    "tui_p.tools_domains_hint" => {
        one: "{count} domain ([Enter] + / CLEAR)",
        other: "{count} domains ([Enter] + / CLEAR)",
        vi: "{count} miền ([Enter] + / CLEAR)"
    },
    "tui_p.tools_jobs_hint" => {
        one: "{count} job · [Enter] Refresh · [x] Cancel · [X] Stop",
        other: "{count} jobs · [Enter] Refresh · [x] Cancel · [X] Stop",
        vi: "{count} tác vụ · [Enter] Làm mới · [x] Hủy · [X] Tắt"
    },
    "tui_p.tools_custom_hooks_count" => {
        one: "{count} hook",
        other: "{count} hooks",
        vi: "{count} hook"
    },
    "tui_p.quota.violations" => {
        one: "{count} violation",
        other: "{count} violations",
        vi: "{count} vi phạm"
    },
}
