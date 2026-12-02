use broomie_core::Language;

/// Lightweight key-based localization lookup supporting English (`En`) and Vietnamese (`Vi`).
pub fn tr(lang: Language, key: &str) -> &'static str {
    match lang {
        Language::En => tr_en(key),
        Language::Vi => tr_vi(key),
    }
}

/// Cycles to the next UI [`Language`].
pub fn next_language(current: Language) -> Language {
    match current {
        Language::En => Language::Vi,
        Language::Vi => Language::En,
    }
}

/// Human-readable label for a [`Language`].
pub fn language_name(lang: Language) -> &'static str {
    match lang {
        Language::En => "English (EN)",
        Language::Vi => "Tiếng Việt (VI)",
    }
}

fn tr_en(key: &str) -> &'static str {
    match key {
        // Tabs
        "tab.dashboard" => "Dashboard",
        "tab.cleaner" => "Cleaner",
        "tab.dev_caches" => "Dev Caches",
        "tab.disk" => "Disk",
        "tab.monitor" => "Monitor",
        "tab.agents" => "Agents",
        "tab.junk_radar" => "Junk Radar",
        "tab.tools" => "Tools",
        "tab.logs" => "Logs",

        // Mini-HUD & Chrome
        "hud.cpu" => "CPU",
        "hud.ram" => "RAM",
        "hud.net" => "Net",
        "hud.disk_free" => "Disk Free",
        "hud.orphans" => "Orphans",
        "hud.clean" => "OK",
        "hud.help_hint" => "[?] Help  [Ctrl+P] Commands  [/] Filter  [s] Scan  [c] Clean  [q] Quit",

        // Dashboard
        "dash.overview" => "System Overview",
        "dash.reclaimable" => "Reclaimable Junk",
        "dash.telemetry" => "Live Telemetry",
        "dash.agent_health" => "Coding Agent Health",
        "dash.quick_actions" => "Quick Actions",
        "dash.smart_scan" => {
            "Press [s] for Quick Smart Scan, [2] Cleaner, [3] Dev Caches, [6] Agents"
        }
        "dash.total_found" => "Total Found",
        "dash.selected_clean" => "Selected",
        "dash.active_agents" => "Active Agents",
        "dash.anomalies" => "Anomalies (Zombie/Orphan/Runaway)",

        // Cleaner
        "cleaner.items_title" => "Cleanable Items",
        "cleaner.preview_title" => "Item Inspector & Safety Preview",
        "cleaner.no_scan" => "No scan results yet. Press [s] to scan.",
        "cleaner.risk" => "Risk",
        "cleaner.elevation_required" => "Elevation Required (Lock)",
        "cleaner.active_guard" => "Active Process Guard",
        "cleaner.method" => "Clean Method",
        "cleaner.path" => "Path",
        "cleaner.size" => "Size",
        "cleaner.files" => "Files",
        "cleaner.select_hint" => "[Space] Toggle  [a] Select Safe  [c] Clean  [e] Elevate",

        // Dev Caches
        "dev.title" => "Developer Toolchains & Project Artifacts",
        "dev.global" => "Global Toolchain Caches",
        "dev.projects" => "$HOME Project Artifacts",
        "dev.stale" => "Stale",
        "dev.recent" => "Recent",
        "dev.active" => "Active",
        "dev.select_safe" => {
            "[Space] Toggle  [a] Select Safe/Stale  [s] Dev Scan  [c] Clean  [e] Elevate"
        }

        // Disk
        "disk.tree" => "Disk Space Tree (ncdu)",
        "disk.large_old" => "Large & Old Files",
        "disk.duplicates" => "BLAKE3 Duplicates & Hygiene",
        "disk.empty_broken" => "Empty Dirs & Broken Symlinks",
        "disk.subview_hint" => {
            "[h/l] Switch Subview  [Enter] Drill Down  [Backspace] Up  [s] Scan Disk"
        }
        "disk.large_subview_hint" => {
            "[h/l] Subview | Space: Select | c: Trash | m: Threshold | s: Scan"
        }

        // Monitor
        "monitor.cpu_cores" => "CPU Total & Per-Core",
        "monitor.memory" => "Memory & Swap",
        "monitor.network" => "Network & Disk I/O",
        "monitor.temps" => "Sensors & Load",
        "monitor.processes" => "Top Processes",
        "monitor.refresh_hint" => "[r] Refresh Sample  Auto-ticks every 2s",

        // Agents
        "agents.title" => "Coding Agent Harness Process Tree",
        "agents.detail" => "Selected Agent Inspector",
        "agents.actions" => {
            "[k] Graceful Kill  [K] Force Tree Kill  [z] Reap Zombie Parent  [R] Reap All Orphans"
        }
        "agents.empty" => "No coding agent processes detected. Press [s] to scan.",

        // Junk Radar
        "radar.writers" => "Live & Recorded Disk Writers",
        "radar.growth" => "Directory Growth Snapshots",
        "radar.audit" => "Cleanup Audit History",
        "radar.hint" => {
            "[h/l] Subview  [t] Snapshot  [i] Install Timer  [u] Uninstall Timer  [s] Refresh"
        }

        // Tools
        "tools.apps" => "Installed Apps & Remnants",
        "tools.startup" => "Startup Services",
        "tools.settings" => "Settings & Preferences",
        "tools.theme" => "Color Theme",
        "tools.lang" => "Language",
        "tools.idle_days" => "Stale Project Threshold (days)",
        "tools.excludes" => "Excluded Paths",
        "tools.whitelist" => "Privacy Whitelist Domains",
        "tools.hint" => "[h/l] Subview  [Space/Enter] Toggle/Cycle  [S] Save Config",

        // Logs
        "logs.title" => "Error & Diagnostic Logs",
        "logs.detail_title" => "Diagnostic Entry Inspector",
        "logs.filter_all" => "All",
        "logs.filter_errors" => "Errors",
        "logs.filter_warnings" => "Warnings",
        "logs.empty" => {
            "No diagnostic log entries match the current filter. Press [r] to reload file logs."
        }
        "logs.no_selection" => "Select a diagnostic entry to inspect details.",
        "logs.hint" => {
            "[h/l/f] Filter  [y] Copy Bug Report  [x] Clear  [r] Reload File Logs  [/] Search"
        }

        // Modals
        "modal.confirm_title" => "Confirm Action",
        "modal.confirm_hint" => "[Enter/y] Confirm   [Esc/n] Cancel",
        "modal.elevate_title" => "Elevation Required",
        "modal.elevate_hint" => "[e] Elevate & Run   [y] Copy Command   [Esc] Close",
        "modal.elevate_target" => "Target",
        "modal.elevate_batch" => "Batch",
        "modal.elevate_items_label" => "items",
        "modal.elevate_require_admin" => "require admin",
        "modal.elevate_more" => "more",
        "modal.elevate_tool" => "Tool",
        "modal.elevate_reason" => "Reason",
        "modal.elevate_command" => "Command",
        "modal.elevate_password_label" => "Admin Password (sudo)",
        "modal.elevate_authenticating" => "Authenticating...",
        "modal.elevate_options_mode_box" => {
            "Options mode active — press [p] or [Tab] for password input"
        }
        "modal.elevate_auth_failed" => "Authentication failed",
        "modal.elevate_attempt" => "attempt",
        "modal.elevate_password_hint" => {
            "[Enter] Unlock & Clean  [Tab] Options  [Ctrl+U] Clear  [Ctrl+Y] Copy  [Ctrl+E] Native  [Esc] Cancel"
        }
        "modal.elevate_options_hint" => {
            "[e] Elevate & Run   [y] Copy Command   [p/Tab] Password   [Esc] Close"
        }
        "modal.elevate_no_pwd_note" => {
            "Native OS elevation prompt will be used (password stdin unavailable)."
        }
        "modal.elevate_submitting_hint" => "Executing elevated cleanup... [Ctrl+C] Quit",
        "modal.palette_title" => "Command Palette (Ctrl+P)",
        "modal.palette_hint" => "Type to filter, [Up/Down] Select, [Enter] Run, [Esc] Close",
        "modal.help_title" => "broomie Keyboard & Mouse Guide (?)",
        "modal.help_close" => "Press [?] or [Esc] to close",

        // Status messages
        "status.ready" => "Ready",
        "status.scanning" => "Scanning...",
        "status.cleaning" => "Cleaning...",
        "status.reaping" => "Reaping...",
        "status.uninstalling" => "Uninstalling...",
        "status.clipboard_ok" => "Copied elevation command to clipboard.",
        "status.clipboard_fallback" => "Clipboard unavailable (headless): copy manually -> ",
        "status.bug_report_copied" => "Copied Markdown bug report to clipboard.",
        "status.clipboard_fallback_generic" => {
            "Clipboard unavailable (headless); copy from detail pane."
        }
        "status.no_log_selected" => "No diagnostic log entry selected.",
        "status.nothing_selected" => "No items selected to clean.",
        "status.no_elevation_needed" => "Selected item does not require elevation.",
        "status.no_elevation_cmd" => "No elevation command for current item.",
        "status.config_saved" => "Configuration saved.",
        "status.clean_tab_only" => {
            "Switch to Cleaner, Dev Caches, or Dashboard to clean selected items."
        }
        "status.settings_readonly" => {
            "Edit excludes/whitelist in config.toml, then press [S] to save."
        }

        _ => "Unknown",
    }
}

fn tr_vi(key: &str) -> &'static str {
    match key {
        // Tabs
        "tab.dashboard" => "Tổng quan",
        "tab.cleaner" => "Dọn rác",
        "tab.dev_caches" => "Cache Dev",
        "tab.disk" => "Ổ đĩa",
        "tab.monitor" => "Giám sát",
        "tab.agents" => "Agent AI",
        "tab.junk_radar" => "Radar Rác",
        "tab.tools" => "Công cụ",
        "tab.logs" => "Nhật ký",

        // Mini-HUD & Chrome
        "hud.cpu" => "CPU",
        "hud.ram" => "RAM",
        "hud.net" => "Mạng",
        "hud.disk_free" => "Trống",
        "hud.orphans" => "Mồ côi",
        "hud.clean" => "Ổn",
        "hud.help_hint" => "[?] Trợ giúp  [Ctrl+P] Lệnh  [/] Lọc  [s] Quét  [c] Dọn  [q] Thoát",

        // Dashboard
        "dash.overview" => "Tổng quan hệ thống",
        "dash.reclaimable" => "Dung lượng có thể dọn",
        "dash.telemetry" => "Thông số trực tiếp",
        "dash.agent_health" => "Tình trạng Coding Agent",
        "dash.quick_actions" => "Thao tác nhanh",
        "dash.smart_scan" => "Nhấn [s] để Quét nhanh, [2] Dọn rác, [3] Cache Dev, [6] Agent AI",
        "dash.total_found" => "Tổng tìm thấy",
        "dash.selected_clean" => "Đã chọn",
        "dash.active_agents" => "Agent đang chạy",
        "dash.anomalies" => "Bất thường (Zombie/Mồ côi/Quá tải)",

        // Cleaner
        "cleaner.items_title" => "Mục có thể dọn",
        "cleaner.preview_title" => "Chi tiết & Kiểm tra an toàn",
        "cleaner.no_scan" => "Chưa có kết quả quét. Nhấn [s] để quét.",
        "cleaner.risk" => "Mức rủi ro",
        "cleaner.elevation_required" => "Cần quyền quản trị (Khóa)",
        "cleaner.active_guard" => "Bảo vệ tiến trình đang chạy",
        "cleaner.method" => "Phương thức dọn",
        "cleaner.path" => "Đường dẫn",
        "cleaner.size" => "Kích thước",
        "cleaner.files" => "Số tệp",
        "cleaner.select_hint" => "[Space] Chọn  [a] Chọn mục an toàn  [c] Dọn  [e] Nâng quyền",

        // Dev Caches
        "dev.title" => "Công cụ Dev & Thư mục dự án",
        "dev.global" => "Cache công cụ toàn cục",
        "dev.projects" => "Thư mục dự án trong $HOME",
        "dev.stale" => "Cũ",
        "dev.recent" => "Gần đây",
        "dev.active" => "Đang chạy",
        "dev.select_safe" => {
            "[Space] Chọn  [a] Chọn mục an toàn/cũ  [s] Quét Dev  [c] Dọn  [e] Nâng quyền"
        }

        // Disk
        "disk.tree" => "Cây dung lượng ổ đĩa (ncdu)",
        "disk.large_old" => "Tệp lớn & cũ",
        "disk.duplicates" => "Tệp trùng lặp BLAKE3 & Vệ sinh",
        "disk.empty_broken" => "Thư mục rỗng & Symlink hỏng",
        "disk.subview_hint" => "[h/l] Chuyển mục  [Enter] Mở sâu  [Backspace] Lên  [s] Quét đĩa",
        "disk.large_subview_hint" => {
            "[h/l] Chuyển mục | Space: Chọn | c: Thùng rác | m: Ngưỡng | s: Quét"
        }

        // Monitor
        "monitor.cpu_cores" => "CPU tổng & từng nhân",
        "monitor.memory" => "Bộ nhớ & Swap",
        "monitor.network" => "Mạng & Đọc/Ghi đĩa",
        "monitor.temps" => "Cảm biến & Tải hệ thống",
        "monitor.processes" => "Tiến trình hàng đầu",
        "monitor.refresh_hint" => "[r] Làm mới  Tự động cập nhật mỗi 2 giây",

        // Agents
        "agents.title" => "Cây tiến trình Coding Agent",
        "agents.detail" => "Chi tiết Agent đang chọn",
        "agents.actions" => {
            "[k] Dừng êm  [K] Diệt cả cây  [z] Diệt tiến trình cha Zombie  [R] Dọn tất cả mồ côi"
        }
        "agents.empty" => "Không phát hiện Coding Agent nào. Nhấn [s] để quét.",

        // Junk Radar
        "radar.writers" => "Tiến trình ghi đĩa nhiều nhất",
        "radar.growth" => "Thư mục tăng dung lượng",
        "radar.audit" => "Lịch sử dọn dẹp",
        "radar.hint" => {
            "[h/l] Chuyển mục  [t] Chụp  [i] Bật hẹn giờ  [u] Tắt hẹn giờ  [s] Cập nhật"
        }

        // Tools
        "tools.apps" => "Ứng dụng đã cài & Dữ liệu thừa",
        "tools.startup" => "Dịch vụ khởi động cùng hệ thống",
        "tools.settings" => "Cài đặt & Tùy chọn",
        "tools.theme" => "Giao diện màu",
        "tools.lang" => "Ngôn ngữ",
        "tools.idle_days" => "Ngưỡng dự án cũ (ngày)",
        "tools.excludes" => "Đường dẫn loại trừ",
        "tools.whitelist" => "Tên miền ngoại lệ bảo mật",
        "tools.hint" => "[h/l] Chuyển mục  [Space/Enter] Đổi/Chọn  [S] Lưu cấu hình",

        // Logs
        "logs.title" => "Nhật ký Lỗi & Chẩn đoán",
        "logs.detail_title" => "Chi tiết mục nhật ký",
        "logs.filter_all" => "Tất cả",
        "logs.filter_errors" => "Lỗi",
        "logs.filter_warnings" => "Cảnh báo",
        "logs.empty" => "Không có mục nhật ký nào khớp bộ lọc. Nhấn [r] để nạp lại nhật ký tệp.",
        "logs.no_selection" => "Chọn một mục nhật ký để xem chi tiết.",
        "logs.hint" => "[h/l/f] Lọc  [y] Chép Báo lỗi  [x] Xóa  [r] Nạp nhật ký tệp  [/] Tìm",

        // Modals
        "modal.confirm_title" => "Xác nhận thao tác",
        "modal.confirm_hint" => "[Enter/y] Xác nhận   [Esc/n] Hủy",
        "modal.elevate_title" => "Yêu cầu quyền quản trị",
        "modal.elevate_hint" => "[e] Chạy với quyền cao   [y] Sao chép lệnh   [Esc] Đóng",
        "modal.elevate_target" => "Mục tiêu",
        "modal.elevate_batch" => "Hàng loạt",
        "modal.elevate_items_label" => "mục",
        "modal.elevate_require_admin" => "cần quyền quản trị",
        "modal.elevate_more" => "mục nữa",
        "modal.elevate_tool" => "Công cụ",
        "modal.elevate_reason" => "Lý do",
        "modal.elevate_command" => "Lệnh",
        "modal.elevate_password_label" => "Mật khẩu quản trị (sudo)",
        "modal.elevate_authenticating" => "Đang xác thực...",
        "modal.elevate_options_mode_box" => {
            "Đang ở chế độ Tùy chọn — nhấn [p] hoặc [Tab] để nhập mật khẩu"
        }
        "modal.elevate_auth_failed" => "Xác thực thất bại",
        "modal.elevate_attempt" => "lần thử",
        "modal.elevate_password_hint" => {
            "[Enter] Mở khóa & Dọn  [Tab] Tùy chọn  [Ctrl+U] Xóa  [Ctrl+Y] Chép  [Ctrl+E] Hộp thoại gốc  [Esc] Hủy"
        }
        "modal.elevate_options_hint" => {
            "[e] Chạy với quyền cao   [y] Sao chép lệnh   [p/Tab] Mật khẩu   [Esc] Đóng"
        }
        "modal.elevate_no_pwd_note" => {
            "Sẽ dùng hộp thoại nâng quyền gốc của hệ thống (không hỗ trợ nhập mật khẩu qua stdin)."
        }
        "modal.elevate_submitting_hint" => {
            "Đang tiến hành dọn dẹp với quyền quản trị... [Ctrl+C] Thoát"
        }
        "modal.palette_title" => "Bảng lệnh nhanh (Ctrl+P)",
        "modal.palette_hint" => "Gõ để lọc, [Lên/Xuống] Chọn, [Enter] Chạy, [Esc] Đóng",
        "modal.help_title" => "Hướng dẫn phím tắt & chuột (?)",
        "modal.help_close" => "Nhấn [?] hoặc [Esc] để đóng",

        // Status messages
        "status.ready" => "Sẵn sàng",
        "status.scanning" => "Đang quét...",
        "status.cleaning" => "Đang dọn...",
        "status.reaping" => "Đang xử lý tiến trình...",
        "status.uninstalling" => "Đang gỡ cài đặt...",
        "status.clipboard_ok" => "Đã sao chép lệnh nâng quyền vào clipboard.",
        "status.clipboard_fallback" => "Không có clipboard (headless): hãy tự chép -> ",
        "status.bug_report_copied" => "Đã sao chép báo cáo lỗi Markdown vào clipboard.",
        "status.clipboard_fallback_generic" => {
            "Không có clipboard (headless); hãy chép từ khung chi tiết."
        }
        "status.no_log_selected" => "Chưa chọn mục nhật ký nào.",
        "status.nothing_selected" => "Chưa chọn mục nào để dọn.",
        "status.no_elevation_needed" => "Mục đang chọn không cần quyền quản trị.",
        "status.no_elevation_cmd" => "Không có lệnh nâng quyền cho mục hiện tại.",
        "status.config_saved" => "Đã lưu cấu hình.",
        "status.clean_tab_only" => "Hãy chuyển sang tab Dọn rác, Cache Dev hoặc Tổng quan để dọn.",
        "status.settings_readonly" => {
            "Hãy sửa mục loại trừ/ngoại lệ trong config.toml rồi nhấn [S] để lưu."
        }

        _ => "Không rõ",
    }
}
