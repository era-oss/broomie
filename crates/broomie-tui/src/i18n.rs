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
        // Tabs (full & compact)
        "tab.dashboard" => "Dashboard",
        "tab.cleaner" => "Cleaner",
        "tab.dev_caches" => "Dev Caches",
        "tab.disk" => "Disk",
        "tab.monitor" => "Monitor",
        "tab.agents" => "Agents",
        "tab.junk_radar" => "Junk Radar",
        "tab.tools" => "Tools",
        "tab.logs" => "Logs",
        "tab.short.dashboard" => "Dash",
        "tab.short.cleaner" => "Clean",
        "tab.short.dev_caches" => "Dev",
        "tab.short.disk" => "Disk",
        "tab.short.monitor" => "Mon",
        "tab.short.agents" => "Agent",
        "tab.short.junk_radar" => "Radar",
        "tab.short.tools" => "Tools",
        "tab.short.logs" => "Logs",

        // Mini-HUD, Footer & Chrome
        "hud.cpu" => "CPU",
        "hud.ram" => "RAM",
        "hud.net" => "Net",
        "hud.disk_free" => "Disk",
        "hud.orphans" => "Agents",
        "hud.agents" => "Agents",
        "hud.clean" => "OK",
        "hud.health" => "Health",
        "hud.selected" => "Selected",
        "hud.mode_standalone" => "Standalone",
        "hud.jobs" => "jobs",
        "hud.help_hint" => "[?] Help  [Ctrl+P] Commands  [/] Filter  [s] Scan  [c] Clean  [q] Quit",
        "search.clear_hint" => "[Esc] Clear",
        "toast.press_9_logs" => "Press [9] for Logs",

        // Context-sensitive KeycapBar verbs
        "key.select" => "Select",
        "key.safe" => "Safe",
        "key.clean" => "Clean",
        "key.admin" => "Admin",
        "key.scan" => "Scan",
        "key.refresh" => "Refresh",
        "key.inspector" => "Detail",
        "key.master" => "List",
        "key.scroll" => "Scroll",
        "key.filter" => "Filter",
        "key.help" => "Help",
        "key.palette" => "Commands",
        "key.kill" => "Kill",
        "key.force_tree" => "Force Tree",
        "key.parent" => "Parent",
        "key.orphans" => "Orphans",
        "key.snapshot" => "Snapshot",
        "key.timer_on" => "Timer On",
        "key.timer_off" => "Timer Off",
        "key.sort" => "Sort",
        "key.trash" => "Trash",
        "key.threshold" => "Threshold",
        "key.open" => "Open",
        "key.up" => "Up",
        "key.subview" => "View",
        "key.toggle" => "Toggle",
        "key.change" => "Change",
        "key.save" => "Save",
        "key.theme" => "Theme",
        "key.lang" => "Lang",
        "key.icons" => "Icons",
        "key.log_filter" => "Level",
        "key.copy_report" => "Bug Report",
        "key.clear" => "Clear",
        "key.reload" => "Reload",
        "key.dismiss_toast" => "Dismiss",
        "key.hygiene" => "Hygiene",
        "key.dupes" => "Dupes",
        "key.apply" => "Apply",
        "key.copy" => "Copy",
        "key.bars_tree" => "Bars/Tree",
        "key.media_mode" => "Media/Exact",
        "key.hw_net" => "HW/Net",
        "key.procs" => "Procs",
        "key.sentinel" => "Sentinel",

        // Dashboard
        "dash.overview" => "System Overview",
        "dash.reclaimable" => "Reclaimable Junk",
        "dash.telemetry" => "Live Telemetry",
        "dash.agent_health" => "Coding Agent Health",
        "dash.quick_actions" => "Quick Actions",
        "dash.smart_scan" => {
            "Press [s] for Quick Smart Scan, [2] Cleaner, [3] Dev Caches, [6] Agents"
        }
        "dash.action_smart_care" => "Smart Care 1-Click",
        "dash.action_quick_scan" => "Quick Scan (System / Browser / App)",
        "dash.action_dev_scan" => "Dev & Project Scan",
        "dash.action_disk" => "Disk & Large Files",
        "dash.action_agents" => "Inspect / Reap Agents",
        "dash.smart_care_label" => "Smart Care",
        "dash.smart_care_safe" => "safe",
        "dash.smart_care_kept" => "kept",
        "dash.smart_care_opt" => "Opt",
        "dash.smart_care_last" => "Last Care",
        "dash.smart_care_ok" => "ok",
        "dash.total_found" => "Total Found",
        "dash.selected_clean" => "Selected",
        "dash.active_agents" => "Active Agents",
        "dash.anomalies" => "Anomalies (Zombie/Orphan/Runaway)",
        "dash.locked" => "Locked",
        "dash.profile" => "Profile",
        "dash.items" => "items",
        "dash.toolchains" => "Toolchains",
        "dash.pkg_mgrs" => "PkgMgrs",
        "dash.last_clean" => "Last Clean",
        "dash.sampling" => "Sampling...",

        // Cleaner
        "cleaner.items_title" => "Cleanable Items",
        "cleaner.preview_title" => "Item Inspector & Safety Preview",
        "cleaner.no_scan" => "No scan results yet. Press [s] to scan.",
        "cleaner.no_selection" => "No item selected.",
        "cleaner.risk" => "Risk",
        "cleaner.category" => "Category",
        "cleaner.elevation_required" => "Elevation Required (Lock)",
        "cleaner.active_guard" => "Active Process Guard",
        "cleaner.method" => "Clean Method",
        "cleaner.path" => "Path",
        "cleaner.size" => "Size",
        "cleaner.files" => "Files",
        "cleaner.notes" => "Notes",
        "cleaner.selected" => "Selected",
        "cleaner.back_list_hint" => "[w/Esc] Back to List",
        "cleaner.select_hint" => "[Space] Toggle  [a] Select Safe  [c] Clean  [e] Elevate",

        // Dev Caches
        "dev.title" => "Developer Toolchains & Project Artifacts",
        "dev.inspector_title" => "Dev Cache Inspector",
        "dev.global" => "Global Toolchain Caches",
        "dev.projects" => "$HOME Project Artifacts",
        "dev.stale" => "Stale",
        "dev.recent" => "Recent",
        "dev.active" => "Active",
        "dev.idle_days" => "Idle Days",
        "dev.select_safe" => {
            "[Space] Toggle  [a] Select Safe/Stale  [s] Dev Scan  [c] Clean  [e] Elevate"
        }

        // Disk
        "disk.tree" => "Disk Space Tree (ncdu)",
        "disk.large_old" => "Large & Old Files",
        "disk.duplicates" => "BLAKE3 Duplicates & Hygiene",
        "disk.empty_broken" => "Empty Dirs & Broken Symlinks",
        "disk.sub_tree" => "Tree",
        "disk.sub_large" => "Large/Old",
        "disk.sub_dupes" => "Dupes & Hygiene",
        "disk.root_label" => "root",
        "disk.parent_dir" => ".. (Parent Directory)",
        "disk.tree_empty" => "No disk tree scanned yet. Press [s] to analyze.",
        "disk.large_empty" => {
            "No large/old files loaded. Press [s] to scan or [m] to cycle threshold."
        }
        "disk.dupes_empty" => "No duplicate groups found yet. Press [s] to scan.",
        "disk.media_duplicates" => "Perceptual Media Duplicates",
        "disk.media_dupes_empty" => {
            "No perceptual media duplicates found yet. Press [s]/[r] to scan."
        }
        "disk.media_keep_protected" => {
            "Recommended [Keep] copy is protected — must keep at least 1 copy"
        }
        "disk.tree_bars_badge" => "Bars",
        "disk.hygiene_empty" => "No empty dirs or broken symlinks.",
        "disk.broken_files_empty" => {
            "No empty dirs, broken symlinks, broken files, or bad extensions."
        }
        "disk.broken_file_tag" => "[Corrupt]",
        "disk.bad_ext_tag" => "[BadExt]",
        "disk.hygiene_readonly_preview" => {
            "Broken/mismatched files are read-only preview — inspect before manually removing"
        }
        "disk.empty_dirs_label" => "Empty Dirs",
        "disk.broken_links_label" => "Broken Symlinks",
        "disk.broken_files_label" => "Broken Files",
        "disk.bad_exts_label" => "Bad Extensions",
        "disk.name_label" => "Name",
        "disk.col_entry" => "Entry",
        "disk.col_usage" => "Usage",
        "disk.sel_short" => "sel",
        "disk.cache_hits_label" => "Cache",
        "disk.hits_unit" => "hits",
        "disk.video_skipped_no_ffmpeg" => "video skipped (no ffmpeg)",
        "disk.dupe_keep_one_warn" => "Must keep at least 1 copy in each duplicate group",
        "disk.dupe_keep_tag" => "[Keep]",
        "disk.trash_safety_note" => "Moved safely to system Trash (recoverable).",
        "disk.pct_parent" => "% of parent",
        "disk.exact_size" => "Exact size",
        "disk.age_days" => "Age",
        "disk.modified" => "Modified",
        "disk.kind_dir" => "Directory",
        "disk.kind_file" => "File",
        "disk.empty_dir_tag" => "[Empty]",
        "disk.broken_link_tag" => "[Broken]",
        "disk.subview_hint" => {
            "[h/l] Switch Subview  [Enter] Drill Down  [Backspace] Up  [s] Scan Disk"
        }
        "disk.large_subview_hint" => {
            "[h/l] Subview | Space: Select | c: Trash | m: Threshold | s: Scan"
        }
        "disk.hidden_insights_title" => "Hidden Space Insights",

        // Monitor
        "monitor.cpu_cores" => "CPU Total & Per-Core",
        "monitor.memory" => "Memory & Swap",
        "monitor.network" => "Network & Disk I/O",
        "monitor.temps" => "Sensors & Load",
        "monitor.processes" => "Top Processes",
        "monitor.refresh_hint" => "[r] Refresh Sample  [o] Sort  Auto-ticks every 2s",
        "monitor.bat_label" => "Bat",
        "monitor.bat_none" => "AC / No Battery",
        "monitor.cap_short" => "cap",
        "monitor.cyc_short" => "cyc",
        "monitor.charging_short" => "chg",
        "monitor.smart_label" => "SMART",
        "monitor.smart_wear" => "wear",
        "monitor.smart_failing" => "Failing",
        "monitor.smart_unknown" => "Unknown",
        "monitor.net_procs_title" => "Top Networked Processes",
        "monitor.net_procs_empty" => "No active network sockets sampled.",
        "monitor.est_short" => "est",
        "monitor.listen_short" => "listen",
        "monitor.hw_net_title" => "Hardware Health (Battery / S.M.A.R.T.) & Network",
        "monitor.hw_section" => "Hardware Health & Battery",
        "monitor.smart_section" => "Disk S.M.A.R.T. & Storage",
        "monitor.no_smart_disks" => "No S.M.A.R.T. disk telemetry reported.",
        "monitor.no_battery" => "No battery telemetry reported.",
        "monitor.disk_io" => "Disk Space & I/O",
        "monitor.free_short" => "free",
        "monitor.avail_short" => "Avail",
        "monitor.cpu_total" => "CPU Total",
        "monitor.load_label" => "Load",
        "monitor.more_cores_fmt" => "more cores",
        "monitor.avg_short" => "avg",
        "monitor.max_short" => "max",
        "monitor.no_telemetry" => "No process telemetry yet.",
        "monitor.col_process" => "Process",
        "monitor.col_disk_write" => "Disk Write",
        "monitor.poh_short" => "POH",
        "monitor.tbw_short" => "TBW",

        // Agents
        "agents.title" => "Coding Agent Harness Process Tree",
        "agents.detail" => "Selected Agent Inspector",
        "agents.actions" => {
            "[x] Graceful Kill  [X] Force Tree Kill  [z] Reap Zombie Parent  [R] Reap All Orphans"
        }
        "agents.empty" => "No coding agent processes detected. Press [s] to scan.",

        // Junk Radar
        "radar.writers" => "Live & Recorded Disk Writers",
        "radar.growth" => "Directory Growth Snapshots",
        "radar.audit" => "Cleanup Audit History",
        "radar.sub_writers" => "Disk Writers",
        "radar.sub_growth" => "Dir Growth",
        "radar.sub_audit" => "Audit Log",
        "radar.inspector_title" => "Radar Detail Inspector",
        "radar.empty_report" => {
            "No Junk Radar report loaded. Press [s] to refresh or [n] to take a snapshot."
        }
        "radar.empty_growth" => {
            "No directory growth snapshots yet. Press [n] Take Snapshot to capture baseline."
        }
        "radar.empty_audit" => "No audit records found yet.",
        "radar.hint" => {
            "[h/l] Subview  [n] Snapshot  [i] Install Timer  [u] Uninstall Timer  [s] Refresh"
        }
        "radar.timer_label" => "Timer",
        "radar.total_label" => "Total",
        "radar.col_group" => "Group",
        "radar.col_process" => "Process",
        "radar.col_written" => "Written",
        "radar.col_peak_rate" => "Peak Rate",
        "radar.col_samples" => "Samples",
        "radar.col_category" => "Category",
        "radar.col_delta" => "Delta",
        "radar.col_baseline" => "Baseline",
        "radar.col_current" => "Current",
        "radar.col_directory" => "Directory",
        "radar.col_time" => "Time",
        "radar.col_cleaner" => "Cleaner",
        "radar.col_mode" => "Mode",
        "radar.col_outcome" => "Outcome",
        "radar.col_size" => "Size",
        "radar.col_path" => "Path",
        "radar.field_app_group" => "App Group",
        "radar.field_total_write" => "Total Write",
        "radar.field_window_start" => "Window Start",
        "radar.field_generated" => "Generated",
        "radar.field_captured" => "Captured",
        "radar.field_risk" => "Risk",
        "radar.field_timestamp" => "Timestamp",
        "radar.field_session" => "Session",
        "radar.field_full_path" => "Full Path",
        "radar.field_error" => "Error",

        // Tools
        "tools.apps" => "Installed Apps & Remnants",
        "tools.startup" => "Startup Services",
        "tools.settings" => "Settings & Preferences",
        "tools.sub_apps" => "Apps & Remnants",
        "tools.sub_startup" => "Startup",
        "tools.sub_optimize" => "Optimize",
        "tools.sub_settings" => "Settings",
        "tools.optimize_title" => "System Optimizations",
        "tools.optimize_inspector" => "Optimization Inspector",
        "tools.optimize_empty" => "No optimization scan run yet. Press [s] to scan.",
        "tools.optimize_none" => "No optimization issues detected — system looks well tuned.",
        "tools.optimize_no_selection" => "Select an optimization recommendation to inspect.",
        "opt.root_cause" => "Root Cause",
        "opt.evidence" => "Evidence",
        "opt.why_it_matters" => "Why It Matters",
        "opt.expected_outcome" => "Expected Outcome",
        "opt.rollback" => "Rollback / Safety Note",
        "opt.action" => "Action",
        "opt.command" => "Command",
        "opt.manual_steps" => "Manual Steps",
        "opt.docs_hint" => "Guidance",
        "opt.risk" => "Risk",
        "opt.category" => "Category",
        "opt.reversible" => "Reversible",
        "opt.yes" => "Yes",
        "opt.no" => "No",
        "opt.advisory_note" => "Advisory only — review manual steps above or press [y] to copy.",
        "opt.apply_hint" => "Press [Enter] or [a] to Apply (with confirmation), [y] to Copy.",
        "opt.advisory_toast" => {
            "Advisory only — follow manual steps in inspector or press [y] to copy."
        }
        "opt.copied" => "Copied optimization command/steps to clipboard.",
        "opt.no_selection" => "No optimization recommendation selected.",
        "health.label" => "Health",
        "health.healthy" => "Healthy",
        "health.fair" => "Fair",
        "health.warning" => "Warning",
        "health.critical" => "Critical",
        "tools.remnants_title" => "App Remnants",
        "tools.remnants_for_app" => "Matched Remnants for Selected App",
        "tools.other_remnants" => "Other Uninstalled App Remnants",
        "tools.no_matching_remnants" => "No matching remnants for this app.",
        "tools.remnants_enter_hint" => "Press [Enter] on app to remove matched remnants to Trash",
        "tools.official_uninstaller_title" => "Vendor Official Uninstaller Recommended",
        "tools.config_refs_title" => "Config References Found",
        "tools.orphaned_title" => "Orphaned App Data",
        "tools.confidence_high" => "High",
        "tools.confidence_med" => "Med",
        "tools.confidence_low" => "Low",
        "tools.outdated_title" => "Outdated Packages",
        "tools.outdated_update_sg" => "update",
        "tools.outdated_update_pl" => "updates",
        "tools.outdated_none" => "All checked packages up to date",
        "tools.outdated_checked" => "Checked",
        "tools.more_suffix" => "more",
        "tools.sentinel_title" => "Sentinel Watcher",
        "tools.sentinel_readonly" => "Read-only detector: never auto-deletes",
        "tools.sentinel_installed" => "Installed (Opt-in)",
        "tools.sentinel_off" => "Off (Opt-in)",
        "tools.sentinel_watched" => "watched paths",
        "tools.sentinel_events_empty" => "No uninstalled-app events detected yet.",
        "tools.sentinel_remnants_unit" => "remnants",
        "tools.sentinel_toggle_hint" => "[W] Enable/Disable Sentinel Watcher (Opt-In)",
        "tools.apps_empty" => "No apps loaded yet. Press [s] to scan.",
        "tools.startup_empty" => "No startup entries loaded yet. Press [s] to scan.",
        "tools.col_app" => "App",
        "tools.col_version" => "Version",
        "tools.col_source" => "Source",
        "tools.col_state" => "State",
        "tools.col_backend" => "Backend",
        "tools.col_service" => "Service",
        "tools.col_command" => "Command",
        "tools.install_path" => "Install",
        "tools.days_unit" => "days",
        "tools.min_unit" => "min",
        "tools.none_config" => "(none — edit config.toml)",
        "tools.pill_advisory" => "[Advisory]",
        "tools.pill_admin" => "[Admin]",
        "tools.pill_auto" => "[Auto]",
        "tools.theme" => "Color Theme",
        "tools.lang" => "Language",
        "tools.idle_days" => "Stale Project Threshold (days)",
        "tools.icon_set" => "Icon Set",
        "tools.default_profile" => "Default Scan Profile",
        "tools.runaway_cpu" => "Runaway Agent CPU Threshold",
        "tools.runaway_ram" => "Runaway Agent RAM Threshold",
        "tools.radar_interval" => "Junk Radar Timer Interval",
        "tools.excludes" => "Excluded Paths",
        "tools.whitelist" => "Privacy Whitelist Domains",
        "tools.start_with_system" => "Start with System",
        "tools.autostart_enabled" => "Enabled",
        "tools.autostart_disabled" => "Disabled",
        "tools.autostart_location_label" => "Location",
        "tools.autostart_checking" => "Checking OS auto-start...",
        "tools.daemon_auto_start" => "Daemon Mode (Auto-Start)",
        "tools.daemon_idle_timeout" => "Daemon Idle Timeout",
        "tools.daemon_timeout_persistent" => "0s (Persistent)",
        "tools.on" => "On",
        "tools.off" => "Off",
        "tools.runtime_label" => "Runtime",
        "tools.unsaved_badge" => "* Unsaved changes — [S] Save",
        "tools.unsaved_short" => "* Unsaved [S]",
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
        "logs.col_level" => "Level",
        "logs.col_time" => "Time",
        "logs.col_source" => "Source",
        "logs.col_message" => "Message",
        "logs.field_host" => "Host",
        "logs.field_detail" => "Detail",

        // Command Palette entries
        "palette.scan_smart" => "Run Smart Cleaner Scan",
        "palette.clean_selected" => "Clean Selected Items (Trash)",
        "palette.select_safe" => "Select Safe / Stale Items",
        "palette.tab_dashboard" => "Go to Dashboard",
        "palette.tab_cleaner" => "Go to Cleaner",
        "palette.tab_dev" => "Go to Dev Caches",
        "palette.tab_disk" => "Go to Disk Analyzer",
        "palette.tab_monitor" => "Go to Resource Monitor",
        "palette.tab_agents" => "Go to Coding Agents Reaper",
        "palette.tab_radar" => "Go to Junk Radar",
        "palette.tab_tools" => "Go to Tools & Settings",
        "palette.tab_logs" => "Go to Error & Bug Logs",
        "palette.logs_clear" => "Clear Error Logs",
        "palette.toasts_dismiss" => "Dismiss Toasts",
        "palette.agents_reap_orphans" => "Reap All Orphaned Agent Helpers",
        "palette.radar_snapshot" => "Capture Junk Radar Directory Snapshot",
        "palette.radar_timer_install" => "Install Junk Radar Background Timer",
        "palette.radar_timer_uninstall" => "Uninstall Junk Radar Background Timer",
        "palette.config_save" => "Save Configuration",
        "palette.ui_theme" => "Cycle Color Theme",
        "palette.ui_lang" => "Switch Language (EN / VI)",
        "palette.ui_icons" => "Cycle Icon Set (NerdFont / Unicode / ASCII)",
        "palette.ui_focus" => "Toggle Master / Inspector Focus",
        "palette.ui_help" => "Toggle Help Overlay",
        "palette.sentinel_toggle" => "Toggle Sentinel Watcher (Opt-In)",
        "palette.autostart_toggle" => "Toggle Start with System",

        // Help Overlay sections & lines
        "help.sec_nav" => "Global Navigation & Chrome",
        "help.nav_tabs" => "  1 - 9            Switch directly between all 9 tabs (9: Logs)",
        "help.nav_cycle" => "  Tab / Shift+Tab  Next / Previous tab",
        "help.nav_move" => "  j / k / Up / Dn  Move selection (or scroll Inspector when focused)",
        "help.nav_subview" => "  h / l / Lt / Rt  Switch subview or collapse/expand tree node",
        "help.nav_focus" => {
            "  w                Toggle focus between Master list and Inspector pane"
        }
        "help.nav_palette" => "  Ctrl+P           Open Command Palette",
        "help.nav_search" => "  /                Inline filter current view items",
        "help.nav_prefs" => "  t / L / I / S    Cycle Theme / EN-VI / IconSet / Save Config",
        "help.nav_help" => "  ?                Toggle Help Overlay",
        "help.nav_quit" => "  q / Ctrl+C       Quit cleanly (restores terminal)",
        "help.sec_ops" => "Cleaning, Elevation, Monitor, Radar & Agents",
        "help.ops_scan" => "  s / r            Scan / Refresh active tab data",
        "help.ops_select" => "  Space            Toggle selection (including [A] admin items)",
        "help.ops_safe" => "  a                Select Safe / Stale non-admin items",
        "help.ops_clean" => {
            "  c                Confirm & Clean selected items (prompts password if admin needed)"
        }
        "help.ops_elevate" => {
            "  e / y            Open Elevation Modal (focused item) / Copy elevation command"
        }
        "help.ops_elev_modal" => {
            "  Elevation Modal  [Enter] Submit pwd  [Tab] Options  [Ctrl+U] Clear  [Ctrl+E] Native"
        }
        "help.ops_monitor" => "  Monitor [o]      Cycle Top Processes sort (CPU / RAM / PID)",
        "help.ops_radar" => "  Radar [n/i/u]    New Snapshot / Install Timer / Uninstall Timer",
        "help.ops_agents" => {
            "  Agents [x/X/z/R] Graceful Kill / Force Tree / Reap Parent / Reap All Orphans"
        }
        "help.ops_disk" => {
            "  Disk Tree/Dupes  [b] Bars/Tree  [Space] Select  [c] Trash  [m] Threshold/Media"
        }
        "help.ops_logs" => {
            "  Logs & Toasts    [h/l/f] Filter  [y] Copy Bug Report  [x] Clear  [d] Dismiss Toasts"
        }
        "help.ops_mouse" => "  Mouse            Click tabs/subviews/rows/toasts and scroll lists",

        // Modals
        "modal.confirm_title" => "Confirm Action",
        "modal.confirm_opt_title" => "Confirm Optimization",
        "modal.confirm_smart_care_title" => "Confirm Smart Care (Safe Only)",
        "modal.confirm_hint" => "[Enter/y] Confirm   [Esc/n] Cancel",
        "modal.btn_confirm" => "Confirm (Enter)",
        "modal.btn_cancel" => "Cancel (Esc)",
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
        "modal.pill_unlock" => "[Enter] Unlock",
        "modal.pill_options" => "[Tab] Options",
        "modal.pill_elevate_run" => "[e] Elevate & Run",
        "modal.pill_copy_cmd" => "[y] Copy Command",
        "modal.pill_password" => "[p/Tab] Password",
        "modal.pill_close" => "[Esc] Close",
        "modal.palette_title" => "Command Palette (Ctrl+P)",
        "modal.palette_hint" => "Type to filter, [Up/Down] Select, [Enter] Run, [Esc] Close",
        "modal.help_title" => "broomie Keyboard & Mouse Guide (?)",
        "modal.help_close" => "Press [?] or [Esc] to close   [j/k] Scroll",
        "help.lines_label" => "Lines",
        "help.sec_active_tab" => "Active Tab",
        "help.sec_global" => "Global Shortcuts",
        "help.tab_dashboard" => "  j/k / Enter / s  Select quick action / Run / Quick smart scan",
        "help.tab_cleaner" => {
            "  Space / a / c/e  Toggle / Safe select / Clean / Elevate  [w] Inspector"
        }
        "help.tab_dev" => {
            "  Space / a / c/e  Toggle / Safe & Stale / Clean / Elevate  [w] Inspector"
        }
        "help.tab_disk" => {
            "  h/l  View  [b] Bars/Tree  [Enter/Bksp] Drill  [Space/c] Trash  [m] Mode  [w] Detail"
        }
        "help.tab_monitor" => {
            "  o / j/k / r / /  Sort (CPU/RAM/PID) / Scroll / Refresh / Filter  [w] HW/Net (<100w)"
        }
        "help.tab_agents" => {
            "  x/X/z/R  Graceful/Force Tree/Parent/Orphans  [h/l] Fold  [w] Inspector"
        }
        "help.tab_radar" => {
            "  n / i / u / h/l  Take Snapshot / Timer On / Timer Off / Subview  [w] Detail"
        }
        "help.tab_tools" => {
            "  h/l / Enter / W / S  Subview / Run / Sentinel / Save Config  [w] Inspector"
        }
        "help.tab_logs" => {
            "  f/h/l / y / x/r  Filter / Copy Bug Report / Clear / Reload  [w] Detail"
        }

        // Status messages
        "status.ready" => "Ready",
        "status.scanning" => "Scanning...",
        "status.cleaning" => "Cleaning...",
        "status.reaping" => "Reaping...",
        "status.uninstalling" => "Uninstalling...",
        "status.optimizing" => "Applying optimization...",
        "status.sentinel_updating" => "Updating Sentinel Watcher...",
        "status.autostart_updating" => "Updating Start with System...",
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
        // Tabs (full & compact)
        "tab.dashboard" => "Tổng quan",
        "tab.cleaner" => "Dọn rác",
        "tab.dev_caches" => "Cache Dev",
        "tab.disk" => "Ổ đĩa",
        "tab.monitor" => "Giám sát",
        "tab.agents" => "Agent AI",
        "tab.junk_radar" => "Radar Rác",
        "tab.tools" => "Công cụ",
        "tab.logs" => "Nhật ký",
        "tab.short.dashboard" => "Tổng",
        "tab.short.cleaner" => "Dọn",
        "tab.short.dev_caches" => "Dev",
        "tab.short.disk" => "Đĩa",
        "tab.short.monitor" => "Giám",
        "tab.short.agents" => "Agent",
        "tab.short.junk_radar" => "Radar",
        "tab.short.tools" => "C.Cụ",
        "tab.short.logs" => "Nhật",

        // Mini-HUD, Footer & Chrome
        "hud.cpu" => "CPU",
        "hud.ram" => "RAM",
        "hud.net" => "Mạng",
        "hud.disk_free" => "Đĩa",
        "hud.orphans" => "Agent",
        "hud.agents" => "Agent",
        "hud.clean" => "Ổn",
        "hud.health" => "Sức khỏe",
        "hud.selected" => "Đã chọn",
        "hud.mode_standalone" => "Độc lập",
        "hud.jobs" => "tác vụ",
        "hud.help_hint" => "[?] Trợ giúp  [Ctrl+P] Lệnh  [/] Lọc  [s] Quét  [c] Dọn  [q] Thoát",
        "search.clear_hint" => "[Esc] Xóa lọc",
        "toast.press_9_logs" => "Nhấn [9] mở Nhật ký",

        // Context-sensitive KeycapBar verbs
        "key.select" => "Chọn",
        "key.safe" => "An toàn",
        "key.clean" => "Dọn",
        "key.admin" => "Admin",
        "key.scan" => "Quét",
        "key.refresh" => "Làm mới",
        "key.inspector" => "Chi tiết",
        "key.master" => "Danh sách",
        "key.scroll" => "Cuộn",
        "key.filter" => "Lọc",
        "key.help" => "Trợ giúp",
        "key.palette" => "Lệnh",
        "key.kill" => "Dừng",
        "key.force_tree" => "Diệt cây",
        "key.parent" => "Cha",
        "key.orphans" => "Mồ côi",
        "key.snapshot" => "Chụp",
        "key.timer_on" => "Bật giờ",
        "key.timer_off" => "Tắt giờ",
        "key.sort" => "Sắp xếp",
        "key.trash" => "Thùng rác",
        "key.threshold" => "Ngưỡng",
        "key.open" => "Mở",
        "key.up" => "Lên",
        "key.subview" => "Mục",
        "key.toggle" => "Bật/Tắt",
        "key.change" => "Đổi",
        "key.save" => "Lưu",
        "key.theme" => "Giao diện",
        "key.lang" => "Ngôn ngữ",
        "key.icons" => "Icon",
        "key.log_filter" => "Mức",
        "key.copy_report" => "Báo lỗi",
        "key.clear" => "Xóa",
        "key.reload" => "Nạp lại",
        "key.dismiss_toast" => "Ẩn",
        "key.hygiene" => "Vệ sinh",
        "key.dupes" => "Trùng",
        "key.apply" => "Áp dụng",
        "key.copy" => "Chép",
        "key.bars_tree" => "Thanh/Cây",
        "key.media_mode" => "Media/BLAKE3",
        "key.hw_net" => "HW/Mạng",
        "key.procs" => "Tiến trình",
        "key.sentinel" => "Sentinel",

        // Dashboard
        "dash.overview" => "Tổng quan hệ thống",
        "dash.reclaimable" => "Dung lượng có thể dọn",
        "dash.telemetry" => "Thông số trực tiếp",
        "dash.agent_health" => "Tình trạng Coding Agent",
        "dash.quick_actions" => "Thao tác nhanh",
        "dash.smart_scan" => "Nhấn [s] để Quét nhanh, [2] Dọn rác, [3] Cache Dev, [6] Agent AI",
        "dash.action_smart_care" => "Smart Care 1-Click (An toàn)",
        "dash.action_quick_scan" => "Quét nhanh (Hệ thống / Trình duyệt / Ứng dụng)",
        "dash.action_dev_scan" => "Quét Dev & Dự án",
        "dash.action_disk" => "Ổ đĩa & Tệp lớn",
        "dash.action_agents" => "Kiểm tra / Dọn Agent AI",
        "dash.smart_care_label" => "Smart Care",
        "dash.smart_care_safe" => "an toàn",
        "dash.smart_care_kept" => "giữ",
        "dash.smart_care_opt" => "Tối ưu",
        "dash.smart_care_last" => "Dọn gần nhất",
        "dash.smart_care_ok" => "xong",
        "dash.total_found" => "Tổng tìm thấy",
        "dash.selected_clean" => "Đã chọn",
        "dash.active_agents" => "Agent đang chạy",
        "dash.anomalies" => "Bất thường (Zombie/Mồ côi/Quá tải)",
        "dash.locked" => "Khóa",
        "dash.profile" => "Hồ sơ",
        "dash.items" => "mục",
        "dash.toolchains" => "Công cụ",
        "dash.pkg_mgrs" => "Trình gói",
        "dash.last_clean" => "Dọn gần nhất",
        "dash.sampling" => "Đang đo...",

        // Cleaner
        "cleaner.items_title" => "Mục có thể dọn",
        "cleaner.preview_title" => "Chi tiết & Kiểm tra an toàn",
        "cleaner.no_scan" => "Chưa có kết quả quét. Nhấn [s] để quét.",
        "cleaner.no_selection" => "Chưa chọn mục nào.",
        "cleaner.risk" => "Mức rủi ro",
        "cleaner.category" => "Danh mục",
        "cleaner.elevation_required" => "Cần quyền quản trị (Khóa)",
        "cleaner.active_guard" => "Bảo vệ tiến trình đang chạy",
        "cleaner.method" => "Phương thức dọn",
        "cleaner.path" => "Đường dẫn",
        "cleaner.size" => "Kích thước",
        "cleaner.files" => "Số tệp",
        "cleaner.notes" => "Ghi chú",
        "cleaner.selected" => "Đã chọn",
        "cleaner.back_list_hint" => "[w/Esc] Về danh sách",
        "cleaner.select_hint" => "[Space] Chọn  [a] Chọn mục an toàn  [c] Dọn  [e] Nâng quyền",

        // Dev Caches
        "dev.title" => "Công cụ Dev & Thư mục dự án",
        "dev.inspector_title" => "Chi tiết Cache Dev",
        "dev.global" => "Cache công cụ toàn cục",
        "dev.projects" => "Thư mục dự án trong $HOME",
        "dev.stale" => "Cũ",
        "dev.recent" => "Gần đây",
        "dev.active" => "Đang chạy",
        "dev.idle_days" => "Số ngày rỗi",
        "dev.select_safe" => {
            "[Space] Chọn  [a] Chọn mục an toàn/cũ  [s] Quét Dev  [c] Dọn  [e] Nâng quyền"
        }

        // Disk
        "disk.tree" => "Cây dung lượng ổ đĩa (ncdu)",
        "disk.large_old" => "Tệp lớn & cũ",
        "disk.duplicates" => "Tệp trùng lặp BLAKE3 & Vệ sinh",
        "disk.empty_broken" => "Thư mục rỗng & Symlink hỏng",
        "disk.sub_tree" => "Cây",
        "disk.sub_large" => "Lớn/Cũ",
        "disk.sub_dupes" => "Trùng & Rỗng",
        "disk.root_label" => "gốc",
        "disk.parent_dir" => ".. (Thư mục cha)",
        "disk.tree_empty" => "Chưa quét cây thư mục. Nhấn [s] để phân tích.",
        "disk.large_empty" => "Chưa có tệp lớn/cũ. Nhấn [s] để quét hoặc [m] đổi ngưỡng.",
        "disk.dupes_empty" => "Chưa tìm thấy nhóm tệp trùng. Nhấn [s] để quét.",
        "disk.media_duplicates" => "Ảnh & Âm thanh trùng (Nhận diện)",
        "disk.media_dupes_empty" => "Chưa tìm thấy ảnh/âm thanh trùng. Nhấn [s]/[r] để quét.",
        "disk.media_keep_protected" => "Bản [Giữ] được bảo vệ — phải giữ lại ít nhất 1 bản",
        "disk.tree_bars_badge" => "Thanh",
        "disk.hygiene_empty" => "Không có thư mục rỗng hay symlink hỏng.",
        "disk.broken_files_empty" => "Không có thư mục rỗng, symlink hỏng, tệp lỗi hay sai đuôi.",
        "disk.broken_file_tag" => "[Lỗi tệp]",
        "disk.bad_ext_tag" => "[Sai đuôi]",
        "disk.hygiene_readonly_preview" => {
            "Tệp lỗi/sai đuôi chỉ xem trước (chỉ đọc) — hãy kiểm tra kỹ trước khi xóa thủ công"
        }
        "disk.empty_dirs_label" => "Thư mục rỗng",
        "disk.broken_links_label" => "Symlink hỏng",
        "disk.broken_files_label" => "Tệp lỗi",
        "disk.bad_exts_label" => "Sai đuôi tệp",
        "disk.name_label" => "Tên",
        "disk.col_entry" => "Mục",
        "disk.col_usage" => "Tỷ lệ",
        "disk.sel_short" => "chọn",
        "disk.cache_hits_label" => "Cache",
        "disk.hits_unit" => "khớp",
        "disk.video_skipped_no_ffmpeg" => "bỏ qua video (thiếu ffmpeg)",
        "disk.dupe_keep_one_warn" => "Phải giữ lại ít nhất 1 bản gốc trong mỗi nhóm trùng",
        "disk.dupe_keep_tag" => "[Giữ]",
        "disk.trash_safety_note" => "Chuyển an toàn vào Thùng rác (có thể khôi phục).",
        "disk.pct_parent" => "% thư mục cha",
        "disk.exact_size" => "Kích thước thực",
        "disk.age_days" => "Tuổi tệp",
        "disk.modified" => "Sửa đổi",
        "disk.kind_dir" => "Thư mục",
        "disk.kind_file" => "Tệp",
        "disk.empty_dir_tag" => "[Rỗng]",
        "disk.broken_link_tag" => "[Hỏng]",
        "disk.subview_hint" => "[h/l] Chuyển mục  [Enter] Mở sâu  [Backspace] Lên  [s] Quét đĩa",
        "disk.large_subview_hint" => {
            "[h/l] Chuyển mục | Space: Chọn | c: Thùng rác | m: Ngưỡng | s: Quét"
        }
        "disk.hidden_insights_title" => "Phát hiện dung lượng ẩn",

        // Monitor
        "monitor.cpu_cores" => "CPU tổng & từng nhân",
        "monitor.memory" => "Bộ nhớ & Swap",
        "monitor.network" => "Mạng & Đọc/Ghi đĩa",
        "monitor.temps" => "Cảm biến & Tải hệ thống",
        "monitor.processes" => "Tiến trình hàng đầu",
        "monitor.refresh_hint" => "[r] Làm mới  [o] Sắp xếp  Tự động cập nhật mỗi 2 giây",
        "monitor.bat_label" => "Pin",
        "monitor.bat_none" => "Nguồn AC / Không có pin",
        "monitor.cap_short" => "tối đa",
        "monitor.cyc_short" => "chu kỳ",
        "monitor.charging_short" => "sạc",
        "monitor.smart_label" => "SMART",
        "monitor.smart_wear" => "hao mòn",
        "monitor.smart_failing" => "Lỗi",
        "monitor.smart_unknown" => "Không rõ",
        "monitor.net_procs_title" => "Tiến trình kết nối mạng",
        "monitor.net_procs_empty" => "Chưa có kết nối mạng nào được ghi nhận.",
        "monitor.est_short" => "kết nối",
        "monitor.listen_short" => "lắng nghe",
        "monitor.hw_net_title" => "Phần cứng (Pin / S.M.A.R.T.) & Kết nối mạng",
        "monitor.hw_section" => "Sức khỏe phần cứng & Pin",
        "monitor.smart_section" => "Ổ đĩa S.M.A.R.T. & Dung lượng",
        "monitor.no_smart_disks" => "Chưa có thông số ổ đĩa S.M.A.R.T.",
        "monitor.no_battery" => "Chưa có thông số pin.",
        "monitor.disk_io" => "Dung lượng đĩa & Đọc/Ghi",
        "monitor.free_short" => "trống",
        "monitor.avail_short" => "Trống",
        "monitor.cpu_total" => "Tổng CPU",
        "monitor.load_label" => "Tải",
        "monitor.more_cores_fmt" => "nhân khác",
        "monitor.avg_short" => "TB",
        "monitor.max_short" => "tối đa",
        "monitor.no_telemetry" => "Chưa có dữ liệu tiến trình.",
        "monitor.col_process" => "Tiến trình",
        "monitor.col_disk_write" => "Ghi đĩa",
        "monitor.poh_short" => "giờ bật",
        "monitor.tbw_short" => "TB ghi",

        // Agents
        "agents.title" => "Cây tiến trình Coding Agent",
        "agents.detail" => "Chi tiết Agent đang chọn",
        "agents.actions" => {
            "[x] Dừng êm  [X] Diệt cả cây  [z] Diệt tiến trình cha Zombie  [R] Dọn tất cả mồ côi"
        }
        "agents.empty" => "Không phát hiện Coding Agent nào. Nhấn [s] để quét.",

        // Junk Radar
        "radar.writers" => "Tiến trình ghi đĩa nhiều nhất",
        "radar.growth" => "Thư mục tăng dung lượng",
        "radar.audit" => "Lịch sử dọn dẹp",
        "radar.sub_writers" => "Ghi đĩa",
        "radar.sub_growth" => "Tăng trưởng",
        "radar.sub_audit" => "Nhật ký dọn",
        "radar.inspector_title" => "Chi tiết Radar Rác",
        "radar.empty_report" => {
            "Chưa có dữ liệu Radar Rác. Nhấn [s] để làm mới hoặc [n] để chụp mốc."
        }
        "radar.empty_growth" => {
            "Chưa có ảnh chụp tăng trưởng thư mục. Nhấn [n] Chụp mốc để tạo mốc đầu."
        }
        "radar.empty_audit" => "Chưa có lịch sử dọn dẹp nào.",
        "radar.hint" => {
            "[h/l] Chuyển mục  [n] Chụp  [i] Bật hẹn giờ  [u] Tắt hẹn giờ  [s] Cập nhật"
        }
        "radar.timer_label" => "Hẹn giờ",
        "radar.total_label" => "Tổng",
        "radar.col_group" => "Nhóm",
        "radar.col_process" => "Tiến trình",
        "radar.col_written" => "Đã ghi",
        "radar.col_peak_rate" => "Tốc độ đỉnh",
        "radar.col_samples" => "Mẫu",
        "radar.col_category" => "Danh mục",
        "radar.col_delta" => "Chênh lệch",
        "radar.col_baseline" => "Mốc đầu",
        "radar.col_current" => "Hiện tại",
        "radar.col_directory" => "Thư mục",
        "radar.col_time" => "Thời gian",
        "radar.col_cleaner" => "Trình dọn",
        "radar.col_mode" => "Chế độ",
        "radar.col_outcome" => "Kết quả",
        "radar.col_size" => "Kích thước",
        "radar.col_path" => "Đường dẫn",
        "radar.field_app_group" => "Nhóm ứng dụng",
        "radar.field_total_write" => "Tổng đã ghi",
        "radar.field_window_start" => "Bắt đầu đo",
        "radar.field_generated" => "Tạo lúc",
        "radar.field_captured" => "Thời điểm đo",
        "radar.field_risk" => "Rủi ro",
        "radar.field_timestamp" => "Dấu thời gian",
        "radar.field_session" => "Phiên",
        "radar.field_full_path" => "Đường dẫn đầy đủ",
        "radar.field_error" => "Lỗi",

        // Tools
        "tools.apps" => "Ứng dụng đã cài & Dữ liệu thừa",
        "tools.startup" => "Dịch vụ khởi động cùng hệ thống",
        "tools.settings" => "Cài đặt & Tùy chọn",
        "tools.sub_apps" => "Ứng dụng",
        "tools.sub_startup" => "Khởi động",
        "tools.sub_optimize" => "Tối ưu",
        "tools.sub_settings" => "Cài đặt",
        "tools.optimize_title" => "Đề xuất Tối ưu hệ thống",
        "tools.optimize_inspector" => "Chi tiết Tối ưu hóa",
        "tools.optimize_empty" => "Chưa quét tối ưu hóa. Nhấn [s] để quét.",
        "tools.optimize_none" => "Không phát hiện vấn đề tối ưu nào — hệ thống đang ổn định.",
        "tools.optimize_no_selection" => "Chọn một đề xuất tối ưu để xem chi tiết.",
        "opt.root_cause" => "Nguyên nhân",
        "opt.evidence" => "Bằng chứng",
        "opt.why_it_matters" => "Tại sao cần xử lý",
        "opt.expected_outcome" => "Kết quả kỳ vọng",
        "opt.rollback" => "Lưu ý an toàn",
        "opt.action" => "Hành động",
        "opt.command" => "Lệnh",
        "opt.manual_steps" => "Các bước thủ công",
        "opt.docs_hint" => "Hướng dẫn",
        "opt.risk" => "Rủi ro",
        "opt.category" => "Danh mục",
        "opt.reversible" => "Hoàn tác",
        "opt.yes" => "Có",
        "opt.no" => "Không",
        "opt.advisory_note" => {
            "Chỉ là khuyến nghị — xem các bước ở trên hoặc nhấn [y] để sao chép."
        }
        "opt.apply_hint" => "Nhấn [Enter] hoặc [a] để Áp dụng (có xác nhận), [y] để Sao chép.",
        "opt.advisory_toast" => {
            "Chỉ là khuyến nghị thủ công — xem các bước trong chi tiết hoặc nhấn [y] để sao chép."
        }
        "opt.copied" => "Đã sao chép lệnh/bước tối ưu vào clipboard.",
        "opt.no_selection" => "Chưa chọn đề xuất tối ưu nào.",
        "health.label" => "Sức khỏe",
        "health.healthy" => "Tốt",
        "health.fair" => "Khá",
        "health.warning" => "Cảnh báo",
        "health.critical" => "Nguy cấp",
        "tools.remnants_title" => "Dữ liệu thừa ứng dụng",
        "tools.remnants_for_app" => "Dữ liệu thừa khớp với ứng dụng đang chọn",
        "tools.other_remnants" => "Dữ liệu thừa từ ứng dụng đã gỡ khác",
        "tools.no_matching_remnants" => "Không có dữ liệu thừa khớp với ứng dụng này.",
        "tools.remnants_enter_hint" => {
            "Nhấn [Enter] trên ứng dụng để chuyển dữ liệu thừa vào Thùng rác"
        }
        "tools.official_uninstaller_title" => "Khuyến nghị dùng trình gỡ cài đặt chính thức",
        "tools.config_refs_title" => "Liên kết cấu hình được tìm thấy",
        "tools.orphaned_title" => "Dữ liệu ứng dụng mồ côi",
        "tools.confidence_high" => "Cao",
        "tools.confidence_med" => "TB",
        "tools.confidence_low" => "Thấp",
        "tools.outdated_title" => "Gói cần cập nhật",
        "tools.outdated_update_sg" => "bản cập nhật",
        "tools.outdated_update_pl" => "bản cập nhật",
        "tools.outdated_none" => "Tất cả gói đã mới nhất",
        "tools.outdated_checked" => "Đã kiểm tra",
        "tools.more_suffix" => "mục nữa",
        "tools.sentinel_title" => "Giám sát Sentinel",
        "tools.sentinel_readonly" => "Phát hiện chỉ đọc: không bao giờ tự xóa",
        "tools.sentinel_installed" => "Đã bật (Tùy chọn)",
        "tools.sentinel_off" => "Đang tắt (Tùy chọn)",
        "tools.sentinel_watched" => "đường dẫn theo dõi",
        "tools.sentinel_events_empty" => "Chưa phát hiện sự kiện gỡ ứng dụng nào.",
        "tools.sentinel_remnants_unit" => "dữ liệu thừa",
        "tools.sentinel_toggle_hint" => "[W] Bật/Tắt Giám sát Sentinel (Tùy chọn)",
        "tools.apps_empty" => "Chưa tải danh sách ứng dụng. Nhấn [s] để quét.",
        "tools.startup_empty" => "Chưa tải mục khởi động nào. Nhấn [s] để quét.",
        "tools.col_app" => "Ứng dụng",
        "tools.col_version" => "Phiên bản",
        "tools.col_source" => "Nguồn",
        "tools.col_state" => "Trạng thái",
        "tools.col_backend" => "Nền tảng",
        "tools.col_service" => "Dịch vụ",
        "tools.col_command" => "Lệnh",
        "tools.install_path" => "Đường dẫn cài",
        "tools.days_unit" => "ngày",
        "tools.min_unit" => "phút",
        "tools.none_config" => "(trống — chỉnh trong config.toml)",
        "tools.pill_advisory" => "[Khuyến nghị]",
        "tools.pill_admin" => "[Admin]",
        "tools.pill_auto" => "[Tự động]",
        "tools.theme" => "Giao diện màu",
        "tools.lang" => "Ngôn ngữ",
        "tools.idle_days" => "Ngưỡng dự án cũ (ngày)",
        "tools.icon_set" => "Bộ biểu tượng",
        "tools.default_profile" => "Hồ sơ quét mặc định",
        "tools.runaway_cpu" => "Ngưỡng CPU Agent quá tải",
        "tools.runaway_ram" => "Ngưỡng RAM Agent quá tải",
        "tools.radar_interval" => "Chu kỳ hẹn giờ Radar Rác",
        "tools.excludes" => "Đường dẫn loại trừ",
        "tools.whitelist" => "Tên miền ngoại lệ bảo mật",
        "tools.start_with_system" => "Khởi động cùng hệ thống",
        "tools.autostart_enabled" => "Đã bật",
        "tools.autostart_disabled" => "Đang tắt",
        "tools.autostart_location_label" => "Vị trí",
        "tools.autostart_checking" => "Đang kiểm tra tự khởi động...",
        "tools.daemon_auto_start" => "Chế độ Daemon (Tự bật)",
        "tools.daemon_idle_timeout" => "Thời gian chờ Daemon",
        "tools.daemon_timeout_persistent" => "0s (Thường trực)",
        "tools.on" => "Bật",
        "tools.off" => "Tắt",
        "tools.runtime_label" => "Chế độ chạy",
        "tools.unsaved_badge" => "* Có thay đổi chưa lưu — [S] Lưu",
        "tools.unsaved_short" => "* Chưa lưu [S]",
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
        "logs.col_level" => "Mức",
        "logs.col_time" => "Giờ",
        "logs.col_source" => "Nguồn",
        "logs.col_message" => "Thông báo",
        "logs.field_host" => "Máy chủ",
        "logs.field_detail" => "Chi tiết",

        // Command Palette entries
        "palette.scan_smart" => "Chạy quét dọn rác thông minh",
        "palette.clean_selected" => "Dọn các mục đã chọn (Thùng rác)",
        "palette.select_safe" => "Chọn mục an toàn / cũ",
        "palette.tab_dashboard" => "Mở Tổng quan",
        "palette.tab_cleaner" => "Mở Dọn rác",
        "palette.tab_dev" => "Mở Cache Dev",
        "palette.tab_disk" => "Mở Phân tích ổ đĩa",
        "palette.tab_monitor" => "Mở Giám sát tài nguyên",
        "palette.tab_agents" => "Mở Quản lý Coding Agent",
        "palette.tab_radar" => "Mở Radar Rác",
        "palette.tab_tools" => "Mở Công cụ & Cài đặt",
        "palette.tab_logs" => "Mở Nhật ký lỗi & chẩn đoán",
        "palette.logs_clear" => "Xóa nhật ký lỗi",
        "palette.toasts_dismiss" => "Ẩn thông báo nổi",
        "palette.agents_reap_orphans" => "Dọn tất cả tiến trình Agent mồ côi",
        "palette.radar_snapshot" => "Chụp ảnh dung lượng thư mục Radar Rác",
        "palette.radar_timer_install" => "Cài đặt hẹn giờ nền Radar Rác",
        "palette.radar_timer_uninstall" => "Gỡ hẹn giờ nền Radar Rác",
        "palette.config_save" => "Lưu cấu hình",
        "palette.ui_theme" => "Đổi giao diện màu",
        "palette.ui_lang" => "Đổi ngôn ngữ (EN / VI)",
        "palette.ui_icons" => "Đổi bộ biểu tượng (NerdFont / Unicode / ASCII)",
        "palette.ui_focus" => "Chuyển focus Danh sách / Chi tiết",
        "palette.ui_help" => "Bật/Tắt bảng hướng dẫn",
        "palette.sentinel_toggle" => "Bật/Tắt Giám sát Sentinel (Tùy chọn)",
        "palette.autostart_toggle" => "Bật/Tắt Khởi động cùng hệ thống",

        // Help Overlay sections & lines
        "help.sec_nav" => "Điều hướng & Giao diện",
        "help.nav_tabs" => "  1 - 9            Chuyển nhanh giữa 9 tab (9: Nhật ký)",
        "help.nav_cycle" => "  Tab / Shift+Tab  Tab tiếp theo / Tab trước",
        "help.nav_move" => "  j / k / Up / Dn  Di chuyển mục chọn (hoặc cuộn Chi tiết)",
        "help.nav_subview" => "  h / l / Lt / Rt  Đổi mục con hoặc đóng/mở nhánh cây",
        "help.nav_focus" => "  w                Chuyển focus giữa Danh sách và khung Chi tiết",
        "help.nav_palette" => "  Ctrl+P           Mở Bảng lệnh nhanh",
        "help.nav_search" => "  /                Lọc nhanh ngay trong danh sách",
        "help.nav_prefs" => "  t / L / I / S    Đổi Theme / Ngôn ngữ / Icon / Lưu cấu hình",
        "help.nav_help" => "  ?                Bật/Tắt hướng dẫn",
        "help.nav_quit" => "  q / Ctrl+C       Thoát sạch sẽ (khôi phục terminal)",
        "help.sec_ops" => "Dọn dẹp, Nâng quyền, Giám sát, Radar & Agent",
        "help.ops_scan" => "  s / r            Quét / Làm mới dữ liệu tab hiện tại",
        "help.ops_select" => "  Space            Chọn/Bỏ chọn (gồm cả mục cần quyền quản trị)",
        "help.ops_safe" => "  a                Chọn các mục an toàn / cũ không cần admin",
        "help.ops_clean" => {
            "  c                Xác nhận & Dọn mục đã chọn (hỏi mật khẩu nếu cần admin)"
        }
        "help.ops_elevate" => {
            "  e / y            Mở hộp thoại nâng quyền / Sao chép lệnh nâng quyền"
        }
        "help.ops_elev_modal" => {
            "  Hộp thoại Admin  [Enter] Gửi mật khẩu  [Tab] Tùy chọn  [Ctrl+U] Xóa  [Ctrl+E] Gốc"
        }
        "help.ops_monitor" => "  Giám sát [o]     Đổi kiểu sắp xếp tiến trình (CPU / RAM / PID)",
        "help.ops_radar" => "  Radar [n/i/u]    Chụp mới / Bật hẹn giờ / Tắt hẹn giờ",
        "help.ops_agents" => {
            "  Agent [x/X/z/R]  Dừng êm / Diệt cả cây / Diệt cha Zombie / Dọn mồ côi"
        }
        "help.ops_disk" => {
            "  Ổ đĩa Cây/Trùng  [b] Thanh/Cây  [Space] Chọn  [c] Thùng rác  [m] Ngưỡng/Media"
        }
        "help.ops_logs" => {
            "  Nhật ký & Toast  [h/l/f] Lọc  [y] Chép Báo lỗi  [x] Xóa  [d] Ẩn Toast"
        }
        "help.ops_mouse" => "  Chuột            Nhấn vào tab/mục/dòng/toast và cuộn danh sách",

        // Modals
        "modal.confirm_title" => "Xác nhận thao tác",
        "modal.confirm_opt_title" => "Xác nhận Tối ưu hóa",
        "modal.confirm_smart_care_title" => "Xác nhận Smart Care (Chỉ mục an toàn)",
        "modal.confirm_hint" => "[Enter/y] Xác nhận   [Esc/n] Hủy",
        "modal.btn_confirm" => "Xác nhận (Enter)",
        "modal.btn_cancel" => "Hủy (Esc)",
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
        "modal.pill_unlock" => "[Enter] Mở khóa",
        "modal.pill_options" => "[Tab] Tùy chọn",
        "modal.pill_elevate_run" => "[e] Nâng quyền & Chạy",
        "modal.pill_copy_cmd" => "[y] Chép lệnh",
        "modal.pill_password" => "[p/Tab] Mật khẩu",
        "modal.pill_close" => "[Esc] Đóng",
        "modal.palette_title" => "Bảng lệnh nhanh (Ctrl+P)",
        "modal.palette_hint" => "Gõ để lọc, [Lên/Xuống] Chọn, [Enter] Chạy, [Esc] Đóng",
        "modal.help_title" => "Hướng dẫn phím tắt & chuột (?)",
        "modal.help_close" => "Nhấn [?] hoặc [Esc] để đóng   [j/k] Cuộn",
        "help.lines_label" => "Dòng",
        "help.sec_active_tab" => "Tab hiện tại",
        "help.sec_global" => "Phím tắt toàn cục",
        "help.tab_dashboard" => "  j/k / Enter / s  Chọn thao tác / Chạy / Quét nhanh thông minh",
        "help.tab_cleaner" => {
            "  Space / a / c/e  Chọn / Mục an toàn / Dọn / Nâng quyền  [w] Chi tiết"
        }
        "help.tab_dev" => "  Space / a / c/e  Chọn / An toàn & cũ / Dọn / Nâng quyền  [w] Chi tiết",
        "help.tab_disk" => {
            "  h/l  Mục  [b] Thanh/Cây  [Enter/Bksp] Mở  [Space/c] Thùng rác  [m] Chế độ  [w] Chi tiết"
        }
        "help.tab_monitor" => {
            "  o / j/k / r / /  Sắp xếp (CPU/RAM/PID) / Cuộn / Làm mới / Lọc  [w] HW/Mạng (<100w)"
        }
        "help.tab_agents" => "  x/X/z/R  Dừng/Diệt cây/Cha/Mồ côi  [h/l] Đóng mở  [w] Chi tiết",
        "help.tab_radar" => {
            "  n / i / u / h/l  Chụp mốc / Bật hẹn giờ / Tắt / Chuyển mục  [w] Chi tiết"
        }
        "help.tab_tools" => {
            "  h/l / Enter / W / S  Mục / Chạy / Sentinel / Lưu cấu hình  [w] Chi tiết"
        }
        "help.tab_logs" => "  f/h/l / y / x/r  Lọc / Chép báo lỗi / Xóa / Nạp lại  [w] Chi tiết",

        // Status messages
        "status.ready" => "Sẵn sàng",
        "status.scanning" => "Đang quét...",
        "status.cleaning" => "Đang dọn...",
        "status.reaping" => "Đang xử lý tiến trình...",
        "status.uninstalling" => "Đang gỡ cài đặt...",
        "status.optimizing" => "Đang áp dụng tối ưu...",
        "status.sentinel_updating" => "Đang cập nhật Giám sát Sentinel...",
        "status.autostart_updating" => "Đang cập nhật Khởi động cùng hệ thống...",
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
