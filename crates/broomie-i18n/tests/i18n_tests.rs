use std::collections::{BTreeSet, HashSet};
use std::path::Path;

use broomie_i18n::tables::lookup_plural;
use broomie_i18n::{
    ALL_KEYS, ALL_PLURAL_KEYS, Language, format_bytes, format_compact_bytes, format_date,
    format_datetime, format_datetime_secs, format_decimal, format_number, format_rate,
    format_signed_bytes, format_signed_i128_bytes, format_time, has_key, language_name,
    next_language, resolve_translation, tr, tr_args, tr_fmt, tr_pick, tr_plural, tr_plural_args,
    tr_plural_fmt,
};
use chrono::TimeZone;

#[test]
fn all_keys_are_unique_and_have_non_empty_en_and_vi_translations() {
    assert!(!ALL_KEYS.is_empty(), "ALL_KEYS must not be empty");

    let mut seen = HashSet::with_capacity(ALL_KEYS.len());
    for &key in ALL_KEYS {
        assert!(
            seen.insert(key),
            "duplicate localization key found in ALL_KEYS: {key}"
        );

        let en = tr(Language::En, key);
        assert!(
            !en.trim().is_empty(),
            "EN translation is empty for key: {key}"
        );
        if key != "monitor.smart_unknown" && key != "gui_m.cleaner.meta_unknown" {
            assert_ne!(en, "Unknown", "EN translation returned fallback for: {key}");
        }

        let vi = tr(Language::Vi, key);
        assert!(
            !vi.trim().is_empty(),
            "VI translation is empty for key: {key}"
        );
        assert_ne!(
            vi, "Unknown",
            "VI translation returned EN fallback for: {key}"
        );
        if key != "monitor.smart_unknown" && key != "gui_m.cleaner.meta_unknown" {
            assert_ne!(
                vi, "Không rõ",
                "VI translation returned fallback for: {key}"
            );
        }
    }
}

#[test]
fn language_helpers_and_unknown_fallback_work() {
    assert_eq!(next_language(Language::En), Language::Vi);
    assert_eq!(next_language(Language::Vi), Language::Ja);
    assert_eq!(next_language(Language::Ja), Language::ZhCn);
    assert_eq!(next_language(Language::ZhCn), Language::De);
    assert_eq!(next_language(Language::De), Language::Fr);
    assert_eq!(next_language(Language::Fr), Language::Es);
    assert_eq!(next_language(Language::Es), Language::En);

    assert_eq!(language_name(Language::En), "English");
    assert_eq!(language_name(Language::Vi), "Tiếng Việt");
    assert_eq!(language_name(Language::Ja), "日本語");
    assert_eq!(language_name(Language::ZhCn), "简体中文");
    assert_eq!(language_name(Language::De), "Deutsch");
    assert_eq!(language_name(Language::Fr), "Français");
    assert_eq!(language_name(Language::Es), "Español");

    // Completely unregistered keys return their language-specific unknown sentinel.
    assert_eq!(tr(Language::En, "__nonexistent_key__"), "Unknown");
    assert_eq!(tr(Language::Vi, "__nonexistent_key__"), "Không rõ");
    assert_eq!(tr(Language::Ja, "__nonexistent_key__"), "不明");
    assert_eq!(tr(Language::ZhCn, "__nonexistent_key__"), "未知");
    assert_eq!(tr(Language::De, "__nonexistent_key__"), "Unbekannt");
    assert_eq!(tr(Language::Fr, "__nonexistent_key__"), "Inconnu");
    assert_eq!(tr(Language::Es, "__nonexistent_key__"), "Desconocido");

    // Registered EN keys with missing or blank VI fall back cleanly to EN (never "Không rõ" / "Unknown").
    assert_eq!(
        resolve_translation(Language::Vi, Some("English Fallback"), None),
        "English Fallback"
    );
    assert_eq!(
        resolve_translation(Language::Vi, Some("English Fallback"), Some("")),
        "English Fallback"
    );
    assert_eq!(
        resolve_translation(Language::Vi, Some("English Fallback"), Some("   ")),
        "English Fallback"
    );
    assert_eq!(
        resolve_translation(Language::En, None, Some("Chỉ có VI")),
        "Unknown"
    );
    assert_eq!(resolve_translation(Language::Vi, None, None), "Không rõ");

    // Parametric formatting and runtime selection helpers.
    assert_eq!(
        tr_fmt(
            Language::Vi,
            "cleaner.trash_pending_notice",
            &[("size", "4.2 GB")]
        ),
        "Các mục đã chuyển vào Thùng rác vẫn chiếm 4.2 GB dung lượng cho đến khi dọn Thùng rác."
    );
    assert_eq!(
        tr_args(Language::En, "gui.apps.selected", &["3", "10"]),
        "3 / 10 selected"
    );
    assert_eq!(tr_plural_fmt(Language::En, "gui_p.items", 1, &[]), "1 item");
    assert_eq!(
        tr_plural_fmt(Language::En, "gui_p.items", 3, &[]),
        "3 items"
    );
    assert_eq!(tr_plural_fmt(Language::Vi, "gui_p.items", 3, &[]), "3 mục");
    assert_eq!(
        tr_plural_args(Language::En, "gui_p.selected_items", 2, &[]),
        "2 selected items"
    );
    assert_eq!(tr_pick(Language::Vi, "Fallback EN", ""), "Fallback EN");
    assert_eq!(
        tr_pick(Language::Vi, "Fallback EN", "Tiếng Việt"),
        "Tiếng Việt"
    );
    assert!(has_key("nav.section.overview"));
    assert!(!has_key("__nonexistent_key__"));
}

#[test]
fn v0_3_0_feature_keys_present_in_both_languages() {
    let required_keys = [
        "dedupe.action_trash",
        "dedupe.action_reflink",
        "dedupe.action_hardlink",
        "dedupe.reflink_desc",
        "dedupe.hardlink_warn",
        "dedupe.reclaimed_zero_loss",
        "cloud.title",
        "cloud.dehydrate",
        "cloud.reclaim_local",
        "cloud.empty",
        "snapshot.save",
        "snapshot.diff",
        "snapshot.export_ncdu",
        "snapshot.list",
        "snapshot.grew",
        "snapshot.shrunk",
        "snapshot.empty",
        "apps.factory_reset",
        "apps.forced_uninstall",
        "apps.sentinel_clean_leftovers",
        "privacy.domains",
        "privacy.allowlist",
        "privacy.extensions",
        "privacy.extension_high_risk",
        "privacy.suggest_logins",
        "smart.title",
        "smart.healthy",
        "smart.warning",
        "smart.failing",
        "smart.gate_blocked",
        "smart.image_first_cta",
        "smart.override_failing",
    ];

    let all: HashSet<&str> = ALL_KEYS.iter().copied().collect();
    for key in required_keys {
        assert!(all.contains(key), "missing v0.3.0 key in ALL_KEYS: {key}");
        let en = tr(Language::En, key);
        let vi = tr(Language::Vi, key);
        assert_ne!(en, "Unknown", "missing EN string for {key}");
        assert_ne!(vi, "Không rõ", "missing VI string for {key}");
        assert_ne!(vi, "Unknown", "fallback EN string in VI for {key}");
    }
}

#[test]
fn v0_4_0_feature_keys_present_in_both_languages() {
    let required_keys = [
        "ai_models.title",
        "ai_models.orphans",
        "ai_models.duplicates",
        "ai_models.dedupe_reflink",
        "ai_models.empty",
        "agent_storage.title",
        "agent_storage.vacuum_db",
        "agent_storage.clean_stale",
        "agent_storage.empty",
        "git_hygiene.title",
        "git_hygiene.orphaned_worktrees",
        "git_hygiene.dirty_guard",
        "git_hygiene.repo_bloat",
        "git_hygiene.empty",
        "dev_infra.mobile_sdk",
        "dev_infra.containers",
        "dev_infra.vm_disks",
        "dev_infra.compact_guide",
        "persistence.title",
        "persistence.hide_verified_os",
        "persistence.verified_os",
        "persistence.verified_3p",
        "persistence.unsigned",
        "persistence.invalid_sig",
        "persistence.missing",
        "persistence.vt_lookup",
        "privacy.scrub_metadata",
        "privacy.scrub_gps_found",
        "privacy.os_traces",
        "privacy.secret_audit",
        "privacy.secret_redacted_note",
        "privacy.fix_ssh_perms",
        "privacy.permissions_audit",
        "privacy.nist_ssd_note",
        "plan.title",
        "plan.verify_sha256",
        "plan.apply_dry_run",
    ];

    let all: HashSet<&str> = ALL_KEYS.iter().copied().collect();
    for key in required_keys {
        assert!(all.contains(key), "missing v0.4.0 key in ALL_KEYS: {key}");
        let en = tr(Language::En, key);
        let vi = tr(Language::Vi, key);
        assert_ne!(en, "Unknown", "missing EN string for {key}");
        assert_ne!(vi, "Không rõ", "missing VI string for {key}");
        assert_ne!(vi, "Unknown", "fallback EN string in VI for {key}");
    }
}

#[test]
fn v0_5_0_feature_keys_present_in_both_languages() {
    let required_keys = [
        "space_lens.breakdown_title",
        "space_lens.scanned",
        "space_lens.purgeable",
        "space_lens.apfs_snapshots",
        "space_lens.other_volumes",
        "space_lens.unreadable_hidden",
        "space_lens.basket_title",
        "space_lens.basket_add",
        "space_lens.basket_clear",
        "space_lens.basket_execute",
        "space_lens.basket_empty",
        "space_lens.basket_confirm_title",
        "space_lens.basket_risk_scanning",
        "space_lens.basket_risk_blocked_title",
        "space_lens.basket_risk_blocked_note",
        "space_lens.basket_risk_markers_title",
        "space_lens.basket_risk_checkbox",
        "space_lens.basket_risk_truncated",
        "space_lens.basket_badge_blocked",
        "space_lens.basket_badge_markers",
        "space_lens.basket_badge_cloud_only",
        "space_lens.basket_risk_error_wait",
        "space_lens.basket_risk_error_all_blocked",
        "space_lens.basket_risk_error_ack",
        "running_apps.modal_title",
        "running_apps.modal_desc",
        "running_apps.badge_gui_app",
        "running_apps.badge_cli",
        "running_apps.badge_build",
        "running_apps.badge_protected",
        "running_apps.badge_system",
        "running_apps.btn_quit_clean",
        "running_apps.btn_force_quit",
        "running_apps.btn_skip_clean",
        "running_apps.btn_recheck",
        "running_apps.still_running_warn",
        "running_apps.probe_error",
        "running_apps.non_terminable_hint",
        "running_apps.all_skipped_notice",
        "running_apps.checking_status",
        "running_apps.quitting_status",
        "cleaner.badge.active_pids",
        "space_lens.color_by_type",
        "space_lens.color_by_age",
        "space_lens.color_by_size",
        "upgrade.title",
        "upgrade.preview_plan",
        "upgrade.apply_ready",
        "upgrade.status_ready",
        "upgrade.status_pinned",
        "upgrade.status_cooldown",
        "upgrade.status_manual",
        "upgrade.cooldown_note",
        "upgrade.snapshot_hook",
        "upgrade.bundle_export",
        "upgrade.bundle_diff",
        "upgrade.empty",
        "recovery.ddrescue.title",
        "recovery.ddrescue.phase_copy",
        "recovery.ddrescue.phase_trim",
        "recovery.ddrescue.phase_scrape",
        "recovery.ddrescue.phase_retry",
        "recovery.ddrescue.heatmap",
        "recovery.ddrescue.mapfile",
        "recovery.partitions.title",
        "recovery.partitions.search",
        "recovery.partitions.virtual_scan",
        "recovery.partitions.read_only_guard",
        "recovery.partitions.status_existing",
        "recovery.partitions.status_deleted",
        "recovery.partitions.status_backup_gpt",
        "recovery.partitions.empty",
        "telemetry.bandwidth.title",
        "telemetry.bandwidth.zero_driver",
        "telemetry.bandwidth.cap_net_raw",
        "telemetry.bandwidth.empty",
        "telemetry.sensors.title",
        "telemetry.sensors.apple_silicon",
        "telemetry.sensors.linux_psi",
        "telemetry.sensors.gpu_vram",
        "telemetry.boot.title",
        "telemetry.boot.total",
        "telemetry.boot.slowest",
        "telemetry.boot.empty",
    ];

    let all: HashSet<&str> = ALL_KEYS.iter().copied().collect();
    for key in required_keys {
        assert!(all.contains(key), "missing v0.5.0 key in ALL_KEYS: {key}");
        let en = tr(Language::En, key);
        let vi = tr(Language::Vi, key);
        assert_ne!(en, "Unknown", "missing EN string for {key}");
        assert_ne!(vi, "Không rõ", "missing VI string for {key}");
        assert_ne!(vi, "Unknown", "fallback EN string in VI for {key}");
    }
}

#[test]
fn v0_6_0_feature_keys_present_in_both_languages() {
    let required_keys = [
        "install_trace.title",
        "install_trace.capture_before",
        "install_trace.diff_after",
        "install_trace.saved_traces",
        "install_trace.clean_traced",
        "install_trace.empty",
        "vault.title",
        "vault.subtitle",
        "vault.protect_file",
        "vault.restore",
        "vault.prune_expired",
        "vault.cow_badge",
        "vault.copy_badge",
        "vault.empty",
        "recovery.mp4_repair.title",
        "recovery.mp4_repair.reference",
        "recovery.mp4_repair.broken",
        "recovery.mp4_repair.run",
        "recovery.carver.formats_badge",
        "analytics.title",
        "analytics.total_reclaimed",
        "analytics.daily_trend",
        "analytics.by_category",
        "analytics.empty",
        "smart_care.context_deferred",
        "smart_care.defer_battery",
        "smart_care.defer_quiet_hours",
        "smart_care.defer_active_agents",
        "smart_care.low_disk_alert",
        "rules.import_cleanerml",
        "rules.community_packs",
        "rules.linter_rejected",
        "pkg_lens.title",
        "pkg_lens.packaged",
        "pkg_lens.unpackaged",
        "pkg_lens.empty",
        "agents.duplicate_mcp_storm",
        "agents.role_acp",
        "agents.role_sandbox",
        "agents.role_daemon",
        "security.agent_mcp_secret",
        "security.agent_yolo_flag",
        "security.agent_untrusted_hook",
        "security.agent_auth_perms",
    ];

    let all: HashSet<&str> = ALL_KEYS.iter().copied().collect();
    for key in required_keys {
        assert!(all.contains(key), "missing v0.6.0 key in ALL_KEYS: {key}");
        let en = tr(Language::En, key);
        let vi = tr(Language::Vi, key);
        assert_ne!(en, "Unknown", "missing EN string for {key}");
        assert_ne!(vi, "Không rõ", "missing VI string for {key}");
        assert_ne!(vi, "Unknown", "fallback EN string in VI for {key}");
    }
}

#[test]
fn gui_picker_settings_btrfs_hygiene_and_optimize_keys_present_in_both_languages() {
    let required_keys = [
        "picker.choose_file",
        "settings.default_profile",
        "gui.opt.apply_short",
        "gui.opt.confirm_command_hint",
        "gui.opt.confirm_apply",
        "hygiene.profile_daily_safe_desc",
        "hygiene.profile_weekly_dev_desc",
        "hygiene.profile_privacy_safe_desc",
        "btrfs.sparse",
        "btrfs.sparse_physical",
        "btrfs.subvolumes",
        "btrfs.root_required",
    ];

    let all: HashSet<&str> = ALL_KEYS.iter().copied().collect();
    for key in required_keys {
        assert!(all.contains(key), "missing key in ALL_KEYS: {key}");
        let en = tr(Language::En, key);
        let vi = tr(Language::Vi, key);
        assert_ne!(en, "Unknown", "missing EN string for {key}");
        assert_ne!(vi, "Không rõ", "missing VI string for {key}");
        assert_ne!(vi, "Unknown", "fallback EN string in VI for {key}");
        assert_ne!(
            en, vi,
            "expected distinct Vietnamese translation for key: {key}"
        );
    }
}

#[test]
fn update_popup_and_external_pkg_keys_present_in_both_languages() {
    let required_keys = [
        "update.method.external_pkg_manager",
        "update.popup_title",
        "update.popup_subtitle",
        "update.remind_later_btn",
        "update.skip_version_btn",
        "update.open_release_btn",
        "update.no_release_notes",
        "update.external_pkg_hint",
        "update.external_pkg_cmd_label",
        "update.external_pkg_copied",
        "update.tui_popup_actions",
        "update.tui_external_popup_actions",
        "update.version_skipped_notice",
        "settings.auto_check_updates",
        "settings.auto_check_updates_desc",
        "settings.skipped_update_version",
        "settings.clear_skipped_version_btn",
    ];

    let all: HashSet<&str> = ALL_KEYS.iter().copied().collect();
    for key in required_keys {
        assert!(all.contains(key), "missing update key in ALL_KEYS: {key}");
        let en = tr(Language::En, key);
        let vi = tr(Language::Vi, key);
        assert_ne!(en, "Unknown", "missing EN string for {key}");
        assert_ne!(vi, "Không rõ", "missing VI string for {key}");
        assert_ne!(vi, "Unknown", "fallback EN string in VI for {key}");
        assert_ne!(
            en, vi,
            "expected distinct Vietnamese translation for key: {key}"
        );
    }
}

#[test]
fn v0_10_0_five_group_sidebar_and_tui_consolidation_keys_present_in_both_languages() {
    let required_keys = [
        "nav.group.clean_storage",
        "nav.group.apps_tune",
        "nav.group.safety_recovery",
        "nav.group.monitor_ai",
        "nav.group.app_system",
        "nav.section.overview",
        "nav.section.system_privacy",
        "nav.section.dev_ai_caches",
        "nav.section.space_lens_disk",
        "nav.section.schedules",
        "nav.section.apps_uninstaller",
        "nav.section.optimize_short",
        "nav.section.recovery",
        "nav.section.system_monitor",
        "nav.section.agents",
        "nav.section.junk_radar",
        "nav.section.settings",
        "nav.section.update",
        "nav.section.about",
        "nav.section.logs",
        "ui_mode.label",
        "ui_mode.standard",
        "ui_mode.power",
        "ui_mode.standard_desc",
        "ui_mode.power_desc",
        "tab.short.apps",
        "tab.short.optimize",
        "tab.short.schedules",
        "tab.short.settings",
        "tab.short.update",
        "tab.short.about",
        "tab.short.recovery",
        "tab.logs_jobs",
        "tab.short.logs_jobs",
        "palette.tab_apps",
        "palette.tab_optimize",
        "palette.tab_recovery",
        "palette.tab_settings",
        "palette.tab_about",
        "help.tab_apps",
        "help.tab_optimize",
        "help.tab_settings",
        "help.tab_about",
        "overlay.logs_jobs.title",
        "overlay.logs_jobs.hint",
        "hud.open_logs_jobs",
        "settings.group.general_appearance",
        "settings.group.cleaning_vault",
        "settings.group.smart_care_automation",
        "settings.group.daemon_elevation_updates",
        "gui.palette.toggle_ui_mode",
        "gui.palette.sub_orphans",
        "gui.palette.sub_ai_models",
        "gui.palette.sub_agent_storage",
        "gui.palette.sub_git_hygiene",
        "gui.palette.sub_cow_vault",
        "gui.palette.sub_boot_profile",
        "gui.palette.sub_permissions",
        "gui.palette.sub_persistence",
        "gui.palette.sub_secrets",
        "gui.palette.sub_duplicates",
        "gui.palette.sub_large_old",
        "tui.palette.open_logs_jobs",
        "gui.onboarding.basket_title",
        "gui.onboarding.basket_desc",
        "gui.onboarding.vault_undo_title",
        "gui.onboarding.vault_undo_desc",
        "gui.onboarding.dev_permanent_title",
        "gui.onboarding.dev_permanent_desc",
    ];

    let all: HashSet<&str> = ALL_KEYS.iter().copied().collect();
    for key in required_keys {
        assert!(all.contains(key), "missing v0.10.0 key in ALL_KEYS: {key}");
        let en = tr(Language::En, key);
        let vi = tr(Language::Vi, key);
        assert_ne!(en, "Unknown", "missing EN string for {key}");
        assert_ne!(vi, "Không rõ", "missing VI string for {key}");
        assert_ne!(vi, "Unknown", "fallback EN string in VI for {key}");
    }
}

#[test]
fn v0_11_0_space_lens_and_parity_keys_present_in_both_languages() {
    let required_keys = [
        "cleaner.method.native_recycle_bin",
        "btrfs.compsize_ratio",
        "btrfs.compsize_title",
        "btrfs.inspect_compsize",
        "btrfs.qgroups_title",
        "countdown.cancelled",
        "countdown.flush_now",
        "countdown.undo_cancel",
        "custom_hook.completed_status",
        "custom_hook.label_placeholder",
        "custom_hook.run_btn",
        "custom_hook.save_btn",
        "custom_hook.template_placeholder",
        "custom_hook.title",
        "custom_hook.tokens_hint",
        "dedupe.action_extent",
        "dedupe.extent_desc",
        "disk.btrfs_compsize_ready",
        "disk.media_page_label",
        "disk.media_select_similars",
        "disk.media_strategy_lowest_res",
        "disk.media_strategy_newest",
        "disk.media_strategy_oldest",
        "disk.media_strategy_path_prio",
        "disk.media_strategy_smallest",
        "media_dupes.adaptive_learning_prompt",
        "media_dupes.badge_earlier_exif",
        "media_dupes.load_thumbnails",
        "media_dupes.rule_lowest_res",
        "media_dupes.rule_newest",
        "media_dupes.rule_oldest",
        "media_dupes.rule_path_prio",
        "media_dupes.rule_smallest",
        "media_dupes.save_rule_btn",
        "media_dupes.select_all_non_keep",
        "media_dupes.select_similars_label",
        "recovery.empty_trash",
        "snapshot.export_ncdu2",
        "space_lens.age_matrix_label",
        "space_lens.age_mime_title",
        "space_lens.basis_allocated",
        "space_lens.basis_apparent",
        "space_lens.clear_filters",
        "space_lens.cloud_apparent",
        "space_lens.discrepancy_badge",
        "space_lens.discrepancy_warn",
        "space_lens.ext_breakdown_title",
        "space_lens.flat_col_allocated",
        "space_lens.flat_col_apparent",
        "space_lens.flat_col_ext",
        "space_lens.flat_empty",
        "space_lens.legend_label",
        "space_lens.miller_current",
        "space_lens.miller_parent",
        "space_lens.miller_preview",
        "space_lens.mime_histogram_label",
        "space_lens.mime_histogram_title",
        "space_lens.open_privacy_settings",
        "space_lens.perm_denied_dirs",
        "space_lens.prov_clone_tip",
        "space_lens.prov_cloud_placeholder_tip",
        "space_lens.prov_denied_tip",
        "space_lens.prov_firmlink_tip",
        "space_lens.prov_hardlink_tip",
        "space_lens.prov_mount_tip",
        "space_lens.prov_sparse_tip",
        "space_lens.recent_scans",
        "space_lens.reconciled_pct",
        "space_lens.reconciler_title",
        "space_lens.reconciliation_title",
        "space_lens.reveal_app",
        "space_lens.scanned_at_hhmm",
        "space_lens.show_readonly_dmg",
        "space_lens.sort_items",
        "space_lens.sort_modified",
        "space_lens.sort_name",
        "space_lens.sort_size",
        "space_lens.sparse_clone_delta",
        "space_lens.toggle_tree",
        "space_lens.toggle_unreadable_drawer",
        "space_lens.unexplained_residual",
        "space_lens.unreadable_est",
        "space_lens.view_flat",
        "space_lens.view_miller",
        "space_lens.view_sunburst",
        "space_lens.view_tree",
        "space_lens.view_treemap",
        "space_lens.volumes_label",
        "wsl_compact.compact_btn",
        "wsl_compact.compact_docker_btn",
        "wsl_compact.compacted_vhdx",
        "wsl_compact.desc",
        "wsl_compact.title",
    ];

    let all: HashSet<&str> = ALL_KEYS.iter().copied().collect();
    for key in required_keys {
        assert!(all.contains(key), "missing v0.11.0 key in ALL_KEYS: {key}");
        let en = tr(Language::En, key);
        let vi = tr(Language::Vi, key);
        assert_ne!(en, "Unknown", "missing EN string for {key}");
        assert_ne!(vi, "Không rõ", "missing VI string for {key}");
        assert_ne!(vi, "Unknown", "fallback EN string in VI for {key}");
        assert_ne!(
            en, vi,
            "expected distinct Vietnamese translation for key: {key}"
        );
    }
}

#[test]
fn v0_12_0_command_center_and_helper_keys_present_in_both_languages() {
    let required_keys = [
        // Dashboard Agent Cost & Cache Mini-Widget & Usage/Cost Telemetry
        "agent_usage.widget_title",
        "agent_usage.widget_subtitle",
        "agent_usage.widget_rolling_5h",
        "agent_usage.widget_cache_hit",
        "agent_usage.widget_burn_rate",
        "agent_usage.widget_bloat_none",
        "agent_usage.widget_open_details",
        "agent_usage.widget_empty",
        "agent_usage.title",
        "agent_usage.scan_btn",
        "agent_usage.total_tokens",
        "agent_usage.input_tokens",
        "agent_usage.output_tokens",
        "agent_usage.cache_create_tokens",
        "agent_usage.cache_read_tokens",
        "agent_usage.estimated_usd",
        "agent_usage.cache_hit_pct",
        "agent_usage.rolling_window_title",
        "agent_usage.burn_rate_usd_hr",
        "agent_usage.burn_rate_tok_min",
        "agent_usage.eta_limit",
        "agent_usage.window_reset",
        "agent_usage.by_harness",
        "agent_usage.by_project",
        "agent_usage.by_day",
        "agent_usage.mcp_bloat_title",
        "agent_usage.mcp_bloat_desc",
        "agent_usage.empty",
        // Coding Agents Sub-tabs & Supported Agents Catalog
        "agents.tab_live_tree",
        "agents.tab_usage_cost",
        "agents.tab_mcp_security",
        "agents.tab_flight_recorder",
        "agents.tab_proposals",
        "agents.supported_catalog_btn",
        "agents.supported_catalog_title",
        "agents.supported_catalog_close",
        // MCP Security 2.0 & secret-run
        "mcp_sec.title",
        "mcp_sec.audit_btn",
        "mcp_sec.probe_live_toggle",
        "mcp_sec.rug_pull_title",
        "mcp_sec.rug_pull_badge",
        "mcp_sec.unpinned_launcher_badge",
        "mcp_sec.baseline_pinned",
        "mcp_sec.baseline_unpinned",
        "mcp_sec.pin_approve_btn",
        "mcp_sec.schema_blake3",
        "mcp_sec.entrypoint_blake3",
        "mcp_sec.lockfile_blake3",
        "mcp_sec.poisoning_title",
        "mcp_sec.unicode_bidi_badge",
        "mcp_sec.skill_scanner_title",
        "mcp_sec.prompt_injection_badge",
        "mcp_sec.toxic_matrix_title",
        "mcp_sec.toxic_untrusted_input",
        "mcp_sec.toxic_sensitive_read",
        "mcp_sec.toxic_dangerous_sink",
        "mcp_sec.toxic_alert_badge",
        "mcp_sec.keychain_migrate_btn",
        "mcp_sec.keychain_migrated_status",
        "mcp_sec.keychain_dry_run_note",
        "mcp_sec.secret_run_note",
        "mcp_sec.cel_filter_placeholder",
        "mcp_sec.verify_live_opt_in",
        "mcp_sec.empty",
        // Per-Server Turn-1 MCP Context Tax
        "mcp_tax.title",
        "mcp_tax.subtitle",
        "mcp_tax.empty",
        "mcp_tax.summary_badge",
        "mcp_tax.row_metrics",
        "mcp_tax.projected_badge",
        "mcp_tax.observed_badge",
        "mcp_tax.source_baseline",
        "mcp_tax.source_profile",
        "mcp_tax.source_heuristic",
        "cli.agents.usage_mcp_tax_header",
        // Agent Flight Recorder & Behavioral Firewall
        "flight.title",
        "flight.recorder_enabled",
        "flight.recorder_desc",
        "flight.autonomy_flags_label",
        "flight.cow_checkpoint_btn",
        "flight.cow_checkpoint_badge",
        "flight.rewind_btn",
        "flight.rewind_confirm",
        "flight.terminate_on_rewind",
        "flight.blast_radius_title",
        "flight.blast_tokens",
        "flight.blast_usd",
        "flight.blast_disk",
        "flight.blast_sockets",
        "flight.blast_files",
        "flight.status_recording",
        "flight.status_rewound",
        "flight.status_closed",
        "flight.empty",
        "firewall.title",
        "firewall.alert_badge",
        "firewall.cred_read_alert",
        "firewall.outbound_socket_alert",
        "firewall.shell_spawn_alert",
        "firewall.isolate_reap_btn",
        "firewall.isolate_reap_confirm",
        "firewall.sample_btn",
        "firewall.empty",
        // Signed Proposal Handoff
        "proposal.title",
        "proposal.uri_label",
        "proposal.create_btn",
        "proposal.verify_btn",
        "proposal.approve_apply_btn",
        "proposal.dry_run_btn",
        "proposal.mac_verified",
        "proposal.mac_unverified_readonly",
        "proposal.expired_warning",
        "proposal.tampered_warning",
        "proposal.signature_kind",
        "proposal.source_tool",
        "proposal.expires_at",
        "proposal.status_applied",
        "proposal.apply_confirm",
        "proposal.readonly_mcp_hint",
        "proposal.empty",
        // Causal Disk & Bandwidth Forensics
        "forensics.title",
        "forensics.tab_label",
        "forensics.build_btn",
        "forensics.causal_graph_title",
        "forensics.spike_timeline_title",
        "forensics.window_hours",
        "forensics.root_cause_label",
        "forensics.remediate_cache_btn",
        "forensics.remediate_orphan_btn",
        "forensics.remediate_worktree_btn",
        "forensics.remediate_confirm",
        "forensics.empty",
        // Multi-Agent Git Worktree CoW Reflink & SDK Retention
        "worktree.title",
        "worktree.reflink_badge",
        "worktree.reflink_overlay",
        "worktree.reflink_tip",
        "worktree.dedupe_btn",
        "worktree.dedupe_zero_loss",
        "worktree.dedupe_confirm",
        // Settings -> System Helper
        "helper.title",
        "helper.tab_label",
        "helper.opt_in_label",
        "helper.opt_in_desc",
        "helper.status_label",
        "helper.status_installed",
        "helper.status_not_installed",
        "helper.status_running",
        "helper.status_stopped",
        "helper.status_unavailable",
        "helper.install_btn",
        "helper.uninstall_btn",
        "helper.refresh_btn",
        "helper.dry_run_btn",
        "helper.capabilities_title",
        "helper.cap_ebpf",
        "helper.cap_locks",
        "helper.cap_priority",
        "helper.cap_sensors",
        "helper.peer_auth_label",
        "helper.peer_auth_desc",
        "helper.zero_destructive_guarantee",
        "helper.ebpf_fallback_note",
        "helper.install_confirm",
        "helper.uninstall_confirm",
    ];

    let all: HashSet<&str> = ALL_KEYS.iter().copied().collect();
    for key in required_keys {
        assert!(all.contains(key), "missing v0.12.0 key in ALL_KEYS: {key}");
        let en = tr(Language::En, key);
        let vi = tr(Language::Vi, key);
        assert_ne!(en, "Unknown", "missing EN string for {key}");
        assert_ne!(vi, "Không rõ", "missing VI string for {key}");
        assert_ne!(vi, "Unknown", "fallback EN string in VI for {key}");
        assert_ne!(
            en, vi,
            "expected distinct Vietnamese translation for key: {key}"
        );
    }
}

fn extract_placeholders(template: &str) -> Vec<&str> {
    let mut placeholders = Vec::new();
    let mut rest = template;
    while let Some(start) = rest.find('{') {
        let after_open = &rest[start + 1..];
        if let Some(end) = after_open.find('}') {
            placeholders.push(&after_open[..end]);
            rest = &after_open[end + 1..];
        } else {
            break;
        }
    }
    placeholders.sort_unstable();
    placeholders
}

#[test]
fn v0_13_0_keys_present_in_both_languages() {
    let required_keys = [
        // Helper extensions
        // Ambient Tray Live Popover & Floating Mini-Widget
        "tray.popover.title",
        "tray.popover.cpu",
        "tray.popover.ram",
        "tray.popover.net",
        "tray.popover.temp",
        "tray.popover.fan",
        "tray.popover.health_score",
        "tray.popover.agent_5h_cost",
        "tray.popover.top_hogs",
        "tray.popover.top_hogs_empty",
        "tray.popover.kill_btn",
        "tray.popover.safe_renice_btn",
        "tray.popover.smart_care_btn",
        "tray.popover.floating_toggle",
        "tray.popover.screen_clean_btn",
        "tray.popover.open_main_btn",
        "tray.floating.title",
        "tray.floating.click_hint",
        "tray.floating.strip_fmt",
        // 15s Screen Cleaning Mode
        "screen_clean.title",
        "screen_clean.countdown",
        "screen_clean.locked_notice",
        "screen_clean.cancel_hint",
        "screen_clean.unlock_progress",
        "screen_clean.completed",
        "screen_clean.cancelled",
        // Trigger Rules Engine
        "triggers.title",
        "triggers.tab_label",
        "triggers.subtitle",
        "triggers.rule_name",
        "triggers.metric_cpu_percent",
        "triggers.metric_ram_percent",
        "triggers.metric_swap_percent",
        "triggers.metric_disk_free_gib",
        "triggers.metric_nvme_temp_c",
        "triggers.comparator_gt",
        "triggers.comparator_gte",
        "triggers.comparator_lt",
        "triggers.comparator_lte",
        "triggers.threshold_label",
        "triggers.sustained_secs",
        "triggers.cooldown_secs",
        "triggers.action_os_notification",
        "triggers.action_dry_run_clean",
        "triggers.action_probalance_restrain",
        "triggers.action_hook",
        "triggers.action_target",
        "triggers.hook_allowlist_note",
        "triggers.add_btn",
        "triggers.save_btn",
        "triggers.delete_btn",
        "triggers.enable_toggle",
        "triggers.evaluate_btn",
        "triggers.alert_banner",
        "triggers.empty",
        // File Locksmith
        "locks.title",
        "locks.subtitle",
        "locks.path_placeholder",
        "locks.inspect_btn",
        "locks.badge_helper",
        "locks.badge_userspace",
        "locks.partial_permission_warn",
        "locks.modal_title",
        "locks.modal_confirm_btn",
        "locks.modal_skip_btn",
        "locks.no_locks_found",
        "locks.retrying_status",
        // App Aggregation & NPU Telemetry
        "app_group.view_processes",
        "app_group.view_apps",
        "app_group.toggle_bg_services",
        "app_group.badge_app",
        "app_group.badge_bg_service",
        "app_group.badge_cpu",
        "app_group.badge_ram",
        "app_group.action_explain",
        "app_group.action_locks",
        "app_group.action_renice",
        "app_group.empty",
        "npu.title",
        "npu.vendor",
        "npu.model",
        "npu.driver",
        "npu.utilization",
        "npu.power",
        "npu.memory",
        "npu.unavailable",
        // Network Time Machine, Anomaly Alerts & Bounded PCAP
        "net_tm.title",
        "net_tm.subtitle",
        "net_tm.window_24h",
        "net_tm.window_7d",
        "net_tm.window_30d",
        "net_tm.scrub_label",
        "net_tm.by_country",
        "net_tm.by_asn",
        "net_tm.by_service",
        "net_tm.top_apps",
        "net_tm.filter_process",
        "net_tm.filter_country",
        "net_tm.total_traffic",
        "net_tm.empty",
        "anomalies.title",
        "anomalies.first_seen_binary",
        "anomalies.evil_twin",
        "anomalies.new_lan_device",
        "anomalies.silent_mode_toggle",
        "anomalies.silent_mode_desc",
        "anomalies.suppressed_badge",
        "anomalies.scan_btn",
        "anomalies.empty",
        "pcap.title",
        "pcap.export_btn",
        "pcap.inspect_btn",
        "pcap.max_bounds_note",
        "pcap.empty",
        // Winapp2.ini Transpiler
        "winapp2.title",
        "winapp2.import_btn",
        "winapp2.sha256_label",
        "winapp2.sha256_verified",
        "winapp2.preview_title",
        "winapp2.warnings_label",
        // Uninstaller 2.0 (BCU 4-Tier, Batch Queue, Hunter Mode)
        "uninstaller.bcu_definite",
        "uninstaller.bcu_high",
        "uninstaller.bcu_medium",
        "uninstaller.bcu_low",
        "uninstaller.bcu_counts",
        "uninstaller.batch_title",
        "uninstaller.batch_add_btn",
        "uninstaller.batch_run_btn",
        "uninstaller.batch_clear_btn",
        "uninstaller.batch_dry_run_btn",
        "uninstaller.batch_sequential_note",
        "uninstaller.batch_status_pending",
        "uninstaller.batch_status_running",
        "uninstaller.batch_status_succeeded",
        "uninstaller.batch_status_failed",
        "uninstaller.batch_status_manual",
        "uninstaller.hunter_btn",
        "uninstaller.hunter_result",
        "uninstaller.hunter_unavailable",
        // Plain-English Explainer
        "explainer.title",
        "explainer.purpose_label",
        "explainer.safety_tip_label",
        "explainer.offline_badge",
        "explainer.ai_opt_in_badge",
        "explainer.ai_opt_in_notice",
        "explainer.explain_btn",
        "explainer.loading",
        "explainer.unavailable",
        // Cleaner Extensions
        "cleaner.undo_bar_title",
        "cleaner.undo_restore_btn",
        "cleaner.dry_run_diff_title",
        "cleaner.dry_run_diff_empty",
        "cleaner.emit_script_btn",
        "cleaner.emit_script_done",
        "cleaner.wipe_free_title",
        "cleaner.wipe_free_desc",
        "cleaner.wipe_free_ssd_warning",
        "cleaner.wipe_free_confirm",
        "cleaner.wipe_free_done",
        "cleaner.wipe_free_cancelled",
        // Hygiene Pack & Local PUP Scanner
        "hygiene.sanitizer_title",
        "hygiene.sanitizer_preview_btn",
        "hygiene.sanitizer_apply_btn",
        "hygiene.sanitizer_collision_note",
        "hygiene.sanitizer_empty",
        "hygiene.video_scan_btn",
        "hygiene.video_ffprobe_unavailable",
        "hygiene.video_empty",
        "hygiene.elf_empty",
        "pup.title",
        "pup.scan_btn",
        "pup.ondemand_note",
        "pup.quarantine_btn",
        "pup.empty",
        // Encrypted Quarantine Vault
        "quarantine.title",
        "quarantine.tab_label",
        "quarantine.subtitle",
        "quarantine.quarantine_btn",
        "quarantine.quarantine_confirm",
        "quarantine.restore_btn",
        "quarantine.restore_confirm",
        "quarantine.purge_btn",
        "quarantine.purge_confirm",
        "quarantine.blake3_verified",
        "quarantine.aead_badge",
        "quarantine.status_quarantined",
        "quarantine.status_restored",
        "quarantine.status_purged",
        "quarantine.empty",
        // Settings -> Datasets
        "datasets.tab_label",
        "datasets.title",
        "datasets.subtitle",
        "datasets.zero_startup_network_note",
        "datasets.local_path_label",
        "datasets.download_url_label",
        "datasets.sha256_pin_label",
        "datasets.install_btn",
        "datasets.refresh_btn",
        "datasets.status_embedded",
        "datasets.status_installed",
        "datasets.status_not_installed",
        "datasets.verified_badge",
        "datasets.pack_winapp2",
        "datasets.pack_geoip_mmdb",
        "datasets.pack_services_ports",
        "datasets.pack_app_blueprints",
        "datasets.pack_explainer_db",
        "datasets.pack_pup_signatures",
        // Reversible App Sleep & ProBalance-Lite
        "sleep.title",
        "sleep.sleep_btn",
        "sleep.wake_btn",
        "sleep.ram_reclaimed",
        "sleep.status_sleeping",
        "sleep.status_awake",
        "sleep.empty",
        "probalance.title",
        "probalance.toggle_label",
        "probalance.desc",
        "probalance.threshold_label",
        "probalance.sustained_label",
        "probalance.target_nice_label",
        "probalance.fg_pressure_label",
        "probalance.run_pass_btn",
        "probalance.status_off",
        "probalance.safety_note",
        // Upgrade Semver Buckets
        "upgrade.bucket_patch",
        "upgrade.bucket_minor",
        "upgrade.bucket_major",
        "upgrade.bucket_unknown",
        // Pagination
        // TUI Monitor Presets & :port Filter
        "monitor.preset_mode_banner",
        "monitor.preset_hint",
        "monitor.preset_applied",
        "monitor.port_filter_hint",
    ];

    let all: HashSet<&str> = ALL_KEYS.iter().copied().collect();
    for key in required_keys {
        assert!(all.contains(key), "missing v0.13.0 key in ALL_KEYS: {key}");
        let en = tr(Language::En, key);
        let vi = tr(Language::Vi, key);
        assert!(!en.trim().is_empty(), "empty EN string for {key}");
        assert!(!vi.trim().is_empty(), "empty VI string for {key}");
        assert_ne!(en, "Unknown", "missing EN string for {key}");
        assert_ne!(vi, "Không rõ", "missing VI string for {key}");
        assert_ne!(vi, "Unknown", "fallback EN string in VI for {key}");
        assert_ne!(
            en, vi,
            "expected distinct Vietnamese translation for key: {key}"
        );
        assert_eq!(
            extract_placeholders(en),
            extract_placeholders(vi),
            "mismatched placeholders between EN and VI for key: {key}"
        );
    }
}

#[test]
fn v0_14_0_keys_present_in_both_languages() {
    let required_keys = [
        // Stage A: ddrescue -m, --fill-mode, thermal pause & corruption impact
        "ddrescue.domain_map_toggle",
        "ddrescue.allocated_only",
        "ddrescue.domain_map_path",
        "ddrescue.fill_mode_label",
        "ddrescue.fill_mode_btn",
        "ddrescue.thermal_pause_label",
        "ddrescue.thermal_paused_banner",
        "ddrescue.corruption_impact_btn",
        "ddrescue.corruption_pct",
        // Stage A: Streaming interleaved A/V untrunc
        "untrunc.strategy_label",
        "untrunc.strategy_strict",
        "untrunc.strategy_interleaved",
        "untrunc.strategy_headerless",
        "untrunc.repair_btn",
        "untrunc.drift_compensated",
        "untrunc.streams_summary",
        // Stage A: MACB timeline & unallocated keyword/regex search
        "forensics.macb_title",
        "forensics.macb_export_csv",
        "forensics.macb_cluster",
        "forensics.macb_empty",
        "forensics.keyword_title",
        "forensics.keyword_input",
        "forensics.keyword_regex",
        "forensics.keyword_search_btn",
        "forensics.keyword_empty",
        // Stage A: NSRL Bloom Filter & Datasets
        "nsrl.skip_toggle",
        "datasets.nsrl_pack_name",
        // Stage A: Snapper diff & rollback
        "snapper.title",
        "snapper.config_label",
        "snapper.pre_id_label",
        "snapper.post_id_label",
        "snapper.diff_btn",
        "snapper.rollback_btn",
        "snapper.rollback_confirm",
        "snapper.created",
        "snapper.deleted",
        "snapper.modified",
        "snapper.dry_run_preview",
        "snapper.empty",
        // Stage A: External TOML carving rules
        "carver_rules.external_rules_loaded",
        "carver_rules.reload_btn",
        // Stage A: DriveDx SMART storytelling, TRIM/bench, RMA bundle & Emergency Evacuation
        "smart_story.title",
        "smart_story.lifetime_left",
        "smart_story.trim_check_btn",
        "smart_story.trim_supported",
        "smart_story.trim_unsupported",
        "smart_story.bench_blocked_failing",
        "rma.export_btn",
        "rma.export_done",
        "evac.wizard_title",
        "evac.alert_banner",
        "evac.scan_btn",
        "evac.run_btn",
        "evac.dest_label",
        "evac.tier_keys",
        "evac.tier_docs",
        "evac.tier_img",
        "evac.empty",
        // Stage B: Filesystem metadata & In-RAM volume unlock
        "unlock.title",
        "unlock.passphrase_label",
        "unlock.unlock_btn",
        "unlock.close_btn",
        "unlock.in_ram_badge",
        "unlock.zero_disk_note",
        "unlock.unlocked_status",
        "unlock.luks2",
        "unlock.bitlocker",
        "unlock.filevault",
        // Stage C: Reference-free ACR video stitcher & Virtual Software RAID/NAS
        "acr.title",
        "acr.stitch_btn",
        "acr.include_lrv",
        "acr.empty",
        "raid.title",
        "raid.level",
        "raid.chunk_size_label",
        "raid.members",
        "raid.missing_slot",
        "raid.assemble_btn",
        "raid.scan_btn",
        "raid.degraded_badge",
        "raid.empty",
        // Homelab Extensions: Remote SSH, Cascading Upgrade, Prometheus, ECMP, Bluetooth & Energy
        "homelab.ssh_analyze_title",
        "homelab.ssh_uri_placeholder",
        "homelab.ssh_scan_btn",
        "homelab.ssh_readonly_note",
        "homelab.remote_upgrade_title",
        "homelab.remote_hosts_placeholder",
        "homelab.remote_upgrade_dry",
        "homelab.remote_upgrade_apply",
        "homelab.remote_empty",
        "prometheus.title",
        "prometheus.bind_label",
        "prometheus.opt_in_note",
        "prometheus.preview_btn",
        "ecmp.title",
        "ecmp.target",
        "ecmp.run_btn",
        "ecmp.empty",
        "bluetooth.batteries_title",
        "bluetooth.empty",
        "energy.title",
        "energy.score",
        "energy.wakeups",
    ];

    let all: HashSet<&str> = ALL_KEYS.iter().copied().collect();
    for key in required_keys {
        assert!(all.contains(key), "missing v0.14.0 key in ALL_KEYS: {key}");
        let en = tr(Language::En, key);
        let vi = tr(Language::Vi, key);
        assert!(!en.trim().is_empty(), "empty EN string for {key}");
        assert!(!vi.trim().is_empty(), "empty VI string for {key}");
        assert_ne!(en, "Unknown", "missing EN string for {key}");
        assert_ne!(vi, "Không rõ", "missing VI string for {key}");
        assert_ne!(vi, "Unknown", "fallback EN string in VI for {key}");
        assert_ne!(
            en, vi,
            "expected distinct Vietnamese translation for key: {key}"
        );
        assert_eq!(
            extract_placeholders(en),
            extract_placeholders(vi),
            "mismatched placeholders between EN and VI for key: {key}"
        );
    }
}

#[test]
fn v1_0_1_sync_and_parity_keys_present_in_both_languages() {
    let required_keys = [
        // Auto-update polish (QW-1 / QW-2 / QW-3)
        "update.apply_confirm_title",
        "update.progress_title",
        "update.applied_title",
        "update.confirm_transition",
        "update.applied_restart",
        "update.sha256_verified_note",
        "update.applying",
        "tasks.update_downloading",
        "tasks.update_stage",
        "update.ready_banner",
        "update.restart_now_btn",
        "tray.update_available",
        "tray.restart_to_update",
        // macOS code-signing & stale-TCC guidance
        "permissions.signing_title",
        "permissions.signing_stable_dev_id",
        "permissions.signing_stable_local",
        "permissions.signing_adhoc_warn",
        "permissions.signing_stabilize_btn",
        "permissions.signing_stabilizing",
        "permissions.signing_stabilized_ok",
        "permissions.stale_tcc_hint",
        "update.tcc_preserved_note",
        "update.tcc_regrant_once_note",
        // Standard vs Power mode
        "ui_mode.header_badge_power",
        "ui_mode.toast_power_title",
        "ui_mode.toast_power_detail",
        "ui_mode.toast_standard_title",
        "ui_mode.toast_standard_detail",
        "ui_mode.toast_standard_bounced_detail",
        "ui_mode.toast_auto_promoted_detail",
        "ui_mode.settings_summary_standard",
        "ui_mode.settings_summary_power",
        "ui_mode.power_workbench_title",
        "recovery.unlock_power_btn",
        // Large & Old Files UX upgrade
        "gui.disk.cat_archives",
        "gui.disk.cat_videos",
        "gui.disk.cat_disk_images",
        "gui.disk.cat_vms",
        "gui.disk.cat_models_data",
        "gui.disk.cat_other",
        "gui.disk.large_search_placeholder",
        "gui.disk.include_cloud_placeholders",
        "gui.disk.cloud_hidden_pill",
        "gui.disk.cloud_only_local_zero",
        "gui.disk.cloud_size_suffix",
        "gui.disk.cloud_selected_pill",
        "gui.disk.select_visible",
        "gui.disk.deselect_visible",
        "gui.disk.select_older_1y",
        "gui.disk.clear_selection",
        "gui.disk.toggle_histogram_hide",
        "gui.disk.toggle_histogram_show",
        "gui.disk.col_name_path",
        "gui.disk.col_modified",
        "gui.disk.col_actions",
        "gui.disk.quick_look",
        "gui.disk.quick_look_cloud_disabled",
        "gui.disk.clean_single_file",
        "gui.disk.protected_badge",
        "gui.disk.file_details",
        "gui.disk.large_confirm_title",
        "gui.disk.cta_trash_n",
        "gui.disk.cta_dry_run_n",
        "gui.disk.cta_perm_n",
        "gui.disk.cta_shred_n",
        // TUI parity sync (Waves 1, 2 & 3)
        "tui.ui_mode.badge_std",
        "tui.ui_mode.badge_pwr",
        "recovery.unlock_power_btn",
        "tui.recovery.virtual_tree_badge",
        "tui.recovery.flat_list_badge",
        "tui.update.restart_pill",
        "tui.update.packaging_label",
        "tui.update.auto_detected_asset",
        "tui.update.confirm_upgrade_msg",
        "tui.undo.quick_bar",
        "tui.disk.volume_label",
        "tui.disk.open_fda_hint",
        "tui.disk.age_matrix_title",
        "tui.disk.hooks_empty_hint",
        "tui.blocker.modal_title",
        "tui.blocker.hint_bar",
        "tui.media.acoustic_badge",
        "tui.media.select_non_keep",
        "tui.winapp2.confirm_apply_title",
        "tui.privacy.sanitize_confirm_title",
        "tui.settings.custom_hooks",
        "tui.settings.ddrescue_thermal",
        "tui.settings.datasets",
        "tui.settings.prometheus_bind",
        "tui.settings.flight_recorder",
        "tui.settings.mcp_firewall",
        "tui.settings.explainer_ai",
    ];

    let all: HashSet<&str> = ALL_KEYS.iter().copied().collect();
    for key in required_keys {
        assert!(all.contains(key), "missing v1.0.1 key in ALL_KEYS: {key}");
        let en = tr(Language::En, key);
        let vi = tr(Language::Vi, key);
        assert!(!en.trim().is_empty(), "empty EN string for {key}");
        assert!(!vi.trim().is_empty(), "empty VI string for {key}");
        assert_ne!(en, "Unknown", "missing EN string for {key}");
        assert_ne!(vi, "Không rõ", "missing VI string for {key}");
        assert_ne!(vi, "Unknown", "fallback EN string in VI for {key}");
        assert_ne!(
            en, vi,
            "expected distinct Vietnamese translation for key: {key}"
        );
        assert_eq!(
            extract_placeholders(en),
            extract_placeholders(vi),
            "mismatched placeholders between EN and VI for key: {key}"
        );
    }

    for &key in ALL_KEYS {
        if key.starts_with("update.") || key.starts_with("tasks.update_") {
            for lang in [Language::En, Language::Vi] {
                let text = tr(lang, key).to_lowercase();
                assert!(
                    !text.contains("self-update")
                        && !text.contains("self-updating")
                        && !text.contains("tự cập nhật"),
                    "found forbidden self-update wording in {key} ({lang:?}): {text}"
                );
            }
        }
    }
}

#[test]
fn diagnostic_tracing_logs_keys_present_with_placeholder_parity() {
    let required_keys = [
        "logs.field_category",
        "logs.field_error_code",
        "logs.field_os_errno",
        "logs.field_callsite",
        "logs.field_thread",
        "logs.field_spans",
        "logs.field_session_ver",
        "logs.field_occurrences",
        "logs.occurrences_range",
        "logs.copy_all_btn",
        "logs.save_report_btn",
        "logs.saved_report_toast",
        "logs.copied_all_toast",
        "logs.cat.general",
        "logs.cat.ipc",
        "logs.cat.fs_walk",
        "logs.cat.tcc_permission",
        "logs.cat.cloud_placeholder",
        "logs.cat.update",
        "logs.cat.database",
        "logs.cat.cleaner",
        "logs.cat.recovery",
        "logs.cat.daemon",
        "logs.cat.elevation",
        "logs.cat.security",
    ];

    let all: HashSet<&str> = ALL_KEYS.iter().copied().collect();
    for key in required_keys {
        assert!(all.contains(key), "missing logs key in ALL_KEYS: {key}");
        let en = tr(Language::En, key);
        let vi = tr(Language::Vi, key);
        assert!(!en.trim().is_empty(), "empty EN string for {key}");
        assert!(!vi.trim().is_empty(), "empty VI string for {key}");
        assert_ne!(en, "Unknown", "missing EN string for {key}");
        assert_ne!(vi, "Không rõ", "missing VI string for {key}");
        assert_ne!(vi, "Unknown", "fallback EN string in VI for {key}");
        if !matches!(key, "logs.cat.ipc" | "logs.cat.daemon") {
            assert_ne!(
                en, vi,
                "expected distinct Vietnamese translation for key: {key}"
            );
        }
        assert_eq!(
            extract_placeholders(en),
            extract_placeholders(vi),
            "mismatched placeholders between EN and VI for key: {key}"
        );
    }

    assert_eq!(
        tr_fmt(
            Language::En,
            "logs.occurrences_range",
            &[
                ("count", "3"),
                ("first", "11:05:10Z"),
                ("last", "11:05:14Z")
            ]
        ),
        "3x (11:05:10Z — 11:05:14Z)"
    );
    assert_eq!(
        tr_fmt(
            Language::Vi,
            "logs.occurrences_range",
            &[
                ("count", "3"),
                ("first", "11:05:10Z"),
                ("last", "11:05:14Z")
            ]
        ),
        "3 lần (11:05:10Z — 11:05:14Z)"
    );
    assert_eq!(
        tr_fmt(Language::En, "logs.copy_all_btn", &[("count", "12")]),
        "Copy All (12)"
    );
    assert_eq!(
        tr_fmt(Language::Vi, "logs.copy_all_btn", &[("count", "12")]),
        "Chép tất cả (12)"
    );
    assert_eq!(
        tr_fmt(
            Language::En,
            "logs.saved_report_toast",
            &[("path", "/tmp/report.md")]
        ),
        "Diagnostic report saved to /tmp/report.md"
    );
    assert_eq!(
        tr_fmt(
            Language::Vi,
            "logs.saved_report_toast",
            &[("path", "/tmp/report.md")]
        ),
        "Đã lưu báo cáo chẩn đoán tại /tmp/report.md"
    );
    assert_eq!(
        tr_fmt(Language::En, "logs.copied_all_toast", &[("count", "5")]),
        "Copied 5 redacted diagnostic entries"
    );
    assert_eq!(
        tr_fmt(Language::Vi, "logs.copied_all_toast", &[("count", "5")]),
        "Đã sao chép 5 mục nhật ký đã ẩn dữ liệu nhạy cảm"
    );
}

#[test]
fn gui_filter_bar_keys_present_with_en_vi_and_placeholder_parity() {
    let required_keys = [
        "gui.filter.button",
        "gui.filter.title",
        "gui.filter.reset_all",
        "gui.filter.done",
        "gui.filter.more_tools",
        "gui.filter.power_tools",
        "gui.filter.sort_direction_asc",
        "gui.filter.sort_direction_desc",
        "gui.filter.group_by",
        "gui.filter.ecosystem",
        "gui.filter.source",
        "gui.filter.provider",
        "gui.filter.browser",
        "gui.filter.risk_level",
        "gui.filter.privileges",
        "gui.filter.items_count",
        "gui.filter.items_filtered",
        "gui.filter.select_safe_short",
        "gui.filter.select_safe_stale_short",
        "gui.filter.select_high_conf_short",
        "gui.filter.clear_short",
        "gui.filter.undo_sessions",
    ];

    let all: HashSet<&str> = ALL_KEYS.iter().copied().collect();
    for key in required_keys {
        assert!(all.contains(key), "missing filter key in ALL_KEYS: {key}");
        let en = tr(Language::En, key);
        let vi = tr(Language::Vi, key);
        assert!(!en.trim().is_empty(), "empty EN string for {key}");
        assert!(!vi.trim().is_empty(), "empty VI string for {key}");
        assert_ne!(en, "Unknown", "missing EN string for {key}");
        assert_ne!(vi, "Không rõ", "missing VI string for {key}");
        assert_ne!(vi, "Unknown", "fallback EN string in VI for {key}");
        if key != "gui.filter.items_filtered" {
            assert_ne!(
                en, vi,
                "expected distinct Vietnamese translation for key: {key}"
            );
        }
        assert_eq!(
            extract_placeholders(en),
            extract_placeholders(vi),
            "mismatched placeholders between EN and VI for key: {key}"
        );
    }

    assert_eq!(
        tr_fmt(Language::En, "gui.filter.items_count", &[("count", "40")]),
        "40 items"
    );
    assert_eq!(
        tr_fmt(Language::Vi, "gui.filter.items_count", &[("count", "40")]),
        "40 mục"
    );
    assert_eq!(
        tr_fmt(
            Language::En,
            "gui.filter.items_filtered",
            &[("shown", "14"), ("total", "40")]
        ),
        "14 / 40"
    );
    assert_eq!(
        tr_fmt(
            Language::Vi,
            "gui.filter.items_filtered",
            &[("shown", "14"), ("total", "40")]
        ),
        "14 / 40"
    );
    assert_eq!(
        tr_fmt(Language::Vi, "gui.filter.undo_sessions", &[("count", "2")]),
        "Hoàn tác Thùng rác (2)"
    );
}

fn scan_rust_string_literals(src: &str) -> HashSet<String> {
    let mut literals = HashSet::new();
    let bytes = src.as_bytes();
    let n = bytes.len();
    let mut i = 0usize;
    while i < n {
        let c = bytes[i];
        if c == b'/' && i + 1 < n && bytes[i + 1] == b'/' {
            while i < n && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if c == b'/' && i + 1 < n && bytes[i + 1] == b'*' {
            let mut depth = 1usize;
            i += 2;
            while i < n && depth > 0 {
                if i + 1 < n && bytes[i] == b'/' && bytes[i + 1] == b'*' {
                    depth += 1;
                    i += 2;
                } else if i + 1 < n && bytes[i] == b'*' && bytes[i + 1] == b'/' {
                    depth -= 1;
                    i += 2;
                } else {
                    i += 1;
                }
            }
            continue;
        }
        let prev_ident = i > 0 && (bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_');
        if !prev_ident
            && (c == b'r' || ((c == b'b' || c == b'c') && i + 1 < n && bytes[i + 1] == b'r'))
        {
            let mut j = i + if c == b'r' { 1 } else { 2 };
            let mut hashes = 0usize;
            while j < n && bytes[j] == b'#' {
                hashes += 1;
                j += 1;
            }
            if j < n && bytes[j] == b'"' {
                let start = j + 1;
                let end_pat = format!("\"{}", "#".repeat(hashes));
                if let Some(rel_end) = src[start..].find(&end_pat) {
                    literals.insert(src[start..start + rel_end].to_string());
                    i = start + rel_end + end_pat.len();
                    continue;
                }
            }
        }
        if !prev_ident
            && (c == b'"' || ((c == b'b' || c == b'c') && i + 1 < n && bytes[i + 1] == b'"'))
        {
            let q = i + usize::from(c != b'"');
            let start = q + 1;
            let mut j = start;
            while j < n {
                if bytes[j] == b'\\' {
                    j += 2;
                } else if bytes[j] == b'"' {
                    break;
                } else {
                    j += 1;
                }
            }
            if j <= n {
                literals.insert(src[start..j].to_string());
            }
            i = j + 1;
            continue;
        }
        if c == b'\'' || (!prev_ident && c == b'b' && i + 1 < n && bytes[i + 1] == b'\'') {
            let q = i + usize::from(c == b'b');
            if q + 1 < n {
                if bytes[q + 1] == b'\\' {
                    let mut k = q + 3;
                    while k < n && bytes[k] != b'\'' {
                        k += 1;
                    }
                    i = k + 1;
                    continue;
                } else if q + 2 < n && bytes[q + 2] == b'\'' {
                    i = q + 3;
                    continue;
                }
            }
        }
        i += 1;
    }
    literals
}

fn collect_rs_string_literals_excluding_tables(
    dir: &Path,
    tables_dir: &Path,
    literals: &mut HashSet<String>,
) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path == tables_dir {
            continue;
        }
        if path.is_dir() {
            collect_rs_string_literals_excluding_tables(&path, tables_dir, literals);
            continue;
        }
        if path.extension().and_then(|e| e.to_str()) == Some("rs")
            && let Ok(content) = std::fs::read_to_string(&path)
        {
            literals.extend(scan_rust_string_literals(&content));
        }
    }
}

fn collect_rs_tr_pick_hits(dir: &Path, workspace_root: &Path, hits: &mut Vec<String>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            collect_rs_tr_pick_hits(&path, workspace_root, hits);
            continue;
        }
        if path.extension().and_then(|e| e.to_str()) != Some("rs") {
            continue;
        }
        let Ok(content) = std::fs::read_to_string(&path) else {
            continue;
        };
        let rel = path
            .strip_prefix(workspace_root)
            .unwrap_or(&path)
            .display()
            .to_string();
        for (idx, line) in content.lines().enumerate() {
            if line.contains("tr_pick") {
                hits.push(format!("{rel}:{}: {}", idx + 1, line.trim()));
            }
        }
    }
}

/// Scans `crates/broomie-gui/src` and `crates/broomie-tui/src` (outside `#[cfg(test)]` and
/// `tests.rs`) for remaining inline `Language::En =>` / `Language::Vi =>` translation arms.
fn find_inline_language_branches(workspace_root: &Path) -> Vec<String> {
    let mut hits = Vec::new();
    let targets = [
        workspace_root.join("crates/broomie-gui/src"),
        workspace_root.join("crates/broomie-tui/src"),
    ];
    for dir in targets {
        collect_rs_inline_branches(&dir, workspace_root, &mut hits);
    }
    hits
}

fn collect_rs_inline_branches(dir: &Path, workspace_root: &Path, hits: &mut Vec<String>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            collect_rs_inline_branches(&path, workspace_root, hits);
            continue;
        }
        if path.extension().and_then(|e| e.to_str()) != Some("rs")
            || path.file_name().and_then(|n| n.to_str()) == Some("tests.rs")
        {
            continue;
        }
        let Ok(content) = std::fs::read_to_string(&path) else {
            continue;
        };
        let rel = path
            .strip_prefix(workspace_root)
            .unwrap_or(&path)
            .display()
            .to_string();
        for (idx, line) in content.lines().enumerate() {
            let trimmed = line.trim();
            if trimmed.contains("#[cfg(test)]") {
                break;
            }
            if trimmed.starts_with("//") {
                continue;
            }
            if (trimmed.contains("Language::En") || trimmed.contains("Language::Vi"))
                && trimmed.contains("=>")
            {
                hits.push(format!("{rel}:{}: {trimmed}", idx + 1));
            }
        }
    }
}

#[test]
fn zero_inline_language_branches_in_gui_and_tui() {
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let workspace_root = manifest_dir
        .parent()
        .and_then(Path::parent)
        .expect("workspace root");
    let hits = find_inline_language_branches(workspace_root);
    assert!(
        hits.is_empty(),
        "found {} inline Language::(En|Vi) => translation branch(es):\n{}",
        hits.len(),
        hits.join("\n")
    );
}

fn collect_rs_tr_literal_keys(
    dir: &Path,
    workspace_root: &Path,
    all_std_keys: &HashSet<&str>,
    all_plural_keys: &HashSet<&str>,
    missing: &mut Vec<String>,
) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            collect_rs_tr_literal_keys(
                &path,
                workspace_root,
                all_std_keys,
                all_plural_keys,
                missing,
            );
            continue;
        }
        if path.extension().and_then(|e| e.to_str()) != Some("rs") {
            continue;
        }
        let Ok(content) = std::fs::read_to_string(&path) else {
            continue;
        };
        let rel = path
            .strip_prefix(workspace_root)
            .unwrap_or(&path)
            .display()
            .to_string();
        let bytes = content.as_bytes();
        let mut i = 0usize;
        while i < bytes.len() {
            // (prefix_len_without_paren, is_plural, skip_first_arg)
            let spec: Option<(usize, bool, bool)> = if bytes[i..].starts_with(b"tr_plural_fmt(") {
                Some((13, true, true))
            } else if bytes[i..].starts_with(b"tr_plural_args(") {
                Some((14, true, true))
            } else if bytes[i..].starts_with(b"tr_plural(") {
                Some((9, true, true))
            } else if bytes[i..].starts_with(b"tr_fmt(") {
                Some((6, false, true))
            } else if bytes[i..].starts_with(b"tr_args(") {
                Some((7, false, true))
            } else if bytes[i..].starts_with(b"tr(") {
                Some((2, false, true))
            } else if bytes[i..].starts_with(b"cli_tr_plural_fmt(") {
                Some((17, true, false))
            } else if bytes[i..].starts_with(b"cli_tr_plural_args(") {
                Some((18, true, false))
            } else if bytes[i..].starts_with(b"cli_tr_plural(") {
                Some((13, true, false))
            } else if bytes[i..].starts_with(b"cli_tr_fmt(") {
                Some((10, false, false))
            } else if bytes[i..].starts_with(b"cli_tr_args(") {
                Some((11, false, false))
            } else if bytes[i..].starts_with(b"cli_tr(") {
                Some((6, false, false))
            } else {
                None
            };
            if let Some((name_len, is_plural, skip_first)) = spec {
                let prev_ok = i == 0
                    || !(bytes[i - 1].is_ascii_alphanumeric()
                        || bytes[i - 1] == b'_'
                        || bytes[i - 1] == b'.');
                if prev_ok {
                    let mut j = i + name_len + 1;
                    if skip_first {
                        let mut depth = 0usize;
                        let mut in_str = false;
                        while j < bytes.len() {
                            if in_str {
                                if bytes[j] == b'\\' {
                                    j += 2;
                                    continue;
                                }
                                if bytes[j] == b'"' {
                                    in_str = false;
                                }
                            } else {
                                match bytes[j] {
                                    b'"' => in_str = true,
                                    b'(' | b'[' | b'{' => depth += 1,
                                    b')' | b']' | b'}' => {
                                        if depth == 0 {
                                            break;
                                        }
                                        depth -= 1;
                                    }
                                    b',' if depth == 0 => {
                                        j += 1;
                                        break;
                                    }
                                    _ => {}
                                }
                            }
                            j += 1;
                        }
                    }
                    while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                        j += 1;
                    }
                    if j < bytes.len() && bytes[j] == b'"' {
                        let start = j + 1;
                        j += 1;
                        let mut valid = true;
                        while j < bytes.len() {
                            if bytes[j] == b'\\' {
                                valid = false;
                                break;
                            }
                            if bytes[j] == b'"' {
                                break;
                            }
                            j += 1;
                        }
                        if valid && j < bytes.len() {
                            let key = &content[start..j];
                            let registered = if is_plural {
                                all_plural_keys.contains(key)
                            } else {
                                all_std_keys.contains(key)
                            };
                            if !registered {
                                let line = content[..i].bytes().filter(|&b| b == b'\n').count() + 1;
                                missing.push(format!("{rel}:{line}: \"{key}\""));
                            }
                        }
                    }
                }
            }
            i += 1;
        }
    }
}

#[test]
fn all_ui_tr_literal_keys_exist_in_all_keys() {
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let Some(workspace_root) = manifest_dir.parent().and_then(Path::parent) else {
        panic!("workspace root");
    };
    let all_std_keys: HashSet<&str> = ALL_KEYS.iter().copied().collect();
    let all_plural_keys: HashSet<&str> = ALL_PLURAL_KEYS.iter().copied().collect();
    let mut missing = Vec::new();
    for dir in [
        workspace_root.join("crates/broomie-cli/src"),
        workspace_root.join("crates/broomie-gui/src"),
        workspace_root.join("crates/broomie-tui/src"),
    ] {
        collect_rs_tr_literal_keys(
            &dir,
            workspace_root,
            &all_std_keys,
            &all_plural_keys,
            &mut missing,
        );
    }
    assert!(
        missing.is_empty(),
        "found {} tr/cli_tr call(s) referencing unregistered key(s):\n{}",
        missing.len(),
        missing.join("\n")
    );
}

#[test]
fn bottom_progress_bar_and_dedup_keys_present_with_en_vi_and_placeholder_parity() {
    let required_keys = [
        "progress.bar.more_jobs",
        "progress.bar.more_jobs_tooltip",
        "progress.bar.done_fmt",
        "progress.bar.cancelled_fmt",
        "progress.bar.failed_fmt",
        "progress.bar.cancel_hint",
        "progress.bar.open_jobs_hint",
        "progress.bar.a11y_running",
        "tasks.already_running",
        "tasks.already_running_short",
    ];

    let all: HashSet<&str> = ALL_KEYS.iter().copied().collect();
    for key in required_keys {
        assert!(
            all.contains(key),
            "missing progress bar key in ALL_KEYS: {key}"
        );
        let en = tr(Language::En, key);
        let vi = tr(Language::Vi, key);
        assert!(!en.trim().is_empty(), "empty EN string for {key}");
        assert!(!vi.trim().is_empty(), "empty VI string for {key}");
        assert_ne!(en, "Unknown", "missing EN string for {key}");
        assert_ne!(vi, "Không rõ", "missing VI string for {key}");
        assert_ne!(vi, "Unknown", "fallback EN string in VI for {key}");
        if key != "progress.bar.more_jobs" {
            assert_ne!(
                en, vi,
                "expected distinct Vietnamese translation for key: {key}"
            );
        }
        assert_eq!(
            extract_placeholders(en),
            extract_placeholders(vi),
            "mismatched placeholders between EN and VI for key: {key}"
        );
    }

    assert_eq!(
        tr_fmt(Language::En, "progress.bar.more_jobs", &[("count", "2")]),
        "+2"
    );
    assert_eq!(
        tr_fmt(Language::Vi, "progress.bar.more_jobs", &[("count", "2")]),
        "+2"
    );
    assert_eq!(
        tr_fmt(
            Language::En,
            "progress.bar.done_fmt",
            &[("label", "Disk Scan"), ("elapsed", "4s")]
        ),
        "Done · Disk Scan · 4s"
    );
    assert_eq!(
        tr_fmt(
            Language::Vi,
            "progress.bar.done_fmt",
            &[("label", "Quét ổ đĩa"), ("elapsed", "4s")]
        ),
        "Hoàn tất · Quét ổ đĩa · 4s"
    );
    assert_eq!(
        tr_fmt(
            Language::En,
            "tasks.already_running",
            &[("label", "Cleaner Scan")]
        ),
        "Cleaner Scan is already running — wait for it to finish or cancel it first."
    );
    assert_eq!(
        tr_fmt(
            Language::Vi,
            "tasks.already_running",
            &[("label", "Quét dọn rác")]
        ),
        "Quét dọn rác đang chạy — hãy đợi hoàn tất hoặc hủy trước khi quét lại."
    );
}

#[test]
fn elevated_trash_confirmation_keys_present_with_en_vi_and_placeholder_parity() {
    let required_std_keys = [
        "clean.confirm.elevated_permanent_title",
        "gui_m.modal.elevated_trash_mixed_warning",
        "gui_m.modal.elevated_trash_only_warning",
        "gui_m.modal.elevated_trash_mixed_prompt",
        "gui_m.modal.elevated_trash_only_prompt",
        "tui_m.elev_trash_mixed_prompt",
        "tui_m.elev_trash_only_prompt",
        "tui_m.elev_trash_mixed_warning_join",
    ];
    let all: HashSet<&str> = ALL_KEYS.iter().copied().collect();
    for key in required_std_keys {
        assert!(all.contains(key), "missing elevated confirm key: {key}");
        let en = tr(Language::En, key);
        let vi = tr(Language::Vi, key);
        assert!(!en.trim().is_empty(), "empty EN string for {key}");
        assert!(!vi.trim().is_empty(), "empty VI string for {key}");
        assert_ne!(en, "Unknown", "missing EN string for {key}");
        assert_ne!(vi, "Không rõ", "missing VI string for {key}");
        assert_ne!(vi, "Unknown", "fallback EN string in VI for {key}");
        if key != "tui_m.elev_trash_mixed_warning_join" {
            assert_ne!(en, vi, "expected distinct VI translation for {key}");
        }
        let mut pe = extract_placeholders(en);
        let mut pv = extract_placeholders(vi);
        pe.sort_unstable();
        pv.sort_unstable();
        assert_eq!(
            pe, pv,
            "mismatched placeholders between EN and VI for {key}"
        );
    }

    let elev_en = tr_plural_fmt(Language::En, "gui_p.admin_items", 6, &[]);
    let trash_en = tr_plural_fmt(Language::En, "gui_p.user_items", 3, &[]);
    assert_eq!(
        tr_fmt(
            Language::En,
            "gui_m.modal.elevated_trash_mixed_warning",
            &[("elev", &elev_en), ("trash", &trash_en)],
        ),
        "6 admin/system items cannot be moved to Trash and will be permanently removed via elevation; 3 user items will still move to Trash."
    );
    let elev_vi = tr_plural_fmt(Language::Vi, "gui_p.admin_items", 6, &[]);
    let trash_vi = tr_plural_fmt(Language::Vi, "gui_p.user_items", 3, &[]);
    assert!(
        tr_fmt(
            Language::Vi,
            "gui_m.modal.elevated_trash_mixed_warning",
            &[("elev", &elev_vi), ("trash", &trash_vi)],
        )
        .contains("6 mục quản trị/hệ thống")
    );
}

#[test]
fn m2_plural_keys_placeholder_parity_and_no_parenthetical_s_workarounds() {
    let std_set: HashSet<&str> = ALL_KEYS.iter().copied().collect();
    assert!(
        !ALL_PLURAL_KEYS.is_empty(),
        "ALL_PLURAL_KEYS must not be empty"
    );

    for &key in ALL_KEYS {
        let en = tr(Language::En, key);
        let vi = tr(Language::Vi, key);
        let mut pe = extract_placeholders(en);
        let mut pv = extract_placeholders(vi);
        pe.sort_unstable();
        pv.sort_unstable();
        assert_eq!(
            pe, pv,
            "placeholder mismatch between EN and VI for standard key: {key}\nEN: {en}\nVI: {vi}"
        );
        for needle in ["(s)", "(es)", "(ies)"] {
            assert!(
                !en.to_ascii_lowercase().contains(needle)
                    && !vi.to_ascii_lowercase().contains(needle),
                "found legacy workaround {needle} in standard key {key}: en={en:?} vi={vi:?}"
            );
        }
    }

    let mut seen_plural = HashSet::with_capacity(ALL_PLURAL_KEYS.len());
    for &key in ALL_PLURAL_KEYS {
        assert!(
            seen_plural.insert(key),
            "duplicate key in ALL_PLURAL_KEYS: {key}"
        );
        assert!(
            !std_set.contains(key),
            "key registered in both ALL_KEYS and ALL_PLURAL_KEYS: {key}"
        );
        let Some(entry) = lookup_plural(key) else {
            panic!("lookup_plural returned None for registered plural key: {key}");
        };
        assert!(!entry.en_one.trim().is_empty(), "empty EN one for {key}");
        assert!(
            !entry.en_other.trim().is_empty(),
            "empty EN other for {key}"
        );
        let Some(vi) = entry.vi else {
            panic!("missing VI translation for plural key: {key}");
        };
        assert!(!vi.trim().is_empty(), "blank VI translation for {key}");

        let filter_non_count = |tmpl: &'static str| -> Vec<&'static str> {
            let mut phs: Vec<&str> = extract_placeholders(tmpl)
                .into_iter()
                .filter(|p| *p != "count")
                .collect();
            phs.sort_unstable();
            phs
        };
        assert_eq!(
            filter_non_count(entry.en_one),
            filter_non_count(entry.en_other),
            "non-{{count}} placeholder mismatch between one/other for {key}"
        );
        assert_eq!(
            filter_non_count(entry.en_other),
            filter_non_count(vi),
            "non-{{count}} placeholder mismatch between other/vi for {key}"
        );
        for (label, text) in [("one", entry.en_one), ("other", entry.en_other), ("vi", vi)] {
            let lower = text.to_ascii_lowercase();
            for needle in ["(s)", "(es)", "(ies)"] {
                assert!(
                    !lower.contains(needle),
                    "found legacy workaround {needle} in plural key {key} ({label}): {text:?}"
                );
            }
        }
    }
}

#[test]
fn m2_zero_dead_keys_and_zero_tr_pick_across_cli_tui_gui() {
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let Some(workspace_root) = manifest_dir.parent().and_then(Path::parent) else {
        panic!("workspace root");
    };
    let tables_dir = workspace_root.join("crates/broomie-i18n/src/tables");
    let mut literals = HashSet::new();
    for crate_name in [
        "broomie-cli",
        "broomie-tui",
        "broomie-gui",
        "broomie-core",
        "broomie-monitor",
        "broomie-i18n",
    ] {
        let src_dir = workspace_root.join("crates").join(crate_name).join("src");
        collect_rs_string_literals_excluding_tables(&src_dir, &tables_dir, &mut literals);
    }

    let mut dead_keys: BTreeSet<&str> = BTreeSet::new();
    for &key in ALL_KEYS.iter().chain(ALL_PLURAL_KEYS.iter()) {
        if !literals.contains(key) {
            dead_keys.insert(key);
        }
    }
    assert!(
        dead_keys.is_empty(),
        "found {} dead/unused i18n key(s):\n{}",
        dead_keys.len(),
        dead_keys.into_iter().collect::<Vec<_>>().join("\n")
    );

    let mut tr_pick_hits = Vec::new();
    for crate_name in ["broomie-cli", "broomie-tui", "broomie-gui"] {
        let src_dir = workspace_root.join("crates").join(crate_name).join("src");
        collect_rs_tr_pick_hits(&src_dir, workspace_root, &mut tr_pick_hits);
    }
    assert!(
        tr_pick_hits.is_empty(),
        "found {} tr_pick call(s) remaining in cli/tui/gui src:\n{}",
        tr_pick_hits.len(),
        tr_pick_hits.join("\n")
    );
}

#[test]
fn m2_tr_plural_and_unified_locale_formatters() {
    assert_eq!(tr_plural(Language::En, "gui_p.items", 1), "{count} item");
    assert_eq!(tr_plural(Language::En, "gui_p.items", 0), "{count} items");
    assert_eq!(tr_plural(Language::En, "gui_p.items", 2), "{count} items");
    assert_eq!(tr_plural(Language::Vi, "gui_p.items", 1), "{count} mục");

    assert_eq!(
        tr_args(Language::En, "gui.apps.selected", &["3", "10"]),
        "3 / 10 selected"
    );
    assert_eq!(tr_plural_fmt(Language::En, "gui_p.items", 1, &[]), "1 item");
    assert_eq!(
        tr_plural_fmt(Language::En, "gui_p.items", 1_234, &[]),
        "1,234 items"
    );
    assert_eq!(
        tr_plural_fmt(Language::Vi, "gui_p.items", 1_234, &[]),
        "1.234 mục"
    );

    assert_eq!(format_number(Language::En, 1_234_567u64), "1,234,567");
    assert_eq!(format_number(Language::Vi, 1_234_567u64), "1.234.567");
    assert_eq!(format_decimal(Language::En, 1234.56, 2), "1,234.56");
    assert_eq!(format_decimal(Language::Vi, 1234.56, 2), "1.234,56");
    assert_eq!(format_bytes(Language::En, 1_000), "1,000 B");
    assert_eq!(format_bytes(Language::Vi, 1_000), "1.000 B");
    assert_eq!(format_bytes(Language::En, 1_536), "1.5 KiB");
    assert_eq!(format_signed_bytes(Language::En, -1_536), "-1.5 KiB");
    assert_eq!(format_signed_i128_bytes(Language::Vi, 1_000), "+1.000 B");
    assert_eq!(format_rate(Language::En, 1_536.0), "1.5 KiB/s");
    assert_eq!(format_compact_bytes(1_048_576), "1M");

    let Some(dt) = chrono::Utc
        .with_ymd_and_hms(2026, 12, 9, 14, 30, 5)
        .single()
    else {
        panic!("valid UTC timestamp");
    };
    assert_eq!(format_date(Language::En, dt), "2026-12-09");
    assert_eq!(format_date(Language::Vi, dt), "09/12/2026");
    assert_eq!(format_datetime(Language::En, dt), "2026-12-09 14:30 UTC");
    assert_eq!(format_datetime(Language::Vi, dt), "09/12/2026 14:30 UTC");
    assert_eq!(
        format_datetime_secs(Language::En, dt),
        "2026-12-09 14:30:05 UTC"
    );
    assert_eq!(
        format_datetime_secs(Language::Vi, dt),
        "09/12/2026 14:30:05 UTC"
    );
    assert_eq!(format_time(dt), "14:30:05");
}

#[test]
fn m5b_seven_language_plural_rules_formatters_and_fallbacks() {
    use broomie_i18n::{PluralCategory, plural_category};

    // CLDR plural rules across all 7 languages
    assert_eq!(plural_category(Language::Fr, 0), PluralCategory::One);
    assert_eq!(plural_category(Language::Fr, 1), PluralCategory::One);
    assert_eq!(plural_category(Language::Fr, 2), PluralCategory::Other);
    for lang in [Language::En, Language::De, Language::Es] {
        assert_eq!(plural_category(lang, 0), PluralCategory::Other);
        assert_eq!(plural_category(lang, 1), PluralCategory::One);
        assert_eq!(plural_category(lang, 2), PluralCategory::Other);
    }
    for lang in [Language::Vi, Language::Ja, Language::ZhCn] {
        assert_eq!(plural_category(lang, 0), PluralCategory::Other);
        assert_eq!(plural_category(lang, 1), PluralCategory::Other);
        assert_eq!(plural_category(lang, 2), PluralCategory::Other);
    }

    // Formatters for all 7 languages
    assert_eq!(format_number(Language::Ja, 1_234_567u64), "1,234,567");
    assert_eq!(format_number(Language::ZhCn, 1_234_567u64), "1,234,567");
    assert_eq!(format_number(Language::De, 1_234_567u64), "1.234.567");
    assert_eq!(format_number(Language::Fr, 1_234_567u64), "1 234 567");
    assert_eq!(format_number(Language::Es, 1_234_567u64), "1.234.567");

    assert_eq!(format_decimal(Language::De, 1234.56, 2), "1.234,56");
    assert_eq!(format_decimal(Language::Fr, 1234.56, 2), "1 234,56");
    assert_eq!(format_decimal(Language::Ja, 1234.56, 2), "1,234.56");

    let dt = chrono::Utc
        .with_ymd_and_hms(2026, 12, 9, 14, 30, 5)
        .single()
        .expect("valid UTC timestamp");
    assert_eq!(format_date(Language::Ja, dt), "2026-12-09");
    assert_eq!(format_date(Language::ZhCn, dt), "2026-12-09");
    assert_eq!(format_date(Language::De, dt), "09.12.2026");
    assert_eq!(format_date(Language::Fr, dt), "09/12/2026");
    assert_eq!(format_date(Language::Es, dt), "09/12/2026");

    // All 7 languages return their real localized string for `nav.section.overview`
    for (lang, expected) in [
        (Language::En, "Overview"),
        (Language::Vi, "Tổng quan"),
        (Language::Ja, "概要"),
        (Language::ZhCn, "概览"),
        (Language::De, "Übersicht"),
        (Language::Fr, "Vue d'ensemble"),
        (Language::Es, "Resumen"),
    ] {
        assert_eq!(tr(lang, "nav.section.overview"), expected);
    }

    // Missing/blank localized entries fall back cleanly to En, and unregistered keys return the language sentinel
    for (lang, sentinel) in [
        (Language::Vi, "Không rõ"),
        (Language::Ja, "不明"),
        (Language::ZhCn, "未知"),
        (Language::De, "Unbekannt"),
        (Language::Fr, "Inconnu"),
        (Language::Es, "Desconocido"),
    ] {
        assert_eq!(
            broomie_i18n::resolve_translation(lang, Some("English Fallback"), None),
            "English Fallback"
        );
        assert_eq!(
            broomie_i18n::resolve_translation(lang, Some("English Fallback"), Some("   ")),
            "English Fallback"
        );
        assert_eq!(tr(lang, "missing.unregistered.key"), sentinel);
    }
    assert_eq!(tr(Language::En, "missing.unregistered.key"), "Unknown");
}

#[test]
fn five_group_sidebar_about_and_view_polish_keys_across_all_7_languages() {
    let new_keys = [
        "nav.group.clean_storage",
        "nav.group.apps_tune",
        "nav.group.safety_recovery",
        "nav.group.monitor_ai",
        "nav.group.app_system",
        "nav.section.apps_uninstaller",
        "nav.section.about",
        "nav.section.junk_radar",
        "nav.section.space_lens_disk",
        "nav.section.system_monitor",
        "nav.section.optimize_short",
        "about.copy_sysinfo_btn",
        "about.sysinfo_copied",
        "about.check_updates_btn",
        "about.shortcuts_btn",
        "about.safety_title",
        "about.pillar_trash",
        "about.pillar_trash_desc",
        "about.pillar_readonly",
        "about.pillar_readonly_desc",
        "about.pillar_offline",
        "about.pillar_offline_desc",
        "about.source_repo",
        "about.repo_copied",
        "update.prefs_and_verify",
        "recovery.unlock_power_btn",
        "gui.tools_menu",
    ];
    let updated_keys = ["settings.lang_desc", "gui.apps.tab_outdated"];

    let all: HashSet<&str> = ALL_KEYS.iter().copied().collect();
    let sentinels = [
        (Language::En, "Unknown"),
        (Language::Vi, "Không rõ"),
        (Language::Ja, "不明"),
        (Language::ZhCn, "未知"),
        (Language::De, "Unbekannt"),
        (Language::Fr, "Inconnu"),
        (Language::Es, "Desconocido"),
    ];

    for key in new_keys.into_iter().chain(updated_keys) {
        assert!(all.contains(key), "missing key in ALL_KEYS: {key}");
        let en = tr(Language::En, key);
        let vi = tr(Language::Vi, key);
        assert_ne!(en, vi, "expected distinct VI translation for {key}");
        for (lang, sentinel) in sentinels {
            let val = tr(lang, key);
            assert!(
                !val.trim().is_empty(),
                "empty translation for {key} ({lang:?})"
            );
            assert_ne!(val, sentinel, "missing translation for {key} ({lang:?})");
            assert_ne!(val, "Unknown", "EN fallback sentinel for {key} ({lang:?})");
        }
    }

    for (lang, _) in sentinels {
        let lang_desc = tr(lang, "settings.lang_desc");
        assert!(
            lang_desc.contains('7'),
            "settings.lang_desc should mention 7 supported languages in {lang:?}: {lang_desc:?}"
        );
    }
    assert_eq!(
        tr(Language::En, "gui.apps.tab_outdated"),
        "App & Package Updates"
    );
    assert_eq!(
        tr(Language::Vi, "gui.apps.tab_outdated"),
        "Cập nhật ứng dụng & gói"
    );
    assert!(tr(Language::En, "gui.shortcuts.hub_switch").contains("1..9"));
    assert!(tr(Language::Vi, "gui.shortcuts.hub_switch").contains("1..9"));
}

#[test]
fn docker_containers_7lang_parity_and_placeholders() {
    let keys = [
        "docker.title",
        "docker.empty_title",
        "docker.empty_desc",
        "docker.scan_btn",
        "docker.runtime_filter",
        "docker.runtime_all",
        "docker.tier1_title",
        "docker.tier1_desc",
        "docker.tier2_title",
        "docker.tier2_desc",
        "docker.tier3_title",
        "docker.tier3_desc",
        "docker.badge_safe",
        "docker.badge_moderate",
        "docker.badge_danger",
        "docker.badge_preserves_volumes",
        "docker.badge_agent_sandbox",
        "docker.unused_volumes_hdr",
        "docker.unused_volumes_more",
        "docker.select_safe",
        "docker.select_all_safe_mod",
        "docker.mode_cli_prune",
        "docker.vm_card_title",
        "docker.vm_card_summary",
        "docker.vm_card_empty",
        "docker.vm_card_link",
        "docker.modal_cli_bypass_trash",
        "docker.modal_commands_hdr",
        "docker.modal_volume_danger_title",
        "docker.modal_volume_danger_banner",
        "docker.modal_volume_list_hdr",
        "docker.modal_volume_unverified_warn",
        "docker.tui_countdown_wait",
        "docker.tui_countdown_ready",
        "docker.tui_volume_ack_checkbox",
        "docker.tui_mode_dry_run",
        "docker.tui_mode_cli_prune",
    ];
    let langs = [
        Language::En,
        Language::Vi,
        Language::Ja,
        Language::ZhCn,
        Language::De,
        Language::Fr,
        Language::Es,
    ];
    let all: HashSet<&str> = ALL_KEYS.iter().copied().collect();
    for key in keys {
        assert!(all.contains(key), "missing key: {key}");
        for lang in langs {
            let val = tr(lang, key);
            assert!(
                !val.trim().is_empty(),
                "empty translation {key} in {lang:?}"
            );
        }
    }
    assert!(tr_fmt(Language::En, "docker.tui_countdown_wait", &[("secs", "4")]).contains('4'));
    assert!(
        tr_fmt(
            Language::Vi,
            "docker.unused_volumes_more",
            &[("count", "3")]
        )
        .contains('3')
    );
    assert!(
        tr_fmt(
            Language::Ja,
            "docker.vm_card_summary",
            &[
                ("count", "2"),
                ("physical", "4 GiB"),
                ("apparent", "16 GiB")
            ]
        )
        .contains("4 GiB")
    );
}
