use std::collections::HashSet;

use broomie_i18n::{ALL_KEYS, Language, language_name, next_language, tr};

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
        if key != "monitor.smart_unknown" {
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
        if key != "monitor.smart_unknown" {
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
    assert_eq!(next_language(Language::Vi), Language::En);

    assert_eq!(language_name(Language::En), "English (EN)");
    assert_eq!(language_name(Language::Vi), "Tiếng Việt (VI)");

    assert_eq!(tr(Language::En, "__nonexistent_key__"), "Unknown");
    assert_eq!(tr(Language::Vi, "__nonexistent_key__"), "Không rõ");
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
        "cloud.placeholder_skipped",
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
        "apps.silent_uninstall",
        "optimize.winsxs",
        "optimize.macos_maintenance",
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
