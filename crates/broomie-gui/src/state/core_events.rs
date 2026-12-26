use std::collections::BTreeSet;
use std::path::PathBuf;

use broomie_core::{
    CoreEvent, DeletionMode, DiagnosticLevel, OptimizationOutcome, ScanProfile, UpdateProgress,
    UpdateStage,
};
use broomie_i18n::{tr, tr_fmt, tr_plural_fmt};

use super::formatting::format_os;
use super::*;

impl GuiState {
    /// Applies a [`CoreEvent::ConfigUpdated`] event, clearing `settings_save_pending` and
    /// overwriting a dirty `settings_draft` only when `from_settings_save` is true.
    pub fn apply_config_updated(&mut self, config: Box<BroomieConfig>, from_settings_save: bool) {
        if from_settings_save {
            self.settings_save_pending = false;
            self.settings_save_gen = None;
            let lang = config.lang;
            self.status_message = tr_fmt(
                lang,
                "gui_m.core.config_saved",
                &[
                    ("days", &config.idle_days.to_string()),
                    (
                        "profile",
                        format_scan_profile_localized(lang, config.default_profile),
                    ),
                ],
            );
        }
        let mut config = *config;
        config.ensure_builtin_hygiene_profiles();
        if let Some(learned) = config
            .media_selection_learning
            .preferred_strategy
            .as_deref()
            .and_then(disk::parse_smart_select_strategy)
        {
            self.media_smart_strategy = learned;
        }
        self.ui_mode = GuiUiMode::from(config.ui_mode);
        self.config = config.clone();
        if from_settings_save || !self.settings_dirty {
            self.dev_idle_days = config.idle_days;
            self.settings_draft = config;
            self.settings_dirty = false;
        } else {
            self.settings_draft.ui_mode = config.ui_mode;
            self.settings_draft.pinned_packages = config.pinned_packages.clone();
            self.settings_draft.whitelist_domains = config.whitelist_domains.clone();
            self.settings_draft.onboarding_completed = config.onboarding_completed;
            self.settings_draft.gui_onboarding_completed = config.gui_onboarding_completed;
            self.settings_draft.onboarding_persona = config.onboarding_persona;
            self.settings_draft.skipped_update_version = config.skipped_update_version.clone();
            for builtin in &config.hygiene_profiles {
                if let Some(existing) = self
                    .settings_draft
                    .hygiene_profiles
                    .iter_mut()
                    .find(|p| p.name == builtin.name)
                {
                    *existing = builtin.clone();
                } else {
                    self.settings_draft.hygiene_profiles.push(builtin.clone());
                }
            }
        }
        self.refresh_dev_sweep_steps();
        for entry in &mut self.browser_domains {
            entry.is_allowlisted = self
                .config
                .whitelist_domains
                .iter()
                .any(|d| d.eq_ignore_ascii_case(&entry.domain));
        }
        self.bump_cleaner_data_version();
        self.busy = false;
    }

    /// Applies a single [`CoreEvent`] emitted by [`broomie_core::CoreBackend::execute`] to this state.
    pub fn apply_event(&mut self, event: CoreEvent) {
        match event {
            CoreEvent::PlatformDetected(profile) => {
                let lang = self.active_lang();
                self.status_message = tr_fmt(
                    lang,
                    "gui_m.core.platform_detected",
                    &[("os", &format_os(&profile.os))],
                );
                self.profile = *profile;
                self.sync_permissions_baseline();
            }
            CoreEvent::ScanProgress {
                module_id,
                scanned_files,
                found_bytes,
            } => {
                let lang = self.active_lang();
                self.status_message = tr_plural_fmt(
                    lang,
                    "gui_p.core.scanning_module",
                    scanned_files as usize,
                    &[
                        ("module", &module_id),
                        ("bytes", &format_bytes_localized(lang, found_bytes)),
                    ],
                );
            }
            CoreEvent::ScanCompleted(summary) => {
                self.cleaner_item_outcomes.clear();
                self.clean_banner_visible = false;
                let profile = summary.profile;
                let merged = cleaner::merge_scan_summary(self.scan_summary.take(), summary);
                self.sync_scan_summary(merged);
                if profile == ScanProfile::Dev {
                    self.mark_section_loaded(GuiSection::DevCaches);
                } else {
                    self.mark_section_loaded(GuiSection::Cleaner);
                }
                let lang = self.active_lang();
                if let Some(scan) = &self.scan_summary {
                    let items_label = tr_plural_fmt(lang, "gui_p.items", scan.items.len(), &[]);
                    self.status_message = tr_fmt(
                        lang,
                        "gui_m.core.scan_complete",
                        &[
                            ("profile", format_scan_profile_localized(lang, scan.profile)),
                            ("items", &items_label),
                            ("bytes", &format_bytes_localized(lang, scan.total_bytes)),
                        ],
                    );
                }
                self.busy = false;
                if std::mem::take(&mut self.clean_safe_auto_prompt_after_scan) {
                    self.open_clean_safe_confirm_modal_or_feedback();
                }
            }
            CoreEvent::CleanProgress {
                completed,
                total,
                freed_bytes,
            } => {
                let lang = self.active_lang();
                self.status_message = tr_fmt(
                    lang,
                    "gui_m.core.clean_progress",
                    &[
                        ("completed", &completed.to_string()),
                        ("total", &total.to_string()),
                        ("bytes", &format_bytes_localized(lang, freed_bytes)),
                    ],
                );
            }
            CoreEvent::CleanCompleted(summary) => {
                self.clear_pending_passwordless_fallback();
                self.pending_cached_elevation_fallback = None;
                if summary.has_permanent_deletions()
                    && summary.failed_count == 0
                    && summary.succeeded_count > 0
                {
                    self.promote_pending_elevation_password();
                } else {
                    self.clear_pending_elevation_password_only();
                }
                let mutated = summary.mode != DeletionMode::DryRun && summary.succeeded_count > 0;
                if summary.mode != DeletionMode::DryRun && summary.failed_count == 0 {
                    self.pending_lock_retry_command = None;
                    self.pending_lock_retry_in_flight = false;
                }
                self.apply_basket_clean_completed(&summary);
                self.apply_clean_completed_event(summary);
                if mutated {
                    self.tray_analytics_dirty = true;
                    self.mark_section_dirty(GuiSection::Cleaner);
                    self.mark_section_dirty(GuiSection::DevCaches);
                    self.mark_section_dirty(GuiSection::Disk);
                    self.mark_section_dirty(GuiSection::Recovery);
                    self.mark_section_dirty(GuiSection::AppsStartup);
                }
            }
            CoreEvent::ElevationAuthFailed(msg) => {
                if let Some(mut cached) = self.session_elevation_password.take() {
                    cached.clear();
                }
                self.clear_pending_elevation_password_only();
                if let Some(prompt) = &mut self.elevation_prompt {
                    self.pending_cached_elevation_fallback = None;
                    prompt.submitting = false;
                    prompt.attempts = prompt.attempts.saturating_add(1);
                    prompt.error = Some(msg.clone());
                } else if !self.try_open_passwordless_fallback(&msg) {
                    self.try_open_cached_elevation_fallback(&msg);
                }
                let lang = self.active_lang();
                let auth_msg = tr_fmt(lang, "gui_m.core.auth_failed", &[("msg", &msg)]);
                let entry = self.make_diagnostic(
                    DiagnosticLevel::Warn,
                    "broomie_gui::elevation",
                    auth_msg.clone(),
                    None,
                );
                self.push_diagnostic(entry, true);
                self.status_message = auth_msg;
                self.busy = false;
            }
            CoreEvent::ResourceTick(snapshot) => {
                let lang = self.active_lang();
                self.push_resource_history(&snapshot);
                if self.section == GuiSection::Monitor {
                    self.status_message = tr_fmt(
                        lang,
                        "gui_m.core.resources",
                        &[
                            ("cpu", &format!("{:.1}", snapshot.cpu_total_percent)),
                            (
                                "used",
                                &format_bytes_localized(lang, snapshot.mem_used_bytes),
                            ),
                            (
                                "total",
                                &format_bytes_localized(lang, snapshot.mem_total_bytes),
                            ),
                        ],
                    );
                }
                self.resources = Some(*snapshot);
                self.rebuild_process_cache();
                self.mark_section_loaded(GuiSection::Monitor);
                self.busy = false;
            }
            CoreEvent::AgentTick(snapshot) => {
                let lang = self.active_lang();
                let anomalies =
                    snapshot.zombie_count + snapshot.orphan_count + snapshot.runaway_count;
                self.status_message = tr_fmt(
                    lang,
                    "gui_m.core.agents_summary",
                    &[
                        ("total", &snapshot.total_agents.to_string()),
                        ("active", &snapshot.active_count.to_string()),
                        ("anomalies", &anomalies.to_string()),
                    ],
                );
                self.agents = Some(snapshot);
                self.rebuild_agent_cache();
                self.mark_section_loaded(GuiSection::Agents);
                self.busy = false;
            }
            CoreEvent::AgentsReaped(report) => {
                let lang = self.active_lang();
                if !report.failed.is_empty() {
                    for (pid, err) in &report.failed {
                        let entry = self.make_diagnostic(
                            DiagnosticLevel::Error,
                            "broomie_gui::agents",
                            format!("Failed to reap agent PID {pid}: {err}"),
                            None,
                        );
                        self.push_diagnostic(entry, false);
                    }
                    self.push_toast(
                        GuiToastLevel::Error,
                        tr(lang, "nav.section.agents"),
                        tr_plural_fmt(
                            lang,
                            "gui_p.toast.agents_reap_failed",
                            report.failed.len(),
                            &[("reaped", &report.reaped_pids.len().to_string())],
                        ),
                        None,
                    );
                } else {
                    let tag = if report.dry_run {
                        tr(lang, "recovery.tag_dry_run")
                    } else {
                        ""
                    };
                    self.push_toast(
                        GuiToastLevel::Success,
                        tr(lang, "nav.section.agents"),
                        tr_plural_fmt(
                            lang,
                            "gui_p.toast.agents_reap_ok",
                            report.reaped_pids.len(),
                            &[("tag", tag)],
                        ),
                        None,
                    );
                }
                let tag = if report.dry_run {
                    tr(lang, "gui_m.dispatch.dry_run_paren")
                } else {
                    ""
                };
                self.status_message = tr_fmt(
                    lang,
                    "gui_m.core.agent_reap_status",
                    &[
                        ("tag", tag),
                        ("reaped", &report.reaped_pids.len().to_string()),
                        ("skipped", &report.skipped_protected_pids.len().to_string()),
                        ("failed", &report.failed.len().to_string()),
                    ],
                );
                self.last_reap = Some(report);
                self.busy = false;
            }
            CoreEvent::JunkSnapshotSaved { count } => {
                let lang = self.active_lang();
                self.status_message =
                    tr_plural_fmt(lang, "gui_p.core.saved_hot_snapshots", count, &[]);
                self.push_toast(
                    GuiToastLevel::Success,
                    tr(lang, "nav.section.radar"),
                    tr_plural_fmt(lang, "gui_p.toast.radar_saved_snapshots", count, &[]),
                    None,
                );
                self.busy = false;
            }
            CoreEvent::JunkReportReady(report) => {
                let lang = self.active_lang();
                let writers = tr_plural_fmt(
                    lang,
                    "gui_p.core.top_writers",
                    report.top_writers.len(),
                    &[],
                );
                let dirs = tr_plural_fmt(
                    lang,
                    "gui_p.core.tracked_dirs",
                    report.dir_growth.len(),
                    &[],
                );
                self.status_message = tr_fmt(
                    lang,
                    "gui_m.core.junk_radar_ready",
                    &[
                        ("writers", &writers),
                        ("dirs", &dirs),
                        (
                            "bytes",
                            &format_signed_bytes_localized(lang, report.total_growth_bytes),
                        ),
                    ],
                );
                self.junk_report = Some(report);
                self.mark_section_loaded(GuiSection::JunkRadar);
                self.busy = false;
            }
            CoreEvent::ConfigUpdated(config) => {
                let from_settings_save =
                    self.settings_save_pending && self.settings_save_gen.is_none();
                self.apply_config_updated(config, from_settings_save);
            }
            CoreEvent::AutoStartStatusReady(status) => {
                let lang = self.active_lang();
                self.config.start_with_system = status.enabled;
                self.settings_draft.start_with_system = status.enabled;
                self.selected_autostart_mode = status.mode;
                let state_label = tr(
                    lang,
                    if status.enabled {
                        "gui_m.core.state_enabled"
                    } else {
                        "gui_m.core.state_disabled"
                    },
                );
                self.status_message = tr_fmt(
                    lang,
                    "gui_m.core.autostart_status",
                    &[
                        ("state", state_label),
                        ("backend", format_autostart_backend(status.backend)),
                        ("mode", format_autostart_mode_localized(lang, status.mode)),
                    ],
                );
                self.auto_start_status = Some(status);
                self.mark_section_loaded(GuiSection::AppsStartup);
                self.busy = false;
            }
            CoreEvent::DiskTreeReady(tree) => {
                let lang = self.active_lang();
                if self.disk_drill_scanning_path.as_deref() == Some(tree.path.as_path())
                    && self.merge_disk_subtree(&tree)
                {
                    self.disk_drill_scanning_path = None;
                    self.disk_expecting_drill_extras = true;
                    self.disk_drill_scanned_paths.insert(tree.path.clone());
                    self.treemap_hovered_path = None;
                    self.disk_tree_version = self.disk_tree_version.wrapping_add(1);
                    self.treemap_cache.invalidate();
                    self.space_lens_cache.invalidate();
                    #[cfg(feature = "rune-ui")]
                    self.sync_active_disk_tree_widget();
                    self.status_message = tr_fmt(
                        lang,
                        "gui_m.core.disk_scan_ready",
                        &[
                            ("name", &tree.name),
                            ("bytes", &format_bytes_localized(lang, tree.size_bytes)),
                        ],
                    );
                    self.busy = false;
                    return;
                }
                self.disk_drill_scanning_path = None;
                self.disk_expecting_drill_extras = false;
                self.disk_drill_scanned_paths.clear();
                self.disk_rescanning = false;
                self.disk_scanned_root = Some(tree.path.clone());
                self.disk_rescan_needed = false;
                self.status_message = tr_fmt(
                    lang,
                    "gui_m.core.disk_scan_ready",
                    &[
                        ("name", &tree.name),
                        ("bytes", &format_bytes_localized(lang, tree.size_bytes)),
                    ],
                );
                let prev_root = self.disk_root.clone();
                self.disk_root = tree.path.clone();
                if self.preserve_disk_breadcrumb_on_next_scan && prev_root == tree.path {
                    self.preserve_disk_breadcrumb_on_next_scan = false;
                    self.disk_breadcrumb =
                        disk::valid_breadcrumb_prefix(&tree, &self.disk_breadcrumb);
                } else {
                    self.preserve_disk_breadcrumb_on_next_scan = false;
                    self.disk_breadcrumb.clear();
                }
                self.treemap_hovered_path = None;
                self.disk_selected_path = None;
                self.disk_children_page = 0;
                self.disk_flat_files_page = 0;
                self.disk_tree_extras = None;
                self.disk_btrfs_compsize = None;
                self.disk_is_remote_readonly = false;
                self.disk_rclone_report = None;
                self.disk_tree_version = self.disk_tree_version.wrapping_add(1);
                self.treemap_cache.invalidate();
                self.space_lens_cache.invalidate();
                let tree = Arc::new(tree);
                self.push_disk_session_cache(Arc::clone(&tree), None);
                self.disk_tree = Some(tree);
                self.refresh_space_lens_filter();
                self.pending_volume_reconcile_after_root_scan = true;
                self.mark_section_loaded(GuiSection::Disk);
                #[cfg(feature = "rune-ui")]
                self.sync_active_disk_tree_widget();
                self.busy = false;
            }
            CoreEvent::DiskTreeExtrasReady(mut extras) => {
                let target_root = self
                    .disk_scanned_root
                    .clone()
                    .unwrap_or_else(|| self.disk_root.clone());
                let is_drill_extras = self.disk_expecting_drill_extras
                    || self
                        .disk_drill_scanning_path
                        .as_ref()
                        .is_some_and(|p| p != &target_root);
                if is_drill_extras {
                    self.disk_expecting_drill_extras = false;
                    if let Some(existing_arc) = self.disk_tree_extras.as_mut() {
                        // Drop duplicate cache Arc ref temporarily when shared so `Arc::make_mut`
                        // can mutate in place without deep-cloning `DiskTreeScanExtras`.
                        if let Some(entry) = self
                            .disk_session_cache
                            .iter_mut()
                            .find(|e| e.root == target_root)
                            && entry
                                .extras
                                .as_ref()
                                .is_some_and(|ce| Arc::ptr_eq(ce, existing_arc))
                        {
                            entry.extras = None;
                        }
                        let existing = Arc::make_mut(existing_arc);
                        for (path, flags) in extras.provenance_by_path {
                            *existing.provenance_by_path.entry(path).or_default() |= flags;
                        }
                        let mut newly_added_unreadable = 0u64;
                        for path in extras.unreadable_paths {
                            if !existing.unreadable_paths.contains(&path) {
                                newly_added_unreadable = newly_added_unreadable.saturating_add(1);
                                if existing.unreadable_paths.len()
                                    < broomie_core::analyzer::MAX_UNREADABLE_PATHS
                                {
                                    existing.unreadable_paths.push(path);
                                }
                            }
                        }
                        if existing.permission_denied_count == 0 {
                            existing.permission_denied_count = extras.permission_denied_count;
                        } else {
                            existing.permission_denied_count = existing
                                .permission_denied_count
                                .saturating_add(newly_added_unreadable);
                        }
                        if let Some(entry) = self
                            .disk_session_cache
                            .iter_mut()
                            .find(|e| e.root == target_root)
                        {
                            entry.extras = Some(Arc::clone(existing_arc));
                        }
                    } else {
                        extras.precompacted_allocated_flat.clear();
                        extras.precompacted_apparent_flat.clear();
                        extras.precompacted_extensions.clear();
                        extras.precompacted_apparent_extensions.clear();
                        extras.precompacted_age_matrix.clear();
                        extras.precompacted_mime_histogram.clear();
                        let extras = Arc::new(extras);
                        if let Some(entry) = self
                            .disk_session_cache
                            .iter_mut()
                            .find(|e| e.root == target_root)
                        {
                            entry.extras = Some(Arc::clone(&extras));
                        }
                        self.disk_tree_extras = Some(extras);
                    }
                    self.disk_tree_version = self.disk_tree_version.wrapping_add(1);
                    self.treemap_cache.invalidate();
                    self.space_lens_cache.invalidate();
                } else {
                    let extras = Arc::new(extras);
                    if let Some(entry) = self
                        .disk_session_cache
                        .iter_mut()
                        .find(|e| e.root == target_root)
                    {
                        entry.extras = Some(Arc::clone(&extras));
                    }
                    self.disk_tree_extras = Some(extras);
                    self.disk_tree_version = self.disk_tree_version.wrapping_add(1);
                    self.treemap_cache.invalidate();
                    self.space_lens_cache.invalidate();
                }
            }
            CoreEvent::CustomDiskHookCompleted {
                hook_id,
                target_path,
                exit_code,
                stdout,
                stderr,
                truncated,
            } => {
                self.disk_hook_running = false;
                self.busy = false;
                self.status_message = tr_fmt(
                    self.active_lang(),
                    "custom_hook.completed_status",
                    &[("id", &hook_id), ("code", &exit_code.to_string())],
                );
                let level = if exit_code == 0 {
                    GuiToastLevel::Success
                } else {
                    GuiToastLevel::Warn
                };
                self.push_toast(
                    level,
                    hook_id.clone(),
                    self.status_message.clone(),
                    if !stderr.is_empty() {
                        Some(stderr.clone())
                    } else if !stdout.is_empty() {
                        Some(stdout.clone())
                    } else {
                        None
                    },
                );
                self.disk_last_hook_result = Some(Box::new(CustomDiskHookResultState {
                    hook_id,
                    target_path,
                    exit_code,
                    stdout,
                    stderr,
                    truncated,
                }));
            }
            CoreEvent::MediaThumbnailReady { path, png_bytes } => {
                self.media_thumbnails_requested.remove(&path);
                if !png_bytes.is_empty() {
                    self.media_thumbnails_failed.remove(&path);
                    self.record_media_thumbnail_lru(&path);
                    #[cfg(feature = "rune-ui")]
                    let decoded_into_pixels = {
                        if !self.widgets.media_thumbnail_pixels.contains_key(&path) {
                            self.widgets.sync_media_thumbnail_pixels(&path, &png_bytes);
                        }
                        self.widgets.media_thumbnail_pixels.contains_key(&path)
                    };
                    #[cfg(not(feature = "rune-ui"))]
                    let decoded_into_pixels = false;
                    if decoded_into_pixels {
                        self.media_thumbnail_cache.remove(&path);
                    } else {
                        self.media_thumbnail_cache.insert(path, png_bytes);
                    }
                } else if !self.has_media_thumbnail(&path) {
                    self.record_media_thumbnail_failed(path);
                }
            }
            CoreEvent::WslVhdxCompacted(report) => {
                self.wsl_compacting = false;
                self.busy = false;
                let lang = self.active_lang();
                self.status_message = tr_plural_fmt(
                    lang,
                    "gui_p.core.wsl_compacted",
                    report.compacted_vhdx_paths.len(),
                    &[(
                        "bytes",
                        &format_bytes_localized(lang, report.bytes_reclaimed_estimate),
                    )],
                );
                self.push_toast(
                    GuiToastLevel::Success,
                    tr(lang, "wsl_compact.title"),
                    self.status_message.clone(),
                    report.notes.first().cloned(),
                );
                self.last_wsl_compact_report = Some(Box::new(report));
            }
            CoreEvent::BtrfsCompsizeReady(report) => {
                self.disk_btrfs_compsize = Some(Box::new(report));
                self.busy = false;
            }
            CoreEvent::HiddenSpaceInsightsReady(insights) => {
                let lang = self.active_lang();
                self.status_message =
                    tr_plural_fmt(lang, "gui_p.core.hidden_insights", insights.len(), &[]);
                self.hidden_space_insights = insights;
                self.busy = false;
            }
            CoreEvent::HiddenSpaceInsightCleaned(result) => {
                self.hidden_insight_running = None;
                self.busy = false;
                let insight_label = self
                    .hidden_space_insights
                    .iter()
                    .find(|ins| ins.id == result.insight_id)
                    .map(|ins| ins.label.clone())
                    .unwrap_or_else(|| result.insight_id.clone());
                let lang = self.active_lang();
                if result.succeeded {
                    self.tray_analytics_dirty = true;
                    self.disk_rescan_needed = true;
                    self.large_files_scanned_root = None;
                    self.large_files_scanned_min_age = None;
                    let base = broomie_i18n::tr(lang, "disk.hidden_insight_result_ok");
                    let msg = if result.reclaimed_bytes > 0 {
                        tr_fmt(
                            lang,
                            "gui_m.core.hidden_insight_freed",
                            &[
                                ("base", base),
                                ("label", &insight_label),
                                (
                                    "bytes",
                                    &format_bytes_localized(lang, result.reclaimed_bytes),
                                ),
                            ],
                        )
                    } else {
                        format!("{base} ({insight_label})")
                    };
                    let detail = if !result.stdout.is_empty() {
                        Some(result.stdout.clone())
                    } else if !result.stderr.is_empty() {
                        Some(result.stderr.clone())
                    } else {
                        Some(result.command_display.clone())
                    };
                    self.status_message = msg.clone();
                    self.push_toast(
                        GuiToastLevel::Success,
                        tr(lang, "disk.hidden_insights_title"),
                        msg,
                        detail,
                    );
                } else {
                    let err_reason = result
                        .error
                        .clone()
                        .filter(|s| !s.is_empty())
                        .or_else(|| (!result.stderr.is_empty()).then(|| result.stderr.clone()))
                        .unwrap_or_else(|| tr(lang, "gui_m.core.cleanup_cmd_failed").to_string());
                    let msg = format!(
                        "{} ({insight_label}): {err_reason}",
                        broomie_i18n::tr(lang, "disk.hidden_insight_result_fail")
                    );
                    let exit_str = result
                        .exit_code
                        .map_or_else(|| "none".to_string(), |c| c.to_string());
                    let diag_detail = format!(
                        "insight_id={}\ncommand={}\nexit_code={exit_str}\nstdout={}\nstderr={}",
                        result.insight_id, result.command_display, result.stdout, result.stderr
                    );
                    let entry = self.make_diagnostic(
                        DiagnosticLevel::Error,
                        "broomie_core::hidden_insights",
                        msg.clone(),
                        Some(diag_detail),
                    );
                    self.push_diagnostic(entry, true);
                    self.status_message = msg.clone();
                    self.push_toast(
                        GuiToastLevel::Error,
                        tr(lang, "disk.hidden_insights_title"),
                        msg,
                        Some(result.command_display.clone()),
                    );
                }
                self.last_hidden_insight_result = Some(result);
            }
            CoreEvent::LargeOldReady(entries) => {
                let lang = self.active_lang();
                self.status_message =
                    tr_plural_fmt(lang, "gui_p.core.large_old_files", entries.len(), &[]);
                self.large_files_scanned_root =
                    Some(self.pending_large_files_root.take().unwrap_or_else(|| {
                        if !self.disk_root.as_os_str().is_empty() {
                            self.disk_root.clone()
                        } else {
                            self.disk_scanned_root.clone().unwrap_or_default()
                        }
                    }));
                self.large_files = entries;
                self.rebuild_large_files_cache();
                let present: BTreeSet<PathBuf> =
                    self.large_files.iter().map(|e| e.path.clone()).collect();
                self.selected_large_paths
                    .retain(|path| present.contains(path));
                if self
                    .large_inspect_path
                    .as_ref()
                    .is_some_and(|path| !present.contains(path))
                {
                    self.large_inspect_path = None;
                }
                self.busy = false;
            }
            CoreEvent::HygieneReady(hygiene) => {
                let lang = self.active_lang();
                let dirs =
                    tr_plural_fmt(lang, "gui_p.core.empty_dirs", hygiene.empty_dirs.len(), &[]);
                let links = tr_plural_fmt(
                    lang,
                    "gui_p.core.broken_symlinks",
                    hygiene.broken_symlinks.len(),
                    &[],
                );
                self.status_message = tr_fmt(
                    lang,
                    "gui_m.core.hygiene_summary",
                    &[("dirs", &dirs), ("links", &links)],
                );
                let present: BTreeSet<PathBuf> = hygiene
                    .empty_dirs
                    .iter()
                    .chain(hygiene.broken_symlinks.iter())
                    .cloned()
                    .collect();
                self.selected_hygiene_paths.retain(|p| present.contains(p));
                self.hygiene = Some(hygiene);
                self.busy = false;
            }
            CoreEvent::DuplicatesReady {
                duplicates,
                hygiene,
            } => {
                let lang = self.active_lang();
                let groups =
                    tr_plural_fmt(lang, "gui_p.core.dup_groups", duplicates.groups.len(), &[]);
                let dirs =
                    tr_plural_fmt(lang, "gui_p.core.empty_dirs", hygiene.empty_dirs.len(), &[]);
                let links = tr_plural_fmt(
                    lang,
                    "gui_p.core.broken_symlinks",
                    hygiene.broken_symlinks.len(),
                    &[],
                );
                self.status_message = tr_fmt(
                    lang,
                    "gui_m.core.duplicates_summary",
                    &[
                        ("groups", &groups),
                        (
                            "bytes",
                            &format_bytes_localized(lang, duplicates.total_wasted_bytes),
                        ),
                        ("dirs", &dirs),
                        ("links", &links),
                    ],
                );
                self.duplicates = Some(duplicates);
                self.hygiene = Some(hygiene);
                self.prune_dupe_selection();
                if let Some(hyg) = &self.hygiene {
                    let present: BTreeSet<PathBuf> = hyg
                        .empty_dirs
                        .iter()
                        .chain(hyg.broken_symlinks.iter())
                        .cloned()
                        .collect();
                    self.selected_hygiene_paths.retain(|p| present.contains(p));
                }
                self.busy = false;
            }
            CoreEvent::RadarTimerUpdated(status) => {
                let lang = self.active_lang();
                self.status_message = tr_fmt(
                    lang,
                    "gui_m.core.radar_timer_updated",
                    &[("backend", &status.backend), ("detail", &status.detail)],
                );
                self.radar_timer = Some(status);
                self.busy = false;
            }
            CoreEvent::AuditLogsReady(logs) => {
                let lang = self.active_lang();
                self.status_message =
                    tr_plural_fmt(lang, "gui_p.core.audit_records", logs.len(), &[]);
                self.audit_logs = logs;
                self.rebuild_audit_cache();
                self.mark_section_loaded(GuiSection::JunkRadar);
                self.busy = false;
            }
            CoreEvent::DiagnosticLogsReady(entries) => {
                let lang = self.active_lang();
                let count = entries.len();
                self.merge_diagnostic_logs(entries);
                self.status_message = tr_plural_fmt(lang, "gui_p.core.diag_entries", count, &[]);
                self.mark_section_loaded(GuiSection::Logs);
                self.busy = false;
            }
            CoreEvent::StartupListReady(entries) => {
                let lang = self.active_lang();
                self.status_message =
                    tr_plural_fmt(lang, "gui_p.core.startup_entries", entries.len(), &[]);
                self.startup_entries = entries;
                self.busy = false;
            }
            CoreEvent::StartupUpdated { id, enabled } => {
                for entry in &mut self.startup_entries {
                    if entry.id == id {
                        entry.enabled = enabled;
                    }
                }
                let lang = self.active_lang();
                let state = tr(
                    lang,
                    if enabled {
                        "gui_m.core.state_enabled"
                    } else {
                        "gui_m.core.state_disabled"
                    },
                );
                self.status_message = tr_fmt(
                    lang,
                    "gui_m.core.startup_updated",
                    &[("id", &id), ("state", state)],
                );
                self.push_toast(
                    GuiToastLevel::Success,
                    tr(lang, "toast.source.startup"),
                    self.status_message.clone(),
                    None,
                );
                self.busy = false;
            }
            CoreEvent::UninstallerReady { apps, remnants } => {
                let lang = self.active_lang();
                let apps_label = tr_plural_fmt(lang, "gui_p.core.apps_count", apps.len(), &[]);
                let remnants_label =
                    tr_plural_fmt(lang, "gui_p.core.remnants_count", remnants.len(), &[]);
                self.status_message = tr_fmt(
                    lang,
                    "gui_m.core.uninstaller_ready",
                    &[("apps", &apps_label), ("remnants", &remnants_label)],
                );
                let dropped_match = self
                    .pending_dropped_app_path
                    .as_deref()
                    .and_then(|p| match_installed_app_for_bundle(&apps, p));
                if let Some(matched_id) = dropped_match {
                    self.pending_dropped_app_path = None;
                    self.selected_app_id = Some(matched_id);
                    self.apps_search_query.clear();
                    #[cfg(feature = "rune-ui")]
                    {
                        self.widgets.apps_search_edit.clear();
                        self.widgets.inspector_pane.set_open(true);
                    }
                } else {
                    let keep_selected = self
                        .selected_app_id
                        .as_ref()
                        .is_some_and(|id| apps.iter().any(|a| &a.identifier == id));
                    if !keep_selected {
                        self.selected_app_id = apps.first().map(|a| a.identifier.clone());
                    }
                }
                self.installed_apps = apps;
                self.app_remnants = remnants;
                self.rebuild_apps_cache();
                self.mark_section_loaded(GuiSection::AppsStartup);
                self.busy = false;
            }
            CoreEvent::AppLeftoversReady {
                app_identifier,
                remnants,
            } => {
                if let Some(review) = &mut self.uninstall_review
                    && (review.app.identifier.eq_ignore_ascii_case(&app_identifier)
                        || review.app.name.eq_ignore_ascii_case(&app_identifier))
                {
                    review.scanning = false;
                    review.scan_error = None;
                    review.leftovers = remnants
                        .into_iter()
                        .map(|remnant| {
                            let is_personal_data =
                                broomie_core::analyzer::is_personal_user_data_remnant(
                                    &remnant.path,
                                    remnant.kind,
                                );
                            let selected = !self.uninstall_keep_data || !is_personal_data;
                            UninstallLeftoverChoice {
                                remnant,
                                selected,
                                is_personal_data,
                            }
                        })
                        .collect();
                }
                self.sync_uninstall_modal_totals();
                self.busy = false;
            }
            CoreEvent::UninstallConfigRefsReady {
                app_identifier,
                refs,
                official_warning,
            } => {
                let lang = self.active_lang();
                if let Some(warning) = &official_warning {
                    self.push_toast(
                        GuiToastLevel::Warn,
                        tr(lang, "toast.source.uninstaller"),
                        format!("{app_identifier}: {warning}"),
                        None,
                    );
                    self.status_message = tr_fmt(
                        lang,
                        "gui_m.core.uninstaller_warning",
                        &[("app", &app_identifier), ("warning", warning)],
                    );
                }
                if !refs.is_empty() {
                    let first = &refs[0];
                    let detail = refs
                        .iter()
                        .map(|r| format!("{}:{} ({})", r.file.display(), r.line, r.matched_token))
                        .collect::<Vec<_>>()
                        .join("\n");
                    self.push_toast(
                        GuiToastLevel::Info,
                        tr(lang, "toast.source.uninstaller"),
                        tr_plural_fmt(
                            lang,
                            "gui_p.toast.uninstaller_config_refs",
                            refs.len(),
                            &[
                                ("app", &app_identifier),
                                ("file", &first.file.display().to_string()),
                                ("line", &first.line.to_string()),
                            ],
                        ),
                        Some(detail),
                    );
                    if official_warning.is_none() {
                        self.status_message = tr_plural_fmt(
                            lang,
                            "gui_p.core.found_config_refs",
                            refs.len(),
                            &[("app", &app_identifier)],
                        );
                    }
                }
                self.last_uninstall_refs = Some((app_identifier, refs, official_warning));
                self.busy = false;
            }
            CoreEvent::OptimizationsReady(report) => {
                let keep_selected = self
                    .selected_opt_id
                    .as_ref()
                    .is_some_and(|id| report.recommendations.iter().any(|r| &r.id == id));
                if !keep_selected {
                    self.selected_opt_id = report.recommendations.first().map(|r| r.id.clone());
                }
                if let Some(pending) = &self.pending_opt_confirm
                    && !report.recommendations.iter().any(|r| r.id == pending.id)
                {
                    self.pending_opt_confirm = None;
                }
                let lang = self.active_lang();
                let recs = tr_plural_fmt(
                    lang,
                    "gui_p.core.recommendations",
                    report.recommendations.len(),
                    &[],
                );
                let rules =
                    tr_plural_fmt(lang, "gui_p.core.rules_scanned", report.scanned_rules, &[]);
                self.status_message = tr_fmt(
                    lang,
                    "gui_m.core.opt_scan_complete",
                    &[("recs", &recs), ("rules", &rules)],
                );
                self.optimizations = Some(report);
                self.reset_list_page(GuiListKind::OptimizeRules);
                self.mark_section_loaded(GuiSection::Optimize);
                self.busy = false;
            }
            CoreEvent::OptimizationApplied(res) => {
                self.clear_pending_passwordless_fallback();
                self.pending_cached_elevation_fallback = None;
                if matches!(
                    res.outcome,
                    OptimizationOutcome::Applied | OptimizationOutcome::Unchanged
                ) {
                    self.promote_pending_elevation_password();
                } else {
                    self.clear_pending_elevation_password_only();
                }
                self.pending_opt_confirm = None;
                self.elevation_prompt = None;
                let lang = self.active_lang();
                let opt_src = tr(lang, "nav.section.optimize");
                match res.outcome {
                    OptimizationOutcome::Applied => {
                        self.push_toast(
                            GuiToastLevel::Success,
                            opt_src,
                            format!("{}: {}", res.title, res.detail),
                            None,
                        );
                    }
                    OptimizationOutcome::DryRun => {
                        self.push_toast(
                            GuiToastLevel::Info,
                            opt_src,
                            tr_fmt(
                                lang,
                                "toast.optimize.dry_run",
                                &[("title", &res.title), ("detail", &res.detail)],
                            ),
                            None,
                        );
                    }
                    OptimizationOutcome::Unchanged | OptimizationOutcome::Skipped => {
                        self.push_toast(
                            GuiToastLevel::Info,
                            opt_src,
                            format!("{}: {}", res.title, res.detail),
                            None,
                        );
                    }
                    OptimizationOutcome::Attention | OptimizationOutcome::Unavailable => {
                        self.push_toast(
                            GuiToastLevel::Warn,
                            opt_src,
                            format!("{}: {}", res.title, res.detail),
                            None,
                        );
                    }
                    OptimizationOutcome::Failed => {
                        let entry = self.make_diagnostic(
                            DiagnosticLevel::Error,
                            "broomie_gui::optimize",
                            format!("Optimization '{}' failed: {}", res.title, res.detail),
                            Some(format!(
                                "id={}\noutcome={}\ndry_run={}\ndetail={}",
                                res.id,
                                format_optimization_outcome(res.outcome),
                                res.dry_run,
                                res.detail
                            )),
                        );
                        self.push_diagnostic(entry, false);
                        self.push_toast(
                            GuiToastLevel::Error,
                            opt_src,
                            tr_fmt(
                                lang,
                                "toast.optimize.failed",
                                &[("title", &res.title), ("detail", &res.detail)],
                            ),
                            None,
                        );
                    }
                }
                let outcome_label = format_optimization_outcome_localized(lang, res.outcome);
                self.status_message = tr_fmt(
                    lang,
                    "gui_m.core.opt_applied_status",
                    &[
                        ("title", &res.title),
                        ("outcome", outcome_label),
                        ("detail", &res.detail),
                    ],
                );
                self.last_opt_result = Some(res);
                self.busy = false;
            }
            CoreEvent::SmartCareReady(report) => {
                let lang = self.active_lang();
                self.smart_care_scanning = false;
                let safe_count = report.safe_clean_items.len();
                let safe_bytes = report.safe_reclaimable_bytes;
                let safe_label = tr_plural_fmt(lang, "gui_p.core.safe_items", safe_count, &[]);
                let opts_label = tr_plural_fmt(
                    lang,
                    "gui_p.core.optimizations",
                    report.optimizations.recommendations.len(),
                    &[],
                );
                let summary_msg = tr_fmt(
                    lang,
                    "gui_m.core.smart_care_ready",
                    &[
                        ("safe", &safe_label),
                        ("bytes", &format_bytes_localized(lang, safe_bytes)),
                        ("skipped", &report.skipped_non_safe_count.to_string()),
                        ("opts", &opts_label),
                    ],
                );
                self.status_message = summary_msg.clone();
                self.smart_care_report = Some(*report);
                self.mark_section_loaded(GuiSection::Dashboard);
                self.busy = false;
                if std::mem::take(&mut self.smart_care_auto_prompt_after_scan) {
                    self.open_smart_care_confirm_modal_or_feedback();
                } else {
                    self.push_toast(
                        if safe_count > 0 {
                            GuiToastLevel::Success
                        } else {
                            GuiToastLevel::Info
                        },
                        tr(lang, "gui_m.core.smart_care_title"),
                        summary_msg,
                        None,
                    );
                }
            }
            CoreEvent::SmartCareApplied(res) => {
                self.smart_care_applying = false;
                self.clean_summary = Some(res.clean_summary.clone());
                if !res.dry_run && res.clean_summary.mode != DeletionMode::DryRun {
                    if res.clean_summary.succeeded_count > 0 {
                        self.recovery.loaded_once = false;
                        self.tray_analytics_dirty = true;
                    }
                    if res.clean_summary.mode == DeletionMode::Trash
                        && res.clean_summary.freed_bytes > 0
                    {
                        self.post_clean_trash_pending_bytes = self
                            .post_clean_trash_pending_bytes
                            .saturating_add(res.clean_summary.freed_bytes);
                        self.recovery_trash_reload_needed = true;
                    }
                    self.prune_cleaned_outcomes(&res.clean_summary);
                    self.post_clean_impact_dismissed = false;
                    if self.last_health_score_before_clean.is_none() {
                        self.last_health_score_before_clean = self
                            .smart_care_report
                            .as_ref()
                            .and_then(|r| r.pre_health.as_ref().map(|h| h.score))
                            .or_else(|| self.health_score().map(|h| h.score));
                    }
                }
                let lang = self.active_lang();
                let pre_score = self
                    .smart_care_report
                    .as_ref()
                    .and_then(|r| r.pre_health.as_ref().map(|h| h.score))
                    .or_else(|| self.health_score().map(|h| h.score));
                let post_score = res.post_health.as_ref().map(|h| h.score);
                let health_label = match (pre_score, post_score) {
                    (Some(pre), Some(post)) => tr_fmt(
                        lang,
                        "gui_m.core.health_delta_pair",
                        &[("pre", &pre.to_string()), ("post", &post.to_string())],
                    ),
                    (None, Some(post)) => tr_fmt(
                        lang,
                        "gui_m.core.health_delta_post",
                        &[("post", &post.to_string())],
                    ),
                    (Some(pre), None) => tr_fmt(
                        lang,
                        "gui_m.core.health_delta_pre",
                        &[("pre", &pre.to_string())],
                    ),
                    (None, None) => tr(lang, "gui_m.core.health_delta_na").to_string(),
                };
                if res.clean_summary.failed_count > 0 {
                    self.record_clean_failures(
                        "broomie_gui::smart_care",
                        &tr_plural_fmt(
                            lang,
                            "gui_p.clean_failures",
                            res.clean_summary.failed_count,
                            &[],
                        ),
                        &res.clean_summary,
                    );
                    self.push_toast(
                        GuiToastLevel::Error,
                        tr(lang, "dash.smart_care_label"),
                        format!(
                            "{} • {health_label}",
                            tr_plural_fmt(
                                lang,
                                "gui_p.toast.smart_care_failed",
                                res.clean_summary.failed_count,
                                &[
                                    ("succeeded", &res.clean_summary.succeeded_count.to_string()),
                                    (
                                        "bytes",
                                        &format_bytes_localized(
                                            lang,
                                            res.clean_summary.freed_bytes
                                        ),
                                    ),
                                ],
                            ),
                        ),
                        None,
                    );
                } else {
                    let dry_tag = if res.dry_run {
                        tr(lang, "recovery.tag_dry_run")
                    } else {
                        ""
                    };
                    let undo_session = if !res.dry_run
                        && res.clean_summary.mode == DeletionMode::Trash
                        && res.clean_summary.succeeded_count > 0
                        && !res.clean_summary.session_id.is_empty()
                    {
                        Some(res.clean_summary.session_id.clone())
                    } else {
                        None
                    };
                    self.push_toast_with_undo(
                        GuiToastLevel::Success,
                        tr(lang, "dash.smart_care_label"),
                        tr_plural_fmt(
                            lang,
                            "gui_p.toast.smart_care_done",
                            res.clean_summary.succeeded_count,
                            &[
                                ("tag", dry_tag),
                                (
                                    "bytes",
                                    &format_bytes_localized(lang, res.clean_summary.freed_bytes),
                                ),
                                ("skipped", &res.skipped_non_safe_or_elevated.to_string()),
                                ("health", &health_label),
                            ],
                        ),
                        None,
                        undo_session,
                    );
                }
                self.status_message = tr_fmt(
                    lang,
                    "gui_m.core.smart_care_applied",
                    &[
                        (
                            "mode",
                            format_deletion_mode_localized(lang, res.clean_summary.mode),
                        ),
                        (
                            "bytes",
                            &format_bytes_localized(lang, res.clean_summary.freed_bytes),
                        ),
                        ("succeeded", &res.clean_summary.succeeded_count.to_string()),
                        ("skipped", &res.skipped_non_safe_or_elevated.to_string()),
                        ("failed", &res.clean_summary.failed_count.to_string()),
                        ("health", &health_label),
                    ],
                );
                self.last_smart_care_result = Some(*res);
                self.busy = false;
            }
            CoreEvent::HygieneProfileCompleted {
                profile_name,
                summary,
            } => {
                if summary.mode != DeletionMode::DryRun {
                    if summary.succeeded_count > 0 {
                        self.recovery.loaded_once = false;
                    }
                    let (_, trashed_bytes) = summary.trashed_totals();
                    if summary.mode == DeletionMode::Trash && trashed_bytes > 0 {
                        self.post_clean_trash_pending_bytes = self
                            .post_clean_trash_pending_bytes
                            .saturating_add(trashed_bytes);
                        self.recovery_trash_reload_needed = true;
                    }
                    self.hygiene_last_runs
                        .insert(profile_name.clone(), chrono::Utc::now().to_rfc3339());
                    self.prune_cleaned_outcomes(&summary);
                }
                let lang = self.active_lang();
                if summary.failed_count > 0 {
                    self.record_clean_failures(
                        "broomie_gui::hygiene",
                        &format!(
                            "{} ({profile_name})",
                            tr_plural_fmt(lang, "gui_p.clean_failures", summary.failed_count, &[])
                        ),
                        &summary,
                    );
                    self.push_toast(
                        GuiToastLevel::Error,
                        tr(lang, "toast.source.hygiene"),
                        tr_plural_fmt(
                            lang,
                            "gui_p.toast.hygiene_failed",
                            summary.failed_count,
                            &[
                                ("profile", &profile_name),
                                ("succeeded", &summary.succeeded_count.to_string()),
                                ("bytes", &format_bytes_localized(lang, summary.freed_bytes)),
                            ],
                        ),
                        None,
                    );
                } else {
                    self.push_toast(
                        GuiToastLevel::Success,
                        tr(lang, "toast.source.hygiene"),
                        tr_plural_fmt(
                            lang,
                            "gui_p.toast.hygiene_done",
                            summary.succeeded_count,
                            &[
                                ("profile", &profile_name),
                                ("bytes", &format_bytes_localized(lang, summary.freed_bytes)),
                            ],
                        ),
                        None,
                    );
                }
                self.status_message = tr_fmt(
                    lang,
                    "gui_m.core.hygiene_completed",
                    &[
                        ("profile", &profile_name),
                        ("mode", format_deletion_mode_localized(lang, summary.mode)),
                        ("bytes", &format_bytes_localized(lang, summary.freed_bytes)),
                        ("succeeded", &summary.succeeded_count.to_string()),
                        ("skipped", &summary.skipped_count.to_string()),
                        ("failed", &summary.failed_count.to_string()),
                    ],
                );
                self.clean_summary = Some(summary);
                self.busy = false;
            }
            CoreEvent::OrphanedAppDataReady(entries) => {
                let lang = self.active_lang();
                let total_bytes: u64 = entries.iter().map(|e| e.size_bytes).sum();
                self.status_message = tr_plural_fmt(
                    lang,
                    "gui_p.core.orphaned_app_data",
                    entries.len(),
                    &[("bytes", &format_bytes_localized(lang, total_bytes))],
                );
                let present: BTreeSet<String> = entries.iter().map(|e| e.id.clone()).collect();
                self.selected_orphan_ids.retain(|id| present.contains(id));
                if let Some(sel) = &self.selected_orphan_id
                    && !present.contains(sel)
                {
                    self.selected_orphan_id = None;
                }
                self.orphaned_app_data = entries;
                self.busy = false;
            }
            CoreEvent::OutdatedPackagesReady(report) => {
                let lang = self.active_lang();
                let updates =
                    tr_plural_fmt(lang, "gui_p.core.updates_count", report.packages.len(), &[]);
                let managers = tr_plural_fmt(
                    lang,
                    "gui_p.core.managers_count",
                    report.checked_managers.len(),
                    &[],
                );
                self.status_message = tr_fmt(
                    lang,
                    "gui_m.core.outdated_packages",
                    &[("updates", &updates), ("managers", &managers)],
                );
                self.outdated_report = Some(report);
                self.busy = false;
            }
            CoreEvent::HardwareHealthReady(snapshot) => {
                let lang = self.active_lang();
                let battery_summary = snapshot
                    .battery
                    .as_ref()
                    .map(|b| tr_fmt(lang, "gui_m.core.battery_detail", &[("detail", &b.detail)]))
                    .unwrap_or_else(|| tr(lang, "gui_m.core.no_battery").to_string());
                let disks = tr_plural_fmt(
                    lang,
                    "gui_p.core.smart_disks",
                    snapshot.smart_disks.len(),
                    &[],
                );
                self.status_message = tr_fmt(
                    lang,
                    "gui_m.core.hardware_health",
                    &[("disks", &disks), ("battery", &battery_summary)],
                );
                self.hardware_health = Some(snapshot);
                self.busy = false;
            }
            CoreEvent::ProcessNetworkReady(summaries) => {
                let lang = self.active_lang();
                self.status_message =
                    tr_plural_fmt(lang, "gui_p.core.active_processes", summaries.len(), &[]);
                self.process_network = summaries;
                self.rebuild_process_cache();
                self.busy = false;
            }
            CoreEvent::MediaDuplicatesReady(report) => {
                let lang = self.active_lang();
                let groups = tr_plural_fmt(lang, "gui_p.core.dup_groups", report.groups.len(), &[]);
                let images = tr_plural_fmt(
                    lang,
                    "gui_p.core.images_count",
                    usize::try_from(report.scanned_images).unwrap_or(usize::MAX),
                    &[],
                );
                self.status_message = tr_fmt(
                    lang,
                    "gui_m.core.media_duplicates",
                    &[
                        ("groups", &groups),
                        (
                            "bytes",
                            &format_bytes_localized(lang, report.total_wasted_bytes),
                        ),
                        ("images", &images),
                        ("audio", &report.scanned_audio.to_string()),
                        ("video", &report.scanned_video.to_string()),
                    ],
                );
                self.media_quality_by_path.clear();
                self.media_quality_gen = self.media_quality_gen.wrapping_add(1);
                self.media_duplicates = Some(report);
                self.reset_list_page(GuiListKind::DiskMediaDupes);
                self.media_thumbnails_requested.clear();
                self.media_thumbnails_failed.clear();
                // Perceptual Media Dupes 2.0 invariant: NEVER auto-select similars on scan.
                self.prune_media_selection();
                self.busy = false;
            }
            CoreEvent::BrokenFilesReady(report) => {
                let lang = self.active_lang();
                let broken = tr_plural_fmt(
                    lang,
                    "gui_p.core.broken_files",
                    report.broken_files.len(),
                    &[],
                );
                let exts = tr_plural_fmt(
                    lang,
                    "gui_p.core.mismatched_exts",
                    report.bad_extensions.len(),
                    &[],
                );
                self.status_message = tr_fmt(
                    lang,
                    "gui_m.core.integrity_scan",
                    &[
                        ("broken", &broken),
                        ("exts", &exts),
                        ("scanned", &report.scanned_files.to_string()),
                    ],
                );
                let present: BTreeSet<PathBuf> = report
                    .broken_files
                    .iter()
                    .map(|e| e.path.clone())
                    .chain(report.bad_extensions.iter().map(|e| e.path.clone()))
                    .collect();
                self.selected_broken_paths
                    .retain(|path| present.contains(path));
                self.broken_files = Some(report);
                self.busy = false;
            }
            CoreEvent::SentinelEventsReady(events) => {
                let lang = self.active_lang();
                self.status_message =
                    tr_plural_fmt(lang, "gui_p.core.sentinel_events", events.len(), &[]);
                self.sentinel_events = events;
                self.reset_list_page(GuiListKind::RadarSentinelEvents);
                self.busy = false;
            }
            CoreEvent::SentinelStatusReady(status) => {
                let lang = self.active_lang();
                self.status_message = tr_fmt(
                    lang,
                    "gui_m.core.sentinel_status",
                    &[("backend", &status.backend), ("detail", &status.detail)],
                );
                self.sentinel_status = Some(status);
                self.busy = false;
            }
            CoreEvent::SentinelEventAcknowledged { id } => {
                let lang = self.active_lang();
                self.mark_sentinel_event_acknowledged(id);
                self.status_message = tr_fmt(
                    lang,
                    "gui_m.core.sentinel_acked",
                    &[("id", &id.to_string())],
                );
                self.push_toast(
                    GuiToastLevel::Success,
                    tr(lang, "toast.source.sentinel"),
                    tr_fmt(lang, "toast.sentinel.acked", &[("id", &id.to_string())]),
                    None,
                );
                self.busy = false;
            }
            CoreEvent::HygieneTimerUpdated {
                profile_name,
                status,
            } => {
                let lang = self.active_lang();
                self.status_message = tr_fmt(
                    lang,
                    "gui_m.core.hygiene_timer",
                    &[
                        ("profile", &profile_name),
                        ("backend", &status.backend),
                        ("detail", &status.detail),
                    ],
                );
                if let Some(last) = &status.last_run_at {
                    self.hygiene_last_runs
                        .insert(profile_name.clone(), last.clone());
                }
                self.hygiene_timers.insert(profile_name, status);
                self.busy = false;
            }
            CoreEvent::ExternalVolumeScanned {
                root,
                items,
                total_bytes,
                duration_ms,
            } => {
                let lang = self.active_lang();
                self.cleaner_item_outcomes.clear();
                self.clean_banner_visible = false;
                let items_label = tr_plural_fmt(lang, "gui_p.items", items.len(), &[]);
                self.status_message = tr_fmt(
                    lang,
                    "gui_m.core.external_vol",
                    &[
                        ("path", &root.display().to_string()),
                        ("items", &items_label),
                        ("bytes", &format_bytes_localized(lang, total_bytes)),
                    ],
                );
                let present: BTreeSet<String> = items.iter().map(|i| i.id.clone()).collect();
                self.selected_external_ids.retain(|id| present.contains(id));
                for item in &items {
                    if item.selected_by_default {
                        self.selected_external_ids.insert(item.id.clone());
                    }
                }
                self.external_volume_root = Some(root);
                self.external_items = items;
                self.external_total_bytes = total_bytes;
                self.external_scan_duration_ms = Some(duration_ms);
                self.busy = false;
            }
            CoreEvent::UpdateCheckReady(res) => {
                self.update_checking = false;
                let prev_latest = self
                    .update_check
                    .as_ref()
                    .filter(|u| u.update_available)
                    .map(|u| u.latest_version.as_str());
                let skipped = res.update_available
                    && self.config.is_update_version_skipped(&res.latest_version);
                if res.update_available && skipped {
                    self.update_banner_dismissed = true;
                } else if res.update_available && prev_latest != Some(res.latest_version.as_str()) {
                    self.update_banner_dismissed = false;
                }
                let lang = self.active_lang();
                self.status_message = if res.update_available {
                    tr_fmt(
                        lang,
                        "gui_m.core.update_available",
                        &[("ver", &res.latest_version)],
                    )
                } else {
                    tr_fmt(
                        lang,
                        "gui_m.core.up_to_date",
                        &[("ver", &res.current_version)],
                    )
                };
                let force_after = std::mem::take(&mut self.update_force_after_check);
                let prompt_after = std::mem::take(&mut self.update_prompt_after_check);
                let latest_snapshot = (*res).clone();
                if force_after || prompt_after {
                    if res.update_available {
                        if !self.update_applying && self.confirm_modal.is_none() {
                            self.update_available_modal = None;
                            self.update_modal_pending = false;
                            let bg_items = self.active_background_work_for_update();
                            self.confirm_modal =
                                Some(build_apply_update_confirm_modal_with_background(
                                    lang,
                                    &res,
                                    self.update_method,
                                    &bg_items,
                                    force_after,
                                ));
                        }
                    } else {
                        self.push_toast(
                            GuiToastLevel::Info,
                            tr(lang, "nav.section.update"),
                            format!(
                                "{} (v{})",
                                tr(lang, "update.up_to_date"),
                                res.current_version
                            ),
                            None,
                        );
                    }
                }
                self.update_check = Some(*res);
                if !(force_after || prompt_after) && self.should_open_update_popup(&latest_snapshot)
                {
                    if self.has_active_modal_for_update_popup() {
                        self.update_modal_pending = true;
                    } else {
                        self.update_available_modal = Some(latest_snapshot);
                        self.update_modal_pending = false;
                    }
                } else if !latest_snapshot.update_available || skipped {
                    self.update_available_modal = None;
                    self.update_modal_pending = false;
                }
                self.busy = false;
            }
            CoreEvent::UpdateProgress(progress) => {
                self.update_applying = progress.stage != UpdateStage::Completed;
                self.status_message = format!(
                    "{} ({:.0}%)",
                    tr(self.active_lang(), progress.stage.i18n_key()),
                    progress.overall_fraction() * 100.0
                );
                self.update_progress = Some(progress);
            }
            CoreEvent::UpdateApplied(res) => {
                let lang = self.active_lang();
                self.update_applying = false;
                self.update_banner_dismissed = true;
                self.update_available_modal = None;
                self.update_modal_pending = false;
                self.update_progress = Some(UpdateProgress::stage(
                    UpdateStage::Completed,
                    format!("v{} -> v{}", res.previous_version, res.new_version),
                ));
                self.status_message = format!(
                    "{} v{} -> v{}",
                    tr(lang, "update.applied_title"),
                    res.previous_version,
                    res.new_version
                );
                self.push_toast(
                    GuiToastLevel::Success,
                    tr(lang, "nav.section.update"),
                    format!(
                        "{} {}",
                        self.status_message,
                        tr(lang, "update.restart_hint")
                    ),
                    None,
                );
                self.last_update_apply = Some(res);
                self.busy = false;
            }
            CoreEvent::TouchIdStatusReady(status) => {
                let lang = self.active_lang();
                let state = tr(
                    lang,
                    if status.enabled {
                        "gui_m.core.state_enabled"
                    } else {
                        "gui_m.core.state_disabled"
                    },
                );
                self.status_message =
                    tr_fmt(lang, "gui_m.core.touchid_status", &[("state", state)]);
                self.touchid_status = Some(status);
                self.sync_touchid_permission();
                self.busy = false;
            }
            CoreEvent::SystemPermissionsProbed(mut snapshot) => {
                if snapshot.last_action_note.is_none() {
                    snapshot.last_action_note = self.permissions_snapshot.last_action_note.take();
                }
                self.permissions_snapshot = snapshot;
                self.sync_touchid_permission();
                self.permissions_busy = false;
                self.busy = false;
            }
            CoreEvent::TouchIdUpdated {
                status,
                dry_run,
                detail,
            } => {
                self.clear_pending_passwordless_fallback();
                self.pending_cached_elevation_fallback = None;
                if !dry_run {
                    self.promote_pending_elevation_password();
                } else {
                    self.clear_pending_elevation_password_only();
                }
                self.elevation_prompt = None;
                let lang = self.active_lang();
                let tag = if dry_run {
                    tr(lang, "gui_m.dispatch.dry_run_paren")
                } else {
                    ""
                };
                self.status_message = tr_fmt(
                    lang,
                    "gui_m.core.touchid_updated",
                    &[("tag", tag), ("detail", &detail)],
                );
                self.push_toast(
                    GuiToastLevel::Info,
                    tr(lang, "toast.source.touch_id"),
                    self.status_message.clone(),
                    None,
                );
                self.touchid_status = Some(status);
                self.last_touchid_detail = Some(detail);
                self.sync_touchid_permission();
                self.busy = false;
            }
            CoreEvent::SlimCandidatesReady(candidates) => {
                let lang = self.active_lang();
                let total_reclaim: u64 = candidates.iter().map(|c| c.reclaimable_bytes).sum();
                let cand_label =
                    tr_plural_fmt(lang, "gui_p.core.candidates_count", candidates.len(), &[]);
                self.status_message = tr_fmt(
                    lang,
                    "gui_m.core.slim_candidates",
                    &[
                        ("candidates", &cand_label),
                        ("bytes", &format_bytes_localized(lang, total_reclaim)),
                    ],
                );
                let present: BTreeSet<PathBuf> =
                    candidates.iter().map(|c| c.bundle_path.clone()).collect();
                self.selected_slim_paths
                    .retain(|path| present.contains(path));
                self.slim_candidates = candidates;
                self.busy = false;
            }
            CoreEvent::SlimApplied(outcomes) => {
                self.clear_pending_passwordless_fallback();
                self.pending_cached_elevation_fallback = None;
                if !outcomes.is_empty()
                    && outcomes
                        .iter()
                        .any(|o| o.error.is_none() && o.binaries_slimmed > 0)
                {
                    self.promote_pending_elevation_password();
                } else {
                    self.clear_pending_elevation_password_only();
                }
                self.elevation_prompt = None;
                let succeeded = outcomes.iter().filter(|o| o.error.is_none()).count();
                let failed = outcomes.iter().filter(|o| o.error.is_some()).count();
                let lang = self.active_lang();
                let bundles_label = tr_plural_fmt(lang, "gui_p.core.bundles_count", succeeded, &[]);
                self.status_message = tr_fmt(
                    lang,
                    "gui_m.core.slim_applied",
                    &[("bundles", &bundles_label), ("failed", &failed.to_string())],
                );
                let level = if failed > 0 {
                    GuiToastLevel::Warn
                } else {
                    GuiToastLevel::Success
                };
                self.push_toast(
                    level,
                    tr(lang, "toast.source.slimmer"),
                    self.status_message.clone(),
                    None,
                );
                self.last_slim_outcomes = outcomes;
                self.busy = false;
            }
            CoreEvent::TrashUndoReady {
                sessions,
                items,
                permission_notices,
            } => {
                let lang = self.active_lang();
                let sessions_label =
                    tr_plural_fmt(lang, "gui_p.core.audit_sessions", sessions.len(), &[]);
                let items_label = tr_plural_fmt(lang, "gui_p.core.trash_items", items.len(), &[]);
                let key = if permission_notices.is_empty() {
                    "gui_m.core.recovery_trash_summary"
                } else {
                    "gui_m.core.recovery_trash_summary_fda"
                };
                self.status_message = tr_fmt(
                    lang,
                    key,
                    &[("sessions", &sessions_label), ("items", &items_label)],
                );
                let live_ids: BTreeSet<String> = items.iter().map(|i| i.id.clone()).collect();
                self.recovery
                    .selected_trash_ids
                    .retain(|id| live_ids.contains(id));
                self.recovery.audit_undo_sessions = sessions;
                self.recovery.trash_items = items;
                self.recovery.rebuild_trash_cache(&self.search_query);
                self.recovery.trash_permission_notices = permission_notices;
                if self.recovery.trash_items.is_empty()
                    && self.recovery.trash_permission_notices.is_empty()
                {
                    self.post_clean_trash_pending_bytes = 0;
                }
                self.recovery.loaded_once = true;
                self.recovery_trash_reload_needed = false;
                self.recovery_trash_scanning = false;
                self.mark_section_loaded(GuiSection::Recovery);
                self.busy = false;
                if let Some(modal) = &self.confirm_modal
                    && matches!(modal.action, GuiConfirmAction::EmptyTrash)
                {
                    let is_dry_run = modal.mode == Some(DeletionMode::DryRun);
                    let (item_count, total_bytes) = self.os_trash_totals();
                    if !is_dry_run
                        && item_count == 0
                        && self.post_clean_trash_pending_bytes == 0
                        && self.recovery.trash_permission_notices.is_empty()
                    {
                        self.confirm_modal = None;
                        let msg = tr(lang, "recovery.trash.empty_already").to_string();
                        self.status_message = msg.clone();
                        self.push_toast(
                            GuiToastLevel::Info,
                            tr(lang, "recovery.trash.empty_btn"),
                            msg,
                            None,
                        );
                    } else {
                        let mode = if is_dry_run {
                            DeletionMode::DryRun
                        } else {
                            DeletionMode::Permanent
                        };
                        let mut refreshed = build_empty_trash_confirm_modal(
                            lang,
                            item_count,
                            total_bytes,
                            self.post_clean_trash_pending_bytes,
                            mode,
                            false,
                        );
                        if !self.recovery.trash_permission_notices.is_empty() {
                            refreshed.message.push_str("\n\n");
                            refreshed.message.push_str(
                                &self
                                    .recovery
                                    .trash_permission_notices
                                    .iter()
                                    .map(|n| n.hint.as_str())
                                    .collect::<Vec<_>>()
                                    .join("\n"),
                            );
                        }
                        self.confirm_modal = Some(refreshed);
                    }
                }
            }
            CoreEvent::SnapshotsReady(snaps) => {
                let lang = self.active_lang();
                self.status_message =
                    tr_plural_fmt(lang, "gui_p.core.snapshots_detected", snaps.len(), &[]);
                if self
                    .recovery
                    .selected_snapshot_id
                    .as_ref()
                    .is_none_or(|sid| !snaps.iter().any(|s| &s.id == sid))
                {
                    self.recovery
                        .select_snapshot_root(snaps.first().map(|s| s.id.clone()));
                    if matches!(
                        self.selected_recovery_inspector_target,
                        Some(RecoveryInspectorTarget::Snapshot(_))
                    ) {
                        self.selected_recovery_inspector_target = None;
                    }
                }
                self.recovery.snapshots = snaps;
                self.busy = false;
            }
            CoreEvent::SnapshotEntriesReady {
                snapshot_id,
                rel_path,
                entries,
            } => {
                self.recovery.selected_snapshot_id = Some(snapshot_id);
                self.recovery.snapshot_rel_path = rel_path;
                self.recovery.selected_snapshot_paths.clear();
                self.recovery.snapshot_entries = entries;
                self.busy = false;
            }
            CoreEvent::RecoveryDrivesReady(drives) => {
                if self.recovery.selected_source_path.is_none()
                    && let Some(first) = drives.first()
                {
                    self.recovery.selected_source_path = Some(first.device_path.clone());
                }
                self.recovery.drives = drives;
                self.busy = false;
            }
            CoreEvent::DriveInspectionReady(inspection) => {
                let lang = self.active_lang();
                self.recovery.selected_source_path = Some(inspection.drive.device_path.clone());
                if let Some(ref notice) = inspection.permission_notice {
                    self.status_message = tr_fmt(
                        lang,
                        "gui_m.core.drive_elevation_req",
                        &[("path", &notice.path.display().to_string())],
                    );
                }
                self.recovery.inspection = Some(*inspection);
                self.busy = false;
            }
            CoreEvent::RecoverySourceHexReady {
                source_path,
                offset,
                bytes,
            } => {
                self.recovery.selected_source_path = Some(source_path);
                self.recovery.sector_hex_offset = offset;
                self.recovery.sector_hex_bytes = bytes;
                self.recovery.refresh_hex_overlays_from_bytes();
                self.busy = false;
            }
            CoreEvent::RecoveryDestinationChecked {
                source_path,
                dest_dir,
                check,
            } => {
                if self.recovery.export_dest_dir.as_ref() == Some(&dest_dir) {
                    self.recovery.dest_check =
                        Some((source_path.clone(), dest_dir.clone(), check.clone()));
                }
                if self.recovery.image_dest_path.as_ref() == Some(&dest_dir) {
                    self.recovery.image_dest_check =
                        Some((source_path.clone(), dest_dir.clone(), check.clone()));
                }
                if self.recovery.trash_restore_dest.as_ref() == Some(&dest_dir) {
                    self.recovery.trash_dest_check = Some((source_path, dest_dir, check));
                }
                self.busy = false;
            }
            CoreEvent::RecoveryScanProgress {
                session_id,
                progress,
            } => {
                let lang = self.active_lang();
                self.recovery.active_session_id = Some(session_id);
                self.recovery.scanning = true;
                self.status_message = tr_plural_fmt(
                    lang,
                    "gui_p.core.recovery_scan_prog",
                    progress.candidates_found,
                    &[("phase", &progress.phase)],
                );
                self.recovery.scan_progress = Some(progress);
            }
            CoreEvent::RecoveryCandidateFound {
                session_id,
                candidate,
            } => {
                self.recovery.active_session_id = Some(session_id);
                self.recovery.upsert_candidate(*candidate);
            }
            CoreEvent::RecoveryScanCompleted {
                session_id,
                mut summary,
                virtual_tree,
            } => {
                let lang = self.active_lang();
                self.recovery.scanning = false;
                self.recovery.active_session_id = Some(session_id);
                if !summary.candidates.is_empty() {
                    self.recovery
                        .set_candidates(std::mem::take(&mut summary.candidates));
                }
                self.recovery.virtual_tree = virtual_tree;
                if let Some(focused) = self.recovery.focused_candidate_id
                    && !self.recovery.candidate_index.contains_key(&focused)
                {
                    self.recovery.focused_candidate_id = None;
                    self.recovery.preview = None;
                    #[cfg(feature = "rune-ui")]
                    {
                        self.widgets.recovery_preview_pixels = None;
                    }
                }
                #[cfg(feature = "rune-ui")]
                self.widgets
                    .sync_recovery_tree(lang, &self.recovery.virtual_tree);
                let cand_label = tr_plural_fmt(
                    lang,
                    "gui_p.core.candidates_count",
                    self.recovery.candidates.len(),
                    &[],
                );
                self.status_message = tr_fmt(
                    lang,
                    "gui_m.core.recovery_scan_finished",
                    &[("candidates", &cand_label), ("fs", &summary.filesystem)],
                );
                self.recovery.scan_summary = Some(*summary);
                self.busy = false;
            }
            CoreEvent::DiskImageProgress(progress) => {
                let lang = self.active_lang();
                self.recovery.imaging = true;
                self.status_message = tr_fmt(
                    lang,
                    "gui_m.core.disk_imaging_prog",
                    &[
                        ("done", &format_bytes_localized(lang, progress.bytes_done)),
                        ("total", &format_bytes_localized(lang, progress.total_bytes)),
                        (
                            "bad",
                            &format_bytes_localized(lang, progress.bytes_unreadable),
                        ),
                    ],
                );
                self.recovery.image_progress = Some(progress);
            }
            CoreEvent::DiskImageCompleted(summary) => {
                let lang = self.active_lang();
                self.recovery.imaging = false;
                let level = if summary.completed && !summary.cancelled {
                    GuiToastLevel::Success
                } else {
                    GuiToastLevel::Warn
                };
                let state = tr(
                    lang,
                    if summary.cancelled {
                        "gui_m.core.disk_image_paused"
                    } else {
                        "gui_m.core.disk_image_complete"
                    },
                );
                self.status_message = tr_fmt(
                    lang,
                    "gui_m.core.disk_image_done",
                    &[
                        ("state", state),
                        (
                            "written",
                            &format_bytes_localized(lang, summary.bytes_written),
                        ),
                        (
                            "bad",
                            &format_bytes_localized(lang, summary.bytes_unreadable),
                        ),
                    ],
                );
                self.push_toast(
                    level,
                    tr(lang, "recovery.imaging.title"),
                    self.status_message.clone(),
                    Some(summary.image_path.display().to_string()),
                );
                self.recovery.image_summary = Some(summary);
                self.busy = false;
            }
            CoreEvent::RecoveryPreviewReady {
                session_id,
                candidate_id,
                preview,
            } => {
                self.recovery.active_session_id = Some(session_id);
                self.recovery.focused_candidate_id = Some(candidate_id);
                #[cfg(feature = "rune-ui")]
                self.widgets.sync_recovery_preview_pixels(&preview);
                self.recovery.preview = Some(preview);
                self.busy = false;
            }
            CoreEvent::RecoveryExportCompleted(summary) => {
                let lang = self.active_lang();
                self.recovery.exporting = false;
                if self.recovery.write_custody_manifest
                    && !summary.dry_run
                    && summary.succeeded > 0
                    && let (Some(src), Some(dest)) = (
                        self.recovery.selected_source_path.as_deref(),
                        self.recovery.export_dest_dir.as_deref(),
                    )
                    && let Ok((mpath, _)) = broomie_core::recovery::write_recovery_custody_manifest(
                        src,
                        None,
                        dest,
                        &self.recovery.candidates,
                        &summary,
                        &[],
                    )
                {
                    self.recovery.last_custody_manifest_path = Some(mpath.clone());
                    let msg = tr_fmt(
                        lang,
                        "recovery.export.manifest_written",
                        &[("path", &mpath.display().to_string())],
                    );
                    self.push_toast(
                        GuiToastLevel::Success,
                        tr(lang, "nav.section.recovery"),
                        msg,
                        None,
                    );
                }
                let level = if summary.failed > 0 {
                    GuiToastLevel::Warn
                } else {
                    GuiToastLevel::Success
                };
                let tag = if summary.dry_run {
                    tr(lang, "gui_m.dispatch.dry_run_paren")
                } else {
                    ""
                };
                self.status_message = tr_fmt(
                    lang,
                    "gui_m.core.recovery_export_done",
                    &[
                        ("tag", tag),
                        ("succeeded", &summary.succeeded.to_string()),
                        ("skipped", &summary.skipped.to_string()),
                        ("failed", &summary.failed.to_string()),
                        (
                            "bytes",
                            &format_bytes_localized(lang, summary.bytes_written),
                        ),
                    ],
                );
                self.push_toast(
                    level,
                    tr(lang, "nav.section.recovery"),
                    self.status_message.clone(),
                    None,
                );
                self.recovery.last_export_summary = Some(summary);
                if self
                    .recovery
                    .last_export_summary
                    .as_ref()
                    .is_some_and(|s| !s.dry_run && s.failed == 0)
                {
                    self.pending_lock_retry_command = None;
                    self.pending_lock_retry_in_flight = false;
                }
                self.busy = false;
            }
            CoreEvent::RecoverySessionsReady(sessions) => {
                self.recovery.sessions = sessions;
                self.busy = false;
            }
            CoreEvent::RecoverySessionLoaded {
                session,
                candidates,
                virtual_tree,
            } => {
                let lang = self.active_lang();
                let next_source = PathBuf::from(&session.source_path);
                let source_changed =
                    self.recovery.selected_source_path.as_ref() != Some(&next_source);
                self.recovery.active_session_id = Some(session.id.clone());
                self.recovery.selected_source_path = Some(next_source);
                if source_changed {
                    self.recovery.inspection = None;
                    self.recovery.dest_check = None;
                    self.recovery.image_dest_check = None;
                    self.recovery.sector_hex_offset = 0;
                    self.recovery.sector_hex_bytes.clear();
                }
                self.recovery.set_candidates(candidates);
                self.recovery.virtual_tree = virtual_tree;
                #[cfg(feature = "rune-ui")]
                {
                    self.widgets
                        .sync_recovery_tree(lang, &self.recovery.virtual_tree);
                    self.widgets.recovery_preview_pixels = None;
                    if source_changed {
                        self.widgets.recovery_hex_offset_edit.text = "0".to_string();
                    }
                }
                self.recovery.selected_candidate_ids.clear();
                self.recovery.focused_candidate_id = None;
                self.recovery.preview = None;
                self.recovery.scan_summary = None;
                self.recovery.scan_progress = None;
                self.status_message = tr_plural_fmt(
                    lang,
                    "gui_p.core.loaded_rec_session",
                    self.recovery.candidates.len(),
                    &[("id", &session.id)],
                );
                self.busy = false;
            }
            CoreEvent::RecoverySessionDeleted {
                session_id,
                deleted,
            } => {
                let lang = self.active_lang();
                if deleted {
                    self.recovery.sessions.retain(|s| s.id != session_id);
                    if self.recovery.active_session_id.as_deref() == Some(session_id.as_str()) {
                        self.recovery.active_session_id = None;
                        self.recovery.clear_candidates();
                        self.recovery.virtual_tree.clear();
                        #[cfg(feature = "rune-ui")]
                        {
                            self.widgets.sync_recovery_tree(lang, &[]);
                            self.widgets.recovery_preview_pixels = None;
                        }
                        self.recovery.selected_candidate_ids.clear();
                        self.recovery.focused_candidate_id = None;
                        self.recovery.preview = None;
                        self.recovery.scan_summary = None;
                        self.recovery.scan_progress = None;
                    }
                    self.status_message = tr_fmt(
                        lang,
                        "gui_m.core.recovery_session_deleted",
                        &[("id", &session_id)],
                    );
                }
                self.busy = false;
            }
            CoreEvent::CloudStorageReady(summary) => {
                let lang = self.active_lang();
                let files = tr_plural_fmt(
                    lang,
                    "gui_p.files_count",
                    summary.total_hydrated_files as usize,
                    &[],
                );
                let placeholders = tr_plural_fmt(
                    lang,
                    "gui_p.core.placeholders",
                    summary.total_dataless_placeholders as usize,
                    &[],
                );
                self.status_message = tr_fmt(
                    lang,
                    "gui_m.core.cloud_storage_ready",
                    &[
                        (
                            "bytes",
                            &format_bytes_localized(lang, summary.total_hydrated_bytes),
                        ),
                        ("files", &files),
                        ("placeholders", &placeholders),
                    ],
                );
                self.cloud_storage = Some(*summary);
                self.busy = false;
            }
            CoreEvent::ZeroLossDedupeCompleted(report) => {
                let lang = self.active_lang();
                let title = broomie_i18n::tr(lang, "dedupe.reclaimed_zero_loss");
                let dry = if report.dry_run {
                    tr(lang, "gui_m.dispatch.dry_run_suffix")
                } else {
                    ""
                };
                let summary_msg = tr_fmt(
                    lang,
                    "gui_m.core.zero_loss_dedupe",
                    &[
                        ("title", title),
                        (
                            "bytes",
                            &format_bytes_localized(lang, report.total_reclaimed_bytes),
                        ),
                        ("succeeded", &report.succeeded_count.to_string()),
                        ("skipped", &report.skipped_unsupported_count.to_string()),
                        ("failed", &report.failed_count.to_string()),
                        ("dry", dry),
                    ],
                );
                let level = if report.failed_count > 0
                    || (report.skipped_unsupported_count > 0 && report.succeeded_count == 0)
                {
                    GuiToastLevel::Warn
                } else {
                    GuiToastLevel::Success
                };
                if !report.dry_run {
                    if report.succeeded_count > 0 {
                        self.disk_rescan_needed = true;
                        self.large_files_scanned_root = None;
                        self.large_files_scanned_min_age = None;
                    }
                    for item in &report.results {
                        if item.succeeded {
                            self.selected_dupe_paths.remove(&item.target);
                        }
                    }
                }
                self.status_message = summary_msg.clone();
                self.push_toast(
                    level,
                    tr(lang, "toast.source.duplicates"),
                    summary_msg,
                    None,
                );
                self.last_zero_loss_dedupe = Some(*report);
                self.busy = false;
            }
            CoreEvent::DiskSnapshotSaved(summary) => {
                let lang = self.active_lang();
                let id = summary.id.clone();
                self.disk_snapshots.retain(|s| s.id != id);
                self.disk_snapshots.insert(0, summary.clone());
                self.selected_disk_snapshot_id = Some(id.clone());
                self.status_message = tr_fmt(
                    lang,
                    "gui_m.core.disk_snap_saved",
                    &[
                        ("id", &id),
                        ("root", &summary.root_path),
                        ("bytes", &format_bytes_localized(lang, summary.total_bytes)),
                    ],
                );
                self.push_toast(
                    GuiToastLevel::Success,
                    tr(lang, "toast.source.disk_snapshot"),
                    self.status_message.clone(),
                    None,
                );
                self.busy = false;
            }
            CoreEvent::DiskSnapshotsReady(snapshots) => {
                let lang = self.active_lang();
                let keep_sel = self
                    .selected_disk_snapshot_id
                    .as_ref()
                    .is_some_and(|id| snapshots.iter().any(|s| &s.id == id));
                if !keep_sel {
                    self.selected_disk_snapshot_id = snapshots.first().map(|s| s.id.clone());
                }
                self.status_message = tr_plural_fmt(
                    lang,
                    "gui_p.core.disk_snapshots_loaded",
                    snapshots.len(),
                    &[],
                );
                self.disk_snapshots = snapshots;
                self.busy = false;
            }
            CoreEvent::DiskSnapshotDiffReady(diff) => {
                let lang = self.active_lang();
                self.status_message = tr_fmt(
                    lang,
                    "gui_m.core.disk_snap_diff",
                    &[
                        (
                            "before",
                            &format_bytes_localized(lang, diff.before_total_bytes),
                        ),
                        (
                            "after",
                            &format_bytes_localized(lang, diff.after_total_bytes),
                        ),
                        (
                            "net",
                            &format_signed_i128_bytes_localized(lang, diff.net_delta_bytes),
                        ),
                    ],
                );
                self.disk_snapshot_diff = Some(*diff);
                self.busy = false;
            }
            CoreEvent::DiskSnapshotDeleted { id, deleted } => {
                if deleted {
                    self.disk_snapshots.retain(|s| s.id != id);
                    if self.selected_disk_snapshot_id.as_deref() == Some(id.as_str()) {
                        self.selected_disk_snapshot_id =
                            self.disk_snapshots.first().map(|s| s.id.clone());
                    }
                    let lang = self.active_lang();
                    self.status_message =
                        tr_fmt(lang, "gui_m.core.disk_snap_deleted", &[("id", &id)]);
                    self.push_toast(
                        GuiToastLevel::Info,
                        tr(lang, "toast.source.disk_snapshot"),
                        self.status_message.clone(),
                        None,
                    );
                }
                self.busy = false;
            }
            CoreEvent::DiskSnapshotExported {
                out_path,
                bytes_written,
            } => {
                let lang = self.active_lang();
                self.status_message = tr_fmt(
                    lang,
                    "gui_m.core.disk_snap_exported",
                    &[
                        ("path", &out_path.display().to_string()),
                        ("bytes", &format_bytes_localized(lang, bytes_written)),
                    ],
                );
                self.push_toast(
                    GuiToastLevel::Success,
                    tr(lang, "toast.source.disk_snapshot"),
                    self.status_message.clone(),
                    None,
                );
                self.last_disk_snapshot_export = Some((out_path, bytes_written));
                self.busy = false;
            }

            other => {
                self.apply_extended_event(other);
            }
        }
        self.maybe_flush_pending_update_popup();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use broomie_core::platform::PlatformProfile;

    #[test]
    fn settings_save_gen_protects_pending_save_and_dirty_draft() {
        let mut gui = GuiState::new(PlatformProfile::detect(), BroomieConfig::default());
        gui.settings_draft.idle_days = 45;
        gui.settings_dirty = true;
        gui.settings_save_pending = true;
        gui.settings_save_gen = Some(42);

        // External / unrelated ConfigUpdated must NOT clear pending state or overwrite dirty draft.
        let mut quick_cfg = gui.config.clone();
        quick_cfg.idle_days = 14;
        quick_cfg.menubar_stats.paused = true;
        gui.apply_event(CoreEvent::ConfigUpdated(Box::new(quick_cfg)));
        assert!(gui.settings_save_pending);
        assert_eq!(gui.settings_save_gen, Some(42));
        assert!(gui.settings_dirty);
        assert_eq!(gui.settings_draft.idle_days, 45);
        assert!(gui.config.menubar_stats.paused);

        // Matching save clears pending state/gen and syncs draft cleanly.
        let mut saved_cfg = gui.settings_draft.clone();
        saved_cfg.idle_days = 45;
        gui.apply_config_updated(Box::new(saved_cfg), true);
        assert!(!gui.settings_save_pending);
        assert_eq!(gui.settings_save_gen, None);
        assert!(!gui.settings_dirty);
        assert_eq!(gui.config.idle_days, 45);
    }

    #[test]
    fn deep_sensors_ready_bumps_monotonic_version_even_with_same_timestamp() {
        use broomie_core::monitor::{DeepSensorsSnapshot, ThermalThrottleState};

        let mut gui = GuiState::new(PlatformProfile::detect(), BroomieConfig::default());
        let ts = chrono::Utc::now();
        let make_snap = || DeepSensorsSnapshot {
            captured_at: ts,
            platform: "linux".to_string(),
            apple_silicon: None,
            linux_psi: None,
            gpus: Vec::new(),
            process_gpu_usage: Vec::new(),
            npu: None,
            notes: Vec::new(),
            fans: Vec::new(),
            thermal_throttle: ThermalThrottleState::Unknown,
            fanless_hint: false,
        };
        assert_eq!(gui.deep_sensors_version, 0);
        gui.apply_event(CoreEvent::DeepSensorsReady(Box::new(make_snap())));
        assert_eq!(gui.deep_sensors_version, 1);
        gui.apply_event(CoreEvent::DeepSensorsReady(Box::new(make_snap())));
        assert_eq!(gui.deep_sensors_version, 2);
    }
}
