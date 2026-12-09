use std::collections::BTreeSet;
use std::path::PathBuf;

use broomie_core::{
    CoreEvent, DeletionMode, DiagnosticLevel, OptimizationOutcome, ScanProfile, UpdateProgress,
    UpdateStage,
};
use broomie_i18n::{tr, tr_fmt};

use super::formatting::format_os;
use super::*;

impl GuiState {
    /// Applies a single [`CoreEvent`] emitted by [`broomie_core::CoreBackend::execute`] to this state.
    pub fn apply_event(&mut self, event: CoreEvent) {
        match event {
            CoreEvent::PlatformDetected(profile) => {
                self.status_message = format!("Platform detected: {}", format_os(&profile.os));
                self.profile = *profile;
                self.sync_permissions_baseline();
            }
            CoreEvent::ScanProgress {
                module_id,
                scanned_files,
                found_bytes,
            } => {
                self.status_message = format!(
                    "Scanning {module_id}: {scanned_files} files ({})",
                    format_bytes(found_bytes)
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
                if let Some(scan) = &self.scan_summary {
                    self.status_message = format!(
                        "Scan complete ({}): {} items, {} reclaimable",
                        format_scan_profile(scan.profile),
                        scan.items.len(),
                        format_bytes(scan.total_bytes)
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
                self.status_message = format!(
                    "Cleaning {completed}/{total} ({} freed)",
                    format_bytes(freed_bytes)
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
                let entry = self.make_diagnostic(
                    DiagnosticLevel::Warn,
                    "broomie_gui::elevation",
                    format!("Authentication failed: {msg}"),
                    None,
                );
                self.push_diagnostic(entry, true);
                self.status_message = format!("Authentication failed: {msg}");
                self.busy = false;
            }
            CoreEvent::ResourceTick(snapshot) => {
                self.push_resource_history(&snapshot);
                self.status_message = format!(
                    "Resources: CPU {:.1}%, RAM {}/{}",
                    snapshot.cpu_total_percent,
                    format_bytes(snapshot.mem_used_bytes),
                    format_bytes(snapshot.mem_total_bytes)
                );
                self.resources = Some(*snapshot);
                self.rebuild_process_cache();
                self.mark_section_loaded(GuiSection::Monitor);
                self.busy = false;
            }
            CoreEvent::AgentTick(snapshot) => {
                let anomalies =
                    snapshot.zombie_count + snapshot.orphan_count + snapshot.runaway_count;
                self.status_message = format!(
                    "Agents: {} total ({} active, {anomalies} anomalies)",
                    snapshot.total_agents, snapshot.active_count
                );
                self.agents = Some(snapshot);
                self.rebuild_agent_cache();
                self.mark_section_loaded(GuiSection::Agents);
                self.busy = false;
            }
            CoreEvent::AgentsReaped(report) => {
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
                    let lang = self.active_lang();
                    self.push_toast(
                        GuiToastLevel::Error,
                        tr(lang, "nav.section.agents"),
                        tr_fmt(
                            lang,
                            "toast.agents.reap_failed",
                            &[
                                ("failed", &report.failed.len().to_string()),
                                ("reaped", &report.reaped_pids.len().to_string()),
                            ],
                        ),
                        None,
                    );
                } else {
                    let lang = self.active_lang();
                    let tag = if report.dry_run {
                        tr(lang, "recovery.tag_dry_run")
                    } else {
                        ""
                    };
                    self.push_toast(
                        GuiToastLevel::Success,
                        tr(lang, "nav.section.agents"),
                        tr_fmt(
                            lang,
                            "toast.agents.reap_ok",
                            &[
                                ("reaped", &report.reaped_pids.len().to_string()),
                                ("tag", tag),
                            ],
                        ),
                        None,
                    );
                }
                self.status_message = format!(
                    "Agent reap{}: {} reaped, {} skipped, {} failed",
                    if report.dry_run { " (dry-run)" } else { "" },
                    report.reaped_pids.len(),
                    report.skipped_protected_pids.len(),
                    report.failed.len()
                );
                self.last_reap = Some(report);
                self.busy = false;
            }
            CoreEvent::JunkSnapshotSaved { count } => {
                let lang = self.active_lang();
                self.status_message = format!("Saved {count} hot directory snapshots");
                self.push_toast(
                    GuiToastLevel::Success,
                    tr(lang, "nav.section.radar"),
                    tr_fmt(
                        lang,
                        "toast.radar.saved_snapshots",
                        &[("count", &count.to_string())],
                    ),
                    None,
                );
                self.busy = false;
            }
            CoreEvent::JunkReportReady(report) => {
                self.status_message = format!(
                    "Junk Radar: {} top writers, {} tracked dirs ({} net growth)",
                    report.top_writers.len(),
                    report.dir_growth.len(),
                    format_signed_bytes(report.total_growth_bytes)
                );
                self.junk_report = Some(report);
                self.mark_section_loaded(GuiSection::JunkRadar);
                self.busy = false;
            }
            CoreEvent::ConfigUpdated(config) => {
                let from_settings_save = std::mem::take(&mut self.settings_save_pending);
                if from_settings_save {
                    self.status_message = format!(
                        "Configuration saved (idle threshold {}d, profile {})",
                        config.idle_days,
                        format_scan_profile(config.default_profile)
                    );
                }
                let mut config = config;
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
                    self.settings_draft.skipped_update_version =
                        config.skipped_update_version.clone();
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
                self.busy = false;
            }
            CoreEvent::AutoStartStatusReady(status) => {
                self.config.start_with_system = status.enabled;
                self.settings_draft.start_with_system = status.enabled;
                self.selected_autostart_mode = status.mode;
                let state_label = if status.enabled {
                    "enabled"
                } else {
                    "disabled"
                };
                self.status_message = format!(
                    "Start with System {state_label} ({} • {})",
                    format_autostart_backend(status.backend),
                    format_autostart_mode(status.mode),
                );
                self.auto_start_status = Some(status);
                self.mark_section_loaded(GuiSection::AppsStartup);
                self.busy = false;
            }
            CoreEvent::DiskTreeReady(tree) => {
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
                    self.status_message = format!(
                        "Disk scan ready: {} ({})",
                        tree.name,
                        format_bytes(tree.size_bytes)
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
                self.status_message = format!(
                    "Disk scan ready: {} ({})",
                    tree.name,
                    format_bytes(tree.size_bytes)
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
                self.disk_tree_version = self.disk_tree_version.wrapping_add(1);
                self.treemap_cache.invalidate();
                self.space_lens_cache.invalidate();
                self.push_disk_session_cache(tree.clone(), None);
                self.disk_tree = Some(tree);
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
                    if let Some(existing) = self.disk_tree_extras.as_mut() {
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
                            entry.extras = Some(existing.as_ref().clone());
                        }
                    } else {
                        extras.precompacted_allocated_flat.clear();
                        extras.precompacted_apparent_flat.clear();
                        extras.precompacted_extensions.clear();
                        extras.precompacted_apparent_extensions.clear();
                        extras.precompacted_age_matrix.clear();
                        extras.precompacted_mime_histogram.clear();
                        self.disk_tree_extras = Some(Box::new(extras));
                    }
                    self.disk_tree_version = self.disk_tree_version.wrapping_add(1);
                    self.treemap_cache.invalidate();
                    self.space_lens_cache.invalidate();
                } else {
                    if let Some(entry) = self
                        .disk_session_cache
                        .iter_mut()
                        .find(|e| e.root == target_root)
                    {
                        entry.extras = Some(extras.clone());
                    }
                    self.disk_tree_extras = Some(Box::new(extras));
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
                    self.record_media_thumbnail_lru(&path);
                    #[cfg(feature = "rune-ui")]
                    if !self.widgets.media_thumbnail_pixels.contains_key(&path) {
                        self.widgets.sync_media_thumbnail_pixels(&path, &png_bytes);
                    }
                    self.media_thumbnail_cache.insert(path, png_bytes);
                }
            }
            CoreEvent::WslVhdxCompacted(report) => {
                self.wsl_compacting = false;
                self.busy = false;
                self.status_message = tr_fmt(
                    self.active_lang(),
                    "wsl_compact.completed_status",
                    &[
                        ("count", &report.compacted_vhdx_paths.len().to_string()),
                        ("bytes", &format_bytes(report.bytes_reclaimed_estimate)),
                    ],
                );
                let lang = self.active_lang();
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
                self.status_message = format!("Found {} hidden space insight(s)", insights.len());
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
                    self.disk_rescan_needed = true;
                    self.large_files_scanned_root = None;
                    self.large_files_scanned_min_age = None;
                    let msg = if result.reclaimed_bytes > 0 {
                        format!(
                            "{} ({insight_label} • {} freed)",
                            broomie_i18n::tr(lang, "disk.hidden_insight_result_ok"),
                            format_bytes(result.reclaimed_bytes)
                        )
                    } else {
                        format!(
                            "{} ({insight_label})",
                            broomie_i18n::tr(lang, "disk.hidden_insight_result_ok")
                        )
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
                        .unwrap_or_else(|| "Cleanup command failed".to_string());
                    let msg = format!(
                        "{} ({insight_label}): {err_reason}",
                        broomie_i18n::tr(lang, "disk.hidden_insight_result_fail")
                    );
                    let diag_detail = format!(
                        "insight_id={}\ncommand={}\nexit_code={:?}\nstdout={}\nstderr={}",
                        result.insight_id,
                        result.command_display,
                        result.exit_code,
                        result.stdout,
                        result.stderr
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
                self.status_message = format!("Found {} large/old files", entries.len());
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
                self.status_message = format!(
                    "Hygiene: {} empty dirs, {} broken symlinks",
                    hygiene.empty_dirs.len(),
                    hygiene.broken_symlinks.len()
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
                self.status_message = format!(
                    "Duplicates: {} groups ({} wasted), {} empty dirs, {} broken symlinks",
                    duplicates.groups.len(),
                    format_bytes(duplicates.total_wasted_bytes),
                    hygiene.empty_dirs.len(),
                    hygiene.broken_symlinks.len()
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
                self.status_message =
                    format!("Radar timer ({}): {}", status.backend, status.detail);
                self.radar_timer = Some(status);
                self.busy = false;
            }
            CoreEvent::AuditLogsReady(logs) => {
                self.status_message = format!("Loaded {} audit records", logs.len());
                self.audit_logs = logs;
                self.rebuild_audit_cache();
                self.mark_section_loaded(GuiSection::JunkRadar);
                self.busy = false;
            }
            CoreEvent::DiagnosticLogsReady(entries) => {
                let count = entries.len();
                self.merge_diagnostic_logs(entries);
                self.status_message = format!("Loaded {count} diagnostic entries");
                self.mark_section_loaded(GuiSection::Logs);
                self.busy = false;
            }
            CoreEvent::StartupListReady(entries) => {
                self.status_message = format!("Loaded {} startup entries", entries.len());
                self.startup_entries = entries;
                self.busy = false;
            }
            CoreEvent::StartupUpdated { id, enabled } => {
                for entry in &mut self.startup_entries {
                    if entry.id == id {
                        entry.enabled = enabled;
                    }
                }
                self.status_message = format!(
                    "Startup entry {id} {}",
                    if enabled { "enabled" } else { "disabled" }
                );
                let lang = self.active_lang();
                self.push_toast(
                    GuiToastLevel::Success,
                    tr(lang, "toast.source.startup"),
                    self.status_message.clone(),
                    None,
                );
                self.busy = false;
            }
            CoreEvent::UninstallerReady { apps, remnants } => {
                self.status_message = format!(
                    "Uninstaller: {} apps, {} remnants",
                    apps.len(),
                    remnants.len()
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
                    self.status_message =
                        format!("Uninstaller warning ({app_identifier}): {warning}");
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
                        tr_fmt(
                            lang,
                            "toast.uninstaller.config_refs",
                            &[
                                ("app", &app_identifier),
                                ("count", &refs.len().to_string()),
                                ("file", &first.file.display().to_string()),
                                ("line", &first.line.to_string()),
                            ],
                        ),
                        Some(detail),
                    );
                    if official_warning.is_none() {
                        self.status_message = format!(
                            "Found {} config reference(s) for {app_identifier}",
                            refs.len()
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
                self.status_message = format!(
                    "Optimization scan complete: {} recommendation(s) ({} rules scanned)",
                    report.recommendations.len(),
                    report.scanned_rules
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
                self.status_message = format!(
                    "Optimization {} ({}): {}",
                    res.title,
                    format_optimization_outcome(res.outcome),
                    res.detail
                );
                self.last_opt_result = Some(res);
                self.busy = false;
            }
            CoreEvent::SmartCareReady(report) => {
                self.smart_care_scanning = false;
                let safe_count = report.safe_clean_items.len();
                let safe_bytes = report.safe_reclaimable_bytes;
                let summary_msg = format!(
                    "Smart Care scan ready: {} safe item(s) ({}), {} skipped, {} optimization(s)",
                    safe_count,
                    format_bytes(safe_bytes),
                    report.skipped_non_safe_count,
                    report.optimizations.recommendations.len(),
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
                        "Smart Care",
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
                let pre_score = self
                    .smart_care_report
                    .as_ref()
                    .and_then(|r| r.pre_health.as_ref().map(|h| h.score))
                    .or_else(|| self.health_score().map(|h| h.score));
                let post_score = res.post_health.as_ref().map(|h| h.score);
                let health_label = match (pre_score, post_score) {
                    (Some(pre), Some(post)) => format!("Health {pre} -> {post}"),
                    (None, Some(post)) => format!("Health -> {post}"),
                    (Some(pre), None) => format!("Health {pre} -> n/a"),
                    (None, None) => "Health n/a".to_string(),
                };
                let lang = self.active_lang();
                if res.clean_summary.failed_count > 0 {
                    self.record_clean_failures(
                        "broomie_gui::smart_care",
                        &format!(
                            "Smart Care completed with {} failure(s)",
                            res.clean_summary.failed_count
                        ),
                        &res.clean_summary,
                    );
                    self.push_toast(
                        GuiToastLevel::Error,
                        tr(lang, "dash.smart_care_label"),
                        format!(
                            "{} • {health_label}",
                            tr_fmt(
                                lang,
                                "toast.smart_care.failed_summary",
                                &[
                                    ("failed", &res.clean_summary.failed_count.to_string()),
                                    ("succeeded", &res.clean_summary.succeeded_count.to_string()),
                                    ("bytes", &format_bytes(res.clean_summary.freed_bytes)),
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
                        tr_fmt(
                            lang,
                            "toast.smart_care.done_summary",
                            &[
                                ("tag", dry_tag),
                                ("bytes", &format_bytes(res.clean_summary.freed_bytes)),
                                ("count", &res.clean_summary.succeeded_count.to_string()),
                                ("skipped", &res.skipped_non_safe_or_elevated.to_string()),
                                ("health", &health_label),
                            ],
                        ),
                        None,
                        undo_session,
                    );
                }
                self.status_message = format!(
                    "Smart Care applied ({}): {} freed, {} succeeded, {} skipped, {} failed • {health_label}",
                    format_deletion_mode_localized(self.active_lang(), res.clean_summary.mode),
                    format_bytes(res.clean_summary.freed_bytes),
                    res.clean_summary.succeeded_count,
                    res.skipped_non_safe_or_elevated,
                    res.clean_summary.failed_count,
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
                    self.hygiene_last_runs
                        .insert(profile_name.clone(), chrono::Utc::now().to_rfc3339());
                    self.prune_cleaned_outcomes(&summary);
                }
                let lang = self.active_lang();
                if summary.failed_count > 0 {
                    self.record_clean_failures(
                        "broomie_gui::hygiene",
                        &format!(
                            "Hygiene profile '{profile_name}' completed with {} failure(s)",
                            summary.failed_count
                        ),
                        &summary,
                    );
                    self.push_toast(
                        GuiToastLevel::Error,
                        tr(lang, "toast.source.hygiene"),
                        tr_fmt(
                            lang,
                            "toast.hygiene.failed_summary",
                            &[
                                ("profile", &profile_name),
                                ("failed", &summary.failed_count.to_string()),
                                ("succeeded", &summary.succeeded_count.to_string()),
                                ("bytes", &format_bytes(summary.freed_bytes)),
                            ],
                        ),
                        None,
                    );
                } else {
                    self.push_toast(
                        GuiToastLevel::Success,
                        tr(lang, "toast.source.hygiene"),
                        tr_fmt(
                            lang,
                            "toast.hygiene.done_summary",
                            &[
                                ("profile", &profile_name),
                                ("succeeded", &summary.succeeded_count.to_string()),
                                ("bytes", &format_bytes(summary.freed_bytes)),
                            ],
                        ),
                        None,
                    );
                }
                self.status_message = format!(
                    "Hygiene profile '{profile_name}' complete ({}): {} freed, {} succeeded, {} skipped, {} failed",
                    format_deletion_mode_localized(self.active_lang(), summary.mode),
                    format_bytes(summary.freed_bytes),
                    summary.succeeded_count,
                    summary.skipped_count,
                    summary.failed_count
                );
                self.clean_summary = Some(summary);
                self.busy = false;
            }
            CoreEvent::OrphanedAppDataReady(entries) => {
                let total_bytes: u64 = entries.iter().map(|e| e.size_bytes).sum();
                self.status_message = format!(
                    "Orphaned app data: {} entry(s) ({})",
                    entries.len(),
                    format_bytes(total_bytes)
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
                self.status_message = format!(
                    "Outdated packages: {} update(s) across {} manager(s)",
                    report.packages.len(),
                    report.checked_managers.len()
                );
                self.outdated_report = Some(report);
                self.busy = false;
            }
            CoreEvent::HardwareHealthReady(snapshot) => {
                let battery_summary = snapshot
                    .battery
                    .as_ref()
                    .map(|b| format!("battery {}", b.detail))
                    .unwrap_or_else(|| "no battery".to_string());
                self.status_message = format!(
                    "Hardware health: {} SMART disk(s), {battery_summary}",
                    snapshot.smart_disks.len()
                );
                self.hardware_health = Some(snapshot);
                self.busy = false;
            }
            CoreEvent::ProcessNetworkReady(summaries) => {
                self.status_message =
                    format!("Process network: {} active process(es)", summaries.len());
                self.process_network = summaries;
                self.rebuild_process_cache();
                self.busy = false;
            }
            CoreEvent::MediaDuplicatesReady(report) => {
                self.status_message = format!(
                    "Media duplicates: {} group(s) ({} reclaimable across {} image(s), {} audio, {} video)",
                    report.groups.len(),
                    format_bytes(report.total_wasted_bytes),
                    report.scanned_images,
                    report.scanned_audio,
                    report.scanned_video
                );
                self.media_duplicates = Some(report);
                self.reset_list_page(GuiListKind::DiskMediaDupes);
                self.media_thumbnails_requested.clear();
                // Perceptual Media Dupes 2.0 invariant: NEVER auto-select similars on scan.
                self.prune_media_selection();
                self.busy = false;
            }
            CoreEvent::BrokenFilesReady(report) => {
                self.status_message = format!(
                    "Integrity scan: {} broken file(s), {} mismatched extension(s) ({} scanned)",
                    report.broken_files.len(),
                    report.bad_extensions.len(),
                    report.scanned_files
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
                self.status_message = format!("Sentinel: {} recent event(s)", events.len());
                self.sentinel_events = events;
                self.busy = false;
            }
            CoreEvent::SentinelStatusReady(status) => {
                self.status_message = format!("Sentinel ({}): {}", status.backend, status.detail);
                self.sentinel_status = Some(status);
                self.busy = false;
            }
            CoreEvent::SentinelEventAcknowledged { id } => {
                let lang = self.active_lang();
                self.mark_sentinel_event_acknowledged(id);
                self.status_message = format!("Sentinel event #{id} acknowledged");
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
                self.status_message = format!(
                    "Hygiene timer '{profile_name}' ({}): {}",
                    status.backend, status.detail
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
                self.cleaner_item_outcomes.clear();
                self.clean_banner_visible = false;
                self.status_message = format!(
                    "External volume {}: {} item(s) ({})",
                    root.display(),
                    items.len(),
                    format_bytes(total_bytes)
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
                self.update_silent_auto_check = false;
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
                self.status_message = if res.update_available {
                    format!("Update available: v{}", res.latest_version)
                } else {
                    format!("Up to date (v{})", res.current_version)
                };
                let lang = self.active_lang();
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
                self.status_message = format!(
                    "Touch ID for sudo: {}",
                    if status.enabled {
                        "enabled"
                    } else {
                        "disabled"
                    }
                );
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
                let tag = if dry_run { " (dry-run)" } else { "" };
                self.status_message = format!("Touch ID{tag}: {detail}");
                let lang = self.active_lang();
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
                let total_reclaim: u64 = candidates.iter().map(|c| c.reclaimable_bytes).sum();
                self.status_message = format!(
                    "Universal Apps: {} candidate(s), {} reclaimable",
                    candidates.len(),
                    format_bytes(total_reclaim)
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
                self.status_message = format!(
                    "Universal App Slimmer: {succeeded} bundle(s) processed, {failed} failed"
                );
                let level = if failed > 0 {
                    GuiToastLevel::Warn
                } else {
                    GuiToastLevel::Success
                };
                let lang = self.active_lang();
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
                self.status_message = if permission_notices.is_empty() {
                    format!(
                        "Recovery: {} audit session(s), {} trash item(s)",
                        sessions.len(),
                        items.len()
                    )
                } else {
                    format!(
                        "Recovery: {} audit session(s), {} trash item(s) (Full Disk Access required for ~/.Trash)",
                        sessions.len(),
                        items.len()
                    )
                };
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
                self.mark_section_loaded(GuiSection::Recovery);
                self.busy = false;
            }
            CoreEvent::SnapshotsReady(snaps) => {
                self.status_message = format!("Recovery: {} snapshot(s) detected", snaps.len());
                if self
                    .recovery
                    .selected_snapshot_id
                    .as_ref()
                    .is_none_or(|sid| !snaps.iter().any(|s| &s.id == sid))
                {
                    self.recovery.selected_snapshot_id = snaps.first().map(|s| s.id.clone());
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
                self.recovery.selected_source_path = Some(inspection.drive.device_path.clone());
                if let Some(ref notice) = inspection.permission_notice {
                    self.status_message = format!(
                        "Recovery: {} requires elevation to inspect raw sectors",
                        notice.path.display()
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
                self.recovery.active_session_id = Some(session_id);
                self.recovery.scanning = true;
                self.status_message = format!(
                    "Recovery scan ({}): {} candidate(s)",
                    progress.phase, progress.candidates_found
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
                self.widgets.sync_recovery_tree(&self.recovery.virtual_tree);
                self.status_message = format!(
                    "Recovery scan finished: {} candidate(s) on {}",
                    self.recovery.candidates.len(),
                    summary.filesystem
                );
                self.recovery.scan_summary = Some(*summary);
                self.busy = false;
            }
            CoreEvent::DiskImageProgress(progress) => {
                self.recovery.imaging = true;
                self.status_message = format!(
                    "Disk imaging: {} / {} ({} unreadable)",
                    format_bytes(progress.bytes_done),
                    format_bytes(progress.total_bytes),
                    format_bytes(progress.bytes_unreadable)
                );
                self.recovery.image_progress = Some(progress);
            }
            CoreEvent::DiskImageCompleted(summary) => {
                self.recovery.imaging = false;
                let level = if summary.completed && !summary.cancelled {
                    GuiToastLevel::Success
                } else {
                    GuiToastLevel::Warn
                };
                self.status_message = format!(
                    "Disk image {} ({} written, {} unreadable)",
                    if summary.cancelled {
                        "paused/cancelled"
                    } else {
                        "complete"
                    },
                    format_bytes(summary.bytes_written),
                    format_bytes(summary.bytes_unreadable)
                );
                let lang = self.active_lang();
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
                self.recovery.exporting = false;
                let level = if summary.failed > 0 {
                    GuiToastLevel::Warn
                } else {
                    GuiToastLevel::Success
                };
                let tag = if summary.dry_run { " (dry-run)" } else { "" };
                self.status_message = format!(
                    "Recovery export{tag}: {} succeeded, {} skipped, {} failed ({})",
                    summary.succeeded,
                    summary.skipped,
                    summary.failed,
                    format_bytes(summary.bytes_written)
                );
                let lang = self.active_lang();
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
                    self.widgets.sync_recovery_tree(&self.recovery.virtual_tree);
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
                self.status_message = format!(
                    "Loaded recovery session {}: {} candidate(s)",
                    session.id,
                    self.recovery.candidates.len()
                );
                self.busy = false;
            }
            CoreEvent::RecoverySessionDeleted {
                session_id,
                deleted,
            } => {
                if deleted {
                    self.recovery.sessions.retain(|s| s.id != session_id);
                    if self.recovery.active_session_id.as_deref() == Some(session_id.as_str()) {
                        self.recovery.active_session_id = None;
                        self.recovery.clear_candidates();
                        self.recovery.virtual_tree.clear();
                        #[cfg(feature = "rune-ui")]
                        {
                            self.widgets.sync_recovery_tree(&[]);
                            self.widgets.recovery_preview_pixels = None;
                        }
                        self.recovery.selected_candidate_ids.clear();
                        self.recovery.focused_candidate_id = None;
                        self.recovery.preview = None;
                        self.recovery.scan_summary = None;
                        self.recovery.scan_progress = None;
                    }
                    self.status_message = format!("Deleted recovery session {session_id}");
                }
                self.busy = false;
            }
            CoreEvent::CloudStorageReady(summary) => {
                self.status_message = format!(
                    "Cloud storage: {} hydrated ({} file(s), {} placeholders)",
                    format_bytes(summary.total_hydrated_bytes),
                    summary.total_hydrated_files,
                    summary.total_dataless_placeholders
                );
                self.cloud_storage = Some(*summary);
                self.busy = false;
            }
            CoreEvent::ZeroLossDedupeCompleted(report) => {
                let title = broomie_i18n::tr(self.active_lang(), "dedupe.reclaimed_zero_loss");
                let summary_msg = format!(
                    "{title}: {} ({} succeeded, {} skipped, {} failed){}",
                    format_bytes(report.total_reclaimed_bytes),
                    report.succeeded_count,
                    report.skipped_unsupported_count,
                    report.failed_count,
                    if report.dry_run { " [Dry-Run]" } else { "" }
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
                let lang = self.active_lang();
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
                let id = summary.id.clone();
                self.disk_snapshots.retain(|s| s.id != id);
                self.disk_snapshots.insert(0, summary.clone());
                self.selected_disk_snapshot_id = Some(id.clone());
                self.status_message = format!(
                    "Saved disk snapshot {id} ({}, {})",
                    summary.root_path,
                    format_bytes(summary.total_bytes)
                );
                let lang = self.active_lang();
                self.push_toast(
                    GuiToastLevel::Success,
                    tr(lang, "toast.source.disk_snapshot"),
                    self.status_message.clone(),
                    None,
                );
                self.busy = false;
            }
            CoreEvent::DiskSnapshotsReady(snapshots) => {
                let keep_sel = self
                    .selected_disk_snapshot_id
                    .as_ref()
                    .is_some_and(|id| snapshots.iter().any(|s| &s.id == id));
                if !keep_sel {
                    self.selected_disk_snapshot_id = snapshots.first().map(|s| s.id.clone());
                }
                self.status_message = format!("Loaded {} disk snapshot(s)", snapshots.len());
                self.disk_snapshots = snapshots;
                self.busy = false;
            }
            CoreEvent::DiskSnapshotDiffReady(diff) => {
                self.status_message = format!(
                    "Disk snapshot diff: {} -> {} (net {})",
                    format_bytes(diff.before_total_bytes),
                    format_bytes(diff.after_total_bytes),
                    format_signed_i128_bytes(diff.net_delta_bytes)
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
                    self.status_message = format!("Deleted disk snapshot {id}");
                    let lang = self.active_lang();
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
                self.status_message = format!(
                    "Exported ncdu snapshot to {} ({})",
                    out_path.display(),
                    format_bytes(bytes_written)
                );
                let lang = self.active_lang();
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
