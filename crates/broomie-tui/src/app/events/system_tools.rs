use std::collections::{BTreeSet, HashSet};

use broomie_core::cleaners::CleanItem;
use broomie_core::storage::InstallTraceRecord;
use broomie_core::{
    BreadcrumbKind, CoreEvent, DiagnosticEntry, DiagnosticLevel, DiagnosticOrigin,
    OptimizationOutcome, clean_item_from_remnant, record_breadcrumb,
};
use chrono::Utc;
use zeroize::Zeroize;

use crate::components::widgets::{
    format_autostart_backend_label, format_autostart_mode_label, format_bytes_for,
};
use crate::i18n::{tr, tr_args, tr_fmt, tr_plural_fmt};

use crate::app::state::{
    AppState, BusyOp, ConfirmAction, ConfirmModal, SshPermFixSummary, StatusLevel, ToolsSubView,
    UninstallLeftoverChoice, clamp_index, is_personal_remnant_path,
};

use super::EventOutcome;

impl AppState {
    pub(super) fn apply_system_tools_event(&mut self, event: CoreEvent) -> EventOutcome {
        match event {
            CoreEvent::PlatformDetected(profile) => {
                self.profile = *profile;
            }
            CoreEvent::ElevationAuthFailed(msg) => {
                self.finish_busy(BusyOp::Clean);
                self.finish_busy(BusyOp::ApplyOptimization);
                self.finish_busy(BusyOp::TouchId);
                self.finish_busy(BusyOp::UniversalApps);
                if let Some(mut cached) = self.session_elevation_password.take() {
                    cached.zeroize();
                }
                self.clear_pending_elevation_password_only();
                if self.elevation_modal.is_some() {
                    self.clear_pending_cached_elevation_fallback();
                }
                if let Some(modal) = &mut self.elevation_modal {
                    modal.submitting = false;
                    modal.password.zeroize();
                    modal.attempts = modal.attempts.saturating_add(1);
                    modal.error_message = Some(msg.clone());
                    modal.entering_password = modal.password_supported;
                } else if !self.try_open_passwordless_fallback(&msg) {
                    self.try_open_cached_elevation_fallback(&msg);
                }
                self.push_diagnostic(
                    DiagnosticEntry {
                        id: 0,
                        timestamp: Utc::now(),
                        level: DiagnosticLevel::Warn,
                        source: "elevation".to_string(),
                        message: msg.clone(),
                        detail: None,
                        origin: DiagnosticOrigin::Live,
                        ..DiagnosticEntry::default()
                    },
                    true,
                );
                self.set_banner_only(StatusLevel::Warning, msg);
            }
            CoreEvent::AuditLogsReady(logs) => {
                self.finish_busy(BusyOp::AuditLogs);
                self.audit_logs = logs;
                self.hydrate_audit_snapshot_refs_from_storage();
                self.mark_dirty_and_clamp_selections();
            }
            CoreEvent::DiagnosticLogsReady(entries) => {
                self.finish_busy(BusyOp::DiagnosticLogs);
                self.logs_loaded = true;
                self.merge_historical_diagnostics(entries);
            }
            CoreEvent::StartupListReady(entries) => {
                self.finish_busy(BusyOp::ToolsStartup);
                self.startup_entries = entries;
                self.mark_dirty_and_clamp_selections();
            }
            CoreEvent::StartupUpdated { id, enabled } => {
                if let Some(entry) = self.startup_entries.iter_mut().find(|e| e.id == id) {
                    entry.enabled = enabled;
                }
                let state_str = if enabled {
                    tr(self.language, "tui_m.startup_state_true")
                } else {
                    tr(self.language, "tui_m.startup_state_false")
                };
                let msg = tr_fmt(
                    self.language,
                    "tui_m.startup_entry_enabled",
                    &[("id", &id), ("state", state_str)],
                );
                self.set_banner(StatusLevel::Success, msg);
            }
            CoreEvent::UninstallerReady { apps, remnants } => {
                self.finish_busy(BusyOp::ToolsApps);
                self.installed_apps = apps;
                self.app_remnants = remnants;
                self.mark_dirty_and_clamp_selections();
            }
            CoreEvent::UninstallConfigRefsReady {
                app_identifier,
                refs,
                official_warning,
            } => {
                self.last_uninstall_refs = Some((
                    app_identifier.clone(),
                    refs.clone(),
                    official_warning.clone(),
                ));
                if let Some(warn) = official_warning {
                    self.push_diagnostic(
                        DiagnosticEntry {
                            id: 0,
                            timestamp: Utc::now(),
                            level: DiagnosticLevel::Warn,
                            source: app_identifier,
                            message: warn.clone(),
                            detail: None,
                            origin: DiagnosticOrigin::Live,
                            ..DiagnosticEntry::default()
                        },
                        false,
                    );
                    self.push_toast(StatusLevel::Warning, "uninstaller", warn.clone());
                    self.set_banner_only(StatusLevel::Warning, warn);
                } else if !refs.is_empty() {
                    let preview: Vec<String> = refs
                        .iter()
                        .take(2)
                        .map(|r| format!("{}:{}", r.file.display(), r.line))
                        .collect();
                    let extra = if refs.len() > 2 {
                        format!(" (+{})", refs.len() - 2)
                    } else {
                        String::new()
                    };
                    let preview_joined = preview.join(", ");
                    let msg = tr_plural_fmt(
                        self.language,
                        "tui_p.leftover_config_refs",
                        refs.len(),
                        &[
                            ("app", &app_identifier),
                            ("preview", &preview_joined),
                            ("extra", &extra),
                        ],
                    );
                    self.push_toast(StatusLevel::Info, "uninstaller", msg);
                }
            }
            CoreEvent::OptimizationsReady(report) => {
                self.finish_busy(BusyOp::Optimizations);
                self.optimizations = Some(report);
                self.mark_dirty_and_clamp_selections();
            }
            CoreEvent::OptimizationApplied(res) => {
                self.finish_busy(BusyOp::ApplyOptimization);
                self.clear_pending_passwordless_fallback();
                self.clear_pending_cached_elevation_fallback();
                if matches!(
                    res.outcome,
                    OptimizationOutcome::Applied | OptimizationOutcome::Unchanged
                ) {
                    self.promote_pending_elevation_password();
                } else {
                    self.clear_pending_elevation_password_only();
                }
                if let Some(mut modal) = self.elevation_modal.take() {
                    modal.password.zeroize();
                }
                match res.outcome {
                    OptimizationOutcome::Applied | OptimizationOutcome::Unchanged => {
                        let msg = format!("{}: {}", res.title, res.detail);
                        self.set_banner_only(StatusLevel::Success, msg.clone());
                        self.push_toast(StatusLevel::Success, "optimize", msg);
                    }
                    OptimizationOutcome::DryRun
                    | OptimizationOutcome::Skipped
                    | OptimizationOutcome::Attention => {
                        let msg = format!("{}: {}", res.title, res.detail);
                        self.set_banner_only(StatusLevel::Info, msg.clone());
                        self.push_toast(StatusLevel::Info, "optimize", msg);
                    }
                    OptimizationOutcome::Unavailable | OptimizationOutcome::Failed => {
                        let msg = format!("{}: {}", res.title, res.detail);
                        self.push_diagnostic(
                            DiagnosticEntry {
                                id: 0,
                                timestamp: Utc::now(),
                                level: DiagnosticLevel::Error,
                                source: res.id.clone(),
                                message: res.detail.clone(),
                                detail: Some(res.title.clone()),
                                origin: DiagnosticOrigin::Live,
                                ..DiagnosticEntry::default()
                            },
                            false,
                        );
                        self.set_banner_only(StatusLevel::Error, msg.clone());
                        self.push_toast(StatusLevel::Error, "optimize", msg);
                    }
                }
            }
            CoreEvent::OrphanedAppDataReady(entries) => {
                self.finish_busy(BusyOp::ToolsOrphans);
                self.orphaned_app_data = entries;
            }
            CoreEvent::OutdatedPackagesReady(report) => {
                self.finish_busy(BusyOp::ToolsOutdated);
                self.outdated_report = Some(report);
            }
            CoreEvent::ConfigUpdated(cfg) => {
                self.theme_kind = cfg.theme;
                self.language = cfg.lang;
                self.icon_set = cfg.icon_set;
                self.config = *cfg;
                self.config_dirty = false;
                self.dev_sweep_refresh_needed = Some(self.effective_dev_sweep_stale_days());
                self.set_banner(
                    StatusLevel::Success,
                    tr(self.language, "status.config_saved"),
                );
            }
            CoreEvent::AutoStartStatusReady(status) => {
                self.finish_busy(BusyOp::AutoStartStatus);
                self.finish_busy(BusyOp::AutoStartSet);
                self.config.start_with_system = status.enabled;
                let was_toggle = std::mem::take(&mut self.auto_start_toggle_pending);
                if was_toggle {
                    let state_lbl = if status.enabled {
                        tr(self.language, "tools.autostart_enabled")
                    } else {
                        tr(self.language, "tools.autostart_disabled")
                    };
                    let backend_lbl = format_autostart_backend_label(status.backend);
                    let mode_lbl = format_autostart_mode_label(status.mode, self.language);
                    let msg = format!(
                        "{}: {} ({} · {})",
                        tr(self.language, "tools.start_with_system"),
                        state_lbl,
                        backend_lbl,
                        mode_lbl,
                    );
                    self.set_banner_only(StatusLevel::Success, msg.clone());
                    self.push_toast(StatusLevel::Success, "autostart", msg);
                }
                self.auto_start_status = Some(status);
            }
            CoreEvent::UpdateCheckReady(result) => {
                self.finish_busy(BusyOp::UpdateCheck);
                self.update_silent_auto_check = false;
                let manual_recheck = std::mem::take(&mut self.update_manual_recheck);
                self.update_cooldown_notice = manual_recheck && result.from_cache;
                let skipped = result.update_available
                    && self
                        .config
                        .is_update_version_skipped(&result.latest_version);
                if result.update_available && !skipped && !self.update_notified {
                    self.update_notified = true;
                    let ver = result.latest_version.trim_start_matches(['v', 'V']);
                    let msg = format!(
                        "{}: v{ver} ({})",
                        tr(self.language, "update.banner_available"),
                        tr(self.language, "update.open_tab_hint"),
                    );
                    self.push_toast(StatusLevel::Info, "update", msg);
                }
                if self.update_cooldown_notice {
                    self.set_banner(
                        StatusLevel::Info,
                        tr(self.language, "update.cooldown_notice"),
                    );
                }
                let result_snapshot = (*result).clone();
                self.update_check = Some(*result);
                if std::mem::take(&mut self.update_force_after_check)
                    && let Some(check) = self.update_check.clone()
                {
                    if check.update_available {
                        self.confirm_modal =
                            Some(self.build_update_confirm_modal(&check, true, None));
                    } else {
                        self.set_banner(StatusLevel::Info, tr(self.language, "update.up_to_date"));
                    }
                } else if self.should_open_update_popup(&result_snapshot) {
                    if self.has_active_modal_for_update_popup() {
                        self.update_modal_pending = true;
                    } else {
                        self.confirm_modal =
                            Some(self.build_update_available_modal(&result_snapshot));
                        self.update_modal_pending = false;
                    }
                } else if !result_snapshot.update_available || skipped {
                    self.update_modal_pending = false;
                }
            }
            CoreEvent::UpdateApplied(res) => {
                self.finish_busy(BusyOp::UpdateApply);
                self.update_modal_pending = false;
                if matches!(
                    self.confirm_modal.as_ref().map(|m| &m.action),
                    Some(ConfirmAction::UpdateAvailablePrompt)
                ) {
                    self.confirm_modal = None;
                }
                let msg = format!(
                    "{} (v{} → v{})",
                    tr(self.language, "update.applied_restart"),
                    res.previous_version.trim_start_matches(['v', 'V']),
                    res.new_version.trim_start_matches(['v', 'V']),
                );
                self.set_banner(StatusLevel::Success, msg);
                if let Some(check) = &mut self.update_check {
                    check.current_version = res.new_version.clone();
                    check.update_available = false;
                }
                self.last_update_apply = Some(res.clone());
                if self.auto_restart_after_update {
                    self.auto_restart_after_update = false;
                    self.pending_restart_after_update = Some(res);
                }
                record_breadcrumb(BreadcrumbKind::Event, "update.applied");
            }
            CoreEvent::UpdateProgress(progress) => {
                let frac = progress.overall_fraction().clamp(0.0, 1.0);
                let stage_lbl = tr(self.language, progress.stage.i18n_key());
                let detail = if let Some(total) = progress.total_bytes.filter(|t| *t > 0) {
                    let done_s = format_bytes_for(self.language, progress.downloaded_bytes);
                    let total_s = format_bytes_for(self.language, total);
                    tr_fmt(
                        self.language,
                        "tasks.update_downloading",
                        &[("done", &done_s), ("total", &total_s)],
                    )
                } else {
                    tr_fmt(self.language, "tasks.update_stage", &[("stage", stage_lbl)])
                };
                self.update_active_task_progress(BusyOp::UpdateApply, detail, Some(frac));
            }
            CoreEvent::AppLeftoversReady {
                app_identifier,
                remnants,
            } => {
                self.finish_busy(BusyOp::ToolsApps);
                if let Some(review) = &mut self.uninstall_review
                    && review.app.identifier == app_identifier
                {
                    review.scanning = false;
                    let keep_data = self.uninstall_keep_data;
                    review.leftovers = remnants
                        .into_iter()
                        .map(|remnant| {
                            let is_personal_data = is_personal_remnant_path(&remnant.path);
                            let selected = !keep_data || !is_personal_data;
                            UninstallLeftoverChoice {
                                remnant,
                                selected,
                                is_personal_data,
                            }
                        })
                        .collect();
                    review.selected_idx = 0;
                }
            }
            CoreEvent::TouchIdStatusReady(status) => {
                self.finish_busy(BusyOp::TouchId);
                self.touchid_status = Some(status);
            }
            CoreEvent::TouchIdUpdated {
                status,
                dry_run,
                detail,
            } => {
                self.finish_busy(BusyOp::TouchId);
                self.clear_pending_passwordless_fallback();
                self.clear_pending_cached_elevation_fallback();
                if !dry_run {
                    self.promote_pending_elevation_password();
                } else {
                    self.clear_pending_elevation_password_only();
                }
                if let Some(mut modal) = self.elevation_modal.take() {
                    modal.password.zeroize();
                }
                self.touchid_status = Some(status);
                self.last_touchid_detail = Some(detail.clone());
                let level = if dry_run {
                    StatusLevel::Info
                } else {
                    StatusLevel::Success
                };
                self.set_banner_only(level, detail.clone());
                self.push_toast(level, "touchid", detail);
            }
            CoreEvent::SlimCandidatesReady(candidates) => {
                self.finish_busy(BusyOp::UniversalApps);
                self.slim_selected_paths.clear();
                for c in &candidates {
                    if c.skipped_reason.is_none() && c.reclaimable_bytes > 0 {
                        self.slim_selected_paths.insert(c.bundle_path.clone());
                    }
                }
                let total_bytes: u64 = candidates
                    .iter()
                    .filter(|c| c.skipped_reason.is_none())
                    .fold(0u64, |acc, c| acc.saturating_add(c.reclaimable_bytes));
                let apps_lbl =
                    tr_plural_fmt(self.language, "tui_p.count_apps", candidates.len(), &[]);
                let msg = tr_fmt(
                    self.language,
                    "tui_m.slim_candidates_banner",
                    &[
                        ("apps", &apps_lbl),
                        ("bytes", &format_bytes_for(self.language, total_bytes)),
                    ],
                );
                self.slim_candidates = candidates;
                self.slim_selected = 0;
                self.set_banner_only(StatusLevel::Info, msg);
            }
            CoreEvent::SlimApplied(outcomes) => {
                self.finish_busy(BusyOp::UniversalApps);
                self.clear_pending_passwordless_fallback();
                self.clear_pending_cached_elevation_fallback();
                if !outcomes.is_empty()
                    && outcomes
                        .iter()
                        .any(|o| o.error.is_none() && o.binaries_slimmed > 0)
                {
                    self.promote_pending_elevation_password();
                } else {
                    self.clear_pending_elevation_password_only();
                }
                if let Some(mut modal) = self.elevation_modal.take() {
                    modal.password.zeroize();
                }
                let ok_cnt = outcomes.iter().filter(|o| o.error.is_none()).count();
                let fail_cnt = outcomes.iter().filter(|o| o.error.is_some()).count();
                self.last_slim_outcomes = outcomes;
                let msg = tr_plural_fmt(
                    self.language,
                    "tui_p.slimmed_bundles",
                    ok_cnt,
                    &[("failed", &fail_cnt.to_string())],
                );
                let level = if fail_cnt > 0 {
                    StatusLevel::Warning
                } else {
                    StatusLevel::Success
                };
                self.set_banner_only(level, msg.clone());
                self.push_toast(level, "slim", msg);
            }
            CoreEvent::AppFactoryResetReady { app, remnants } => {
                self.finish_busy(BusyOp::AppFactoryReset);
                let items: Vec<CleanItem> = remnants.iter().map(clean_item_from_remnant).collect();
                if items.is_empty() {
                    self.set_banner(
                        StatusLevel::Info,
                        tr(self.language, "tools.no_matching_remnants"),
                    );
                } else {
                    let total_bytes: u64 = items
                        .iter()
                        .fold(0u64, |acc, i| acc.saturating_add(i.size_bytes));
                    let preview: Vec<String> = items
                        .iter()
                        .take(4)
                        .map(|i| {
                            format!(
                                "  • {} ({})",
                                i.path.display(),
                                format_bytes_for(self.language, i.size_bytes)
                            )
                        })
                        .collect();
                    let extra = if items.len() > 4 {
                        format!("\n  ... +{}", items.len() - 4)
                    } else {
                        String::new()
                    };
                    let preview_joined = preview.join("\n");
                    let message = tr_plural_fmt(
                        self.language,
                        "tui_p.factory_reset_moves_items",
                        items.len(),
                        &[
                            ("app", &app.name),
                            ("bytes", &format_bytes_for(self.language, total_bytes)),
                            ("preview", &preview_joined),
                            ("extra", &extra),
                        ],
                    );
                    self.confirm_modal = Some(ConfirmModal {
                        title: tr(self.language, "apps.factory_reset").to_string(),
                        message,
                        action: ConfirmAction::CleanFactoryResetItems {
                            app_name: app.name,
                            items,
                        },
                    });
                }
            }
            CoreEvent::ForcedUninstallReady { target, remnants } => {
                self.finish_busy(BusyOp::ForcedUninstall);
                let items: Vec<CleanItem> = remnants.iter().map(clean_item_from_remnant).collect();
                if items.is_empty() {
                    self.set_banner(
                        StatusLevel::Info,
                        tr(self.language, "tools.no_matching_remnants"),
                    );
                } else {
                    let total_bytes: u64 = items
                        .iter()
                        .fold(0u64, |acc, i| acc.saturating_add(i.size_bytes));
                    let preview: Vec<String> = items
                        .iter()
                        .take(4)
                        .map(|i| {
                            format!(
                                "  • {} ({})",
                                i.path.display(),
                                format_bytes_for(self.language, i.size_bytes)
                            )
                        })
                        .collect();
                    let extra = if items.len() > 4 {
                        format!("\n  ... +{}", items.len() - 4)
                    } else {
                        String::new()
                    };
                    let preview_joined = preview.join("\n");
                    let target_disp = target.display().to_string();
                    let message = tr_plural_fmt(
                        self.language,
                        "tui_p.forced_uninstall_remnants",
                        items.len(),
                        &[
                            ("bytes", &format_bytes_for(self.language, total_bytes)),
                            ("target", &target_disp),
                            ("preview", &preview_joined),
                            ("extra", &extra),
                        ],
                    );
                    self.confirm_modal = Some(ConfirmModal {
                        title: tr(self.language, "apps.forced_uninstall").to_string(),
                        message,
                        action: ConfirmAction::CleanForcedUninstallItems { target, items },
                    });
                }
            }
            CoreEvent::BrowserDomainStorageReady(entries) => {
                self.browser_domains = entries;
            }
            CoreEvent::BrowserExtensionsReady(extensions) => {
                self.browser_extensions = extensions;
            }
            CoreEvent::AiModelsReady(inventory) => {
                self.finish_busy(BusyOp::AiModels);
                let models_lbl = tr_plural_fmt(
                    self.language,
                    "tui_p.count_models",
                    inventory.models.len(),
                    &[],
                );
                let orphans_lbl = tr_plural_fmt(
                    self.language,
                    "tui_p.count_orphans",
                    inventory.orphan_blobs.len(),
                    &[],
                );
                let clusters_lbl = tr_plural_fmt(
                    self.language,
                    "tui_p.count_dup_clusters",
                    inventory.duplicate_clusters.len(),
                    &[],
                );
                let msg = tr_fmt(
                    self.language,
                    "tui_m.ai_models_summary_banner",
                    &[
                        ("title", tr(self.language, "ai_models.title")),
                        ("models", &models_lbl),
                        ("orphans", &orphans_lbl),
                        ("clusters", &clusters_lbl),
                    ],
                );
                self.ai_models = Some(*inventory);
                self.mark_dirty_and_clamp_selections();
                self.set_banner_only(StatusLevel::Info, msg);
            }
            CoreEvent::AgentStorageReady(report) => {
                self.finish_busy(BusyOp::AgentStorage);
                self.selected_agent_storage_ids.clear();
                for entry in &report.entries {
                    if entry.is_selected_by_default {
                        self.selected_agent_storage_ids.insert(entry.id.clone());
                    }
                }
                let msg = format!(
                    "{}: {} ({})",
                    tr(self.language, "agent_storage.title"),
                    report.entries.len(),
                    format_bytes_for(self.language, report.total_bytes),
                );
                self.agent_storage = Some(*report);
                self.mark_dirty_and_clamp_selections();
                self.set_banner_only(StatusLevel::Info, msg);
            }
            CoreEvent::GitHygieneReady(report) => {
                self.finish_busy(BusyOp::GitHygiene);
                let present: BTreeSet<String> = report
                    .worktrees
                    .iter()
                    .filter(|w| w.is_removable())
                    .map(|w| w.clean_item_id())
                    .collect();
                self.selected_worktree_ids.retain(|id| present.contains(id));
                for wt in &report.worktrees {
                    if wt.is_default_selected() {
                        self.selected_worktree_ids.insert(wt.clean_item_id());
                    }
                }
                let orphaned = report.worktrees.iter().filter(|w| w.is_orphaned).count();
                let repos_lbl =
                    tr_plural_fmt(self.language, "tui_p.count_repos", report.repos.len(), &[]);
                let worktrees_lbl = tr_plural_fmt(
                    self.language,
                    "tui_p.count_orphaned_worktrees",
                    orphaned,
                    &[],
                );
                let msg = tr_fmt(
                    self.language,
                    "tui_m.git_hygiene_summary_banner",
                    &[
                        ("title", tr(self.language, "git_hygiene.title")),
                        ("repos", &repos_lbl),
                        ("worktrees", &worktrees_lbl),
                    ],
                );
                self.git_hygiene = Some(*report);
                self.mark_dirty_and_clamp_selections();
                self.set_banner_only(StatusLevel::Info, msg);
            }
            CoreEvent::GitReposOptimized(summary) => {
                self.finish_busy(BusyOp::GitHygiene);
                let reclaimed = format_bytes_for(self.language, summary.total_reclaimed_bytes);
                let msg = format!(
                    "{}: {}/{} ({reclaimed})",
                    tr(self.language, "git_hygiene.repo.summary_title"),
                    summary.succeeded,
                    summary.attempted,
                );
                let level = if summary.failed > 0 {
                    StatusLevel::Warning
                } else {
                    StatusLevel::Success
                };
                self.last_git_optimize = Some(summary);
                self.mark_dirty_and_clamp_selections();
                self.set_banner(level, msg);
            }
            CoreEvent::DevInfraReady(inventory) => {
                self.finish_busy(BusyOp::DevInfra);
                let msg = tr_fmt(
                    self.language,
                    "tui_m.dev_infra_summary_banner",
                    &[
                        ("xcode", &inventory.xcode.entries.len().to_string()),
                        (
                            "android",
                            &inventory.android_gradle.entries.len().to_string(),
                        ),
                        (
                            "toolchains",
                            &inventory.toolchains.entries.len().to_string(),
                        ),
                        ("vms", &inventory.vm_disks.disks.len().to_string()),
                    ],
                );
                self.dev_infra = Some(*inventory);
                self.mark_dirty_and_clamp_selections();
                self.set_banner_only(StatusLevel::Info, msg);
            }
            CoreEvent::PersistenceAuditReady(report) => {
                self.finish_busy(BusyOp::PersistenceAudit);
                let msg = tr_fmt(
                    self.language,
                    "tui_m.persistence_audit_banner",
                    &[
                        ("title", tr(self.language, "persistence.title")),
                        ("shown", &report.entries.len().to_string()),
                        ("total", &report.total_count.to_string()),
                        ("unsigned", &report.unsigned_count.to_string()),
                        ("invalid", &report.invalid_sig_count.to_string()),
                    ],
                );
                self.persistence_audit = Some(*report);
                self.mark_dirty_and_clamp_selections();
                self.set_banner_only(StatusLevel::Info, msg);
            }
            CoreEvent::VirusTotalHashReady(verdict) => {
                self.finish_busy(BusyOp::VirusTotalLookup);
                let level = if verdict.malicious > 0 {
                    StatusLevel::Error
                } else if verdict.suspicious > 0 {
                    StatusLevel::Warning
                } else {
                    StatusLevel::Success
                };
                let msg = format!("VirusTotal: {}", verdict.detail);
                self.last_vt_verdict = Some(verdict);
                self.set_banner_only(level, msg.clone());
                self.push_toast(level, "virustotal", msg);
            }
            CoreEvent::FileMetadataReady(report) => {
                self.finish_busy(BusyOp::FileMetadataInspect);
                let (level, msg) = if report.has_gps {
                    (
                        StatusLevel::Warning,
                        format!(
                            "{}: {} ({})",
                            tr(self.language, "privacy.scrub_gps_found"),
                            report.path.display(),
                            format_bytes_for(self.language, report.removable_bytes)
                        ),
                    )
                } else {
                    let findings_lbl = tr_plural_fmt(
                        self.language,
                        "tui_p.count_findings",
                        report.findings.len(),
                        &[],
                    );
                    (
                        StatusLevel::Info,
                        tr_fmt(
                            self.language,
                            "tui_m.metadata_findings_banner",
                            &[
                                ("title", tr(self.language, "privacy.scrub_metadata")),
                                ("path", &report.path.display().to_string()),
                                ("findings", &findings_lbl),
                            ],
                        ),
                    )
                };
                self.last_metadata_report = Some(*report);
                self.set_banner_only(level, msg.clone());
                self.push_toast(level, "metadata", msg);
            }
            CoreEvent::MetadataScrubCompleted(results) => {
                self.finish_busy(BusyOp::FileMetadataScrub);
                let scrubbed = results.iter().filter(|r| r.scrubbed).count();
                let chunks: usize = results.iter().map(|r| r.chunks_removed).sum();
                let files_lbl = tr_plural_fmt(self.language, "tui_p.count_files", scrubbed, &[]);
                let chunks_lbl =
                    tr_plural_fmt(self.language, "tui_p.metadata_scrub_chunks", chunks, &[]);
                let msg = tr_fmt(
                    self.language,
                    "tui_m.metadata_scrub_done",
                    &[("files", &files_lbl), ("chunks", &chunks_lbl)],
                );
                self.last_metadata_scrub_results = results;
                self.set_banner_only(StatusLevel::Success, msg.clone());
                self.push_toast(StatusLevel::Success, "metadata", msg);
            }
            CoreEvent::OsTracesReady(entries) => {
                self.finish_busy(BusyOp::OsTraces);
                let valid_ids: HashSet<&str> = entries.iter().map(|e| e.id.as_str()).collect();
                self.selected_os_trace_ids
                    .retain(|id| valid_ids.contains(id.as_str()));
                let count_lbl =
                    tr_plural_fmt(self.language, "tui_p.count_entries", entries.len(), &[]);
                let msg = tr_fmt(
                    self.language,
                    "tui_m.title_count_banner",
                    &[
                        ("title", tr(self.language, "privacy.os_traces")),
                        ("count_lbl", &count_lbl),
                    ],
                );
                self.os_traces = entries;
                self.mark_dirty_and_clamp_selections();
                self.set_banner_only(StatusLevel::Info, msg);
            }
            CoreEvent::SecretHygieneReady(report) => {
                self.finish_busy(BusyOp::SecretHygiene);
                let level = if report.high_count > 0 {
                    StatusLevel::Warning
                } else {
                    StatusLevel::Info
                };
                let findings_lbl = tr_plural_fmt(
                    self.language,
                    "tui_p.count_findings",
                    report.findings.len(),
                    &[],
                );
                let msg = tr_fmt(
                    self.language,
                    "tui_m.secret_hygiene_banner",
                    &[
                        ("title", tr(self.language, "privacy.secret_audit")),
                        ("findings", &findings_lbl),
                        ("high", &report.high_count.to_string()),
                        ("med", &report.medium_count.to_string()),
                        ("note", tr(self.language, "privacy.secret_redacted_note")),
                    ],
                );
                self.secret_hygiene = Some(*report);
                self.mark_dirty_and_clamp_selections();
                self.set_banner_only(level, msg);
            }
            CoreEvent::SshKeyPermissionsFixed {
                path,
                previous_mode,
                new_mode,
                dry_run,
                detail,
            } => {
                self.finish_busy(BusyOp::FixSshPermissions);
                self.last_ssh_perm_fix = Some(SshPermFixSummary {
                    path,
                    previous_mode,
                    new_mode,
                    dry_run,
                    detail: detail.clone(),
                });
                self.set_banner_only(StatusLevel::Success, detail.clone());
                self.push_toast(StatusLevel::Success, "ssh_perms", detail);
            }
            CoreEvent::PrivacyPermissionsReady(report) => {
                self.finish_busy(BusyOp::PrivacyPermissions);
                let count_lbl = tr_plural_fmt(
                    self.language,
                    "tui_p.count_entries",
                    report.entries.len(),
                    &[],
                );
                let msg = tr_fmt(
                    self.language,
                    "tui_m.title_count_banner",
                    &[
                        ("title", tr(self.language, "privacy.permissions_audit")),
                        ("count_lbl", &count_lbl),
                    ],
                );
                self.privacy_permissions = Some(*report);
                self.mark_dirty_and_clamp_selections();
                self.set_banner_only(StatusLevel::Info, msg);
            }
            CoreEvent::UniversalUpgradePlanReady(plan) => {
                self.finish_busy(BusyOp::UniversalUpgradePlan);
                let msg = tr_fmt(
                    self.language,
                    "tui_m.upgrade_plan_ready_banner",
                    &[
                        ("title", tr(self.language, "upgrade.title")),
                        ("ready", &plan.ready_count.to_string()),
                        ("pinned", &plan.skipped_pinned_count.to_string()),
                        ("cooldown", &plan.skipped_cooldown_count.to_string()),
                        ("manual", &plan.manual_only_count.to_string()),
                    ],
                );
                self.universal_upgrade_plan = Some(*plan);
                self.mark_dirty_and_clamp_selections();
                self.set_banner_only(StatusLevel::Info, msg);
            }
            CoreEvent::UniversalUpgradeApplied(res) => {
                self.finish_busy(BusyOp::UniversalUpgradeApply);
                let msg = tr_args(
                    self.language,
                    "tui.event.succeeded_failed_skipped",
                    &[
                        tr(self.language, "upgrade.title"),
                        &res.succeeded.to_string(),
                        &res.failed.to_string(),
                        &res.skipped.to_string(),
                    ],
                );
                let level = if res.failed > 0 {
                    StatusLevel::Warning
                } else {
                    StatusLevel::Success
                };
                self.universal_upgrade_result = Some(*res);
                self.set_banner_only(level, msg.clone());
                self.push_toast(level, "upgrade", msg);
            }
            CoreEvent::MachineBundleReady { bundle, saved_path } => {
                self.finish_busy(BusyOp::MachineBundleExport);
                let path_part = saved_path
                    .as_ref()
                    .map(|p| format!(" -> {}", p.display()))
                    .unwrap_or_default();
                let pkgs_lbl = tr_plural_fmt(
                    self.language,
                    "tui_p.count_pkgs",
                    bundle.packages.len(),
                    &[],
                );
                let managers_lbl = tr_plural_fmt(
                    self.language,
                    "tui_p.count_managers",
                    bundle.managers.len(),
                    &[],
                );
                let msg = tr_fmt(
                    self.language,
                    "tui_m.machine_bundle_ready_banner",
                    &[
                        ("title", tr(self.language, "upgrade.bundle_export")),
                        ("pkgs", &pkgs_lbl),
                        ("managers", &managers_lbl),
                        ("path_part", &path_part),
                    ],
                );
                self.machine_bundle = Some(*bundle);
                self.machine_bundle_saved_path = saved_path;
                self.set_banner_only(StatusLevel::Success, msg.clone());
                self.push_toast(StatusLevel::Success, "bundle", msg);
            }
            CoreEvent::MachineBundleDiffReady(diff) => {
                self.finish_busy(BusyOp::MachineBundleDiff);
                let msg = tr_fmt(
                    self.language,
                    "tui_m.machine_bundle_diff_banner",
                    &[
                        ("title", tr(self.language, "upgrade.bundle_diff")),
                        ("added", &diff.added.len().to_string()),
                        ("removed", &diff.removed.len().to_string()),
                        ("changed", &diff.changed.len().to_string()),
                        ("unchanged", &diff.unchanged_count.to_string()),
                    ],
                );
                self.machine_bundle_diff = Some(*diff);
                self.set_banner_only(StatusLevel::Info, msg);
            }
            CoreEvent::InstallBaselineReady(snapshot) => {
                self.finish_busy(BusyOp::InstallBaseline);
                let items_lbl = tr_plural_fmt(
                    self.language,
                    "tui_p.count_items",
                    snapshot.entries.len(),
                    &[],
                );
                let msg = tr_fmt(
                    self.language,
                    "tui_m.install_baseline_ready_banner",
                    &[
                        ("title", tr(self.language, "install_trace.capture_before")),
                        ("label", &snapshot.label),
                        ("items", &items_lbl),
                    ],
                );
                self.install_baseline = Some(*snapshot);
                self.set_banner(StatusLevel::Success, msg);
            }
            CoreEvent::InstallDiffReady(report) => {
                self.finish_busy(BusyOp::InstallDiff);
                let record = InstallTraceRecord {
                    id: report.trace_id.clone(),
                    app_name: report.app_name.clone(),
                    created_at: report.completed_at,
                    roots: report
                        .roots
                        .iter()
                        .map(|p| p.to_string_lossy().into_owned())
                        .collect(),
                    added_paths: report
                        .added_paths
                        .iter()
                        .map(|e| e.path.to_string_lossy().into_owned())
                        .collect(),
                    modified_paths: report
                        .modified_paths
                        .iter()
                        .map(|e| e.path.to_string_lossy().into_owned())
                        .collect(),
                    total_added_bytes: report.total_added_bytes,
                };
                self.install_traces.retain(|t| t.id != record.id);
                self.install_traces.insert(0, record);
                self.install_trace_selected = 0;
                let msg = format!(
                    "{}: {} (+{} / ~{}, {})",
                    tr(self.language, "install_trace.diff_after"),
                    report.app_name,
                    report.added_paths.len(),
                    report.modified_paths.len(),
                    format_bytes_for(self.language, report.total_added_bytes)
                );
                self.last_install_diff = Some(*report);
                self.mark_dirty_and_clamp_selections();
                self.set_banner(StatusLevel::Success, msg);
            }
            CoreEvent::InstallTracesReady(records) => {
                self.finish_busy(BusyOp::InstallTraces);
                self.install_traces = records;
                self.install_trace_selected =
                    clamp_index(self.install_trace_selected, self.install_traces.len());
                self.mark_dirty_and_clamp_selections();
            }
            CoreEvent::InstallTraceDeleted { id, deleted } => {
                self.finish_busy(BusyOp::InstallTraceDelete);
                if deleted {
                    self.install_traces.retain(|t| t.id != id);
                    self.install_trace_selected =
                        clamp_index(self.install_trace_selected, self.install_traces.len());
                    self.mark_dirty_and_clamp_selections();
                    let msg = format!("{}: {id}", tr(self.language, "install_trace.saved_traces"));
                    self.set_banner_only(StatusLevel::Success, msg);
                } else {
                    self.set_banner_only(
                        StatusLevel::Warning,
                        tr_fmt(
                            self.language,
                            "tui_m.install_trace_not_found",
                            &[("id", &id)],
                        ),
                    );
                }
            }
            CoreEvent::WindowTargetPicked(opt_target) => {
                self.finish_busy(BusyOp::PickWindowTarget);
                if let Some(target) = *opt_target {
                    let msg = tr_fmt(
                        self.language,
                        "uninstaller.hunter_result",
                        &[
                            ("name", &target.process_name),
                            ("pid", &target.pid.to_string()),
                        ],
                    );
                    if let Some(app_id) = &target.app_identifier {
                        let apps = self.filtered_installed_apps();
                        if let Some(idx) = apps.iter().position(|a| {
                            a.identifier.eq_ignore_ascii_case(app_id)
                                || a.name.eq_ignore_ascii_case(&target.process_name)
                        }) {
                            self.set_tools_cursor(ToolsSubView::Apps, idx);
                        }
                    }
                    self.last_picked_window = Some(target);
                    self.set_banner(StatusLevel::Success, msg);
                } else {
                    self.set_banner(
                        StatusLevel::Warning,
                        tr(self.language, "uninstaller.hunter_unavailable"),
                    );
                }
            }
            CoreEvent::BatchUninstallCompleted(report) => {
                self.finish_busy(BusyOp::BatchUninstall);
                let msg = format!(
                    "{}: {}/{} {}",
                    tr(self.language, "uninstaller.batch_title"),
                    report.succeeded_count,
                    report.results.len(),
                    tr(self.language, "uninstaller.batch_status_succeeded"),
                );
                if !report.dry_run && report.succeeded_count > 0 {
                    self.apps_reload_needed = true;
                }
                self.last_batch_uninstall = Some(*report);
                self.set_banner(StatusLevel::Success, msg);
            }
            CoreEvent::FilenameSanitizeReady(report) => {
                self.finish_busy(BusyOp::FilenameSanitize);
                let count = report.candidates.len();
                self.filename_sanitize_report = Some(*report);
                let msg = format!("{}: {count}", tr(self.language, "hygiene.sanitizer_title"));
                self.set_banner(StatusLevel::Info, msg);
            }
            CoreEvent::FilenameSanitizeApplied(res) => {
                self.finish_busy(BusyOp::FilenameSanitize);
                let count = res.renamed_count;
                self.last_filename_sanitize_apply = Some(*res);
                let msg = format!(
                    "{}: {count}",
                    tr(self.language, "hygiene.sanitizer_apply_btn")
                );
                self.set_banner(StatusLevel::Success, msg);
            }
            CoreEvent::MediaElfHygieneReady(report) => {
                self.finish_busy(BusyOp::MediaElfHygiene);
                let msg = tr_plural_fmt(
                    self.language,
                    "tui_p.hygiene_elf_savings",
                    report.elf.non_stripped_binaries.len(),
                    &[(
                        "bytes",
                        &format_bytes_for(self.language, report.elf.total_strippable_bytes),
                    )],
                );
                self.media_elf_hygiene = Some(*report);
                self.set_banner(StatusLevel::Info, msg);
            }
            CoreEvent::PupScanReady(report) => {
                self.finish_busy(BusyOp::PupScan);
                let findings = tr_plural_fmt(
                    self.language,
                    "tui_p.pup_findings_clause",
                    report.findings.len(),
                    &[],
                );
                let scanned = tr_plural_fmt(
                    self.language,
                    "tui_p.count_items",
                    usize::try_from(report.scanned_files).unwrap_or(usize::MAX),
                    &[],
                );
                let msg = tr_fmt(
                    self.language,
                    "tui_m.pup_results_summary_join",
                    &[("findings", &findings), ("scanned", &scanned)],
                );
                let level = if report.findings.is_empty() {
                    StatusLevel::Success
                } else {
                    StatusLevel::Warning
                };
                self.pup_scan_report = Some(*report);
                self.set_banner(level, msg);
            }
            CoreEvent::QuarantineUpdated(rec) => {
                self.finish_busy(BusyOp::Quarantine);
                let path = rec.original_path.clone();
                if let Some(existing) = self.quarantine_entries.iter_mut().find(|e| e.id == rec.id)
                {
                    *existing = *rec;
                } else {
                    self.quarantine_entries.insert(0, *rec);
                }
                self.mark_dirty_and_clamp_selections();
                let msg = format!(
                    "{}: {path}",
                    tr(self.language, "quarantine.status_quarantined")
                );
                self.set_banner(StatusLevel::Success, msg);
            }
            CoreEvent::QuarantineEntriesReady(entries) => {
                self.finish_busy(BusyOp::Quarantine);
                self.quarantine_entries = entries;
                self.mark_dirty_and_clamp_selections();
            }
            CoreEvent::QuarantineRestored(outcome) => {
                self.finish_busy(BusyOp::Quarantine);
                let id = outcome.entry_id.clone();
                if !outcome.dry_run
                    && let Some(entry) = self.quarantine_entries.iter_mut().find(|e| e.id == id)
                {
                    entry.status = "restored".to_string();
                }
                let msg = format!(
                    "{}: {} -> {}",
                    tr(self.language, "quarantine.status_restored"),
                    outcome.entry_id,
                    outcome.destination.display()
                );
                self.last_quarantine_restore = Some(*outcome);
                self.set_banner(StatusLevel::Success, msg);
            }
            CoreEvent::QuarantinePurged { entry_id } => {
                self.finish_busy(BusyOp::Quarantine);
                self.quarantine_entries.retain(|e| e.id != entry_id);
                self.mark_dirty_and_clamp_selections();
                let msg = format!(
                    "{}: {entry_id}",
                    tr(self.language, "quarantine.status_purged")
                );
                self.set_banner(StatusLevel::Success, msg);
            }
            CoreEvent::MachineBundleVerified(diff) => {
                self.finish_busy(BusyOp::BundleVerify);
                let baseline_path = self
                    .pending_verify_bundle_path
                    .take()
                    .unwrap_or_else(|| self.paths.data_dir.join("machine-bundle.json"));
                let summary = tr_fmt(
                    self.language,
                    "upgrade.bundle_diff_summary",
                    &[
                        ("added", &diff.added.len().to_string()),
                        ("removed", &diff.removed.len().to_string()),
                        ("changed", &diff.changed.len().to_string()),
                        ("unchanged", &diff.unchanged_count.to_string()),
                    ],
                );
                self.last_bundle_verify = Some((baseline_path, (*diff).clone()));
                self.machine_bundle_diff = Some(*diff);
                self.set_banner(StatusLevel::Info, summary);
            }
            CoreEvent::RemoteUpgradePlanReady(plan) => {
                self.finish_busy(BusyOp::RemoteUpgradePlan);
                let count = plan.hosts.len();
                self.remote_upgrade_plan = Some(*plan);
                let msg = format!(
                    "{}: {count}",
                    tr(self.language, "homelab.remote_upgrade_title")
                );
                self.set_banner(StatusLevel::Info, msg);
            }
            CoreEvent::RemoteUpgradeApplied(report) => {
                self.finish_busy(BusyOp::RemoteUpgradeApply);
                let msg = format!(
                    "{}: {}/{}",
                    tr(self.language, "homelab.remote_upgrade_title"),
                    report.succeeded_hosts,
                    report.total_hosts
                );
                let level = if report.failed_hosts > 0 {
                    StatusLevel::Warning
                } else {
                    StatusLevel::Success
                };
                self.remote_upgrade_report = Some(*report);
                self.set_banner(level, msg);
            }
            CoreEvent::SystemPermissionsProbed(snap) => {
                self.apply_system_permissions_snapshot(snap, false);
            }
            CoreEvent::Error(msg) => {
                self.apply_scoped_core_error(None, None, None, msg);
            }
            other => return EventOutcome::Unhandled(Box::new(other)),
        }
        EventOutcome::Handled
    }
}
