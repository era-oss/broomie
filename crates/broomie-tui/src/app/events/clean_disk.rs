use std::collections::{BTreeSet, HashSet};
use std::path::PathBuf;

use broomie_core::cleaners::CleanerCategory;
use broomie_core::{
    BreadcrumbKind, CoreCommand, CoreEvent, DeletionMode, ScanProfile, record_breadcrumb,
    verify_cleanup_plan,
};
use chrono::Utc;
use zeroize::Zeroize;

use crate::components::widgets::format_bytes_for;
use crate::i18n::{tr, tr_fmt, tr_plural_fmt};

use crate::app::state::{
    AppState, BasketRiskReviewState, BusyOp, ConfirmAction, ConfirmModal, RunningAppsBlockerModal,
    StatusLevel, TabId, ToolsSubView, TrashUndoBanner, compute_dedup_scan_totals,
};

use super::EventOutcome;

impl AppState {
    pub(super) fn apply_clean_disk_event(&mut self, event: CoreEvent) -> EventOutcome {
        match event {
            CoreEvent::ScanProgress {
                module_id,
                scanned_files,
                found_bytes,
            } => {
                let op = if self.busy_ops.contains(&BusyOp::SmartCareScan) {
                    BusyOp::SmartCareScan
                } else if self.busy_ops.contains(&BusyOp::ExternalVolumeScan) {
                    BusyOp::ExternalVolumeScan
                } else {
                    BusyOp::CleanerScan
                };
                let files_s = scanned_files.to_string();
                let bytes_s = format_bytes_for(self.language, found_bytes);
                let detail = tr_fmt(
                    self.language,
                    "tasks.scan_progress",
                    &[
                        ("module", &module_id),
                        ("files", &files_s),
                        ("bytes", &bytes_s),
                    ],
                );
                self.update_active_task_progress(op, detail, None);
            }
            CoreEvent::ScanCompleted(mut summary) => {
                self.finish_busy(BusyOp::CleanerScan);
                let found_count = summary.items.len();
                let duration_ms = summary.duration_ms;

                let is_dev_cat = |cat: CleanerCategory| {
                    matches!(
                        cat,
                        CleanerCategory::DevGlobal
                            | CleanerCategory::DevProject
                            | CleanerCategory::AiAgent
                    )
                };

                let prev_items = self
                    .scan_summary
                    .take()
                    .map(|s| s.items)
                    .unwrap_or_default();

                let mut merged_items = Vec::new();
                let mut kept_ids = HashSet::new();
                match summary.profile {
                    ScanProfile::Dev => {
                        self.dev_scanned = true;
                        for item in prev_items {
                            if !is_dev_cat(item.category) {
                                kept_ids.insert(item.id.clone());
                                merged_items.push(item);
                            }
                        }
                    }
                    ScanProfile::Quick => {
                        self.cleaner_scanned = true;
                        for item in prev_items {
                            if is_dev_cat(item.category) {
                                kept_ids.insert(item.id.clone());
                                merged_items.push(item);
                            }
                        }
                    }
                    ScanProfile::Deep => {
                        self.cleaner_scanned = true;
                        self.dev_scanned = true;
                    }
                }

                // Retain selections only for preserved items from the other scope
                self.selected_item_ids.retain(|id| kept_ids.contains(id));

                let mut default_ids = Vec::new();
                for item in &summary.items {
                    if item.selected_by_default && item.requires_elevation.is_none() {
                        default_ids.push(item.id.clone());
                    }
                }
                merged_items.extend(summary.items);
                for id in default_ids {
                    self.select_item_id(&id);
                }

                let (total_bytes, selected_bytes) =
                    compute_dedup_scan_totals(&merged_items, &self.selected_item_ids);
                summary.items = merged_items;
                summary.total_bytes = total_bytes;
                summary.selected_bytes = selected_bytes;
                let is_dev_profile = summary.profile == ScanProfile::Dev;
                self.scan_summary = Some(summary);
                self.mark_dirty_and_clamp_selections();

                let msg = tr_plural_fmt(
                    self.language,
                    "tui_p.scan_complete_items_found_ms",
                    found_count,
                    &[("ms", &duration_ms.to_string())],
                );
                self.set_banner(StatusLevel::Success, msg);
                if !is_dev_profile && std::mem::take(&mut self.pending_clean_safe_after_scan) {
                    self.open_clean_safe_confirm_modal_or_feedback();
                }
            }
            CoreEvent::CleanProgress {
                completed,
                total,
                freed_bytes,
            } => {
                let op = if self.busy_ops.contains(&BusyOp::SmartCareApply) {
                    BusyOp::SmartCareApply
                } else if self.busy_ops.contains(&BusyOp::HygieneProfile) {
                    BusyOp::HygieneProfile
                } else {
                    BusyOp::Clean
                };
                let completed_s = completed.to_string();
                let total_s = total.to_string();
                let bytes_s = format_bytes_for(self.language, freed_bytes);
                let detail = tr_fmt(
                    self.language,
                    "tasks.clean_progress",
                    &[
                        ("completed", &completed_s),
                        ("total", &total_s),
                        ("bytes", &bytes_s),
                    ],
                );
                let frac = (total > 0).then(|| (completed as f32 / total as f32).clamp(0.0, 1.0));
                self.update_active_task_progress(op, detail, frac);
            }
            CoreEvent::CleanCompleted(summary) => {
                self.finish_busy(BusyOp::Clean);
                self.finish_busy(BusyOp::Uninstall);
                self.clear_pending_passwordless_fallback();
                self.clear_pending_cached_elevation_fallback();
                if summary.has_permanent_deletions()
                    && summary.failed_count == 0
                    && summary.succeeded_count > 0
                {
                    self.promote_pending_elevation_password();
                } else {
                    self.clear_pending_elevation_password_only();
                }
                if let Some(mut modal) = self.elevation_modal.take() {
                    modal.password.zeroize();
                }
                if summary.mode != DeletionMode::DryRun {
                    let mut cleaned_ids = Vec::new();
                    let mut cleaned_paths = HashSet::new();
                    let mut trashed_or_deleted_paths = HashSet::new();
                    for outcome in &summary.outcomes {
                        if outcome.error.is_none()
                            && !matches!(outcome.outcome.as_str(), "Skipped" | "Failed" | "DryRun")
                        {
                            cleaned_ids.push(outcome.item_id.clone());
                            cleaned_paths.insert(outcome.path.clone());
                            if matches!(outcome.outcome.as_str(), "Trashed" | "Deleted") {
                                trashed_or_deleted_paths.insert(outcome.path.clone());
                            }
                        } else {
                            self.push_clean_outcome_diagnostic(outcome);
                        }
                    }
                    let was_large_files_clean = std::mem::take(&mut self.pending_large_files_clean);
                    if summary.succeeded_count > 0 {
                        self.disk_rescan_needed = true;
                        self.large_files_scanned_root = None;
                        if !was_large_files_clean
                            && (std::mem::take(&mut self.pending_basket_clean_refresh)
                                || summary
                                    .outcomes
                                    .iter()
                                    .any(|o| o.item_id.starts_with("basket:")))
                        {
                            self.preserve_disk_breadcrumb_on_next_scan = true;
                            self.basket_refresh_needed = true;
                        }
                        let only_official_guidance = !summary.outcomes.is_empty()
                            && summary
                                .outcomes
                                .iter()
                                .all(|o| o.item_id.starts_with("app.official_uninstaller:"));
                        let is_apps_batch = !only_official_guidance
                            && ((self.active_tab == TabId::Apps
                                && self.tools_subview == ToolsSubView::Apps)
                                || summary.outcomes.iter().any(|o| {
                                    (o.item_id.starts_with("app.")
                                        && !o.item_id.starts_with("app.official_uninstaller:"))
                                        || o.item_id.starts_with("remnant:")
                                        || o.item_id.starts_with("orphan:")
                                }));
                        if is_apps_batch {
                            self.apps_reload_needed = true;
                        }
                    }
                    self.prune_cleaned_item_ids(&cleaned_ids);
                    if !cleaned_ids.is_empty() {
                        let cleaned_id_set: HashSet<&str> =
                            cleaned_ids.iter().map(String::as_str).collect();
                        self.selected_os_trace_ids
                            .retain(|id| !cleaned_id_set.contains(id.as_str()));
                        self.os_traces
                            .retain(|t| !cleaned_id_set.contains(t.id.as_str()));
                        self.selected_agent_storage_ids
                            .retain(|id| !cleaned_id_set.contains(id.as_str()));
                        if let Some(report) = &mut self.agent_storage {
                            report
                                .entries
                                .retain(|e| !cleaned_id_set.contains(e.id.as_str()));
                            report.total_bytes = report
                                .entries
                                .iter()
                                .fold(0u64, |acc, e| acc.saturating_add(e.size_bytes));
                        }
                    }
                    if !cleaned_paths.is_empty() {
                        if !was_large_files_clean {
                            for path in &cleaned_paths {
                                self.collector_basket.remove(path);
                            }
                        }
                        self.app_remnants
                            .retain(|r| !cleaned_paths.contains(&r.path));
                        if let Some(inv) = &mut self.ai_models {
                            inv.orphan_blobs
                                .retain(|o| !cleaned_paths.contains(&o.path));
                            inv.orphan_bytes = inv
                                .orphan_blobs
                                .iter()
                                .fold(0u64, |acc, o| acc.saturating_add(o.size_bytes));
                        }
                        if let Some(git) = &mut self.git_hygiene {
                            let cleaned_id_set: HashSet<&str> =
                                cleaned_ids.iter().map(String::as_str).collect();
                            git.worktrees.retain(|w| {
                                !cleaned_paths.contains(&w.gitdir_admin_path)
                                    && !cleaned_paths.contains(&w.worktree_path)
                                    && !cleaned_id_set.contains(w.clean_item_id().as_str())
                            });
                            let remaining_ids: BTreeSet<String> =
                                git.worktrees.iter().map(|w| w.clean_item_id()).collect();
                            self.selected_worktree_ids
                                .retain(|id| remaining_ids.contains(id));
                            git.total_orphaned_worktree_bytes = git
                                .worktrees
                                .iter()
                                .filter(|w| w.is_orphaned)
                                .fold(0u64, |acc, w| acc.saturating_add(w.size_bytes));
                        }
                    }
                    if !trashed_or_deleted_paths.is_empty() {
                        self.large_files
                            .retain(|f| !trashed_or_deleted_paths.contains(&f.path));
                        self.selected_large_paths
                            .retain(|p| !trashed_or_deleted_paths.contains(p));
                        if let Some(report) = &mut self.duplicates {
                            for g in &mut report.groups {
                                g.paths.retain(|p| !trashed_or_deleted_paths.contains(p));
                                g.wasted_bytes = g
                                    .file_size
                                    .saturating_mul(g.paths.len().saturating_sub(1) as u64);
                            }
                            report.groups.retain(|g| g.paths.len() >= 2);
                            report.total_wasted_bytes = report
                                .groups
                                .iter()
                                .fold(0u64, |acc, g| acc.saturating_add(g.wasted_bytes));
                            let valid_hashes: HashSet<&str> =
                                report.groups.iter().map(|g| g.hash_hex.as_str()).collect();
                            self.expanded_dupe_groups
                                .retain(|h| valid_hashes.contains(h.as_str()));
                        }
                        if let Some(hyg) = &mut self.hygiene {
                            hyg.empty_dirs
                                .retain(|p| !trashed_or_deleted_paths.contains(p));
                            hyg.broken_symlinks
                                .retain(|p| !trashed_or_deleted_paths.contains(p));
                        }
                        if let Some(report) = &mut self.media_duplicates {
                            for g in &mut report.groups {
                                g.items
                                    .retain(|item| !trashed_or_deleted_paths.contains(&item.path));
                                if !g.items.is_empty()
                                    && !g.items.iter().any(|i| i.is_recommended_keep)
                                {
                                    g.items[0].is_recommended_keep = true;
                                }
                                g.wasted_bytes =
                                    g.items.iter().skip(1).fold(0u64, |acc, item| {
                                        acc.saturating_add(item.size_bytes)
                                    });
                            }
                            report.groups.retain(|g| g.items.len() >= 2);
                            report.total_wasted_bytes = report
                                .groups
                                .iter()
                                .fold(0u64, |acc, g| acc.saturating_add(g.wasted_bytes));
                            let valid_keys: HashSet<&str> =
                                report.groups.iter().map(|g| g.group_key.as_str()).collect();
                            self.collapsed_media_groups
                                .retain(|k| valid_keys.contains(k.as_str()));
                        }
                        if let Some(broken) = &mut self.broken_files {
                            broken
                                .broken_files
                                .retain(|e| !trashed_or_deleted_paths.contains(&e.path));
                            broken
                                .bad_extensions
                                .retain(|e| !trashed_or_deleted_paths.contains(&e.path));
                        }
                        self.selected_dupe_paths
                            .retain(|p| !trashed_or_deleted_paths.contains(p));
                        self.media_selected
                            .retain(|p| !trashed_or_deleted_paths.contains(p));
                        self.selected_hygiene_paths
                            .retain(|p| !trashed_or_deleted_paths.contains(p));
                        self.mark_dirty_and_clamp_selections();
                    }
                }
                let freed_str = format_bytes_for(self.language, summary.freed_bytes);
                let (trashed_count, trashed_bytes) = summary.trashed_totals();
                let moved_to_trash =
                    summary.mode == DeletionMode::Trash && trashed_bytes > 0 && trashed_count > 0;
                if moved_to_trash {
                    self.post_clean_trash_pending_bytes = self
                        .post_clean_trash_pending_bytes
                        .saturating_add(trashed_bytes);
                    self.active_undo_banner = Some(TrashUndoBanner {
                        session_id: summary.session_id.clone(),
                        item_ids: Vec::new(),
                        count: trashed_count,
                        freed_bytes: trashed_bytes,
                        expires_at: std::time::Instant::now() + std::time::Duration::from_secs(5),
                    });
                    self.pending_quick_undo = false;
                    self.pending_quick_undo_restore_ids = None;
                    self.trash_reload_needed = true;
                }
                record_breadcrumb(
                    BreadcrumbKind::Event,
                    format!(
                        "clean.completed ok={} fail={} skip={}",
                        summary.succeeded_count, summary.failed_count, summary.skipped_count
                    ),
                );
                let trash_note = if moved_to_trash {
                    tr(self.language, "tui_m.clean_moved_to_trash_note")
                } else {
                    ""
                };
                let first_error = summary
                    .outcomes
                    .iter()
                    .find(|o| o.outcome == "Failed")
                    .and_then(|o| o.error.as_deref());
                let cleaned_lbl = tr_plural_fmt(
                    self.language,
                    "tui_p.cleaned_items_prefix",
                    summary.succeeded_count,
                    &[],
                );
                let skipped_s = summary.skipped_count.to_string();
                let failed_s = summary.failed_count.to_string();
                let msg = if let Some(err) = first_error {
                    tr_fmt(
                        self.language,
                        "tui_m.cleaned_summary_with_err",
                        &[
                            ("cleaned", &cleaned_lbl),
                            ("freed", &freed_str),
                            ("trash_note", trash_note),
                            ("skipped", &skipped_s),
                            ("failed", &failed_s),
                            ("err", err),
                        ],
                    )
                } else {
                    tr_fmt(
                        self.language,
                        "tui_m.cleaned_summary_no_err",
                        &[
                            ("cleaned", &cleaned_lbl),
                            ("freed", &freed_str),
                            ("trash_note", trash_note),
                            ("skipped", &skipped_s),
                            ("failed", &failed_s),
                        ],
                    )
                };
                if summary.failed_count > 0 {
                    tracing::warn!(
                        session_id = %summary.session_id,
                        mode = ?summary.mode,
                        succeeded = summary.succeeded_count,
                        failed = summary.failed_count,
                        skipped = summary.skipped_count,
                        first_error = ?first_error,
                        "TUI clean completed with failed items"
                    );
                    self.set_banner_only(StatusLevel::Error, msg.clone());
                    self.push_toast(StatusLevel::Error, "clean", msg);
                } else {
                    self.set_banner_only(StatusLevel::Success, msg.clone());
                    self.push_toast(StatusLevel::Success, "clean", msg);
                }
                self.last_clean_summary = Some(summary);
            }
            CoreEvent::DiskTreeReady(tree) => {
                self.finish_busy(BusyOp::DiskTree);
                if self.disk_drill_scanning_path.as_deref() == Some(tree.path.as_path())
                    && self.merge_disk_subtree(&tree)
                {
                    self.disk_drill_scanning_path = None;
                    self.disk_drill_scanned_paths.insert(tree.path);
                    self.disk_rescan_needed = false;
                    self.mark_dirty_and_clamp_selections();
                    return EventOutcome::HandledSkipUpdateFlush;
                }
                self.disk_drill_scanning_path = None;
                self.disk_drill_scanned_paths.clear();
                self.disk_scanned_root = Some(tree.path.clone());
                self.disk_rescan_needed = false;
                if std::mem::take(&mut self.preserve_disk_breadcrumb_on_next_scan) {
                    self.trim_disk_breadcrumb_to_tree(&tree);
                } else {
                    self.disk_breadcrumb.clear();
                    self.disk_selected = 0;
                }
                self.disk_tree = Some(tree);
                self.bump_disk_tree_version();
                self.mark_dirty_and_clamp_selections();
            }
            CoreEvent::HiddenSpaceInsightsReady(insights) => {
                self.hidden_space_insights = insights;
                self.mark_dirty_and_clamp_selections();
            }
            CoreEvent::HiddenSpaceInsightCleaned(res) => {
                if res.succeeded {
                    self.disk_rescan_needed = true;
                    self.large_files_scanned_root = None;
                    let msg = tr_fmt(
                        self.language,
                        "tui_m.hidden_space_cleanup_ok",
                        &[("cmd", &res.command_display)],
                    );
                    self.set_banner_only(StatusLevel::Success, msg.clone());
                    self.push_toast(StatusLevel::Success, "disk", msg);
                } else {
                    let err = res.error.unwrap_or_else(|| {
                        tr(self.language, "tui_m.hidden_space_cleanup_failed").to_string()
                    });
                    self.set_banner_only(StatusLevel::Error, err.clone());
                    self.push_toast(StatusLevel::Error, "disk", err);
                }
            }
            CoreEvent::LargeOldReady(entries) => {
                self.finish_busy(BusyOp::DiskLargeOld);
                self.large_files_scanned_root = self
                    .pending_large_files_root
                    .take()
                    .or_else(|| Some(self.paths.home.clone()));
                let valid_paths: HashSet<&PathBuf> = entries.iter().map(|e| &e.path).collect();
                self.selected_large_paths
                    .retain(|p| valid_paths.contains(p));
                self.large_files = entries;
                self.mark_dirty_and_clamp_selections();
            }
            CoreEvent::DuplicatesReady {
                duplicates,
                hygiene,
            } => {
                self.finish_busy(BusyOp::DiskDuplicates);
                let valid_dupe_hashes: HashSet<&str> = duplicates
                    .groups
                    .iter()
                    .map(|g| g.hash_hex.as_str())
                    .collect();
                let valid_dupe_paths: HashSet<&PathBuf> = duplicates
                    .groups
                    .iter()
                    .flat_map(|g| g.paths.iter())
                    .collect();
                let valid_hyg_paths: HashSet<&PathBuf> = hygiene
                    .empty_dirs
                    .iter()
                    .chain(hygiene.broken_symlinks.iter())
                    .collect();
                self.expanded_dupe_groups
                    .retain(|h| valid_dupe_hashes.contains(h.as_str()));
                self.selected_dupe_paths
                    .retain(|p| valid_dupe_paths.contains(p));
                self.selected_hygiene_paths
                    .retain(|p| valid_hyg_paths.contains(p));
                self.duplicates = Some(duplicates);
                self.hygiene = Some(hygiene);
                self.mark_dirty_and_clamp_selections();
            }
            CoreEvent::SmartCareReady(report) => {
                self.finish_busy(BusyOp::SmartCareScan);
                let safe_count = report.safe_clean_items.len();
                let safe_bytes = format_bytes_for(self.language, report.safe_reclaimable_bytes);
                let skipped = report.skipped_non_safe_count;
                let msg = tr_plural_fmt(
                    self.language,
                    "tui_p.smart_care_ready_items",
                    safe_count,
                    &[("bytes", &safe_bytes), ("skipped", &skipped.to_string())],
                );
                self.set_banner_only(StatusLevel::Info, msg.clone());
                self.push_toast(StatusLevel::Info, "smart_care", msg);
                self.smart_care_report = Some(*report);
                if std::mem::take(&mut self.pending_smart_care_after_scan) {
                    self.open_smart_care_confirm_modal_or_feedback();
                }
            }
            CoreEvent::SmartCareApplied(res) => {
                self.finish_busy(BusyOp::SmartCareApply);
                let pre_score = self
                    .smart_care_report
                    .as_ref()
                    .and_then(|r| r.pre_health.as_ref())
                    .map(|h| format!("{}/100", h.score))
                    .or_else(|| {
                        self.system_health_score()
                            .map(|h| format!("{}/100", h.score))
                    })
                    .unwrap_or_else(|| "—".to_string());
                let post_score = res
                    .post_health
                    .as_ref()
                    .map(|h| format!("{}/100", h.score))
                    .unwrap_or_else(|| pre_score.clone());

                if !res.dry_run {
                    let mut cleaned_ids = HashSet::new();
                    for outcome in &res.clean_summary.outcomes {
                        if outcome.error.is_none()
                            && !matches!(outcome.outcome.as_str(), "Skipped" | "Failed" | "DryRun")
                        {
                            cleaned_ids.insert(outcome.item_id.clone());
                        } else {
                            self.push_clean_outcome_diagnostic(outcome);
                        }
                    }

                    if !cleaned_ids.is_empty() {
                        self.disk_rescan_needed = true;
                        self.large_files_scanned_root = None;
                        let id_vec: Vec<String> = cleaned_ids.into_iter().collect();
                        self.prune_cleaned_item_ids(&id_vec);
                    } else if res.clean_summary.outcomes.is_empty()
                        && res.clean_summary.failed_count == 0
                        && let Some(report) = &mut self.smart_care_report
                    {
                        report.safe_clean_items.clear();
                        report.safe_reclaimable_bytes = 0;
                    }
                }

                let freed_str = format_bytes_for(self.language, res.clean_summary.freed_bytes);
                let moved_to_trash = !res.dry_run
                    && res.clean_summary.mode == DeletionMode::Trash
                    && res.clean_summary.freed_bytes > 0
                    && res.clean_summary.succeeded_count > 0;
                if moved_to_trash {
                    self.post_clean_trash_pending_bytes = self
                        .post_clean_trash_pending_bytes
                        .saturating_add(res.clean_summary.freed_bytes);
                    self.trash_reload_needed = true;
                }
                let trash_note = if moved_to_trash {
                    tr(self.language, "tui_m.smart_care_moved_to_trash_note")
                } else {
                    ""
                };
                let cleaned = res.clean_summary.succeeded_count;
                let failed = res.clean_summary.failed_count;
                let head =
                    tr_plural_fmt(self.language, "tui_p.smart_care_cleaned_head", cleaned, &[]);
                let msg = if failed > 0 {
                    tr_fmt(
                        self.language,
                        "tui_m.smart_care_cleaned_with_fail",
                        &[
                            ("head", &head),
                            ("freed", &freed_str),
                            ("failed", &failed.to_string()),
                            ("trash_note", trash_note),
                            ("pre", &pre_score),
                            ("post", &post_score),
                        ],
                    )
                } else {
                    tr_fmt(
                        self.language,
                        "tui_m.smart_care_cleaned_ok",
                        &[
                            ("head", &head),
                            ("freed", &freed_str),
                            ("trash_note", trash_note),
                            ("pre", &pre_score),
                            ("post", &post_score),
                        ],
                    )
                };
                if failed > 0 {
                    self.set_banner_only(StatusLevel::Error, msg.clone());
                    self.push_toast(StatusLevel::Error, "smart_care", msg);
                } else {
                    self.set_banner_only(StatusLevel::Success, msg.clone());
                    self.push_toast(StatusLevel::Success, "smart_care", msg);
                }
                self.last_smart_care_result = Some(*res);
            }
            CoreEvent::HygieneProfileCompleted {
                profile_name,
                summary,
            } => {
                self.finish_busy(BusyOp::HygieneProfile);
                let dry_run = summary.mode == DeletionMode::DryRun;
                if !dry_run {
                    let mut cleaned_ids = Vec::new();
                    for outcome in &summary.outcomes {
                        if outcome.error.is_none()
                            && !matches!(outcome.outcome.as_str(), "Skipped" | "Failed" | "DryRun")
                        {
                            cleaned_ids.push(outcome.item_id.clone());
                        } else {
                            self.push_clean_outcome_diagnostic(outcome);
                        }
                    }
                    let was_large_files_clean = std::mem::take(&mut self.pending_large_files_clean);
                    if summary.succeeded_count > 0 {
                        self.disk_rescan_needed = true;
                        self.large_files_scanned_root = None;
                        if !was_large_files_clean
                            && (std::mem::take(&mut self.pending_basket_clean_refresh)
                                || summary
                                    .outcomes
                                    .iter()
                                    .any(|o| o.item_id.starts_with("basket:")))
                        {
                            self.preserve_disk_breadcrumb_on_next_scan = true;
                            self.basket_refresh_needed = true;
                        }
                        let only_official_guidance = !summary.outcomes.is_empty()
                            && summary
                                .outcomes
                                .iter()
                                .all(|o| o.item_id.starts_with("app.official_uninstaller:"));
                        let is_apps_batch = !only_official_guidance
                            && ((self.active_tab == TabId::Apps
                                && self.tools_subview == ToolsSubView::Apps)
                                || summary.outcomes.iter().any(|o| {
                                    (o.item_id.starts_with("app.")
                                        && !o.item_id.starts_with("app.official_uninstaller:"))
                                        || o.item_id.starts_with("remnant:")
                                        || o.item_id.starts_with("orphan:")
                                }));
                        if is_apps_batch {
                            self.apps_reload_needed = true;
                        }
                    }
                    self.prune_cleaned_item_ids(&cleaned_ids);
                }

                let cleaned = summary.succeeded_count;
                let freed_str = format_bytes_for(self.language, summary.freed_bytes);
                let failed = summary.failed_count;
                if !dry_run {
                    self.hygiene_last_runs
                        .insert(profile_name.clone(), Utc::now().to_rfc3339());
                }
                self.last_hygiene_summary = Some((profile_name.clone(), summary));
                let items_lbl = tr_plural_fmt(self.language, "tui_p.count_items", cleaned, &[]);
                let msg = if failed > 0 {
                    tr_fmt(
                        self.language,
                        "tui_m.hygiene_finished_with_fail",
                        &[
                            ("profile", &profile_name),
                            ("count", &items_lbl),
                            ("freed", &freed_str),
                            ("failed", &failed.to_string()),
                        ],
                    )
                } else if dry_run {
                    tr_fmt(
                        self.language,
                        "tui_m.hygiene_dry_run_done",
                        &[
                            ("profile", &profile_name),
                            ("count", &items_lbl),
                            ("freed", &freed_str),
                        ],
                    )
                } else {
                    tr_fmt(
                        self.language,
                        "tui_m.hygiene_completed_done",
                        &[
                            ("profile", &profile_name),
                            ("count", &items_lbl),
                            ("freed", &freed_str),
                        ],
                    )
                };
                if failed > 0 {
                    self.set_banner_only(StatusLevel::Error, msg.clone());
                    self.push_toast(StatusLevel::Error, "hygiene", msg);
                } else {
                    self.set_banner_only(StatusLevel::Success, msg.clone());
                    self.push_toast(StatusLevel::Success, "hygiene", msg);
                }
            }
            CoreEvent::MediaDuplicatesReady(report) => {
                self.finish_busy(BusyOp::DiskMediaDuplicates);
                let valid_keys: HashSet<&str> =
                    report.groups.iter().map(|g| g.group_key.as_str()).collect();
                let valid_selectable_paths: HashSet<&PathBuf> = report
                    .groups
                    .iter()
                    .flat_map(|g| g.items.iter())
                    .filter(|item| !item.is_recommended_keep)
                    .map(|item| &item.path)
                    .collect();
                self.collapsed_media_groups
                    .retain(|k| valid_keys.contains(k.as_str()));
                self.media_selected
                    .retain(|p| valid_selectable_paths.contains(p));
                self.media_page = 0;
                self.media_duplicates = Some(report);
                self.mark_dirty_and_clamp_selections();
            }
            CoreEvent::BrokenFilesReady(report) => {
                self.finish_busy(BusyOp::DiskBrokenFiles);
                self.broken_files = Some(report);
                self.mark_dirty_and_clamp_selections();
            }
            CoreEvent::HygieneReady(hygiene) => {
                self.finish_busy(BusyOp::DiskDuplicates);
                let valid_hyg_paths: HashSet<&PathBuf> = hygiene
                    .empty_dirs
                    .iter()
                    .chain(hygiene.broken_symlinks.iter())
                    .collect();
                self.selected_hygiene_paths
                    .retain(|p| valid_hyg_paths.contains(p));
                self.hygiene = Some(hygiene);
                self.mark_dirty_and_clamp_selections();
            }
            CoreEvent::HygieneTimerUpdated {
                profile_name,
                status,
            } => {
                // `BusyOp::HygieneTimer` is cleared by `TaggedCoreMsg::Done` once the last
                // hygiene timer task finishes; clearing it per-event would unlock the UI
                // while sibling profile status queries are still in flight.
                if let Some(last) = &status.last_run_at {
                    self.hygiene_last_runs
                        .insert(profile_name.clone(), last.clone());
                }
                let detail = status.detail.clone();
                self.hygiene_timer_statuses.insert(profile_name, status);
                self.set_banner(StatusLevel::Info, detail);
            }
            CoreEvent::ExternalVolumeScanned {
                root,
                items,
                total_bytes,
                duration_ms,
            } => {
                self.finish_busy(BusyOp::ExternalVolumeScan);
                self.external_volume_root = Some(root.clone());
                self.external_volume_selected_ids.clear();
                for item in &items {
                    if item.selected_by_default {
                        self.external_volume_selected_ids.insert(item.id.clone());
                    }
                }
                self.external_volume_items = items;
                self.external_volume_total_bytes = total_bytes;
                self.external_volume_selected = 0;
                let items_lbl = tr_plural_fmt(
                    self.language,
                    "tui_p.count_items",
                    self.external_volume_items.len(),
                    &[],
                );
                let bytes_str = format_bytes_for(self.language, total_bytes);
                let msg = tr_fmt(
                    self.language,
                    "tui_m.external_vol_scan_done",
                    &[
                        ("root", &root.display().to_string()),
                        ("items", &items_lbl),
                        ("bytes", &bytes_str),
                        ("ms", &duration_ms.to_string()),
                    ],
                );
                self.mark_dirty_and_clamp_selections();
                self.set_banner_only(StatusLevel::Info, msg.clone());
                self.push_toast(StatusLevel::Info, "external", msg);
            }
            CoreEvent::CloudStorageReady(summary) => {
                self.cloud_storage = Some(*summary);
            }
            CoreEvent::ZeroLossDedupeCompleted(report) => {
                self.finish_busy(BusyOp::ZeroLossDedupe);
                if !report.dry_run {
                    let succeeded_targets: HashSet<PathBuf> = report
                        .results
                        .iter()
                        .filter(|r| r.succeeded)
                        .map(|r| r.target.clone())
                        .collect();
                    if !succeeded_targets.is_empty() {
                        self.disk_rescan_needed = true;
                        self.large_files_scanned_root = None;
                        self.selected_dupe_paths
                            .retain(|p| !succeeded_targets.contains(p));
                        if let Some(dupes) = &mut self.duplicates {
                            for g in &mut dupes.groups {
                                g.paths.retain(|p| !succeeded_targets.contains(p));
                                g.wasted_bytes = g
                                    .file_size
                                    .saturating_mul(g.paths.len().saturating_sub(1) as u64);
                            }
                            dupes.groups.retain(|g| g.paths.len() >= 2);
                            dupes.total_wasted_bytes = dupes
                                .groups
                                .iter()
                                .fold(0u64, |acc, g| acc.saturating_add(g.wasted_bytes));
                            let valid_hashes: HashSet<&str> =
                                dupes.groups.iter().map(|g| g.hash_hex.as_str()).collect();
                            self.expanded_dupe_groups
                                .retain(|h| valid_hashes.contains(h.as_str()));
                        }
                        self.mark_dirty_and_clamp_selections();
                    }
                }
                let reclaimed_str = format_bytes_for(self.language, report.total_reclaimed_bytes);
                let label = tr(self.language, "dedupe.reclaimed_zero_loss");
                let first_err = report.results.iter().find_map(|r| r.error.as_deref());
                let base = tr_fmt(
                    self.language,
                    "tui_m.zero_loss_dedupe_summary",
                    &[
                        ("label", label),
                        ("reclaimed", &reclaimed_str),
                        ("ok", &report.succeeded_count.to_string()),
                        ("skipped", &report.skipped_unsupported_count.to_string()),
                        ("failed", &report.failed_count.to_string()),
                    ],
                );
                let msg = if let Some(err) = first_err {
                    format!("{base} — {err}")
                } else {
                    base
                };
                let level = if report.failed_count > 0 {
                    StatusLevel::Error
                } else if report.skipped_unsupported_count > 0 && report.succeeded_count == 0 {
                    StatusLevel::Warning
                } else {
                    StatusLevel::Success
                };
                self.set_banner_only(level, msg.clone());
                self.push_toast(level, "dedupe", msg);
                self.last_zero_loss_dedupe = Some(*report);
            }
            CoreEvent::DiskSnapshotSaved(summary) => {
                self.finish_busy(BusyOp::DiskSnapshotSave);
                let msg = format!(
                    "{}: {} ({})",
                    tr(self.language, "snapshot.save"),
                    summary.id,
                    format_bytes_for(self.language, summary.total_bytes)
                );
                self.disk_snapshots.retain(|s| s.id != summary.id);
                self.disk_snapshots.insert(0, summary);
                self.disk_snapshot_selected = 0;
                self.mark_dirty_and_clamp_selections();
                self.set_banner_only(StatusLevel::Success, msg.clone());
                self.push_toast(StatusLevel::Success, "disk_snapshot", msg);
            }
            CoreEvent::DiskSnapshotsReady(snapshots) => {
                self.disk_snapshots = snapshots;
                self.mark_dirty_and_clamp_selections();
            }
            CoreEvent::DiskSnapshotDiffReady(diff) => {
                self.finish_busy(BusyOp::DiskSnapshotDiff);
                let sign = if diff.net_delta_bytes >= 0 { "+" } else { "-" };
                let abs_delta =
                    u64::try_from(diff.net_delta_bytes.unsigned_abs()).unwrap_or(u64::MAX);
                let msg = format!(
                    "{}: {sign}{} ({} -> {})",
                    tr(self.language, "snapshot.diff"),
                    format_bytes_for(self.language, abs_delta),
                    format_bytes_for(self.language, diff.before_total_bytes),
                    format_bytes_for(self.language, diff.after_total_bytes),
                );
                self.disk_snapshot_diff = Some(*diff);
                self.set_banner_only(StatusLevel::Info, msg.clone());
                self.push_toast(StatusLevel::Info, "disk_snapshot", msg);
            }
            CoreEvent::DiskSnapshotDeleted { id, deleted } => {
                self.finish_busy(BusyOp::DiskSnapshotDelete);
                if deleted {
                    self.disk_snapshots.retain(|s| s.id != id);
                    self.mark_dirty_and_clamp_selections();
                    let msg = tr_fmt(
                        self.language,
                        "tui.event.deleted_disk_snapshot",
                        &[("id", &id)],
                    );
                    self.set_banner_only(StatusLevel::Success, msg.clone());
                    self.push_toast(StatusLevel::Success, "disk_snapshot", msg);
                } else {
                    let msg = tr_fmt(self.language, "tui_m.snapshot_not_found", &[("id", &id)]);
                    self.set_banner_only(StatusLevel::Warning, msg);
                }
            }
            CoreEvent::DiskSnapshotExported {
                out_path,
                bytes_written,
            } => {
                self.finish_busy(BusyOp::DiskSnapshotExport);
                let msg = format!(
                    "{}: {} ({})",
                    tr(self.language, "snapshot.export_ncdu"),
                    out_path.display(),
                    format_bytes_for(self.language, bytes_written)
                );
                self.last_disk_snapshot_export = Some((out_path, bytes_written));
                self.set_banner_only(StatusLevel::Success, msg.clone());
                self.push_toast(StatusLevel::Success, "disk_snapshot", msg);
            }
            CoreEvent::CleanupPlanReady(plan) => {
                self.finish_busy(BusyOp::CleanupPlan);
                let verified = verify_cleanup_plan(&plan, None).is_ok();
                let count = plan.items.len();
                let selected_str = format_bytes_for(self.language, plan.selected_bytes);
                let short_sha: String = plan.plan_sha256.chars().take(12).collect();
                let msg = if verified {
                    let items_lbl = tr_plural_fmt(self.language, "tui_p.count_items", count, &[]);
                    tr_fmt(
                        self.language,
                        "tui_m.cleanup_plan_ready_verified",
                        &[
                            ("label", tr(self.language, "plan.verify_sha256")),
                            ("items", &items_lbl),
                            ("size", &selected_str),
                            ("sha", &short_sha),
                        ],
                    )
                } else {
                    tr_fmt(
                        self.language,
                        "tui.event.cleanup_plan_sha_256_verification",
                        &[("short_sha", &short_sha)],
                    )
                };
                let level = if verified {
                    StatusLevel::Success
                } else {
                    StatusLevel::Error
                };
                self.last_cleanup_plan = Some(*plan);
                self.set_banner_only(level, msg.clone());
                self.push_toast(level, "plan", msg);
            }
            CoreEvent::VolumeSanitizationReady(profile) => {
                self.last_volume_sanitization = Some(profile);
            }
            CoreEvent::VolumeSpaceBreakdownReady(breakdown) => {
                self.finish_busy(BusyOp::VolumeSpaceBreakdown);
                self.volume_space_breakdown = Some(*breakdown);
            }
            CoreEvent::SpaceReclaimedAnalyticsReady(analytics) => {
                self.finish_busy(BusyOp::SpaceReclaimedAnalytics);
                self.space_analytics = Some(*analytics);
            }
            CoreEvent::SmartCareContextReady(evaluation) => {
                self.finish_busy(BusyOp::SmartCareContext);
                self.smart_care_context = Some(*evaluation);
            }
            CoreEvent::CleanerMlImported(report) => {
                self.finish_busy(BusyOp::CleanerMlImport);
                let (level, msg) = if !report.rejected_entries.is_empty() {
                    (
                        StatusLevel::Warning,
                        tr_fmt(
                            self.language,
                            "tui_m.cleanerml_imported_rejected",
                            &[
                                ("label", tr(self.language, "rules.linter_rejected")),
                                ("src", &report.source_label),
                                ("imported", &report.imported_rules.len().to_string()),
                                ("items_lbl", tr(self.language, "dash.items")),
                                ("rejected", &report.rejected_entries.len().to_string()),
                            ],
                        ),
                    )
                } else {
                    let rules = tr_plural_fmt(
                        self.language,
                        "tui_p.cleaner_rules_count",
                        report.imported_rules.len(),
                        &[],
                    );
                    (
                        StatusLevel::Success,
                        tr_fmt(
                            self.language,
                            "tui_m.cleanerml_imported_rules",
                            &[
                                ("label", tr(self.language, "rules.import_cleanerml")),
                                ("src", &report.source_label),
                                ("rules", &rules),
                            ],
                        ),
                    )
                };
                self.last_cleanerml_import = Some(*report);
                self.set_banner(level, msg);
            }
            CoreEvent::CommunityRuleInstalled {
                path,
                rule_id,
                warnings,
                dry_run,
            } => {
                self.finish_busy(BusyOp::CommunityRuleInstall);
                let warns =
                    tr_plural_fmt(self.language, "tui_p.warning_count", warnings.len(), &[]);
                let msg = tr_fmt(
                    self.language,
                    "tui_m.community_rule_installed_banner",
                    &[
                        ("label", tr(self.language, "rules.community_packs")),
                        ("rule_id", &rule_id),
                        ("path", &path.display().to_string()),
                        ("warns", &warns),
                    ],
                );
                self.last_community_rule_install = Some((path, rule_id, warnings, dry_run));
                self.set_banner(StatusLevel::Success, msg);
            }
            CoreEvent::PackageOwnershipReady(report) => {
                self.finish_busy(BusyOp::PackageOwnership);
                let msg = format!(
                    "{}: {} {} / {} {}",
                    tr(self.language, "pkg_lens.title"),
                    report.pkg_owned_files,
                    tr(self.language, "pkg_lens.packaged"),
                    report.unpackaged_files,
                    tr(self.language, "pkg_lens.unpackaged")
                );
                self.package_ownership = Some(*report);
                self.inspector_scroll = 0;
                self.inspector_max_scroll = None;
                self.set_banner_only(StatusLevel::Info, msg);
            }
            CoreEvent::CollectorBasketRisksReady(reports) => {
                let matches_modal = matches!(
                    &self.confirm_modal,
                    Some(modal) if matches!(
                        &modal.action,
                        ConfirmAction::CleanCollectorBasket { items }
                            | ConfirmAction::CleanLargeFiles { items }
                            if items.len() == reports.len()
                                && items.iter().all(|i| reports.iter().any(|r| r.path == i.path))
                    )
                );
                if !matches_modal {
                    return EventOutcome::HandledSkipUpdateFlush;
                }
                if let Some(review) = &mut self.basket_risk_review {
                    review.scanning = false;
                    review.reports = reports;
                    review.acknowledged = false;
                    review.error = None;
                } else {
                    self.basket_risk_review = Some(BasketRiskReviewState {
                        scanning: false,
                        reports,
                        acknowledged: false,
                        error: None,
                    });
                }
            }
            CoreEvent::ActiveCleanBlockers(report) => {
                record_breadcrumb(
                    BreadcrumbKind::Event,
                    format!("clean.blockers groups={}", report.groups.len()),
                );
                if let Some((pending_items, mode)) = self.pending_blocker_clean.take() {
                    if report.groups.is_empty() {
                        let cmd = CoreCommand::CleanItems {
                            items: pending_items,
                            mode,
                            allow_active: false,
                        };
                        self.pending_locksmith_command = Some(cmd.clone());
                        self.locksmith_retry_command = Some(cmd);
                        let label = tr(self.language, "status.cleaning").to_string();
                        self.start_busy(BusyOp::Clean, Some(label));
                    } else {
                        self.finish_busy(BusyOp::Clean);
                        self.running_apps_modal = Some(RunningAppsBlockerModal {
                            report,
                            pending_items,
                            mode,
                            selected_group: 0,
                        });
                    }
                }
            }
            CoreEvent::QuitBlockingProcessesCompleted(_rep) => {
                if std::mem::take(&mut self.locksmith_retry_in_progress) {
                    if let Some(cmd) = self.pending_locksmith_command.take() {
                        self.locksmith_retry_command = Some(cmd);
                    }
                    let msg = tr(self.language, "locks.retrying_status");
                    self.set_banner(StatusLevel::Info, msg);
                }
            }
            CoreEvent::DiskTreeExtrasReady(extras) => {
                self.disk_scan_extras = Some(extras);
                self.bump_disk_tree_version();
                self.mark_dirty_and_clamp_selections();
            }
            CoreEvent::CustomDiskHookCompleted {
                hook_id,
                exit_code,
                stdout,
                ..
            } => {
                let preview = stdout.lines().next().unwrap_or("").trim();
                let msg = if preview.is_empty() {
                    tr_fmt(
                        self.language,
                        "tui_m.hook_exit_status",
                        &[("hook_id", &hook_id), ("code", &exit_code.to_string())],
                    )
                } else {
                    tr_fmt(
                        self.language,
                        "tui_m.hook_exit_status_preview",
                        &[
                            ("hook_id", &hook_id),
                            ("code", &exit_code.to_string()),
                            ("preview", preview),
                        ],
                    )
                };
                self.set_banner(
                    if exit_code == 0 {
                        StatusLevel::Success
                    } else {
                        StatusLevel::Warning
                    },
                    msg,
                );
            }
            CoreEvent::MediaThumbnailReady { .. } => {}
            CoreEvent::WslVhdxCompacted(rep) => {
                let msg = tr_plural_fmt(
                    self.language,
                    "tui_p.wsl_compact_done",
                    rep.compacted_vhdx_paths.len(),
                    &[(
                        "bytes",
                        &format_bytes_for(self.language, rep.bytes_reclaimed_estimate),
                    )],
                );
                self.set_banner(StatusLevel::Success, msg);
            }
            CoreEvent::BtrfsCompsizeReady(rep) => {
                let ratio_pct = format!("{:.1}", rep.compression_ratio * 100.0);
                let msg = tr_fmt(
                    self.language,
                    "disk.btrfs_compsize_ready",
                    &[
                        (
                            "disk",
                            &format_bytes_for(self.language, rep.disk_compressed_bytes),
                        ),
                        (
                            "uncompressed",
                            &format_bytes_for(self.language, rep.uncompressed_bytes),
                        ),
                        ("ratio", &ratio_pct),
                    ],
                );
                self.btrfs_compsize_report = Some(rep);
                self.set_banner(StatusLevel::Info, msg);
            }
            CoreEvent::Winapp2ImportReady(report) => {
                self.finish_busy(BusyOp::Winapp2Import);
                let pending_path = self.pending_winapp2_import_path.take();
                record_breadcrumb(
                    BreadcrumbKind::Event,
                    format!(
                        "winapp2.import preview={} rules={}",
                        pending_path.is_some(),
                        report.imported_rules.len()
                    ),
                );
                if let Some(path) = pending_path
                    && !report.imported_rules.is_empty()
                {
                    let count = report.imported_rules.len().to_string();
                    let sha = report.sha256.chars().take(12).collect::<String>();
                    let preview =
                        tr_fmt(self.language, "winapp2.preview_title", &[("count", &count)]);
                    let mut lines = vec![preview];
                    if !report.warnings.is_empty() {
                        lines.push(tr_fmt(
                            self.language,
                            "winapp2.warnings_label",
                            &[("count", &report.warnings.len().to_string())],
                        ));
                    }
                    if !report.rejected_entries.is_empty() {
                        lines.push(tr_plural_fmt(
                            self.language,
                            "tui_p.winapp2_linter_rejected",
                            report.rejected_entries.len(),
                            &[],
                        ));
                    }
                    lines.push(tr_fmt(
                        self.language,
                        "winapp2.sha256_verified",
                        &[("sha256", &sha)],
                    ));
                    self.confirm_modal = Some(ConfirmModal {
                        title: tr(self.language, "tui.winapp2.confirm_apply_title").to_string(),
                        message: lines.join("\n"),
                        action: ConfirmAction::ApplyWinapp2Import { path },
                    });
                }
                let msg = tr_plural_fmt(
                    self.language,
                    "tui_p.winapp2_installed_status",
                    report.imported_rules.len(),
                    &[(
                        "sha256",
                        &report.sha256.chars().take(12).collect::<String>(),
                    )],
                );
                self.last_winapp2_import = Some(*report);
                self.set_banner(StatusLevel::Success, msg);
            }
            CoreEvent::WipeFreeSpaceCompleted(report) => {
                self.finish_busy(BusyOp::WipeFreeSpace);
                let msg = if report.aborted_or_cancelled {
                    tr(self.language, "cleaner.wipe_free_cancelled").to_string()
                } else {
                    tr_fmt(
                        self.language,
                        "cleaner.wipe_free_done",
                        &[(
                            "bytes",
                            &format_bytes_for(self.language, report.bytes_written),
                        )],
                    )
                };
                self.last_wipe_free_report = Some(*report);
                self.set_banner(StatusLevel::Success, msg);
            }
            CoreEvent::DatasetStatusReady(statuses) => {
                self.finish_busy(BusyOp::DatasetStatus);
                self.dataset_statuses = statuses;
            }
            other => return EventOutcome::Unhandled(Box::new(other)),
        }
        EventOutcome::Handled
    }
}
