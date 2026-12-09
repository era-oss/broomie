use std::collections::{BTreeSet, HashSet};
use std::path::PathBuf;

use broomie_core::cleaners::{CleanItem, CleanerCategory};
use broomie_core::monitor::SmartHealthGrade;
use broomie_core::recovery::DdrescuePhase;
use broomie_core::storage::{InstallTraceRecord, VaultEntryRecord};
use broomie_core::{
    BreadcrumbKind, CoreCommand, CoreEvent, DeletionMode, DiagnosticEntry, DiagnosticLevel,
    DiagnosticOrigin, OptimizationOutcome, QuitProcessTarget, ScanProfile, clean_item_from_remnant,
    record_breadcrumb, verify_cleanup_plan,
};
use chrono::Utc;
use zeroize::Zeroize;

use crate::components::widgets::{
    format_autostart_backend_label, format_autostart_mode_label, format_bytes, format_pids_label,
};
use crate::i18n::{tr, tr_fmt, tr_pick};

use super::TaskKind;
use super::state::{
    AppState, BasketRiskReviewState, BusyOp, ConfirmAction, ConfirmModal, RecoverySubView,
    RunningAppsBlockerModal, SshPermFixSummary, StatusLevel, TabId, ToolsSubView, TrashUndoBanner,
    UninstallLeftoverChoice, clamp_index, compute_dedup_scan_totals, is_personal_remnant_path,
    push_bounded, sync_agent_tree_open_state,
};

impl AppState {
    /// Applies an asynchronous [`CoreEvent`] emitted by [`CoreBackend`].
    pub fn apply_event(&mut self, event: CoreEvent) {
        match event {
            CoreEvent::PlatformDetected(profile) => {
                self.profile = *profile;
            }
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
                let bytes_s = format_bytes(found_bytes);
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

                let msg = tr_pick(
                    self.language,
                    &format!("Scan complete: {found_count} items found ({duration_ms} ms)"),
                    &format!("Quét hoàn tất: tìm thấy {found_count} mục ({duration_ms} ms)"),
                )
                .to_string();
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
                let bytes_s = format_bytes(freed_bytes);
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
                            && ((matches!(
                                self.active_tab,
                                TabId::AppsUpgrades | TabId::SystemSettings
                            ) && self.tools_subview == ToolsSubView::Apps)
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
                let freed_str = format_bytes(summary.freed_bytes);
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
                let trash_note_en = if moved_to_trash {
                    " — moved to OS Trash; empty Trash ([E]) to reclaim disk space"
                } else {
                    ""
                };
                let trash_note_vi = if moved_to_trash {
                    " — đã chuyển vào Thùng rác; dọn Thùng rác ([E]) để giải phóng ổ đĩa"
                } else {
                    ""
                };
                let first_error = summary
                    .outcomes
                    .iter()
                    .find(|o| o.outcome == "Failed")
                    .and_then(|o| o.error.as_deref());
                let msg = tr_pick(
                    self.language,
                    &if let Some(err) = first_error {
                        format!(
                            "Cleaned {} item(s) — {freed_str} freed{trash_note_en} ({} skipped, {} failed: {err})",
                            summary.succeeded_count, summary.skipped_count, summary.failed_count
                        )
                    } else {
                        format!(
                            "Cleaned {} item(s) — {freed_str} freed{trash_note_en} ({} skipped, {} failed)",
                            summary.succeeded_count, summary.skipped_count, summary.failed_count
                        )
                    },
                    &if let Some(err) = first_error {
                        format!(
                            "Đã dọn {} mục — đã giải phóng {freed_str}{trash_note_vi} (bỏ qua {}, lỗi {}: {err})",
                            summary.succeeded_count, summary.skipped_count, summary.failed_count
                        )
                    } else {
                        format!(
                            "Đã dọn {} mục — đã giải phóng {freed_str}{trash_note_vi} (bỏ qua {}, lỗi {})",
                            summary.succeeded_count, summary.skipped_count, summary.failed_count
                        )
                    },
                )
                .to_string();
                if summary.failed_count > 0 {
                    self.set_banner_only(StatusLevel::Error, msg.clone());
                    self.push_toast(StatusLevel::Error, "clean", msg);
                } else {
                    self.set_banner_only(StatusLevel::Success, msg.clone());
                    self.push_toast(StatusLevel::Success, "clean", msg);
                }
                self.last_clean_summary = Some(summary);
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
            CoreEvent::ResourceTick(snap) => {
                push_bounded(
                    &mut self.cpu_history,
                    snap.cpu_total_percent.round() as u64,
                    48,
                );
                let mem_pct = if snap.mem_total_bytes > 0 {
                    ((snap.mem_used_bytes as f64 / snap.mem_total_bytes as f64) * 100.0).round()
                        as u64
                } else {
                    0
                };
                push_bounded(&mut self.mem_history, mem_pct.min(100), 48);
                push_bounded(
                    &mut self.net_rx_history,
                    (snap.net_rx_bytes_per_sec / 1024.0).round() as u64,
                    48,
                );
                push_bounded(
                    &mut self.net_tx_history,
                    (snap.net_tx_bytes_per_sec / 1024.0).round() as u64,
                    48,
                );
                self.resources = Some(*snap);
                if self.active_tab == TabId::Monitor {
                    let monitor_len = if self.monitor_app_groups_mode {
                        self.filtered_aggregated_apps().len()
                    } else {
                        self.filtered_top_processes().len()
                    };
                    self.monitor_selected = clamp_index(self.monitor_selected, monitor_len);
                } else {
                    self.selection_dirty = true;
                }
            }
            CoreEvent::AgentTick(snap) => {
                self.finish_busy(BusyOp::AgentsScan);
                sync_agent_tree_open_state(
                    &mut self.agent_tree_state,
                    &mut self.seen_agent_paths,
                    &snap.roots,
                );
                self.agents = Some(snap);
                if self.active_tab == TabId::Agents
                    && self.agents_subview == crate::app::AgentsSubView::Agents
                {
                    let agents_len = self.flattened_agents().len();
                    self.agent_selected = clamp_index(self.agent_selected, agents_len);
                } else {
                    self.selection_dirty = true;
                }
            }
            CoreEvent::AgentsReaped(report) => {
                self.finish_busy(BusyOp::Reap);
                for (pid, err) in &report.failed {
                    self.push_diagnostic(
                        DiagnosticEntry {
                            id: 0,
                            timestamp: Utc::now(),
                            level: DiagnosticLevel::Error,
                            source: format!("agent:{pid}"),
                            message: err.clone(),
                            detail: None,
                            origin: DiagnosticOrigin::Live,
                            ..DiagnosticEntry::default()
                        },
                        false,
                    );
                }
                let reaped_str = format_pids_label(&report.reaped_pids);
                let skipped_str = format_pids_label(&report.skipped_protected_pids);
                if !report.failed.is_empty() {
                    let msg = tr_pick(
                        self.language,
                        &format!(
                            "Reaped PIDs: {reaped_str} ({} failed, protected skipped: {skipped_str})",
                            report.failed.len(),
                        ),
                        &format!(
                            "Đã xử lý PID: {reaped_str} ({} lỗi, giữ an toàn: {skipped_str})",
                            report.failed.len(),
                        ),
                    )
                    .to_string();
                    self.set_banner_only(StatusLevel::Error, msg.clone());
                    self.push_toast(StatusLevel::Error, "agents", msg);
                } else {
                    let msg = tr_pick(
                        self.language,
                        &format!("Reaped PIDs: {reaped_str} (protected skipped: {skipped_str})"),
                        &format!("Đã xử lý PID: {reaped_str} (giữ an toàn: {skipped_str})"),
                    )
                    .to_string();
                    self.set_banner_only(StatusLevel::Success, msg.clone());
                    self.push_toast(StatusLevel::Success, "agents", msg);
                }
                self.last_reap_report = Some(report);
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
                    return;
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
                    let msg = format!("Hidden space cleanup succeeded: {}", res.command_display);
                    self.set_banner_only(StatusLevel::Success, msg.clone());
                    self.push_toast(StatusLevel::Success, "disk", msg);
                } else {
                    let err = res
                        .error
                        .unwrap_or_else(|| "Hidden space cleanup failed".to_string());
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
            CoreEvent::JunkSnapshotSaved { count } => {
                self.finish_busy(BusyOp::Snapshot);
                let msg = tr_pick(
                    self.language,
                    &format!("Captured {count} directory snapshots."),
                    &format!("Đã chụp mốc {count} thư mục."),
                )
                .to_string();
                self.set_banner(StatusLevel::Success, msg);
            }
            CoreEvent::JunkReportReady(report) => {
                self.finish_busy(BusyOp::JunkReport);
                self.junk_report = Some(report);
                self.mark_dirty_and_clamp_selections();
            }
            CoreEvent::RadarTimerUpdated(status) => {
                self.finish_busy(BusyOp::RadarTimer);
                self.set_banner(StatusLevel::Info, status.detail.clone());
                self.radar_timer = Some(status);
            }
            CoreEvent::AuditLogsReady(logs) => {
                self.finish_busy(BusyOp::AuditLogs);
                self.audit_logs = logs;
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
                let msg = tr_pick(
                    self.language,
                    &format!("Startup entry {id} -> enabled={enabled}"),
                    &format!(
                        "Mục khởi động {id} -> {}",
                        if enabled { "Đã bật" } else { "Đã tắt" }
                    ),
                )
                .to_string();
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
                    let msg = tr_pick(
                        self.language,
                        &format!(
                            "{} leftover shell/AI config reference(s) found for {}: {}{extra}",
                            refs.len(),
                            app_identifier,
                            preview.join(", ")
                        ),
                        &format!(
                            "Tìm thấy {} liên kết cấu hình shell/AI còn sót cho {}: {}{extra}",
                            refs.len(),
                            app_identifier,
                            preview.join(", ")
                        ),
                    )
                    .to_string();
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
            CoreEvent::SmartCareReady(report) => {
                self.finish_busy(BusyOp::SmartCareScan);
                let safe_count = report.safe_clean_items.len();
                let safe_bytes = format_bytes(report.safe_reclaimable_bytes);
                let skipped = report.skipped_non_safe_count;
                let msg = tr_pick(
                    self.language,
                    &format!(
                        "Smart Care ready: {safe_count} Safe items ({safe_bytes}), {skipped} kept untouched"
                    ),
                    &format!(
                        "Smart Care sẵn sàng: {safe_count} mục an toàn ({safe_bytes}), giữ nguyên {skipped} mục"
                    ),
                )
                .to_string();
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

                let freed_str = format_bytes(res.clean_summary.freed_bytes);
                let moved_to_trash = !res.dry_run
                    && res.clean_summary.mode == DeletionMode::Trash
                    && res.clean_summary.freed_bytes > 0
                    && res.clean_summary.succeeded_count > 0;
                if moved_to_trash {
                    self.post_clean_trash_pending_bytes = self
                        .post_clean_trash_pending_bytes
                        .saturating_add(res.clean_summary.freed_bytes);
                }
                let trash_note_en = if moved_to_trash {
                    " (moved to Trash; empty Trash to reclaim space)"
                } else {
                    ""
                };
                let trash_note_vi = if moved_to_trash {
                    " (đã chuyển vào Thùng rác; dọn Thùng rác để giải phóng ổ đĩa)"
                } else {
                    ""
                };
                let cleaned = res.clean_summary.succeeded_count;
                let failed = res.clean_summary.failed_count;
                let msg = tr_pick(
                    self.language,
                    &if failed > 0 {
                        format!(
                            "Smart Care cleaned {cleaned} items ({freed_str}, {failed} failed){trash_note_en} | Health {pre_score} -> {post_score}"
                        )
                    } else {
                        format!(
                            "Smart Care cleaned {cleaned} items ({freed_str}){trash_note_en} | Health {pre_score} -> {post_score}"
                        )
                    },
                    &if failed > 0 {
                        format!(
                            "Smart Care đã dọn {cleaned} mục ({freed_str}, {failed} lỗi){trash_note_vi} | Sức khỏe {pre_score} -> {post_score}"
                        )
                    } else {
                        format!(
                            "Smart Care đã dọn {cleaned} mục ({freed_str}){trash_note_vi} | Sức khỏe {pre_score} -> {post_score}"
                        )
                    },
                )
                .to_string();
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
                            && ((matches!(
                                self.active_tab,
                                TabId::AppsUpgrades | TabId::SystemSettings
                            ) && self.tools_subview == ToolsSubView::Apps)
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
                let freed_str = format_bytes(summary.freed_bytes);
                let failed = summary.failed_count;
                if !dry_run {
                    self.hygiene_last_runs
                        .insert(profile_name.clone(), Utc::now().to_rfc3339());
                }
                self.last_hygiene_summary = Some((profile_name.clone(), summary));
                let msg = tr_pick(
                    self.language,
                    &if failed > 0 {
                        format!(
                            "Hygiene '{profile_name}' finished: {cleaned} items ({freed_str}, {failed} failed)"
                        )
                    } else if dry_run {
                        format!(
                            "Hygiene '{profile_name}' dry-run: {cleaned} items ({freed_str})"
                        )
                    } else {
                        format!(
                            "Hygiene '{profile_name}' completed: {cleaned} items ({freed_str} freed)"
                        )
                    },
                    &if failed > 0 {
                        format!(
                            "Hồ sơ '{profile_name}' hoàn tất: {cleaned} mục ({freed_str}, {failed} lỗi)"
                        )
                    } else if dry_run {
                        format!("Hồ sơ '{profile_name}' chạy thử: {cleaned} mục ({freed_str})")
                    } else {
                        format!(
                            "Hồ sơ '{profile_name}' hoàn tất: {cleaned} mục (giải phóng {freed_str})"
                        )
                    },
                )
                .to_string();
                if failed > 0 {
                    self.set_banner_only(StatusLevel::Error, msg.clone());
                    self.push_toast(StatusLevel::Error, "hygiene", msg);
                } else {
                    self.set_banner_only(StatusLevel::Success, msg.clone());
                    self.push_toast(StatusLevel::Success, "hygiene", msg);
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
            CoreEvent::HardwareHealthReady(snapshot) => {
                self.hardware_health = Some(snapshot);
            }
            CoreEvent::ProcessNetworkReady(summaries) => {
                self.process_network = summaries;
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
            CoreEvent::SentinelEventsReady(events) => {
                self.finish_busy(BusyOp::SentinelEvents);
                self.sentinel_events = events;
            }
            CoreEvent::SentinelStatusReady(status) => {
                self.finish_busy(BusyOp::SentinelStatus);
                self.finish_busy(BusyOp::SentinelService);
                let was_toggle = std::mem::take(&mut self.sentinel_toggle_pending);
                if was_toggle {
                    let state_lbl = if status.service_installed {
                        tr(self.language, "tools.sentinel_installed")
                    } else {
                        tr(self.language, "tools.sentinel_off")
                    };
                    let msg = format!(
                        "{}: {} — {}",
                        tr(self.language, "tools.sentinel_title"),
                        state_lbl,
                        tr(self.language, "tools.sentinel_readonly"),
                    );
                    self.set_banner_only(StatusLevel::Success, msg.clone());
                    self.push_toast(StatusLevel::Success, "sentinel", msg);
                }
                self.sentinel_status = Some(status);
            }
            CoreEvent::ConfigUpdated(cfg) => {
                self.theme_kind = cfg.theme;
                self.language = cfg.lang;
                self.icon_set = cfg.icon_set;
                self.config = cfg;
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
                self.last_update_apply = Some(res);
                record_breadcrumb(BreadcrumbKind::Event, "update.applied");
            }
            CoreEvent::UpdateProgress(progress) => {
                let frac = progress.overall_fraction().clamp(0.0, 1.0);
                let stage_lbl = tr(self.language, progress.stage.i18n_key());
                let detail = if let Some(total) = progress.total_bytes.filter(|t| *t > 0) {
                    let done_s = format_bytes(progress.downloaded_bytes);
                    let total_s = format_bytes(total);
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
            CoreEvent::SentinelEventAcknowledged { id } => {
                if let Some(ev) = self.sentinel_events.iter_mut().find(|e| e.id == Some(id)) {
                    ev.acknowledged = true;
                }
            }
            CoreEvent::HygieneTimerUpdated {
                profile_name,
                status,
            } => {
                self.finish_busy(BusyOp::HygieneTimer);
                let detail = status.detail.clone();
                if let Some(last) = &status.last_run_at {
                    self.hygiene_last_runs
                        .insert(profile_name.clone(), last.clone());
                }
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
                let msg = tr_pick(
                    self.language,
                    &format!(
                        "External volume {}: {} item(s), {} ({duration_ms}ms)",
                        root.display(),
                        self.external_volume_items.len(),
                        format_bytes(total_bytes)
                    ),
                    &format!(
                        "Ổ ngoài {}: {} mục, {} ({duration_ms}ms)",
                        root.display(),
                        self.external_volume_items.len(),
                        format_bytes(total_bytes)
                    ),
                )
                .to_string();
                self.mark_dirty_and_clamp_selections();
                self.set_banner_only(StatusLevel::Info, msg.clone());
                self.push_toast(StatusLevel::Info, "external", msg);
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
                let msg = format!(
                    "Universal App Slimmer: {} app(s), {}",
                    candidates.len(),
                    format_bytes(total_bytes)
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
                let msg = format!("Slimmed {ok_cnt} bundle(s) ({fail_cnt} failed)");
                let level = if fail_cnt > 0 {
                    StatusLevel::Warning
                } else {
                    StatusLevel::Success
                };
                self.set_banner_only(level, msg.clone());
                self.push_toast(level, "slim", msg);
            }
            CoreEvent::TrashUndoReady {
                sessions,
                items,
                permission_notices,
            } => {
                self.finish_busy(BusyOp::RecoveryTrash);
                self.recovery_trash_scanned = true;
                let valid_ids: HashSet<&str> = items.iter().map(|i| i.id.as_str()).collect();
                self.recovery_selected_trash_ids
                    .retain(|id| valid_ids.contains(id.as_str()));
                self.recovery_undo_sessions = sessions;
                self.recovery_trash_items = items;
                self.recovery_trash_permission_notices = permission_notices;
                let mut take_banner_for_quick_undo = false;
                if let Some(banner) = &mut self.active_undo_banner
                    && let Some(matched) = self
                        .recovery_undo_sessions
                        .iter()
                        .find(|s| s.session_id == banner.session_id)
                {
                    let ids: Vec<String> =
                        matched.matched_items.iter().map(|i| i.id.clone()).collect();
                    if !ids.is_empty() {
                        banner.item_ids = ids.clone();
                        if std::mem::take(&mut self.pending_quick_undo) {
                            let label = tr(self.language, "recovery.status.restored").to_string();
                            self.start_busy(BusyOp::RecoveryExport, Some(label));
                            self.pending_quick_undo_restore_ids = Some(ids);
                            take_banner_for_quick_undo = true;
                        }
                    }
                }
                if take_banner_for_quick_undo {
                    self.active_undo_banner = None;
                } else if self.pending_quick_undo && !self.trash_reload_needed {
                    self.pending_quick_undo = false;
                    self.active_undo_banner = None;
                    self.set_banner(
                        StatusLevel::Warning,
                        tr(self.language, "recovery.trash.empty"),
                    );
                }
                self.mark_dirty_and_clamp_selections();
            }
            CoreEvent::TrashEmptied(summary) => {
                self.finish_busy(BusyOp::RecoveryEmptyTrash);
                if !summary.permission_notices.is_empty() {
                    self.recovery_trash_permission_notices = summary.permission_notices.clone();
                } else if !summary.dry_run && summary.failed_count == 0 {
                    self.recovery_trash_permission_notices.clear();
                }

                if !summary.dry_run {
                    self.disk_rescan_needed = true;
                    self.large_files_scanned_root = None;
                    self.trash_reload_needed = true;
                    self.active_undo_banner = None;
                    self.pending_quick_undo = false;
                    self.pending_quick_undo_restore_ids = None;
                    if summary.failed_count == 0 {
                        self.post_clean_trash_pending_bytes = 0;
                        self.recovery_trash_items.clear();
                        self.recovery_selected_trash_ids.clear();
                        self.recovery_undo_sessions.clear();
                        self.mark_dirty_and_clamp_selections();
                    }
                }

                let freed_str = format_bytes(summary.bytes_freed);
                let msg = tr_pick(
                    self.language,
                    &if summary.dry_run {
                        format!(
                            "Dry-run: would permanently delete {} Trash item(s) ({freed_str})",
                            summary.items_removed
                        )
                    } else if summary.failed_count > 0 {
                        let err_detail = summary
                            .errors
                            .first()
                            .map(|e| format!(": {}", e.error))
                            .unwrap_or_default();
                        format!(
                            "Emptied OS Trash: {} item(s) removed ({freed_str}), {} failed{err_detail}",
                            summary.items_removed, summary.failed_count
                        )
                    } else if summary.items_removed == 0 {
                        "OS Trash is already empty.".to_string()
                    } else {
                        format!(
                            "Emptied OS Trash: {} item(s) permanently deleted ({freed_str} freed)",
                            summary.items_removed
                        )
                    },
                    &if summary.dry_run {
                        format!(
                            "Chạy thử: sẽ xóa vĩnh viễn {} mục trong Thùng rác ({freed_str})",
                            summary.items_removed
                        )
                    } else if summary.failed_count > 0 {
                        let err_detail = summary
                            .errors
                            .first()
                            .map(|e| format!(": {}", e.error))
                            .unwrap_or_default();
                        format!(
                            "Đã dọn Thùng rác: xóa {} mục ({freed_str}), {} lỗi{err_detail}",
                            summary.items_removed, summary.failed_count
                        )
                    } else if summary.items_removed == 0 {
                        "Thùng rác HĐH hiện đang trống.".to_string()
                    } else {
                        format!(
                            "Đã dọn sạch Thùng rác: xóa vĩnh viễn {} mục (giải phóng {freed_str})",
                            summary.items_removed
                        )
                    },
                )
                .to_string();
                let level = if summary.failed_count > 0 {
                    if summary.items_removed > 0 {
                        StatusLevel::Warning
                    } else {
                        StatusLevel::Error
                    }
                } else {
                    StatusLevel::Success
                };
                self.recovery_last_empty_trash = Some(summary);
                self.set_banner_only(level, msg.clone());
                self.push_toast(level, "recovery", msg);
            }
            CoreEvent::SnapshotsReady(snapshots) => {
                self.finish_busy(BusyOp::RecoverySnapshots);
                self.recovery_snapshots = snapshots;
                self.mark_dirty_and_clamp_selections();
            }
            CoreEvent::SnapshotEntriesReady {
                snapshot_id,
                rel_path,
                entries,
            } => {
                self.finish_busy(BusyOp::RecoverySnapshotBrowse);
                self.recovery_snapshot_browsing = Some(snapshot_id);
                self.recovery_snapshot_rel_path = rel_path;
                self.recovery_snapshot_entries = entries;
                self.recovery_snapshot_entry_selected = 0;
                self.mark_dirty_and_clamp_selections();
            }
            CoreEvent::RecoveryDrivesReady(drives) => {
                self.finish_busy(BusyOp::RecoveryDrives);
                self.recovery_drives = drives;
                self.mark_dirty_and_clamp_selections();
            }
            CoreEvent::DriveInspectionReady(inspection) => {
                self.finish_busy(BusyOp::RecoverySourceInspect);
                self.recovery_inspection = Some(*inspection);
            }
            CoreEvent::RecoverySourceHexReady {
                source_path,
                offset,
                bytes,
            } => {
                self.recovery_hex_offset = offset;
                self.recovery_source_hex = Some((source_path, offset, bytes));
            }
            CoreEvent::RecoveryDestinationChecked {
                source_path,
                dest_dir,
                check,
            } => {
                self.recovery_dest_check = Some((source_path, dest_dir, check.clone()));
                if std::mem::take(&mut self.recovery_pending_export) {
                    self.open_recovery_export_confirm(check);
                }
            }
            CoreEvent::RecoveryScanProgress {
                session_id,
                progress,
            } => {
                self.recovery_scan_session_id = Some(session_id);
                let done_s = format_bytes(progress.bytes_scanned);
                let total_s = format_bytes(progress.total_bytes);
                let found_s = progress.candidates_found.to_string();
                let detail = tr_fmt(
                    self.language,
                    "tasks.recovery_scan_progress",
                    &[
                        ("phase", &progress.phase),
                        ("done", &done_s),
                        ("total", &total_s),
                        ("found", &found_s),
                    ],
                );
                let frac = (progress.total_bytes > 0).then(|| {
                    (progress.bytes_scanned as f64 / progress.total_bytes as f64).clamp(0.0, 1.0)
                        as f32
                });
                self.update_active_task_progress(BusyOp::RecoveryScan, detail, frac);
                self.recovery_scan_progress = Some(progress);
            }
            CoreEvent::RecoveryCandidateFound {
                session_id,
                candidate,
            } => {
                self.recovery_scan_session_id = Some(session_id);
                self.upsert_recovery_candidate(*candidate);
            }
            CoreEvent::RecoveryScanCompleted {
                session_id,
                mut summary,
                virtual_tree,
            } => {
                self.finish_busy(BusyOp::RecoveryScan);
                self.recovery_scan_session_id = Some(session_id);
                self.recovery_scan_source_path = Some(summary.source_path.clone());
                if !summary.candidates.is_empty() {
                    self.set_recovery_candidates(std::mem::take(&mut summary.candidates));
                }
                self.recovery_virtual_tree = virtual_tree;
                self.recovery_virtual_tree_expanded = self
                    .recovery_virtual_tree
                    .iter()
                    .filter(|n| n.is_dir)
                    .map(|n| n.virtual_path.clone())
                    .collect();
                self.recovery_scan_summary = Some(*summary);
                record_breadcrumb(BreadcrumbKind::Event, "recovery.scan_completed");
                self.recovery_scan_progress = None;
                self.recovery_selected_candidate_ids.clear();
                if self.recovery_subview == RecoverySubView::Partitions {
                    self.recovery_subview = RecoverySubView::DeepScan;
                }
                self.mark_dirty_and_clamp_selections();
                let count = self.recovery_candidates.len();
                let msg = tr_pick(
                    self.language,
                    &format!("Recovery scan finished: {count} candidate(s) found."),
                    &format!("Quét khôi phục hoàn tất: tìm thấy {count} mục."),
                )
                .to_string();
                self.set_banner(StatusLevel::Success, msg);
            }
            CoreEvent::DiskImageProgress(progress) => {
                let done_s = format_bytes(progress.bytes_done);
                let total_s = format_bytes(progress.total_bytes);
                let detail = format!("{done_s} / {total_s}");
                let frac = (progress.total_bytes > 0).then(|| {
                    (progress.bytes_done as f64 / progress.total_bytes as f64).clamp(0.0, 1.0)
                        as f32
                });
                self.update_active_task_progress(BusyOp::RecoveryImage, detail, frac);
                self.recovery_image_progress = Some(progress);
            }
            CoreEvent::DiskImageCompleted(summary) => {
                self.finish_busy(BusyOp::RecoveryImage);
                let bad = summary.bad_ranges.len();
                self.recovery_image_progress = None;
                self.recovery_image_summary = Some(summary);
                let msg = tr_pick(
                    self.language,
                    &format!("Disk image complete ({bad} bad sector range(s))."),
                    &format!("Tạo ảnh đĩa hoàn tất ({bad} vùng sector lỗi)."),
                )
                .to_string();
                self.set_banner(StatusLevel::Success, msg);
            }
            CoreEvent::RecoveryPreviewReady {
                session_id: _,
                candidate_id: _,
                preview,
            } => {
                self.recovery_preview = Some(preview);
            }
            CoreEvent::RecoveryExportCompleted(summary) => {
                self.finish_busy(BusyOp::RecoveryExport);
                let succeeded = summary.succeeded;
                let failed = summary.failed;
                let dry = summary.dry_run;
                self.recovery_last_export = Some(summary);
                let msg = tr_pick(
                    self.language,
                    &format!(
                        "{} {succeeded} item(s) ({failed} failed).",
                        if dry { "Dry-run verified" } else { "Recovered" }
                    ),
                    &format!(
                        "{} {succeeded} mục ({failed} lỗi).",
                        if dry {
                            "Chạy thử hợp lệ"
                        } else {
                            "Đã khôi phục"
                        }
                    ),
                )
                .to_string();
                let level = if failed > 0 {
                    StatusLevel::Warning
                } else {
                    StatusLevel::Success
                };
                self.set_banner(level, msg);
            }
            CoreEvent::RecoverySessionsReady(sessions) => {
                self.finish_busy(BusyOp::RecoverySessions);
                self.recovery_sessions = sessions;
                self.mark_dirty_and_clamp_selections();
            }
            CoreEvent::RecoverySessionLoaded {
                session,
                candidates,
                virtual_tree,
            } => {
                self.finish_busy(BusyOp::RecoverySessionLoad);
                self.recovery_scan_session_id = Some(session.id.clone());
                self.recovery_scan_source_path = Some(PathBuf::from(&session.source_path));
                self.set_recovery_candidates(candidates);
                self.recovery_virtual_tree = virtual_tree;
                self.recovery_virtual_tree_expanded = self
                    .recovery_virtual_tree
                    .iter()
                    .filter(|n| n.is_dir)
                    .map(|n| n.virtual_path.clone())
                    .collect();
                self.recovery_selected_candidate_ids.clear();
                self.recovery_candidate_selected = 0;
                self.recovery_preview = None;
                self.recovery_subview = RecoverySubView::DeepScan;
                self.mark_dirty_and_clamp_selections();
                let msg = tr_pick(
                    self.language,
                    &format!(
                        "Loaded session {} ({} candidate(s)).",
                        session.id,
                        self.recovery_candidates.len()
                    ),
                    &format!(
                        "Đã nạp phiên {} ({} mục).",
                        session.id,
                        self.recovery_candidates.len()
                    ),
                )
                .to_string();
                self.set_banner(StatusLevel::Success, msg);
            }
            CoreEvent::RecoverySessionDeleted {
                session_id,
                deleted,
            } => {
                self.finish_busy(BusyOp::RecoverySessionDelete);
                if deleted {
                    self.recovery_sessions.retain(|s| s.id != session_id);
                    self.mark_dirty_and_clamp_selections();
                }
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
                let reclaimed_str = format_bytes(report.total_reclaimed_bytes);
                let label = tr(self.language, "dedupe.reclaimed_zero_loss");
                let first_err = report.results.iter().find_map(|r| r.error.as_deref());
                let msg = tr_pick(
                    self.language,
                    &{
                        let base = format!(
                            "{label}: {reclaimed_str} ({} succeeded, {} skipped, {} failed)",
                            report.succeeded_count,
                            report.skipped_unsupported_count,
                            report.failed_count
                        );
                        if let Some(err) = first_err {
                            format!("{base} — {err}")
                        } else {
                            base
                        }
                    },
                    &{
                        let base = format!(
                            "{label}: {reclaimed_str} ({} thành công, {} bỏ qua, {} lỗi)",
                            report.succeeded_count,
                            report.skipped_unsupported_count,
                            report.failed_count
                        );
                        if let Some(err) = first_err {
                            format!("{base} — {err}")
                        } else {
                            base
                        }
                    },
                )
                .to_string();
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
                    format_bytes(summary.total_bytes)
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
                    format_bytes(abs_delta),
                    format_bytes(diff.before_total_bytes),
                    format_bytes(diff.after_total_bytes),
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
                    let msg = tr_pick(
                        self.language,
                        &format!("Deleted disk snapshot: {id}"),
                        &format!("Đã xóa ảnh chụp ổ đĩa: {id}"),
                    )
                    .to_string();
                    self.set_banner_only(StatusLevel::Success, msg.clone());
                    self.push_toast(StatusLevel::Success, "disk_snapshot", msg);
                } else {
                    let msg = format!("Snapshot {id} not found");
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
                    format_bytes(bytes_written)
                );
                self.last_disk_snapshot_export = Some((out_path, bytes_written));
                self.set_banner_only(StatusLevel::Success, msg.clone());
                self.push_toast(StatusLevel::Success, "disk_snapshot", msg);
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
                            format!("  • {} ({})", i.path.display(), format_bytes(i.size_bytes))
                        })
                        .collect();
                    let extra = if items.len() > 4 {
                        format!("\n  ... +{}", items.len() - 4)
                    } else {
                        String::new()
                    };
                    let message = tr_pick(
                        self.language,
                        &format!(
                            "Factory reset `{}`? This moves {} config/cache/state item(s) ({}) to Trash while keeping the app binary:\n{}{extra}",
                            app.name,
                            items.len(),
                            format_bytes(total_bytes),
                            preview.join("\n")
                        ),
                        &format!(
                            "Đặt lại cấu hình `{}`? Thao tác này chuyển {} mục cấu hình/cache ({}) vào Thùng rác và giữ lại ứng dụng:\n{}{extra}",
                            app.name,
                            items.len(),
                            format_bytes(total_bytes),
                            preview.join("\n")
                        ),
                    )
                    .to_string();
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
                            format!("  • {} ({})", i.path.display(), format_bytes(i.size_bytes))
                        })
                        .collect();
                    let extra = if items.len() > 4 {
                        format!("\n  ... +{}", items.len() - 4)
                    } else {
                        String::new()
                    };
                    let message = tr_pick(
                        self.language,
                        &format!(
                            "Move {} forced-uninstall remnant(s) ({}) for `{}` to Trash?\n{}{extra}",
                            items.len(),
                            format_bytes(total_bytes),
                            target.display(),
                            preview.join("\n")
                        ),
                        &format!(
                            "Chuyển {} mục dữ liệu thừa gỡ cưỡng bức ({}) của `{}` vào Thùng rác?\n{}{extra}",
                            items.len(),
                            format_bytes(total_bytes),
                            target.display(),
                            preview.join("\n")
                        ),
                    )
                    .to_string();
                    self.confirm_modal = Some(ConfirmModal {
                        title: tr(self.language, "apps.forced_uninstall").to_string(),
                        message,
                        action: ConfirmAction::CleanForcedUninstallItems { target, items },
                    });
                }
            }
            CoreEvent::SentinelLeftoverItemsReady { event_id, items } => {
                self.finish_busy(BusyOp::SentinelLeftovers);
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
                            format!("  • {} ({})", i.path.display(), format_bytes(i.size_bytes))
                        })
                        .collect();
                    let extra = if items.len() > 4 {
                        format!("\n  ... +{}", items.len() - 4)
                    } else {
                        String::new()
                    };
                    let message = tr_pick(
                        self.language,
                        &format!(
                            "Move {} Sentinel leftover file(s) ({}) to Trash?\n{}{extra}",
                            items.len(),
                            format_bytes(total_bytes),
                            preview.join("\n")
                        ),
                        &format!(
                            "Chuyển {} tệp còn sót do Sentinel phát hiện ({}) vào Thùng rác?\n{}{extra}",
                            items.len(),
                            format_bytes(total_bytes),
                            preview.join("\n")
                        ),
                    )
                    .to_string();
                    self.confirm_modal = Some(ConfirmModal {
                        title: tr(self.language, "apps.sentinel_clean_leftovers").to_string(),
                        message,
                        action: ConfirmAction::CleanSentinelLeftovers { event_id, items },
                    });
                }
            }
            CoreEvent::BrowserDomainStorageReady(entries) => {
                self.browser_domains = entries;
            }
            CoreEvent::BrowserExtensionsReady(extensions) => {
                self.browser_extensions = extensions;
            }
            CoreEvent::PredictiveSmartReady { reports, trends } => {
                self.predictive_smart_reports = reports;
                self.predictive_smart_trends = trends;
            }
            CoreEvent::CleanupPlanReady(plan) => {
                self.finish_busy(BusyOp::CleanupPlan);
                let verified = verify_cleanup_plan(&plan, None).is_ok();
                let count = plan.items.len();
                let selected_str = format_bytes(plan.selected_bytes);
                let short_sha: String = plan.plan_sha256.chars().take(12).collect();
                let msg = if verified {
                    format!(
                        "{}: {count} items ({selected_str}) · sha256:{short_sha}",
                        tr(self.language, "plan.verify_sha256")
                    )
                } else {
                    tr_pick(
                        self.language,
                        &format!("Cleanup plan SHA-256 verification failed ({short_sha})"),
                        &format!("Xác minh SHA-256 kế hoạch dọn thất bại ({short_sha})"),
                    )
                    .to_string()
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
            CoreEvent::AiModelsReady(inventory) => {
                self.finish_busy(BusyOp::AiModels);
                let msg = format!(
                    "{}: {} models · {} orphans · {} dup clusters",
                    tr(self.language, "ai_models.title"),
                    inventory.models.len(),
                    inventory.orphan_blobs.len(),
                    inventory.duplicate_clusters.len(),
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
                    format_bytes(report.total_bytes),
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
                let msg = format!(
                    "{}: {} repos · {} orphaned worktrees",
                    tr(self.language, "git_hygiene.title"),
                    report.repos.len(),
                    orphaned,
                );
                self.git_hygiene = Some(*report);
                self.mark_dirty_and_clamp_selections();
                self.set_banner_only(StatusLevel::Info, msg);
            }
            CoreEvent::GitReposOptimized(summary) => {
                self.finish_busy(BusyOp::GitHygiene);
                let reclaimed = format_bytes(summary.total_reclaimed_bytes);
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
                let msg = format!(
                    "Dev Infra: {} Xcode · {} Android/Gradle · {} Toolchains · {} VMs",
                    inventory.xcode.entries.len(),
                    inventory.android_gradle.entries.len(),
                    inventory.toolchains.entries.len(),
                    inventory.vm_disks.disks.len(),
                );
                self.dev_infra = Some(*inventory);
                self.mark_dirty_and_clamp_selections();
                self.set_banner_only(StatusLevel::Info, msg);
            }
            CoreEvent::PersistenceAuditReady(report) => {
                self.finish_busy(BusyOp::PersistenceAudit);
                let msg = format!(
                    "{}: {} shown / {} total ({} unsigned, {} invalid)",
                    tr(self.language, "persistence.title"),
                    report.entries.len(),
                    report.total_count,
                    report.unsigned_count,
                    report.invalid_sig_count,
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
                            format_bytes(report.removable_bytes)
                        ),
                    )
                } else {
                    (
                        StatusLevel::Info,
                        format!(
                            "{}: {} ({} findings)",
                            tr(self.language, "privacy.scrub_metadata"),
                            report.path.display(),
                            report.findings.len()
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
                let msg = tr_pick(
                    self.language,
                    &format!("Metadata scrub: {scrubbed} file(s), {chunks} chunk(s) removed"),
                    &format!("Xóa siêu dữ liệu: {scrubbed} tệp, đã gỡ {chunks} khối"),
                )
                .to_string();
                self.last_metadata_scrub_results = results;
                self.set_banner_only(StatusLevel::Success, msg.clone());
                self.push_toast(StatusLevel::Success, "metadata", msg);
            }
            CoreEvent::OsTracesReady(entries) => {
                self.finish_busy(BusyOp::OsTraces);
                let valid_ids: HashSet<&str> = entries.iter().map(|e| e.id.as_str()).collect();
                self.selected_os_trace_ids
                    .retain(|id| valid_ids.contains(id.as_str()));
                let msg = format!(
                    "{}: {} entries",
                    tr(self.language, "privacy.os_traces"),
                    entries.len()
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
                let msg = format!(
                    "{}: {} findings ({} high, {} med) — {}",
                    tr(self.language, "privacy.secret_audit"),
                    report.findings.len(),
                    report.high_count,
                    report.medium_count,
                    tr(self.language, "privacy.secret_redacted_note"),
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
                let msg = format!(
                    "{}: {} entries",
                    tr(self.language, "privacy.permissions_audit"),
                    report.entries.len(),
                );
                self.privacy_permissions = Some(*report);
                self.mark_dirty_and_clamp_selections();
                self.set_banner_only(StatusLevel::Info, msg);
            }
            CoreEvent::VolumeSanitizationReady(profile) => {
                self.last_volume_sanitization = Some(profile);
            }
            CoreEvent::VolumeSpaceBreakdownReady(breakdown) => {
                self.finish_busy(BusyOp::VolumeSpaceBreakdown);
                self.volume_space_breakdown = Some(*breakdown);
            }
            CoreEvent::UniversalUpgradePlanReady(plan) => {
                self.finish_busy(BusyOp::UniversalUpgradePlan);
                let msg = format!(
                    "{}: {} ready · {} pinned · {} cooldown · {} manual",
                    tr(self.language, "upgrade.title"),
                    plan.ready_count,
                    plan.skipped_pinned_count,
                    plan.skipped_cooldown_count,
                    plan.manual_only_count,
                );
                self.universal_upgrade_plan = Some(*plan);
                self.mark_dirty_and_clamp_selections();
                self.set_banner_only(StatusLevel::Info, msg);
            }
            CoreEvent::UniversalUpgradeApplied(res) => {
                self.finish_busy(BusyOp::UniversalUpgradeApply);
                let msg = tr_pick(
                    self.language,
                    &format!(
                        "{}: {} succeeded, {} failed, {} skipped",
                        tr(self.language, "upgrade.title"),
                        res.succeeded,
                        res.failed,
                        res.skipped
                    ),
                    &format!(
                        "{}: {} thành công, {} lỗi, {} bỏ qua",
                        tr(self.language, "upgrade.title"),
                        res.succeeded,
                        res.failed,
                        res.skipped
                    ),
                )
                .to_string();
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
                let msg = format!(
                    "{}: {} pkgs ({} managers){path_part}",
                    tr(self.language, "upgrade.bundle_export"),
                    bundle.packages.len(),
                    bundle.managers.len(),
                );
                self.machine_bundle = Some(*bundle);
                self.machine_bundle_saved_path = saved_path;
                self.set_banner_only(StatusLevel::Success, msg.clone());
                self.push_toast(StatusLevel::Success, "bundle", msg);
            }
            CoreEvent::MachineBundleDiffReady(diff) => {
                self.finish_busy(BusyOp::MachineBundleDiff);
                let msg = format!(
                    "{}: +{} -{} ~{} (={} unchanged)",
                    tr(self.language, "upgrade.bundle_diff"),
                    diff.added.len(),
                    diff.removed.len(),
                    diff.changed.len(),
                    diff.unchanged_count,
                );
                self.machine_bundle_diff = Some(*diff);
                self.set_banner_only(StatusLevel::Info, msg);
            }
            CoreEvent::DdrescueProgress(prog) => {
                let phase_lbl = if prog.thermal_paused {
                    let temp = prog
                        .temperature_c
                        .map(|t| t.to_string())
                        .unwrap_or_else(|| "—".to_string());
                    tr_fmt(
                        self.language,
                        "ddrescue.thermal_paused_banner",
                        &[("temp", &temp)],
                    )
                } else {
                    match prog.phase {
                        DdrescuePhase::Copy => {
                            tr(self.language, "recovery.ddrescue.phase_copy").to_string()
                        }
                        DdrescuePhase::Trim => {
                            tr(self.language, "recovery.ddrescue.phase_trim").to_string()
                        }
                        DdrescuePhase::Scrape => {
                            tr(self.language, "recovery.ddrescue.phase_scrape").to_string()
                        }
                        DdrescuePhase::Retry => {
                            tr(self.language, "recovery.ddrescue.phase_retry").to_string()
                        }
                        DdrescuePhase::Finished => {
                            tr(self.language, "recovery.ddrescue.title").to_string()
                        }
                    }
                };
                if prog.thermal_paused
                    && !self
                        .ddrescue_progress
                        .as_ref()
                        .is_some_and(|p| p.thermal_paused)
                {
                    self.set_banner(StatusLevel::Warning, phase_lbl.clone());
                }
                let pass_s = prog.pass.to_string();
                let rescued_s = format_bytes(prog.bytes_rescued);
                let total_s = format_bytes(prog.total_bytes);
                let detail = tr_fmt(
                    self.language,
                    "tasks.ddrescue_progress",
                    &[
                        ("phase", &phase_lbl),
                        ("pass", &pass_s),
                        ("rescued", &rescued_s),
                        ("total", &total_s),
                    ],
                );
                let frac = (prog.total_bytes > 0).then(|| {
                    (prog.bytes_rescued as f64 / prog.total_bytes as f64).clamp(0.0, 1.0) as f32
                });
                self.update_active_task_progress(BusyOp::RecoveryDdrescue, detail, frac);
                self.ddrescue_progress = Some(prog);
            }
            CoreEvent::DdrescueCompleted(summary) => {
                self.finish_busy(BusyOp::RecoveryDdrescue);
                self.ddrescue_progress = None;
                let msg = format!(
                    "{}: {} rescued, {} bad ({})",
                    tr(self.language, "recovery.ddrescue.title"),
                    format_bytes(summary.bytes_rescued),
                    format_bytes(summary.bytes_bad),
                    summary.mapfile_path.display()
                );
                let level = if summary.bytes_bad > 0 {
                    StatusLevel::Warning
                } else {
                    StatusLevel::Success
                };
                self.ddrescue_summary = Some(*summary);
                self.set_banner_only(level, msg.clone());
                self.push_toast(level, "ddrescue", msg);
            }
            CoreEvent::LostPartitionsReady(report) => {
                self.finish_busy(BusyOp::RecoveryLostPartitions);
                let count = report.partitions.len();
                let msg = format!(
                    "{}: {count} partition(s) — {}",
                    tr(self.language, "recovery.partitions.title"),
                    tr(self.language, "recovery.partitions.read_only_guard")
                );
                self.lost_partitions = Some(*report);
                self.lost_partition_selected = 0;
                self.mark_dirty_and_clamp_selections();
                self.set_banner_only(StatusLevel::Info, msg);
            }
            CoreEvent::ProcessBandwidthReady(snap) => {
                self.process_bandwidth = Some(*snap);
                self.mark_dirty_and_clamp_selections();
            }
            CoreEvent::DeepSensorsReady(snap) => {
                self.deep_sensors = Some(*snap);
            }
            CoreEvent::BootProfileReady(report) => {
                self.boot_profile = Some(*report);
            }
            CoreEvent::InstallBaselineReady(snapshot) => {
                self.finish_busy(BusyOp::InstallBaseline);
                let msg = format!(
                    "{}: {} ({} items)",
                    tr(self.language, "install_trace.capture_before"),
                    snapshot.label,
                    snapshot.entries.len()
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
                    format_bytes(report.total_added_bytes)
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
                    self.set_banner_only(StatusLevel::Warning, format!("Trace {id} not found"));
                }
            }
            CoreEvent::VaultProtected(outcome) => {
                self.finish_busy(BusyOp::VaultProtect);
                let badge = if outcome.entry.used_cow_clone {
                    tr(self.language, "vault.cow_badge")
                } else {
                    tr(self.language, "vault.copy_badge")
                };
                let rec = VaultEntryRecord {
                    id: outcome.entry.id.clone(),
                    original_path: outcome.entry.original_path.to_string_lossy().into_owned(),
                    vault_path: outcome.entry.vault_path.to_string_lossy().into_owned(),
                    size_bytes: outcome.entry.size_bytes,
                    blake3_hex: outcome.entry.content_hash.clone(),
                    created_at: outcome.entry.created_at,
                    expires_at: outcome.entry.expires_at,
                    watched_root: outcome.entry.watched_root.to_string_lossy().into_owned(),
                    used_cow_clone: outcome.entry.used_cow_clone,
                };
                self.vault_entries.retain(|e| e.id != rec.id);
                self.vault_entries.insert(0, rec);
                self.vault_selected = 0;
                let msg = format!(
                    "{}: {} [{badge}] ({})",
                    tr(self.language, "vault.protect_file"),
                    outcome.entry.original_path.display(),
                    format_bytes(outcome.entry.size_bytes)
                );
                self.last_vault_protect = Some(*outcome);
                self.mark_dirty_and_clamp_selections();
                self.set_banner(StatusLevel::Success, msg);
            }
            CoreEvent::VaultEntriesReady(entries) => {
                self.finish_busy(BusyOp::VaultList);
                self.vault_entries = entries;
                self.vault_selected = clamp_index(self.vault_selected, self.vault_entries.len());
                self.mark_dirty_and_clamp_selections();
            }
            CoreEvent::VaultRestored(outcome) => {
                self.finish_busy(BusyOp::VaultRestore);
                let msg = format!(
                    "{}: {} ({})",
                    tr(self.language, "vault.restore"),
                    outcome.destination.display(),
                    format_bytes(outcome.bytes_written)
                );
                self.last_vault_restore = Some(*outcome);
                self.set_banner(StatusLevel::Success, msg);
            }
            CoreEvent::VaultPruned(summary) => {
                self.finish_busy(BusyOp::VaultPrune);
                let now = Utc::now();
                self.vault_entries.retain(|e| e.expires_at > now);
                self.vault_selected = clamp_index(self.vault_selected, self.vault_entries.len());
                self.mark_dirty_and_clamp_selections();
                let msg = format!(
                    "{}: {} ({})",
                    tr(self.language, "vault.prune_expired"),
                    summary.removed_count,
                    format_bytes(summary.freed_bytes)
                );
                self.last_vault_prune = Some(summary);
                self.set_banner(StatusLevel::Info, msg);
            }
            CoreEvent::Mp4RepairCompleted(report) => {
                self.finish_busy(BusyOp::Mp4Repair);
                let streams = tr_fmt(
                    self.language,
                    "untrunc.streams_summary",
                    &[
                        ("video", &report.reconstructed_video_samples.to_string()),
                        ("audio", &report.reconstructed_audio_samples.to_string()),
                    ],
                );
                let drift = tr_fmt(
                    self.language,
                    "untrunc.drift_compensated",
                    &[("ms", &report.drift_compensated_ms.to_string())],
                );
                let msg = format!(
                    "{}: {} ({}v/{}a, {:.1}s, {}, {streams}, {drift})",
                    tr(self.language, "recovery.mp4_repair.title"),
                    report.output_path.display(),
                    report.reconstructed_video_samples,
                    report.reconstructed_audio_samples,
                    report.estimated_duration_secs,
                    format_bytes(report.bytes_written)
                );
                self.last_mp4_repair = Some(*report);
                self.set_banner(StatusLevel::Success, msg);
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
                        format!(
                            "{}: {} ({} {}, {} rejected)",
                            tr(self.language, "rules.linter_rejected"),
                            report.source_label,
                            report.imported_rules.len(),
                            tr(self.language, "dash.items"),
                            report.rejected_entries.len()
                        ),
                    )
                } else {
                    (
                        StatusLevel::Success,
                        format!(
                            "{}: {} ({} rules)",
                            tr(self.language, "rules.import_cleanerml"),
                            report.source_label,
                            report.imported_rules.len()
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
                let msg = format!(
                    "{}: {} -> {} ({} warnings)",
                    tr(self.language, "rules.community_packs"),
                    rule_id,
                    path.display(),
                    warnings.len()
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
                    return;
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
                    format!("{hook_id}: exit {exit_code}")
                } else {
                    format!("{hook_id}: exit {exit_code} ({preview})")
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
                let msg = tr_fmt(
                    self.language,
                    "disk.wsl_compact_done",
                    &[
                        ("count", &rep.compacted_vhdx_paths.len().to_string()),
                        ("bytes", &format_bytes(rep.bytes_reclaimed_estimate)),
                    ],
                );
                self.set_banner(StatusLevel::Success, msg);
            }
            CoreEvent::BtrfsCompsizeReady(rep) => {
                let ratio_pct = format!("{:.1}", rep.compression_ratio * 100.0);
                let msg = tr_fmt(
                    self.language,
                    "disk.btrfs_compsize_ready",
                    &[
                        ("disk", &format_bytes(rep.disk_compressed_bytes)),
                        ("uncompressed", &format_bytes(rep.uncompressed_bytes)),
                        ("ratio", &ratio_pct),
                    ],
                );
                self.btrfs_compsize_report = Some(rep);
                self.set_banner(StatusLevel::Info, msg);
            }
            CoreEvent::AgentUsageReady(report) => {
                self.finish_busy(BusyOp::AgentUsage);
                let files = report.files_scanned;
                let usd = format!("{:.4}", report.totals.estimated_usd);
                self.agent_usage = Some(*report);
                self.mark_dirty_and_clamp_selections();
                let msg = tr_pick(
                    self.language,
                    &format!("Agent usage updated ({files} file(s), ~${usd})."),
                    &format!("Đã cập nhật mức dùng Agent ({files} tệp, ~${usd})."),
                )
                .to_string();
                self.set_banner(StatusLevel::Info, msg);
            }
            CoreEvent::McpSecurityAuditReady(report) => {
                self.finish_busy(BusyOp::McpSecurity);
                let findings = report.findings.len();
                let servers = report.servers.len();
                let level = if report.critical_count > 0 || report.high_count > 0 {
                    StatusLevel::Warning
                } else {
                    StatusLevel::Success
                };
                self.mcp_security = Some(*report);
                self.mark_dirty_and_clamp_selections();
                let msg = tr_pick(
                    self.language,
                    &format!("MCP Security audit: {servers} server(s), {findings} finding(s)."),
                    &format!("Kiểm tra MCP: {servers} máy chủ, {findings} phát hiện."),
                )
                .to_string();
                self.set_banner(level, msg);
            }
            CoreEvent::McpBaselineUpdated { server_id, pinned } => {
                self.finish_busy(BusyOp::McpPinBaseline);
                if let Some(report) = &mut self.mcp_security {
                    for srv in &mut report.servers {
                        if srv.server_id == server_id {
                            srv.baseline_status = if pinned {
                                broomie_core::analyzer::McpBaselineStatus::PinnedMatch
                            } else {
                                broomie_core::analyzer::McpBaselineStatus::Unpinned
                            };
                        }
                    }
                }
                let badge = if pinned {
                    tr(self.language, "mcp_sec.baseline_pinned")
                } else {
                    tr(self.language, "mcp_sec.baseline_unpinned")
                };
                let msg = format!("{server_id}: {badge}");
                self.set_banner(StatusLevel::Success, msg);
            }
            CoreEvent::McpSecretMigrated(res) => {
                self.finish_busy(BusyOp::McpSecretMigrate);
                let msg = if res.dry_run {
                    format!(
                        "{}: {} ({})",
                        res.server_name,
                        res.env_var,
                        tr(self.language, "mcp_sec.keychain_dry_run_note")
                    )
                } else {
                    format!(
                        "{}: {} — {}",
                        res.server_name,
                        res.env_var,
                        tr(self.language, "mcp_sec.keychain_migrated_status")
                    )
                };
                self.last_mcp_migration = Some(*res);
                self.set_banner(StatusLevel::Success, msg);
            }
            CoreEvent::McpFirewallReady(report) => {
                self.finish_busy(BusyOp::McpFirewall);
                let alerts = report.alerts.len();
                let level = if alerts > 0 {
                    StatusLevel::Warning
                } else {
                    StatusLevel::Success
                };
                self.mcp_firewall = Some(*report);
                self.mark_dirty_and_clamp_selections();
                let msg = tr_pick(
                    self.language,
                    &format!("MCP Behavioral Firewall sampled: {alerts} alert(s)."),
                    &format!("Đã quét Tường lửa hành vi MCP: {alerts} cảnh báo."),
                )
                .to_string();
                self.set_banner(level, msg);
            }
            CoreEvent::AgentFlightSessionsReady(sessions) => {
                self.finish_busy(BusyOp::FlightSessions);
                let count = sessions.len();
                self.flight_sessions = sessions;
                self.mark_dirty_and_clamp_selections();
                let msg = tr_pick(
                    self.language,
                    &format!("Loaded {count} Agent Flight Recorder session(s)."),
                    &format!("Đã nạp {count} phiên Hộp đen Agent."),
                )
                .to_string();
                self.set_banner(StatusLevel::Info, msg);
            }
            CoreEvent::AgentFlightSessionUpdated(session) => {
                self.finish_busy(BusyOp::FlightCheckpoint);
                let id = session.session_id.clone();
                if let Some(existing) = self
                    .flight_sessions
                    .iter_mut()
                    .find(|s| s.session_id == session.session_id)
                {
                    *existing = *session;
                } else {
                    self.flight_sessions.insert(0, *session);
                }
                self.mark_dirty_and_clamp_selections();
                let msg = format!("{}: {id}", tr(self.language, "flight.cow_checkpoint_badge"));
                self.set_banner(StatusLevel::Success, msg);
            }
            CoreEvent::AgentFlightRewound(rep) => {
                self.finish_busy(BusyOp::FlightRewind);
                let msg = tr_fmt(
                    self.language,
                    "flight.rewind_done",
                    &[
                        ("id", &rep.session_id),
                        ("restored", &rep.restored_count.to_string()),
                    ],
                );
                let level = if rep.dry_run {
                    StatusLevel::Info
                } else {
                    StatusLevel::Success
                };
                self.last_flight_rewind = Some(*rep);
                self.set_banner(level, msg);
            }
            CoreEvent::WorktreeReflinkDedupeCompleted(rep) => {
                self.finish_busy(BusyOp::WorktreeReflink);
                let msg = tr_fmt(
                    self.language,
                    "worktree.dedupe_done",
                    &[
                        ("files", &rep.files_deduplicated.to_string()),
                        ("bytes", &format_bytes(rep.total_reclaimed_bytes)),
                    ],
                );
                if !rep.dry_run && rep.files_deduplicated > 0 {
                    self.disk_rescan_needed = true;
                }
                self.last_worktree_reflink = Some(*rep);
                self.set_banner(StatusLevel::Success, msg);
            }
            CoreEvent::SignedCleanupProposalReady(prop) => {
                self.finish_busy(BusyOp::ProposalPropose);
                let uri = prop.uri.clone();
                if let Some(existing) = self
                    .signed_proposals
                    .iter_mut()
                    .find(|p| p.proposal_hash == prop.proposal_hash)
                {
                    *existing = *prop;
                } else {
                    self.signed_proposals.insert(0, *prop);
                }
                self.mark_dirty_and_clamp_selections();
                let msg = format!("{}: {uri}", tr(self.language, "proposal.create_btn"));
                self.set_banner(StatusLevel::Success, msg);
            }
            CoreEvent::SignedCleanupProposalVerified(insp) => {
                self.finish_busy(BusyOp::ProposalVerify);
                let status = insp.status;
                if let Some(existing) = self
                    .signed_proposals
                    .iter_mut()
                    .find(|p| p.proposal_hash == insp.proposal.proposal_hash)
                {
                    *existing = insp.proposal.clone();
                } else {
                    self.signed_proposals.insert(0, insp.proposal.clone());
                }
                self.last_proposal_inspection = Some(*insp);
                self.mark_dirty_and_clamp_selections();
                let (level, msg) = match status {
                    broomie_core::ProposalVerifyStatus::Verified => (
                        StatusLevel::Success,
                        tr(self.language, "proposal.mac_verified").to_string(),
                    ),
                    broomie_core::ProposalVerifyStatus::UnsignedNoDeviceKey => (
                        StatusLevel::Warning,
                        tr(self.language, "proposal.mac_unverified_readonly").to_string(),
                    ),
                    broomie_core::ProposalVerifyStatus::Expired => (
                        StatusLevel::Warning,
                        tr(self.language, "proposal.expired_warning").to_string(),
                    ),
                    broomie_core::ProposalVerifyStatus::SignatureMismatch
                    | broomie_core::ProposalVerifyStatus::HashMismatch => (
                        StatusLevel::Error,
                        tr(self.language, "proposal.tampered_warning").to_string(),
                    ),
                };
                self.set_banner(level, msg);
            }
            CoreEvent::SignedCleanupProposalApplied(summary) => {
                self.finish_busy(BusyOp::ProposalApply);
                let freed = format_bytes(summary.freed_bytes);
                let count = summary.succeeded_count;
                self.cleaner_scanned = false;
                let msg = tr_pick(
                    self.language,
                    &format!("Applied signed proposal: {count} item(s), reclaimed {freed}."),
                    &format!("Đã thực thi đề xuất: {count} mục, thu hồi {freed}."),
                )
                .to_string();
                self.set_banner(StatusLevel::Success, msg);
            }
            CoreEvent::CausalForensicsReady(graph) => {
                self.finish_busy(BusyOp::CausalForensics);
                let spikes = graph.spikes.len();
                let nodes = graph.nodes.len();
                self.causal_forensics = Some(*graph);
                self.mark_dirty_and_clamp_selections();
                let msg = tr_pick(
                    self.language,
                    &format!("Causal Forensics graph: {nodes} node(s), {spikes} spike(s)."),
                    &format!("Đồ thị truy vết: {nodes} nút, {spikes} đột biến."),
                )
                .to_string();
                self.set_banner(StatusLevel::Info, msg);
            }
            CoreEvent::HelperStatusReady(status) => {
                self.finish_busy(BusyOp::HelperStatus);
                self.finish_busy(BusyOp::HelperInstall);
                let badge = if status.running {
                    tr(self.language, "helper.status_running")
                } else if status.installed {
                    tr(self.language, "helper.status_installed")
                } else {
                    tr(self.language, "helper.status_not_installed")
                };
                let ebpf = status.ebpf_mode.clone();
                self.helper_status = Some(*status);
                let msg = format!(
                    "{}: {badge} ({ebpf})",
                    tr(self.language, "helper.status_label")
                );
                self.set_banner(StatusLevel::Info, msg);
            }
            CoreEvent::FileLocksReady(report) => {
                self.finish_busy(BusyOp::FileLocks);
                let holders_count = report.holders.len();
                self.file_lock_report = Some(*report);
                self.mark_dirty_and_clamp_selections();
                let msg = if holders_count == 0 {
                    tr(self.language, "locks.no_locks_found").to_string()
                } else {
                    format!("{}: {holders_count}", tr(self.language, "locks.title"))
                };
                self.set_banner(StatusLevel::Info, msg);
            }
            CoreEvent::FileLocksDetectedForFailure {
                failed_operation,
                target_paths: _,
                lock_report,
            } => {
                self.finish_busy(BusyOp::FileLocks);
                self.finish_busy(BusyOp::Clean);
                let mut seen_pids = HashSet::new();
                let targets: Vec<QuitProcessTarget> = lock_report
                    .holders
                    .iter()
                    .filter(|h| seen_pids.insert(h.pid))
                    .map(|h| QuitProcessTarget {
                        pid: h.pid,
                        name: h.process_name.clone(),
                        start_time_secs: 0,
                    })
                    .collect();
                let count = targets.len();
                let (first_pid, first_name) = lock_report
                    .holders
                    .first()
                    .map(|h| (h.pid.to_string(), h.process_name.clone()))
                    .unwrap_or_else(|| ("0".to_string(), "unknown".to_string()));
                let title = if count <= 1 {
                    tr_fmt(self.language, "locks.modal_title", &[("pid", &first_pid)])
                } else {
                    tr_fmt(
                        self.language,
                        "locks.modal_title_multi",
                        &[("count", &count.to_string())],
                    )
                };
                let message = tr_fmt(
                    self.language,
                    "locks.modal_body",
                    &[
                        ("op", &failed_operation),
                        ("name", &first_name),
                        ("pid", &first_pid),
                        ("count", &count.to_string()),
                    ],
                );
                self.file_lock_report = Some(*lock_report.clone());
                if !targets.is_empty() {
                    self.confirm_modal = Some(ConfirmModal {
                        title: title.clone(),
                        message,
                        action: ConfirmAction::QuitBlockingAndRetry {
                            failed_operation,
                            targets,
                            lock_report,
                        },
                    });
                }
                self.set_banner(StatusLevel::Warning, title);
            }
            CoreEvent::AggregatedAppsReady(groups) => {
                self.finish_busy(BusyOp::AggregatedApps);
                self.aggregated_apps = groups;
                self.mark_dirty_and_clamp_selections();
            }
            CoreEvent::TriggerRulesReady(rules) => {
                self.finish_busy(BusyOp::TriggerRules);
                self.trigger_rules = rules;
                self.mark_dirty_and_clamp_selections();
            }
            CoreEvent::TriggersEvaluated(alerts) => {
                self.finish_busy(BusyOp::TriggersEvaluate);
                if let Some(first) = alerts.first() {
                    let msg = tr_fmt(
                        self.language,
                        "triggers.alert_banner",
                        &[
                            ("name", &first.rule_name),
                            ("metric", &first.metric.to_string()),
                            ("value", &format!("{:.1}", first.observed_value)),
                        ],
                    );
                    self.set_banner(StatusLevel::Warning, msg);
                }
                self.trigger_alerts = alerts;
            }
            CoreEvent::AppSleepUpdated(rec) => {
                self.finish_busy(BusyOp::AppSleep);
                let name = rec.display_name.clone();
                let is_sleeping = rec.state == "sleeping";
                let bytes = rec.estimated_ram_bytes;
                if let Some(existing) = self
                    .app_sleep_states
                    .iter_mut()
                    .find(|s| s.app_id == rec.app_id)
                {
                    *existing = *rec;
                } else {
                    self.app_sleep_states.insert(0, *rec);
                }
                self.mark_dirty_and_clamp_selections();
                let msg = if is_sleeping {
                    format!(
                        "{}: {name} ({})",
                        tr(self.language, "sleep.status_sleeping"),
                        tr_fmt(
                            self.language,
                            "sleep.ram_reclaimed",
                            &[("bytes", &format_bytes(bytes))]
                        )
                    )
                } else {
                    format!("{}: {name}", tr(self.language, "sleep.status_awake"))
                };
                self.set_banner(StatusLevel::Success, msg);
            }
            CoreEvent::AppSleepStatesReady(states) => {
                self.finish_busy(BusyOp::AppSleep);
                self.app_sleep_states = states;
                self.mark_dirty_and_clamp_selections();
            }
            CoreEvent::ProBalancePassReady(report) => {
                self.finish_busy(BusyOp::ProBalance);
                let applied_count = report.outcomes.iter().filter(|o| o.applied).count();
                let msg = if report.enabled {
                    tr_fmt(
                        self.language,
                        "probalance.status_active",
                        &[("count", &applied_count.to_string())],
                    )
                } else {
                    tr(self.language, "probalance.status_off").to_string()
                };
                self.last_probalance_report = Some(*report);
                self.set_banner(StatusLevel::Info, msg);
            }
            CoreEvent::NetworkTimelineReady(report) => {
                self.finish_busy(BusyOp::NetworkTimeline);
                self.network_timeline_scrub_idx = report.buckets.len().saturating_sub(1);
                let msg = tr_fmt(
                    self.language,
                    "net_tm.total_traffic",
                    &[
                        ("rx", &format_bytes(report.total_rx_bytes)),
                        ("tx", &format_bytes(report.total_tx_bytes)),
                    ],
                );
                self.network_timeline = Some(*report);
                self.mark_dirty_and_clamp_selections();
                self.set_banner(StatusLevel::Info, msg);
            }
            CoreEvent::NetworkAnomaliesReady(alerts) => {
                self.finish_busy(BusyOp::NetworkAnomalies);
                let active_count = alerts
                    .iter()
                    .filter(|a| !a.suppressed_by_silent_mode)
                    .count();
                self.network_anomalies = alerts;
                self.mark_dirty_and_clamp_selections();
                if active_count > 0 {
                    let msg = format!("{}: {active_count}", tr(self.language, "anomalies.title"));
                    self.set_banner(StatusLevel::Warning, msg);
                }
            }
            CoreEvent::NetworkPcapExported {
                out_path,
                packet_count,
                bytes_written,
            } => {
                self.finish_busy(BusyOp::NetworkPcap);
                let msg = tr_fmt(
                    self.language,
                    "pcap.exported_status",
                    &[
                        ("count", &packet_count.to_string()),
                        ("bytes", &format_bytes(bytes_written)),
                        ("path", &out_path.display().to_string()),
                    ],
                );
                self.last_pcap_export = Some((out_path, packet_count, bytes_written));
                self.set_banner(StatusLevel::Success, msg);
            }
            CoreEvent::NetworkPcapInspected(report) => {
                self.finish_busy(BusyOp::NetworkPcap);
                let msg = tr_fmt(
                    self.language,
                    "pcap.inspected_status",
                    &[
                        ("count", &report.packet_count.to_string()),
                        ("path", &report.magic),
                    ],
                );
                self.last_pcap_inspect = Some(*report);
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
                        lines.push(tr_fmt(
                            self.language,
                            "winapp2.linter_rejected_notice",
                            &[("count", &report.rejected_entries.len().to_string())],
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
                let msg = tr_fmt(
                    self.language,
                    "winapp2.installed_status",
                    &[
                        ("count", &report.imported_rules.len().to_string()),
                        (
                            "sha256",
                            &report.sha256.chars().take(12).collect::<String>(),
                        ),
                    ],
                );
                self.last_winapp2_import = Some(*report);
                self.set_banner(StatusLevel::Success, msg);
            }
            CoreEvent::EntityExplained(expl) => {
                self.finish_busy(BusyOp::ExplainEntity);
                let key = (expl.kind, expl.identifier.to_ascii_lowercase());
                self.explainer_cache.insert(key, (*expl).clone());
                let title = expl.title.clone();
                self.last_explanation = Some(*expl);
                self.set_banner(StatusLevel::Info, title);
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
                            self.tools_selected = idx;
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
                let msg = tr_fmt(
                    self.language,
                    "hygiene.elf_savings_fmt",
                    &[
                        ("count", &report.elf.non_stripped_binaries.len().to_string()),
                        ("bytes", &format_bytes(report.elf.total_strippable_bytes)),
                    ],
                );
                self.media_elf_hygiene = Some(*report);
                self.set_banner(StatusLevel::Info, msg);
            }
            CoreEvent::WipeFreeSpaceCompleted(report) => {
                self.finish_busy(BusyOp::WipeFreeSpace);
                let msg = if report.aborted_or_cancelled {
                    tr(self.language, "cleaner.wipe_free_cancelled").to_string()
                } else {
                    tr_fmt(
                        self.language,
                        "cleaner.wipe_free_done",
                        &[("bytes", &format_bytes(report.bytes_written))],
                    )
                };
                self.last_wipe_free_report = Some(*report);
                self.set_banner(StatusLevel::Success, msg);
            }
            CoreEvent::PupScanReady(report) => {
                self.finish_busy(BusyOp::PupScan);
                let msg = tr_fmt(
                    self.language,
                    "pup.results_summary",
                    &[
                        ("count", &report.findings.len().to_string()),
                        ("scanned", &report.scanned_files.to_string()),
                    ],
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
            CoreEvent::DatasetStatusReady(statuses) => {
                self.finish_busy(BusyOp::DatasetStatus);
                self.dataset_statuses = statuses;
            }
            CoreEvent::EncryptedVolumeUnlocked { session_id, info } => {
                self.finish_busy(BusyOp::RecoveryUnlockVolume);
                let kind_lbl = match info.container_kind {
                    broomie_core::recovery::EncryptedContainerKind::Luks2 => {
                        tr(self.language, "unlock.luks2")
                    }
                    broomie_core::recovery::EncryptedContainerKind::BitLocker => {
                        tr(self.language, "unlock.bitlocker")
                    }
                    broomie_core::recovery::EncryptedContainerKind::FileVault => {
                        tr(self.language, "unlock.filevault")
                    }
                };
                let msg = tr_fmt(
                    self.language,
                    "unlock.unlocked_status",
                    &[("kind", kind_lbl), ("id", &session_id)],
                );
                self.unlocked_volume_session_id = Some(session_id);
                self.unlocked_volume_info = Some(*info);
                self.set_banner(StatusLevel::Success, msg);
            }
            CoreEvent::UnlockedVolumeClosed { session_id } => {
                if self.unlocked_volume_session_id.as_deref() == Some(session_id.as_str()) {
                    self.unlocked_volume_session_id = None;
                    self.unlocked_volume_info = None;
                }
                let msg = format!("{}: {session_id}", tr(self.language, "unlock.close_btn"));
                self.set_banner(StatusLevel::Info, msg);
            }
            CoreEvent::DdrescueDomainMapfileReady {
                output_mapfile_path,
                range_count,
                domain_bytes,
                total_bytes,
            } => {
                self.finish_busy(BusyOp::RecoveryDdrescueDomainMap);
                let msg = format!(
                    "{}: {} ({} ranges · {} / {})",
                    tr(self.language, "ddrescue.domain_map_path"),
                    output_mapfile_path.display(),
                    range_count,
                    format_bytes(domain_bytes),
                    format_bytes(total_bytes),
                );
                self.ddrescue_domain_mapfile_path = Some(output_mapfile_path.clone());
                self.ddrescue_use_domain_map = true;
                self.ddrescue_domain_map_summary =
                    Some((output_mapfile_path, range_count, domain_bytes, total_bytes));
                self.set_banner(StatusLevel::Success, msg);
            }
            CoreEvent::DdrescueFillModeCompleted(report) => {
                self.finish_busy(BusyOp::RecoveryDdrescueFill);
                let msg = tr_fmt(
                    self.language,
                    "ddrescue.fill_mode_done",
                    &[("sectors", &report.bad_ranges_filled.to_string())],
                );
                self.ddrescue_last_fill_report = Some(*report);
                self.set_banner(StatusLevel::Success, msg);
            }
            CoreEvent::DdrescueBadSectorImpactReady(impact) => {
                self.finish_busy(BusyOp::RecoveryBadSectorImpact);
                let count = impact.len();
                self.ddrescue_bad_sector_impact = impact;
                let msg = format!(
                    "{}: {count}",
                    tr(self.language, "ddrescue.corruption_impact_btn")
                );
                let level = if count == 0 {
                    StatusLevel::Success
                } else {
                    StatusLevel::Warning
                };
                self.set_banner(level, msg);
            }
            CoreEvent::RecoveryMacbTimelineReady {
                report,
                mactime_csv,
            } => {
                self.finish_busy(BusyOp::RecoveryMacbTimeline);
                let msg = tr_fmt(
                    self.language,
                    "forensics.macb_cluster",
                    &[("count", &report.total_events.to_string())],
                );
                self.macb_timeline = Some((*report, mactime_csv));
                self.set_banner(StatusLevel::Info, msg);
            }
            CoreEvent::UnallocatedKeywordSearchReady(report) => {
                self.finish_busy(BusyOp::RecoveryKeywordSearch);
                let msg = tr_fmt(
                    self.language,
                    "forensics.keyword_hits",
                    &[
                        ("count", &report.hits.len().to_string()),
                        ("bytes", &format_bytes(report.bytes_searched)),
                    ],
                );
                self.keyword_search_report = Some(*report);
                self.set_banner(StatusLevel::Info, msg);
            }
            CoreEvent::SnapperDiffReady(report) => {
                self.finish_busy(BusyOp::RecoverySnapperDiff);
                let msg = format!(
                    "{}: {} | {} | {}",
                    tr(self.language, "snapper.title"),
                    tr_fmt(
                        self.language,
                        "snapper.created",
                        &[("count", &report.created_count.to_string())],
                    ),
                    tr_fmt(
                        self.language,
                        "snapper.deleted",
                        &[("count", &report.deleted_count.to_string())],
                    ),
                    tr_fmt(
                        self.language,
                        "snapper.modified",
                        &[("count", &report.modified_count.to_string())],
                    ),
                );
                self.snapper_diff = Some(*report);
                self.set_banner(StatusLevel::Info, msg);
            }
            CoreEvent::SnapperRollbackCompleted(result) => {
                self.finish_busy(BusyOp::RecoverySnapperRollback);
                let msg = if result.dry_run {
                    tr_fmt(
                        self.language,
                        "snapper.dry_run_preview",
                        &[("cmd", &result.command_preview)],
                    )
                } else {
                    format!("{}: {}", tr(self.language, "snapper.title"), result.detail)
                };
                let level = if result.succeeded {
                    StatusLevel::Success
                } else {
                    StatusLevel::Warning
                };
                self.snapper_rollback_result = Some(*result);
                self.set_banner(level, msg);
            }
            CoreEvent::ExternalCarvingRulesReloaded { count } => {
                self.finish_busy(BusyOp::RecoveryCarvingRules);
                self.external_carving_rules_count = count;
                let msg = tr_fmt(
                    self.language,
                    "carver_rules.custom_rule_count",
                    &[("count", &count.to_string())],
                );
                self.set_banner(StatusLevel::Success, msg);
            }
            CoreEvent::SmartStoryAndBenchmarkReady { stories, benchmark } => {
                self.finish_busy(BusyOp::SmartStoryBenchmark);
                let count = stories.len();
                self.smart_stories = stories;
                self.ssd_benchmark_report = benchmark;
                let msg = format!("{}: {count}", tr(self.language, "smart_story.title"));
                self.set_banner(StatusLevel::Info, msg);
            }
            CoreEvent::SmartFailureTransitionAlert {
                device_id,
                previous_grade,
                new_grade,
                reasons,
            } => {
                let grade_label = match new_grade {
                    SmartHealthGrade::Healthy => tr(self.language, "smart.healthy"),
                    SmartHealthGrade::Warning => tr(self.language, "smart.warning"),
                    SmartHealthGrade::Failing => tr(self.language, "smart.failing"),
                    SmartHealthGrade::Unknown => tr(self.language, "monitor.smart_unknown"),
                };
                let msg = tr_fmt(
                    self.language,
                    "evac.alert_banner",
                    &[("device", &device_id), ("grade", grade_label)],
                );
                self.smart_transition_alerts
                    .retain(|(d, _, _, _)| d != &device_id);
                if self.smart_transition_alerts.len() >= 32 {
                    let overflow = self.smart_transition_alerts.len() - 31;
                    self.smart_transition_alerts.drain(0..overflow);
                }
                self.smart_transition_alerts
                    .push((device_id, previous_grade, new_grade, reasons));
                let level = if new_grade == SmartHealthGrade::Failing {
                    StatusLevel::Error
                } else {
                    StatusLevel::Warning
                };
                self.set_banner(level, msg);
            }
            CoreEvent::RmaDiagnosticBundleExported {
                out_path,
                device_count,
            } => {
                self.finish_busy(BusyOp::RmaDiagnosticExport);
                let path_str = out_path.display().to_string();
                let msg = tr_fmt(self.language, "rma.export_done", &[("path", &path_str)]);
                self.last_rma_bundle = Some((out_path, device_count));
                self.set_banner(StatusLevel::Success, msg);
            }
            CoreEvent::EmergencyEvacuationPlanReady(plan) => {
                self.finish_busy(BusyOp::EmergencyEvacuationPlan);
                let msg = format!(
                    "{}: {} ({})",
                    tr(self.language, "evac.wizard_title"),
                    plan.device_id,
                    format_bytes(plan.total_bytes),
                );
                self.evacuation_plan = Some(*plan);
                self.set_banner(StatusLevel::Warning, msg);
            }
            CoreEvent::EmergencyEvacuationCompleted(summary) => {
                self.finish_busy(BusyOp::EmergencyEvacuationRun);
                let dest_str = summary.dest_dir.display().to_string();
                let bytes_str = format_bytes(summary.bytes_copied);
                let msg = tr_fmt(
                    self.language,
                    "evac.done",
                    &[
                        ("count", &summary.files_copied.to_string()),
                        ("bytes", &bytes_str),
                        ("dest", &dest_str),
                    ],
                );
                self.evacuation_summary = Some(*summary);
                self.set_banner(StatusLevel::Success, msg);
            }
            CoreEvent::AcrVideoStitchCompleted(report) => {
                self.finish_busy(BusyOp::AcrVideoStitch);
                let msg = tr_fmt(
                    self.language,
                    "acr.gops_stitched",
                    &[
                        ("gops", &report.gop_clusters_linked.to_string()),
                        ("streams", &report.output_files.len().to_string()),
                    ],
                );
                self.acr_stitch_report = Some(*report);
                self.set_banner(StatusLevel::Success, msg);
            }
            CoreEvent::VirtualRaidReady {
                session_id,
                inspection,
            } => {
                self.finish_busy(BusyOp::VirtualRaidScan);
                let msg = format!(
                    "{}: {session_id} ({}/{})",
                    tr(self.language, "raid.title"),
                    inspection.present_members,
                    inspection.total_members
                );
                self.virtual_raid_session_id = Some(session_id);
                self.virtual_raid_inspection = Some(*inspection);
                self.set_banner(StatusLevel::Info, msg);
            }
            CoreEvent::RemoteDiskSshReady(report) => {
                self.finish_busy(BusyOp::RemoteDiskSsh);
                let tree = report.tree.clone();
                let extras = report.extras.clone();
                let count = report.entry_count;
                let user_part = report
                    .target
                    .user
                    .as_deref()
                    .map(|u| format!("{u}@"))
                    .unwrap_or_default();
                let port_part = report
                    .target
                    .port
                    .map(|p| format!(":{p}"))
                    .unwrap_or_default();
                let target_lbl = format!(
                    "ssh://{user_part}{}{port_part}{}",
                    report.target.host, report.target.remote_path
                );
                self.disk_scanned_root = Some(tree.path.clone());
                self.disk_breadcrumb.clear();
                self.disk_selected = 0;
                self.disk_tree = Some(tree);
                self.disk_scan_extras = Some(extras);
                self.remote_ssh_report = Some(*report);
                self.mark_dirty_and_clamp_selections();
                self.set_banner(
                    StatusLevel::Success,
                    format!(
                        "{}: {target_lbl} ({count})",
                        tr(self.language, "homelab.ssh_analyze_title")
                    ),
                );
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
            CoreEvent::EcmpTracerouteReady(report) => {
                self.finish_busy(BusyOp::EcmpTraceroute);
                let msg = if report.ecmp_detected {
                    tr_fmt(
                        self.language,
                        "ecmp.divergent_paths",
                        &[("paths", &report.distinct_path_count.to_string())],
                    )
                } else {
                    format!(
                        "{}: {} -> {}",
                        tr(self.language, "ecmp.title"),
                        report.target,
                        report.distinct_path_count
                    )
                };
                self.ecmp_report = Some(*report);
                self.set_banner(StatusLevel::Info, msg);
            }
            CoreEvent::PrometheusMetricsReady { metrics_text } => {
                self.finish_busy(BusyOp::PrometheusMetrics);
                self.prometheus_metrics_preview = Some(metrics_text);
                self.set_banner(StatusLevel::Info, tr(self.language, "prometheus.title"));
            }
            CoreEvent::NsrlKnownGoodFiltered(report) => {
                let skipped = report.skipped_known_good;
                self.nsrl_filter_report = Some(*report);
                if skipped > 0 {
                    let msg = tr_fmt(
                        self.language,
                        "nsrl.skipped_count",
                        &[("count", &skipped.to_string())],
                    );
                    self.set_banner(StatusLevel::Info, msg);
                }
            }
            CoreEvent::SystemPermissionsProbed(_) => {}
            CoreEvent::Error(msg) => {
                self.apply_scoped_core_error(None, None, None, msg);
            }
        }
        self.maybe_flush_pending_update_popup();
    }

    fn push_clean_outcome_diagnostic(&mut self, outcome: &broomie_core::CleanItemOutcome) {
        if outcome.outcome == "Skipped" {
            let reason = outcome.error.as_deref().unwrap_or("").trim();
            let is_benign = reason.contains("Cloud-only dataless placeholder skipped")
                || reason.contains("Target already removed");
            self.push_diagnostic(
                DiagnosticEntry {
                    id: 0,
                    timestamp: Utc::now(),
                    level: if is_benign {
                        DiagnosticLevel::Info
                    } else {
                        DiagnosticLevel::Warn
                    },
                    source: outcome.item_id.clone(),
                    message: if reason.is_empty() {
                        "Skipped item".to_string()
                    } else {
                        reason.to_string()
                    },
                    detail: Some(outcome.path.display().to_string()),
                    origin: DiagnosticOrigin::Live,
                    ..DiagnosticEntry::default()
                },
                false,
            );
        } else if outcome.outcome == "Failed" {
            let err_msg = outcome
                .error
                .clone()
                .unwrap_or_else(|| "Failed to clean item".to_string());
            let (category, error_code) = broomie_core::classify_clean_outcome_error(&err_msg);
            self.push_diagnostic(
                DiagnosticEntry {
                    id: 0,
                    timestamp: Utc::now(),
                    level: DiagnosticLevel::Error,
                    source: outcome.item_id.clone(),
                    message: err_msg,
                    detail: Some(outcome.path.display().to_string()),
                    origin: DiagnosticOrigin::Live,
                    category,
                    error_code: Some(error_code.to_string()),
                    ..DiagnosticEntry::default()
                },
                false,
            );
        }
    }

    pub(crate) fn clear_pending_flags_for_task(&mut self, kind: TaskKind) {
        match kind {
            TaskKind::CleanerScan => {
                self.pending_clean_safe_after_scan = false;
            }
            TaskKind::SmartCareScan => {
                self.pending_smart_care_after_scan = false;
            }
            TaskKind::Clean => {
                self.pending_large_files_clean = false;
                self.pending_basket_clean_refresh = false;
            }
            TaskKind::ImportWinapp2Ini => {
                self.pending_winapp2_import_path = None;
            }
            TaskKind::DiskTree => {
                self.disk_drill_scanning_path = None;
            }
            TaskKind::ToolsApps => {
                if let Some(review) = &mut self.uninstall_review {
                    review.scanning = false;
                }
            }
            TaskKind::SentinelStatus | TaskKind::SentinelService => {
                self.sentinel_toggle_pending = false;
            }
            TaskKind::AutoStartStatus | TaskKind::AutoStartSet => {
                self.auto_start_toggle_pending = false;
            }
            TaskKind::RecoveryDestCheck => {
                self.recovery_pending_export = false;
            }
            TaskKind::RecoveryScan | TaskKind::ScanLostPartition => {
                self.recovery_scan_progress = None;
            }
            TaskKind::RecoveryImage => {
                self.recovery_image_progress = None;
            }
            TaskKind::CreateDdrescueImage => {
                self.ddrescue_progress = None;
            }
            TaskKind::RecoveryTrash => {
                self.pending_quick_undo = false;
                self.pending_quick_undo_restore_ids = None;
            }
            TaskKind::VerifyMachineBundle => {
                self.pending_verify_bundle_path = None;
            }
            TaskKind::UpdateCheck => {
                self.update_force_after_check = false;
                self.update_silent_auto_check = false;
            }
            _ => {}
        }
    }

    fn clear_unscoped_idle_pending_flags(&mut self) {
        self.clear_pending_passwordless_fallback();
        self.clear_pending_elevation_auth();
        self.pending_clean_safe_after_scan = false;
        self.pending_smart_care_after_scan = false;
        self.pending_large_files_clean = false;
        self.pending_basket_clean_refresh = false;
        self.pending_winapp2_import_path = None;
        self.disk_drill_scanning_path = None;
        if let Some(review) = &mut self.uninstall_review {
            review.scanning = false;
        }
        self.update_force_after_check = false;
        self.sentinel_toggle_pending = false;
        self.auto_start_toggle_pending = false;
        self.recovery_pending_export = false;
        self.pending_quick_undo = false;
        self.pending_quick_undo_restore_ids = None;
        self.pending_verify_bundle_path = None;
        self.recovery_scan_progress = None;
        self.recovery_image_progress = None;
    }

    fn maybe_open_smart_failing_drive_gate(&mut self, msg: &str) {
        let is_smart_gate = (msg.contains("allow_failing_drive")
            || msg.contains("FailingDriveBlocked")
            || msg.contains("failing drive"))
            && (msg.contains("S.M.A.R.T.")
                || msg.contains("CreateDiskImage")
                || msg.contains("disk image"));
        if !is_smart_gate {
            return;
        }
        let source_path = self
            .recovery_scan_source_path
            .clone()
            .or_else(|| {
                self.recovery_drives
                    .get(clamp_index(
                        self.recovery_drive_selected,
                        self.recovery_drives.len(),
                    ))
                    .map(|d| d.device_path.clone())
            })
            .unwrap_or_default();
        self.recovery_blocked_drive_reason = Some((source_path.clone(), msg.to_string()));
        if self.active_tab == TabId::Recovery
            && self.recovery_subview == RecoverySubView::DeepScan
            && !self.recovery_allow_failing_drive
            && !source_path.as_os_str().is_empty()
        {
            self.confirm_modal = Some(ConfirmModal {
                title: tr(self.language, "smart.failing").to_string(),
                message: format!(
                    "{}\n\n{}\n\n{} / {}",
                    tr(self.language, "smart.gate_blocked"),
                    msg,
                    tr(self.language, "smart.image_first_cta"),
                    tr(self.language, "smart.override_failing"),
                ),
                action: ConfirmAction::RecoveryOverrideFailingDrive { source_path },
            });
        }
    }

    /// Applies `CoreEvent::Error` scoped to `(task_kind, finish_op)` when known so failing one
    /// background task never wipes concurrent busy tasks or unrelated pending flags.
    pub(crate) fn apply_scoped_core_error(
        &mut self,
        task_kind: Option<TaskKind>,
        finish_op: Option<BusyOp>,
        context_override: Option<(&'static str, &'static str, &str)>,
        msg: String,
    ) {
        let mut silent_update_err = false;
        if let Some(kind) = task_kind {
            if let Some(op) = finish_op {
                self.finish_busy_with_outcome(op, false, true);
            }
            silent_update_err = kind == TaskKind::UpdateCheck && self.update_silent_auto_check;
            self.clear_pending_flags_for_task(kind);
            if kind == TaskKind::InspectCollectorBasketRisks
                && let Some(review) = &mut self.basket_risk_review
            {
                review.scanning = false;
                review.error = Some(msg.clone());
            }
            if matches!(
                kind,
                TaskKind::Clean
                    | TaskKind::ApplyOptimization
                    | TaskKind::TouchIdSet
                    | TaskKind::UniversalAppsSlim
            ) {
                self.clear_pending_passwordless_fallback();
                self.clear_pending_elevation_auth();
                self.handle_elevation_submit_error(&msg);
            }
        } else {
            if self.busy_ops.is_empty() && self.active_tasks.is_empty() {
                self.clear_busy();
                self.clear_unscoped_idle_pending_flags();
            } else if self.busy_ops.len() == 1
                && self.active_tasks.len() <= 1
                && let Some(&only_op) = self.busy_ops.iter().next()
            {
                self.finish_busy_with_outcome(only_op, false, true);
                self.clear_pending_flags_for_task(only_op.default_task_kind());
                if matches!(
                    only_op,
                    BusyOp::Clean
                        | BusyOp::ApplyOptimization
                        | BusyOp::TouchId
                        | BusyOp::UniversalApps
                ) {
                    self.clear_pending_passwordless_fallback();
                    self.clear_pending_elevation_auth();
                }
            }
            self.handle_elevation_submit_error(&msg);
        }

        if broomie_core::is_daemon_busy_error_message(&msg) {
            self.open_force_update_confirm_from_error(&msg);
            self.set_banner(
                StatusLevel::Warning,
                tr(self.language, "update.daemon_busy_redirect"),
            );
            return;
        }
        if silent_update_err {
            tracing::debug!(%msg, "silent TUI startup update check failed");
            return;
        }
        self.maybe_open_smart_failing_drive_gate(&msg);
        if let Some((cmd_module, cmd_feature, kind_label)) = context_override {
            let prefix = format!("[{cmd_module} / {cmd_feature}]");
            let enriched_msg = if msg.starts_with(&prefix) {
                msg
            } else {
                format!("{prefix} {msg}")
            };
            self.record_structured_core_error(cmd_module, cmd_feature, kind_label, enriched_msg);
        } else {
            self.record_core_error(msg);
        }
    }
}
