use std::collections::{BTreeSet, HashSet};
use std::path::PathBuf;

use broomie_core::cleaners::{CleanItem, CleanerCategory};
use broomie_core::recovery::DdrescuePhase;
use broomie_core::storage::{InstallTraceRecord, VaultEntryRecord};
use broomie_core::{
    CoreEvent, DeletionMode, DiagnosticEntry, DiagnosticLevel, DiagnosticOrigin, Language,
    OptimizationOutcome, ScanProfile, clean_item_from_remnant, verify_cleanup_plan,
};
use chrono::Utc;
use zeroize::Zeroize;

use crate::components::widgets::{
    format_autostart_backend_label, format_autostart_mode_label, format_bytes, format_pids_label,
};
use crate::i18n::tr;

use super::state::{
    AppState, BasketRiskReviewState, BusyOp, ConfirmAction, ConfirmModal, RecoverySubView,
    SshPermFixSummary, StatusLevel, TabId, ToolsSubView, UninstallLeftoverChoice, clamp_index,
    compute_dedup_scan_totals, is_personal_remnant_path, push_bounded, sync_agent_tree_open_state,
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
                ..
            } => {
                let msg = Some(format!("{module_id} ({scanned_files})"));
                if self.busy_ops.contains(&BusyOp::SmartCareScan) {
                    self.start_busy(BusyOp::SmartCareScan, msg);
                } else if self.busy_ops.contains(&BusyOp::ExternalVolumeScan) {
                    self.start_busy(BusyOp::ExternalVolumeScan, msg);
                } else {
                    self.start_busy(BusyOp::CleanerScan, msg);
                }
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

                let msg = match self.language {
                    Language::En => {
                        format!("Scan complete: {found_count} items found ({duration_ms} ms)")
                    }
                    Language::Vi => {
                        format!("Quét hoàn tất: tìm thấy {found_count} mục ({duration_ms} ms)")
                    }
                };
                self.set_banner(StatusLevel::Success, msg);
                if !is_dev_profile && std::mem::take(&mut self.pending_clean_safe_after_scan) {
                    self.open_clean_safe_confirm_modal_or_feedback();
                }
            }
            CoreEvent::CleanProgress {
                completed, total, ..
            } => {
                let msg = match self.language {
                    Language::En => format!("Clean {completed}/{total}"),
                    Language::Vi => format!("Đang dọn {completed}/{total}"),
                };
                if self.busy_ops.contains(&BusyOp::SmartCareApply) {
                    self.start_busy(BusyOp::SmartCareApply, Some(msg));
                } else if self.busy_ops.contains(&BusyOp::HygieneProfile) {
                    self.start_busy(BusyOp::HygieneProfile, Some(msg));
                } else {
                    self.start_busy(BusyOp::Clean, Some(msg));
                }
            }
            CoreEvent::CleanCompleted(summary) => {
                self.finish_busy(BusyOp::Clean);
                self.finish_busy(BusyOp::Uninstall);
                self.clear_pending_passwordless_fallback();
                self.clear_pending_cached_elevation_fallback();
                if matches!(summary.mode, DeletionMode::Permanent | DeletionMode::Shred)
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
                        } else if outcome.outcome == "Failed" {
                            let err_msg = outcome
                                .error
                                .clone()
                                .unwrap_or_else(|| "Failed to clean item".to_string());
                            self.push_diagnostic(
                                DiagnosticEntry {
                                    id: 0,
                                    timestamp: Utc::now(),
                                    level: DiagnosticLevel::Error,
                                    source: outcome.item_id.clone(),
                                    message: err_msg,
                                    detail: Some(outcome.path.display().to_string()),
                                    origin: DiagnosticOrigin::Live,
                                },
                                false,
                            );
                        }
                    }
                    if summary.succeeded_count > 0 {
                        self.disk_rescan_needed = true;
                        self.large_files_scanned_root = None;
                        if std::mem::take(&mut self.pending_basket_clean_refresh)
                            || summary
                                .outcomes
                                .iter()
                                .any(|o| o.item_id.starts_with("basket:"))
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
                            && ((self.active_tab == TabId::Tools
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
                        for path in &cleaned_paths {
                            self.collector_basket.remove(path);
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
                let moved_to_trash = summary.mode == DeletionMode::Trash
                    && summary.freed_bytes > 0
                    && summary.succeeded_count > 0;
                if moved_to_trash {
                    self.post_clean_trash_pending_bytes = self
                        .post_clean_trash_pending_bytes
                        .saturating_add(summary.freed_bytes);
                }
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
                let msg = match self.language {
                    Language::En => {
                        if let Some(err) = first_error {
                            format!(
                                "Cleaned {} item(s) — {freed_str} freed{trash_note_en} ({} skipped, {} failed: {err})",
                                summary.succeeded_count,
                                summary.skipped_count,
                                summary.failed_count
                            )
                        } else {
                            format!(
                                "Cleaned {} item(s) — {freed_str} freed{trash_note_en} ({} skipped, {} failed)",
                                summary.succeeded_count,
                                summary.skipped_count,
                                summary.failed_count
                            )
                        }
                    }
                    Language::Vi => {
                        if let Some(err) = first_error {
                            format!(
                                "Đã dọn {} mục — đã giải phóng {freed_str}{trash_note_vi} (bỏ qua {}, lỗi {}: {err})",
                                summary.succeeded_count,
                                summary.skipped_count,
                                summary.failed_count
                            )
                        } else {
                            format!(
                                "Đã dọn {} mục — đã giải phóng {freed_str}{trash_note_vi} (bỏ qua {}, lỗi {})",
                                summary.succeeded_count,
                                summary.skipped_count,
                                summary.failed_count
                            )
                        }
                    }
                };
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
                    let monitor_len = self.filtered_top_processes().len();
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
                if self.active_tab == TabId::Agents {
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
                        },
                        false,
                    );
                }
                let reaped_str = format_pids_label(&report.reaped_pids);
                let skipped_str = format_pids_label(&report.skipped_protected_pids);
                if !report.failed.is_empty() {
                    let msg = match self.language {
                        Language::En => format!(
                            "Reaped PIDs: {reaped_str} ({} failed, protected skipped: {skipped_str})",
                            report.failed.len(),
                        ),
                        Language::Vi => format!(
                            "Đã xử lý PID: {reaped_str} ({} lỗi, giữ an toàn: {skipped_str})",
                            report.failed.len(),
                        ),
                    };
                    self.set_banner_only(StatusLevel::Error, msg.clone());
                    self.push_toast(StatusLevel::Error, "agents", msg);
                } else {
                    let msg = match self.language {
                        Language::En => {
                            format!("Reaped PIDs: {reaped_str} (protected skipped: {skipped_str})")
                        }
                        Language::Vi => {
                            format!("Đã xử lý PID: {reaped_str} (giữ an toàn: {skipped_str})")
                        }
                    };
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
                let msg = match self.language {
                    Language::En => format!("Captured {count} directory snapshots."),
                    Language::Vi => format!("Đã chụp mốc {count} thư mục."),
                };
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
                let msg = match self.language {
                    Language::En => format!("Startup entry {id} -> enabled={enabled}"),
                    Language::Vi => format!(
                        "Mục khởi động {id} -> {}",
                        if enabled { "Đã bật" } else { "Đã tắt" }
                    ),
                };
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
                    let msg = match self.language {
                        Language::En => format!(
                            "{} leftover shell/AI config reference(s) found for {}: {}{extra}",
                            refs.len(),
                            app_identifier,
                            preview.join(", ")
                        ),
                        Language::Vi => format!(
                            "Tìm thấy {} liên kết cấu hình shell/AI còn sót cho {}: {}{extra}",
                            refs.len(),
                            app_identifier,
                            preview.join(", ")
                        ),
                    };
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
                let msg = match self.language {
                    Language::En => format!(
                        "Smart Care ready: {safe_count} Safe items ({safe_bytes}), {skipped} kept untouched"
                    ),
                    Language::Vi => format!(
                        "Smart Care sẵn sàng: {safe_count} mục an toàn ({safe_bytes}), giữ nguyên {skipped} mục"
                    ),
                };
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
                        } else if outcome.outcome == "Failed" {
                            let err_msg = outcome
                                .error
                                .clone()
                                .unwrap_or_else(|| "Failed to clean item".to_string());
                            self.push_diagnostic(
                                DiagnosticEntry {
                                    id: 0,
                                    timestamp: Utc::now(),
                                    level: DiagnosticLevel::Error,
                                    source: outcome.item_id.clone(),
                                    message: err_msg,
                                    detail: Some(outcome.path.display().to_string()),
                                    origin: DiagnosticOrigin::Live,
                                },
                                false,
                            );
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
                let msg = match self.language {
                    Language::En => {
                        if failed > 0 {
                            format!(
                                "Smart Care cleaned {cleaned} items ({freed_str}, {failed} failed){trash_note_en} | Health {pre_score} -> {post_score}"
                            )
                        } else {
                            format!(
                                "Smart Care cleaned {cleaned} items ({freed_str}){trash_note_en} | Health {pre_score} -> {post_score}"
                            )
                        }
                    }
                    Language::Vi => {
                        if failed > 0 {
                            format!(
                                "Smart Care đã dọn {cleaned} mục ({freed_str}, {failed} lỗi){trash_note_vi} | Sức khỏe {pre_score} -> {post_score}"
                            )
                        } else {
                            format!(
                                "Smart Care đã dọn {cleaned} mục ({freed_str}){trash_note_vi} | Sức khỏe {pre_score} -> {post_score}"
                            )
                        }
                    }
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
                        } else if outcome.outcome == "Failed" {
                            let err_msg = outcome
                                .error
                                .clone()
                                .unwrap_or_else(|| "Failed to clean item".to_string());
                            self.push_diagnostic(
                                DiagnosticEntry {
                                    id: 0,
                                    timestamp: Utc::now(),
                                    level: DiagnosticLevel::Error,
                                    source: outcome.item_id.clone(),
                                    message: err_msg,
                                    detail: Some(outcome.path.display().to_string()),
                                    origin: DiagnosticOrigin::Live,
                                },
                                false,
                            );
                        }
                    }
                    if summary.succeeded_count > 0 {
                        self.disk_rescan_needed = true;
                        self.large_files_scanned_root = None;
                        if std::mem::take(&mut self.pending_basket_clean_refresh)
                            || summary
                                .outcomes
                                .iter()
                                .any(|o| o.item_id.starts_with("basket:"))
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
                            && ((self.active_tab == TabId::Tools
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
                let freed_str = format_bytes(summary.freed_bytes);
                let failed = summary.failed_count;
                if !dry_run {
                    self.hygiene_last_runs
                        .insert(profile_name.clone(), Utc::now().to_rfc3339());
                }
                self.last_hygiene_summary = Some((profile_name.clone(), summary));
                let msg = match self.language {
                    Language::En => {
                        if failed > 0 {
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
                        }
                    }
                    Language::Vi => {
                        if failed > 0 {
                            format!(
                                "Hồ sơ '{profile_name}' hoàn tất: {cleaned} mục ({freed_str}, {failed} lỗi)"
                            )
                        } else if dry_run {
                            format!("Hồ sơ '{profile_name}' chạy thử: {cleaned} mục ({freed_str})")
                        } else {
                            format!(
                                "Hồ sơ '{profile_name}' hoàn tất: {cleaned} mục (giải phóng {freed_str})"
                            )
                        }
                    }
                };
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
                self.media_duplicates = Some(report);
                self.mark_dirty_and_clamp_selections();
            }
            CoreEvent::BrokenFilesReady(report) => {
                self.finish_busy(BusyOp::DiskBrokenFiles);
                self.broken_files = Some(report);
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
                self.refresh_dev_sweep_steps();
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
            }
            CoreEvent::UpdateProgress(progress) => {
                let msg = format!(
                    "{} ({:.0}%)",
                    tr(self.language, progress.stage.i18n_key()),
                    progress.overall_fraction() * 100.0
                );
                self.set_banner_only(StatusLevel::Info, msg);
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
                let msg = match self.language {
                    Language::En => format!(
                        "External volume {}: {} item(s), {} ({duration_ms}ms)",
                        root.display(),
                        self.external_volume_items.len(),
                        format_bytes(total_bytes)
                    ),
                    Language::Vi => format!(
                        "Ổ ngoài {}: {} mục, {} ({duration_ms}ms)",
                        root.display(),
                        self.external_volume_items.len(),
                        format_bytes(total_bytes)
                    ),
                };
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
                    if summary.failed_count == 0 {
                        self.post_clean_trash_pending_bytes = 0;
                        self.recovery_trash_items.clear();
                        self.recovery_selected_trash_ids.clear();
                        self.recovery_undo_sessions.clear();
                        self.mark_dirty_and_clamp_selections();
                    }
                }

                let freed_str = format_bytes(summary.bytes_freed);
                let msg = match self.language {
                    Language::En => {
                        if summary.dry_run {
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
                        }
                    }
                    Language::Vi => {
                        if summary.dry_run {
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
                        }
                    }
                };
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
                let label = format!(
                    "{} ({} / {})",
                    tr(self.language, "recovery.status.scanning"),
                    progress.candidates_found,
                    progress.phase
                );
                self.start_busy(BusyOp::RecoveryScan, Some(label));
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
                self.recovery_scan_summary = Some(*summary);
                self.recovery_scan_progress = None;
                self.recovery_selected_candidate_ids.clear();
                if self.recovery_subview == RecoverySubView::Partitions {
                    self.recovery_subview = RecoverySubView::DeepScan;
                }
                self.mark_dirty_and_clamp_selections();
                let count = self.recovery_candidates.len();
                let msg = match self.language {
                    Language::En => format!("Recovery scan finished: {count} candidate(s) found."),
                    Language::Vi => format!("Quét khôi phục hoàn tất: tìm thấy {count} mục."),
                };
                self.set_banner(StatusLevel::Success, msg);
            }
            CoreEvent::DiskImageProgress(progress) => {
                self.start_busy(
                    BusyOp::RecoveryImage,
                    Some(tr(self.language, "recovery.status.imaging").to_string()),
                );
                self.recovery_image_progress = Some(progress);
            }
            CoreEvent::DiskImageCompleted(summary) => {
                self.finish_busy(BusyOp::RecoveryImage);
                let bad = summary.bad_ranges.len();
                self.recovery_image_progress = None;
                self.recovery_image_summary = Some(summary);
                let msg = match self.language {
                    Language::En => format!("Disk image complete ({bad} bad sector range(s))."),
                    Language::Vi => format!("Tạo ảnh đĩa hoàn tất ({bad} vùng sector lỗi)."),
                };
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
                let msg = match self.language {
                    Language::En => format!(
                        "{} {succeeded} item(s) ({failed} failed).",
                        if dry { "Dry-run verified" } else { "Recovered" }
                    ),
                    Language::Vi => format!(
                        "{} {succeeded} mục ({failed} lỗi).",
                        if dry {
                            "Chạy thử hợp lệ"
                        } else {
                            "Đã khôi phục"
                        }
                    ),
                };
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
                self.recovery_selected_candidate_ids.clear();
                self.recovery_candidate_selected = 0;
                self.recovery_preview = None;
                self.recovery_subview = RecoverySubView::DeepScan;
                self.mark_dirty_and_clamp_selections();
                let msg = match self.language {
                    Language::En => format!(
                        "Loaded session {} ({} candidate(s)).",
                        session.id,
                        self.recovery_candidates.len()
                    ),
                    Language::Vi => format!(
                        "Đã nạp phiên {} ({} mục).",
                        session.id,
                        self.recovery_candidates.len()
                    ),
                };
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
                let msg = match self.language {
                    Language::En => {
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
                    }
                    Language::Vi => {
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
                    }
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
                    let msg = match self.language {
                        Language::En => format!("Deleted disk snapshot: {id}"),
                        Language::Vi => format!("Đã xóa ảnh chụp ổ đĩa: {id}"),
                    };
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
                    let message = match self.language {
                        Language::En => format!(
                            "Factory reset `{}`? This moves {} config/cache/state item(s) ({}) to Trash while keeping the app binary:\n{}{extra}",
                            app.name,
                            items.len(),
                            format_bytes(total_bytes),
                            preview.join("\n")
                        ),
                        Language::Vi => format!(
                            "Đặt lại cấu hình `{}`? Thao tác này chuyển {} mục cấu hình/cache ({}) vào Thùng rác và giữ lại ứng dụng:\n{}{extra}",
                            app.name,
                            items.len(),
                            format_bytes(total_bytes),
                            preview.join("\n")
                        ),
                    };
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
                    let message = match self.language {
                        Language::En => format!(
                            "Move {} forced-uninstall remnant(s) ({}) for `{}` to Trash?\n{}{extra}",
                            items.len(),
                            format_bytes(total_bytes),
                            target.display(),
                            preview.join("\n")
                        ),
                        Language::Vi => format!(
                            "Chuyển {} mục dữ liệu thừa gỡ cưỡng bức ({}) của `{}` vào Thùng rác?\n{}{extra}",
                            items.len(),
                            format_bytes(total_bytes),
                            target.display(),
                            preview.join("\n")
                        ),
                    };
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
                    let message = match self.language {
                        Language::En => format!(
                            "Move {} Sentinel leftover file(s) ({}) to Trash?\n{}{extra}",
                            items.len(),
                            format_bytes(total_bytes),
                            preview.join("\n")
                        ),
                        Language::Vi => format!(
                            "Chuyển {} tệp còn sót do Sentinel phát hiện ({}) vào Thùng rác?\n{}{extra}",
                            items.len(),
                            format_bytes(total_bytes),
                            preview.join("\n")
                        ),
                    };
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
                    match self.language {
                        Language::En => {
                            format!("Cleanup plan SHA-256 verification failed ({short_sha})")
                        }
                        Language::Vi => {
                            format!("Xác minh SHA-256 kế hoạch dọn thất bại ({short_sha})")
                        }
                    }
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
            CoreEvent::GitReposOptimized(_) => {
                self.finish_busy(BusyOp::GitHygiene);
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
                let msg = match self.language {
                    Language::En => {
                        format!("Metadata scrub: {scrubbed} file(s), {chunks} chunk(s) removed")
                    }
                    Language::Vi => {
                        format!("Xóa siêu dữ liệu: {scrubbed} tệp, đã gỡ {chunks} khối")
                    }
                };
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
                let msg = match self.language {
                    Language::En => format!(
                        "{}: {} succeeded, {} failed, {} skipped",
                        tr(self.language, "upgrade.title"),
                        res.succeeded,
                        res.failed,
                        res.skipped
                    ),
                    Language::Vi => format!(
                        "{}: {} thành công, {} lỗi, {} bỏ qua",
                        tr(self.language, "upgrade.title"),
                        res.succeeded,
                        res.failed,
                        res.skipped
                    ),
                };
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
                let phase_lbl = match prog.phase {
                    DdrescuePhase::Copy => tr(self.language, "recovery.ddrescue.phase_copy"),
                    DdrescuePhase::Trim => tr(self.language, "recovery.ddrescue.phase_trim"),
                    DdrescuePhase::Scrape => tr(self.language, "recovery.ddrescue.phase_scrape"),
                    DdrescuePhase::Retry => tr(self.language, "recovery.ddrescue.phase_retry"),
                    DdrescuePhase::Finished => tr(self.language, "recovery.ddrescue.title"),
                };
                self.start_busy(BusyOp::RecoveryDdrescue, Some(phase_lbl.to_string()));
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
                let msg = format!(
                    "{}: {} ({}v/{}a, {:.1}s, {})",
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
            CoreEvent::ActiveCleanBlockers(_) | CoreEvent::QuitBlockingProcessesCompleted(_) => {}
            CoreEvent::Error(msg) => {
                self.clear_busy();
                self.clear_pending_passwordless_fallback();
                self.clear_pending_elevation_auth();
                self.update_force_after_check = false;
                self.sentinel_toggle_pending = false;
                self.auto_start_toggle_pending = false;
                self.recovery_pending_export = false;
                self.recovery_scan_progress = None;
                self.recovery_image_progress = None;
                self.handle_elevation_submit_error(&msg);
                if broomie_core::is_daemon_busy_error_message(&msg) {
                    self.open_force_update_confirm_from_error(&msg);
                    self.set_banner(
                        StatusLevel::Warning,
                        tr(self.language, "update.daemon_busy_redirect"),
                    );
                    return;
                }
                let is_smart_gate = (msg.contains("allow_failing_drive")
                    || msg.contains("FailingDriveBlocked")
                    || msg.contains("failing drive"))
                    && (msg.contains("S.M.A.R.T.")
                        || msg.contains("CreateDiskImage")
                        || msg.contains("disk image"));
                if is_smart_gate {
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
                    self.recovery_blocked_drive_reason = Some((source_path.clone(), msg.clone()));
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
                self.record_core_error(msg);
            }
        }
        self.maybe_flush_pending_update_popup();
    }
}
