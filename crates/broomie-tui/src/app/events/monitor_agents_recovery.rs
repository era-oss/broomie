use std::collections::HashSet;
use std::path::PathBuf;

use broomie_core::monitor::SmartHealthGrade;
use broomie_core::recovery::DdrescuePhase;
use broomie_core::storage::VaultEntryRecord;
use broomie_core::{
    BreadcrumbKind, CoreEvent, DiagnosticEntry, DiagnosticLevel, DiagnosticOrigin,
    QuitProcessTarget, record_breadcrumb,
};
use chrono::Utc;

use crate::components::widgets::{format_bytes_for, format_pids_label};
use crate::i18n::{tr, tr_fmt, tr_plural_fmt};

use crate::app::state::{
    AppState, BusyOp, ConfirmAction, ConfirmModal, MONITOR_HISTORY_CAP, PROCESS_DETAIL_HISTORY_CAP,
    ProcessViewMode, RecoverySubView, StatusLevel, TabId, clamp_index, push_bounded,
    sync_agent_tree_open_state,
};

impl AppState {
    pub(super) fn apply_monitor_agents_recovery_event(&mut self, event: CoreEvent) {
        match event {
            CoreEvent::ResourceTick(snap) => {
                push_bounded(
                    &mut self.cpu_history,
                    snap.cpu_total_percent.round().max(0.0) as u64,
                    MONITOR_HISTORY_CAP,
                );
                let mem_pct = if snap.mem_total_bytes > 0 {
                    ((snap.mem_used_bytes as f64 / snap.mem_total_bytes as f64) * 100.0).round()
                        as u64
                } else {
                    0
                };
                push_bounded(&mut self.mem_history, mem_pct.min(100), MONITOR_HISTORY_CAP);
                push_bounded(
                    &mut self.net_rx_history,
                    (snap.net_rx_bytes_per_sec / 1024.0).round().max(0.0) as u64,
                    MONITOR_HISTORY_CAP,
                );
                push_bounded(
                    &mut self.net_tx_history,
                    (snap.net_tx_bytes_per_sec / 1024.0).round().max(0.0) as u64,
                    MONITOR_HISTORY_CAP,
                );
                let disk_r_kib: f64 = snap
                    .disks
                    .iter()
                    .map(|d| d.read_bytes_per_sec / 1024.0)
                    .sum();
                let disk_w_kib: f64 = snap
                    .disks
                    .iter()
                    .map(|d| d.write_bytes_per_sec / 1024.0)
                    .sum();
                push_bounded(
                    &mut self.disk_read_history,
                    disk_r_kib.round().max(0.0) as u64,
                    MONITOR_HISTORY_CAP,
                );
                push_bounded(
                    &mut self.disk_write_history,
                    disk_w_kib.round().max(0.0) as u64,
                    MONITOR_HISTORY_CAP,
                );
                push_bounded(
                    &mut self.gpu_history,
                    snap.gpu_usage_percent
                        .unwrap_or(0.0)
                        .round()
                        .clamp(0.0, 100.0) as u64,
                    MONITOR_HISTORY_CAP,
                );
                push_bounded(
                    &mut self.cpu_temp_history,
                    snap.cpu_temp_celsius.unwrap_or(0.0).round().max(0.0) as u64,
                    MONITOR_HISTORY_CAP,
                );
                push_bounded(
                    &mut self.gpu_temp_history,
                    snap.gpu_temp_celsius.unwrap_or(0.0).round().max(0.0) as u64,
                    MONITOR_HISTORY_CAP,
                );
                if let Some(sel_pid) = self.selected_process_pid
                    && let Some(p) = snap.top_processes.iter().find(|p| p.pid == sel_pid)
                {
                    push_bounded(
                        &mut self.selected_process_cpu_history,
                        p.cpu_percent.round().max(0.0) as u64,
                        PROCESS_DETAIL_HISTORY_CAP,
                    );
                    push_bounded(
                        &mut self.selected_process_ram_history,
                        (p.mem_bytes / (1024 * 1024)).max(1),
                        PROCESS_DETAIL_HISTORY_CAP,
                    );
                }
                self.resources = Some(*snap);
                if self.active_tab == TabId::Monitor {
                    let monitor_len = if self.monitor_app_groups_mode
                        || self.process_view_mode == ProcessViewMode::GroupedApps
                    {
                        self.filtered_aggregated_apps().len()
                    } else if self.process_view_mode == ProcessViewMode::Tree {
                        self.process_tree_rows().len()
                    } else {
                        self.filtered_top_processes().len()
                    };
                    self.monitor_selected = clamp_index(self.monitor_selected, monitor_len);
                } else {
                    self.mark_tab_selection_dirty(TabId::Monitor);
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
                    self.mark_tab_selection_dirty(TabId::Agents);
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
                    let msg = tr_fmt(
                        self.language,
                        "tui_m.reaped_pids_failed_skipped",
                        &[
                            ("reaped", &reaped_str),
                            ("failed", &report.failed.len().to_string()),
                            ("skipped", &skipped_str),
                        ],
                    );
                    self.set_banner_only(StatusLevel::Error, msg.clone());
                    self.push_toast(StatusLevel::Error, "agents", msg);
                } else {
                    let msg = tr_fmt(
                        self.language,
                        "tui.event.reaped_pids_protected_skipped",
                        &[("reaped_str", &reaped_str), ("skipped_str", &skipped_str)],
                    );
                    self.set_banner_only(StatusLevel::Success, msg.clone());
                    self.push_toast(StatusLevel::Success, "agents", msg);
                }
                self.last_reap_report = Some(report);
            }
            CoreEvent::JunkSnapshotSaved { count } => {
                self.finish_busy(BusyOp::Snapshot);
                let msg = tr_plural_fmt(self.language, "tui_p.captured_dir_snapshots", count, &[]);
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
            CoreEvent::HardwareHealthReady(snapshot) => {
                self.hardware_health = Some(snapshot);
            }
            CoreEvent::ProcessNetworkReady(summaries) => {
                self.process_network = summaries;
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
            CoreEvent::SentinelEventAcknowledged { id } => {
                if let Some(ev) = self.sentinel_events.iter_mut().find(|e| e.id == Some(id)) {
                    ev.acknowledged = true;
                }
            }
            CoreEvent::TrashUndoReady {
                sessions,
                items,
                permission_notices,
            } => {
                self.finish_busy(BusyOp::RecoveryTrash);
                self.recovery_trash_scanned = true;
                self.trash_reload_needed = false;
                self.empty_trash_confirm.scanning = false;
                let valid_ids: HashSet<&str> = items.iter().map(|i| i.id.as_str()).collect();
                self.recovery_selected_trash_ids
                    .retain(|id| valid_ids.contains(id.as_str()));
                self.recovery_undo_sessions = sessions;
                self.recovery_trash_items = items;
                self.recovery_trash_permission_notices = permission_notices;
                if self.recovery_trash_items.is_empty()
                    && self.recovery_trash_permission_notices.is_empty()
                {
                    self.post_clean_trash_pending_bytes = 0;
                }
                if self
                    .confirm_modal
                    .as_ref()
                    .is_some_and(|m| m.action == ConfirmAction::RecoveryEmptyTrash)
                {
                    let dry_run = self.empty_trash_confirm.dry_run;
                    if !dry_run
                        && self.recovery_trash_items.is_empty()
                        && self.recovery_trash_permission_notices.is_empty()
                        && self.post_clean_trash_pending_bytes == 0
                    {
                        self.confirm_modal = None;
                        let msg = tr(self.language, "tui_m.os_trash_already_empty").to_string();
                        self.set_banner_only(StatusLevel::Info, msg.clone());
                        self.push_toast(StatusLevel::Info, "recovery", msg);
                    } else {
                        let (title, message) = self.build_empty_trash_modal_text(false, dry_run);
                        if let Some(modal) = &mut self.confirm_modal {
                            modal.title = title;
                            modal.message = message;
                        }
                    }
                }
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

                let freed_str = format_bytes_for(self.language, summary.bytes_freed);
                let msg = if summary.dry_run {
                    tr_plural_fmt(
                        self.language,
                        "tui_p.dryrun_trash_empty_items",
                        summary.items_removed,
                        &[("freed", &freed_str)],
                    )
                } else if summary.failed_count > 0 {
                    let err_detail = summary
                        .errors
                        .first()
                        .map(|e| format!(": {}", e.error))
                        .unwrap_or_default();
                    tr_plural_fmt(
                        self.language,
                        "tui_p.emptied_trash_failed",
                        summary.items_removed,
                        &[
                            ("freed", &freed_str),
                            ("failed", &summary.failed_count.to_string()),
                            ("err_detail", &err_detail),
                        ],
                    )
                } else if summary.items_removed == 0 {
                    tr(self.language, "tui_m.os_trash_already_empty").to_string()
                } else {
                    tr_plural_fmt(
                        self.language,
                        "tui_p.emptied_trash_done",
                        summary.items_removed,
                        &[("freed", &freed_str)],
                    )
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
                let done_s = format_bytes_for(self.language, progress.bytes_scanned);
                let total_s = format_bytes_for(self.language, progress.total_bytes);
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
                let msg = tr_plural_fmt(self.language, "tui_p.recovery_scan_finished", count, &[]);
                self.set_banner(StatusLevel::Success, msg);
            }
            CoreEvent::DiskImageProgress(progress) => {
                let done_s = format_bytes_for(self.language, progress.bytes_done);
                let total_s = format_bytes_for(self.language, progress.total_bytes);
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
                let msg = tr_plural_fmt(self.language, "tui_p.disk_image_bad_sectors", bad, &[]);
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
                let msg = if dry {
                    tr_plural_fmt(
                        self.language,
                        "tui_p.recovery_export_dryrun_summary",
                        succeeded,
                        &[("failed", &failed.to_string())],
                    )
                } else {
                    tr_plural_fmt(
                        self.language,
                        "tui_p.recovery_export_done_summary",
                        succeeded,
                        &[("failed", &failed.to_string())],
                    )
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
                let msg = tr_plural_fmt(
                    self.language,
                    "tui_p.loaded_session_candidates",
                    self.recovery_candidates.len(),
                    &[("id", &session.id)],
                );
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
                    let size_str = format_bytes_for(self.language, total_bytes);
                    let message = tr_plural_fmt(
                        self.language,
                        "tui_p.move_sentinel_leftover_files",
                        items.len(),
                        &[
                            ("size", &size_str),
                            ("preview", &preview_joined),
                            ("extra", &extra),
                        ],
                    );
                    self.confirm_modal = Some(ConfirmModal {
                        title: tr(self.language, "apps.sentinel_clean_leftovers").to_string(),
                        message,
                        action: ConfirmAction::CleanSentinelLeftovers { event_id, items },
                    });
                }
            }
            CoreEvent::PredictiveSmartReady { reports, trends } => {
                self.predictive_smart_reports = reports;
                self.predictive_smart_trends = trends;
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
                let rescued_s = format_bytes_for(self.language, prog.bytes_rescued);
                let total_s = format_bytes_for(self.language, prog.total_bytes);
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
                let msg = tr_fmt(
                    self.language,
                    "tui_m.ddrescue_completed_banner",
                    &[
                        ("title", tr(self.language, "recovery.ddrescue.title")),
                        (
                            "rescued",
                            &format_bytes_for(self.language, summary.bytes_rescued),
                        ),
                        ("bad", &format_bytes_for(self.language, summary.bytes_bad)),
                        ("mapfile", &summary.mapfile_path.display().to_string()),
                    ],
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
                let parts = tr_plural_fmt(self.language, "tui_p.count_partitions", count, &[]);
                let msg = tr_fmt(
                    self.language,
                    "tui_m.lost_partitions_found_banner",
                    &[
                        ("title", tr(self.language, "recovery.partitions.title")),
                        ("parts", &parts),
                        (
                            "guard",
                            tr(self.language, "recovery.partitions.read_only_guard"),
                        ),
                    ],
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
                    format_bytes_for(self.language, outcome.entry.size_bytes)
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
                    format_bytes_for(self.language, outcome.bytes_written)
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
                    format_bytes_for(self.language, summary.freed_bytes)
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
                    format_bytes_for(self.language, report.bytes_written)
                );
                self.last_mp4_repair = Some(*report);
                self.set_banner(StatusLevel::Success, msg);
            }
            CoreEvent::AgentUsageReady(report) => {
                self.finish_busy(BusyOp::AgentUsage);
                let files = report.files_scanned;
                let usd = format!("{:.4}", report.totals.estimated_usd);
                self.agent_usage = Some(*report);
                self.mark_dirty_and_clamp_selections();
                let msg = tr_plural_fmt(
                    self.language,
                    "tui_p.agent_usage_updated",
                    files,
                    &[("usd", &usd)],
                );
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
                let servers_lbl = tr_plural_fmt(self.language, "tui_p.count_servers", servers, &[]);
                let findings_lbl =
                    tr_plural_fmt(self.language, "tui_p.count_findings", findings, &[]);
                let msg = tr_fmt(
                    self.language,
                    "tui_m.mcp_sec_audit_done",
                    &[("servers", &servers_lbl), ("findings", &findings_lbl)],
                );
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
                let msg = tr_plural_fmt(self.language, "tui_p.mcp_firewall_sampled", alerts, &[]);
                self.set_banner(level, msg);
            }
            CoreEvent::AgentFlightSessionsReady(sessions) => {
                self.finish_busy(BusyOp::FlightSessions);
                let count = sessions.len();
                self.flight_sessions = sessions;
                self.mark_dirty_and_clamp_selections();
                let msg = tr_plural_fmt(self.language, "tui_p.loaded_flight_sessions", count, &[]);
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
                let msg = tr_plural_fmt(
                    self.language,
                    "tui_p.flight_rewind_done",
                    rep.restored_count,
                    &[("id", &rep.session_id)],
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
                let msg = tr_plural_fmt(
                    self.language,
                    "tui_p.worktree_dedupe_done",
                    rep.files_deduplicated,
                    &[(
                        "bytes",
                        &format_bytes_for(self.language, rep.total_reclaimed_bytes),
                    )],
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
                let freed = format_bytes_for(self.language, summary.freed_bytes);
                let count = summary.succeeded_count;
                self.cleaner_scanned = false;
                let msg = tr_plural_fmt(
                    self.language,
                    "tui_p.applied_signed_proposal",
                    count,
                    &[("freed", &freed)],
                );
                self.set_banner(StatusLevel::Success, msg);
            }
            CoreEvent::CausalForensicsReady(graph) => {
                self.finish_busy(BusyOp::CausalForensics);
                let spikes = graph.spikes.len();
                let nodes = graph.nodes.len();
                self.causal_forensics = Some(*graph);
                self.mark_dirty_and_clamp_selections();
                let nodes_lbl = tr_plural_fmt(self.language, "tui_p.count_nodes", nodes, &[]);
                let spikes_lbl = tr_plural_fmt(self.language, "tui_p.count_spikes", spikes, &[]);
                let msg = tr_fmt(
                    self.language,
                    "tui_m.causal_forensics_graph_done",
                    &[("nodes", &nodes_lbl), ("spikes", &spikes_lbl)],
                );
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
                    .unwrap_or_else(|| {
                        (
                            "0".to_string(),
                            tr(self.language, "tui_m.locks_unknown_proc").to_string(),
                        )
                    });
                let title = if count <= 1 {
                    tr_fmt(self.language, "locks.modal_title", &[("pid", &first_pid)])
                } else {
                    tr_plural_fmt(self.language, "tui_p.locks_modal_title_multi", count, &[])
                };
                let holders_lbl = tr_plural_fmt(self.language, "tui_p.locks_holders", count, &[]);
                let targets_lbl = tr_plural_fmt(
                    self.language,
                    "tui_p.locks_target_paths",
                    lock_report.holders.len().max(1),
                    &[],
                );
                let message = tr_fmt(
                    self.language,
                    "tui_m.locks_modal_body_split",
                    &[
                        ("op", &failed_operation),
                        ("name", &first_name),
                        ("pid", &first_pid),
                        ("holders", &holders_lbl),
                        ("targets", &targets_lbl),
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
                            &[("bytes", &format_bytes_for(self.language, bytes))],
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
            CoreEvent::AppSleepRestoreAllReady(report) => {
                self.finish_busy(BusyOp::AppSleep);
                for rec in &report.restored_apps {
                    if let Some(slot) = self
                        .app_sleep_states
                        .iter_mut()
                        .find(|s| s.app_id == rec.app_id)
                    {
                        *slot = rec.clone();
                    }
                }
                let msg = format!(
                    "{}: {} apps · {} units",
                    tr(self.language, "sleep.restore_all_btn"),
                    report.restored_apps.len(),
                    report.restored_units.len()
                );
                self.set_banner(StatusLevel::Success, msg);
                self.mark_dirty_and_clamp_selections();
            }
            CoreEvent::ProBalancePassReady(report) => {
                self.finish_busy(BusyOp::ProBalance);
                let applied_count = report.outcomes.iter().filter(|o| o.applied).count();
                let msg = if report.enabled {
                    tr_plural_fmt(
                        self.language,
                        "tui_p.probalance_status_active",
                        applied_count,
                        &[],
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
                        (
                            "rx",
                            &format_bytes_for(self.language, report.total_rx_bytes),
                        ),
                        (
                            "tx",
                            &format_bytes_for(self.language, report.total_tx_bytes),
                        ),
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
            CoreEvent::NetworkContextReady(ctx) => {
                self.network_context = Some(ctx);
                self.mark_selection_dirty();
            }
            CoreEvent::SleepBlockersReady(blockers) => {
                self.sleep_blockers = blockers;
                self.sleep_blockers_loaded = true;
                self.mark_selection_dirty();
            }
            CoreEvent::SocketInspectionReady(snap) => {
                self.socket_inspection = Some(snap);
                self.mark_dirty_and_clamp_selections();
            }
            CoreEvent::BootProfileDeltasReady(deltas) => {
                self.boot_profile_deltas = deltas;
                self.mark_selection_dirty();
            }
            CoreEvent::BootProfileCsvExported {
                path,
                bytes_written,
            } => {
                self.finish_busy(BusyOp::ExportBootProfileCsv);
                let size_str = format_bytes_for(self.language, bytes_written);
                let path_str = path.display().to_string();
                let msg = tr_fmt(
                    self.language,
                    "telemetry.boot.csv_exported",
                    &[("size", &size_str), ("path", &path_str)],
                );
                self.set_banner(StatusLevel::Success, msg);
            }
            CoreEvent::AutomationEventRecorded(ev) => {
                let is_dup = self.automation_timeline.iter().any(|existing| {
                    existing.kind == ev.kind
                        && existing.title == ev.title
                        && (existing.timestamp - ev.timestamp).num_seconds().abs() <= 2
                });
                if !is_dup {
                    while self.automation_timeline.len()
                        >= broomie_core::MAX_AUTOMATION_TIMELINE_LEN
                    {
                        self.automation_timeline.pop_front();
                    }
                    self.automation_timeline.push_back(ev);
                }
                self.mark_selection_dirty();
            }
            CoreEvent::OtlpPushCompleted(report) => {
                self.finish_busy(BusyOp::PushOtlpMetrics);
                let level = if report.succeeded {
                    StatusLevel::Success
                } else {
                    StatusLevel::Warning
                };
                self.set_banner(level, report.message.clone());
                self.otlp_last_push = Some(report);
                self.mark_selection_dirty();
            }
            CoreEvent::AlertSinksTested { results, tested_at } => {
                self.finish_busy(BusyOp::TestAlertSinks);
                let ok_count = results.iter().filter(|r| r.succeeded).count();
                let msg = tr_fmt(
                    self.language,
                    "alert_sinks.tested_status",
                    &[
                        ("ok", &ok_count.to_string()),
                        ("total", &results.len().to_string()),
                    ],
                );
                let level = if !results.is_empty() && ok_count == results.len() {
                    StatusLevel::Success
                } else {
                    StatusLevel::Warning
                };
                self.alert_sink_tests = Some((results, tested_at));
                self.set_banner(level, msg);
                self.mark_selection_dirty();
            }
            CoreEvent::NetworkPcapExported {
                out_path,
                packet_count,
                bytes_written,
            } => {
                self.finish_busy(BusyOp::NetworkPcap);
                let msg = tr_plural_fmt(
                    self.language,
                    "tui_p.pcap_exported_status",
                    packet_count,
                    &[
                        ("bytes", &format_bytes_for(self.language, bytes_written)),
                        ("path", &out_path.display().to_string()),
                    ],
                );
                self.last_pcap_export = Some((out_path, packet_count, bytes_written));
                self.set_banner(StatusLevel::Success, msg);
            }
            CoreEvent::NetworkPcapInspected(report) => {
                self.finish_busy(BusyOp::NetworkPcap);
                let msg = tr_plural_fmt(
                    self.language,
                    "tui_p.pcap_inspected_status",
                    report.packet_count,
                    &[("path", &report.magic)],
                );
                self.last_pcap_inspect = Some(*report);
                self.set_banner(StatusLevel::Info, msg);
            }
            CoreEvent::EntityExplained(expl) => {
                self.finish_busy(BusyOp::ExplainEntity);
                let key = (expl.kind, expl.identifier.to_ascii_lowercase());
                self.insert_explainer_cache(key, (*expl).clone());
                let title = expl.title.clone();
                self.last_explanation = Some(*expl);
                self.set_banner(StatusLevel::Info, title);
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
                let ranges_lbl =
                    tr_plural_fmt(self.language, "tui_p.count_ranges", range_count, &[]);
                let msg = tr_fmt(
                    self.language,
                    "tui_m.ddrescue_domain_map_banner",
                    &[
                        ("label", tr(self.language, "ddrescue.domain_map_path")),
                        ("path", &output_mapfile_path.display().to_string()),
                        ("ranges", &ranges_lbl),
                        ("domain", &format_bytes_for(self.language, domain_bytes)),
                        ("total", &format_bytes_for(self.language, total_bytes)),
                    ],
                );
                self.ddrescue_domain_mapfile_path = Some(output_mapfile_path.clone());
                self.ddrescue_use_domain_map = true;
                self.ddrescue_domain_map_summary =
                    Some((output_mapfile_path, range_count, domain_bytes, total_bytes));
                self.set_banner(StatusLevel::Success, msg);
            }
            CoreEvent::DdrescueFillModeCompleted(report) => {
                self.finish_busy(BusyOp::RecoveryDdrescueFill);
                let msg = tr_plural_fmt(
                    self.language,
                    "tui_p.ddrescue_fill_mode_done",
                    report.bad_ranges_filled,
                    &[],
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
                let msg = tr_plural_fmt(
                    self.language,
                    "tui_p.forensics_keyword_hits",
                    report.hits.len(),
                    &[(
                        "bytes",
                        &format_bytes_for(self.language, report.bytes_searched),
                    )],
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
                let msg =
                    tr_plural_fmt(self.language, "tui_p.carver_rules_custom_count", count, &[]);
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
                    format_bytes_for(self.language, plan.total_bytes),
                );
                self.evacuation_plan = Some(*plan);
                self.set_banner(StatusLevel::Warning, msg);
            }
            CoreEvent::EmergencyEvacuationCompleted(summary) => {
                self.finish_busy(BusyOp::EmergencyEvacuationRun);
                let dest_str = summary.dest_dir.display().to_string();
                let bytes_str = format_bytes_for(self.language, summary.bytes_copied);
                let msg = tr_plural_fmt(
                    self.language,
                    "tui_p.evac_done",
                    summary.files_copied,
                    &[("bytes", &bytes_str), ("dest", &dest_str)],
                );
                self.evacuation_summary = Some(*summary);
                self.set_banner(StatusLevel::Success, msg);
            }
            CoreEvent::AcrVideoStitchCompleted(report) => {
                self.finish_busy(BusyOp::AcrVideoStitch);
                let gops = tr_plural_fmt(
                    self.language,
                    "tui_p.acr_gop_clusters",
                    report.gop_clusters_linked,
                    &[],
                );
                let streams = tr_plural_fmt(
                    self.language,
                    "tui_p.acr_output_files",
                    report.output_files.len(),
                    &[],
                );
                let msg = tr_fmt(
                    self.language,
                    "tui_m.acr_gops_stitched_join",
                    &[("gops", &gops), ("streams", &streams)],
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
                self.bump_disk_tree_version();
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
            CoreEvent::EcmpTracerouteReady(report) => {
                self.finish_busy(BusyOp::EcmpTraceroute);
                let msg = if report.ecmp_detected {
                    tr_plural_fmt(
                        self.language,
                        "tui_p.ecmp_divergent_paths",
                        report.distinct_path_count,
                        &[],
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
                    let msg =
                        tr_plural_fmt(self.language, "tui_p.nsrl_skipped_count", skipped, &[]);
                    self.set_banner(StatusLevel::Info, msg);
                }
            }
            other => {
                let _ = other;
            }
        }
    }
}
