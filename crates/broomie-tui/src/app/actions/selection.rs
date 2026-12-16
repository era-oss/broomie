use std::collections::HashSet;
use std::path::PathBuf;

use broomie_core::cleaners::dev::docker::{
    DockerRiskTier, conflicting_prune_ids_for, docker_risk_tier,
};
use broomie_core::cleaners::{
    CleanItem, CleanMethod, CleanerCategory, ProjectActivityStatus, RiskLevel,
    agent_storage_to_clean_items,
};
use broomie_core::{CoreCommand, SafetyGuard, ScanProfile};

use crate::action::Action;
use crate::i18n::{tr, tr_args, tr_fmt, tr_plural_fmt};

use crate::app::state::{
    AgentStorageAgeFilter, AgentsSubView, AppState, BusyOp, CleanerSubView, ConfirmAction,
    DevSubView, DiskSubView, DupeListRow, FocusPane, GitHygieneRow, MediaDupeListRow,
    MonitorSubView, RadarSubView, RecoverySubView, SpaceLensViewMode, StatusLevel, TabId,
    ToolsSubView, TuiEffect, clamp_index, find_relative_breadcrumb,
};

use super::ActionDispatch;
use super::recovery::collect_virtual_tree_dir_candidate_ids;

impl AppState {
    pub(super) fn apply_selection_action(&mut self, action: Action) -> ActionDispatch {
        let mut effects = Vec::new();
        match action {
            Action::EnterItem => {
                effects.extend(self.enter_current_item());
            }
            Action::ToggleSelect => {
                effects.extend(self.toggle_current_selection());
            }
            Action::SelectSafe => {
                if self.active_tab == TabId::Optimize
                    && self.tools_subview == ToolsSubView::Optimize
                {
                    effects.extend(self.request_apply_selected_optimization());
                } else {
                    self.select_safe_items();
                }
            }
            Action::SelectAllDockerSafeModerate => {
                self.select_all_docker_safe_moderate();
            }
            Action::SelectFilteredAgentStorage => {
                self.select_filtered_agent_storage();
            }
            other => return ActionDispatch::Unhandled(other),
        }
        ActionDispatch::Handled(effects)
    }

    pub(super) fn enter_current_item(&mut self) -> Vec<TuiEffect> {
        match self.active_tab {
            TabId::Dashboard => {
                let scan_label = tr(self.language, "status.scanning").to_string();
                match self.dashboard_action_selected {
                    0 => self.request_smart_care_run_safe_fixes(),
                    1 => {
                        if self.guard_scan_not_active(BusyOp::CleanerScan, Some("scan.cleaners")) {
                            self.start_busy(BusyOp::CleanerScan, Some(scan_label));
                            vec![TuiEffect::DispatchCore(CoreCommand::ScanCleaners {
                                profile: ScanProfile::Quick,
                                filter: None,
                                idle_days_override: None,
                                include_recent_projects: true,
                                sweep_days: None,
                            })]
                        } else {
                            Vec::new()
                        }
                    }
                    2 => {
                        if self.guard_scan_not_active(BusyOp::CleanerScan, Some("scan.dev_caches"))
                        {
                            self.start_busy(BusyOp::CleanerScan, Some(scan_label));
                            vec![TuiEffect::DispatchCore(CoreCommand::ScanCleaners {
                                profile: ScanProfile::Dev,
                                filter: None,
                                idle_days_override: None,
                                include_recent_projects: true,
                                sweep_days: None,
                            })]
                        } else {
                            Vec::new()
                        }
                    }
                    3 => {
                        self.switch_to_disk_tree_for_analysis();
                        self.trigger_tab_scan()
                    }
                    4 => {
                        self.active_tab = TabId::Agents;
                        self.agents_subview = AgentsSubView::Agents;
                        self.focus_pane = FocusPane::Master;
                        self.inspector_scroll = 0;
                        self.inspector_max_scroll = None;
                        self.mark_active_tab_dirty_and_clamp();
                        self.trigger_tab_scan()
                    }
                    _ => Vec::new(),
                }
            }
            TabId::Disk if self.disk_subview == DiskSubView::Tree => {
                if self.disk_view_mode == SpaceLensViewMode::FlatFiles {
                    return Vec::new();
                }
                let mut drilled = false;
                if self.disk_bar_mode {
                    let has_parent = !self.disk_breadcrumb.is_empty();
                    let parent_offset = usize::from(has_parent);
                    let rows = self.disk_nested_bar_rows(12);
                    let total_len = rows.len() + parent_offset;
                    let idx = clamp_index(self.disk_selected, total_len);
                    if has_parent && idx == 0 {
                        self.pop_disk_breadcrumb_rehighlighting_child();
                    } else if let Some(row) = rows.get(idx.saturating_sub(parent_offset)) {
                        if row.depth == 0 {
                            if !self.disk_breadcrumb.is_empty() {
                                self.pop_disk_breadcrumb_rehighlighting_child();
                            }
                        } else if row.is_dir {
                            let target_path = row.path.clone();
                            let mut trail = Vec::new();
                            if let Some(cur) = self.current_disk_node()
                                && find_relative_breadcrumb(cur, &target_path, &mut trail)
                            {
                                self.disk_breadcrumb.extend(trail);
                                self.disk_selected = 0;
                                drilled = true;
                            }
                        }
                    }
                } else {
                    let has_parent = !self.disk_breadcrumb.is_empty();
                    let children = self.filtered_disk_children();
                    let total_len = if has_parent {
                        children.len() + 1
                    } else {
                        children.len()
                    };
                    let idx = clamp_index(self.disk_selected, total_len);
                    if has_parent && idx == 0 {
                        self.pop_disk_breadcrumb_rehighlighting_child();
                    } else {
                        let child_idx = if has_parent { idx - 1 } else { idx };
                        if let Some(child) = children.get(child_idx)
                            && child.is_dir
                        {
                            let name = child.name.clone();
                            self.disk_breadcrumb.push(name);
                            self.disk_selected = 0;
                            drilled = true;
                        }
                    }
                }
                if drilled && let Some(scan_path) = self.active_disk_node_needs_drill_scan() {
                    if !self.guard_scan_not_active(BusyOp::DiskTree, Some("scan.disk_tree")) {
                        return Vec::new();
                    }
                    self.disk_drill_scanning_path = Some(scan_path.clone());
                    self.start_busy(
                        BusyOp::DiskTree,
                        Some(format!("{}...", scan_path.display())),
                    );
                    return vec![TuiEffect::DispatchCore(CoreCommand::ScanDisk {
                        root: scan_path,
                        max_depth: Some(3),
                    })];
                }
                Vec::new()
            }
            TabId::Disk
                if self.disk_subview == DiskSubView::Duplicates
                    && self.focus_pane == FocusPane::Master =>
            {
                if self.media_dupe_mode {
                    let rows = self.flattened_media_dupe_rows();
                    let idx = clamp_index(self.media_cursor, rows.len());
                    if let Some(MediaDupeListRow::GroupHeader { group_key, .. }) = rows.get(idx) {
                        if !self.collapsed_media_groups.remove(group_key) {
                            self.collapsed_media_groups.insert(group_key.clone());
                        }
                        self.mark_dirty_and_clamp_selections();
                    }
                } else {
                    let rows = self.flattened_dupe_rows();
                    let idx = clamp_index(self.disk_selected, rows.len());
                    if let Some(DupeListRow::GroupHeader { hash_hex, .. }) = rows.get(idx) {
                        if !self.expanded_dupe_groups.remove(hash_hex) {
                            self.expanded_dupe_groups.insert(hash_hex.clone());
                        }
                        self.mark_dirty_and_clamp_selections();
                    }
                }
                Vec::new()
            }
            TabId::Disk if self.disk_subview == DiskSubView::Insights => {
                self.activate_focused_hidden_insight()
            }
            TabId::DevCaches if self.dev_subview == DevSubView::AiModels => {
                self.request_dedupe_ai_models_reflink()
            }
            TabId::Optimize if self.tools_subview == ToolsSubView::Secrets => {
                self.request_fix_ssh_key_permissions();
                Vec::new()
            }
            TabId::Optimize if self.tools_subview == ToolsSubView::Privacy => {
                self.request_scrub_file_metadata();
                Vec::new()
            }
            TabId::Settings => self.activate_selected_setting(),
            TabId::Disk if self.disk_subview == DiskSubView::Basket => {
                let items = self.collector_basket.items();
                let idx = clamp_index(self.disk_basket_selected, items.len());
                if let Some(path) = items.get(idx).map(|i| i.path.clone())
                    && self.collector_basket.remove(&path)
                {
                    let len = self.collector_basket.len();
                    self.disk_basket_selected = clamp_index(self.disk_basket_selected, len);
                    let msg = tr_args(
                        self.language,
                        "tui.action.removed_from_collector_basket",
                        &[&path.display().to_string()],
                    );
                    self.set_banner(StatusLevel::Info, msg);
                }
                Vec::new()
            }
            TabId::Apps if self.tools_subview == ToolsSubView::Startup => {
                self.toggle_selected_startup()
            }
            TabId::Optimize if self.tools_subview == ToolsSubView::Optimize => {
                self.request_apply_selected_optimization()
            }
            TabId::Apps if self.tools_subview == ToolsSubView::Upgrades => {
                self.request_apply_universal_upgrade()
            }
            TabId::Apps | TabId::Optimize if self.tools_subview == ToolsSubView::Orphans => {
                self.request_clean_orphaned_app_data()
            }
            TabId::Apps | TabId::Optimize if self.tools_subview == ToolsSubView::Permissions => {
                if let Some(entry) = self
                    .system_permissions
                    .entries
                    .get(clamp_index(
                        self.permissions_selected,
                        self.system_permissions.entries.len(),
                    ))
                    .map(|e| e.id)
                {
                    vec![TuiEffect::GrantSystemPermission(entry)]
                } else {
                    Vec::new()
                }
            }
            TabId::Apps | TabId::Optimize if self.tools_subview == ToolsSubView::Apps => {
                if let Some(app) = self.selected_installed_app().cloned() {
                    let matched: Vec<_> = self
                        .correlate_app_remnants(Some(&app))
                        .0
                        .into_iter()
                        .cloned()
                        .collect();
                    let app_id = app.identifier.clone();
                    self.open_uninstall_review(app, &matched);
                    self.start_busy(BusyOp::ToolsApps, None);
                    vec![TuiEffect::DispatchCore(CoreCommand::ScanAppLeftovers {
                        app_identifier: app_id,
                    })]
                } else {
                    Vec::new()
                }
            }
            _ if self.showing_junk_radar() && self.radar_subview == RadarSubView::Sentinel => {
                self.request_clean_sentinel_leftovers()
            }
            TabId::Monitor => {
                if self.monitor_subview == MonitorSubView::Overview {
                    let hot = self.top_hot_processes(5);
                    if let Some(p) = hot.get(clamp_index(self.monitor_selected, hot.len())) {
                        let pid = p.pid;
                        self.monitor_subview = crate::app::MonitorSubView::Processes;
                        if self.selected_process_pid != Some(pid) {
                            self.selected_process_pid = Some(pid);
                            self.selected_process_detail = None;
                            self.selected_process_cpu_history.clear();
                            self.selected_process_ram_history.clear();
                        }
                        self.process_inspector_open = true;
                        self.mark_active_tab_dirty_and_clamp();
                        return vec![TuiEffect::DispatchCore(CoreCommand::InspectProcessDetail {
                            pid,
                        })];
                    }
                    Vec::new()
                } else if self.monitor_subview == crate::app::MonitorSubView::Processes {
                    if !self.monitor_app_groups_mode
                        && self.process_view_mode == crate::app::ProcessViewMode::Tree
                    {
                        let rows = self.process_tree_rows();
                        if let Some(row) = rows.get(clamp_index(self.monitor_selected, rows.len()))
                        {
                            let pid = row.pid;
                            if row.has_children {
                                if !self.collapsed_process_pids.remove(&pid) {
                                    self.collapsed_process_pids.insert(pid);
                                }
                                return Vec::new();
                            }
                            if self.selected_process_pid != Some(pid) {
                                self.selected_process_pid = Some(pid);
                                self.selected_process_detail = None;
                                self.selected_process_cpu_history.clear();
                                self.selected_process_ram_history.clear();
                            }
                            self.process_inspector_open = true;
                            return vec![TuiEffect::DispatchCore(
                                CoreCommand::InspectProcessDetail { pid },
                            )];
                        }
                    } else if let Some((pid, _, _)) = self.selected_monitor_process_identity() {
                        if self.selected_process_pid != Some(pid) {
                            self.selected_process_pid = Some(pid);
                            self.selected_process_detail = None;
                            self.selected_process_cpu_history.clear();
                            self.selected_process_ram_history.clear();
                        }
                        self.process_inspector_open = true;
                        self.mark_active_tab_dirty_and_clamp();
                        return vec![TuiEffect::DispatchCore(CoreCommand::InspectProcessDetail {
                            pid,
                        })];
                    }
                    Vec::new()
                } else {
                    Vec::new()
                }
            }
            TabId::Agents => match self.agents_subview {
                AgentsSubView::McpSecurity => self.apply_action(Action::PinMcpBaseline),
                AgentsSubView::FlightRecorder => self.apply_action(Action::RewindFlightSession),
                AgentsSubView::Proposals => self.apply_action(Action::ApplySignedProposal),
                AgentsSubView::UsageCost => self.apply_action(Action::ScanAgentUsage),
                _ => Vec::new(),
            },
            _ if self.showing_update_view() => self.request_apply_update(),
            TabId::Recovery => match self.recovery_subview {
                RecoverySubView::TrashUndo => self.apply_action(Action::RecoveryUndo),
                RecoverySubView::Snapshots => {
                    if let Some(snapshot_id) = self.recovery_snapshot_browsing.clone() {
                        let has_parent = !self.recovery_snapshot_rel_path.as_os_str().is_empty();
                        let idx = clamp_index(
                            self.recovery_snapshot_entry_selected,
                            self.recovery_snapshot_entries.len() + usize::from(has_parent),
                        );
                        if has_parent && idx == 0 {
                            if !self.guard_scan_not_active(BusyOp::RecoverySnapshotBrowse, None) {
                                return Vec::new();
                            }
                            let parent = self
                                .recovery_snapshot_rel_path
                                .parent()
                                .map(PathBuf::from)
                                .unwrap_or_default();
                            self.start_busy(BusyOp::RecoverySnapshotBrowse, None);
                            vec![TuiEffect::DispatchCore(CoreCommand::BrowseSnapshotDir {
                                snapshot_id,
                                rel_path: parent,
                            })]
                        } else {
                            let entry_idx = if has_parent { idx - 1 } else { idx };
                            if let Some(entry) = self.recovery_snapshot_entries.get(entry_idx)
                                && entry.is_dir
                            {
                                let rel_path = entry.rel_path.clone();
                                if !self.guard_scan_not_active(BusyOp::RecoverySnapshotBrowse, None)
                                {
                                    return Vec::new();
                                }
                                self.start_busy(BusyOp::RecoverySnapshotBrowse, None);
                                vec![TuiEffect::DispatchCore(CoreCommand::BrowseSnapshotDir {
                                    snapshot_id,
                                    rel_path,
                                })]
                            } else {
                                Vec::new()
                            }
                        }
                    } else if let Some(snap) = self.recovery_snapshots.get(clamp_index(
                        self.recovery_snapshot_selected,
                        self.recovery_snapshots.len(),
                    )) {
                        let snapshot_id = snap.id.clone();
                        if !self.guard_scan_not_active(BusyOp::RecoverySnapshotBrowse, None) {
                            return Vec::new();
                        }
                        self.start_busy(BusyOp::RecoverySnapshotBrowse, None);
                        vec![TuiEffect::DispatchCore(CoreCommand::BrowseSnapshotDir {
                            snapshot_id,
                            rel_path: PathBuf::new(),
                        })]
                    } else {
                        Vec::new()
                    }
                }
                RecoverySubView::DeepScan => {
                    if self.recovery_view_tree_mode && !self.recovery_virtual_tree.is_empty() {
                        let rows = self.recovery_virtual_tree_rows();
                        if let Some(row) = rows
                            .get(clamp_index(self.recovery_candidate_selected, rows.len()))
                            .cloned()
                        {
                            if row.is_dir {
                                if !self
                                    .recovery_virtual_tree_expanded
                                    .remove(&row.virtual_path)
                                {
                                    self.recovery_virtual_tree_expanded.insert(row.virtual_path);
                                }
                                self.mark_dirty_and_clamp_selections();
                                return Vec::new();
                            } else if let (Some(session_id), Some(candidate_id)) =
                                (self.recovery_scan_session_id.clone(), row.candidate_id)
                            {
                                return vec![TuiEffect::DispatchCore(
                                    CoreCommand::PreviewRecoveryCandidate {
                                        session_id,
                                        candidate_id,
                                        unlocked_session_id: self
                                            .unlocked_volume_session_id
                                            .clone(),
                                    },
                                )];
                            }
                        }
                        return Vec::new();
                    }
                    let cand_len = self.filtered_recovery_candidates().len();
                    if cand_len > 0 {
                        self.apply_action(Action::RecoveryPreview)
                    } else if let Some(drive) = self.recovery_drives.get(clamp_index(
                        self.recovery_drive_selected,
                        self.recovery_drives.len(),
                    )) {
                        let source_path = drive.device_path.clone();
                        if !self.guard_scan_not_active(BusyOp::RecoverySourceInspect, None) {
                            return Vec::new();
                        }
                        self.start_busy(BusyOp::RecoverySourceInspect, None);
                        vec![TuiEffect::DispatchCore(
                            CoreCommand::InspectRecoverySource {
                                source_path,
                                unlocked_session_id: self.unlocked_volume_session_id.clone(),
                            },
                        )]
                    } else {
                        Vec::new()
                    }
                }
                RecoverySubView::SessionsImaging => {
                    if let Some(session) = self.recovery_sessions.get(clamp_index(
                        self.recovery_session_selected,
                        self.recovery_sessions.len(),
                    )) {
                        let session_id = session.id.clone();
                        if !self.guard_scan_not_active(BusyOp::RecoverySessionLoad, None) {
                            return Vec::new();
                        }
                        self.start_busy(BusyOp::RecoverySessionLoad, None);
                        vec![TuiEffect::DispatchCore(CoreCommand::LoadRecoverySession {
                            session_id,
                            category: None,
                            recoverability: None,
                            search: None,
                            limit: 200,
                            offset: 0,
                        })]
                    } else {
                        Vec::new()
                    }
                }
                RecoverySubView::Partitions => self.request_scan_selected_lost_partition(),
                RecoverySubView::Vault => {
                    self.request_restore_vault_entry();
                    Vec::new()
                }
                RecoverySubView::Quarantine => {
                    self.request_restore_quarantined_file();
                    Vec::new()
                }
            },
            _ => Vec::new(),
        }
    }

    pub(super) fn toggle_current_selection(&mut self) -> Vec<TuiEffect> {
        if self
            .confirm_modal
            .as_ref()
            .is_some_and(|m| m.action == ConfirmAction::RecoveryEmptyTrash)
        {
            if !self.empty_trash_confirm.dry_run && !self.empty_trash_confirm.scanning {
                self.empty_trash_confirm.acknowledged = !self.empty_trash_confirm.acknowledged;
            }
            return Vec::new();
        }
        if self.confirm_modal.is_some()
            && let Some(confirm) = &mut self.docker_volume_confirm
        {
            confirm.acknowledged = !confirm.acknowledged;
            return Vec::new();
        }
        if self.confirm_modal.as_ref().is_some_and(|m| {
            matches!(
                m.action,
                ConfirmAction::CleanCollectorBasket { .. } | ConfirmAction::CleanLargeFiles { .. }
            )
        }) {
            if let Some(review) = &mut self.basket_risk_review
                && review.requires_acknowledgment()
            {
                review.acknowledged = !review.acknowledged;
            }
            return Vec::new();
        }
        if let Some(review) = &mut self.uninstall_review {
            let idx = clamp_index(review.selected_idx, review.leftovers.len());
            if let Some(choice) = review.leftovers.get_mut(idx) {
                choice.selected = !choice.selected;
            }
            return Vec::new();
        }
        match self.active_tab {
            TabId::Cleaner => match self.cleaner_subview {
                CleanerSubView::Items => {
                    let items: Vec<CleanItem> = self.cleaner_items().into_iter().cloned().collect();
                    let idx = clamp_index(self.cleaner_selected, items.len());
                    if let Some(item) = items.get(idx) {
                        self.toggle_item_id(&item.id);
                    }
                    Vec::new()
                }
                CleanerSubView::OsTraces => {
                    let traces: Vec<(String, bool)> = self
                        .filtered_os_traces()
                        .into_iter()
                        .map(|t| (t.id.clone(), t.safe_to_clean))
                        .collect();
                    let idx = clamp_index(self.os_trace_selected, traces.len());
                    if let Some((id, safe)) = traces.get(idx) {
                        if *safe {
                            if !self.selected_os_trace_ids.remove(id) {
                                self.selected_os_trace_ids.insert(id.clone());
                            }
                        } else {
                            let msg =
                                tr(self.language, "tui.action.audit_only_trace_shell_history");
                            self.set_banner(StatusLevel::Info, msg);
                        }
                    }
                    Vec::new()
                }
                CleanerSubView::DomainPrivacy => {
                    let domains: Vec<String> = self
                        .filtered_browser_domains()
                        .into_iter()
                        .map(|d| d.domain.clone())
                        .collect();
                    let idx = clamp_index(self.domain_selected, domains.len());
                    if let Some(domain) = domains.get(idx)
                        && !self.selected_domain_names.remove(domain)
                    {
                        self.selected_domain_names.insert(domain.clone());
                    }
                    Vec::new()
                }
                CleanerSubView::CloudStorage => {
                    let items: Vec<CleanItem> =
                        self.cloud_clean_items().into_iter().cloned().collect();
                    let idx = clamp_index(self.cloud_selected, items.len());
                    if let Some(item) = items.get(idx) {
                        self.toggle_item_id(&item.id);
                    }
                    Vec::new()
                }
                CleanerSubView::External => {
                    let ids: Vec<String> = self
                        .filtered_external_volume_items()
                        .into_iter()
                        .map(|i| i.id.clone())
                        .collect();
                    let idx = clamp_index(self.external_volume_selected, ids.len());
                    if let Some(id) = ids.get(idx)
                        && !self.external_volume_selected_ids.remove(id)
                    {
                        self.external_volume_selected_ids.insert(id.clone());
                    }
                    Vec::new()
                }
            },
            TabId::DevCaches => match self.dev_subview {
                DevSubView::Caches => {
                    let items: Vec<CleanItem> = self.dev_items().into_iter().cloned().collect();
                    let idx = clamp_index(self.dev_selected, items.len());
                    if let Some(item) = items.get(idx) {
                        self.toggle_item_id(&item.id);
                    }
                    Vec::new()
                }
                DevSubView::Docker => {
                    let items: Vec<CleanItem> = self.docker_items().into_iter().cloned().collect();
                    let idx = clamp_index(self.docker_selected, items.len());
                    if let Some(item) = items.get(idx) {
                        self.toggle_item_id(&item.id);
                    }
                    Vec::new()
                }
                DevSubView::AgentStorage => {
                    let ids: Vec<String> = self
                        .filtered_agent_storage_entries()
                        .into_iter()
                        .map(|e| e.id.clone())
                        .collect();
                    let idx = clamp_index(self.agent_storage_selected, ids.len());
                    if let Some(id) = ids.get(idx)
                        && !self.selected_agent_storage_ids.remove(id)
                    {
                        self.selected_agent_storage_ids.insert(id.clone());
                    }
                    Vec::new()
                }
                DevSubView::GitHygiene => {
                    let rows = self.git_hygiene_rows();
                    let idx = clamp_index(self.git_hygiene_selected, rows.len());
                    if let Some(GitHygieneRow::Worktree(wt_idx)) = rows.get(idx).copied()
                        && let Some(clean_id) = self
                            .git_hygiene
                            .as_ref()
                            .and_then(|r| r.worktrees.get(wt_idx))
                            .map(|w| w.clean_item_id())
                        && let Err(err_msg) = self.toggle_worktree_selection(&clean_id)
                    {
                        self.set_banner(StatusLevel::Warning, err_msg);
                    }
                    Vec::new()
                }
                _ => Vec::new(),
            },
            TabId::Disk if self.disk_subview == DiskSubView::LargeOld => {
                let paths: Vec<PathBuf> = self
                    .filtered_large_files()
                    .into_iter()
                    .map(|e| e.path.clone())
                    .collect();
                let idx = clamp_index(self.disk_selected, paths.len());
                if let Some(path) = paths.get(idx)
                    && !self.selected_large_paths.remove(path)
                {
                    self.selected_large_paths.insert(path.clone());
                }
                Vec::new()
            }
            TabId::Disk if self.disk_subview == DiskSubView::Duplicates => {
                if self.focus_pane == FocusPane::Inspector {
                    let entries: Vec<PathBuf> = self
                        .hygiene_entries()
                        .into_iter()
                        .map(|(_, p)| p.clone())
                        .collect();
                    let total_hyg = self.hygiene_display_len();
                    let idx = clamp_index(self.hygiene_selected, total_hyg);
                    if let Some(path) = entries.get(idx) {
                        if !self.selected_hygiene_paths.remove(path) {
                            self.selected_hygiene_paths.insert(path.clone());
                        }
                    } else if total_hyg > 0 {
                        self.broken_selected = idx.saturating_sub(entries.len());
                        let msg = tr(self.language, "disk.hygiene_readonly_preview").to_string();
                        self.set_banner_only(StatusLevel::Info, msg.clone());
                        self.push_toast(StatusLevel::Info, "hygiene", msg);
                    }
                } else if self.media_dupe_mode {
                    let rows = self.flattened_media_dupe_rows();
                    let idx = clamp_index(self.media_cursor, rows.len());
                    if let Some(MediaDupeListRow::MediaFile { group_key, item }) = rows.get(idx)
                        && !self.media_selected.remove(&item.path)
                    {
                        if item.is_recommended_keep {
                            self.set_banner(
                                StatusLevel::Warning,
                                tr(self.language, "disk.media_keep_protected"),
                            );
                        } else {
                            let unselected_in_group = self
                                .media_duplicates
                                .as_ref()
                                .and_then(|r| r.groups.iter().find(|g| g.group_key == *group_key))
                                .map(|g| {
                                    g.items
                                        .iter()
                                        .filter(|it| !self.media_selected.contains(&it.path))
                                        .count()
                                })
                                .unwrap_or(0);
                            if unselected_in_group <= 1 {
                                self.set_banner(
                                    StatusLevel::Warning,
                                    tr(self.language, "disk.dupe_keep_one_warn"),
                                );
                            } else {
                                self.media_selected.insert(item.path.clone());
                                if let Some(parent) = item
                                    .path
                                    .parent()
                                    .map(|p| p.to_string_lossy().into_owned())
                                    .filter(|s| !s.is_empty())
                                {
                                    *self
                                        .config
                                        .media_selection_learning
                                        .override_counts
                                        .entry(parent)
                                        .or_insert(0) += 1;
                                    self.config_dirty = true;
                                }
                            }
                        }
                    }
                } else {
                    let rows = self.flattened_dupe_rows();
                    let idx = clamp_index(self.disk_selected, rows.len());
                    if let Some(DupeListRow::FileCopy { hash_hex, path, .. }) = rows.get(idx)
                        && !self.selected_dupe_paths.remove(path)
                    {
                        let unselected_in_group = self
                            .duplicates
                            .as_ref()
                            .and_then(|r| r.groups.iter().find(|g| g.hash_hex == *hash_hex))
                            .map(|g| {
                                g.paths
                                    .iter()
                                    .filter(|p| !self.selected_dupe_paths.contains(*p))
                                    .count()
                            })
                            .unwrap_or(0);
                        if unselected_in_group <= 1 {
                            self.set_banner(
                                StatusLevel::Warning,
                                tr(self.language, "disk.dupe_keep_one_warn"),
                            );
                        } else {
                            self.selected_dupe_paths.insert(path.clone());
                        }
                    }
                }
                Vec::new()
            }
            TabId::Disk if self.disk_subview == DiskSubView::Basket => {
                let items = self.collector_basket.items();
                let idx = clamp_index(self.disk_basket_selected, items.len());
                if let Some(path) = items.get(idx).map(|i| i.path.clone())
                    && self.collector_basket.remove(&path)
                {
                    let len = self.collector_basket.len();
                    self.disk_basket_selected = clamp_index(self.disk_basket_selected, len);
                    let msg = tr_args(
                        self.language,
                        "tui.action.removed_from_collector_basket",
                        &[&path.display().to_string()],
                    );
                    self.set_banner(StatusLevel::Info, msg);
                }
                Vec::new()
            }
            TabId::Apps | TabId::Optimize if self.tools_subview == ToolsSubView::Startup => {
                self.toggle_selected_startup()
            }
            TabId::Apps | TabId::Optimize if self.tools_subview == ToolsSubView::Optimize => {
                self.request_apply_selected_optimization()
            }
            TabId::Apps | TabId::Optimize if self.tools_subview == ToolsSubView::Upgrades => {
                self.request_apply_universal_upgrade()
            }
            TabId::Apps | TabId::Optimize if self.tools_subview == ToolsSubView::Orphans => {
                let ids: Vec<String> = self
                    .filtered_orphaned_app_data()
                    .into_iter()
                    .map(|e| e.id.clone())
                    .collect();
                let idx = clamp_index(self.orphan_selected, ids.len());
                if let Some(id) = ids.get(idx)
                    && !self.selected_orphan_ids.remove(id)
                {
                    self.selected_orphan_ids.insert(id.clone());
                }
                Vec::new()
            }
            TabId::Settings => self.activate_selected_setting(),
            TabId::Recovery => match self.recovery_subview {
                RecoverySubView::TrashUndo => {
                    let filtered = self.filtered_recovery_trash_items();
                    let idx = clamp_index(self.recovery_trash_selected, filtered.len());
                    if let Some(item) = filtered.get(idx) {
                        let id = item.id.clone();
                        if !self.recovery_selected_trash_ids.remove(&id) {
                            self.recovery_selected_trash_ids.insert(id);
                        }
                    }
                    Vec::new()
                }
                RecoverySubView::Snapshots => {
                    if self.recovery_snapshot_browsing.is_some() {
                        let has_parent = !self.recovery_snapshot_rel_path.as_os_str().is_empty();
                        let idx = clamp_index(
                            self.recovery_snapshot_entry_selected,
                            self.recovery_snapshot_entries.len() + usize::from(has_parent),
                        );
                        if !(has_parent && idx == 0) {
                            let entry_idx = if has_parent { idx - 1 } else { idx };
                            if let Some(entry) = self.recovery_snapshot_entries.get(entry_idx) {
                                let p = entry.rel_path.clone();
                                if !self.recovery_selected_snapshot_paths.remove(&p) {
                                    self.recovery_selected_snapshot_paths.insert(p);
                                }
                            }
                        }
                    }
                    Vec::new()
                }
                RecoverySubView::DeepScan => {
                    if self.recovery_view_tree_mode && !self.recovery_virtual_tree.is_empty() {
                        let rows = self.recovery_virtual_tree_rows();
                        let idx = clamp_index(self.recovery_candidate_selected, rows.len());
                        if let Some(row) = rows.get(idx).cloned() {
                            if let Some(id) = row.candidate_id {
                                if !self.recovery_selected_candidate_ids.remove(&id) {
                                    self.recovery_selected_candidate_ids.insert(id);
                                }
                            } else if row.is_dir {
                                let ids = collect_virtual_tree_dir_candidate_ids(
                                    &self.recovery_virtual_tree,
                                    &row.virtual_path,
                                );
                                if !ids.is_empty() {
                                    let all_selected = ids.iter().all(|id| {
                                        self.recovery_selected_candidate_ids.contains(id)
                                    });
                                    for id in ids {
                                        if all_selected {
                                            self.recovery_selected_candidate_ids.remove(&id);
                                        } else {
                                            self.recovery_selected_candidate_ids.insert(id);
                                        }
                                    }
                                }
                            }
                        }
                        return Vec::new();
                    }
                    let filtered = self.filtered_recovery_candidates();
                    let idx = clamp_index(self.recovery_candidate_selected, filtered.len());
                    if let Some(cand) = filtered.get(idx) {
                        let id = cand.id;
                        if !self.recovery_selected_candidate_ids.remove(&id) {
                            self.recovery_selected_candidate_ids.insert(id);
                        }
                    }
                    Vec::new()
                }
                RecoverySubView::SessionsImaging
                | RecoverySubView::Partitions
                | RecoverySubView::Vault
                | RecoverySubView::Quarantine => Vec::new(),
            },
            _ => Vec::new(),
        }
    }

    pub(in crate::app) fn select_item_id(&mut self, id: &str) {
        for conflict in conflicting_prune_ids_for(id) {
            self.selected_item_ids.remove(&conflict);
        }
        self.selected_item_ids.insert(id.to_string());
    }

    pub(super) fn toggle_item_id(&mut self, id: &str) {
        if !self.selected_item_ids.remove(id) {
            self.select_item_id(id);
        }
    }

    pub(super) fn select_safe_items(&mut self) {
        if let Some(review) = &mut self.uninstall_review {
            let all_selected =
                !review.leftovers.is_empty() && review.leftovers.iter().all(|c| c.selected);
            let target = !all_selected;
            for c in &mut review.leftovers {
                c.selected = target;
            }
            return;
        }
        if self.active_tab == TabId::Cleaner && self.cleaner_subview == CleanerSubView::OsTraces {
            let before = self.selected_os_trace_ids.len();
            let ids: Vec<String> = self
                .os_traces
                .iter()
                .filter(|t| t.safe_to_clean)
                .map(|t| t.id.clone())
                .collect();
            for id in ids {
                self.selected_os_trace_ids.insert(id);
            }
            let added = self.selected_os_trace_ids.len().saturating_sub(before);
            let msg = tr_plural_fmt(self.language, "tui_p.selected_safe_os_traces", added, &[]);
            self.set_banner(StatusLevel::Success, msg);
            return;
        }
        if self.active_tab == TabId::DevCaches && self.dev_subview == DevSubView::GitHygiene {
            let added = self.select_all_safe_worktrees();
            let msg = tr_plural_fmt(
                self.language,
                "tui_p.selected_safe_git_worktrees",
                added,
                &[],
            );
            self.set_banner(StatusLevel::Success, msg);
            return;
        }
        if self.active_tab == TabId::Cleaner
            && self.cleaner_subview == CleanerSubView::DomainPrivacy
        {
            let before = self.selected_domain_names.len();
            let names: Vec<String> = self
                .filtered_browser_domains()
                .into_iter()
                .filter(|d| !d.is_allowlisted)
                .map(|d| d.domain.clone())
                .collect();
            for name in names {
                self.selected_domain_names.insert(name);
            }
            let added = self.selected_domain_names.len().saturating_sub(before);
            let msg = tr_plural_fmt(
                self.language,
                "tui_p.selected_unprotected_domains",
                added,
                &[],
            );
            self.set_banner(StatusLevel::Success, msg);
            return;
        }
        if self.active_tab == TabId::Cleaner && self.cleaner_subview == CleanerSubView::CloudStorage
        {
            let before = self.selected_item_ids.len();
            let ids: Vec<String> = self
                .cloud_clean_items()
                .into_iter()
                .filter(|item| {
                    item.requires_elevation.is_none()
                        && (item.risk == RiskLevel::Safe
                            || matches!(item.method, CleanMethod::CloudDehydrate))
                })
                .map(|item| item.id.clone())
                .collect();
            for id in ids {
                self.select_item_id(&id);
            }
            let added = self.selected_item_ids.len().saturating_sub(before);
            let msg = tr_plural_fmt(
                self.language,
                "tui_p.selected_dehydrate_safe_cloud",
                added,
                &[],
            );
            self.set_banner(StatusLevel::Success, msg);
            return;
        }
        if self.active_tab == TabId::Cleaner && self.cleaner_subview == CleanerSubView::External {
            let before = self.external_volume_selected_ids.len();
            let ids: Vec<String> = self
                .filtered_external_volume_items()
                .into_iter()
                .filter(|i| i.risk == RiskLevel::Safe && i.requires_elevation.is_none())
                .map(|i| i.id.clone())
                .collect();
            for id in ids {
                self.external_volume_selected_ids.insert(id);
            }
            let added = self
                .external_volume_selected_ids
                .len()
                .saturating_sub(before);
            let msg = tr_plural_fmt(
                self.language,
                "tui_p.selected_safe_external_items",
                added,
                &[],
            );
            self.set_banner(StatusLevel::Success, msg);
            return;
        }
        if matches!(self.active_tab, TabId::Apps | TabId::Optimize)
            && self.tools_subview == ToolsSubView::Orphans
        {
            let before = self.selected_orphan_ids.len();
            let ids: Vec<String> = self
                .filtered_orphaned_app_data()
                .into_iter()
                .filter(|e| e.confidence == broomie_core::analyzer::RemnantConfidence::High)
                .map(|e| e.id.clone())
                .collect();
            for id in ids {
                self.selected_orphan_ids.insert(id);
            }
            let added = self.selected_orphan_ids.len().saturating_sub(before);
            let msg = tr_plural_fmt(
                self.language,
                "tui_p.selected_high_conf_orphans",
                added,
                &[],
            );
            self.set_banner(StatusLevel::Success, msg);
            return;
        }
        if self.active_tab == TabId::Disk && self.disk_subview == DiskSubView::LargeOld {
            let guard = SafetyGuard::new(&self.paths, self.profile.privilege);
            let candidates: Vec<PathBuf> = self
                .filtered_large_files()
                .into_iter()
                .filter(|e| !e.is_cloud_placeholder && !guard.is_protected_path(&e.path))
                .map(|e| e.path.clone())
                .collect();
            let all_selected = !candidates.is_empty()
                && candidates
                    .iter()
                    .all(|p| self.selected_large_paths.contains(p));
            for path in &candidates {
                if all_selected {
                    self.selected_large_paths.remove(path);
                } else {
                    self.selected_large_paths.insert(path.clone());
                }
            }
            let count = if all_selected { 0 } else { candidates.len() };
            let msg = tr_fmt(
                self.language,
                "gui.disk.select_visible",
                &[("count", &count.to_string())],
            );
            self.set_banner(StatusLevel::Success, msg);
            return;
        }
        if self.active_tab == TabId::DevCaches && self.dev_subview == DevSubView::AgentStorage {
            let before = self.selected_agent_storage_ids.len();
            let filter_active = self.agent_storage_age_filter != AgentStorageAgeFilter::All
                || !self.search_input.value().trim().is_empty();
            if filter_active {
                let ids: Vec<String> = self
                    .filtered_agent_storage_entries()
                    .into_iter()
                    .filter(|e| e.is_selected_by_default)
                    .map(|e| e.id.clone())
                    .collect();
                for id in ids {
                    self.selected_agent_storage_ids.insert(id);
                }
            } else if let Some(report) = &self.agent_storage {
                for e in &report.entries {
                    if e.is_selected_by_default {
                        self.selected_agent_storage_ids.insert(e.id.clone());
                    }
                }
            }
            let added = self.selected_agent_storage_ids.len().saturating_sub(before);
            let msg = tr_plural_fmt(
                self.language,
                "tui_p.selected_safe_agent_storage",
                added,
                &[],
            );
            self.set_banner(StatusLevel::Success, msg);
            return;
        }
        if self.active_tab == TabId::DevCaches && self.dev_subview == DevSubView::Docker {
            let items: Vec<CleanItem> = self.docker_items().into_iter().cloned().collect();
            let before = self.selected_item_ids.len();
            let mut to_select = Vec::new();
            for item in &items {
                if item.requires_elevation.is_some() || !item.active_pids.is_empty() {
                    continue;
                }
                if docker_risk_tier(item) != DockerRiskTier::Safe {
                    continue;
                }
                let conflicts = conflicting_prune_ids_for(&item.id)
                    .iter()
                    .any(|c| self.selected_item_ids.contains(c));
                if !conflicts {
                    to_select.push(item.id.clone());
                }
            }
            for id in to_select {
                let conflicts = conflicting_prune_ids_for(&id)
                    .iter()
                    .any(|c| self.selected_item_ids.contains(c));
                if !conflicts {
                    self.select_item_id(&id);
                }
            }
            let added = self.selected_item_ids.len().saturating_sub(before);
            let msg = tr_plural_fmt(self.language, "tui_p.selected_safe_stale_items", added, &[]);
            self.set_banner(StatusLevel::Success, msg);
            return;
        }
        let scoped: Vec<CleanItem> = match self.active_tab {
            TabId::DevCaches => self.dev_items().into_iter().cloned().collect(),
            TabId::Cleaner => self.cleaner_items().into_iter().cloned().collect(),
            _ => {
                let Some(summary) = &self.scan_summary else {
                    return;
                };
                summary.items.clone()
            }
        };
        let before = self.selected_item_ids.len();
        let mut to_select = Vec::new();
        for item in &scoped {
            if item.requires_elevation.is_some() || !item.active_pids.is_empty() {
                continue;
            }
            // Do not silently override an explicit Full Prune selection (docker/podman)
            let conflicts_with_selected = conflicting_prune_ids_for(&item.id)
                .iter()
                .any(|c| self.selected_item_ids.contains(c));
            if conflicts_with_selected {
                continue;
            }
            let safe_dev = matches!(
                item.activity,
                Some(ProjectActivityStatus::Stale { .. }) | None
            );
            if (item.risk == RiskLevel::Safe
                || (item.category == CleanerCategory::DevProject && safe_dev))
                && !matches!(item.activity, Some(ProjectActivityStatus::Active { .. }))
            {
                to_select.push(item.id.clone());
            }
        }
        for id in to_select {
            // Re-check conflict in case a prior item in the same batch selected a conflicting ID
            let conflicts = conflicting_prune_ids_for(&id)
                .iter()
                .any(|c| self.selected_item_ids.contains(c));
            if !conflicts {
                self.select_item_id(&id);
            }
        }
        let added = self.selected_item_ids.len().saturating_sub(before);
        let msg = tr_plural_fmt(self.language, "tui_p.selected_safe_stale_items", added, &[]);
        self.set_banner(StatusLevel::Success, msg);
    }

    /// Selects Tier 1 Safe + Tier 2 Moderate Docker/Podman prunes in the current view;
    /// NEVER selects Tier 3 Volumes (explicit per-checkbox opt-in only).
    pub(super) fn select_all_docker_safe_moderate(&mut self) {
        if self.active_tab != TabId::DevCaches || self.dev_subview != DevSubView::Docker {
            return;
        }
        let items: Vec<CleanItem> = self.docker_items().into_iter().cloned().collect();
        let before = self.selected_item_ids.len();
        for item in &items {
            if item.requires_elevation.is_some() || !item.active_pids.is_empty() {
                continue;
            }
            if docker_risk_tier(item) == DockerRiskTier::DangerVolumes {
                continue;
            }
            let conflicts = conflicting_prune_ids_for(&item.id)
                .iter()
                .any(|c| self.selected_item_ids.contains(c));
            if !conflicts {
                self.select_item_id(&item.id);
            }
        }
        let added = self.selected_item_ids.len().saturating_sub(before);
        let msg = tr_plural_fmt(self.language, "tui_p.selected_safe_stale_items", added, &[]);
        self.set_banner(StatusLevel::Success, msg);
    }

    /// Toggles selection of all currently filtered cleanable (non-running, non-blocked)
    /// `AgentStorage` entries.
    pub(super) fn select_filtered_agent_storage(&mut self) {
        if self.active_tab != TabId::DevCaches || self.dev_subview != DevSubView::AgentStorage {
            return;
        }
        let Some(report) = &self.agent_storage else {
            self.set_banner(StatusLevel::Info, tr(self.language, "agent_storage.empty"));
            return;
        };
        let cleanable_ids: HashSet<String> = agent_storage_to_clean_items(report)
            .into_iter()
            .filter(|item| {
                item.active_pids.is_empty()
                    && !matches!(item.activity, Some(ProjectActivityStatus::Active { .. }))
                    && item.requires_elevation.is_none()
            })
            .map(|item| item.id)
            .collect();
        let candidates: Vec<String> = self
            .filtered_agent_storage_entries()
            .into_iter()
            .filter(|e| e.active_pids.is_empty() && cleanable_ids.contains(&e.id))
            .map(|e| e.id.clone())
            .collect();
        if candidates.is_empty() {
            self.set_banner(
                StatusLevel::Warning,
                tr(self.language, "agent_storage.none_cleanable_filtered"),
            );
            return;
        }
        let all_selected = candidates
            .iter()
            .all(|id| self.selected_agent_storage_ids.contains(id));
        if all_selected {
            for id in &candidates {
                self.selected_agent_storage_ids.remove(id);
            }
            let msg = tr_plural_fmt(
                self.language,
                "tui_p.deselected_filtered_agent_storage",
                candidates.len(),
                &[],
            );
            self.set_banner(StatusLevel::Info, msg);
        } else {
            for id in &candidates {
                self.selected_agent_storage_ids.insert(id.clone());
            }
            let msg = tr_plural_fmt(
                self.language,
                "tui_p.selected_filtered_agent_storage",
                candidates.len(),
                &[],
            );
            self.set_banner(StatusLevel::Success, msg);
        }
    }
}
