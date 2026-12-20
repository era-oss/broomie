use std::path::PathBuf;

use broomie_core::CoreCommand;
use ratatui::layout::Position;

use crate::action::Action;

use crate::app::state::{
    APPS_SUBVIEWS, AgentsSubView, AppState, BusyOp, CleanerSubView, ConfirmAction,
    DASHBOARD_ACTIONS_COUNT, DevSubView, DiskSubView, FocusPane, LogFilter, LogsJobsOverlayTab,
    MonitorSubView, OPTIMIZE_SUBVIEWS, RadarSubView, RecoverySubView, SpaceLensViewMode, TabId,
    ToolsSubView, TuiEffect, rect_contains, shift_index, shift_wrap,
};

use super::ActionDispatch;

impl AppState {
    pub(super) fn apply_navigation_action(&mut self, action: Action) -> ActionDispatch {
        let mut effects = Vec::new();
        match action {
            Action::NextTab => {
                let next = self.active_tab.next();
                self.switch_to_tab(next);
                self.record_nav_breadcrumb();
                effects.extend(self.effects_for_tab_entry());
            }
            Action::PrevTab => {
                let prev = self.active_tab.prev();
                self.switch_to_tab(prev);
                self.record_nav_breadcrumb();
                effects.extend(self.effects_for_tab_entry());
            }
            Action::SelectTab(tab) => {
                self.switch_to_tab(tab);
                self.record_nav_breadcrumb();
                if self.showing_update_view()
                    && matches!(
                        self.confirm_modal.as_ref().map(|m| &m.action),
                        Some(ConfirmAction::UpdateAvailablePrompt)
                    )
                {
                    self.remind_later_update_popup();
                }
                effects.extend(self.effects_for_tab_entry());
            }
            Action::ToggleFocusPane => {
                if self.active_tab == TabId::Agents
                    && self.agents_subview == AgentsSubView::FlightRecorder
                {
                    self.flight_firewall_focused = !self.flight_firewall_focused;
                    self.focus_pane = FocusPane::Master;
                    return ActionDispatch::HandledSkipUpdateFlush(effects);
                }
                if self.active_tab == TabId::Monitor {
                    if self.monitor_subview == MonitorSubView::Network {
                        self.network_anomaly_focused = !self.network_anomaly_focused;
                        self.focus_pane = FocusPane::Master;
                        return ActionDispatch::HandledSkipUpdateFlush(effects);
                    }
                    if self.monitor_subview == MonitorSubView::Automation {
                        self.triggers_locks_focus = (self.triggers_locks_focus + 1) % 3;
                        self.focus_pane = FocusPane::Master;
                        return ActionDispatch::HandledSkipUpdateFlush(effects);
                    }
                }
                if !self.active_view_has_inspector() {
                    self.focus_pane = FocusPane::Master;
                    self.inspector_scroll = 0;
                    self.inspector_max_scroll = None;
                    return ActionDispatch::HandledSkipUpdateFlush(effects);
                }
                self.focus_pane = match self.focus_pane {
                    FocusPane::Master => FocusPane::Inspector,
                    FocusPane::Inspector => FocusPane::Master,
                };
                self.inspector_scroll = 0;
                self.inspector_max_scroll = None;
                if self.focus_pane == FocusPane::Inspector
                    && self.active_tab == TabId::Disk
                    && self.disk_subview == DiskSubView::Duplicates
                    && self.broken_files.is_none()
                    && !self.is_scan_active(BusyOp::DiskBrokenFiles, Some("scan.broken_files"))
                {
                    self.start_busy(BusyOp::DiskBrokenFiles, None);
                    effects.push(TuiEffect::DispatchCore(CoreCommand::ScanBrokenFiles {
                        root: self.paths.home.clone(),
                        check_bad_extensions: true,
                    }));
                }
            }
            Action::NextInnerSubView | Action::PrevInnerSubView => {
                if self.showing_junk_radar() {
                    let dir = if matches!(action, Action::NextInnerSubView) {
                        1
                    } else {
                        -1
                    };
                    let order = [
                        RadarSubView::Writers,
                        RadarSubView::Growth,
                        RadarSubView::Audit,
                        RadarSubView::Sentinel,
                    ];
                    let idx = order
                        .iter()
                        .position(|&v| v == self.radar_subview)
                        .unwrap_or(0);
                    self.radar_subview = order[shift_wrap(idx, dir, order.len())];
                    self.radar_selected = 0;
                    self.focus_pane = FocusPane::Master;
                    self.inspector_scroll = 0;
                    self.inspector_max_scroll = None;
                }
            }
            Action::MoveUp => {
                self.move_selection(-1);
                self.maybe_dispatch_process_inspect(&mut effects);
            }
            Action::MoveDown => {
                self.move_selection(1);
                self.maybe_dispatch_process_inspect(&mut effects);
            }
            Action::PageUp => {
                let step = (self.list_body_area.height as isize).max(1);
                self.move_selection(-step);
                self.maybe_dispatch_process_inspect(&mut effects);
            }
            Action::PageDown => {
                let step = (self.list_body_area.height as isize).max(1);
                self.move_selection(step);
                self.maybe_dispatch_process_inspect(&mut effects);
            }
            Action::MoveLeft => effects.extend(self.switch_subview(-1)),
            Action::MoveRight => effects.extend(self.switch_subview(1)),
            Action::GoBack => {
                if self.active_tab == TabId::Disk && self.disk_subview == DiskSubView::Tree {
                    self.pop_disk_breadcrumb_rehighlighting_child();
                } else if self.active_tab == TabId::Recovery
                    && self.recovery_subview == RecoverySubView::Snapshots
                    && let Some(snap_id) = self.recovery_snapshot_browsing.clone()
                {
                    if let Some(parent) = self
                        .recovery_snapshot_rel_path
                        .parent()
                        .map(PathBuf::from)
                        .filter(|_| !self.recovery_snapshot_rel_path.as_os_str().is_empty())
                    {
                        if self.guard_scan_not_active(BusyOp::RecoverySnapshotBrowse, None) {
                            self.start_busy(BusyOp::RecoverySnapshotBrowse, None);
                            effects.push(TuiEffect::DispatchCore(CoreCommand::BrowseSnapshotDir {
                                snapshot_id: snap_id,
                                rel_path: parent,
                            }));
                        }
                    } else {
                        self.recovery_snapshot_browsing = None;
                        self.recovery_snapshot_entries.clear();
                        self.recovery_snapshot_rel_path = PathBuf::new();
                    }
                }
            }
            Action::MouseClick(col, row) => {
                if self.show_help {
                    if let Some(act) = self
                        .modal_action_areas
                        .iter()
                        .find(|(_, rect)| rect_contains(*rect, col, row))
                        .map(|(act, _)| act.clone())
                    {
                        return ActionDispatch::HandledSkipUpdateFlush(self.apply_action(act));
                    }
                    if self.modal_popup_area.width > 0
                        && !rect_contains(self.modal_popup_area, col, row)
                    {
                        return ActionDispatch::HandledSkipUpdateFlush(
                            self.apply_action(Action::ToggleHelp),
                        );
                    }
                    return ActionDispatch::HandledSkipUpdateFlush(effects);
                }
                if self.command_palette.is_some() {
                    if let Some(act) = self
                        .modal_action_areas
                        .iter()
                        .find(|(_, rect)| rect_contains(*rect, col, row))
                        .map(|(act, _)| act.clone())
                    {
                        return ActionDispatch::HandledSkipUpdateFlush(self.apply_action(act));
                    }
                    if rect_contains(self.modal_list_area, col, row) {
                        let rel = row.saturating_sub(self.modal_list_area.y) as usize;
                        let idx = self.palette_list_state.offset().saturating_add(rel);
                        let filtered_len = self.filtered_palette_commands().len();
                        if idx < filtered_len {
                            if let Some(p) = &mut self.command_palette {
                                p.selected = idx;
                            }
                            return ActionDispatch::HandledSkipUpdateFlush(
                                self.apply_action(Action::Confirm),
                            );
                        }
                        return ActionDispatch::HandledSkipUpdateFlush(effects);
                    }
                    if self.modal_popup_area.width > 0
                        && !rect_contains(self.modal_popup_area, col, row)
                    {
                        return ActionDispatch::HandledSkipUpdateFlush(
                            self.apply_action(Action::Cancel),
                        );
                    }
                    return ActionDispatch::HandledSkipUpdateFlush(effects);
                }
                if self.prompt_modal.is_some()
                    || self.running_apps_modal.is_some()
                    || self.elevation_modal.is_some()
                    || self.confirm_modal.is_some()
                {
                    if let Some(act) = self
                        .modal_action_areas
                        .iter()
                        .find(|(_, rect)| rect_contains(*rect, col, row))
                        .map(|(act, _)| act.clone())
                    {
                        return ActionDispatch::HandledSkipUpdateFlush(self.apply_action(act));
                    }
                    if self.confirm_modal.is_some()
                        && rect_contains(self.modal_list_area, col, row)
                        && let Some(review) = &mut self.uninstall_review
                    {
                        let rel = row.saturating_sub(self.modal_list_area.y) as usize;
                        let idx = review.scroll_offset.saturating_add(rel);
                        if idx < review.leftovers.len() {
                            review.selected_idx = idx;
                            review.leftovers[idx].selected = !review.leftovers[idx].selected;
                            self.mark_selection_dirty();
                        }
                        return ActionDispatch::HandledSkipUpdateFlush(effects);
                    }
                    if rect_contains(self.modal_list_area, col, row)
                        && let Some(modal) = &mut self.running_apps_modal
                    {
                        let rel = row.saturating_sub(self.modal_list_area.y) as usize;
                        if rel < modal.report.groups.len() {
                            modal.selected_group = rel;
                        }
                    }
                    return ActionDispatch::HandledSkipUpdateFlush(effects);
                }
                if self.show_first_run_hint && rect_contains(self.first_run_banner_area, col, row) {
                    self.dismiss_first_run_hint();
                    return ActionDispatch::HandledSkipUpdateFlush(effects);
                }
                if let Some((toast_id, _)) = self
                    .toast_areas
                    .iter()
                    .find(|(_, rect)| rect_contains(*rect, col, row))
                    .map(|(id, r)| (*id, *r))
                {
                    self.toasts.retain(|t| t.id != toast_id);
                    self.toast_areas.retain(|(id, _)| *id != toast_id);
                    return ActionDispatch::HandledSkipUpdateFlush(effects);
                }
                if self.show_logs_jobs_overlay {
                    if let Some((tab, _)) = self
                        .logs_jobs_tab_areas
                        .iter()
                        .find(|(_, rect)| rect_contains(*rect, col, row))
                        .copied()
                    {
                        return ActionDispatch::HandledSkipUpdateFlush(
                            self.apply_action(Action::SelectLogsJobsOverlayTab(tab)),
                        );
                    } else if self.logs_jobs_tab == LogsJobsOverlayTab::Logs
                        && let Some((sub_idx, _)) = self
                            .subview_bar_areas
                            .iter()
                            .find(|(_, rect)| rect_contains(*rect, col, row))
                            .map(|(i, r)| (*i, *r))
                    {
                        let order = [LogFilter::All, LogFilter::Errors, LogFilter::Warnings];
                        if let Some(&filter) = order.get(sub_idx) {
                            self.log_filter = filter;
                            self.logs_selected = 0;
                        }
                    } else if self.logs_jobs_tab == LogsJobsOverlayTab::Logs
                        && let Some(action) = self
                            .logs_action_areas
                            .iter()
                            .find(|(_, rect)| rect_contains(*rect, col, row))
                            .map(|(act, _)| act.clone())
                    {
                        return ActionDispatch::HandledSkipUpdateFlush(self.apply_action(action));
                    } else if let Some(action) = self
                        .view_action_areas
                        .iter()
                        .find(|(_, rect)| rect_contains(*rect, col, row))
                        .map(|(act, _)| act.clone())
                    {
                        return ActionDispatch::HandledSkipUpdateFlush(self.apply_action(action));
                    } else if rect_contains(self.list_body_area, col, row) {
                        let rel = row.saturating_sub(self.list_body_area.y) as usize;
                        let offset = self.active_list_scroll_offset();
                        self.set_selection_index(offset.saturating_add(rel));
                    }
                    return ActionDispatch::HandledSkipUpdateFlush(effects);
                }
                if rect_contains(self.bottom_progress_area, col, row) {
                    return ActionDispatch::HandledSkipUpdateFlush(
                        self.apply_action(Action::OpenJobsOverlay),
                    );
                }
                if rect_contains(self.brand_area, col, row) {
                    self.switch_to_tab(TabId::About);
                    self.record_nav_breadcrumb();
                    effects.extend(self.effects_for_tab_entry());
                    return ActionDispatch::HandledSkipUpdateFlush(effects);
                }
                if rect_contains(self.logs_rail_area, col, row) {
                    return ActionDispatch::HandledSkipUpdateFlush(
                        self.apply_action(Action::ToggleLogsJobsOverlay),
                    );
                }
                if self.active_tab == TabId::Recovery
                    && !self.is_power_mode()
                    && rect_contains(self.recovery_unlock_power_area, col, row)
                {
                    effects.extend(
                        self.apply_ui_mode_change(
                            broomie_core::UiMode::Power,
                            Some("Power Recovery"),
                        ),
                    );
                    return ActionDispatch::HandledSkipUpdateFlush(effects);
                }
                if let Some((tab, _)) = self
                    .tab_bar_areas
                    .iter()
                    .find(|(_, rect)| rect_contains(*rect, col, row))
                {
                    let target = *tab;
                    self.switch_to_tab(target);
                    effects.extend(self.effects_for_tab_entry());
                } else if let Some((sub_idx, _)) = self
                    .subview_bar_areas
                    .iter()
                    .find(|(_, rect)| rect_contains(*rect, col, row))
                    .map(|(i, r)| (*i, *r))
                {
                    effects.extend(self.select_subview_index(sub_idx));
                } else if let Some((radar_idx, _)) = self
                    .radar_subview_bar_areas
                    .iter()
                    .find(|(_, rect)| rect_contains(*rect, col, row))
                    .map(|(i, r)| (*i, *r))
                {
                    let order = [
                        RadarSubView::Writers,
                        RadarSubView::Growth,
                        RadarSubView::Audit,
                        RadarSubView::Sentinel,
                    ];
                    if let Some(&sub) = order.get(radar_idx) {
                        self.radar_subview = sub;
                        self.radar_selected = 0;
                        self.focus_pane = FocusPane::Master;
                        self.maybe_append_lazy_trash_scan(&mut effects);
                        self.mark_tab_selection_dirty(self.active_tab);
                        self.clamp_selections();
                    }
                } else if let Some(action) = self
                    .view_action_areas
                    .iter()
                    .find(|(_, rect)| rect_contains(*rect, col, row))
                    .map(|(act, _)| act.clone())
                {
                    return ActionDispatch::HandledSkipUpdateFlush(self.apply_action(action));
                } else if self.active_tab == TabId::Dashboard
                    && let Some((action_idx, _)) = self
                        .dashboard_action_areas
                        .iter()
                        .find(|(_, rect)| rect_contains(*rect, col, row))
                {
                    self.dashboard_action_selected = *action_idx;
                    effects.extend(self.enter_current_item());
                } else if self.active_tab == TabId::Disk
                    && self.disk_subview == DiskSubView::Tree
                    && let Some((seg_idx, _)) = self
                        .disk_breadcrumb_areas
                        .iter()
                        .find(|(_, rect)| rect_contains(*rect, col, row))
                {
                    let seg = *seg_idx;
                    let exited = self.disk_breadcrumb.get(seg).cloned();
                    self.disk_breadcrumb.truncate(seg);
                    if let Some(exited_name) = exited {
                        self.select_disk_child_by_name(&exited_name);
                    } else {
                        self.disk_selected = 0;
                    }
                } else if self.active_tab == TabId::Disk
                    && self.disk_subview == DiskSubView::Duplicates
                    && rect_contains(self.hygiene_body_area, col, row)
                {
                    self.focus_pane = FocusPane::Inspector;
                    let rel = row.saturating_sub(self.hygiene_body_area.y) as usize;
                    let item_offset = self.hygiene_list_state.offset();
                    let base_visual_row = self
                        .hygiene_row_map
                        .iter()
                        .position(|&idx| idx >= item_offset)
                        .unwrap_or(self.hygiene_row_map.len());
                    if let Some(&item_idx) = self
                        .hygiene_row_map
                        .get(base_visual_row.saturating_add(rel))
                    {
                        let len = self.hygiene_display_len();
                        if len > 0 {
                            self.hygiene_selected = item_idx.min(len - 1);
                        }
                    }
                } else if self.active_tab == TabId::Agents
                    && self.agents_subview == AgentsSubView::FlightRecorder
                    && !self.agents_catalog_open
                    && rect_contains(self.flight_firewall_body_area, col, row)
                {
                    self.flight_firewall_focused = true;
                    self.focus_pane = FocusPane::Master;
                    let rel = row.saturating_sub(self.flight_firewall_body_area.y) as usize;
                    let fw_len = self.mcp_firewall.as_ref().map_or(0, |r| r.alerts.len());
                    if fw_len > 0 {
                        self.firewall_selected = self
                            .firewall_list_state
                            .offset()
                            .saturating_add(rel)
                            .min(fw_len - 1);
                    }
                } else if self.active_tab == TabId::Monitor
                    && self.monitor_subview == MonitorSubView::Network
                    && rect_contains(self.network_anomaly_body_area, col, row)
                {
                    self.network_anomaly_focused = true;
                    self.focus_pane = FocusPane::Master;
                    let rel = row.saturating_sub(self.network_anomaly_body_area.y) as usize;
                    let anom_len = self.network_anomalies.len();
                    if anom_len > 0 {
                        self.network_anomaly_selected = self
                            .network_anomaly_list_state
                            .offset()
                            .saturating_add(rel)
                            .min(anom_len - 1);
                    }
                } else if self.active_tab == TabId::Monitor
                    && self.monitor_subview == MonitorSubView::Automation
                    && rect_contains(self.sleep_body_area, col, row)
                {
                    self.triggers_locks_focus = 1;
                    self.focus_pane = FocusPane::Master;
                    let rel = row.saturating_sub(self.sleep_body_area.y) as usize;
                    let len = self.app_sleep_states.len();
                    if len > 0 {
                        self.app_sleep_selected = self
                            .app_sleep_list_state
                            .offset()
                            .saturating_add(rel)
                            .min(len - 1);
                    }
                } else if self.active_tab == TabId::Monitor
                    && self.monitor_subview == MonitorSubView::Automation
                    && rect_contains(self.locks_body_area, col, row)
                {
                    self.triggers_locks_focus = 2;
                    self.focus_pane = FocusPane::Master;
                    let rel = row.saturating_sub(self.locks_body_area.y) as usize;
                    let len = self
                        .file_lock_report
                        .as_ref()
                        .map_or(0, |r| r.holders.len());
                    if len > 0 {
                        self.file_lock_selected = self
                            .file_lock_list_state
                            .offset()
                            .saturating_add(rel)
                            .min(len - 1);
                    }
                } else if rect_contains(self.list_body_area, col, row) {
                    if self.active_tab == TabId::Agents
                        && self.agents_subview == AgentsSubView::FlightRecorder
                        && !self.agents_catalog_open
                    {
                        self.flight_firewall_focused = false;
                        let rel = row.saturating_sub(self.list_body_area.y) as usize;
                        let offset = self.flight_list_state.offset();
                        self.set_selection_index(offset.saturating_add(rel));
                    } else if self.active_tab == TabId::Monitor
                        && self.monitor_subview == MonitorSubView::Network
                    {
                        self.network_anomaly_focused = false;
                        let rel = row.saturating_sub(self.list_body_area.y) as usize;
                        let offset = self.network_timeline_list_state.offset();
                        self.set_selection_index(offset.saturating_add(rel));
                    } else if self.active_tab == TabId::Monitor
                        && self.monitor_subview == MonitorSubView::Automation
                    {
                        self.triggers_locks_focus = 0;
                        let rel = row.saturating_sub(self.list_body_area.y) as usize;
                        let offset = self.trigger_rules_list_state.offset();
                        self.set_selection_index(offset.saturating_add(rel));
                    } else if self.active_tab == TabId::Agents
                        && self.agents_subview == AgentsSubView::Agents
                        && !self.agents_catalog_open
                    {
                        if let Some(path) = self
                            .agent_tree_state
                            .rendered_at(Position::new(col, row))
                            .map(|p| p.to_vec())
                            && let Some(&pid) = path.last()
                            && let Some(idx) = self
                                .flattened_agents()
                                .iter()
                                .position(|(_, n)| n.pid == pid)
                        {
                            self.agent_selected = idx;
                        }
                    } else if self.active_tab == TabId::Cleaner
                        && self.cleaner_subview == CleanerSubView::Items
                    {
                        let rel = row.saturating_sub(self.list_body_area.y) as usize;
                        let visual_row = self.cleaner_list_state.offset().saturating_add(rel);
                        if let Some(Some(item_idx)) = self.cleaner_row_map.get(visual_row).copied()
                        {
                            self.focus_pane = FocusPane::Master;
                            self.set_selection_index(item_idx);
                        }
                    } else if self.active_tab == TabId::DevCaches
                        && self.dev_subview == DevSubView::Caches
                    {
                        let rel = row.saturating_sub(self.list_body_area.y) as usize;
                        let visual_row = self.dev_list_state.offset().saturating_add(rel);
                        if let Some(Some(item_idx)) = self.dev_row_map.get(visual_row).copied() {
                            self.focus_pane = FocusPane::Master;
                            self.set_selection_index(item_idx);
                        }
                    } else if self.active_tab == TabId::DevCaches
                        && self.dev_subview == DevSubView::Docker
                    {
                        let rel = row.saturating_sub(self.list_body_area.y) as usize;
                        let visual_row = self.dev_docker_list_state.offset().saturating_add(rel);
                        if let Some(Some(item_idx)) = self.docker_row_map.get(visual_row).copied() {
                            self.focus_pane = FocusPane::Master;
                            self.set_selection_index(item_idx);
                        }
                    } else {
                        if self.active_tab == TabId::Disk
                            && self.disk_subview == DiskSubView::Duplicates
                        {
                            self.focus_pane = FocusPane::Master;
                        }
                        let rel = row.saturating_sub(self.list_body_area.y) as usize;
                        let offset = self.active_list_scroll_offset();
                        self.set_selection_index(offset.saturating_add(rel));
                    }
                }
            }
            Action::MouseScroll(delta) => {
                if self.is_scroll_modal_blocked() {
                    self.maybe_flush_pending_update_popup();
                    return ActionDispatch::HandledSkipUpdateFlush(effects);
                }
                self.move_selection(delta as isize);
            }
            Action::MouseScrollAt { delta, col, row } => {
                if self.is_scroll_modal_blocked() {
                    self.maybe_flush_pending_update_popup();
                    return ActionDispatch::HandledSkipUpdateFlush(effects);
                }
                let step = delta as isize;
                if self.show_help || self.uninstall_review.is_some() {
                    self.move_selection(step);
                } else if rect_contains(self.inspector_area, col, row) {
                    self.scroll_inspector(step);
                } else if rect_contains(self.hygiene_body_area, col, row) {
                    let len = self.hygiene_display_len();
                    if len > 0 {
                        self.hygiene_selected = shift_index(self.hygiene_selected, step, len);
                    }
                } else if self.active_tab == TabId::Agents
                    && self.agents_subview == AgentsSubView::FlightRecorder
                    && !self.agents_catalog_open
                    && rect_contains(self.flight_firewall_body_area, col, row)
                {
                    self.flight_firewall_focused = true;
                    let fw_len = self.mcp_firewall.as_ref().map_or(0, |r| r.alerts.len());
                    if fw_len > 0 {
                        self.firewall_selected = shift_index(self.firewall_selected, step, fw_len);
                    }
                } else if self.active_tab == TabId::Monitor
                    && self.monitor_subview == MonitorSubView::Network
                    && rect_contains(self.network_anomaly_body_area, col, row)
                {
                    self.network_anomaly_focused = true;
                    let anom_len = self.network_anomalies.len();
                    if anom_len > 0 {
                        self.network_anomaly_selected =
                            shift_index(self.network_anomaly_selected, step, anom_len);
                    }
                } else if self.active_tab == TabId::Monitor
                    && self.monitor_subview == MonitorSubView::Automation
                    && rect_contains(self.sleep_body_area, col, row)
                {
                    self.triggers_locks_focus = 1;
                    let len = self.app_sleep_states.len();
                    if len > 0 {
                        self.app_sleep_selected = shift_index(self.app_sleep_selected, step, len);
                    }
                } else if self.active_tab == TabId::Monitor
                    && self.monitor_subview == MonitorSubView::Automation
                    && rect_contains(self.locks_body_area, col, row)
                {
                    self.triggers_locks_focus = 2;
                    let len = self
                        .file_lock_report
                        .as_ref()
                        .map_or(0, |r| r.holders.len());
                    if len > 0 {
                        self.file_lock_selected = shift_index(self.file_lock_selected, step, len);
                    }
                } else if rect_contains(self.list_body_area, col, row) {
                    if self.active_tab == TabId::Agents
                        && self.agents_subview == AgentsSubView::FlightRecorder
                        && !self.agents_catalog_open
                    {
                        self.flight_firewall_focused = false;
                    } else if self.active_tab == TabId::Monitor
                        && self.monitor_subview == MonitorSubView::Network
                    {
                        self.network_anomaly_focused = false;
                    } else if self.active_tab == TabId::Monitor
                        && self.monitor_subview == MonitorSubView::Automation
                    {
                        self.triggers_locks_focus = 0;
                    }
                    self.move_master_selection(step);
                }
            }
            other => return ActionDispatch::Unhandled(other),
        }
        ActionDispatch::Handled(effects)
    }

    pub(super) fn is_scroll_modal_blocked(&self) -> bool {
        self.command_palette.is_some()
            || self.prompt_modal.is_some()
            || self.running_apps_modal.is_some()
            || self.elevation_modal.is_some()
            || self.confirm_modal.is_some()
    }

    pub(super) fn scroll_inspector(&mut self, delta: isize) {
        if delta < 0 {
            let step = delta.unsigned_abs().min(u16::MAX as usize) as u16;
            self.inspector_scroll = self.inspector_scroll.saturating_sub(step);
        } else {
            let step = (delta as usize).min(u16::MAX as usize) as u16;
            let next = self.inspector_scroll.saturating_add(step);
            self.inspector_scroll = match self.inspector_max_scroll {
                Some(max) => next.min(max),
                None => next,
            };
        }
    }

    pub(super) fn move_selection(&mut self, delta: isize) {
        if self.move_policy_envelope_overlay_selection(delta) {
            return;
        }
        if self.move_llm_overlay_selection(delta) {
            return;
        }
        if self.show_help {
            if delta < 0 {
                self.help_scroll = self
                    .help_scroll
                    .saturating_sub(delta.unsigned_abs().min(u16::MAX as usize) as u16);
            } else {
                let next = self
                    .help_scroll
                    .saturating_add((delta as usize).min(u16::MAX as usize) as u16);
                self.help_scroll = match self.help_max_scroll {
                    Some(max) => next.min(max),
                    None => next,
                };
            }
            return;
        }
        if self.uninstall_review.is_some() {
            let len = self
                .uninstall_review
                .as_ref()
                .map_or(0, |r| r.leftovers.len());
            if let Some(rev) = &mut self.uninstall_review {
                rev.selected_idx = shift_index(rev.selected_idx, delta, len);
            }
            return;
        }
        if self.command_palette.is_some() {
            let len = self.filtered_palette_commands().len();
            if let Some(p) = &mut self.command_palette {
                p.selected = shift_index(p.selected, delta, len);
            }
            return;
        }
        if self.focus_pane == FocusPane::Inspector {
            if !self.active_view_has_inspector() {
                self.focus_pane = FocusPane::Master;
                self.inspector_scroll = 0;
                self.inspector_max_scroll = None;
            } else if self.active_tab == TabId::Disk && self.disk_subview == DiskSubView::Duplicates
            {
                let len = self.hygiene_display_len();
                self.hygiene_selected = shift_index(self.hygiene_selected, delta, len);
                return;
            } else {
                self.scroll_inspector(delta);
                return;
            }
        }
        self.move_master_selection(delta);
    }

    pub(super) fn move_master_selection(&mut self, delta: isize) {
        self.inspector_scroll = 0;
        self.inspector_max_scroll = None;

        if self.show_logs_jobs_overlay {
            match self.logs_jobs_tab {
                LogsJobsOverlayTab::Logs => {
                    let len = self.filtered_diagnostic_logs().len();
                    self.logs_selected = shift_index(self.logs_selected, delta, len);
                }
                LogsJobsOverlayTab::Jobs => {
                    let len = self.overlay_jobs_count();
                    self.daemon_job_selected = shift_index(self.daemon_job_selected, delta, len);
                }
            }
            return;
        }

        match self.active_tab {
            TabId::Dashboard => {
                self.dashboard_action_selected = shift_index(
                    self.dashboard_action_selected,
                    delta,
                    DASHBOARD_ACTIONS_COUNT,
                );
            }
            TabId::Cleaner => match self.cleaner_subview {
                CleanerSubView::Items => {
                    let len = self.cleaner_items().len();
                    self.cleaner_selected = shift_index(self.cleaner_selected, delta, len);
                }
                CleanerSubView::OsTraces => {
                    let len = self.filtered_os_traces().len();
                    self.os_trace_selected = shift_index(self.os_trace_selected, delta, len);
                }
                CleanerSubView::DomainPrivacy => {
                    let len = self.filtered_browser_domains().len();
                    self.domain_selected = shift_index(self.domain_selected, delta, len);
                }
                CleanerSubView::CloudStorage => {
                    let len = self.cloud_clean_items().len();
                    self.cloud_selected = shift_index(self.cloud_selected, delta, len);
                }
                CleanerSubView::External => {
                    let len = self.filtered_external_volume_items().len();
                    self.external_volume_selected =
                        shift_index(self.external_volume_selected, delta, len);
                }
            },
            TabId::DevCaches => match self.dev_subview {
                DevSubView::Caches => {
                    let len = self.dev_items().len();
                    self.dev_selected = shift_index(self.dev_selected, delta, len);
                }
                DevSubView::Docker => {
                    let len = self.docker_items().len();
                    self.docker_selected = shift_index(self.docker_selected, delta, len);
                }
                DevSubView::AiModels => {
                    let len = self.ai_model_rows().len();
                    self.ai_model_selected = shift_index(self.ai_model_selected, delta, len);
                }
                DevSubView::AgentStorage => {
                    let len = self.filtered_agent_storage_entries().len();
                    self.agent_storage_selected =
                        shift_index(self.agent_storage_selected, delta, len);
                }
                DevSubView::GitHygiene => {
                    let len = self.git_hygiene_rows().len();
                    self.git_hygiene_selected = shift_index(self.git_hygiene_selected, delta, len);
                }
                DevSubView::DevInfra => {
                    let len = self.dev_infra_rows().len();
                    self.dev_infra_selected = shift_index(self.dev_infra_selected, delta, len);
                }
            },
            TabId::Disk => {
                if self.disk_subview == DiskSubView::Duplicates && self.media_dupe_mode {
                    let len = self.flattened_media_dupe_rows().len();
                    self.media_cursor = shift_index(self.media_cursor, delta, len);
                } else if self.disk_subview == DiskSubView::Basket {
                    let len = self.collector_basket.len();
                    self.disk_basket_selected = shift_index(self.disk_basket_selected, delta, len);
                } else if self.disk_subview == DiskSubView::Insights {
                    let len = self.hidden_space_insights.len();
                    self.disk_insights_selected =
                        shift_index(self.disk_insights_selected, delta, len);
                } else {
                    let len = match self.disk_subview {
                        DiskSubView::Tree => self.disk_tree_selectable_len(),
                        DiskSubView::LargeOld => self.filtered_large_files().len(),
                        DiskSubView::Duplicates => self.flattened_dupe_rows().len(),
                        DiskSubView::Basket | DiskSubView::Insights => 0,
                    };
                    self.disk_selected = shift_index(self.disk_selected, delta, len);
                }
            }
            TabId::Agents => {
                if self.agents_catalog_open {
                    let len = self.filtered_agent_catalog().len();
                    self.agents_catalog_selected =
                        shift_index(self.agents_catalog_selected, delta, len);
                } else {
                    match self.agents_subview {
                        AgentsSubView::Agents => {
                            let len = self.flattened_agents().len();
                            self.agent_selected = shift_index(self.agent_selected, delta, len);
                        }
                        AgentsSubView::UsageCost => {
                            let len = self
                                .agent_usage
                                .as_ref()
                                .map_or(0, |r| r.by_harness.len().max(r.by_project.len()));
                            self.agent_usage_selected =
                                shift_index(self.agent_usage_selected, delta, len);
                        }
                        AgentsSubView::McpSecurity => {
                            let len = self
                                .mcp_security
                                .as_ref()
                                .map_or(0, |r| r.findings.len().max(r.servers.len()));
                            self.mcp_sec_selected = shift_index(self.mcp_sec_selected, delta, len);
                        }
                        AgentsSubView::FlightRecorder => {
                            let len = self.flight_sessions.len();
                            let fw_len = self.mcp_firewall.as_ref().map_or(0, |r| r.alerts.len());
                            if self.flight_firewall_focused || (len == 0 && fw_len > 0) {
                                self.firewall_selected =
                                    shift_index(self.firewall_selected, delta, fw_len);
                            } else {
                                self.flight_selected =
                                    shift_index(self.flight_selected, delta, len);
                            }
                        }
                        AgentsSubView::Proposals => {
                            let len = self.signed_proposals.len();
                            self.proposal_selected =
                                shift_index(self.proposal_selected, delta, len);
                        }
                    }
                }
            }
            TabId::JunkRadar => {
                let len = self.radar_list_len();
                self.radar_selected = shift_index(self.radar_selected, delta, len);
            }
            TabId::Apps | TabId::Optimize => match self.tools_subview {
                ToolsSubView::Apps => {
                    let len = self.filtered_installed_apps().len();
                    let next = shift_index(self.tools_selected, delta, len);
                    self.set_tools_cursor(ToolsSubView::Apps, next);
                }
                ToolsSubView::Startup => {
                    let len = self.filtered_startup_entries().len();
                    let next = shift_index(self.tools_selected, delta, len);
                    self.set_tools_cursor(ToolsSubView::Startup, next);
                }
                ToolsSubView::Optimize => {
                    let len = self.filtered_optimizations().len();
                    let next = shift_index(self.tools_selected, delta, len);
                    self.set_tools_cursor(ToolsSubView::Optimize, next);
                }
                ToolsSubView::Persistence => {
                    let len = self.filtered_persistence_entries().len();
                    self.persistence_selected = shift_index(self.persistence_selected, delta, len);
                }
                ToolsSubView::Secrets => {
                    let len = self.filtered_secret_findings().len();
                    self.secret_selected = shift_index(self.secret_selected, delta, len);
                }
                ToolsSubView::Privacy => {
                    let len = self.filtered_privacy_permissions().len();
                    self.privacy_selected = shift_index(self.privacy_selected, delta, len);
                }
                ToolsSubView::Upgrades => {
                    let len = self.filtered_upgrade_items().len();
                    let next = shift_index(self.tools_selected, delta, len);
                    self.set_tools_cursor(ToolsSubView::Upgrades, next);
                }
                ToolsSubView::Orphans => {
                    let len = self.filtered_orphaned_app_data().len();
                    self.orphan_selected = shift_index(self.orphan_selected, delta, len);
                }
                ToolsSubView::Extensions => {
                    let len = self.filtered_browser_extensions().len();
                    self.extension_selected = shift_index(self.extension_selected, delta, len);
                }
                ToolsSubView::Permissions => {
                    let len = self.system_permissions.entries.len();
                    self.permissions_selected = shift_index(self.permissions_selected, delta, len);
                }
            },
            TabId::Settings => {
                let len = self.visible_settings_rows().len();
                self.settings_selected = shift_index(self.settings_selected, delta, len);
            }
            TabId::Schedules => {
                let profiles = self.hygiene_profiles_list();
                let prof_count = profiles.len();
                if self.schedules_focus_right {
                    if let Some(prof) = profiles.get(crate::app::clamp_index(
                        self.hygiene_profile_selected,
                        prof_count,
                    )) {
                        let rlen = crate::views::schedules::schedules_right_rows(prof).len();
                        self.schedules_right_row =
                            shift_index(self.schedules_right_row, delta, rlen);
                    }
                } else {
                    let left_len = prof_count + crate::views::schedules::SCHEDULES_SMART_CARE_ROWS;
                    self.schedules_left_row = shift_index(self.schedules_left_row, delta, left_len);
                    if self.schedules_left_row < prof_count {
                        self.hygiene_profile_selected = self.schedules_left_row;
                        self.schedules_right_row = 0;
                        self.inspector_scroll = 0;
                    }
                }
            }
            TabId::Update | TabId::About => {
                self.scroll_inspector(delta);
            }
            TabId::Monitor => match self.monitor_subview {
                MonitorSubView::Overview => {
                    let hot_len = self.top_hot_processes(5).len();
                    if hot_len > 0 {
                        self.monitor_selected = shift_index(self.monitor_selected, delta, hot_len);
                    } else {
                        self.scroll_inspector(delta);
                    }
                }
                MonitorSubView::Processes => {
                    if self.process_inspector_open && self.focus_pane == FocusPane::Inspector {
                        self.scroll_inspector(delta);
                    } else if self.monitor_app_groups_mode
                        || self.process_view_mode == crate::app::ProcessViewMode::GroupedApps
                    {
                        let len = self.filtered_aggregated_apps().len();
                        self.aggregated_apps_selected =
                            shift_index(self.aggregated_apps_selected, delta, len);
                    } else if self.process_view_mode == crate::app::ProcessViewMode::Tree {
                        let len = self.process_tree_rows().len();
                        self.monitor_selected = shift_index(self.monitor_selected, delta, len);
                    } else {
                        let len = self.filtered_top_processes().len();
                        self.monitor_selected = shift_index(self.monitor_selected, delta, len);
                    }
                }
                MonitorSubView::Network => {
                    if self.monitor_network_ports_view {
                        let ports_len = self.filtered_listening_ports().len();
                        self.listening_ports_selected =
                            shift_index(self.listening_ports_selected, delta, ports_len);
                        return;
                    }
                    let anom_len = self.network_anomalies.len();
                    let bucket_len = self
                        .network_timeline
                        .as_ref()
                        .map_or(0, |t| t.buckets.len());
                    let bw_len = self.filtered_bandwidth_processes().len();
                    if (self.network_anomaly_focused || (bucket_len == 0 && bw_len == 0))
                        && anom_len > 0
                    {
                        self.network_anomaly_selected =
                            shift_index(self.network_anomaly_selected, delta, anom_len);
                    } else if bw_len > 0 && !self.network_anomaly_focused && bucket_len == 0 {
                        self.bandwidth_selected =
                            shift_index(self.bandwidth_selected, delta, bw_len);
                    } else if bucket_len > 0 {
                        self.network_timeline_scrub_idx =
                            shift_index(self.network_timeline_scrub_idx, delta, bucket_len);
                    } else {
                        self.bandwidth_selected =
                            shift_index(self.bandwidth_selected, delta, bw_len);
                    }
                }
                MonitorSubView::Automation => {
                    let trig_len = self.trigger_rules.len();
                    let sleep_len = self.app_sleep_states.len();
                    let lock_len = self
                        .file_lock_report
                        .as_ref()
                        .map_or(0, |r| r.holders.len());
                    match self.triggers_locks_focus {
                        1 if sleep_len > 0 => {
                            self.app_sleep_selected =
                                shift_index(self.app_sleep_selected, delta, sleep_len);
                        }
                        2 if lock_len > 0 => {
                            self.file_lock_selected =
                                shift_index(self.file_lock_selected, delta, lock_len);
                        }
                        0 if trig_len > 0 => {
                            self.trigger_rule_selected =
                                shift_index(self.trigger_rule_selected, delta, trig_len);
                        }
                        _ if trig_len > 0 => {
                            self.trigger_rule_selected =
                                shift_index(self.trigger_rule_selected, delta, trig_len);
                        }
                        _ if sleep_len > 0 => {
                            self.app_sleep_selected =
                                shift_index(self.app_sleep_selected, delta, sleep_len);
                        }
                        _ if lock_len > 0 => {
                            self.file_lock_selected =
                                shift_index(self.file_lock_selected, delta, lock_len);
                        }
                        _ => self.scroll_inspector(delta),
                    }
                }
                MonitorSubView::Hardware => {
                    self.scroll_inspector(delta);
                }
            },
            TabId::Recovery => match self.recovery_subview {
                RecoverySubView::TrashUndo => {
                    let len = self.filtered_recovery_trash_items().len();
                    self.recovery_trash_selected =
                        shift_index(self.recovery_trash_selected, delta, len);
                }
                RecoverySubView::Snapshots => {
                    if self.recovery_snapshot_browsing.is_some() {
                        let has_parent = !self.recovery_snapshot_rel_path.as_os_str().is_empty();
                        let len = self.recovery_snapshot_entries.len() + usize::from(has_parent);
                        self.recovery_snapshot_entry_selected =
                            shift_index(self.recovery_snapshot_entry_selected, delta, len);
                    } else {
                        let len = self.recovery_snapshots.len();
                        self.recovery_snapshot_selected =
                            shift_index(self.recovery_snapshot_selected, delta, len);
                    }
                }
                RecoverySubView::DeepScan => {
                    let cand_len =
                        if self.recovery_view_tree_mode && !self.recovery_virtual_tree.is_empty() {
                            self.recovery_virtual_tree_rows().len()
                        } else {
                            self.filtered_recovery_candidates().len()
                        };
                    if cand_len > 0 {
                        self.recovery_candidate_selected =
                            shift_index(self.recovery_candidate_selected, delta, cand_len);
                    } else {
                        let drv_len = self.recovery_drives.len();
                        self.recovery_drive_selected =
                            shift_index(self.recovery_drive_selected, delta, drv_len);
                    }
                }
                RecoverySubView::SessionsImaging => {
                    let len = self.recovery_sessions.len();
                    self.recovery_session_selected =
                        shift_index(self.recovery_session_selected, delta, len);
                }
                RecoverySubView::Partitions => {
                    let len = self.filtered_lost_partitions().len();
                    self.lost_partition_selected =
                        shift_index(self.lost_partition_selected, delta, len);
                }
                RecoverySubView::Vault => {
                    let len = self.filtered_vault_entries().len();
                    self.vault_selected = shift_index(self.vault_selected, delta, len);
                }
                RecoverySubView::Quarantine => {
                    let len = self.filtered_quarantine_entries().len();
                    self.quarantine_selected = shift_index(self.quarantine_selected, delta, len);
                }
            },
        }
    }

    pub(super) fn active_list_scroll_offset(&self) -> usize {
        if self.show_logs_jobs_overlay {
            return match self.logs_jobs_tab {
                LogsJobsOverlayTab::Logs => self.logs_table_state.offset(),
                LogsJobsOverlayTab::Jobs => self.overlay_jobs_table_state.offset(),
            };
        }
        match self.active_tab {
            TabId::Cleaner => match self.cleaner_subview {
                CleanerSubView::Items => self.cleaner_list_state.offset(),
                CleanerSubView::OsTraces => self.cleaner_os_traces_list_state.offset(),
                CleanerSubView::DomainPrivacy => self.cleaner_domains_list_state.offset(),
                CleanerSubView::CloudStorage => self.cleaner_cloud_list_state.offset(),
                CleanerSubView::External => self.external_volume_list_state.offset(),
            },
            TabId::DevCaches => match self.dev_subview {
                DevSubView::Caches => self.dev_list_state.offset(),
                DevSubView::Docker => self.dev_docker_list_state.offset(),
                DevSubView::AiModels => self.dev_ai_models_list_state.offset(),
                DevSubView::AgentStorage => self.dev_agent_storage_list_state.offset(),
                DevSubView::GitHygiene => self.dev_git_hygiene_list_state.offset(),
                DevSubView::DevInfra => self.dev_infra_list_state.offset(),
            },
            TabId::Disk => match self.disk_subview {
                DiskSubView::Tree => {
                    if self.disk_view_mode == SpaceLensViewMode::FlatFiles {
                        self.disk_flat_table_state.offset()
                    } else if self.disk_bar_mode {
                        self.disk_bar_list_state.offset()
                    } else {
                        self.disk_tree_table_state.offset()
                    }
                }
                DiskSubView::LargeOld => self.disk_large_table_state.offset(),
                DiskSubView::Duplicates => {
                    if self.focus_pane == FocusPane::Inspector {
                        self.hygiene_list_state.offset()
                    } else if self.media_dupe_mode {
                        self.disk_media_dupes_list_state.offset()
                    } else {
                        self.disk_dupes_list_state.offset()
                    }
                }
                DiskSubView::Basket => self.disk_basket_list_state.offset(),
                DiskSubView::Insights => self.disk_insights_list_state.offset(),
            },
            TabId::Monitor => match self.monitor_subview {
                MonitorSubView::Overview => 0,
                MonitorSubView::Processes => {
                    if self.monitor_app_groups_mode
                        || self.process_view_mode == crate::app::ProcessViewMode::GroupedApps
                    {
                        self.monitor_apps_table_state.offset()
                    } else {
                        self.monitor_table_state.offset()
                    }
                }
                MonitorSubView::Hardware => 0,
                MonitorSubView::Network => {
                    let bucket_len = self
                        .network_timeline
                        .as_ref()
                        .map_or(0, |t| t.buckets.len());
                    if (self.network_anomaly_focused || bucket_len == 0)
                        && !self.network_anomalies.is_empty()
                    {
                        self.network_anomaly_list_state.offset()
                    } else if bucket_len > 0 {
                        self.network_timeline_list_state.offset()
                    } else {
                        self.monitor_bandwidth_table_state.offset()
                    }
                }
                MonitorSubView::Automation => match self.triggers_locks_focus {
                    1 => self.app_sleep_list_state.offset(),
                    2 => self.file_lock_list_state.offset(),
                    _ => self.trigger_rules_list_state.offset(),
                },
            },
            TabId::Agents => {
                if self.agents_catalog_open {
                    self.agents_catalog_list_state.offset()
                } else {
                    match self.agents_subview {
                        AgentsSubView::Agents => self.agent_tree_state.get_offset(),
                        AgentsSubView::UsageCost => self.agent_usage_list_state.offset(),
                        AgentsSubView::McpSecurity => self.mcp_sec_list_state.offset(),
                        AgentsSubView::FlightRecorder => {
                            if self.flight_firewall_focused
                                || (self.flight_sessions.is_empty()
                                    && self
                                        .mcp_firewall
                                        .as_ref()
                                        .is_some_and(|r| !r.alerts.is_empty()))
                            {
                                self.firewall_list_state.offset()
                            } else {
                                self.flight_list_state.offset()
                            }
                        }
                        AgentsSubView::Proposals => self.proposal_list_state.offset(),
                    }
                }
            }
            TabId::JunkRadar => self.radar_scroll_offset(),
            TabId::Apps | TabId::Optimize => match self.tools_subview {
                ToolsSubView::Apps => self.tools_apps_table_state.offset(),
                ToolsSubView::Startup => self.tools_startup_table_state.offset(),
                ToolsSubView::Optimize => self.tools_optimize_list_state.offset(),
                ToolsSubView::Persistence => self.tools_persistence_table_state.offset(),
                ToolsSubView::Secrets => self.tools_secrets_table_state.offset(),
                ToolsSubView::Privacy => self.tools_privacy_table_state.offset(),
                ToolsSubView::Upgrades => self.tools_upgrades_table_state.offset(),
                ToolsSubView::Orphans => self.tools_orphans_table_state.offset(),
                ToolsSubView::Extensions => self.tools_extensions_table_state.offset(),
                ToolsSubView::Permissions => self.tools_permissions_list_state.offset(),
            },
            TabId::Settings => self.tools_settings_list_state.offset(),
            TabId::Schedules => 0,
            TabId::Update | TabId::About => 0,
            TabId::Dashboard => 0,
            TabId::Recovery => match self.recovery_subview {
                RecoverySubView::DeepScan if !self.recovery_candidates.is_empty() => {
                    self.recovery_table_state.offset()
                }
                RecoverySubView::Partitions => self.recovery_partitions_table_state.offset(),
                RecoverySubView::Vault => self.recovery_vault_list_state.offset(),
                RecoverySubView::Quarantine => self.recovery_quarantine_list_state.offset(),
                _ => self.recovery_list_state.offset(),
            },
        }
    }

    pub(super) fn select_subview_index(&mut self, idx: usize) -> Vec<TuiEffect> {
        self.focus_pane = FocusPane::Master;
        self.inspector_scroll = 0;
        self.inspector_max_scroll = None;
        let mut effects = Vec::new();
        match self.active_tab {
            TabId::Cleaner => {
                let order = [
                    CleanerSubView::Items,
                    CleanerSubView::OsTraces,
                    CleanerSubView::DomainPrivacy,
                    CleanerSubView::CloudStorage,
                    CleanerSubView::External,
                ];
                if let Some(&sub) = order.get(idx) {
                    self.cleaner_subview = sub;
                    effects.extend(self.effects_for_cleaner_subview());
                }
            }
            TabId::DevCaches => {
                let order = DevSubView::visible_list(self.ui_mode());
                if let Some(&sub) = order.get(idx) {
                    self.dev_subview = sub;
                    effects.extend(self.effects_for_dev_subview());
                }
            }
            TabId::Disk => {
                let order = [
                    DiskSubView::Tree,
                    DiskSubView::LargeOld,
                    DiskSubView::Duplicates,
                    DiskSubView::Basket,
                    DiskSubView::Insights,
                ];
                if let Some(&sub) = order.get(idx) {
                    self.disk_subview = sub;
                    self.disk_selected = 0;
                    self.media_cursor = 0;
                    effects.extend(self.effects_for_disk_subview());
                }
            }
            TabId::Agents => {
                let order = AgentsSubView::visible_list(self.ui_mode());
                if let Some(&sub) = order.get(idx) {
                    self.agents_subview = sub;
                    effects.extend(self.effects_for_agents_subview());
                }
            }
            TabId::Monitor => {
                let order = MonitorSubView::visible_list(self.ui_mode());
                if let Some(&sub) = order.get(idx) {
                    self.monitor_subview = sub;
                    effects.extend(self.effects_for_monitor_subview());
                }
            }
            TabId::JunkRadar => {
                let order = [
                    RadarSubView::Writers,
                    RadarSubView::Growth,
                    RadarSubView::Audit,
                    RadarSubView::Sentinel,
                ];
                if let Some(&sub) = order.get(idx) {
                    self.radar_subview = sub;
                    self.radar_selected = 0;
                }
            }
            TabId::Apps => {
                let mode = self.ui_mode();
                let order: Vec<_> = APPS_SUBVIEWS
                    .iter()
                    .copied()
                    .filter(|s| s.visible_in(mode))
                    .collect();
                if let Some(&sub) = order.get(idx) {
                    self.switch_tools_subview(sub);
                    self.last_apps_subview = sub;
                    effects.extend(self.effects_for_tools_subview());
                }
            }
            TabId::Optimize => {
                let mode = self.ui_mode();
                let order: Vec<_> = OPTIMIZE_SUBVIEWS
                    .iter()
                    .copied()
                    .filter(|s| s.visible_in(mode))
                    .collect();
                if let Some(&sub) = order.get(idx) {
                    self.switch_tools_subview(sub);
                    self.last_optimize_subview = sub;
                    effects.extend(self.effects_for_tools_subview());
                }
            }
            TabId::Recovery => {
                let order = RecoverySubView::visible_list(self.ui_mode());
                if let Some(&sub) = order.get(idx) {
                    self.recovery_subview = sub;
                    effects.extend(self.effects_for_recovery_subview());
                }
            }
            _ => {}
        }
        self.mark_tab_selection_dirty(self.active_tab);
        self.clamp_selections();
        effects
    }

    pub(super) fn set_selection_index(&mut self, index: usize) {
        self.inspector_scroll = 0;
        self.inspector_max_scroll = None;
        if self.show_logs_jobs_overlay {
            match self.logs_jobs_tab {
                LogsJobsOverlayTab::Logs => {
                    let len = self.filtered_diagnostic_logs().len();
                    if len > 0 {
                        self.logs_selected = index.min(len - 1);
                    }
                }
                LogsJobsOverlayTab::Jobs => {
                    let len = self.overlay_jobs_count();
                    if len > 0 {
                        self.daemon_job_selected = index.min(len - 1);
                    }
                }
            }
            return;
        }
        match self.active_tab {
            TabId::Cleaner => match self.cleaner_subview {
                CleanerSubView::Items => {
                    let len = self.cleaner_items().len();
                    if len > 0 {
                        self.cleaner_selected = index.min(len - 1);
                    }
                }
                CleanerSubView::OsTraces => {
                    let len = self.filtered_os_traces().len();
                    if len > 0 {
                        self.os_trace_selected = index.min(len - 1);
                    }
                }
                CleanerSubView::DomainPrivacy => {
                    let len = self.filtered_browser_domains().len();
                    if len > 0 {
                        self.domain_selected = index.min(len - 1);
                    }
                }
                CleanerSubView::CloudStorage => {
                    let len = self.cloud_clean_items().len();
                    if len > 0 {
                        self.cloud_selected = index.min(len - 1);
                    }
                }
                CleanerSubView::External => {
                    let len = self.filtered_external_volume_items().len();
                    if len > 0 {
                        self.external_volume_selected = index.min(len - 1);
                    }
                }
            },
            TabId::DevCaches => match self.dev_subview {
                DevSubView::Caches => {
                    let len = self.dev_items().len();
                    if len > 0 {
                        self.dev_selected = index.min(len - 1);
                    }
                }
                DevSubView::Docker => {
                    let len = self.docker_items().len();
                    if len > 0 {
                        self.docker_selected = index.min(len - 1);
                    }
                }
                DevSubView::AiModels => {
                    let len = self.ai_model_rows().len();
                    if len > 0 {
                        self.ai_model_selected = index.min(len - 1);
                    }
                }
                DevSubView::AgentStorage => {
                    let len = self.filtered_agent_storage_entries().len();
                    if len > 0 {
                        self.agent_storage_selected = index.min(len - 1);
                    }
                }
                DevSubView::GitHygiene => {
                    let len = self.git_hygiene_rows().len();
                    if len > 0 {
                        self.git_hygiene_selected = index.min(len - 1);
                    }
                }
                DevSubView::DevInfra => {
                    let len = self.dev_infra_rows().len();
                    if len > 0 {
                        self.dev_infra_selected = index.min(len - 1);
                    }
                }
            },
            TabId::Disk => {
                if self.disk_subview == DiskSubView::Duplicates && self.media_dupe_mode {
                    let len = self.flattened_media_dupe_rows().len();
                    if len > 0 {
                        self.media_cursor = index.min(len - 1);
                    }
                } else if self.disk_subview == DiskSubView::Basket {
                    let len = self.collector_basket.len();
                    if len > 0 {
                        self.disk_basket_selected = index.min(len - 1);
                    }
                } else if self.disk_subview == DiskSubView::Insights {
                    let len = self.hidden_space_insights.len();
                    if len > 0 {
                        self.disk_insights_selected = index.min(len - 1);
                    }
                } else {
                    let len = match self.disk_subview {
                        DiskSubView::Tree => self.disk_tree_selectable_len(),
                        DiskSubView::LargeOld => self.filtered_large_files().len(),
                        DiskSubView::Duplicates => self.flattened_dupe_rows().len(),
                        DiskSubView::Basket | DiskSubView::Insights => 0,
                    };
                    if len > 0 {
                        self.disk_selected = index.min(len - 1);
                    }
                }
            }
            TabId::Agents => {
                if self.agents_catalog_open {
                    let len = self.filtered_agent_catalog().len();
                    if len > 0 {
                        self.agents_catalog_selected = index.min(len - 1);
                    }
                } else {
                    match self.agents_subview {
                        AgentsSubView::Agents => {
                            let len = self.flattened_agents().len();
                            if len > 0 {
                                self.agent_selected = index.min(len - 1);
                            }
                        }
                        AgentsSubView::UsageCost => {
                            let len = self
                                .agent_usage
                                .as_ref()
                                .map_or(0, |r| r.by_harness.len().max(r.by_project.len()));
                            if len > 0 {
                                self.agent_usage_selected = index.min(len - 1);
                            }
                        }
                        AgentsSubView::McpSecurity => {
                            let len = self
                                .mcp_security
                                .as_ref()
                                .map_or(0, |r| r.findings.len().max(r.servers.len()));
                            if len > 0 {
                                self.mcp_sec_selected = index.min(len - 1);
                            }
                        }
                        AgentsSubView::FlightRecorder => {
                            let len = self.flight_sessions.len();
                            let fw_len = self.mcp_firewall.as_ref().map_or(0, |r| r.alerts.len());
                            if self.flight_firewall_focused || (len == 0 && fw_len > 0) {
                                if fw_len > 0 {
                                    self.firewall_selected = index.min(fw_len - 1);
                                }
                            } else if len > 0 {
                                self.flight_selected = index.min(len - 1);
                            }
                        }
                        AgentsSubView::Proposals => {
                            let len = self.signed_proposals.len();
                            if len > 0 {
                                self.proposal_selected = index.min(len - 1);
                            }
                        }
                    }
                }
            }
            TabId::Apps | TabId::Optimize => match self.tools_subview {
                ToolsSubView::Apps => {
                    let len = self.filtered_installed_apps().len();
                    if len > 0 {
                        self.set_tools_cursor(ToolsSubView::Apps, index.min(len - 1));
                    }
                }
                ToolsSubView::Startup => {
                    let len = self.filtered_startup_entries().len();
                    if len > 0 {
                        self.set_tools_cursor(ToolsSubView::Startup, index.min(len - 1));
                    }
                }
                ToolsSubView::Optimize => {
                    let len = self.filtered_optimizations().len();
                    if len > 0 {
                        self.set_tools_cursor(ToolsSubView::Optimize, index.min(len - 1));
                    }
                }
                ToolsSubView::Persistence => {
                    let len = self.filtered_persistence_entries().len();
                    if len > 0 {
                        self.persistence_selected = index.min(len - 1);
                    }
                }
                ToolsSubView::Secrets => {
                    let len = self.filtered_secret_findings().len();
                    if len > 0 {
                        self.secret_selected = index.min(len - 1);
                    }
                }
                ToolsSubView::Privacy => {
                    let len = self.filtered_privacy_permissions().len();
                    if len > 0 {
                        self.privacy_selected = index.min(len - 1);
                    }
                }
                ToolsSubView::Upgrades => {
                    let len = self.filtered_upgrade_items().len();
                    if len > 0 {
                        self.set_tools_cursor(ToolsSubView::Upgrades, index.min(len - 1));
                    }
                }
                ToolsSubView::Orphans => {
                    let len = self.filtered_orphaned_app_data().len();
                    if len > 0 {
                        self.orphan_selected = index.min(len - 1);
                    }
                }
                ToolsSubView::Extensions => {
                    let len = self.filtered_browser_extensions().len();
                    if len > 0 {
                        self.extension_selected = index.min(len - 1);
                    }
                }
                ToolsSubView::Permissions => {
                    let len = self.system_permissions.entries.len();
                    if len > 0 {
                        self.permissions_selected = index.min(len - 1);
                    }
                }
            },
            TabId::Settings => {
                let len = self.visible_settings_rows().len();
                if len > 0 {
                    self.settings_selected = index.min(len - 1);
                }
            }
            TabId::JunkRadar => {
                let len = self.radar_list_len();
                if len > 0 {
                    self.radar_selected = index.min(len - 1);
                }
            }
            TabId::Monitor => match self.monitor_subview {
                MonitorSubView::Overview => {
                    let len = self.top_hot_processes(5).len();
                    if len > 0 {
                        self.monitor_selected = index.min(len - 1);
                    }
                }
                MonitorSubView::Processes => {
                    if self.monitor_app_groups_mode
                        || self.process_view_mode == crate::app::ProcessViewMode::GroupedApps
                    {
                        let len = self.filtered_aggregated_apps().len();
                        if len > 0 {
                            self.aggregated_apps_selected = index.min(len - 1);
                        }
                    } else if self.process_view_mode == crate::app::ProcessViewMode::Tree {
                        let len = self.process_tree_rows().len();
                        if len > 0 {
                            self.monitor_selected = index.min(len - 1);
                        }
                    } else {
                        let len = self.filtered_top_processes().len();
                        if len > 0 {
                            self.monitor_selected = index.min(len - 1);
                        }
                    }
                }
                MonitorSubView::Network => {
                    if self.monitor_network_ports_view {
                        let ports_len = self.filtered_listening_ports().len();
                        if ports_len > 0 {
                            self.listening_ports_selected = index.min(ports_len - 1);
                        }
                        return;
                    }
                    let anom_len = self.network_anomalies.len();
                    let bucket_len = self
                        .network_timeline
                        .as_ref()
                        .map_or(0, |t| t.buckets.len());
                    let bw_len = self.filtered_bandwidth_processes().len();
                    if (self.network_anomaly_focused || (bucket_len == 0 && bw_len == 0))
                        && anom_len > 0
                    {
                        self.network_anomaly_selected = index.min(anom_len - 1);
                    } else if bw_len > 0 && !self.network_anomaly_focused && bucket_len == 0 {
                        self.bandwidth_selected = index.min(bw_len - 1);
                    } else if bucket_len > 0 {
                        self.network_timeline_scrub_idx = index.min(bucket_len - 1);
                    }
                }
                MonitorSubView::Automation => {
                    let trig_len = self.trigger_rules.len();
                    let sleep_len = self.app_sleep_states.len();
                    let lock_len = self
                        .file_lock_report
                        .as_ref()
                        .map_or(0, |r| r.holders.len());
                    match self.triggers_locks_focus {
                        1 if sleep_len > 0 => {
                            self.app_sleep_selected = index.min(sleep_len - 1);
                        }
                        2 if lock_len > 0 => {
                            self.file_lock_selected = index.min(lock_len - 1);
                        }
                        0 if trig_len > 0 => {
                            self.trigger_rule_selected = index.min(trig_len - 1);
                        }
                        _ if trig_len > 0 => {
                            self.trigger_rule_selected = index.min(trig_len - 1);
                        }
                        _ if sleep_len > 0 => {
                            self.app_sleep_selected = index.min(sleep_len - 1);
                        }
                        _ if lock_len > 0 => {
                            self.file_lock_selected = index.min(lock_len - 1);
                        }
                        _ => {}
                    }
                }
                MonitorSubView::Hardware => {}
            },
            TabId::Recovery => match self.recovery_subview {
                RecoverySubView::TrashUndo => {
                    let len = self.filtered_recovery_trash_items().len();
                    if len > 0 {
                        self.recovery_trash_selected = index.min(len - 1);
                    }
                }
                RecoverySubView::Snapshots => {
                    if self.recovery_snapshot_browsing.is_some() {
                        let has_parent = !self.recovery_snapshot_rel_path.as_os_str().is_empty();
                        let len = self.recovery_snapshot_entries.len() + usize::from(has_parent);
                        if len > 0 {
                            self.recovery_snapshot_entry_selected = index.min(len - 1);
                        }
                    } else {
                        let len = self.recovery_snapshots.len();
                        if len > 0 {
                            self.recovery_snapshot_selected = index.min(len - 1);
                        }
                    }
                }
                RecoverySubView::DeepScan => {
                    let cand_len =
                        if self.recovery_view_tree_mode && !self.recovery_virtual_tree.is_empty() {
                            self.recovery_virtual_tree_rows().len()
                        } else {
                            self.filtered_recovery_candidates().len()
                        };
                    if cand_len > 0 {
                        self.recovery_candidate_selected = index.min(cand_len - 1);
                    } else {
                        let drv_len = self.recovery_drives.len();
                        if drv_len > 0 {
                            self.recovery_drive_selected = index.min(drv_len - 1);
                        }
                    }
                }
                RecoverySubView::SessionsImaging => {
                    let len = self.recovery_sessions.len();
                    if len > 0 {
                        self.recovery_session_selected = index.min(len - 1);
                    }
                }
                RecoverySubView::Partitions => {
                    let len = self.filtered_lost_partitions().len();
                    if len > 0 {
                        self.lost_partition_selected = index.min(len - 1);
                    }
                }
                RecoverySubView::Vault => {
                    let len = self.filtered_vault_entries().len();
                    if len > 0 {
                        self.vault_selected = index.min(len - 1);
                    }
                }
                RecoverySubView::Quarantine => {
                    let len = self.filtered_quarantine_entries().len();
                    if len > 0 {
                        self.quarantine_selected = index.min(len - 1);
                    }
                }
            },
            _ => {}
        }
    }

    pub(super) fn switch_subview(&mut self, dir: isize) -> Vec<TuiEffect> {
        if self.show_logs_jobs_overlay {
            if self.logs_jobs_tab == LogsJobsOverlayTab::Logs {
                let order = [LogFilter::All, LogFilter::Errors, LogFilter::Warnings];
                let idx = order
                    .iter()
                    .position(|&f| f == self.log_filter)
                    .unwrap_or(0);
                self.log_filter = order[shift_wrap(idx, dir, order.len())];
                self.mark_dirty_and_clamp_selections();
            }
            return Vec::new();
        }
        self.focus_pane = FocusPane::Master;
        self.inspector_scroll = 0;
        self.inspector_max_scroll = None;
        let mut effects = Vec::new();
        match self.active_tab {
            TabId::Cleaner => {
                let order = [
                    CleanerSubView::Items,
                    CleanerSubView::OsTraces,
                    CleanerSubView::DomainPrivacy,
                    CleanerSubView::CloudStorage,
                    CleanerSubView::External,
                ];
                let idx = order
                    .iter()
                    .position(|&v| v == self.cleaner_subview)
                    .unwrap_or(0);
                self.cleaner_subview = order[shift_wrap(idx, dir, order.len())];
                effects.extend(self.effects_for_cleaner_subview());
            }
            TabId::DevCaches => {
                let order = DevSubView::visible_list(self.ui_mode());
                let idx = order
                    .iter()
                    .position(|&v| v == self.dev_subview)
                    .unwrap_or(0);
                self.dev_subview = order[shift_wrap(idx, dir, order.len())];
                effects.extend(self.effects_for_dev_subview());
            }
            TabId::Disk => {
                let order = [
                    DiskSubView::Tree,
                    DiskSubView::LargeOld,
                    DiskSubView::Duplicates,
                    DiskSubView::Basket,
                    DiskSubView::Insights,
                ];
                let idx = order
                    .iter()
                    .position(|&v| v == self.disk_subview)
                    .unwrap_or(0);
                self.disk_subview = order[shift_wrap(idx, dir, order.len())];
                self.disk_selected = 0;
                self.media_cursor = 0;
                effects.extend(self.effects_for_disk_subview());
            }
            TabId::Monitor => {
                let order = MonitorSubView::visible_list(self.ui_mode());
                let idx = order
                    .iter()
                    .position(|&v| v == self.monitor_subview)
                    .unwrap_or(0);
                self.monitor_subview = order[shift_wrap(idx, dir, order.len())];
                effects.extend(self.effects_for_monitor_subview());
            }
            TabId::JunkRadar => {
                let order = [
                    RadarSubView::Writers,
                    RadarSubView::Growth,
                    RadarSubView::Audit,
                    RadarSubView::Sentinel,
                ];
                let idx = order
                    .iter()
                    .position(|&v| v == self.radar_subview)
                    .unwrap_or(0);
                self.radar_subview = order[shift_wrap(idx, dir, order.len())];
                self.radar_selected = 0;
                self.maybe_append_lazy_trash_scan(&mut effects);
            }
            TabId::Apps => {
                let mode = self.ui_mode();
                let order: Vec<_> = APPS_SUBVIEWS
                    .iter()
                    .copied()
                    .filter(|s| s.visible_in(mode))
                    .collect();
                let idx = order
                    .iter()
                    .position(|&v| v == self.tools_subview)
                    .unwrap_or(0);
                let next = order[shift_wrap(idx, dir, order.len())];
                self.switch_tools_subview(next);
                self.last_apps_subview = next;
                effects.extend(self.effects_for_tools_subview());
            }
            TabId::Optimize => {
                let mode = self.ui_mode();
                let order: Vec<_> = OPTIMIZE_SUBVIEWS
                    .iter()
                    .copied()
                    .filter(|s| s.visible_in(mode))
                    .collect();
                let idx = order
                    .iter()
                    .position(|&v| v == self.tools_subview)
                    .unwrap_or(0);
                let next = order[shift_wrap(idx, dir, order.len())];
                self.switch_tools_subview(next);
                self.last_optimize_subview = next;
                effects.extend(self.effects_for_tools_subview());
            }
            TabId::Agents => match self.agents_subview {
                AgentsSubView::Agents => {
                    if let Some((path, has_children)) = self.selected_agent_tree_path()
                        && has_children
                    {
                        if dir < 0 {
                            self.agent_tree_state.close(&path);
                        } else {
                            self.agent_tree_state.open(path);
                        }
                        self.mark_dirty_and_clamp_selections();
                    }
                }
                other => {
                    let order = AgentsSubView::visible_list(self.ui_mode());
                    let idx = order.iter().position(|&v| v == other).unwrap_or(0);
                    let next = order[shift_wrap(idx, dir, order.len())];
                    self.agents_subview = next;
                    effects.extend(self.effects_for_agents_subview());
                }
            },
            TabId::Recovery => {
                let order = RecoverySubView::visible_list(self.ui_mode());
                let idx = order
                    .iter()
                    .position(|&v| v == self.recovery_subview)
                    .unwrap_or(0);
                self.recovery_subview = order[shift_wrap(idx, dir, order.len())];
                effects.extend(self.effects_for_recovery_subview());
            }
            _ => {}
        }
        self.mark_tab_selection_dirty(self.active_tab);
        self.clamp_selections();
        effects
    }

    pub(super) fn switch_to_tab(&mut self, tab: TabId) {
        self.active_tab = tab;
        let mode = self.ui_mode();
        let mut subview_changed = false;
        match tab {
            TabId::DevCaches if !self.dev_subview.visible_in(mode) => {
                self.dev_subview = DevSubView::Caches;
                subview_changed = true;
            }
            TabId::Monitor if !self.monitor_subview.visible_in(mode) => {
                self.monitor_subview = MonitorSubView::Overview;
                subview_changed = true;
            }
            TabId::Agents if !self.agents_subview.visible_in(mode) => {
                self.agents_subview = AgentsSubView::Agents;
                subview_changed = true;
            }
            TabId::Recovery if !self.recovery_subview.visible_in(mode) => {
                self.recovery_subview = RecoverySubView::TrashUndo;
                subview_changed = true;
            }
            TabId::Apps
                if !APPS_SUBVIEWS.contains(&self.tools_subview)
                    || !self.tools_subview.visible_in(mode) =>
            {
                let target = if self.last_apps_subview.visible_in(mode) {
                    self.last_apps_subview
                } else {
                    ToolsSubView::Apps
                };
                subview_changed = self.tools_subview != target;
                self.switch_tools_subview(target);
            }
            TabId::Optimize
                if !OPTIMIZE_SUBVIEWS.contains(&self.tools_subview)
                    || !self.tools_subview.visible_in(mode) =>
            {
                let target = if self.last_optimize_subview.visible_in(mode) {
                    self.last_optimize_subview
                } else {
                    ToolsSubView::Optimize
                };
                subview_changed = self.tools_subview != target;
                self.switch_tools_subview(target);
            }
            _ => {}
        }
        self.focus_pane = FocusPane::Master;
        self.inspector_scroll = 0;
        self.inspector_max_scroll = None;
        if subview_changed {
            self.mark_active_tab_dirty_and_clamp();
        } else {
            self.clamp_selections();
        }
    }

    pub(in crate::app) fn switch_to_disk_tree_for_analysis(&mut self) {
        self.switch_to_tab(TabId::Disk);
        if self.disk_subview == DiskSubView::Duplicates {
            self.disk_subview = DiskSubView::Tree;
            self.mark_tab_selection_dirty(TabId::Disk);
            self.clamp_selections();
        }
    }

    pub(super) fn maybe_dispatch_process_inspect(&mut self, effects: &mut Vec<TuiEffect>) {
        if self.active_tab != TabId::Monitor
            || self.monitor_subview != MonitorSubView::Processes
            || !self.process_inspector_open
            || self.focus_pane != FocusPane::Master
        {
            return;
        }
        let Some((pid, _, _)) = self.selected_monitor_process_identity() else {
            return;
        };
        if self.selected_process_pid != Some(pid) {
            self.selected_process_pid = Some(pid);
            self.selected_process_detail = None;
            self.selected_process_cpu_history.clear();
            self.selected_process_ram_history.clear();
        }
        effects.push(TuiEffect::DispatchCore(CoreCommand::InspectProcessDetail {
            pid,
        }));
    }
}
