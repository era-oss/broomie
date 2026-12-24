use broomie_core::analyzer::LargeOldFilter;
use broomie_core::cleaners::{CleanerCategory, ScanFilter};
use broomie_core::platform::list_mounted_volumes;
use broomie_core::{CoreCommand, DEFAULT_UPDATE_REPO, ScanProfile, UiMode, UpdatePackage};
use chrono::Utc;
use crossterm::event::{Event as CrosstermEvent, KeyCode, KeyEvent, KeyModifiers};
use tui_input::backend::crossterm::to_input_request;
use zeroize::Zeroize;

use crate::action::Action;
use crate::components::widgets::{icon_set_name, next_icon_set};
use crate::error::TuiError;
use crate::i18n::{language_name, next_language, tr, tr_args, tr_fmt, tr_plural_fmt};
use crate::theme::{next_theme, theme_name};

use crate::app::clipboard::ClipboardWriter;
use crate::app::diagnostics_report::{
    diagnostic_reports_dir, format_filtered_diagnostic_report_with_env_for,
    format_selected_diagnostic_report_with_env, parse_diagnostic_report_count,
    save_diagnostic_report_to_dir,
};

use crate::app::state::{
    AgentsSubView, AppState, BusyOp, CleanerSubView, CommandPaletteState, ConfirmAction,
    ConfirmModal, DevSubView, DiskSubView, FocusPane, LogFilter, LogSessionFilter,
    LogsJobsOverlayTab, MonitorSubView, RecoverySubView, StatusLevel, TabId, ToolsSubView,
    TuiEffect, clamp_index,
};

mod agents;
mod clean;
mod disk;
mod m3;
mod modals;
mod monitor;
mod navigation;
mod prompts;
mod recovery;
mod selection;
mod tools;
mod tools_settings;

pub(crate) use disk::media_strategy_i18n_key;

pub(super) enum ActionDispatch {
    Handled(Vec<TuiEffect>),
    HandledSkipUpdateFlush(Vec<TuiEffect>),
    Unhandled(Action),
}

macro_rules! try_dispatch {
    ($self:ident, $action:ident, $($handler:ident),+ $(,)?) => {{
        let mut cur = $action;
        $(
            match $self.$handler(cur) {
                ActionDispatch::Handled(effects) => {
                    $self.maybe_flush_pending_update_popup();
                    return effects;
                }
                ActionDispatch::HandledSkipUpdateFlush(effects) => return effects,
                ActionDispatch::Unhandled(next) => cur = next,
            }
        )+
        cur
    }};
}

impl AppState {
    /// Processes a semantic [`Action`] and returns side-effects to execute.
    pub fn apply_action(&mut self, action: Action) -> Vec<TuiEffect> {
        let action = try_dispatch!(
            self,
            action,
            apply_core_ui_action,
            apply_m3_action,
            apply_navigation_action,
            apply_selection_action,
            apply_modal_action,
            apply_clean_action,
            apply_disk_action,
            apply_recovery_action,
            apply_monitor_action,
            apply_agents_action,
        );
        match self.apply_tools_action(action) {
            ActionDispatch::Handled(effects) => {
                self.maybe_flush_pending_update_popup();
                effects
            }
            ActionDispatch::HandledSkipUpdateFlush(effects) => effects,
            ActionDispatch::Unhandled(_) => {
                self.maybe_flush_pending_update_popup();
                Vec::new()
            }
        }
    }

    fn apply_core_ui_action(&mut self, action: Action) -> ActionDispatch {
        let mut effects = Vec::new();
        match action {
            Action::Noop => {}
            Action::Quit => {
                self.clear_session_elevation_password();
                self.clear_pending_passwordless_fallback();
                if let Some(modal) = &mut self.elevation_modal {
                    modal.password.zeroize();
                }
                effects.push(TuiEffect::Quit);
            }
            Action::ToggleHelp => {
                self.show_help = !self.show_help;
                self.help_scroll = 0;
                self.help_max_scroll = None;
            }
            Action::OpenCommandPalette => {
                self.command_palette = Some(CommandPaletteState::for_language(self.language));
            }
            Action::OpenSearch => {
                self.search_active = true;
            }
            Action::ToggleUiMode => {
                let next = self.ui_mode().toggle();
                effects.extend(self.apply_ui_mode_change(next, None));
            }
            Action::ExportViewSvg => {
                let lang = self.language;
                match crate::export::save_tui_view_svg(self) {
                    Ok(path) => {
                        let path_str = path.display().to_string();
                        let msg = tr_fmt(lang, "tui_m.export.svg_saved", &[("path", &path_str)]);
                        self.set_banner(StatusLevel::Success, msg);
                    }
                    Err(err) => {
                        let msg = tr_fmt(lang, "tui_m.export.svg_failed", &[("err", &err)]);
                        self.set_banner(StatusLevel::Error, msg);
                    }
                }
            }
            Action::CycleTheme => {
                self.theme_kind = next_theme(self.theme_kind);
                self.config.theme = self.theme_kind;
                self.config_dirty = true;
                let msg = tr_args(
                    self.language,
                    "tui.action.theme",
                    &[theme_name(self.theme_kind)],
                );
                self.set_banner(StatusLevel::Info, msg);
            }
            Action::CycleLanguage => {
                self.language = next_language(self.language);
                self.config.lang = self.language;
                self.config_dirty = true;
                let msg = tr_args(
                    self.language,
                    "tui.action.language",
                    &[language_name(self.language)],
                );
                self.set_banner(StatusLevel::Info, msg);
            }
            Action::CycleIconSet => {
                self.icon_set = next_icon_set(self.icon_set);
                self.config.icon_set = self.icon_set;
                self.config_dirty = true;
                let msg = tr_args(
                    self.language,
                    "tui.action.icons",
                    &[icon_set_name(self.icon_set)],
                );
                self.set_banner(StatusLevel::Info, msg);
            }
            Action::ToggleLogsJobsOverlay => {
                self.show_logs_jobs_overlay = !self.show_logs_jobs_overlay;
                self.focus_pane = FocusPane::Master;
                self.inspector_scroll = 0;
                self.inspector_max_scroll = None;
                if self.show_logs_jobs_overlay {
                    if self.logs_jobs_tab == LogsJobsOverlayTab::Logs {
                        self.unread_error_count = 0;
                    }
                    if !self.logs_loaded && !self.is_scan_active(BusyOp::DiagnosticLogs, None) {
                        self.start_busy(BusyOp::DiagnosticLogs, None);
                        effects.push(TuiEffect::DispatchCore(CoreCommand::ListDiagnosticLogs {
                            limit: 200,
                        }));
                    }
                    effects.push(TuiEffect::RefreshDaemonJobs);
                    self.clamp_selections();
                }
            }
            Action::OpenJobsOverlay => {
                self.show_logs_jobs_overlay = true;
                self.logs_jobs_tab = LogsJobsOverlayTab::Jobs;
                self.focus_pane = FocusPane::Master;
                self.inspector_scroll = 0;
                self.inspector_max_scroll = None;
                effects.push(TuiEffect::SilentRefreshDaemonJobs);
                self.clamp_selections();
            }
            Action::SwitchLogsJobsOverlayTab => {
                self.logs_jobs_tab = match self.logs_jobs_tab {
                    LogsJobsOverlayTab::Logs => LogsJobsOverlayTab::Jobs,
                    LogsJobsOverlayTab::Jobs => {
                        self.unread_error_count = 0;
                        LogsJobsOverlayTab::Logs
                    }
                };
                self.clamp_selections();
                self.focus_pane = FocusPane::Master;
                self.inspector_scroll = 0;
                self.inspector_max_scroll = None;
                if self.logs_jobs_tab == LogsJobsOverlayTab::Logs
                    && !self.logs_loaded
                    && !self.is_scan_active(BusyOp::DiagnosticLogs, None)
                {
                    self.start_busy(BusyOp::DiagnosticLogs, None);
                    effects.push(TuiEffect::DispatchCore(CoreCommand::ListDiagnosticLogs {
                        limit: 200,
                    }));
                }
            }
            Action::SelectLogsJobsOverlayTab(tab) => {
                self.logs_jobs_tab = tab;
                self.clamp_selections();
                if tab == LogsJobsOverlayTab::Logs {
                    self.unread_error_count = 0;
                    if !self.logs_loaded && !self.is_scan_active(BusyOp::DiagnosticLogs, None) {
                        self.start_busy(BusyOp::DiagnosticLogs, None);
                        effects.push(TuiEffect::DispatchCore(CoreCommand::ListDiagnosticLogs {
                            limit: 200,
                        }));
                    }
                }
                self.focus_pane = FocusPane::Master;
                self.inspector_scroll = 0;
                self.inspector_max_scroll = None;
            }
            Action::SaveConfig => {
                self.config.theme = self.theme_kind;
                self.config.lang = self.language;
                self.config.icon_set = self.icon_set;
                effects.push(TuiEffect::DispatchCore(CoreCommand::SaveConfig(Box::new(
                    self.config.clone(),
                ))));
            }
            Action::InputEvent(key) => {
                self.handle_text_input(key);
            }
            Action::TriggerScan => {
                effects.extend(self.trigger_tab_scan());
            }
            Action::CycleLogFilter => {
                self.log_filter = match self.log_filter {
                    LogFilter::All => LogFilter::Errors,
                    LogFilter::Errors => LogFilter::Warnings,
                    LogFilter::Warnings => LogFilter::All,
                };
                self.logs_selected = 0;
            }
            Action::CycleLogSessionFilter => {
                self.log_session_filter = match self.log_session_filter {
                    LogSessionFilter::All => LogSessionFilter::CurrentSession,
                    LogSessionFilter::CurrentSession => LogSessionFilter::History,
                    LogSessionFilter::History => LogSessionFilter::All,
                };
                self.logs_selected = 0;
            }
            Action::CopyBugReport => {
                if let Some(report) = self.selected_diagnostic_report() {
                    effects.extend(self.emit_diagnostic_copy(report, None));
                } else {
                    self.push_no_log_to_copy_error(false);
                }
            }
            Action::CopyAllBugReports => {
                if let Some((count, report)) = self.filtered_diagnostic_report() {
                    effects.extend(self.emit_diagnostic_copy(report, Some(count)));
                } else {
                    self.push_no_log_to_copy_error(true);
                }
            }
            Action::SaveDiagnosticReport => {
                self.save_diagnostic_report_action();
            }
            Action::ClearDiagnosticLogs => {
                let cutoff = Utc::now();
                self.logs_cleared_after = Some(cutoff);
                self.diagnostic_logs.clear();
                self.unread_error_count = 0;
                self.logs_selected = 0;
                let msg = tr(self.language, "tui.action.diagnostic_logs_cleared");
                self.set_banner(StatusLevel::Info, msg);
                effects.push(TuiEffect::DispatchCore(CoreCommand::ClearDiagnosticLogs {
                    cleared_after: Some(cutoff),
                }));
            }
            Action::DismissToasts => {
                self.dismiss_toasts();
                if self.show_first_run_hint {
                    self.dismiss_first_run_hint();
                }
            }
            Action::CancelSelectedDaemonJob => {
                if self.show_logs_jobs_overlay && self.logs_jobs_tab == LogsJobsOverlayTab::Jobs {
                    let total = self.overlay_jobs_count();
                    if total == 0 {
                        effects.push(TuiEffect::RefreshDaemonJobs);
                    } else {
                        let idx = clamp_index(self.daemon_job_selected, total);
                        if idx < self.active_tasks.len() {
                            if let Some(task) = self.active_tasks.get(idx)
                                && task.cancellable
                            {
                                effects.push(TuiEffect::CancelActiveTask(task.kind));
                            }
                        } else if let Some(job) = self
                            .daemon_background_jobs
                            .get(idx.saturating_sub(self.active_tasks.len()))
                        {
                            effects.push(TuiEffect::CancelDaemonJob(job.job_id.clone()));
                        }
                    }
                } else if let Some(job) = self.daemon_background_jobs.get(clamp_index(
                    self.daemon_job_selected,
                    self.daemon_background_jobs.len(),
                )) {
                    effects.push(TuiEffect::CancelDaemonJob(job.job_id.clone()));
                } else {
                    effects.push(TuiEffect::RefreshDaemonJobs);
                }
            }
            Action::RequestDaemonShutdown => {
                if self.daemon_status_info.is_some() {
                    let msg = tr(
                        self.language,
                        "tui.action.gracefully_shut_down_background_broo",
                    );
                    self.confirm_modal = Some(ConfirmModal {
                        title: tr(self.language, "tui_m.daemon_shutdown_title").to_string(),
                        message: msg.to_string(),
                        action: ConfirmAction::ShutdownDaemon { graceful: true },
                    });
                } else {
                    effects.push(TuiEffect::RefreshDaemonJobs);
                }
            }
            Action::ExplainSelectedItem => {
                if let Some((kind, identifier)) = self.selected_explainer_target() {
                    self.last_explainer_request = Some((kind, identifier.clone(), None));
                    self.start_busy(
                        BusyOp::ExplainEntity,
                        Some(tr(self.language, "explainer.loading").to_string()),
                    );
                    effects.push(TuiEffect::DispatchCore(CoreCommand::ExplainEntity {
                        kind,
                        identifier,
                        detail: None,
                        use_ai_fallback: false,
                    }));
                } else {
                    self.set_banner(
                        StatusLevel::Info,
                        tr(self.language, "explainer.unavailable"),
                    );
                }
            }
            Action::ExplainSelectedItemWithAi => {
                let target = if self.last_explanation.is_some() {
                    self.last_explainer_request.clone().or_else(|| {
                        self.last_explanation
                            .as_ref()
                            .map(|e| (e.kind, e.identifier.clone(), None))
                    })
                } else {
                    self.selected_explainer_target()
                        .map(|(k, id)| (k, id, None))
                };
                if let Some((kind, identifier, detail)) = target {
                    self.last_explainer_request = Some((kind, identifier.clone(), detail.clone()));
                    if self.config.explainer_ai_opt_in || self.config.llm.enabled {
                        self.start_busy(
                            BusyOp::ExplainEntity,
                            Some(tr(self.language, "explainer.loading").to_string()),
                        );
                        effects.push(TuiEffect::DispatchCore(CoreCommand::ExplainEntity {
                            kind,
                            identifier,
                            detail,
                            use_ai_fallback: true,
                        }));
                    } else {
                        self.set_banner(
                            StatusLevel::Info,
                            tr(self.language, "explainer.ai_not_configured_hint"),
                        );
                    }
                } else {
                    self.set_banner(
                        StatusLevel::Info,
                        tr(self.language, "explainer.unavailable"),
                    );
                }
            }
            Action::PickWindowTarget => {
                if self.guard_scan_not_active(BusyOp::PickWindowTarget, None) {
                    self.start_busy(
                        BusyOp::PickWindowTarget,
                        Some(tr(self.language, "uninstaller.hunter_btn").to_string()),
                    );
                    effects.push(TuiEffect::DispatchCore(CoreCommand::PickWindowTarget));
                }
            }
            other => return ActionDispatch::Unhandled(other),
        }
        ActionDispatch::Handled(effects)
    }

    pub(super) fn handle_text_input(&mut self, key: KeyEvent) {
        if let Some(modal) = &mut self.elevation_modal {
            if modal.entering_password && !modal.submitting {
                match key.code {
                    KeyCode::Char('u') if key.modifiers.contains(KeyModifiers::CONTROL) => {
                        modal.password.zeroize();
                    }
                    KeyCode::Backspace => {
                        modal.password.pop();
                    }
                    KeyCode::Char(c)
                        if !key
                            .modifiers
                            .intersects(KeyModifiers::CONTROL | KeyModifiers::ALT)
                            && !c.is_control() =>
                    {
                        modal.password.push(c);
                    }
                    _ => {}
                }
            }
            return;
        }
        if let Some(prompt) = &mut self.prompt_modal
            && prompt.masked
        {
            prompt.handle_masked_key(key);
            return;
        }
        let evt = CrosstermEvent::Key(key);
        if let Some(req) = to_input_request(&evt) {
            if let Some(prompt) = &mut self.prompt_modal {
                prompt.input.handle(req);
            } else if let Some(palette) = &mut self.command_palette {
                palette.input.handle(req);
                palette.selected = 0;
            } else if self.search_active {
                self.search_input.handle(req);
                self.cleaner_selected = 0;
                self.os_trace_selected = 0;
                self.dev_selected = 0;
                self.docker_selected = 0;
                self.ai_model_selected = 0;
                self.agent_storage_selected = 0;
                self.git_hygiene_selected = 0;
                self.dev_infra_selected = 0;
                self.monitor_selected = 0;
                self.agent_selected = 0;
                self.disk_selected = 0;
                self.media_cursor = 0;
                self.hygiene_selected = 0;
                self.radar_selected = 0;
                self.tools_selected = 0;
                self.sync_tools_cursor_from_active();
                self.persistence_selected = 0;
                self.secret_selected = 0;
                self.privacy_selected = 0;
                self.logs_selected = 0;
                self.recovery_trash_selected = 0;
                self.recovery_candidate_selected = 0;
                self.lost_partition_selected = 0;
                self.bandwidth_selected = 0;
                self.mark_selection_dirty();
            }
        }
    }

    pub(super) fn is_scan_active(&self, op: BusyOp, dedup_key: Option<&str>) -> bool {
        self.is_busy_op_active(op)
            || dedup_key.is_some_and(|key| self.has_running_daemon_job_for_key(key))
    }

    pub(super) fn notify_scan_already_running(&mut self) {
        self.set_banner_only(
            StatusLevel::Info,
            tr(self.language, "tasks.already_running_short"),
        );
    }

    pub(super) fn guard_scan_not_active(&mut self, op: BusyOp, dedup_key: Option<&str>) -> bool {
        if self.is_scan_active(op, dedup_key) {
            self.notify_scan_already_running();
            false
        } else {
            true
        }
    }

    pub(in crate::app) fn maybe_append_lazy_trash_scan(&mut self, eff: &mut Vec<TuiEffect>) {
        if self.trash_empty_shortcut_for_view().is_some()
            && (!self.recovery_trash_scanned || self.trash_reload_needed)
            && !self.is_scan_active(BusyOp::RecoveryTrash, Some("scan.recovery_trash"))
            && !eff.iter().any(|e| {
                matches!(
                    e,
                    TuiEffect::DispatchCore(CoreCommand::ScanTrashAndAuditUndo)
                )
            })
        {
            eff.push(TuiEffect::DispatchCore(CoreCommand::ScanTrashAndAuditUndo));
        }
    }

    pub(in crate::app) fn effects_for_tab_entry(&mut self) -> Vec<TuiEffect> {
        let mut eff = match self.active_tab {
            TabId::Dashboard => {
                let mut eff = vec![
                    TuiEffect::DispatchCore(CoreCommand::SampleResources),
                    TuiEffect::DispatchCore(CoreCommand::AuditBackups),
                ];
                if self.optimizations.is_none()
                    && !self.is_scan_active(BusyOp::Optimizations, Some("scan.optimizations"))
                {
                    self.start_busy(BusyOp::Optimizations, None);
                    eff.push(TuiEffect::DispatchCore(CoreCommand::ScanOptimizations));
                }
                if self.space_analytics.is_none() {
                    eff.push(TuiEffect::DispatchCore(
                        CoreCommand::GetSpaceReclaimedAnalytics { days: 30 },
                    ));
                }
                if self.smart_care_context.is_none() {
                    eff.push(TuiEffect::DispatchCore(
                        CoreCommand::EvaluateSmartCareContext {
                            policy_override: None,
                        },
                    ));
                }
                if self.disk_forecast.is_none() {
                    eff.push(TuiEffect::DispatchCore(
                        CoreCommand::ForecastDiskExhaustion {
                            mount: None,
                            lookback_days: None,
                        },
                    ));
                }
                eff
            }
            TabId::Monitor => {
                const ONE_SHOT_TTL: std::time::Duration = std::time::Duration::from_secs(60);
                let now = std::time::Instant::now();
                let mut cmds = vec![TuiEffect::DispatchCore(CoreCommand::SampleResources)];
                match self.monitor_subview {
                    crate::app::MonitorSubView::Overview => {
                        cmds.push(TuiEffect::DispatchCore(CoreCommand::SampleHardwareHealth));
                        if self
                            .monitor_one_shot_forecast_at
                            .is_none_or(|t| now.saturating_duration_since(t) >= ONE_SHOT_TTL)
                        {
                            self.monitor_one_shot_forecast_at = Some(now);
                            cmds.push(TuiEffect::DispatchCore(
                                CoreCommand::ForecastDiskExhaustion {
                                    mount: None,
                                    lookback_days: None,
                                },
                            ));
                        }
                    }
                    crate::app::MonitorSubView::Processes => {
                        cmds.extend(self.effects_for_monitor_subview());
                    }
                    crate::app::MonitorSubView::Hardware => {
                        cmds.push(TuiEffect::DispatchCore(CoreCommand::SampleHardwareHealth));
                        cmds.extend(self.effects_for_monitor_subview());
                    }
                    crate::app::MonitorSubView::Network => {
                        cmds.extend(self.effects_for_monitor_subview());
                    }
                    crate::app::MonitorSubView::Automation => {
                        if self
                            .monitor_one_shot_boot_at
                            .is_none_or(|t| now.saturating_duration_since(t) >= ONE_SHOT_TTL)
                        {
                            self.monitor_one_shot_boot_at = Some(now);
                            cmds.push(TuiEffect::DispatchCore(CoreCommand::ProfileBootTime));
                        }
                        cmds.extend(self.effects_for_monitor_subview());
                    }
                }
                cmds
            }
            TabId::Cleaner => {
                let mut eff = if !self.cleaner_scanned {
                    self.trigger_tab_scan_inner(false)
                } else {
                    Vec::new()
                };
                if self.cloud_storage.is_none()
                    && !self.is_scan_active(BusyOp::CleanerScan, Some("scan.cloud_storage"))
                    && !eff.iter().any(|e| {
                        matches!(e, TuiEffect::DispatchCore(CoreCommand::ScanCloudStorage))
                    })
                {
                    eff.push(TuiEffect::DispatchCore(CoreCommand::ScanCloudStorage));
                }
                if self.browser_domains.is_empty()
                    && !self.is_scan_active(BusyOp::CleanerScan, Some("scan.browser_domains"))
                    && !eff.iter().any(|e| {
                        matches!(
                            e,
                            TuiEffect::DispatchCore(CoreCommand::InspectBrowserDomainStorage)
                        )
                    })
                {
                    eff.push(TuiEffect::DispatchCore(
                        CoreCommand::InspectBrowserDomainStorage,
                    ));
                }
                eff
            }
            TabId::DevCaches => {
                let mut eff = if !self.dev_scanned {
                    self.trigger_tab_scan_inner(false)
                } else {
                    Vec::new()
                };
                if self.ai_models_vram.is_none() {
                    eff.push(TuiEffect::DispatchCore(CoreCommand::AssessAiModelsVramFit));
                }
                eff
            }
            TabId::Disk => {
                if self.mounted_volumes.is_empty() {
                    self.mounted_volumes = list_mounted_volumes();
                }
                let root = self.disk_root.clone();
                let tree_is_fresh = self.disk_tree.is_some()
                    && !self.disk_rescan_needed
                    && self.disk_scanned_root.as_deref() == Some(root.as_path());
                let large_is_fresh = !self.disk_rescan_needed
                    && self.large_files_scanned_root.as_deref() == Some(root.as_path());

                if tree_is_fresh || self.disk_subview == DiskSubView::Duplicates {
                    let mut effects = Vec::new();
                    match self.disk_subview {
                        DiskSubView::Tree | DiskSubView::Basket => {
                            if self.hidden_space_insights.is_empty() {
                                effects.push(TuiEffect::DispatchCore(
                                    CoreCommand::ListHiddenSpaceInsights,
                                ));
                            }
                        }
                        DiskSubView::LargeOld => {
                            if !large_is_fresh
                                && !self
                                    .is_scan_active(BusyOp::DiskLargeOld, Some("scan.large_old"))
                            {
                                self.pending_large_files_root = Some(root.clone());
                                let scan_label = tr(self.language, "status.scanning").to_string();
                                self.start_busy(BusyOp::DiskLargeOld, Some(scan_label));
                                effects.push(TuiEffect::DispatchCore(CoreCommand::FindLargeOld {
                                    root,
                                    filter: LargeOldFilter {
                                        min_size_bytes: self.large_threshold_bytes(),
                                        min_age_days: self.large_age_filter.min_days(),
                                        top: 500,
                                        include_cloud_placeholders: self
                                            .large_include_cloud_placeholders,
                                    },
                                }));
                            }
                        }
                        DiskSubView::Duplicates => {
                            let dupes_missing = if self.media_dupe_mode {
                                self.media_duplicates.is_none()
                            } else {
                                self.duplicates.is_none()
                            };
                            if dupes_missing {
                                return self.trigger_tab_scan_inner(false);
                            }
                            if self.broken_files.is_none()
                                && !self.is_scan_active(
                                    BusyOp::DiskBrokenFiles,
                                    Some("scan.broken_files"),
                                )
                            {
                                self.start_busy(BusyOp::DiskBrokenFiles, None);
                                effects.push(TuiEffect::DispatchCore(
                                    CoreCommand::ScanBrokenFiles {
                                        root,
                                        check_bad_extensions: true,
                                    },
                                ));
                            }
                        }
                        DiskSubView::Insights => {
                            if self.hidden_space_insights.is_empty() {
                                effects.push(TuiEffect::DispatchCore(
                                    CoreCommand::ListHiddenSpaceInsights,
                                ));
                            }
                            if self.disk_snapshots.is_empty() {
                                effects.push(TuiEffect::DispatchCore(
                                    CoreCommand::ListDiskSnapshots {
                                        root: None,
                                        limit: 20,
                                    },
                                ));
                            }
                            if self.volume_space_breakdown.is_none() {
                                let bd_root = self
                                    .disk_tree
                                    .as_ref()
                                    .map(|n| n.path.clone())
                                    .unwrap_or_else(|| root.clone());
                                let scanned_bytes =
                                    self.disk_tree.as_ref().map_or(0, |n| n.size_bytes);
                                let cloud_apparent_bytes = self
                                    .cloud_storage
                                    .as_ref()
                                    .map_or(0, |c| c.total_hydrated_bytes);
                                effects.push(TuiEffect::DispatchCore(
                                    CoreCommand::InspectVolumeSpaceBreakdown {
                                        root: bd_root,
                                        scanned_bytes,
                                        cloud_apparent_bytes,
                                    },
                                ));
                            }
                            if self.disk_forecast.is_none() {
                                effects.push(TuiEffect::DispatchCore(
                                    CoreCommand::ForecastDiskExhaustion {
                                        mount: None,
                                        lookback_days: None,
                                    },
                                ));
                            }
                            if self.pool_health.is_none() {
                                effects.push(TuiEffect::DispatchCore(
                                    CoreCommand::InspectStoragePools,
                                ));
                            }
                        }
                    }
                    effects
                } else {
                    self.trigger_tab_scan_inner(false)
                }
            }
            TabId::Agents => {
                let mut eff = self.effects_for_agents_subview();
                if self.agent_quotas.is_none() {
                    eff.push(TuiEffect::DispatchCore(CoreCommand::EvaluateAgentQuotas));
                }
                eff
            }
            TabId::Apps => {
                let mut eff = if self.is_scan_active(BusyOp::ToolsApps, Some("scan.app_remnants")) {
                    Vec::new()
                } else {
                    self.start_busy(BusyOp::ToolsApps, None);
                    self.start_busy(BusyOp::ToolsOrphans, None);
                    self.start_busy(BusyOp::ToolsOutdated, None);
                    self.start_busy(BusyOp::ToolsStartup, None);
                    vec![
                        TuiEffect::DispatchCore(CoreCommand::FindAppRemnants { app_filter: None }),
                        TuiEffect::DispatchCore(CoreCommand::ScanOrphanedAppData),
                        TuiEffect::DispatchCore(CoreCommand::ScanOutdatedPackages),
                        TuiEffect::DispatchCore(CoreCommand::ListStartup),
                        TuiEffect::DispatchCore(CoreCommand::ListBrowserExtensions),
                        TuiEffect::DispatchCore(CoreCommand::InspectBrowserDomainStorage),
                        TuiEffect::DispatchCore(CoreCommand::ListInstallTraces { limit: 50 }),
                    ]
                };
                eff.extend(self.effects_for_tools_subview());
                eff
            }
            TabId::Schedules => {
                let mut eff = vec![self.refresh_dev_sweep_steps_effect()];
                for prof in self.hygiene_profiles_list() {
                    eff.push(TuiEffect::DispatchCore(CoreCommand::HygieneTimerStatus {
                        profile_name: prof.name,
                    }));
                }
                eff
            }
            TabId::Optimize => {
                let mut eff = Vec::new();
                if !self.is_scan_active(BusyOp::Optimizations, Some("scan.optimizations")) {
                    self.start_busy(BusyOp::Optimizations, None);
                    eff.push(TuiEffect::DispatchCore(CoreCommand::ScanOptimizations));
                }
                eff.extend(self.effects_for_tools_subview());
                eff
            }
            TabId::JunkRadar => self.trigger_junk_radar_scan(None, false),
            TabId::Settings => {
                let mut eff = vec![TuiEffect::RefreshDaemonJobs];
                if !self.is_scan_active(BusyOp::SentinelStatus, None) {
                    self.start_busy(BusyOp::SentinelStatus, None);
                    eff.push(TuiEffect::DispatchCore(CoreCommand::SentinelStatus));
                }
                if !self.is_scan_active(BusyOp::SentinelEvents, None) {
                    self.start_busy(BusyOp::SentinelEvents, None);
                    eff.push(TuiEffect::DispatchCore(CoreCommand::ListSentinelEvents {
                        limit: 20,
                    }));
                }
                if !self.is_scan_active(BusyOp::AutoStartStatus, None) {
                    self.start_busy(BusyOp::AutoStartStatus, None);
                    eff.push(TuiEffect::DispatchCore(CoreCommand::GetAutoStartStatus));
                }
                if self.is_power_mode() && self.dataset_statuses.is_empty() {
                    eff.push(TuiEffect::DispatchCore(CoreCommand::ListDatasetStatuses));
                }
                if self.helper_status.is_none() && !self.is_scan_active(BusyOp::HelperStatus, None)
                {
                    self.start_busy(BusyOp::HelperStatus, None);
                    eff.push(TuiEffect::DispatchCore(CoreCommand::GetHelperStatus));
                }
                if let Some(probe) = self.start_passwordless_probe_if_needed() {
                    eff.push(probe);
                }
                eff
            }
            TabId::Update => {
                if self.is_scan_active(BusyOp::UpdateCheck, Some("scan.update_check"))
                    || self.is_busy_op_active(BusyOp::UpdateApply)
                {
                    return vec![TuiEffect::SilentRefreshDaemonJobs];
                }
                self.update_silent_auto_check = false;
                self.update_manual_recheck = false;
                let label = tr(self.language, "update.checking").to_string();
                self.start_busy(BusyOp::UpdateCheck, Some(label));
                vec![
                    TuiEffect::SilentRefreshDaemonJobs,
                    TuiEffect::DispatchCore(CoreCommand::CheckUpdate {
                        repo: DEFAULT_UPDATE_REPO.to_string(),
                        target_package: UpdatePackage::Cli,
                        force: false,
                        current_version: Some(env!("CARGO_PKG_VERSION").to_string()),
                    }),
                ]
            }
            TabId::About => Vec::new(),
            TabId::Recovery => {
                let mut eff = self.effects_for_recovery_subview();
                if self.backup_health.is_none() {
                    eff.push(TuiEffect::DispatchCore(CoreCommand::AuditBackups));
                }
                eff
            }
        };
        self.maybe_append_lazy_trash_scan(&mut eff);
        eff
    }

    pub(super) fn trigger_tab_scan(&mut self) -> Vec<TuiEffect> {
        self.trigger_tab_scan_inner(true)
    }

    pub(super) fn trigger_tab_scan_inner(&mut self, notify_if_busy: bool) -> Vec<TuiEffect> {
        let scan_label = tr(self.language, "status.scanning").to_string();
        if self.show_logs_jobs_overlay {
            return match self.logs_jobs_tab {
                LogsJobsOverlayTab::Logs => {
                    if self.is_scan_active(BusyOp::DiagnosticLogs, None) {
                        if notify_if_busy {
                            self.notify_scan_already_running();
                        }
                        return Vec::new();
                    }
                    self.unread_error_count = 0;
                    self.start_busy(BusyOp::DiagnosticLogs, Some(scan_label));
                    vec![TuiEffect::DispatchCore(CoreCommand::ListDiagnosticLogs {
                        limit: 200,
                    })]
                }
                LogsJobsOverlayTab::Jobs => vec![TuiEffect::RefreshDaemonJobs],
            };
        }
        match self.active_tab {
            TabId::Dashboard | TabId::Cleaner => {
                if self.active_tab == TabId::Cleaner
                    && self.cleaner_subview == CleanerSubView::OsTraces
                {
                    if self.is_scan_active(BusyOp::OsTraces, Some("scan.os_traces")) {
                        if notify_if_busy {
                            self.notify_scan_already_running();
                        }
                        return Vec::new();
                    }
                    self.start_busy(BusyOp::OsTraces, Some(scan_label));
                    vec![TuiEffect::DispatchCore(CoreCommand::ScanOsTraces)]
                } else if self.active_tab == TabId::Cleaner
                    && self.cleaner_subview == CleanerSubView::DomainPrivacy
                {
                    if self.is_scan_active(BusyOp::CleanerScan, Some("scan.browser_domains")) {
                        if notify_if_busy {
                            self.notify_scan_already_running();
                        }
                        return Vec::new();
                    }
                    vec![TuiEffect::DispatchCore(
                        CoreCommand::InspectBrowserDomainStorage,
                    )]
                } else if self.active_tab == TabId::Cleaner
                    && self.cleaner_subview == CleanerSubView::CloudStorage
                {
                    if self.is_scan_active(BusyOp::CleanerScan, Some("scan.cleaners"))
                        || self.has_running_daemon_job_for_key("scan.cloud_storage")
                    {
                        if notify_if_busy {
                            self.notify_scan_already_running();
                        }
                        return Vec::new();
                    }
                    self.start_busy(BusyOp::CleanerScan, Some(scan_label));
                    vec![
                        TuiEffect::DispatchCore(CoreCommand::ScanCloudStorage),
                        TuiEffect::DispatchCore(CoreCommand::ScanCleaners {
                            profile: ScanProfile::Quick,
                            filter: None,
                            idle_days_override: None,
                            include_recent_projects: true,
                            sweep_days: None,
                        }),
                    ]
                } else if self.active_tab == TabId::Cleaner
                    && self.cleaner_subview == CleanerSubView::External
                {
                    if self.is_scan_active(BusyOp::ExternalVolumeScan, Some("scan.external_volume"))
                    {
                        if notify_if_busy {
                            self.notify_scan_already_running();
                        }
                        return Vec::new();
                    }
                    if let Some(root) = self.external_volume_root.clone() {
                        self.start_busy(BusyOp::ExternalVolumeScan, Some(scan_label));
                        vec![TuiEffect::DispatchCore(CoreCommand::ScanExternalVolume {
                            root,
                        })]
                    } else {
                        Vec::new()
                    }
                } else {
                    if self.is_scan_active(BusyOp::CleanerScan, Some("scan.cleaners")) {
                        if notify_if_busy {
                            self.notify_scan_already_running();
                        }
                        return Vec::new();
                    }
                    self.start_busy(BusyOp::CleanerScan, Some(scan_label));
                    let mut eff = vec![
                        TuiEffect::DispatchCore(CoreCommand::ScanCleaners {
                            profile: ScanProfile::Deep,
                            filter: None,
                            idle_days_override: self.cleaner_idle_days_override,
                            include_recent_projects: self.include_recent_projects,
                            sweep_days: None,
                        }),
                        TuiEffect::DispatchCore(CoreCommand::ScanCloudStorage),
                        TuiEffect::DispatchCore(CoreCommand::InspectBrowserDomainStorage),
                    ];
                    if self.active_tab == TabId::Dashboard {
                        eff.push(TuiEffect::DispatchCore(
                            CoreCommand::GetSpaceReclaimedAnalytics { days: 30 },
                        ));
                        eff.push(TuiEffect::DispatchCore(
                            CoreCommand::EvaluateSmartCareContext {
                                policy_override: None,
                            },
                        ));
                    }
                    eff
                }
            }
            TabId::DevCaches => match self.dev_subview {
                DevSubView::Caches => {
                    if self.is_scan_active(BusyOp::CleanerScan, Some("scan.dev_caches")) {
                        if notify_if_busy {
                            self.notify_scan_already_running();
                        }
                        return Vec::new();
                    }
                    self.start_busy(BusyOp::CleanerScan, Some(scan_label));
                    vec![TuiEffect::DispatchCore(CoreCommand::ScanCleaners {
                        profile: ScanProfile::Dev,
                        filter: Some(ScanFilter {
                            categories: Some(vec![
                                CleanerCategory::DevGlobal,
                                CleanerCategory::DevProject,
                                CleanerCategory::AiAgent,
                            ]),
                            only_ids: None,
                            include_elevation_locked: true,
                        }),
                        idle_days_override: self.cleaner_idle_days_override,
                        include_recent_projects: self.include_recent_projects,
                        sweep_days: self.cargo_sweep_option.days(),
                    })]
                }
                DevSubView::Docker => {
                    let mut eff = Vec::new();
                    if self.guard_scan_not_active(BusyOp::CleanerScan, Some("scan.dev_caches")) {
                        self.start_busy(BusyOp::CleanerScan, Some(scan_label.clone()));
                        eff.push(TuiEffect::DispatchCore(CoreCommand::ScanCleaners {
                            profile: ScanProfile::Dev,
                            filter: Some(ScanFilter {
                                categories: Some(vec![
                                    CleanerCategory::DevGlobal,
                                    CleanerCategory::DevProject,
                                    CleanerCategory::AiAgent,
                                ]),
                                only_ids: None,
                                include_elevation_locked: true,
                            }),
                            idle_days_override: self.cleaner_idle_days_override,
                            include_recent_projects: self.include_recent_projects,
                            sweep_days: self.cargo_sweep_option.days(),
                        }));
                    } else if notify_if_busy {
                        self.notify_scan_already_running();
                    }
                    if self.guard_scan_not_active(BusyOp::DevInfra, Some("scan.dev_infra")) {
                        self.start_busy(BusyOp::DevInfra, Some(scan_label));
                        eff.push(TuiEffect::DispatchCore(CoreCommand::ScanDevInfra));
                    }
                    eff
                }
                DevSubView::AiModels => {
                    if self.is_scan_active(BusyOp::AiModels, Some("scan.ai_models")) {
                        if notify_if_busy {
                            self.notify_scan_already_running();
                        }
                        return Vec::new();
                    }
                    self.start_busy(BusyOp::AiModels, Some(scan_label));
                    vec![TuiEffect::DispatchCore(CoreCommand::ScanAiModels)]
                }
                DevSubView::AgentStorage => {
                    if self.is_scan_active(BusyOp::AgentStorage, Some("scan.agent_storage")) {
                        if notify_if_busy {
                            self.notify_scan_already_running();
                        }
                        return Vec::new();
                    }
                    self.start_busy(BusyOp::AgentStorage, Some(scan_label));
                    vec![TuiEffect::DispatchCore(CoreCommand::ScanAgentStorage)]
                }
                DevSubView::GitHygiene => {
                    if self.is_scan_active(BusyOp::GitHygiene, Some("scan.git_hygiene")) {
                        if notify_if_busy {
                            self.notify_scan_already_running();
                        }
                        return Vec::new();
                    }
                    self.start_busy(BusyOp::GitHygiene, Some(scan_label));
                    vec![TuiEffect::DispatchCore(CoreCommand::ScanGitHygiene {
                        roots: vec![self.paths.home.clone()],
                    })]
                }
                DevSubView::DevInfra => {
                    if self.is_scan_active(BusyOp::DevInfra, Some("scan.dev_infra")) {
                        if notify_if_busy {
                            self.notify_scan_already_running();
                        }
                        return Vec::new();
                    }
                    self.start_busy(BusyOp::DevInfra, Some(scan_label));
                    let mut eff = vec![TuiEffect::DispatchCore(CoreCommand::ScanDevInfra)];
                    if !self.is_scan_active(BusyOp::NixGcRoots, Some("scan.nix_gcroots")) {
                        self.start_busy(
                            BusyOp::NixGcRoots,
                            Some(tr(self.language, "tui_m.nix.title").to_string()),
                        );
                        eff.push(TuiEffect::DispatchCore(CoreCommand::InspectNixGcRoots));
                    }
                    eff
                }
            },
            TabId::Disk => {
                let effective_subview = self.disk_subview;
                let already_running = match effective_subview {
                    DiskSubView::Tree | DiskSubView::Basket => {
                        self.is_scan_active(BusyOp::DiskTree, Some("scan.disk_tree"))
                    }
                    DiskSubView::LargeOld => {
                        self.is_scan_active(BusyOp::DiskLargeOld, Some("scan.large_old"))
                    }
                    DiskSubView::Duplicates => {
                        if self.media_dupe_mode {
                            self.is_scan_active(
                                BusyOp::DiskMediaDuplicates,
                                Some("scan.media_duplicates"),
                            )
                        } else {
                            self.is_scan_active(BusyOp::DiskDuplicates, Some("scan.duplicates"))
                        }
                    }
                    DiskSubView::Insights => {
                        self.is_scan_active(BusyOp::PackageOwnership, Some("scan.pkg_ownership"))
                    }
                };
                if already_running {
                    if notify_if_busy {
                        self.notify_scan_already_running();
                    }
                    return Vec::new();
                }

                let root = self.disk_root.clone();
                self.disk_rescan_needed = true;
                self.preserve_disk_breadcrumb_on_next_scan = false;
                self.disk_drill_scanning_path = None;
                self.disk_drill_scanned_paths.clear();
                let mut effects = match effective_subview {
                    DiskSubView::Tree | DiskSubView::Basket => {
                        self.disk_scan_extras = None;
                        self.bump_disk_tree_version();
                        self.start_busy(BusyOp::DiskTree, Some(scan_label));
                        vec![TuiEffect::DispatchCore(CoreCommand::ScanDisk {
                            root,
                            max_depth: Some(3),
                        })]
                    }
                    DiskSubView::LargeOld => {
                        self.large_files_scanned_root = None;
                        self.pending_large_files_root = Some(root.clone());
                        self.start_busy(BusyOp::DiskLargeOld, Some(scan_label));
                        vec![TuiEffect::DispatchCore(CoreCommand::FindLargeOld {
                            root,
                            filter: LargeOldFilter {
                                min_size_bytes: self.large_threshold_bytes(),
                                min_age_days: self.large_age_filter.min_days(),
                                top: 500,
                                include_cloud_placeholders: self.large_include_cloud_placeholders,
                            },
                        })]
                    }
                    DiskSubView::Duplicates => {
                        self.start_busy(BusyOp::DiskBrokenFiles, Some(scan_label.clone()));
                        if self.media_dupe_mode {
                            self.start_busy(BusyOp::DiskMediaDuplicates, Some(scan_label));
                            vec![
                                TuiEffect::DispatchCore(CoreCommand::FindMediaDuplicates {
                                    root: root.clone(),
                                    max_hamming_distance: self.media_hamming_distance,
                                    include_video: self.media_include_video,
                                }),
                                TuiEffect::DispatchCore(CoreCommand::ScanBrokenFiles {
                                    root,
                                    check_bad_extensions: true,
                                }),
                            ]
                        } else {
                            self.start_busy(BusyOp::DiskDuplicates, Some(scan_label));
                            vec![
                                TuiEffect::DispatchCore(CoreCommand::FindDuplicates {
                                    root: root.clone(),
                                    min_size_bytes: 1024 * 1024,
                                    include_empty_broken: true,
                                }),
                                TuiEffect::DispatchCore(CoreCommand::ScanBrokenFiles {
                                    root,
                                    check_bad_extensions: true,
                                }),
                            ]
                        }
                    }
                    DiskSubView::Insights => vec![TuiEffect::DispatchCore(
                        CoreCommand::InspectPackageDiskOwnership {
                            root,
                            max_files: 5_000,
                        },
                    )],
                };
                effects.push(TuiEffect::DispatchCore(
                    CoreCommand::ListHiddenSpaceInsights,
                ));
                effects.push(TuiEffect::DispatchCore(CoreCommand::ListDiskSnapshots {
                    root: None,
                    limit: 20,
                }));
                effects.push(TuiEffect::DispatchCore(CoreCommand::ScanCloudStorage));
                let bd_root = self
                    .disk_tree
                    .as_ref()
                    .map(|n| n.path.clone())
                    .unwrap_or_else(|| self.paths.home.clone());
                let scanned_bytes = self.disk_tree.as_ref().map_or(0, |n| n.size_bytes);
                let cloud_apparent_bytes = self
                    .cloud_storage
                    .as_ref()
                    .map_or(0, |c| c.total_hydrated_bytes);
                effects.push(TuiEffect::DispatchCore(
                    CoreCommand::InspectVolumeSpaceBreakdown {
                        root: bd_root,
                        scanned_bytes,
                        cloud_apparent_bytes,
                    },
                ));
                effects
            }
            TabId::Monitor => {
                let now = std::time::Instant::now();
                self.monitor_one_shot_smart_at = Some(now);
                self.monitor_one_shot_boot_at = Some(now);
                self.monitor_one_shot_forecast_at = Some(now);
                self.monitor_one_shot_pools_at = Some(now);
                vec![
                    TuiEffect::DispatchCore(CoreCommand::SampleResources),
                    TuiEffect::DispatchCore(CoreCommand::SampleHardwareHealth),
                    TuiEffect::DispatchCore(CoreCommand::SamplePredictiveSmart),
                    TuiEffect::DispatchCore(CoreCommand::SampleProcessNetwork { top: 10 }),
                    TuiEffect::DispatchCore(CoreCommand::SampleProcessBandwidth {
                        enable_packet_probe: Some(self.config.enable_packet_bandwidth_probe),
                    }),
                    TuiEffect::DispatchCore(CoreCommand::SampleDeepSensors),
                    TuiEffect::DispatchCore(CoreCommand::ProfileBootTime),
                    TuiEffect::DispatchCore(CoreCommand::ForecastDiskExhaustion {
                        mount: None,
                        lookback_days: None,
                    }),
                    TuiEffect::DispatchCore(CoreCommand::InspectStoragePools),
                ]
            }
            TabId::Agents => {
                if self.agents_catalog_open {
                    if self.is_scan_active(BusyOp::AgentsScan, Some("scan.agents")) {
                        if notify_if_busy {
                            self.notify_scan_already_running();
                        }
                        return Vec::new();
                    }
                    self.start_busy(BusyOp::AgentsScan, Some(scan_label));
                    vec![TuiEffect::DispatchCore(CoreCommand::ScanAgents)]
                } else {
                    match self.agents_subview {
                        AgentsSubView::Agents => {
                            if self.is_scan_active(BusyOp::AgentsScan, Some("scan.agents")) {
                                if notify_if_busy {
                                    self.notify_scan_already_running();
                                }
                                return Vec::new();
                            }
                            self.start_busy(BusyOp::AgentsScan, Some(scan_label));
                            vec![TuiEffect::DispatchCore(CoreCommand::ScanAgents)]
                        }
                        AgentsSubView::UsageCost => {
                            if self.is_scan_active(BusyOp::AgentUsage, Some("scan.agent_usage")) {
                                if notify_if_busy {
                                    self.notify_scan_already_running();
                                }
                                return Vec::new();
                            }
                            self.start_busy(BusyOp::AgentUsage, Some(scan_label));
                            vec![TuiEffect::DispatchCore(CoreCommand::ScanAgentUsage {
                                persist_offsets: true,
                            })]
                        }
                        AgentsSubView::McpSecurity => {
                            if self.is_scan_active(BusyOp::McpSecurity, Some("scan.mcp_security")) {
                                if notify_if_busy {
                                    self.notify_scan_already_running();
                                }
                                return Vec::new();
                            }
                            let roots = vec![self.disk_root.clone()];
                            self.start_busy(BusyOp::McpSecurity, Some(scan_label));
                            vec![TuiEffect::DispatchCore(CoreCommand::AuditMcpSecurity {
                                probe_live_schemas: self.mcp_probe_live_schemas,
                                project_roots: roots,
                            })]
                        }
                        AgentsSubView::FlightRecorder => {
                            if self.is_scan_active(BusyOp::FlightSessions, None) {
                                if notify_if_busy {
                                    self.notify_scan_already_running();
                                }
                                return Vec::new();
                            }
                            self.start_busy(BusyOp::FlightSessions, Some(scan_label.clone()));
                            self.start_busy(BusyOp::McpFirewall, Some(scan_label));
                            vec![
                                TuiEffect::DispatchCore(CoreCommand::ListAgentFlightSessions {
                                    limit: 50,
                                }),
                                TuiEffect::DispatchCore(CoreCommand::SampleMcpFirewall),
                            ]
                        }
                        AgentsSubView::Proposals => {
                            if let Some(uri_or_hash) = self
                                .signed_proposals
                                .get(clamp_index(
                                    self.proposal_selected,
                                    self.signed_proposals.len(),
                                ))
                                .map(|p| p.uri.clone())
                            {
                                self.start_busy(BusyOp::ProposalVerify, Some(scan_label));
                                vec![TuiEffect::DispatchCore(
                                    CoreCommand::VerifySignedCleanupProposal {
                                        uri_or_hash,
                                        raw_json: None,
                                    },
                                )]
                            } else {
                                self.start_busy(BusyOp::ProposalPropose, Some(scan_label));
                                vec![TuiEffect::DispatchCore(
                                    CoreCommand::ProposeSignedCleanupPlan {
                                        profile: ScanProfile::Quick,
                                        deletion_mode: self.cleaner_deletion_mode,
                                        summary: tr(self.language, "tui_m.quick_cleanup_proposal")
                                            .to_string(),
                                        persist: true,
                                    },
                                )]
                            }
                        }
                    }
                }
            }
            TabId::JunkRadar => self.trigger_junk_radar_scan(Some(scan_label), notify_if_busy),
            TabId::Update => {
                if self.is_scan_active(BusyOp::UpdateCheck, Some("scan.update_check"))
                    || self.is_busy_op_active(BusyOp::UpdateApply)
                {
                    if notify_if_busy {
                        self.notify_scan_already_running();
                    }
                    return Vec::new();
                }
                self.update_manual_recheck = true;
                let label = tr(self.language, "update.checking").to_string();
                self.start_busy(BusyOp::UpdateCheck, Some(label));
                vec![
                    TuiEffect::SilentRefreshDaemonJobs,
                    TuiEffect::DispatchCore(CoreCommand::CheckUpdate {
                        repo: DEFAULT_UPDATE_REPO.to_string(),
                        target_package: UpdatePackage::Cli,
                        force: true,
                        current_version: Some(env!("CARGO_PKG_VERSION").to_string()),
                    }),
                ]
            }
            TabId::Schedules => {
                let mut eff = vec![self.refresh_dev_sweep_steps_effect()];
                for prof in self.hygiene_profiles_list() {
                    eff.push(TuiEffect::DispatchCore(CoreCommand::HygieneTimerStatus {
                        profile_name: prof.name,
                    }));
                }
                eff
            }
            TabId::About => Vec::new(),
            TabId::Settings => {
                let mut eff = vec![
                    TuiEffect::RefreshDaemonJobs,
                    TuiEffect::DispatchCore(CoreCommand::SentinelStatus),
                    TuiEffect::DispatchCore(CoreCommand::ListSentinelEvents { limit: 20 }),
                    TuiEffect::DispatchCore(CoreCommand::GetAutoStartStatus),
                ];
                self.start_busy(BusyOp::SentinelStatus, Some(scan_label.clone()));
                self.start_busy(BusyOp::SentinelEvents, Some(scan_label.clone()));
                self.start_busy(BusyOp::AutoStartStatus, Some(scan_label));
                if self.is_power_mode() {
                    eff.push(TuiEffect::DispatchCore(CoreCommand::ListDatasetStatuses));
                }
                if !self.is_scan_active(BusyOp::HelperStatus, None) {
                    self.start_busy(BusyOp::HelperStatus, None);
                    eff.push(TuiEffect::DispatchCore(CoreCommand::GetHelperStatus));
                }
                if let Some(probe) = self.start_passwordless_probe_if_needed() {
                    eff.push(probe);
                }
                eff
            }
            TabId::Apps | TabId::Optimize => match self.tools_subview {
                ToolsSubView::Permissions => {
                    vec![TuiEffect::DispatchCore(CoreCommand::ProbeSystemPermissions)]
                }
                ToolsSubView::Optimize
                | ToolsSubView::Persistence
                | ToolsSubView::Secrets
                | ToolsSubView::Privacy => {
                    let busy_check =
                        match self.tools_subview {
                            ToolsSubView::Optimize => self
                                .is_scan_active(BusyOp::Optimizations, Some("scan.optimizations")),
                            ToolsSubView::Persistence => self
                                .is_scan_active(BusyOp::PersistenceAudit, Some("scan.persistence")),
                            ToolsSubView::Secrets => self
                                .is_scan_active(BusyOp::SecretHygiene, Some("scan.secret_hygiene")),
                            ToolsSubView::Privacy => self.is_scan_active(
                                BusyOp::PrivacyPermissions,
                                Some("scan.privacy_permissions"),
                            ),
                            _ => false,
                        };
                    if busy_check {
                        if notify_if_busy {
                            self.notify_scan_already_running();
                        }
                        return Vec::new();
                    }
                    let mut eff = Vec::new();
                    match self.tools_subview {
                        ToolsSubView::Optimize => {
                            self.start_busy(BusyOp::Optimizations, Some(scan_label));
                            eff.push(TuiEffect::DispatchCore(CoreCommand::ScanOptimizations));
                        }
                        ToolsSubView::Persistence => {
                            self.start_busy(BusyOp::PersistenceAudit, Some(scan_label));
                            eff.push(TuiEffect::DispatchCore(CoreCommand::AuditPersistence {
                                hide_verified_os: self.persistence_hide_verified_os,
                            }));
                        }
                        ToolsSubView::Secrets => {
                            self.start_busy(BusyOp::SecretHygiene, Some(scan_label));
                            eff.push(TuiEffect::DispatchCore(CoreCommand::AuditSecretHygiene {
                                max_files: 500,
                            }));
                        }
                        ToolsSubView::Privacy => {
                            self.start_busy(BusyOp::PrivacyPermissions, Some(scan_label));
                            eff.push(TuiEffect::DispatchCore(
                                CoreCommand::AuditPrivacyPermissions,
                            ));
                        }
                        _ => {}
                    }
                    eff
                }
                ToolsSubView::Upgrades => {
                    if self.is_scan_active(BusyOp::UniversalUpgradePlan, Some("scan.upgrade_plan"))
                        || self.is_scan_active(BusyOp::ToolsOutdated, Some("scan.outdated"))
                    {
                        if notify_if_busy {
                            self.notify_scan_already_running();
                        }
                        return Vec::new();
                    }
                    self.start_busy(
                        BusyOp::UniversalUpgradePlan,
                        Some(tr(self.language, "upgrade.preview_plan").to_string()),
                    );
                    self.start_busy(BusyOp::ToolsOutdated, Some(scan_label));
                    vec![
                        TuiEffect::DispatchCore(CoreCommand::PlanUniversalUpgrade {
                            policy_override: None,
                        }),
                        TuiEffect::DispatchCore(CoreCommand::ScanOutdatedPackages),
                    ]
                }
                _ => {
                    if self.is_scan_active(BusyOp::ToolsApps, Some("scan.app_remnants")) {
                        if notify_if_busy {
                            self.notify_scan_already_running();
                        }
                        return Vec::new();
                    }
                    self.start_busy(BusyOp::ToolsApps, Some(scan_label.clone()));
                    self.start_busy(BusyOp::ToolsOrphans, Some(scan_label.clone()));
                    self.start_busy(BusyOp::ToolsOutdated, Some(scan_label.clone()));
                    self.start_busy(BusyOp::ToolsStartup, Some(scan_label));
                    vec![
                        TuiEffect::DispatchCore(CoreCommand::FindAppRemnants { app_filter: None }),
                        TuiEffect::DispatchCore(CoreCommand::ScanOrphanedAppData),
                        TuiEffect::DispatchCore(CoreCommand::ScanOutdatedPackages),
                        TuiEffect::DispatchCore(CoreCommand::ListStartup),
                        TuiEffect::DispatchCore(CoreCommand::ListBrowserExtensions),
                        TuiEffect::DispatchCore(CoreCommand::InspectBrowserDomainStorage),
                        TuiEffect::DispatchCore(CoreCommand::ListInstallTraces { limit: 50 }),
                    ]
                }
            },
            TabId::Recovery => match self.recovery_subview {
                RecoverySubView::TrashUndo => {
                    if self.is_scan_active(BusyOp::RecoveryTrash, Some("scan.recovery_trash")) {
                        if notify_if_busy {
                            self.notify_scan_already_running();
                        }
                        return Vec::new();
                    }
                    self.start_busy(BusyOp::RecoveryTrash, Some(scan_label));
                    vec![TuiEffect::DispatchCore(CoreCommand::ScanTrashAndAuditUndo)]
                }
                RecoverySubView::Snapshots => {
                    if self
                        .is_scan_active(BusyOp::RecoverySnapshots, Some("scan.recovery_snapshots"))
                    {
                        if notify_if_busy {
                            self.notify_scan_already_running();
                        }
                        return Vec::new();
                    }
                    self.start_busy(BusyOp::RecoverySnapshots, Some(scan_label));
                    vec![TuiEffect::DispatchCore(CoreCommand::ListSnapshots)]
                }
                RecoverySubView::DeepScan => {
                    if let Some(drive) = self.recovery_drives.get(clamp_index(
                        self.recovery_drive_selected,
                        self.recovery_drives.len(),
                    )) {
                        if self.is_scan_active(BusyOp::RecoveryScan, Some("scan.recovery_deep")) {
                            if notify_if_busy {
                                self.notify_scan_already_running();
                            }
                            return Vec::new();
                        }
                        let source_path = drive.device_path.clone();
                        self.recovery_blocked_drive_reason = None;
                        self.recovery_scan_source_path = Some(source_path.clone());
                        self.clear_recovery_candidates();
                        self.recovery_virtual_tree.clear();
                        self.recovery_preview = None;
                        self.start_busy(
                            BusyOp::RecoveryScan,
                            Some(tr(self.language, "recovery.status.scanning").to_string()),
                        );
                        vec![TuiEffect::DispatchCore(CoreCommand::StartRecoveryScan {
                            source_path,
                            mode: self.recovery_scan_mode,
                            categories: Vec::new(),
                            resume_session_id: None,
                            allow_failing_drive: self.recovery_allow_failing_drive,
                            unlocked_session_id: self.unlocked_volume_session_id.clone(),
                            nsrl_skip_known_good: Some(self.nsrl_skip_known_good),
                        })]
                    } else {
                        if self.is_scan_active(BusyOp::RecoveryDrives, Some("scan.recovery_drives"))
                        {
                            if notify_if_busy {
                                self.notify_scan_already_running();
                            }
                            return Vec::new();
                        }
                        self.start_busy(BusyOp::RecoveryDrives, Some(scan_label));
                        vec![TuiEffect::DispatchCore(CoreCommand::ListRecoveryDrives)]
                    }
                }
                RecoverySubView::SessionsImaging => {
                    if self.is_scan_active(BusyOp::RecoverySessions, None) {
                        if notify_if_busy {
                            self.notify_scan_already_running();
                        }
                        return Vec::new();
                    }
                    self.start_busy(BusyOp::RecoverySessions, Some(scan_label));
                    vec![
                        TuiEffect::DispatchCore(CoreCommand::ListRecoverySessions { limit: 50 }),
                        TuiEffect::DispatchCore(CoreCommand::ListRecoveryDrives),
                    ]
                }
                RecoverySubView::Partitions => {
                    self.request_search_lost_partitions_inner(notify_if_busy)
                }
                RecoverySubView::Vault => {
                    if self.is_scan_active(BusyOp::VaultList, None) {
                        if notify_if_busy {
                            self.notify_scan_already_running();
                        }
                        return Vec::new();
                    }
                    self.start_busy(BusyOp::VaultList, Some(scan_label));
                    vec![TuiEffect::DispatchCore(CoreCommand::ListVaultEntries {
                        limit: 100,
                    })]
                }
                RecoverySubView::Quarantine => {
                    if self.is_scan_active(BusyOp::Quarantine, None) {
                        if notify_if_busy {
                            self.notify_scan_already_running();
                        }
                        return Vec::new();
                    }
                    self.start_busy(BusyOp::Quarantine, Some(scan_label));
                    vec![TuiEffect::DispatchCore(
                        CoreCommand::ListQuarantineEntries {
                            status_filter: None,
                            limit: 200,
                        },
                    )]
                }
            },
        }
    }

    /// Formats the currently selected diagnostic entry (if any) as a redacted Markdown Diagnostic Report.
    pub fn selected_diagnostic_report(&self) -> Option<String> {
        let filtered = self.filtered_diagnostic_logs();
        let env = self.build_diagnostic_environment();
        filtered
            .get(clamp_index(self.logs_selected, filtered.len()))
            .copied()
            .map(|entry| {
                format_selected_diagnostic_report_with_env(entry, &self.profile, Some(&env))
            })
    }

    /// Formats all currently visible/filtered diagnostic entries as a redacted Markdown Diagnostic Report.
    pub fn filtered_diagnostic_report(&self) -> Option<(usize, String)> {
        let filtered = self.filtered_diagnostic_logs();
        if filtered.is_empty() {
            return None;
        }
        let env = self.build_diagnostic_environment();
        let report = format_filtered_diagnostic_report_with_env_for(
            &filtered,
            &self.profile,
            Some(&env),
            self.log_filter,
            self.log_session_filter,
            self.search_input.value(),
            self.language,
        );
        Some((filtered.len(), report))
    }

    pub(super) fn save_diagnostic_report_snapshot(
        &mut self,
        report: &str,
    ) -> std::io::Result<std::path::PathBuf> {
        let dir = diagnostic_reports_dir(&self.paths);
        let path = save_diagnostic_report_to_dir(&dir, report, Utc::now())?;
        self.last_saved_diagnostic_report_path = Some(path.clone());
        Ok(path)
    }

    pub(super) fn save_diagnostic_report_action(&mut self) {
        let report_opt = if self.focus_pane == FocusPane::Inspector
            || self.filtered_diagnostic_logs().len() <= 1
        {
            self.selected_diagnostic_report()
                .or_else(|| self.filtered_diagnostic_report().map(|(_, r)| r))
        } else {
            self.filtered_diagnostic_report()
                .map(|(_, r)| r)
                .or_else(|| self.selected_diagnostic_report())
        };
        let Some(report) = report_opt else {
            self.push_no_log_to_copy_error(false);
            return;
        };
        match self.save_diagnostic_report_snapshot(&report) {
            Ok(path) => {
                let msg = tr_args(
                    self.language,
                    "tui.action.saved_diagnostic_report_to",
                    &[&path.display().to_string()],
                );
                self.set_banner_only(StatusLevel::Success, msg.clone());
                self.push_toast(StatusLevel::Success, "logs", msg);
            }
            Err(err) => {
                let msg = tr_fmt(
                    self.language,
                    "tui.action.failed_to_save_diagnostic_report",
                    &[("err", &err.to_string())],
                );
                self.set_banner_only(StatusLevel::Error, msg.clone());
                self.push_toast(StatusLevel::Error, "logs", msg);
            }
        }
    }

    pub(super) fn diagnostic_success_message(&self, entry_count: Option<usize>) -> String {
        if let Some(saved_path) = &self.last_saved_diagnostic_report_path {
            let path_disp = saved_path.display().to_string();
            return match entry_count {
                None => tr_fmt(
                    self.language,
                    "tui.action.copied_diagnostic_report_saved",
                    &[("path_disp", &path_disp)],
                ),
                Some(n) => tr_plural_fmt(
                    self.language,
                    "tui_p.copied_diag_logs_saved",
                    n,
                    &[("path_disp", &path_disp)],
                ),
            };
        }
        match entry_count {
            None => tr(
                self.language,
                "tui.action.copied_diagnostic_report_to_clipboard",
            )
            .to_string(),
            Some(n) => tr_plural_fmt(self.language, "tui_p.copied_diag_logs_clipboard", n, &[]),
        }
    }

    pub(super) fn diagnostic_failure_message(&self, err_msg: &str) -> String {
        if let Some(saved_path) = &self.last_saved_diagnostic_report_path {
            let path_disp = saved_path.display().to_string();
            return tr_fmt(
                self.language,
                "tui.action.clipboard_unavailable_saved_report_t",
                &[("err_msg", err_msg), ("path_disp", &path_disp)],
            );
        }
        tr_fmt(
            self.language,
            "tui.action.clipboard_unavailable_view_report_in",
            &[("err_msg", err_msg)],
        )
    }

    pub(super) fn push_no_log_to_copy_error(&mut self, multi: bool) {
        let msg = if multi {
            tr(self.language, "tui.action.no_visible_diagnostic_logs_to").to_string()
        } else {
            tr(self.language, "status.no_log_selected").to_string()
        };
        self.set_banner_only(StatusLevel::Error, msg.clone());
        self.push_toast(StatusLevel::Error, "logs", msg);
    }

    pub(super) fn emit_diagnostic_copy(
        &mut self,
        report: String,
        entry_count: Option<usize>,
    ) -> Vec<TuiEffect> {
        if let Err(err) = self.save_diagnostic_report_snapshot(&report) {
            tracing::debug!(%err, "skipped saving diagnostic report snapshot");
        }
        let msg = self.diagnostic_success_message(entry_count);
        self.set_banner_only(StatusLevel::Success, msg.clone());
        self.push_toast(StatusLevel::Success, "logs", msg);
        vec![TuiEffect::CopyClipboard(report)]
    }

    pub(super) fn apply_diagnostic_clipboard_outcome(
        &mut self,
        entry_count: Option<usize>,
        result: Result<(), String>,
    ) {
        match result {
            Ok(()) => {
                let msg = self.diagnostic_success_message(entry_count);
                self.set_banner_only(StatusLevel::Success, msg.clone());
                let already_present = self.toasts.iter().any(|t| {
                    t.source == "logs" && t.level == StatusLevel::Success && t.message == msg
                });
                if !already_present {
                    self.push_toast(StatusLevel::Success, "logs", msg);
                }
            }
            Err(err_msg) => {
                self.toasts
                    .retain(|t| !(t.source == "logs" && t.level == StatusLevel::Success));
                let msg = self.diagnostic_failure_message(&err_msg);
                self.set_banner_only(StatusLevel::Error, msg.clone());
                self.push_toast(StatusLevel::Error, "logs", msg);
            }
        }
    }

    /// Copies the selected diagnostic entry's redacted Markdown report using an injectable
    /// [`ClipboardWriter`], updating status banner and toast notifications cleanly.
    pub fn copy_selected_diagnostic_report_with<W: ClipboardWriter + ?Sized>(
        &mut self,
        writer: &W,
    ) -> Result<(), TuiError> {
        let Some(report) = self.selected_diagnostic_report() else {
            self.push_no_log_to_copy_error(false);
            return Err(TuiError::Clipboard(
                tr(self.language, "status.no_log_selected").to_string(),
            ));
        };
        if let Err(err) = self.save_diagnostic_report_snapshot(&report) {
            tracing::debug!(%err, "skipped saving diagnostic report snapshot");
        }
        let res = writer.write_text(&report);
        let outcome = res.as_ref().map(|&()| ()).map_err(ToString::to_string);
        self.apply_diagnostic_clipboard_outcome(None, outcome);
        res
    }

    /// Copies all visible/filtered diagnostic entries as a redacted Markdown report using an
    /// injectable [`ClipboardWriter`], updating status banner and toast notifications cleanly.
    pub fn copy_all_diagnostic_reports_with<W: ClipboardWriter + ?Sized>(
        &mut self,
        writer: &W,
    ) -> Result<(), TuiError> {
        let Some((count, report)) = self.filtered_diagnostic_report() else {
            self.push_no_log_to_copy_error(true);
            return Err(TuiError::Clipboard(
                tr(self.language, "tui.action.no_visible_diagnostic_logs_to").to_string(),
            ));
        };
        if let Err(err) = self.save_diagnostic_report_snapshot(&report) {
            tracing::debug!(%err, "skipped saving diagnostic report snapshot");
        }
        let res = writer.write_text(&report);
        let outcome = res.as_ref().map(|&()| ()).map_err(ToString::to_string);
        self.apply_diagnostic_clipboard_outcome(Some(count), outcome);
        res
    }

    /// Applies the asynchronous result of a [`TuiEffect::CopyClipboard`] operation.
    pub fn apply_clipboard_result(&mut self, text: &str, result: Result<(), TuiError>) {
        if let Some(entry_count) = parse_diagnostic_report_count(text) {
            let outcome = result.as_ref().map(|&()| ()).map_err(ToString::to_string);
            self.apply_diagnostic_clipboard_outcome(entry_count, outcome);
        } else if text.starts_with("https://") || text.starts_with("http://") {
            match result {
                Ok(()) => {
                    let msg = tr_fmt(
                        self.language,
                        "tui.action.copied_release_url_to_clipboard",
                        &[("text", text)],
                    );
                    self.set_banner(StatusLevel::Success, msg);
                }
                Err(_) => {
                    self.set_banner(
                        StatusLevel::Warning,
                        format!("{}{text}", tr(self.language, "status.clipboard_fallback")),
                    );
                }
            }
        } else {
            self.copy_elevation_cmd_with(text, |_| result);
        }
    }

    /// Copies `cmd` using the provided clipboard writer, falling back to an in-TUI status banner
    /// with the copyable command on headless / display-less systems.
    pub fn copy_elevation_cmd_with<F>(&mut self, cmd: &str, copier: F)
    where
        F: FnOnce(&str) -> Result<(), TuiError>,
    {
        match copier(cmd) {
            Ok(()) => {
                self.set_banner(
                    StatusLevel::Success,
                    format!("{} ({cmd})", tr(self.language, "status.clipboard_ok")),
                );
            }
            Err(_) => {
                self.set_banner(
                    StatusLevel::Warning,
                    format!("{}{cmd}", tr(self.language, "status.clipboard_fallback")),
                );
            }
        }
    }

    pub(crate) fn selected_explainer_target(
        &self,
    ) -> Option<(broomie_core::ExplainerKind, String)> {
        use broomie_core::ExplainerKind;
        match self.active_tab {
            TabId::Monitor => match self.monitor_subview {
                MonitorSubView::Overview => {
                    let hot = self.top_hot_processes(5);
                    hot.get(clamp_index(self.monitor_selected, hot.len()))
                        .map(|p| (ExplainerKind::Process, p.name.clone()))
                }
                MonitorSubView::Processes => {
                    if self.monitor_app_groups_mode
                        || self.process_view_mode == crate::app::ProcessViewMode::GroupedApps
                    {
                        let apps = self.filtered_aggregated_apps();
                        apps.get(clamp_index(self.aggregated_apps_selected, apps.len()))
                            .map(|g| (ExplainerKind::Process, g.display_name.clone()))
                    } else if self.process_view_mode == crate::app::ProcessViewMode::Tree {
                        let rows = self.process_tree_rows();
                        rows.get(clamp_index(self.monitor_selected, rows.len()))
                            .map(|r| (ExplainerKind::Process, r.entry.name.clone()))
                    } else {
                        let procs = self.filtered_top_processes();
                        procs
                            .get(clamp_index(self.monitor_selected, procs.len()))
                            .map(|p| (ExplainerKind::Process, p.name.clone()))
                    }
                }
                MonitorSubView::Network => {
                    let procs = self.filtered_bandwidth_processes();
                    procs
                        .get(clamp_index(self.bandwidth_selected, procs.len()))
                        .map(|p| (ExplainerKind::Process, p.process_name.clone()))
                }
                _ => None,
            },
            TabId::Cleaner => self
                .focused_clean_item()
                .map(|i| (ExplainerKind::Cleaner, i.cleaner_id.clone())),
            TabId::Apps | TabId::Optimize => match self.tools_subview {
                ToolsSubView::Startup => {
                    let items = self.filtered_startup_entries();
                    items
                        .get(clamp_index(self.tools_selected, items.len()))
                        .map(|s| (ExplainerKind::Persistence, s.name.clone()))
                }
                ToolsSubView::Persistence => {
                    let items = self.filtered_persistence_entries();
                    items
                        .get(clamp_index(self.persistence_selected, items.len()))
                        .map(|p| (ExplainerKind::Persistence, p.name.clone()))
                }
                ToolsSubView::Apps => self
                    .selected_installed_app()
                    .map(|a| (ExplainerKind::Process, a.name.clone())),
                _ => None,
            },
            _ => None,
        }
    }
}

pub(super) fn command_requires_power_mode(id: &str, action: &Action) -> bool {
    if matches!(action, Action::SelectToolsSubView(sub) if !sub.visible_in(UiMode::Standard))
        || matches!(action, Action::SelectMonitorSubView(sub) if !sub.visible_in(UiMode::Standard))
        || matches!(action, Action::SelectAgentsSubView(sub) if !sub.visible_in(UiMode::Standard))
    {
        return true;
    }
    matches!(
        action,
        Action::ToggleShredMode
            | Action::CycleSpaceLensViewMode
            | Action::ToggleDiskSizeBasis
            | Action::ToggleDiskReadonlyMounts
            | Action::RunCustomDiskHook
            | Action::InspectBtrfsCompsize
            | Action::ExportDiskSnapshotNcdu2
            | Action::ScanGitHygiene
            | Action::ScanDevInfra
            | Action::OptimizeGitRepos
            | Action::CompactWslVhdx
            | Action::AuditPersistence
            | Action::AuditSecretHygiene
            | Action::AuditSecretHygieneAdvanced
            | Action::ScanFilenameSanitize
            | Action::ApplyFilenameSanitize
            | Action::ScanCorruptedVideosAndElf
            | Action::OpenQuarantineVault
            | Action::RecoveryCreateDdrescueImage
            | Action::RecoverySearchLostPartitions
            | Action::PromptEmitCleanupScript
            | Action::PromptImportWinapp2Ini
            | Action::PromptWipeFreeSpace
            | Action::ScanPupThreats
            | Action::PickWindowTarget
            | Action::PromptVerifyMachineBundle
    ) || matches!(
        id,
        "disk.snapshot_export_ncdu2"
            | "settings.datasets"
            | "recovery.quarantine"
            | "cleaner.wipe_free"
            | "security.pup_scan"
    )
}

pub(super) fn update_sort_field<S: Copy + Eq>(
    sort_by: &mut S,
    sort_desc: &mut bool,
    target: S,
    default_desc: bool,
) {
    if *sort_by == target {
        *sort_desc = !*sort_desc;
    } else {
        *sort_by = target;
        *sort_desc = default_desc;
    }
}

pub(super) fn capture_focus_key<T, K>(
    items: &[T],
    selected: usize,
    key: impl Fn(&T) -> K,
) -> Option<K> {
    items.get(clamp_index(selected, items.len())).map(key)
}

pub(super) fn restore_focus_index<T, K: PartialEq>(
    items: &[T],
    saved: Option<K>,
    fallback: usize,
    key: impl Fn(&T) -> K,
) -> usize {
    if let Some(saved_key) = saved
        && let Some(pos) = items.iter().position(|item| key(item) == saved_key)
    {
        return pos;
    }
    clamp_index(fallback, items.len())
}
