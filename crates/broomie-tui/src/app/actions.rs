use std::collections::BTreeSet;
use std::path::PathBuf;

use broomie_core::analyzer::{
    BasketAddOutcome, DedupeAction, DiskColorMode, DiskSizeBasis, LargeOldFilter,
    NodeProvenanceFlags, SecretFindingKind, SmartSelectStrategy, UpgradeDecision,
    select_media_similars,
};
use broomie_core::cleaners::dev::docker::conflicting_prune_item_ids;
use broomie_core::cleaners::privacy::os_traces_to_clean_items;
use broomie_core::cleaners::{
    CleanItem, CleanMethod, CleanerCategory, GitRepoOptimizePreset, GitRepoOptimizeRequest,
    ProjectActivityStatus, RiskLevel, ScanFilter, VmDiskRuntime, agent_storage_to_clean_items,
    git_worktrees_to_selected_clean_items,
};
use broomie_core::monitor::{
    AgentState, EcmpProbeConfig, ForensicsRemediationAction, ReapAction, SmartHealthGrade,
};
use broomie_core::platform::{
    ElevationCredential, ElevationPassword, ElevationPlan, OsKind, PrivilegeLevel,
    list_mounted_volumes,
};
use broomie_core::process_quit::{BlockingProcessKind, QuitProcessTarget};
use broomie_core::recovery::{
    AcrStitchOptions, ConflictPolicy, DdrescueOptions, KeywordSearchRequest, MdatStrategy,
    MediaCategory, RecoveryScanConfig, RecoverySourceKind, ScanCategories, ScanMode,
    SecretRecoveryKey, UnlockCredential, VirtualRaidConfig, VirtualRaidLayout, VirtualRaidLevel,
    VirtualRaidMemberSpec,
};
use broomie_core::{
    AutoStartMode, CoreCommand, CustomDiskActionHook, DEFAULT_UPDATE_REPO, DatasetPackKind,
    DeletionMode, HiddenSpaceInsightGuidance, OptimizationAction, OptimizationRecommendation,
    SafetyGuard, ScanProfile, UiMode, UpdatePackage, build_slim_execution_plan,
    build_touchid_elevation_plan, classify_hidden_space_insight, clean_item_from_duplicate_path,
    clean_item_from_hygiene_path, default_hygiene_profiles, render_sudo_local_with_tid,
};
use chrono::Utc;
use crossterm::event::{Event as CrosstermEvent, KeyCode, KeyEvent, KeyModifiers};
use ratatui::layout::Position;
use tui_input::backend::crossterm::to_input_request;
use zeroize::{Zeroize, Zeroizing};

use crate::action::Action;
use crate::components::widgets::{format_bytes, icon_set_name, next_icon_set};
use crate::error::TuiError;
use crate::i18n::{language_name, next_language, tr, tr_args, tr_fmt, tr_pick};
use crate::theme::{next_theme, theme_name};

use super::clipboard::ClipboardWriter;
use super::diagnostics_report::{
    diagnostic_reports_dir, format_filtered_diagnostic_report_with_env,
    format_selected_diagnostic_report_with_env, parse_diagnostic_report_count,
    save_diagnostic_report_to_dir,
};

use super::state::{
    APPS_UPGRADES_SUBVIEWS, AgentsSubView, AiModelListRow, AppSortBy, AppState,
    BasketRiskReviewState, BusyOp, CleanerCategoryFilter, CleanerSubView, CleanupSortBy,
    CloudSortBy, CommandPaletteState, ConfirmAction, ConfirmModal, DASHBOARD_ACTIONS_COUNT,
    DevEcosystem, DevInfraRow, DevSortBy, DevSubView, DiskSubView, DomainFilterMode, DomainSortBy,
    DupeListRow, ElevationModal, ElevationTarget, FocusPane, GitHygieneRow,
    LARGE_FILE_THRESHOLDS_MB, LargeFileCategory, LogFilter, LogSessionFilter, LogsJobsOverlayTab,
    MediaDupeListRow, MonitorSubView, OrphanConfidenceFilter, OrphanSortBy, ProcessSort,
    PromptAction, PromptModal, RadarSubView, RecoverySubView, SYSTEM_SETTINGS_SUBVIEWS,
    SettingsRow, SpaceLensViewMode, StatusLevel, TabId, ToolsSubView, TuiBottomJobSource,
    TuiEffect, UpgradeManagerFilter, clamp_index, find_relative_breadcrumb, rect_contains,
    sanitize_drive_image_stem, shift_index, shift_wrap,
};

impl AppState {
    /// Processes a semantic [`Action`] and returns side-effects to execute.
    pub fn apply_action(&mut self, action: Action) -> Vec<TuiEffect> {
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
            Action::ToggleUiMode => {
                let next = self.ui_mode().toggle();
                effects.extend(self.apply_ui_mode_change(next, None));
            }
            Action::SetUiMode(mode) => {
                effects.extend(self.apply_ui_mode_change(mode, None));
            }
            Action::CycleTheme => {
                self.theme_kind = next_theme(self.theme_kind);
                self.config.theme = self.theme_kind;
                self.config_dirty = true;
                let msg = tr_pick(
                    self.language,
                    &format!("Theme: {}", theme_name(self.theme_kind)),
                    &format!("Giao diện: {}", theme_name(self.theme_kind)),
                )
                .to_string();
                self.set_banner(StatusLevel::Info, msg);
            }
            Action::CycleLanguage => {
                self.language = next_language(self.language);
                self.config.lang = self.language;
                self.config_dirty = true;
                let msg = tr_pick(
                    self.language,
                    &format!("Language: {}", language_name(self.language)),
                    &format!("Ngôn ngữ: {}", language_name(self.language)),
                )
                .to_string();
                self.set_banner(StatusLevel::Info, msg);
            }
            Action::CycleIconSet => {
                self.icon_set = next_icon_set(self.icon_set);
                self.config.icon_set = self.icon_set;
                self.config_dirty = true;
                let msg = tr_pick(
                    self.language,
                    &format!("Icons: {}", icon_set_name(self.icon_set)),
                    &format!("Biểu tượng: {}", icon_set_name(self.icon_set)),
                )
                .to_string();
                self.set_banner(StatusLevel::Info, msg);
            }
            Action::ToggleFocusPane => {
                if !self.active_view_has_inspector() {
                    self.focus_pane = FocusPane::Master;
                    self.inspector_scroll = 0;
                    self.inspector_max_scroll = None;
                    return effects;
                }
                self.focus_pane = match self.focus_pane {
                    FocusPane::Master => FocusPane::Inspector,
                    FocusPane::Inspector => FocusPane::Master,
                };
                self.inspector_scroll = 0;
                self.inspector_max_scroll = None;
                if self.focus_pane == FocusPane::Inspector
                    && matches!(self.active_tab, TabId::Disk | TabId::Dupes)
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
            Action::SortProcesses => {
                self.process_sort = match self.process_sort {
                    ProcessSort::Cpu => ProcessSort::Memory,
                    ProcessSort::Memory => ProcessSort::Pid,
                    ProcessSort::Pid => ProcessSort::Cpu,
                };
                self.monitor_selected = 0;
            }
            Action::CycleAppsSort => {
                self.apps_sort_by = match self.apps_sort_by {
                    AppSortBy::Name => AppSortBy::Size,
                    AppSortBy::Size => AppSortBy::InstallDate,
                    AppSortBy::InstallDate => AppSortBy::Source,
                    AppSortBy::Source => AppSortBy::Name,
                };
                self.tools_selected = 0;
                self.mark_dirty_and_clamp_selections();
            }
            Action::ToggleAppsSortDir => {
                self.apps_sort_desc = !self.apps_sort_desc;
                self.tools_selected = 0;
                self.mark_dirty_and_clamp_selections();
            }
            Action::CycleCleanupSort => {
                self.cycle_active_cleaner_sort();
            }
            Action::ToggleCleanupSortDir => {
                self.toggle_active_cleaner_sort_dir();
            }
            Action::SortCleanupBySize => {
                self.sort_active_cleaner_by_size();
            }
            Action::SetCleanerItemsSort(sort) => {
                self.apply_cleaner_items_sort(Some(sort), false);
            }
            Action::SetOsTracesSort(sort) => {
                self.apply_os_traces_sort(Some(sort), false);
            }
            Action::SetExternalSort(sort) => {
                self.apply_external_sort(Some(sort), false);
            }
            Action::SetDomainSort(sort) => {
                self.apply_domain_sort(Some(sort), false);
            }
            Action::SetCloudSort(sort) => {
                self.apply_cloud_sort(Some(sort), false);
            }
            Action::CycleDevSort => {
                let next = self.dev_sort_by.next();
                self.apply_dev_sort(Some(next), false);
            }
            Action::ToggleDevSortDir => {
                self.apply_dev_sort(None, true);
            }
            Action::SetDevSort(sort) => {
                self.apply_dev_sort(Some(sort), false);
            }
            Action::CycleOrphanSort => {
                let next = self.orphan_sort_by.next();
                self.apply_orphan_sort(Some(next), false);
            }
            Action::ToggleOrphanSortDir => {
                self.apply_orphan_sort(None, true);
            }
            Action::SetOrphanSort(sort) => {
                self.apply_orphan_sort(Some(sort), false);
            }
            Action::SetCleanerCategoryFilter(filter) => {
                self.set_cleaner_category_filter(filter);
            }
            Action::SetDomainFilterMode(mode) => {
                self.set_domain_filter_mode(mode);
            }
            Action::SetDevEcosystemFilter(eco) => {
                self.set_dev_ecosystem_filter(eco);
            }
            Action::SetOrphanConfidenceFilter(conf) => {
                self.set_orphan_confidence_filter(conf);
            }
            Action::InspectVolumeSpaceBreakdown => {
                self.switch_to_tab(TabId::Disk);
                if self.guard_scan_not_active(
                    BusyOp::VolumeSpaceBreakdown,
                    Some("scan.volume_breakdown"),
                ) {
                    let root = self
                        .disk_tree
                        .as_ref()
                        .map(|n| n.path.clone())
                        .unwrap_or_else(|| self.paths.home.clone());
                    let scanned_bytes = self.disk_tree.as_ref().map_or(0, |n| n.size_bytes);
                    let cloud_apparent_bytes = self
                        .cloud_storage
                        .as_ref()
                        .map_or(0, |c| c.total_hydrated_bytes);
                    self.start_busy(
                        BusyOp::VolumeSpaceBreakdown,
                        Some(tr(self.language, "space_lens.breakdown_title").to_string()),
                    );
                    effects.push(TuiEffect::DispatchCore(
                        CoreCommand::InspectVolumeSpaceBreakdown {
                            root,
                            scanned_bytes,
                            cloud_apparent_bytes,
                        },
                    ));
                }
            }
            Action::CycleDiskColorMode => {
                self.disk_color_mode = match self.disk_color_mode {
                    DiskColorMode::ByType => DiskColorMode::ByAge,
                    DiskColorMode::ByAge => DiskColorMode::BySize,
                    DiskColorMode::BySize => DiskColorMode::ByType,
                };
                let label = match self.disk_color_mode {
                    DiskColorMode::ByType => tr(self.language, "space_lens.color_by_type"),
                    DiskColorMode::ByAge => tr(self.language, "space_lens.color_by_age"),
                    DiskColorMode::BySize => tr(self.language, "space_lens.color_by_size"),
                };
                self.set_banner(StatusLevel::Info, label);
            }
            Action::BasketAddFocused => {
                self.add_focused_disk_node_to_basket();
            }
            Action::BasketConfirmClean => {
                effects.extend(self.request_clean_collector_basket());
            }
            Action::BasketClear => {
                self.collector_basket.clear();
                self.set_banner(
                    StatusLevel::Info,
                    tr(self.language, "space_lens.basket_clear"),
                );
            }
            Action::OpenUpgradesSubView => {
                self.active_tab = TabId::AppsUpgrades;
                self.tools_subview = ToolsSubView::Upgrades;
                self.last_apps_subview = ToolsSubView::Upgrades;
                self.focus_pane = FocusPane::Master;
                self.tools_selected = 0;
                if self.universal_upgrade_plan.is_none()
                    && !self.is_scan_active(BusyOp::UniversalUpgradePlan, Some("scan.upgrade_plan"))
                {
                    self.start_busy(
                        BusyOp::UniversalUpgradePlan,
                        Some(tr(self.language, "upgrade.preview_plan").to_string()),
                    );
                    effects.push(TuiEffect::DispatchCore(CoreCommand::PlanUniversalUpgrade {
                        policy_override: None,
                    }));
                }
                if self.outdated_report.is_none()
                    && !self.is_scan_active(BusyOp::ToolsOutdated, Some("scan.outdated"))
                {
                    self.start_busy(
                        BusyOp::ToolsOutdated,
                        Some(tr(self.language, "status.scanning").to_string()),
                    );
                    effects.push(TuiEffect::DispatchCore(CoreCommand::ScanOutdatedPackages));
                }
            }
            Action::PlanUniversalUpgrade => {
                self.active_tab = TabId::AppsUpgrades;
                self.tools_subview = ToolsSubView::Upgrades;
                self.last_apps_subview = ToolsSubView::Upgrades;
                self.focus_pane = FocusPane::Master;
                if self
                    .guard_scan_not_active(BusyOp::UniversalUpgradePlan, Some("scan.upgrade_plan"))
                {
                    self.start_busy(
                        BusyOp::UniversalUpgradePlan,
                        Some(tr(self.language, "upgrade.preview_plan").to_string()),
                    );
                    effects.push(TuiEffect::DispatchCore(CoreCommand::PlanUniversalUpgrade {
                        policy_override: None,
                    }));
                    if self.outdated_report.is_none()
                        && !self.is_scan_active(BusyOp::ToolsOutdated, Some("scan.outdated"))
                    {
                        self.start_busy(
                            BusyOp::ToolsOutdated,
                            Some(tr(self.language, "status.scanning").to_string()),
                        );
                        effects.push(TuiEffect::DispatchCore(CoreCommand::ScanOutdatedPackages));
                    }
                }
            }
            Action::ApplyUniversalUpgrade => {
                self.active_tab = TabId::AppsUpgrades;
                self.tools_subview = ToolsSubView::Upgrades;
                self.last_apps_subview = ToolsSubView::Upgrades;
                effects.extend(self.request_apply_universal_upgrade());
            }
            Action::ExportMachineBundle => {
                if self.guard_scan_not_active(BusyOp::MachineBundleExport, None) {
                    self.start_busy(
                        BusyOp::MachineBundleExport,
                        Some(tr(self.language, "upgrade.bundle_export").to_string()),
                    );
                    effects.push(TuiEffect::DispatchCore(CoreCommand::ExportMachineBundle {
                        out_path: None,
                    }));
                }
            }
            Action::RecoveryCreateDdrescueImage => {
                effects.extend(self.request_create_ddrescue_image());
            }
            Action::RecoverySearchLostPartitions => {
                self.active_tab = TabId::Recovery;
                self.recovery_subview = RecoverySubView::Partitions;
                self.focus_pane = FocusPane::Master;
                effects.extend(self.request_search_lost_partitions());
            }
            Action::RecoveryScanSelectedPartition => {
                effects.extend(self.request_scan_selected_lost_partition());
            }
            Action::SelectMonitorSubView(sub) => {
                if !sub.visible_in(self.ui_mode()) && !self.is_power_mode() {
                    let sub_label = format!("{sub:?}");
                    effects.extend(self.apply_ui_mode_change(UiMode::Power, Some(&sub_label)));
                }
                self.active_tab = TabId::Monitor;
                self.monitor_subview = sub;
                self.focus_pane = FocusPane::Master;
                self.inspector_scroll = 0;
                self.inspector_max_scroll = None;
                self.record_nav_breadcrumb();
                effects.extend(self.effects_for_monitor_subview());
            }
            Action::SelectAgentsSubView(sub) => {
                if !sub.visible_in(self.ui_mode()) && !self.is_power_mode() {
                    let sub_label = format!("{sub:?}");
                    effects.extend(self.apply_ui_mode_change(UiMode::Power, Some(&sub_label)));
                }
                self.active_tab = TabId::Agents;
                self.agents_subview = sub;
                self.focus_pane = FocusPane::Master;
                self.inspector_scroll = 0;
                self.inspector_max_scroll = None;
                self.record_nav_breadcrumb();
                effects.extend(self.effects_for_agents_subview());
            }
            Action::SelectToolsSubView(sub) => {
                if !sub.visible_in(self.ui_mode()) && !self.is_power_mode() {
                    let sub_label = format!("{sub:?}");
                    effects.extend(self.apply_ui_mode_change(UiMode::Power, Some(&sub_label)));
                }
                if APPS_UPGRADES_SUBVIEWS.contains(&sub) {
                    self.active_tab = TabId::AppsUpgrades;
                    self.last_apps_subview = sub;
                } else {
                    self.active_tab = TabId::SystemSettings;
                    self.last_system_subview = sub;
                }
                self.tools_subview = sub;
                self.focus_pane = FocusPane::Master;
                self.inspector_scroll = 0;
                self.inspector_max_scroll = None;
                self.clamp_selections();
                self.record_nav_breadcrumb();
                if self.showing_update_view()
                    && matches!(
                        self.confirm_modal.as_ref().map(|m| &m.action),
                        Some(ConfirmAction::UpdateAvailablePrompt)
                    )
                {
                    self.remind_later_update_popup();
                }
                effects.extend(self.effects_for_tools_subview());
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
                }
            }
            Action::OpenJobsOverlay => {
                self.show_logs_jobs_overlay = true;
                self.logs_jobs_tab = LogsJobsOverlayTab::Jobs;
                self.focus_pane = FocusPane::Master;
                self.inspector_scroll = 0;
                self.inspector_max_scroll = None;
                effects.push(TuiEffect::SilentRefreshDaemonJobs);
            }
            Action::SwitchLogsJobsOverlayTab => {
                self.logs_jobs_tab = match self.logs_jobs_tab {
                    LogsJobsOverlayTab::Logs => LogsJobsOverlayTab::Jobs,
                    LogsJobsOverlayTab::Jobs => {
                        self.unread_error_count = 0;
                        LogsJobsOverlayTab::Logs
                    }
                };
                self.focus_pane = FocusPane::Master;
                self.inspector_scroll = 0;
                self.inspector_max_scroll = None;
            }
            Action::SelectLogsJobsOverlayTab(tab) => {
                self.logs_jobs_tab = tab;
                if tab == LogsJobsOverlayTab::Logs {
                    self.unread_error_count = 0;
                }
                self.focus_pane = FocusPane::Master;
                self.inspector_scroll = 0;
                self.inspector_max_scroll = None;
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
            Action::SaveConfig => {
                self.config.theme = self.theme_kind;
                self.config.lang = self.language;
                self.config.icon_set = self.icon_set;
                effects.push(TuiEffect::DispatchCore(CoreCommand::SaveConfig(
                    self.config.clone(),
                )));
            }
            Action::Cancel => {
                if self.show_help {
                    self.show_help = false;
                } else if self.command_palette.is_some() {
                    self.command_palette = None;
                } else if let Some(mut prompt) = self.prompt_modal.take() {
                    prompt.zeroize_masked_input();
                } else if self.running_apps_modal.is_some() {
                    self.running_apps_modal = None;
                    self.pending_blocker_clean = None;
                } else if self.elevation_modal.is_some() {
                    if self.elevation_modal.as_ref().is_some_and(|m| !m.submitting)
                        && let Some(mut modal) = self.elevation_modal.take()
                    {
                        modal.password.zeroize();
                        self.clear_pending_elevation_auth();
                    }
                } else if self.confirm_modal.is_some() {
                    if matches!(
                        self.confirm_modal.as_ref().map(|m| &m.action),
                        Some(ConfirmAction::UpdateAvailablePrompt)
                    ) {
                        self.remind_later_update_popup();
                    } else {
                        self.confirm_modal = None;
                        self.pending_confirm_elevated_permanent = false;
                        self.uninstall_review = None;
                        self.basket_risk_review = None;
                    }
                } else if self.monitor_preset_mode {
                    self.monitor_preset_mode = false;
                } else if self.search_active {
                    self.search_active = false;
                    self.search_input.reset();
                    self.mark_dirty_and_clamp_selections();
                } else if !self.search_input.value().is_empty() {
                    self.search_input.reset();
                    self.mark_dirty_and_clamp_selections();
                } else if self.active_tab == TabId::Agents && self.agents_catalog_open {
                    self.agents_catalog_open = false;
                    self.mark_dirty_and_clamp_selections();
                } else if self.focus_pane == FocusPane::Inspector {
                    self.focus_pane = FocusPane::Master;
                    self.inspector_scroll = 0;
                    self.inspector_max_scroll = None;
                } else if let Some(snap) = self.bottom_progress_snapshot() {
                    match snap.source {
                        TuiBottomJobSource::LocalTuiOp(_, kind) if snap.cancellable => {
                            effects.push(TuiEffect::CancelActiveTask(kind));
                        }
                        TuiBottomJobSource::DaemonJob(job_id) if snap.cancellable => {
                            effects.push(TuiEffect::CancelDaemonJob(job_id));
                        }
                        TuiBottomJobSource::CompletedNotice => {
                            self.last_completed_job = None;
                        }
                        TuiBottomJobSource::LocalTuiOp(..)
                        | TuiBottomJobSource::DaemonJob(_)
                        | TuiBottomJobSource::SyntheticBusy => {}
                    }
                }
            }
            Action::InputEvent(key) => {
                self.handle_text_input(key);
            }
            Action::Confirm => {
                if self.search_active {
                    self.search_active = false;
                } else if let Some(prompt) = self.prompt_modal.take() {
                    effects.extend(self.submit_prompt_modal(prompt));
                } else if let Some(palette) = self.command_palette.take() {
                    let needle = palette.input.value().trim().to_ascii_lowercase();
                    let matches: Vec<_> = palette
                        .commands
                        .into_iter()
                        .filter(|c| {
                            needle.is_empty()
                                || c.label.to_ascii_lowercase().contains(&needle)
                                || c.id.to_ascii_lowercase().contains(&needle)
                        })
                        .collect();
                    if let Some(cmd) =
                        matches.get(palette.selected.min(matches.len().saturating_sub(1)))
                    {
                        if !self.is_power_mode() && command_requires_power_mode(cmd.id, &cmd.action)
                        {
                            effects
                                .extend(self.apply_ui_mode_change(UiMode::Power, Some(cmd.label)));
                        }
                        effects.extend(self.apply_action(cmd.action.clone()));
                    }
                } else if self
                    .confirm_modal
                    .as_ref()
                    .is_some_and(|m| m.action == ConfirmAction::ApplyUpdate)
                    && self.has_active_background_for_update()
                {
                    self.set_banner(
                        StatusLevel::Warning,
                        tr(self.language, "update.bg_pause_hint"),
                    );
                } else if let Some(modal) = self.confirm_modal.take() {
                    let allow_permanent_for_elevated =
                        std::mem::take(&mut self.pending_confirm_elevated_permanent);
                    match modal.action {
                        ConfirmAction::CleanSelected => {
                            let items = self.selected_items_for_active_clean_tab();
                            if !items.is_empty() {
                                let mode = self.active_deletion_mode();
                                let needs_elevation = self.profile.privilege
                                    == PrivilegeLevel::User
                                    && items.iter().any(|i| i.requires_elevation.is_some());
                                if needs_elevation {
                                    let password_supported =
                                        self.can_password_elevate_items(&items);
                                    let modal =
                                        ElevationModal::for_batch(items, mode, password_supported)
                                            .with_allow_permanent_for_elevated(
                                                allow_permanent_for_elevated,
                                            );
                                    effects.extend(self.resolve_elevated_confirm(modal));
                                } else if mode != DeletionMode::DryRun {
                                    self.pending_blocker_clean = Some((items.clone(), mode));
                                    let label = tr(self.language, "status.scanning").to_string();
                                    self.start_busy(BusyOp::Clean, Some(label));
                                    effects.push(TuiEffect::DispatchCore(
                                        CoreCommand::InspectActiveCleanBlockers { items },
                                    ));
                                } else {
                                    let label = tr(self.language, "status.cleaning").to_string();
                                    self.start_busy(BusyOp::Clean, Some(label));
                                    let cmd = CoreCommand::CleanItems {
                                        items,
                                        mode,
                                        allow_active: false,
                                    };
                                    self.pending_locksmith_command = Some(cmd.clone());
                                    effects.push(TuiEffect::DispatchCore(cmd));
                                }
                            }
                        }
                        ConfirmAction::CleanExplicitItems { items, mode } => {
                            if !items.is_empty() {
                                let needs_elevation = self.profile.privilege
                                    == PrivilegeLevel::User
                                    && items.iter().any(|i| i.requires_elevation.is_some());
                                if needs_elevation {
                                    let password_supported =
                                        self.can_password_elevate_items(&items);
                                    let modal =
                                        ElevationModal::for_batch(items, mode, password_supported)
                                            .with_allow_permanent_for_elevated(
                                                allow_permanent_for_elevated,
                                            );
                                    effects.extend(self.resolve_elevated_confirm(modal));
                                } else if mode != DeletionMode::DryRun {
                                    self.pending_blocker_clean = Some((items.clone(), mode));
                                    let label = tr(self.language, "status.scanning").to_string();
                                    self.start_busy(BusyOp::Clean, Some(label));
                                    effects.push(TuiEffect::DispatchCore(
                                        CoreCommand::InspectActiveCleanBlockers { items },
                                    ));
                                } else {
                                    let label = tr(self.language, "status.cleaning").to_string();
                                    self.start_busy(BusyOp::Clean, Some(label));
                                    let cmd = CoreCommand::CleanItems {
                                        items,
                                        mode,
                                        allow_active: false,
                                    };
                                    self.pending_locksmith_command = Some(cmd.clone());
                                    effects.push(TuiEffect::DispatchCore(cmd));
                                }
                            }
                        }
                        ConfirmAction::CleanLargeFiles { items } => {
                            effects.extend(self.confirm_risk_reviewed_basket_clean(
                                modal.title,
                                modal.message,
                                items,
                                true,
                            ));
                        }
                        ConfirmAction::CleanDuplicatesAndHygiene => {
                            let items = self.selected_dupes_and_hygiene_clean_items();
                            if !items.is_empty() {
                                let label = tr(self.language, "status.cleaning").to_string();
                                self.start_busy(BusyOp::Clean, Some(label));
                                effects.push(TuiEffect::DispatchCore(CoreCommand::CleanItems {
                                    items,
                                    mode: self.cleaner_deletion_mode,
                                    allow_active: false,
                                }));
                            }
                        }
                        ConfirmAction::ReapAgent(reap_action) => {
                            let label = tr(self.language, "status.reaping").to_string();
                            self.start_busy(BusyOp::Reap, Some(label));
                            effects.push(TuiEffect::DispatchCore(CoreCommand::ReapAgents {
                                action: reap_action,
                                dry_run: false,
                            }));
                            if !self.is_scan_active(BusyOp::AgentsScan, Some("scan.agents")) {
                                self.start_busy(BusyOp::AgentsScan, None);
                                effects.push(TuiEffect::DispatchCore(CoreCommand::ScanAgents));
                            }
                        }
                        ConfirmAction::UninstallApp {
                            identifier,
                            remnants_only,
                        } => {
                            let review = self.uninstall_review.take();
                            let is_system_app = review.as_ref().is_some_and(|r| r.is_system_app);
                            let selected_remnant_paths = review.map(|r| r.selected_paths());
                            let effective_remnants_only =
                                is_system_app || self.uninstall_remnants_only || remnants_only;
                            let label = tr(self.language, "status.uninstalling").to_string();
                            self.start_busy(BusyOp::Uninstall, Some(label));
                            effects.push(TuiEffect::DispatchCore(CoreCommand::UninstallApp {
                                app_identifier: identifier,
                                remnants_only: effective_remnants_only,
                                mode: self.cleaner_deletion_mode,
                                keep_data: self.uninstall_keep_data,
                                selected_remnant_paths,
                            }));
                        }
                        ConfirmAction::ApplyOptimization(rec) => {
                            let rec = *rec;
                            if let OptimizationAction::Command {
                                requires_elevation, ..
                            } = &rec.action
                            {
                                if let Some(plan) = requires_elevation.clone()
                                    && self.profile.privilege == PrivilegeLevel::User
                                {
                                    let password_supported =
                                        self.profile.supports_password_elevation()
                                            && plan.sudo_stdin_command().is_some();
                                    let modal = ElevationModal::for_optimization(
                                        rec,
                                        plan,
                                        password_supported,
                                    );
                                    effects.extend(self.resolve_elevated_confirm(modal));
                                } else {
                                    let label = tr(self.language, "status.optimizing").to_string();
                                    self.start_busy(BusyOp::ApplyOptimization, Some(label));
                                    effects.push(TuiEffect::DispatchCore(
                                        CoreCommand::ApplyOptimization {
                                            recommendation: Box::new(rec),
                                            dry_run: false,
                                            credential: ElevationCredential::NativePrompt,
                                        },
                                    ));
                                }
                            }
                        }
                        ConfirmAction::ApplySmartCareSafe => {
                            if let Some(items) = self
                                .smart_care_report
                                .as_ref()
                                .map(|r| r.safe_clean_items.clone())
                                .filter(|items| !items.is_empty())
                            {
                                let label = tr(self.language, "status.cleaning").to_string();
                                self.start_busy(BusyOp::SmartCareApply, Some(label));
                                effects.push(TuiEffect::DispatchCore(
                                    CoreCommand::ApplySmartCareSafe {
                                        items,
                                        dry_run: false,
                                    },
                                ));
                            }
                        }
                        ConfirmAction::UpdateAvailablePrompt => {
                            if let Some((_, _, cmd)) =
                                self.update_install_target.external_manager_info()
                            {
                                let cmd = cmd.to_string();
                                self.remind_later_update_popup();
                                self.set_banner(
                                    StatusLevel::Info,
                                    tr(self.language, "update.external_pkg_copied"),
                                );
                                effects.push(TuiEffect::CopyClipboard(cmd));
                            } else {
                                self.remind_later_update_popup();
                                if let Some(check) = self.update_check.clone()
                                    && check.update_available
                                {
                                    if self.active_background_work_for_update().is_empty() {
                                        let label =
                                            tr(self.language, "update.applying").to_string();
                                        self.start_busy(BusyOp::UpdateApply, Some(label));
                                        effects.push(TuiEffect::DispatchCore(
                                            CoreCommand::ApplyUpdate {
                                                repo: DEFAULT_UPDATE_REPO.to_string(),
                                                target_package: UpdatePackage::Cli,
                                                force: false,
                                            },
                                        ));
                                    } else {
                                        self.confirm_modal = Some(
                                            self.build_update_confirm_modal(&check, false, None),
                                        );
                                    }
                                }
                            }
                        }
                        ConfirmAction::ApplyUpdate => {
                            let label = tr(self.language, "update.applying").to_string();
                            self.start_busy(BusyOp::UpdateApply, Some(label));
                            effects.push(TuiEffect::DispatchCore(CoreCommand::ApplyUpdate {
                                repo: DEFAULT_UPDATE_REPO.to_string(),
                                target_package: UpdatePackage::Cli,
                                force: false,
                            }));
                        }
                        ConfirmAction::ForceApplyUpdate => {
                            effects.extend(self.start_force_apply_update());
                        }
                        ConfirmAction::RecoveryUndoSession {
                            session_id: _,
                            item_ids,
                        } => {
                            let label = tr(self.language, "recovery.status.restored").to_string();
                            self.start_busy(BusyOp::RecoveryExport, Some(label));
                            effects.push(TuiEffect::DispatchCore(CoreCommand::RestoreTrashItems {
                                item_ids,
                                dest_dir: None,
                                conflict_policy: self.recovery_conflict_policy,
                                dry_run: self.recovery_dry_run,
                            }));
                        }
                        ConfirmAction::RecoveryEmptyTrash => {
                            if self.backend_read_only {
                                let msg =
                                    tr(self.language, "gui.cleaner.read_only_blocked").to_string();
                                self.set_banner_only(StatusLevel::Warning, msg.clone());
                                self.push_toast(StatusLevel::Warning, "recovery", msg);
                            } else {
                                let label = tr_pick(
                                    self.language,
                                    "Emptying OS Trash...",
                                    "Đang dọn sạch Thùng rác...",
                                )
                                .to_string();
                                self.start_busy(BusyOp::RecoveryEmptyTrash, Some(label));
                                let cmd = CoreCommand::EmptyTrash { dry_run: false };
                                self.pending_locksmith_command = Some(cmd.clone());
                                effects.push(TuiEffect::DispatchCore(cmd));
                            }
                        }
                        ConfirmAction::RecoveryRestoreTrash { item_ids, dest_dir } => {
                            let label = tr(self.language, "recovery.status.exporting").to_string();
                            self.start_busy(BusyOp::RecoveryExport, Some(label));
                            let cmd = CoreCommand::RestoreTrashItems {
                                item_ids,
                                dest_dir,
                                conflict_policy: self.recovery_conflict_policy,
                                dry_run: self.recovery_dry_run,
                            };
                            self.pending_locksmith_command = Some(cmd.clone());
                            effects.push(TuiEffect::DispatchCore(cmd));
                        }
                        ConfirmAction::RecoveryRestoreSnapshot {
                            snapshot_id,
                            rel_paths,
                            dest_dir,
                        } => {
                            let label = tr(self.language, "recovery.status.exporting").to_string();
                            self.start_busy(BusyOp::RecoveryExport, Some(label));
                            effects.push(TuiEffect::DispatchCore(
                                CoreCommand::RestoreSnapshotItems {
                                    snapshot_id,
                                    rel_paths,
                                    dest_dir,
                                    conflict_policy: self.recovery_conflict_policy,
                                    dry_run: self.recovery_dry_run,
                                },
                            ));
                        }
                        ConfirmAction::RecoveryExport {
                            session_id,
                            candidate_ids,
                            dest_dir,
                            allow_unknown_destination,
                        } => {
                            let label = tr(self.language, "recovery.status.exporting").to_string();
                            self.start_busy(BusyOp::RecoveryExport, Some(label));
                            effects.push(TuiEffect::DispatchCore(
                                CoreCommand::ExportRecoveryCandidates {
                                    session_id,
                                    candidate_ids,
                                    dest_dir,
                                    conflict_policy: self.recovery_conflict_policy,
                                    allow_unknown_destination,
                                    dry_run: self.recovery_dry_run,
                                    unlocked_session_id: self.unlocked_volume_session_id.clone(),
                                },
                            ));
                        }
                        ConfirmAction::RecoveryDeleteSession { session_id } => {
                            self.start_busy(BusyOp::RecoverySessionDelete, None);
                            effects.push(TuiEffect::DispatchCore(
                                CoreCommand::DeleteRecoverySession { session_id },
                            ));
                        }
                        ConfirmAction::RecoveryCreateImage {
                            source_path,
                            dest_img_path,
                        } => {
                            self.start_busy(
                                BusyOp::RecoveryImage,
                                Some(tr(self.language, "recovery.status.imaging").to_string()),
                            );
                            effects.push(TuiEffect::DispatchCore(CoreCommand::CreateDiskImage {
                                source_path,
                                dest_img_path,
                                resume_map_path: None,
                                allow_unknown_destination: false,
                            }));
                        }
                        ConfirmAction::RecoveryOverrideFailingDrive { source_path } => {
                            if self.guard_scan_not_active(
                                BusyOp::RecoveryScan,
                                Some("scan.recovery_deep"),
                            ) {
                                self.recovery_allow_failing_drive = true;
                                self.recovery_blocked_drive_reason = None;
                                self.recovery_scan_source_path = Some(source_path.clone());
                                self.clear_recovery_candidates();
                                self.recovery_virtual_tree.clear();
                                self.recovery_preview = None;
                                self.start_busy(
                                    BusyOp::RecoveryScan,
                                    Some(tr(self.language, "recovery.status.scanning").to_string()),
                                );
                                effects.push(TuiEffect::DispatchCore(
                                    CoreCommand::StartRecoveryScan {
                                        source_path,
                                        mode: self.recovery_scan_mode,
                                        categories: Vec::new(),
                                        resume_session_id: None,
                                        allow_failing_drive: true,
                                        unlocked_session_id: self
                                            .unlocked_volume_session_id
                                            .clone(),
                                        nsrl_skip_known_good: Some(self.nsrl_skip_known_good),
                                    },
                                ));
                            }
                        }
                        ConfirmAction::DeduplicateZeroLoss {
                            keep,
                            targets,
                            action,
                        } => {
                            let label = tr(self.language, "status.cleaning").to_string();
                            self.start_busy(BusyOp::ZeroLossDedupe, Some(label));
                            effects.push(TuiEffect::DispatchCore(
                                CoreCommand::DeduplicateGroupZeroLoss {
                                    keep,
                                    targets,
                                    action,
                                    dry_run: false,
                                },
                            ));
                        }
                        ConfirmAction::CleanFactoryResetItems { app_name: _, items }
                        | ConfirmAction::CleanForcedUninstallItems { target: _, items } => {
                            let label = tr(self.language, "status.cleaning").to_string();
                            self.start_busy(BusyOp::Clean, Some(label));
                            effects.push(TuiEffect::DispatchCore(CoreCommand::CleanItems {
                                items,
                                mode: DeletionMode::Trash,
                                allow_active: false,
                            }));
                        }
                        ConfirmAction::CleanSentinelLeftovers { event_id, items } => {
                            let label = tr(self.language, "status.cleaning").to_string();
                            self.start_busy(BusyOp::Clean, Some(label));
                            effects.push(TuiEffect::DispatchCore(CoreCommand::CleanItems {
                                items,
                                mode: DeletionMode::Trash,
                                allow_active: false,
                            }));
                            effects.push(TuiEffect::DispatchCore(
                                CoreCommand::AcknowledgeSentinelEvent { id: event_id },
                            ));
                        }
                        ConfirmAction::DedupeAiModelsReflink { keep, targets } => {
                            let label = tr(self.language, "status.cleaning").to_string();
                            self.start_busy(BusyOp::ZeroLossDedupe, Some(label));
                            effects.push(TuiEffect::DispatchCore(
                                CoreCommand::DeduplicateGroupZeroLoss {
                                    keep,
                                    targets,
                                    action: DedupeAction::Reflink,
                                    dry_run: false,
                                },
                            ));
                        }
                        ConfirmAction::CleanAiOrphans { items }
                        | ConfirmAction::CleanAgentStorage { items } => {
                            let label = tr(self.language, "status.cleaning").to_string();
                            self.start_busy(BusyOp::Clean, Some(label));
                            effects.push(TuiEffect::DispatchCore(CoreCommand::CleanItems {
                                items,
                                mode: self.dev_deletion_mode,
                                allow_active: false,
                            }));
                        }
                        ConfirmAction::CleanGitWorktrees { items } => {
                            let label = tr(self.language, "status.cleaning").to_string();
                            self.start_busy(BusyOp::Clean, Some(label));
                            effects.push(TuiEffect::DispatchCore(CoreCommand::CleanItems {
                                items,
                                mode: self.git_worktree_deletion_mode,
                                allow_active: false,
                            }));
                        }
                        ConfirmAction::CleanOsTraces { items } => {
                            let label = tr(self.language, "status.cleaning").to_string();
                            self.start_busy(BusyOp::Clean, Some(label));
                            effects.push(TuiEffect::DispatchCore(CoreCommand::CleanItems {
                                items,
                                mode: self.cleaner_deletion_mode,
                                allow_active: false,
                            }));
                        }
                        ConfirmAction::FixSshKeyPermissions { path } => {
                            let label = tr(self.language, "privacy.fix_ssh_perms").to_string();
                            self.start_busy(BusyOp::FixSshPermissions, Some(label));
                            effects.push(TuiEffect::DispatchCore(
                                CoreCommand::FixSshKeyPermissions {
                                    path,
                                    dry_run: false,
                                },
                            ));
                        }
                        ConfirmAction::ScrubFileMetadata { paths } => {
                            let label = tr(self.language, "privacy.scrub_metadata").to_string();
                            self.start_busy(BusyOp::FileMetadataScrub, Some(label));
                            effects.push(TuiEffect::DispatchCore(CoreCommand::ScrubFileMetadata {
                                paths,
                                dry_run: false,
                            }));
                        }
                        ConfirmAction::CleanCollectorBasket { items } => {
                            effects.extend(self.confirm_risk_reviewed_basket_clean(
                                modal.title,
                                modal.message,
                                items,
                                false,
                            ));
                        }
                        ConfirmAction::CleanHiddenSpaceInsight { insight_id, action } => {
                            let label = tr(self.language, "status.cleaning").to_string();
                            self.start_busy(BusyOp::Clean, Some(label));
                            effects.push(TuiEffect::DispatchCore(
                                CoreCommand::RunHiddenSpaceInsightCleanup { insight_id, action },
                            ));
                        }
                        ConfirmAction::ApplyUniversalUpgrade => {
                            if let Some(plan) = self.universal_upgrade_plan.clone() {
                                let label = tr(self.language, "upgrade.apply_ready").to_string();
                                self.start_busy(BusyOp::UniversalUpgradeApply, Some(label));
                                effects.push(TuiEffect::DispatchCore(
                                    CoreCommand::ApplyUniversalUpgrade {
                                        plan: Box::new(plan),
                                        dry_run: self.upgrade_dry_run,
                                    },
                                ));
                            }
                        }
                        ConfirmAction::CreateDdrescueImage {
                            source_path,
                            image_path,
                            mapfile_path,
                            options,
                        } => {
                            let label = tr(self.language, "recovery.ddrescue.title").to_string();
                            self.start_busy(BusyOp::RecoveryDdrescue, Some(label));
                            effects.push(TuiEffect::DispatchCore(
                                CoreCommand::CreateDdrescueImage {
                                    source_path,
                                    image_path,
                                    mapfile_path,
                                    options,
                                },
                            ));
                        }
                        ConfirmAction::DeleteInstallTrace { id, app_name: _ } => {
                            let label = tr(self.language, "install_trace.saved_traces").to_string();
                            self.start_busy(BusyOp::InstallTraceDelete, Some(label));
                            effects.push(TuiEffect::DispatchCore(
                                CoreCommand::DeleteInstallTrace { id },
                            ));
                        }
                        ConfirmAction::CleanInstallTraceItems {
                            trace_id: _,
                            app_name: _,
                            items,
                        } => {
                            let label = tr(self.language, "status.cleaning").to_string();
                            self.start_busy(BusyOp::Clean, Some(label));
                            effects.push(TuiEffect::DispatchCore(CoreCommand::CleanItems {
                                items,
                                mode: self.cleaner_deletion_mode,
                                allow_active: false,
                            }));
                        }
                        ConfirmAction::RestoreVaultEntry {
                            entry_id,
                            original_path: _,
                        } => {
                            let label = tr(self.language, "vault.restore").to_string();
                            self.start_busy(BusyOp::VaultRestore, Some(label));
                            effects.push(TuiEffect::DispatchCore(CoreCommand::RestoreVaultEntry {
                                entry_id,
                                dest_override: None,
                                conflict_policy: self.recovery_conflict_policy,
                                dry_run: self.recovery_dry_run,
                            }));
                        }
                        ConfirmAction::PruneVaultExpired => {
                            let label = tr(self.language, "vault.prune_expired").to_string();
                            self.start_busy(BusyOp::VaultPrune, Some(label));
                            effects.push(TuiEffect::DispatchCore(CoreCommand::PruneVaultExpired));
                        }
                        ConfirmAction::RepairMp4WithReference {
                            broken_path,
                            reference_path,
                            output_path,
                        } => {
                            let label = tr(self.language, "recovery.mp4_repair.run").to_string();
                            self.start_busy(BusyOp::Mp4Repair, Some(label));
                            effects.push(TuiEffect::DispatchCore(
                                CoreCommand::RepairMp4WithReference {
                                    broken_path,
                                    reference_path,
                                    output_path,
                                    dry_run: self.mp4_repair_dry_run,
                                },
                            ));
                        }
                        ConfirmAction::DeleteDiskSnapshot { id } => {
                            self.start_busy(BusyOp::DiskSnapshotDelete, None);
                            effects.push(TuiEffect::DispatchCore(
                                CoreCommand::DeleteDiskSnapshot { id },
                            ));
                        }
                        ConfirmAction::CleanBrokenAndBadExtensions { items }
                        | ConfirmAction::CleanOrphanedAppData { items } => {
                            let label = tr(self.language, "status.cleaning").to_string();
                            self.start_busy(BusyOp::Clean, Some(label));
                            effects.push(TuiEffect::DispatchCore(CoreCommand::CleanItems {
                                items,
                                mode: self.cleaner_deletion_mode,
                                allow_active: false,
                            }));
                        }
                        ConfirmAction::CleanExternalVolume { items, mode } => {
                            let label = tr(self.language, "status.cleaning").to_string();
                            self.start_busy(BusyOp::Clean, Some(label));
                            effects.push(TuiEffect::DispatchCore(CoreCommand::CleanItems {
                                items,
                                mode,
                                allow_active: false,
                            }));
                        }
                        ConfirmAction::RunHygieneProfile {
                            profile_name,
                            dry_run,
                        } => {
                            let label = tr(self.language, "status.cleaning").to_string();
                            self.start_busy(BusyOp::HygieneProfile, Some(label));
                            effects.push(TuiEffect::DispatchCore(CoreCommand::RunHygieneProfile {
                                profile_name,
                                dry_run,
                            }));
                        }
                        ConfirmAction::SetTouchId { enabled, dry_run } => {
                            if !dry_run && self.profile.privilege == PrivilegeLevel::User {
                                let content = render_sudo_local_with_tid(None, enabled);
                                if let Some(plan) =
                                    build_touchid_elevation_plan(&self.profile, enabled, &content)
                                {
                                    let pwd_ok = self.profile.supports_password_elevation()
                                        && plan.sudo_stdin_command().is_some();
                                    let modal = ElevationModal::for_touchid(enabled, plan, pwd_ok);
                                    effects.extend(self.resolve_elevated_confirm(modal));
                                } else {
                                    self.start_busy(BusyOp::TouchId, None);
                                    effects.push(TuiEffect::DispatchCore(
                                        CoreCommand::SetTouchId {
                                            enabled,
                                            dry_run,
                                            credential: ElevationCredential::NativePrompt,
                                        },
                                    ));
                                }
                            } else {
                                self.start_busy(BusyOp::TouchId, None);
                                effects.push(TuiEffect::DispatchCore(CoreCommand::SetTouchId {
                                    enabled,
                                    dry_run,
                                    credential: ElevationCredential::NativePrompt,
                                }));
                            }
                        }
                        ConfirmAction::SlimUniversalApps { paths, dry_run } => {
                            if !dry_run && self.profile.privilege == PrivilegeLevel::User {
                                let elev_opt = self
                                    .slim_candidates
                                    .iter()
                                    .find(|c| paths.contains(&c.bundle_path))
                                    .and_then(|cand| {
                                        build_slim_execution_plan(cand, &self.profile, false)
                                            .elevation_plan
                                    });
                                let elev = elev_opt.unwrap_or_else(|| ElevationPlan {
                                    tool: self.profile.preferred_elevation().unwrap_or(
                                        broomie_core::platform::ElevationTool::Osascript,
                                    ),
                                    command: "broomie".to_string(),
                                    args: vec!["slim".to_string()],
                                    description: format!(
                                        "Slim {} Universal .app bundle(s)",
                                        paths.len()
                                    ),
                                    requires_tty: false,
                                    target_program: "lipo".to_string(),
                                    target_args: vec!["-thin".to_string(), "arm64".to_string()],
                                    supports_password_stdin: self
                                        .profile
                                        .supports_password_elevation(),
                                });
                                let pwd_ok = self.profile.supports_password_elevation()
                                    && elev.sudo_stdin_command().is_some();
                                let modal = ElevationModal::for_slim(paths, elev, pwd_ok);
                                effects.extend(self.resolve_elevated_confirm(modal));
                            } else {
                                self.start_busy(BusyOp::UniversalApps, None);
                                effects.push(TuiEffect::DispatchCore(
                                    CoreCommand::SlimUniversalApps {
                                        paths,
                                        dry_run,
                                        credential: ElevationCredential::NativePrompt,
                                    },
                                ));
                            }
                        }
                        ConfirmAction::ShutdownDaemon { graceful } => {
                            effects.push(TuiEffect::ShutdownDaemon { graceful });
                        }
                        ConfirmAction::RewindAgentFlightSession {
                            session_id,
                            terminate_agent,
                        } => {
                            self.start_busy(
                                BusyOp::FlightRewind,
                                Some(tr(self.language, "flight.rewind_btn").to_string()),
                            );
                            effects.push(TuiEffect::DispatchCore(
                                CoreCommand::RewindAgentFlightSession {
                                    session_id,
                                    terminate_agent,
                                    dry_run: false,
                                },
                            ));
                        }
                        ConfirmAction::IsolateMcpFirewallSubtree {
                            server_name: _,
                            mcp_pid,
                        } => {
                            self.start_busy(
                                BusyOp::Reap,
                                Some(tr(self.language, "firewall.isolate_reap_btn").to_string()),
                            );
                            effects.push(TuiEffect::DispatchCore(CoreCommand::ReapAgents {
                                action: ReapAction::ForceTreeKill { pid: mcp_pid },
                                dry_run: false,
                            }));
                        }
                        ConfirmAction::DeduplicateWorktreeReflinks { repo_root } => {
                            self.start_busy(
                                BusyOp::WorktreeReflink,
                                Some(tr(self.language, "worktree.dedupe_btn").to_string()),
                            );
                            effects.push(TuiEffect::DispatchCore(
                                CoreCommand::DeduplicateWorktreeReflinks {
                                    repo_root,
                                    dry_run: false,
                                },
                            ));
                        }
                        ConfirmAction::ApplySignedCleanupProposal {
                            proposal_hash,
                            uri: _,
                            item_count: _,
                        } => {
                            self.start_busy(
                                BusyOp::ProposalApply,
                                Some(tr(self.language, "proposal.approve_apply_btn").to_string()),
                            );
                            effects.push(TuiEffect::DispatchCore(
                                CoreCommand::ApplySignedCleanupProposal {
                                    proposal_hash,
                                    dry_run: false,
                                },
                            ));
                        }
                        ConfirmAction::InstallHelperService => {
                            self.start_busy(
                                BusyOp::HelperInstall,
                                Some(tr(self.language, "helper.install_btn").to_string()),
                            );
                            effects.push(TuiEffect::DispatchCore(
                                CoreCommand::InstallHelperService { dry_run: false },
                            ));
                        }
                        ConfirmAction::UninstallHelperService => {
                            self.start_busy(
                                BusyOp::HelperInstall,
                                Some(tr(self.language, "helper.uninstall_btn").to_string()),
                            );
                            effects.push(TuiEffect::DispatchCore(
                                CoreCommand::UninstallHelperService { dry_run: false },
                            ));
                        }
                        ConfirmAction::MigrateMcpSecretToKeychain {
                            config_path,
                            server_name,
                            env_var,
                            dry_run,
                        } => {
                            self.start_busy(
                                BusyOp::McpSecretMigrate,
                                Some(tr(self.language, "mcp_sec.keychain_migrate_btn").to_string()),
                            );
                            effects.push(TuiEffect::DispatchCore(
                                CoreCommand::MigrateMcpSecretToKeychain {
                                    config_path,
                                    server_name,
                                    env_var,
                                    dry_run,
                                },
                            ));
                        }
                        ConfirmAction::QuitBlockingAndRetry {
                            failed_operation: _,
                            targets,
                            lock_report: _,
                        } => {
                            self.locksmith_retry_command = self.pending_locksmith_command.take();
                            self.locksmith_retry_in_progress = true;
                            self.start_busy(
                                BusyOp::FileLocks,
                                Some(tr(self.language, "locks.retrying_status").to_string()),
                            );
                            effects.push(TuiEffect::DispatchCore(
                                CoreCommand::QuitBlockingProcesses {
                                    targets,
                                    force: false,
                                },
                            ));
                        }
                        ConfirmAction::SleepApp {
                            app_id,
                            display_name,
                            pids,
                            unit_names,
                        } => {
                            self.start_busy(
                                BusyOp::AppSleep,
                                Some(tr(self.language, "sleep.sleep_btn").to_string()),
                            );
                            effects.push(TuiEffect::DispatchCore(CoreCommand::SleepApp {
                                app_id,
                                display_name,
                                pids,
                                unit_names,
                                dry_run: false,
                            }));
                        }
                        ConfirmAction::RunBatchSilentUninstall { items, dry_run } => {
                            self.start_busy(
                                BusyOp::BatchUninstall,
                                Some(tr(self.language, "uninstaller.batch_run_btn").to_string()),
                            );
                            effects.push(TuiEffect::DispatchCore(
                                CoreCommand::RunBatchSilentUninstall { items, dry_run },
                            ));
                        }
                        ConfirmAction::WipeFreeSpace {
                            target_dir,
                            max_bytes,
                            zero_fill,
                        } => {
                            self.start_busy(
                                BusyOp::WipeFreeSpace,
                                Some(tr(self.language, "cleaner.wipe_free_title").to_string()),
                            );
                            effects.push(TuiEffect::DispatchCore(CoreCommand::WipeFreeSpace {
                                options: broomie_core::cleaners::WipeFreeSpaceOptions {
                                    target_dir,
                                    max_bytes,
                                    reserve_free_bytes: 512 * 1024 * 1024,
                                    zero_fill,
                                    dry_run: false,
                                },
                            }));
                        }
                        ConfirmAction::RestoreQuarantinedFile {
                            entry_id,
                            original_path: _,
                        } => {
                            self.start_busy(
                                BusyOp::Quarantine,
                                Some(tr(self.language, "quarantine.restore_btn").to_string()),
                            );
                            effects.push(TuiEffect::DispatchCore(
                                CoreCommand::RestoreQuarantinedFile {
                                    entry_id,
                                    dest_override: None,
                                    conflict_policy: ConflictPolicy::Rename,
                                    dry_run: false,
                                },
                            ));
                        }
                        ConfirmAction::PurgeQuarantinedFile { entry_id } => {
                            self.start_busy(
                                BusyOp::Quarantine,
                                Some(tr(self.language, "quarantine.purge_btn").to_string()),
                            );
                            effects.push(TuiEffect::DispatchCore(
                                CoreCommand::PurgeQuarantinedFile { entry_id },
                            ));
                        }
                        ConfirmAction::QuarantineFile {
                            path,
                            reason,
                            rule_id,
                            severity,
                        } => {
                            self.start_busy(
                                BusyOp::Quarantine,
                                Some(tr(self.language, "quarantine.quarantine_btn").to_string()),
                            );
                            effects.push(TuiEffect::DispatchCore(CoreCommand::QuarantineFile {
                                path,
                                reason,
                                rule_id,
                                severity,
                            }));
                        }
                        ConfirmAction::RollbackSnapperSnapshot {
                            config_name,
                            snapshot_id,
                            dry_run,
                        } => {
                            self.start_busy(
                                BusyOp::RecoverySnapperRollback,
                                Some(tr(self.language, "snapper.rollback_btn").to_string()),
                            );
                            effects.push(TuiEffect::DispatchCore(
                                CoreCommand::RollbackSnapperSnapshot {
                                    config_name,
                                    snapshot_id,
                                    dry_run,
                                },
                            ));
                        }
                        ConfirmAction::ExecuteEmergencyEvacuation {
                            plan,
                            dest_dir,
                            allow_unknown_destination,
                            include_disk_image_fallback,
                            dry_run,
                        } => {
                            self.start_busy(
                                BusyOp::EmergencyEvacuationRun,
                                Some(tr(self.language, "evac.run_btn").to_string()),
                            );
                            effects.push(TuiEffect::DispatchCore(
                                CoreCommand::ExecuteEmergencyEvacuation {
                                    plan,
                                    dest_dir,
                                    allow_unknown_destination,
                                    include_disk_image_fallback,
                                    dry_run,
                                },
                            ));
                        }
                        ConfirmAction::ApplyRemoteUpgrade {
                            hosts,
                            pre_hook,
                            post_hook,
                            dry_run,
                        } => {
                            self.start_busy(
                                BusyOp::RemoteUpgradeApply,
                                Some(tr(self.language, "homelab.remote_upgrade_apply").to_string()),
                            );
                            effects.push(TuiEffect::DispatchCore(
                                CoreCommand::ApplyRemoteUpgrade {
                                    hosts,
                                    pre_hook,
                                    post_hook,
                                    confirmed: true,
                                    dry_run,
                                },
                            ));
                        }
                        ConfirmAction::ApplyDdrescueFillMode {
                            image_path,
                            mapfile_path,
                            marker,
                            dry_run,
                        } => {
                            self.start_busy(
                                BusyOp::RecoveryDdrescueFill,
                                Some(tr(self.language, "ddrescue.fill_mode_btn").to_string()),
                            );
                            effects.push(TuiEffect::DispatchCore(
                                CoreCommand::ApplyDdrescueFillMode {
                                    image_path,
                                    mapfile_path,
                                    marker,
                                    dry_run,
                                },
                            ));
                        }
                        ConfirmAction::RepairMp4Streaming {
                            broken_path,
                            reference_path,
                            output_path,
                            strategy,
                            dry_run,
                        } => {
                            self.start_busy(
                                BusyOp::Mp4Repair,
                                Some(tr(self.language, "untrunc.repair_btn").to_string()),
                            );
                            effects.push(TuiEffect::DispatchCore(
                                CoreCommand::RepairMp4Streaming {
                                    broken_path,
                                    reference_path,
                                    output_path,
                                    strategy,
                                    dry_run,
                                },
                            ));
                        }
                        ConfirmAction::StitchCameraVideoAcr {
                            source_path,
                            output_dir,
                            options,
                            unlocked_session_id,
                        } => {
                            self.start_busy(
                                BusyOp::AcrVideoStitch,
                                Some(tr(self.language, "acr.stitch_btn").to_string()),
                            );
                            effects.push(TuiEffect::DispatchCore(
                                CoreCommand::StitchCameraVideoAcr {
                                    source_path,
                                    output_dir,
                                    options,
                                    unlocked_session_id,
                                },
                            ));
                        }
                        ConfirmAction::ApplyWinapp2Import { path } => {
                            self.pending_winapp2_import_path = Some(path.clone());
                            effects.push(TuiEffect::ImportWinapp2File {
                                path,
                                expected_sha256: None,
                                dry_run: false,
                            });
                        }
                        ConfirmAction::OptimizeGitRepos { targets } => {
                            if !targets.is_empty() {
                                self.start_busy(
                                    BusyOp::GitHygiene,
                                    Some(tr(self.language, "status.cleaning").to_string()),
                                );
                                effects.push(TuiEffect::DispatchCore(
                                    CoreCommand::OptimizeGitRepos {
                                        targets,
                                        dry_run: false,
                                    },
                                ));
                            }
                        }
                        ConfirmAction::CompactWslVhdx { distros } => {
                            self.start_busy(
                                BusyOp::DevInfra,
                                Some(tr(self.language, "status.cleaning").to_string()),
                            );
                            effects.push(TuiEffect::DispatchCore(CoreCommand::CompactWslVhdx {
                                prune_docker: false,
                                distros,
                            }));
                        }
                        ConfirmAction::ApplyFilenameSanitize { report } => {
                            self.start_busy(
                                BusyOp::FilenameSanitize,
                                Some(tr(self.language, "hygiene.sanitizer_apply_btn").to_string()),
                            );
                            effects.push(TuiEffect::DispatchCore(
                                CoreCommand::ApplyFilenameSanitize {
                                    report,
                                    dry_run: false,
                                },
                            ));
                        }
                    }
                }
            }
            Action::MoveUp => self.move_selection(-1),
            Action::MoveDown => self.move_selection(1),
            Action::PageUp => {
                let step = (self.list_body_area.height as isize).max(1);
                self.move_selection(-step);
            }
            Action::PageDown => {
                let step = (self.list_body_area.height as isize).max(1);
                self.move_selection(step);
            }
            Action::MoveLeft => effects.extend(self.switch_subview(-1)),
            Action::MoveRight => effects.extend(self.switch_subview(1)),
            Action::EnterItem => {
                effects.extend(self.enter_current_item());
            }
            Action::GoBack => {
                if matches!(self.active_tab, TabId::Disk | TabId::Dupes)
                    && self.disk_subview == DiskSubView::Tree
                {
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
            Action::ToggleSelect => {
                effects.extend(self.toggle_current_selection());
            }
            Action::SelectSafe => {
                if matches!(self.active_tab, TabId::AppsUpgrades | TabId::SystemSettings)
                    && self.tools_subview == ToolsSubView::Optimize
                {
                    effects.extend(self.request_apply_selected_optimization());
                } else {
                    self.select_safe_items();
                }
            }
            Action::TriggerScan => {
                effects.extend(self.trigger_tab_scan());
            }
            Action::TriggerClean => {
                if matches!(self.active_tab, TabId::Disk | TabId::Dupes)
                    && self.disk_subview == DiskSubView::LargeOld
                {
                    let items = self.selected_large_file_basket_items();
                    if items.is_empty() {
                        self.set_banner(
                            StatusLevel::Warning,
                            tr(self.language, "status.nothing_selected"),
                        );
                    } else {
                        let total_bytes: u64 = items
                            .iter()
                            .fold(0u64, |acc, i| acc.saturating_add(i.size_bytes));
                        let cloud_count = self
                            .large_files
                            .iter()
                            .filter(|e| {
                                self.selected_large_paths.contains(&e.path)
                                    && e.is_cloud_placeholder
                            })
                            .count();
                        let mut preview: Vec<String> = items
                            .iter()
                            .take(5)
                            .map(|i| {
                                format!("  • {} ({})", i.path.display(), format_bytes(i.size_bytes))
                            })
                            .collect();
                        if items.len() > 5 {
                            preview.push(format!("  ... +{}", items.len() - 5));
                        }
                        if cloud_count > 0 {
                            preview.push(format!(
                                "  ☁ {}",
                                tr_fmt(
                                    self.language,
                                    "gui.disk.cloud_selected_pill",
                                    &[("count", &cloud_count.to_string())],
                                )
                            ));
                        }
                        let preview_block = preview.join("\n");
                        let message = self.format_deletion_confirm_message(
                            "selected large file(s)",
                            "tệp lớn đã chọn",
                            items.len(),
                            total_bytes,
                            0,
                            Some(&preview_block),
                        );
                        self.basket_risk_review = Some(BasketRiskReviewState {
                            scanning: true,
                            reports: Vec::new(),
                            acknowledged: false,
                            error: None,
                        });
                        self.confirm_modal = Some(ConfirmModal {
                            title: tr(self.language, "gui.disk.large_confirm_title").to_string(),
                            message,
                            action: ConfirmAction::CleanLargeFiles {
                                items: items.clone(),
                            },
                        });
                        effects.push(TuiEffect::DispatchCore(
                            CoreCommand::InspectCollectorBasketRisks { items },
                        ));
                    }
                } else if matches!(self.active_tab, TabId::Disk | TabId::Dupes)
                    && self.disk_subview == DiskSubView::Duplicates
                {
                    let items = self.selected_dupes_and_hygiene_clean_items();
                    if items.is_empty() {
                        self.set_banner(
                            StatusLevel::Warning,
                            tr(self.language, "status.nothing_selected"),
                        );
                    } else {
                        let total_bytes: u64 = items
                            .iter()
                            .fold(0u64, |acc, i| acc.saturating_add(i.size_bytes));
                        let message = self.format_deletion_confirm_message(
                            "selected duplicate/hygiene item(s)",
                            "mục trùng lặp/vệ sinh đã chọn",
                            items.len(),
                            total_bytes,
                            0,
                            None,
                        );
                        self.confirm_modal = Some(ConfirmModal {
                            title: tr(self.language, "modal.confirm_title").to_string(),
                            message,
                            action: ConfirmAction::CleanDuplicatesAndHygiene,
                        });
                    }
                } else if matches!(self.active_tab, TabId::Disk | TabId::Dupes)
                    && self.disk_subview == DiskSubView::Basket
                {
                    effects.extend(self.request_clean_collector_basket());
                } else if matches!(self.active_tab, TabId::Disk | TabId::Dupes)
                    && self.disk_subview == DiskSubView::Insights
                {
                    effects.extend(self.activate_focused_hidden_insight());
                } else if self.active_tab == TabId::Recovery {
                    match self.recovery_subview {
                        RecoverySubView::TrashUndo => {
                            let item_ids: Vec<String> = if !self
                                .recovery_selected_trash_ids
                                .is_empty()
                            {
                                self.recovery_selected_trash_ids.iter().cloned().collect()
                            } else {
                                let filtered = self.filtered_recovery_trash_items();
                                filtered
                                    .get(clamp_index(self.recovery_trash_selected, filtered.len()))
                                    .map(|i| vec![i.id.clone()])
                                    .unwrap_or_default()
                            };
                            if item_ids.is_empty() {
                                self.set_banner(
                                    StatusLevel::Warning,
                                    tr(self.language, "status.nothing_selected"),
                                );
                            } else {
                                self.confirm_modal = Some(ConfirmModal {
                                    title: tr(self.language, "recovery.confirm.restore_title")
                                        .to_string(),
                                    message: tr_pick(
                                        self.language,
                                        &format!(
                                            "Restore {} selected Trash item(s)?",
                                            item_ids.len()
                                        ),
                                        &format!(
                                            "Khôi phục {} mục Thùng rác đã chọn?",
                                            item_ids.len()
                                        ),
                                    )
                                    .to_string(),
                                    action: ConfirmAction::RecoveryRestoreTrash {
                                        item_ids,
                                        dest_dir: None,
                                    },
                                });
                            }
                        }
                        RecoverySubView::Snapshots => {
                            if let Some(snapshot_id) = self.recovery_snapshot_browsing.clone() {
                                let rel_paths: Vec<PathBuf> =
                                    if !self.recovery_selected_snapshot_paths.is_empty() {
                                        self.recovery_selected_snapshot_paths
                                            .iter()
                                            .cloned()
                                            .collect()
                                    } else {
                                        let has_parent =
                                            !self.recovery_snapshot_rel_path.as_os_str().is_empty();
                                        let idx = clamp_index(
                                            self.recovery_snapshot_entry_selected,
                                            self.recovery_snapshot_entries.len()
                                                + usize::from(has_parent),
                                        );
                                        if has_parent && idx == 0 {
                                            Vec::new()
                                        } else {
                                            let entry_idx = if has_parent { idx - 1 } else { idx };
                                            self.recovery_snapshot_entries
                                                .get(entry_idx)
                                                .map(|e| vec![e.rel_path.clone()])
                                                .unwrap_or_default()
                                        }
                                    };
                                if rel_paths.is_empty() {
                                    self.set_banner(
                                        StatusLevel::Warning,
                                        tr(self.language, "status.nothing_selected"),
                                    );
                                } else {
                                    let dest_dir = self.recovery_restore_dest.clone();
                                    self.confirm_modal = Some(ConfirmModal {
                                        title: tr(self.language, "recovery.confirm.restore_title")
                                            .to_string(),
                                        message: tr_pick(
                                            self.language,
                                            &format!(
                                                "Restore {} snapshot item(s) to:\n{}",
                                                rel_paths.len(),
                                                dest_dir.display()
                                            ),
                                            &format!(
                                                "Khôi phục {} mục bản chụp tới:\n{}",
                                                rel_paths.len(),
                                                dest_dir.display()
                                            ),
                                        )
                                        .to_string(),
                                        action: ConfirmAction::RecoveryRestoreSnapshot {
                                            snapshot_id,
                                            rel_paths,
                                            dest_dir,
                                        },
                                    });
                                }
                            } else {
                                self.set_banner(
                                    StatusLevel::Info,
                                    tr(self.language, "recovery.snapshots.browse"),
                                );
                            }
                        }
                        RecoverySubView::DeepScan => {
                            effects.extend(self.request_recovery_export());
                        }
                        RecoverySubView::Vault => {
                            self.request_restore_vault_entry();
                        }
                        RecoverySubView::Quarantine => {
                            self.request_restore_quarantined_file();
                        }
                        RecoverySubView::SessionsImaging | RecoverySubView::Partitions => {}
                    }
                } else if self.showing_junk_radar() && self.radar_subview == RadarSubView::Sentinel
                {
                    effects.extend(self.request_clean_sentinel_leftovers());
                } else if self.active_tab == TabId::Cleaner
                    && self.cleaner_subview == CleanerSubView::OsTraces
                {
                    effects.extend(self.request_clean_os_traces());
                } else if self.active_tab == TabId::Cleaner
                    && self.cleaner_subview == CleanerSubView::DomainPrivacy
                {
                    effects.extend(self.request_clean_browser_domains());
                } else if self.active_tab == TabId::Cleaner
                    && self.cleaner_subview == CleanerSubView::CloudStorage
                {
                    effects.extend(self.request_clean_cloud_items());
                } else if self.active_tab == TabId::Cleaner
                    && self.cleaner_subview == CleanerSubView::External
                {
                    effects.extend(self.request_clean_external_volume());
                } else if matches!(self.active_tab, TabId::AppsUpgrades | TabId::SystemSettings)
                    && self.tools_subview == ToolsSubView::Orphans
                {
                    effects.extend(self.request_clean_orphaned_app_data());
                } else if self.active_tab == TabId::DevCaches
                    && self.dev_subview != DevSubView::Caches
                {
                    effects.extend(self.request_clean_dev_subview());
                } else if !matches!(
                    self.active_tab,
                    TabId::Dashboard | TabId::Cleaner | TabId::DevCaches
                ) {
                    self.set_banner(
                        StatusLevel::Info,
                        tr(self.language, "status.clean_tab_only"),
                    );
                } else {
                    let items = self.selected_items_for_active_clean_tab();
                    if items.is_empty() {
                        self.set_banner(
                            StatusLevel::Warning,
                            tr(self.language, "status.nothing_selected"),
                        );
                    } else {
                        let breakdown = broomie_core::classify_clean_batch_modes(
                            &items,
                            self.profile.privilege,
                        );
                        let elevated_count = breakdown.elevated_permanent_count;
                        let dehydrate_count = breakdown.cloud_dehydrate_count;
                        let trash_user_count = breakdown.trash_user_count;
                        let mode = self.active_deletion_mode();
                        let total_bytes: u64 = items
                            .iter()
                            .fold(0u64, |acc, i| acc.saturating_add(i.size_bytes));
                        let size_str = crate::components::widgets::format_bytes(total_bytes);
                        let all_dehydrate = dehydrate_count == items.len();
                        let elev_trash_warn = if mode == DeletionMode::Trash && elevated_count > 0 {
                            let elev_s = elevated_count.to_string();
                            if trash_user_count > 0 {
                                let trash_s = trash_user_count.to_string();
                                Some(tr_fmt(
                                    self.language,
                                    "clean.confirm.elevated_trash_mixed_warning",
                                    &[("elev_count", &elev_s), ("trash_count", &trash_s)],
                                ))
                            } else {
                                Some(tr_fmt(
                                    self.language,
                                    "clean.confirm.elevated_trash_only_warning",
                                    &[("elev_count", &elev_s)],
                                ))
                            }
                        } else {
                            None
                        };
                        let title = if all_dehydrate {
                            tr(self.language, "cloud.dehydrate").to_string()
                        } else {
                            tr(self.language, "modal.confirm_title").to_string()
                        };
                        let message = if all_dehydrate {
                            match mode {
                                DeletionMode::DryRun => tr_pick(
                                    self.language,
                                    &format!(
                                        "[Dry-Run] Simulate dehydrating {dehydrate_count} local cloud file(s) ({size_str})? No blocks will be evicted."
                                    ),
                                    &format!(
                                        "[Chạy thử] Mô phỏng giải phóng bản cục bộ {dehydrate_count} tệp đám mây ({size_str})? Sẽ không có dữ liệu nào bị xóa."
                                    ),
                                )
                                .to_string(),
                                _ => tr_pick(
                                    self.language,
                                    &format!(
                                        "Dehydrate {dehydrate_count} local cloud file(s) ({size_str})?\nLocal SSD blocks will be evicted while cloud copies remain intact."
                                    ),
                                    &format!(
                                        "Giải phóng bản cục bộ {dehydrate_count} tệp đám mây ({size_str})?\nDữ liệu trên đám mây vẫn được giữ nguyên."
                                    ),
                                )
                                .to_string(),
                            }
                        } else if dehydrate_count > 0 {
                            let non_cloud_count = items.len() - dehydrate_count;
                            let elev_note = if elevated_count > 0 {
                                format!(
                                    "\n{}",
                                    tr_fmt(
                                        self.language,
                                        "clean.confirm.elevated_require_admin_note",
                                        &[("count", &elevated_count.to_string())],
                                    )
                                )
                            } else {
                                String::new()
                            };
                            let warn_suffix = elev_trash_warn
                                .as_deref()
                                .map(|w| format!("\n\n{w}"))
                                .unwrap_or_default();
                            let danger_warn = tr(self.language, "delete_mode.danger_warning");
                            let shred_warn = self.format_shred_warning_block();
                            let count = items.len();
                            match mode {
                                DeletionMode::Trash => {
                                    let base = tr_pick(
                                        self.language,
                                        &format!(
                                            "Process {count} selected item(s) ({size_str}): {trash_user_count} to Trash, {dehydrate_count} Cloud Dehydrate?{elev_note}"
                                        ),
                                        &format!(
                                            "Xử lý {count} mục đã chọn ({size_str}): {trash_user_count} vào Thùng rác, {dehydrate_count} giải phóng đám mây?{elev_note}"
                                        ),
                                    )
                                    .to_string();
                                    format!("{base}{warn_suffix}")
                                }
                                DeletionMode::Permanent => tr_pick(
                                    self.language,
                                    &format!(
                                        "PERMANENTLY DELETE {non_cloud_count} item(s) and Cloud Dehydrate {dehydrate_count} item(s) ({size_str})?{elev_note}\n\n{danger_warn}"
                                    ),
                                    &format!(
                                        "XÓA VĨNH VIỄN {non_cloud_count} mục và giải phóng đám mây {dehydrate_count} mục ({size_str})?{elev_note}\n\n{danger_warn}"
                                    ),
                                )
                                .to_string(),
                                DeletionMode::Shred => tr_pick(
                                    self.language,
                                    &format!(
                                        "SHRED {non_cloud_count} item(s) and Cloud Dehydrate {dehydrate_count} item(s) ({size_str})?{elev_note}{shred_warn}"
                                    ),
                                    &format!(
                                        "HỦY AN TOÀN {non_cloud_count} mục và giải phóng đám mây {dehydrate_count} mục ({size_str})?{elev_note}{shred_warn}"
                                    ),
                                )
                                .to_string(),
                                DeletionMode::DryRun => tr_pick(
                                    self.language,
                                    &format!(
                                        "[Dry-Run] Simulate {count} item(s) ({size_str}): {non_cloud_count} clean, {dehydrate_count} Cloud Dehydrate? No files will be deleted.{elev_note}"
                                    ),
                                    &format!(
                                        "[Chạy thử] Mô phỏng {count} mục ({size_str}): {non_cloud_count} dọn, {dehydrate_count} giải phóng đám mây? Sẽ không có tệp nào bị xóa.{elev_note}"
                                    ),
                                )
                                .to_string(),
                            }
                        } else if let Some(warn) = elev_trash_warn {
                            let count_s = items.len().to_string();
                            let elev_s = elevated_count.to_string();
                            let prompt = if trash_user_count > 0 {
                                let trash_s = trash_user_count.to_string();
                                tr_fmt(
                                    self.language,
                                    "clean.confirm.elevated_trash_mixed_prompt",
                                    &[
                                        ("count", &count_s),
                                        ("size", &size_str),
                                        ("trash_count", &trash_s),
                                        ("elev_count", &elev_s),
                                    ],
                                )
                            } else {
                                tr_fmt(
                                    self.language,
                                    "clean.confirm.elevated_trash_only_prompt",
                                    &[("count", &count_s), ("size", &size_str)],
                                )
                            };
                            let elev_note = tr_fmt(
                                self.language,
                                "clean.confirm.elevated_require_admin_note",
                                &[("count", &elev_s)],
                            );
                            format!("{prompt}\n{elev_note}\n\n{warn}")
                        } else {
                            self.format_deletion_confirm_message(
                                "selected item(s)",
                                "mục đã chọn",
                                items.len(),
                                total_bytes,
                                elevated_count,
                                None,
                            )
                        };
                        effects.extend(self.open_confirm_modal(
                            title,
                            message,
                            ConfirmAction::CleanSelected,
                        ));
                    }
                }
            }
            Action::OpenElevationModal => {
                if let Some(item) = self.focused_clean_item().cloned() {
                    if let Some(plan) = item.requires_elevation.clone() {
                        let mode = self.active_deletion_mode();
                        let password_supported = self.profile.supports_password_elevation()
                            && plan.sudo_stdin_command().is_some();
                        self.elevation_modal = Some(ElevationModal::for_single_with_mode(
                            item,
                            plan,
                            mode,
                            password_supported,
                            mode == DeletionMode::Trash,
                        ));
                    } else {
                        self.set_banner(
                            StatusLevel::Info,
                            tr(self.language, "status.no_elevation_needed"),
                        );
                    }
                }
            }
            Action::ToggleElevationMode => {
                if let Some(modal) = &mut self.elevation_modal
                    && modal.password_supported
                    && !modal.submitting
                {
                    modal.entering_password = !modal.entering_password;
                }
            }
            Action::SubmitElevationPassword => {
                if let Some(modal) = &mut self.elevation_modal
                    && modal.password_supported
                    && modal.entering_password
                    && !modal.submitting
                {
                    let raw = std::mem::take(&mut *modal.password);
                    let pwd = ElevationPassword::new(raw);
                    modal.password.zeroize();
                    modal.submitting = true;
                    modal.error_message = None;
                    let modal_snapshot = modal.clone();
                    if !pwd.is_empty() {
                        self.pending_elevation_password = Some(pwd.clone());
                    } else {
                        self.clear_pending_elevation_password_only();
                    }
                    self.clear_pending_cached_elevation_fallback();
                    effects.push(self.dispatch_elevation_modal_with_credential(
                        &modal_snapshot,
                        ElevationCredential::Password(pwd),
                    ));
                }
            }
            Action::ExecuteElevation => {
                if self.elevation_modal.as_ref().is_some_and(|m| !m.submitting) {
                    self.clear_pending_elevation_auth();
                }
                if let Some(modal) = &mut self.elevation_modal
                    && !modal.submitting
                {
                    match modal.target.clone() {
                        ElevationTarget::Optimize(recommendation) => {
                            let requires_tty = modal.plan.requires_tty;
                            modal.password.zeroize();
                            modal.submitting = true;
                            modal.error_message = None;
                            let label = tr(self.language, "status.optimizing").to_string();
                            self.start_busy(BusyOp::ApplyOptimization, Some(label));
                            let cmd = CoreCommand::ApplyOptimization {
                                recommendation: Box::new(*recommendation),
                                dry_run: false,
                                credential: ElevationCredential::NativePrompt,
                            };
                            if requires_tty {
                                effects.push(TuiEffect::RunElevatedCore(cmd));
                            } else {
                                effects.push(TuiEffect::DispatchCore(cmd));
                            }
                        }
                        ElevationTarget::TouchId { enabled } => {
                            let requires_tty = modal.plan.requires_tty;
                            modal.password.zeroize();
                            modal.submitting = true;
                            modal.error_message = None;
                            self.start_busy(BusyOp::TouchId, None);
                            let cmd = CoreCommand::SetTouchId {
                                enabled,
                                dry_run: false,
                                credential: ElevationCredential::NativePrompt,
                            };
                            if requires_tty {
                                effects.push(TuiEffect::RunElevatedCore(cmd));
                            } else {
                                effects.push(TuiEffect::DispatchCore(cmd));
                            }
                        }
                        ElevationTarget::Slim { paths } => {
                            let requires_tty = modal.plan.requires_tty;
                            modal.password.zeroize();
                            modal.submitting = true;
                            modal.error_message = None;
                            self.start_busy(BusyOp::UniversalApps, None);
                            let cmd = CoreCommand::SlimUniversalApps {
                                paths,
                                dry_run: false,
                                credential: ElevationCredential::NativePrompt,
                            };
                            if requires_tty {
                                effects.push(TuiEffect::RunElevatedCore(cmd));
                            } else {
                                effects.push(TuiEffect::DispatchCore(cmd));
                            }
                        }
                        ElevationTarget::CleanBatch => {
                            let single_tty = modal.items.len() == 1
                                && modal.elevated_items.len() == 1
                                && modal.plan.requires_tty;
                            if single_tty {
                                if let Some(mut taken) = self.elevation_modal.take() {
                                    taken.password.zeroize();
                                    effects.push(TuiEffect::RunElevated {
                                        item: Box::new(taken.item),
                                        plan: Box::new(taken.plan),
                                    });
                                }
                            } else {
                                let requires_tty = modal.plan.requires_tty
                                    || modal.elevated_items.iter().any(|(_, p)| p.requires_tty);
                                modal.password.zeroize();
                                modal.submitting = true;
                                modal.error_message = None;
                                let items = modal.items.clone();
                                let mode = modal.mode;
                                let allow_permanent_for_elevated =
                                    modal.allow_permanent_for_elevated;
                                let label = tr(self.language, "status.cleaning").to_string();
                                self.start_busy(BusyOp::Clean, Some(label));
                                let cmd = CoreCommand::CleanItemsElevated {
                                    items,
                                    mode,
                                    allow_active: false,
                                    credential: ElevationCredential::NativePrompt,
                                    allow_permanent_for_elevated,
                                };
                                if requires_tty {
                                    effects.push(TuiEffect::RunElevatedCore(cmd));
                                } else {
                                    effects.push(TuiEffect::DispatchCore(cmd));
                                }
                            }
                        }
                    }
                }
            }
            Action::ClearSessionElevationPassword => {
                self.trigger_clear_session_elevation_password();
            }
            Action::CopyElevationCmd => {
                if self.elevation_modal.is_none()
                    && matches!(self.active_tab, TabId::AppsUpgrades | TabId::SystemSettings)
                    && self.tools_subview == ToolsSubView::Optimize
                {
                    effects.extend(self.copy_selected_optimization());
                } else {
                    let cmd = self
                        .elevation_modal
                        .as_ref()
                        .map(|m| {
                            if m.elevated_items.is_empty() {
                                m.plan.display_command()
                            } else {
                                m.elevated_items
                                    .iter()
                                    .map(|(_, p)| p.display_command())
                                    .collect::<Vec<_>>()
                                    .join(" && ")
                            }
                        })
                        .or_else(|| {
                            self.focused_clean_item()
                                .and_then(|i| i.requires_elevation.as_ref())
                                .map(ElevationPlan::display_command)
                        });
                    if let Some(cmd_str) = cmd {
                        effects.push(TuiEffect::CopyClipboard(cmd_str));
                    } else {
                        self.set_banner(
                            StatusLevel::Info,
                            tr(self.language, "status.no_elevation_cmd"),
                        );
                    }
                }
            }
            Action::CopyOptimizationCmd => {
                effects.extend(self.copy_selected_optimization());
            }
            Action::DryRunSelectedOptimization => {
                effects.extend(self.dry_run_selected_optimization());
            }
            Action::CopyReleaseUrl => {
                let url = self
                    .update_check
                    .as_ref()
                    .map(|c| c.release_url.clone())
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| {
                        format!("https://github.com/{DEFAULT_UPDATE_REPO}/releases")
                    });
                effects.push(TuiEffect::CopyClipboard(url));
            }
            Action::ApplyUpdate => {
                if self.showing_update_view() {
                    effects.extend(self.request_apply_update());
                }
            }
            Action::ForceUpdate => {
                effects.extend(self.request_force_update());
            }
            Action::ConfirmForceUpdate => {
                if let Some(modal) = &self.confirm_modal
                    && matches!(
                        modal.action,
                        ConfirmAction::ApplyUpdate | ConfirmAction::ForceApplyUpdate
                    )
                {
                    self.confirm_modal = None;
                    effects.extend(self.start_force_apply_update());
                }
            }
            Action::RemindLaterUpdate => {
                self.remind_later_update_popup();
            }
            Action::SkipUpdateVersion => {
                self.skip_current_update_version();
                self.set_banner(
                    StatusLevel::Info,
                    tr(self.language, "update.version_skipped_notice"),
                );
                effects.push(TuiEffect::DispatchCore(CoreCommand::SaveConfig(
                    self.config.clone(),
                )));
            }
            Action::OpenUpdateNotesFromModal => {
                self.remind_later_update_popup();
                self.active_tab = TabId::SystemSettings;
                self.tools_subview = ToolsSubView::Update;
                self.last_system_subview = ToolsSubView::Update;
                self.focus_pane = FocusPane::Master;
                self.inspector_scroll = 0;
                self.inspector_max_scroll = None;
                self.clamp_selections();
                effects.extend(self.effects_for_tab_entry());
            }
            Action::ReapSelected => {
                let flat = self.flattened_agents();
                if let Some((_, node)) = flat
                    .get(clamp_index(self.agent_selected, flat.len()))
                    .map(|(d, n)| (*d, (*n).clone()))
                {
                    let reap = ReapAction::GracefulKill { pid: node.pid };
                    let message = tr_pick(
                        self.language,
                        &format!(
                            "Send SIGTERM -> SIGKILL to agent `{}` (PID {})?",
                            node.name, node.pid
                        ),
                        &format!(
                            "Gửi SIGTERM -> SIGKILL tới agent `{}` (PID {})?",
                            node.name, node.pid
                        ),
                    )
                    .to_string();
                    self.confirm_modal = Some(ConfirmModal {
                        title: tr(self.language, "modal.confirm_title").to_string(),
                        message,
                        action: ConfirmAction::ReapAgent(reap),
                    });
                }
            }
            Action::ForceTreeKill => {
                let flat = self.flattened_agents();
                if let Some((_, node)) = flat
                    .get(clamp_index(self.agent_selected, flat.len()))
                    .map(|(d, n)| (*d, (*n).clone()))
                {
                    let reap = ReapAction::ForceTreeKill { pid: node.pid };
                    let message = tr_pick(
                        self.language,
                        &format!(
                            "Force tree-kill process group rooted at `{}` (PID {})?",
                            node.name, node.pid
                        ),
                        &format!(
                            "Buộc diệt toàn bộ cây tiến trình gốc `{}` (PID {})?",
                            node.name, node.pid
                        ),
                    )
                    .to_string();
                    self.confirm_modal = Some(ConfirmModal {
                        title: tr(self.language, "modal.confirm_title").to_string(),
                        message,
                        action: ConfirmAction::ReapAgent(reap),
                    });
                }
            }
            Action::ReapParent => {
                let flat = self.flattened_agents();
                if let Some((_, node)) = flat
                    .get(clamp_index(self.agent_selected, flat.len()))
                    .map(|(d, n)| (*d, (*n).clone()))
                {
                    if node.state == AgentState::TrueZombie
                        && let Some(parent_pid) = node.ppid
                    {
                        let reap = ReapAction::ReapZombieParent {
                            zombie_pid: node.pid,
                            parent_pid,
                            force_parent_kill: false,
                        };
                        let message = tr_pick(
                            self.language,
                            &format!(
                                "Send SIGCHLD / reap parent PID {parent_pid} for zombie PID {}?",
                                node.pid
                            ),
                            &format!(
                                "Gửi SIGCHLD / thu hồi tiến trình cha PID {parent_pid} cho zombie PID {}?",
                                node.pid
                            ),
                        )
                        .to_string();
                        self.confirm_modal = Some(ConfirmModal {
                            title: tr(self.language, "modal.confirm_title").to_string(),
                            message,
                            action: ConfirmAction::ReapAgent(reap),
                        });
                    } else {
                        let msg = tr_pick(
                            self.language,
                            "Selected process is not a TrueZombie with known parent PID.",
                            "Tiến trình đang chọn không phải TrueZombie có PID cha xác định.",
                        );
                        self.set_banner(StatusLevel::Warning, msg);
                    }
                }
            }
            Action::ReapAllOrphans => {
                let message = tr_pick(
                    self.language,
                    "Reap all orphaned coding agent helpers and runaways?",
                    "Dọn tất cả tiến trình phụ Agent mồ côi và quá tải?",
                )
                .to_string();
                self.confirm_modal = Some(ConfirmModal {
                    title: tr(self.language, "modal.confirm_title").to_string(),
                    message,
                    action: ConfirmAction::ReapAgent(ReapAction::ReapAllOrphans { force: false }),
                });
            }
            Action::TakeSnapshot => {
                self.start_busy(BusyOp::Snapshot, None);
                effects.push(TuiEffect::DispatchCore(CoreCommand::TakeJunkSnapshot));
                if !self.is_scan_active(BusyOp::JunkReport, Some("scan.junk_radar")) {
                    self.start_busy(BusyOp::JunkReport, None);
                    effects.push(TuiEffect::DispatchCore(CoreCommand::GenerateJunkReport {
                        since_hours: 168,
                    }));
                }
            }
            Action::InstallRadarTimer => {
                self.start_busy(BusyOp::RadarTimer, None);
                effects.push(TuiEffect::DispatchCore(CoreCommand::InstallRadarTimer {
                    interval_minutes: self.config.radar_interval_minutes.max(1),
                }));
            }
            Action::UninstallRadarTimer => {
                self.start_busy(BusyOp::RadarTimer, None);
                effects.push(TuiEffect::DispatchCore(CoreCommand::UninstallRadarTimer));
            }
            Action::ToggleSentinelService => {
                let installed = self
                    .sentinel_status
                    .as_ref()
                    .is_some_and(|s| s.service_installed);
                self.sentinel_toggle_pending = true;
                let label = tr(self.language, "status.sentinel_updating").to_string();
                self.start_busy(BusyOp::SentinelService, Some(label));
                if installed {
                    effects.push(TuiEffect::DispatchCore(
                        CoreCommand::UninstallSentinelService,
                    ));
                } else {
                    effects.push(TuiEffect::DispatchCore(CoreCommand::InstallSentinelService));
                }
            }
            Action::ToggleAutoStart => {
                return self.toggle_auto_start();
            }
            Action::CycleCleanerCategoryFilter => {
                let next = match self.cleaner_category_filter {
                    CleanerCategoryFilter::All => CleanerCategoryFilter::System,
                    CleanerCategoryFilter::System => CleanerCategoryFilter::UserCache,
                    CleanerCategoryFilter::UserCache => CleanerCategoryFilter::Browser,
                    CleanerCategoryFilter::Browser => CleanerCategoryFilter::App,
                    CleanerCategoryFilter::App => CleanerCategoryFilter::Privacy,
                    CleanerCategoryFilter::Privacy => CleanerCategoryFilter::Installers,
                    CleanerCategoryFilter::Installers => CleanerCategoryFilter::All,
                };
                self.set_cleaner_category_filter(next);
            }
            Action::CycleDomainFilterMode => {
                let next = match self.domain_filter_mode {
                    DomainFilterMode::All => DomainFilterMode::Protected,
                    DomainFilterMode::Protected => DomainFilterMode::Unprotected,
                    DomainFilterMode::Unprotected => DomainFilterMode::SuggestedLogins,
                    DomainFilterMode::SuggestedLogins => DomainFilterMode::All,
                };
                self.set_domain_filter_mode(next);
            }
            Action::ToggleDomainAllowlist => {
                effects.extend(self.toggle_selected_domain_allowlist());
            }
            Action::CleanSafeItems => {
                if self.active_tab == TabId::Dashboard {
                    effects.extend(self.request_smart_care_run_safe_fixes());
                } else if self.active_tab == TabId::Cleaner {
                    effects.extend(self.request_clean_safe_items());
                }
            }
            Action::CycleDevEcosystemFilter => {
                let saved = {
                    let items = self.dev_items();
                    capture_focus_key(&items, self.dev_selected, |i| i.id.clone())
                };
                self.cycle_dev_ecosystem_filter();
                let items = self.dev_items();
                self.dev_selected = restore_focus_index(&items, saved, 0, |i| i.id.clone());
                self.inspector_scroll = 0;
                self.inspector_max_scroll = None;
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
                let msg = tr_pick(
                    self.language,
                    "Diagnostic logs cleared",
                    "Đã xóa nhật ký chẩn đoán",
                );
                self.set_banner(StatusLevel::Info, msg);
                effects.push(TuiEffect::DispatchCore(CoreCommand::ClearDiagnosticLogs {
                    cleared_after: Some(cutoff),
                }));
            }
            Action::DismissToasts => {
                self.dismiss_toasts();
            }
            Action::CycleLargeThreshold => {
                self.large_threshold_idx =
                    (self.large_threshold_idx + 1) % LARGE_FILE_THRESHOLDS_MB.len();
                self.disk_selected = 0;
                if self.is_scan_active(BusyOp::DiskLargeOld, Some("scan.large_old")) {
                    let lbl = BusyOp::DiskLargeOld.display_title(self.language);
                    self.set_banner_only(
                        StatusLevel::Info,
                        tr_fmt(self.language, "tasks.already_running", &[("label", &lbl)]),
                    );
                } else {
                    let root = self.disk_root.clone();
                    self.pending_large_files_root = Some(root.clone());
                    let scan_label = tr(self.language, "status.scanning").to_string();
                    self.start_busy(BusyOp::DiskLargeOld, Some(scan_label));
                    effects.push(TuiEffect::DispatchCore(CoreCommand::FindLargeOld {
                        root,
                        filter: LargeOldFilter {
                            min_size_bytes: self.large_threshold_bytes(),
                            min_age_days: self.large_age_filter.min_days(),
                            top: 500,
                            include_cloud_placeholders: self.large_include_cloud_placeholders,
                        },
                    }));
                }
            }
            Action::ToggleLargeIncludeCloud => {
                self.large_include_cloud_placeholders = !self.large_include_cloud_placeholders;
                self.disk_selected = 0;
                if self.is_scan_active(BusyOp::DiskLargeOld, Some("scan.large_old")) {
                    let lbl = BusyOp::DiskLargeOld.display_title(self.language);
                    self.set_banner_only(
                        StatusLevel::Info,
                        tr_fmt(self.language, "tasks.already_running", &[("label", &lbl)]),
                    );
                } else {
                    let root = self.disk_root.clone();
                    self.pending_large_files_root = Some(root.clone());
                    let scan_label = tr(self.language, "status.scanning").to_string();
                    self.start_busy(BusyOp::DiskLargeOld, Some(scan_label));
                    effects.push(TuiEffect::DispatchCore(CoreCommand::FindLargeOld {
                        root,
                        filter: LargeOldFilter {
                            min_size_bytes: self.large_threshold_bytes(),
                            min_age_days: self.large_age_filter.min_days(),
                            top: 500,
                            include_cloud_placeholders: self.large_include_cloud_placeholders,
                        },
                    }));
                }
            }
            Action::CycleLargeCategoryFilter => {
                self.large_category_filter =
                    LargeFileCategory::next_opt(self.large_category_filter);
                self.disk_selected = 0;
                self.mark_dirty_and_clamp_selections();
            }
            Action::CycleLargeSort => {
                self.large_sort_by = self.large_sort_by.next();
                self.disk_selected = 0;
                self.mark_dirty_and_clamp_selections();
            }
            Action::ToggleDiskBarMode => {
                if self.active_tab == TabId::Disk && self.disk_subview == DiskSubView::Tree {
                    self.disk_bar_mode = !self.disk_bar_mode;
                    if self.disk_bar_mode {
                        self.disk_view_mode = SpaceLensViewMode::Tree;
                    }
                    self.disk_selected = 0;
                    self.mark_dirty_and_clamp_selections();
                }
            }
            Action::ToggleDiskSizeBasis => {
                if self.active_tab == TabId::Disk && self.disk_subview == DiskSubView::Tree {
                    if !self.is_power_mode() {
                        self.set_banner(StatusLevel::Info, tr(self.language, "ui_mode.power_desc"));
                    } else {
                        self.disk_size_basis = match self.disk_size_basis {
                            DiskSizeBasis::Allocated => DiskSizeBasis::Apparent,
                            DiskSizeBasis::Apparent => DiskSizeBasis::Allocated,
                        };
                        let key = match self.disk_size_basis {
                            DiskSizeBasis::Allocated => "space_lens.basis_allocated",
                            DiskSizeBasis::Apparent => "space_lens.basis_apparent",
                        };
                        self.set_banner(StatusLevel::Info, tr(self.language, key));
                        self.disk_selected = 0;
                        self.mark_dirty_and_clamp_selections();
                    }
                }
            }
            Action::CycleSpaceLensViewMode => {
                if self.active_tab == TabId::Disk && self.disk_subview == DiskSubView::Tree {
                    if !self.is_power_mode() {
                        self.disk_view_mode = SpaceLensViewMode::Tree;
                        self.set_banner(StatusLevel::Info, tr(self.language, "ui_mode.power_desc"));
                    } else {
                        self.disk_view_mode = match self.disk_view_mode {
                            SpaceLensViewMode::Tree => SpaceLensViewMode::MillerColumns,
                            SpaceLensViewMode::MillerColumns => SpaceLensViewMode::FlatFiles,
                            SpaceLensViewMode::FlatFiles => SpaceLensViewMode::Tree,
                        };
                        if self.disk_view_mode != SpaceLensViewMode::Tree {
                            self.disk_bar_mode = false;
                        }
                        let key = match self.disk_view_mode {
                            SpaceLensViewMode::Tree => "space_lens.view_tree",
                            SpaceLensViewMode::MillerColumns => "space_lens.view_miller",
                            SpaceLensViewMode::FlatFiles => "space_lens.view_flat",
                        };
                        self.set_banner(StatusLevel::Info, tr(self.language, key));
                        self.disk_selected = 0;
                        self.mark_dirty_and_clamp_selections();
                    }
                }
            }
            Action::ToggleMediaDupeMode => {
                if matches!(self.active_tab, TabId::Disk | TabId::Dupes)
                    && self.disk_subview == DiskSubView::Duplicates
                {
                    self.media_dupe_mode = !self.media_dupe_mode;
                    self.media_cursor = 0;
                    self.media_page = 0;
                    if self.media_dupe_mode
                        && self.media_duplicates.is_none()
                        && !self.is_scan_active(
                            BusyOp::DiskMediaDuplicates,
                            Some("scan.media_duplicates"),
                        )
                    {
                        let scan_label = tr(self.language, "status.scanning").to_string();
                        self.start_busy(BusyOp::DiskMediaDuplicates, Some(scan_label));
                        effects.push(TuiEffect::DispatchCore(CoreCommand::FindMediaDuplicates {
                            root: self.paths.home.clone(),
                            max_hamming_distance: 6,
                            include_video: false,
                        }));
                    }
                    self.mark_dirty_and_clamp_selections();
                }
            }
            Action::SelectMediaSimilars => {
                if matches!(self.active_tab, TabId::Disk | TabId::Dupes)
                    && self.disk_subview == DiskSubView::Duplicates
                    && self.media_dupe_mode
                {
                    self.select_media_similars_with_strategy();
                }
            }
            Action::CycleMediaSelectStrategy => {
                if matches!(self.active_tab, TabId::Disk | TabId::Dupes)
                    && self.disk_subview == DiskSubView::Duplicates
                    && self.media_dupe_mode
                {
                    self.media_select_strategy = match self.media_select_strategy {
                        SmartSelectStrategy::LowestResolution => SmartSelectStrategy::SmallestSize,
                        SmartSelectStrategy::SmallestSize => SmartSelectStrategy::OldestModified,
                        SmartSelectStrategy::OldestModified => SmartSelectStrategy::NewestModified,
                        SmartSelectStrategy::NewestModified => SmartSelectStrategy::PathPriority,
                        SmartSelectStrategy::PathPriority => SmartSelectStrategy::LowestResolution,
                    };
                    let lbl = tr(
                        self.language,
                        media_strategy_i18n_key(self.media_select_strategy),
                    );
                    self.set_banner(StatusLevel::Info, lbl);
                }
            }
            Action::MediaPrevPage => {
                if matches!(self.active_tab, TabId::Disk | TabId::Dupes)
                    && self.disk_subview == DiskSubView::Duplicates
                    && self.media_dupe_mode
                {
                    self.media_page = self.media_page.saturating_sub(1);
                    self.media_cursor = 0;
                    self.mark_dirty_and_clamp_selections();
                }
            }
            Action::MediaNextPage => {
                if matches!(self.active_tab, TabId::Disk | TabId::Dupes)
                    && self.disk_subview == DiskSubView::Duplicates
                    && self.media_dupe_mode
                {
                    let pages = self.media_total_pages();
                    if self.media_page + 1 < pages {
                        self.media_page += 1;
                        self.media_cursor = 0;
                        self.mark_dirty_and_clamp_selections();
                    }
                }
            }
            Action::RecoveryUndo => {
                if let Some(session) = self.recovery_undo_sessions.first() {
                    let item_ids: Vec<String> =
                        session.matched_items.iter().map(|i| i.id.clone()).collect();
                    if item_ids.is_empty() {
                        self.set_banner(
                            StatusLevel::Warning,
                            tr(self.language, "recovery.undo.empty"),
                        );
                    } else {
                        self.confirm_modal = Some(ConfirmModal {
                            title: tr(self.language, "recovery.confirm.restore_title").to_string(),
                            message: tr_pick(
                                self.language,
                                &format!(
                                    "1-Click Undo clean session `{}` ({} item(s), {})?",
                                    session.session_id,
                                    item_ids.len(),
                                    format_bytes(session.total_bytes),
                                ),
                                &format!(
                                    "Hoàn tác phiên dọn `{}` ({} mục, {})?",
                                    session.session_id,
                                    item_ids.len(),
                                    format_bytes(session.total_bytes),
                                ),
                            )
                            .to_string(),
                            action: ConfirmAction::RecoveryUndoSession {
                                session_id: session.session_id.clone(),
                                item_ids,
                            },
                        });
                    }
                } else {
                    self.set_banner(StatusLevel::Info, tr(self.language, "recovery.undo.empty"));
                }
            }
            Action::RecoveryEmptyTrash => {
                if self.backend_read_only {
                    let msg = tr(self.language, "gui.cleaner.read_only_blocked").to_string();
                    self.set_banner_only(StatusLevel::Warning, msg.clone());
                    self.push_toast(StatusLevel::Warning, "recovery", msg);
                    return effects;
                }
                if self.recovery_trash_scanned
                    && self.recovery_trash_items.is_empty()
                    && self.recovery_trash_permission_notices.is_empty()
                    && self.post_clean_trash_pending_bytes == 0
                {
                    let msg = tr_pick(
                        self.language,
                        "OS Trash is already empty.",
                        "Thùng rác HĐH hiện đang trống.",
                    )
                    .to_string();
                    self.set_banner_only(StatusLevel::Info, msg.clone());
                    self.push_toast(StatusLevel::Info, "recovery", msg);
                    return effects;
                }
                let item_count = self.recovery_trash_items.len();
                let total_bytes: u64 = self
                    .recovery_trash_items
                    .iter()
                    .fold(0u64, |acc, i| acc.saturating_add(i.size_bytes));
                let size_str = format_bytes(total_bytes.max(self.post_clean_trash_pending_bytes));
                let title =
                    tr_pick(self.language, "Empty OS Trash", "Dọn sạch Thùng rác HĐH").to_string();
                let message = tr_pick(
                    self.language,
                    &if item_count > 0 {
                        format!(
                            "PERMANENTLY EMPTY OS Trash ({item_count} item(s), {size_str})?\n\nAll trashed files and folders will be permanently deleted and cannot be undone."
                        )
                    } else if self.post_clean_trash_pending_bytes > 0 {
                        format!(
                            "PERMANENTLY EMPTY OS Trash (at least {size_str} moved to Trash)?\n\nAll trashed files and folders will be permanently deleted and cannot be undone."
                        )
                    } else {
                        "PERMANENTLY EMPTY OS Trash?\n\nAll accessible items currently in OS Trash / Recycle Bin will be permanently deleted and cannot be undone.".to_string()
                    },
                    &if item_count > 0 {
                        format!(
                            "DỌN SẠCH VĨNH VIỄN Thùng rác HĐH ({item_count} mục, {size_str})?\n\nToàn bộ tệp và thư mục trong Thùng rác sẽ bị xóa vĩnh viễn và không thể hoàn tác."
                        )
                    } else if self.post_clean_trash_pending_bytes > 0 {
                        format!(
                            "DỌN SẠCH VĨNH VIỄN Thùng rác HĐH (ít nhất {size_str} vừa chuyển vào Thùng rác)?\n\nToàn bộ tệp và thư mục trong Thùng rác sẽ bị xóa vĩnh viễn và không thể hoàn tác."
                        )
                    } else {
                        "DỌN SẠCH VĨNH VIỄN Thùng rác HĐH?\n\nTất cả mục có thể truy cập trong Thùng rác HĐH sẽ bị xóa vĩnh viễn và không thể hoàn tác.".to_string()
                    },
                )
                .to_string();
                self.confirm_modal = Some(ConfirmModal {
                    title,
                    message,
                    action: ConfirmAction::RecoveryEmptyTrash,
                });
            }
            Action::RecoveryToggleScanMode => {
                self.recovery_scan_mode = match self.recovery_scan_mode {
                    ScanMode::UnusedOnly => ScanMode::FullRaw,
                    ScanMode::FullRaw => ScanMode::UnusedOnly,
                };
            }
            Action::RecoveryToggleTreeView => {
                self.recovery_view_tree_mode = !self.recovery_view_tree_mode;
                self.mark_dirty_and_clamp_selections();
            }
            Action::RecoveryPreview => {
                if let Some(session_id) = self.recovery_scan_session_id.clone()
                    && let Some(cand) = self.selected_deep_scan_candidate()
                {
                    effects.push(TuiEffect::DispatchCore(
                        CoreCommand::PreviewRecoveryCandidate {
                            session_id,
                            candidate_id: cand.id,
                            unlocked_session_id: self.unlocked_volume_session_id.clone(),
                        },
                    ));
                }
            }
            Action::RecoveryCreateImage => {
                if let Some(drive) = self
                    .recovery_drives
                    .get(clamp_index(
                        self.recovery_drive_selected,
                        self.recovery_drives.len(),
                    ))
                    .cloned()
                {
                    let stem = sanitize_drive_image_stem(&drive.id);
                    let dest_img_path = self.recovery_export_dest.join(format!("{stem}.img"));
                    self.confirm_modal = Some(ConfirmModal {
                        title: tr(self.language, "recovery.imaging.create").to_string(),
                        message: tr_pick(
                            self.language,
                            &format!(
                                "Create disk image of `{}` at `{}`?",
                                drive.device_path.display(),
                                dest_img_path.display()
                            ),
                            &format!(
                                "Tạo ảnh đĩa của `{}` tại `{}`?",
                                drive.device_path.display(),
                                dest_img_path.display()
                            ),
                        )
                        .to_string(),
                        action: ConfirmAction::RecoveryCreateImage {
                            source_path: drive.device_path,
                            dest_img_path,
                        },
                    });
                } else if self
                    .guard_scan_not_active(BusyOp::RecoveryDrives, Some("scan.recovery_drives"))
                {
                    self.start_busy(BusyOp::RecoveryDrives, None);
                    effects.push(TuiEffect::DispatchCore(CoreCommand::ListRecoveryDrives));
                }
            }
            Action::RecoveryDeleteSession => {
                if let Some(session) = self.recovery_sessions.get(clamp_index(
                    self.recovery_session_selected,
                    self.recovery_sessions.len(),
                )) {
                    self.confirm_modal = Some(ConfirmModal {
                        title: tr(self.language, "recovery.sessions.delete").to_string(),
                        message: tr_pick(
                            self.language,
                            &format!("Delete saved recovery session `{}`?", session.id),
                            &format!("Xóa phiên khôi phục đã lưu `{}`?", session.id),
                        )
                        .to_string(),
                        action: ConfirmAction::RecoveryDeleteSession {
                            session_id: session.id.clone(),
                        },
                    });
                }
            }
            Action::RecoveryToggleAllowFailingDrive => {
                if self.recovery_allow_failing_drive {
                    self.recovery_allow_failing_drive = false;
                    let msg = tr(
                        self.language,
                        "tui.action.failing_drive_safety_override_disable",
                    );
                    self.set_banner(StatusLevel::Info, msg);
                } else {
                    let source_path = self
                        .recovery_blocked_drive_reason
                        .as_ref()
                        .map(|(p, _)| p.clone())
                        .filter(|p| !p.as_os_str().is_empty())
                        .or_else(|| {
                            self.recovery_drives
                                .get(clamp_index(
                                    self.recovery_drive_selected,
                                    self.recovery_drives.len(),
                                ))
                                .map(|d| d.device_path.clone())
                        });
                    if let Some(source_path) = source_path {
                        let reason_part = self
                            .recovery_blocked_drive_reason
                            .as_ref()
                            .map(|(_, r)| format!("\n\n{r}"))
                            .unwrap_or_default();
                        self.confirm_modal = Some(ConfirmModal {
                            title: tr(self.language, "smart.failing").to_string(),
                            message: format!(
                                "{}{reason_part}\n\n{}\n{}",
                                tr(self.language, "smart.gate_blocked"),
                                tr(self.language, "smart.image_first_cta"),
                                tr(self.language, "smart.override_failing"),
                            ),
                            action: ConfirmAction::RecoveryOverrideFailingDrive { source_path },
                        });
                    } else if self
                        .guard_scan_not_active(BusyOp::RecoveryDrives, Some("scan.recovery_drives"))
                    {
                        self.start_busy(BusyOp::RecoveryDrives, None);
                        effects.push(TuiEffect::DispatchCore(CoreCommand::ListRecoveryDrives));
                    }
                }
            }
            Action::DedupeZeroLossReflink => {
                effects.extend(self.request_zero_loss_dedupe(DedupeAction::Reflink));
            }
            Action::DedupeZeroLossHardlink => {
                effects.extend(self.request_zero_loss_dedupe(DedupeAction::Hardlink));
            }
            Action::DedupeZeroLossExtent => {
                effects.extend(self.request_zero_loss_dedupe(DedupeAction::ExtentDedupe));
            }
            Action::SaveDiskSnapshot => {
                let root = self.current_disk_snapshot_root();
                self.start_busy(
                    BusyOp::DiskSnapshotSave,
                    Some(tr(self.language, "status.scanning").to_string()),
                );
                effects.push(TuiEffect::DispatchCore(CoreCommand::SaveDiskSnapshot {
                    root,
                    label: None,
                    max_depth: Some(4),
                }));
            }
            Action::ListDiskSnapshots => {
                effects.push(TuiEffect::DispatchCore(CoreCommand::ListDiskSnapshots {
                    root: None,
                    limit: 20,
                }));
            }
            Action::DiffDiskSnapshots => {
                if self.disk_snapshots.is_empty() {
                    self.set_banner(StatusLevel::Info, tr(self.language, "snapshot.empty"));
                    effects.push(TuiEffect::DispatchCore(CoreCommand::ListDiskSnapshots {
                        root: None,
                        limit: 20,
                    }));
                } else {
                    let sel = clamp_index(self.disk_snapshot_selected, self.disk_snapshots.len());
                    let (before_id, after_id, root) = if self.disk_snapshots.len() == 1 {
                        (
                            self.disk_snapshots[0].id.clone(),
                            None,
                            Some(PathBuf::from(&self.disk_snapshots[0].root_path)),
                        )
                    } else if sel == 0 {
                        (
                            self.disk_snapshots[1].id.clone(),
                            Some(self.disk_snapshots[0].id.clone()),
                            None,
                        )
                    } else {
                        (
                            self.disk_snapshots[sel].id.clone(),
                            Some(self.disk_snapshots[0].id.clone()),
                            None,
                        )
                    };
                    self.start_busy(
                        BusyOp::DiskSnapshotDiff,
                        Some(tr(self.language, "status.scanning").to_string()),
                    );
                    effects.push(TuiEffect::DispatchCore(CoreCommand::DiffDiskSnapshots {
                        before_id,
                        after_id,
                        root,
                        max_entries: 10,
                    }));
                }
            }
            Action::ExportDiskSnapshotNcdu => {
                let snapshot_id = self
                    .disk_snapshots
                    .get(clamp_index(
                        self.disk_snapshot_selected,
                        self.disk_snapshots.len(),
                    ))
                    .map(|s| s.id.clone());
                let root = if snapshot_id.is_none() {
                    Some(self.current_disk_snapshot_root())
                } else {
                    None
                };
                let base_dir = if self.paths.data_dir.is_absolute() {
                    self.paths.data_dir.join("exports")
                } else if self.paths.home.is_absolute() {
                    self.paths.home.join(".broomie-exports")
                } else {
                    std::env::temp_dir().join("broomie-exports")
                };
                let out_path = base_dir.join(format!(
                    "disk-snapshot-{}.ncdu.json",
                    Utc::now().format("%Y%m%d-%H%M%S")
                ));
                self.start_busy(
                    BusyOp::DiskSnapshotExport,
                    Some(tr(self.language, "status.scanning").to_string()),
                );
                effects.push(TuiEffect::DispatchCore(
                    CoreCommand::ExportDiskSnapshotNcdu {
                        snapshot_id,
                        root,
                        out_path,
                    },
                ));
            }
            Action::AppFactoryReset => {
                if let Some(app) = self.selected_installed_app().cloned() {
                    if self.guard_scan_not_active(
                        BusyOp::AppFactoryReset,
                        Some("scan.app_factory_reset"),
                    ) {
                        self.start_busy(
                            BusyOp::AppFactoryReset,
                            Some(tr(self.language, "status.scanning").to_string()),
                        );
                        effects.push(TuiEffect::DispatchCore(CoreCommand::ScanAppFactoryReset {
                            app: Box::new(app),
                        }));
                    }
                } else {
                    self.set_banner(StatusLevel::Info, tr(self.language, "tools.apps_empty"));
                }
            }
            Action::ForcedUninstall => {
                if let Some(app) = self.selected_installed_app().cloned() {
                    let target = app.install_path.clone().or_else(|| {
                        let (matched, _) = self.correlate_app_remnants(Some(&app));
                        matched.first().map(|r| r.path.clone())
                    });
                    if let Some(target) = target {
                        if self.guard_scan_not_active(
                            BusyOp::ForcedUninstall,
                            Some("scan.forced_uninstall"),
                        ) {
                            self.start_busy(
                                BusyOp::ForcedUninstall,
                                Some(tr(self.language, "status.scanning").to_string()),
                            );
                            effects.push(TuiEffect::DispatchCore(
                                CoreCommand::ScanForcedUninstall { target },
                            ));
                        }
                    } else {
                        self.set_banner(
                            StatusLevel::Info,
                            tr(self.language, "tools.no_matching_remnants"),
                        );
                    }
                } else {
                    self.set_banner(StatusLevel::Info, tr(self.language, "tools.apps_empty"));
                }
            }
            Action::CleanSentinelLeftovers => {
                effects.extend(self.request_clean_sentinel_leftovers());
            }
            Action::GenerateCleanupPlan => {
                if self.guard_scan_not_active(BusyOp::CleanupPlan, None) {
                    let profile = if self.active_tab == TabId::DevCaches {
                        ScanProfile::Dev
                    } else {
                        ScanProfile::Deep
                    };
                    let deletion_mode =
                        if matches!(self.active_tab, TabId::Cleaner | TabId::DevCaches) {
                            self.active_deletion_mode()
                        } else {
                            DeletionMode::Trash
                        };
                    self.start_busy(
                        BusyOp::CleanupPlan,
                        Some(tr(self.language, "plan.title").to_string()),
                    );
                    effects.push(TuiEffect::DispatchCore(CoreCommand::GenerateCleanupPlan {
                        profile,
                        deletion_mode,
                        filter: None,
                    }));
                }
            }
            Action::ToggleShredMode => {
                if !self.is_power_mode() {
                    self.set_banner(StatusLevel::Info, tr(self.language, "ui_mode.power_desc"));
                } else {
                    let fallback = if self.active_tab == TabId::DevCaches
                        && self.dev_subview != DevSubView::GitHygiene
                    {
                        DeletionMode::Permanent
                    } else {
                        DeletionMode::Trash
                    };
                    let target_mode = self.active_deletion_mode_mut();
                    *target_mode = match *target_mode {
                        DeletionMode::Shred => fallback,
                        _ => DeletionMode::Shred,
                    };
                    let active_mode = self.active_deletion_mode();
                    if active_mode == DeletionMode::Shred {
                        self.set_banner(
                            StatusLevel::Warning,
                            tr(self.language, "privacy.nist_ssd_note"),
                        );
                        effects.push(TuiEffect::DispatchCore(
                            CoreCommand::ProbeVolumeSanitization {
                                path: self.paths.home.clone(),
                            },
                        ));
                    } else {
                        let lbl = self.deletion_mode_label(active_mode);
                        let msg = tr_pick(
                            self.language,
                            &format!("Deletion Mode: {lbl}"),
                            &format!("Chế độ xóa: {lbl}"),
                        )
                        .to_string();
                        self.set_banner(StatusLevel::Info, msg);
                    }
                }
            }
            Action::ScanOsTraces => {
                self.active_tab = TabId::Cleaner;
                self.cleaner_subview = CleanerSubView::OsTraces;
                if self.guard_scan_not_active(BusyOp::OsTraces, Some("scan.os_traces")) {
                    self.start_busy(
                        BusyOp::OsTraces,
                        Some(tr(self.language, "status.scanning").to_string()),
                    );
                    effects.push(TuiEffect::DispatchCore(CoreCommand::ScanOsTraces));
                }
            }
            Action::ScanAiModels => {
                self.active_tab = TabId::DevCaches;
                self.dev_subview = DevSubView::AiModels;
                if self.guard_scan_not_active(BusyOp::AiModels, Some("scan.ai_models")) {
                    self.start_busy(
                        BusyOp::AiModels,
                        Some(tr(self.language, "status.scanning").to_string()),
                    );
                    effects.push(TuiEffect::DispatchCore(CoreCommand::ScanAiModels));
                }
            }
            Action::DedupeAiModelsReflink => {
                effects.extend(self.request_dedupe_ai_models_reflink());
            }
            Action::ScanAgentStorage => {
                self.active_tab = TabId::DevCaches;
                self.dev_subview = DevSubView::AgentStorage;
                if self.guard_scan_not_active(BusyOp::AgentStorage, Some("scan.agent_storage")) {
                    self.start_busy(
                        BusyOp::AgentStorage,
                        Some(tr(self.language, "status.scanning").to_string()),
                    );
                    effects.push(TuiEffect::DispatchCore(CoreCommand::ScanAgentStorage));
                }
            }
            Action::ScanGitHygiene => {
                self.active_tab = TabId::DevCaches;
                self.dev_subview = DevSubView::GitHygiene;
                if self.guard_scan_not_active(BusyOp::GitHygiene, Some("scan.git_hygiene")) {
                    self.start_busy(
                        BusyOp::GitHygiene,
                        Some(tr(self.language, "status.scanning").to_string()),
                    );
                    effects.push(TuiEffect::DispatchCore(CoreCommand::ScanGitHygiene {
                        roots: vec![self.paths.home.clone()],
                    }));
                }
            }
            Action::ScanDevInfra => {
                self.active_tab = TabId::DevCaches;
                self.dev_subview = DevSubView::DevInfra;
                if self.guard_scan_not_active(BusyOp::DevInfra, Some("scan.dev_infra")) {
                    self.start_busy(
                        BusyOp::DevInfra,
                        Some(tr(self.language, "status.scanning").to_string()),
                    );
                    effects.push(TuiEffect::DispatchCore(CoreCommand::ScanDevInfra));
                }
            }
            Action::AuditPersistence => {
                self.active_tab = TabId::SystemSettings;
                self.tools_subview = ToolsSubView::Persistence;
                self.last_system_subview = ToolsSubView::Persistence;
                if self.guard_scan_not_active(BusyOp::PersistenceAudit, Some("scan.persistence")) {
                    self.start_busy(
                        BusyOp::PersistenceAudit,
                        Some(tr(self.language, "status.scanning").to_string()),
                    );
                    effects.push(TuiEffect::DispatchCore(CoreCommand::AuditPersistence {
                        hide_verified_os: self.persistence_hide_verified_os,
                    }));
                }
            }
            Action::TogglePersistenceHideVerifiedOs => {
                self.persistence_hide_verified_os = !self.persistence_hide_verified_os;
                self.persistence_selected = 0;
                if self.guard_scan_not_active(BusyOp::PersistenceAudit, Some("scan.persistence")) {
                    self.start_busy(
                        BusyOp::PersistenceAudit,
                        Some(tr(self.language, "status.scanning").to_string()),
                    );
                    effects.push(TuiEffect::DispatchCore(CoreCommand::AuditPersistence {
                        hide_verified_os: self.persistence_hide_verified_os,
                    }));
                }
            }
            Action::LookupVirusTotalHash => {
                effects.extend(self.request_virustotal_lookup());
            }
            Action::AuditSecretHygiene => {
                self.active_tab = TabId::SystemSettings;
                self.tools_subview = ToolsSubView::Secrets;
                self.last_system_subview = ToolsSubView::Secrets;
                if self.guard_scan_not_active(BusyOp::SecretHygiene, Some("scan.secret_hygiene")) {
                    self.start_busy(
                        BusyOp::SecretHygiene,
                        Some(tr(self.language, "status.scanning").to_string()),
                    );
                    effects.push(TuiEffect::DispatchCore(CoreCommand::AuditSecretHygiene {
                        max_files: 500,
                    }));
                }
            }
            Action::FixSshKeyPermissions => {
                self.request_fix_ssh_key_permissions();
            }
            Action::AuditPrivacyPermissions => {
                self.active_tab = TabId::SystemSettings;
                self.tools_subview = ToolsSubView::Privacy;
                self.last_system_subview = ToolsSubView::Privacy;
                if self.guard_scan_not_active(
                    BusyOp::PrivacyPermissions,
                    Some("scan.privacy_permissions"),
                ) {
                    self.start_busy(
                        BusyOp::PrivacyPermissions,
                        Some(tr(self.language, "status.scanning").to_string()),
                    );
                    effects.push(TuiEffect::DispatchCore(
                        CoreCommand::AuditPrivacyPermissions,
                    ));
                }
            }
            Action::InspectFileMetadata => {
                let target_path = if matches!(self.active_tab, TabId::Disk | TabId::Dupes)
                    && self.disk_subview == DiskSubView::LargeOld
                {
                    let files = self.filtered_large_files();
                    files
                        .get(clamp_index(self.disk_selected, files.len()))
                        .map(|e| e.path.clone())
                } else {
                    self.last_metadata_report.as_ref().map(|r| r.path.clone())
                };
                if let Some(path) = target_path {
                    if self.guard_scan_not_active(BusyOp::FileMetadataInspect, None) {
                        self.start_busy(
                            BusyOp::FileMetadataInspect,
                            Some(tr(self.language, "status.scanning").to_string()),
                        );
                        effects.push(TuiEffect::DispatchCore(CoreCommand::InspectFileMetadata {
                            path,
                        }));
                    }
                } else {
                    let msg = tr_pick(
                        self.language,
                        "Select a file in Disk -> Large/Old to inspect metadata.",
                        "Chọn tệp trong Ổ đĩa -> Lớn/Cũ để kiểm tra siêu dữ liệu.",
                    );
                    self.set_banner(StatusLevel::Info, msg);
                }
            }
            Action::ScrubFileMetadata => {
                self.request_scrub_file_metadata();
            }
            Action::CaptureInstallBaseline => {
                self.active_tab = TabId::AppsUpgrades;
                self.tools_subview = ToolsSubView::Apps;
                self.last_apps_subview = ToolsSubView::Apps;
                let label = tr(self.language, "install_trace.capture_before").to_string();
                self.start_busy(BusyOp::InstallBaseline, Some(label));
                effects.push(TuiEffect::DispatchCore(
                    CoreCommand::CaptureInstallBaseline {
                        label: format!("baseline-{}", Utc::now().format("%Y%m%d-%H%M%S")),
                        roots: None,
                    },
                ));
            }
            Action::DiffInstallTrace => {
                self.active_tab = TabId::AppsUpgrades;
                self.tools_subview = ToolsSubView::Apps;
                self.last_apps_subview = ToolsSubView::Apps;
                if let Some(before) = self.install_baseline.clone() {
                    let app_name = self
                        .selected_installed_app()
                        .map(|a| a.name.clone())
                        .unwrap_or_else(|| "TracedApp".to_string());
                    let label = tr(self.language, "install_trace.diff_after").to_string();
                    self.start_busy(BusyOp::InstallDiff, Some(label));
                    effects.push(TuiEffect::DispatchCore(
                        CoreCommand::DiffAndSaveInstallTrace {
                            app_name,
                            before: Box::new(before),
                        },
                    ));
                } else {
                    self.set_banner(
                        StatusLevel::Warning,
                        tr(self.language, "install_trace.empty"),
                    );
                }
            }
            Action::DeleteSelectedInstallTrace => {
                self.request_delete_install_trace();
            }
            Action::OpenInstallTraces => {
                self.active_tab = TabId::AppsUpgrades;
                self.tools_subview = ToolsSubView::Apps;
                self.last_apps_subview = ToolsSubView::Apps;
                self.focus_pane = FocusPane::Inspector;
                if self.guard_scan_not_active(BusyOp::InstallTraces, None) {
                    self.start_busy(
                        BusyOp::InstallTraces,
                        Some(tr(self.language, "install_trace.title").to_string()),
                    );
                    effects.push(TuiEffect::DispatchCore(CoreCommand::ListInstallTraces {
                        limit: 50,
                    }));
                }
            }
            Action::OpenRecoveryVault => {
                self.active_tab = TabId::Recovery;
                self.recovery_subview = RecoverySubView::Vault;
                self.focus_pane = FocusPane::Master;
                self.inspector_scroll = 0;
                self.inspector_max_scroll = None;
                effects.extend(self.effects_for_recovery_subview());
            }
            Action::RecoveryVaultRestore => {
                self.request_restore_vault_entry();
            }
            Action::RecoveryVaultPrune => {
                self.request_prune_vault_expired();
            }
            Action::RecoveryRepairMp4 => {
                self.active_tab = TabId::Recovery;
                self.request_repair_mp4();
            }
            Action::RefreshSpaceAnalytics => {
                self.active_tab = TabId::Dashboard;
                self.focus_pane = FocusPane::Master;
                if self.guard_scan_not_active(BusyOp::SpaceReclaimedAnalytics, None) {
                    self.start_busy(
                        BusyOp::SpaceReclaimedAnalytics,
                        Some(tr(self.language, "analytics.title").to_string()),
                    );
                    effects.push(TuiEffect::DispatchCore(
                        CoreCommand::GetSpaceReclaimedAnalytics { days: 30 },
                    ));
                }
            }
            Action::EvaluateSmartCareContext => {
                self.active_tab = TabId::Dashboard;
                self.focus_pane = FocusPane::Master;
                if self.guard_scan_not_active(BusyOp::SmartCareContext, None) {
                    self.start_busy(BusyOp::SmartCareContext, None);
                    effects.push(TuiEffect::DispatchCore(
                        CoreCommand::EvaluateSmartCareContext {
                            policy_override: None,
                        },
                    ));
                }
            }
            Action::InspectPackageDiskOwnership => {
                self.switch_to_tab(TabId::Disk);
                if self.guard_scan_not_active(BusyOp::PackageOwnership, Some("scan.pkg_ownership"))
                {
                    let root = self
                        .current_disk_node()
                        .map(|n| n.path.clone())
                        .unwrap_or_else(|| self.paths.home.clone());
                    self.start_busy(
                        BusyOp::PackageOwnership,
                        Some(tr(self.language, "pkg_lens.title").to_string()),
                    );
                    effects.push(TuiEffect::DispatchCore(
                        CoreCommand::InspectPackageDiskOwnership {
                            root,
                            max_files: 5000,
                        },
                    ));
                }
            }
            Action::CycleDeletionMode => {
                let allow_shred = self.is_power_mode();
                let target_mode = self.active_deletion_mode_mut();
                *target_mode = match *target_mode {
                    DeletionMode::DryRun => DeletionMode::Trash,
                    DeletionMode::Trash => DeletionMode::Permanent,
                    DeletionMode::Permanent => {
                        if allow_shred {
                            DeletionMode::Shred
                        } else {
                            DeletionMode::DryRun
                        }
                    }
                    DeletionMode::Shred => DeletionMode::DryRun,
                };
                let active_mode = self.active_deletion_mode();
                if active_mode == DeletionMode::Shred {
                    effects.push(TuiEffect::DispatchCore(
                        CoreCommand::ProbeVolumeSanitization {
                            path: self.paths.home.clone(),
                        },
                    ));
                }
                let lbl = self.deletion_mode_label(active_mode);
                let msg = tr_pick(
                    self.language,
                    &format!("Deletion Mode: {lbl}"),
                    &format!("Chế độ xóa: {lbl}"),
                )
                .to_string();
                self.set_banner(StatusLevel::Info, msg);
            }
            Action::DryRunCleanupPlan => {
                if let Some(plan) = &self.last_cleanup_plan {
                    let summary_note = match broomie_core::verify_cleanup_plan(plan, None) {
                        Ok(()) => format!(
                            "Plan verified ({}, {} items) — simulating dry-run",
                            plan.plan_sha256,
                            plan.items.len()
                        ),
                        Err(err) => format!("Plan verification warning: {err}"),
                    };
                    let plan_items = plan.items.clone();
                    let label = tr(self.language, "plan.title").to_string();
                    self.start_busy(BusyOp::Clean, Some(label));
                    self.last_plan_verification = Some(summary_note.clone());
                    self.set_banner(StatusLevel::Info, summary_note);
                    effects.push(TuiEffect::DispatchCore(CoreCommand::CleanItems {
                        items: plan_items,
                        mode: DeletionMode::DryRun,
                        allow_active: false,
                    }));
                } else {
                    self.set_banner(
                        StatusLevel::Info,
                        tr_pick(
                            self.language,
                            "Press [p] first to generate a Cleanup Plan.",
                            "Nhấn [p] trước để tạo Kế hoạch Dọn dẹp.",
                        ),
                    );
                }
            }
            Action::ExportCleanReportMarkdown => {
                let default_path = std::env::temp_dir().join(format!(
                    "broomie-clean-report-{}.md",
                    Utc::now().format("%Y%m%d-%H%M%S")
                ));
                let (title, hint) = (
                    tr_pick(
                        self.language,
                        "Export Markdown Clean Report",
                        "Xuất Báo cáo Dọn dẹp Markdown",
                    ),
                    tr_pick(
                        self.language,
                        "Output file path for Markdown report:",
                        "Đường dẫn tệp đầu ra Markdown:",
                    ),
                );
                self.prompt_modal = Some(PromptModal::new(
                    title,
                    hint,
                    default_path.display().to_string(),
                    false,
                    PromptAction::ExportCleanReportPath,
                ));
            }
            Action::PromptExportCleanupPlan => {
                if self.last_cleanup_plan.is_none() {
                    self.set_banner(
                        StatusLevel::Warning,
                        tr_pick(
                            self.language,
                            "Press [p] first to generate a Cleanup Plan.",
                            "Nhấn [p] trước để tạo Kế hoạch Dọn dẹp.",
                        ),
                    );
                } else {
                    let default_path = self.paths.data_dir.join("cleanup-plan.json");
                    let (title, hint) = (
                        tr_pick(
                            self.language,
                            "Export Cleanup Plan JSON",
                            "Xuất Kế hoạch Dọn dẹp JSON",
                        ),
                        tr_pick(
                            self.language,
                            "Save signed CleanupPlan JSON to path:",
                            "Đường dẫn lưu tệp JSON:",
                        ),
                    );
                    self.prompt_modal = Some(PromptModal::new(
                        title,
                        hint,
                        default_path.display().to_string(),
                        false,
                        PromptAction::ExportCleanupPlanPath,
                    ));
                }
            }
            Action::PromptVerifyCleanupPlan => {
                let default_path = self
                    .last_cleanup_plan_path
                    .clone()
                    .unwrap_or_else(|| self.paths.data_dir.join("cleanup-plan.json"));
                let (title, hint) = (
                    tr_pick(
                        self.language,
                        "Verify & Load Cleanup Plan JSON",
                        "Xác minh & Tải Kế hoạch Dọn dẹp JSON",
                    ),
                    tr_pick(
                        self.language,
                        "Enter CleanupPlan JSON file path:",
                        "Nhập đường dẫn tệp CleanupPlan JSON:",
                    ),
                );
                self.prompt_modal = Some(PromptModal::new(
                    title,
                    hint,
                    default_path.display().to_string(),
                    false,
                    PromptAction::VerifyCleanupPlanPath,
                ));
            }
            Action::PromptExternalVolumeScan => {
                let default_root = self.external_volume_root.clone().unwrap_or_else(|| {
                    if matches!(self.profile.os, OsKind::MacOs { .. }) {
                        PathBuf::from("/Volumes")
                    } else if matches!(self.profile.os, OsKind::Windows { .. }) {
                        PathBuf::from("D:\\")
                    } else {
                        PathBuf::from("/mnt")
                    }
                });
                let (title, hint) = (
                    tr_pick(self.language, "Scan External Volume", "Quét Ổ đĩa Ngoài"),
                    tr_pick(
                        self.language,
                        "Enter mount point or external drive path to scan (read-only until cleaned):",
                        "Nhập đường dẫn thư mục gắn kết / ổ đĩa ngoài cần quét:",
                    ),
                );
                self.prompt_modal = Some(PromptModal::new(
                    title,
                    hint,
                    default_root.display().to_string(),
                    false,
                    PromptAction::ExternalVolumeScanPath,
                ));
            }
            Action::CycleIdleDaysPreset => {
                let cur = self
                    .cleaner_idle_days_override
                    .unwrap_or(self.config.idle_days);
                let next = match cur {
                    7 => 14,
                    14 => 30,
                    30 => 60,
                    60 => 90,
                    _ => 7,
                };
                self.cleaner_idle_days_override = Some(next);
                let msg = tr_pick(
                    self.language,
                    &format!("Dev/Cache Idle Threshold: {next} days (press [r] to rescan)"),
                    &format!("Ngưỡng nhàn rỗi: {next} ngày (nhấn [r] để quét lại)"),
                )
                .to_string();
                self.set_banner(StatusLevel::Info, msg);
            }
            Action::ToggleIncludeRecentProjects => {
                self.include_recent_projects = !self.include_recent_projects;
                let msg = if self.include_recent_projects {
                    tr_pick(
                        self.language,
                        "Include Recent Projects: ON (press [r] to rescan)",
                        "Bao gồm dự án gần đây: BẬT (nhấn [r] để quét lại)",
                    )
                } else {
                    tr_pick(
                        self.language,
                        "Include Recent Projects: OFF (active repos safe)",
                        "Bao gồm dự án gần đây: TẮT (bảo vệ dự án đang làm)",
                    )
                };
                self.set_banner(StatusLevel::Info, msg);
            }
            Action::CycleCargoSweepOption => {
                self.cargo_sweep_option = self.cargo_sweep_option.next();
                let lbl = self.cargo_sweep_option.label(self.language);
                let msg = tr_pick(
                    self.language,
                    &format!("Cargo Sweep Preset: {lbl} (press [r] to scan)"),
                    &format!("Mốc Cargo Sweep: {lbl} (nhấn [r] để quét)"),
                )
                .to_string();
                self.set_banner(StatusLevel::Info, msg);
            }
            Action::PromptDiskRoot => {
                let (title, hint) = (
                    tr_pick(
                        self.language,
                        "Custom Disk Analysis Root",
                        "Chọn Thư mục Gốc Phân tích Đĩa",
                    ),
                    tr_pick(
                        self.language,
                        "Enter root directory path for Space Lens / Large Files / Duplicates:",
                        "Nhập đường dẫn thư mục gốc cho Space Lens / Tệp lớn / Trùng lặp:",
                    ),
                );
                self.prompt_modal = Some(PromptModal::new(
                    title,
                    hint,
                    self.disk_root.display().to_string(),
                    false,
                    PromptAction::CustomDiskRoot,
                ));
            }
            Action::CycleLargeAgeFilter => {
                self.large_age_filter = self.large_age_filter.next();
                self.disk_selected = 0;
                self.mark_dirty_and_clamp_selections();
                let lbl = self.large_age_filter.label(self.language);
                let msg = tr_pick(
                    self.language,
                    &format!("Large & Old Age Filter: {lbl}"),
                    &format!("Lọc theo tuổi tệp: {lbl}"),
                )
                .to_string();
                self.set_banner(StatusLevel::Info, msg);
            }
            Action::CycleMediaHammingDistance => {
                self.media_hamming_distance = match self.media_hamming_distance {
                    0 => 4,
                    4 => 6,
                    6 => 10,
                    10 => 16,
                    _ => 0,
                };
                let msg = tr_pick(
                    self.language,
                    &format!(
                        "Perceptual Similarity Threshold: dHash <= {} (press [r] to scan)",
                        self.media_hamming_distance
                    ),
                    &format!(
                        "Ngưỡng tương đồng dHash <= {} (nhấn [r] để quét)",
                        self.media_hamming_distance
                    ),
                )
                .to_string();
                self.set_banner(StatusLevel::Info, msg);
            }
            Action::ToggleMediaIncludeVideo => {
                self.media_include_video = !self.media_include_video;
                let state_s = if self.media_include_video {
                    "ON"
                } else {
                    "OFF"
                };
                let msg = tr_pick(
                    self.language,
                    &format!("Media Dedupe Include Video: {state_s}"),
                    &format!("Quét Video trùng lặp: {state_s}"),
                )
                .to_string();
                self.set_banner(StatusLevel::Info, msg);
            }
            Action::CleanSelectedBrokenOrBadExt => {
                let items = self.selected_broken_clean_items();
                if items.is_empty() {
                    let all_entries = self.broken_and_bad_ext_paths();
                    if all_entries.is_empty() {
                        self.set_banner(
                            StatusLevel::Info,
                            tr_pick(
                                self.language,
                                "No broken or bad-extension files found.",
                                "Không có tệp hỏng hoặc sai phần mở rộng.",
                            ),
                        );
                    } else {
                        let clean_items: Vec<CleanItem> = all_entries
                            .into_iter()
                            .map(|(path, size_bytes, desc)| {
                                let mut it = clean_item_from_hygiene_path(&path, false);
                                it.size_bytes = size_bytes;
                                it.notes = Some(desc);
                                it
                            })
                            .collect();
                        let total_bytes: u64 = clean_items
                            .iter()
                            .fold(0u64, |acc, i| acc.saturating_add(i.size_bytes));
                        let msg = self.format_deletion_confirm_message(
                            "broken / mismatched-extension file(s)",
                            "tệp hỏng / sai phần mở rộng",
                            clean_items.len(),
                            total_bytes,
                            0,
                            None,
                        );
                        self.confirm_modal = Some(ConfirmModal {
                            title: tr(self.language, "modal.confirm_title").to_string(),
                            message: msg,
                            action: ConfirmAction::CleanBrokenAndBadExtensions {
                                items: clean_items,
                            },
                        });
                    }
                } else {
                    let total_bytes: u64 = items
                        .iter()
                        .fold(0u64, |acc, i| acc.saturating_add(i.size_bytes));
                    let msg = self.format_deletion_confirm_message(
                        "selected broken/mismatched file(s)",
                        "tệp hỏng / sai phần mở rộng đã chọn",
                        items.len(),
                        total_bytes,
                        0,
                        None,
                    );
                    self.confirm_modal = Some(ConfirmModal {
                        title: tr(self.language, "modal.confirm_title").to_string(),
                        message: msg,
                        action: ConfirmAction::CleanBrokenAndBadExtensions { items },
                    });
                }
            }
            Action::PromptSaveDiskSnapshotLabel => {
                let (title, hint) = (
                    tr_pick(
                        self.language,
                        "Save Disk Snapshot with Label",
                        "Lưu Ảnh chụp Ổ đĩa kèm Nhãn",
                    ),
                    tr_pick(
                        self.language,
                        "Enter optional label for snapshot of current Space Lens root:",
                        "Nhập nhãn tùy chọn cho ảnh chụp thư mục gốc hiện tại:",
                    ),
                );
                self.prompt_modal = Some(PromptModal::new(
                    title,
                    hint,
                    format!("snap-{}", Utc::now().format("%Y%m%d-%H%M")),
                    false,
                    PromptAction::SaveDiskSnapshotLabel,
                ));
            }
            Action::PromptDiffDiskSnapshots => {
                if self.disk_snapshots.len() < 2 {
                    let msg = tr_pick(
                        self.language,
                        "Save at least 2 disk snapshots first (press [n] or [N]).",
                        "Hãy lưu ít nhất 2 ảnh chụp ổ đĩa trước (nhấn [n] hoặc [N]).",
                    );
                    self.set_banner(StatusLevel::Info, msg);
                } else {
                    let before_id = self.disk_snapshots[1].id.clone();
                    let after_id = self.disk_snapshots[0].id.clone();
                    let (title, hint) = (
                        tr_pick(
                            self.language,
                            "Diff Any Two Disk Snapshots",
                            "So sánh 2 Ảnh chụp Ổ đĩa",
                        ),
                        tr_pick(
                            self.language,
                            "Enter `before_id after_id` (space-separated, or just `before_id`):",
                            "Nhập `before_id after_id` (cách nhau bằng dấu cách):",
                        ),
                    );
                    self.prompt_modal = Some(PromptModal::new(
                        title,
                        hint,
                        format!("{before_id} {after_id}"),
                        false,
                        PromptAction::DiffDiskSnapshotIds,
                    ));
                }
            }
            Action::DeleteSelectedDiskSnapshot => {
                if let Some(snap) = self.disk_snapshots.get(clamp_index(
                    self.disk_snapshot_selected,
                    self.disk_snapshots.len(),
                )) {
                    let id = snap.id.clone();
                    let label = snap.label.clone().unwrap_or_else(|| id.clone());
                    let msg = tr_pick(
                        self.language,
                        &format!("Delete disk snapshot '{label}' ({id})?"),
                        &format!("Xóa ảnh chụp ổ đĩa '{label}' ({id})?"),
                    )
                    .to_string();
                    self.confirm_modal = Some(ConfirmModal {
                        title: tr(self.language, "modal.confirm_title").to_string(),
                        message: msg,
                        action: ConfirmAction::DeleteDiskSnapshot { id },
                    });
                } else {
                    self.set_banner(
                        StatusLevel::Info,
                        tr_pick(
                            self.language,
                            "No disk snapshots available to delete.",
                            "Không có bản chụp ổ đĩa nào để xóa.",
                        ),
                    );
                }
            }
            Action::JumpToRecoveryImageFirst => {
                let failing = self
                    .predictive_smart_reports
                    .iter()
                    .find(|r| r.grade == SmartHealthGrade::Failing || r.recommend_image_first);
                self.active_tab = TabId::Recovery;
                self.recovery_subview = RecoverySubView::SessionsImaging;
                if let Some(rep) = failing {
                    self.recovery_scan_source_path = Some(PathBuf::from(&rep.device_id));
                    let msg = tr_pick(
                        self.language,
                        &format!(
                            "SMART Alert on {} — switched to Recovery Image-First view. Press [i] or [D] to image drive!",
                            rep.device_id
                        ),
                        &format!(
                            "Cảnh báo SMART trên {} — đã chuyển sang Tạo ảnh đĩa Khôi phục!",
                            rep.device_id
                        ),
                    )
                    .to_string();
                    self.set_banner(StatusLevel::Warning, msg);
                }
                effects.extend(self.effects_for_recovery_subview());
            }
            Action::ReapAllOrphansDryRun => {
                let label = tr(self.language, "status.reaping").to_string();
                self.start_busy(BusyOp::Reap, Some(label));
                effects.push(TuiEffect::DispatchCore(CoreCommand::ReapAgents {
                    action: ReapAction::ReapAllOrphans { force: false },
                    dry_run: true,
                }));
            }
            Action::ToggleAgentsCatalog => {
                self.agents_catalog_open = !self.agents_catalog_open;
                self.agents_catalog_selected = 0;
                self.mark_dirty_and_clamp_selections();
            }
            Action::ScanAgentUsage => {
                if self.guard_scan_not_active(BusyOp::AgentUsage, Some("scan.agent_usage")) {
                    self.start_busy(
                        BusyOp::AgentUsage,
                        Some(tr(self.language, "agent_usage.scan_btn").to_string()),
                    );
                    effects.push(TuiEffect::DispatchCore(CoreCommand::ScanAgentUsage {
                        persist_offsets: true,
                    }));
                }
            }
            Action::AuditMcpSecurity => {
                if self.guard_scan_not_active(BusyOp::McpSecurity, Some("scan.mcp_security")) {
                    let roots = vec![self.disk_root.clone()];
                    self.start_busy(
                        BusyOp::McpSecurity,
                        Some(tr(self.language, "mcp_sec.audit_btn").to_string()),
                    );
                    effects.push(TuiEffect::DispatchCore(CoreCommand::AuditMcpSecurity {
                        probe_live_schemas: self.mcp_probe_live_schemas,
                        project_roots: roots,
                    }));
                }
            }
            Action::ToggleMcpProbeLive => {
                self.mcp_probe_live_schemas = !self.mcp_probe_live_schemas;
                if self.guard_scan_not_active(BusyOp::McpSecurity, Some("scan.mcp_security")) {
                    let roots = vec![self.disk_root.clone()];
                    self.start_busy(
                        BusyOp::McpSecurity,
                        Some(tr(self.language, "mcp_sec.audit_btn").to_string()),
                    );
                    effects.push(TuiEffect::DispatchCore(CoreCommand::AuditMcpSecurity {
                        probe_live_schemas: self.mcp_probe_live_schemas,
                        project_roots: roots,
                    }));
                }
            }
            Action::PinMcpBaseline => {
                let server_id = self.selected_mcp_server_id();
                if let Some(server_id) = server_id {
                    self.start_busy(
                        BusyOp::McpPinBaseline,
                        Some(tr(self.language, "mcp_sec.pin_approve_btn").to_string()),
                    );
                    effects.push(TuiEffect::DispatchCore(CoreCommand::PinMcpBaseline {
                        server_id,
                        approve: true,
                    }));
                } else {
                    self.set_banner(StatusLevel::Info, tr(self.language, "mcp_sec.empty"));
                }
            }
            Action::MigrateMcpSecret => {
                if let Some((config_path, server_name, env_var)) = self.selected_mcp_secret_target()
                {
                    let message = format!(
                        "{} ({server_name} • {env_var} -> {})",
                        tr(self.language, "mcp_sec.secret_run_note"),
                        config_path.display()
                    );
                    self.confirm_modal = Some(ConfirmModal {
                        title: tr(self.language, "mcp_sec.keychain_migrate_btn").to_string(),
                        message,
                        action: ConfirmAction::MigrateMcpSecretToKeychain {
                            config_path,
                            server_name,
                            env_var,
                            dry_run: false,
                        },
                    });
                } else {
                    self.set_banner(StatusLevel::Info, tr(self.language, "mcp_sec.empty"));
                }
            }
            Action::SampleMcpFirewall => {
                if self.guard_scan_not_active(BusyOp::McpFirewall, Some("scan.mcp_firewall")) {
                    self.start_busy(
                        BusyOp::McpFirewall,
                        Some(tr(self.language, "firewall.sample_btn").to_string()),
                    );
                    effects.push(TuiEffect::DispatchCore(CoreCommand::SampleMcpFirewall));
                }
            }
            Action::IsolateMcpSubtree => {
                if let Some(alert) = self.mcp_firewall.as_ref().and_then(|r| {
                    r.alerts
                        .get(clamp_index(self.firewall_selected, r.alerts.len()))
                }) {
                    let message = tr_fmt(
                        self.language,
                        "firewall.isolate_reap_confirm",
                        &[
                            ("name", &alert.server_name),
                            ("pid", &alert.mcp_pid.to_string()),
                        ],
                    );
                    self.confirm_modal = Some(ConfirmModal {
                        title: tr(self.language, "firewall.isolate_reap_btn").to_string(),
                        message,
                        action: ConfirmAction::IsolateMcpFirewallSubtree {
                            server_name: alert.server_name.clone(),
                            mcp_pid: alert.mcp_pid,
                        },
                    });
                } else {
                    self.set_banner(StatusLevel::Info, tr(self.language, "firewall.empty"));
                }
            }
            Action::CaptureFlightCheckpoint => {
                let target_pid = self
                    .selected_agent_tree_path()
                    .and_then(|(path, _)| path.last().copied())
                    .or_else(|| {
                        self.flight_sessions
                            .get(clamp_index(
                                self.flight_selected,
                                self.flight_sessions.len(),
                            ))
                            .map(|s| s.pid)
                    });
                if let Some(pid) = target_pid {
                    self.start_busy(
                        BusyOp::FlightCheckpoint,
                        Some(tr(self.language, "flight.cow_checkpoint_btn").to_string()),
                    );
                    effects.push(TuiEffect::DispatchCore(
                        CoreCommand::CaptureAgentFlightCheckpoint { pid },
                    ));
                } else {
                    self.set_banner(StatusLevel::Info, tr(self.language, "flight.empty"));
                }
            }
            Action::RewindFlightSession => {
                if let Some(sess) = self
                    .flight_sessions
                    .get(clamp_index(
                        self.flight_selected,
                        self.flight_sessions.len(),
                    ))
                    .cloned()
                {
                    let cwd_str = sess
                        .cwd
                        .as_ref()
                        .map(|p| p.display().to_string())
                        .unwrap_or_else(|| sess.session_id.clone());
                    let message =
                        tr_fmt(self.language, "flight.rewind_confirm", &[("cwd", &cwd_str)]);
                    self.confirm_modal = Some(ConfirmModal {
                        title: tr(self.language, "flight.rewind_btn").to_string(),
                        message,
                        action: ConfirmAction::RewindAgentFlightSession {
                            session_id: sess.session_id,
                            terminate_agent: self.flight_terminate_on_rewind,
                        },
                    });
                } else {
                    self.set_banner(StatusLevel::Info, tr(self.language, "flight.empty"));
                }
            }
            Action::ToggleFlightTerminateOnRewind => {
                self.flight_terminate_on_rewind = !self.flight_terminate_on_rewind;
            }
            Action::CreateSignedProposal => {
                self.start_busy(
                    BusyOp::ProposalPropose,
                    Some(tr(self.language, "proposal.create_btn").to_string()),
                );
                effects.push(TuiEffect::DispatchCore(
                    CoreCommand::ProposeSignedCleanupPlan {
                        profile: ScanProfile::Quick,
                        deletion_mode: self.cleaner_deletion_mode,
                        summary: tr_pick(
                            self.language,
                            "TUI quick cleanup proposal",
                            "Đề xuất dọn dẹp nhanh từ TUI",
                        )
                        .to_string(),
                        persist: true,
                    },
                ));
            }
            Action::VerifySignedProposal => {
                if let Some(uri_or_hash) = self
                    .signed_proposals
                    .get(clamp_index(
                        self.proposal_selected,
                        self.signed_proposals.len(),
                    ))
                    .map(|p| p.uri.clone())
                {
                    self.start_busy(
                        BusyOp::ProposalVerify,
                        Some(tr(self.language, "proposal.verify_btn").to_string()),
                    );
                    effects.push(TuiEffect::DispatchCore(
                        CoreCommand::VerifySignedCleanupProposal {
                            uri_or_hash,
                            raw_json: None,
                        },
                    ));
                } else {
                    self.set_banner(StatusLevel::Info, tr(self.language, "proposal.empty"));
                }
            }
            Action::DryRunSignedProposal => {
                if let Some(proposal_hash) = self
                    .signed_proposals
                    .get(clamp_index(
                        self.proposal_selected,
                        self.signed_proposals.len(),
                    ))
                    .map(|p| p.proposal_hash.clone())
                {
                    self.start_busy(
                        BusyOp::ProposalApply,
                        Some(tr(self.language, "proposal.dry_run_btn").to_string()),
                    );
                    effects.push(TuiEffect::DispatchCore(
                        CoreCommand::ApplySignedCleanupProposal {
                            proposal_hash,
                            dry_run: true,
                        },
                    ));
                } else {
                    self.set_banner(StatusLevel::Info, tr(self.language, "proposal.empty"));
                }
            }
            Action::ApplySignedProposal => {
                if let Some(prop) = self
                    .signed_proposals
                    .get(clamp_index(
                        self.proposal_selected,
                        self.signed_proposals.len(),
                    ))
                    .cloned()
                {
                    let count = prop.plan.items.len();
                    let message = tr_fmt(
                        self.language,
                        "proposal.apply_confirm",
                        &[("uri", &prop.uri), ("count", &count.to_string())],
                    );
                    self.confirm_modal = Some(ConfirmModal {
                        title: tr(self.language, "proposal.approve_apply_btn").to_string(),
                        message,
                        action: ConfirmAction::ApplySignedCleanupProposal {
                            proposal_hash: prop.proposal_hash,
                            uri: prop.uri,
                            item_count: count,
                        },
                    });
                } else {
                    self.set_banner(StatusLevel::Info, tr(self.language, "proposal.empty"));
                }
            }
            Action::DedupeWorktreeReflinks => {
                let repo_root = self.selected_worktree_reflink_root();
                self.confirm_modal = Some(ConfirmModal {
                    title: tr(self.language, "worktree.dedupe_btn").to_string(),
                    message: tr(self.language, "worktree.dedupe_confirm").to_string(),
                    action: ConfirmAction::DeduplicateWorktreeReflinks { repo_root },
                });
            }
            Action::DryRunWorktreeReflinks => {
                let repo_root = self.selected_worktree_reflink_root();
                self.start_busy(
                    BusyOp::WorktreeReflink,
                    Some(tr(self.language, "worktree.dedupe_btn").to_string()),
                );
                effects.push(TuiEffect::DispatchCore(
                    CoreCommand::DeduplicateWorktreeReflinks {
                        repo_root,
                        dry_run: true,
                    },
                ));
            }
            Action::BuildCausalForensics => {
                if self
                    .guard_scan_not_active(BusyOp::CausalForensics, Some("scan.causal_forensics"))
                {
                    self.start_busy(
                        BusyOp::CausalForensics,
                        Some(tr(self.language, "forensics.build_btn").to_string()),
                    );
                    effects.push(TuiEffect::DispatchCore(
                        CoreCommand::BuildCausalForensicsGraph {
                            since_hours: self.causal_window_hours,
                        },
                    ));
                }
            }
            Action::RemediateCausalSpike => {
                effects.extend(self.request_remediate_selected_causal_spike());
            }
            Action::RefreshHelperStatus => {
                if self.guard_scan_not_active(BusyOp::HelperStatus, None) {
                    self.start_busy(
                        BusyOp::HelperStatus,
                        Some(tr(self.language, "helper.refresh_btn").to_string()),
                    );
                    effects.push(TuiEffect::DispatchCore(CoreCommand::GetHelperStatus));
                }
            }
            Action::InstallHelperService => {
                self.confirm_modal = Some(ConfirmModal {
                    title: tr(self.language, "helper.install_btn").to_string(),
                    message: tr(self.language, "helper.install_confirm").to_string(),
                    action: ConfirmAction::InstallHelperService,
                });
            }
            Action::UninstallHelperService => {
                self.confirm_modal = Some(ConfirmModal {
                    title: tr(self.language, "helper.uninstall_btn").to_string(),
                    message: tr(self.language, "helper.uninstall_confirm").to_string(),
                    action: ConfirmAction::UninstallHelperService,
                });
            }
            Action::DryRunHelperInstall => {
                self.start_busy(
                    BusyOp::HelperInstall,
                    Some(tr(self.language, "helper.dry_run_btn").to_string()),
                );
                effects.push(TuiEffect::DispatchCore(CoreCommand::InstallHelperService {
                    dry_run: true,
                }));
            }
            Action::CycleAuditModeFilter => {
                self.audit_mode_filter = self.audit_mode_filter.next();
                self.radar_selected = 0;
                self.mark_dirty_and_clamp_selections();
            }
            Action::CycleAuditOutcomeFilter => {
                self.audit_outcome_filter = self.audit_outcome_filter.next();
                self.radar_selected = 0;
                self.mark_dirty_and_clamp_selections();
            }
            Action::OpenUninstallReview => {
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
                    effects.push(TuiEffect::DispatchCore(CoreCommand::ScanAppLeftovers {
                        app_identifier: app_id,
                    }));
                } else {
                    self.set_banner(StatusLevel::Info, tr(self.language, "tools.apps_empty"));
                }
            }
            Action::ToggleUninstallRemnantsOnly => {
                if self
                    .uninstall_review
                    .as_ref()
                    .is_some_and(|r| r.is_system_app)
                {
                    self.uninstall_remnants_only = true;
                    if let Some(modal) = &mut self.confirm_modal
                        && let ConfirmAction::UninstallApp { remnants_only, .. } = &mut modal.action
                    {
                        *remnants_only = true;
                    }
                    let msg = tr_pick(
                        self.language,
                        "Protected system app: full uninstall is disabled (remnants-only locked).",
                        "Ứng dụng hệ thống được bảo vệ: đã khóa chế độ chỉ xóa dữ liệu thừa.",
                    );
                    self.set_banner(StatusLevel::Warning, msg);
                } else {
                    self.uninstall_remnants_only = !self.uninstall_remnants_only;
                    if let Some(modal) = &mut self.confirm_modal
                        && let ConfirmAction::UninstallApp { remnants_only, .. } = &mut modal.action
                    {
                        *remnants_only = self.uninstall_remnants_only;
                    }
                }
            }
            Action::ToggleUninstallKeepData => {
                self.uninstall_keep_data = !self.uninstall_keep_data;
                if let Some(review) = &mut self.uninstall_review {
                    for c in &mut review.leftovers {
                        if c.is_personal_data {
                            c.selected = !self.uninstall_keep_data;
                        }
                    }
                }
            }
            Action::CleanSelectedInstallTraceItems => {
                if let Some(trace) = self
                    .install_traces
                    .get(clamp_index(
                        self.install_trace_selected,
                        self.install_traces.len(),
                    ))
                    .cloned()
                {
                    let items: Vec<CleanItem> = trace
                        .added_paths
                        .iter()
                        .map(|p| {
                            let path = PathBuf::from(p);
                            let mut item = clean_item_from_hygiene_path(&path, false);
                            item.label = format!("[{}] {}", trace.app_name, p);
                            item
                        })
                        .collect();
                    if items.is_empty() {
                        self.set_banner(
                            StatusLevel::Info,
                            tr(self.language, "install_trace.empty"),
                        );
                    } else {
                        let msg = self.format_deletion_confirm_message(
                            &format!("traced item(s) installed by '{}'", trace.app_name),
                            &format!("mục đã cài đặt bởi '{}'", trace.app_name),
                            items.len(),
                            items
                                .iter()
                                .fold(0u64, |acc, i| acc.saturating_add(i.size_bytes)),
                            0,
                            None,
                        );
                        self.confirm_modal = Some(ConfirmModal {
                            title: tr(self.language, "install_trace.title").to_string(),
                            message: msg,
                            action: ConfirmAction::CleanInstallTraceItems {
                                trace_id: trace.id,
                                app_name: trace.app_name,
                                items,
                            },
                        });
                    }
                } else {
                    self.set_banner(StatusLevel::Info, tr(self.language, "install_trace.empty"));
                }
            }
            Action::PromptInstallBaselineLabel => {
                let (title, hint) = (
                    tr_pick(
                        self.language,
                        "Capture Pre-Install Baseline Snapshot",
                        "Chụp Mốc Trước Khi Cài Đặt",
                    ),
                    tr_pick(
                        self.language,
                        "Enter label for baseline snapshot:",
                        "Nhập nhãn cho ảnh chụp mốc:",
                    ),
                );
                self.prompt_modal = Some(PromptModal::new(
                    title,
                    hint,
                    format!("baseline-{}", Utc::now().format("%Y%m%d-%H%M%S")),
                    false,
                    PromptAction::InstallBaselineLabel,
                ));
            }
            Action::PromptInstallDiffAppName => {
                if self.install_baseline.is_none() {
                    self.set_banner(
                        StatusLevel::Warning,
                        tr(self.language, "install_trace.empty"),
                    );
                } else {
                    let default_name = self
                        .selected_installed_app()
                        .map(|a| a.name.clone())
                        .unwrap_or_else(|| "TracedApp".to_string());
                    let (title, hint) = (
                        tr_pick(
                            self.language,
                            "Diff Against Install Baseline",
                            "So sánh Sau Khi Cài Đặt",
                        ),
                        tr_pick(
                            self.language,
                            "Enter installed app name for diff trace:",
                            "Nhập tên ứng dụng đã cài để lưu dấu vết:",
                        ),
                    );
                    self.prompt_modal = Some(PromptModal::new(
                        title,
                        hint,
                        default_name,
                        false,
                        PromptAction::InstallDiffAppName,
                    ));
                }
            }
            Action::CycleOrphanConfidenceFilter => {
                let next = self.orphan_confidence_filter.next();
                self.set_orphan_confidence_filter(next);
            }
            Action::CycleExtensionFilter => {
                self.extension_filter = self.extension_filter.next();
                self.extension_selected = 0;
                self.mark_dirty_and_clamp_selections();
            }
            Action::ToggleUpgradeDryRun => {
                self.upgrade_dry_run = !self.upgrade_dry_run;
                let msg = if self.upgrade_dry_run {
                    tr_pick(
                        self.language,
                        "Universal Upgrade Mode: DRY-RUN (Simulate only)",
                        "Nâng cấp Gói: CHẠY THỬ (Không thay đổi hệ thống)",
                    )
                } else {
                    tr_pick(
                        self.language,
                        "Universal Upgrade Mode: LIVE",
                        "Nâng cấp Gói: CHẠY THẬT",
                    )
                };
                self.set_banner(StatusLevel::Info, msg);
            }
            Action::CycleUpgradeManagerFilter => {
                let mut managers: Vec<String> = self
                    .universal_upgrade_plan
                    .as_ref()
                    .map(|p| {
                        let set: BTreeSet<String> = p
                            .items
                            .iter()
                            .map(|i| i.candidate.manager.clone())
                            .collect();
                        set.into_iter().collect()
                    })
                    .unwrap_or_default();
                let mut choices = vec![
                    UpgradeManagerFilter::All,
                    UpgradeManagerFilter::Os,
                    UpgradeManagerFilter::Dev,
                ];
                for m in managers.drain(..) {
                    choices.push(UpgradeManagerFilter::Named(m));
                }
                let idx = choices
                    .iter()
                    .position(|c| *c == self.upgrade_manager_filter)
                    .unwrap_or(0);
                self.upgrade_manager_filter = choices[(idx + 1) % choices.len()].clone();
                self.tools_selected = 0;
                self.mark_dirty_and_clamp_selections();
            }
            Action::TogglePinSelectedPackage => {
                let items = self.filtered_upgrade_items();
                if let Some(item) = items
                    .get(clamp_index(self.tools_selected, items.len()))
                    .copied()
                {
                    let scoped = format!("{}:{}", item.candidate.manager, item.candidate.name);
                    let plain = item.candidate.name.clone();
                    if let Some(pos) = self
                        .config
                        .pinned_packages
                        .iter()
                        .position(|p| p == &scoped || p == &plain)
                    {
                        self.config.pinned_packages.remove(pos);
                        self.set_banner(StatusLevel::Info, format!("Unpinned {scoped}"));
                    } else {
                        self.config.pinned_packages.push(scoped.clone());
                        self.set_banner(StatusLevel::Success, format!("Pinned {scoped}"));
                    }
                    self.config_dirty = true;
                    effects.push(TuiEffect::DispatchCore(CoreCommand::SaveConfig(
                        self.config.clone(),
                    )));
                    if !self.is_scan_active(BusyOp::UniversalUpgradePlan, Some("scan.upgrade_plan"))
                    {
                        effects.push(TuiEffect::DispatchCore(CoreCommand::PlanUniversalUpgrade {
                            policy_override: None,
                        }));
                    }
                }
            }
            Action::PromptDiffMachineBundles => {
                let default_path = self
                    .machine_bundle_saved_path
                    .clone()
                    .unwrap_or_else(|| self.paths.data_dir.join("machine-bundle.json"));
                let (title, hint) = (
                    tr_pick(
                        self.language,
                        "Diff Machine Bundle Against Baseline",
                        "So sánh Gói Máy tính với Bản gốc",
                    ),
                    tr_pick(
                        self.language,
                        "Enter path to baseline machine-bundle JSON:",
                        "Nhập đường dẫn tệp machine-bundle JSON gốc:",
                    ),
                );
                self.prompt_modal = Some(PromptModal::new(
                    title,
                    hint,
                    default_path.display().to_string(),
                    false,
                    PromptAction::DiffMachineBundleBaselinePath,
                ));
            }
            Action::RunHygieneProfile { dry_run } => {
                let profiles = self.hygiene_profiles_list();
                if let Some(prof) = profiles
                    .get(clamp_index(self.hygiene_profile_selected, profiles.len()))
                    .cloned()
                {
                    effects.extend(self.prompt_run_hygiene_profile(&prof, dry_run));
                }
            }
            Action::CycleHygieneProfile => {
                let profiles = self.hygiene_profiles_list();
                let len = profiles.len();
                if len > 0 {
                    self.hygiene_profile_selected = (self.hygiene_profile_selected + 1) % len;
                    let prof = &profiles[self.hygiene_profile_selected];
                    let name = prof.name.clone();
                    if prof.is_dev_cache_sweep() {
                        effects.push(self.refresh_dev_sweep_steps_effect());
                    }
                    self.set_banner(StatusLevel::Info, format!("Hygiene Profile: {name}"));
                    effects.push(TuiEffect::DispatchCore(CoreCommand::HygieneTimerStatus {
                        profile_name: name,
                    }));
                }
            }
            Action::CycleHygieneCadence => {
                let profiles = self.hygiene_profiles_list();
                if let Some(prof) = profiles
                    .get(clamp_index(self.hygiene_profile_selected, profiles.len()))
                    .cloned()
                {
                    let cadences = broomie_core::HYGIENE_CADENCE_HOURS;
                    let next_hours = cadences
                        .iter()
                        .position(|&h| h == prof.interval_hours)
                        .map(|idx| cadences[(idx + 1) % cadences.len()])
                        .unwrap_or(cadences[0]);
                    let installed = self
                        .hygiene_timer_statuses
                        .get(&prof.name)
                        .is_some_and(|t| t.installed);
                    let enabled = installed || prof.enabled;
                    let cadence_lbl = match (self.language, next_hours) {
                        (_, 24) => tr(self.language, "hygiene.cadence_daily").to_string(),
                        (_, 72) => tr(self.language, "hygiene.cadence_every_3d").to_string(),
                        (_, 168) => tr(self.language, "hygiene.cadence_weekly").to_string(),
                        _ => format!("{next_hours}h"),
                    };
                    self.set_banner(
                        StatusLevel::Info,
                        format!(
                            "{}: {} -> {cadence_lbl}",
                            prof.name,
                            tr(self.language, "hygiene.cadence_label")
                        ),
                    );
                    self.start_busy(BusyOp::HygieneTimer, None);
                    effects.push(TuiEffect::DispatchCore(CoreCommand::SetHygieneSchedule {
                        profile_name: prof.name,
                        enabled,
                        interval_hours: next_hours,
                        stale_days: prof.stale_days,
                    }));
                }
            }
            Action::ToggleHygieneTimer => {
                let profiles = self.hygiene_profiles_list();
                if let Some(prof) = profiles
                    .get(clamp_index(self.hygiene_profile_selected, profiles.len()))
                    .cloned()
                {
                    effects.extend(self.toggle_hygiene_profile_timer(&prof));
                }
            }
            Action::ToggleDevCacheSweepSchedule => {
                self.active_tab = TabId::SystemSettings;
                self.tools_subview = ToolsSubView::Optimize;
                self.last_system_subview = ToolsSubView::Optimize;
                if let Some(prof) = self.select_dev_cache_sweep_profile(&mut effects) {
                    effects.extend(self.toggle_hygiene_profile_timer(&prof));
                }
            }
            Action::RunDevCacheSweep { dry_run } => {
                self.active_tab = TabId::SystemSettings;
                self.tools_subview = ToolsSubView::Optimize;
                self.last_system_subview = ToolsSubView::Optimize;
                if let Some(prof) = self.select_dev_cache_sweep_profile(&mut effects) {
                    effects.extend(self.prompt_run_hygiene_profile(&prof, dry_run));
                }
            }
            Action::ToggleTouchId { dry_run } => {
                if !matches!(self.profile.os, OsKind::MacOs { .. }) {
                    self.set_banner(
                        StatusLevel::Info,
                        tr_pick(
                            self.language,
                            "Touch ID sudo configuration is macOS-only.",
                            "Cấu hình Touch ID sudo chỉ hỗ trợ trên macOS.",
                        ),
                    );
                } else {
                    let currently_enabled = self.touchid_status.as_ref().is_some_and(|t| t.enabled);
                    let next_enabled = !currently_enabled;
                    if dry_run {
                        self.start_busy(BusyOp::TouchId, None);
                        effects.push(TuiEffect::DispatchCore(CoreCommand::SetTouchId {
                            enabled: next_enabled,
                            dry_run: true,
                            credential: ElevationCredential::NativePrompt,
                        }));
                    } else {
                        let action_lbl = if next_enabled { "Enable" } else { "Disable" };
                        effects.extend(self.open_confirm_modal(
                            "Touch ID sudo".to_string(),
                            format!("{action_lbl} Touch ID (pam_tid.so) in /etc/pam.d/sudo_local?"),
                            ConfirmAction::SetTouchId {
                                enabled: next_enabled,
                                dry_run: false,
                            },
                        ));
                    }
                }
            }
            Action::ScanUniversalApps => {
                if !matches!(self.profile.os, OsKind::MacOs { .. }) {
                    self.set_banner(
                        StatusLevel::Info,
                        tr_pick(
                            self.language,
                            "Universal App Slimmer is macOS Apple Silicon only.",
                            "Thu gọn Universal App chỉ hỗ trợ macOS Apple Silicon.",
                        ),
                    );
                } else if self
                    .guard_scan_not_active(BusyOp::UniversalApps, Some("scan.universal_apps"))
                {
                    self.start_busy(BusyOp::UniversalApps, None);
                    effects.push(TuiEffect::DispatchCore(CoreCommand::ScanUniversalApps {
                        root: self.slim_root.clone(),
                    }));
                }
            }
            Action::SlimUniversalApps => {
                if !matches!(self.profile.os, OsKind::MacOs { .. }) {
                    self.set_banner(
                        StatusLevel::Info,
                        "Universal App Slimmer is macOS Apple Silicon only.",
                    );
                } else {
                    let paths: Vec<PathBuf> = if !self.slim_selected_paths.is_empty() {
                        self.slim_selected_paths.iter().cloned().collect()
                    } else {
                        self.slim_candidates
                            .iter()
                            .filter(|c| c.skipped_reason.is_none() && c.reclaimable_bytes > 0)
                            .map(|c| c.bundle_path.clone())
                            .collect()
                    };
                    if paths.is_empty() {
                        self.set_banner(
                            StatusLevel::Info,
                            "Press [z] first to scan Universal .app bundles.",
                        );
                    } else {
                        let msg = format!(
                            "Strip x86_64 slices from {} Universal .app bundle(s)? (backup cloned before lipo)",
                            paths.len()
                        );
                        effects.extend(self.open_confirm_modal(
                            "Universal App Slimmer".to_string(),
                            msg,
                            ConfirmAction::SlimUniversalApps {
                                paths,
                                dry_run: false,
                            },
                        ));
                    }
                }
            }
            Action::PromptSlimUniversalAppsRoot => {
                let default_root = self
                    .slim_root
                    .clone()
                    .unwrap_or_else(|| PathBuf::from("/Applications"));
                self.prompt_modal = Some(PromptModal::new(
                    "Scan Universal .app Bundles",
                    "Enter root directory path (empty = /Applications):",
                    default_root.display().to_string(),
                    false,
                    PromptAction::SlimUniversalAppsRoot,
                ));
            }
            Action::PromptScrubMetadata { dry_run } => {
                let default_paths = self
                    .last_metadata_report
                    .as_ref()
                    .map(|r| r.path.display().to_string())
                    .unwrap_or_default();
                let (title, hint) = (
                    tr_pick(
                        self.language,
                        "Scrub EXIF/GPS Metadata",
                        "Xóa Siêu dữ liệu EXIF/GPS",
                    ),
                    tr_pick(
                        self.language,
                        "Enter one or more comma-separated file paths:",
                        "Nhập một hoặc nhiều đường dẫn tệp (cách nhau bằng dấu phẩy):",
                    ),
                );
                self.prompt_modal = Some(PromptModal::new(
                    title,
                    hint,
                    default_paths,
                    false,
                    PromptAction::ScrubMetadataPaths { dry_run },
                ));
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
                    let msg = tr_pick(
                        self.language,
                        "Gracefully shut down background Broomie daemon?",
                        "Tắt daemon nền Broomie một cách an toàn?",
                    );
                    self.confirm_modal = Some(ConfirmModal {
                        title: "Daemon Shutdown".to_string(),
                        message: msg.to_string(),
                        action: ConfirmAction::ShutdownDaemon { graceful: true },
                    });
                } else {
                    effects.push(TuiEffect::RefreshDaemonJobs);
                }
            }
            Action::GrantSelectedPermission => {
                if let Some(entry) = self
                    .system_permissions
                    .entries
                    .get(clamp_index(
                        self.permissions_selected,
                        self.system_permissions.entries.len(),
                    ))
                    .map(|e| e.id)
                {
                    effects.push(TuiEffect::GrantSystemPermission(entry));
                }
            }
            Action::PromptVaultProtectFile => {
                let (title, hint) = (
                    tr_pick(
                        self.language,
                        "Protect File in Recovery Vault",
                        "Bảo vệ Tệp trong Kho Khôi phục",
                    ),
                    tr_pick(
                        self.language,
                        "Enter full path of file to snapshot into CoW Vault:",
                        "Nhập đường dẫn tệp cần lưu bản sao bảo vệ:",
                    ),
                );
                self.prompt_modal = Some(PromptModal::new(
                    title,
                    hint,
                    self.paths.home.display().to_string(),
                    false,
                    PromptAction::ProtectVaultFilePath,
                ));
            }
            Action::PromptVaultRestoreDest => {
                let entries = self.filtered_vault_entries();
                if let Some(entry) = entries
                    .get(clamp_index(self.vault_selected, entries.len()))
                    .copied()
                {
                    let (title, hint) = (
                        tr_pick(
                            self.language,
                            "Restore Vault Entry to Custom Destination",
                            "Khôi phục Từ Kho tới Đích Tùy chọn",
                        ),
                        tr_pick(
                            self.language,
                            "Enter custom restore path (empty restores to original location):",
                            "Nhập đường dẫn đích (để trống = khôi phục về vị trí gốc):",
                        ),
                    );
                    self.prompt_modal = Some(PromptModal::new(
                        title,
                        hint,
                        entry.original_path.clone(),
                        false,
                        PromptAction::VaultRestoreDestPath {
                            entry_id: entry.id.clone(),
                            original_path: PathBuf::from(&entry.original_path),
                        },
                    ));
                } else {
                    self.set_banner(StatusLevel::Info, tr(self.language, "vault.empty"));
                }
            }
            Action::RecoveryPromptCustomSourceOrDest => {
                if self.recovery_subview == RecoverySubView::DeepScan
                    && !self.recovery_candidates.is_empty()
                {
                    let (title, hint) = (
                        tr_pick(
                            self.language,
                            "Recovery Export Destination",
                            "Thư mục Đích Xuất Khôi phục",
                        ),
                        tr_pick(
                            self.language,
                            "Enter directory on a separate drive for exported files:",
                            "Nhập thư mục trên ổ đĩa khác để xuất tệp:",
                        ),
                    );
                    self.prompt_modal = Some(PromptModal::new(
                        title,
                        hint,
                        self.recovery_export_dest.display().to_string(),
                        false,
                        PromptAction::RecoveryExportDestPath,
                    ));
                } else {
                    let default_src = self
                        .recovery_scan_source_path
                        .clone()
                        .unwrap_or_else(|| self.recovery_export_dest.join("disk.img"));
                    let (title, hint) = (
                        tr_pick(
                            self.language,
                            "Inspect Custom Disk / Image Source",
                            "Kiểm tra Nguồn Đĩa / Ảnh .img Tùy chọn",
                        ),
                        tr_pick(
                            self.language,
                            "Enter device path or raw .img file path:",
                            "Nhập đường dẫn thiết bị hoặc tệp .img:",
                        ),
                    );
                    self.prompt_modal = Some(PromptModal::new(
                        title,
                        hint,
                        default_src.display().to_string(),
                        false,
                        PromptAction::RecoveryCustomSourcePath,
                    ));
                }
            }
            Action::RecoveryToggleConflictPolicy => {
                self.recovery_conflict_policy = match self.recovery_conflict_policy {
                    ConflictPolicy::Rename => ConflictPolicy::Skip,
                    ConflictPolicy::Skip => ConflictPolicy::Rename,
                };
                let lbl = match self.recovery_conflict_policy {
                    ConflictPolicy::Rename => tr_pick(
                        self.language,
                        "Conflict Policy: Auto-Rename",
                        "Xung đột tên tệp: Tự đổi tên",
                    ),
                    _ => tr_pick(
                        self.language,
                        "Conflict Policy: Skip Existing",
                        "Xung đột tên tệp: Bỏ qua nếu đã tồn tại",
                    ),
                };
                self.set_banner(StatusLevel::Info, lbl);
            }
            Action::RecoveryToggleDryRun => {
                self.recovery_dry_run = !self.recovery_dry_run;
                self.mp4_repair_dry_run = self.recovery_dry_run;
                let lbl = if self.recovery_dry_run {
                    tr_pick(
                        self.language,
                        "Recovery Restore/Export Dry-Run: ON",
                        "Chạy thử Khôi phục/Xuất: BẬT",
                    )
                } else {
                    tr_pick(
                        self.language,
                        "Recovery Restore/Export Dry-Run: OFF (Live)",
                        "Chạy thử Khôi phục/Xuất: TẮT (Thật)",
                    )
                };
                self.set_banner(StatusLevel::Info, lbl);
            }
            Action::RecoveryCycleRecoverabilityFilter => {
                self.recovery_recoverability_filter = self.recovery_recoverability_filter.next();
                self.recovery_candidate_selected = 0;
                self.mark_dirty_and_clamp_selections();
                if let Some(session_id) = self.recovery_scan_session_id.clone() {
                    effects.push(TuiEffect::DispatchCore(CoreCommand::LoadRecoverySession {
                        session_id,
                        category: None,
                        recoverability: self.recovery_recoverability_filter.as_core_str(),
                        search: (!self.search_input.value().trim().is_empty())
                            .then(|| self.search_input.value().to_string()),
                        limit: 200,
                        offset: 0,
                    }));
                }
            }
            Action::RecoveryCycleMediaCategoryFilter => {
                let all = ScanCategories::all();
                self.recovery_categories = if self.recovery_categories == all {
                    ScanCategories::from_slice(&[MediaCategory::Image])
                } else if self.recovery_categories.contains(MediaCategory::Image) {
                    ScanCategories::from_slice(&[MediaCategory::Video])
                } else if self.recovery_categories.contains(MediaCategory::Video) {
                    ScanCategories::from_slice(&[MediaCategory::Audio])
                } else if self.recovery_categories.contains(MediaCategory::Audio) {
                    ScanCategories::from_slice(&[MediaCategory::Document])
                } else if self.recovery_categories.contains(MediaCategory::Document) {
                    ScanCategories::from_slice(&[MediaCategory::Archive])
                } else {
                    all
                };
                self.recovery_candidate_selected = 0;
                self.mark_dirty_and_clamp_selections();
            }
            Action::RecoveryHexStep(dir) => {
                if let Some(src) = self
                    .recovery_source_hex
                    .as_ref()
                    .map(|(p, _, _)| p.clone())
                    .or_else(|| self.recovery_scan_source_path.clone())
                    .or_else(|| {
                        self.recovery_drives
                            .get(clamp_index(
                                self.recovery_drive_selected,
                                self.recovery_drives.len(),
                            ))
                            .map(|d| d.device_path.clone())
                    })
                {
                    if dir < 0 {
                        self.recovery_hex_offset = self.recovery_hex_offset.saturating_sub(512);
                    } else {
                        self.recovery_hex_offset = self.recovery_hex_offset.saturating_add(512);
                    }
                    effects.push(TuiEffect::DispatchCore(
                        CoreCommand::ReadRecoverySourceHex {
                            source_path: src,
                            offset: self.recovery_hex_offset,
                            length: 512,
                        },
                    ));
                } else {
                    let msg = tr_pick(
                        self.language,
                        "Select a drive or inspect an .img first.",
                        "Hãy chọn ổ đĩa hoặc kiểm tra tệp .img trước.",
                    );
                    self.set_banner(StatusLevel::Info, msg);
                }
            }
            Action::RecoveryPromptHexOffset => {
                if let Some(src) = self
                    .recovery_source_hex
                    .as_ref()
                    .map(|(p, _, _)| p.clone())
                    .or_else(|| self.recovery_scan_source_path.clone())
                    .or_else(|| {
                        self.recovery_drives
                            .get(clamp_index(
                                self.recovery_drive_selected,
                                self.recovery_drives.len(),
                            ))
                            .map(|d| d.device_path.clone())
                    })
                {
                    let (title, hint) = (
                        tr_pick(
                            self.language,
                            "Inspect Hex Sector Offset",
                            "Kiểm tra Offset Sector Hex",
                        ),
                        tr_pick(
                            self.language,
                            "Enter hex (`0x1000`) or decimal byte offset:",
                            "Nhập offset byte hex (`0x1000`) hoặc thập phân:",
                        ),
                    );
                    self.prompt_modal = Some(PromptModal::new(
                        title,
                        hint,
                        format!("0x{:x}", self.recovery_hex_offset),
                        false,
                        PromptAction::RecoveryHexOffset { source_path: src },
                    ));
                } else {
                    let msg = tr_pick(
                        self.language,
                        "Select a drive or inspect an .img first.",
                        "Hãy chọn ổ đĩa hoặc kiểm tra tệp .img trước.",
                    );
                    self.set_banner(StatusLevel::Info, msg);
                }
            }
            Action::RecoveryCycleDdrescueRetries => {
                self.ddrescue_max_retries = match self.ddrescue_max_retries {
                    0 => 2,
                    2 => 5,
                    _ => 0,
                };
                let msg = tr_pick(
                    self.language,
                    &format!("ddrescue Max Retries: {}x", self.ddrescue_max_retries),
                    &format!(
                        "Số lần thử lại tối đa ddrescue: {}x",
                        self.ddrescue_max_retries
                    ),
                )
                .to_string();
                self.set_banner(StatusLevel::Info, msg);
            }
            Action::RecoveryPromptDdrescueMapfile => {
                let source_path = self
                    .recovery_drives
                    .get(clamp_index(
                        self.recovery_drive_selected,
                        self.recovery_drives.len(),
                    ))
                    .map(|d| (d.id.clone(), d.device_path.clone()))
                    .or_else(|| {
                        self.recovery_scan_source_path
                            .clone()
                            .map(|p| ("source".to_string(), p))
                    });
                if let Some((id, src)) = source_path {
                    let stem = sanitize_drive_image_stem(&id);
                    let image_path = self
                        .recovery_export_dest
                        .join(format!("{stem}.ddrescue.img"));
                    let mapfile_path = self
                        .recovery_export_dest
                        .join(format!("{stem}.ddrescue.mapfile"));
                    let (title, hint) = (
                        tr_pick(
                            self.language,
                            "ddrescue Mapfile Path",
                            "Đường dẫn Mapfile ddrescue",
                        ),
                        tr_pick(
                            self.language,
                            "Enter .mapfile path for resumable 4-phase imaging:",
                            "Nhập đường dẫn .mapfile cho sao lưu ảnh 4 pha có thể tiếp tục:",
                        ),
                    );
                    self.prompt_modal = Some(PromptModal::new(
                        title,
                        hint,
                        mapfile_path.display().to_string(),
                        false,
                        PromptAction::DdrescueMapfilePath {
                            source_path: src,
                            image_path,
                        },
                    ));
                }
            }
            Action::RecoveryPromptMp4Repair => {
                let default_broken = self.recovery_export_dest.join("broken.mp4");
                let (title, hint) = (
                    tr_pick(
                        self.language,
                        "MP4 / MOV Header Repair — Broken File",
                        "Sửa header MP4 / MOV — Tệp hỏng",
                    ),
                    tr_pick(
                        self.language,
                        "Step 1/3: Enter path to broken MP4/MOV file:",
                        "Bước 1/3: Nhập đường dẫn tới tệp MP4/MOV bị hỏng:",
                    ),
                );
                self.prompt_modal = Some(PromptModal::new(
                    title,
                    hint,
                    default_broken.display().to_string(),
                    false,
                    PromptAction::RepairMp4BrokenPath,
                ));
            }
            Action::MouseClick(col, row) => {
                if self.show_help
                    || self.command_palette.is_some()
                    || self.prompt_modal.is_some()
                    || self.running_apps_modal.is_some()
                    || self.elevation_modal.is_some()
                    || self.confirm_modal.is_some()
                {
                    return effects;
                }
                if let Some((toast_id, _)) = self
                    .toast_areas
                    .iter()
                    .find(|(_, rect)| rect_contains(*rect, col, row))
                    .map(|(id, r)| (*id, *r))
                {
                    self.toasts.retain(|t| t.id != toast_id);
                    self.toast_areas.retain(|(id, _)| *id != toast_id);
                    return effects;
                }
                if self.show_logs_jobs_overlay {
                    if let Some((tab, _)) = self
                        .logs_jobs_tab_areas
                        .iter()
                        .find(|(_, rect)| rect_contains(*rect, col, row))
                        .copied()
                    {
                        return self.apply_action(Action::SelectLogsJobsOverlayTab(tab));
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
                        return self.apply_action(action);
                    } else if let Some(action) = self
                        .view_action_areas
                        .iter()
                        .find(|(_, rect)| rect_contains(*rect, col, row))
                        .map(|(act, _)| act.clone())
                    {
                        return self.apply_action(action);
                    } else if rect_contains(self.list_body_area, col, row) {
                        let rel = row.saturating_sub(self.list_body_area.y) as usize;
                        let offset = self.active_list_scroll_offset();
                        self.set_selection_index(offset.saturating_add(rel));
                    }
                    return effects;
                }
                if rect_contains(self.bottom_progress_area, col, row) {
                    return self.apply_action(Action::OpenJobsOverlay);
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
                    }
                } else if let Some(action) = self
                    .view_action_areas
                    .iter()
                    .find(|(_, rect)| rect_contains(*rect, col, row))
                    .map(|(act, _)| act.clone())
                {
                    return self.apply_action(action);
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
                } else if matches!(self.active_tab, TabId::Disk | TabId::Dupes)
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
                } else if rect_contains(self.list_body_area, col, row) {
                    if self.active_tab == TabId::Agents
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
                    } else {
                        if matches!(self.active_tab, TabId::Disk | TabId::Dupes)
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
                    return effects;
                }
                self.move_selection(delta as isize);
            }
            Action::MouseScrollAt { delta, col, row } => {
                if self.is_scroll_modal_blocked() {
                    self.maybe_flush_pending_update_popup();
                    return effects;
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
                } else if rect_contains(self.list_body_area, col, row) {
                    self.move_master_selection(step);
                }
            }
            // v0.13.0 actions
            Action::ToggleMonitorPresetMode => {
                if self.active_tab == TabId::Monitor {
                    self.monitor_preset_mode = !self.monitor_preset_mode;
                }
            }
            Action::MonitorPreset(preset) => {
                self.monitor_preset_mode = false;
                if self.active_tab == TabId::Monitor {
                    self.active_monitor_preset = preset;
                    match preset {
                        0 => {
                            self.monitor_subview = MonitorSubView::Overview;
                            self.monitor_app_groups_mode = false;
                            self.monitor_include_bg_services = true;
                            self.process_sort = ProcessSort::Cpu;
                        }
                        1 => {
                            self.monitor_subview = MonitorSubView::Overview;
                            self.monitor_app_groups_mode = false;
                            self.process_sort = ProcessSort::Cpu;
                        }
                        2 => {
                            self.monitor_subview = MonitorSubView::Overview;
                            self.monitor_app_groups_mode = false;
                            self.process_sort = ProcessSort::Memory;
                        }
                        3 => {
                            self.monitor_subview = MonitorSubView::Overview;
                            self.monitor_app_groups_mode = true;
                            self.monitor_include_bg_services = false;
                            effects.push(TuiEffect::DispatchCore(
                                CoreCommand::SampleAggregatedApps {
                                    include_background_services: false,
                                },
                            ));
                        }
                        4 => {
                            self.monitor_subview = MonitorSubView::Overview;
                            self.monitor_app_groups_mode = true;
                            self.monitor_include_bg_services = true;
                            effects.push(TuiEffect::DispatchCore(
                                CoreCommand::SampleAggregatedApps {
                                    include_background_services: true,
                                },
                            ));
                        }
                        5 => {
                            self.monitor_subview = MonitorSubView::Bandwidth;
                            effects.extend(self.effects_for_monitor_subview());
                        }
                        6 => {
                            self.monitor_subview = MonitorSubView::Sensors;
                            effects.extend(self.effects_for_monitor_subview());
                        }
                        7 => {
                            self.monitor_subview = MonitorSubView::Boot;
                            effects.extend(self.effects_for_monitor_subview());
                        }
                        8 => {
                            self.monitor_subview = MonitorSubView::NetworkIntel;
                            effects.extend(self.effects_for_monitor_subview());
                        }
                        9 => {
                            self.monitor_subview = MonitorSubView::TriggersLocks;
                            effects.extend(self.effects_for_monitor_subview());
                        }
                        _ => {}
                    }
                    self.mark_dirty_and_clamp_selections();
                    self.set_banner(
                        StatusLevel::Info,
                        tr_fmt(
                            self.language,
                            "monitor.preset_applied",
                            &[("preset", &preset.to_string())],
                        ),
                    );
                }
            }
            Action::OpenPortFilter => {
                self.search_active = true;
                if self.search_input.value().is_empty() {
                    self.search_input = tui_input::Input::from(":");
                }
            }
            Action::ToggleMonitorAppGroups => {
                if self.active_tab == TabId::Monitor {
                    self.monitor_app_groups_mode = !self.monitor_app_groups_mode;
                    if self.monitor_app_groups_mode {
                        effects.push(TuiEffect::DispatchCore(CoreCommand::SampleAggregatedApps {
                            include_background_services: self.monitor_include_bg_services,
                        }));
                    }
                    self.mark_dirty_and_clamp_selections();
                }
            }
            Action::ToggleMonitorBgServices => {
                if self.active_tab == TabId::Monitor {
                    self.monitor_include_bg_services = !self.monitor_include_bg_services;
                    effects.push(TuiEffect::DispatchCore(CoreCommand::SampleAggregatedApps {
                        include_background_services: self.monitor_include_bg_services,
                    }));
                }
            }
            Action::ExplainSelectedItem => {
                if let Some((kind, identifier)) = self.selected_explainer_target() {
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
            Action::PromptInspectFileLocks => {
                let default_path = self
                    .focused_clean_item()
                    .map(|i| i.path.display().to_string())
                    .unwrap_or_default();
                self.prompt_modal = Some(PromptModal::new(
                    tr(self.language, "locks.title"),
                    tr(self.language, "locks.path_placeholder"),
                    default_path,
                    false,
                    PromptAction::InspectFileLocksPath,
                ));
            }
            Action::InspectSelectedMonitorLocks => {
                let maybe_path = if self.monitor_app_groups_mode {
                    let apps = self.filtered_aggregated_apps();
                    apps.get(clamp_index(self.aggregated_apps_selected, apps.len()))
                        .map(|g| PathBuf::from(&g.display_name))
                } else {
                    let procs = self.filtered_top_processes();
                    procs
                        .get(clamp_index(self.monitor_selected, procs.len()))
                        .and_then(|p| {
                            if p.name.starts_with('/') {
                                Some(PathBuf::from(&p.name))
                            } else {
                                None
                            }
                        })
                };
                if let Some(target_path) = maybe_path.filter(|p| p.exists()) {
                    self.monitor_subview = MonitorSubView::TriggersLocks;
                    self.start_busy(BusyOp::FileLocks, None);
                    effects.push(TuiEffect::DispatchCore(CoreCommand::InspectFileLocks {
                        target_paths: vec![target_path],
                    }));
                } else {
                    let seed = self
                        .focused_clean_item()
                        .map(|i| i.path.display().to_string())
                        .unwrap_or_default();
                    self.prompt_modal = Some(PromptModal::new(
                        tr(self.language, "locks.title"),
                        tr(self.language, "locks.path_placeholder"),
                        seed,
                        false,
                        PromptAction::InspectFileLocksPath,
                    ));
                }
            }
            Action::SleepSelectedApp => {
                if self.active_tab == TabId::Monitor && self.monitor_app_groups_mode {
                    let apps = self.filtered_aggregated_apps();
                    if let Some(group) =
                        apps.get(clamp_index(self.aggregated_apps_selected, apps.len()))
                    {
                        let msg = tr_fmt(
                            self.language,
                            "sleep.confirm_sleep",
                            &[
                                ("name", &group.display_name),
                                ("count", &group.pids.len().to_string()),
                            ],
                        );
                        self.confirm_modal = Some(ConfirmModal {
                            title: tr(self.language, "sleep.title").to_string(),
                            message: msg,
                            action: ConfirmAction::SleepApp {
                                app_id: group.group_id.clone(),
                                display_name: group.display_name.clone(),
                                pids: group.pids.clone(),
                                unit_names: Vec::new(),
                            },
                        });
                    }
                } else if self.active_tab == TabId::Monitor {
                    let procs = self.filtered_top_processes();
                    if let Some(proc) = procs.get(clamp_index(self.monitor_selected, procs.len())) {
                        let msg = tr_fmt(
                            self.language,
                            "sleep.confirm_sleep",
                            &[("name", &proc.name), ("count", "1")],
                        );
                        self.confirm_modal = Some(ConfirmModal {
                            title: tr(self.language, "sleep.title").to_string(),
                            message: msg,
                            action: ConfirmAction::SleepApp {
                                app_id: proc.name.clone(),
                                display_name: proc.name.clone(),
                                pids: vec![proc.pid],
                                unit_names: Vec::new(),
                            },
                        });
                    }
                } else if matches!(self.active_tab, TabId::AppsUpgrades | TabId::SystemSettings)
                    && let Some(app) = self.selected_installed_app().cloned()
                {
                    let needle = app.name.to_ascii_lowercase();
                    let pids: Vec<u32> = self
                        .resources
                        .as_ref()
                        .map(|r| {
                            r.top_processes
                                .iter()
                                .filter(|p| p.name.to_ascii_lowercase().contains(&needle))
                                .map(|p| p.pid)
                                .collect()
                        })
                        .unwrap_or_default();
                    let count = pids.len().max(1);
                    let msg = tr_fmt(
                        self.language,
                        "sleep.confirm_sleep",
                        &[("name", &app.name), ("count", &count.to_string())],
                    );
                    self.confirm_modal = Some(ConfirmModal {
                        title: tr(self.language, "sleep.title").to_string(),
                        message: msg,
                        action: ConfirmAction::SleepApp {
                            app_id: app.identifier,
                            display_name: app.name,
                            pids,
                            unit_names: Vec::new(),
                        },
                    });
                }
            }
            Action::WakeSelectedApp => {
                if self.active_tab == TabId::Monitor
                    && self.monitor_subview == MonitorSubView::TriggersLocks
                {
                    if let Some(app_id) = self
                        .app_sleep_states
                        .get(clamp_index(
                            self.app_sleep_selected,
                            self.app_sleep_states.len(),
                        ))
                        .map(|s| s.app_id.clone())
                    {
                        self.start_busy(
                            BusyOp::AppSleep,
                            Some(tr(self.language, "sleep.wake_btn").to_string()),
                        );
                        effects.push(TuiEffect::DispatchCore(CoreCommand::WakeApp {
                            app_id,
                            dry_run: false,
                        }));
                    } else {
                        self.set_banner(StatusLevel::Info, tr(self.language, "sleep.empty"));
                    }
                } else if let Some(app_id) = self
                    .app_sleep_states
                    .iter()
                    .find(|s| s.state == "sleeping")
                    .or_else(|| self.app_sleep_states.first())
                    .map(|s| s.app_id.clone())
                {
                    self.start_busy(
                        BusyOp::AppSleep,
                        Some(tr(self.language, "sleep.wake_btn").to_string()),
                    );
                    effects.push(TuiEffect::DispatchCore(CoreCommand::WakeApp {
                        app_id,
                        dry_run: false,
                    }));
                } else {
                    self.set_banner(StatusLevel::Info, tr(self.language, "sleep.empty"));
                }
            }
            Action::RunProBalancePass { dry_run } => {
                self.start_busy(
                    BusyOp::ProBalance,
                    Some(tr(self.language, "probalance.run_pass_btn").to_string()),
                );
                effects.push(TuiEffect::DispatchCore(CoreCommand::RunProBalancePass {
                    dry_run,
                }));
            }
            Action::ToggleProBalance => {
                self.config.probalance_policy.enabled = !self.config.probalance_policy.enabled;
                self.config_dirty = true;
                effects.push(TuiEffect::DispatchCore(CoreCommand::SaveConfig(
                    self.config.clone(),
                )));
                if self.config.probalance_policy.enabled {
                    effects.push(TuiEffect::DispatchCore(CoreCommand::RunProBalancePass {
                        dry_run: false,
                    }));
                }
            }
            Action::CycleNetworkTimelineWindow => {
                self.network_timeline_hours = match self.network_timeline_hours {
                    24 => 24 * 7,
                    168 => 24 * 30,
                    _ => 24,
                };
                if self
                    .guard_scan_not_active(BusyOp::NetworkTimeline, Some("scan.network_timeline"))
                {
                    self.start_busy(BusyOp::NetworkTimeline, None);
                    effects.push(TuiEffect::DispatchCore(
                        CoreCommand::SampleNetworkTimeline {
                            since_hours: self.network_timeline_hours,
                            bucket_secs: if self.network_timeline_hours <= 24 {
                                300
                            } else {
                                3600
                            },
                            process_filter: None,
                            country_filter: None,
                        },
                    ));
                }
            }
            Action::ToggleNetworkSilentMode => {
                self.config.network_silent_mode = !self.config.network_silent_mode;
                self.config_dirty = true;
                effects.push(TuiEffect::DispatchCore(CoreCommand::SaveConfig(
                    self.config.clone(),
                )));
                effects.push(TuiEffect::DispatchCore(CoreCommand::SampleNetworkAnomalies));
            }
            Action::PromptExportNetworkPcap => {
                let default_out = self
                    .disk_root
                    .join("broomie-capture.pcap")
                    .display()
                    .to_string();
                self.prompt_modal = Some(PromptModal::new(
                    tr(self.language, "pcap.export_btn"),
                    tr(self.language, "pcap.title"),
                    default_out,
                    false,
                    PromptAction::ExportNetworkPcapPath,
                ));
            }
            Action::PromptInspectNetworkPcap => {
                let default_in = self
                    .last_pcap_export
                    .as_ref()
                    .map(|p| p.0.display().to_string())
                    .unwrap_or_else(|| {
                        self.disk_root
                            .join("broomie-capture.pcap")
                            .display()
                            .to_string()
                    });
                self.prompt_modal = Some(PromptModal::new(
                    tr(self.language, "pcap.inspect_btn"),
                    tr(self.language, "pcap.title"),
                    default_in,
                    false,
                    PromptAction::InspectNetworkPcapPath,
                ));
            }
            Action::SampleNetworkIntel => {
                if self
                    .guard_scan_not_active(BusyOp::NetworkTimeline, Some("scan.network_timeline"))
                {
                    self.start_busy(BusyOp::NetworkTimeline, None);
                    effects.push(TuiEffect::DispatchCore(
                        CoreCommand::SampleNetworkTimeline {
                            since_hours: self.network_timeline_hours,
                            bucket_secs: if self.network_timeline_hours <= 24 {
                                300
                            } else {
                                3600
                            },
                            process_filter: None,
                            country_filter: None,
                        },
                    ));
                    if !self
                        .is_scan_active(BusyOp::NetworkAnomalies, Some("scan.network_anomalies"))
                    {
                        effects.push(TuiEffect::DispatchCore(CoreCommand::SampleNetworkAnomalies));
                    }
                }
            }
            Action::EvaluateTriggersNow => {
                self.start_busy(BusyOp::TriggersEvaluate, None);
                effects.push(TuiEffect::DispatchCore(CoreCommand::ListTriggerRules));
                effects.push(TuiEffect::DispatchCore(CoreCommand::EvaluateTriggersNow));
            }
            Action::PromptAddTriggerRule => {
                self.prompt_modal = Some(PromptModal::new(
                    tr(self.language, "triggers.add_btn"),
                    "name|metric|comparator|threshold|action (e.g. High CPU|cpu_percent|gt|90|os_notification)",
                    "High CPU|cpu_percent|gt|90|os_notification",
                    false,
                    PromptAction::AddTriggerRuleSpec,
                ));
            }
            Action::DeleteSelectedTriggerRule => {
                if let Some(rule) = self.trigger_rules.get(clamp_index(
                    self.trigger_rule_selected,
                    self.trigger_rules.len(),
                )) {
                    let id = rule.id.clone();
                    self.start_busy(BusyOp::TriggerRules, None);
                    effects.push(TuiEffect::DispatchCore(CoreCommand::DeleteTriggerRule {
                        id,
                    }));
                } else {
                    self.set_banner(StatusLevel::Info, tr(self.language, "triggers.empty"));
                }
            }
            Action::OpenCleanerUndo => {
                self.active_tab = TabId::Recovery;
                self.recovery_subview = RecoverySubView::TrashUndo;
                if self.guard_scan_not_active(BusyOp::RecoveryTrash, Some("scan.recovery_trash")) {
                    self.start_busy(BusyOp::RecoveryTrash, None);
                    effects.push(TuiEffect::DispatchCore(CoreCommand::ScanTrashAndAuditUndo));
                }
            }
            Action::PromptEmitCleanupScript => {
                let default_path = self
                    .disk_root
                    .join("broomie-cleanup.sh")
                    .display()
                    .to_string();
                self.prompt_modal = Some(PromptModal::new(
                    tr(self.language, "cleaner.emit_script_btn"),
                    tr(self.language, "cleaner.emit_script_btn"),
                    default_path,
                    false,
                    PromptAction::EmitCleanupScriptPath,
                ));
            }
            Action::PromptImportWinapp2Ini => {
                self.prompt_modal = Some(PromptModal::new(
                    tr(self.language, "winapp2.title"),
                    tr(self.language, "winapp2.import_btn"),
                    "",
                    false,
                    PromptAction::ImportWinapp2Path,
                ));
            }
            Action::PromptWipeFreeSpace => {
                self.prompt_modal = Some(PromptModal::new(
                    tr(self.language, "cleaner.wipe_free_title"),
                    tr(self.language, "cleaner.wipe_free_ssd_warning"),
                    self.disk_root.display().to_string(),
                    false,
                    PromptAction::WipeFreeSpaceDirPath,
                ));
            }
            Action::ScanPupThreats => {
                if self.guard_scan_not_active(BusyOp::PupScan, Some("scan.pup_threats")) {
                    self.start_busy(BusyOp::PupScan, None);
                    effects.push(TuiEffect::DispatchCore(CoreCommand::ScanPupThreats {
                        custom_roots: Vec::new(),
                    }));
                }
            }
            Action::BatchQueueAddFocused => {
                if let Some(app) = self.selected_installed_app().cloned() {
                    if !self
                        .batch_uninstall_queue
                        .iter()
                        .any(|item| item.app.identifier == app.identifier)
                    {
                        self.batch_uninstall_queue.push(
                            broomie_core::analyzer::BatchUninstallItem {
                                app,
                                silent_plan: None,
                                uninstall_program: None,
                                uninstall_args: Vec::new(),
                                include_remnants: true,
                                keep_personal_data: self.uninstall_keep_data,
                            },
                        );
                    }
                } else {
                    self.set_banner(StatusLevel::Info, tr(self.language, "tools.apps_empty"));
                }
            }
            Action::RunBatchUninstallQueue { dry_run } => {
                if self.batch_uninstall_queue.is_empty() {
                    self.set_banner(StatusLevel::Info, tr(self.language, "tools.apps_empty"));
                } else if dry_run {
                    self.start_busy(
                        BusyOp::BatchUninstall,
                        Some(tr(self.language, "uninstaller.batch_dry_run_btn").to_string()),
                    );
                    effects.push(TuiEffect::DispatchCore(
                        CoreCommand::RunBatchSilentUninstall {
                            items: self.batch_uninstall_queue.clone(),
                            dry_run: true,
                        },
                    ));
                } else {
                    self.confirm_modal = Some(ConfirmModal {
                        title: tr(self.language, "uninstaller.batch_title").to_string(),
                        message: tr(self.language, "uninstaller.batch_sequential_note").to_string(),
                        action: ConfirmAction::RunBatchSilentUninstall {
                            items: self.batch_uninstall_queue.clone(),
                            dry_run: false,
                        },
                    });
                }
            }
            Action::ClearBatchUninstallQueue => {
                self.batch_uninstall_queue.clear();
                self.last_batch_uninstall = None;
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
            Action::OpenQuarantineVault => {
                self.active_tab = TabId::Recovery;
                self.recovery_subview = RecoverySubView::Quarantine;
                effects.extend(self.effects_for_recovery_subview());
            }
            Action::PromptQuarantineFile => {
                let seed = self
                    .focused_clean_item()
                    .map(|i| i.path.display().to_string())
                    .unwrap_or_default();
                self.prompt_modal = Some(PromptModal::new(
                    tr(self.language, "quarantine.quarantine_btn"),
                    tr(self.language, "quarantine.subtitle"),
                    seed,
                    false,
                    PromptAction::QuarantineFilePath,
                ));
            }
            Action::QuarantinePurgeSelected => {
                self.request_purge_quarantined_file();
            }
            Action::ScanFilenameSanitize => {
                if self
                    .guard_scan_not_active(BusyOp::FilenameSanitize, Some("scan.filename_sanitize"))
                {
                    self.start_busy(BusyOp::FilenameSanitize, None);
                    effects.push(TuiEffect::DispatchCore(CoreCommand::ScanFilenameSanitize {
                        root: self.disk_root.clone(),
                    }));
                }
            }
            Action::ScanCorruptedVideosAndElf => {
                if self
                    .guard_scan_not_active(BusyOp::MediaElfHygiene, Some("scan.media_elf_hygiene"))
                {
                    self.start_busy(BusyOp::MediaElfHygiene, None);
                    effects.push(TuiEffect::DispatchCore(
                        CoreCommand::ScanCorruptedVideosAndElf {
                            root: self.disk_root.clone(),
                            min_elf_bytes: 5 * 1024 * 1024,
                        },
                    ));
                }
            }
            Action::RecoveryPromptUnlockVolume => {
                let source_path = self.active_recovery_source_path().unwrap_or_default();
                self.prompt_modal = Some(PromptModal::new(
                    tr(self.language, "unlock.title"),
                    tr(self.language, "unlock.passphrase_label"),
                    "",
                    true,
                    PromptAction::RecoveryUnlockPassphrase {
                        source_path,
                        partition_offset: 0,
                        partition_length: None,
                    },
                ));
            }
            Action::RecoveryCloseUnlockedVolume => {
                if let Some(session_id) = self.unlocked_volume_session_id.take() {
                    self.unlocked_volume_info = None;
                    effects.push(TuiEffect::DispatchCore(CoreCommand::CloseUnlockedVolume {
                        session_id,
                    }));
                }
            }
            Action::RecoveryToggleDdrescueDomainMap => {
                self.ddrescue_use_domain_map = !self.ddrescue_use_domain_map;
                if self.ddrescue_use_domain_map
                    && let Some(source_path) = self.active_recovery_source_path()
                {
                    let output_mapfile_path = self
                        .ddrescue_domain_mapfile_path
                        .clone()
                        .unwrap_or_else(|| self.recovery_export_dest.join("domain.mapfile"));
                    self.start_busy(
                        BusyOp::RecoveryDdrescueDomainMap,
                        Some(tr(self.language, "ddrescue.domain_map_toggle").to_string()),
                    );
                    effects.push(TuiEffect::DispatchCore(
                        CoreCommand::GenerateDdrescueDomainMapfile {
                            source_path,
                            output_mapfile_path,
                            rescue_allocated_only: self.ddrescue_allocated_only,
                            unlocked_session_id: self.unlocked_volume_session_id.clone(),
                        },
                    ));
                } else {
                    self.set_banner(
                        StatusLevel::Info,
                        tr(self.language, "ddrescue.domain_map_toggle"),
                    );
                }
            }
            Action::RecoveryPromptDdrescueFillMode => {
                let image_path = self
                    .ddrescue_summary
                    .as_ref()
                    .map(|s| s.image_path.clone())
                    .unwrap_or_else(|| self.recovery_export_dest.join("rescue.img"));
                let mapfile_path = self
                    .ddrescue_summary
                    .as_ref()
                    .map(|s| s.mapfile_path.clone())
                    .unwrap_or_else(|| self.recovery_export_dest.join("rescue.mapfile"));
                self.prompt_modal = Some(PromptModal::new(
                    tr(self.language, "ddrescue.fill_mode_btn"),
                    tr(self.language, "ddrescue.fill_mode_label"),
                    self.ddrescue_fill_marker.clone(),
                    false,
                    PromptAction::RecoveryDdrescueFillMarker {
                        image_path,
                        mapfile_path,
                    },
                ));
            }
            Action::RecoveryAnalyzeBadSectorImpact => {
                let mapfile_path = self
                    .ddrescue_summary
                    .as_ref()
                    .map(|s| s.mapfile_path.clone())
                    .or_else(|| self.ddrescue_domain_mapfile_path.clone());
                if let (Some(mapfile_path), Some(session_id)) =
                    (mapfile_path, self.recovery_scan_session_id.clone())
                {
                    self.start_busy(
                        BusyOp::RecoveryBadSectorImpact,
                        Some(tr(self.language, "ddrescue.corruption_impact_btn").to_string()),
                    );
                    effects.push(TuiEffect::DispatchCore(
                        CoreCommand::AnalyzeDdrescueBadSectorImpact {
                            mapfile_path,
                            session_id,
                        },
                    ));
                } else {
                    self.set_banner(
                        StatusLevel::Info,
                        tr(self.language, "ddrescue.corruption_impact_btn"),
                    );
                }
            }
            Action::RecoveryCycleMp4Strategy => {
                self.mp4_mdat_strategy = match self.mp4_mdat_strategy {
                    MdatStrategy::StrictSequential => MdatStrategy::InterleavedAvScan,
                    MdatStrategy::InterleavedAvScan => MdatStrategy::MdatHeaderlessRecovery,
                    MdatStrategy::MdatHeaderlessRecovery => MdatStrategy::StrictSequential,
                };
                let label = match self.mp4_mdat_strategy {
                    MdatStrategy::StrictSequential => tr(self.language, "untrunc.strategy_strict"),
                    MdatStrategy::InterleavedAvScan => {
                        tr(self.language, "untrunc.strategy_interleaved")
                    }
                    MdatStrategy::MdatHeaderlessRecovery => {
                        tr(self.language, "untrunc.strategy_headerless")
                    }
                };
                self.set_banner(
                    StatusLevel::Info,
                    format!("{}: {label}", tr(self.language, "untrunc.strategy_label")),
                );
            }
            Action::RecoveryRepairMp4Streaming => {
                let broken_path = self
                    .recovery_candidates
                    .iter()
                    .find(|c| {
                        c.extension.eq_ignore_ascii_case("mp4")
                            || c.extension.eq_ignore_ascii_case("mov")
                    })
                    .and_then(|c| c.original_name.as_deref())
                    .map(|name| self.recovery_export_dest.join(name))
                    .unwrap_or_else(|| self.recovery_export_dest.join("broken.mp4"));
                let reference_path = broken_path.with_file_name("reference.mp4");
                let output_path = broken_path.with_file_name("repaired_streaming.mp4");
                if self.mp4_repair_dry_run {
                    self.start_busy(
                        BusyOp::Mp4Repair,
                        Some(tr(self.language, "untrunc.repair_btn").to_string()),
                    );
                    effects.push(TuiEffect::DispatchCore(CoreCommand::RepairMp4Streaming {
                        broken_path,
                        reference_path,
                        output_path,
                        strategy: self.mp4_mdat_strategy,
                        dry_run: true,
                    }));
                } else {
                    let message = format!(
                        "{}: {}\n{}: {}\n-> {}",
                        tr(self.language, "recovery.mp4_repair.broken"),
                        broken_path.display(),
                        tr(self.language, "recovery.mp4_repair.reference"),
                        reference_path.display(),
                        output_path.display()
                    );
                    self.confirm_modal = Some(ConfirmModal {
                        title: tr(self.language, "untrunc.repair_btn").to_string(),
                        message,
                        action: ConfirmAction::RepairMp4Streaming {
                            broken_path,
                            reference_path,
                            output_path,
                            strategy: self.mp4_mdat_strategy,
                            dry_run: false,
                        },
                    });
                }
            }
            Action::RecoveryBuildMacbTimeline => {
                if let Some(session_id) = self.recovery_scan_session_id.clone() {
                    self.start_busy(
                        BusyOp::RecoveryMacbTimeline,
                        Some(tr(self.language, "forensics.macb_title").to_string()),
                    );
                    effects.push(TuiEffect::DispatchCore(
                        CoreCommand::BuildRecoveryMacbTimeline {
                            session_id,
                            cluster_window_secs: 60,
                        },
                    ));
                } else {
                    self.set_banner(StatusLevel::Info, tr(self.language, "forensics.macb_empty"));
                }
            }
            Action::RecoveryPromptKeywordSearch => {
                self.prompt_modal = Some(PromptModal::new(
                    tr(self.language, "forensics.keyword_title"),
                    tr(self.language, "forensics.keyword_input"),
                    "",
                    false,
                    PromptAction::RecoveryKeywordSearchSpec,
                ));
            }
            Action::RecoveryToggleNsrlFilter => {
                self.nsrl_skip_known_good = !self.nsrl_skip_known_good;
                self.set_banner(StatusLevel::Info, tr(self.language, "nsrl.skip_toggle"));
            }
            Action::RecoveryDiffSnapper => {
                let seed = format!(
                    "{}|{}|{}",
                    self.snapper_config_name, self.snapper_pre_id, self.snapper_post_id
                );
                self.prompt_modal = Some(PromptModal::new(
                    tr(self.language, "snapper.title"),
                    tr(self.language, "snapper.diff_btn"),
                    seed,
                    false,
                    PromptAction::RecoverySnapperDiffSpec,
                ));
            }
            Action::RecoveryRollbackSnapper => {
                let config_name = self.snapper_config_name.clone();
                let snapshot_id = self.snapper_pre_id;
                let msg = tr_fmt(
                    self.language,
                    "snapper.rollback_confirm",
                    &[("config", &config_name), ("id", &snapshot_id.to_string())],
                );
                self.confirm_modal = Some(ConfirmModal {
                    title: tr(self.language, "snapper.rollback_btn").to_string(),
                    message: msg,
                    action: ConfirmAction::RollbackSnapperSnapshot {
                        config_name,
                        snapshot_id,
                        dry_run: self.recovery_dry_run,
                    },
                });
            }
            Action::RecoveryReloadCarvingRules => {
                self.start_busy(
                    BusyOp::RecoveryCarvingRules,
                    Some(tr(self.language, "carver_rules.reload_btn").to_string()),
                );
                effects.push(TuiEffect::DispatchCore(
                    CoreCommand::ReloadExternalCarvingRules { user_path: None },
                ));
            }
            Action::RecoveryPromptAcrStitch => {
                let seed = self
                    .active_recovery_source_path()
                    .unwrap_or_else(|| self.recovery_export_dest.clone())
                    .display()
                    .to_string();
                self.prompt_modal = Some(PromptModal::new(
                    tr(self.language, "acr.title"),
                    tr(self.language, "acr.stitch_btn"),
                    seed,
                    false,
                    PromptAction::RecoveryAcrStitchDir,
                ));
            }
            Action::RecoveryPromptVirtualRaid => {
                self.prompt_modal = Some(PromptModal::new(
                    tr(self.language, "raid.title"),
                    tr(self.language, "raid.members"),
                    "",
                    false,
                    PromptAction::RecoveryVirtualRaidSpec,
                ));
            }
            Action::RecoveryPromptEvacuationPlan => {
                let seed = self
                    .active_recovery_source_path()
                    .map(|p| p.display().to_string())
                    .unwrap_or_else(|| self.disk_root.display().to_string());
                self.prompt_modal = Some(PromptModal::new(
                    tr(self.language, "evac.wizard_title"),
                    tr(self.language, "evac.dest_label"),
                    seed,
                    false,
                    PromptAction::RecoveryEvacuateMount,
                ));
            }
            Action::RecoveryExecuteEvacuation => {
                if let Some(plan) = self.evacuation_plan.clone() {
                    let dest_dir = plan
                        .dest_dir
                        .clone()
                        .unwrap_or_else(|| self.recovery_export_dest.join("evacuation"));
                    let bytes_lbl = format_bytes(plan.total_bytes);
                    let dest_lbl = dest_dir.display().to_string();
                    let msg = tr_fmt(
                        self.language,
                        "evac.confirm",
                        &[
                            ("count", &plan.items.len().to_string()),
                            ("bytes", &bytes_lbl),
                            ("dest", &dest_lbl),
                        ],
                    );
                    self.confirm_modal = Some(ConfirmModal {
                        title: tr(self.language, "evac.run_btn").to_string(),
                        message: msg,
                        action: ConfirmAction::ExecuteEmergencyEvacuation {
                            plan: Box::new(plan),
                            dest_dir,
                            allow_unknown_destination: false,
                            include_disk_image_fallback: false,
                            dry_run: self.recovery_dry_run,
                        },
                    });
                } else {
                    effects.extend(self.apply_action(Action::RecoveryPromptEvacuationPlan));
                }
            }
            Action::ProbeSmartStoryAndBenchmark => {
                if self.guard_scan_not_active(BusyOp::SmartStoryBenchmark, Some("scan.smart_story"))
                {
                    let device_id = self
                        .predictive_smart_reports
                        .first()
                        .map(|r| r.device_id.clone());
                    self.start_busy(
                        BusyOp::SmartStoryBenchmark,
                        Some(tr(self.language, "smart_story.title").to_string()),
                    );
                    effects.push(TuiEffect::DispatchCore(
                        CoreCommand::ProbeSmartStoryAndBenchmark {
                            device_id,
                            run_benchmark: false,
                            benchmark_dir: None,
                        },
                    ));
                }
            }
            Action::PromptExportRmaBundle => {
                let seed = self
                    .recovery_export_dest
                    .join("rma_bundle.zip")
                    .display()
                    .to_string();
                self.prompt_modal = Some(PromptModal::new(
                    tr(self.language, "rma.export_btn"),
                    tr(self.language, "smart_story.title"),
                    seed,
                    false,
                    PromptAction::MonitorRmaBundlePath,
                ));
            }
            Action::PromptEcmpTraceroute => {
                self.prompt_modal = Some(PromptModal::new(
                    tr(self.language, "ecmp.title"),
                    tr(self.language, "ecmp.target"),
                    "1.1.1.1",
                    false,
                    PromptAction::MonitorEcmpTarget,
                ));
            }
            Action::PreviewPrometheusMetrics => {
                if self.guard_scan_not_active(BusyOp::PrometheusMetrics, None) {
                    self.start_busy(
                        BusyOp::PrometheusMetrics,
                        Some(tr(self.language, "prometheus.title").to_string()),
                    );
                    effects.push(TuiEffect::DispatchCore(
                        CoreCommand::RenderPrometheusMetrics,
                    ));
                }
            }
            Action::PromptRemoteUpgrade => {
                self.prompt_modal = Some(PromptModal::new(
                    tr(self.language, "homelab.remote_upgrade_title"),
                    tr(self.language, "homelab.remote_hosts_placeholder"),
                    "",
                    false,
                    PromptAction::MonitorRemoteUpgradeHosts,
                ));
            }
            Action::ApplyRemoteUpgrade { dry_run } => {
                if let Some(plan) = &self.remote_upgrade_plan {
                    let hosts: Vec<String> =
                        plan.hosts.iter().map(|h| h.host_spec.clone()).collect();
                    let msg = format!(
                        "{}: {}",
                        tr(self.language, "homelab.remote_upgrade_apply"),
                        hosts.join(", ")
                    );
                    self.confirm_modal = Some(ConfirmModal {
                        title: tr(self.language, "homelab.remote_upgrade_title").to_string(),
                        message: msg,
                        action: ConfirmAction::ApplyRemoteUpgrade {
                            hosts,
                            pre_hook: plan.pre_hook.clone(),
                            post_hook: plan.post_hook.clone(),
                            dry_run,
                        },
                    });
                } else {
                    effects.extend(self.apply_action(Action::PromptRemoteUpgrade));
                }
            }
            Action::PromptRemoteDiskSsh => {
                self.prompt_modal = Some(PromptModal::new(
                    tr(self.language, "homelab.ssh_analyze_title"),
                    tr(self.language, "homelab.ssh_uri_placeholder"),
                    "",
                    false,
                    PromptAction::DiskRemoteSshUri,
                ));
            }
            Action::StabilizeMacosSigning => {
                if matches!(self.profile.os, OsKind::MacOs { .. }) && !self.signing_stabilizing {
                    self.signing_stabilizing = true;
                    self.set_banner(
                        StatusLevel::Info,
                        tr(self.language, "permissions.signing_stabilizing"),
                    );
                    effects.push(TuiEffect::StabilizeMacosSigning);
                }
            }
            Action::BlockerQuitAndClean => {
                if let Some(modal) = self.running_apps_modal.take() {
                    let targets: Vec<QuitProcessTarget> = modal
                        .report
                        .groups
                        .iter()
                        .filter(|g| {
                            g.terminable && g.kind != BlockingProcessKind::ProtectedAncestor
                        })
                        .flat_map(|g| {
                            g.processes.iter().map(|p| QuitProcessTarget {
                                pid: p.pid,
                                name: p.name.clone(),
                                start_time_secs: p.start_time_secs,
                            })
                        })
                        .collect();
                    if targets.is_empty() {
                        let cmd = CoreCommand::CleanItems {
                            items: modal.pending_items,
                            mode: modal.mode,
                            allow_active: false,
                        };
                        let label = tr(self.language, "status.cleaning").to_string();
                        self.start_busy(BusyOp::Clean, Some(label));
                        effects.push(TuiEffect::DispatchCore(cmd));
                    } else {
                        let cmd = CoreCommand::CleanItems {
                            items: modal.pending_items,
                            mode: modal.mode,
                            allow_active: false,
                        };
                        self.pending_locksmith_command = Some(cmd);
                        self.locksmith_retry_in_progress = true;
                        self.start_busy(
                            BusyOp::Clean,
                            Some(tr(self.language, "status.cleaning").to_string()),
                        );
                        effects.push(TuiEffect::DispatchCore(
                            CoreCommand::QuitBlockingProcesses {
                                targets,
                                force: false,
                            },
                        ));
                    }
                }
            }
            Action::BlockerSkipRunning => {
                if let Some(modal) = self.running_apps_modal.take() {
                    let blocked: BTreeSet<&str> = modal
                        .report
                        .affected_item_ids
                        .iter()
                        .map(String::as_str)
                        .collect();
                    let remaining: Vec<CleanItem> = modal
                        .pending_items
                        .into_iter()
                        .filter(|item| !blocked.contains(item.id.as_str()))
                        .collect();
                    if remaining.is_empty() {
                        self.set_banner(
                            StatusLevel::Info,
                            tr(self.language, "status.nothing_selected"),
                        );
                    } else {
                        self.start_busy(
                            BusyOp::Clean,
                            Some(tr(self.language, "status.cleaning").to_string()),
                        );
                        effects.push(TuiEffect::DispatchCore(CoreCommand::CleanItems {
                            items: remaining,
                            mode: modal.mode,
                            allow_active: false,
                        }));
                    }
                }
            }
            Action::BlockerForceClean => {
                if let Some(modal) = self.running_apps_modal.take() {
                    self.start_busy(
                        BusyOp::Clean,
                        Some(tr(self.language, "status.cleaning").to_string()),
                    );
                    effects.push(TuiEffect::DispatchCore(CoreCommand::CleanItems {
                        items: modal.pending_items,
                        mode: modal.mode,
                        allow_active: true,
                    }));
                }
            }
            Action::QuickUndoLastTrash => {
                if let Some(banner) = self.active_undo_banner.take() {
                    if !banner.item_ids.is_empty() {
                        self.pending_quick_undo = false;
                        self.pending_quick_undo_restore_ids = None;
                        let label = tr(self.language, "recovery.status.restored").to_string();
                        self.start_busy(BusyOp::RecoveryExport, Some(label));
                        effects.push(TuiEffect::DispatchCore(CoreCommand::RestoreTrashItems {
                            item_ids: banner.item_ids,
                            dest_dir: None,
                            conflict_policy: ConflictPolicy::Rename,
                            dry_run: false,
                        }));
                    } else {
                        self.active_undo_banner = Some(banner);
                        self.pending_quick_undo = true;
                        let label = tr(self.language, "recovery.status.restored").to_string();
                        self.set_banner(StatusLevel::Info, label);
                        if !self.is_scan_active(BusyOp::RecoveryTrash, Some("scan.recovery_trash"))
                        {
                            self.trash_reload_needed = false;
                            let scan_label = tr(self.language, "status.scanning").to_string();
                            self.start_busy(BusyOp::RecoveryTrash, Some(scan_label));
                            effects
                                .push(TuiEffect::DispatchCore(CoreCommand::ScanTrashAndAuditUndo));
                        }
                    }
                }
            }
            Action::CycleMountedVolume => {
                if self.is_scan_active(BusyOp::DiskTree, Some("scan.disk_tree")) {
                    let lbl = BusyOp::DiskTree.display_title(self.language);
                    self.set_banner_only(
                        StatusLevel::Info,
                        tr_fmt(self.language, "tasks.already_running", &[("label", &lbl)]),
                    );
                    return effects;
                }
                if self.mounted_volumes.is_empty() {
                    self.mounted_volumes = list_mounted_volumes();
                }
                let vols = self.filtered_mounted_volumes();
                if !vols.is_empty() {
                    let next_idx = (self.disk_volume_idx + 1) % vols.len();
                    let new_root = vols[next_idx].mount_point.clone();
                    self.disk_volume_idx = next_idx;
                    self.disk_root = new_root.clone();
                    self.disk_breadcrumb.clear();
                    self.disk_selected = 0;
                    self.disk_rescan_needed = true;
                    let label = tr(self.language, "status.scanning").to_string();
                    self.start_busy(BusyOp::DiskTree, Some(label));
                    let scanned_bytes = self.disk_tree.as_ref().map_or(0, |n| n.size_bytes);
                    let cloud_apparent_bytes = self
                        .cloud_storage
                        .as_ref()
                        .map_or(0, |c| c.total_hydrated_bytes);
                    effects.push(TuiEffect::DispatchCore(CoreCommand::ScanDisk {
                        root: new_root.clone(),
                        max_depth: Some(3),
                    }));
                    effects.push(TuiEffect::DispatchCore(
                        CoreCommand::InspectVolumeSpaceBreakdown {
                            root: new_root,
                            scanned_bytes,
                            cloud_apparent_bytes,
                        },
                    ));
                }
            }
            Action::ToggleDiskReadonlyMounts => {
                if self.is_power_mode() {
                    self.disk_include_readonly_mounts = !self.disk_include_readonly_mounts;
                    if self.mounted_volumes.is_empty() {
                        self.mounted_volumes = list_mounted_volumes();
                    }
                    let vols = self.filtered_mounted_volumes();
                    self.disk_volume_idx = clamp_index(self.disk_volume_idx, vols.len());
                    self.mark_dirty_and_clamp_selections();
                }
            }
            Action::OpenPermissionsFromDisk => {
                if !self.is_power_mode() {
                    effects.extend(self.apply_ui_mode_change(UiMode::Power, Some("Permissions")));
                }
                effects.extend(
                    self.apply_action(Action::SelectToolsSubView(ToolsSubView::Permissions)),
                );
            }
            Action::RunCustomDiskHook => {
                if self.is_power_mode() {
                    if let Some(hook) = self.config.custom_disk_hooks.first().cloned() {
                        let target_path = self
                            .current_disk_node()
                            .map(|n| n.path.clone())
                            .unwrap_or_else(|| self.disk_root.clone());
                        effects.push(TuiEffect::DispatchCore(CoreCommand::RunCustomDiskHook {
                            hook_id: hook.id,
                            command_template: hook.command_template,
                            target_path,
                        }));
                    } else {
                        self.set_banner(
                            StatusLevel::Info,
                            tr(self.language, "tui.disk.hooks_empty_hint"),
                        );
                    }
                }
            }
            Action::InspectBtrfsCompsize => {
                if self.is_power_mode() {
                    let path = self
                        .current_disk_node()
                        .map(|n| n.path.clone())
                        .unwrap_or_else(|| self.disk_root.clone());
                    effects.push(TuiEffect::DispatchCore(CoreCommand::InspectBtrfsCompsize {
                        path,
                    }));
                }
            }
            Action::ExportDiskSnapshotNcdu2 => {
                if self.is_power_mode() {
                    let root = self.disk_root.clone();
                    let stamp = Utc::now().format("%Y%m%d-%H%M%S");
                    let out_path = self
                        .paths
                        .data_dir
                        .join(format!("broomie-disk-{stamp}.ncdu2.zst"));
                    self.start_busy(
                        BusyOp::DiskSnapshotSave,
                        Some(tr(self.language, "snapshot.export_ncdu").to_string()),
                    );
                    effects.push(TuiEffect::DispatchCore(
                        CoreCommand::ExportDiskSnapshotNcdu2 { root, out_path },
                    ));
                }
            }
            Action::SelectAllMediaNonKeep => {
                if let Some(report) = &self.media_duplicates {
                    let mut added = 0usize;
                    for group in &report.groups {
                        let has_recommended_keep =
                            group.items.iter().any(|it| it.is_recommended_keep);
                        for (idx, item) in group.items.iter().enumerate() {
                            let is_keep = if has_recommended_keep {
                                item.is_recommended_keep
                            } else {
                                idx == 0
                            };
                            if !is_keep && self.media_selected.insert(item.path.clone()) {
                                added += 1;
                            }
                        }
                    }
                    let msg = format!(
                        "{}: {added}",
                        tr(self.language, "tui.media.select_non_keep")
                    );
                    self.set_banner(StatusLevel::Success, msg);
                } else {
                    self.set_banner(
                        StatusLevel::Info,
                        tr(self.language, "disk.media_dupes_empty"),
                    );
                }
            }
            Action::OptimizeGitRepos => {
                if let Some(report) = &self.git_hygiene {
                    let rows = self.git_hygiene_rows();
                    let mut seen = BTreeSet::new();
                    let mut targets = Vec::new();
                    let focused = rows
                        .get(clamp_index(self.git_hygiene_selected, rows.len()))
                        .copied()
                        .and_then(|r| match r {
                            GitHygieneRow::Worktree(idx) => {
                                report.worktrees.get(idx).map(|w| w.repo_root.clone())
                            }
                            GitHygieneRow::Repo(idx) => {
                                report.repos.get(idx).map(|repo| repo.repo_root.clone())
                            }
                        });
                    if let Some(root) = focused
                        && seen.insert(root.clone())
                    {
                        targets.push(GitRepoOptimizeRequest {
                            repo_root: root,
                            preset: GitRepoOptimizePreset::default(),
                        });
                    } else {
                        for repo in &report.repos {
                            if seen.insert(repo.repo_root.clone()) {
                                targets.push(GitRepoOptimizeRequest {
                                    repo_root: repo.repo_root.clone(),
                                    preset: GitRepoOptimizePreset::default(),
                                });
                            }
                        }
                    }
                    if targets.is_empty() {
                        self.set_banner(StatusLevel::Info, tr(self.language, "git_hygiene.empty"));
                    } else {
                        let msg = format!(
                            "{} ({})",
                            tr(self.language, "git_hygiene.repo.optimize_selected_btn"),
                            targets.len()
                        );
                        self.confirm_modal = Some(ConfirmModal {
                            title: tr(self.language, "git_hygiene.repo.confirm_title").to_string(),
                            message: msg,
                            action: ConfirmAction::OptimizeGitRepos { targets },
                        });
                    }
                } else {
                    self.set_banner(StatusLevel::Info, tr(self.language, "git_hygiene.empty"));
                }
            }
            Action::CompactWslVhdx => {
                let rows = self.dev_infra_rows();
                let distros: Vec<String> = match (
                    &self.dev_infra,
                    rows.get(clamp_index(self.dev_infra_selected, rows.len()))
                        .copied(),
                ) {
                    (Some(inv), Some(DevInfraRow::VmDisk(idx))) => inv
                        .vm_disks
                        .disks
                        .get(idx)
                        .filter(|d| d.runtime == VmDiskRuntime::Wsl2)
                        .map(|d| vec![d.label.clone()])
                        .unwrap_or_default(),
                    _ => Vec::new(),
                };
                self.confirm_modal = Some(ConfirmModal {
                    title: tr(self.language, "wsl_compact.confirm_title").to_string(),
                    message: tr(self.language, "wsl_compact.confirm_msg").to_string(),
                    action: ConfirmAction::CompactWslVhdx { distros },
                });
            }
            Action::ApplyFilenameSanitize => {
                if let Some(report) = self.filename_sanitize_report.clone() {
                    if report.candidates.is_empty() {
                        self.set_banner(
                            StatusLevel::Info,
                            tr(self.language, "hygiene.sanitizer_empty"),
                        );
                    } else {
                        let msg = format!(
                            "{}: {}",
                            tr(self.language, "hygiene.sanitizer_apply_btn"),
                            tr_fmt(
                                self.language,
                                "hygiene.sanitizer_candidates",
                                &[("count", &report.candidates.len().to_string())],
                            )
                        );
                        self.confirm_modal = Some(ConfirmModal {
                            title: tr(self.language, "tui.privacy.sanitize_confirm_title")
                                .to_string(),
                            message: msg,
                            action: ConfirmAction::ApplyFilenameSanitize {
                                report: Box::new(report),
                            },
                        });
                    }
                } else {
                    self.set_banner(
                        StatusLevel::Info,
                        tr(self.language, "hygiene.sanitizer_empty"),
                    );
                }
            }
            Action::AuditSecretHygieneAdvanced => {
                self.active_tab = TabId::SystemSettings;
                self.tools_subview = ToolsSubView::Secrets;
                self.last_system_subview = ToolsSubView::Secrets;
                if self.guard_scan_not_active(BusyOp::SecretHygiene, Some("scan.secret_hygiene")) {
                    self.start_busy(
                        BusyOp::SecretHygiene,
                        Some(tr(self.language, "status.scanning").to_string()),
                    );
                    effects.push(TuiEffect::DispatchCore(
                        CoreCommand::AuditSecretHygieneAdvanced {
                            max_files: 500,
                            cel_filter: None,
                            verify_live: false,
                        },
                    ));
                }
            }
            Action::PromptVerifyMachineBundle => {
                let default_path = self
                    .paths
                    .data_dir
                    .join("machine-bundle.json")
                    .display()
                    .to_string();
                self.prompt_modal = Some(PromptModal::new(
                    tr(self.language, "upgrade.bundle_diff"),
                    tr(self.language, "upgrade.bundle_export"),
                    default_path,
                    false,
                    PromptAction::VerifyMachineBundlePath,
                ));
            }
        }
        self.maybe_flush_pending_update_popup();
        effects
    }

    fn handle_text_input(&mut self, key: KeyEvent) {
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

    fn is_scan_active(&self, op: BusyOp, dedup_key: Option<&str>) -> bool {
        self.is_busy_op_active(op)
            || dedup_key.is_some_and(|key| self.has_running_daemon_job_for_key(key))
    }

    fn notify_scan_already_running(&mut self) {
        self.set_banner_only(
            StatusLevel::Info,
            tr(self.language, "tasks.already_running_short"),
        );
    }

    fn guard_scan_not_active(&mut self, op: BusyOp, dedup_key: Option<&str>) -> bool {
        if self.is_scan_active(op, dedup_key) {
            self.notify_scan_already_running();
            false
        } else {
            true
        }
    }

    fn effects_for_recovery_subview(&mut self) -> Vec<TuiEffect> {
        let label = tr(self.language, "status.scanning").to_string();
        match self.recovery_subview {
            RecoverySubView::TrashUndo => {
                if self.recovery_trash_items.is_empty()
                    && self.recovery_undo_sessions.is_empty()
                    && !self.is_scan_active(BusyOp::RecoveryTrash, Some("scan.recovery_trash"))
                {
                    self.start_busy(BusyOp::RecoveryTrash, Some(label));
                    vec![TuiEffect::DispatchCore(CoreCommand::ScanTrashAndAuditUndo)]
                } else {
                    Vec::new()
                }
            }
            RecoverySubView::Snapshots => {
                if self.recovery_snapshots.is_empty()
                    && !self
                        .is_scan_active(BusyOp::RecoverySnapshots, Some("scan.recovery_snapshots"))
                {
                    self.start_busy(BusyOp::RecoverySnapshots, Some(label));
                    vec![TuiEffect::DispatchCore(CoreCommand::ListSnapshots)]
                } else {
                    Vec::new()
                }
            }
            RecoverySubView::DeepScan => {
                if self.recovery_drives.is_empty()
                    && !self.is_scan_active(BusyOp::RecoveryDrives, Some("scan.recovery_drives"))
                {
                    self.start_busy(BusyOp::RecoveryDrives, Some(label));
                    vec![TuiEffect::DispatchCore(CoreCommand::ListRecoveryDrives)]
                } else {
                    Vec::new()
                }
            }
            RecoverySubView::SessionsImaging => {
                if self.is_scan_active(BusyOp::RecoverySessions, None) {
                    return Vec::new();
                }
                self.start_busy(BusyOp::RecoverySessions, Some(label));
                let mut eff = vec![TuiEffect::DispatchCore(CoreCommand::ListRecoverySessions {
                    limit: 50,
                })];
                if self.recovery_drives.is_empty()
                    && !self.is_scan_active(BusyOp::RecoveryDrives, Some("scan.recovery_drives"))
                {
                    eff.push(TuiEffect::DispatchCore(CoreCommand::ListRecoveryDrives));
                }
                eff
            }
            RecoverySubView::Partitions => {
                if self.recovery_drives.is_empty()
                    && !self.is_scan_active(BusyOp::RecoveryDrives, Some("scan.recovery_drives"))
                {
                    self.start_busy(BusyOp::RecoveryDrives, Some(label));
                    vec![TuiEffect::DispatchCore(CoreCommand::ListRecoveryDrives)]
                } else {
                    Vec::new()
                }
            }
            RecoverySubView::Vault => {
                if self.is_scan_active(BusyOp::VaultList, None) {
                    return Vec::new();
                }
                self.start_busy(BusyOp::VaultList, Some(label));
                vec![TuiEffect::DispatchCore(CoreCommand::ListVaultEntries {
                    limit: 100,
                })]
            }
            RecoverySubView::Quarantine => {
                if self.is_scan_active(BusyOp::Quarantine, None) {
                    return Vec::new();
                }
                self.start_busy(BusyOp::Quarantine, Some(label));
                vec![TuiEffect::DispatchCore(
                    CoreCommand::ListQuarantineEntries {
                        status_filter: None,
                        limit: 200,
                    },
                )]
            }
        }
    }

    pub(super) fn effects_for_tab_entry(&mut self) -> Vec<TuiEffect> {
        match self.active_tab {
            TabId::Dashboard => {
                let mut eff = vec![TuiEffect::DispatchCore(CoreCommand::SampleResources)];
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
                eff
            }
            TabId::Monitor => vec![
                TuiEffect::DispatchCore(CoreCommand::SampleResources),
                TuiEffect::DispatchCore(CoreCommand::SampleHardwareHealth),
                TuiEffect::DispatchCore(CoreCommand::SamplePredictiveSmart),
                TuiEffect::DispatchCore(CoreCommand::SampleProcessNetwork { top: 10 }),
                TuiEffect::DispatchCore(CoreCommand::SampleProcessBandwidth {
                    enable_packet_probe: Some(self.config.enable_packet_bandwidth_probe),
                }),
                TuiEffect::DispatchCore(CoreCommand::SampleDeepSensors),
                TuiEffect::DispatchCore(CoreCommand::ProfileBootTime),
            ],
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
                if !self.dev_scanned {
                    self.trigger_tab_scan_inner(false)
                } else {
                    Vec::new()
                }
            }
            TabId::Disk | TabId::Dupes => {
                if self.mounted_volumes.is_empty() {
                    self.mounted_volumes = list_mounted_volumes();
                }
                if self.active_tab == TabId::Dupes {
                    self.disk_subview = DiskSubView::Duplicates;
                }
                let root = self.disk_root.clone();
                let tree_is_fresh = self.disk_tree.is_some()
                    && !self.disk_rescan_needed
                    && self.disk_scanned_root.as_deref() == Some(root.as_path());
                let large_is_fresh = !self.disk_rescan_needed
                    && self.large_files_scanned_root.as_deref() == Some(root.as_path());

                if tree_is_fresh || self.active_tab == TabId::Dupes {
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
                        }
                    }
                    effects
                } else {
                    self.trigger_tab_scan_inner(false)
                }
            }
            TabId::Agents => self.effects_for_agents_subview(),
            TabId::AppsUpgrades => {
                if self.is_scan_active(BusyOp::ToolsApps, Some("scan.app_remnants")) {
                    return Vec::new();
                }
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
            }
            TabId::SystemSettings => {
                if self.tools_subview == ToolsSubView::Update {
                    if self.is_scan_active(BusyOp::UpdateCheck, Some("scan.update_check"))
                        || self.is_busy_op_active(BusyOp::UpdateApply)
                    {
                        return Vec::new();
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
                } else {
                    let mut eff = Vec::new();
                    if !self.is_scan_active(BusyOp::Optimizations, Some("scan.optimizations")) {
                        self.start_busy(BusyOp::SentinelStatus, None);
                        self.start_busy(BusyOp::SentinelEvents, None);
                        self.start_busy(BusyOp::AutoStartStatus, None);
                        self.start_busy(BusyOp::Optimizations, None);
                        eff.extend([
                            TuiEffect::DispatchCore(CoreCommand::SentinelStatus),
                            TuiEffect::DispatchCore(CoreCommand::ListSentinelEvents { limit: 20 }),
                            TuiEffect::DispatchCore(CoreCommand::GetAutoStartStatus),
                            TuiEffect::DispatchCore(CoreCommand::ScanOptimizations),
                        ]);
                    }
                    eff.extend(self.effects_for_tools_subview());
                    eff
                }
            }
            TabId::Recovery => self.effects_for_recovery_subview(),
        }
    }

    fn trigger_tab_scan(&mut self) -> Vec<TuiEffect> {
        self.trigger_tab_scan_inner(true)
    }

    fn trigger_tab_scan_inner(&mut self, notify_if_busy: bool) -> Vec<TuiEffect> {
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
                    vec![TuiEffect::DispatchCore(CoreCommand::ScanDevInfra)]
                }
            },
            TabId::Disk | TabId::Dupes => {
                let effective_subview = if self.active_tab == TabId::Dupes {
                    DiskSubView::Duplicates
                } else {
                    self.disk_subview
                };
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
                if self.monitor_subview == MonitorSubView::JunkRadar {
                    self.trigger_junk_radar_scan(Some(scan_label), notify_if_busy)
                } else {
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
                    ]
                }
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
                                        summary: tr_pick(
                                            self.language,
                                            "TUI quick cleanup proposal",
                                            "Đề xuất dọn dẹp nhanh từ TUI",
                                        )
                                        .to_string(),
                                        persist: true,
                                    },
                                )]
                            }
                        }
                        AgentsSubView::JunkRadar => {
                            self.trigger_junk_radar_scan(Some(scan_label), notify_if_busy)
                        }
                    }
                }
            }
            TabId::AppsUpgrades | TabId::SystemSettings => match self.tools_subview {
                ToolsSubView::Update => {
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
                    if self.active_tab == TabId::SystemSettings {
                        self.start_busy(BusyOp::SentinelStatus, Some(scan_label.clone()));
                        self.start_busy(BusyOp::SentinelEvents, Some(scan_label.clone()));
                        self.start_busy(BusyOp::AutoStartStatus, Some(scan_label.clone()));
                        eff.push(TuiEffect::DispatchCore(CoreCommand::SentinelStatus));
                        eff.push(TuiEffect::DispatchCore(CoreCommand::ListSentinelEvents {
                            limit: 20,
                        }));
                        eff.push(TuiEffect::DispatchCore(CoreCommand::GetAutoStartStatus));
                    }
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
                    if self.active_tab == TabId::AppsUpgrades {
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
                            TuiEffect::DispatchCore(CoreCommand::FindAppRemnants {
                                app_filter: None,
                            }),
                            TuiEffect::DispatchCore(CoreCommand::ScanOrphanedAppData),
                            TuiEffect::DispatchCore(CoreCommand::ScanOutdatedPackages),
                            TuiEffect::DispatchCore(CoreCommand::ListStartup),
                            TuiEffect::DispatchCore(CoreCommand::ListBrowserExtensions),
                            TuiEffect::DispatchCore(CoreCommand::InspectBrowserDomainStorage),
                            TuiEffect::DispatchCore(CoreCommand::ListInstallTraces { limit: 50 }),
                        ]
                    } else {
                        if self.is_scan_active(BusyOp::Optimizations, Some("scan.optimizations")) {
                            if notify_if_busy {
                                self.notify_scan_already_running();
                            }
                            return Vec::new();
                        }
                        self.start_busy(BusyOp::SentinelStatus, Some(scan_label.clone()));
                        self.start_busy(BusyOp::SentinelEvents, Some(scan_label.clone()));
                        self.start_busy(BusyOp::AutoStartStatus, Some(scan_label.clone()));
                        self.start_busy(BusyOp::Optimizations, Some(scan_label));
                        vec![
                            TuiEffect::DispatchCore(CoreCommand::SentinelStatus),
                            TuiEffect::DispatchCore(CoreCommand::ListSentinelEvents { limit: 20 }),
                            TuiEffect::DispatchCore(CoreCommand::GetAutoStartStatus),
                            TuiEffect::DispatchCore(CoreCommand::ScanOptimizations),
                        ]
                    }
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

    fn is_scroll_modal_blocked(&self) -> bool {
        self.command_palette.is_some()
            || self.prompt_modal.is_some()
            || self.running_apps_modal.is_some()
            || self.elevation_modal.is_some()
            || self.confirm_modal.is_some()
    }

    fn scroll_inspector(&mut self, delta: isize) {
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

    fn move_selection(&mut self, delta: isize) {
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

    fn move_master_selection(&mut self, delta: isize) {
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
            TabId::Disk | TabId::Dupes => {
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
                if self.agents_catalog_open && self.agents_subview != AgentsSubView::JunkRadar {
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
                            self.flight_selected = shift_index(self.flight_selected, delta, len);
                            let fw_len = self.mcp_firewall.as_ref().map_or(0, |r| r.alerts.len());
                            self.firewall_selected =
                                shift_index(self.firewall_selected, delta, fw_len);
                        }
                        AgentsSubView::Proposals => {
                            let len = self.signed_proposals.len();
                            self.proposal_selected =
                                shift_index(self.proposal_selected, delta, len);
                        }
                        AgentsSubView::JunkRadar => {
                            let len = self.radar_list_len();
                            self.radar_selected = shift_index(self.radar_selected, delta, len);
                        }
                    }
                }
            }
            TabId::AppsUpgrades | TabId::SystemSettings => match self.tools_subview {
                ToolsSubView::Apps => {
                    let len = self.filtered_installed_apps().len();
                    self.tools_selected = shift_index(self.tools_selected, delta, len);
                }
                ToolsSubView::Startup => {
                    let len = self.filtered_startup_entries().len();
                    self.tools_selected = shift_index(self.tools_selected, delta, len);
                }
                ToolsSubView::Optimize => {
                    let len = self.filtered_optimizations().len();
                    self.tools_selected = shift_index(self.tools_selected, delta, len);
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
                ToolsSubView::Settings => {
                    let len = self.visible_settings_rows().len();
                    self.settings_selected = shift_index(self.settings_selected, delta, len);
                }
                ToolsSubView::Upgrades => {
                    let len = self.filtered_upgrade_items().len();
                    self.tools_selected = shift_index(self.tools_selected, delta, len);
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
                ToolsSubView::Update => {
                    if delta < 0 {
                        self.inspector_scroll = self
                            .inspector_scroll
                            .saturating_sub(delta.unsigned_abs() as u16);
                    } else {
                        let next = self.inspector_scroll.saturating_add(delta as u16);
                        self.inspector_scroll = match self.inspector_max_scroll {
                            Some(max) => next.min(max),
                            None => next,
                        };
                    }
                }
            },
            TabId::Monitor => match self.monitor_subview {
                MonitorSubView::Overview => {
                    if self.monitor_app_groups_mode {
                        let len = self.filtered_aggregated_apps().len();
                        self.aggregated_apps_selected =
                            shift_index(self.aggregated_apps_selected, delta, len);
                    } else {
                        let len = self.filtered_top_processes().len();
                        self.monitor_selected = shift_index(self.monitor_selected, delta, len);
                    }
                }
                MonitorSubView::Bandwidth => {
                    let len = self.filtered_bandwidth_processes().len();
                    self.bandwidth_selected = shift_index(self.bandwidth_selected, delta, len);
                }
                MonitorSubView::NetworkIntel => {
                    let anom_len = self.network_anomalies.len();
                    if anom_len > 0 {
                        self.network_anomaly_selected =
                            shift_index(self.network_anomaly_selected, delta, anom_len);
                    }
                    let bucket_len = self
                        .network_timeline
                        .as_ref()
                        .map_or(0, |t| t.buckets.len());
                    if bucket_len > 0 {
                        self.network_timeline_scrub_idx =
                            shift_index(self.network_timeline_scrub_idx, delta, bucket_len);
                    }
                }
                MonitorSubView::TriggersLocks => {
                    let len = self.trigger_rules.len();
                    self.trigger_rule_selected =
                        shift_index(self.trigger_rule_selected, delta, len);
                    let lock_len = self
                        .file_lock_report
                        .as_ref()
                        .map_or(0, |r| r.holders.len());
                    if lock_len > 0 {
                        self.file_lock_selected =
                            shift_index(self.file_lock_selected, delta, lock_len);
                    }
                }
                MonitorSubView::JunkRadar => {
                    let len = self.radar_list_len();
                    self.radar_selected = shift_index(self.radar_selected, delta, len);
                }
                MonitorSubView::Sensors | MonitorSubView::Boot => {}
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

    fn active_list_scroll_offset(&self) -> usize {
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
                DevSubView::AiModels => self.dev_ai_models_list_state.offset(),
                DevSubView::AgentStorage => self.dev_agent_storage_list_state.offset(),
                DevSubView::GitHygiene => self.dev_git_hygiene_list_state.offset(),
                DevSubView::DevInfra => self.dev_infra_list_state.offset(),
            },
            TabId::Disk | TabId::Dupes => match self.disk_subview {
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
                MonitorSubView::Overview => {
                    if self.monitor_app_groups_mode {
                        self.monitor_apps_table_state.offset()
                    } else {
                        self.monitor_table_state.offset()
                    }
                }
                MonitorSubView::Bandwidth => self.monitor_bandwidth_table_state.offset(),
                MonitorSubView::JunkRadar => self.radar_scroll_offset(),
                MonitorSubView::Sensors
                | MonitorSubView::Boot
                | MonitorSubView::NetworkIntel
                | MonitorSubView::TriggersLocks => 0,
            },
            TabId::Agents => {
                if self.agents_catalog_open {
                    self.agents_catalog_list_state.offset()
                } else {
                    match self.agents_subview {
                        AgentsSubView::Agents => self.agent_tree_state.get_offset(),
                        AgentsSubView::UsageCost => self.agent_usage_list_state.offset(),
                        AgentsSubView::McpSecurity => self.mcp_sec_list_state.offset(),
                        AgentsSubView::FlightRecorder => self.flight_list_state.offset(),
                        AgentsSubView::Proposals => self.proposal_list_state.offset(),
                        AgentsSubView::JunkRadar => self.radar_scroll_offset(),
                    }
                }
            }
            TabId::AppsUpgrades | TabId::SystemSettings => match self.tools_subview {
                ToolsSubView::Apps => self.tools_apps_table_state.offset(),
                ToolsSubView::Startup => self.tools_startup_table_state.offset(),
                ToolsSubView::Optimize => self.tools_optimize_list_state.offset(),
                ToolsSubView::Persistence => self.tools_persistence_table_state.offset(),
                ToolsSubView::Secrets => self.tools_secrets_table_state.offset(),
                ToolsSubView::Privacy => self.tools_privacy_table_state.offset(),
                ToolsSubView::Settings => self.tools_settings_list_state.offset(),
                ToolsSubView::Upgrades => self.tools_upgrades_table_state.offset(),
                ToolsSubView::Orphans => self.tools_orphans_table_state.offset(),
                ToolsSubView::Extensions => self.tools_extensions_table_state.offset(),
                ToolsSubView::Permissions => self.tools_permissions_list_state.offset(),
                ToolsSubView::Update => 0,
            },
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

    fn select_subview_index(&mut self, idx: usize) -> Vec<TuiEffect> {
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
            TabId::AppsUpgrades => {
                let mode = self.ui_mode();
                let order: Vec<_> = APPS_UPGRADES_SUBVIEWS
                    .iter()
                    .copied()
                    .filter(|s| s.visible_in(mode))
                    .collect();
                if let Some(&sub) = order.get(idx) {
                    self.tools_subview = sub;
                    self.last_apps_subview = sub;
                    self.tools_selected = 0;
                    effects.extend(self.effects_for_tools_subview());
                }
            }
            TabId::SystemSettings => {
                let mode = self.ui_mode();
                let order: Vec<_> = SYSTEM_SETTINGS_SUBVIEWS
                    .iter()
                    .copied()
                    .filter(|s| s.visible_in(mode))
                    .collect();
                if let Some(&sub) = order.get(idx) {
                    self.tools_subview = sub;
                    self.last_system_subview = sub;
                    self.tools_selected = 0;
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
        effects
    }

    fn set_selection_index(&mut self, index: usize) {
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
            TabId::Disk | TabId::Dupes => {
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
                            if len > 0 {
                                self.flight_selected = index.min(len - 1);
                            }
                        }
                        AgentsSubView::Proposals => {
                            let len = self.signed_proposals.len();
                            if len > 0 {
                                self.proposal_selected = index.min(len - 1);
                            }
                        }
                        AgentsSubView::JunkRadar => {
                            let len = self.radar_list_len();
                            if len > 0 {
                                self.radar_selected = index.min(len - 1);
                            }
                        }
                    }
                }
            }
            TabId::AppsUpgrades | TabId::SystemSettings => match self.tools_subview {
                ToolsSubView::Apps => {
                    let len = self.filtered_installed_apps().len();
                    if len > 0 {
                        self.tools_selected = index.min(len - 1);
                    }
                }
                ToolsSubView::Startup => {
                    let len = self.filtered_startup_entries().len();
                    if len > 0 {
                        self.tools_selected = index.min(len - 1);
                    }
                }
                ToolsSubView::Optimize => {
                    let len = self.filtered_optimizations().len();
                    if len > 0 {
                        self.tools_selected = index.min(len - 1);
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
                ToolsSubView::Settings => {
                    let len = self.visible_settings_rows().len();
                    if len > 0 {
                        self.settings_selected = index.min(len - 1);
                    }
                }
                ToolsSubView::Upgrades => {
                    let len = self.filtered_upgrade_items().len();
                    if len > 0 {
                        self.tools_selected = index.min(len - 1);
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
                ToolsSubView::Update => {}
            },
            TabId::Monitor => match self.monitor_subview {
                MonitorSubView::Overview => {
                    if self.monitor_app_groups_mode {
                        let len = self.filtered_aggregated_apps().len();
                        if len > 0 {
                            self.aggregated_apps_selected = index.min(len - 1);
                        }
                    } else {
                        let len = self.filtered_top_processes().len();
                        if len > 0 {
                            self.monitor_selected = index.min(len - 1);
                        }
                    }
                }
                MonitorSubView::Bandwidth => {
                    let len = self.filtered_bandwidth_processes().len();
                    if len > 0 {
                        self.bandwidth_selected = index.min(len - 1);
                    }
                }
                MonitorSubView::JunkRadar => {
                    let len = self.radar_list_len();
                    if len > 0 {
                        self.radar_selected = index.min(len - 1);
                    }
                }
                MonitorSubView::Sensors
                | MonitorSubView::Boot
                | MonitorSubView::NetworkIntel
                | MonitorSubView::TriggersLocks => {}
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

    fn switch_subview(&mut self, dir: isize) -> Vec<TuiEffect> {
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
            TabId::AppsUpgrades => {
                let mode = self.ui_mode();
                let order: Vec<_> = APPS_UPGRADES_SUBVIEWS
                    .iter()
                    .copied()
                    .filter(|s| s.visible_in(mode))
                    .collect();
                let idx = order
                    .iter()
                    .position(|&v| v == self.tools_subview)
                    .unwrap_or(0);
                let next = order[shift_wrap(idx, dir, order.len())];
                self.tools_subview = next;
                self.last_apps_subview = next;
                self.tools_selected = 0;
                effects.extend(self.effects_for_tools_subview());
            }
            TabId::SystemSettings => {
                let mode = self.ui_mode();
                let order: Vec<_> = SYSTEM_SETTINGS_SUBVIEWS
                    .iter()
                    .copied()
                    .filter(|s| s.visible_in(mode))
                    .collect();
                let idx = order
                    .iter()
                    .position(|&v| v == self.tools_subview)
                    .unwrap_or(0);
                let next = order[shift_wrap(idx, dir, order.len())];
                self.tools_subview = next;
                self.last_system_subview = next;
                self.tools_selected = 0;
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
                AgentsSubView::JunkRadar => {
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
        effects
    }

    fn enter_current_item(&mut self) -> Vec<TuiEffect> {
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
                        self.switch_to_tab(TabId::Disk);
                        self.focus_pane = FocusPane::Master;
                        self.inspector_scroll = 0;
                        self.inspector_max_scroll = None;
                        self.trigger_tab_scan()
                    }
                    4 => {
                        self.active_tab = TabId::Agents;
                        self.agents_subview = AgentsSubView::Agents;
                        self.focus_pane = FocusPane::Master;
                        self.inspector_scroll = 0;
                        self.inspector_max_scroll = None;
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
            TabId::Disk | TabId::Dupes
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
            TabId::AppsUpgrades | TabId::SystemSettings
                if self.tools_subview == ToolsSubView::Secrets =>
            {
                self.request_fix_ssh_key_permissions();
                Vec::new()
            }
            TabId::AppsUpgrades | TabId::SystemSettings
                if self.tools_subview == ToolsSubView::Privacy =>
            {
                self.request_scrub_file_metadata();
                Vec::new()
            }
            TabId::AppsUpgrades | TabId::SystemSettings
                if self.tools_subview == ToolsSubView::Settings =>
            {
                self.activate_selected_setting()
            }
            TabId::Disk if self.disk_subview == DiskSubView::Basket => {
                let items = self.collector_basket.items();
                let idx = clamp_index(self.disk_basket_selected, items.len());
                if let Some(path) = items.get(idx).map(|i| i.path.clone())
                    && self.collector_basket.remove(&path)
                {
                    let len = self.collector_basket.len();
                    self.disk_basket_selected = clamp_index(self.disk_basket_selected, len);
                    let msg = tr_pick(
                        self.language,
                        &format!("Removed from Collector Basket: {}", path.display()),
                        &format!("Đã xóa khỏi Giỏ thu gom: {}", path.display()),
                    )
                    .to_string();
                    self.set_banner(StatusLevel::Info, msg);
                }
                Vec::new()
            }
            TabId::AppsUpgrades | TabId::SystemSettings
                if self.tools_subview == ToolsSubView::Startup =>
            {
                self.toggle_selected_startup()
            }
            TabId::AppsUpgrades | TabId::SystemSettings
                if self.tools_subview == ToolsSubView::Optimize =>
            {
                self.request_apply_selected_optimization()
            }
            TabId::AppsUpgrades | TabId::SystemSettings
                if self.tools_subview == ToolsSubView::Upgrades =>
            {
                self.request_apply_universal_upgrade()
            }
            TabId::AppsUpgrades | TabId::SystemSettings
                if self.tools_subview == ToolsSubView::Orphans =>
            {
                self.request_clean_orphaned_app_data()
            }
            TabId::AppsUpgrades | TabId::SystemSettings
                if self.tools_subview == ToolsSubView::Permissions =>
            {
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
            TabId::AppsUpgrades | TabId::SystemSettings
                if self.tools_subview == ToolsSubView::Apps =>
            {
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

    fn toggle_current_selection(&mut self) -> Vec<TuiEffect> {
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
                            let msg = tr_pick(
                                self.language,
                                "Audit-only trace (shell history is never auto-deleted).",
                                "Mục chỉ kiểm tra (lịch sử shell không bao giờ tự động xóa).",
                            );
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
            TabId::Disk | TabId::Dupes if self.disk_subview == DiskSubView::LargeOld => {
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
            TabId::Disk | TabId::Dupes if self.disk_subview == DiskSubView::Duplicates => {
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
                    let msg = tr_pick(
                        self.language,
                        &format!("Removed from Collector Basket: {}", path.display()),
                        &format!("Đã xóa khỏi Giỏ thu gom: {}", path.display()),
                    )
                    .to_string();
                    self.set_banner(StatusLevel::Info, msg);
                }
                Vec::new()
            }
            TabId::AppsUpgrades | TabId::SystemSettings
                if self.tools_subview == ToolsSubView::Startup =>
            {
                self.toggle_selected_startup()
            }
            TabId::AppsUpgrades | TabId::SystemSettings
                if self.tools_subview == ToolsSubView::Optimize =>
            {
                self.request_apply_selected_optimization()
            }
            TabId::AppsUpgrades | TabId::SystemSettings
                if self.tools_subview == ToolsSubView::Upgrades =>
            {
                self.request_apply_universal_upgrade()
            }
            TabId::AppsUpgrades | TabId::SystemSettings
                if self.tools_subview == ToolsSubView::Orphans =>
            {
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
            TabId::AppsUpgrades | TabId::SystemSettings
                if self.tools_subview == ToolsSubView::Settings =>
            {
                self.activate_selected_setting()
            }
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

    pub(super) fn select_item_id(&mut self, id: &str) {
        for conflict in conflicting_prune_item_ids(id) {
            self.selected_item_ids.remove(*conflict);
        }
        self.selected_item_ids.insert(id.to_string());
    }

    fn toggle_item_id(&mut self, id: &str) {
        if !self.selected_item_ids.remove(id) {
            self.select_item_id(id);
        }
    }

    pub(super) fn build_update_confirm_modal(
        &self,
        check: &broomie_core::UpdateCheckResult,
        force: bool,
        extra_note: Option<&str>,
    ) -> ConfirmModal {
        let cur = check.current_version.trim_start_matches(['v', 'V']);
        let lat = check.latest_version.trim_start_matches(['v', 'V']);
        let planned_asset = self.planned_update_asset_name(check);
        let asset_line = planned_asset
            .as_deref()
            .unwrap_or_else(|| tr(self.language, "tui.update.auto_detected_asset"));
        let sha_note = if self.update_install_target.external_manager_info().is_some() {
            ""
        } else {
            tr(self.language, "update.sha256_verified_note")
        };
        let mut message = tr_fmt(
            self.language,
            "tui.update.confirm_upgrade_msg",
            &[
                ("cur", cur),
                ("lat", lat),
                ("asset", asset_line),
                ("sha_note", sha_note),
            ],
        );
        let bg_items = self.active_background_work_for_update();
        if let Some(note) = extra_note {
            message.push_str("\n\n");
            message.push_str(note);
        }
        if !bg_items.is_empty() {
            message.push_str("\n\n");
            message.push_str(tr(self.language, "update.bg_running_title"));
            message.push(':');
            for item in &bg_items {
                message.push_str("\n- ");
                message.push_str(item);
            }
        }
        if force {
            message.push_str("\n\n");
            message.push_str(tr(self.language, "update.force_warning"));
        } else if !bg_items.is_empty() {
            message.push_str("\n\n");
            message.push_str(tr(self.language, "update.bg_pause_hint"));
        }
        ConfirmModal {
            title: tr(
                self.language,
                if force {
                    "update.force_confirm_title"
                } else {
                    "update.apply_confirm_title"
                },
            )
            .to_string(),
            message,
            action: if force {
                ConfirmAction::ForceApplyUpdate
            } else {
                ConfirmAction::ApplyUpdate
            },
        }
    }

    pub(super) fn open_force_update_confirm_from_error(&mut self, error_msg: &str) {
        if let Some(check) = self.update_check.clone() {
            self.confirm_modal = Some(self.build_update_confirm_modal(
                &check,
                true,
                Some(tr(self.language, "update.daemon_busy_redirect")),
            ));
        } else {
            let message = format!(
                "{}\n\n{}\n\n{}",
                tr(self.language, "update.daemon_busy_redirect"),
                error_msg,
                tr(self.language, "update.force_warning"),
            );
            self.confirm_modal = Some(ConfirmModal {
                title: tr(self.language, "update.force_confirm_title").to_string(),
                message,
                action: ConfirmAction::ForceApplyUpdate,
            });
        }
    }

    fn start_force_apply_update(&mut self) -> Vec<TuiEffect> {
        let label = tr(self.language, "update.force_applying").to_string();
        self.clear_non_update_busy();
        self.start_busy(BusyOp::UpdateApply, Some(label));
        vec![TuiEffect::PrepareAndApplyForceUpdate {
            repo: DEFAULT_UPDATE_REPO.to_string(),
            target_package: UpdatePackage::Cli,
        }]
    }

    fn request_apply_update(&mut self) -> Vec<TuiEffect> {
        self.update_force_after_check = false;
        self.update_silent_auto_check = false;
        if let Some((_, _, cmd)) = self.update_install_target.external_manager_info() {
            let cmd = cmd.to_string();
            self.set_banner(
                StatusLevel::Info,
                format!("{} — {cmd}", tr(self.language, "update.external_pkg_hint")),
            );
            return vec![TuiEffect::CopyClipboard(cmd)];
        }
        let Some(check) = self.update_check.clone() else {
            if self.is_scan_active(BusyOp::UpdateCheck, Some("scan.update_check")) {
                self.notify_scan_already_running();
                return Vec::new();
            }
            self.update_manual_recheck = false;
            let label = tr(self.language, "update.checking").to_string();
            self.start_busy(BusyOp::UpdateCheck, Some(label));
            return vec![
                TuiEffect::SilentRefreshDaemonJobs,
                TuiEffect::DispatchCore(CoreCommand::CheckUpdate {
                    repo: DEFAULT_UPDATE_REPO.to_string(),
                    target_package: UpdatePackage::Cli,
                    force: false,
                    current_version: Some(env!("CARGO_PKG_VERSION").to_string()),
                }),
            ];
        };

        if !check.update_available {
            self.set_banner(StatusLevel::Info, tr(self.language, "update.up_to_date"));
            return Vec::new();
        }

        self.confirm_modal = Some(self.build_update_confirm_modal(&check, false, None));
        Vec::new()
    }

    fn request_force_update(&mut self) -> Vec<TuiEffect> {
        self.update_silent_auto_check = false;
        if let Some((_, _, cmd)) = self.update_install_target.external_manager_info() {
            let cmd = cmd.to_string();
            self.set_banner(
                StatusLevel::Info,
                format!("{} — {cmd}", tr(self.language, "update.external_pkg_hint")),
            );
            return vec![TuiEffect::CopyClipboard(cmd)];
        }
        let Some(check) = self.update_check.clone() else {
            if self.is_scan_active(BusyOp::UpdateCheck, Some("scan.update_check")) {
                self.notify_scan_already_running();
                return Vec::new();
            }
            self.update_force_after_check = true;
            self.update_manual_recheck = false;
            let label = tr(self.language, "update.checking").to_string();
            self.start_busy(BusyOp::UpdateCheck, Some(label));
            return vec![
                TuiEffect::SilentRefreshDaemonJobs,
                TuiEffect::DispatchCore(CoreCommand::CheckUpdate {
                    repo: DEFAULT_UPDATE_REPO.to_string(),
                    target_package: UpdatePackage::Cli,
                    force: false,
                    current_version: Some(env!("CARGO_PKG_VERSION").to_string()),
                }),
            ];
        };

        if !check.update_available {
            self.set_banner(StatusLevel::Info, tr(self.language, "update.up_to_date"));
            return Vec::new();
        }

        self.confirm_modal = Some(self.build_update_confirm_modal(&check, true, None));
        Vec::new()
    }

    fn toggle_selected_startup(&mut self) -> Vec<TuiEffect> {
        let entries = self.filtered_startup_entries();
        let idx = clamp_index(self.tools_selected, entries.len());
        if let Some(entry) = entries.get(idx).map(|e| (*e).clone()) {
            let next_enabled = !entry.enabled;
            return vec![TuiEffect::DispatchCore(CoreCommand::SetStartupEnabled {
                entry,
                enabled: next_enabled,
            })];
        }
        Vec::new()
    }

    fn format_optimization_command_preview(
        &self,
        program: &str,
        args: &[String],
        requires_elevation: Option<&ElevationPlan>,
    ) -> String {
        if let Some(plan) = requires_elevation
            && self.profile.privilege == PrivilegeLevel::User
        {
            return plan.display_command();
        }
        if args.is_empty() {
            program.to_string()
        } else {
            format!("{program} {}", args.join(" "))
        }
    }

    fn optimization_clipboard_text(&self, rec: &OptimizationRecommendation) -> String {
        match &rec.action {
            OptimizationAction::Command {
                program,
                args,
                requires_elevation,
            } => {
                self.format_optimization_command_preview(program, args, requires_elevation.as_ref())
            }
            OptimizationAction::Advisory {
                manual_steps,
                docs_hint,
            } => {
                let mut lines: Vec<String> = manual_steps
                    .iter()
                    .enumerate()
                    .map(|(i, s)| format!("{}. {s}", i + 1))
                    .collect();
                if let Some(hint) = docs_hint {
                    lines.push(format!("{}: {hint}", tr(self.language, "opt.docs_hint")));
                }
                lines.join("\n")
            }
        }
    }

    fn dry_run_selected_optimization(&mut self) -> Vec<TuiEffect> {
        let Some(rec) = self.selected_optimization().cloned() else {
            self.set_banner(StatusLevel::Info, tr(self.language, "opt.no_selection"));
            return Vec::new();
        };
        match &rec.action {
            OptimizationAction::Command { .. } => {
                let label = format!("Dry-run: {}", rec.title);
                self.start_busy(BusyOp::ApplyOptimization, Some(label));
                vec![TuiEffect::DispatchCore(CoreCommand::ApplyOptimization {
                    recommendation: Box::new(rec),
                    dry_run: true,
                    credential: ElevationCredential::NativePrompt,
                })]
            }
            OptimizationAction::Advisory { .. } => {
                let msg = tr(self.language, "opt.advisory_toast").to_string();
                self.set_banner_only(StatusLevel::Info, msg.clone());
                self.push_toast(StatusLevel::Info, "optimize", msg);
                Vec::new()
            }
        }
    }

    fn request_apply_selected_optimization(&mut self) -> Vec<TuiEffect> {
        let Some(rec) = self.selected_optimization().cloned() else {
            self.set_banner(StatusLevel::Info, tr(self.language, "opt.no_selection"));
            return Vec::new();
        };
        match &rec.action {
            OptimizationAction::Command {
                program,
                args,
                requires_elevation,
            } => {
                let cmd_preview = self.format_optimization_command_preview(
                    program,
                    args,
                    requires_elevation.as_ref(),
                );
                let extra_explain = if rec.id == "opt.storage.btrfs_metadata_balance"
                    || rec.id.starts_with("opt.storage.btrfs_metadata_balance:")
                {
                    format!(
                        "\n\n{}",
                        tr(self.language, "opt.btrfs_metadata_balance.explain")
                    )
                } else if rec.id == "opt.storage.btrfs_health"
                    || rec.id.starts_with("opt.storage.btrfs_health:")
                {
                    format!("\n\n{}", tr(self.language, "opt.btrfs_health.explain"))
                } else if rec.id == "opt.storage.btrfs_resize_max"
                    || rec.id.starts_with("opt.storage.btrfs_resize_max:")
                {
                    format!("\n\n{}", tr(self.language, "opt.btrfs_resize_max.explain"))
                } else if rec.id == "opt.system.paccache_keep1"
                    || rec.id == "opt.system.paccache_uninstalled"
                {
                    format!("\n\n{}", tr(self.language, "opt.paccache.explain"))
                } else {
                    String::new()
                };
                let message = format!(
                    "{}\n\n{}: {}\n{}: {}\n{}: {}{extra_explain}",
                    rec.title,
                    tr(self.language, "opt.why_it_matters"),
                    rec.summary.why_it_matters,
                    tr(self.language, "opt.expected_outcome"),
                    rec.summary.expected_outcome,
                    tr(self.language, "opt.command"),
                    cmd_preview,
                );
                self.open_confirm_modal(
                    tr(self.language, "modal.confirm_opt_title").to_string(),
                    message,
                    ConfirmAction::ApplyOptimization(Box::new(rec)),
                )
            }
            OptimizationAction::Advisory { .. } => {
                let msg = tr(self.language, "opt.advisory_toast").to_string();
                self.set_banner_only(StatusLevel::Info, msg.clone());
                self.push_toast(StatusLevel::Info, "optimize", msg);
                Vec::new()
            }
        }
    }

    fn copy_selected_optimization(&mut self) -> Vec<TuiEffect> {
        let Some(rec) = self.selected_optimization().cloned() else {
            self.set_banner(StatusLevel::Info, tr(self.language, "opt.no_selection"));
            return Vec::new();
        };
        let text = self.optimization_clipboard_text(&rec);
        vec![TuiEffect::CopyClipboard(text)]
    }

    fn activate_selected_setting(&mut self) -> Vec<TuiEffect> {
        match self.selected_setting_row() {
            Some(SettingsRow::GroupHeader(group)) => {
                self.toggle_settings_group(group);
                Vec::new()
            }
            Some(SettingsRow::Item(id)) => self.activate_setting_by_id(id),
            None => Vec::new(),
        }
    }

    pub(crate) fn activate_setting_by_id(&mut self, id: usize) -> Vec<TuiEffect> {
        match id {
            0 => {
                self.theme_kind = next_theme(self.theme_kind);
                self.config.theme = self.theme_kind;
                self.config_dirty = true;
            }
            1 => {
                self.language = next_language(self.language);
                self.config.lang = self.language;
                self.config_dirty = true;
            }
            2 => {
                self.config.idle_days = match self.config.idle_days {
                    7 => 14,
                    14 => 30,
                    30 => 60,
                    _ => 7,
                };
                self.config_dirty = true;
            }
            3 => {
                self.icon_set = next_icon_set(self.icon_set);
                self.config.icon_set = self.icon_set;
                self.config_dirty = true;
            }
            4 => {
                self.config.default_profile = match self.config.default_profile {
                    ScanProfile::Quick => ScanProfile::Dev,
                    ScanProfile::Dev => ScanProfile::Deep,
                    ScanProfile::Deep => ScanProfile::Quick,
                };
                self.config_dirty = true;
            }
            5 => {
                let cpu = self.config.runaway_cpu_percent.round() as u32;
                self.config.runaway_cpu_percent = match cpu {
                    70 => 80.0,
                    80 => 90.0,
                    90 => 95.0,
                    _ => 70.0,
                };
                self.config_dirty = true;
            }
            6 => {
                self.config.runaway_rss_mb = match self.config.runaway_rss_mb {
                    1024 => 2048,
                    2048 => 4096,
                    4096 => 8192,
                    _ => 1024,
                };
                self.config_dirty = true;
            }
            7 => {
                self.config.radar_interval_minutes = match self.config.radar_interval_minutes {
                    15 => 30,
                    30 => 60,
                    60 => 120,
                    _ => 15,
                };
                self.config_dirty = true;
            }
            8 => return self.toggle_auto_start(),
            9 => {
                self.config.daemon_auto_start = !self.config.daemon_auto_start;
                self.config_dirty = true;
            }
            10 => {
                self.config.daemon_idle_timeout_secs = match self.config.daemon_idle_timeout_secs {
                    60 => 300,
                    300 => 900,
                    900 => 0,
                    _ => 60,
                };
                self.config_dirty = true;
            }
            11 | 12 => {
                self.set_banner(
                    StatusLevel::Info,
                    tr(self.language, "status.settings_readonly"),
                );
            }
            13 => {
                let currently_enabled = self
                    .auto_start_status
                    .as_ref()
                    .map_or(self.config.start_with_system, |s| s.enabled);
                let cur_mode = self
                    .auto_start_status
                    .as_ref()
                    .map_or(AutoStartMode::Daemon, |s| s.mode);
                let next_mode = match cur_mode {
                    AutoStartMode::Daemon => AutoStartMode::Gui,
                    AutoStartMode::Gui => AutoStartMode::Sentinel,
                    AutoStartMode::Sentinel => AutoStartMode::Daemon,
                };
                self.auto_start_toggle_pending = true;
                self.start_busy(BusyOp::AutoStartSet, None);
                return vec![TuiEffect::DispatchCore(CoreCommand::SetAutoStart {
                    enabled: currently_enabled,
                    mode: next_mode,
                })];
            }
            14 => {
                self.config.vault_config.enabled = !self.config.vault_config.enabled;
                self.config_dirty = true;
            }
            15 => {
                let mib = self.config.vault_config.max_total_bytes / (1024 * 1024);
                let (title, hint) = (
                    tr_pick(
                        self.language,
                        "Vault Max Capacity (MiB)",
                        "Dung lượng tối đa Vault (MiB)",
                    ),
                    tr_pick(
                        self.language,
                        "Enter positive MiB limit (e.g. 5120 for 5 GiB):",
                        "Nhập giới hạn MiB dương (vd. 5120 cho 5 GiB):",
                    ),
                );
                self.prompt_modal = Some(PromptModal::new(
                    title,
                    hint,
                    mib.to_string(),
                    false,
                    PromptAction::SetVaultQuotaMb,
                ));
            }
            16 => {
                let (title, hint) = (
                    tr_pick(
                        self.language,
                        "Vault Retention (Days)",
                        "Thời gian lưu giữ Vault (Ngày)",
                    ),
                    tr_pick(
                        self.language,
                        "Enter retention period in days (e.g. 14):",
                        "Nhập số ngày lưu giữ (vd. 14):",
                    ),
                );
                self.prompt_modal = Some(PromptModal::new(
                    title,
                    hint,
                    self.config.vault_config.retention_days.to_string(),
                    false,
                    PromptAction::SetVaultRetentionDays,
                ));
            }
            17 => {
                self.config.smart_care_schedule.enabled = !self.config.smart_care_schedule.enabled;
                self.config_dirty = true;
            }
            18 => {
                let cur = match (
                    self.config.smart_care_schedule.quiet_hours_start,
                    self.config.smart_care_schedule.quiet_hours_end,
                ) {
                    (Some(s), Some(e)) => format!("{s:02}-{e:02}"),
                    _ => "22-07".to_string(),
                };
                let (title, hint) = (
                    tr_pick(
                        self.language,
                        "Smart Care Quiet Hours",
                        "Giờ yên tĩnh Smart Care",
                    ),
                    tr_pick(
                        self.language,
                        "Enter `START-END` hours 0..23 (e.g. `22-07`, empty to clear):",
                        "Nhập khoảng giờ `BẮT ĐẦU-KẾT THÚC` 0..23 (vd. `22-07`, để trống để xóa):",
                    ),
                );
                self.prompt_modal = Some(PromptModal::new(
                    title,
                    hint,
                    cur,
                    false,
                    PromptAction::SetSmartCareQuietHours,
                ));
            }
            19 => {
                self.config.smart_care_schedule.low_disk_alert_free_percent =
                    match self.config.smart_care_schedule.low_disk_alert_free_percent {
                        0 => 5,
                        5 => 10,
                        10 => 15,
                        15 => 20,
                        _ => 0,
                    };
                self.config_dirty = true;
            }
            20 => {
                self.config.smart_care_schedule.defer_on_battery =
                    !self.config.smart_care_schedule.defer_on_battery;
                self.config_dirty = true;
            }
            21 => {
                self.config.smart_care_schedule.defer_when_agents_active =
                    !self.config.smart_care_schedule.defer_when_agents_active;
                self.config_dirty = true;
            }
            22 => {
                self.config.min_release_age_days = match self.config.min_release_age_days {
                    0 => 3,
                    3 => 7,
                    7 => 14,
                    14 => 30,
                    _ => 0,
                };
                self.config_dirty = true;
            }
            23 => {
                self.config.pre_upgrade_snapshot = !self.config.pre_upgrade_snapshot;
                self.config_dirty = true;
            }
            24 => {
                self.config.enable_packet_bandwidth_probe =
                    !self.config.enable_packet_bandwidth_probe;
                self.config_dirty = true;
            }
            25 => {
                let (title, hint) = (
                    tr_pick(
                        self.language,
                        "VirusTotal v3 API Key",
                        "Khóa API VirusTotal v3",
                    ),
                    tr_pick(
                        self.language,
                        "Enter API key (empty clears configured key; never logged):",
                        "Nhập khóa API (để trống để xóa khóa đã lưu; không bao giờ ghi log):",
                    ),
                );
                self.prompt_modal = Some(PromptModal::new(
                    title,
                    hint,
                    self.config
                        .virustotal_api_key
                        .as_deref()
                        .unwrap_or_default(),
                    true,
                    PromptAction::SetVirusTotalApiKey,
                ));
            }
            26 => {
                let (title, hint) = (
                    tr_pick(
                        self.language,
                        "Scan Exclusion Path / Glob",
                        "Đường dẫn / Glob loại trừ quét",
                    ),
                    tr_pick(
                        self.language,
                        "Enter exclusion pattern to add (or `CLEAR` to reset):",
                        "Nhập mẫu loại trừ để thêm (hoặc `CLEAR` để đặt lại):",
                    ),
                );
                self.prompt_modal = Some(PromptModal::new(
                    title,
                    hint,
                    "",
                    false,
                    PromptAction::AddExcludePath,
                ));
            }
            27 => {
                let (title, hint) = (
                    tr_pick(
                        self.language,
                        "Browser Domain Allowlist",
                        "Danh sách tên miền trình duyệt được bảo vệ",
                    ),
                    tr_pick(
                        self.language,
                        "Enter domain to protect (e.g. github.com, or `CLEAR` to reset):",
                        "Nhập tên miền cần bảo vệ (vd. github.com, hoặc `CLEAR` để đặt lại):",
                    ),
                );
                self.prompt_modal = Some(PromptModal::new(
                    title,
                    hint,
                    "",
                    false,
                    PromptAction::AddWhitelistDomain,
                ));
            }
            28 => {
                self.config.daemon_embed_sentinel = !self.config.daemon_embed_sentinel;
                self.config_dirty = true;
            }
            29 => {
                self.config.minimize_to_tray = !self.config.minimize_to_tray;
                self.config_dirty = true;
            }
            30 => {
                let (title, hint) = (
                    tr_pick(
                        self.language,
                        "Import CleanerML XML Rule File",
                        "Nhập tệp quy tắc CleanerML XML",
                    ),
                    tr_pick(
                        self.language,
                        "Enter path to BleachBit-compatible .xml CleanerML file:",
                        "Nhập đường dẫn tới tệp .xml CleanerML tương thích BleachBit:",
                    ),
                );
                self.prompt_modal = Some(PromptModal::new(
                    title,
                    hint,
                    self.paths
                        .config_dir
                        .join("custom.xml")
                        .display()
                        .to_string(),
                    false,
                    PromptAction::ImportCleanerMlPath,
                ));
            }
            31 => {
                let (title, hint) = (
                    tr_pick(
                        self.language,
                        "Install Community Rule Pack (.toml)",
                        "Cài gói quy tắc cộng đồng (.toml)",
                    ),
                    tr_pick(
                        self.language,
                        "Enter path to signed/reviewed .toml rule pack:",
                        "Nhập đường dẫn tới gói quy tắc .toml đã ký/duyệt:",
                    ),
                );
                self.prompt_modal = Some(PromptModal::new(
                    title,
                    hint,
                    self.paths
                        .config_dir
                        .join("pack.toml")
                        .display()
                        .to_string(),
                    false,
                    PromptAction::InstallCommunityRulePackPath { dry_run: false },
                ));
            }
            32 => {
                return vec![TuiEffect::RefreshDaemonJobs];
            }
            33 => {
                self.config.elevation_preference = self.config.elevation_preference.next();
                self.config_dirty = true;
                if self.config.elevation_preference.allows_passwordless_sudo()
                    && let Some(probe) = self.start_passwordless_probe_if_needed()
                {
                    return vec![probe];
                }
            }
            34 => {
                self.trigger_clear_session_elevation_password();
            }
            35 => {
                self.config.auto_check_updates = !self.config.auto_check_updates;
                self.config_dirty = true;
            }
            36 if self.config.skipped_update_version.is_some() => {
                self.config.skipped_update_version = None;
                self.config_dirty = true;
            }
            37 => {
                self.config.helper_opt_in_enabled = !self.config.helper_opt_in_enabled;
                self.config_dirty = true;
                if self.is_scan_active(BusyOp::HelperStatus, None) {
                    return Vec::new();
                }
                self.start_busy(
                    BusyOp::HelperStatus,
                    Some(tr(self.language, "helper.refresh_btn").to_string()),
                );
                return vec![TuiEffect::DispatchCore(CoreCommand::GetHelperStatus)];
            }
            38 => {
                let next = self.ui_mode().toggle();
                return self.apply_ui_mode_change(next, None);
            }
            39 => {
                self.prompt_modal = Some(PromptModal::new(
                    tr(self.language, "tui.settings.custom_hooks"),
                    tr(self.language, "tui.disk.hooks_empty_hint"),
                    "",
                    false,
                    PromptAction::AddCustomDiskHookSpec,
                ));
            }
            40 => {
                self.config.ddrescue_thermal_pause_celsius =
                    match self.config.ddrescue_thermal_pause_celsius {
                        None => Some(50),
                        Some(50) => Some(55),
                        Some(55) => Some(60),
                        Some(60) => Some(65),
                        Some(65) => Some(70),
                        _ => None,
                    };
                self.config_dirty = true;
            }
            41 => {
                self.config.agent_flight_recorder_enabled =
                    !self.config.agent_flight_recorder_enabled;
                self.config_dirty = true;
            }
            42 => {
                self.config.mcp_firewall_enabled = !self.config.mcp_firewall_enabled;
                self.config_dirty = true;
            }
            43 => {
                self.config.explainer_ai_opt_in = !self.config.explainer_ai_opt_in;
                self.config_dirty = true;
            }
            44 => {
                let cur = self
                    .config
                    .prometheus_bind
                    .as_deref()
                    .unwrap_or("127.0.0.1:9464");
                self.prompt_modal = Some(PromptModal::new(
                    tr(self.language, "prometheus.title"),
                    tr(self.language, "prometheus.opt_in_note"),
                    cur,
                    false,
                    PromptAction::SetPrometheusBindAddr,
                ));
            }
            45 => {
                let kinds = [
                    DatasetPackKind::GeoIpCountryMmdb,
                    DatasetPackKind::GeoIpAsnMmdb,
                    DatasetPackKind::Winapp2Ini,
                    DatasetPackKind::NsrlBloomFilter,
                ];
                let idx = self.dataset_selected_idx % kinds.len();
                let kind = kinds[idx];
                self.dataset_selected_idx = (idx + 1) % kinds.len();
                let seed = self
                    .dataset_statuses
                    .iter()
                    .find(|d| d.kind == kind)
                    .and_then(|d| d.path.as_ref())
                    .map(|p| p.display().to_string())
                    .unwrap_or_default();
                self.prompt_modal = Some(PromptModal::new(
                    tr(self.language, "datasets.title"),
                    tr(self.language, "datasets.download_url_label"),
                    seed,
                    false,
                    PromptAction::InstallDatasetPackSource { kind },
                ));
            }
            _ => {}
        }
        Vec::new()
    }

    fn toggle_auto_start(&mut self) -> Vec<TuiEffect> {
        let currently_enabled = self
            .auto_start_status
            .as_ref()
            .map_or(self.config.start_with_system, |s| s.enabled);
        let mode = if !currently_enabled {
            AutoStartMode::Daemon
        } else {
            self.auto_start_status
                .as_ref()
                .map_or(AutoStartMode::Daemon, |s| s.mode)
        };
        self.auto_start_toggle_pending = true;
        let label = tr(self.language, "status.autostart_updating").to_string();
        self.start_busy(BusyOp::AutoStartSet, Some(label));
        vec![TuiEffect::DispatchCore(CoreCommand::SetAutoStart {
            enabled: !currently_enabled,
            mode,
        })]
    }

    fn select_safe_items(&mut self) {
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
            let msg = tr_pick(
                self.language,
                &format!("Selected {added} safe OS trace(s)."),
                &format!("Đã chọn {added} dấu vết HĐH an toàn."),
            )
            .to_string();
            self.set_banner(StatusLevel::Success, msg);
            return;
        }
        if self.active_tab == TabId::DevCaches && self.dev_subview == DevSubView::GitHygiene {
            let added = self.select_all_safe_worktrees();
            let msg = tr_pick(
                self.language,
                &format!("Selected {added} safe Git worktree(s)."),
                &format!("Đã chọn {added} Git worktree an toàn."),
            )
            .to_string();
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
            let msg = tr_pick(
                self.language,
                &format!("Selected {added} unprotected domain(s)."),
                &format!("Đã chọn {added} tên miền chưa bảo vệ."),
            )
            .to_string();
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
            let msg = tr_pick(
                self.language,
                &format!("Selected {added} dehydrate-safe cloud cache item(s)."),
                &format!("Đã chọn {added} mục cache đám mây an toàn giải phóng."),
            )
            .to_string();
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
            self.set_banner(
                StatusLevel::Success,
                format!("Selected {added} safe external volume item(s)."),
            );
            return;
        }
        if matches!(self.active_tab, TabId::AppsUpgrades | TabId::SystemSettings)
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
            self.set_banner(
                StatusLevel::Success,
                format!("Selected {added} high-confidence orphan(s)."),
            );
            return;
        }
        if matches!(self.active_tab, TabId::Disk | TabId::Dupes)
            && self.disk_subview == DiskSubView::LargeOld
        {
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
            if let Some(report) = &self.agent_storage {
                for e in &report.entries {
                    if e.is_selected_by_default {
                        self.selected_agent_storage_ids.insert(e.id.clone());
                    }
                }
            }
            let added = self.selected_agent_storage_ids.len().saturating_sub(before);
            let msg = tr_pick(
                self.language,
                &format!("Selected {added} safe stale agent storage item(s)."),
                &format!("Đã chọn {added} mục lưu trữ Agent cũ an toàn."),
            )
            .to_string();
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
            let conflicts_with_selected = conflicting_prune_item_ids(&item.id)
                .iter()
                .any(|c| self.selected_item_ids.contains(*c));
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
            let conflicts = conflicting_prune_item_ids(&id)
                .iter()
                .any(|c| self.selected_item_ids.contains(*c));
            if !conflicts {
                self.select_item_id(&id);
            }
        }
        let added = self.selected_item_ids.len().saturating_sub(before);
        let msg = tr_pick(
            self.language,
            &format!("Selected {added} safe/stale items."),
            &format!("Đã chọn {added} mục an toàn/cũ."),
        )
        .to_string();
        self.set_banner(StatusLevel::Success, msg);
    }

    fn focused_clean_item(&self) -> Option<&CleanItem> {
        match self.active_tab {
            TabId::Cleaner => {
                let items = self.cleaner_items();
                items
                    .get(clamp_index(self.cleaner_selected, items.len()))
                    .copied()
            }
            TabId::DevCaches => {
                let items = self.dev_items();
                items
                    .get(clamp_index(self.dev_selected, items.len()))
                    .copied()
            }
            _ => None,
        }
    }

    fn can_password_elevate_items(&self, items: &[CleanItem]) -> bool {
        self.profile.supports_password_elevation()
            && items
                .iter()
                .filter_map(|i| i.requires_elevation.as_ref())
                .all(|p| p.sudo_stdin_command().is_some())
    }

    pub(super) fn trigger_clear_session_elevation_password(&mut self) {
        if self.has_cached_session_elevation_password() {
            self.clear_session_elevation_password();
            let msg = tr(self.language, "elevation.session.locked_notice").to_string();
            self.set_banner_only(StatusLevel::Info, msg.clone());
            self.push_toast(StatusLevel::Info, "elevation", msg);
        } else {
            let msg = tr(self.language, "elevation.session.none_notice").to_string();
            self.set_banner_only(StatusLevel::Info, msg.clone());
            self.push_toast(StatusLevel::Info, "elevation", msg);
        }
    }

    pub(super) fn handle_elevation_submit_error(&mut self, msg: &str) {
        self.clear_pending_elevation_auth();
        if let Some(modal) = &mut self.elevation_modal
            && modal.submitting
        {
            modal.submitting = false;
            modal.password.zeroize();
            modal.error_message = Some(msg.to_string());
            modal.entering_password = modal.password_supported;
        }
    }

    pub(crate) fn selected_items_for_active_clean_tab(&self) -> Vec<CleanItem> {
        match self.active_tab {
            TabId::Dashboard => self
                .scan_summary
                .as_ref()
                .map(|s| {
                    s.items
                        .iter()
                        .filter(|i| self.selected_item_ids.contains(&i.id))
                        .cloned()
                        .collect()
                })
                .unwrap_or_default(),
            TabId::DevCaches => self
                .dev_items()
                .into_iter()
                .filter(|i| self.selected_item_ids.contains(&i.id))
                .cloned()
                .collect(),
            TabId::Cleaner => self
                .cleaner_items()
                .into_iter()
                .filter(|i| self.selected_item_ids.contains(&i.id))
                .cloned()
                .collect(),
            _ => Vec::new(),
        }
    }

    fn selected_large_file_basket_items(&self) -> Vec<broomie_core::analyzer::BasketItem> {
        self.large_files
            .iter()
            .filter(|e| self.selected_large_paths.contains(&e.path))
            .map(|e| broomie_core::analyzer::BasketItem {
                path: e.path.clone(),
                size_bytes: e.local_bytes(),
                is_dir: false,
                category: broomie_core::analyzer::classify_file_visual_category(&e.path),
            })
            .collect()
    }

    fn confirm_risk_reviewed_basket_clean(
        &mut self,
        title: String,
        message: String,
        items: Vec<broomie_core::analyzer::BasketItem>,
        is_large_files: bool,
    ) -> Vec<TuiEffect> {
        let make_action = |items: Vec<broomie_core::analyzer::BasketItem>| {
            if is_large_files {
                ConfirmAction::CleanLargeFiles { items }
            } else {
                ConfirmAction::CleanCollectorBasket { items }
            }
        };
        let risk_state = self.basket_risk_review.as_ref();
        if risk_state.is_some_and(|r| r.scanning) {
            self.confirm_modal = Some(ConfirmModal {
                title,
                message,
                action: make_action(items),
            });
            self.set_banner(
                StatusLevel::Warning,
                tr(self.language, "space_lens.basket_risk_error_wait"),
            );
            return Vec::new();
        }
        if let Some(review) = risk_state
            && !review.is_ready_for(&items)
        {
            let err_banner = review.error.clone().unwrap_or_else(|| {
                tr(self.language, "space_lens.basket_risk_error_wait").to_string()
            });
            self.confirm_modal = Some(ConfirmModal {
                title,
                message,
                action: make_action(items),
            });
            self.set_banner(StatusLevel::Error, err_banner);
            return Vec::new();
        }
        if risk_state.is_some_and(|r| r.all_hard_blocked(&items)) {
            self.confirm_modal = Some(ConfirmModal {
                title,
                message,
                action: make_action(items),
            });
            self.set_banner(
                StatusLevel::Error,
                tr(self.language, "space_lens.basket_risk_error_all_blocked"),
            );
            return Vec::new();
        }
        if risk_state.is_some_and(|r| r.requires_acknowledgment() && !r.acknowledged) {
            self.confirm_modal = Some(ConfirmModal {
                title,
                message,
                action: make_action(items),
            });
            self.set_banner(
                StatusLevel::Warning,
                tr(self.language, "space_lens.basket_risk_error_ack"),
            );
            return Vec::new();
        }
        let allow_nested_project_markers = self
            .basket_risk_review
            .take()
            .is_some_and(|r| r.requires_acknowledgment() && r.acknowledged);
        let label = tr(self.language, "status.cleaning").to_string();
        if is_large_files {
            self.pending_large_files_clean = true;
        } else {
            self.pending_basket_clean_refresh = true;
        }
        self.start_busy(BusyOp::Clean, Some(label));
        let cmd = CoreCommand::CleanCollectorBasket {
            items,
            mode: self.cleaner_deletion_mode,
            allow_nested_project_markers,
        };
        self.pending_locksmith_command = Some(cmd.clone());
        vec![TuiEffect::DispatchCore(cmd)]
    }

    fn apply_ui_mode_change(
        &mut self,
        mode: UiMode,
        promoted_target: Option<&str>,
    ) -> Vec<TuiEffect> {
        let prev = self.config.ui_mode;
        self.config.ui_mode = mode;
        self.config_dirty = true;
        let mut bounced: Vec<&'static str> = Vec::new();

        if !mode.is_power() {
            if !self.dev_subview.visible_in(mode) {
                self.dev_subview = DevSubView::Caches;
                bounced.push("Dev");
            }
            if !self.recovery_subview.visible_in(mode) {
                self.recovery_subview = RecoverySubView::TrashUndo;
                bounced.push("Recovery");
            }
            if !self.monitor_subview.visible_in(mode) {
                self.monitor_subview = MonitorSubView::Overview;
                bounced.push("Monitor");
            }
            if !self.agents_subview.visible_in(mode) {
                self.agents_subview = AgentsSubView::Agents;
                bounced.push("Agents");
            }
            if !self.disk_view_mode.visible_in(mode) {
                self.disk_view_mode = SpaceLensViewMode::Tree;
                bounced.push("Space Lens");
            }
            if self.disk_size_basis != DiskSizeBasis::Allocated {
                self.disk_size_basis = DiskSizeBasis::Allocated;
            }
            self.disk_include_readonly_mounts = false;
            if !self.tools_subview.visible_in(mode) {
                if self.active_tab == TabId::AppsUpgrades {
                    self.tools_subview = ToolsSubView::Apps;
                    self.last_apps_subview = ToolsSubView::Apps;
                } else {
                    self.tools_subview = ToolsSubView::Update;
                    self.last_system_subview = ToolsSubView::Update;
                }
                bounced.push("Tools");
            }
            if self.cleaner_deletion_mode == DeletionMode::Shred {
                self.cleaner_deletion_mode = DeletionMode::Trash;
                bounced.push("Shred");
            }
            if self.dev_deletion_mode == DeletionMode::Shred {
                self.dev_deletion_mode = DeletionMode::Permanent;
            }
        }
        self.mark_dirty_and_clamp_selections();

        if prev != mode {
            if mode.is_power() {
                let title = tr(self.language, "ui_mode.toast_power_title").to_string();
                let detail = if let Some(target) = promoted_target {
                    tr_fmt(
                        self.language,
                        "ui_mode.toast_auto_promoted_detail",
                        &[("target", target)],
                    )
                } else {
                    tr(self.language, "ui_mode.toast_power_detail").to_string()
                };
                self.set_banner_only(StatusLevel::Info, format!("{title} — {detail}"));
                self.push_toast(StatusLevel::Info, title, detail);
            } else {
                let title = tr(self.language, "ui_mode.toast_standard_title").to_string();
                let detail = if bounced.is_empty() {
                    tr(self.language, "ui_mode.toast_standard_detail").to_string()
                } else {
                    let from = bounced.join(", ");
                    tr_fmt(
                        self.language,
                        "ui_mode.toast_standard_bounced_detail",
                        &[("from", &from)],
                    )
                };
                self.set_banner_only(StatusLevel::Info, format!("{title} — {detail}"));
                self.push_toast(StatusLevel::Info, title, detail);
            }
        }

        let mut effects = vec![TuiEffect::DispatchCore(CoreCommand::SaveConfig(
            self.config.clone(),
        ))];
        if mode.is_power() && self.tools_subview == ToolsSubView::Settings {
            effects.push(TuiEffect::DispatchCore(CoreCommand::ListDatasetStatuses));
        }
        effects
    }

    fn selected_dupes_and_hygiene_clean_items(&self) -> Vec<CleanItem> {
        let mut items = Vec::new();
        if self.media_dupe_mode {
            if let Some(report) = &self.media_duplicates {
                for g in &report.groups {
                    for item in &g.items {
                        if !item.is_recommended_keep && self.media_selected.contains(&item.path) {
                            items.push(clean_item_from_duplicate_path(
                                &item.path,
                                item.size_bytes,
                                &g.group_key,
                            ));
                        }
                    }
                }
            }
        } else if let Some(report) = &self.duplicates {
            for g in &report.groups {
                for p in &g.paths {
                    if self.selected_dupe_paths.contains(p) {
                        items.push(clean_item_from_duplicate_path(p, g.file_size, &g.hash_hex));
                    }
                }
            }
        }
        if let Some(hyg) = &self.hygiene {
            for p in &hyg.empty_dirs {
                if self.selected_hygiene_paths.contains(p) {
                    items.push(clean_item_from_hygiene_path(p, false));
                }
            }
            for p in &hyg.broken_symlinks {
                if self.selected_hygiene_paths.contains(p) {
                    items.push(clean_item_from_hygiene_path(p, true));
                }
            }
        }
        items
    }

    fn current_disk_snapshot_root(&self) -> PathBuf {
        self.disk_tree
            .as_ref()
            .map(|t| t.path.clone())
            .unwrap_or_else(|| self.paths.home.clone())
    }

    fn request_zero_loss_dedupe(&mut self, action: DedupeAction) -> Vec<TuiEffect> {
        if self.media_dupe_mode {
            let msg = tr_pick(
                self.language,
                "Zero-loss reflink/hardlink only supports byte-identical exact duplicates.",
                "Reflink/Hardlink không mất dữ liệu chỉ hỗ trợ bản trùng khớp từng byte.",
            );
            self.set_banner(StatusLevel::Info, msg);
            return Vec::new();
        }
        let Some(report) = &self.duplicates else {
            self.set_banner(StatusLevel::Info, tr(self.language, "disk.dupes_empty"));
            return Vec::new();
        };

        let rows = self.flattened_dupe_rows();
        let focused_hash = rows
            .get(clamp_index(self.disk_selected, rows.len()))
            .map(|r| match r {
                DupeListRow::GroupHeader { hash_hex, .. }
                | DupeListRow::FileCopy { hash_hex, .. } => hash_hex.clone(),
            });

        let target_group = focused_hash
            .as_deref()
            .and_then(|h| report.groups.iter().find(|g| g.hash_hex == h))
            .or_else(|| {
                report
                    .groups
                    .iter()
                    .find(|g| g.paths.iter().any(|p| self.selected_dupe_paths.contains(p)))
            });

        let Some(group) = target_group else {
            self.set_banner(StatusLevel::Info, tr(self.language, "disk.dupes_empty"));
            return Vec::new();
        };

        if group.paths.len() < 2 {
            self.set_banner(
                StatusLevel::Warning,
                tr(self.language, "disk.dupe_keep_one_warn"),
            );
            return Vec::new();
        }

        let selected_in_group: Vec<PathBuf> = group
            .paths
            .iter()
            .filter(|p| self.selected_dupe_paths.contains(*p))
            .cloned()
            .collect();
        let unselected_in_group: Vec<PathBuf> = group
            .paths
            .iter()
            .filter(|p| !self.selected_dupe_paths.contains(*p))
            .cloned()
            .collect();

        let (keep, targets) = if !selected_in_group.is_empty() && !unselected_in_group.is_empty() {
            (unselected_in_group[0].clone(), selected_in_group)
        } else {
            (group.paths[0].clone(), group.paths[1..].to_vec())
        };

        let reclaim_str = format_bytes(group.file_size.saturating_mul(targets.len() as u64));
        let (title, message) = match action {
            DedupeAction::Reflink => (
                tr(self.language, "dedupe.action_reflink").to_string(),
                tr_pick(
                    self.language,
                    &format!(
                        "{}\n\nKeep: {}\nTargets: {} file(s) ({reclaim_str})",
                        tr(self.language, "dedupe.reflink_desc"),
                        keep.display(),
                        targets.len(),
                    ),
                    &format!(
                        "{}\n\nGiữ gốc: {}\nMục tiêu: {} tệp ({reclaim_str})",
                        tr(self.language, "dedupe.reflink_desc"),
                        keep.display(),
                        targets.len(),
                    ),
                )
                .to_string(),
            ),
            DedupeAction::Hardlink => (
                tr(self.language, "dedupe.action_hardlink").to_string(),
                tr_pick(
                    self.language,
                    &format!(
                        "WARNING: {}\n\nKeep: {}\nTargets: {} file(s) ({reclaim_str})",
                        tr(self.language, "dedupe.hardlink_warn"),
                        keep.display(),
                        targets.len(),
                    ),
                    &format!(
                        "CẢNH BÁO: {}\n\nGiữ gốc: {}\nMục tiêu: {} tệp ({reclaim_str})",
                        tr(self.language, "dedupe.hardlink_warn"),
                        keep.display(),
                        targets.len(),
                    ),
                )
                .to_string(),
            ),
            DedupeAction::Trash => (
                tr(self.language, "dedupe.action_trash").to_string(),
                format!("Move {} file(s) ({reclaim_str}) to Trash?", targets.len()),
            ),
            DedupeAction::ExtentDedupe => (
                tr(self.language, "dedupe.action_extent").to_string(),
                tr_pick(
                    self.language,
                    &format!(
                        "{}\n\nKeep: {}\nTargets: {} file(s) ({reclaim_str})",
                        tr(self.language, "dedupe.extent_desc"),
                        keep.display(),
                        targets.len(),
                    ),
                    &format!(
                        "{}\n\nGiữ gốc: {}\nMục tiêu: {} tệp ({reclaim_str})",
                        tr(self.language, "dedupe.extent_desc"),
                        keep.display(),
                        targets.len(),
                    ),
                )
                .to_string(),
            ),
        };

        self.confirm_modal = Some(ConfirmModal {
            title,
            message,
            action: ConfirmAction::DeduplicateZeroLoss {
                keep,
                targets,
                action,
            },
        });
        Vec::new()
    }

    fn request_clean_sentinel_leftovers(&mut self) -> Vec<TuiEffect> {
        let events = self.filtered_sentinel_events();
        let idx = clamp_index(self.radar_selected, events.len());
        let Some(ev) = events.get(idx).copied() else {
            self.set_banner(
                StatusLevel::Info,
                tr(self.language, "tools.sentinel_events_empty"),
            );
            return Vec::new();
        };
        let Some(event_id) = ev.id else {
            self.set_banner(
                StatusLevel::Info,
                tr(self.language, "tools.no_matching_remnants"),
            );
            return Vec::new();
        };
        self.start_busy(
            BusyOp::SentinelLeftovers,
            Some(tr(self.language, "status.scanning").to_string()),
        );
        vec![TuiEffect::DispatchCore(
            CoreCommand::BuildSentinelLeftoverItems { event_id },
        )]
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
        let report = format_filtered_diagnostic_report_with_env(
            &filtered,
            &self.profile,
            Some(&env),
            self.log_filter,
            self.log_session_filter,
            self.search_input.value(),
        );
        Some((filtered.len(), report))
    }

    fn save_diagnostic_report_snapshot(
        &mut self,
        report: &str,
    ) -> std::io::Result<std::path::PathBuf> {
        let dir = diagnostic_reports_dir(&self.paths);
        let path = save_diagnostic_report_to_dir(&dir, report, Utc::now())?;
        self.last_saved_diagnostic_report_path = Some(path.clone());
        Ok(path)
    }

    fn save_diagnostic_report_action(&mut self) {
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
                let msg = tr_pick(
                    self.language,
                    &format!("Saved diagnostic report to: {}", path.display()),
                    &format!("Đã lưu báo cáo chẩn đoán tại: {}", path.display()),
                )
                .to_string();
                self.set_banner_only(StatusLevel::Success, msg.clone());
                self.push_toast(StatusLevel::Success, "logs", msg);
            }
            Err(err) => {
                let msg = tr_pick(
                    self.language,
                    &format!("Failed to save diagnostic report: {err}"),
                    &format!("Không thể lưu báo cáo chẩn đoán: {err}"),
                )
                .to_string();
                self.set_banner_only(StatusLevel::Error, msg.clone());
                self.push_toast(StatusLevel::Error, "logs", msg);
            }
        }
    }

    fn diagnostic_success_message(&self, entry_count: Option<usize>) -> String {
        if let Some(saved_path) = &self.last_saved_diagnostic_report_path {
            let path_disp = saved_path.display();
            return match entry_count {
                None => tr_pick(
                    self.language,
                    &format!("Copied diagnostic report & saved: {path_disp}"),
                    &format!("Đã sao chép báo cáo chẩn đoán & lưu tại: {path_disp}"),
                )
                .to_string(),
                Some(1) => tr_pick(
                    self.language,
                    &format!("Copied 1 diagnostic log & saved: {path_disp}"),
                    &format!("Đã sao chép 1 mục nhật ký chẩn đoán & lưu tại: {path_disp}"),
                )
                .to_string(),
                Some(n) => tr_pick(
                    self.language,
                    &format!("Copied {n} diagnostic logs & saved: {path_disp}"),
                    &format!("Đã sao chép {n} mục nhật ký chẩn đoán & lưu tại: {path_disp}"),
                )
                .to_string(),
            };
        }
        match entry_count {
            None => tr(
                self.language,
                "tui.action.copied_diagnostic_report_to_clipboard",
            )
            .to_string(),
            Some(1) => tr_pick(
                self.language,
                "Copied 1 diagnostic log to clipboard.",
                "Đã sao chép 1 mục nhật ký chẩn đoán vào clipboard.",
            )
            .to_string(),
            Some(n) => tr_pick(
                self.language,
                &format!("Copied {n} diagnostic logs to clipboard."),
                &format!("Đã sao chép {n} mục nhật ký chẩn đoán vào clipboard."),
            )
            .to_string(),
        }
    }

    fn diagnostic_failure_message(&self, err_msg: &str) -> String {
        if let Some(saved_path) = &self.last_saved_diagnostic_report_path {
            let path_disp = saved_path.display();
            return tr_pick(
                self.language,
                &format!("Clipboard unavailable ({err_msg}) — saved report to: {path_disp}"),
                &format!(
                    "Không thể sao chép vào clipboard ({err_msg}) — đã lưu báo cáo tại: {path_disp}"
                ),
            )
            .to_string();
        }
        tr_pick(
            self.language,
            &format!("Clipboard unavailable ({err_msg}); view report in Detail pane."),
            &format!(
                "Không thể sao chép vào clipboard ({err_msg}); xem chi tiết ở khung Chi tiết."
            ),
        )
        .to_string()
    }

    fn push_no_log_to_copy_error(&mut self, multi: bool) {
        let msg = if multi {
            tr_pick(
                self.language,
                "No visible diagnostic logs to copy.",
                "Không có nhật ký nào đang hiển thị để sao chép.",
            )
            .to_string()
        } else {
            tr(self.language, "status.no_log_selected").to_string()
        };
        self.set_banner_only(StatusLevel::Error, msg.clone());
        self.push_toast(StatusLevel::Error, "logs", msg);
    }

    fn emit_diagnostic_copy(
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

    fn apply_diagnostic_clipboard_outcome(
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
                tr_pick(
                    self.language,
                    "No visible diagnostic logs to copy.",
                    "Không có nhật ký nào đang hiển thị để sao chép.",
                )
                .to_string(),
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
                    let msg = tr_pick(
                        self.language,
                        &format!("Copied release URL to clipboard ({text})"),
                        &format!("Đã sao chép URL phát hành vào clipboard ({text})"),
                    )
                    .to_string();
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

    fn effects_for_dev_subview(&mut self) -> Vec<TuiEffect> {
        let scan_label = tr(self.language, "status.scanning").to_string();
        match self.dev_subview {
            DevSubView::Caches => {
                if !self.dev_scanned {
                    self.trigger_tab_scan_inner(false)
                } else {
                    Vec::new()
                }
            }
            DevSubView::AiModels
                if self.ai_models.is_none()
                    && !self.is_scan_active(BusyOp::AiModels, Some("scan.ai_models")) =>
            {
                self.start_busy(BusyOp::AiModels, Some(scan_label));
                vec![TuiEffect::DispatchCore(CoreCommand::ScanAiModels)]
            }
            DevSubView::AgentStorage
                if self.agent_storage.is_none()
                    && !self.is_scan_active(BusyOp::AgentStorage, Some("scan.agent_storage")) =>
            {
                self.start_busy(BusyOp::AgentStorage, Some(scan_label));
                vec![TuiEffect::DispatchCore(CoreCommand::ScanAgentStorage)]
            }
            DevSubView::GitHygiene
                if self.git_hygiene.is_none()
                    && !self.is_scan_active(BusyOp::GitHygiene, Some("scan.git_hygiene")) =>
            {
                self.start_busy(BusyOp::GitHygiene, Some(scan_label));
                vec![TuiEffect::DispatchCore(CoreCommand::ScanGitHygiene {
                    roots: vec![self.paths.home.clone()],
                })]
            }
            DevSubView::DevInfra
                if self.dev_infra.is_none()
                    && !self.is_scan_active(BusyOp::DevInfra, Some("scan.dev_infra")) =>
            {
                self.start_busy(BusyOp::DevInfra, Some(scan_label));
                vec![TuiEffect::DispatchCore(CoreCommand::ScanDevInfra)]
            }
            _ => Vec::new(),
        }
    }

    fn effects_for_tools_subview(&mut self) -> Vec<TuiEffect> {
        let scan_label = tr(self.language, "status.scanning").to_string();
        match self.tools_subview {
            ToolsSubView::Persistence
                if self.persistence_audit.is_none()
                    && !self.is_scan_active(BusyOp::PersistenceAudit, Some("scan.persistence")) =>
            {
                self.start_busy(BusyOp::PersistenceAudit, Some(scan_label));
                vec![TuiEffect::DispatchCore(CoreCommand::AuditPersistence {
                    hide_verified_os: self.persistence_hide_verified_os,
                })]
            }
            ToolsSubView::Secrets
                if self.secret_hygiene.is_none()
                    && !self.is_scan_active(BusyOp::SecretHygiene, Some("scan.secret_hygiene")) =>
            {
                self.start_busy(BusyOp::SecretHygiene, Some(scan_label));
                vec![TuiEffect::DispatchCore(CoreCommand::AuditSecretHygiene {
                    max_files: 500,
                })]
            }
            ToolsSubView::Privacy
                if self.privacy_permissions.is_none()
                    && !self.is_scan_active(
                        BusyOp::PrivacyPermissions,
                        Some("scan.privacy_permissions"),
                    ) =>
            {
                self.start_busy(BusyOp::PrivacyPermissions, Some(scan_label));
                vec![TuiEffect::DispatchCore(
                    CoreCommand::AuditPrivacyPermissions,
                )]
            }
            ToolsSubView::Upgrades if self.universal_upgrade_plan.is_none() => {
                if self.is_scan_active(BusyOp::UniversalUpgradePlan, Some("scan.upgrade_plan")) {
                    return Vec::new();
                }
                self.start_busy(
                    BusyOp::UniversalUpgradePlan,
                    Some(tr(self.language, "upgrade.preview_plan").to_string()),
                );
                let mut effects =
                    vec![TuiEffect::DispatchCore(CoreCommand::PlanUniversalUpgrade {
                        policy_override: None,
                    })];
                if self.outdated_report.is_none()
                    && !self.is_scan_active(BusyOp::ToolsOutdated, Some("scan.outdated"))
                {
                    self.start_busy(BusyOp::ToolsOutdated, Some(scan_label));
                    effects.push(TuiEffect::DispatchCore(CoreCommand::ScanOutdatedPackages));
                }
                effects
            }
            ToolsSubView::Optimize => {
                let mut effects = vec![self.refresh_dev_sweep_steps_effect()];
                if matches!(self.profile.os, OsKind::MacOs { .. }) && self.touchid_status.is_none()
                {
                    effects.push(TuiEffect::DispatchCore(CoreCommand::GetTouchIdStatus));
                }
                let profiles = self.hygiene_profiles_list();
                if let Some(active_prof) =
                    profiles.get(clamp_index(self.hygiene_profile_selected, profiles.len()))
                    && !self.hygiene_timer_statuses.contains_key(&active_prof.name)
                {
                    effects.push(TuiEffect::DispatchCore(CoreCommand::HygieneTimerStatus {
                        profile_name: active_prof.name.clone(),
                    }));
                }
                effects
            }
            ToolsSubView::Permissions => vec![TuiEffect::ProbeSystemPermissions {
                probe_user_folders: false,
            }],
            ToolsSubView::Settings => {
                let mut effects = vec![TuiEffect::RefreshDaemonJobs];
                if self.is_power_mode() && self.dataset_statuses.is_empty() {
                    effects.push(TuiEffect::DispatchCore(CoreCommand::ListDatasetStatuses));
                }
                if self.helper_status.is_none() && !self.is_scan_active(BusyOp::HelperStatus, None)
                {
                    self.start_busy(BusyOp::HelperStatus, None);
                    effects.push(TuiEffect::DispatchCore(CoreCommand::GetHelperStatus));
                }
                if let Some(probe) = self.start_passwordless_probe_if_needed() {
                    effects.push(probe);
                }
                effects
            }
            _ => Vec::new(),
        }
    }

    fn switch_to_tab(&mut self, tab: TabId) {
        self.active_tab = tab;
        let mode = self.ui_mode();
        match tab {
            TabId::Disk => {
                if self.disk_subview == DiskSubView::Duplicates {
                    self.disk_subview = DiskSubView::Tree;
                }
            }
            TabId::Dupes => {
                self.disk_subview = DiskSubView::Duplicates;
            }
            TabId::DevCaches if !self.dev_subview.visible_in(mode) => {
                self.dev_subview = DevSubView::Caches;
            }
            TabId::Monitor if !self.monitor_subview.visible_in(mode) => {
                self.monitor_subview = MonitorSubView::Overview;
            }
            TabId::Agents if !self.agents_subview.visible_in(mode) => {
                self.agents_subview = AgentsSubView::Agents;
            }
            TabId::Recovery if !self.recovery_subview.visible_in(mode) => {
                self.recovery_subview = RecoverySubView::TrashUndo;
            }
            TabId::AppsUpgrades
                if !APPS_UPGRADES_SUBVIEWS.contains(&self.tools_subview)
                    || !self.tools_subview.visible_in(mode) =>
            {
                let target = if self.last_apps_subview.visible_in(mode) {
                    self.last_apps_subview
                } else {
                    ToolsSubView::Apps
                };
                self.tools_subview = target;
            }
            TabId::SystemSettings
                if !SYSTEM_SETTINGS_SUBVIEWS.contains(&self.tools_subview)
                    || !self.tools_subview.visible_in(mode) =>
            {
                let target = if self.last_system_subview.visible_in(mode) {
                    self.last_system_subview
                } else {
                    ToolsSubView::Update
                };
                self.tools_subview = target;
            }
            _ => {}
        }
        self.focus_pane = FocusPane::Master;
        self.inspector_scroll = 0;
        self.inspector_max_scroll = None;
        self.clamp_selections();
    }

    fn radar_list_len(&self) -> usize {
        match self.radar_subview {
            RadarSubView::Writers => self.filtered_writers().len(),
            RadarSubView::Growth => self.filtered_growth().len(),
            RadarSubView::Audit => self.filtered_audit_logs().len(),
            RadarSubView::Sentinel => self.filtered_sentinel_events().len(),
        }
    }

    fn radar_scroll_offset(&self) -> usize {
        match self.radar_subview {
            RadarSubView::Writers => self.radar_writers_table_state.offset(),
            RadarSubView::Growth => self.radar_growth_table_state.offset(),
            RadarSubView::Audit => self.radar_audit_table_state.offset(),
            RadarSubView::Sentinel => self.radar_sentinel_table_state.offset(),
        }
    }

    fn trigger_junk_radar_scan(
        &mut self,
        scan_label: Option<String>,
        notify_if_busy: bool,
    ) -> Vec<TuiEffect> {
        if self.is_scan_active(BusyOp::JunkReport, Some("scan.junk_radar")) {
            if notify_if_busy {
                self.notify_scan_already_running();
            }
            return Vec::new();
        }
        self.start_busy(BusyOp::JunkReport, scan_label.clone());
        self.start_busy(BusyOp::AuditLogs, scan_label);
        self.start_busy(BusyOp::RadarTimer, None);
        self.start_busy(BusyOp::CausalForensics, None);
        vec![
            TuiEffect::DispatchCore(CoreCommand::GenerateJunkReport { since_hours: 168 }),
            TuiEffect::DispatchCore(CoreCommand::ListAuditLogs { limit: 50 }),
            TuiEffect::DispatchCore(CoreCommand::RadarTimerStatus),
            TuiEffect::DispatchCore(CoreCommand::SentinelStatus),
            TuiEffect::DispatchCore(CoreCommand::ListSentinelEvents { limit: 20 }),
            TuiEffect::DispatchCore(CoreCommand::BuildCausalForensicsGraph {
                since_hours: self.causal_window_hours,
            }),
        ]
    }

    fn effects_for_agents_subview(&mut self) -> Vec<TuiEffect> {
        match self.agents_subview {
            AgentsSubView::Agents => {
                if self.is_scan_active(BusyOp::AgentsScan, Some("scan.agents")) {
                    return Vec::new();
                }
                self.start_busy(BusyOp::AgentsScan, None);
                vec![TuiEffect::DispatchCore(CoreCommand::ScanAgents)]
            }
            AgentsSubView::UsageCost => {
                if self.agent_usage.is_none()
                    && !self.is_scan_active(BusyOp::AgentUsage, Some("scan.agent_usage"))
                {
                    self.start_busy(BusyOp::AgentUsage, None);
                    vec![TuiEffect::DispatchCore(CoreCommand::ScanAgentUsage {
                        persist_offsets: true,
                    })]
                } else {
                    Vec::new()
                }
            }
            AgentsSubView::McpSecurity => {
                if self.mcp_security.is_none()
                    && !self.is_scan_active(BusyOp::McpSecurity, Some("scan.mcp_security"))
                {
                    let roots = vec![self.disk_root.clone()];
                    self.start_busy(BusyOp::McpSecurity, None);
                    vec![TuiEffect::DispatchCore(CoreCommand::AuditMcpSecurity {
                        probe_live_schemas: self.mcp_probe_live_schemas,
                        project_roots: roots,
                    })]
                } else {
                    Vec::new()
                }
            }
            AgentsSubView::FlightRecorder => {
                let mut effects = Vec::new();
                if self.flight_sessions.is_empty()
                    && !self.is_scan_active(BusyOp::FlightSessions, None)
                {
                    self.start_busy(BusyOp::FlightSessions, None);
                    effects.push(TuiEffect::DispatchCore(
                        CoreCommand::ListAgentFlightSessions { limit: 50 },
                    ));
                }
                if self.mcp_firewall.is_none()
                    && !self.is_scan_active(BusyOp::McpFirewall, Some("scan.mcp_firewall"))
                {
                    self.start_busy(BusyOp::McpFirewall, None);
                    effects.push(TuiEffect::DispatchCore(CoreCommand::SampleMcpFirewall));
                }
                effects
            }
            AgentsSubView::Proposals => Vec::new(),
            AgentsSubView::JunkRadar => self.trigger_junk_radar_scan(None, false),
        }
    }

    pub(crate) fn selected_mcp_server_id(&self) -> Option<String> {
        let report = self.mcp_security.as_ref()?;
        if !report.findings.is_empty() {
            let idx = clamp_index(self.mcp_sec_selected, report.findings.len());
            if let Some(id) = report.findings.get(idx).and_then(|f| f.server_id.as_ref()) {
                return Some(id.clone());
            }
        }
        if !report.servers.is_empty() {
            let idx = clamp_index(self.mcp_sec_selected, report.servers.len());
            return report.servers.get(idx).map(|s| s.server_id.clone());
        }
        None
    }

    fn selected_mcp_secret_target(&self) -> Option<(PathBuf, String, String)> {
        let report = self.mcp_security.as_ref()?;
        if !report.findings.is_empty() {
            let idx = clamp_index(self.mcp_sec_selected, report.findings.len());
            if let Some(f) = report.findings.get(idx)
                && let Some(sid) = &f.server_id
                && let Some(srv) = report.servers.iter().find(|s| &s.server_id == sid)
                && let Some(env_var) = srv.plaintext_secret_keys.first()
            {
                return Some((
                    srv.config_path.clone(),
                    srv.server_name.clone(),
                    env_var.clone(),
                ));
            }
        }
        if !report.servers.is_empty() {
            let idx = clamp_index(self.mcp_sec_selected, report.servers.len());
            if let Some(srv) = report.servers.get(idx)
                && let Some(env_var) = srv.plaintext_secret_keys.first()
            {
                return Some((
                    srv.config_path.clone(),
                    srv.server_name.clone(),
                    env_var.clone(),
                ));
            }
        }
        report.servers.iter().find_map(|srv| {
            srv.plaintext_secret_keys.first().map(|env_var| {
                (
                    srv.config_path.clone(),
                    srv.server_name.clone(),
                    env_var.clone(),
                )
            })
        })
    }

    fn selected_worktree_reflink_root(&self) -> Option<PathBuf> {
        self.parent_disk_node()
            .map(|n| n.path.clone())
            .or_else(|| self.disk_tree.as_ref().map(|n| n.path.clone()))
            .or_else(|| Some(self.disk_root.clone()))
    }

    fn request_remediate_selected_causal_spike(&mut self) -> Vec<TuiEffect> {
        let Some(graph) = &self.causal_forensics else {
            self.set_banner(StatusLevel::Info, tr(self.language, "forensics.empty"));
            return Vec::new();
        };
        if graph.spikes.is_empty() {
            self.set_banner(StatusLevel::Info, tr(self.language, "forensics.empty"));
            return Vec::new();
        }
        let idx = clamp_index(self.causal_spike_selected, graph.spikes.len());
        let spike = &graph.spikes[idx];
        let Some(rem) = spike.remediations.first().cloned() else {
            self.set_banner(StatusLevel::Info, tr(self.language, "forensics.empty"));
            return Vec::new();
        };
        match rem {
            ForensicsRemediationAction::CleanCachePath {
                path,
                estimated_bytes,
                label,
            } => {
                let mut item = clean_item_from_hygiene_path(&path, false);
                item.size_bytes = item.size_bytes.max(estimated_bytes);
                let message = tr_fmt(
                    self.language,
                    "forensics.remediate_confirm",
                    &[("action", &label)],
                );
                self.confirm_modal = Some(ConfirmModal {
                    title: tr(self.language, "forensics.remediate_cache_btn").to_string(),
                    message,
                    action: ConfirmAction::CleanExplicitItems {
                        items: vec![item],
                        mode: DeletionMode::Trash,
                    },
                });
                Vec::new()
            }
            ForensicsRemediationAction::ReapOrphanMcp {
                pid,
                harness_id: _,
                label,
            } => {
                let message = tr_fmt(
                    self.language,
                    "forensics.remediate_confirm",
                    &[("action", &label)],
                );
                self.confirm_modal = Some(ConfirmModal {
                    title: tr(self.language, "forensics.remediate_orphan_btn").to_string(),
                    message,
                    action: ConfirmAction::ReapAgent(ReapAction::GracefulKill { pid }),
                });
                Vec::new()
            }
            ForensicsRemediationAction::PruneWorktree {
                worktree_path,
                branch: _,
                label,
            } => {
                let message = tr_fmt(
                    self.language,
                    "forensics.remediate_confirm",
                    &[("action", &label)],
                );
                let item = CleanItem {
                    id: format!("forensics-wt:{}", worktree_path.display()),
                    cleaner_id: "git_worktree".to_string(),
                    label,
                    allowed_root: worktree_path.parent().map(PathBuf::from),
                    path: worktree_path,
                    size_bytes: 0,
                    file_count: 1,
                    category: CleanerCategory::DevGlobal,
                    risk: RiskLevel::Caution,
                    method: CleanMethod::FileDelete,
                    selected_by_default: false,
                    requires_elevation: None,
                    active_pids: Vec::new(),
                    activity: None,
                    guard_process_names: Vec::new(),
                    guard_app_label: None,
                    notes: Some("Causal Forensics worktree prune".to_string()),
                };
                self.confirm_modal = Some(ConfirmModal {
                    title: tr(self.language, "forensics.remediate_worktree_btn").to_string(),
                    message,
                    action: ConfirmAction::CleanExplicitItems {
                        items: vec![item],
                        mode: DeletionMode::Trash,
                    },
                });
                Vec::new()
            }
        }
    }

    fn effects_for_monitor_subview(&mut self) -> Vec<TuiEffect> {
        match self.monitor_subview {
            MonitorSubView::Overview => {
                if self.monitor_app_groups_mode {
                    vec![TuiEffect::DispatchCore(CoreCommand::SampleAggregatedApps {
                        include_background_services: self.monitor_include_bg_services,
                    })]
                } else {
                    Vec::new()
                }
            }
            MonitorSubView::Bandwidth if self.process_bandwidth.is_none() => {
                vec![TuiEffect::DispatchCore(
                    CoreCommand::SampleProcessBandwidth {
                        enable_packet_probe: Some(self.config.enable_packet_bandwidth_probe),
                    },
                )]
            }
            MonitorSubView::Sensors if self.deep_sensors.is_none() => {
                vec![TuiEffect::DispatchCore(CoreCommand::SampleDeepSensors)]
            }
            MonitorSubView::Boot if self.boot_profile.is_none() => {
                vec![TuiEffect::DispatchCore(CoreCommand::ProfileBootTime)]
            }
            MonitorSubView::NetworkIntel => {
                vec![
                    TuiEffect::DispatchCore(CoreCommand::SampleNetworkTimeline {
                        since_hours: self.network_timeline_hours,
                        bucket_secs: if self.network_timeline_hours <= 24 {
                            300
                        } else {
                            3600
                        },
                        process_filter: None,
                        country_filter: None,
                    }),
                    TuiEffect::DispatchCore(CoreCommand::SampleNetworkAnomalies),
                ]
            }
            MonitorSubView::TriggersLocks => {
                vec![
                    TuiEffect::DispatchCore(CoreCommand::ListTriggerRules),
                    TuiEffect::DispatchCore(CoreCommand::EvaluateTriggersNow),
                    TuiEffect::DispatchCore(CoreCommand::ListAppSleepStates),
                ]
            }
            MonitorSubView::JunkRadar => self.trigger_junk_radar_scan(None, false),
            _ => Vec::new(),
        }
    }

    fn add_focused_disk_node_to_basket(&mut self) {
        let target: Option<(PathBuf, u64, bool)> = match self.disk_subview {
            DiskSubView::Tree => {
                if self.disk_view_mode == SpaceLensViewMode::FlatFiles {
                    let files = self.filtered_flat_files();
                    let idx = clamp_index(self.disk_selected, files.len());
                    files.get(idx).map(|f| {
                        (
                            f.path.clone(),
                            self.disk_size_basis_bytes(f.size_bytes, f.apparent_bytes),
                            false,
                        )
                    })
                } else if self.disk_bar_mode {
                    let has_parent = !self.disk_breadcrumb.is_empty();
                    let parent_offset = usize::from(has_parent);
                    let rows = self.disk_nested_bar_rows(12);
                    let total_len = rows.len() + parent_offset;
                    let idx = clamp_index(self.disk_selected, total_len);
                    if has_parent && idx == 0 {
                        None
                    } else {
                        rows.get(idx.saturating_sub(parent_offset))
                            .filter(|r| r.depth > 0)
                            .map(|r| (r.path.clone(), r.size_bytes, r.is_dir))
                    }
                } else {
                    let has_parent = !self.disk_breadcrumb.is_empty();
                    let children = self.filtered_disk_children();
                    let total_len = children.len() + usize::from(has_parent);
                    let idx = clamp_index(self.disk_selected, total_len);
                    if has_parent && idx == 0 {
                        None
                    } else {
                        let child_idx = if has_parent { idx - 1 } else { idx };
                        children
                            .get(child_idx)
                            .map(|c| (c.path.clone(), self.disk_size_basis.node_bytes(c), c.is_dir))
                    }
                }
            }
            DiskSubView::LargeOld
            | DiskSubView::Duplicates
            | DiskSubView::Basket
            | DiskSubView::Insights => None,
        };
        let Some((path, size_bytes, is_dir)) = target else {
            self.set_banner(StatusLevel::Info, tr(self.language, "cleaner.no_selection"));
            return;
        };
        let is_cloud_placeholder = self
            .disk_scan_extras
            .as_ref()
            .and_then(|e| e.provenance_by_path.get(&path))
            .is_some_and(|f| f.contains(NodeProvenanceFlags::CLOUD_PLACEHOLDER));
        let effective_size_bytes = if is_cloud_placeholder { 0 } else { size_bytes };
        let outcome = self
            .collector_basket
            .add(&path, effective_size_bytes, is_dir);
        let msg = match outcome {
            BasketAddOutcome::Added => format!(
                "{}: {} ({} · {})",
                tr(self.language, "space_lens.basket_add"),
                path.display(),
                self.collector_basket.len(),
                format_bytes(self.collector_basket.total_bytes())
            ),
            BasketAddOutcome::AlreadyPresent => tr_pick(
                self.language,
                &format!("Already in Collector Basket: {}", path.display()),
                &format!("Đã có trong Giỏ thu gom: {}", path.display()),
            )
            .to_string(),
            BasketAddOutcome::AlreadyCoveredByAncestor => tr_pick(
                self.language,
                &format!("Parent directory already in basket: {}", path.display()),
                &format!("Thư mục cha đã có trong giỏ: {}", path.display()),
            )
            .to_string(),
            BasketAddOutcome::ReplacedChildren(n) => format!(
                "{}: {} (replaced {n} child entry/entries)",
                tr(self.language, "space_lens.basket_add"),
                path.display()
            ),
        };
        self.set_banner(StatusLevel::Info, msg);
    }

    fn request_clean_collector_basket(&mut self) -> Vec<TuiEffect> {
        if self.collector_basket.is_empty() {
            self.set_banner(
                StatusLevel::Info,
                tr(self.language, "space_lens.basket_empty"),
            );
            return Vec::new();
        }
        let items = self.collector_basket.items().to_vec();
        let total_bytes = self.collector_basket.total_bytes();
        let preview: Vec<String> = items
            .iter()
            .take(5)
            .map(|i| format!("  • {} ({})", i.path.display(), format_bytes(i.size_bytes)))
            .collect();
        let extra = if items.len() > 5 {
            format!("\n  ... +{}", items.len() - 5)
        } else {
            String::new()
        };
        let preview_block = format!("{}{extra}", preview.join("\n"));
        let message = self.format_deletion_confirm_message(
            "staged Collector Basket item(s)",
            "mục trong Giỏ thu gom",
            items.len(),
            total_bytes,
            0,
            Some(&preview_block),
        );
        self.basket_risk_review = Some(BasketRiskReviewState {
            scanning: true,
            reports: Vec::new(),
            acknowledged: false,
            error: None,
        });
        self.confirm_modal = Some(ConfirmModal {
            title: tr(self.language, "space_lens.basket_confirm_title").to_string(),
            message,
            action: ConfirmAction::CleanCollectorBasket {
                items: items.clone(),
            },
        });
        vec![TuiEffect::DispatchCore(
            CoreCommand::InspectCollectorBasketRisks { items },
        )]
    }

    fn effects_for_disk_subview(&mut self) -> Vec<TuiEffect> {
        let mut effects = Vec::new();
        let root = self.disk_root.clone();
        match self.disk_subview {
            DiskSubView::Tree | DiskSubView::Basket => {}
            DiskSubView::LargeOld => {
                let large_is_fresh = !self.disk_rescan_needed
                    && self.large_files_scanned_root.as_deref() == Some(root.as_path());
                if !large_is_fresh
                    && !self.is_scan_active(BusyOp::DiskLargeOld, Some("scan.large_old"))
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
                            include_cloud_placeholders: self.large_include_cloud_placeholders,
                        },
                    }));
                }
            }
            DiskSubView::Duplicates => {
                if self.broken_files.is_none()
                    && !self.is_scan_active(BusyOp::DiskBrokenFiles, Some("scan.broken_files"))
                {
                    self.start_busy(BusyOp::DiskBrokenFiles, None);
                    effects.push(TuiEffect::DispatchCore(CoreCommand::ScanBrokenFiles {
                        root,
                        check_bad_extensions: true,
                    }));
                }
            }
            DiskSubView::Insights => {
                if self.hidden_space_insights.is_empty() {
                    effects.push(TuiEffect::DispatchCore(
                        CoreCommand::ListHiddenSpaceInsights,
                    ));
                }
                if self.disk_snapshots.is_empty() {
                    effects.push(TuiEffect::DispatchCore(CoreCommand::ListDiskSnapshots {
                        root: None,
                        limit: 20,
                    }));
                }
                if self.volume_space_breakdown.is_none() {
                    let bd_root = self
                        .disk_tree
                        .as_ref()
                        .map(|n| n.path.clone())
                        .unwrap_or(root);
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
                }
            }
        }
        effects
    }

    fn activate_focused_hidden_insight(&mut self) -> Vec<TuiEffect> {
        let idx = clamp_index(
            self.disk_insights_selected,
            self.hidden_space_insights.len(),
        );
        let Some(ins) = self.hidden_space_insights.get(idx).cloned() else {
            self.set_banner(StatusLevel::Info, tr(self.language, "cleaner.no_selection"));
            return Vec::new();
        };
        match classify_hidden_space_insight(&ins) {
            HiddenSpaceInsightGuidance::Actionable(plan) => {
                let size_str = format_bytes(plan.size_bytes);
                let impact = plan.impact_summary(self.language);
                let message = tr_pick(
                    self.language,
                    &format!(
                        "{} ({size_str})\nCommand: {}\n\n{impact}",
                        plan.label, plan.command_display
                    ),
                    &format!(
                        "{} ({size_str})\nLệnh: {}\n\n{impact}",
                        plan.label, plan.command_display
                    ),
                )
                .to_string();
                self.confirm_modal = Some(ConfirmModal {
                    title: tr(self.language, "disk.hidden_insights_title").to_string(),
                    message,
                    action: ConfirmAction::CleanHiddenSpaceInsight {
                        insight_id: ins.id,
                        action: plan.action,
                    },
                });
                Vec::new()
            }
            HiddenSpaceInsightGuidance::ReviewInLargeOld { path, min_age_days } => {
                self.disk_subview = DiskSubView::LargeOld;
                self.disk_selected = 0;
                if !self.guard_scan_not_active(BusyOp::DiskLargeOld, Some("scan.large_old")) {
                    return Vec::new();
                }
                self.pending_large_files_root = Some(path.clone());
                let scan_label = tr(self.language, "status.scanning").to_string();
                self.start_busy(BusyOp::DiskLargeOld, Some(scan_label));
                vec![TuiEffect::DispatchCore(CoreCommand::FindLargeOld {
                    root: path,
                    filter: LargeOldFilter {
                        min_size_bytes: self.large_threshold_bytes(),
                        min_age_days: Some(min_age_days),
                        top: 500,
                        include_cloud_placeholders: self.large_include_cloud_placeholders,
                    },
                })]
            }
            HiddenSpaceInsightGuidance::ManualOnly { note_en, note_vi } => {
                let note = tr_pick(self.language, note_en, note_vi);
                self.set_banner_only(StatusLevel::Info, note);
                self.push_toast(StatusLevel::Info, "disk", note);
                Vec::new()
            }
        }
    }

    fn request_apply_universal_upgrade(&mut self) -> Vec<TuiEffect> {
        let Some(plan) = &self.universal_upgrade_plan else {
            if !self.guard_scan_not_active(BusyOp::UniversalUpgradePlan, Some("scan.upgrade_plan"))
            {
                return Vec::new();
            }
            self.start_busy(
                BusyOp::UniversalUpgradePlan,
                Some(tr(self.language, "upgrade.preview_plan").to_string()),
            );
            return vec![TuiEffect::DispatchCore(CoreCommand::PlanUniversalUpgrade {
                policy_override: None,
            })];
        };
        if plan.ready_count == 0 {
            self.set_banner(StatusLevel::Info, tr(self.language, "upgrade.empty"));
            return Vec::new();
        }
        let preview: Vec<String> = plan
            .items
            .iter()
            .filter(|i| matches!(i.decision, UpgradeDecision::Ready))
            .take(5)
            .map(|i| {
                format!(
                    "  • [{}] {} ({} -> {})",
                    i.candidate.manager,
                    i.candidate.name,
                    i.candidate.current_version,
                    i.candidate.latest_version
                )
            })
            .collect();
        let extra = if plan.ready_count > 5 {
            format!("\n  ... +{}", plan.ready_count - 5)
        } else {
            String::new()
        };
        let snap_note = if plan.policy.pre_upgrade_snapshot {
            format!("\n[+ {}]", tr(self.language, "upgrade.snapshot_hook"))
        } else {
            String::new()
        };
        let message = tr_pick(
            self.language,
            &format!(
                "Apply {} ready upgrade(s) ({} pinned, {} cooldown, {} manual skipped)?\n{}{extra}{snap_note}",
                plan.ready_count,
                plan.skipped_pinned_count,
                plan.skipped_cooldown_count,
                plan.manual_only_count,
                preview.join("\n")
            ),
            &format!(
                "Thực hiện {} bản nâng cấp sẵn sàng (bỏ qua {} đã ghim, {} chờ nguội, {} thủ công)?\n{}{extra}{snap_note}",
                plan.ready_count,
                plan.skipped_pinned_count,
                plan.skipped_cooldown_count,
                plan.manual_only_count,
                preview.join("\n")
            ),
        )
        .to_string();
        self.confirm_modal = Some(ConfirmModal {
            title: tr(self.language, "upgrade.apply_ready").to_string(),
            message,
            action: ConfirmAction::ApplyUniversalUpgrade,
        });
        Vec::new()
    }

    fn request_create_ddrescue_image(&mut self) -> Vec<TuiEffect> {
        let source_path = self
            .recovery_drives
            .get(clamp_index(
                self.recovery_drive_selected,
                self.recovery_drives.len(),
            ))
            .map(|d| (d.id.clone(), d.device_path.clone()))
            .or_else(|| {
                self.recovery_scan_source_path
                    .clone()
                    .map(|p| ("source".to_string(), p))
            });
        let Some((id, source_path)) = source_path else {
            self.start_busy(BusyOp::RecoveryDrives, None);
            return vec![TuiEffect::DispatchCore(CoreCommand::ListRecoveryDrives)];
        };
        let stem = sanitize_drive_image_stem(&id);
        let image_path = self
            .recovery_export_dest
            .join(format!("{stem}.ddrescue.img"));
        let mapfile_path = self
            .recovery_export_dest
            .join(format!("{stem}.ddrescue.mapfile"));
        let message = tr_pick(
            self.language,
            &format!(
                "Run 4-phase ddrescue imager (Copy -> Trim -> Scrape -> Retry)?\nSource: {}\nImage: {}\nMapfile: {}",
                source_path.display(),
                image_path.display(),
                mapfile_path.display()
            ),
            &format!(
                "Chạy tạo ảnh đĩa 4 pha ddrescue (Sao chép -> Cắt tỉa -> Quét -> Thử lại)?\nNguồn: {}\nẢnh đĩa: {}\nMapfile: {}",
                source_path.display(),
                image_path.display(),
                mapfile_path.display()
            ),
        )
        .to_string();
        self.confirm_modal = Some(ConfirmModal {
            title: tr(self.language, "recovery.ddrescue.title").to_string(),
            message,
            action: ConfirmAction::CreateDdrescueImage {
                source_path,
                image_path,
                mapfile_path,
                options: DdrescueOptions {
                    max_retries: self.ddrescue_max_retries,
                    allow_unknown_destination: false,
                    domain_mapfile_path: self.ddrescue_domain_mapfile_path.clone(),
                    use_allocated_domain_from_fs: self.ddrescue_use_domain_map,
                    fill_mode_marker: if self.ddrescue_fill_marker.is_empty() {
                        None
                    } else {
                        Some(self.ddrescue_fill_marker.clone())
                    },
                    ..DdrescueOptions::default()
                },
            },
        });
        Vec::new()
    }

    fn request_search_lost_partitions(&mut self) -> Vec<TuiEffect> {
        self.request_search_lost_partitions_inner(true)
    }

    fn request_search_lost_partitions_inner(&mut self, notify_if_busy: bool) -> Vec<TuiEffect> {
        if self.is_scan_active(
            BusyOp::RecoveryLostPartitions,
            Some("scan.recovery_partitions"),
        ) {
            if notify_if_busy {
                self.notify_scan_already_running();
            }
            return Vec::new();
        }
        let source_path = self
            .recovery_drives
            .get(clamp_index(
                self.recovery_drive_selected,
                self.recovery_drives.len(),
            ))
            .map(|d| d.device_path.clone())
            .or_else(|| self.recovery_scan_source_path.clone())
            .or_else(|| self.ddrescue_summary.as_ref().map(|s| s.image_path.clone()));
        let Some(source_path) = source_path else {
            if self.is_scan_active(BusyOp::RecoveryDrives, Some("scan.recovery_drives")) {
                if notify_if_busy {
                    self.notify_scan_already_running();
                }
                return Vec::new();
            }
            self.start_busy(BusyOp::RecoveryDrives, None);
            return vec![TuiEffect::DispatchCore(CoreCommand::ListRecoveryDrives)];
        };
        self.start_busy(
            BusyOp::RecoveryLostPartitions,
            Some(tr(self.language, "recovery.partitions.search").to_string()),
        );
        vec![TuiEffect::DispatchCore(CoreCommand::SearchLostPartitions {
            source_path,
        })]
    }

    fn request_scan_selected_lost_partition(&mut self) -> Vec<TuiEffect> {
        if self.active_tab != TabId::Recovery
            || self.recovery_subview != RecoverySubView::Partitions
        {
            return Vec::new();
        }
        if self.is_scan_active(BusyOp::RecoveryScan, Some("scan.recovery_deep")) {
            self.notify_scan_already_running();
            return Vec::new();
        }
        let Some(report) = &self.lost_partitions else {
            return self.request_search_lost_partitions();
        };
        let filtered = self.filtered_lost_partitions();
        let Some(part) = filtered
            .get(clamp_index(self.lost_partition_selected, filtered.len()))
            .copied()
            .cloned()
        else {
            self.set_banner(
                StatusLevel::Info,
                tr(self.language, "recovery.partitions.empty"),
            );
            return Vec::new();
        };
        let source_path = report.source_path.clone();
        let source_kind = if source_path
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("img"))
        {
            RecoverySourceKind::Image
        } else {
            RecoverySourceKind::Volume
        };
        let config = RecoveryScanConfig {
            source_path: source_path.clone(),
            source_kind,
            mode: self.recovery_scan_mode,
            categories: ScanCategories::all(),
            max_candidates: Some(5_000),
            max_file_size: None,
            include_resident_data: true,
        };
        self.recovery_scan_source_path = Some(source_path.clone());
        self.clear_recovery_candidates();
        self.recovery_virtual_tree.clear();
        self.recovery_preview = None;
        self.start_busy(
            BusyOp::RecoveryScan,
            Some(tr(self.language, "recovery.partitions.virtual_scan").to_string()),
        );
        vec![TuiEffect::DispatchCore(CoreCommand::ScanLostPartition {
            source_path,
            partition_offset: part.start_offset,
            partition_length: part.size_bytes,
            config: Box::new(config),
            unlocked_session_id: self.unlocked_volume_session_id.clone(),
        })]
    }

    fn request_dedupe_ai_models_reflink(&mut self) -> Vec<TuiEffect> {
        let Some(inv) = &self.ai_models else {
            self.set_banner(StatusLevel::Info, tr(self.language, "ai_models.empty"));
            return Vec::new();
        };
        let rows = self.ai_model_rows();
        let cluster_idx = rows
            .get(clamp_index(self.ai_model_selected, rows.len()))
            .and_then(|r| match r {
                AiModelListRow::DuplicateCluster(idx) => Some(*idx),
                _ => None,
            })
            .or_else(|| (!inv.duplicate_clusters.is_empty()).then_some(0));
        let Some(cluster) = cluster_idx.and_then(|i| inv.duplicate_clusters.get(i)) else {
            self.set_banner(StatusLevel::Info, tr(self.language, "ai_models.empty"));
            return Vec::new();
        };
        let paths: Vec<PathBuf> = cluster
            .entries
            .iter()
            .map(|e| {
                e.blob_paths
                    .first()
                    .cloned()
                    .unwrap_or_else(|| e.path.clone())
            })
            .collect();
        if paths.len() < 2 {
            self.set_banner(StatusLevel::Info, tr(self.language, "ai_models.empty"));
            return Vec::new();
        }
        let keep = paths[0].clone();
        let targets = paths[1..].to_vec();
        let reclaim_str = format_bytes(cluster.reclaimable_bytes);
        let message = tr_pick(
            self.language,
            &format!(
                "{}\n\nKeep: {}\nTargets: {} file(s) ({reclaim_str} reclaimable)",
                tr(self.language, "dedupe.reflink_desc"),
                keep.display(),
                targets.len()
            ),
            &format!(
                "{}\n\nGiữ gốc: {}\nMục tiêu: {} tệp (tiết kiệm {reclaim_str})",
                tr(self.language, "dedupe.reflink_desc"),
                keep.display(),
                targets.len()
            ),
        )
        .to_string();
        self.confirm_modal = Some(ConfirmModal {
            title: tr(self.language, "ai_models.dedupe_reflink").to_string(),
            message,
            action: ConfirmAction::DedupeAiModelsReflink { keep, targets },
        });
        Vec::new()
    }

    fn request_clean_dev_subview(&mut self) -> Vec<TuiEffect> {
        match self.dev_subview {
            DevSubView::Caches => Vec::new(),
            DevSubView::AiModels => {
                let Some(inv) = &self.ai_models else {
                    self.set_banner(StatusLevel::Info, tr(self.language, "ai_models.empty"));
                    return Vec::new();
                };
                let rows = self.ai_model_rows();
                let orphan_opt = rows
                    .get(clamp_index(self.ai_model_selected, rows.len()))
                    .and_then(|r| match r {
                        AiModelListRow::Orphan(idx) => inv.orphan_blobs.get(*idx),
                        _ => None,
                    });
                let targets: Vec<_> = if let Some(orphan) = orphan_opt {
                    vec![orphan]
                } else {
                    inv.orphan_blobs.iter().collect()
                };
                if targets.is_empty() {
                    self.set_banner(StatusLevel::Info, tr(self.language, "ai_models.empty"));
                    return Vec::new();
                }
                let items: Vec<CleanItem> = targets
                    .iter()
                    .map(|o| CleanItem {
                        id: o.id.clone(),
                        cleaner_id: "dev.ai_models.orphan".to_string(),
                        label: o.model_name.clone(),
                        path: o.path.clone(),
                        allowed_root: o.path.parent().map(std::path::Path::to_path_buf),
                        size_bytes: o.size_bytes,
                        file_count: 1,
                        category: CleanerCategory::AiAgent,
                        risk: RiskLevel::Moderate,
                        method: CleanMethod::FileDelete,
                        selected_by_default: false,
                        requires_elevation: None,
                        active_pids: Vec::new(),
                        activity: None,
                        guard_process_names: Vec::new(),
                        guard_app_label: None,
                        notes: Some(o.runtime.display_name().to_string()),
                    })
                    .collect();
                let total_bytes: u64 = items
                    .iter()
                    .fold(0u64, |acc, i| acc.saturating_add(i.size_bytes));
                let message = self.format_deletion_confirm_message(
                    "orphaned AI model blob(s)",
                    "mảnh mô hình AI mồ côi",
                    items.len(),
                    total_bytes,
                    0,
                    None,
                );
                self.confirm_modal = Some(ConfirmModal {
                    title: tr(self.language, "ai_models.orphans").to_string(),
                    message,
                    action: ConfirmAction::CleanAiOrphans { items },
                });
                Vec::new()
            }
            DevSubView::AgentStorage => {
                let Some(report) = &self.agent_storage else {
                    self.set_banner(StatusLevel::Info, tr(self.language, "agent_storage.empty"));
                    return Vec::new();
                };
                let all_items = agent_storage_to_clean_items(report);
                let items: Vec<CleanItem> = if !self.selected_agent_storage_ids.is_empty() {
                    all_items
                        .into_iter()
                        .filter(|i| self.selected_agent_storage_ids.contains(&i.id))
                        .collect()
                } else {
                    let filtered = self.filtered_agent_storage_entries();
                    let focused_id = filtered
                        .get(clamp_index(self.agent_storage_selected, filtered.len()))
                        .map(|e| e.id.as_str());
                    all_items
                        .into_iter()
                        .filter(|i| Some(i.id.as_str()) == focused_id)
                        .collect()
                };
                if items.is_empty() {
                    self.set_banner(
                        StatusLevel::Warning,
                        tr(self.language, "status.nothing_selected"),
                    );
                    return Vec::new();
                }
                let total_bytes: u64 = items
                    .iter()
                    .fold(0u64, |acc, i| acc.saturating_add(i.size_bytes));
                let vacuum_note = tr_pick(
                    self.language,
                    "(SQLite stores use VACUUM; file entries follow active deletion mode.)",
                    "(Kho SQLite dùng VACUUM; tệp dữ liệu tuân theo chế độ xóa đang chọn.)",
                );
                let message = self.format_deletion_confirm_message(
                    "coding agent storage item(s)",
                    "mục lưu trữ Coding Agent",
                    items.len(),
                    total_bytes,
                    0,
                    Some(vacuum_note),
                );
                self.confirm_modal = Some(ConfirmModal {
                    title: tr(self.language, "agent_storage.clean_stale").to_string(),
                    message,
                    action: ConfirmAction::CleanAgentStorage { items },
                });
                Vec::new()
            }
            DevSubView::GitHygiene => {
                let Some(report) = &self.git_hygiene else {
                    self.set_banner(StatusLevel::Info, tr(self.language, "git_hygiene.empty"));
                    return Vec::new();
                };
                let rows = self.git_hygiene_rows();
                let focused = rows
                    .get(clamp_index(self.git_hygiene_selected, rows.len()))
                    .copied();
                if let Some(GitHygieneRow::Repo(idx)) = focused
                    && let Some(repo) = report.repos.get(idx)
                {
                    if repo.is_dirty {
                        self.set_banner(
                            StatusLevel::Warning,
                            tr(self.language, "git_hygiene.dirty_guard"),
                        );
                    } else {
                        self.set_banner(
                            StatusLevel::Info,
                            tr(self.language, "git_hygiene.repo_bloat"),
                        );
                    }
                    return Vec::new();
                }
                if self.selected_worktree_ids.is_empty() {
                    if let Some(GitHygieneRow::Worktree(idx)) = focused
                        && let Some(wt) = report.worktrees.get(idx)
                    {
                        if wt.is_primary_worktree() {
                            self.set_banner(
                                StatusLevel::Warning,
                                tr(self.language, "git_hygiene.badge_primary"),
                            );
                            return Vec::new();
                        }
                        if !wt.is_removable() {
                            self.set_banner(
                                StatusLevel::Warning,
                                tr(self.language, "git_hygiene.dirty_guard"),
                            );
                            return Vec::new();
                        }
                    }
                    self.set_banner(
                        StatusLevel::Info,
                        tr(self.language, "git_hygiene.none_selected"),
                    );
                    return Vec::new();
                }
                let items =
                    git_worktrees_to_selected_clean_items(report, &self.selected_worktree_ids);
                if items.is_empty() {
                    self.set_banner(
                        StatusLevel::Info,
                        tr(self.language, "git_hygiene.none_selected"),
                    );
                    return Vec::new();
                }
                let dirty_names: Vec<String> = report
                    .worktrees
                    .iter()
                    .filter(|w| {
                        self.selected_worktree_ids.contains(&w.clean_item_id()) && w.is_dirty
                    })
                    .map(|w| w.worktree_name.clone())
                    .collect();
                let unmerged_names: Vec<String> = report
                    .worktrees
                    .iter()
                    .filter(|w| {
                        self.selected_worktree_ids.contains(&w.clean_item_id()) && w.is_unmerged
                    })
                    .map(|w| w.worktree_name.clone())
                    .collect();
                let total_bytes: u64 = items
                    .iter()
                    .fold(0u64, |acc, i| acc.saturating_add(i.size_bytes));
                let mut warnings = Vec::new();
                if !dirty_names.is_empty() {
                    warnings.push(format!(
                        "{} {}",
                        tr(self.language, "git_hygiene.confirm_dirty_warn"),
                        dirty_names.join(", ")
                    ));
                }
                if !unmerged_names.is_empty() {
                    warnings.push(format!(
                        "{} {}",
                        tr(self.language, "git_hygiene.confirm_unmerged_warn"),
                        unmerged_names.join(", ")
                    ));
                }
                let warn_extra = if warnings.is_empty() {
                    None
                } else {
                    Some(warnings.join("\n"))
                };
                let message = self.format_deletion_confirm_message(
                    "selected Git worktree(s)",
                    "Git worktree đã chọn",
                    items.len(),
                    total_bytes,
                    0,
                    warn_extra.as_deref(),
                );
                self.confirm_modal = Some(ConfirmModal {
                    title: tr(self.language, "git_hygiene.confirm_title").to_string(),
                    message,
                    action: ConfirmAction::CleanGitWorktrees { items },
                });
                Vec::new()
            }
            DevSubView::DevInfra => {
                self.set_banner(
                    StatusLevel::Info,
                    tr(self.language, "dev_infra.compact_guide"),
                );
                Vec::new()
            }
        }
    }

    fn effects_for_cleaner_subview(&mut self) -> Vec<TuiEffect> {
        let mut effects = Vec::new();
        match self.cleaner_subview {
            CleanerSubView::Items => {}
            CleanerSubView::OsTraces => {
                if self.os_traces.is_empty()
                    && !self.is_scan_active(BusyOp::OsTraces, Some("scan.os_traces"))
                {
                    self.start_busy(
                        BusyOp::OsTraces,
                        Some(tr(self.language, "status.scanning").to_string()),
                    );
                    effects.push(TuiEffect::DispatchCore(CoreCommand::ScanOsTraces));
                }
            }
            CleanerSubView::DomainPrivacy => {
                if self.browser_domains.is_empty()
                    && !self.is_scan_active(BusyOp::CleanerScan, Some("scan.browser_domains"))
                {
                    effects.push(TuiEffect::DispatchCore(
                        CoreCommand::InspectBrowserDomainStorage,
                    ));
                }
            }
            CleanerSubView::CloudStorage => {
                if self.cloud_storage.is_none()
                    && !self.is_scan_active(BusyOp::CleanerScan, Some("scan.cloud_storage"))
                {
                    effects.push(TuiEffect::DispatchCore(CoreCommand::ScanCloudStorage));
                }
            }
            CleanerSubView::External => {}
        }
        effects
    }

    pub(crate) fn hygiene_profiles_list(&self) -> Vec<broomie_core::config::HygieneProfile> {
        if self.config.hygiene_profiles.is_empty() {
            default_hygiene_profiles()
        } else {
            let mut profiles = self.config.hygiene_profiles.clone();
            for builtin in default_hygiene_profiles() {
                if !profiles.iter().any(|p| p.name == builtin.name) {
                    profiles.push(builtin);
                }
            }
            profiles
        }
    }

    fn select_dev_cache_sweep_profile(
        &mut self,
        effects: &mut Vec<TuiEffect>,
    ) -> Option<broomie_core::config::HygieneProfile> {
        effects.push(self.refresh_dev_sweep_steps_effect());
        let profiles = self.hygiene_profiles_list();
        let idx = profiles.iter().position(|p| p.is_dev_cache_sweep())?;
        self.hygiene_profile_selected = idx;
        profiles.into_iter().nth(idx)
    }

    fn prompt_run_hygiene_profile(
        &mut self,
        prof: &broomie_core::config::HygieneProfile,
        dry_run: bool,
    ) -> Vec<TuiEffect> {
        let name = prof.name.clone();
        if dry_run {
            self.start_busy(BusyOp::HygieneProfile, None);
            return vec![TuiEffect::DispatchCore(CoreCommand::RunHygieneProfile {
                profile_name: name,
                dry_run: true,
            })];
        }
        let template = if prof.uses_permanent_delete() {
            tr(self.language, "hygiene.confirm_live_permanent")
        } else {
            tr(self.language, "hygiene.confirm_live_trash")
        };
        let title = if prof.uses_permanent_delete() {
            format!(
                "{} · {}",
                tr(self.language, "tools.sub_optimize"),
                tr(self.language, "hygiene.permanent_delete_badge")
            )
        } else {
            tr(self.language, "tools.sub_optimize").to_string()
        };
        self.confirm_modal = Some(ConfirmModal {
            title,
            message: template.replace("{profile}", &name),
            action: ConfirmAction::RunHygieneProfile {
                profile_name: name,
                dry_run: false,
            },
        });
        Vec::new()
    }

    fn toggle_hygiene_profile_timer(
        &mut self,
        prof: &broomie_core::config::HygieneProfile,
    ) -> Vec<TuiEffect> {
        let installed = self
            .hygiene_timer_statuses
            .get(&prof.name)
            .is_some_and(|t| t.installed);
        let next_enabled = !installed;
        self.start_busy(BusyOp::HygieneTimer, None);
        vec![TuiEffect::DispatchCore(CoreCommand::SetHygieneSchedule {
            profile_name: prof.name.clone(),
            enabled: next_enabled,
            interval_hours: prof.interval_hours.max(1),
            stale_days: prof.stale_days,
        })]
    }

    fn request_clean_external_volume(&mut self) -> Vec<TuiEffect> {
        let items: Vec<CleanItem> = if !self.external_volume_selected_ids.is_empty() {
            self.filtered_external_volume_items()
                .into_iter()
                .filter(|i| self.external_volume_selected_ids.contains(&i.id))
                .cloned()
                .collect()
        } else {
            Vec::new()
        };
        if items.is_empty() {
            self.set_banner(
                StatusLevel::Warning,
                tr(self.language, "status.nothing_selected"),
            );
            return Vec::new();
        }
        let total_bytes: u64 = items
            .iter()
            .fold(0u64, |acc, i| acc.saturating_add(i.size_bytes));
        let mode = self.cleaner_deletion_mode;
        let message = self.format_deletion_confirm_message(
            "external volume item(s)",
            "mục trên ổ đĩa ngoài",
            items.len(),
            total_bytes,
            0,
            None,
        );
        self.confirm_modal = Some(ConfirmModal {
            title: tr(self.language, "modal.confirm_title").to_string(),
            message,
            action: ConfirmAction::CleanExternalVolume { items, mode },
        });
        Vec::new()
    }

    fn request_clean_orphaned_app_data(&mut self) -> Vec<TuiEffect> {
        let filtered = self.filtered_orphaned_app_data();
        let entries: Vec<_> = if !self.selected_orphan_ids.is_empty() {
            filtered
                .into_iter()
                .filter(|e| self.selected_orphan_ids.contains(&e.id))
                .collect()
        } else {
            filtered
                .get(clamp_index(self.orphan_selected, filtered.len()))
                .copied()
                .into_iter()
                .collect()
        };
        let items: Vec<CleanItem> = entries
            .into_iter()
            .map(|e| {
                let mut item = clean_item_from_hygiene_path(&e.path, false);
                item.id = format!("orphan:{}", e.id);
                item.cleaner_id = "uninstaller.orphan".to_string();
                item.label = format!("{} — {}", e.app_guess, e.path.display());
                item.size_bytes = e.size_bytes;
                item.notes = Some(e.reason.clone());
                item
            })
            .collect();
        if items.is_empty() {
            self.set_banner(
                StatusLevel::Warning,
                tr(self.language, "status.nothing_selected"),
            );
            return Vec::new();
        }
        let total_bytes: u64 = items
            .iter()
            .fold(0u64, |acc, i| acc.saturating_add(i.size_bytes));
        let msg = self.format_deletion_confirm_message(
            "orphaned app data item(s)",
            "mục dữ liệu ứng dụng mồ côi",
            items.len(),
            total_bytes,
            0,
            None,
        );
        self.confirm_modal = Some(ConfirmModal {
            title: tr(self.language, "modal.confirm_title").to_string(),
            message: msg,
            action: ConfirmAction::CleanOrphanedAppData { items },
        });
        Vec::new()
    }

    fn submit_prompt_modal(&mut self, mut prompt: PromptModal) -> Vec<TuiEffect> {
        let action = std::mem::replace(&mut prompt.action, PromptAction::AddExcludePath);
        let (raw, mut raw_secret) = if prompt.masked {
            (String::new(), prompt.take_masked_secret())
        } else if matches!(action, PromptAction::RecoveryUnlockPassphrase { .. }) {
            let secret = Zeroizing::new(prompt.input.value().to_string());
            prompt.input.reset();
            (String::new(), secret)
        } else {
            (
                prompt.input.value().trim().to_string(),
                Zeroizing::new(String::new()),
            )
        };
        prompt.zeroize_masked_input();
        drop(prompt);
        let mut effects = Vec::new();
        match action {
            PromptAction::ExternalVolumeScanPath => {
                if !raw.is_empty() {
                    self.active_tab = TabId::Cleaner;
                    self.cleaner_subview = CleanerSubView::External;
                    if self.guard_scan_not_active(
                        BusyOp::ExternalVolumeScan,
                        Some("scan.external_volume"),
                    ) {
                        let root = PathBuf::from(&raw);
                        self.external_volume_root = Some(root.clone());
                        self.start_busy(
                            BusyOp::ExternalVolumeScan,
                            Some(tr(self.language, "status.scanning").to_string()),
                        );
                        effects.push(TuiEffect::DispatchCore(CoreCommand::ScanExternalVolume {
                            root,
                        }));
                    }
                }
            }
            PromptAction::CustomDiskRoot => {
                if !raw.is_empty() {
                    self.disk_root = PathBuf::from(&raw);
                    self.disk_rescan_needed = true;
                    self.large_files_scanned_root = None;
                    effects.extend(self.trigger_tab_scan());
                }
            }
            PromptAction::SaveDiskSnapshotLabel => {
                let root = self.current_disk_snapshot_root();
                self.start_busy(BusyOp::DiskSnapshotSave, None);
                effects.push(TuiEffect::DispatchCore(CoreCommand::SaveDiskSnapshot {
                    root,
                    label: (!raw.is_empty()).then_some(raw),
                    max_depth: Some(4),
                }));
            }
            PromptAction::DiffDiskSnapshotIds => {
                let mut parts = raw.split_whitespace();
                if let Some(before_id) = parts.next() {
                    let after_id = parts.next().map(str::to_string);
                    self.start_busy(BusyOp::DiskSnapshotDiff, None);
                    effects.push(TuiEffect::DispatchCore(CoreCommand::DiffDiskSnapshots {
                        before_id: before_id.to_string(),
                        after_id,
                        root: None,
                        max_entries: 40,
                    }));
                }
            }
            PromptAction::ProtectVaultFilePath => {
                if !raw.is_empty() {
                    self.start_busy(BusyOp::VaultProtect, None);
                    effects.push(TuiEffect::DispatchCore(CoreCommand::ProtectFileInVault {
                        path: PathBuf::from(&raw),
                        watched_root: None,
                    }));
                }
            }
            PromptAction::VaultRestoreDestPath {
                entry_id,
                original_path,
            } => {
                let dest_override = (!raw.is_empty()
                    && std::path::Path::new(&raw) != original_path.as_path())
                .then(|| PathBuf::from(&raw));
                self.start_busy(BusyOp::VaultRestore, None);
                effects.push(TuiEffect::DispatchCore(CoreCommand::RestoreVaultEntry {
                    entry_id,
                    dest_override,
                    conflict_policy: self.recovery_conflict_policy,
                    dry_run: self.recovery_dry_run,
                }));
            }
            PromptAction::RecoveryCustomSourcePath => {
                if !raw.is_empty() {
                    let source_path = PathBuf::from(&raw);
                    self.recovery_scan_source_path = Some(source_path.clone());
                    self.recovery_hex_offset = 0;
                    self.start_busy(BusyOp::RecoverySourceInspect, None);
                    effects.push(TuiEffect::DispatchCore(
                        CoreCommand::InspectRecoverySource {
                            source_path: source_path.clone(),
                            unlocked_session_id: self.unlocked_volume_session_id.clone(),
                        },
                    ));
                    effects.push(TuiEffect::DispatchCore(
                        CoreCommand::ReadRecoverySourceHex {
                            source_path,
                            offset: 0,
                            length: 512,
                        },
                    ));
                }
            }
            PromptAction::RecoveryHexOffset { source_path } => {
                let trimmed = raw.trim();
                let parsed = if let Some(hex) = trimmed
                    .strip_prefix("0x")
                    .or_else(|| trimmed.strip_prefix("0X"))
                {
                    u64::from_str_radix(hex, 16)
                } else {
                    trimmed.parse::<u64>()
                };
                match parsed {
                    Ok(offset) => {
                        self.recovery_hex_offset = offset;
                        effects.push(TuiEffect::DispatchCore(
                            CoreCommand::ReadRecoverySourceHex {
                                source_path,
                                offset,
                                length: 512,
                            },
                        ));
                    }
                    Err(_) => self.set_banner(StatusLevel::Warning, "Invalid hex/decimal offset"),
                }
            }
            PromptAction::RecoveryExportDestPath => {
                if !raw.is_empty() {
                    self.recovery_export_dest = PathBuf::from(&raw);
                    self.recovery_restore_dest = PathBuf::from(&raw);
                    let msg = tr_pick(
                        self.language,
                        &format!(
                            "Recovery destination: {}",
                            self.recovery_export_dest.display()
                        ),
                        &format!(
                            "Thư mục đích khôi phục: {}",
                            self.recovery_export_dest.display()
                        ),
                    )
                    .to_string();
                    self.set_banner(StatusLevel::Info, msg);
                }
            }
            PromptAction::DdrescueMapfilePath {
                source_path,
                image_path,
            } => {
                if !raw.is_empty() {
                    let mapfile_path = PathBuf::from(&raw);
                    let message = tr_pick(
                        self.language,
                        &format!(
                            "Start ddrescue ({}x retries)?\nSource: {}\nImage: {}\nMap: {}",
                            self.ddrescue_max_retries,
                            source_path.display(),
                            image_path.display(),
                            mapfile_path.display()
                        ),
                        &format!(
                            "Bắt đầu ddrescue (thử lại {}x)?\nNguồn: {}\nẢnh đĩa: {}\nBản đồ: {}",
                            self.ddrescue_max_retries,
                            source_path.display(),
                            image_path.display(),
                            mapfile_path.display()
                        ),
                    )
                    .to_string();
                    self.confirm_modal = Some(ConfirmModal {
                        title: tr(self.language, "recovery.ddrescue.title").to_string(),
                        message,
                        action: ConfirmAction::CreateDdrescueImage {
                            source_path,
                            image_path,
                            mapfile_path,
                            options: DdrescueOptions {
                                max_retries: self.ddrescue_max_retries,
                                allow_unknown_destination: false,
                                domain_mapfile_path: self.ddrescue_domain_mapfile_path.clone(),
                                use_allocated_domain_from_fs: self.ddrescue_use_domain_map,
                                fill_mode_marker: if self.ddrescue_fill_marker.is_empty() {
                                    None
                                } else {
                                    Some(self.ddrescue_fill_marker.clone())
                                },
                                ..DdrescueOptions::default()
                            },
                        },
                    });
                }
            }
            PromptAction::RepairMp4BrokenPath => {
                if !raw.is_empty() {
                    let broken = PathBuf::from(&raw);
                    let default_ref = broken.with_file_name("reference.mp4");
                    let (title, hint) = (
                        tr_pick(
                            self.language,
                            "MP4 / MOV Header Repair — Reference File",
                            "Sửa header MP4 / MOV — Tệp tham chiếu",
                        ),
                        tr_pick(
                            self.language,
                            "Step 2/3: Enter path to healthy reference MP4/MOV file:",
                            "Bước 2/3: Nhập đường dẫn tới tệp MP4/MOV tham chiếu còn tốt:",
                        ),
                    );
                    self.prompt_modal = Some(PromptModal::new(
                        title,
                        hint,
                        default_ref.display().to_string(),
                        false,
                        PromptAction::RepairMp4ReferencePath {
                            broken_path: broken,
                        },
                    ));
                }
            }
            PromptAction::RepairMp4ReferencePath { broken_path } => {
                if !raw.is_empty() {
                    let reference_path = PathBuf::from(&raw);
                    let default_out = broken_path.with_file_name("repaired.mp4");
                    let (title, hint) = (
                        tr_pick(
                            self.language,
                            "MP4 / MOV Header Repair — Output Path",
                            "Sửa header MP4 / MOV — Đường dẫn đầu ra",
                        ),
                        tr_pick(
                            self.language,
                            "Step 3/3: Enter output repaired file path:",
                            "Bước 3/3: Nhập đường dẫn tệp đầu ra sau sửa:",
                        ),
                    );
                    self.prompt_modal = Some(PromptModal::new(
                        title,
                        hint,
                        default_out.display().to_string(),
                        false,
                        PromptAction::RepairMp4OutputPath {
                            broken_path,
                            reference_path,
                        },
                    ));
                }
            }
            PromptAction::RepairMp4OutputPath {
                broken_path,
                reference_path,
            } => {
                if !raw.is_empty() {
                    let output_path = PathBuf::from(&raw);
                    let message = tr_pick(
                        self.language,
                        &format!(
                            "Repair MP4/MOV header (dry_run={})?\nBroken: {}\nReference: {}\nOutput: {}",
                            self.mp4_repair_dry_run,
                            broken_path.display(),
                            reference_path.display(),
                            output_path.display()
                        ),
                        &format!(
                            "Sửa header MP4/MOV (chạy thử={})?\nTệp hỏng: {}\nTệp tham chiếu: {}\nĐầu ra: {}",
                            self.mp4_repair_dry_run,
                            broken_path.display(),
                            reference_path.display(),
                            output_path.display()
                        ),
                    )
                    .to_string();
                    self.confirm_modal = Some(ConfirmModal {
                        title: tr(self.language, "recovery.mp4_repair.title").to_string(),
                        message,
                        action: ConfirmAction::RepairMp4WithReference {
                            broken_path,
                            reference_path,
                            output_path,
                        },
                    });
                }
            }
            PromptAction::ImportCleanerMlPath => {
                if !raw.is_empty() {
                    effects.push(TuiEffect::ImportCleanerMlFile(PathBuf::from(&raw)));
                }
            }
            PromptAction::InstallCommunityRulePackPath { dry_run } => {
                if !raw.is_empty() {
                    effects.push(TuiEffect::InstallRulePackFile {
                        path: PathBuf::from(&raw),
                        dry_run,
                    });
                }
            }
            PromptAction::DiffMachineBundleBaselinePath => {
                if !raw.is_empty() {
                    self.start_busy(BusyOp::MachineBundleDiff, None);
                    effects.push(TuiEffect::DispatchCore(CoreCommand::DiffMachineBundles {
                        baseline_path: PathBuf::from(&raw),
                    }));
                }
            }
            PromptAction::ScrubMetadataPaths { dry_run } => {
                let paths: Vec<PathBuf> = raw
                    .split(',')
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(PathBuf::from)
                    .collect();
                if !paths.is_empty() {
                    self.start_busy(BusyOp::FileMetadataScrub, None);
                    effects.push(TuiEffect::DispatchCore(CoreCommand::ScrubFileMetadata {
                        paths,
                        dry_run,
                    }));
                }
            }
            PromptAction::SlimUniversalAppsRoot => {
                if self.guard_scan_not_active(BusyOp::UniversalApps, Some("scan.universal_apps")) {
                    let root = (!raw.is_empty()).then(|| PathBuf::from(&raw));
                    self.slim_root = root.clone();
                    self.start_busy(BusyOp::UniversalApps, None);
                    effects.push(TuiEffect::DispatchCore(CoreCommand::ScanUniversalApps {
                        root,
                    }));
                }
            }
            PromptAction::InstallBaselineLabel => {
                if !raw.is_empty() {
                    self.start_busy(BusyOp::InstallBaseline, None);
                    effects.push(TuiEffect::DispatchCore(
                        CoreCommand::CaptureInstallBaseline {
                            label: raw,
                            roots: None,
                        },
                    ));
                }
            }
            PromptAction::InstallDiffAppName => {
                if !raw.is_empty()
                    && let Some(before) = self.install_baseline.clone()
                {
                    self.start_busy(BusyOp::InstallDiff, None);
                    effects.push(TuiEffect::DispatchCore(
                        CoreCommand::DiffAndSaveInstallTrace {
                            app_name: raw,
                            before: Box::new(before),
                        },
                    ));
                }
            }
            PromptAction::AddExcludePath => {
                if raw.eq_ignore_ascii_case("CLEAR") {
                    self.config.excludes.clear();
                    self.config_dirty = true;
                } else if !raw.is_empty() && !self.config.excludes.contains(&raw) {
                    self.config.excludes.push(raw);
                    self.config_dirty = true;
                }
            }
            PromptAction::AddWhitelistDomain => {
                if raw.eq_ignore_ascii_case("CLEAR") {
                    self.config.whitelist_domains.clear();
                    self.config_dirty = true;
                } else if !raw.is_empty() && !self.config.whitelist_domains.contains(&raw) {
                    self.config.whitelist_domains.push(raw);
                    self.config_dirty = true;
                }
            }
            PromptAction::SetVaultQuotaMb => {
                if let Ok(mib) = raw.parse::<u64>()
                    && mib > 0
                {
                    self.config.vault_config.max_total_bytes = mib.saturating_mul(1024 * 1024);
                    self.config_dirty = true;
                }
            }
            PromptAction::SetVaultRetentionDays => {
                if let Ok(days) = raw.parse::<u32>()
                    && days > 0
                {
                    self.config.vault_config.retention_days = days;
                    self.config_dirty = true;
                }
            }
            PromptAction::SetSmartCareQuietHours => {
                if raw.is_empty() {
                    self.config.smart_care_schedule.quiet_hours_start = None;
                    self.config.smart_care_schedule.quiet_hours_end = None;
                    self.config_dirty = true;
                } else if let Some((s, e)) = raw.split_once('-')
                    && let (Ok(sh), Ok(eh)) = (s.trim().parse::<u8>(), e.trim().parse::<u8>())
                    && sh < 24
                    && eh < 24
                {
                    self.config.smart_care_schedule.quiet_hours_start = Some(sh);
                    self.config.smart_care_schedule.quiet_hours_end = Some(eh);
                    self.config_dirty = true;
                }
            }
            PromptAction::SetVirusTotalApiKey => {
                let source = if !raw_secret.is_empty() {
                    raw_secret.trim()
                } else {
                    raw.trim()
                };
                self.config.virustotal_api_key = (!source.is_empty()).then(|| source.to_string());
                self.config_dirty = true;
            }
            PromptAction::ExportCleanReportPath => {
                if !raw.is_empty() {
                    effects.push(TuiEffect::ExportCleanReportMarkdown(PathBuf::from(&raw)));
                }
            }
            PromptAction::ExportCleanupPlanPath => {
                if !raw.is_empty() {
                    effects.push(TuiEffect::ExportCleanupPlanJson(PathBuf::from(&raw)));
                }
            }
            PromptAction::VerifyCleanupPlanPath => {
                if !raw.is_empty() {
                    effects.push(TuiEffect::VerifyCleanupPlanJson(PathBuf::from(&raw)));
                }
            }
            PromptAction::EmitCleanupScriptPath => {
                if !raw.is_empty() {
                    let items = self.selected_items_for_active_clean_tab();
                    if items.is_empty() {
                        self.set_banner(
                            StatusLevel::Warning,
                            tr(self.language, "cleaner.no_selection"),
                        );
                    } else {
                        effects.push(TuiEffect::EmitCleanupScript {
                            path: PathBuf::from(&raw),
                            items,
                            mode: self.cleaner_deletion_mode,
                        });
                    }
                }
            }
            PromptAction::ImportWinapp2Path => {
                if !raw.is_empty() {
                    let path = PathBuf::from(&raw);
                    self.pending_winapp2_import_path = Some(path.clone());
                    effects.push(TuiEffect::ImportWinapp2File {
                        path,
                        expected_sha256: None,
                        dry_run: true,
                    });
                }
            }
            PromptAction::WipeFreeSpaceDirPath => {
                if !raw.is_empty() {
                    let target_dir = PathBuf::from(&raw);
                    let max_bytes = Some(64 * 1024 * 1024);
                    let bytes_label = crate::components::widgets::format_bytes(64 * 1024 * 1024);
                    let warn = tr(self.language, "cleaner.wipe_free_ssd_warning");
                    let confirm = tr_fmt(
                        self.language,
                        "cleaner.wipe_free_confirm",
                        &[("bytes", &bytes_label), ("path", &raw)],
                    );
                    self.confirm_modal = Some(ConfirmModal {
                        title: tr(self.language, "cleaner.wipe_free_title").to_string(),
                        message: format!("{warn}\n\n{confirm}"),
                        action: ConfirmAction::WipeFreeSpace {
                            target_dir,
                            max_bytes,
                            zero_fill: true,
                        },
                    });
                }
            }
            PromptAction::InspectFileLocksPath => {
                if !raw.is_empty() {
                    self.monitor_subview = MonitorSubView::TriggersLocks;
                    self.start_busy(BusyOp::FileLocks, None);
                    effects.push(TuiEffect::DispatchCore(CoreCommand::InspectFileLocks {
                        target_paths: vec![PathBuf::from(&raw)],
                    }));
                }
            }
            PromptAction::ExportNetworkPcapPath => {
                if !raw.is_empty() {
                    self.start_busy(BusyOp::NetworkPcap, None);
                    effects.push(TuiEffect::DispatchCore(CoreCommand::ExportNetworkPcap {
                        out_path: PathBuf::from(&raw),
                        max_packets: 1000,
                    }));
                }
            }
            PromptAction::InspectNetworkPcapPath => {
                if !raw.is_empty() {
                    self.start_busy(BusyOp::NetworkPcap, None);
                    effects.push(TuiEffect::DispatchCore(CoreCommand::InspectNetworkPcap {
                        path: PathBuf::from(&raw),
                        limit: 100,
                    }));
                }
            }
            PromptAction::QuarantineFilePath => {
                if !raw.is_empty() {
                    let msg = tr_fmt(
                        self.language,
                        "quarantine.quarantine_confirm",
                        &[("path", &raw)],
                    );
                    self.confirm_modal = Some(ConfirmModal {
                        title: tr(self.language, "quarantine.quarantine_btn").to_string(),
                        message: msg,
                        action: ConfirmAction::QuarantineFile {
                            path: PathBuf::from(&raw),
                            reason: "Manual quarantine from TUI".to_string(),
                            rule_id: "manual".to_string(),
                            severity: "medium".to_string(),
                        },
                    });
                }
            }
            PromptAction::AddTriggerRuleSpec => {
                if !raw.is_empty() {
                    let parts: Vec<&str> = raw.split('|').map(str::trim).collect();
                    let name = parts
                        .first()
                        .copied()
                        .filter(|s| !s.is_empty())
                        .unwrap_or("Custom Rule");
                    let metric = parts
                        .get(1)
                        .copied()
                        .filter(|s| !s.is_empty())
                        .unwrap_or("cpu_percent");
                    let comparator = parts
                        .get(2)
                        .copied()
                        .filter(|s| !s.is_empty())
                        .unwrap_or("gt");
                    let threshold_value = parts
                        .get(3)
                        .and_then(|s| s.parse::<f64>().ok())
                        .unwrap_or(90.0);
                    let action_kind = parts
                        .get(4)
                        .copied()
                        .filter(|s| !s.is_empty())
                        .unwrap_or("os_notification");
                    let now_ms = Utc::now().timestamp_millis();
                    let rule = broomie_core::storage::TriggerRuleRecord {
                        id: format!("rule-{now_ms}"),
                        name: name.to_string(),
                        enabled: true,
                        metric: metric.to_string(),
                        comparator: comparator.to_string(),
                        threshold_value,
                        sustained_secs: 15,
                        action_kind: action_kind.to_string(),
                        action_target: None,
                        cooldown_secs: 300,
                        last_triggered_ms: None,
                        created_at_ms: now_ms,
                        updated_at_ms: now_ms,
                    };
                    self.start_busy(BusyOp::TriggerRules, None);
                    effects.push(TuiEffect::DispatchCore(CoreCommand::UpsertTriggerRule {
                        rule,
                    }));
                }
            }
            PromptAction::RecoveryUnlockPassphrase {
                source_path,
                partition_offset,
                partition_length,
            } => {
                if !raw_secret.is_empty() {
                    let src = if source_path.as_os_str().is_empty() {
                        self.active_recovery_source_path().unwrap_or_default()
                    } else {
                        source_path
                    };
                    let credential = UnlockCredential::Passphrase(SecretRecoveryKey::new(
                        std::mem::take(&mut *raw_secret),
                    ));
                    self.start_busy(
                        BusyOp::RecoveryUnlockVolume,
                        Some(tr(self.language, "unlock.unlock_btn").to_string()),
                    );
                    effects.push(TuiEffect::DispatchCore(
                        CoreCommand::UnlockEncryptedVolume {
                            source_path: src,
                            partition_offset: Some(partition_offset),
                            partition_length,
                            credential,
                        },
                    ));
                }
            }
            PromptAction::RecoveryDdrescueDomainMapPath => {
                if !raw.is_empty()
                    && let Some(source_path) = self.active_recovery_source_path()
                {
                    let output_mapfile_path = PathBuf::from(&raw);
                    self.start_busy(
                        BusyOp::RecoveryDdrescueDomainMap,
                        Some(tr(self.language, "ddrescue.domain_map_toggle").to_string()),
                    );
                    effects.push(TuiEffect::DispatchCore(
                        CoreCommand::GenerateDdrescueDomainMapfile {
                            source_path,
                            output_mapfile_path,
                            rescue_allocated_only: self.ddrescue_allocated_only,
                            unlocked_session_id: self.unlocked_volume_session_id.clone(),
                        },
                    ));
                }
            }
            PromptAction::RecoveryDdrescueFillMarker {
                image_path,
                mapfile_path,
            } => {
                if !raw.is_empty() {
                    self.ddrescue_fill_marker = raw.clone();
                    if self.recovery_dry_run {
                        self.start_busy(
                            BusyOp::RecoveryDdrescueFill,
                            Some(tr(self.language, "ddrescue.fill_mode_btn").to_string()),
                        );
                        effects.push(TuiEffect::DispatchCore(
                            CoreCommand::ApplyDdrescueFillMode {
                                image_path,
                                mapfile_path,
                                marker: raw,
                                dry_run: true,
                            },
                        ));
                    } else {
                        let message = format!(
                            "{}: {}\n{}: {}\n{}: {raw}",
                            tr(self.language, "ddrescue.fill_mode_btn"),
                            image_path.display(),
                            tr(self.language, "recovery.ddrescue.mapfile"),
                            mapfile_path.display(),
                            tr(self.language, "ddrescue.fill_mode_label"),
                        );
                        self.confirm_modal = Some(ConfirmModal {
                            title: tr(self.language, "ddrescue.fill_mode_btn").to_string(),
                            message,
                            action: ConfirmAction::ApplyDdrescueFillMode {
                                image_path,
                                mapfile_path,
                                marker: raw,
                                dry_run: false,
                            },
                        });
                    }
                }
            }
            PromptAction::RecoveryKeywordSearchSpec => {
                if !raw.is_empty()
                    && self.guard_scan_not_active(
                        BusyOp::RecoveryKeywordSearch,
                        Some("scan.recovery_keywords"),
                    )
                {
                    let source_path = self
                        .active_recovery_source_path()
                        .unwrap_or_else(|| self.disk_root.clone());
                    let request = KeywordSearchRequest {
                        patterns: vec![raw],
                        is_regex: self.keyword_search_regex,
                        case_insensitive: self.keyword_search_case_insensitive,
                        context_bytes: 32,
                        max_hits: 500,
                    };
                    self.start_busy(
                        BusyOp::RecoveryKeywordSearch,
                        Some(tr(self.language, "forensics.keyword_search_btn").to_string()),
                    );
                    effects.push(TuiEffect::DispatchCore(
                        CoreCommand::SearchUnallocatedKeywords {
                            source_path,
                            request,
                            use_free_map: true,
                            unlocked_session_id: self.unlocked_volume_session_id.clone(),
                        },
                    ));
                }
            }
            PromptAction::RecoverySnapperDiffSpec => {
                if self.guard_scan_not_active(BusyOp::RecoverySnapperDiff, None) {
                    let parts: Vec<&str> = raw.split('|').map(str::trim).collect();
                    let config_name = parts
                        .first()
                        .copied()
                        .filter(|s| !s.is_empty())
                        .unwrap_or(&self.snapper_config_name)
                        .to_string();
                    let pre_id = parts
                        .get(1)
                        .and_then(|s| s.parse::<u64>().ok())
                        .unwrap_or(self.snapper_pre_id);
                    let post_id = parts
                        .get(2)
                        .and_then(|s| s.parse::<u64>().ok())
                        .unwrap_or(self.snapper_post_id);
                    self.snapper_config_name = config_name.clone();
                    self.snapper_pre_id = pre_id;
                    self.snapper_post_id = post_id;
                    self.start_busy(
                        BusyOp::RecoverySnapperDiff,
                        Some(tr(self.language, "snapper.diff_btn").to_string()),
                    );
                    effects.push(TuiEffect::DispatchCore(CoreCommand::DiffSnapperSnapshots {
                        config_name,
                        pre_id,
                        post_id,
                    }));
                }
            }
            PromptAction::RecoverySnapperRollbackId => {
                if let Ok(id) = raw.trim().parse::<u64>() {
                    self.snapper_pre_id = id;
                    effects.extend(self.apply_action(Action::RecoveryRollbackSnapper));
                }
            }
            PromptAction::RecoveryAcrStitchDir => {
                if !raw.is_empty() {
                    let source_path = PathBuf::from(&raw);
                    let output_dir = self.recovery_export_dest.join("acr_stitched");
                    let options = AcrStitchOptions {
                        dry_run: self.recovery_dry_run,
                        include_lrv_proxy: self.acr_include_lrv,
                        ..AcrStitchOptions::default()
                    };
                    let unlocked_session_id = self.unlocked_volume_session_id.clone();
                    if self.recovery_dry_run {
                        self.start_busy(
                            BusyOp::AcrVideoStitch,
                            Some(tr(self.language, "acr.stitch_btn").to_string()),
                        );
                        effects.push(TuiEffect::DispatchCore(CoreCommand::StitchCameraVideoAcr {
                            source_path,
                            output_dir,
                            options,
                            unlocked_session_id,
                        }));
                    } else {
                        let message = format!(
                            "{}\n{} -> {}",
                            tr(self.language, "acr.title"),
                            source_path.display(),
                            output_dir.display()
                        );
                        self.confirm_modal = Some(ConfirmModal {
                            title: tr(self.language, "acr.stitch_btn").to_string(),
                            message,
                            action: ConfirmAction::StitchCameraVideoAcr {
                                source_path,
                                output_dir,
                                options,
                                unlocked_session_id,
                            },
                        });
                    }
                }
            }
            PromptAction::RecoveryVirtualRaidSpec => {
                let members: Vec<VirtualRaidMemberSpec> = raw
                    .split(',')
                    .enumerate()
                    .map(|(slot_index, token)| {
                        let t = token.trim();
                        let path = if t.is_empty() || t.eq_ignore_ascii_case("missing") || t == "-"
                        {
                            None
                        } else {
                            Some(PathBuf::from(t))
                        };
                        VirtualRaidMemberSpec {
                            slot_index,
                            path,
                            data_offset_bytes: 0,
                            member_size_bytes: None,
                        }
                    })
                    .collect();
                if !members.is_empty()
                    && self
                        .guard_scan_not_active(BusyOp::VirtualRaidScan, Some("scan.recovery_raid"))
                {
                    let level = if members.len() >= 4 {
                        VirtualRaidLevel::Raid6
                    } else if members.len() == 3 {
                        VirtualRaidLevel::Raid5
                    } else if members.len() == 2 {
                        VirtualRaidLevel::Raid1
                    } else {
                        VirtualRaidLevel::Raid0
                    };
                    let config = VirtualRaidConfig {
                        level,
                        layout: VirtualRaidLayout::LeftSymmetric,
                        chunk_size_bytes: 64 * 1024,
                        sector_size: 512,
                        members,
                        raid10_copies: 2,
                        array_size_bytes: None,
                    };
                    self.start_busy(
                        BusyOp::VirtualRaidScan,
                        Some(tr(self.language, "raid.scan_btn").to_string()),
                    );
                    effects.push(TuiEffect::DispatchCore(CoreCommand::ScanVirtualRaid {
                        config,
                        mode: Some(self.recovery_scan_mode),
                        categories: Vec::new(),
                        unlocked_session_id: self.unlocked_volume_session_id.clone(),
                        run_scan: true,
                    }));
                }
            }
            PromptAction::RecoveryEvacuateMount => {
                if !raw.is_empty()
                    && self.guard_scan_not_active(BusyOp::EmergencyEvacuationPlan, None)
                {
                    let source_mount = PathBuf::from(&raw);
                    let device_id = self
                        .smart_transition_alerts
                        .last()
                        .map(|(d, _, _, _)| d.clone())
                        .or_else(|| {
                            self.predictive_smart_reports
                                .first()
                                .map(|r| r.device_id.clone())
                        })
                        .unwrap_or_else(|| raw.clone());
                    let dest_dir = Some(self.recovery_export_dest.join("evacuation"));
                    self.start_busy(
                        BusyOp::EmergencyEvacuationPlan,
                        Some(tr(self.language, "evac.scan_btn").to_string()),
                    );
                    effects.push(TuiEffect::DispatchCore(
                        CoreCommand::PlanEmergencyEvacuation {
                            device_id,
                            source_mount,
                            dest_dir,
                        },
                    ));
                }
            }
            PromptAction::RecoveryEvacuateDest => {
                if !raw.is_empty()
                    && let Some(mut plan) = self.evacuation_plan.clone()
                {
                    let dest_dir = PathBuf::from(&raw);
                    plan.dest_dir = Some(dest_dir);
                    self.evacuation_plan = Some(plan);
                    effects.extend(self.apply_action(Action::RecoveryExecuteEvacuation));
                }
            }
            PromptAction::MonitorEcmpTarget => {
                if !raw.is_empty()
                    && self
                        .guard_scan_not_active(BusyOp::EcmpTraceroute, Some("scan.ecmp_traceroute"))
                {
                    self.start_busy(
                        BusyOp::EcmpTraceroute,
                        Some(tr(self.language, "ecmp.run_btn").to_string()),
                    );
                    effects.push(TuiEffect::DispatchCore(CoreCommand::RunEcmpTraceroute {
                        config: EcmpProbeConfig {
                            target: raw.trim().to_string(),
                            ..EcmpProbeConfig::default()
                        },
                    }));
                }
            }
            PromptAction::MonitorRmaBundlePath => {
                if !raw.is_empty() {
                    let out_path = PathBuf::from(&raw);
                    let device_id = self
                        .predictive_smart_reports
                        .first()
                        .map(|r| r.device_id.clone());
                    self.start_busy(
                        BusyOp::RmaDiagnosticExport,
                        Some(tr(self.language, "rma.export_btn").to_string()),
                    );
                    effects.push(TuiEffect::DispatchCore(
                        CoreCommand::ExportRmaDiagnosticBundle {
                            out_path,
                            device_id,
                        },
                    ));
                }
            }
            PromptAction::MonitorRemoteUpgradeHosts => {
                let hosts: Vec<String> = raw
                    .split(',')
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(ToString::to_string)
                    .collect();
                if !hosts.is_empty()
                    && self.guard_scan_not_active(
                        BusyOp::RemoteUpgradePlan,
                        Some("scan.remote_upgrade_plan"),
                    )
                {
                    self.start_busy(
                        BusyOp::RemoteUpgradePlan,
                        Some(tr(self.language, "homelab.remote_upgrade_dry").to_string()),
                    );
                    effects.push(TuiEffect::DispatchCore(CoreCommand::PlanRemoteUpgrade {
                        hosts,
                        pre_hook: None,
                        post_hook: None,
                    }));
                }
            }
            PromptAction::DiskRemoteSshUri => {
                if !raw.is_empty()
                    && self
                        .guard_scan_not_active(BusyOp::RemoteDiskSsh, Some("scan.remote_disk_ssh"))
                {
                    self.start_busy(
                        BusyOp::RemoteDiskSsh,
                        Some(tr(self.language, "homelab.ssh_scan_btn").to_string()),
                    );
                    effects.push(TuiEffect::DispatchCore(CoreCommand::ScanRemoteDiskSsh {
                        target_uri: raw.trim().to_string(),
                    }));
                }
            }
            PromptAction::VerifyMachineBundlePath => {
                let trimmed = raw.trim();
                if !trimmed.is_empty() && self.guard_scan_not_active(BusyOp::BundleVerify, None) {
                    let baseline_path = PathBuf::from(trimmed);
                    self.pending_verify_bundle_path = Some(baseline_path.clone());
                    self.start_busy(
                        BusyOp::BundleVerify,
                        Some(tr(self.language, "upgrade.bundle_diff").to_string()),
                    );
                    effects.push(TuiEffect::DispatchCore(CoreCommand::VerifyMachineBundle {
                        baseline_path,
                    }));
                }
            }
            PromptAction::InstallDatasetPackSource { kind } => {
                let trimmed = raw.trim();
                if !trimmed.is_empty() {
                    let (src, sha) = if let Some((s, h)) = trimmed.split_once('|') {
                        let s = s.trim();
                        let h = h.trim();
                        (s, (!h.is_empty()).then(|| h.to_string()))
                    } else {
                        (trimmed, None)
                    };
                    let (local_path, url) =
                        if src.starts_with("https://") || src.starts_with("http://") {
                            (None, Some(src.to_string()))
                        } else {
                            (Some(PathBuf::from(src)), None)
                        };
                    self.start_busy(
                        BusyOp::DatasetStatus,
                        Some(tr(self.language, "datasets.install_btn").to_string()),
                    );
                    effects.push(TuiEffect::DispatchCore(CoreCommand::InstallDatasetPack {
                        kind,
                        local_path,
                        url,
                        expected_sha256: sha,
                    }));
                }
            }
            PromptAction::AddCustomDiskHookSpec => {
                let trimmed = raw.trim();
                if trimmed.eq_ignore_ascii_case("CLEAR") {
                    self.config.custom_disk_hooks.clear();
                    self.config_dirty = true;
                } else if let Some((label, cmd)) = trimmed.split_once('=') {
                    let label = label.trim();
                    let cmd = cmd.trim();
                    if !label.is_empty() && !cmd.is_empty() {
                        let id = format!(
                            "hook_{}",
                            label
                                .chars()
                                .map(|c| {
                                    if c.is_ascii_alphanumeric() {
                                        c.to_ascii_lowercase()
                                    } else {
                                        '_'
                                    }
                                })
                                .collect::<String>()
                        );
                        self.config.custom_disk_hooks.push(CustomDiskActionHook {
                            id,
                            label: label.to_string(),
                            command_template: cmd.to_string(),
                            dry_run_supported: false,
                        });
                        self.config_dirty = true;
                    }
                }
            }
            PromptAction::SetPrometheusBindAddr => {
                let trimmed = raw.trim();
                if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("OFF") {
                    self.config.prometheus_bind = None;
                } else {
                    self.config.prometheus_bind = Some(trimmed.to_string());
                }
                self.config_dirty = true;
            }
        }
        effects
    }

    fn active_recovery_source_path(&self) -> Option<PathBuf> {
        self.recovery_scan_source_path.clone().or_else(|| {
            self.recovery_drives
                .get(clamp_index(
                    self.recovery_drive_selected,
                    self.recovery_drives.len(),
                ))
                .map(|d| d.device_path.clone())
        })
    }

    fn toggle_selected_domain_allowlist(&mut self) -> Vec<TuiEffect> {
        let domains = self.filtered_browser_domains();
        let idx = clamp_index(self.domain_selected, domains.len());
        let Some(domain) = domains.get(idx).map(|d| d.domain.clone()) else {
            self.set_banner(
                StatusLevel::Info,
                tr(self.language, "privacy_domains.empty_hint"),
            );
            return Vec::new();
        };
        let Some(protected) = self.toggle_domain_allowlist(&domain) else {
            return Vec::new();
        };
        let msg = if protected {
            tr_pick(
                self.language,
                &format!("Added {domain} to login cookie allowlist"),
                &format!("Đã thêm {domain} vào danh sách bảo vệ cookie đăng nhập"),
            )
            .to_string()
        } else {
            tr_pick(
                self.language,
                &format!("Removed {domain} from login cookie allowlist"),
                &format!("Đã bỏ {domain} khỏi danh sách bảo vệ cookie đăng nhập"),
            )
            .to_string()
        };
        self.set_banner_only(StatusLevel::Success, msg.clone());
        self.push_toast(StatusLevel::Success, "privacy", msg);
        if self.backend_read_only {
            Vec::new()
        } else {
            let mut eff = vec![TuiEffect::DispatchCore(CoreCommand::SaveConfig(
                self.config.clone(),
            ))];
            if !self.is_scan_active(BusyOp::CleanerScan, Some("scan.browser_domains")) {
                eff.push(TuiEffect::DispatchCore(
                    CoreCommand::InspectBrowserDomainStorage,
                ));
            }
            eff
        }
    }

    fn request_clean_browser_domains(&mut self) -> Vec<TuiEffect> {
        if self.backend_read_only {
            let msg = tr(self.language, "gui.cleaner.read_only_blocked").to_string();
            self.set_banner_only(StatusLevel::Warning, msg.clone());
            self.push_toast(StatusLevel::Warning, "privacy", msg);
            return Vec::new();
        }
        let items = self.browser_privacy_clean_items();
        if items.is_empty() {
            let msg = tr_pick(
                self.language,
                "Run Scan [s] in Cleaner first to detect prunable browser cookie/history databases.",
                "Hãy quét [s] trong Dọn rác trước để phát hiện cơ sở dữ liệu cookie/lịch sử trình duyệt.",
            );
            self.set_banner_only(StatusLevel::Info, msg.to_string());
            self.push_toast(StatusLevel::Info, "privacy", msg.to_string());
            return Vec::new();
        }
        let total_bytes: u64 = items
            .iter()
            .fold(0u64, |acc, item| acc.saturating_add(item.size_bytes));
        let mode = self.cleaner_deletion_mode;
        let protected_count = self.config.whitelist_domains.len();
        let allowlist_note = tr_pick(
            self.language,
            &format!("{protected_count} allowlisted domain(s) will be preserved."),
            &format!("{protected_count} tên miền được bảo vệ sẽ được giữ lại."),
        )
        .to_string();
        let message = self.format_deletion_confirm_message(
            "browser privacy database(s)",
            "cơ sở dữ liệu riêng tư trình duyệt",
            items.len(),
            total_bytes,
            0,
            Some(&allowlist_note),
        );
        self.open_confirm_modal(
            tr(self.language, "privacy.domains").to_string(),
            message,
            ConfirmAction::CleanExplicitItems { items, mode },
        )
    }

    fn request_clean_cloud_items(&mut self) -> Vec<TuiEffect> {
        if self.backend_read_only {
            let msg = tr(self.language, "gui.cleaner.read_only_blocked").to_string();
            self.set_banner_only(StatusLevel::Warning, msg.clone());
            self.push_toast(StatusLevel::Warning, "cloud", msg);
            return Vec::new();
        }
        let selected: Vec<CleanItem> = self
            .cloud_clean_items()
            .into_iter()
            .filter(|i| self.selected_item_ids.contains(&i.id))
            .cloned()
            .collect();
        if selected.is_empty() {
            let msg = if self.cloud_clean_items().is_empty() {
                tr(self.language, "cloud.scan_items_hint")
            } else {
                tr(self.language, "status.nothing_selected")
            };
            self.set_banner_only(StatusLevel::Info, msg.to_string());
            self.push_toast(StatusLevel::Info, "cloud", msg.to_string());
            return Vec::new();
        }
        let total_bytes: u64 = selected
            .iter()
            .fold(0u64, |acc, i| acc.saturating_add(i.size_bytes));
        let dehydrate_count = selected
            .iter()
            .filter(|i| matches!(i.method, CleanMethod::CloudDehydrate))
            .count();
        let message = if dehydrate_count > 0 {
            let cloud_note = tr_pick(
                self.language,
                &format!(
                    "({dehydrate_count} local hydrated file(s) will keep their cloud copies intact.)"
                ),
                &format!("({dehydrate_count} tệp cục bộ sẽ giữ nguyên bản gốc trên đám mây.)"),
            )
            .to_string();
            if self.cleaner_deletion_mode == DeletionMode::DryRun {
                tr_pick(
                    self.language,
                    &format!(
                        "[Dry-Run] Simulate dehydrating / cleaning {} cloud cache item(s) ({})? No blocks or files will be removed.\n{cloud_note}",
                        selected.len(),
                        format_bytes(total_bytes),
                    ),
                    &format!(
                        "[Chạy thử] Mô phỏng giải phóng / dọn {} mục cache đám mây ({})? Sẽ không có dữ liệu nào bị xóa.\n{cloud_note}",
                        selected.len(),
                        format_bytes(total_bytes),
                    ),
                )
                .to_string()
            } else {
                tr_pick(
                    self.language,
                    &format!(
                        "Dehydrate / clean {} cloud cache item(s) ({})?\n{cloud_note}",
                        selected.len(),
                        format_bytes(total_bytes),
                    ),
                    &format!(
                        "Giải phóng / dọn {} mục cache đám mây ({})?\n{cloud_note}",
                        selected.len(),
                        format_bytes(total_bytes),
                    ),
                )
                .to_string()
            }
        } else {
            self.format_deletion_confirm_message(
                "cloud cache item(s)",
                "mục cache đám mây",
                selected.len(),
                total_bytes,
                0,
                None,
            )
        };
        self.open_confirm_modal(
            tr(self.language, "cloud.clean_selected").to_string(),
            message,
            ConfirmAction::CleanExplicitItems {
                items: selected,
                mode: self.cleaner_deletion_mode,
            },
        )
    }

    fn request_smart_care_run_safe_fixes(&mut self) -> Vec<TuiEffect> {
        let lang = self.language;
        if self.backend_read_only {
            let msg = tr(lang, "gui.dash.smart_care_readonly").to_string();
            self.set_banner_only(StatusLevel::Warning, msg.clone());
            self.push_toast(StatusLevel::Warning, "smart_care", msg);
            return Vec::new();
        }
        if self.smart_care_report.is_some() {
            let _ = self.open_smart_care_confirm_modal_or_feedback();
            return Vec::new();
        }
        if self.busy_ops.contains(&BusyOp::SmartCareScan) {
            self.pending_smart_care_after_scan = true;
            let msg = tr(lang, "gui.dash.smart_care_scan_queued").to_string();
            self.set_banner_only(StatusLevel::Info, msg.clone());
            self.push_toast(StatusLevel::Info, "smart_care", msg);
            return Vec::new();
        }
        if self.has_running_daemon_job_for_key("scan.smart_care") {
            self.notify_scan_already_running();
            return Vec::new();
        }
        self.pending_smart_care_after_scan = true;
        let msg = tr(lang, "gui.dash.smart_care_scanning_to_fix").to_string();
        self.start_busy(BusyOp::SmartCareScan, Some(msg.clone()));
        self.set_banner_only(StatusLevel::Info, msg.clone());
        self.push_toast(StatusLevel::Info, "smart_care", msg);
        vec![TuiEffect::DispatchCore(CoreCommand::RunSmartCareScan)]
    }

    fn request_clean_safe_items(&mut self) -> Vec<TuiEffect> {
        let lang = self.language;
        if self.backend_read_only {
            let msg = tr(lang, "gui.cleaner.read_only_blocked").to_string();
            self.set_banner_only(StatusLevel::Warning, msg.clone());
            self.push_toast(StatusLevel::Warning, "cleaner", msg);
            return Vec::new();
        }
        if self.scan_summary.is_some() {
            let _ = self.open_clean_safe_confirm_modal_or_feedback();
            return Vec::new();
        }
        if self.busy_ops.contains(&BusyOp::CleanerScan) {
            self.pending_clean_safe_after_scan = true;
            let msg = tr(lang, "gui.cleaner.clean_safe_scan_queued").to_string();
            self.set_banner_only(StatusLevel::Info, msg.clone());
            self.push_toast(StatusLevel::Info, "cleaner", msg);
            return Vec::new();
        }
        if self.has_running_daemon_job_for_key("scan.cleaners") {
            self.notify_scan_already_running();
            return Vec::new();
        }
        self.pending_clean_safe_after_scan = true;
        let msg = tr(lang, "gui.cleaner.clean_safe_scanning").to_string();
        self.start_busy(BusyOp::CleanerScan, Some(msg.clone()));
        self.set_banner_only(StatusLevel::Info, msg.clone());
        self.push_toast(StatusLevel::Info, "cleaner", msg);
        vec![TuiEffect::DispatchCore(CoreCommand::ScanCleaners {
            profile: ScanProfile::Quick,
            filter: None,
            idle_days_override: None,
            include_recent_projects: true,
            sweep_days: None,
        })]
    }

    fn request_clean_os_traces(&mut self) -> Vec<TuiEffect> {
        let selected_entries: Vec<_> = if !self.selected_os_trace_ids.is_empty() {
            self.os_traces
                .iter()
                .filter(|t| self.selected_os_trace_ids.contains(&t.id))
                .cloned()
                .collect()
        } else {
            let filtered = self.filtered_os_traces();
            filtered
                .get(clamp_index(self.os_trace_selected, filtered.len()))
                .map(|t| vec![(*t).clone()])
                .unwrap_or_default()
        };
        let items = os_traces_to_clean_items(&selected_entries);
        if items.is_empty() {
            self.set_banner(
                StatusLevel::Warning,
                tr(self.language, "status.nothing_selected"),
            );
            return Vec::new();
        }
        let total_bytes: u64 = items
            .iter()
            .fold(0u64, |acc, i| acc.saturating_add(i.size_bytes));
        let message = self.format_deletion_confirm_message(
            "OS trace file(s)",
            "tệp dấu vết HĐH",
            items.len(),
            total_bytes,
            0,
            None,
        );
        self.confirm_modal = Some(ConfirmModal {
            title: tr(self.language, "privacy.os_traces").to_string(),
            message,
            action: ConfirmAction::CleanOsTraces { items },
        });
        Vec::new()
    }

    fn request_virustotal_lookup(&mut self) -> Vec<TuiEffect> {
        let has_key = self
            .config
            .virustotal_api_key
            .as_deref()
            .is_some_and(|k| !k.trim().is_empty());
        if !has_key {
            let msg = tr_pick(
                self.language,
                "VirusTotal lookup is opt-in: set `virustotal_api_key` in config first.",
                "Tra cứu VirusTotal là tùy chọn: hãy cấu hình `virustotal_api_key` trước.",
            );
            self.set_banner(StatusLevel::Warning, msg);
            return Vec::new();
        }
        let entries = self.filtered_persistence_entries();
        let sha256 = entries
            .get(clamp_index(self.persistence_selected, entries.len()))
            .and_then(|e| e.trust.sha256.clone());
        let Some(sha256) = sha256 else {
            let msg = tr_pick(
                self.language,
                "Selected persistence item has no local SHA-256 digest.",
                "Mục khởi chạy đang chọn không có mã SHA-256 cục bộ.",
            );
            self.set_banner(StatusLevel::Info, msg);
            return Vec::new();
        };
        self.start_busy(
            BusyOp::VirusTotalLookup,
            Some(tr(self.language, "persistence.vt_lookup").to_string()),
        );
        vec![TuiEffect::DispatchCore(CoreCommand::LookupVirusTotalHash {
            sha256,
        })]
    }

    fn request_fix_ssh_key_permissions(&mut self) {
        let findings = self.filtered_secret_findings();
        let target = findings
            .get(clamp_index(self.secret_selected, findings.len()))
            .copied()
            .filter(|f| f.can_fix_permissions || f.kind == SecretFindingKind::WeakSshKeyPermissions)
            .or_else(|| {
                self.secret_hygiene
                    .as_ref()
                    .and_then(|r| r.findings.iter().find(|f| f.can_fix_permissions))
            });
        let Some(finding) = target else {
            let msg = tr_pick(
                self.language,
                "No weak SSH key permission findings to fix.",
                "Không có khóa SSH yếu quyền nào cần sửa.",
            );
            self.set_banner(StatusLevel::Info, msg);
            return;
        };
        let path = finding.path.clone();
        let message = tr_pick(
            self.language,
            &format!(
                "Restrict SSH key permissions to 0600 on:\n{}",
                path.display()
            ),
            &format!("Giới hạn quyền khóa SSH về 0600 cho:\n{}", path.display()),
        )
        .to_string();
        self.confirm_modal = Some(ConfirmModal {
            title: tr(self.language, "privacy.fix_ssh_perms").to_string(),
            message,
            action: ConfirmAction::FixSshKeyPermissions { path },
        });
    }

    fn request_scrub_file_metadata(&mut self) {
        let Some(report) = &self.last_metadata_report else {
            let msg = tr_pick(
                self.language,
                "Inspect a JPEG/PNG/WebP/PDF file first (press [M] in Disk -> Large/Old).",
                "Hãy kiểm tra tệp JPEG/PNG/WebP/PDF trước (nhấn [M] ở Ổ đĩa -> Lớn/Cũ).",
            );
            self.set_banner(StatusLevel::Info, msg);
            return;
        };
        if !report.supported_for_scrub {
            let msg = tr_pick(
                self.language,
                "Selected file format is not supported for metadata scrubbing.",
                "Định dạng tệp này không hỗ trợ xóa siêu dữ liệu.",
            );
            self.set_banner(StatusLevel::Warning, msg);
            return;
        }
        let path = report.path.clone();
        let bytes_str = format_bytes(report.removable_bytes);
        let path_str = path.display().to_string();
        let message = tr_args(
            self.language,
            "tui.action.losslessly_scrub_of_embedded_metadata",
            &[&bytes_str, &path_str],
        );
        self.confirm_modal = Some(ConfirmModal {
            title: tr(self.language, "privacy.scrub_metadata").to_string(),
            message,
            action: ConfirmAction::ScrubFileMetadata { paths: vec![path] },
        });
    }

    fn request_delete_install_trace(&mut self) {
        if self.install_traces.is_empty() {
            self.set_banner(StatusLevel::Info, tr(self.language, "install_trace.empty"));
            return;
        }
        let idx = clamp_index(self.install_trace_selected, self.install_traces.len());
        let rec = &self.install_traces[idx];
        let id = rec.id.clone();
        let app_name = rec.app_name.clone();
        let message = tr_pick(
            self.language,
            &format!(
                "Delete saved install trace for '{app_name}' ({} added paths)?",
                rec.added_paths.len()
            ),
            &format!(
                "Xóa bản theo dõi cài đặt đã lưu của '{app_name}' ({} đường dẫn)?",
                rec.added_paths.len()
            ),
        )
        .to_string();
        self.confirm_modal = Some(ConfirmModal {
            title: tr(self.language, "install_trace.saved_traces").to_string(),
            message,
            action: ConfirmAction::DeleteInstallTrace { id, app_name },
        });
    }

    fn request_restore_vault_entry(&mut self) {
        let entries = self.filtered_vault_entries();
        let Some(entry) = entries
            .get(clamp_index(self.vault_selected, entries.len()))
            .copied()
        else {
            self.set_banner(StatusLevel::Info, tr(self.language, "vault.empty"));
            return;
        };
        let entry_id = entry.id.clone();
        let original_path = PathBuf::from(&entry.original_path);
        let badge = if entry.used_cow_clone {
            tr(self.language, "vault.cow_badge")
        } else {
            tr(self.language, "vault.copy_badge")
        };
        let message = tr_pick(
            self.language,
            &format!(
                "Restore vault snapshot [{badge}] ({}) to:\n{}",
                format_bytes(entry.size_bytes),
                original_path.display()
            ),
            &format!(
                "Khôi phục bản sao Kho [{badge}] ({}) về:\n{}",
                format_bytes(entry.size_bytes),
                original_path.display()
            ),
        )
        .to_string();
        self.confirm_modal = Some(ConfirmModal {
            title: tr(self.language, "vault.restore").to_string(),
            message,
            action: ConfirmAction::RestoreVaultEntry {
                entry_id,
                original_path,
            },
        });
    }

    fn request_prune_vault_expired(&mut self) {
        let now = Utc::now();
        let expired_count = self
            .vault_entries
            .iter()
            .filter(|e| e.expires_at <= now)
            .count();
        let message = tr_pick(
            self.language,
            &format!(
                "Prune expired Recovery Vault entries ({expired_count} expired of {} total)?",
                self.vault_entries.len()
            ),
            &format!(
                "Dọn các mục Kho khôi phục đã hết hạn ({expired_count} hết hạn / {} tổng)?",
                self.vault_entries.len()
            ),
        )
        .to_string();
        self.confirm_modal = Some(ConfirmModal {
            title: tr(self.language, "vault.prune_expired").to_string(),
            message,
            action: ConfirmAction::PruneVaultExpired,
        });
    }

    fn request_repair_mp4(&mut self) {
        let broken_path = self
            .recovery_candidates
            .iter()
            .find(|c| {
                c.extension.eq_ignore_ascii_case("mp4") || c.extension.eq_ignore_ascii_case("mov")
            })
            .and_then(|c| c.original_name.as_deref())
            .map(|name| self.recovery_export_dest.join(name))
            .unwrap_or_else(|| self.recovery_export_dest.join("broken.mp4"));
        let reference_path = broken_path.with_file_name("reference.mp4");
        let output_path = broken_path.with_file_name("repaired.mp4");
        let message = format!(
            "{}: {}\n{}: {}\n-> {}",
            tr(self.language, "recovery.mp4_repair.broken"),
            broken_path.display(),
            tr(self.language, "recovery.mp4_repair.reference"),
            reference_path.display(),
            output_path.display()
        );
        self.confirm_modal = Some(ConfirmModal {
            title: tr(self.language, "recovery.mp4_repair.title").to_string(),
            message,
            action: ConfirmAction::RepairMp4WithReference {
                broken_path,
                reference_path,
                output_path,
            },
        });
    }

    fn format_shred_warning_block(&self) -> String {
        let nist = tr(self.language, "privacy.nist_ssd_note");
        let vol_note = self
            .last_volume_sanitization
            .as_ref()
            .map(|v| format!("\n{}", v.nist_guidance))
            .unwrap_or_default();
        format!(
            "\n\n{}\n{nist}{vol_note}",
            tr(self.language, "delete_mode.shred_warning")
        )
    }

    fn format_deletion_confirm_message(
        &self,
        subject_en: &str,
        subject_vi: &str,
        count: usize,
        total_bytes: u64,
        elevated_count: usize,
        extra_suffix: Option<&str>,
    ) -> String {
        let size_str = format_bytes(total_bytes);
        let elev_note = if elevated_count > 0 {
            format!(
                "\n{}",
                tr_fmt(
                    self.language,
                    "clean.confirm.elevated_require_admin_note",
                    &[("count", &elevated_count.to_string())],
                )
            )
        } else {
            String::new()
        };
        let suffix = extra_suffix
            .filter(|s| !s.is_empty())
            .map(|s| format!("\n\n{s}"))
            .unwrap_or_default();
        let mode = self.active_deletion_mode();
        let is_dev_cache_op =
            self.active_tab == TabId::DevCaches && self.dev_subview != DevSubView::GitHygiene;
        let danger_warn = tr(self.language, "delete_mode.danger_warning");
        let shred_warn = self.format_shred_warning_block();
        match mode {
            DeletionMode::Trash => tr_pick(
                self.language,
                &format!("Move {count} {subject_en} ({size_str}) to Trash?{elev_note}{suffix}"),
                &format!(
                    "Chuyển {count} {subject_vi} ({size_str}) vào Thùng rác?{elev_note}{suffix}"
                ),
            )
            .to_string(),
            DeletionMode::Permanent if is_dev_cache_op => tr_pick(
                self.language,
                &format!(
                    "Permanently delete {count} {subject_en} ({size_str})?{elev_note}\n\nReclaims disk space immediately instead of moving gigabytes of regenerable dev caches to OS Trash.{suffix}"
                ),
                &format!(
                    "Xóa vĩnh viễn {count} {subject_vi} ({size_str})?{elev_note}\n\nGiải phóng dung lượng ổ đĩa ngay lập tức thay vì đẩy hàng GB cache phát triển (có thể tạo lại) vào Thùng rác.{suffix}"
                ),
            )
            .to_string(),
            DeletionMode::Permanent => tr_pick(
                self.language,
                &format!(
                    "PERMANENTLY DELETE {count} {subject_en} ({size_str})?{elev_note}\n\n{danger_warn}{suffix}"
                ),
                &format!(
                    "XÓA VĨNH VIỄN {count} {subject_vi} ({size_str})?{elev_note}\n\n{danger_warn}{suffix}"
                ),
            )
            .to_string(),
            DeletionMode::Shred => tr_pick(
                self.language,
                &format!(
                    "SHRED {count} {subject_en} ({size_str})?{elev_note}{shred_warn}{suffix}"
                ),
                &format!(
                    "HỦY AN TOÀN {count} {subject_vi} ({size_str})?{elev_note}{shred_warn}{suffix}"
                ),
            )
            .to_string(),
            DeletionMode::DryRun => tr_pick(
                self.language,
                &format!(
                    "[Dry-Run] Simulate cleaning {count} {subject_en} ({size_str})? No files will be deleted.{elev_note}{suffix}"
                ),
                &format!(
                    "[Chạy thử] Mô phỏng dọn {count} {subject_vi} ({size_str})? Sẽ không có tệp nào bị xóa.{elev_note}{suffix}"
                ),
            )
            .to_string(),
        }
    }

    fn emit_sort_banner(&mut self, sort_label: &str, desc: bool) {
        let arrow = if desc { "↓" } else { "↑" };
        let msg = tr_pick(
            self.language,
            &format!("Sort: {sort_label} {arrow}"),
            &format!("Sắp xếp: {sort_label} {arrow}"),
        )
        .to_string();
        self.set_banner(StatusLevel::Info, msg);
    }

    fn cycle_active_cleaner_sort(&mut self) {
        match self.cleaner_subview {
            CleanerSubView::Items => {
                let next = self.cleaner_sort_by.next();
                self.apply_cleaner_items_sort(Some(next), false);
            }
            CleanerSubView::OsTraces => {
                let next = self.os_trace_sort_by.next();
                self.apply_os_traces_sort(Some(next), false);
            }
            CleanerSubView::DomainPrivacy => {
                let next = self.domain_sort_by.next();
                self.apply_domain_sort(Some(next), false);
            }
            CleanerSubView::CloudStorage => {
                let next = self.cloud_sort_by.next();
                self.apply_cloud_sort(Some(next), false);
            }
            CleanerSubView::External => {
                let next = self.external_sort_by.next();
                self.apply_external_sort(Some(next), false);
            }
        }
    }

    fn toggle_active_cleaner_sort_dir(&mut self) {
        match self.cleaner_subview {
            CleanerSubView::Items => self.apply_cleaner_items_sort(None, true),
            CleanerSubView::OsTraces => self.apply_os_traces_sort(None, true),
            CleanerSubView::DomainPrivacy => self.apply_domain_sort(None, true),
            CleanerSubView::CloudStorage => self.apply_cloud_sort(None, true),
            CleanerSubView::External => self.apply_external_sort(None, true),
        }
    }

    fn sort_active_cleaner_by_size(&mut self) {
        match self.cleaner_subview {
            CleanerSubView::Items => {
                self.cleaner_sort_by = CleanupSortBy::Size;
                self.cleaner_sort_desc = false;
                self.apply_cleaner_items_sort(Some(CleanupSortBy::Size), true);
            }
            CleanerSubView::OsTraces => {
                self.os_trace_sort_by = CleanupSortBy::Size;
                self.os_trace_sort_desc = false;
                self.apply_os_traces_sort(Some(CleanupSortBy::Size), true);
            }
            CleanerSubView::DomainPrivacy => {
                self.domain_sort_by = DomainSortBy::Size;
                self.domain_sort_desc = false;
                self.apply_domain_sort(Some(DomainSortBy::Size), true);
            }
            CleanerSubView::CloudStorage => {
                self.cloud_sort_by = CloudSortBy::Size;
                self.cloud_sort_desc = false;
                self.apply_cloud_sort(Some(CloudSortBy::Size), true);
            }
            CleanerSubView::External => {
                self.external_sort_by = CleanupSortBy::Size;
                self.external_sort_desc = false;
                self.apply_external_sort(Some(CleanupSortBy::Size), true);
            }
        }
    }

    fn apply_cleaner_items_sort(&mut self, target: Option<CleanupSortBy>, toggle_dir: bool) {
        let saved = {
            let items = self.cleaner_items();
            capture_focus_key(&items, self.cleaner_selected, |i| i.id.clone())
        };
        if let Some(next) = target {
            update_sort_field(
                &mut self.cleaner_sort_by,
                &mut self.cleaner_sort_desc,
                next,
                next.default_desc(),
            );
        } else if toggle_dir {
            self.cleaner_sort_desc = !self.cleaner_sort_desc;
        }
        let items = self.cleaner_items();
        self.cleaner_selected =
            restore_focus_index(&items, saved, self.cleaner_selected, |i| i.id.clone());
        let lbl = self.cleaner_sort_by.label(self.language);
        let desc = self.cleaner_sort_desc;
        self.emit_sort_banner(lbl, desc);
    }

    fn apply_os_traces_sort(&mut self, target: Option<CleanupSortBy>, toggle_dir: bool) {
        let saved = {
            let traces = self.filtered_os_traces();
            capture_focus_key(&traces, self.os_trace_selected, |t| t.id.clone())
        };
        if let Some(next) = target {
            update_sort_field(
                &mut self.os_trace_sort_by,
                &mut self.os_trace_sort_desc,
                next,
                next.default_desc(),
            );
        } else if toggle_dir {
            self.os_trace_sort_desc = !self.os_trace_sort_desc;
        }
        let traces = self.filtered_os_traces();
        self.os_trace_selected =
            restore_focus_index(&traces, saved, self.os_trace_selected, |t| t.id.clone());
        let lbl = self.os_trace_sort_by.label_for_os_traces(self.language);
        let desc = self.os_trace_sort_desc;
        self.emit_sort_banner(lbl, desc);
    }

    fn apply_external_sort(&mut self, target: Option<CleanupSortBy>, toggle_dir: bool) {
        let saved = {
            let items = self.filtered_external_volume_items();
            capture_focus_key(&items, self.external_volume_selected, |i| i.id.clone())
        };
        if let Some(next) = target {
            update_sort_field(
                &mut self.external_sort_by,
                &mut self.external_sort_desc,
                next,
                next.default_desc(),
            );
        } else if toggle_dir {
            self.external_sort_desc = !self.external_sort_desc;
        }
        let items = self.filtered_external_volume_items();
        self.external_volume_selected =
            restore_focus_index(&items, saved, self.external_volume_selected, |i| {
                i.id.clone()
            });
        let lbl = self.external_sort_by.label(self.language);
        let desc = self.external_sort_desc;
        self.emit_sort_banner(lbl, desc);
    }

    fn apply_domain_sort(&mut self, target: Option<DomainSortBy>, toggle_dir: bool) {
        let saved = {
            let domains = self.filtered_browser_domains();
            capture_focus_key(&domains, self.domain_selected, |d| d.domain.clone())
        };
        if let Some(next) = target {
            update_sort_field(
                &mut self.domain_sort_by,
                &mut self.domain_sort_desc,
                next,
                next.default_desc(),
            );
        } else if toggle_dir {
            self.domain_sort_desc = !self.domain_sort_desc;
        }
        let domains = self.filtered_browser_domains();
        self.domain_selected =
            restore_focus_index(&domains, saved, self.domain_selected, |d| d.domain.clone());
        let lbl = self.domain_sort_by.label(self.language);
        let desc = self.domain_sort_desc;
        self.emit_sort_banner(lbl, desc);
    }

    fn apply_cloud_sort(&mut self, target: Option<CloudSortBy>, toggle_dir: bool) {
        let saved = {
            let items = self.cloud_clean_items();
            capture_focus_key(&items, self.cloud_selected, |i| i.id.clone())
        };
        if let Some(next) = target {
            update_sort_field(
                &mut self.cloud_sort_by,
                &mut self.cloud_sort_desc,
                next,
                next.default_desc(),
            );
        } else if toggle_dir {
            self.cloud_sort_desc = !self.cloud_sort_desc;
        }
        let items = self.cloud_clean_items();
        self.cloud_selected =
            restore_focus_index(&items, saved, self.cloud_selected, |i| i.id.clone());
        let lbl = self.cloud_sort_by.label(self.language);
        let desc = self.cloud_sort_desc;
        self.emit_sort_banner(lbl, desc);
    }

    fn apply_dev_sort(&mut self, target: Option<DevSortBy>, toggle_dir: bool) {
        let saved_cache = {
            let items = self.dev_items();
            capture_focus_key(&items, self.dev_selected, |i| i.id.clone())
        };
        let saved_ai = {
            let rows = self.ai_model_rows();
            capture_focus_key(&rows, self.ai_model_selected, |r| *r)
        };
        let saved_agent = {
            let entries = self.filtered_agent_storage_entries();
            capture_focus_key(&entries, self.agent_storage_selected, |e| e.id.clone())
        };
        let saved_git = {
            let rows = self.git_hygiene_rows();
            capture_focus_key(&rows, self.git_hygiene_selected, |r| *r)
        };
        let saved_infra = {
            let rows = self.dev_infra_rows();
            capture_focus_key(&rows, self.dev_infra_selected, |r| *r)
        };

        if let Some(next) = target {
            update_sort_field(
                &mut self.dev_sort_by,
                &mut self.dev_sort_desc,
                next,
                next.default_desc(),
            );
        } else if toggle_dir {
            self.dev_sort_desc = !self.dev_sort_desc;
        }

        let items = self.dev_items();
        self.dev_selected =
            restore_focus_index(&items, saved_cache, self.dev_selected, |i| i.id.clone());
        let ai_rows = self.ai_model_rows();
        self.ai_model_selected =
            restore_focus_index(&ai_rows, saved_ai, self.ai_model_selected, |r| *r);
        let agent_entries = self.filtered_agent_storage_entries();
        self.agent_storage_selected = restore_focus_index(
            &agent_entries,
            saved_agent,
            self.agent_storage_selected,
            |e| e.id.clone(),
        );
        let git_rows = self.git_hygiene_rows();
        self.git_hygiene_selected =
            restore_focus_index(&git_rows, saved_git, self.git_hygiene_selected, |r| *r);
        let infra_rows = self.dev_infra_rows();
        self.dev_infra_selected =
            restore_focus_index(&infra_rows, saved_infra, self.dev_infra_selected, |r| *r);

        let lbl = self.dev_sort_by.label(self.language);
        let desc = self.dev_sort_desc;
        self.emit_sort_banner(lbl, desc);
    }

    fn apply_orphan_sort(&mut self, target: Option<OrphanSortBy>, toggle_dir: bool) {
        let saved = {
            let entries = self.filtered_orphaned_app_data();
            capture_focus_key(&entries, self.orphan_selected, |e| e.id.clone())
        };
        if let Some(next) = target {
            update_sort_field(
                &mut self.orphan_sort_by,
                &mut self.orphan_sort_desc,
                next,
                next.default_desc(),
            );
        } else if toggle_dir {
            self.orphan_sort_desc = !self.orphan_sort_desc;
        }
        let entries = self.filtered_orphaned_app_data();
        self.orphan_selected =
            restore_focus_index(&entries, saved, self.orphan_selected, |e| e.id.clone());
        let lbl = self.orphan_sort_by.label(self.language);
        let desc = self.orphan_sort_desc;
        self.emit_sort_banner(lbl, desc);
    }

    fn set_cleaner_category_filter(&mut self, filter: CleanerCategoryFilter) {
        let saved = {
            let items = self.cleaner_items();
            capture_focus_key(&items, self.cleaner_selected, |i| i.id.clone())
        };
        self.cleaner_category_filter = filter;
        let items = self.cleaner_items();
        self.cleaner_selected = restore_focus_index(&items, saved, 0, |i| i.id.clone());
        self.inspector_scroll = 0;
        self.inspector_max_scroll = None;
    }

    fn set_domain_filter_mode(&mut self, mode: DomainFilterMode) {
        let saved = {
            let domains = self.filtered_browser_domains();
            capture_focus_key(&domains, self.domain_selected, |d| d.domain.clone())
        };
        self.domain_filter_mode = mode;
        let domains = self.filtered_browser_domains();
        self.domain_selected = restore_focus_index(&domains, saved, 0, |d| d.domain.clone());
        self.inspector_scroll = 0;
        self.inspector_max_scroll = None;
    }

    fn set_dev_ecosystem_filter(&mut self, eco: Option<DevEcosystem>) {
        let saved = {
            let items = self.dev_items();
            capture_focus_key(&items, self.dev_selected, |i| i.id.clone())
        };
        self.dev_ecosystem_filter = eco;
        let items = self.dev_items();
        self.dev_selected = restore_focus_index(&items, saved, 0, |i| i.id.clone());
        self.inspector_scroll = 0;
        self.inspector_max_scroll = None;
    }

    fn set_orphan_confidence_filter(&mut self, conf: OrphanConfidenceFilter) {
        let saved = {
            let entries = self.filtered_orphaned_app_data();
            capture_focus_key(&entries, self.orphan_selected, |e| e.id.clone())
        };
        self.orphan_confidence_filter = conf;
        let entries = self.filtered_orphaned_app_data();
        self.orphan_selected = restore_focus_index(&entries, saved, 0, |e| e.id.clone());
        self.inspector_scroll = 0;
        self.inspector_max_scroll = None;
        self.mark_dirty_and_clamp_selections();
    }

    fn disk_size_basis_bytes(&self, allocated: u64, apparent: u64) -> u64 {
        match self.disk_size_basis {
            DiskSizeBasis::Allocated => allocated,
            DiskSizeBasis::Apparent => apparent,
        }
    }

    fn pop_disk_breadcrumb_rehighlighting_child(&mut self) {
        let Some(exited_name) = self.disk_breadcrumb.pop() else {
            self.disk_selected = 0;
            return;
        };
        self.select_disk_child_by_name(&exited_name);
    }

    fn select_disk_child_by_name(&mut self, child_name: &str) {
        let has_parent = !self.disk_breadcrumb.is_empty();
        let parent_offset = usize::from(has_parent);
        if self.disk_view_mode == SpaceLensViewMode::Tree && self.disk_bar_mode {
            let rows = self.disk_nested_bar_rows(12);
            if let Some(pos) = rows
                .iter()
                .position(|r| r.depth == 1 && r.name == child_name)
            {
                self.disk_selected = pos + parent_offset;
                return;
            }
        } else {
            let children = self.filtered_disk_children();
            if let Some(pos) = children.iter().position(|c| c.name == child_name) {
                self.disk_selected = pos + parent_offset;
                return;
            }
        }
        self.disk_selected = 0;
    }

    fn select_media_similars_with_strategy(&mut self) {
        let Some(report) = &self.media_duplicates else {
            self.set_banner(
                StatusLevel::Info,
                tr(self.language, "disk.media_dupes_empty"),
            );
            return;
        };
        let priority = (!self
            .config
            .media_selection_learning
            .path_priority
            .is_empty())
        .then_some(
            self.config
                .media_selection_learning
                .path_priority
                .as_slice(),
        );
        let candidates =
            select_media_similars(&report.groups, self.media_select_strategy, priority);
        let mut added = 0usize;
        for path in candidates {
            if self.media_selected.insert(path) {
                added += 1;
            }
        }
        let strategy_lbl = tr(
            self.language,
            media_strategy_i18n_key(self.media_select_strategy),
        );
        let msg = tr_fmt(
            self.language,
            "disk.media_similars_selected_notice",
            &[("count", &added.to_string()), ("strategy", strategy_lbl)],
        );
        self.set_banner(StatusLevel::Success, msg);
    }

    pub(crate) fn selected_explainer_target(
        &self,
    ) -> Option<(broomie_core::ExplainerKind, String)> {
        use broomie_core::ExplainerKind;
        match self.active_tab {
            TabId::Monitor => match self.monitor_subview {
                MonitorSubView::Overview => {
                    if self.monitor_app_groups_mode {
                        let apps = self.filtered_aggregated_apps();
                        apps.get(clamp_index(self.aggregated_apps_selected, apps.len()))
                            .map(|g| (ExplainerKind::Process, g.display_name.clone()))
                    } else {
                        let procs = self.filtered_top_processes();
                        procs
                            .get(clamp_index(self.monitor_selected, procs.len()))
                            .map(|p| (ExplainerKind::Process, p.name.clone()))
                    }
                }
                MonitorSubView::Bandwidth => {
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
            TabId::AppsUpgrades | TabId::SystemSettings => match self.tools_subview {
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

    pub(crate) fn request_restore_quarantined_file(&mut self) {
        let entries = self.filtered_quarantine_entries();
        let Some(entry) = entries
            .get(clamp_index(self.quarantine_selected, entries.len()))
            .copied()
            .cloned()
        else {
            self.set_banner(StatusLevel::Info, tr(self.language, "quarantine.empty"));
            return;
        };
        let msg = tr_fmt(
            self.language,
            "quarantine.restore_confirm",
            &[("path", &entry.original_path)],
        );
        self.confirm_modal = Some(ConfirmModal {
            title: tr(self.language, "quarantine.restore_btn").to_string(),
            message: msg,
            action: ConfirmAction::RestoreQuarantinedFile {
                entry_id: entry.id,
                original_path: PathBuf::from(entry.original_path),
            },
        });
    }

    pub(crate) fn request_purge_quarantined_file(&mut self) {
        let entries = self.filtered_quarantine_entries();
        let Some(entry) = entries
            .get(clamp_index(self.quarantine_selected, entries.len()))
            .copied()
            .cloned()
        else {
            self.set_banner(StatusLevel::Info, tr(self.language, "quarantine.empty"));
            return;
        };
        let msg = tr_fmt(
            self.language,
            "quarantine.purge_confirm",
            &[("id", &entry.id)],
        );
        self.confirm_modal = Some(ConfirmModal {
            title: tr(self.language, "quarantine.purge_btn").to_string(),
            message: msg,
            action: ConfirmAction::PurgeQuarantinedFile { entry_id: entry.id },
        });
    }
}

fn command_requires_power_mode(id: &str, action: &Action) -> bool {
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
            | Action::AuditPrivacyPermissions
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

fn collect_virtual_tree_dir_candidate_ids(
    nodes: &[broomie_core::recovery::VirtualTreeNode],
    target_path: &str,
) -> Vec<u64> {
    fn gather_all(node: &broomie_core::recovery::VirtualTreeNode, out: &mut Vec<u64>) {
        if let Some(id) = node.candidate_id {
            out.push(id);
        }
        for child in &node.children {
            gather_all(child, out);
        }
    }
    fn find_and_gather(
        nodes: &[broomie_core::recovery::VirtualTreeNode],
        target_path: &str,
        out: &mut Vec<u64>,
    ) -> bool {
        for node in nodes {
            if node.virtual_path == target_path {
                gather_all(node, out);
                return true;
            }
            if find_and_gather(&node.children, target_path, out) {
                return true;
            }
        }
        false
    }
    let mut out = Vec::new();
    find_and_gather(nodes, target_path, &mut out);
    out
}

pub(crate) fn media_strategy_i18n_key(strategy: SmartSelectStrategy) -> &'static str {
    match strategy {
        SmartSelectStrategy::LowestResolution => "disk.media_strategy_lowest_res",
        SmartSelectStrategy::SmallestSize => "disk.media_strategy_smallest",
        SmartSelectStrategy::OldestModified => "disk.media_strategy_oldest",
        SmartSelectStrategy::NewestModified => "disk.media_strategy_newest",
        SmartSelectStrategy::PathPriority => "disk.media_strategy_path_prio",
    }
}

fn update_sort_field<S: Copy + Eq>(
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

fn capture_focus_key<T, K>(items: &[T], selected: usize, key: impl Fn(&T) -> K) -> Option<K> {
    items.get(clamp_index(selected, items.len())).map(key)
}

fn restore_focus_index<T, K: PartialEq>(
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
