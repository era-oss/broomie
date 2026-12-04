use std::path::PathBuf;

use broomie_core::analyzer::{
    BasketAddOutcome, DedupeAction, DiskColorMode, LargeOldFilter, SecretFindingKind,
    UpgradeDecision, official_uninstaller_warning,
};
use broomie_core::cleaners::dev::docker::conflicting_prune_item_ids;
use broomie_core::cleaners::privacy::os_traces_to_clean_items;
use broomie_core::cleaners::{
    CleanItem, CleanMethod, CleanerCategory, ProjectActivityStatus, RiskLevel, ScanFilter,
    agent_storage_to_clean_items, git_worktrees_to_clean_items,
};
use broomie_core::monitor::{AgentState, ReapAction};
use broomie_core::platform::{
    ElevationCredential, ElevationPassword, ElevationPlan, PrivilegeLevel,
};
use broomie_core::recovery::{
    ConflictPolicy, DdrescueOptions, RecoveryScanConfig, RecoverySourceKind, ScanCategories,
    ScanMode,
};
use broomie_core::{
    AutoStartMode, CoreCommand, DEFAULT_UPDATE_REPO, DeletionMode, Language, OptimizationAction,
    OptimizationRecommendation, ScanProfile, UpdatePackage, clean_item_from_duplicate_path,
    clean_item_from_hygiene_path, format_bug_report,
};
use chrono::Utc;
use crossterm::event::{Event as CrosstermEvent, KeyCode, KeyEvent, KeyModifiers};
use ratatui::layout::Position;
use tui_input::backend::crossterm::to_input_request;
use zeroize::Zeroize;

use crate::action::Action;
use crate::components::widgets::{format_bytes, icon_set_name, next_icon_set};
use crate::error::TuiError;
use crate::i18n::{language_name, next_language, tr};
use crate::theme::{next_theme, theme_name};

use super::state::{
    AiModelListRow, AppSortBy, AppState, BusyOp, CleanerSubView, CommandPaletteState,
    ConfirmAction, ConfirmModal, DASHBOARD_ACTIONS_COUNT, DevSubView, DiskSubView, DupeListRow,
    ElevationModal, ElevationTarget, FocusPane, GitHygieneRow, LARGE_FILE_THRESHOLDS_MB, LogFilter,
    MediaDupeListRow, MonitorSubView, ProcessSort, RadarSubView, RecoverySubView, SETTINGS_COUNT,
    StatusLevel, TabId, ToolsSubView, TuiEffect, clamp_index, find_relative_breadcrumb,
    rect_contains, sanitize_drive_image_stem, shift_index, shift_wrap,
};

impl AppState {
    /// Processes a semantic [`Action`] and returns side-effects to execute.
    pub fn apply_action(&mut self, action: Action) -> Vec<TuiEffect> {
        let mut effects = Vec::new();
        match action {
            Action::Noop => {}
            Action::Quit => effects.push(TuiEffect::Quit),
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
                self.active_tab = self.active_tab.next();
                self.focus_pane = FocusPane::Master;
                self.inspector_scroll = 0;
                self.inspector_max_scroll = None;
                self.clamp_selections();
                effects.extend(self.effects_for_tab_entry());
            }
            Action::PrevTab => {
                self.active_tab = self.active_tab.prev();
                self.focus_pane = FocusPane::Master;
                self.inspector_scroll = 0;
                self.inspector_max_scroll = None;
                self.clamp_selections();
                effects.extend(self.effects_for_tab_entry());
            }
            Action::SelectTab(tab) => {
                self.active_tab = tab;
                self.focus_pane = FocusPane::Master;
                self.inspector_scroll = 0;
                self.inspector_max_scroll = None;
                self.clamp_selections();
                effects.extend(self.effects_for_tab_entry());
            }
            Action::CycleTheme => {
                self.theme_kind = next_theme(self.theme_kind);
                self.config.theme = self.theme_kind;
                self.config_dirty = true;
                let msg = match self.language {
                    Language::En => format!("Theme: {}", theme_name(self.theme_kind)),
                    Language::Vi => format!("Giao diện: {}", theme_name(self.theme_kind)),
                };
                self.set_banner(StatusLevel::Info, msg);
            }
            Action::CycleLanguage => {
                self.language = next_language(self.language);
                self.config.lang = self.language;
                self.config_dirty = true;
                let msg = match self.language {
                    Language::En => format!("Language: {}", language_name(self.language)),
                    Language::Vi => format!("Ngôn ngữ: {}", language_name(self.language)),
                };
                self.set_banner(StatusLevel::Info, msg);
            }
            Action::CycleIconSet => {
                self.icon_set = next_icon_set(self.icon_set);
                self.config.icon_set = self.icon_set;
                self.config_dirty = true;
                let msg = match self.language {
                    Language::En => format!("Icons: {}", icon_set_name(self.icon_set)),
                    Language::Vi => format!("Biểu tượng: {}", icon_set_name(self.icon_set)),
                };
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
                    && self.active_tab == TabId::Disk
                    && self.disk_subview == DiskSubView::Duplicates
                    && self.broken_files.is_none()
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
            Action::InspectVolumeSpaceBreakdown => {
                self.active_tab = TabId::Disk;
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
                self.request_clean_collector_basket();
            }
            Action::BasketClear => {
                self.collector_basket.clear();
                self.set_banner(
                    StatusLevel::Info,
                    tr(self.language, "space_lens.basket_clear"),
                );
            }
            Action::OpenUpgradesSubView => {
                self.active_tab = TabId::Tools;
                self.tools_subview = ToolsSubView::Upgrades;
                self.focus_pane = FocusPane::Master;
                self.tools_selected = 0;
                if self.universal_upgrade_plan.is_none() {
                    self.start_busy(
                        BusyOp::UniversalUpgradePlan,
                        Some(tr(self.language, "upgrade.preview_plan").to_string()),
                    );
                    effects.push(TuiEffect::DispatchCore(CoreCommand::PlanUniversalUpgrade {
                        policy_override: None,
                    }));
                }
            }
            Action::PlanUniversalUpgrade => {
                self.active_tab = TabId::Tools;
                self.tools_subview = ToolsSubView::Upgrades;
                self.focus_pane = FocusPane::Master;
                self.start_busy(
                    BusyOp::UniversalUpgradePlan,
                    Some(tr(self.language, "upgrade.preview_plan").to_string()),
                );
                effects.push(TuiEffect::DispatchCore(CoreCommand::PlanUniversalUpgrade {
                    policy_override: None,
                }));
            }
            Action::ApplyUniversalUpgrade => {
                self.active_tab = TabId::Tools;
                self.tools_subview = ToolsSubView::Upgrades;
                effects.extend(self.request_apply_universal_upgrade());
            }
            Action::ExportMachineBundle => {
                self.start_busy(
                    BusyOp::MachineBundleExport,
                    Some(tr(self.language, "upgrade.bundle_export").to_string()),
                );
                effects.push(TuiEffect::DispatchCore(CoreCommand::ExportMachineBundle {
                    out_path: None,
                }));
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
                self.active_tab = TabId::Monitor;
                self.monitor_subview = sub;
                self.focus_pane = FocusPane::Master;
                self.inspector_scroll = 0;
                self.inspector_max_scroll = None;
                effects.extend(self.effects_for_monitor_subview());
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
                } else if self.elevation_modal.is_some() {
                    if self.elevation_modal.as_ref().is_some_and(|m| !m.submitting)
                        && let Some(mut modal) = self.elevation_modal.take()
                    {
                        modal.password.zeroize();
                    }
                } else if self.confirm_modal.is_some() {
                    self.confirm_modal = None;
                } else if self.search_active {
                    self.search_active = false;
                    self.search_input.reset();
                    self.mark_dirty_and_clamp_selections();
                } else if !self.search_input.value().is_empty() {
                    self.search_input.reset();
                    self.mark_dirty_and_clamp_selections();
                } else if self.focus_pane == FocusPane::Inspector {
                    self.focus_pane = FocusPane::Master;
                    self.inspector_scroll = 0;
                    self.inspector_max_scroll = None;
                }
            }
            Action::InputEvent(key) => {
                self.handle_text_input(key);
            }
            Action::Confirm => {
                if self.search_active {
                    self.search_active = false;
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
                        effects.extend(self.apply_action(cmd.action.clone()));
                    }
                } else if let Some(modal) = self.confirm_modal.take() {
                    match modal.action {
                        ConfirmAction::CleanSelected => {
                            let items = self.selected_items_for_active_clean_tab();
                            if !items.is_empty() {
                                let mode = if self.active_tab == TabId::Cleaner {
                                    self.cleaner_deletion_mode
                                } else {
                                    DeletionMode::Trash
                                };
                                let needs_elevation = self.profile.privilege
                                    == PrivilegeLevel::User
                                    && items.iter().any(|i| i.requires_elevation.is_some());
                                if needs_elevation {
                                    let password_supported =
                                        self.can_password_elevate_items(&items);
                                    self.elevation_modal = Some(ElevationModal::for_batch(
                                        items,
                                        mode,
                                        password_supported,
                                    ));
                                } else {
                                    let label = tr(self.language, "status.cleaning").to_string();
                                    self.start_busy(BusyOp::Clean, Some(label));
                                    effects.push(TuiEffect::DispatchCore(
                                        CoreCommand::CleanItems {
                                            items,
                                            mode,
                                            allow_active: false,
                                        },
                                    ));
                                }
                            }
                        }
                        ConfirmAction::CleanLargeFiles => {
                            let items = self.selected_large_file_clean_items();
                            if !items.is_empty() {
                                let label = tr(self.language, "status.cleaning").to_string();
                                self.start_busy(BusyOp::Clean, Some(label));
                                effects.push(TuiEffect::DispatchCore(CoreCommand::CleanItems {
                                    items,
                                    mode: DeletionMode::Trash,
                                    allow_active: false,
                                }));
                            }
                        }
                        ConfirmAction::CleanDuplicatesAndHygiene => {
                            let items = self.selected_dupes_and_hygiene_clean_items();
                            if !items.is_empty() {
                                let label = tr(self.language, "status.cleaning").to_string();
                                self.start_busy(BusyOp::Clean, Some(label));
                                effects.push(TuiEffect::DispatchCore(CoreCommand::CleanItems {
                                    items,
                                    mode: DeletionMode::Trash,
                                    allow_active: false,
                                }));
                            }
                        }
                        ConfirmAction::ReapAgent(reap_action) => {
                            let label = tr(self.language, "status.reaping").to_string();
                            self.start_busy(BusyOp::Reap, Some(label));
                            self.start_busy(BusyOp::AgentsScan, None);
                            effects.push(TuiEffect::DispatchCore(CoreCommand::ReapAgents {
                                action: reap_action,
                                dry_run: false,
                            }));
                            effects.push(TuiEffect::DispatchCore(CoreCommand::ScanAgents));
                        }
                        ConfirmAction::UninstallApp {
                            identifier,
                            remnants_only,
                        } => {
                            let label = tr(self.language, "status.uninstalling").to_string();
                            self.start_busy(BusyOp::Uninstall, Some(label));
                            effects.push(TuiEffect::DispatchCore(CoreCommand::UninstallApp {
                                app_identifier: identifier,
                                remnants_only,
                                mode: DeletionMode::Trash,
                                keep_data: false,
                                selected_remnant_paths: None,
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
                                    self.elevation_modal = Some(ElevationModal::for_optimization(
                                        rec,
                                        plan,
                                        password_supported,
                                    ));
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
                        ConfirmAction::ApplyUpdate => {
                            let label = tr(self.language, "update.applying").to_string();
                            self.start_busy(BusyOp::UpdateApply, Some(label));
                            effects.push(TuiEffect::DispatchCore(CoreCommand::ApplyUpdate {
                                repo: DEFAULT_UPDATE_REPO.to_string(),
                                target_package: UpdatePackage::Cli,
                            }));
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
                                conflict_policy: ConflictPolicy::Rename,
                                dry_run: false,
                            }));
                        }
                        ConfirmAction::RecoveryRestoreTrash { item_ids, dest_dir } => {
                            let label = tr(self.language, "recovery.status.exporting").to_string();
                            self.start_busy(BusyOp::RecoveryExport, Some(label));
                            effects.push(TuiEffect::DispatchCore(CoreCommand::RestoreTrashItems {
                                item_ids,
                                dest_dir,
                                conflict_policy: ConflictPolicy::Rename,
                                dry_run: false,
                            }));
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
                                    conflict_policy: ConflictPolicy::Rename,
                                    dry_run: false,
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
                                    conflict_policy: ConflictPolicy::Rename,
                                    allow_unknown_destination,
                                    dry_run: false,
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
                            effects.push(TuiEffect::DispatchCore(CoreCommand::StartRecoveryScan {
                                source_path,
                                mode: self.recovery_scan_mode,
                                categories: Vec::new(),
                                resume_session_id: None,
                                allow_failing_drive: true,
                            }));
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
                        | ConfirmAction::CleanAgentStorage { items }
                        | ConfirmAction::CleanGitWorktrees { items }
                        | ConfirmAction::CleanOsTraces { items } => {
                            let label = tr(self.language, "status.cleaning").to_string();
                            self.start_busy(BusyOp::Clean, Some(label));
                            effects.push(TuiEffect::DispatchCore(CoreCommand::CleanItems {
                                items,
                                mode: DeletionMode::Trash,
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
                            let label = tr(self.language, "status.cleaning").to_string();
                            self.start_busy(BusyOp::Clean, Some(label));
                            effects.push(TuiEffect::DispatchCore(
                                CoreCommand::CleanCollectorBasket {
                                    items,
                                    mode: DeletionMode::Trash,
                                },
                            ));
                        }
                        ConfirmAction::ApplyUniversalUpgrade => {
                            if let Some(plan) = self.universal_upgrade_plan.clone() {
                                let label = tr(self.language, "upgrade.apply_ready").to_string();
                                self.start_busy(BusyOp::UniversalUpgradeApply, Some(label));
                                effects.push(TuiEffect::DispatchCore(
                                    CoreCommand::ApplyUniversalUpgrade {
                                        plan: Box::new(plan),
                                        dry_run: false,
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
                                mode: DeletionMode::Trash,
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
                                conflict_policy: ConflictPolicy::Rename,
                                dry_run: false,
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
                if self.active_tab == TabId::Disk && self.disk_subview == DiskSubView::Tree {
                    self.disk_breadcrumb.pop();
                    self.disk_selected = 0;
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
                        self.start_busy(BusyOp::RecoverySnapshotBrowse, None);
                        effects.push(TuiEffect::DispatchCore(CoreCommand::BrowseSnapshotDir {
                            snapshot_id: snap_id,
                            rel_path: parent,
                        }));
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
                if self.active_tab == TabId::Tools && self.tools_subview == ToolsSubView::Optimize {
                    self.request_apply_selected_optimization();
                } else {
                    self.select_safe_items();
                }
            }
            Action::TriggerScan => {
                effects.extend(self.trigger_tab_scan());
            }
            Action::TriggerClean => {
                if self.active_tab == TabId::Disk && self.disk_subview == DiskSubView::LargeOld {
                    let items = self.selected_large_file_clean_items();
                    if items.is_empty() {
                        self.set_banner(
                            StatusLevel::Warning,
                            tr(self.language, "status.nothing_selected"),
                        );
                    } else {
                        let total_bytes: u64 = items
                            .iter()
                            .fold(0u64, |acc, i| acc.saturating_add(i.size_bytes));
                        let size_str = crate::components::widgets::format_bytes(total_bytes);
                        let message = match self.language {
                            Language::En => format!(
                                "Move {} selected large file(s) ({size_str}) to Trash?",
                                items.len()
                            ),
                            Language::Vi => format!(
                                "Chuyển {} tệp lớn đã chọn ({size_str}) vào Thùng rác?",
                                items.len()
                            ),
                        };
                        self.confirm_modal = Some(ConfirmModal {
                            title: tr(self.language, "modal.confirm_title").to_string(),
                            message,
                            action: ConfirmAction::CleanLargeFiles,
                        });
                    }
                } else if self.active_tab == TabId::Disk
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
                        let size_str = crate::components::widgets::format_bytes(total_bytes);
                        let message = match self.language {
                            Language::En => format!(
                                "Move {} selected duplicate/hygiene item(s) ({size_str}) to Trash?",
                                items.len()
                            ),
                            Language::Vi => format!(
                                "Chuyển {} mục trùng lặp/vệ sinh đã chọn ({size_str}) vào Thùng rác?",
                                items.len()
                            ),
                        };
                        self.confirm_modal = Some(ConfirmModal {
                            title: tr(self.language, "modal.confirm_title").to_string(),
                            message,
                            action: ConfirmAction::CleanDuplicatesAndHygiene,
                        });
                    }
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
                                    message: match self.language {
                                        Language::En => format!(
                                            "Restore {} selected Trash item(s)?",
                                            item_ids.len()
                                        ),
                                        Language::Vi => format!(
                                            "Khôi phục {} mục Thùng rác đã chọn?",
                                            item_ids.len()
                                        ),
                                    },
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
                                        message: match self.language {
                                            Language::En => format!(
                                                "Restore {} snapshot item(s) to:\n{}",
                                                rel_paths.len(),
                                                dest_dir.display()
                                            ),
                                            Language::Vi => format!(
                                                "Khôi phục {} mục bản chụp tới:\n{}",
                                                rel_paths.len(),
                                                dest_dir.display()
                                            ),
                                        },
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
                        RecoverySubView::SessionsImaging | RecoverySubView::Partitions => {}
                    }
                } else if self.active_tab == TabId::JunkRadar
                    && self.radar_subview == RadarSubView::Sentinel
                {
                    effects.extend(self.request_clean_sentinel_leftovers());
                } else if self.active_tab == TabId::Cleaner
                    && self.cleaner_subview == CleanerSubView::OsTraces
                {
                    effects.extend(self.request_clean_os_traces());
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
                        let elevated_count = if self.profile.privilege == PrivilegeLevel::User {
                            items
                                .iter()
                                .filter(|i| i.requires_elevation.is_some())
                                .count()
                        } else {
                            0
                        };
                        let dehydrate_count = items
                            .iter()
                            .filter(|i| matches!(i.method, CleanMethod::CloudDehydrate))
                            .count();
                        let total_bytes: u64 = items
                            .iter()
                            .fold(0u64, |acc, i| acc.saturating_add(i.size_bytes));
                        let size_str = crate::components::widgets::format_bytes(total_bytes);
                        let all_dehydrate = dehydrate_count == items.len();
                        let title = if all_dehydrate {
                            tr(self.language, "cloud.dehydrate").to_string()
                        } else {
                            tr(self.language, "modal.confirm_title").to_string()
                        };
                        let shred_extra = if self.active_tab == TabId::Cleaner
                            && self.cleaner_deletion_mode == DeletionMode::Shred
                        {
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
                        } else {
                            String::new()
                        };
                        let is_shred = self.active_tab == TabId::Cleaner
                            && self.cleaner_deletion_mode == DeletionMode::Shred;
                        let message = match self.language {
                            Language::En => {
                                if all_dehydrate {
                                    format!(
                                        "Dehydrate {dehydrate_count} local cloud file(s) ({size_str})?\nLocal SSD blocks will be evicted while cloud copies remain intact."
                                    )
                                } else if dehydrate_count > 0 {
                                    let trash_count = items.len() - dehydrate_count;
                                    format!(
                                        "Process {} selected item(s) ({size_str}): {trash_count} to Trash, {dehydrate_count} Cloud Dehydrate?{}",
                                        items.len(),
                                        if elevated_count > 0 {
                                            format!(
                                                "\n({elevated_count} item(s) require admin elevation)"
                                            )
                                        } else {
                                            String::new()
                                        }
                                    )
                                } else if is_shred {
                                    format!(
                                        "SHRED {} selected item(s) ({size_str})?{}{shred_extra}",
                                        items.len(),
                                        if elevated_count > 0 {
                                            format!(
                                                "\n({elevated_count} item(s) require admin elevation)"
                                            )
                                        } else {
                                            String::new()
                                        }
                                    )
                                } else if elevated_count > 0 {
                                    format!(
                                        "Move {} selected item(s) ({size_str}) to Trash?\n({elevated_count} item(s) require admin elevation)",
                                        items.len()
                                    )
                                } else {
                                    format!(
                                        "Move {} selected item(s) ({size_str}) to Trash?",
                                        items.len()
                                    )
                                }
                            }
                            Language::Vi => {
                                if all_dehydrate {
                                    format!(
                                        "Giải phóng bản cục bộ {dehydrate_count} tệp đám mây ({size_str})?\nDữ liệu trên đám mây vẫn được giữ nguyên."
                                    )
                                } else if dehydrate_count > 0 {
                                    let trash_count = items.len() - dehydrate_count;
                                    format!(
                                        "Xử lý {} mục đã chọn ({size_str}): {trash_count} vào Thùng rác, {dehydrate_count} giải phóng đám mây?{}",
                                        items.len(),
                                        if elevated_count > 0 {
                                            format!("\n({elevated_count} mục cần quyền quản trị)")
                                        } else {
                                            String::new()
                                        }
                                    )
                                } else if is_shred {
                                    format!(
                                        "HỦY AN TOÀN {} mục đã chọn ({size_str})?{}{shred_extra}",
                                        items.len(),
                                        if elevated_count > 0 {
                                            format!("\n({elevated_count} mục cần quyền quản trị)")
                                        } else {
                                            String::new()
                                        }
                                    )
                                } else if elevated_count > 0 {
                                    format!(
                                        "Chuyển {} mục đã chọn ({size_str}) vào Thùng rác?\n({elevated_count} mục cần quyền quản trị)",
                                        items.len()
                                    )
                                } else {
                                    format!(
                                        "Chuyển {} mục đã chọn ({size_str}) vào Thùng rác?",
                                        items.len()
                                    )
                                }
                            }
                        };
                        self.confirm_modal = Some(ConfirmModal {
                            title,
                            message,
                            action: ConfirmAction::CleanSelected,
                        });
                    }
                }
            }
            Action::OpenElevationModal => {
                if let Some(item) = self.focused_clean_item().cloned() {
                    if let Some(plan) = item.requires_elevation.clone() {
                        let password_supported = self.profile.supports_password_elevation()
                            && plan.sudo_stdin_command().is_some();
                        self.elevation_modal =
                            Some(ElevationModal::for_single(item, plan, password_supported));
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
                    match modal.target.clone() {
                        ElevationTarget::CleanBatch => {
                            let items = modal.items.clone();
                            let mode = modal.mode;
                            let label = tr(self.language, "status.cleaning").to_string();
                            self.start_busy(BusyOp::Clean, Some(label));
                            effects.push(TuiEffect::DispatchCore(
                                CoreCommand::CleanItemsElevated {
                                    items,
                                    mode,
                                    allow_active: false,
                                    credential: ElevationCredential::Password(pwd),
                                },
                            ));
                        }
                        ElevationTarget::Optimize(recommendation) => {
                            let label = tr(self.language, "status.optimizing").to_string();
                            self.start_busy(BusyOp::ApplyOptimization, Some(label));
                            effects.push(TuiEffect::DispatchCore(CoreCommand::ApplyOptimization {
                                recommendation: Box::new(*recommendation),
                                dry_run: false,
                                credential: ElevationCredential::Password(pwd),
                            }));
                        }
                    }
                }
            }
            Action::ExecuteElevation => {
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
                                let label = tr(self.language, "status.cleaning").to_string();
                                self.start_busy(BusyOp::Clean, Some(label));
                                let cmd = CoreCommand::CleanItemsElevated {
                                    items,
                                    mode,
                                    allow_active: false,
                                    credential: ElevationCredential::NativePrompt,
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
            Action::CopyElevationCmd => {
                if self.elevation_modal.is_none()
                    && self.active_tab == TabId::Tools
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
                if self.active_tab == TabId::Update {
                    effects.extend(self.request_apply_update());
                }
            }
            Action::ReapSelected => {
                let flat = self.flattened_agents();
                if let Some((_, node)) = flat
                    .get(clamp_index(self.agent_selected, flat.len()))
                    .map(|(d, n)| (*d, (*n).clone()))
                {
                    let reap = ReapAction::GracefulKill { pid: node.pid };
                    let message = match self.language {
                        Language::En => format!(
                            "Send SIGTERM -> SIGKILL to agent `{}` (PID {})?",
                            node.name, node.pid
                        ),
                        Language::Vi => format!(
                            "Gửi SIGTERM -> SIGKILL tới agent `{}` (PID {})?",
                            node.name, node.pid
                        ),
                    };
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
                    let message = match self.language {
                        Language::En => format!(
                            "Force tree-kill process group rooted at `{}` (PID {})?",
                            node.name, node.pid
                        ),
                        Language::Vi => format!(
                            "Buộc diệt toàn bộ cây tiến trình gốc `{}` (PID {})?",
                            node.name, node.pid
                        ),
                    };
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
                        let message = match self.language {
                            Language::En => format!(
                                "Send SIGCHLD / reap parent PID {parent_pid} for zombie PID {}?",
                                node.pid
                            ),
                            Language::Vi => format!(
                                "Gửi SIGCHLD / thu hồi tiến trình cha PID {parent_pid} cho zombie PID {}?",
                                node.pid
                            ),
                        };
                        self.confirm_modal = Some(ConfirmModal {
                            title: tr(self.language, "modal.confirm_title").to_string(),
                            message,
                            action: ConfirmAction::ReapAgent(reap),
                        });
                    } else {
                        let msg = match self.language {
                            Language::En => {
                                "Selected process is not a TrueZombie with known parent PID."
                            }
                            Language::Vi => {
                                "Tiến trình đang chọn không phải TrueZombie có PID cha xác định."
                            }
                        };
                        self.set_banner(StatusLevel::Warning, msg);
                    }
                }
            }
            Action::ReapAllOrphans => {
                let message = match self.language {
                    Language::En => {
                        "Reap all orphaned coding agent helpers and runaways?".to_string()
                    }
                    Language::Vi => {
                        "Dọn tất cả tiến trình phụ Agent mồ côi và quá tải?".to_string()
                    }
                };
                self.confirm_modal = Some(ConfirmModal {
                    title: tr(self.language, "modal.confirm_title").to_string(),
                    message,
                    action: ConfirmAction::ReapAgent(ReapAction::ReapAllOrphans { force: false }),
                });
            }
            Action::TakeSnapshot => {
                self.start_busy(BusyOp::Snapshot, None);
                self.start_busy(BusyOp::JunkReport, None);
                effects.push(TuiEffect::DispatchCore(CoreCommand::TakeJunkSnapshot));
                effects.push(TuiEffect::DispatchCore(CoreCommand::GenerateJunkReport {
                    since_hours: 168,
                }));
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
            Action::CycleLogFilter => {
                self.log_filter = match self.log_filter {
                    LogFilter::All => LogFilter::Errors,
                    LogFilter::Errors => LogFilter::Warnings,
                    LogFilter::Warnings => LogFilter::All,
                };
                self.logs_selected = 0;
            }
            Action::CopyBugReport => {
                let filtered = self.filtered_diagnostic_logs();
                if let Some(entry) = filtered
                    .get(clamp_index(self.logs_selected, filtered.len()))
                    .copied()
                {
                    let report = format_bug_report(entry, &self.profile);
                    effects.push(TuiEffect::CopyClipboard(report));
                    let msg = tr(self.language, "status.bug_report_copied").to_string();
                    self.set_banner_only(StatusLevel::Success, msg.clone());
                    self.push_toast(StatusLevel::Success, "logs", msg);
                } else {
                    self.set_banner(
                        StatusLevel::Info,
                        tr(self.language, "status.no_log_selected"),
                    );
                }
            }
            Action::ClearDiagnosticLogs => {
                self.diagnostic_logs.clear();
                self.unread_error_count = 0;
                self.logs_selected = 0;
            }
            Action::DismissToasts => {
                self.dismiss_toasts();
            }
            Action::CycleLargeThreshold => {
                self.large_threshold_idx =
                    (self.large_threshold_idx + 1) % LARGE_FILE_THRESHOLDS_MB.len();
                self.disk_selected = 0;
                let scan_label = tr(self.language, "status.scanning").to_string();
                self.start_busy(BusyOp::DiskLargeOld, Some(scan_label));
                effects.push(TuiEffect::DispatchCore(CoreCommand::FindLargeOld {
                    root: self.paths.home.clone(),
                    filter: LargeOldFilter {
                        min_size_bytes: self.large_threshold_bytes(),
                        min_age_days: None,
                        top: 50,
                    },
                }));
            }
            Action::ToggleDiskBarMode => {
                if self.active_tab == TabId::Disk && self.disk_subview == DiskSubView::Tree {
                    self.disk_bar_mode = !self.disk_bar_mode;
                    self.disk_selected = 0;
                    self.mark_dirty_and_clamp_selections();
                }
            }
            Action::ToggleMediaDupeMode => {
                if self.active_tab == TabId::Disk && self.disk_subview == DiskSubView::Duplicates {
                    self.media_dupe_mode = !self.media_dupe_mode;
                    self.media_cursor = 0;
                    if self.media_dupe_mode && self.media_duplicates.is_none() {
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
                            message: match self.language {
                                Language::En => format!(
                                    "1-Click Undo clean session `{}` ({} item(s), {})?",
                                    session.session_id,
                                    item_ids.len(),
                                    format_bytes(session.total_bytes),
                                ),
                                Language::Vi => format!(
                                    "Hoàn tác phiên dọn `{}` ({} mục, {})?",
                                    session.session_id,
                                    item_ids.len(),
                                    format_bytes(session.total_bytes),
                                ),
                            },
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
            Action::RecoveryToggleScanMode => {
                self.recovery_scan_mode = match self.recovery_scan_mode {
                    ScanMode::UnusedOnly => ScanMode::FullRaw,
                    ScanMode::FullRaw => ScanMode::UnusedOnly,
                };
            }
            Action::RecoveryToggleTreeView => {
                self.recovery_view_tree_mode = !self.recovery_view_tree_mode;
            }
            Action::RecoveryPreview => {
                if let Some(session_id) = self.recovery_scan_session_id.clone() {
                    let filtered = self.filtered_recovery_candidates();
                    if let Some(cand) = filtered.get(clamp_index(
                        self.recovery_candidate_selected,
                        filtered.len(),
                    )) {
                        effects.push(TuiEffect::DispatchCore(
                            CoreCommand::PreviewRecoveryCandidate {
                                session_id,
                                candidate_id: cand.id,
                            },
                        ));
                    }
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
                        message: match self.language {
                            Language::En => format!(
                                "Create disk image of `{}` at `{}`?",
                                drive.device_path.display(),
                                dest_img_path.display()
                            ),
                            Language::Vi => format!(
                                "Tạo ảnh đĩa của `{}` tại `{}`?",
                                drive.device_path.display(),
                                dest_img_path.display()
                            ),
                        },
                        action: ConfirmAction::RecoveryCreateImage {
                            source_path: drive.device_path,
                            dest_img_path,
                        },
                    });
                } else {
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
                        message: match self.language {
                            Language::En => {
                                format!("Delete saved recovery session `{}`?", session.id)
                            }
                            Language::Vi => {
                                format!("Xóa phiên khôi phục đã lưu `{}`?", session.id)
                            }
                        },
                        action: ConfirmAction::RecoveryDeleteSession {
                            session_id: session.id.clone(),
                        },
                    });
                }
            }
            Action::RecoveryToggleAllowFailingDrive => {
                if self.recovery_allow_failing_drive {
                    self.recovery_allow_failing_drive = false;
                    let msg = match self.language {
                        Language::En => "Failing-drive safety override disabled.".to_string(),
                        Language::Vi => "Đã tắt chế độ bỏ qua cảnh báo ổ đĩa sắp hỏng.".to_string(),
                    };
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
                    } else {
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
                    self.start_busy(
                        BusyOp::AppFactoryReset,
                        Some(tr(self.language, "status.scanning").to_string()),
                    );
                    effects.push(TuiEffect::DispatchCore(CoreCommand::ScanAppFactoryReset {
                        app: Box::new(app),
                    }));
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
                        self.start_busy(
                            BusyOp::ForcedUninstall,
                            Some(tr(self.language, "status.scanning").to_string()),
                        );
                        effects.push(TuiEffect::DispatchCore(CoreCommand::ScanForcedUninstall {
                            target,
                        }));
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
                let profile = if self.active_tab == TabId::DevCaches {
                    ScanProfile::Dev
                } else {
                    ScanProfile::Deep
                };
                let deletion_mode = if self.active_tab == TabId::Cleaner {
                    self.cleaner_deletion_mode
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
            Action::ToggleShredMode => {
                self.cleaner_deletion_mode = match self.cleaner_deletion_mode {
                    DeletionMode::Shred => DeletionMode::Trash,
                    _ => DeletionMode::Shred,
                };
                if self.cleaner_deletion_mode == DeletionMode::Shred {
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
                    let msg = match self.language {
                        Language::En => "Deletion mode: Trash (safe)".to_string(),
                        Language::Vi => "Chế độ xóa: Thùng rác (an toàn)".to_string(),
                    };
                    self.set_banner(StatusLevel::Info, msg);
                }
            }
            Action::ScanOsTraces => {
                self.active_tab = TabId::Cleaner;
                self.cleaner_subview = CleanerSubView::OsTraces;
                self.start_busy(
                    BusyOp::OsTraces,
                    Some(tr(self.language, "status.scanning").to_string()),
                );
                effects.push(TuiEffect::DispatchCore(CoreCommand::ScanOsTraces));
            }
            Action::ScanAiModels => {
                self.active_tab = TabId::DevCaches;
                self.dev_subview = DevSubView::AiModels;
                self.start_busy(
                    BusyOp::AiModels,
                    Some(tr(self.language, "status.scanning").to_string()),
                );
                effects.push(TuiEffect::DispatchCore(CoreCommand::ScanAiModels));
            }
            Action::DedupeAiModelsReflink => {
                effects.extend(self.request_dedupe_ai_models_reflink());
            }
            Action::ScanAgentStorage => {
                self.active_tab = TabId::DevCaches;
                self.dev_subview = DevSubView::AgentStorage;
                self.start_busy(
                    BusyOp::AgentStorage,
                    Some(tr(self.language, "status.scanning").to_string()),
                );
                effects.push(TuiEffect::DispatchCore(CoreCommand::ScanAgentStorage));
            }
            Action::ScanGitHygiene => {
                self.active_tab = TabId::DevCaches;
                self.dev_subview = DevSubView::GitHygiene;
                self.start_busy(
                    BusyOp::GitHygiene,
                    Some(tr(self.language, "status.scanning").to_string()),
                );
                effects.push(TuiEffect::DispatchCore(CoreCommand::ScanGitHygiene {
                    roots: vec![self.paths.home.clone()],
                }));
            }
            Action::ScanDevInfra => {
                self.active_tab = TabId::DevCaches;
                self.dev_subview = DevSubView::DevInfra;
                self.start_busy(
                    BusyOp::DevInfra,
                    Some(tr(self.language, "status.scanning").to_string()),
                );
                effects.push(TuiEffect::DispatchCore(CoreCommand::ScanDevInfra));
            }
            Action::AuditPersistence => {
                self.active_tab = TabId::Tools;
                self.tools_subview = ToolsSubView::Persistence;
                self.start_busy(
                    BusyOp::PersistenceAudit,
                    Some(tr(self.language, "status.scanning").to_string()),
                );
                effects.push(TuiEffect::DispatchCore(CoreCommand::AuditPersistence {
                    hide_verified_os: self.persistence_hide_verified_os,
                }));
            }
            Action::TogglePersistenceHideVerifiedOs => {
                self.persistence_hide_verified_os = !self.persistence_hide_verified_os;
                self.persistence_selected = 0;
                self.start_busy(
                    BusyOp::PersistenceAudit,
                    Some(tr(self.language, "status.scanning").to_string()),
                );
                effects.push(TuiEffect::DispatchCore(CoreCommand::AuditPersistence {
                    hide_verified_os: self.persistence_hide_verified_os,
                }));
            }
            Action::LookupVirusTotalHash => {
                effects.extend(self.request_virustotal_lookup());
            }
            Action::AuditSecretHygiene => {
                self.active_tab = TabId::Tools;
                self.tools_subview = ToolsSubView::Secrets;
                self.start_busy(
                    BusyOp::SecretHygiene,
                    Some(tr(self.language, "status.scanning").to_string()),
                );
                effects.push(TuiEffect::DispatchCore(CoreCommand::AuditSecretHygiene {
                    max_files: 500,
                }));
            }
            Action::FixSshKeyPermissions => {
                self.request_fix_ssh_key_permissions();
            }
            Action::AuditPrivacyPermissions => {
                self.active_tab = TabId::Tools;
                self.tools_subview = ToolsSubView::Privacy;
                self.start_busy(
                    BusyOp::PrivacyPermissions,
                    Some(tr(self.language, "status.scanning").to_string()),
                );
                effects.push(TuiEffect::DispatchCore(
                    CoreCommand::AuditPrivacyPermissions,
                ));
            }
            Action::InspectFileMetadata => {
                let target_path = if self.active_tab == TabId::Disk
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
                    self.start_busy(
                        BusyOp::FileMetadataInspect,
                        Some(tr(self.language, "status.scanning").to_string()),
                    );
                    effects.push(TuiEffect::DispatchCore(CoreCommand::InspectFileMetadata {
                        path,
                    }));
                } else {
                    let msg = match self.language {
                        Language::En => {
                            "Select a file in Disk -> Large/Old to inspect metadata.".to_string()
                        }
                        Language::Vi => {
                            "Chọn tệp trong Ổ đĩa -> Lớn/Cũ để kiểm tra siêu dữ liệu.".to_string()
                        }
                    };
                    self.set_banner(StatusLevel::Info, msg);
                }
            }
            Action::ScrubFileMetadata => {
                self.request_scrub_file_metadata();
            }
            Action::CaptureInstallBaseline => {
                self.active_tab = TabId::Tools;
                self.tools_subview = ToolsSubView::Apps;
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
                self.active_tab = TabId::Tools;
                self.tools_subview = ToolsSubView::Apps;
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
                self.active_tab = TabId::Tools;
                self.tools_subview = ToolsSubView::Apps;
                self.focus_pane = FocusPane::Inspector;
                self.start_busy(
                    BusyOp::InstallTraces,
                    Some(tr(self.language, "install_trace.title").to_string()),
                );
                effects.push(TuiEffect::DispatchCore(CoreCommand::ListInstallTraces {
                    limit: 50,
                }));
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
                self.start_busy(
                    BusyOp::SpaceReclaimedAnalytics,
                    Some(tr(self.language, "analytics.title").to_string()),
                );
                effects.push(TuiEffect::DispatchCore(
                    CoreCommand::GetSpaceReclaimedAnalytics { days: 30 },
                ));
            }
            Action::EvaluateSmartCareContext => {
                self.active_tab = TabId::Dashboard;
                self.focus_pane = FocusPane::Master;
                self.start_busy(BusyOp::SmartCareContext, None);
                effects.push(TuiEffect::DispatchCore(
                    CoreCommand::EvaluateSmartCareContext {
                        policy_override: None,
                    },
                ));
            }
            Action::InspectPackageDiskOwnership => {
                self.active_tab = TabId::Disk;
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
            Action::MouseClick(col, row) => {
                if self.show_help
                    || self.command_palette.is_some()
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
                if let Some((tab, _)) = self
                    .tab_bar_areas
                    .iter()
                    .find(|(_, rect)| rect_contains(*rect, col, row))
                {
                    let target = *tab;
                    self.active_tab = target;
                    self.focus_pane = FocusPane::Master;
                    self.inspector_scroll = 0;
                    self.inspector_max_scroll = None;
                    effects.extend(self.effects_for_tab_entry());
                } else if let Some((sub_idx, _)) = self
                    .subview_bar_areas
                    .iter()
                    .find(|(_, rect)| rect_contains(*rect, col, row))
                    .map(|(i, r)| (*i, *r))
                {
                    effects.extend(self.select_subview_index(sub_idx));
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
                    self.disk_breadcrumb.truncate(*seg_idx);
                    self.disk_selected = 0;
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
                } else if rect_contains(self.list_body_area, col, row) {
                    if self.active_tab == TabId::Agents {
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
                    } else if self.active_tab == TabId::Cleaner {
                        let rel = row.saturating_sub(self.list_body_area.y) as usize;
                        let visual_row = self.cleaner_list_state.offset().saturating_add(rel);
                        if let Some(Some(item_idx)) = self.cleaner_row_map.get(visual_row).copied()
                        {
                            self.focus_pane = FocusPane::Master;
                            self.set_selection_index(item_idx);
                        }
                    } else if self.active_tab == TabId::DevCaches {
                        let rel = row.saturating_sub(self.list_body_area.y) as usize;
                        let visual_row = self.dev_list_state.offset().saturating_add(rel);
                        if let Some(Some(item_idx)) = self.dev_row_map.get(visual_row).copied() {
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
                if self.elevation_modal.is_some() || self.confirm_modal.is_some() {
                    return effects;
                }
                self.move_selection(delta as isize);
            }
        }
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
        let evt = CrosstermEvent::Key(key);
        if let Some(req) = to_input_request(&evt) {
            if let Some(palette) = &mut self.command_palette {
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

    fn effects_for_recovery_subview(&mut self) -> Vec<TuiEffect> {
        let label = tr(self.language, "status.scanning").to_string();
        match self.recovery_subview {
            RecoverySubView::TrashUndo => {
                if self.recovery_trash_items.is_empty() && self.recovery_undo_sessions.is_empty() {
                    self.start_busy(BusyOp::RecoveryTrash, Some(label));
                    vec![TuiEffect::DispatchCore(CoreCommand::ScanTrashAndAuditUndo)]
                } else {
                    Vec::new()
                }
            }
            RecoverySubView::Snapshots => {
                if self.recovery_snapshots.is_empty() {
                    self.start_busy(BusyOp::RecoverySnapshots, Some(label));
                    vec![TuiEffect::DispatchCore(CoreCommand::ListSnapshots)]
                } else {
                    Vec::new()
                }
            }
            RecoverySubView::DeepScan => {
                if self.recovery_drives.is_empty() {
                    self.start_busy(BusyOp::RecoveryDrives, Some(label));
                    vec![TuiEffect::DispatchCore(CoreCommand::ListRecoveryDrives)]
                } else {
                    Vec::new()
                }
            }
            RecoverySubView::SessionsImaging => {
                self.start_busy(BusyOp::RecoverySessions, Some(label));
                let mut eff = vec![TuiEffect::DispatchCore(CoreCommand::ListRecoverySessions {
                    limit: 50,
                })];
                if self.recovery_drives.is_empty() {
                    eff.push(TuiEffect::DispatchCore(CoreCommand::ListRecoveryDrives));
                }
                eff
            }
            RecoverySubView::Partitions => {
                if self.recovery_drives.is_empty() {
                    self.start_busy(BusyOp::RecoveryDrives, Some(label));
                    vec![TuiEffect::DispatchCore(CoreCommand::ListRecoveryDrives)]
                } else {
                    Vec::new()
                }
            }
            RecoverySubView::Vault => {
                self.start_busy(BusyOp::VaultList, Some(label));
                vec![TuiEffect::DispatchCore(CoreCommand::ListVaultEntries {
                    limit: 100,
                })]
            }
        }
    }

    pub(super) fn effects_for_tab_entry(&mut self) -> Vec<TuiEffect> {
        match self.active_tab {
            TabId::Dashboard => {
                let mut eff = vec![TuiEffect::DispatchCore(CoreCommand::SampleResources)];
                if self.optimizations.is_none() {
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
                    self.trigger_tab_scan()
                } else {
                    Vec::new()
                };
                if self.cloud_storage.is_none()
                    && !eff.iter().any(|e| {
                        matches!(e, TuiEffect::DispatchCore(CoreCommand::ScanCloudStorage))
                    })
                {
                    eff.push(TuiEffect::DispatchCore(CoreCommand::ScanCloudStorage));
                }
                if self.browser_domains.is_empty()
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
                    self.trigger_tab_scan()
                } else {
                    Vec::new()
                }
            }
            TabId::Disk => {
                let needs_scan = match self.disk_subview {
                    DiskSubView::Tree => self.disk_tree.is_none(),
                    DiskSubView::LargeOld => self.large_files.is_empty(),
                    DiskSubView::Duplicates => {
                        if self.media_dupe_mode {
                            self.media_duplicates.is_none()
                        } else {
                            self.duplicates.is_none()
                        }
                    }
                };
                if needs_scan {
                    self.trigger_tab_scan()
                } else {
                    let mut effects = Vec::new();
                    if self.disk_subview == DiskSubView::Duplicates && self.broken_files.is_none() {
                        self.start_busy(BusyOp::DiskBrokenFiles, None);
                        effects.push(TuiEffect::DispatchCore(CoreCommand::ScanBrokenFiles {
                            root: self.paths.home.clone(),
                            check_bad_extensions: true,
                        }));
                    }
                    effects.push(TuiEffect::DispatchCore(
                        CoreCommand::ListHiddenSpaceInsights,
                    ));
                    effects.push(TuiEffect::DispatchCore(CoreCommand::ListDiskSnapshots {
                        root: None,
                        limit: 20,
                    }));
                    if self.cloud_storage.is_none() {
                        effects.push(TuiEffect::DispatchCore(CoreCommand::ScanCloudStorage));
                    }
                    if self.volume_space_breakdown.is_none() {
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
                        effects.push(TuiEffect::DispatchCore(
                            CoreCommand::InspectVolumeSpaceBreakdown {
                                root,
                                scanned_bytes,
                                cloud_apparent_bytes,
                            },
                        ));
                    }
                    effects
                }
            }
            TabId::Agents => {
                self.start_busy(BusyOp::AgentsScan, None);
                vec![TuiEffect::DispatchCore(CoreCommand::ScanAgents)]
            }
            TabId::JunkRadar => {
                self.start_busy(BusyOp::JunkReport, None);
                self.start_busy(BusyOp::AuditLogs, None);
                vec![
                    TuiEffect::DispatchCore(CoreCommand::GenerateJunkReport { since_hours: 168 }),
                    TuiEffect::DispatchCore(CoreCommand::ListAuditLogs { limit: 50 }),
                    TuiEffect::DispatchCore(CoreCommand::SentinelStatus),
                    TuiEffect::DispatchCore(CoreCommand::ListSentinelEvents { limit: 20 }),
                ]
            }
            TabId::Tools => {
                self.start_busy(BusyOp::ToolsApps, None);
                self.start_busy(BusyOp::ToolsOrphans, None);
                self.start_busy(BusyOp::ToolsOutdated, None);
                self.start_busy(BusyOp::ToolsStartup, None);
                self.start_busy(BusyOp::SentinelStatus, None);
                self.start_busy(BusyOp::SentinelEvents, None);
                self.start_busy(BusyOp::AutoStartStatus, None);
                self.start_busy(BusyOp::Optimizations, None);
                vec![
                    TuiEffect::DispatchCore(CoreCommand::FindAppRemnants { app_filter: None }),
                    TuiEffect::DispatchCore(CoreCommand::ScanOrphanedAppData),
                    TuiEffect::DispatchCore(CoreCommand::ScanOutdatedPackages),
                    TuiEffect::DispatchCore(CoreCommand::ListStartup),
                    TuiEffect::DispatchCore(CoreCommand::SentinelStatus),
                    TuiEffect::DispatchCore(CoreCommand::ListSentinelEvents { limit: 20 }),
                    TuiEffect::DispatchCore(CoreCommand::GetAutoStartStatus),
                    TuiEffect::DispatchCore(CoreCommand::ScanOptimizations),
                    TuiEffect::DispatchCore(CoreCommand::ListBrowserExtensions),
                    TuiEffect::DispatchCore(CoreCommand::InspectBrowserDomainStorage),
                    TuiEffect::DispatchCore(CoreCommand::ListInstallTraces { limit: 50 }),
                ]
            }
            TabId::Logs => {
                self.unread_error_count = 0;
                if !self.logs_loaded {
                    self.start_busy(BusyOp::DiagnosticLogs, None);
                    vec![TuiEffect::DispatchCore(CoreCommand::ListDiagnosticLogs {
                        limit: 200,
                    })]
                } else {
                    Vec::new()
                }
            }
            TabId::Update => {
                self.update_manual_recheck = false;
                let label = tr(self.language, "update.checking").to_string();
                self.start_busy(BusyOp::UpdateCheck, Some(label));
                vec![TuiEffect::DispatchCore(CoreCommand::CheckUpdate {
                    repo: DEFAULT_UPDATE_REPO.to_string(),
                    target_package: UpdatePackage::Cli,
                    force: false,
                    current_version: Some(env!("CARGO_PKG_VERSION").to_string()),
                })]
            }
            TabId::Recovery => self.effects_for_recovery_subview(),
        }
    }

    fn trigger_tab_scan(&mut self) -> Vec<TuiEffect> {
        let scan_label = tr(self.language, "status.scanning").to_string();
        match self.active_tab {
            TabId::Dashboard | TabId::Cleaner => {
                if self.active_tab == TabId::Cleaner
                    && self.cleaner_subview == CleanerSubView::OsTraces
                {
                    self.start_busy(BusyOp::OsTraces, Some(scan_label));
                    vec![TuiEffect::DispatchCore(CoreCommand::ScanOsTraces)]
                } else {
                    self.start_busy(BusyOp::CleanerScan, Some(scan_label));
                    let mut eff = vec![
                        TuiEffect::DispatchCore(CoreCommand::ScanCleaners {
                            profile: ScanProfile::Deep,
                            filter: None,
                            idle_days_override: None,
                            include_recent_projects: true,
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
                        idle_days_override: None,
                        include_recent_projects: true,
                        sweep_days: None,
                    })]
                }
                DevSubView::AiModels => {
                    self.start_busy(BusyOp::AiModels, Some(scan_label));
                    vec![TuiEffect::DispatchCore(CoreCommand::ScanAiModels)]
                }
                DevSubView::AgentStorage => {
                    self.start_busy(BusyOp::AgentStorage, Some(scan_label));
                    vec![TuiEffect::DispatchCore(CoreCommand::ScanAgentStorage)]
                }
                DevSubView::GitHygiene => {
                    self.start_busy(BusyOp::GitHygiene, Some(scan_label));
                    vec![TuiEffect::DispatchCore(CoreCommand::ScanGitHygiene {
                        roots: vec![self.paths.home.clone()],
                    })]
                }
                DevSubView::DevInfra => {
                    self.start_busy(BusyOp::DevInfra, Some(scan_label));
                    vec![TuiEffect::DispatchCore(CoreCommand::ScanDevInfra)]
                }
            },
            TabId::Disk => {
                let root = self.paths.home.clone();
                let mut effects = match self.disk_subview {
                    DiskSubView::Tree => {
                        self.start_busy(BusyOp::DiskTree, Some(scan_label));
                        vec![TuiEffect::DispatchCore(CoreCommand::ScanDisk {
                            root,
                            max_depth: Some(4),
                        })]
                    }
                    DiskSubView::LargeOld => {
                        self.start_busy(BusyOp::DiskLargeOld, Some(scan_label));
                        vec![TuiEffect::DispatchCore(CoreCommand::FindLargeOld {
                            root,
                            filter: LargeOldFilter {
                                min_size_bytes: self.large_threshold_bytes(),
                                min_age_days: None,
                                top: 50,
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
                                    max_hamming_distance: 6,
                                    include_video: false,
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
            TabId::Agents => {
                self.start_busy(BusyOp::AgentsScan, Some(scan_label));
                vec![TuiEffect::DispatchCore(CoreCommand::ScanAgents)]
            }
            TabId::JunkRadar => {
                self.start_busy(BusyOp::JunkReport, Some(scan_label.clone()));
                self.start_busy(BusyOp::AuditLogs, Some(scan_label));
                vec![
                    TuiEffect::DispatchCore(CoreCommand::GenerateJunkReport { since_hours: 168 }),
                    TuiEffect::DispatchCore(CoreCommand::ListAuditLogs { limit: 50 }),
                    TuiEffect::DispatchCore(CoreCommand::SentinelStatus),
                    TuiEffect::DispatchCore(CoreCommand::ListSentinelEvents { limit: 20 }),
                ]
            }
            TabId::Tools => match self.tools_subview {
                ToolsSubView::Optimize => {
                    self.start_busy(BusyOp::Optimizations, Some(scan_label));
                    vec![TuiEffect::DispatchCore(CoreCommand::ScanOptimizations)]
                }
                ToolsSubView::Persistence => {
                    self.start_busy(BusyOp::PersistenceAudit, Some(scan_label));
                    vec![TuiEffect::DispatchCore(CoreCommand::AuditPersistence {
                        hide_verified_os: self.persistence_hide_verified_os,
                    })]
                }
                ToolsSubView::Secrets => {
                    self.start_busy(BusyOp::SecretHygiene, Some(scan_label));
                    vec![TuiEffect::DispatchCore(CoreCommand::AuditSecretHygiene {
                        max_files: 500,
                    })]
                }
                ToolsSubView::Privacy => {
                    self.start_busy(BusyOp::PrivacyPermissions, Some(scan_label));
                    vec![TuiEffect::DispatchCore(
                        CoreCommand::AuditPrivacyPermissions,
                    )]
                }
                ToolsSubView::Upgrades => {
                    self.start_busy(
                        BusyOp::UniversalUpgradePlan,
                        Some(tr(self.language, "upgrade.preview_plan").to_string()),
                    );
                    vec![TuiEffect::DispatchCore(CoreCommand::PlanUniversalUpgrade {
                        policy_override: None,
                    })]
                }
                _ => {
                    self.start_busy(BusyOp::ToolsApps, Some(scan_label.clone()));
                    self.start_busy(BusyOp::ToolsOrphans, Some(scan_label.clone()));
                    self.start_busy(BusyOp::ToolsOutdated, Some(scan_label.clone()));
                    self.start_busy(BusyOp::ToolsStartup, Some(scan_label.clone()));
                    self.start_busy(BusyOp::SentinelStatus, Some(scan_label.clone()));
                    self.start_busy(BusyOp::SentinelEvents, Some(scan_label.clone()));
                    self.start_busy(BusyOp::AutoStartStatus, Some(scan_label.clone()));
                    self.start_busy(BusyOp::Optimizations, Some(scan_label));
                    vec![
                        TuiEffect::DispatchCore(CoreCommand::FindAppRemnants { app_filter: None }),
                        TuiEffect::DispatchCore(CoreCommand::ScanOrphanedAppData),
                        TuiEffect::DispatchCore(CoreCommand::ScanOutdatedPackages),
                        TuiEffect::DispatchCore(CoreCommand::ListStartup),
                        TuiEffect::DispatchCore(CoreCommand::SentinelStatus),
                        TuiEffect::DispatchCore(CoreCommand::ListSentinelEvents { limit: 20 }),
                        TuiEffect::DispatchCore(CoreCommand::GetAutoStartStatus),
                        TuiEffect::DispatchCore(CoreCommand::ScanOptimizations),
                        TuiEffect::DispatchCore(CoreCommand::ListBrowserExtensions),
                        TuiEffect::DispatchCore(CoreCommand::InspectBrowserDomainStorage),
                        TuiEffect::DispatchCore(CoreCommand::ListInstallTraces { limit: 50 }),
                    ]
                }
            },
            TabId::Logs => {
                self.unread_error_count = 0;
                self.start_busy(BusyOp::DiagnosticLogs, Some(scan_label));
                vec![TuiEffect::DispatchCore(CoreCommand::ListDiagnosticLogs {
                    limit: 200,
                })]
            }
            TabId::Update => {
                self.update_manual_recheck = true;
                let label = tr(self.language, "update.checking").to_string();
                self.start_busy(BusyOp::UpdateCheck, Some(label));
                vec![TuiEffect::DispatchCore(CoreCommand::CheckUpdate {
                    repo: DEFAULT_UPDATE_REPO.to_string(),
                    target_package: UpdatePackage::Cli,
                    force: true,
                    current_version: Some(env!("CARGO_PKG_VERSION").to_string()),
                })]
            }
            TabId::Recovery => match self.recovery_subview {
                RecoverySubView::TrashUndo => {
                    self.start_busy(BusyOp::RecoveryTrash, Some(scan_label));
                    vec![TuiEffect::DispatchCore(CoreCommand::ScanTrashAndAuditUndo)]
                }
                RecoverySubView::Snapshots => {
                    self.start_busy(BusyOp::RecoverySnapshots, Some(scan_label));
                    vec![TuiEffect::DispatchCore(CoreCommand::ListSnapshots)]
                }
                RecoverySubView::DeepScan => {
                    if let Some(drive) = self.recovery_drives.get(clamp_index(
                        self.recovery_drive_selected,
                        self.recovery_drives.len(),
                    )) {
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
                        })]
                    } else {
                        self.start_busy(BusyOp::RecoveryDrives, Some(scan_label));
                        vec![TuiEffect::DispatchCore(CoreCommand::ListRecoveryDrives)]
                    }
                }
                RecoverySubView::SessionsImaging => {
                    self.start_busy(BusyOp::RecoverySessions, Some(scan_label));
                    vec![
                        TuiEffect::DispatchCore(CoreCommand::ListRecoverySessions { limit: 50 }),
                        TuiEffect::DispatchCore(CoreCommand::ListRecoveryDrives),
                    ]
                }
                RecoverySubView::Partitions => self.request_search_lost_partitions(),
                RecoverySubView::Vault => {
                    self.start_busy(BusyOp::VaultList, Some(scan_label));
                    vec![TuiEffect::DispatchCore(CoreCommand::ListVaultEntries {
                        limit: 100,
                    })]
                }
            },
        }
    }

    fn move_selection(&mut self, delta: isize) {
        if self.show_help {
            if delta < 0 {
                self.help_scroll = self.help_scroll.saturating_sub(delta.unsigned_abs() as u16);
            } else {
                let next = self.help_scroll.saturating_add(delta as u16);
                self.help_scroll = match self.help_max_scroll {
                    Some(max) => next.min(max),
                    None => next,
                };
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
                return;
            }
        }
        self.inspector_scroll = 0;
        self.inspector_max_scroll = None;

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
            TabId::Disk => {
                if self.disk_subview == DiskSubView::Duplicates && self.media_dupe_mode {
                    let len = self.flattened_media_dupe_rows().len();
                    self.media_cursor = shift_index(self.media_cursor, delta, len);
                } else {
                    let len = match self.disk_subview {
                        DiskSubView::Tree => self.disk_tree_selectable_len(),
                        DiskSubView::LargeOld => self.filtered_large_files().len(),
                        DiskSubView::Duplicates => self.flattened_dupe_rows().len(),
                    };
                    self.disk_selected = shift_index(self.disk_selected, delta, len);
                }
            }
            TabId::Agents => {
                let len = self.flattened_agents().len();
                self.agent_selected = shift_index(self.agent_selected, delta, len);
            }
            TabId::JunkRadar => {
                let len = match self.radar_subview {
                    RadarSubView::Writers => self.filtered_writers().len(),
                    RadarSubView::Growth => self.filtered_growth().len(),
                    RadarSubView::Audit => self.filtered_audit_logs().len(),
                    RadarSubView::Sentinel => self.filtered_sentinel_events().len(),
                };
                self.radar_selected = shift_index(self.radar_selected, delta, len);
            }
            TabId::Tools => match self.tools_subview {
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
                    self.settings_selected =
                        shift_index(self.settings_selected, delta, SETTINGS_COUNT);
                }
                ToolsSubView::Upgrades => {
                    let len = self.filtered_upgrade_items().len();
                    self.tools_selected = shift_index(self.tools_selected, delta, len);
                }
            },
            TabId::Logs => {
                let len = self.filtered_diagnostic_logs().len();
                self.logs_selected = shift_index(self.logs_selected, delta, len);
            }
            TabId::Monitor => match self.monitor_subview {
                MonitorSubView::Overview => {
                    let len = self.filtered_top_processes().len();
                    self.monitor_selected = shift_index(self.monitor_selected, delta, len);
                }
                MonitorSubView::Bandwidth => {
                    let len = self.filtered_bandwidth_processes().len();
                    self.bandwidth_selected = shift_index(self.bandwidth_selected, delta, len);
                }
                MonitorSubView::Sensors | MonitorSubView::Boot => {}
            },
            TabId::Update => {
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
                    let cand_len = self.filtered_recovery_candidates().len();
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
            },
        }
    }

    fn active_list_scroll_offset(&self) -> usize {
        match self.active_tab {
            TabId::Cleaner => match self.cleaner_subview {
                CleanerSubView::Items => self.cleaner_list_state.offset(),
                CleanerSubView::OsTraces => self.cleaner_os_traces_list_state.offset(),
            },
            TabId::DevCaches => match self.dev_subview {
                DevSubView::Caches => self.dev_list_state.offset(),
                DevSubView::AiModels => self.dev_ai_models_list_state.offset(),
                DevSubView::AgentStorage => self.dev_agent_storage_list_state.offset(),
                DevSubView::GitHygiene => self.dev_git_hygiene_list_state.offset(),
                DevSubView::DevInfra => self.dev_infra_list_state.offset(),
            },
            TabId::Disk => match self.disk_subview {
                DiskSubView::Tree => {
                    if self.disk_bar_mode {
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
            },
            TabId::Monitor => match self.monitor_subview {
                MonitorSubView::Overview => self.monitor_table_state.offset(),
                MonitorSubView::Bandwidth => self.monitor_bandwidth_table_state.offset(),
                MonitorSubView::Sensors | MonitorSubView::Boot => 0,
            },
            TabId::Agents => self.agent_tree_state.get_offset(),
            TabId::JunkRadar => match self.radar_subview {
                RadarSubView::Writers => self.radar_writers_table_state.offset(),
                RadarSubView::Growth => self.radar_growth_table_state.offset(),
                RadarSubView::Audit => self.radar_audit_table_state.offset(),
                RadarSubView::Sentinel => self.radar_sentinel_table_state.offset(),
            },
            TabId::Tools => match self.tools_subview {
                ToolsSubView::Apps => self.tools_apps_table_state.offset(),
                ToolsSubView::Startup => self.tools_startup_table_state.offset(),
                ToolsSubView::Optimize => self.tools_optimize_list_state.offset(),
                ToolsSubView::Persistence => self.tools_persistence_table_state.offset(),
                ToolsSubView::Secrets => self.tools_secrets_table_state.offset(),
                ToolsSubView::Privacy => self.tools_privacy_table_state.offset(),
                ToolsSubView::Settings => self.tools_settings_list_state.offset(),
                ToolsSubView::Upgrades => self.tools_upgrades_table_state.offset(),
            },
            TabId::Logs => self.logs_table_state.offset(),
            TabId::Dashboard | TabId::Update => 0,
            TabId::Recovery => match self.recovery_subview {
                RecoverySubView::DeepScan if !self.recovery_candidates.is_empty() => {
                    self.recovery_table_state.offset()
                }
                RecoverySubView::Partitions => self.recovery_partitions_table_state.offset(),
                RecoverySubView::Vault => self.recovery_vault_list_state.offset(),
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
                let order = [CleanerSubView::Items, CleanerSubView::OsTraces];
                if let Some(&sub) = order.get(idx) {
                    self.cleaner_subview = sub;
                    if sub == CleanerSubView::OsTraces && self.os_traces.is_empty() {
                        self.start_busy(
                            BusyOp::OsTraces,
                            Some(tr(self.language, "status.scanning").to_string()),
                        );
                        effects.push(TuiEffect::DispatchCore(CoreCommand::ScanOsTraces));
                    }
                }
            }
            TabId::DevCaches => {
                let order = [
                    DevSubView::Caches,
                    DevSubView::AiModels,
                    DevSubView::AgentStorage,
                    DevSubView::GitHygiene,
                    DevSubView::DevInfra,
                ];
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
                ];
                if let Some(&sub) = order.get(idx) {
                    self.disk_subview = sub;
                    self.disk_selected = 0;
                    self.media_cursor = 0;
                    if sub == DiskSubView::Duplicates && self.broken_files.is_none() {
                        self.start_busy(BusyOp::DiskBrokenFiles, None);
                        effects.push(TuiEffect::DispatchCore(CoreCommand::ScanBrokenFiles {
                            root: self.paths.home.clone(),
                            check_bad_extensions: true,
                        }));
                    }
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
            TabId::Monitor => {
                let order = [
                    MonitorSubView::Overview,
                    MonitorSubView::Bandwidth,
                    MonitorSubView::Sensors,
                    MonitorSubView::Boot,
                ];
                if let Some(&sub) = order.get(idx) {
                    self.monitor_subview = sub;
                    effects.extend(self.effects_for_monitor_subview());
                }
            }
            TabId::Tools => {
                let order = [
                    ToolsSubView::Apps,
                    ToolsSubView::Startup,
                    ToolsSubView::Optimize,
                    ToolsSubView::Persistence,
                    ToolsSubView::Secrets,
                    ToolsSubView::Privacy,
                    ToolsSubView::Settings,
                    ToolsSubView::Upgrades,
                ];
                if let Some(&sub) = order.get(idx) {
                    self.tools_subview = sub;
                    self.tools_selected = 0;
                    effects.extend(self.effects_for_tools_subview());
                }
            }
            TabId::Logs => {
                let order = [LogFilter::All, LogFilter::Errors, LogFilter::Warnings];
                if let Some(&filter) = order.get(idx) {
                    self.log_filter = filter;
                    self.logs_selected = 0;
                }
            }
            TabId::Recovery => {
                let order = [
                    RecoverySubView::TrashUndo,
                    RecoverySubView::Snapshots,
                    RecoverySubView::DeepScan,
                    RecoverySubView::SessionsImaging,
                    RecoverySubView::Partitions,
                    RecoverySubView::Vault,
                ];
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
            TabId::Disk => {
                if self.disk_subview == DiskSubView::Duplicates && self.media_dupe_mode {
                    let len = self.flattened_media_dupe_rows().len();
                    if len > 0 {
                        self.media_cursor = index.min(len - 1);
                    }
                } else {
                    let len = match self.disk_subview {
                        DiskSubView::Tree => self.disk_tree_selectable_len(),
                        DiskSubView::LargeOld => self.filtered_large_files().len(),
                        DiskSubView::Duplicates => self.flattened_dupe_rows().len(),
                    };
                    if len > 0 {
                        self.disk_selected = index.min(len - 1);
                    }
                }
            }
            TabId::Agents => {
                let len = self.flattened_agents().len();
                if len > 0 {
                    self.agent_selected = index.min(len - 1);
                }
            }
            TabId::JunkRadar => {
                let len = match self.radar_subview {
                    RadarSubView::Writers => self.filtered_writers().len(),
                    RadarSubView::Growth => self.filtered_growth().len(),
                    RadarSubView::Audit => self.filtered_audit_logs().len(),
                    RadarSubView::Sentinel => self.filtered_sentinel_events().len(),
                };
                if len > 0 {
                    self.radar_selected = index.min(len - 1);
                }
            }
            TabId::Tools => match self.tools_subview {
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
                    self.settings_selected = index.min(SETTINGS_COUNT - 1);
                }
                ToolsSubView::Upgrades => {
                    let len = self.filtered_upgrade_items().len();
                    if len > 0 {
                        self.tools_selected = index.min(len - 1);
                    }
                }
            },
            TabId::Monitor => match self.monitor_subview {
                MonitorSubView::Overview => {
                    let len = self.filtered_top_processes().len();
                    if len > 0 {
                        self.monitor_selected = index.min(len - 1);
                    }
                }
                MonitorSubView::Bandwidth => {
                    let len = self.filtered_bandwidth_processes().len();
                    if len > 0 {
                        self.bandwidth_selected = index.min(len - 1);
                    }
                }
                MonitorSubView::Sensors | MonitorSubView::Boot => {}
            },
            TabId::Logs => {
                let len = self.filtered_diagnostic_logs().len();
                if len > 0 {
                    self.logs_selected = index.min(len - 1);
                }
            }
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
                    let cand_len = self.filtered_recovery_candidates().len();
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
            },
            _ => {}
        }
    }

    fn switch_subview(&mut self, dir: isize) -> Vec<TuiEffect> {
        self.focus_pane = FocusPane::Master;
        self.inspector_scroll = 0;
        self.inspector_max_scroll = None;
        let mut effects = Vec::new();
        match self.active_tab {
            TabId::Cleaner => {
                let order = [CleanerSubView::Items, CleanerSubView::OsTraces];
                let idx = order
                    .iter()
                    .position(|&v| v == self.cleaner_subview)
                    .unwrap_or(0);
                self.cleaner_subview = order[shift_wrap(idx, dir, order.len())];
                if self.cleaner_subview == CleanerSubView::OsTraces && self.os_traces.is_empty() {
                    self.start_busy(
                        BusyOp::OsTraces,
                        Some(tr(self.language, "status.scanning").to_string()),
                    );
                    effects.push(TuiEffect::DispatchCore(CoreCommand::ScanOsTraces));
                }
            }
            TabId::DevCaches => {
                let order = [
                    DevSubView::Caches,
                    DevSubView::AiModels,
                    DevSubView::AgentStorage,
                    DevSubView::GitHygiene,
                    DevSubView::DevInfra,
                ];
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
                ];
                let idx = order
                    .iter()
                    .position(|&v| v == self.disk_subview)
                    .unwrap_or(0);
                self.disk_subview = order[shift_wrap(idx, dir, order.len())];
                self.disk_selected = 0;
                self.media_cursor = 0;
                if self.disk_subview == DiskSubView::Duplicates && self.broken_files.is_none() {
                    self.start_busy(BusyOp::DiskBrokenFiles, None);
                    effects.push(TuiEffect::DispatchCore(CoreCommand::ScanBrokenFiles {
                        root: self.paths.home.clone(),
                        check_bad_extensions: true,
                    }));
                }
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
            }
            TabId::Monitor => {
                let order = [
                    MonitorSubView::Overview,
                    MonitorSubView::Bandwidth,
                    MonitorSubView::Sensors,
                    MonitorSubView::Boot,
                ];
                let idx = order
                    .iter()
                    .position(|&v| v == self.monitor_subview)
                    .unwrap_or(0);
                self.monitor_subview = order[shift_wrap(idx, dir, order.len())];
                effects.extend(self.effects_for_monitor_subview());
            }
            TabId::Tools => {
                let order = [
                    ToolsSubView::Apps,
                    ToolsSubView::Startup,
                    ToolsSubView::Optimize,
                    ToolsSubView::Persistence,
                    ToolsSubView::Secrets,
                    ToolsSubView::Privacy,
                    ToolsSubView::Settings,
                    ToolsSubView::Upgrades,
                ];
                let idx = order
                    .iter()
                    .position(|&v| v == self.tools_subview)
                    .unwrap_or(0);
                self.tools_subview = order[shift_wrap(idx, dir, order.len())];
                self.tools_selected = 0;
                effects.extend(self.effects_for_tools_subview());
            }
            TabId::Agents => {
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
            TabId::Logs => {
                let order = [LogFilter::All, LogFilter::Errors, LogFilter::Warnings];
                let idx = order
                    .iter()
                    .position(|&f| f == self.log_filter)
                    .unwrap_or(0);
                self.log_filter = order[shift_wrap(idx, dir, order.len())];
                self.logs_selected = 0;
                self.mark_selection_dirty();
            }
            TabId::Recovery => {
                let order = [
                    RecoverySubView::TrashUndo,
                    RecoverySubView::Snapshots,
                    RecoverySubView::DeepScan,
                    RecoverySubView::SessionsImaging,
                    RecoverySubView::Partitions,
                    RecoverySubView::Vault,
                ];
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
                    0 => {
                        if let Some(report) = &self.smart_care_report
                            && !report.safe_clean_items.is_empty()
                        {
                            let safe_count = report.safe_clean_items.len();
                            let size_str = format_bytes(report.safe_reclaimable_bytes);
                            let skipped = report.skipped_non_safe_count;
                            let message = match self.language {
                                Language::En => format!(
                                    "Safely move {safe_count} Safe non-elevated item(s) ({size_str}) to Trash?\n{skipped} non-safe or elevated item(s) will remain untouched."
                                ),
                                Language::Vi => format!(
                                    "Chuyển an toàn {safe_count} mục An toàn không cần quyền quản trị ({size_str}) vào Thùng rác?\n{skipped} mục không an toàn hoặc cần quyền cao sẽ được giữ nguyên."
                                ),
                            };
                            self.confirm_modal = Some(ConfirmModal {
                                title: tr(self.language, "modal.confirm_smart_care_title")
                                    .to_string(),
                                message,
                                action: ConfirmAction::ApplySmartCareSafe,
                            });
                            Vec::new()
                        } else {
                            self.start_busy(BusyOp::SmartCareScan, Some(scan_label));
                            vec![TuiEffect::DispatchCore(CoreCommand::RunSmartCareScan)]
                        }
                    }
                    1 => {
                        self.start_busy(BusyOp::CleanerScan, Some(scan_label));
                        vec![TuiEffect::DispatchCore(CoreCommand::ScanCleaners {
                            profile: ScanProfile::Quick,
                            filter: None,
                            idle_days_override: None,
                            include_recent_projects: true,
                            sweep_days: None,
                        })]
                    }
                    2 => {
                        self.start_busy(BusyOp::CleanerScan, Some(scan_label));
                        vec![TuiEffect::DispatchCore(CoreCommand::ScanCleaners {
                            profile: ScanProfile::Dev,
                            filter: None,
                            idle_days_override: None,
                            include_recent_projects: true,
                            sweep_days: None,
                        })]
                    }
                    3 => {
                        self.active_tab = TabId::Disk;
                        self.focus_pane = FocusPane::Master;
                        self.inspector_scroll = 0;
                        self.inspector_max_scroll = None;
                        self.trigger_tab_scan()
                    }
                    4 => {
                        self.active_tab = TabId::Agents;
                        self.focus_pane = FocusPane::Master;
                        self.inspector_scroll = 0;
                        self.inspector_max_scroll = None;
                        self.trigger_tab_scan()
                    }
                    _ => Vec::new(),
                }
            }
            TabId::Disk if self.disk_subview == DiskSubView::Tree => {
                if self.disk_bar_mode {
                    let rows = self.disk_nested_bar_rows(12);
                    let idx = clamp_index(self.disk_selected, rows.len());
                    if let Some(row) = rows.get(idx) {
                        if row.depth == 0 {
                            if !self.disk_breadcrumb.is_empty() {
                                self.disk_breadcrumb.pop();
                                self.disk_selected = 0;
                            }
                        } else if row.is_dir {
                            let target_path = row.path.clone();
                            let mut trail = Vec::new();
                            if let Some(cur) = self.current_disk_node()
                                && find_relative_breadcrumb(cur, &target_path, &mut trail)
                            {
                                self.disk_breadcrumb.extend(trail);
                                self.disk_selected = 0;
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
                        self.disk_breadcrumb.pop();
                        self.disk_selected = 0;
                    } else {
                        let child_idx = if has_parent { idx - 1 } else { idx };
                        if let Some(child) = children.get(child_idx)
                            && child.is_dir
                        {
                            let name = child.name.clone();
                            self.disk_breadcrumb.push(name);
                            self.disk_selected = 0;
                        }
                    }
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
            TabId::DevCaches if self.dev_subview == DevSubView::AiModels => {
                self.request_dedupe_ai_models_reflink()
            }
            TabId::Tools if self.tools_subview == ToolsSubView::Secrets => {
                self.request_fix_ssh_key_permissions();
                Vec::new()
            }
            TabId::Tools if self.tools_subview == ToolsSubView::Privacy => {
                self.request_scrub_file_metadata();
                Vec::new()
            }
            TabId::Tools if self.tools_subview == ToolsSubView::Settings => {
                self.activate_selected_setting()
            }
            TabId::Tools if self.tools_subview == ToolsSubView::Startup => {
                self.toggle_selected_startup()
            }
            TabId::Tools if self.tools_subview == ToolsSubView::Optimize => {
                self.request_apply_selected_optimization();
                Vec::new()
            }
            TabId::Tools if self.tools_subview == ToolsSubView::Upgrades => {
                self.request_apply_universal_upgrade()
            }
            TabId::Tools if self.tools_subview == ToolsSubView::Apps => {
                if let Some(app) = self.selected_installed_app().cloned() {
                    let (matched, _) = self.correlate_app_remnants(Some(&app));
                    let total_bytes: u64 = matched
                        .iter()
                        .fold(0u64, |acc, r| acc.saturating_add(r.size_bytes));
                    let official_note =
                        official_uninstaller_warning(&app.name, Some(app.identifier.as_str()))
                            .map(|w| match self.language {
                                Language::En => format!("\n\nWARNING: {w}"),
                                Language::Vi => format!("\n\nCẢNH BÁO: {w}"),
                            })
                            .unwrap_or_default();
                    let message = if matched.is_empty() {
                        match self.language {
                            Language::En => format!(
                                "Scan and remove leftover remnants for `{}` ({})?{official_note}",
                                app.name, app.identifier
                            ),
                            Language::Vi => format!(
                                "Quét và chuyển dữ liệu thừa của `{}` ({}) vào Thùng rác?{official_note}",
                                app.name, app.identifier
                            ),
                        }
                    } else {
                        let paths_preview: Vec<String> = matched
                            .iter()
                            .take(4)
                            .map(|r| {
                                format!("  • {} ({})", r.path.display(), format_bytes(r.size_bytes))
                            })
                            .collect();
                        let extra = if matched.len() > 4 {
                            format!("\n  ... +{} more", matched.len() - 4)
                        } else {
                            String::new()
                        };
                        match self.language {
                            Language::En => format!(
                                "Move {} remnant(s) ({}) for `{}` to Trash?\n{}{extra}{official_note}",
                                matched.len(),
                                format_bytes(total_bytes),
                                app.name,
                                paths_preview.join("\n")
                            ),
                            Language::Vi => format!(
                                "Chuyển {} mục dữ liệu thừa ({}) của `{}` vào Thùng rác?\n{}{extra}{official_note}",
                                matched.len(),
                                format_bytes(total_bytes),
                                app.name,
                                paths_preview.join("\n")
                            ),
                        }
                    };
                    self.confirm_modal = Some(ConfirmModal {
                        title: tr(self.language, "modal.confirm_title").to_string(),
                        message,
                        action: ConfirmAction::UninstallApp {
                            identifier: app.identifier,
                            remnants_only: true,
                        },
                    });
                }
                Vec::new()
            }
            TabId::JunkRadar if self.radar_subview == RadarSubView::Sentinel => {
                self.request_clean_sentinel_leftovers()
            }
            TabId::Update => self.request_apply_update(),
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
                    let cand_len = self.filtered_recovery_candidates().len();
                    if cand_len > 0 {
                        self.apply_action(Action::RecoveryPreview)
                    } else if let Some(drive) = self.recovery_drives.get(clamp_index(
                        self.recovery_drive_selected,
                        self.recovery_drives.len(),
                    )) {
                        let source_path = drive.device_path.clone();
                        self.start_busy(BusyOp::RecoverySourceInspect, None);
                        vec![TuiEffect::DispatchCore(
                            CoreCommand::InspectRecoverySource { source_path },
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
            },
            _ => Vec::new(),
        }
    }

    fn toggle_current_selection(&mut self) -> Vec<TuiEffect> {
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
                            let msg = match self.language {
                                Language::En => {
                                    "Audit-only trace (shell history is never auto-deleted)."
                                }
                                Language::Vi => {
                                    "Mục chỉ kiểm tra (lịch sử shell không bao giờ tự động xóa)."
                                }
                            };
                            self.set_banner(StatusLevel::Info, msg);
                        }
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
            TabId::Tools if self.tools_subview == ToolsSubView::Startup => {
                self.toggle_selected_startup()
            }
            TabId::Tools if self.tools_subview == ToolsSubView::Optimize => {
                self.request_apply_selected_optimization();
                Vec::new()
            }
            TabId::Tools if self.tools_subview == ToolsSubView::Upgrades => {
                self.request_apply_universal_upgrade()
            }
            TabId::Tools if self.tools_subview == ToolsSubView::Settings => {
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
                | RecoverySubView::Vault => Vec::new(),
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

    fn request_apply_update(&mut self) -> Vec<TuiEffect> {
        let Some(check) = &self.update_check else {
            self.update_manual_recheck = false;
            let label = tr(self.language, "update.checking").to_string();
            self.start_busy(BusyOp::UpdateCheck, Some(label));
            return vec![TuiEffect::DispatchCore(CoreCommand::CheckUpdate {
                repo: DEFAULT_UPDATE_REPO.to_string(),
                target_package: UpdatePackage::Cli,
                force: false,
                current_version: Some(env!("CARGO_PKG_VERSION").to_string()),
            })];
        };

        if !check.update_available {
            self.set_banner(StatusLevel::Info, tr(self.language, "update.up_to_date"));
            return Vec::new();
        }

        let cur = check.current_version.trim_start_matches(['v', 'V']);
        let lat = check.latest_version.trim_start_matches(['v', 'V']);
        let asset_line = check
            .asset_name
            .as_deref()
            .unwrap_or("(auto-detected release archive)");
        let sha_note = tr(self.language, "update.sha256_verified_note");
        let message = match self.language {
            Language::En => {
                format!("Upgrade broomie v{cur} → v{lat}?\n\nAsset: {asset_line}\n{sha_note}")
            }
            Language::Vi => {
                format!("Nâng cấp broomie v{cur} → v{lat}?\n\nGói tải: {asset_line}\n{sha_note}")
            }
        };
        self.confirm_modal = Some(ConfirmModal {
            title: tr(self.language, "update.apply_confirm_title").to_string(),
            message,
            action: ConfirmAction::ApplyUpdate,
        });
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

    fn request_apply_selected_optimization(&mut self) {
        let Some(rec) = self.selected_optimization().cloned() else {
            self.set_banner(StatusLevel::Info, tr(self.language, "opt.no_selection"));
            return;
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
                let message = format!(
                    "{}\n\n{}: {}\n{}: {}\n{}: {}",
                    rec.title,
                    tr(self.language, "opt.why_it_matters"),
                    rec.summary.why_it_matters,
                    tr(self.language, "opt.expected_outcome"),
                    rec.summary.expected_outcome,
                    tr(self.language, "opt.command"),
                    cmd_preview,
                );
                self.confirm_modal = Some(ConfirmModal {
                    title: tr(self.language, "modal.confirm_opt_title").to_string(),
                    message,
                    action: ConfirmAction::ApplyOptimization(Box::new(rec)),
                });
            }
            OptimizationAction::Advisory { .. } => {
                let msg = tr(self.language, "opt.advisory_toast").to_string();
                self.set_banner_only(StatusLevel::Info, msg.clone());
                self.push_toast(StatusLevel::Info, "optimize", msg);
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
        match self.settings_selected {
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
            let msg = match self.language {
                Language::En => format!("Selected {added} safe OS trace(s)."),
                Language::Vi => format!("Đã chọn {added} dấu vết HĐH an toàn."),
            };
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
            let msg = match self.language {
                Language::En => format!("Selected {added} safe stale agent storage item(s)."),
                Language::Vi => format!("Đã chọn {added} mục lưu trữ Agent cũ an toàn."),
            };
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
        let msg = match self.language {
            Language::En => format!("Selected {added} safe/stale items."),
            Language::Vi => format!("Đã chọn {added} mục an toàn/cũ."),
        };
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

    pub(super) fn handle_elevation_submit_error(&mut self, msg: &str) {
        if let Some(modal) = &mut self.elevation_modal
            && modal.submitting
        {
            modal.submitting = false;
            modal.password.zeroize();
            modal.error_message = Some(msg.to_string());
            modal.entering_password = modal.password_supported;
        }
    }

    fn selected_items_for_active_clean_tab(&self) -> Vec<CleanItem> {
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

    fn selected_large_file_clean_items(&self) -> Vec<CleanItem> {
        self.large_files
            .iter()
            .filter(|e| self.selected_large_paths.contains(&e.path))
            .map(|e| {
                let file_name = e
                    .path
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_else(|| e.path.display().to_string());
                CleanItem {
                    id: format!("disk.large:{}", e.path.display()),
                    cleaner_id: "disk.large".to_string(),
                    label: file_name,
                    path: e.path.clone(),
                    allowed_root: e.path.parent().map(std::path::Path::to_path_buf),
                    size_bytes: e.size_bytes,
                    file_count: 1,
                    category: CleanerCategory::System,
                    risk: RiskLevel::Moderate,
                    method: CleanMethod::FileDelete,
                    selected_by_default: false,
                    requires_elevation: None,
                    active_pids: Vec::new(),
                    activity: None,
                    notes: Some(format!("Modified at {}", e.modified_at.to_rfc3339())),
                }
            })
            .collect()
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
            let msg = match self.language {
                Language::En => {
                    "Zero-loss reflink/hardlink only supports byte-identical exact duplicates."
                }
                Language::Vi => {
                    "Reflink/Hardlink không mất dữ liệu chỉ hỗ trợ bản trùng khớp từng byte."
                }
            };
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
                match self.language {
                    Language::En => format!(
                        "{}\n\nKeep: {}\nTargets: {} file(s) ({reclaim_str})",
                        tr(self.language, "dedupe.reflink_desc"),
                        keep.display(),
                        targets.len(),
                    ),
                    Language::Vi => format!(
                        "{}\n\nGiữ gốc: {}\nMục tiêu: {} tệp ({reclaim_str})",
                        tr(self.language, "dedupe.reflink_desc"),
                        keep.display(),
                        targets.len(),
                    ),
                },
            ),
            DedupeAction::Hardlink => (
                tr(self.language, "dedupe.action_hardlink").to_string(),
                match self.language {
                    Language::En => format!(
                        "WARNING: {}\n\nKeep: {}\nTargets: {} file(s) ({reclaim_str})",
                        tr(self.language, "dedupe.hardlink_warn"),
                        keep.display(),
                        targets.len(),
                    ),
                    Language::Vi => format!(
                        "CẢNH BÁO: {}\n\nGiữ gốc: {}\nMục tiêu: {} tệp ({reclaim_str})",
                        tr(self.language, "dedupe.hardlink_warn"),
                        keep.display(),
                        targets.len(),
                    ),
                },
            ),
            DedupeAction::Trash => (
                tr(self.language, "dedupe.action_trash").to_string(),
                format!("Move {} file(s) ({reclaim_str}) to Trash?", targets.len()),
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
                    self.trigger_tab_scan()
                } else {
                    Vec::new()
                }
            }
            DevSubView::AiModels if self.ai_models.is_none() => {
                self.start_busy(BusyOp::AiModels, Some(scan_label));
                vec![TuiEffect::DispatchCore(CoreCommand::ScanAiModels)]
            }
            DevSubView::AgentStorage if self.agent_storage.is_none() => {
                self.start_busy(BusyOp::AgentStorage, Some(scan_label));
                vec![TuiEffect::DispatchCore(CoreCommand::ScanAgentStorage)]
            }
            DevSubView::GitHygiene if self.git_hygiene.is_none() => {
                self.start_busy(BusyOp::GitHygiene, Some(scan_label));
                vec![TuiEffect::DispatchCore(CoreCommand::ScanGitHygiene {
                    roots: vec![self.paths.home.clone()],
                })]
            }
            DevSubView::DevInfra if self.dev_infra.is_none() => {
                self.start_busy(BusyOp::DevInfra, Some(scan_label));
                vec![TuiEffect::DispatchCore(CoreCommand::ScanDevInfra)]
            }
            _ => Vec::new(),
        }
    }

    fn effects_for_tools_subview(&mut self) -> Vec<TuiEffect> {
        let scan_label = tr(self.language, "status.scanning").to_string();
        match self.tools_subview {
            ToolsSubView::Persistence if self.persistence_audit.is_none() => {
                self.start_busy(BusyOp::PersistenceAudit, Some(scan_label));
                vec![TuiEffect::DispatchCore(CoreCommand::AuditPersistence {
                    hide_verified_os: self.persistence_hide_verified_os,
                })]
            }
            ToolsSubView::Secrets if self.secret_hygiene.is_none() => {
                self.start_busy(BusyOp::SecretHygiene, Some(scan_label));
                vec![TuiEffect::DispatchCore(CoreCommand::AuditSecretHygiene {
                    max_files: 500,
                })]
            }
            ToolsSubView::Privacy if self.privacy_permissions.is_none() => {
                self.start_busy(BusyOp::PrivacyPermissions, Some(scan_label));
                vec![TuiEffect::DispatchCore(
                    CoreCommand::AuditPrivacyPermissions,
                )]
            }
            ToolsSubView::Upgrades if self.universal_upgrade_plan.is_none() => {
                self.start_busy(
                    BusyOp::UniversalUpgradePlan,
                    Some(tr(self.language, "upgrade.preview_plan").to_string()),
                );
                vec![TuiEffect::DispatchCore(CoreCommand::PlanUniversalUpgrade {
                    policy_override: None,
                })]
            }
            _ => Vec::new(),
        }
    }

    fn effects_for_monitor_subview(&self) -> Vec<TuiEffect> {
        match self.monitor_subview {
            MonitorSubView::Overview => Vec::new(),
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
            _ => Vec::new(),
        }
    }

    fn add_focused_disk_node_to_basket(&mut self) {
        let target: Option<(PathBuf, u64, bool)> = match self.disk_subview {
            DiskSubView::Tree => {
                if self.disk_bar_mode {
                    let rows = self.disk_nested_bar_rows(12);
                    let idx = clamp_index(self.disk_selected, rows.len());
                    rows.get(idx)
                        .filter(|r| r.depth > 0)
                        .map(|r| (r.path.clone(), r.size_bytes, r.is_dir))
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
                            .map(|c| (c.path.clone(), c.size_bytes, c.is_dir))
                    }
                }
            }
            DiskSubView::LargeOld => {
                let files = self.filtered_large_files();
                let idx = clamp_index(self.disk_selected, files.len());
                files
                    .get(idx)
                    .map(|f| (f.path.clone(), f.size_bytes, false))
            }
            DiskSubView::Duplicates => None,
        };
        let Some((path, size_bytes, is_dir)) = target else {
            self.set_banner(StatusLevel::Info, tr(self.language, "cleaner.no_selection"));
            return;
        };
        let outcome = self.collector_basket.add(&path, size_bytes, is_dir);
        let msg = match outcome {
            BasketAddOutcome::Added => format!(
                "{}: {} ({} · {})",
                tr(self.language, "space_lens.basket_add"),
                path.display(),
                self.collector_basket.len(),
                format_bytes(self.collector_basket.total_bytes())
            ),
            BasketAddOutcome::AlreadyPresent => match self.language {
                Language::En => format!("Already in Collector Basket: {}", path.display()),
                Language::Vi => format!("Đã có trong Giỏ thu gom: {}", path.display()),
            },
            BasketAddOutcome::AlreadyCoveredByAncestor => match self.language {
                Language::En => format!("Parent directory already in basket: {}", path.display()),
                Language::Vi => format!("Thư mục cha đã có trong giỏ: {}", path.display()),
            },
            BasketAddOutcome::ReplacedChildren(n) => format!(
                "{}: {} (replaced {n} child entry/entries)",
                tr(self.language, "space_lens.basket_add"),
                path.display()
            ),
        };
        self.set_banner(StatusLevel::Info, msg);
    }

    fn request_clean_collector_basket(&mut self) {
        if self.collector_basket.is_empty() {
            self.set_banner(
                StatusLevel::Info,
                tr(self.language, "space_lens.basket_empty"),
            );
            return;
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
        let message = match self.language {
            Language::En => format!(
                "Move {} staged Collector Basket item(s) ({}) to Trash?\n{}{extra}",
                items.len(),
                format_bytes(total_bytes),
                preview.join("\n")
            ),
            Language::Vi => format!(
                "Chuyển {} mục trong Giỏ thu gom ({}) vào Thùng rác?\n{}{extra}",
                items.len(),
                format_bytes(total_bytes),
                preview.join("\n")
            ),
        };
        self.confirm_modal = Some(ConfirmModal {
            title: tr(self.language, "space_lens.basket_execute").to_string(),
            message,
            action: ConfirmAction::CleanCollectorBasket { items },
        });
    }

    fn request_apply_universal_upgrade(&mut self) -> Vec<TuiEffect> {
        let Some(plan) = &self.universal_upgrade_plan else {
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
        let message = match self.language {
            Language::En => format!(
                "Apply {} ready upgrade(s) ({} pinned, {} cooldown, {} manual skipped)?\n{}{extra}{snap_note}",
                plan.ready_count,
                plan.skipped_pinned_count,
                plan.skipped_cooldown_count,
                plan.manual_only_count,
                preview.join("\n")
            ),
            Language::Vi => format!(
                "Thực hiện {} bản nâng cấp sẵn sàng (bỏ qua {} đã ghim, {} chờ nguội, {} thủ công)?\n{}{extra}{snap_note}",
                plan.ready_count,
                plan.skipped_pinned_count,
                plan.skipped_cooldown_count,
                plan.manual_only_count,
                preview.join("\n")
            ),
        };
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
        let message = match self.language {
            Language::En => format!(
                "Run 4-phase ddrescue imager (Copy -> Trim -> Scrape -> Retry)?\nSource: {}\nImage: {}\nMapfile: {}",
                source_path.display(),
                image_path.display(),
                mapfile_path.display()
            ),
            Language::Vi => format!(
                "Chạy tạo ảnh đĩa 4 pha ddrescue (Sao chép -> Cắt tỉa -> Quét -> Thử lại)?\nNguồn: {}\nẢnh đĩa: {}\nMapfile: {}",
                source_path.display(),
                image_path.display(),
                mapfile_path.display()
            ),
        };
        self.confirm_modal = Some(ConfirmModal {
            title: tr(self.language, "recovery.ddrescue.title").to_string(),
            message,
            action: ConfirmAction::CreateDdrescueImage {
                source_path,
                image_path,
                mapfile_path,
                options: DdrescueOptions::default(),
            },
        });
        Vec::new()
    }

    fn request_search_lost_partitions(&mut self) -> Vec<TuiEffect> {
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
        let message = match self.language {
            Language::En => format!(
                "{}\n\nKeep: {}\nTargets: {} file(s) ({reclaim_str} reclaimable)",
                tr(self.language, "dedupe.reflink_desc"),
                keep.display(),
                targets.len()
            ),
            Language::Vi => format!(
                "{}\n\nGiữ gốc: {}\nMục tiêu: {} tệp (tiết kiệm {reclaim_str})",
                tr(self.language, "dedupe.reflink_desc"),
                keep.display(),
                targets.len()
            ),
        };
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
                        notes: Some(o.runtime.display_name().to_string()),
                    })
                    .collect();
                let total_bytes: u64 = items
                    .iter()
                    .fold(0u64, |acc, i| acc.saturating_add(i.size_bytes));
                let message = match self.language {
                    Language::En => format!(
                        "Move {} orphaned AI model blob(s) ({}) to Trash?",
                        items.len(),
                        format_bytes(total_bytes)
                    ),
                    Language::Vi => format!(
                        "Chuyển {} mảnh mô hình AI mồ côi ({}) vào Thùng rác?",
                        items.len(),
                        format_bytes(total_bytes)
                    ),
                };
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
                let message = match self.language {
                    Language::En => format!(
                        "Process {} coding agent storage item(s) ({})? (Trash / SQLite VACUUM)",
                        items.len(),
                        format_bytes(total_bytes)
                    ),
                    Language::Vi => format!(
                        "Xử lý {} mục lưu trữ Coding Agent ({})? (Thùng rác / VACUUM SQLite)",
                        items.len(),
                        format_bytes(total_bytes)
                    ),
                };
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
                if let Some(GitHygieneRow::Worktree(idx)) = focused
                    && let Some(wt) = report.worktrees.get(idx)
                    && (!wt.is_orphaned || !wt.is_prunable)
                {
                    self.set_banner(
                        StatusLevel::Warning,
                        tr(self.language, "git_hygiene.dirty_guard"),
                    );
                    return Vec::new();
                }
                let items = git_worktrees_to_clean_items(report);
                if items.is_empty() {
                    self.set_banner(StatusLevel::Info, tr(self.language, "git_hygiene.empty"));
                    return Vec::new();
                }
                let total_bytes: u64 = items
                    .iter()
                    .fold(0u64, |acc, i| acc.saturating_add(i.size_bytes));
                let message = match self.language {
                    Language::En => format!(
                        "Move {} orphaned Git worktree admin entry/entries ({}) to Trash?",
                        items.len(),
                        format_bytes(total_bytes)
                    ),
                    Language::Vi => format!(
                        "Chuyển {} mục Git worktree mồ côi ({}) vào Thùng rác?",
                        items.len(),
                        format_bytes(total_bytes)
                    ),
                };
                self.confirm_modal = Some(ConfirmModal {
                    title: tr(self.language, "git_hygiene.orphaned_worktrees").to_string(),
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
        let message = match self.language {
            Language::En => format!(
                "Move {} OS trace file(s) ({}) to Trash?",
                items.len(),
                format_bytes(total_bytes)
            ),
            Language::Vi => format!(
                "Chuyển {} tệp dấu vết HĐH ({}) vào Thùng rác?",
                items.len(),
                format_bytes(total_bytes)
            ),
        };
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
            let msg = match self.language {
                Language::En => {
                    "VirusTotal lookup is opt-in: set `virustotal_api_key` in config first."
                }
                Language::Vi => {
                    "Tra cứu VirusTotal là tùy chọn: hãy cấu hình `virustotal_api_key` trước."
                }
            };
            self.set_banner(StatusLevel::Warning, msg);
            return Vec::new();
        }
        let entries = self.filtered_persistence_entries();
        let sha256 = entries
            .get(clamp_index(self.persistence_selected, entries.len()))
            .and_then(|e| e.trust.sha256.clone());
        let Some(sha256) = sha256 else {
            let msg = match self.language {
                Language::En => "Selected persistence item has no local SHA-256 digest.",
                Language::Vi => "Mục khởi chạy đang chọn không có mã SHA-256 cục bộ.",
            };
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
            let msg = match self.language {
                Language::En => "No weak SSH key permission findings to fix.",
                Language::Vi => "Không có khóa SSH yếu quyền nào cần sửa.",
            };
            self.set_banner(StatusLevel::Info, msg);
            return;
        };
        let path = finding.path.clone();
        let message = match self.language {
            Language::En => format!(
                "Restrict SSH key permissions to 0600 on:\n{}",
                path.display()
            ),
            Language::Vi => format!("Giới hạn quyền khóa SSH về 0600 cho:\n{}", path.display()),
        };
        self.confirm_modal = Some(ConfirmModal {
            title: tr(self.language, "privacy.fix_ssh_perms").to_string(),
            message,
            action: ConfirmAction::FixSshKeyPermissions { path },
        });
    }

    fn request_scrub_file_metadata(&mut self) {
        let Some(report) = &self.last_metadata_report else {
            let msg = match self.language {
                Language::En => {
                    "Inspect a JPEG/PNG/WebP/PDF file first (press [M] in Disk -> Large/Old)."
                }
                Language::Vi => {
                    "Hãy kiểm tra tệp JPEG/PNG/WebP/PDF trước (nhấn [M] ở Ổ đĩa -> Lớn/Cũ)."
                }
            };
            self.set_banner(StatusLevel::Info, msg);
            return;
        };
        if !report.supported_for_scrub {
            let msg = match self.language {
                Language::En => "Selected file format is not supported for metadata scrubbing.",
                Language::Vi => "Định dạng tệp này không hỗ trợ xóa siêu dữ liệu.",
            };
            self.set_banner(StatusLevel::Warning, msg);
            return;
        }
        let path = report.path.clone();
        let message = match self.language {
            Language::En => format!(
                "Losslessly scrub {} of embedded metadata from:\n{}",
                format_bytes(report.removable_bytes),
                path.display()
            ),
            Language::Vi => format!(
                "Xóa không mất dữ liệu {} siêu dữ liệu nhúng khỏi:\n{}",
                format_bytes(report.removable_bytes),
                path.display()
            ),
        };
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
        let message = match self.language {
            Language::En => format!(
                "Delete saved install trace for '{app_name}' ({} added paths)?",
                rec.added_paths.len()
            ),
            Language::Vi => format!(
                "Xóa bản theo dõi cài đặt đã lưu của '{app_name}' ({} đường dẫn)?",
                rec.added_paths.len()
            ),
        };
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
        let message = match self.language {
            Language::En => format!(
                "Restore vault snapshot [{badge}] ({}) to:\n{}",
                format_bytes(entry.size_bytes),
                original_path.display()
            ),
            Language::Vi => format!(
                "Khôi phục bản sao Kho [{badge}] ({}) về:\n{}",
                format_bytes(entry.size_bytes),
                original_path.display()
            ),
        };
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
        let message = match self.language {
            Language::En => format!(
                "Prune expired Recovery Vault entries ({expired_count} expired of {} total)?",
                self.vault_entries.len()
            ),
            Language::Vi => format!(
                "Dọn các mục Kho khôi phục đã hết hạn ({expired_count} hết hạn / {} tổng)?",
                self.vault_entries.len()
            ),
        };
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
}
