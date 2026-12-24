use std::collections::BTreeSet;
use std::path::PathBuf;

use broomie_core::analyzer::{SecretFindingKind, UpgradeDecision};
use broomie_core::cleaners::{CleanItem, GitRepoOptimizePreset, GitRepoOptimizeRequest};
use broomie_core::platform::{ElevationCredential, ElevationPlan, OsKind, PrivilegeLevel};
use broomie_core::{
    CoreCommand, DeletionMode, OptimizationAction, OptimizationRecommendation, ScanProfile, UiMode,
    clean_item_from_hygiene_path,
};
use chrono::Utc;

use crate::action::Action;
use crate::components::widgets::format_bytes_for;
use crate::i18n::{tr, tr_args, tr_fmt, tr_plural_fmt};

use crate::app::state::{
    APPS_SUBVIEWS, AiModelListRow, AppSortBy, AppState, BusyOp, ConfirmAction, ConfirmModal,
    DevSubView, FocusPane, GitHygieneRow, OrphanConfidenceFilter, OrphanSortBy, PromptAction,
    PromptModal, StatusLevel, TabId, ToolsSubView, TuiEffect, UiModelLabelExt,
    UpgradeManagerFilter, clamp_index,
};

use super::ActionDispatch;
use super::{capture_focus_key, restore_focus_index, update_sort_field};

impl AppState {
    pub(super) fn apply_tools_action(&mut self, action: Action) -> ActionDispatch {
        let mut effects = Vec::new();
        match action {
            Action::CycleAppsSort => {
                self.apps_sort_by = match self.apps_sort_by {
                    AppSortBy::Name => AppSortBy::Size,
                    AppSortBy::Size => AppSortBy::InstallDate,
                    AppSortBy::InstallDate => AppSortBy::Source,
                    AppSortBy::Source => AppSortBy::Name,
                };
                self.set_tools_cursor(ToolsSubView::Apps, 0);
                self.mark_dirty_and_clamp_selections();
            }
            Action::ToggleAppsSortDir => {
                self.apps_sort_desc = !self.apps_sort_desc;
                self.set_tools_cursor(ToolsSubView::Apps, 0);
                self.mark_dirty_and_clamp_selections();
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
            Action::SetOrphanConfidenceFilter(conf) => {
                self.set_orphan_confidence_filter(conf);
            }
            Action::OpenUpgradesSubView => {
                self.active_tab = TabId::Apps;
                self.switch_tools_subview(ToolsSubView::Upgrades);
                self.last_apps_subview = ToolsSubView::Upgrades;
                self.focus_pane = FocusPane::Master;
                self.mark_active_tab_dirty_and_clamp();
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
                self.active_tab = TabId::Apps;
                self.switch_tools_subview(ToolsSubView::Upgrades);
                self.last_apps_subview = ToolsSubView::Upgrades;
                self.focus_pane = FocusPane::Master;
                self.mark_active_tab_dirty_and_clamp();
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
                self.active_tab = TabId::Apps;
                self.switch_tools_subview(ToolsSubView::Upgrades);
                self.last_apps_subview = ToolsSubView::Upgrades;
                self.mark_active_tab_dirty_and_clamp();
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
            Action::SelectToolsSubView(sub) => {
                if !sub.visible_in(self.ui_mode()) && !self.is_power_mode() {
                    let sub_label = sub.label(self.language);
                    effects.extend(self.apply_ui_mode_change(UiMode::Power, Some(sub_label)));
                }
                if APPS_SUBVIEWS.contains(&sub) {
                    self.active_tab = TabId::Apps;
                    self.last_apps_subview = sub;
                } else {
                    self.active_tab = TabId::Optimize;
                    self.last_optimize_subview = sub;
                }
                self.switch_tools_subview(sub);
                self.focus_pane = FocusPane::Master;
                self.inspector_scroll = 0;
                self.inspector_max_scroll = None;
                self.mark_active_tab_dirty_and_clamp();
                self.record_nav_breadcrumb();
                effects.extend(self.effects_for_tools_subview());
            }
            Action::CopyOptimizationCmd => {
                effects.extend(self.copy_selected_optimization());
            }
            Action::DryRunSelectedOptimization => {
                effects.extend(self.dry_run_selected_optimization());
            }
            Action::ToggleAutoStart => {
                return ActionDispatch::HandledSkipUpdateFlush(self.toggle_auto_start());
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
            Action::ScanAiModels => {
                self.active_tab = TabId::DevCaches;
                self.dev_subview = DevSubView::AiModels;
                self.mark_active_tab_dirty_and_clamp();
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
                self.mark_active_tab_dirty_and_clamp();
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
                self.mark_active_tab_dirty_and_clamp();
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
                self.mark_active_tab_dirty_and_clamp();
                if self.guard_scan_not_active(BusyOp::DevInfra, Some("scan.dev_infra")) {
                    self.start_busy(
                        BusyOp::DevInfra,
                        Some(tr(self.language, "status.scanning").to_string()),
                    );
                    effects.push(TuiEffect::DispatchCore(CoreCommand::ScanDevInfra));
                }
                if self.nix_gc_roots.is_none()
                    && self.guard_scan_not_active(BusyOp::NixGcRoots, Some("scan.nix_gcroots"))
                {
                    self.start_busy(
                        BusyOp::NixGcRoots,
                        Some(tr(self.language, "tui_m.nix.title").to_string()),
                    );
                    effects.push(TuiEffect::DispatchCore(CoreCommand::InspectNixGcRoots));
                }
            }
            Action::InspectNixGcRoots => {
                self.active_tab = TabId::DevCaches;
                self.dev_subview = DevSubView::DevInfra;
                self.mark_active_tab_dirty_and_clamp();
                if self.guard_scan_not_active(BusyOp::NixGcRoots, Some("scan.nix_gcroots")) {
                    self.start_busy(
                        BusyOp::NixGcRoots,
                        Some(tr(self.language, "tui_m.nix.title").to_string()),
                    );
                    effects.push(TuiEffect::DispatchCore(CoreCommand::InspectNixGcRoots));
                }
            }
            Action::AuditPersistence => {
                self.active_tab = TabId::Apps;
                self.switch_tools_subview(ToolsSubView::Persistence);
                self.last_apps_subview = ToolsSubView::Persistence;
                self.mark_active_tab_dirty_and_clamp();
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
            Action::AuditSecretHygiene => {
                self.active_tab = TabId::Optimize;
                self.switch_tools_subview(ToolsSubView::Secrets);
                self.last_optimize_subview = ToolsSubView::Secrets;
                self.mark_active_tab_dirty_and_clamp();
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
            Action::CaptureInstallBaseline => {
                self.active_tab = TabId::Apps;
                self.switch_tools_subview(ToolsSubView::Apps);
                self.last_apps_subview = ToolsSubView::Apps;
                self.mark_active_tab_dirty_and_clamp();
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
                self.active_tab = TabId::Apps;
                self.switch_tools_subview(ToolsSubView::Apps);
                self.last_apps_subview = ToolsSubView::Apps;
                self.mark_active_tab_dirty_and_clamp();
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
                self.active_tab = TabId::Apps;
                self.switch_tools_subview(ToolsSubView::Apps);
                self.last_apps_subview = ToolsSubView::Apps;
                self.focus_pane = FocusPane::Inspector;
                self.mark_active_tab_dirty_and_clamp();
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
                self.switch_to_disk_tree_for_analysis();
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
                let allow_shred = self.is_power_mode()
                    && !(self.active_tab == TabId::DevCaches
                        && self.dev_subview == DevSubView::Docker);
                let skip_trash = self.active_tab == TabId::DevCaches
                    && self.dev_subview != DevSubView::GitHygiene;
                let target_mode = self.active_deletion_mode_mut();
                *target_mode = match *target_mode {
                    DeletionMode::DryRun => {
                        if skip_trash {
                            DeletionMode::Permanent
                        } else {
                            DeletionMode::Trash
                        }
                    }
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
                let msg = tr_fmt(self.language, "tui.action.deletion_mode", &[("lbl", lbl)]);
                self.set_banner(StatusLevel::Info, msg);
            }
            Action::DryRunCleanupPlan => {
                if let Some(plan) = &self.last_cleanup_plan {
                    let summary_note = match broomie_core::verify_cleanup_plan(plan, None) {
                        Ok(()) => tr_plural_fmt(
                            self.language,
                            "tui_p.plan_verified_simulating",
                            plan.items.len(),
                            &[("sha", &plan.plan_sha256)],
                        ),
                        Err(err) => tr_fmt(
                            self.language,
                            "tui_m.plan_verification_warning",
                            &[("err", &err.to_string())],
                        ),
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
                        tr(self.language, "tui.action.press_p_first_to_generate"),
                    );
                }
            }
            Action::ExportCleanReportMarkdown => {
                let default_path = std::env::temp_dir().join(format!(
                    "broomie-clean-report-{}.md",
                    Utc::now().format("%Y%m%d-%H%M%S")
                ));
                let (title, hint) = (
                    tr(self.language, "tui.action.export_markdown_clean_report"),
                    tr(self.language, "tui.action.output_file_path_for_markdown"),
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
                        tr(self.language, "tui.action.press_p_first_to_generate"),
                    );
                } else {
                    let default_path = self.paths.data_dir.join("cleanup-plan.json");
                    let (title, hint) = (
                        tr(self.language, "tui.action.export_cleanup_plan_json"),
                        tr(self.language, "tui.action.save_signed_cleanupplan_json_to"),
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
                    tr(self.language, "tui.action.verify_load_cleanup_plan_json"),
                    tr(self.language, "tui.action.enter_cleanupplan_json_file_path"),
                );
                self.prompt_modal = Some(PromptModal::new(
                    title,
                    hint,
                    default_path.display().to_string(),
                    false,
                    PromptAction::VerifyCleanupPlanPath,
                ));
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
                    let msg = tr(
                        self.language,
                        "tui.action.protected_system_app_full_uninstall",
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
                        let subject = tr_plural_fmt(
                            self.language,
                            "tui_p.subj_traced_items_by",
                            items.len(),
                            &[("app", &trace.app_name)],
                        );
                        let msg = self.format_deletion_confirm_message(
                            &subject,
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
                    tr(
                        self.language,
                        "tui.action.capture_pre_install_baseline_snapsho",
                    ),
                    tr(
                        self.language,
                        "tui.action.enter_label_for_baseline_snapshot",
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
                        tr(self.language, "tui.action.diff_against_install_baseline"),
                        tr(self.language, "tui.action.enter_installed_app_name_for"),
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
                    tr(self.language, "tui.action.universal_upgrade_mode_dry_run")
                } else {
                    tr(self.language, "tui.action.universal_upgrade_mode_live")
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
                self.set_tools_cursor(ToolsSubView::Upgrades, 0);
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
                        let msg =
                            tr_fmt(self.language, "tui_m.unpinned_pkg", &[("scoped", &scoped)]);
                        self.set_banner(StatusLevel::Info, msg);
                    } else {
                        self.config.pinned_packages.push(scoped.clone());
                        let msg = tr_fmt(self.language, "tui_m.pinned_pkg", &[("scoped", &scoped)]);
                        self.set_banner(StatusLevel::Success, msg);
                    }
                    self.config_dirty = true;
                    effects.push(TuiEffect::DispatchCore(CoreCommand::SaveConfig(Box::new(
                        self.config.clone(),
                    ))));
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
                    tr(
                        self.language,
                        "tui.action.diff_machine_bundle_against_baseline",
                    ),
                    tr(self.language, "tui.action.enter_path_to_baseline_machine"),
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
                    let msg = tr_fmt(
                        self.language,
                        "tui_m.hygiene_profile_banner",
                        &[("name", &name)],
                    );
                    self.set_banner(StatusLevel::Info, msg);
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
                    let cadence_lbl = match next_hours {
                        24 => tr(self.language, "hygiene.cadence_daily").to_string(),
                        72 => tr(self.language, "hygiene.cadence_every_3d").to_string(),
                        168 => tr(self.language, "hygiene.cadence_weekly").to_string(),
                        _ => tr_fmt(
                            self.language,
                            "tui_m.hygiene_cadence_hours",
                            &[("hours", &next_hours.to_string())],
                        ),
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
                        run_hour: prof.run_hour,
                        run_weekday: prof.run_weekday,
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
            Action::CycleHygieneCategory { dir } => {
                let len = broomie_core::HYGIENE_SCHEDULE_CATEGORIES.len();
                let idx = clamp_index(self.hygiene_category_selected, len);
                let next = if dir < 0 {
                    (idx + len - 1) % len
                } else {
                    (idx + 1) % len
                };
                self.hygiene_category_selected = next;
                self.set_banner(
                    StatusLevel::Info,
                    tr(
                        self.language,
                        "tui.tools.auto_hygiene_profiles_scheduled_time",
                    ),
                );
            }
            Action::ToggleHygieneCategory => {
                let profiles = self.hygiene_profiles_list();
                if let Some(prof) = profiles
                    .get(clamp_index(self.hygiene_profile_selected, profiles.len()))
                    .cloned()
                {
                    effects.extend(self.toggle_hygiene_profile_category(&prof));
                }
            }
            Action::SchedulesTogglePane => {
                self.schedules_focus_right = !self.schedules_focus_right;
                if self.schedules_focus_right {
                    let profiles = self.hygiene_profiles_list();
                    if let Some(prof) =
                        profiles.get(clamp_index(self.hygiene_profile_selected, profiles.len()))
                    {
                        let rlen = crate::views::schedules::schedules_right_rows(prof).len();
                        self.schedules_right_row = clamp_index(self.schedules_right_row, rlen);
                    }
                }
            }
            Action::SchedulesActivateRow => {
                effects.extend(self.activate_schedules_row());
            }
            Action::SchedulesStepValue { dir } => {
                effects.extend(self.step_schedules_row(dir));
            }
            Action::ToggleDevCacheSweepSchedule => {
                self.active_tab = TabId::Schedules;
                self.mark_active_tab_dirty_and_clamp();
                if let Some(prof) = self.select_dev_cache_sweep_profile(&mut effects) {
                    effects.extend(self.toggle_hygiene_profile_timer(&prof));
                }
            }
            Action::RunDevCacheSweep { dry_run } => {
                self.active_tab = TabId::Schedules;
                self.mark_active_tab_dirty_and_clamp();
                if let Some(prof) = self.select_dev_cache_sweep_profile(&mut effects) {
                    effects.extend(self.prompt_run_hygiene_profile(&prof, dry_run));
                }
            }
            Action::ToggleTouchId { dry_run } => {
                if !matches!(self.profile.os, OsKind::MacOs { .. }) {
                    self.set_banner(
                        StatusLevel::Info,
                        tr(self.language, "tui.action.touch_id_sudo_configuration_is"),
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
                        let msg = if next_enabled {
                            tr(self.language, "tui_m.confirm_enable_touchid_pam")
                        } else {
                            tr(self.language, "tui_m.confirm_disable_touchid_pam")
                        };
                        effects.extend(self.open_confirm_modal(
                            tr(self.language, "tui_m.touchid_sudo_title").to_string(),
                            msg.to_string(),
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
                        tr(self.language, "tui.action.universal_app_slimmer_is_macos"),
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
                        tr(self.language, "tui.action.universal_app_slimmer_is_macos"),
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
                            tr(self.language, "tui_m.press_z_scan_universal"),
                        );
                    } else {
                        let msg = tr_plural_fmt(
                            self.language,
                            "tui_p.confirm_strip_universal_x86",
                            paths.len(),
                            &[],
                        );
                        effects.extend(self.open_confirm_modal(
                            tr(self.language, "tui_m.universal_slimmer_title").to_string(),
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
                    tr(self.language, "tui_m.scan_universal_title"),
                    tr(self.language, "tui_m.scan_universal_hint"),
                    default_root.display().to_string(),
                    false,
                    PromptAction::SlimUniversalAppsRoot,
                ));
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
            Action::AuditSecretHygieneAdvanced => {
                self.active_tab = TabId::Optimize;
                self.switch_tools_subview(ToolsSubView::Secrets);
                self.last_optimize_subview = ToolsSubView::Secrets;
                self.mark_active_tab_dirty_and_clamp();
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
            other => return ActionDispatch::Unhandled(other),
        }
        ActionDispatch::Handled(effects)
    }

    pub(super) fn toggle_selected_startup(&mut self) -> Vec<TuiEffect> {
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

    pub(super) fn format_optimization_command_preview(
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

    pub(super) fn optimization_clipboard_text(&self, rec: &OptimizationRecommendation) -> String {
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

    pub(super) fn dry_run_selected_optimization(&mut self) -> Vec<TuiEffect> {
        let Some(rec) = self.selected_optimization().cloned() else {
            self.set_banner(StatusLevel::Info, tr(self.language, "opt.no_selection"));
            return Vec::new();
        };
        match &rec.action {
            OptimizationAction::Command { .. } => {
                let label = tr_fmt(
                    self.language,
                    "tui_m.dry_run_opt_label",
                    &[("title", &rec.title)],
                );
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

    pub(super) fn request_apply_selected_optimization(&mut self) -> Vec<TuiEffect> {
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
                } else if matches!(
                    rec.id.as_str(),
                    "opt.system.apt_cache_clean"
                        | "opt.system.dnf_cache_clean"
                        | "opt.system.flatpak_unused_cleanup"
                ) {
                    format!("\n\n{}", tr(self.language, "opt.linux_pkg_cache.explain"))
                } else if rec.id == "win.delivery_optimization_cache" {
                    format!(
                        "\n\n{}",
                        tr(self.language, "opt.win_delivery_optimization.explain")
                    )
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

    pub(super) fn copy_selected_optimization(&mut self) -> Vec<TuiEffect> {
        let Some(rec) = self.selected_optimization().cloned() else {
            self.set_banner(StatusLevel::Info, tr(self.language, "opt.no_selection"));
            return Vec::new();
        };
        let text = self.optimization_clipboard_text(&rec);
        vec![TuiEffect::CopyClipboard(text)]
    }

    pub(super) fn effects_for_tools_subview(&mut self) -> Vec<TuiEffect> {
        let scan_label = tr(self.language, "status.scanning").to_string();
        let mut eff = match self.tools_subview {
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
            ToolsSubView::Permissions => {
                vec![TuiEffect::DispatchCore(CoreCommand::ProbeSystemPermissions)]
            }
            _ => Vec::new(),
        };
        self.maybe_append_lazy_trash_scan(&mut eff);
        eff
    }

    pub(super) fn request_apply_universal_upgrade(&mut self) -> Vec<TuiEffect> {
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
        let head = tr_plural_fmt(
            self.language,
            "tui_p.apply_ready_upgrades_head",
            plan.ready_count,
            &[],
        );
        let preview_joined = preview.join("\n");
        let message = tr_fmt(
            self.language,
            "tui_m.apply_ready_upgrades_body",
            &[
                ("head", &head),
                ("pinned", &plan.skipped_pinned_count.to_string()),
                ("cooldown", &plan.skipped_cooldown_count.to_string()),
                ("manual", &plan.manual_only_count.to_string()),
                ("preview", &preview_joined),
                ("extra", &extra),
                ("snap_note", &snap_note),
            ],
        );
        self.confirm_modal = Some(ConfirmModal {
            title: tr(self.language, "upgrade.apply_ready").to_string(),
            message,
            action: ConfirmAction::ApplyUniversalUpgrade,
        });
        Vec::new()
    }

    pub(super) fn request_dedupe_ai_models_reflink(&mut self) -> Vec<TuiEffect> {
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
        let reclaim_str = format_bytes_for(self.language, cluster.reclaimable_bytes);
        let message = tr_plural_fmt(
            self.language,
            "tui_p.dedupe_reflink_reclaimable",
            targets.len(),
            &[
                ("desc", tr(self.language, "dedupe.reflink_desc")),
                ("keep", &keep.display().to_string()),
                ("size", &reclaim_str),
            ],
        );
        self.confirm_modal = Some(ConfirmModal {
            title: tr(self.language, "ai_models.dedupe_reflink").to_string(),
            message,
            action: ConfirmAction::DedupeAiModelsReflink { keep, targets },
        });
        Vec::new()
    }

    pub(super) fn request_clean_orphaned_app_data(&mut self) -> Vec<TuiEffect> {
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
        let subject = tr_plural_fmt(
            self.language,
            "tui_p.subj_orphaned_app_data",
            items.len(),
            &[],
        );
        let msg = self.format_deletion_confirm_message(&subject, total_bytes, 0, None);
        self.confirm_modal = Some(ConfirmModal {
            title: tr(self.language, "modal.confirm_title").to_string(),
            message: msg,
            action: ConfirmAction::CleanOrphanedAppData { items },
        });
        Vec::new()
    }

    pub(super) fn request_fix_ssh_key_permissions(&mut self) {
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
            let msg = tr(self.language, "tui.action.no_weak_ssh_key_permission");
            self.set_banner(StatusLevel::Info, msg);
            return;
        };
        let path = finding.path.clone();
        let message = tr_args(
            self.language,
            "tui.action.restrict_ssh_key_permissions_to",
            &[&path.display().to_string()],
        );
        self.confirm_modal = Some(ConfirmModal {
            title: tr(self.language, "privacy.fix_ssh_perms").to_string(),
            message,
            action: ConfirmAction::FixSshKeyPermissions { path },
        });
    }

    pub(super) fn request_delete_install_trace(&mut self) {
        if self.install_traces.is_empty() {
            self.set_banner(StatusLevel::Info, tr(self.language, "install_trace.empty"));
            return;
        }
        let idx = clamp_index(self.install_trace_selected, self.install_traces.len());
        let rec = &self.install_traces[idx];
        let id = rec.id.clone();
        let app_name = rec.app_name.clone();
        let message = tr_plural_fmt(
            self.language,
            "tui_p.delete_saved_install_trace",
            rec.added_paths.len(),
            &[("app", &app_name)],
        );
        self.confirm_modal = Some(ConfirmModal {
            title: tr(self.language, "install_trace.saved_traces").to_string(),
            message,
            action: ConfirmAction::DeleteInstallTrace { id, app_name },
        });
    }

    pub(super) fn apply_orphan_sort(&mut self, target: Option<OrphanSortBy>, toggle_dir: bool) {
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

    pub(super) fn set_orphan_confidence_filter(&mut self, conf: OrphanConfidenceFilter) {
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
}
