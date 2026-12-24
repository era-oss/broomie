use std::collections::BTreeSet;

use broomie_core::analyzer::{DedupeAction, DiskSizeBasis};
use broomie_core::cleaners::CleanItem;
use broomie_core::monitor::ReapAction;
use broomie_core::platform::{
    ElevationCredential, ElevationPassword, ElevationPlan, PrivilegeLevel,
};
use broomie_core::process_quit::{BlockingProcessKind, QuitProcessTarget};
use broomie_core::recovery::ConflictPolicy;
use broomie_core::{
    CoreCommand, DEFAULT_UPDATE_REPO, DeletionMode, OptimizationAction, UiMode, UpdatePackage,
    build_slim_execution_plan, build_touchid_elevation_plan, render_sudo_local_with_tid,
};
use zeroize::Zeroize;

use crate::action::Action;
use crate::i18n::{tr, tr_fmt, tr_plural_fmt};

use crate::app::state::{
    AgentsSubView, AppState, BusyOp, ConfirmAction, ConfirmModal, DevSubView, ElevationModal,
    ElevationTarget, FocusPane, MonitorSubView, RecoverySubView, SpaceLensViewMode, StatusLevel,
    TabId, ToolsSubView, TuiBottomJobSource, TuiEffect,
};

use super::ActionDispatch;
use super::command_requires_power_mode;

impl AppState {
    pub(super) fn apply_modal_action(&mut self, action: Action) -> ActionDispatch {
        let mut effects = Vec::new();
        match action {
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
                        self.docker_volume_confirm = None;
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
                } else if self.show_first_run_hint {
                    self.dismiss_first_run_hint();
                }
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
                } else if self
                    .confirm_modal
                    .as_ref()
                    .is_some_and(|m| m.action == ConfirmAction::RecoveryEmptyTrash)
                    && (self.empty_trash_confirm.scanning
                        || (!self.empty_trash_confirm.dry_run
                            && !self.empty_trash_confirm.acknowledged))
                {
                    let msg_key = if self.empty_trash_confirm.scanning {
                        "recovery.trash.scanning_preflight"
                    } else {
                        "tui.modal.empty_trash_ack_required"
                    };
                    self.set_banner(StatusLevel::Warning, tr(self.language, msg_key));
                } else if let Some(msg) = self.docker_volume_confirm.as_ref().and_then(|v| {
                    if !v.acknowledged {
                        Some(tr(self.language, "docker.tui_volume_ack_checkbox").to_string())
                    } else if v.remaining_secs() > 0 {
                        Some(tr_fmt(
                            self.language,
                            "docker.tui_countdown_wait",
                            &[("secs", &v.remaining_secs().to_string())],
                        ))
                    } else {
                        None
                    }
                }) {
                    self.set_banner(StatusLevel::Warning, msg);
                } else if let Some(modal) = self.confirm_modal.take() {
                    self.docker_volume_confirm = None;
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
                                credential: ElevationCredential::NativePrompt,
                                allow_permanent_for_elevated: false,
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
                                        effects.push(TuiEffect::PrepareAndApplyNormalUpdate {
                                            repo: DEFAULT_UPDATE_REPO.to_string(),
                                            target_package: UpdatePackage::Cli,
                                        });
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
                            effects.push(TuiEffect::PrepareAndApplyNormalUpdate {
                                repo: DEFAULT_UPDATE_REPO.to_string(),
                                target_package: UpdatePackage::Cli,
                            });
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
                                let dry_run = self.empty_trash_confirm.dry_run;
                                let label =
                                    tr(self.language, "recovery.trash.emptying_in_progress")
                                        .to_string();
                                self.start_busy(BusyOp::RecoveryEmptyTrash, Some(label));
                                let cmd = CoreCommand::EmptyTrash { dry_run };
                                if !dry_run {
                                    self.pending_locksmith_command = Some(cmd.clone());
                                }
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
                                mode: self.effective_dev_cache_deletion_mode(),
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
                                scheduled: false,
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
                                    let modal = ElevationModal::for_touchid_for(
                                        enabled,
                                        plan,
                                        pwd_ok,
                                        self.language,
                                    );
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
                                    description: tr_plural_fmt(
                                        self.language,
                                        "tui_p.slim_universal_app_bundles",
                                        paths.len(),
                                        &[],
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
                                let modal = ElevationModal::for_slim_for(
                                    paths,
                                    elev,
                                    pwd_ok,
                                    self.language,
                                );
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
                        ConfirmAction::QuitMonitorProcess {
                            pid,
                            name: _,
                            force,
                        } => {
                            self.start_busy(
                                BusyOp::QuitProcess,
                                Some(
                                    tr(
                                        self.language,
                                        if force {
                                            "monitor.force_kill_btn"
                                        } else {
                                            "monitor.quit_btn"
                                        },
                                    )
                                    .to_string(),
                                ),
                            );
                            effects.push(TuiEffect::DispatchCore(CoreCommand::QuitProcess {
                                pid,
                                force,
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
                    && self.active_tab == TabId::Optimize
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
                effects.push(TuiEffect::DispatchCore(CoreCommand::SaveConfig(Box::new(
                    self.config.clone(),
                ))));
            }
            Action::OpenUpdateNotesFromModal => {
                self.remind_later_update_popup();
                self.active_tab = TabId::Update;
                self.focus_pane = FocusPane::Master;
                self.inspector_scroll = 0;
                self.inspector_max_scroll = None;
                self.clamp_selections();
                effects.extend(self.effects_for_tab_entry());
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
            other => return ActionDispatch::Unhandled(other),
        }
        ActionDispatch::Handled(effects)
    }

    pub(in crate::app) fn build_update_confirm_modal(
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

    pub(in crate::app) fn open_force_update_confirm_from_error(&mut self, error_msg: &str) {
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

    pub(super) fn start_force_apply_update(&mut self) -> Vec<TuiEffect> {
        let label = tr(self.language, "update.force_applying").to_string();
        self.clear_non_update_busy();
        self.start_busy(BusyOp::UpdateApply, Some(label));
        vec![TuiEffect::PrepareAndApplyForceUpdate {
            repo: DEFAULT_UPDATE_REPO.to_string(),
            target_package: UpdatePackage::Cli,
        }]
    }

    pub(super) fn request_apply_update(&mut self) -> Vec<TuiEffect> {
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

    pub(super) fn request_force_update(&mut self) -> Vec<TuiEffect> {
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

    pub(in crate::app) fn trigger_clear_session_elevation_password(&mut self) {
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

    pub(in crate::app) fn handle_elevation_submit_error(&mut self, msg: &str) {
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

    pub(super) fn apply_ui_mode_change(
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
                bounced.push(tr(self.language, "tui_m.bounce_dev"));
            }
            if !self.recovery_subview.visible_in(mode) {
                self.recovery_subview = RecoverySubView::TrashUndo;
                bounced.push(tr(self.language, "tui_m.bounce_recovery"));
            }
            if !self.monitor_subview.visible_in(mode) {
                self.monitor_subview = MonitorSubView::Overview;
                bounced.push(tr(self.language, "tui_m.bounce_monitor"));
            }
            if !self.agents_subview.visible_in(mode) {
                self.agents_subview = AgentsSubView::Agents;
                bounced.push(tr(self.language, "tui_m.bounce_agents"));
            }
            if !self.disk_view_mode.visible_in(mode) {
                self.disk_view_mode = SpaceLensViewMode::Tree;
                bounced.push(tr(self.language, "tui_m.bounce_space_lens"));
            }
            if self.disk_size_basis != DiskSizeBasis::Allocated {
                self.disk_size_basis = DiskSizeBasis::Allocated;
            }
            self.disk_include_readonly_mounts = false;
            if !self.tools_subview.visible_in(mode) {
                if self.active_tab == TabId::Apps {
                    self.tools_subview = ToolsSubView::Apps;
                    self.last_apps_subview = ToolsSubView::Apps;
                } else {
                    self.tools_subview = ToolsSubView::Optimize;
                    self.last_optimize_subview = ToolsSubView::Optimize;
                }
                bounced.push(tr(self.language, "tui_m.bounce_tools"));
            }
            if self.cleaner_deletion_mode == DeletionMode::Shred {
                self.cleaner_deletion_mode = DeletionMode::Trash;
                bounced.push(tr(self.language, "tui_m.mode_shred_short_plain"));
            }
            if matches!(
                self.dev_deletion_mode,
                DeletionMode::Shred | DeletionMode::Trash
            ) {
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

        let mut effects = vec![TuiEffect::DispatchCore(CoreCommand::SaveConfig(Box::new(
            self.config.clone(),
        )))];
        if mode.is_power() && self.active_tab == TabId::Settings {
            effects.push(TuiEffect::DispatchCore(CoreCommand::ListDatasetStatuses));
        }
        effects
    }
}
