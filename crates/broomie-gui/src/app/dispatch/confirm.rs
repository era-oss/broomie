use std::path::Path;

use broomie_core::cleaners::{CleanItem, CleanMethod, CleanerCategory, RiskLevel};
use broomie_core::monitor::{ForensicsRemediationAction, ReapAction};
use broomie_core::platform::{ElevationCredential, PrivilegeLevel};
use broomie_core::{CoreCommand, DeletionMode, UpdateProgress, UpdateStage};
use broomie_i18n::{tr, tr_fmt, tr_plural_fmt};
use rune::Tx;

use crate::app::tasks::TaskSlot;
use crate::app::tray_poll::{RuneAppState, is_daemon_ipc_disconnect_error, schedule_toast_prune};
use crate::state::{
    DevCachesSubView, ElevationTarget, GuiAction, GuiConfirmAction, GuiConfirmModal,
    GuiElevationPrompt, GuiSection, GuiState, GuiToastLevel,
    build_apply_update_confirm_modal_with_asset, build_clean_items_confirm_modal,
    format_deletion_mode_localized,
};

use super::*;

pub(in crate::app) fn confirm_modal_for_clean(
    gui: &GuiState,
    items: Vec<CleanItem>,
    mode: DeletionMode,
    action: GuiConfirmAction,
) -> GuiConfirmModal {
    build_clean_items_confirm_modal(
        gui.active_lang(),
        items,
        mode,
        action,
        gui.profile.privilege,
    )
}

pub(crate) fn proceed_confirmed_action_after_blocker_check(
    s: &mut RuneAppState,
    action: GuiConfirmAction,
    allow_nested_project_markers: bool,
) {
    if GuiState::is_irreversible_confirm_action(&action) {
        let label = match &action {
            GuiConfirmAction::EmptyTrash => {
                tr(s.gui.active_lang(), "recovery.empty_trash").to_string()
            }
            _ => tr(s.gui.active_lang(), "gui.cleaner.run_clean").to_string(),
        };
        if !s.gui.stage_irreversible_countdown(
            label,
            action,
            allow_nested_project_markers,
            now_ms_epoch(),
        ) {
            let lang = s.gui.active_lang();
            let msg = tr(lang, "countdown.already_active").to_string();
            s.gui.push_toast(
                GuiToastLevel::Warn,
                tr(lang, "gui.cleaner.run_clean"),
                msg,
                None,
            );
        }
        return;
    }
    if let Some(prompt) = s.gui.build_elevation_prompt_for_confirm(&action) {
        if matches!(prompt.target, ElevationTarget::UninstallApp { .. }) {
            s.gui.uninstall_review = None;
        }
        dispatch_or_resolve_elevated_prompt(s, prompt);
    } else {
        execute_confirmed_action_with_basket_flag(s, action, allow_nested_project_markers);
    }
}

pub(in crate::app) fn execute_confirmed_action(s: &mut RuneAppState, action: GuiConfirmAction) {
    execute_confirmed_action_with_basket_flag(s, action, false);
}

pub(in crate::app) fn execute_confirmed_action_with_basket_flag(
    s: &mut RuneAppState,
    action: GuiConfirmAction,
    allow_nested_project_markers: bool,
) {
    let lang = s.gui.active_lang();
    match action {
        GuiConfirmAction::CleanItems {
            section,
            items,
            mode,
        } => {
            if mode != DeletionMode::DryRun {
                s.gui.last_health_score_before_clean = s.gui.health_score().map(|h| h.score);
            }
            s.gui.record_pending_dev_clean_batch(section, None, &items);
            let cmd = CoreCommand::CleanItems {
                items,
                mode,
                allow_active: false,
            };
            s.gui.pending_lock_retry_command =
                (mode != DeletionMode::DryRun).then(|| Box::new(cmd.clone()));
            s.gui.pending_lock_retry_in_flight = false;
            s.spawn_command(TaskSlot::Mutation, cmd);
            s.gui.busy = true;
            s.gui.status_message = tr(lang, "gui.cleaner.cleaning_in_progress").to_string();
        }
        GuiConfirmAction::CleanGitWorktrees { items, mode, .. } => {
            if mode != DeletionMode::DryRun {
                s.gui.last_health_score_before_clean = s.gui.health_score().map(|h| h.score);
            }
            s.gui.record_pending_dev_clean_batch(
                GuiSection::DevCaches,
                Some(DevCachesSubView::GitHygiene),
                &items,
            );
            let cmd = CoreCommand::CleanItems {
                items,
                mode,
                allow_active: false,
            };
            s.gui.pending_lock_retry_command =
                (mode != DeletionMode::DryRun).then(|| Box::new(cmd.clone()));
            s.gui.pending_lock_retry_in_flight = false;
            s.spawn_command(TaskSlot::Mutation, cmd);
            s.gui.busy = true;
            s.gui.status_message = tr(lang, "gui.cleaner.cleaning_in_progress").to_string();
        }
        GuiConfirmAction::OptimizeGitRepos {
            targets, dry_run, ..
        } => {
            s.spawn_command(
                TaskSlot::Mutation,
                CoreCommand::OptimizeGitRepos { targets, dry_run },
            );
            s.gui.busy = true;
            s.gui.status_message = tr(lang, "git_hygiene.repo.confirm_title").to_string();
        }
        GuiConfirmAction::CleanMediaDuplicates { items, mode }
        | GuiConfirmAction::CleanExactDuplicates { items, mode }
        | GuiConfirmAction::CleanHygiene { items, mode }
        | GuiConfirmAction::CleanBrokenFiles { items, mode }
        | GuiConfirmAction::CleanOrphans { items, mode }
        | GuiConfirmAction::CleanExternalVolume { items, mode } => {
            if mode != DeletionMode::DryRun {
                s.gui.last_health_score_before_clean = s.gui.health_score().map(|h| h.score);
            }
            let cmd = CoreCommand::CleanItems {
                items,
                mode,
                allow_active: false,
            };
            s.gui.pending_lock_retry_command =
                (mode != DeletionMode::DryRun).then(|| Box::new(cmd.clone()));
            s.gui.pending_lock_retry_in_flight = false;
            s.spawn_command(TaskSlot::Mutation, cmd);
            s.gui.busy = true;
            s.gui.status_message = tr(lang, "gui.cleaner.cleaning_in_progress").to_string();
        }
        GuiConfirmAction::SmartCareApply { items, dry_run } => {
            if !dry_run {
                s.gui.last_health_score_before_clean = s.gui.health_score().map(|h| h.score);
            }
            s.spawn_command(
                TaskSlot::Mutation,
                CoreCommand::ApplySmartCareSafe { items, dry_run },
            );
            s.gui.smart_care_applying = true;
            s.gui.busy = true;
            s.gui.status_message = tr(
                lang,
                if dry_run {
                    "gui.dash.smart_care_previewing"
                } else {
                    "gui.dash.smart_care_applying"
                },
            )
            .to_string();
        }
        GuiConfirmAction::ReapAgents { action, dry_run } => {
            s.spawn_command(
                TaskSlot::Mutation,
                CoreCommand::ReapAgents { action, dry_run },
            );
        }
        GuiConfirmAction::QuitMonitorProcess {
            pid,
            name: _,
            force,
        } => {
            s.gui.busy = true;
            s.spawn_command(TaskSlot::Mutation, CoreCommand::QuitProcess { pid, force });
        }
        GuiConfirmAction::UninstallApp {
            app_identifier,
            remnants_only,
            mode,
            keep_data,
        } => {
            let selected_remnant_paths = s.gui.uninstall_review.take().map(|r| r.selected_paths());
            let reset_mode = matches!(mode, DeletionMode::Permanent | DeletionMode::Shred);
            s.spawn_command(
                TaskSlot::Mutation,
                CoreCommand::UninstallApp {
                    app_identifier,
                    remnants_only,
                    mode,
                    keep_data,
                    selected_remnant_paths,
                    credential: ElevationCredential::NativePrompt,
                    allow_permanent_for_elevated: false,
                },
            );
            if reset_mode {
                s.gui.deletion_mode = DeletionMode::Trash;
            }
        }
        GuiConfirmAction::ApplyOptimization {
            recommendation,
            dry_run,
        } => {
            s.spawn_command(
                TaskSlot::Mutation,
                CoreCommand::ApplyOptimization {
                    recommendation,
                    dry_run,
                    credential: ElevationCredential::NativePrompt,
                },
            );
        }
        GuiConfirmAction::RunHygieneProfile {
            profile_name,
            dry_run,
        } => {
            s.spawn_command(
                TaskSlot::Hygiene,
                CoreCommand::RunHygieneProfile {
                    profile_name,
                    dry_run,
                    scheduled: false,
                },
            );
        }
        GuiConfirmAction::SlimUniversalApps { paths, dry_run } => {
            let slim_action = GuiConfirmAction::SlimUniversalApps {
                paths: paths.clone(),
                dry_run,
            };
            if dry_run
                || s.gui.profile.privilege != PrivilegeLevel::User
                || !slim_action.requires_elevation(&s.gui.profile, &s.gui.slim_candidates)
            {
                s.spawn_command(
                    TaskSlot::Mutation,
                    CoreCommand::SlimUniversalApps {
                        paths,
                        dry_run,
                        credential: ElevationCredential::NativePrompt,
                    },
                );
            } else {
                open_gui_elevation_prompt(
                    s,
                    GuiElevationPrompt {
                        target: ElevationTarget::Slim { paths, dry_run },
                        items: Vec::new(),
                        elevated_items: Vec::new(),
                        optimization: None,
                        mode: None,
                        password_supported: s.gui.profile.supports_password_elevation(),
                        error: None,
                        attempts: 0,
                        submitting: false,
                    },
                    None,
                );
            }
        }
        GuiConfirmAction::SetTouchId { enabled, dry_run } => {
            s.gui.busy = true;
            s.spawn_command(
                TaskSlot::Mutation,
                CoreCommand::SetTouchId {
                    enabled,
                    dry_run,
                    credential: ElevationCredential::NativePrompt,
                },
            );
        }
        GuiConfirmAction::RestoreTrashItems {
            item_ids,
            dest_dir,
            conflict_policy,
            dry_run,
        } => {
            s.gui.busy = true;
            let cmd = CoreCommand::RestoreTrashItems {
                item_ids,
                dest_dir,
                conflict_policy,
                dry_run,
            };
            s.gui.pending_lock_retry_command = (!dry_run).then(|| Box::new(cmd.clone()));
            s.gui.pending_lock_retry_in_flight = false;
            s.spawn_command(TaskSlot::RecoveryExport, cmd);
        }
        GuiConfirmAction::EmptyTrash => {
            s.gui.busy = true;
            s.gui.status_message =
                tr(s.gui.active_lang(), "recovery.trash.emptying_in_progress").to_string();
            let cmd = CoreCommand::EmptyTrash { dry_run: false };
            s.gui.pending_lock_retry_command = Some(Box::new(cmd.clone()));
            s.gui.pending_lock_retry_in_flight = false;
            s.spawn_command(TaskSlot::RecoveryEmptyTrash, cmd);
        }
        GuiConfirmAction::RestoreSnapshotItems {
            snapshot_id,
            rel_paths,
            dest_dir,
            conflict_policy,
            dry_run,
        } => {
            s.gui.busy = true;
            s.spawn_command(
                TaskSlot::RecoveryExport,
                CoreCommand::RestoreSnapshotItems {
                    snapshot_id,
                    rel_paths,
                    dest_dir,
                    conflict_policy,
                    dry_run,
                },
            );
        }
        GuiConfirmAction::ExportRecoveryCandidates {
            session_id,
            candidate_ids,
            dest_dir,
            conflict_policy,
            allow_unknown_destination,
            dry_run,
        } => {
            s.gui.busy = true;
            s.spawn_command(
                TaskSlot::RecoveryExport,
                CoreCommand::ExportRecoveryCandidates {
                    session_id,
                    candidate_ids,
                    dest_dir,
                    conflict_policy,
                    allow_unknown_destination,
                    dry_run,
                    unlocked_session_id: s.gui.recovery.active_unlocked_session_id.clone(),
                },
            );
            s.gui.recovery.exporting = true;
        }
        GuiConfirmAction::DeleteRecoverySession { session_id } => {
            s.spawn_command(
                TaskSlot::RecoveryMeta,
                CoreCommand::DeleteRecoverySession { session_id },
            );
        }
        GuiConfirmAction::DedupeZeroLoss {
            groups,
            action,
            dry_run,
        } => {
            let cmds: Vec<CoreCommand> = groups
                .into_iter()
                .map(|(keep, targets)| CoreCommand::DeduplicateGroupZeroLoss {
                    keep,
                    targets,
                    action,
                    dry_run,
                })
                .collect();
            s.spawn_commands(TaskSlot::Mutation, cmds);
        }
        GuiConfirmAction::DeleteDiskSnapshot { id } => {
            s.spawn_command(TaskSlot::Mutation, CoreCommand::DeleteDiskSnapshot { id });
        }
        GuiConfirmAction::EnableAllowFailingDriveOverride => {
            s.gui.recovery.allow_failing_drive = true;
            s.gui.status_message = tr(s.gui.active_lang(), "smart.override_failing").to_string();
        }
        GuiConfirmAction::ScrubFileMetadata { paths, dry_run } => {
            s.spawn_command(
                TaskSlot::Mutation,
                CoreCommand::ScrubFileMetadata { paths, dry_run },
            );
        }
        GuiConfirmAction::FixSshKeyPermissions { path, dry_run } => {
            s.spawn_command(
                TaskSlot::Mutation,
                CoreCommand::FixSshKeyPermissions { path, dry_run },
            );
        }
        GuiConfirmAction::CleanCollectorBasket { items, mode } => {
            s.gui.pending_large_files_clean = false;
            let cmd = CoreCommand::CleanCollectorBasket {
                items,
                mode,
                allow_nested_project_markers,
            };
            s.gui.pending_lock_retry_command =
                (mode != DeletionMode::DryRun).then(|| Box::new(cmd.clone()));
            s.gui.pending_lock_retry_in_flight = false;
            s.spawn_command(TaskSlot::Mutation, cmd);
        }
        GuiConfirmAction::CleanLargeFiles { items, mode } => {
            s.gui.pending_large_files_clean = true;
            let cmd = CoreCommand::CleanCollectorBasket {
                items,
                mode,
                allow_nested_project_markers,
            };
            s.gui.pending_lock_retry_command =
                (mode != DeletionMode::DryRun).then(|| Box::new(cmd.clone()));
            s.gui.pending_lock_retry_in_flight = false;
            s.spawn_command(TaskSlot::Mutation, cmd);
        }
        GuiConfirmAction::ApplyUniversalUpgrade { plan, dry_run } => {
            let cmd = CoreCommand::ApplyUniversalUpgrade { plan, dry_run };
            s.gui.pending_lock_retry_command = (!dry_run).then(|| Box::new(cmd.clone()));
            s.gui.pending_lock_retry_in_flight = false;
            s.spawn_command(TaskSlot::Mutation, cmd);
        }
        GuiConfirmAction::DeleteInstallTrace { id } => {
            s.spawn_command(TaskSlot::Apps, CoreCommand::DeleteInstallTrace { id });
        }
        GuiConfirmAction::RestoreVaultEntry {
            entry_id,
            dest_override,
            conflict_policy,
            dry_run,
        } => {
            s.spawn_command(
                TaskSlot::RecoveryExport,
                CoreCommand::RestoreVaultEntry {
                    entry_id,
                    dest_override,
                    conflict_policy,
                    dry_run,
                },
            );
        }
        GuiConfirmAction::PruneVaultExpired => {
            s.spawn_command(TaskSlot::RecoveryMeta, CoreCommand::PruneVaultExpired);
        }
        GuiConfirmAction::InstallCommunityRulePack {
            filename,
            raw_toml,
            dry_run,
        } => {
            s.spawn_command(
                TaskSlot::Mutation,
                CoreCommand::InstallCommunityRulePack {
                    filename,
                    raw_toml,
                    dry_run,
                },
            );
        }
        GuiConfirmAction::ApplyUpdate { force } => {
            if !force && !s.gui.active_background_work_for_update().is_empty() {
                let lang = s.gui.active_lang();
                let bg_items = s.gui.active_background_work_for_update();
                if let Some(upd) = s.gui.update_check.clone() {
                    let (planned_asset, _, _) = s.gui.planned_update_asset_display(&upd);
                    s.gui.confirm_modal = Some(build_apply_update_confirm_modal_with_asset(
                        lang,
                        &upd,
                        s.gui.update_method,
                        planned_asset.as_deref(),
                        &bg_items,
                        false,
                    ));
                }
                s.gui.status_message = tr(lang, "update.gui_bg_pause_hint").to_string();
            } else if force {
                execute_force_self_update(s);
            } else {
                start_local_normal_self_update(s);
            }
        }
        GuiConfirmAction::StopDaemon => {
            if let Some(ctrl) = s.backend.daemon_control() {
                let handle = s.app_handle.clone();
                s.rt_handle.spawn(async move {
                    let res = ctrl.request_shutdown(true, false).await;
                    handle.update(move |app: &mut RuneAppState, tx: &mut Tx| {
                        match res {
                            Ok((true, msg)) => {
                                app.fallback_to_standalone(Some(msg), GuiToastLevel::Info, tx);
                            }
                            Ok((false, msg)) => {
                                let lang = app.gui.active_lang();
                                app.gui.push_toast(
                                    GuiToastLevel::Warn,
                                    tr(lang, "toast.source.daemon"),
                                    msg,
                                    None,
                                );
                            }
                            Err(err) if is_daemon_ipc_disconnect_error(&err) => {
                                let lang = app.gui.active_lang();
                                app.fallback_to_standalone(
                                    Some(tr(lang, "toast.daemon.switched_standalone").to_string()),
                                    GuiToastLevel::Info,
                                    tx,
                                );
                            }
                            Err(err) => {
                                app.gui.record_command_error(
                                    "broomie_core::daemon",
                                    "Daemon -> RequestShutdown",
                                    TaskSlot::DaemonJobs,
                                    err.to_string(),
                                );
                            }
                        }
                        schedule_toast_prune(&app.gui, tx);
                    });
                });
            }
        }
        GuiConfirmAction::RunHiddenSpaceInsightCleanup {
            insight_id,
            label,
            action,
            ..
        } => {
            if s.gui.hidden_insight_running.is_some() {
                let lang = s.gui.active_lang();
                let msg = tr(lang, "disk.hidden_insight_busy").to_string();
                s.gui.status_message = msg.clone();
                s.gui.push_toast(
                    GuiToastLevel::Warn,
                    tr(lang, "disk.hidden_insights_title"),
                    msg,
                    None,
                );
                return;
            }
            s.gui.hidden_insight_running = Some(insight_id.clone());
            s.gui.last_hidden_insight_result = None;
            s.gui.busy = true;
            s.gui.status_message = tr_fmt(
                s.gui.active_lang(),
                "gui_m.dispatch.running_insight_cleanup",
                &[("label", &label)],
            );
            s.spawn_command(
                TaskSlot::DiskInsightCleanup,
                CoreCommand::RunHiddenSpaceInsightCleanup { insight_id, action },
            );
        }
        GuiConfirmAction::MigrateMcpSecretToKeychain {
            config_path,
            server_name,
            env_var,
            dry_run,
        } => {
            s.gui.busy = true;
            s.spawn_command(
                TaskSlot::Mutation,
                CoreCommand::MigrateMcpSecretToKeychain {
                    config_path,
                    server_name,
                    env_var,
                    dry_run,
                },
            );
        }
        GuiConfirmAction::RewindAgentFlightSession {
            session_id,
            terminate_agent,
            dry_run,
        } => {
            s.gui.busy = true;
            s.spawn_command(
                TaskSlot::Mutation,
                CoreCommand::RewindAgentFlightSession {
                    session_id,
                    terminate_agent,
                    dry_run,
                },
            );
        }
        GuiConfirmAction::ApplySignedCleanupProposal {
            proposal_hash,
            dry_run,
            ..
        } => {
            s.gui.busy = true;
            s.spawn_command(
                TaskSlot::Mutation,
                CoreCommand::ApplySignedCleanupProposal {
                    proposal_hash,
                    dry_run,
                },
            );
        }
        GuiConfirmAction::DeduplicateWorktreeReflinks { repo_root, dry_run } => {
            s.gui.busy = true;
            s.spawn_command(
                TaskSlot::Mutation,
                CoreCommand::DeduplicateWorktreeReflinks { repo_root, dry_run },
            );
        }
        GuiConfirmAction::InstallHelperService { dry_run } => {
            s.gui.busy = true;
            s.spawn_command(
                TaskSlot::Mutation,
                CoreCommand::InstallHelperService { dry_run },
            );
        }
        GuiConfirmAction::UninstallHelperService { dry_run } => {
            s.gui.busy = true;
            s.spawn_command(
                TaskSlot::Mutation,
                CoreCommand::UninstallHelperService { dry_run },
            );
        }
        GuiConfirmAction::ForensicsRemediate { action } => {
            s.gui.busy = true;
            match action {
                ForensicsRemediationAction::CleanCachePath {
                    path,
                    estimated_bytes,
                    label,
                } => {
                    let item = CleanItem {
                        id: format!("forensics:{}", path.display()),
                        cleaner_id: "forensics".to_string(),
                        label,
                        allowed_root: path.parent().map(Path::to_path_buf),
                        path,
                        size_bytes: estimated_bytes,
                        file_count: 1,
                        category: CleanerCategory::System,
                        risk: RiskLevel::Caution,
                        method: CleanMethod::FileDelete,
                        selected_by_default: false,
                        requires_elevation: None,
                        active_pids: Vec::new(),
                        activity: None,
                        guard_process_names: Vec::new(),
                        guard_app_label: None,
                        notes: Some("Causal Forensics remediation".to_string()),
                    };
                    s.spawn_command(
                        TaskSlot::Mutation,
                        CoreCommand::CleanItems {
                            items: vec![item],
                            mode: DeletionMode::Trash,
                            allow_active: false,
                        },
                    );
                }
                ForensicsRemediationAction::ReapOrphanMcp { pid, .. } => {
                    s.spawn_command(
                        TaskSlot::Mutation,
                        CoreCommand::ReapAgents {
                            action: ReapAction::ForceTreeKill { pid },
                            dry_run: false,
                        },
                    );
                }
                ForensicsRemediationAction::PruneWorktree {
                    worktree_path,
                    label,
                    ..
                } => {
                    let item = CleanItem {
                        id: format!("forensics-wt:{}", worktree_path.display()),
                        cleaner_id: "git_worktree".to_string(),
                        label,
                        allowed_root: worktree_path.parent().map(Path::to_path_buf),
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
                    s.spawn_command(
                        TaskSlot::Mutation,
                        CoreCommand::CleanItems {
                            items: vec![item],
                            mode: DeletionMode::Trash,
                            allow_active: false,
                        },
                    );
                }
            }
        }
        GuiConfirmAction::CloseLocksAndRetry {
            failed_operation,
            target_paths,
            lock_report,
        } => {
            use broomie_core::platform::{ProcessInspector, SysProcessBackend};
            use broomie_core::process_quit::QuitProcessTarget;
            use std::collections::{BTreeSet, HashMap};

            let procs: HashMap<u32, (String, u64)> = SysProcessBackend::new()
                .list_processes()
                .unwrap_or_default()
                .into_iter()
                .map(|p| (p.pid, (p.name, p.start_time_secs)))
                .collect();
            let mut seen_pids = BTreeSet::new();
            let targets: Vec<QuitProcessTarget> = lock_report
                .holders
                .iter()
                .filter(|h| !h.is_elevated_target && seen_pids.insert(h.pid))
                .filter_map(|h| {
                    procs.get(&h.pid).map(|(name, start)| QuitProcessTarget {
                        pid: h.pid,
                        name: name.clone(),
                        start_time_secs: *start,
                    })
                })
                .collect();
            if !targets.is_empty() {
                s.gui.pending_lock_retry_in_flight = true;
                let msg = tr(lang, "locks.retrying_status").to_string();
                s.gui.status_message = msg.clone();
                s.spawn_command(
                    TaskSlot::BlockerQuit,
                    CoreCommand::QuitBlockingProcesses {
                        targets,
                        force: false,
                    },
                );
            } else {
                s.gui.pending_lock_retry_in_flight = false;
                let has_elevated = lock_report.holders.iter().any(|h| h.is_elevated_target);
                let msg = if has_elevated {
                    tr(lang, "locks.partial_permission_warn").to_string()
                } else {
                    tr(lang, "locks.no_locks_found").to_string()
                };
                s.gui.status_message = format!("{failed_operation}: {msg}");
                s.gui.push_toast(
                    GuiToastLevel::Warn,
                    tr(lang, "locks.title"),
                    s.gui.status_message.clone(),
                    None,
                );
                s.spawn_command(
                    TaskSlot::Startup,
                    CoreCommand::InspectFileLocks { target_paths },
                );
            }
        }
        GuiConfirmAction::WipeFreeSpace { options } => {
            s.gui.busy = true;
            s.spawn_command(
                TaskSlot::Mutation,
                CoreCommand::WipeFreeSpace { options: *options },
            );
        }
        GuiConfirmAction::QuarantineFile {
            path,
            reason,
            rule_id,
            severity,
        } => {
            s.gui.busy = true;
            s.spawn_command(
                TaskSlot::Mutation,
                CoreCommand::QuarantineFile {
                    path,
                    reason,
                    rule_id,
                    severity,
                },
            );
        }
        GuiConfirmAction::RestoreQuarantinedFile {
            entry_id,
            original_path: _,
            dest_override,
            conflict_policy,
            dry_run,
        } => {
            s.gui.busy = true;
            s.spawn_command(
                TaskSlot::RecoveryExport,
                CoreCommand::RestoreQuarantinedFile {
                    entry_id,
                    dest_override,
                    conflict_policy,
                    dry_run,
                },
            );
        }
        GuiConfirmAction::PurgeQuarantinedFile { entry_id } => {
            s.gui.busy = true;
            s.spawn_command(
                TaskSlot::Mutation,
                CoreCommand::PurgeQuarantinedFile { entry_id },
            );
        }
        GuiConfirmAction::BatchSilentUninstall { items, dry_run } => {
            s.gui.busy = true;
            s.spawn_command(
                TaskSlot::Apps,
                CoreCommand::RunBatchSilentUninstall { items, dry_run },
            );
        }
        GuiConfirmAction::ApplyFilenameSanitize { report, dry_run } => {
            s.gui.busy = true;
            s.spawn_command(
                TaskSlot::Mutation,
                CoreCommand::ApplyFilenameSanitize { report, dry_run },
            );
        }
        GuiConfirmAction::SleepApp {
            app_id,
            display_name,
            pids,
            unit_names,
            dry_run,
        } => {
            s.gui.busy = true;
            s.spawn_command(
                TaskSlot::Mutation,
                CoreCommand::SleepApp {
                    app_id,
                    display_name,
                    pids,
                    unit_names,
                    dry_run,
                },
            );
        }
        GuiConfirmAction::ImportWinapp2Ini {
            source_label,
            ini_content,
            expected_sha256,
        } => {
            s.gui.busy = true;
            let trim_installed = s.gui.config.winapp2_trim_installed;
            s.spawn_command(
                TaskSlot::Mutation,
                CoreCommand::ImportWinapp2Ini {
                    source_label,
                    ini_content,
                    expected_sha256,
                    dry_run: false,
                    trim_installed,
                },
            );
        }
        GuiConfirmAction::RollbackSnapperSnapshot {
            config_name,
            snapshot_id,
            dry_run,
        } => {
            if !dry_run && s.gui.backend_read_only {
                let msg = tr(lang, "gui.cleaner.read_only_blocked").to_string();
                s.gui.status_message = msg.clone();
                s.gui.push_toast(
                    GuiToastLevel::Warn,
                    tr(lang, "snapper.rollback_btn"),
                    msg,
                    None,
                );
                return;
            }
            s.gui.busy = true;
            s.spawn_command(
                TaskSlot::Mutation,
                CoreCommand::RollbackSnapperSnapshot {
                    config_name,
                    snapshot_id,
                    dry_run,
                },
            );
        }
        GuiConfirmAction::ExecuteEmergencyEvacuation {
            plan,
            dest_dir,
            allow_unknown_destination,
            include_disk_image_fallback,
            dry_run,
        } => {
            if !dry_run && s.gui.backend_read_only {
                let msg = tr(lang, "gui.cleaner.read_only_blocked").to_string();
                s.gui.status_message = msg.clone();
                s.gui.push_toast(
                    GuiToastLevel::Warn,
                    tr(lang, "evac.wizard_title"),
                    msg,
                    None,
                );
                return;
            }
            s.gui.busy = true;
            s.spawn_command(
                TaskSlot::RecoveryExport,
                CoreCommand::ExecuteEmergencyEvacuation {
                    plan,
                    dest_dir,
                    allow_unknown_destination,
                    include_disk_image_fallback,
                    dry_run,
                },
            );
        }
        GuiConfirmAction::ApplyDdrescueFillMode {
            image_path,
            mapfile_path,
            marker,
            dry_run,
        } => {
            if !dry_run && s.gui.backend_read_only {
                let msg = tr(lang, "gui.cleaner.read_only_blocked").to_string();
                s.gui.status_message = msg.clone();
                s.gui.push_toast(
                    GuiToastLevel::Warn,
                    tr(lang, "ddrescue.fill_mode_label"),
                    msg,
                    None,
                );
                return;
            }
            s.gui.busy = true;
            s.spawn_command(
                TaskSlot::RecoveryImage,
                CoreCommand::ApplyDdrescueFillMode {
                    image_path,
                    mapfile_path,
                    marker,
                    dry_run,
                },
            );
        }
        GuiConfirmAction::ApplyRemoteUpgrade { hosts, dry_run } => {
            if !dry_run && s.gui.backend_read_only {
                let msg = tr(lang, "gui.cleaner.read_only_blocked").to_string();
                s.gui.status_message = msg.clone();
                s.gui.push_toast(
                    GuiToastLevel::Warn,
                    tr(lang, "homelab.remote_upgrade_title"),
                    msg,
                    None,
                );
                return;
            }
            if !hosts.is_empty() {
                s.gui.busy = true;
                s.spawn_command(
                    TaskSlot::Mutation,
                    CoreCommand::ApplyRemoteUpgrade {
                        hosts,
                        pre_hook: None,
                        post_hook: None,
                        confirmed: !dry_run,
                        dry_run,
                    },
                );
            }
        }
        GuiConfirmAction::RepairMp4Streaming {
            broken_path,
            reference_path,
            output_path,
            strategy,
            dry_run,
        } => {
            if !dry_run && s.gui.backend_read_only {
                let msg = tr(lang, "gui.cleaner.read_only_blocked").to_string();
                s.gui.status_message = msg.clone();
                s.gui.push_toast(
                    GuiToastLevel::Warn,
                    tr(lang, "recovery.mp4_repair.title"),
                    msg,
                    None,
                );
                return;
            }
            s.gui.busy = true;
            s.spawn_command(
                TaskSlot::RecoveryExport,
                CoreCommand::RepairMp4Streaming {
                    broken_path,
                    reference_path,
                    output_path,
                    strategy,
                    dry_run,
                },
            );
        }
        GuiConfirmAction::StitchCameraVideoAcr {
            source_path,
            output_dir,
            options,
            unlocked_session_id,
        } => {
            if !options.dry_run && s.gui.backend_read_only {
                let msg = tr(lang, "gui.cleaner.read_only_blocked").to_string();
                s.gui.status_message = msg.clone();
                s.gui
                    .push_toast(GuiToastLevel::Warn, tr(lang, "acr.title"), msg, None);
                return;
            }
            s.gui.busy = true;
            s.spawn_command(
                TaskSlot::RecoveryExport,
                CoreCommand::StitchCameraVideoAcr {
                    source_path,
                    output_dir,
                    options,
                    unlocked_session_id,
                },
            );
        }
        GuiConfirmAction::CompactWslVhdx {
            prune_docker,
            distros,
        } => {
            if s.gui.backend_read_only {
                let msg = tr(lang, "gui.cleaner.read_only_blocked").to_string();
                s.gui.status_message = msg.clone();
                s.gui.push_toast(
                    GuiToastLevel::Warn,
                    tr(lang, "wsl_compact.title"),
                    msg,
                    None,
                );
                return;
            }
            s.gui.wsl_compacting = true;
            s.gui.busy = true;
            s.spawn_command(
                TaskSlot::Optimize,
                CoreCommand::CompactWslVhdx {
                    prune_docker,
                    distros,
                },
            );
        }
        GuiConfirmAction::RunCustomDiskHook {
            hook_id,
            hook_label: _,
            command_template,
            target_path,
        } => {
            if s.gui.backend_read_only {
                let msg = tr(lang, "gui.cleaner.read_only_blocked").to_string();
                s.gui.status_message = msg.clone();
                s.gui.push_toast(
                    GuiToastLevel::Warn,
                    tr(lang, "custom_hook.title"),
                    msg,
                    None,
                );
                return;
            }
            let Some(registered) = s
                .gui
                .config
                .custom_disk_hooks
                .iter()
                .find(|h| h.id == hook_id && h.command_template == command_template)
                .cloned()
            else {
                let msg = tr_fmt(
                    lang,
                    "custom_hook.not_registered",
                    &[("id", hook_id.as_str())],
                );
                s.gui.status_message = msg.clone();
                s.gui.push_toast(
                    GuiToastLevel::Warn,
                    tr(lang, "custom_hook.title"),
                    msg,
                    None,
                );
                return;
            };
            s.gui.disk_hook_running = true;
            s.gui.busy = true;
            let cfg = s.gui.config.clone();
            s.spawn_commands(
                TaskSlot::Mutation,
                vec![
                    CoreCommand::SaveConfig(Box::new(cfg)),
                    CoreCommand::RunCustomDiskHook {
                        hook_id: registered.id,
                        command_template: registered.command_template,
                        target_path,
                    },
                ],
            );
        }
        GuiConfirmAction::ResetNetworkUsage => {
            if s.gui.backend_read_only {
                let msg = tr(lang, "gui.cleaner.read_only_blocked").to_string();
                s.gui.status_message = msg.clone();
                s.gui.push_toast(
                    GuiToastLevel::Warn,
                    tr(lang, "menubar.net.usage_title"),
                    msg,
                    None,
                );
            } else if s.try_spawn_scan_cmd(
                TaskSlot::MonitorExport,
                CoreCommand::ResetNetworkUsage,
                true,
            ) == SpawnOutcome::AlreadyRunning
            {
                s.gui.push_toast(
                    GuiToastLevel::Info,
                    tr(lang, "menubar.net.usage_title"),
                    s.gui.status_message.clone(),
                    None,
                );
            }
        }
    }
}

pub(super) fn try_dispatch_headless(
    gui: &mut GuiState,
    tx: &mut Tx,
    action: GuiAction,
) -> DispatchOutcome {
    match action {
        GuiAction::ConfirmModalExecute => {
            let lang = gui.active_lang();
            if let Some(modal) = gui.confirm_modal.take() {
                if matches!(modal.action, GuiConfirmAction::EmptyTrash)
                    && gui.recovery_trash_scanning
                {
                    gui.confirm_modal = Some(modal);
                    return DispatchOutcome::EarlyReturn;
                }
                if modal.requires_checkbox && !modal.danger_acknowledged {
                    gui.confirm_modal = Some(modal);
                    return DispatchOutcome::EarlyReturn;
                }
                if let Some(prompt) = gui.build_elevation_prompt_for_confirm(&modal.action) {
                    if matches!(prompt.target, ElevationTarget::UninstallApp { .. }) {
                        gui.uninstall_review = None;
                    }
                    gui.widgets.clear_password();
                    gui.elevation_prompt = Some(prompt);
                    gui.status_message =
                        tr(lang, "gui_m.dispatch.admin_elevation_required").to_string();
                    return DispatchOutcome::EarlyReturn;
                }
                if GuiState::is_irreversible_confirm_action(&modal.action)
                    && !(matches!(modal.action, GuiConfirmAction::EmptyTrash)
                        && modal.mode == Some(DeletionMode::DryRun))
                {
                    let label = match &modal.action {
                        GuiConfirmAction::EmptyTrash => {
                            tr(lang, "recovery.empty_trash").to_string()
                        }
                        _ => tr(lang, "gui.cleaner.run_clean").to_string(),
                    };
                    if !gui.stage_irreversible_countdown(label, modal.action, false, now_ms_epoch())
                    {
                        let msg = tr(lang, "countdown.already_active").to_string();
                        gui.push_toast(
                            GuiToastLevel::Warn,
                            tr(lang, "gui.cleaner.run_clean"),
                            msg,
                            None,
                        );
                    }
                    gui.maybe_flush_pending_update_popup();
                    schedule_toast_prune(gui, tx);
                    return DispatchOutcome::EarlyReturn;
                }
                let selected_leftovers = gui.uninstall_review.take().map(|r| r.selected_paths());
                gui.basket_risk_review = None;
                match modal.action {
                    GuiConfirmAction::UninstallApp { app_identifier, .. } => {
                        let count = selected_leftovers.as_ref().map_or(0, Vec::len);
                        gui.status_message = tr_plural_fmt(
                            lang,
                            "gui_p.confirm_uninstall_status",
                            count,
                            &[("app", &app_identifier)],
                        );
                    }
                    GuiConfirmAction::ApplyUpdate { force } => {
                        if !force && !gui.active_background_work_for_update().is_empty() {
                            gui.confirm_modal = Some(modal);
                            gui.status_message = tr(lang, "update.gui_bg_pause_hint").to_string();
                        } else {
                            if force {
                                gui.running_tasks.retain(|t| t.slot == TaskSlot::Update);
                                gui.hidden_insight_running = None;
                                gui.disk_drill_scanning_path = None;
                            }
                            gui.update_applying = true;
                            gui.update_progress = Some(UpdateProgress::stage(
                                UpdateStage::Checking,
                                tr(lang, "update.stage.checking"),
                            ));
                            gui.status_message = tr(
                                lang,
                                if force {
                                    "update.force_applying"
                                } else {
                                    "update.applying"
                                },
                            )
                            .to_string();
                        }
                    }
                    GuiConfirmAction::RestoreTrashItems { .. }
                    | GuiConfirmAction::RestoreSnapshotItems { .. } => {
                        gui.status_message = tr(lang, "recovery.status.restored").to_string();
                    }
                    GuiConfirmAction::EmptyTrash => {
                        gui.busy = true;
                        gui.status_message =
                            tr(lang, "recovery.trash.emptying_in_progress").to_string();
                    }
                    GuiConfirmAction::ExportRecoveryCandidates { .. } => {
                        gui.recovery.exporting = true;
                        gui.status_message = tr(lang, "recovery.status.exporting").to_string();
                    }
                    GuiConfirmAction::DeleteRecoverySession { session_id } => {
                        gui.recovery.sessions.retain(|s| s.id != session_id);
                    }
                    GuiConfirmAction::DeleteDiskSnapshot { id } => {
                        gui.disk_snapshots.retain(|s| s.id != id);
                        if gui.selected_disk_snapshot_id.as_deref() == Some(id.as_str()) {
                            gui.selected_disk_snapshot_id =
                                gui.disk_snapshots.first().map(|s| s.id.clone());
                        }
                    }
                    GuiConfirmAction::EnableAllowFailingDriveOverride => {
                        gui.recovery.allow_failing_drive = true;
                        gui.status_message = tr(lang, "smart.override_failing").to_string();
                    }
                    GuiConfirmAction::ScrubFileMetadata { paths, dry_run } => {
                        let dry = if dry_run {
                            tr(lang, "gui_m.dispatch.dry_run_paren")
                        } else {
                            ""
                        };
                        gui.status_message = tr_plural_fmt(
                            lang,
                            "gui_p.scrub_metadata_running",
                            paths.len(),
                            &[("dry", dry)],
                        );
                    }
                    GuiConfirmAction::FixSshKeyPermissions { path, dry_run } => {
                        let dry = if dry_run {
                            tr(lang, "gui_m.dispatch.dry_run_paren")
                        } else {
                            ""
                        };
                        gui.status_message = tr_fmt(
                            lang,
                            "gui_m.dispatch.fix_ssh_status",
                            &[("path", &path.display().to_string()), ("dry", dry)],
                        );
                    }
                    GuiConfirmAction::CleanCollectorBasket { items, mode }
                    | GuiConfirmAction::CleanLargeFiles { items, mode } => {
                        gui.status_message = tr_plural_fmt(
                            lang,
                            "gui_p.cleaning_basket_status",
                            items.len(),
                            &[("mode", format_deletion_mode_localized(lang, mode))],
                        );
                    }
                    GuiConfirmAction::ApplyUniversalUpgrade { plan, dry_run } => {
                        let dry = if dry_run {
                            tr(lang, "gui_m.dispatch.dry_run_paren")
                        } else {
                            ""
                        };
                        gui.status_message = tr_plural_fmt(
                            lang,
                            "gui_p.upgrade_applying_status",
                            plan.ready_count,
                            &[("dry", dry)],
                        );
                    }
                    GuiConfirmAction::DeleteInstallTrace { id } => {
                        gui.install_traces.retain(|t| t.id != id);
                        gui.status_message =
                            tr_fmt(lang, "gui_m.dispatch.deleted_install_trace", &[("id", &id)]);
                    }
                    GuiConfirmAction::RestoreVaultEntry {
                        entry_id, dry_run, ..
                    } => {
                        let dry = if dry_run {
                            tr(lang, "gui_m.dispatch.dry_run_paren")
                        } else {
                            ""
                        };
                        gui.status_message = tr_fmt(
                            lang,
                            "gui_m.dispatch.restoring_vault_entry",
                            &[("id", &entry_id), ("dry", dry)],
                        );
                    }
                    GuiConfirmAction::PruneVaultExpired => {
                        gui.status_message = tr(lang, "gui_m.dispatch.pruning_vault").to_string();
                    }
                    GuiConfirmAction::InstallCommunityRulePack {
                        filename, dry_run, ..
                    } => {
                        let dry = if dry_run {
                            tr(lang, "gui_m.dispatch.dry_run_paren")
                        } else {
                            ""
                        };
                        gui.status_message = tr_fmt(
                            lang,
                            "gui_m.dispatch.installing_community_rule",
                            &[("filename", &filename), ("dry", dry)],
                        );
                    }
                    GuiConfirmAction::RunHiddenSpaceInsightCleanup {
                        insight_id, label, ..
                    } => {
                        if gui.hidden_insight_running.is_some() {
                            gui.status_message = tr(lang, "disk.hidden_insight_busy").to_string();
                        } else {
                            gui.hidden_insight_running = Some(insight_id);
                            gui.last_hidden_insight_result = None;
                            gui.status_message = tr_fmt(
                                lang,
                                "gui_m.dispatch.running_insight_cleanup",
                                &[("label", &label)],
                            );
                        }
                    }
                    GuiConfirmAction::CleanItems { .. } => {
                        gui.busy = true;
                        gui.status_message =
                            tr(gui.active_lang(), "gui.cleaner.cleaning_in_progress").to_string();
                    }
                    GuiConfirmAction::SetTouchId { enabled, dry_run } => {
                        if !dry_run && gui.profile.privilege == PrivilegeLevel::User {
                            gui.widgets.clear_password();
                            gui.elevation_prompt = Some(GuiElevationPrompt {
                                target: ElevationTarget::TouchId { enabled, dry_run },
                                items: Vec::new(),
                                elevated_items: Vec::new(),
                                optimization: None,
                                mode: None,
                                password_supported: gui.profile.supports_password_elevation(),
                                error: None,
                                attempts: 0,
                                submitting: false,
                            });
                            gui.status_message =
                                tr(lang, "gui_m.dispatch.admin_elevation_required").to_string();
                        } else {
                            gui.busy = true;
                            gui.status_message = tr(
                                lang,
                                if enabled {
                                    "gui_m.dispatch.touchid_enabling"
                                } else {
                                    "gui_m.dispatch.touchid_disabling"
                                },
                            )
                            .to_string();
                        }
                    }
                    GuiConfirmAction::SmartCareApply { dry_run, .. } => {
                        gui.smart_care_applying = true;
                        gui.busy = true;
                        gui.status_message = tr(
                            gui.active_lang(),
                            if dry_run {
                                "gui.dash.smart_care_previewing"
                            } else {
                                "gui.dash.smart_care_applying"
                            },
                        )
                        .to_string();
                    }
                    GuiConfirmAction::RunHygieneProfile { profile_name, .. } => {
                        gui.busy = true;
                        gui.status_message = tr_fmt(
                            lang,
                            "gui_m.dispatch.running_hygiene_profile",
                            &[("profile", &profile_name)],
                        );
                    }
                    GuiConfirmAction::MigrateMcpSecretToKeychain {
                        server_name,
                        env_var,
                        ..
                    } => {
                        gui.busy = true;
                        gui.status_message = tr_fmt(
                            lang,
                            "gui_m.dispatch.migrating_mcp_secret",
                            &[("server", &server_name), ("env", &env_var)],
                        );
                    }
                    GuiConfirmAction::RewindAgentFlightSession { session_id, .. } => {
                        gui.busy = true;
                        gui.status_message = tr_fmt(
                            lang,
                            "gui_m.dispatch.rewinding_flight",
                            &[("id", &session_id)],
                        );
                    }
                    GuiConfirmAction::ApplySignedCleanupProposal { proposal_hash, .. } => {
                        gui.busy = true;
                        gui.status_message = tr_fmt(
                            lang,
                            "gui_m.dispatch.applying_proposal",
                            &[("hash", &proposal_hash)],
                        );
                    }
                    GuiConfirmAction::DeduplicateWorktreeReflinks { .. } => {
                        gui.busy = true;
                        gui.status_message = tr(lang, "worktree.dedupe_btn").to_string();
                    }
                    GuiConfirmAction::InstallHelperService { .. } => {
                        gui.busy = true;
                        gui.status_message = tr(lang, "helper.install_btn").to_string();
                    }
                    GuiConfirmAction::UninstallHelperService { .. } => {
                        gui.busy = true;
                        gui.status_message = tr(lang, "helper.uninstall_btn").to_string();
                    }
                    GuiConfirmAction::ForensicsRemediate { .. } => {
                        gui.busy = true;
                        gui.status_message = tr(lang, "forensics.title").to_string();
                    }
                    GuiConfirmAction::RollbackSnapperSnapshot {
                        config_name,
                        snapshot_id,
                        dry_run,
                    } => {
                        gui.busy = true;
                        gui.status_message = format!(
                            "{} {config_name} #{snapshot_id}{}",
                            tr(lang, "snapper.rollback_btn"),
                            if dry_run { " (dry-run)" } else { "" }
                        );
                    }
                    GuiConfirmAction::ExecuteEmergencyEvacuation {
                        dest_dir, dry_run, ..
                    } => {
                        gui.busy = true;
                        gui.status_message = format!(
                            "{} -> {}{}",
                            tr(lang, "evac.run_btn"),
                            dest_dir.display(),
                            if dry_run { " (dry-run)" } else { "" }
                        );
                    }
                    GuiConfirmAction::ApplyDdrescueFillMode {
                        image_path,
                        dry_run,
                        ..
                    } => {
                        gui.busy = true;
                        gui.status_message = format!(
                            "{}: {}{}",
                            tr(lang, "ddrescue.fill_mode_label"),
                            image_path.display(),
                            if dry_run { " (dry-run)" } else { "" }
                        );
                    }
                    GuiConfirmAction::ApplyRemoteUpgrade { dry_run, .. } => {
                        gui.busy = true;
                        gui.status_message = tr(
                            lang,
                            if dry_run {
                                "homelab.remote_upgrade_dry"
                            } else {
                                "homelab.remote_upgrade_apply"
                            },
                        )
                        .to_string();
                    }
                    GuiConfirmAction::RepairMp4Streaming { dry_run, .. } => {
                        gui.busy = true;
                        gui.status_message = format!(
                            "{}{}...",
                            tr(lang, "recovery.mp4_repair.run"),
                            if dry_run { " (dry-run)" } else { "" }
                        );
                    }
                    GuiConfirmAction::StitchCameraVideoAcr { options, .. } => {
                        gui.busy = true;
                        gui.status_message = format!(
                            "{}{}",
                            tr(lang, "acr.stitch_btn"),
                            if options.dry_run { " (dry-run)" } else { "" }
                        );
                    }
                    GuiConfirmAction::CompactWslVhdx { .. } => {
                        gui.wsl_compacting = true;
                        gui.busy = true;
                        gui.status_message = tr(lang, "wsl_compact.title").to_string();
                    }
                    GuiConfirmAction::RunCustomDiskHook { .. } => {
                        gui.disk_hook_running = true;
                        gui.busy = true;
                        gui.status_message = tr(lang, "custom_hook.title").to_string();
                    }
                    _ => {}
                }
            }
        }
        GuiAction::RunningAppsQuitSelected { .. } | GuiAction::RunningAppsRecheck => {
            if let Some(modal) = &mut gui.running_apps_modal {
                modal.busy = true;
            }
        }
        GuiAction::RunningAppsSkipRunningAndClean => {
            if let Some(modal) = gui.running_apps_modal.take()
                && modal
                    .pending_action
                    .filter_excluding_item_ids(&modal.report.affected_item_ids)
                    .is_none()
            {
                let lang = gui.active_lang();
                let msg = tr(lang, "running_apps.all_skipped_notice").to_string();
                gui.status_message = msg.clone();
                gui.push_toast(
                    GuiToastLevel::Warn,
                    tr(lang, "nav.section.cleaner"),
                    msg,
                    None,
                );
            }
        }
        other => return DispatchOutcome::Unhandled(other),
    }
    DispatchOutcome::Handled
}

pub(super) fn try_dispatch_live(s: &mut RuneAppState, action: GuiAction) -> DispatchOutcome {
    match action {
        GuiAction::ConfirmModalCancel => {
            s.tasks.cancel_slot(TaskSlot::BasketRisk);
        }
        GuiAction::ConfirmModalExecute => {
            let Some(modal) = s.gui.confirm_modal.take() else {
                return DispatchOutcome::EarlyReturn;
            };
            if let GuiConfirmAction::CleanCollectorBasket { items, .. }
            | GuiConfirmAction::CleanLargeFiles { items, .. } = &modal.action
            {
                if s.gui
                    .basket_risk_review
                    .as_ref()
                    .is_some_and(|r| r.scanning)
                {
                    s.gui.confirm_modal = Some(modal);
                    s.gui.status_message =
                        tr(s.gui.active_lang(), "space_lens.basket_risk_error_wait").to_string();
                    return DispatchOutcome::EarlyReturn;
                }
                if let Some(review) = &s.gui.basket_risk_review
                    && !review.is_ready_for(items)
                {
                    let err_msg = review.error.clone().unwrap_or_else(|| {
                        tr(s.gui.active_lang(), "space_lens.basket_risk_error_wait").to_string()
                    });
                    s.gui.confirm_modal = Some(modal);
                    s.gui.status_message = err_msg;
                    return DispatchOutcome::EarlyReturn;
                }
                if s.gui
                    .basket_risk_review
                    .as_ref()
                    .is_some_and(|r| r.all_hard_blocked(items))
                {
                    s.gui.confirm_modal = Some(modal);
                    s.gui.status_message = tr(
                        s.gui.active_lang(),
                        "space_lens.basket_risk_error_all_blocked",
                    )
                    .to_string();
                    return DispatchOutcome::EarlyReturn;
                }
            }
            if matches!(modal.action, GuiConfirmAction::EmptyTrash) && s.gui.recovery_trash_scanning
            {
                s.gui.confirm_modal = Some(modal);
                return DispatchOutcome::EarlyReturn;
            }
            if modal.requires_checkbox && !modal.danger_acknowledged {
                s.gui.confirm_modal = Some(modal);
                return DispatchOutcome::EarlyReturn;
            }
            if matches!(modal.action, GuiConfirmAction::EmptyTrash)
                && modal.mode == Some(DeletionMode::DryRun)
            {
                s.gui.busy = true;
                s.gui.status_message =
                    tr(s.gui.active_lang(), "recovery.trash.emptying_in_progress").to_string();
                s.spawn_command(
                    TaskSlot::RecoveryEmptyTrash,
                    CoreCommand::EmptyTrash { dry_run: true },
                );
                return DispatchOutcome::Handled;
            }
            let allow_nested_project_markers = s
                .gui
                .basket_risk_review
                .as_ref()
                .is_some_and(|r| r.has_nested_project_markers_or_truncated())
                && modal.danger_acknowledged;
            s.gui.basket_risk_review = None;
            if modal.action.items_might_have_blockers()
                && let Some(items) = modal
                    .action
                    .clean_items_for_blocker_check()
                    .map(|slice| slice.to_vec())
            {
                s.gui.pending_blocker_check = Some((modal.action, allow_nested_project_markers));
                s.gui.status_message =
                    tr(s.gui.active_lang(), "running_apps.checking_status").to_string();
                s.spawn_command(
                    TaskSlot::BlockerInspect,
                    CoreCommand::InspectActiveCleanBlockers { items },
                );
            } else {
                proceed_confirmed_action_after_blocker_check(
                    s,
                    modal.action,
                    allow_nested_project_markers,
                );
            }
        }
        GuiAction::ToggleRunningAppGroup(_) => {
            // Already applied once in `apply_shared_sync_action`.
        }
        GuiAction::RunningAppsQuitSelected { force } => {
            let Some(modal) = &mut s.gui.running_apps_modal else {
                return DispatchOutcome::EarlyReturn;
            };
            if modal.busy {
                return DispatchOutcome::EarlyReturn;
            }
            let targets = modal.selected_quit_targets();
            if targets.is_empty() {
                return DispatchOutcome::EarlyReturn;
            }
            modal.busy = true;
            modal.status_error = None;
            s.gui.status_message =
                tr(s.gui.active_lang(), "running_apps.quitting_status").to_string();
            s.spawn_command(
                TaskSlot::BlockerQuit,
                CoreCommand::QuitBlockingProcesses { targets, force },
            );
        }
        GuiAction::RunningAppsRecheck => {
            let Some(modal) = &mut s.gui.running_apps_modal else {
                return DispatchOutcome::EarlyReturn;
            };
            if modal.busy {
                return DispatchOutcome::EarlyReturn;
            }
            let Some(items) = modal
                .pending_action
                .clean_items_for_blocker_check()
                .map(|slice| slice.to_vec())
            else {
                return DispatchOutcome::EarlyReturn;
            };
            modal.busy = true;
            modal.status_error = None;
            s.gui.status_message =
                tr(s.gui.active_lang(), "running_apps.checking_status").to_string();
            s.spawn_command(
                TaskSlot::BlockerInspect,
                CoreCommand::InspectActiveCleanBlockers { items },
            );
        }
        GuiAction::RunningAppsSkipRunningAndClean => {
            let Some(modal) = s.gui.running_apps_modal.take() else {
                return DispatchOutcome::EarlyReturn;
            };
            s.tasks.cancel_slot(TaskSlot::BlockerInspect);
            s.tasks.cancel_slot(TaskSlot::BlockerQuit);
            if let Some(filtered_action) = modal
                .pending_action
                .filter_excluding_item_ids(&modal.report.affected_item_ids)
            {
                proceed_confirmed_action_after_blocker_check(
                    s,
                    filtered_action,
                    modal.allow_nested_project_markers,
                );
            } else {
                let lang = s.gui.active_lang();
                let msg = tr(lang, "running_apps.all_skipped_notice").to_string();
                s.gui.busy = false;
                s.gui.status_message = msg.clone();
                s.gui.push_toast(
                    GuiToastLevel::Warn,
                    tr(lang, "nav.section.cleaner"),
                    msg,
                    None,
                );
            }
        }
        GuiAction::RunningAppsCancel => {
            s.gui.running_apps_modal = None;
            s.gui.pending_blocker_check = None;
            s.gui.ready_action_after_blocker_check = None;
            s.tasks.cancel_slot(TaskSlot::BlockerInspect);
            s.tasks.cancel_slot(TaskSlot::BlockerQuit);
            s.gui.busy = false;
            s.gui.status_message =
                tr(s.gui.active_lang(), "gui_m.dispatch.action_cancelled").to_string();
        }
        other => return DispatchOutcome::Unhandled(other),
    }
    DispatchOutcome::Handled
}
