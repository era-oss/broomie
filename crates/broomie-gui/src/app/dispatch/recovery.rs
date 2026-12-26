use std::path::{Path, PathBuf};

use broomie_core::recovery::{
    KeywordSearchRequest, MediaCategory, RecoveryScanConfig, RecoverySourceKind, ScanCategories,
    SecretRecoveryKey, UnlockCredential,
};
use broomie_core::{CoreCommand, Language};
use broomie_i18n::{tr, tr_fmt, tr_plural_fmt};
use rune::Tx;

use crate::app::tasks::{SpawnOutcome, TaskSlot};
use crate::app::tray_poll::{RuneAppState, schedule_toast_prune};
use crate::state::{
    ALL_MEDIA_CATEGORIES, GuiAction, GuiConfirmAction, GuiConfirmModal, GuiState, GuiToastLevel,
    RecoveryInspectorTarget, RecoverySubTab, build_acr_stitch_confirm_modal,
    build_ddrescue_fill_mode_confirm_modal, build_emergency_evacuation_confirm_modal,
    build_mp4_repair_streaming_confirm_modal, build_remote_upgrade_confirm_modal,
    build_snapper_rollback_confirm_modal, format_bytes_localized,
};

use super::*;

pub(in crate::app) fn build_recovery_undo_audit_modal(
    gui: &GuiState,
    session_id: &str,
) -> Option<GuiConfirmModal> {
    let session = gui
        .recovery
        .audit_undo_sessions
        .iter()
        .find(|s| s.session_id == session_id)?;
    if session.matched_items.is_empty() {
        return None;
    }
    let item_ids: Vec<String> = session.matched_items.iter().map(|i| i.id.clone()).collect();
    let dry_run = gui.recovery.dry_run;
    let lang = gui.active_lang();
    let dry = if dry_run {
        tr(lang, "gui_m.dispatch.dry_run_suffix")
    } else {
        ""
    };
    Some(GuiConfirmModal {
        title: tr(lang, "recovery.confirm.restore_title").to_string(),
        message: tr_plural_fmt(
            lang,
            "gui_p.recovery_undo_audit",
            item_ids.len(),
            &[
                ("id", &session.session_id),
                ("bytes", &format_bytes_localized(lang, session.total_bytes)),
                ("dry", dry),
            ],
        ),
        is_danger: false,
        requires_checkbox: false,
        danger_acknowledged: false,
        item_count: item_ids.len(),
        total_bytes: session.total_bytes,
        mode: None,
        action: GuiConfirmAction::RestoreTrashItems {
            item_ids,
            dest_dir: None,
            conflict_policy: gui.recovery.conflict_policy,
            dry_run,
        },
    })
}

pub(in crate::app) fn build_recovery_restore_trash_modal(
    gui: &GuiState,
) -> Option<GuiConfirmModal> {
    if gui.recovery.selected_trash_ids.is_empty() {
        return None;
    }
    let item_ids: Vec<String> = gui.recovery.selected_trash_ids.iter().cloned().collect();
    let total_bytes: u64 = gui
        .recovery
        .trash_items
        .iter()
        .filter(|i| gui.recovery.selected_trash_ids.contains(&i.id))
        .fold(0u64, |acc, i| acc.saturating_add(i.size_bytes));
    let lang = gui.active_lang();
    let dest_label = gui
        .recovery
        .trash_restore_dest
        .as_ref()
        .map(|p| p.display().to_string())
        .unwrap_or_else(|| tr(lang, "gui_m.dispatch.original_paths").to_string());
    let dry_run = gui.recovery.dry_run;
    let dry = if dry_run {
        tr(lang, "gui_m.dispatch.dry_run_suffix")
    } else {
        ""
    };
    Some(GuiConfirmModal {
        title: tr(lang, "recovery.confirm.restore_title").to_string(),
        message: tr_plural_fmt(
            lang,
            "gui_p.recovery_restore_trash",
            item_ids.len(),
            &[
                ("bytes", &format_bytes_localized(lang, total_bytes)),
                ("dest", &dest_label),
                ("dry", dry),
            ],
        ),
        is_danger: false,
        requires_checkbox: false,
        danger_acknowledged: false,
        item_count: item_ids.len(),
        total_bytes,
        mode: None,
        action: GuiConfirmAction::RestoreTrashItems {
            item_ids,
            dest_dir: gui.recovery.trash_restore_dest.clone(),
            conflict_policy: gui.recovery.conflict_policy,
            dry_run,
        },
    })
}

pub(in crate::app) fn build_recovery_restore_snapshot_modal(
    gui: &GuiState,
) -> Option<GuiConfirmModal> {
    let snapshot_id = gui.recovery.selected_snapshot_id.clone()?;
    let dest_dir = gui.recovery.snapshot_restore_dest.clone()?;
    if gui.recovery.selected_snapshot_paths.is_empty() {
        return None;
    }
    let rel_paths: Vec<PathBuf> = gui
        .recovery
        .selected_snapshot_paths
        .iter()
        .cloned()
        .collect();
    let dry_run = gui.recovery.dry_run;
    let lang = gui.active_lang();
    let dry = if dry_run {
        tr(lang, "gui_m.dispatch.dry_run_suffix")
    } else {
        ""
    };
    Some(GuiConfirmModal {
        title: tr(lang, "recovery.confirm.restore_title").to_string(),
        message: tr_plural_fmt(
            lang,
            "gui_p.recovery_copy_snapshot",
            rel_paths.len(),
            &[
                ("snapshot", &snapshot_id),
                ("dest", &dest_dir.display().to_string()),
                ("dry", dry),
            ],
        ),
        is_danger: false,
        requires_checkbox: false,
        danger_acknowledged: false,
        item_count: rel_paths.len(),
        total_bytes: 0,
        mode: None,
        action: GuiConfirmAction::RestoreSnapshotItems {
            snapshot_id,
            rel_paths,
            dest_dir,
            conflict_policy: gui.recovery.conflict_policy,
            dry_run,
        },
    })
}

pub(in crate::app) fn build_recovery_export_modal(gui: &GuiState) -> Option<GuiConfirmModal> {
    if !gui.recovery.can_export_candidates() {
        return None;
    }
    let session_id = gui.recovery.active_session_id.clone()?;
    let dest_dir = gui.recovery.export_dest_dir.clone()?;
    let candidate_ids: Vec<u64> = gui
        .recovery
        .selected_candidate_ids
        .iter()
        .copied()
        .collect();
    let total_bytes: u64 = gui
        .recovery
        .candidates
        .iter()
        .filter(|c| gui.recovery.selected_candidate_ids.contains(&c.id))
        .fold(0u64, |acc, c| acc.saturating_add(c.size_bytes));
    let dry_run = gui.recovery.dry_run;
    let lang = gui.active_lang();
    let dry = if dry_run {
        tr(lang, "gui_m.dispatch.dry_run_suffix")
    } else {
        ""
    };
    Some(GuiConfirmModal {
        title: tr(lang, "recovery.confirm.export_title").to_string(),
        message: tr_plural_fmt(
            lang,
            "gui_p.recovery_export_files",
            candidate_ids.len(),
            &[
                ("bytes", &format_bytes_localized(lang, total_bytes)),
                ("dest", &dest_dir.display().to_string()),
                ("dry", dry),
            ],
        ),
        is_danger: false,
        requires_checkbox: false,
        danger_acknowledged: false,
        item_count: candidate_ids.len(),
        total_bytes,
        mode: None,
        action: GuiConfirmAction::ExportRecoveryCandidates {
            session_id,
            candidate_ids,
            dest_dir,
            conflict_policy: gui.recovery.conflict_policy,
            allow_unknown_destination: gui.recovery.allow_unknown_destination,
            dry_run,
        },
    })
}

pub(in crate::app) fn build_delete_recovery_session_modal(
    lang: broomie_core::Language,
    session_id: String,
) -> GuiConfirmModal {
    GuiConfirmModal {
        title: tr(lang, "recovery.sessions.delete").to_string(),
        message: tr_fmt(
            lang,
            "gui_m.dispatch.delete_recovery_session",
            &[("id", &session_id)],
        ),
        is_danger: true,
        requires_checkbox: false,
        danger_acknowledged: false,
        item_count: 1,
        total_bytes: 0,
        mode: None,
        action: GuiConfirmAction::DeleteRecoverySession { session_id },
    }
}

pub(in crate::app) fn build_restore_vault_entry_modal(
    gui: &GuiState,
    entry_id: String,
    dest_override: Option<PathBuf>,
) -> Option<GuiConfirmModal> {
    let entry = gui
        .recovery
        .vault_entries
        .iter()
        .find(|e| e.id == entry_id)?;
    let lang = gui.active_lang();
    let dry_run = gui.recovery.dry_run;
    let dest_label = dest_override
        .as_ref()
        .map(|p| p.display().to_string())
        .unwrap_or_else(|| entry.original_path.clone());
    let dry = if dry_run {
        tr(lang, "gui_m.dispatch.dry_run_suffix")
    } else {
        ""
    };
    Some(GuiConfirmModal {
        title: tr(lang, "vault.restore").to_string(),
        message: tr_fmt(
            lang,
            "gui_m.dispatch.restore_vault_confirm",
            &[
                ("bytes", &format_bytes_localized(lang, entry.size_bytes)),
                ("dest", &dest_label),
                ("dry", dry),
            ],
        ),
        is_danger: false,
        requires_checkbox: false,
        danger_acknowledged: false,
        item_count: 1,
        total_bytes: entry.size_bytes,
        mode: None,
        action: GuiConfirmAction::RestoreVaultEntry {
            entry_id,
            dest_override,
            conflict_policy: gui.recovery.conflict_policy,
            dry_run,
        },
    })
}

pub(in crate::app) fn build_prune_vault_expired_modal(
    lang: broomie_core::Language,
) -> GuiConfirmModal {
    GuiConfirmModal {
        title: tr(lang, "vault.prune_expired").to_string(),
        message: tr(lang, "gui_m.dispatch.prune_vault_confirm").to_string(),
        is_danger: true,
        requires_checkbox: false,
        danger_acknowledged: false,
        item_count: 0,
        total_bytes: 0,
        mode: None,
        action: GuiConfirmAction::PruneVaultExpired,
    }
}

pub(in crate::app) fn build_override_failing_drive_modal(
    lang: Language,
    source: &Path,
) -> GuiConfirmModal {
    GuiConfirmModal {
        title: tr(lang, "smart.override_failing").to_string(),
        message: format!("{}\n{}", tr(lang, "smart.gate_blocked"), source.display()),
        is_danger: true,
        requires_checkbox: true,
        danger_acknowledged: false,
        item_count: 1,
        total_bytes: 0,
        mode: None,
        action: GuiConfirmAction::EnableAllowFailingDriveOverride,
    }
}

pub(in crate::app) fn recovery_scan_categories(
    selected: &std::collections::BTreeSet<MediaCategory>,
) -> Vec<MediaCategory> {
    if selected.is_empty() {
        ALL_MEDIA_CATEGORIES.to_vec()
    } else {
        selected.iter().copied().collect()
    }
}

#[inline(never)]
pub(in crate::app) fn apply_v14_sync_action(gui: &mut GuiState, action: &GuiAction) {
    let lang = gui.active_lang();
    match action {
        GuiAction::ToggleDdrescueDomainMapfile => {
            gui.recovery.ddrescue_domain_mapfile_enabled =
                !gui.recovery.ddrescue_domain_mapfile_enabled;
        }
        GuiAction::SetDdrescueDomainMapfilePath(path) => {
            gui.recovery.ddrescue_domain_mapfile_path = path.clone();
            #[cfg(feature = "rune-ui")]
            {
                let txt = path
                    .as_ref()
                    .map(|p| p.display().to_string())
                    .unwrap_or_default();
                if gui.v14_edits.ddrescue_domain_map_path.text != txt {
                    gui.v14_edits.ddrescue_domain_map_path.text = txt;
                }
            }
        }
        GuiAction::ToggleDdrescueAllocatedDomainFromFs => {
            gui.recovery.ddrescue_use_allocated_domain_from_fs =
                !gui.recovery.ddrescue_use_allocated_domain_from_fs;
        }
        GuiAction::SetDdrescueFillModeMarker(marker) => {
            gui.recovery.ddrescue_fill_mode_marker = marker.clone();
        }
        GuiAction::RequestApplyDdrescueFillMode { dry_run } => {
            if !*dry_run && gui.backend_read_only {
                let msg = tr(lang, "gui.cleaner.read_only_blocked").to_string();
                gui.status_message = msg.clone();
                gui.push_toast(
                    GuiToastLevel::Warn,
                    tr(lang, "ddrescue.fill_mode_label"),
                    msg,
                    None,
                );
                return;
            }
            if let Some(image_path) = gui.recovery.image_dest_path.clone() {
                let mapfile_path = gui
                    .recovery
                    .image_resume_map_path
                    .clone()
                    .unwrap_or_else(|| image_path.with_extension("mapfile"));
                let marker = {
                    let trimmed = gui.recovery.ddrescue_fill_mode_marker.trim();
                    if trimmed.is_empty() {
                        "BAD_SECTOR".to_string()
                    } else {
                        trimmed.to_string()
                    }
                };
                gui.confirm_modal = Some(build_ddrescue_fill_mode_confirm_modal(
                    lang,
                    image_path,
                    mapfile_path,
                    marker,
                    *dry_run,
                ));
            }
        }
        GuiAction::SetDdrescueThermalPauseCelsius(celsius) => {
            gui.recovery.ddrescue_thermal_pause_celsius = *celsius;
            gui.config.ddrescue_thermal_pause_celsius = *celsius;
            gui.settings_draft.ddrescue_thermal_pause_celsius = *celsius;
        }
        GuiAction::SetDdrescueThermalResumeCelsius(celsius) => {
            gui.recovery.ddrescue_thermal_resume_celsius = *celsius;
        }
        GuiAction::ToggleEvacuationWizard(open) => {
            gui.recovery.evacuation_wizard_open = *open;
        }
        GuiAction::SetEvacuationDestDir(dest) => {
            gui.recovery.evacuation_dest_dir = dest.clone();
        }
        GuiAction::ToggleEvacuationItem(idx) => {
            if let Some(plan) = &mut gui.recovery.evacuation_plan
                && let Some(item) = plan.items.get_mut(*idx)
            {
                item.selected = !item.selected;
                plan.total_bytes = plan
                    .items
                    .iter()
                    .filter(|i| i.selected)
                    .fold(0u64, |acc, i| acc.saturating_add(i.size_bytes));
            }
        }
        GuiAction::ToggleEvacuationDiskImageFallback => {
            gui.recovery.evacuation_include_disk_image_fallback =
                !gui.recovery.evacuation_include_disk_image_fallback;
        }
        GuiAction::RequestExecuteEmergencyEvacuation { dry_run } => {
            if !*dry_run && gui.backend_read_only {
                let msg = tr(lang, "gui.cleaner.read_only_blocked").to_string();
                gui.status_message = msg.clone();
                gui.push_toast(
                    GuiToastLevel::Warn,
                    tr(lang, "evac.wizard_title"),
                    msg,
                    None,
                );
                return;
            }
            if let Some(plan) = gui.recovery.evacuation_plan.as_deref().cloned()
                && let Some(dest_dir) = gui
                    .recovery
                    .evacuation_dest_dir
                    .clone()
                    .or_else(|| plan.dest_dir.clone())
            {
                gui.confirm_modal = Some(build_emergency_evacuation_confirm_modal(
                    lang,
                    plan,
                    dest_dir,
                    gui.recovery.allow_unknown_destination,
                    gui.recovery.evacuation_include_disk_image_fallback,
                    *dry_run,
                ));
            }
        }
        GuiAction::SetMp4MdatStrategy(strategy) => {
            gui.recovery.mp4_mdat_strategy = *strategy;
        }
        GuiAction::SetAcrOutputDir(dir) => {
            gui.recovery.acr_output_dir = dir.clone();
        }
        GuiAction::ToggleAcrIncludeLrvProxy => {
            gui.recovery.acr_include_lrv_proxy = !gui.recovery.acr_include_lrv_proxy;
        }
        GuiAction::SetMacbClusterWindowSecs(secs) => {
            gui.recovery.macb_cluster_window_secs = (*secs).max(1);
        }
        GuiAction::SetKeywordSearchQuery(q) => {
            gui.recovery.keyword_query = q.clone();
        }
        GuiAction::ToggleKeywordSearchRegex => {
            gui.recovery.keyword_use_regex = !gui.recovery.keyword_use_regex;
        }
        GuiAction::ToggleKeywordSearchFreeMap => {
            gui.recovery.keyword_use_free_map = !gui.recovery.keyword_use_free_map;
        }
        GuiAction::ToggleNsrlSkipKnownGood => {
            gui.recovery.nsrl_skip_known_good = !gui.recovery.nsrl_skip_known_good;
        }
        GuiAction::SetUnlockPassphraseDraft(s) => {
            gui.recovery.unlock_passphrase_draft = s.clone();
        }
        GuiAction::ToggleUnlockUseRecoveryKey => {
            gui.recovery.unlock_use_recovery_key = !gui.recovery.unlock_use_recovery_key;
        }
        GuiAction::SetRaidLevel(level) => {
            gui.recovery.raid_level = *level;
        }
        GuiAction::SetRaidLayout(layout) => {
            gui.recovery.raid_layout = *layout;
        }
        GuiAction::SetRaidChunkSizeBytes(bytes) => {
            gui.recovery.raid_chunk_size_bytes = (*bytes).max(512);
        }
        GuiAction::SetRaidMemberNewDraft(s) => {
            gui.recovery.raid_new_member_draft = s.clone();
        }
        GuiAction::AddRaidMemberPath(path_opt) => {
            if let Some(path) = path_opt {
                gui.recovery.raid_member_paths.push(Some(path.clone()));
                gui.recovery.raid_member_stashed_paths.push(None);
            } else {
                let draft = gui.recovery.raid_new_member_draft.trim().to_string();
                if draft.is_empty() {
                    gui.recovery.raid_member_paths.push(None);
                    gui.recovery.raid_member_stashed_paths.push(None);
                } else {
                    gui.recovery
                        .raid_member_paths
                        .push(Some(PathBuf::from(draft)));
                    gui.recovery.raid_member_stashed_paths.push(None);
                    gui.recovery.raid_new_member_draft.clear();
                    #[cfg(feature = "rune-ui")]
                    {
                        gui.v14_edits.raid_new_member.clear();
                    }
                }
            }
        }
        GuiAction::ToggleRaidMemberMissingSlot(idx) => {
            if gui.recovery.raid_member_stashed_paths.len() < gui.recovery.raid_member_paths.len() {
                gui.recovery
                    .raid_member_stashed_paths
                    .resize(gui.recovery.raid_member_paths.len(), None);
            }
            if let Some(slot) = gui.recovery.raid_member_paths.get_mut(*idx) {
                if let Some(prev_path) = slot.take() {
                    gui.recovery.raid_member_stashed_paths[*idx] = Some(prev_path);
                } else if let Some(restored) = gui.recovery.raid_member_stashed_paths[*idx].take() {
                    *slot = Some(restored);
                }
            }
        }
        GuiAction::RemoveRaidMemberSlot(idx) => {
            if *idx < gui.recovery.raid_member_paths.len() {
                gui.recovery.raid_member_paths.remove(*idx);
                if *idx < gui.recovery.raid_member_stashed_paths.len() {
                    gui.recovery.raid_member_stashed_paths.remove(*idx);
                }
            }
        }
        GuiAction::SetSnapperConfigName(cfg) => {
            gui.recovery.snapper_config_name = cfg.clone();
        }
        GuiAction::SetSnapperPreIdDraft(pre) => {
            gui.recovery.snapper_pre_id_draft = pre.clone();
        }
        GuiAction::SetSnapperPostIdDraft(post) => {
            gui.recovery.snapper_post_id_draft = post.clone();
        }
        GuiAction::SetSnapshotHistoryPattern(pattern) => {
            gui.recovery.snapshot_history_pattern = pattern.clone();
        }
        GuiAction::ToggleSnapshotHistoryRegex(regex) => {
            gui.recovery.snapshot_history_regex = *regex;
        }
        GuiAction::SetUnifiedDiffBase(base_id) => {
            gui.recovery.unified_diff_base_id = base_id.clone();
        }
        GuiAction::SetUnifiedDiffTarget(target_id) => {
            gui.recovery.unified_diff_target_id = target_id.clone();
        }
        GuiAction::RequestRollbackSnapperSnapshot {
            config_name,
            snapshot_id,
            dry_run,
        } => {
            if !*dry_run && gui.backend_read_only {
                let msg = tr(lang, "gui.cleaner.read_only_blocked").to_string();
                gui.status_message = msg.clone();
                gui.push_toast(
                    GuiToastLevel::Warn,
                    tr(lang, "snapper.rollback_btn"),
                    msg,
                    None,
                );
                return;
            }
            gui.confirm_modal = Some(build_snapper_rollback_confirm_modal(
                lang,
                config_name.clone(),
                *snapshot_id,
                *dry_run,
            ));
        }
        GuiAction::SetRemoteSshUri(uri) => {
            gui.remote_ssh_uri = uri.clone();
        }
        GuiAction::SetEcmpTargetHost(host) => {
            gui.ecmp_target_host = host.clone();
        }
        GuiAction::SetPrometheusBindDraft(bind) => {
            gui.prometheus_bind_draft = bind.clone();
        }
        GuiAction::ApplyPrometheusBindSetting => {
            let trimmed = gui.prometheus_bind_draft.trim();
            let val = (!trimmed.is_empty()).then(|| trimmed.to_string());
            gui.config.prometheus_bind = val.clone();
            gui.settings_draft.prometheus_bind = val;
        }
        GuiAction::SetRemoteUpgradeHostsDraft(hosts) => {
            gui.remote_upgrade_hosts = hosts.clone();
        }
        GuiAction::ApplyRemoteUpgrade { dry_run: false } => {
            if gui.backend_read_only {
                let msg = tr(lang, "gui.cleaner.read_only_blocked").to_string();
                gui.status_message = msg.clone();
                gui.push_toast(
                    GuiToastLevel::Warn,
                    tr(lang, "homelab.remote_upgrade_title"),
                    msg,
                    None,
                );
                return;
            }
            let hosts: Vec<String> = gui
                .remote_upgrade_hosts
                .split(',')
                .map(str::trim)
                .filter(|h| !h.is_empty())
                .map(str::to_string)
                .collect();
            if !hosts.is_empty() {
                gui.confirm_modal = Some(build_remote_upgrade_confirm_modal(lang, hosts, false));
            }
        }
        GuiAction::RunMp4RepairStreaming { dry_run: false } => {
            if gui.backend_read_only {
                let msg = tr(lang, "gui.cleaner.read_only_blocked").to_string();
                gui.status_message = msg.clone();
                gui.push_toast(
                    GuiToastLevel::Warn,
                    tr(lang, "recovery.mp4_repair.title"),
                    msg,
                    None,
                );
                return;
            }
            if let (Some(broken_path), Some(reference_path), Some(output_path)) = (
                gui.recovery.mp4_broken_path.clone(),
                gui.recovery.mp4_reference_path.clone(),
                gui.recovery.effective_mp4_output_path(),
            ) {
                gui.confirm_modal = Some(build_mp4_repair_streaming_confirm_modal(
                    lang,
                    broken_path,
                    reference_path,
                    output_path,
                    gui.recovery.mp4_mdat_strategy,
                    false,
                ));
            }
        }
        GuiAction::StitchCameraVideoAcr { dry_run: false } => {
            if gui.backend_read_only {
                let msg = tr(lang, "gui.cleaner.read_only_blocked").to_string();
                gui.status_message = msg.clone();
                gui.push_toast(GuiToastLevel::Warn, tr(lang, "acr.title"), msg, None);
                return;
            }
            if let Some(source_path) = gui.recovery.selected_source_path.clone() {
                let output_dir = gui
                    .recovery
                    .acr_output_dir
                    .clone()
                    .or_else(|| gui.recovery.export_dest_dir.clone())
                    .unwrap_or_else(|| {
                        if gui.disk_root.as_os_str().is_empty() {
                            PathBuf::from("broomie-acr-output")
                        } else {
                            gui.disk_root.join("broomie-acr-output")
                        }
                    });
                let mut options = gui.recovery.acr_stitch_options();
                options.dry_run = false;
                gui.confirm_modal = Some(build_acr_stitch_confirm_modal(
                    lang,
                    source_path,
                    output_dir,
                    options,
                    gui.recovery.active_unlocked_session_id.clone(),
                ));
            }
        }
        GuiAction::SetRmaExportFormat(fmt) => {
            gui.rma_export_format = *fmt;
            gui.status_message =
                tr_fmt(lang, "rma.format_selected_status", &[("fmt", fmt.label())]);
        }
        _ => {}
    }
}

pub(super) fn try_dispatch_headless(gui: &mut GuiState, action: GuiAction) -> DispatchOutcome {
    match action {
        GuiAction::StartDdrescueImage => {
            if gui.recovery.can_start_ddrescue() {
                gui.recovery.imaging = true;
                gui.status_message = tr(gui.active_lang(), "recovery.ddrescue.title").to_string();
            }
        }
        GuiAction::SearchLostPartitions => {
            gui.status_message = tr(gui.active_lang(), "recovery.partitions.search").to_string();
        }
        GuiAction::ScanLostPartition { .. } => {
            gui.recovery.sub_tab = RecoverySubTab::DeepScan;
            gui.recovery.scanning = true;
            gui.status_message =
                tr(gui.active_lang(), "recovery.partitions.virtual_scan").to_string();
        }
        GuiAction::RequestOverrideFailingDrive => {
            if gui.recovery.allow_failing_drive {
                gui.recovery.allow_failing_drive = false;
                gui.status_message = "Failing-drive scan override disabled".to_string();
            } else if let Some(src) = &gui.recovery.selected_source_path {
                gui.confirm_modal =
                    Some(build_override_failing_drive_modal(gui.active_lang(), src));
            }
        }
        GuiAction::RequestUndoAuditSession(session_id) => {
            if let Some(modal) = build_recovery_undo_audit_modal(gui, &session_id) {
                gui.confirm_modal = Some(modal);
            }
        }
        GuiAction::RequestRestoreSelectedTrash => {
            if let Some(modal) = build_recovery_restore_trash_modal(gui) {
                gui.confirm_modal = Some(modal);
            }
        }
        GuiAction::RequestEmptyTrash => {
            handle_request_empty_trash(gui);
        }
        GuiAction::RequestRestoreSelectedSnapshot => {
            if let Some(modal) = build_recovery_restore_snapshot_modal(gui) {
                gui.confirm_modal = Some(modal);
            }
        }
        GuiAction::RequestExportRecoveryCandidates => {
            if let Some(modal) = build_recovery_export_modal(gui) {
                gui.confirm_modal = Some(modal);
            }
        }
        GuiAction::RequestDeleteRecoverySession(session_id) => {
            gui.confirm_modal = Some(build_delete_recovery_session_modal(
                gui.active_lang(),
                session_id,
            ));
        }
        GuiAction::StartRecoveryScan => {
            if !gui.recovery.blocks_deep_scan_until_unlocked()
                && gui.recovery.selected_source_path.is_some()
            {
                gui.recovery.scanning = true;
                gui.status_message = tr(gui.active_lang(), "recovery.status.scanning").to_string();
            }
        }
        GuiAction::CancelRecoveryScan => {
            gui.recovery.scanning = false;
            gui.status_message =
                tr(gui.active_lang(), "gui_m.dispatch.recovery_scan_cancelled").to_string();
        }
        GuiAction::StartRecoveryDiskImage => {
            if gui.recovery.can_start_imaging() {
                gui.recovery.imaging = true;
                gui.status_message = tr(gui.active_lang(), "recovery.status.imaging").to_string();
            }
        }
        GuiAction::CancelRecoveryDiskImage => {
            gui.recovery.imaging = false;
            gui.status_message =
                tr(gui.active_lang(), "gui_m.dispatch.imaging_cancelled").to_string();
        }
        GuiAction::RefreshVaultEntries => {
            gui.status_message = tr(gui.active_lang(), "vault.title").to_string();
        }
        GuiAction::RequestProtectFileInVault { path, .. } => {
            gui.status_message = tr_fmt(
                gui.active_lang(),
                "gui_m.dispatch.protecting_vault",
                &[("path", &path.display().to_string())],
            );
        }
        GuiAction::RequestRestoreVaultEntry {
            entry_id,
            dest_override,
        } => {
            if let Some(modal) = build_restore_vault_entry_modal(gui, entry_id, dest_override) {
                gui.confirm_modal = Some(modal);
            }
        }
        GuiAction::RequestPruneVaultExpired => {
            gui.confirm_modal = Some(build_prune_vault_expired_modal(gui.active_lang()));
        }
        GuiAction::RunMp4Repair { dry_run } => {
            let lang = gui.active_lang();
            gui.status_message = tr_fmt(
                lang,
                "gui_m.dispatch.mp4_repair_status",
                &[
                    ("label", tr(lang, "recovery.mp4_repair.run")),
                    (
                        "dry",
                        if dry_run {
                            tr(lang, "gui_m.dispatch.dry_run_paren")
                        } else {
                            ""
                        },
                    ),
                ],
            );
        }
        GuiAction::GenerateDdrescueDomainMapfile => {
            gui.status_message = tr(gui.active_lang(), "ddrescue.domain_map_path").to_string();
        }
        GuiAction::AnalyzeDdrescueBadSectorImpact => {
            gui.status_message =
                tr(gui.active_lang(), "ddrescue.corruption_impact_btn").to_string();
        }
        GuiAction::PlanEmergencyEvacuation => {
            gui.recovery.evacuation_wizard_open = true;
            gui.status_message = tr(gui.active_lang(), "evac.scan_btn").to_string();
        }
        GuiAction::RunMp4RepairStreaming { dry_run: true } => {
            let lang = gui.active_lang();
            gui.status_message = tr_fmt(
                lang,
                "gui_m.dispatch.mp4_repair_status",
                &[
                    ("label", tr(lang, "recovery.mp4_repair.run")),
                    ("dry", tr(lang, "gui_m.dispatch.dry_run_paren")),
                ],
            );
        }
        GuiAction::StitchCameraVideoAcr { dry_run: true } => {
            let lang = gui.active_lang();
            gui.status_message = tr_fmt(
                lang,
                "gui_m.dispatch.acr_stitch_dry",
                &[
                    ("label", tr(lang, "acr.stitch_btn")),
                    ("dry", tr(lang, "gui_m.dispatch.dry_run_paren")),
                ],
            );
        }
        GuiAction::BuildRecoveryMacbTimeline => {
            gui.status_message = tr(gui.active_lang(), "forensics.macb_title").to_string();
        }
        GuiAction::SearchUnallocatedKeywords => {
            gui.status_message = tr(gui.active_lang(), "forensics.keyword_search_btn").to_string();
        }
        GuiAction::ReloadExternalCarvingRules => {
            gui.status_message = tr(gui.active_lang(), "carver_rules.reload_btn").to_string();
        }
        GuiAction::UnlockEncryptedVolume => {
            gui.status_message = tr(gui.active_lang(), "unlock.unlock_btn").to_string();
        }
        GuiAction::CloseUnlockedVolume => {
            gui.recovery.active_unlocked_session_id = None;
            gui.recovery.unlocked_volume_info = None;
            gui.recovery.clear_unlock_secret();
            gui.status_message = tr(gui.active_lang(), "unlock.close_btn").to_string();
        }
        GuiAction::ScanVirtualRaid { .. } => {
            gui.status_message = tr(gui.active_lang(), "raid.assemble_btn").to_string();
        }
        GuiAction::DiffSnapperSnapshots => {
            gui.status_message = tr(gui.active_lang(), "snapper.diff_btn").to_string();
        }
        GuiAction::SearchSnapshotHistory | GuiAction::DiffUnifiedSnapshots => {
            gui.status_message =
                tr(gui.active_lang(), "recovery.snapshots.history_title").to_string();
        }
        GuiAction::RestoreSnapshotHistoryItem { .. } => {
            gui.status_message =
                tr(gui.active_lang(), "recovery.snapshots.restore_selected").to_string();
        }
        GuiAction::ScanRemoteDiskSsh => {
            gui.status_message = tr(gui.active_lang(), "homelab.ssh_scan_btn").to_string();
        }
        GuiAction::ProbeSmartStoryAndBenchmark { .. } => {
            gui.status_message = tr(gui.active_lang(), "smart_story.title").to_string();
        }
        GuiAction::ExportRmaDiagnosticBundle { out_path } => {
            gui.status_message = tr_fmt(
                gui.active_lang(),
                "rma.export_done",
                &[("path", &out_path.display().to_string())],
            );
        }
        other => return DispatchOutcome::Unhandled(other),
    }
    DispatchOutcome::Handled
}

pub(super) fn try_dispatch_live(s: &mut RuneAppState, action: GuiAction) -> DispatchOutcome {
    match action {
        GuiAction::RefreshRecoveryTrash => {
            let _ = s.try_spawn_scan_cmd(
                TaskSlot::RecoveryMeta,
                CoreCommand::ScanTrashAndAuditUndo,
                true,
            );
        }
        GuiAction::RequestUndoAuditSession(session_id) => {
            if let Some(modal) = build_recovery_undo_audit_modal(&s.gui, &session_id) {
                s.gui.confirm_modal = Some(modal);
            }
        }
        GuiAction::ToastStackUndo { session_id, .. } => {
            if s.gui.confirm_modal.is_none() {
                if let Some(modal) = build_recovery_undo_audit_modal(&s.gui, &session_id) {
                    s.gui.confirm_modal = Some(modal);
                } else {
                    let _ = s.try_spawn_scan_cmd(
                        TaskSlot::RecoveryMeta,
                        CoreCommand::ScanTrashAndAuditUndo,
                        true,
                    );
                }
            }
        }
        GuiAction::RequestRestoreSelectedTrash => {
            if let Some(modal) = build_recovery_restore_trash_modal(&s.gui) {
                s.gui.confirm_modal = Some(modal);
            }
        }
        GuiAction::RequestEmptyTrash => {
            super::clean::request_empty_trash_live(s);
        }
        GuiAction::SetRecoverySubTab(
            RecoverySubTab::Snapshots | RecoverySubTab::DeepScan | RecoverySubTab::Imaging,
        ) => {
            s.maybe_auto_fetch_recovery_details();
        }
        GuiAction::RefreshRecoverySnapshots => {
            if s.try_spawn_scan_cmd(TaskSlot::RecoveryMeta, CoreCommand::ListSnapshots, true)
                == SpawnOutcome::Spawned
            {
                // A refresh is an explicit retry of a failed first browse (e.g. after granting FDA).
                s.last_auto_fetched_snapshot = None;
            }
        }
        GuiAction::SelectRecoverySnapshot(snapshot_id) => {
            s.last_auto_fetched_snapshot = Some(snapshot_id.clone());
            s.spawn_command(
                TaskSlot::RecoveryMeta,
                CoreCommand::BrowseSnapshotDir {
                    snapshot_id,
                    rel_path: PathBuf::new(),
                },
            );
        }
        GuiAction::BrowseSnapshotPath(rel_path) => {
            if let Some(snapshot_id) = s.gui.recovery.selected_snapshot_id.clone() {
                s.spawn_command(
                    TaskSlot::RecoveryMeta,
                    CoreCommand::BrowseSnapshotDir {
                        snapshot_id,
                        rel_path,
                    },
                );
            }
        }
        GuiAction::NavigateSnapshotParent => {
            if let Some(snapshot_id) = s.gui.recovery.selected_snapshot_id.clone() {
                let mut next_rel = s.gui.recovery.snapshot_rel_path.clone();
                next_rel.pop();
                s.spawn_command(
                    TaskSlot::RecoveryMeta,
                    CoreCommand::BrowseSnapshotDir {
                        snapshot_id,
                        rel_path: next_rel,
                    },
                );
            }
        }
        GuiAction::RequestRestoreSelectedSnapshot => {
            if let Some(modal) = build_recovery_restore_snapshot_modal(&s.gui) {
                s.gui.confirm_modal = Some(modal);
            }
        }
        GuiAction::SearchSnapshotHistory => {
            let pattern = if s.gui.recovery.snapshot_history_pattern.trim().is_empty() {
                "*".to_string()
            } else {
                s.gui.recovery.snapshot_history_pattern.trim().to_string()
            };
            let query = broomie_core::recovery::SnapshotHistoryQuery {
                pattern,
                is_regex: s.gui.recovery.snapshot_history_regex,
                provider_filter: None,
                max_results: 100,
                max_depth: 16,
            };
            let _ = s.try_spawn_scan_cmd(
                TaskSlot::RecoveryMeta,
                CoreCommand::SearchSnapshotHistory { query },
                true,
            );
        }
        GuiAction::DiffUnifiedSnapshots => {
            let base = s.gui.recovery.unified_diff_base_id.trim().to_string();
            let target = s.gui.recovery.unified_diff_target_id.trim().to_string();
            if !base.is_empty() && !target.is_empty() {
                let _ = s.try_spawn_scan_cmd(
                    TaskSlot::RecoveryMeta,
                    CoreCommand::DiffUnifiedSnapshots {
                        base_snapshot_id: base,
                        target_snapshot_id: target,
                        max_entries: 500,
                    },
                    true,
                );
            }
        }
        GuiAction::RestoreSnapshotHistoryItem {
            snapshot_id,
            rel_path,
        } => {
            if let Some(dest_dir) = s.gui.recovery.snapshot_restore_dest.clone() {
                s.spawn_command(
                    TaskSlot::RecoveryMeta,
                    CoreCommand::RestoreSnapshotItems {
                        snapshot_id,
                        rel_paths: vec![rel_path],
                        dest_dir,
                        conflict_policy: broomie_core::recovery::ConflictPolicy::Rename,
                        dry_run: false,
                    },
                );
            } else {
                s.gui.recovery.selected_snapshot_id = Some(snapshot_id);
                s.gui.recovery.selected_snapshot_paths.clear();
                s.gui.recovery.selected_snapshot_paths.insert(rel_path);
                let msg = tr(s.gui.active_lang(), "recovery.snapshots.select_dest").to_string();
                s.gui.status_message = msg;
            }
        }
        GuiAction::RefreshRecoveryDrives => {
            let _ = s.try_spawn_scan(
                TaskSlot::RecoveryMeta,
                vec![
                    CoreCommand::ListRecoveryDrives,
                    CoreCommand::SamplePredictiveSmart,
                ],
                true,
            );
        }
        GuiAction::SelectRecoverySource(source_path) => {
            s.last_auto_fetched_source = Some(source_path.clone());
            let mut cmds = vec![
                CoreCommand::InspectRecoverySource {
                    source_path: source_path.clone(),
                    unlocked_session_id: s.gui.recovery.active_unlocked_session_id.clone(),
                },
                CoreCommand::ReadRecoverySourceHex {
                    source_path: source_path.clone(),
                    offset: s.gui.recovery.sector_hex_offset,
                    length: 512,
                },
            ];
            if let Some(dest_dir) = s.gui.recovery.export_dest_dir.clone() {
                cmds.push(CoreCommand::CheckRecoveryDestination {
                    source_path: source_path.clone(),
                    dest_dir,
                });
            }
            if let Some(img_dest) = s.gui.recovery.image_dest_path.clone() {
                cmds.push(CoreCommand::CheckRecoveryDestination {
                    source_path,
                    dest_dir: img_dest,
                });
            }
            s.spawn_commands(TaskSlot::RecoveryMeta, cmds);
        }
        GuiAction::RequestOverrideFailingDrive => {
            if s.gui.recovery.allow_failing_drive {
                s.gui.recovery.allow_failing_drive = false;
                s.gui.status_message =
                    tr(s.gui.active_lang(), "gui_m.dispatch.failing_override_off").to_string();
            } else if let Some(src) = &s.gui.recovery.selected_source_path {
                s.gui.confirm_modal =
                    Some(build_override_failing_drive_modal(s.gui.active_lang(), src));
            }
        }
        GuiAction::StartRecoveryScan => {
            if !s.gui.recovery.blocks_deep_scan_until_unlocked()
                && let Some(source_path) = s.gui.recovery.selected_source_path.clone()
            {
                let categories = recovery_scan_categories(&s.gui.recovery.selected_categories);
                let cmd = CoreCommand::StartRecoveryScan {
                    source_path,
                    mode: s.gui.recovery.scan_mode,
                    categories,
                    resume_session_id: None,
                    allow_failing_drive: s.gui.recovery.allow_failing_drive,
                    unlocked_session_id: s.gui.recovery.active_unlocked_session_id.clone(),
                    nsrl_skip_known_good: Some(s.gui.recovery.nsrl_skip_known_good),
                };
                if s.try_spawn_scan_cmd(TaskSlot::RecoveryScan, cmd, true) == SpawnOutcome::Spawned
                {
                    s.gui.recovery.clear_candidates();
                    s.gui.recovery.virtual_tree.clear();
                    #[cfg(feature = "rune-ui")]
                    {
                        let lang = s.gui.active_lang();
                        s.gui.widgets.sync_recovery_tree(lang, &[]);
                        s.gui.widgets.recovery_preview_pixels = None;
                    }
                    s.gui.recovery.selected_candidate_ids.clear();
                    s.gui.recovery.focused_candidate_id = None;
                    s.gui.recovery.preview = None;
                    s.gui.status_message =
                        tr(s.gui.active_lang(), "recovery.status.scanning").to_string();
                    s.gui.recovery.scanning = true;
                }
            }
        }
        GuiAction::SubmitRecoveryScanBackgroundJob => {
            if !s.gui.recovery.blocks_deep_scan_until_unlocked()
                && let Some(source_path) = s.gui.recovery.selected_source_path.clone()
            {
                let categories = recovery_scan_categories(&s.gui.recovery.selected_categories);
                let job_label = tr_fmt(
                    s.gui.active_lang(),
                    "gui_m.dispatch.recovery_scan_job",
                    &[("path", &source_path.display().to_string())],
                );
                submit_daemon_job_helper(
                    s,
                    job_label,
                    CoreCommand::StartRecoveryScan {
                        source_path,
                        mode: s.gui.recovery.scan_mode,
                        categories,
                        resume_session_id: None,
                        allow_failing_drive: s.gui.recovery.allow_failing_drive,
                        unlocked_session_id: s.gui.recovery.active_unlocked_session_id.clone(),
                        nsrl_skip_known_good: Some(s.gui.recovery.nsrl_skip_known_good),
                    },
                );
            }
        }
        GuiAction::CancelRecoveryScan => {
            s.cancel_slot(TaskSlot::RecoveryScan);
            s.gui.status_message = tr(
                s.gui.active_lang(),
                "gui_m.dispatch.recovery_scan_cancelled",
            )
            .to_string();
        }
        GuiAction::InspectRecoveryItem(RecoveryInspectorTarget::DeepScanCandidate(
            candidate_id,
        ))
        | GuiAction::FocusRecoveryCandidate(candidate_id) => {
            if let Some(session_id) = s.gui.recovery.active_session_id.clone() {
                s.spawn_command(
                    TaskSlot::RecoveryPreview,
                    CoreCommand::PreviewRecoveryCandidate {
                        session_id,
                        candidate_id,
                        unlocked_session_id: s.gui.recovery.active_unlocked_session_id.clone(),
                    },
                );
            }
        }
        GuiAction::SetRecoveryExportDest(dest_dir) => {
            if let Some(source_path) = s.gui.recovery.selected_source_path.clone() {
                s.spawn_command(
                    TaskSlot::RecoveryMeta,
                    CoreCommand::CheckRecoveryDestination {
                        source_path,
                        dest_dir,
                    },
                );
            }
        }
        GuiAction::RequestExportRecoveryCandidates => {
            if let Some(modal) = build_recovery_export_modal(&s.gui) {
                s.gui.confirm_modal = Some(modal);
            }
        }
        GuiAction::SetRecoveryTrashRestoreDest(Some(dest_dir)) => {
            let source_path = s
                .gui
                .recovery
                .selected_trash_ids
                .iter()
                .find_map(|id| {
                    s.gui
                        .recovery
                        .trash_items
                        .iter()
                        .find(|i| i.id == *id)
                        .map(|i| i.source_trash_dir.clone())
                })
                .or_else(|| {
                    s.gui
                        .recovery
                        .trash_items
                        .first()
                        .map(|i| i.source_trash_dir.clone())
                })
                .or_else(|| {
                    s.gui
                        .recovery
                        .vault_entries
                        .first()
                        .map(|v| PathBuf::from(&v.vault_path))
                })
                .or_else(|| s.gui.recovery.selected_source_path.clone());
            if let Some(source_path) = source_path {
                s.spawn_command(
                    TaskSlot::RecoveryMeta,
                    CoreCommand::CheckRecoveryDestination {
                        source_path,
                        dest_dir,
                    },
                );
            }
        }
        GuiAction::SetRecoveryImageDest(dest_dir) => {
            if let Some(source_path) = s.gui.recovery.selected_source_path.clone() {
                s.spawn_command(
                    TaskSlot::RecoveryMeta,
                    CoreCommand::CheckRecoveryDestination {
                        source_path,
                        dest_dir,
                    },
                );
            }
        }
        GuiAction::StartRecoveryDiskImage => {
            if s.gui.recovery.can_start_imaging()
                && let (Some(source_path), Some(dest_img_path)) = (
                    s.gui.recovery.selected_source_path.clone(),
                    s.gui.recovery.image_dest_path.clone(),
                )
            {
                if s.gui.recovery.ddrescue_mode {
                    let mapfile_path = s
                        .gui
                        .recovery
                        .image_resume_map_path
                        .clone()
                        .unwrap_or_else(|| dest_img_path.with_extension("mapfile"));
                    s.gui.status_message =
                        tr(s.gui.active_lang(), "recovery.ddrescue.title").to_string();
                    s.spawn_command(
                        TaskSlot::RecoveryImage,
                        CoreCommand::CreateDdrescueImage {
                            source_path,
                            image_path: dest_img_path,
                            mapfile_path,
                            options: s.gui.recovery.ddrescue_options(),
                        },
                    );
                } else {
                    s.gui.status_message =
                        tr(s.gui.active_lang(), "recovery.status.imaging").to_string();
                    s.spawn_command(
                        TaskSlot::RecoveryImage,
                        CoreCommand::CreateDiskImage {
                            source_path,
                            dest_img_path,
                            resume_map_path: s.gui.recovery.image_resume_map_path.clone(),
                            allow_unknown_destination: s.gui.recovery.image_allow_unknown_dest,
                        },
                    );
                }
                s.gui.recovery.imaging = true;
            }
        }
        GuiAction::StartDdrescueImage => {
            if s.gui.recovery.can_start_ddrescue()
                && let (Some(source_path), Some(image_path)) = (
                    s.gui.recovery.selected_source_path.clone(),
                    s.gui.recovery.image_dest_path.clone(),
                )
            {
                let mapfile_path = s
                    .gui
                    .recovery
                    .image_resume_map_path
                    .clone()
                    .unwrap_or_else(|| image_path.with_extension("mapfile"));
                s.gui.status_message =
                    tr(s.gui.active_lang(), "recovery.ddrescue.title").to_string();
                s.spawn_command(
                    TaskSlot::RecoveryImage,
                    CoreCommand::CreateDdrescueImage {
                        source_path,
                        image_path,
                        mapfile_path,
                        options: s.gui.recovery.ddrescue_options(),
                    },
                );
                s.gui.recovery.imaging = true;
            }
        }
        GuiAction::SearchLostPartitions => {
            if let Some(source_path) = s.gui.recovery.selected_source_path.clone() {
                let _ = s.try_spawn_scan_cmd(
                    TaskSlot::RecoveryMeta,
                    CoreCommand::SearchLostPartitions { source_path },
                    true,
                );
            }
        }
        GuiAction::ScanLostPartition {
            start_offset,
            size_bytes,
        } => {
            if let Some(source_path) = s.gui.recovery.selected_source_path.clone() {
                let categories = if s.gui.recovery.selected_categories.is_empty() {
                    ScanCategories::all()
                } else {
                    ScanCategories {
                        categories: s.gui.recovery.selected_categories.clone(),
                    }
                };
                let source_kind = if source_path.extension().and_then(|e| e.to_str()) == Some("img")
                {
                    RecoverySourceKind::Image
                } else {
                    RecoverySourceKind::Volume
                };
                let config = Box::new(RecoveryScanConfig {
                    source_path: source_path.clone(),
                    source_kind,
                    mode: s.gui.recovery.scan_mode,
                    categories,
                    max_candidates: Some(5000),
                    max_file_size: None,
                    include_resident_data: true,
                });
                let cmd = CoreCommand::ScanLostPartition {
                    source_path,
                    partition_offset: start_offset,
                    partition_length: size_bytes,
                    config,
                    unlocked_session_id: s.gui.recovery.active_unlocked_session_id.clone(),
                };
                if s.try_spawn_scan_cmd(TaskSlot::RecoveryScan, cmd, true) == SpawnOutcome::Spawned
                {
                    s.gui.recovery.sub_tab = RecoverySubTab::DeepScan;
                    s.gui.recovery.clear_candidates();
                    s.gui.recovery.virtual_tree.clear();
                    #[cfg(feature = "rune-ui")]
                    {
                        let lang = s.gui.active_lang();
                        s.gui.widgets.sync_recovery_tree(lang, &[]);
                        s.gui.widgets.recovery_preview_pixels = None;
                    }
                    s.gui.recovery.selected_candidate_ids.clear();
                    s.gui.recovery.focused_candidate_id = None;
                    s.gui.recovery.preview = None;
                    s.gui.status_message =
                        tr(s.gui.active_lang(), "recovery.partitions.virtual_scan").to_string();
                    s.gui.recovery.scanning = true;
                }
            }
        }
        GuiAction::SubmitRecoveryImageBackgroundJob => {
            if s.gui.recovery.can_start_imaging()
                && let (Some(source_path), Some(dest_img_path)) = (
                    s.gui.recovery.selected_source_path.clone(),
                    s.gui.recovery.image_dest_path.clone(),
                )
            {
                if s.gui.recovery.ddrescue_mode {
                    let mapfile_path = s
                        .gui
                        .recovery
                        .image_resume_map_path
                        .clone()
                        .unwrap_or_else(|| dest_img_path.with_extension("mapfile"));
                    let job_label = tr_fmt(
                        s.gui.active_lang(),
                        "gui_m.dispatch.ddrescue_job",
                        &[("path", &source_path.display().to_string())],
                    );
                    submit_daemon_job_helper(
                        s,
                        job_label,
                        CoreCommand::CreateDdrescueImage {
                            source_path,
                            image_path: dest_img_path,
                            mapfile_path,
                            options: s.gui.recovery.ddrescue_options(),
                        },
                    );
                } else {
                    let job_label = tr_fmt(
                        s.gui.active_lang(),
                        "gui_m.dispatch.disk_image_job",
                        &[("path", &source_path.display().to_string())],
                    );
                    submit_daemon_job_helper(
                        s,
                        job_label,
                        CoreCommand::CreateDiskImage {
                            source_path,
                            dest_img_path,
                            resume_map_path: s.gui.recovery.image_resume_map_path.clone(),
                            allow_unknown_destination: s.gui.recovery.image_allow_unknown_dest,
                        },
                    );
                }
            }
        }
        GuiAction::CancelRecoveryDiskImage => {
            s.cancel_slot(TaskSlot::RecoveryImage);
            s.gui.status_message =
                tr(s.gui.active_lang(), "gui_m.dispatch.imaging_cancelled").to_string();
        }
        GuiAction::RefreshRecoverySessions => {
            s.spawn_command(
                TaskSlot::RecoveryMeta,
                CoreCommand::ListRecoverySessions { limit: 30 },
            );
        }
        GuiAction::LoadRecoverySession(session_id) => {
            s.gui.recovery.sub_tab = crate::state::RecoverySubTab::DeepScan;
            s.spawn_command(
                TaskSlot::RecoveryMeta,
                CoreCommand::LoadRecoverySession {
                    session_id,
                    category: None,
                    recoverability: None,
                    search: None,
                    limit: 500,
                    offset: 0,
                },
            );
        }
        GuiAction::ResumeRecoverySession(session_id) => {
            if !s.gui.recovery.blocks_deep_scan_until_unlocked()
                && let Some(sess) = s
                    .gui
                    .recovery
                    .sessions
                    .iter()
                    .find(|sess| sess.id == session_id)
                    .cloned()
            {
                let source_path = PathBuf::from(&sess.source_path);
                let categories = recovery_scan_categories(&s.gui.recovery.selected_categories);
                let cmd = CoreCommand::StartRecoveryScan {
                    source_path: source_path.clone(),
                    mode: s.gui.recovery.scan_mode,
                    categories,
                    resume_session_id: Some(session_id),
                    allow_failing_drive: s.gui.recovery.allow_failing_drive,
                    unlocked_session_id: s.gui.recovery.active_unlocked_session_id.clone(),
                    nsrl_skip_known_good: Some(s.gui.recovery.nsrl_skip_known_good),
                };
                if s.try_spawn_scan_cmd(TaskSlot::RecoveryScan, cmd, true) == SpawnOutcome::Spawned
                {
                    s.gui.recovery.sub_tab = crate::state::RecoverySubTab::DeepScan;
                    s.gui.recovery.selected_source_path = Some(source_path);
                    s.gui.recovery.scanning = true;
                }
            }
        }
        GuiAction::RequestDeleteRecoverySession(session_id) => {
            s.gui.confirm_modal = Some(build_delete_recovery_session_modal(
                s.gui.active_lang(),
                session_id,
            ));
        }
        GuiAction::StepRecoveryHexSector(_)
        | GuiAction::SetRecoveryHexOffset(_)
        | GuiAction::RunRecoveryHexSearch => {
            if let Some(source_path) = s.gui.recovery.selected_source_path.clone() {
                s.spawn_command(
                    TaskSlot::RecoveryMeta,
                    CoreCommand::ReadRecoverySourceHex {
                        source_path,
                        offset: s.gui.recovery.sector_hex_offset,
                        length: 512,
                    },
                );
            }
        }
        GuiAction::InspectBadSectorHeatmapBin(_) => {
            if s.gui.recovery.bad_sector_impact_reports.is_empty()
                && let (Some(sum), Some(session_id)) = (
                    s.gui.recovery.ddrescue_summary.as_ref(),
                    s.gui.recovery.active_session_id.clone(),
                )
            {
                s.spawn_command(
                    TaskSlot::RecoveryMeta,
                    CoreCommand::AnalyzeDdrescueBadSectorImpact {
                        mapfile_path: sum.mapfile_path.clone(),
                        session_id,
                    },
                );
            }
        }
        GuiAction::RefreshVaultEntries => {
            s.spawn_command(
                TaskSlot::RecoveryMeta,
                CoreCommand::ListVaultEntries { limit: 100 },
            );
        }
        GuiAction::RequestProtectFileInVault { path, watched_root } => {
            s.gui.busy = true;
            s.spawn_command(
                TaskSlot::RecoveryMeta,
                CoreCommand::ProtectFileInVault { path, watched_root },
            );
        }
        GuiAction::RequestRestoreVaultEntry {
            entry_id,
            dest_override,
        } => {
            if let Some(modal) = build_restore_vault_entry_modal(&s.gui, entry_id, dest_override) {
                s.gui.confirm_modal = Some(modal);
            }
        }
        GuiAction::RequestPruneVaultExpired => {
            s.gui.confirm_modal = Some(build_prune_vault_expired_modal(s.gui.active_lang()));
        }
        GuiAction::RunMp4Repair { dry_run } => {
            if let (Some(broken_path), Some(reference_path), Some(output_path)) = (
                s.gui.recovery.mp4_broken_path.clone(),
                s.gui.recovery.mp4_reference_path.clone(),
                s.gui.recovery.effective_mp4_output_path(),
            ) {
                s.gui.busy = true;
                s.spawn_command(
                    TaskSlot::RecoveryExport,
                    CoreCommand::RepairMp4WithReference {
                        broken_path,
                        reference_path,
                        output_path,
                        dry_run,
                    },
                );
            }
        }
        GuiAction::ScanCorruptedVideosAndElf => {
            let root = if s.gui.hygiene_scan_root.as_os_str().is_empty() {
                s.gui.disk_root.clone()
            } else {
                s.gui.hygiene_scan_root.clone()
            };
            if s.try_spawn_scan_cmd(
                TaskSlot::HygieneScan,
                CoreCommand::ScanCorruptedVideosAndElf {
                    root,
                    min_elf_bytes: 4096,
                },
                true,
            ) == SpawnOutcome::Spawned
            {
                s.gui.busy = true;
            }
        }
        GuiAction::RefreshQuarantineEntries => {
            s.spawn_command(
                TaskSlot::RecoveryExport,
                CoreCommand::ListQuarantineEntries {
                    status_filter: None,
                    limit: 500,
                },
            );
        }
        GuiAction::GenerateDdrescueDomainMapfile => {
            if let Some(source_path) = s.gui.recovery.selected_source_path.clone() {
                let output_mapfile_path = s
                    .gui
                    .recovery
                    .ddrescue_domain_mapfile_path
                    .clone()
                    .unwrap_or_else(|| {
                        s.gui
                            .recovery
                            .image_dest_path
                            .as_ref()
                            .map(|p| p.with_extension("domain.map"))
                            .unwrap_or_else(|| s.home_dir.join("broomie-domain.map"))
                    });
                s.gui.busy = true;
                s.spawn_command(
                    TaskSlot::RecoveryMeta,
                    CoreCommand::GenerateDdrescueDomainMapfile {
                        source_path,
                        output_mapfile_path,
                        rescue_allocated_only: s.gui.recovery.ddrescue_use_allocated_domain_from_fs,
                        unlocked_session_id: s.gui.recovery.active_unlocked_session_id.clone(),
                    },
                );
            }
        }
        GuiAction::AnalyzeDdrescueBadSectorImpact => {
            if let Some(session_id) = s.gui.recovery.active_session_id.clone() {
                let mapfile_path = s
                    .gui
                    .recovery
                    .image_resume_map_path
                    .clone()
                    .or_else(|| {
                        s.gui
                            .recovery
                            .image_dest_path
                            .as_ref()
                            .map(|p| p.with_extension("mapfile"))
                    })
                    .unwrap_or_else(|| s.home_dir.join("broomie-recovery.mapfile"));
                s.gui.busy = true;
                s.spawn_command(
                    TaskSlot::RecoveryMeta,
                    CoreCommand::AnalyzeDdrescueBadSectorImpact {
                        mapfile_path,
                        session_id,
                    },
                );
            }
        }
        GuiAction::PlanEmergencyEvacuation => {
            let device_id = s
                .gui
                .recovery
                .smart_transition_alert
                .as_deref()
                .map(|(d, _, _, _)| d.clone())
                .or_else(|| {
                    s.gui
                        .recovery
                        .selected_source_path
                        .as_ref()
                        .map(|p| p.display().to_string())
                })
                .unwrap_or_else(|| "default-drive".to_string());
            let source_mount = s
                .gui
                .recovery
                .selected_source_path
                .clone()
                .unwrap_or_else(|| s.home_dir.clone());
            s.gui.recovery.evacuation_wizard_open = true;
            s.gui.busy = true;
            s.spawn_command(
                TaskSlot::RecoveryMeta,
                CoreCommand::PlanEmergencyEvacuation {
                    device_id,
                    source_mount,
                    dest_dir: s.gui.recovery.evacuation_dest_dir.clone(),
                },
            );
        }
        GuiAction::RunMp4RepairStreaming { dry_run: true } => {
            if let (Some(broken_path), Some(reference_path), Some(output_path)) = (
                s.gui.recovery.mp4_broken_path.clone(),
                s.gui.recovery.mp4_reference_path.clone(),
                s.gui.recovery.effective_mp4_output_path(),
            ) {
                s.gui.busy = true;
                s.spawn_command(
                    TaskSlot::RecoveryExport,
                    CoreCommand::RepairMp4Streaming {
                        broken_path,
                        reference_path,
                        output_path,
                        strategy: s.gui.recovery.mp4_mdat_strategy,
                        dry_run: true,
                    },
                );
            }
        }
        GuiAction::StitchCameraVideoAcr { dry_run: true } => {
            if let Some(source_path) = s.gui.recovery.selected_source_path.clone() {
                let output_dir = s
                    .gui
                    .recovery
                    .acr_output_dir
                    .clone()
                    .or_else(|| s.gui.recovery.export_dest_dir.clone())
                    .unwrap_or_else(|| s.home_dir.join("broomie-acr-output"));
                let mut options = s.gui.recovery.acr_stitch_options();
                options.dry_run = true;
                s.gui.busy = true;
                s.spawn_command(
                    TaskSlot::RecoveryExport,
                    CoreCommand::StitchCameraVideoAcr {
                        source_path,
                        output_dir,
                        options,
                        unlocked_session_id: s.gui.recovery.active_unlocked_session_id.clone(),
                    },
                );
            }
        }
        GuiAction::BuildRecoveryMacbTimeline => {
            if let Some(session_id) = s.gui.recovery.active_session_id.clone() {
                s.gui.busy = true;
                s.spawn_command(
                    TaskSlot::RecoveryMeta,
                    CoreCommand::BuildRecoveryMacbTimeline {
                        session_id,
                        cluster_window_secs: s.gui.recovery.macb_cluster_window_secs,
                    },
                );
            }
        }
        GuiAction::ExportMacbTimelineCsv(out_path) => {
            if let (Some(csv), Some(rep)) = (
                s.gui.recovery.macb_csv.clone(),
                s.gui.recovery.macb_timeline.as_ref(),
            ) {
                let count_s = rep.total_events.to_string();
                let path_s = out_path.display().to_string();
                let handle = s.app_handle.clone();
                s.rt_handle.spawn_blocking(move || {
                    let write_res = std::fs::write(&out_path, csv);
                    handle.update(move |st: &mut RuneAppState, tx_upd: &mut Tx| {
                        let lang = st.gui.active_lang();
                        match write_res {
                            Ok(()) => {
                                let msg = tr_plural_fmt(
                                    lang,
                                    "gui_p.rec.macb_exported",
                                    count_s.parse::<usize>().unwrap_or(0),
                                    &[("path", &path_s)],
                                );
                                st.gui.status_message = msg.clone();
                                st.gui.push_toast(
                                    GuiToastLevel::Success,
                                    tr(lang, "forensics.macb_title"),
                                    msg,
                                    None,
                                );
                            }
                            Err(err) => {
                                st.gui.push_toast(
                                    GuiToastLevel::Error,
                                    tr(lang, "forensics.macb_title"),
                                    err.to_string(),
                                    Some(path_s),
                                );
                            }
                        }
                        schedule_toast_prune(&st.gui, tx_upd);
                    });
                });
            }
        }
        GuiAction::SearchUnallocatedKeywords => {
            let query = s.gui.recovery.keyword_query.trim().to_string();
            if !query.is_empty()
                && let Some(source_path) = s.gui.recovery.selected_source_path.clone()
            {
                let patterns: Vec<String> = if s.gui.recovery.keyword_use_regex {
                    vec![query]
                } else {
                    query
                        .split(',')
                        .map(str::trim)
                        .filter(|p| !p.is_empty())
                        .map(str::to_string)
                        .collect()
                };
                if !patterns.is_empty()
                    && s.try_spawn_scan_cmd(
                        TaskSlot::RecoveryScan,
                        CoreCommand::SearchUnallocatedKeywords {
                            source_path,
                            request: KeywordSearchRequest {
                                patterns,
                                is_regex: s.gui.recovery.keyword_use_regex,
                                case_insensitive: true,
                                context_bytes: 64,
                                max_hits: 500,
                            },
                            use_free_map: s.gui.recovery.keyword_use_free_map,
                            unlocked_session_id: s.gui.recovery.active_unlocked_session_id.clone(),
                        },
                        true,
                    ) == SpawnOutcome::Spawned
                {
                    s.gui.busy = true;
                }
            }
        }
        GuiAction::ReloadExternalCarvingRules => {
            s.gui.busy = true;
            s.spawn_command(
                TaskSlot::RecoveryMeta,
                CoreCommand::ReloadExternalCarvingRules {
                    user_path: s.gui.recovery.external_carving_rules_path.clone(),
                },
            );
        }
        GuiAction::UnlockEncryptedVolume => {
            if let Some(source_path) = s.gui.recovery.selected_source_path.clone() {
                let raw_secret = std::mem::take(&mut s.gui.recovery.unlock_passphrase_draft);
                #[cfg(feature = "rune-ui")]
                {
                    use zeroize::Zeroize;
                    s.gui.v14_edits.unlock_passphrase.text.zeroize();
                    s.gui.v14_edits.unlock_passphrase.clear();
                }
                let secret = SecretRecoveryKey::new(raw_secret);
                let credential = if s.gui.recovery.unlock_use_recovery_key {
                    UnlockCredential::RecoveryPassword(secret)
                } else {
                    UnlockCredential::Passphrase(secret)
                };
                s.gui.busy = true;
                s.spawn_command(
                    TaskSlot::RecoveryMeta,
                    CoreCommand::UnlockEncryptedVolume {
                        source_path,
                        partition_offset: None,
                        partition_length: None,
                        credential,
                    },
                );
            }
        }
        GuiAction::CloseUnlockedVolume => {
            s.gui.recovery.clear_unlock_secret();
            #[cfg(feature = "rune-ui")]
            {
                use zeroize::Zeroize;
                s.gui.v14_edits.unlock_passphrase.text.zeroize();
                s.gui.v14_edits.unlock_passphrase.clear();
            }
            if let Some(session_id) = s.gui.recovery.active_unlocked_session_id.take() {
                s.gui.recovery.unlocked_volume_info = None;
                s.spawn_command(
                    TaskSlot::RecoveryMeta,
                    CoreCommand::CloseUnlockedVolume { session_id },
                );
            }
        }
        GuiAction::ScanVirtualRaid { run_scan } => {
            let config = s.gui.recovery.virtual_raid_config();
            if !config.members.is_empty() {
                let categories = recovery_scan_categories(&s.gui.recovery.selected_categories);
                let slot = if run_scan {
                    TaskSlot::RecoveryScan
                } else {
                    TaskSlot::RecoveryMeta
                };
                if s.try_spawn_scan_cmd(
                    slot,
                    CoreCommand::ScanVirtualRaid {
                        config,
                        mode: run_scan.then_some(s.gui.recovery.scan_mode),
                        categories,
                        unlocked_session_id: s.gui.recovery.active_unlocked_session_id.clone(),
                        run_scan,
                    },
                    true,
                ) == SpawnOutcome::Spawned
                {
                    s.gui.busy = true;
                }
            }
        }
        GuiAction::DiffSnapperSnapshots => {
            let cfg = s.gui.recovery.snapper_config_name.trim().to_string();
            let pre_id = s.gui.recovery.snapper_pre_id_draft.trim().parse::<u64>();
            let post_id = s.gui.recovery.snapper_post_id_draft.trim().parse::<u64>();
            if !cfg.is_empty()
                && let (Ok(pre_id), Ok(post_id)) = (pre_id, post_id)
            {
                s.gui.busy = true;
                s.spawn_command(
                    TaskSlot::RecoveryMeta,
                    CoreCommand::DiffSnapperSnapshots {
                        config_name: cfg,
                        pre_id,
                        post_id,
                    },
                );
            }
        }
        GuiAction::ScanRemoteDiskSsh => {
            let uri = s.gui.remote_ssh_uri.trim().to_string();
            if !uri.is_empty()
                && s.try_spawn_scan_cmd(
                    TaskSlot::DiskMeta,
                    CoreCommand::ScanRemoteDiskSsh { target_uri: uri },
                    true,
                ) == SpawnOutcome::Spawned
            {
                s.gui.busy = true;
            }
        }
        GuiAction::ProbeSmartStoryAndBenchmark {
            run_benchmark,
            benchmark_dir,
        } => {
            let device_id = s
                .gui
                .recovery
                .selected_source_path
                .as_ref()
                .map(|p| p.display().to_string());
            let effective_dir = benchmark_dir.or_else(|| {
                if s.gui.disk_root.as_os_str().is_empty() {
                    Some(s.home_dir.clone())
                } else {
                    Some(s.gui.disk_root.clone())
                }
            });
            if s.try_spawn_scan_cmd(
                TaskSlot::DiskMeta,
                CoreCommand::ProbeSmartStoryAndBenchmark {
                    device_id,
                    run_benchmark,
                    benchmark_dir: effective_dir,
                },
                true,
            ) == SpawnOutcome::Spawned
            {
                s.gui.busy = true;
            }
        }
        GuiAction::ExportRmaDiagnosticBundle { out_path } => {
            let resolved_out_path = if out_path.is_relative() {
                s.backend.paths().data_dir.join("exports").join(&out_path)
            } else {
                out_path
            };
            let device_id = s
                .gui
                .recovery
                .selected_source_path
                .as_ref()
                .map(|p| p.display().to_string());
            s.gui.busy = true;
            s.spawn_command(
                TaskSlot::DiskMeta,
                CoreCommand::ExportRmaDiagnosticBundle {
                    out_path: resolved_out_path,
                    device_id,
                },
            );
        }
        GuiAction::SetDdrescueThermalPauseCelsius(_) => {
            let cfg = s.gui.config.clone();
            s.spawn_command(TaskSlot::ConfigSave, CoreCommand::SaveConfig(Box::new(cfg)));
        }
        other => return DispatchOutcome::Unhandled(other),
    }
    DispatchOutcome::Handled
}
