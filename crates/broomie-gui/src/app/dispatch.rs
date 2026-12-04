use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use broomie_core::analyzer::{BasketAddOutcome, DedupeAction, LargeOldFilter, UpgradePlan};
use broomie_core::cleaners::{CleanItem, CleanMethod, CleanerCategory, RiskLevel};
use broomie_core::platform::{ElevationCredential, ElevationPassword, OsKind, PrivilegeLevel};
use broomie_core::recovery::{
    DdrescueOptions, MediaCategory, RecoveryScanConfig, RecoverySourceKind, ScanCategories,
};
use broomie_core::{
    CoreCommand, DEFAULT_UPDATE_REPO, DeletionMode, Language, ScanProfile, ThemeKind,
    UpdatePackage, UpdateProgress, UpdateStage, format_bug_report, read_recent_log_file,
    verify_cleanup_plan,
};
use broomie_i18n::{next_language, tr};
use rune::{FileDialogOptions, Tx};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use super::tasks::{TaskSlot, build_section_commands, drain_batched_events, on_slot_cancelled};
use super::tray_poll::{
    RuneAppState, handle_pick_export_report_path, handle_pick_file, handle_pick_folder,
    handle_pick_save_disk_image, is_daemon_ipc_disconnect_error, schedule_toast_prune,
};
use crate::state::{
    ALL_MEDIA_CATEGORIES, CommandPaletteAction, ElevationTarget, GuiAction, GuiCleanAction,
    GuiConfirmAction, GuiConfirmModal, GuiElevationPrompt, GuiListKind, GuiOptimizeAction,
    GuiOptimizeConfirmOutcome, GuiSection, GuiState, GuiToastLevel, PermissionId, PermissionStatus,
    RecoverySubTab, SystemPermissionProbe, SystemPermissionsSnapshot,
    build_apply_update_confirm_modal, format_bytes, format_deletion_mode,
    grant_all_missing_permissions_with, grant_single_permission_with,
    inspect_system_permissions_with, next_autostart_toggle_target,
};
use crate::theme::BroomieTheme;

fn confirm_modal_for_clean(
    gui: &GuiState,
    items: Vec<CleanItem>,
    mode: DeletionMode,
    action: GuiConfirmAction,
) -> GuiConfirmModal {
    let lang = gui.config.lang;
    let total_bytes: u64 = items
        .iter()
        .fold(0u64, |acc, i| acc.saturating_add(i.size_bytes));
    let is_danger = matches!(mode, DeletionMode::Permanent | DeletionMode::Shred);
    GuiConfirmModal {
        title: tr(lang, "gui.modal.confirm_clean_title").to_string(),
        message: format!(
            "Execute {} on {} selected item(s) ({})?",
            format_deletion_mode(mode),
            items.len(),
            format_bytes(total_bytes)
        ),
        is_danger,
        requires_checkbox: is_danger,
        danger_acknowledged: false,
        item_count: items.len(),
        total_bytes,
        mode: Some(mode),
        action,
    }
}

fn build_recovery_undo_audit_modal(gui: &GuiState, session_id: &str) -> Option<GuiConfirmModal> {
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
    let lang = gui.config.lang;
    Some(GuiConfirmModal {
        title: tr(lang, "recovery.confirm.restore_title").to_string(),
        message: format!(
            "1-Click Undo session {}: restore {} item(s) ({}) to original paths{}?",
            session.session_id,
            item_ids.len(),
            format_bytes(session.total_bytes),
            if dry_run { " [Dry-Run]" } else { "" }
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

fn build_recovery_restore_trash_modal(gui: &GuiState) -> Option<GuiConfirmModal> {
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
    let dest_label = gui
        .recovery
        .trash_restore_dest
        .as_ref()
        .map(|p| p.display().to_string())
        .unwrap_or_else(|| "original paths".to_string());
    let dry_run = gui.recovery.dry_run;
    let lang = gui.config.lang;
    Some(GuiConfirmModal {
        title: tr(lang, "recovery.confirm.restore_title").to_string(),
        message: format!(
            "Restore {} selected Trash item(s) ({}) to {}{}?",
            item_ids.len(),
            format_bytes(total_bytes),
            dest_label,
            if dry_run { " [Dry-Run]" } else { "" }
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

fn build_recovery_restore_snapshot_modal(gui: &GuiState) -> Option<GuiConfirmModal> {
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
    let lang = gui.config.lang;
    Some(GuiConfirmModal {
        title: tr(lang, "recovery.confirm.restore_title").to_string(),
        message: format!(
            "Copy {} snapshot item(s) from {} to {}{}?",
            rel_paths.len(),
            snapshot_id,
            dest_dir.display(),
            if dry_run { " [Dry-Run]" } else { "" }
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

fn build_recovery_export_modal(gui: &GuiState) -> Option<GuiConfirmModal> {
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
    let lang = gui.config.lang;
    Some(GuiConfirmModal {
        title: tr(lang, "recovery.confirm.export_title").to_string(),
        message: format!(
            "Export {} recovered file(s) ({}) to {}{}?",
            candidate_ids.len(),
            format_bytes(total_bytes),
            dest_dir.display(),
            if dry_run { " [Dry-Run]" } else { "" }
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

fn build_delete_recovery_session_modal(
    lang: broomie_core::Language,
    session_id: String,
) -> GuiConfirmModal {
    GuiConfirmModal {
        title: tr(lang, "recovery.sessions.delete").to_string(),
        message: format!("Delete saved recovery session {session_id} and its candidate index?"),
        is_danger: true,
        requires_checkbox: false,
        danger_acknowledged: false,
        item_count: 1,
        total_bytes: 0,
        mode: None,
        action: GuiConfirmAction::DeleteRecoverySession { session_id },
    }
}

fn build_delete_install_trace_modal(
    lang: broomie_core::Language,
    id: String,
    app_name: &str,
) -> GuiConfirmModal {
    GuiConfirmModal {
        title: tr(lang, "install_trace.saved_traces").to_string(),
        message: format!("Delete saved install trace for '{app_name}' ({id})?"),
        is_danger: true,
        requires_checkbox: false,
        danger_acknowledged: false,
        item_count: 1,
        total_bytes: 0,
        mode: None,
        action: GuiConfirmAction::DeleteInstallTrace { id },
    }
}

fn build_clean_install_trace_modal(gui: &GuiState, trace_id: &str) -> Option<GuiConfirmModal> {
    let trace = gui.install_traces.iter().find(|t| t.id == trace_id)?;
    let items: Vec<CleanItem> = trace
        .added_paths
        .iter()
        .enumerate()
        .map(|(idx, p)| CleanItem {
            id: format!("install_trace:{}:{}", trace.id, idx),
            cleaner_id: "install_trace".to_string(),
            category: CleanerCategory::Remnant,
            label: format!("{} ({})", trace.app_name, p),
            path: PathBuf::from(p),
            allowed_root: None,
            size_bytes: 0,
            file_count: 1,
            risk: RiskLevel::Caution,
            method: CleanMethod::FileDelete,
            requires_elevation: None,
            selected_by_default: false,
            active_pids: Vec::new(),
            notes: Some(format!("Captured by Install Trace '{}'", trace.app_name)),
            activity: None,
        })
        .collect();
    if items.is_empty() {
        return None;
    }
    let mode = gui.deletion_mode;
    Some(confirm_modal_for_clean(
        gui,
        items.clone(),
        mode,
        GuiConfirmAction::CleanItems {
            section: GuiSection::AppsStartup,
            items,
            mode,
        },
    ))
}

fn build_restore_vault_entry_modal(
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
    Some(GuiConfirmModal {
        title: tr(lang, "vault.restore").to_string(),
        message: format!(
            "Restore vault snapshot ({}) to {dest_label}{}?",
            format_bytes(entry.size_bytes),
            if dry_run { " [Dry-Run]" } else { "" }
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

fn build_prune_vault_expired_modal(lang: broomie_core::Language) -> GuiConfirmModal {
    GuiConfirmModal {
        title: tr(lang, "vault.prune_expired").to_string(),
        message: "Remove expired Recovery Vault snapshots and reclaim vault quota space?"
            .to_string(),
        is_danger: true,
        requires_checkbox: false,
        danger_acknowledged: false,
        item_count: 0,
        total_bytes: 0,
        mode: None,
        action: GuiConfirmAction::PruneVaultExpired,
    }
}

fn build_install_community_rule_modal(
    lang: broomie_core::Language,
    filename: String,
    raw_toml: String,
) -> GuiConfirmModal {
    GuiConfirmModal {
        title: tr(lang, "rules.community_packs").to_string(),
        message: format!(
            "Validate with safety linter and install community rule pack '{filename}'?"
        ),
        is_danger: false,
        requires_checkbox: false,
        danger_acknowledged: false,
        item_count: 1,
        total_bytes: raw_toml.len() as u64,
        mode: None,
        action: GuiConfirmAction::InstallCommunityRulePack {
            filename,
            raw_toml,
            dry_run: false,
        },
    }
}

fn build_zero_loss_dedupe_modal(
    gui: &GuiState,
    action: DedupeAction,
    dry_run: bool,
) -> Option<GuiConfirmModal> {
    let groups_with_size = gui.selected_zero_loss_dedupe_groups();
    if groups_with_size.is_empty() {
        return None;
    }
    let lang = gui.active_lang();
    let item_count: usize = groups_with_size.iter().map(|(_, t, _)| t.len()).sum();
    let total_bytes: u64 = groups_with_size.iter().fold(0u64, |acc, (_, t, sz)| {
        acc.saturating_add(sz.saturating_mul(t.len() as u64))
    });
    let groups: Vec<(PathBuf, Vec<PathBuf>)> = groups_with_size
        .into_iter()
        .map(|(keep, targets, _)| (keep, targets))
        .collect();
    let (title, message, is_danger, requires_checkbox, mode) = match action {
        DedupeAction::Hardlink => (
            tr(lang, "dedupe.action_hardlink").to_string(),
            format!(
                "{}\n({item_count} file(s), {}{})",
                tr(lang, "dedupe.hardlink_warn"),
                format_bytes(total_bytes),
                if dry_run { " [Dry-Run]" } else { "" }
            ),
            true,
            true,
            None,
        ),
        DedupeAction::Trash => (
            tr(lang, "dedupe.action_trash").to_string(),
            format!(
                "Move {item_count} duplicate file(s) ({}) to Trash{}?",
                format_bytes(total_bytes),
                if dry_run { " [Dry-Run]" } else { "" }
            ),
            false,
            false,
            Some(if dry_run {
                DeletionMode::DryRun
            } else {
                DeletionMode::Trash
            }),
        ),
        DedupeAction::Reflink => (
            tr(lang, "dedupe.action_reflink").to_string(),
            format!(
                "{}\n({item_count} file(s), {})",
                tr(lang, "dedupe.reflink_desc"),
                format_bytes(total_bytes)
            ),
            false,
            false,
            None,
        ),
    };
    Some(GuiConfirmModal {
        title,
        message,
        is_danger,
        requires_checkbox,
        danger_acknowledged: false,
        item_count,
        total_bytes,
        mode,
        action: GuiConfirmAction::DedupeZeroLoss {
            groups,
            action,
            dry_run,
        },
    })
}

fn build_delete_disk_snapshot_modal(lang: Language, id: String) -> GuiConfirmModal {
    GuiConfirmModal {
        title: tr(lang, "snapshot.list").to_string(),
        message: format!("Delete saved disk snapshot `{id}`?"),
        is_danger: true,
        requires_checkbox: false,
        danger_acknowledged: false,
        item_count: 1,
        total_bytes: 0,
        mode: None,
        action: GuiConfirmAction::DeleteDiskSnapshot { id },
    }
}

fn build_override_failing_drive_modal(lang: Language, source: &Path) -> GuiConfirmModal {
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

fn build_clean_factory_reset_modal(gui: &GuiState) -> Option<GuiConfirmModal> {
    let items = gui.factory_reset_clean_items();
    if items.is_empty() {
        return None;
    }
    Some(confirm_modal_for_clean(
        gui,
        items.clone(),
        DeletionMode::Trash,
        GuiConfirmAction::CleanItems {
            section: GuiSection::AppsStartup,
            items,
            mode: DeletionMode::Trash,
        },
    ))
}

fn build_clean_forced_uninstall_modal(gui: &GuiState) -> Option<GuiConfirmModal> {
    let items = gui.forced_uninstall_clean_items();
    if items.is_empty() {
        return None;
    }
    Some(confirm_modal_for_clean(
        gui,
        items.clone(),
        DeletionMode::Trash,
        GuiConfirmAction::CleanItems {
            section: GuiSection::AppsStartup,
            items,
            mode: DeletionMode::Trash,
        },
    ))
}

fn build_scrub_metadata_modal(lang: Language, paths: Vec<PathBuf>) -> GuiConfirmModal {
    GuiConfirmModal {
        title: tr(lang, "privacy.scrub_metadata").to_string(),
        message: format!(
            "Losslessly strip EXIF, XMP, and PDF metadata tags from {} file(s)?",
            paths.len()
        ),
        is_danger: false,
        requires_checkbox: false,
        danger_acknowledged: false,
        item_count: paths.len(),
        total_bytes: 0,
        mode: None,
        action: GuiConfirmAction::ScrubFileMetadata {
            paths,
            dry_run: false,
        },
    }
}

fn build_fix_ssh_perms_modal(lang: Language, path: PathBuf) -> GuiConfirmModal {
    GuiConfirmModal {
        title: tr(lang, "privacy.fix_ssh_perms").to_string(),
        message: format!(
            "Restrict SSH private key permissions to 0600 on {}?",
            path.display()
        ),
        is_danger: false,
        requires_checkbox: false,
        danger_acknowledged: false,
        item_count: 1,
        total_bytes: 0,
        mode: None,
        action: GuiConfirmAction::FixSshKeyPermissions {
            path,
            dry_run: false,
        },
    }
}

fn build_clean_collector_basket_modal(gui: &GuiState) -> Option<GuiConfirmModal> {
    if gui.collector_basket.is_empty() {
        return None;
    }
    let items = gui.collector_basket.items().to_vec();
    let total_bytes = gui.collector_basket.total_bytes();
    let lang = gui.active_lang();
    Some(GuiConfirmModal {
        title: tr(lang, "space_lens.basket_execute").to_string(),
        message: format!(
            "Move {} staged Collector Basket item(s) ({}) to Trash?",
            items.len(),
            format_bytes(total_bytes)
        ),
        is_danger: false,
        requires_checkbox: false,
        danger_acknowledged: false,
        item_count: items.len(),
        total_bytes,
        mode: Some(DeletionMode::Trash),
        action: GuiConfirmAction::CleanCollectorBasket {
            items,
            mode: DeletionMode::Trash,
        },
    })
}

fn build_apply_universal_upgrade_modal(
    lang: Language,
    plan: &UpgradePlan,
) -> Option<GuiConfirmModal> {
    if plan.ready_count == 0 {
        return None;
    }
    Some(GuiConfirmModal {
        title: tr(lang, "upgrade.apply_ready").to_string(),
        message: format!(
            "Execute {} ready package upgrade(s) across {} checked manager(s)?{}",
            plan.ready_count,
            plan.checked_managers.len(),
            if plan.policy.pre_upgrade_snapshot {
                "\nPre-upgrade CoW snapshot hook is enabled."
            } else {
                ""
            }
        ),
        is_danger: false,
        requires_checkbox: false,
        danger_acknowledged: false,
        item_count: plan.ready_count,
        total_bytes: 0,
        mode: None,
        action: GuiConfirmAction::ApplyUniversalUpgrade {
            plan: Box::new(plan.clone()),
            dry_run: false,
        },
    })
}

fn effective_disk_root(gui: &GuiState, home_dir: &Path) -> PathBuf {
    if gui.disk_root.as_os_str().is_empty() {
        home_dir.to_path_buf()
    } else {
        gui.disk_root.clone()
    }
}

fn recovery_scan_categories(
    selected: &std::collections::BTreeSet<MediaCategory>,
) -> Vec<MediaCategory> {
    if selected.is_empty() {
        ALL_MEDIA_CATEGORIES.to_vec()
    } else {
        selected.iter().copied().collect()
    }
}

fn apply_shared_sync_action(gui: &mut GuiState, action: &GuiAction) {
    match action {
        GuiAction::Navigate(section) => {
            gui.section = *section;
            gui.close_log_detail_modal();
            if *section == GuiSection::Update {
                gui.settings_tab = crate::state::SettingsTab::UpdatesAbout;
            }
            if *section == GuiSection::Logs {
                gui.mark_logs_read();
            }
            if !section.supports_inspector() {
                gui.widgets.inspector_pane.set_open(false);
            }
            gui.status_message = format!("Loading {}...", section.label());
        }
        GuiAction::ToggleNavGroup(group) => {
            if !gui.collapsed_nav_groups.remove(group) {
                gui.collapsed_nav_groups.insert(*group);
            }
        }
        GuiAction::SetSearchQuery(q) => {
            gui.search_query = q.clone();
            gui.list_pages.clear();
            gui.rebuild_filtered_agent_cache();
        }
        GuiAction::ToggleCommandPalette => {
            gui.command_palette.open = !gui.command_palette.open;
            gui.command_palette.active_index = 0;
            if !gui.command_palette.open {
                gui.command_palette.query.clear();
                gui.widgets.palette_edit.clear();
            }
        }
        GuiAction::CloseCommandPalette => {
            gui.command_palette.open = false;
            gui.command_palette.query.clear();
            gui.widgets.palette_edit.clear();
        }
        GuiAction::SetCommandPaletteQuery(q) => {
            gui.command_palette.query = q.clone();
            gui.command_palette.active_index = 0;
        }
        GuiAction::ToggleJobsDrawer => {
            gui.jobs_drawer_open = !gui.jobs_drawer_open;
        }
        GuiAction::CloseJobsDrawer => {
            gui.jobs_drawer_open = false;
        }
        GuiAction::CancelRunningTask(slot) => {
            if *slot == TaskSlot::DiskTree {
                gui.disk_drill_scanning_path = None;
            }
            gui.running_tasks.retain(|t| t.slot != *slot);
            gui.active_slot_count = gui.running_tasks.len();
            gui.busy = !gui.running_tasks.is_empty();
            gui.status_message = format!("Cancelled {}", slot.default_label(gui.active_lang()));
        }
        GuiAction::CancelActiveSlot => {
            gui.disk_drill_scanning_path = None;
            gui.running_tasks.clear();
            gui.active_slot_count = 0;
            gui.busy = false;
            gui.status_message = "Cancelled active tasks".to_string();
        }
        GuiAction::SetListPage { kind, page } => {
            gui.list_pages.insert(*kind, *page);
        }
        GuiAction::SetDeletionMode(mode) => {
            gui.deletion_mode = *mode;
        }
        GuiAction::SetConfirmDangerAck(ack) => {
            if let Some(m) = &mut gui.confirm_modal {
                m.danger_acknowledged = *ack;
            }
        }
        GuiAction::ConfirmModalCancel => {
            gui.confirm_modal = None;
            gui.uninstall_review = None;
            gui.status_message = "Action cancelled".to_string();
        }
        GuiAction::RequestUninstallApp => {
            if let Some(app_id) = gui.open_uninstall_review_modal(false) {
                gui.status_message = format!("Reviewing uninstall for {app_id}...");
            }
        }
        GuiAction::ToggleUninstallLeftover(idx) => {
            gui.toggle_uninstall_leftover(*idx);
        }
        GuiAction::SetAllUninstallLeftovers(selected) => {
            gui.set_all_uninstall_leftovers(*selected);
        }
        GuiAction::RequestElevateItem(item_id) => {
            let mode = gui.deletion_mode;
            if gui.request_elevate_item(item_id, mode) {
                gui.widgets.clear_password();
                gui.status_message = "Administrator elevation required".to_string();
            }
        }
        GuiAction::CancelElevation => {
            gui.widgets.clear_password();
            gui.cancel_elevation_prompt();
            gui.status_message = "Elevation cancelled".to_string();
        }
        GuiAction::DismissToast(id) => {
            gui.dismiss_toast(*id);
        }
        GuiAction::OpenLogsFromToast(id) => {
            gui.dismiss_toast(*id);
            gui.section = GuiSection::Logs;
            gui.close_log_detail_modal();
            gui.mark_logs_read();
        }
        GuiAction::DismissUpdateBanner => {
            gui.update_banner_dismissed = true;
        }
        GuiAction::SetCleanerCategoryFilter(cat) => {
            gui.cleaner_category_filter = *cat;
            gui.reset_list_page(GuiListKind::Cleaner);
        }
        GuiAction::SetCleanerRiskFilter(rf) => {
            gui.cleaner_risk_filter = *rf;
            gui.reset_list_page(GuiListKind::Cleaner);
        }
        GuiAction::ToggleCleanerAdminOnly => {
            gui.cleaner_admin_only = !gui.cleaner_admin_only;
            gui.reset_list_page(GuiListKind::Cleaner);
        }
        GuiAction::ToggleCleanItem(id) => {
            gui.toggle_item_selection(id);
        }
        GuiAction::SelectSafeCleanerItems => {
            gui.select_safe_cleaner_items();
        }
        GuiAction::SelectAllCleanerItems => {
            gui.select_all_cleaner_items();
        }
        GuiAction::ToggleSelectAllCleanerItems => {
            gui.toggle_select_all_cleaner_items();
        }
        GuiAction::ClearCleanerSelection => {
            gui.clear_cleaner_selection();
        }
        GuiAction::DismissCleanBanner => {
            gui.clean_banner_visible = false;
        }
        GuiAction::SetExternalVolumeRoot(root) => {
            gui.external_volume_root = Some(root.clone());
        }
        GuiAction::ToggleExternalItem(id) => {
            gui.toggle_external_item_selection(id);
        }
        GuiAction::ToggleSelectAllExternalItems => {
            gui.toggle_select_all_external_items();
        }
        GuiAction::SetDevIdleDays(days) => {
            gui.dev_idle_days = (*days).max(1);
        }
        GuiAction::SetDevCachesSubView(sv) => {
            gui.dev_caches_subview = *sv;
        }
        GuiAction::ToggleAgentStorageEntry(id) => {
            gui.toggle_agent_storage_selection(id);
        }
        GuiAction::ToggleSelectAllAgentStorage => {
            gui.toggle_select_all_agent_storage();
        }
        GuiAction::TogglePersistenceHideVerifiedOs => {
            gui.persistence_hide_verified_os = !gui.persistence_hide_verified_os;
        }
        GuiAction::TogglePrivacyHygieneDrawer => {
            gui.privacy_hygiene_drawer_open = !gui.privacy_hygiene_drawer_open;
        }
        GuiAction::ToggleDevIncludeRecent => {
            gui.dev_include_recent = !gui.dev_include_recent;
        }
        GuiAction::SetDevSweepOption(opt) => {
            gui.dev_sweep_days = *opt;
        }
        GuiAction::SelectSafeStaleDevItems => {
            gui.select_safe_stale_dev_items();
        }
        GuiAction::ToggleSelectAllDevCacheItems => {
            gui.toggle_select_all_dev_cache_items();
        }
        GuiAction::ClearDevCacheSelection => {
            gui.clear_dev_cache_selection();
        }
        GuiAction::SetDiskSubView(sv) => {
            gui.disk_subview = *sv;
        }
        GuiAction::SetDiskRoot(root) => {
            gui.disk_root = root.clone();
            gui.disk_breadcrumb.clear();
            gui.disk_drill_scanning_path = None;
            gui.disk_drill_scanned_paths.clear();
            gui.treemap_hovered_path = None;
            gui.treemap_cache.invalidate();
        }
        GuiAction::DrillIntoDiskPath(path) => {
            gui.drill_into_disk_path(path);
        }
        GuiAction::NavigateDiskBreadcrumb(depth) => {
            gui.navigate_disk_breadcrumb(*depth);
        }
        GuiAction::SetDiskTreemapHover(hovered) => {
            gui.treemap_hovered_path = hovered.clone();
        }
        GuiAction::SetLargeMinSizeMb(mb) => {
            gui.set_large_min_size_mb(*mb);
        }
        GuiAction::SetLargeAgeFilter(af) => {
            gui.large_age_filter = *af;
        }
        GuiAction::ToggleLargeFile(path) => {
            gui.toggle_large_file_selection(path);
        }
        GuiAction::SetDupesMode(mode) => {
            gui.dupes_mode = *mode;
        }
        GuiAction::ToggleExactDuplicate(path) => {
            if !gui.toggle_exact_duplicate_selection(path) {
                gui.status_message =
                    "At least one copy in each duplicate group must be kept".to_string();
                gui.push_toast(
                    GuiToastLevel::Warn,
                    "Duplicates",
                    gui.status_message.clone(),
                    None,
                );
            }
        }
        GuiAction::ToggleHygienePath(path) => {
            gui.toggle_hygiene_selection(path);
        }
        GuiAction::SetMediaMaxDistance(d) => {
            gui.media_max_distance = (*d).min(16);
        }
        GuiAction::ToggleMediaIncludeVideo => {
            gui.media_include_video = !gui.media_include_video;
        }
        GuiAction::ToggleMediaDuplicate(path) => {
            if !gui.toggle_media_duplicate_selection(path) {
                gui.status_message =
                    "At least one copy in each duplicate group must be kept".to_string();
                gui.push_toast(
                    GuiToastLevel::Warn,
                    "Media Duplicates",
                    "At least one copy in each duplicate group must be kept",
                    None,
                );
            }
        }
        GuiAction::ToggleBrokenFile(path) => {
            gui.toggle_broken_file_selection(path);
        }
        GuiAction::SelectDiskSnapshot(id) => {
            gui.selected_disk_snapshot_id = id.clone();
        }
        GuiAction::SetDiskColorMode(mode) => {
            gui.disk_color_mode = *mode;
        }
        GuiAction::AddToCollectorBasket {
            path,
            size_bytes,
            is_dir,
        } => {
            let outcome = gui.collector_basket.add(path, *size_bytes, *is_dir);
            gui.widgets.inspector_pane.set_open(true);
            gui.status_message = match outcome {
                BasketAddOutcome::Added => {
                    format!("Staged {} in Collector Basket", path.display())
                }
                BasketAddOutcome::AlreadyPresent => {
                    format!("{} is already in Collector Basket", path.display())
                }
                BasketAddOutcome::AlreadyCoveredByAncestor => {
                    format!(
                        "{} is already covered by a parent folder in Basket",
                        path.display()
                    )
                }
                BasketAddOutcome::ReplacedChildren(n) => {
                    format!(
                        "Staged {} in Collector Basket (replaced {n} nested item(s))",
                        path.display()
                    )
                }
            };
        }
        GuiAction::RemoveFromCollectorBasket(path) => {
            gui.collector_basket.remove(path);
        }
        GuiAction::ClearCollectorBasket => {
            gui.collector_basket.clear();
            gui.status_message = "Cleared Collector Basket".to_string();
        }
        GuiAction::DismissHiddenSpaceInsightResult => {
            gui.dismiss_hidden_insight_result();
        }
        GuiAction::ToggleDomainAllowlist(domain) => {
            let trimmed = domain.trim();
            if !trimmed.is_empty() {
                let exists = gui
                    .config
                    .whitelist_domains
                    .iter()
                    .any(|d| d.eq_ignore_ascii_case(trimmed));
                if exists {
                    gui.config
                        .whitelist_domains
                        .retain(|d| !d.eq_ignore_ascii_case(trimmed));
                    gui.settings_draft
                        .whitelist_domains
                        .retain(|d| !d.eq_ignore_ascii_case(trimmed));
                } else {
                    gui.config.whitelist_domains.push(trimmed.to_string());
                    if !gui
                        .settings_draft
                        .whitelist_domains
                        .iter()
                        .any(|d| d.eq_ignore_ascii_case(trimmed))
                    {
                        gui.settings_draft
                            .whitelist_domains
                            .push(trimmed.to_string());
                    }
                }
                for entry in &mut gui.browser_domains {
                    if entry.domain.eq_ignore_ascii_case(trimmed) {
                        entry.is_allowlisted = !exists;
                    }
                }
                gui.status_message = if exists {
                    format!("Removed {trimmed} from login cookie allowlist")
                } else {
                    format!("Added {trimmed} to login cookie allowlist")
                };
            }
        }
        GuiAction::ToggleMonitorLive => {
            gui.monitor_live = !gui.monitor_live;
        }
        GuiAction::SetProcessSort(ps) => {
            gui.process_sort = *ps;
        }
        GuiAction::ToggleAgentsAnomaliesOnly => {
            gui.agents_anomalies_only = !gui.agents_anomalies_only;
            gui.reset_list_page(GuiListKind::Agents);
            gui.rebuild_filtered_agent_cache();
        }
        GuiAction::SelectAgentPid(pid) => {
            gui.selected_agent_pid = *pid;
            if pid.is_some() {
                gui.widgets.inspector_pane.set_open(true);
            }
        }
        GuiAction::SetRadarSubView(sv) => {
            gui.radar_subview = *sv;
        }
        GuiAction::SetRadarWindow(win) => {
            gui.radar_window = *win;
            gui.radar_since_hours = win.since_hours();
        }
        GuiAction::SetAuditModeFilter(f) => {
            gui.audit_mode_filter = f.clone();
        }
        GuiAction::SetAuditOutcomeFilter(f) => {
            gui.audit_outcome_filter = f.clone();
        }
        GuiAction::SelectAuditRecord(id) => {
            gui.selected_audit_id = *id;
        }
        GuiAction::SetAppsSubView(sv) => {
            gui.apps_subview = *sv;
        }
        GuiAction::SelectInstalledApp(id) => {
            gui.selected_app_id = id.clone();
            if id.is_some() {
                gui.widgets.inspector_pane.set_open(true);
            }
        }
        GuiAction::SetAppsSearchQuery(q) => {
            gui.apps_search_query = q.clone();
            gui.reset_list_page(GuiListKind::AppsInstalled);
            #[cfg(feature = "rune-ui")]
            if gui.widgets.apps_search_edit.text != *q {
                gui.widgets.apps_search_edit.text = q.clone();
            }
        }
        GuiAction::SetAppsSortBy(sort) => {
            if gui.apps_sort_by == *sort {
                gui.apps_sort_desc = !gui.apps_sort_desc;
            } else {
                gui.apps_sort_by = *sort;
                gui.apps_sort_desc = sort.default_desc();
            }
            gui.reset_list_page(GuiListKind::AppsInstalled);
        }
        GuiAction::ToggleAppsSortDir => {
            gui.apps_sort_desc = !gui.apps_sort_desc;
            gui.reset_list_page(GuiListKind::AppsInstalled);
        }
        GuiAction::SetAppsSourceFilter(src) => {
            gui.apps_source_filter = src.clone();
            gui.reset_list_page(GuiListKind::AppsInstalled);
        }
        GuiAction::ToggleUninstallKeepData => {
            gui.uninstall_keep_data = !gui.uninstall_keep_data;
        }
        GuiAction::ToggleUninstallRemnantsOnly => {
            gui.uninstall_remnants_only = !gui.uninstall_remnants_only;
        }
        GuiAction::SetOrphanConfidenceFilter(f) => {
            gui.orphan_confidence_filter = *f;
            gui.reset_list_page(GuiListKind::AppsOrphans);
        }
        GuiAction::ToggleOrphanEntry(id) => {
            gui.toggle_orphan_selection(id);
        }
        GuiAction::SetOutdatedManagerFilter(mgr) => {
            gui.outdated_manager_filter = mgr.clone();
            gui.reset_list_page(GuiListKind::AppsOutdated);
        }
        GuiAction::SetOptimizeSubView(sv) => {
            gui.optimize_subview = *sv;
        }
        GuiAction::SetOptCategoryFilter(c) => {
            gui.opt_category_filter = *c;
        }
        GuiAction::SetOptSeverityFilter(sev) => {
            gui.opt_severity_filter = *sev;
        }
        GuiAction::ToggleOptActionableOnly => {
            gui.opt_actionable_only = !gui.opt_actionable_only;
        }
        GuiAction::SelectOptimization(id) => {
            gui.select_optimization(id);
            gui.widgets.inspector_pane.set_open(true);
        }
        GuiAction::RequestApplyOptimization(id) => match gui.request_apply_optimization(id) {
            GuiOptimizeAction::NotFound => {
                gui.status_message = "Optimization not found".to_string();
            }
            GuiOptimizeAction::AdvisoryOnly => {
                gui.status_message = "Advisory optimization requires manual steps".to_string();
            }
            GuiOptimizeAction::NeedsConfirmation => {
                gui.status_message = "Review optimization command and confirm to apply".to_string();
            }
        },
        GuiAction::CancelPendingOptimization => {
            gui.cancel_pending_optimization();
            gui.status_message = "Optimization apply cancelled".to_string();
        }
        GuiAction::ToggleHygieneProfileEnabled(name) => {
            for p in &mut gui.settings_draft.hygiene_profiles {
                if &p.name == name {
                    p.enabled = !p.enabled;
                    gui.settings_dirty = true;
                }
            }
        }
        GuiAction::SetHygieneProfileInterval {
            profile_name,
            interval_hours,
        } => {
            for p in &mut gui.settings_draft.hygiene_profiles {
                if &p.name == profile_name {
                    p.interval_hours = (*interval_hours).max(1);
                    gui.settings_dirty = true;
                }
            }
        }
        GuiAction::SetSlimRoot(root) => {
            gui.slim_root = Some(root.clone());
        }
        GuiAction::ToggleSlimCandidate(path) => {
            gui.toggle_slim_selection(path);
        }
        GuiAction::SetThemePreview(theme) => {
            gui.settings_draft.theme = *theme;
            gui.settings_dirty = true;
        }
        GuiAction::SetLanguagePreview(lang) => {
            gui.settings_draft.lang = *lang;
            gui.settings_dirty = true;
        }
        GuiAction::SetDefaultScanProfile(prof) => {
            gui.settings_draft.default_profile = *prof;
            gui.settings_dirty = true;
        }
        GuiAction::SetSettingsIdleDays(days) => {
            gui.settings_draft.idle_days = (*days).max(1);
            gui.settings_dirty = true;
        }
        GuiAction::AddExcludePattern(pat) => {
            if !pat.trim().is_empty() && !gui.settings_draft.excludes.contains(pat) {
                gui.settings_draft.excludes.push(pat.clone());
                gui.settings_dirty = true;
            }
        }
        GuiAction::RemoveExcludePattern(idx) => {
            if *idx < gui.settings_draft.excludes.len() {
                gui.settings_draft.excludes.remove(*idx);
                gui.settings_dirty = true;
            }
        }
        GuiAction::AddWhitelistDomain(dom) => {
            if !dom.trim().is_empty() && !gui.settings_draft.whitelist_domains.contains(dom) {
                gui.settings_draft.whitelist_domains.push(dom.clone());
                gui.settings_dirty = true;
            }
        }
        GuiAction::RemoveWhitelistDomain(idx) => {
            if *idx < gui.settings_draft.whitelist_domains.len() {
                gui.settings_draft.whitelist_domains.remove(*idx);
                gui.settings_dirty = true;
            }
        }
        GuiAction::SetRunawayCpuPercent(pct) => {
            gui.settings_draft.runaway_cpu_percent = pct.clamp(1.0, 100.0);
            gui.settings_dirty = true;
        }
        GuiAction::SetRunawayRssMb(mb) => {
            gui.settings_draft.runaway_rss_mb = (*mb).max(64);
            gui.settings_dirty = true;
        }
        GuiAction::SetRadarIntervalMinutes(mins) => {
            gui.settings_draft.radar_interval_minutes = (*mins).max(5);
            gui.settings_dirty = true;
        }
        GuiAction::ToggleDaemonAutoStart => {
            gui.settings_draft.daemon_auto_start = !gui.settings_draft.daemon_auto_start;
            gui.settings_dirty = true;
        }
        GuiAction::SetDaemonIdleTimeoutSecs(secs) => {
            gui.settings_draft.daemon_idle_timeout_secs = *secs;
            gui.settings_dirty = true;
        }
        GuiAction::ToggleDaemonEmbedSentinel => {
            gui.settings_draft.daemon_embed_sentinel = !gui.settings_draft.daemon_embed_sentinel;
            gui.settings_dirty = true;
        }
        GuiAction::ToggleMinimizeToTray => {
            gui.settings_draft.minimize_to_tray = !gui.settings_draft.minimize_to_tray;
            gui.settings_dirty = true;
        }
        GuiAction::SetVirusTotalApiKey(raw) => {
            let trimmed = raw.trim();
            gui.settings_draft.virustotal_api_key = if trimmed.is_empty() {
                None
            } else {
                Some(trimmed.to_string())
            };
            gui.settings_dirty = true;
        }
        GuiAction::ClearVirusTotalApiKey => {
            gui.settings_draft.virustotal_api_key = None;
            gui.settings_dirty = true;
            gui.widgets.clear_vt_api_key();
        }
        GuiAction::SetMinReleaseAgeDays(days) => {
            gui.settings_draft.min_release_age_days = *days;
            gui.settings_dirty = true;
        }
        GuiAction::TogglePreUpgradeSnapshot => {
            gui.settings_draft.pre_upgrade_snapshot = !gui.settings_draft.pre_upgrade_snapshot;
            gui.settings_dirty = true;
        }
        GuiAction::TogglePacketBandwidthProbe => {
            gui.settings_draft.enable_packet_bandwidth_probe =
                !gui.settings_draft.enable_packet_bandwidth_probe;
            gui.settings_dirty = true;
        }
        GuiAction::SetInstallTraceAppName(name) => {
            gui.install_trace_app_name = name.clone();
        }
        GuiAction::SetVaultProtectPath(path) => {
            gui.recovery.vault_protect_path = if path.as_os_str().is_empty() {
                None
            } else {
                Some(path.clone())
            };
            #[cfg(feature = "rune-ui")]
            {
                let disp = path.to_string_lossy().into_owned();
                if gui.widgets.vault_protect_path_edit.text != disp {
                    gui.widgets.vault_protect_path_edit.text = disp;
                }
            }
        }
        GuiAction::ToggleVaultEnabled => {
            gui.settings_draft.vault_config.enabled = !gui.settings_draft.vault_config.enabled;
            gui.settings_dirty = true;
        }
        GuiAction::SetVaultMaxQuotaMb(mb) => {
            let clamped = (*mb).max(64);
            gui.settings_draft.vault_config.max_total_bytes = clamped.saturating_mul(1024 * 1024);
            gui.settings_dirty = true;
        }
        GuiAction::SetVaultRetentionDays(days) => {
            gui.settings_draft.vault_config.retention_days = (*days).max(1);
            gui.settings_dirty = true;
        }
        GuiAction::SetMp4BrokenPath(path) => {
            gui.recovery.mp4_broken_path = if path.as_os_str().is_empty() {
                None
            } else {
                Some(path.clone())
            };
            #[cfg(feature = "rune-ui")]
            {
                let disp = path.to_string_lossy().into_owned();
                if gui.widgets.mp4_broken_path_edit.text != disp {
                    gui.widgets.mp4_broken_path_edit.text = disp;
                }
            }
        }
        GuiAction::SetMp4ReferencePath(path) => {
            gui.recovery.mp4_reference_path = if path.as_os_str().is_empty() {
                None
            } else {
                Some(path.clone())
            };
            #[cfg(feature = "rune-ui")]
            {
                let disp = path.to_string_lossy().into_owned();
                if gui.widgets.mp4_reference_path_edit.text != disp {
                    gui.widgets.mp4_reference_path_edit.text = disp;
                }
            }
        }
        GuiAction::SetMp4OutputPath(path) => {
            gui.recovery.mp4_output_path = if path.as_os_str().is_empty() {
                None
            } else {
                Some(path.clone())
            };
            #[cfg(feature = "rune-ui")]
            {
                let disp = path.to_string_lossy().into_owned();
                if gui.widgets.mp4_output_path_edit.text != disp {
                    gui.widgets.mp4_output_path_edit.text = disp;
                }
            }
        }
        GuiAction::ToggleSmartCareScheduleEnabled => {
            gui.settings_draft.smart_care_schedule.enabled =
                !gui.settings_draft.smart_care_schedule.enabled;
            gui.settings_dirty = true;
        }
        GuiAction::ToggleSmartCareDeferBattery => {
            gui.settings_draft.smart_care_schedule.defer_on_battery =
                !gui.settings_draft.smart_care_schedule.defer_on_battery;
            gui.settings_dirty = true;
        }
        GuiAction::ToggleSmartCareDeferActiveAgents => {
            gui.settings_draft
                .smart_care_schedule
                .defer_when_agents_active = !gui
                .settings_draft
                .smart_care_schedule
                .defer_when_agents_active;
            gui.settings_dirty = true;
        }
        GuiAction::SetSmartCareQuietHours { start, end } => {
            gui.settings_draft.smart_care_schedule.quiet_hours_start = start.map(|h| h % 24);
            gui.settings_draft.smart_care_schedule.quiet_hours_end = end.map(|h| h % 24);
            gui.settings_dirty = true;
        }
        GuiAction::SetSmartCareLowDiskThreshold(pct) => {
            gui.settings_draft
                .smart_care_schedule
                .low_disk_alert_free_percent = (*pct).min(95);
            gui.settings_dirty = true;
        }
        GuiAction::SetCleanerMlXml(xml) => {
            gui.cleanerml_xml_draft = xml.clone();
            #[cfg(feature = "rune-ui")]
            if gui.widgets.cleanerml_xml_edit.text != *xml {
                gui.widgets.cleanerml_xml_edit.text = xml.clone();
            }
        }
        GuiAction::SetCommunityRuleFilename(name) => {
            gui.community_rule_filename = name.clone();
            #[cfg(feature = "rune-ui")]
            if gui.widgets.community_rule_filename_edit.text != *name {
                gui.widgets.community_rule_filename_edit.text = name.clone();
            }
        }
        GuiAction::SetCommunityRuleToml(toml) => {
            gui.community_rule_toml_draft = toml.clone();
            #[cfg(feature = "rune-ui")]
            if gui.widgets.community_rule_toml_edit.text != *toml {
                gui.widgets.community_rule_toml_edit.text = toml.clone();
            }
        }
        GuiAction::ResetSettingsDraft => {
            gui.settings_draft = gui.config.clone();
            gui.settings_dirty = false;
            gui.widgets.clear_vt_api_key();
        }
        GuiAction::SetAutoStartMode(mode) => {
            gui.selected_autostart_mode = *mode;
        }
        GuiAction::SetLogFilter(filter) => {
            gui.set_log_filter(*filter);
            gui.reset_list_page(GuiListKind::Logs);
        }
        GuiAction::SelectLog(id) => {
            gui.select_log(*id);
            gui.open_log_detail_modal();
        }
        GuiAction::CloseLogDetailModal => {
            gui.close_log_detail_modal();
        }
        GuiAction::ClearLogs => {
            gui.clear_diagnostics();
            gui.status_message = "Diagnostic logs cleared".to_string();
        }
        GuiAction::SetRecoverySubTab(tab) => {
            gui.recovery.sub_tab = *tab;
        }
        GuiAction::SetRecoveryViewMode(mode) => {
            gui.recovery.view_mode = *mode;
        }
        GuiAction::ToggleRecoveryDryRun => {
            gui.recovery.dry_run = !gui.recovery.dry_run;
        }
        GuiAction::SetRecoveryConflictPolicy(policy) => {
            gui.recovery.conflict_policy = *policy;
        }
        GuiAction::SetRecoveryTrashSearch(q) => {
            gui.recovery.trash_search = q.clone();
        }
        GuiAction::ToggleTrashItem(id) => {
            if !gui.recovery.selected_trash_ids.remove(id) {
                gui.recovery.selected_trash_ids.insert(id.clone());
            }
        }
        GuiAction::SelectAllTrashItems => {
            let visible_ids: Vec<String> = gui
                .recovery
                .filtered_trash_items(&gui.search_query)
                .into_iter()
                .map(|i| i.id.clone())
                .collect();
            for id in visible_ids {
                gui.recovery.selected_trash_ids.insert(id);
            }
        }
        GuiAction::ClearTrashSelection => {
            gui.recovery.selected_trash_ids.clear();
        }
        GuiAction::SetRecoveryTrashRestoreDest(dest) => {
            gui.recovery.trash_restore_dest = dest.clone();
        }
        GuiAction::SelectRecoverySnapshot(id) => {
            gui.recovery.selected_snapshot_id = Some(id.clone());
            gui.recovery.snapshot_rel_path = PathBuf::new();
            gui.recovery.selected_snapshot_paths.clear();
        }
        GuiAction::ToggleSnapshotEntry(rel) => {
            if !gui.recovery.selected_snapshot_paths.remove(rel) {
                gui.recovery.selected_snapshot_paths.insert(rel.clone());
            }
        }
        GuiAction::SetRecoverySnapshotRestoreDest(dest) => {
            gui.recovery.snapshot_restore_dest = dest.clone();
        }
        GuiAction::SelectRecoverySource(path) => {
            gui.recovery.selected_source_path = Some(path.clone());
            gui.recovery.inspection = None;
            gui.recovery.dest_check = None;
            gui.recovery.image_dest_check = None;
            gui.recovery.allow_unknown_destination = false;
            gui.recovery.image_allow_unknown_dest = false;
            gui.recovery.allow_failing_drive = false;
        }
        GuiAction::SetRecoveryAllowFailingDrive(allow) => {
            gui.recovery.allow_failing_drive = *allow;
        }
        GuiAction::SetRecoveryScanMode(mode) => {
            gui.recovery.scan_mode = *mode;
        }
        GuiAction::ToggleRecoveryCategory(cat) => {
            if !gui.recovery.selected_categories.remove(cat) {
                gui.recovery.selected_categories.insert(*cat);
            }
        }
        GuiAction::SetSettingsTab(tab) => {
            gui.settings_tab = *tab;
        }
        GuiAction::SetMonitorSubView(sub) => {
            gui.monitor_subview = *sub;
        }
        GuiAction::ToggleSidebarVibrancy => {
            gui.sidebar_vibrancy = !gui.sidebar_vibrancy;
        }
        GuiAction::ToggleInspector => {
            if gui.section.supports_inspector() {
                gui.widgets.inspector_pane.toggle();
            }
        }
        GuiAction::ClearRecoveryCategories => {
            gui.recovery.selected_categories.clear();
        }
        GuiAction::SetRecoveryCandidateSearch(q) => {
            gui.recovery.candidate_search = q.clone();
        }
        GuiAction::SetRecoveryRecoverabilityFilter(f) => {
            gui.recovery.recoverability_filter = f.clone();
        }
        GuiAction::ToggleRecoveryCandidate(id) => {
            if !gui.recovery.selected_candidate_ids.remove(id) {
                gui.recovery.selected_candidate_ids.insert(*id);
            }
        }
        GuiAction::SelectAllRecoveryCandidates => {
            let visible: Vec<u64> = gui
                .recovery
                .filtered_candidates(&gui.search_query)
                .into_iter()
                .map(|c| c.id)
                .collect();
            for id in visible {
                gui.recovery.selected_candidate_ids.insert(id);
            }
        }
        GuiAction::ClearRecoveryCandidates => {
            gui.recovery.selected_candidate_ids.clear();
        }
        GuiAction::FocusRecoveryCandidate(id) => {
            gui.recovery.focused_candidate_id = Some(*id);
        }
        GuiAction::SetRecoveryExportDest(dest) => {
            gui.recovery.export_dest_dir = Some(dest.clone());
            gui.recovery.allow_unknown_destination = false;
            #[cfg(feature = "rune-ui")]
            {
                gui.widgets.recovery_export_dest_edit.text = dest.display().to_string();
            }
        }
        GuiAction::ToggleRecoveryAllowUnknownDest => {
            gui.recovery.allow_unknown_destination = !gui.recovery.allow_unknown_destination;
        }
        GuiAction::SetRecoveryImageDest(dest) => {
            gui.recovery.image_dest_path = Some(dest.clone());
            gui.recovery.image_allow_unknown_dest = false;
            #[cfg(feature = "rune-ui")]
            {
                gui.widgets.recovery_image_dest_edit.text = dest.display().to_string();
            }
        }
        GuiAction::SetRecoveryImageMapPath(map_path) => {
            gui.recovery.image_resume_map_path = map_path.clone();
        }
        GuiAction::ToggleRecoveryImageAllowUnknownDest => {
            gui.recovery.image_allow_unknown_dest = !gui.recovery.image_allow_unknown_dest;
        }
        GuiAction::ToggleDdrescueMode => {
            gui.recovery.ddrescue_mode = !gui.recovery.ddrescue_mode;
        }
        GuiAction::SetDdrescueRetries(retries) => {
            gui.recovery.ddrescue_retries = (*retries).min(10);
        }
        GuiAction::StepRecoveryHexSector(delta) => {
            if *delta == 0 {
                gui.recovery.sector_hex_offset = 0;
            } else if *delta < 0 {
                let step = delta.unsigned_abs().saturating_mul(512);
                gui.recovery.sector_hex_offset =
                    gui.recovery.sector_hex_offset.saturating_sub(step);
            } else {
                let step = (*delta as u64).saturating_mul(512);
                gui.recovery.sector_hex_offset =
                    gui.recovery.sector_hex_offset.saturating_add(step);
            }
            #[cfg(feature = "rune-ui")]
            {
                gui.widgets.recovery_hex_offset_edit.text =
                    gui.recovery.sector_hex_offset.to_string();
            }
        }
        GuiAction::SetRecoveryHexOffset(off) => {
            gui.recovery.sector_hex_offset = *off;
            #[cfg(feature = "rune-ui")]
            {
                gui.widgets.recovery_hex_offset_edit.text = off.to_string();
            }
        }
        _ => {}
    }
}

pub(super) fn handle_request_clean_media_duplicates(gui: &mut GuiState) {
    let mode = DeletionMode::Trash;
    match gui.begin_clean_media_duplicates(mode) {
        GuiCleanAction::NothingSelected => {
            gui.status_message = "No media duplicates selected".to_string();
        }
        GuiCleanAction::NeedsElevation => {
            gui.status_message = "Administrator elevation required".to_string();
        }
        GuiCleanAction::Ready(items) => {
            gui.status_message = format!("Ready to trash {} media duplicate(s)", items.len());
            gui.confirm_modal = Some(confirm_modal_for_clean(
                gui,
                items.clone(),
                mode,
                GuiConfirmAction::CleanMediaDuplicates { items, mode },
            ));
        }
    }
}

fn selected_orphan_clean_items(gui: &GuiState) -> Vec<CleanItem> {
    gui.orphaned_app_data
        .iter()
        .filter(|o| gui.selected_orphan_ids.contains(&o.id))
        .map(|o| broomie_core::cleaners::CleanItem {
            id: format!("orphan:{}", o.id),
            cleaner_id: "uninstaller.orphan".to_string(),
            label: format!("Orphan ({}): {}", o.app_guess, o.path.display()),
            path: o.path.clone(),
            allowed_root: o.path.parent().map(std::path::Path::to_path_buf),
            size_bytes: o.size_bytes,
            file_count: 1,
            category: broomie_core::cleaners::CleanerCategory::Remnant,
            risk: broomie_core::cleaners::RiskLevel::Moderate,
            method: broomie_core::cleaners::CleanMethod::FileDelete,
            selected_by_default: false,
            requires_elevation: None,
            active_pids: Vec::new(),
            activity: None,
            notes: Some(o.reason.clone()),
        })
        .collect()
}

pub(super) fn handle_request_clean_orphans(gui: &mut GuiState) {
    let items = selected_orphan_clean_items(gui);
    let mode = DeletionMode::Trash;
    if !items.is_empty() {
        gui.confirm_modal = Some(confirm_modal_for_clean(
            gui,
            items.clone(),
            mode,
            GuiConfirmAction::CleanOrphans { items, mode },
        ));
    }
}

pub(crate) fn dispatch_headless(gui: &mut GuiState, tx: &mut Tx, action: GuiAction) {
    apply_shared_sync_action(gui, &action);
    match action {
        GuiAction::RefreshActiveSection => {
            gui.status_message = format!("Refreshing {}...", gui.section.label());
        }
        GuiAction::ToggleAutoStart => {
            let (next_enabled, _) = next_autostart_toggle_target(gui);
            gui.status_message = if next_enabled {
                "Enabling Start with System...".to_string()
            } else {
                "Disabling Start with System...".to_string()
            };
        }
        GuiAction::ToggleSentinelService => {
            let installed = gui
                .sentinel_status
                .as_ref()
                .is_some_and(|st| st.service_installed);
            gui.status_message = if installed {
                "Uninstalling Sentinel service...".to_string()
            } else {
                "Installing opt-in Sentinel service...".to_string()
            };
        }
        GuiAction::RequestCleanCleaner => {
            let mode = gui.deletion_mode;
            match gui.begin_clean_section(GuiSection::Cleaner, mode) {
                GuiCleanAction::NothingSelected => {
                    gui.status_message = "No items selected in Cleaner".to_string();
                }
                GuiCleanAction::NeedsElevation => {
                    gui.status_message = "Administrator elevation required".to_string();
                }
                GuiCleanAction::Ready(items) => {
                    gui.confirm_modal = Some(confirm_modal_for_clean(
                        gui,
                        items.clone(),
                        mode,
                        GuiConfirmAction::CleanItems {
                            section: GuiSection::Cleaner,
                            items,
                            mode,
                        },
                    ));
                }
            }
        }
        GuiAction::RequestCleanMediaDuplicates => {
            handle_request_clean_media_duplicates(gui);
        }
        GuiAction::RequestCleanOrphans => {
            handle_request_clean_orphans(gui);
        }
        GuiAction::ConfirmPendingOptimization => match gui.confirm_pending_optimization() {
            GuiOptimizeConfirmOutcome::NonePending => {
                gui.status_message = "No pending optimization to apply".to_string();
            }
            GuiOptimizeConfirmOutcome::NeedsElevation => {
                gui.status_message = "Administrator elevation required".to_string();
            }
            GuiOptimizeConfirmOutcome::Ready(rec) => {
                gui.status_message = format!("Applying optimization: {}...", rec.title);
            }
        },
        GuiAction::CopyText {
            text: payload,
            toast_message,
        } => {
            tx.copy(payload);
            gui.status_message = toast_message;
        }
        GuiAction::ScanDiskRoot => {
            gui.status_message = "Scanning disk usage...".to_string();
        }
        GuiAction::ScanExactDuplicates => {
            gui.status_message = "Scanning duplicates & hygiene...".to_string();
        }
        GuiAction::SmartCareScan => {
            gui.status_message = "Running Smart Care scan...".to_string();
        }
        GuiAction::SmartCareRunSafeFixes => {
            gui.status_message = "Running Smart Care safe fixes...".to_string();
        }
        GuiAction::CopyBugReport => {
            if let Some(entry) = gui.selected_diagnostic() {
                let report = format_bug_report(entry, &gui.profile);
                tx.copy(report);
                gui.status_message = tr(gui.config.lang, "gui.logs.copied_toast").to_string();
            }
        }
        GuiAction::CheckForUpdates => {
            gui.update_checking = true;
            gui.status_message = tr(gui.config.lang, "update.checking").to_string();
        }
        GuiAction::RefreshPermissions => {
            let mut snap = SystemPermissionsSnapshot::baseline_for_profile(
                &gui.profile,
                gui.touchid_status.as_ref(),
            );
            snap.folders_probed = gui.permissions_snapshot.folders_probed;
            snap.last_action_note = Some(match gui.active_lang() {
                Language::En => "Refreshed permission readiness status.".to_string(),
                Language::Vi => "Đã làm mới trạng thái quyền truy cập.".to_string(),
            });
            gui.permissions_snapshot = snap;
            gui.status_message = gui
                .permissions_snapshot
                .last_action_note
                .clone()
                .unwrap_or_default();
        }
        GuiAction::GrantPermission(id) => {
            if id == PermissionId::TouchIdSudo
                && matches!(gui.profile.os, OsKind::MacOs { .. })
                && !gui.touchid_status.as_ref().is_some_and(|t| t.enabled)
            {
                if gui.profile.privilege == PrivilegeLevel::User {
                    gui.widgets.clear_password();
                    gui.elevation_prompt = Some(GuiElevationPrompt {
                        target: ElevationTarget::TouchId {
                            enabled: true,
                            dry_run: false,
                        },
                        items: Vec::new(),
                        elevated_items: Vec::new(),
                        optimization: None,
                        mode: None,
                        password_supported: gui.profile.supports_password_elevation(),
                        error: None,
                        attempts: 0,
                        submitting: false,
                    });
                }
                gui.status_message = "Requesting Touch ID for sudo setup...".to_string();
                return;
            }
            if matches!(
                id,
                PermissionId::UserFolders | PermissionId::RemovableVolumes
            ) {
                gui.permissions_snapshot.folders_probed = true;
            }
            let lang = gui.active_lang();
            let note = match lang {
                Language::En => format!("Requested permission: {}", id.title(lang)),
                Language::Vi => format!("Đã yêu cầu quyền: {}", id.title(lang)),
            };
            if let Some(entry) = gui
                .permissions_snapshot
                .entries
                .iter_mut()
                .find(|e| e.id == id)
                && matches!(
                    id,
                    PermissionId::UserFolders | PermissionId::RemovableVolumes
                )
                && entry.status == PermissionStatus::PromptOnRequest
            {
                entry.status = PermissionStatus::Granted;
            }
            gui.permissions_snapshot.last_action_note = Some(note.clone());
            gui.status_message = note;
        }
        GuiAction::GrantAllPermissions => {
            gui.permissions_snapshot.folders_probed = true;
            let lang = gui.active_lang();
            for entry in &mut gui.permissions_snapshot.entries {
                if matches!(
                    entry.id,
                    PermissionId::UserFolders | PermissionId::RemovableVolumes
                ) && entry.status == PermissionStatus::PromptOnRequest
                {
                    entry.status = PermissionStatus::Granted;
                }
            }
            let note = match lang {
                Language::En => format!(
                    "Requested all missing permissions ({}/{} ready).",
                    gui.permissions_snapshot.granted_count(),
                    gui.permissions_snapshot.applicable_count()
                ),
                Language::Vi => format!(
                    "Đã yêu cầu tất cả quyền còn thiếu ({}/{} sẵn sàng).",
                    gui.permissions_snapshot.granted_count(),
                    gui.permissions_snapshot.applicable_count()
                ),
            };
            gui.permissions_snapshot.last_action_note = Some(note.clone());
            gui.status_message = note;
        }
        GuiAction::ApplyVerifiedUpdate => {
            open_update_confirm_if_available(gui);
        }
        GuiAction::CheckAndUpdate => {
            if !open_update_confirm_if_available(gui) && !gui.update_applying {
                gui.update_prompt_after_check = true;
                gui.update_checking = true;
                gui.status_message = tr(gui.config.lang, "update.checking").to_string();
            }
        }
        GuiAction::RestartAfterUpdate => {
            gui.status_message = tr(gui.config.lang, "update.restarting").to_string();
        }
        GuiAction::ConfirmModalExecute => {
            if let Some(modal) = gui.confirm_modal.take() {
                let selected_leftovers = gui.uninstall_review.take().map(|r| r.selected_paths());
                match modal.action {
                    GuiConfirmAction::UninstallApp { app_identifier, .. } => {
                        let count = selected_leftovers.as_ref().map_or(0, Vec::len);
                        gui.status_message = format!(
                            "Confirmed uninstall for {app_identifier} ({count} leftover item(s))..."
                        );
                    }
                    GuiConfirmAction::ApplyUpdate => {
                        gui.update_applying = true;
                        gui.update_progress = Some(UpdateProgress::stage(
                            UpdateStage::Checking,
                            tr(gui.config.lang, "update.stage.checking"),
                        ));
                        gui.status_message = tr(gui.config.lang, "update.applying").to_string();
                    }
                    GuiConfirmAction::RestoreTrashItems { .. }
                    | GuiConfirmAction::RestoreSnapshotItems { .. } => {
                        gui.status_message =
                            tr(gui.config.lang, "recovery.status.restored").to_string();
                    }
                    GuiConfirmAction::ExportRecoveryCandidates { .. } => {
                        gui.recovery.exporting = true;
                        gui.status_message =
                            tr(gui.config.lang, "recovery.status.exporting").to_string();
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
                        gui.status_message =
                            tr(gui.config.lang, "smart.override_failing").to_string();
                    }
                    GuiConfirmAction::ScrubFileMetadata { paths, dry_run } => {
                        gui.status_message = format!(
                            "Scrubbing metadata on {} file(s){}...",
                            paths.len(),
                            if dry_run { " (dry-run)" } else { "" }
                        );
                    }
                    GuiConfirmAction::FixSshKeyPermissions { path, dry_run } => {
                        gui.status_message = format!(
                            "Fixing SSH permissions on {}{}...",
                            path.display(),
                            if dry_run { " (dry-run)" } else { "" }
                        );
                    }
                    GuiConfirmAction::CleanCollectorBasket { items, mode } => {
                        for item in &items {
                            gui.collector_basket.remove(&item.path);
                        }
                        gui.status_message = format!(
                            "Cleaning {} basket item(s) ({})...",
                            items.len(),
                            format_deletion_mode(mode)
                        );
                    }
                    GuiConfirmAction::ApplyUniversalUpgrade { plan, dry_run } => {
                        gui.status_message = format!(
                            "Applying {} universal upgrade(s){}...",
                            plan.ready_count,
                            if dry_run { " (dry-run)" } else { "" }
                        );
                    }
                    GuiConfirmAction::DeleteInstallTrace { id } => {
                        gui.install_traces.retain(|t| t.id != id);
                        gui.status_message = format!("Deleted install trace {id}");
                    }
                    GuiConfirmAction::RestoreVaultEntry {
                        entry_id, dry_run, ..
                    } => {
                        gui.status_message = format!(
                            "Restoring vault entry {entry_id}{}...",
                            if dry_run { " (dry-run)" } else { "" }
                        );
                    }
                    GuiConfirmAction::PruneVaultExpired => {
                        gui.status_message =
                            "Pruning expired Recovery Vault entries...".to_string();
                    }
                    GuiConfirmAction::InstallCommunityRulePack {
                        filename, dry_run, ..
                    } => {
                        gui.status_message = format!(
                            "Installing community rule '{filename}'{}...",
                            if dry_run { " (dry-run)" } else { "" }
                        );
                    }
                    GuiConfirmAction::RunHiddenSpaceInsightCleanup {
                        insight_id, label, ..
                    } => {
                        if gui.hidden_insight_running.is_some() {
                            gui.status_message =
                                tr(gui.active_lang(), "disk.hidden_insight_busy").to_string();
                        } else {
                            gui.hidden_insight_running = Some(insight_id);
                            gui.last_hidden_insight_result = None;
                            gui.status_message = format!("Running cleanup for {label}...");
                        }
                    }
                    _ => {}
                }
            }
        }
        GuiAction::RequestDedupeZeroLoss { action } => {
            let groups = gui.selected_zero_loss_dedupe_groups();
            if groups.is_empty() {
                gui.status_message = "No duplicates selected".to_string();
            } else if action == DedupeAction::Reflink {
                gui.status_message = tr(gui.config.lang, "dedupe.action_reflink").to_string();
            } else {
                let dry_run = gui.deletion_mode == DeletionMode::DryRun;
                gui.confirm_modal = build_zero_loss_dedupe_modal(gui, action, dry_run);
            }
        }
        GuiAction::RequestDeleteDiskSnapshot(id) => {
            gui.confirm_modal = Some(build_delete_disk_snapshot_modal(gui.config.lang, id));
        }
        GuiAction::InspectVolumeSpaceBreakdown => {
            gui.status_message = tr(gui.active_lang(), "space_lens.breakdown_title").to_string();
        }
        GuiAction::RequestCleanCollectorBasket => {
            if let Some(modal) = build_clean_collector_basket_modal(gui) {
                gui.confirm_modal = Some(modal);
            } else {
                gui.status_message = tr(gui.active_lang(), "space_lens.basket_empty").to_string();
            }
        }
        GuiAction::RequestCleanHiddenSpaceInsight(idx) => {
            if let Err(msg) = gui.request_clean_hidden_space_insight(idx) {
                gui.push_toast(GuiToastLevel::Warn, "Hidden Space Insights", msg, None);
            }
        }
        GuiAction::ReviewHiddenSpaceInsight(idx) => {
            if let Some(broomie_core::HiddenSpaceInsightGuidance::ReviewInLargeOld {
                path,
                min_age_days,
            }) = gui.hidden_space_insight_guidance(idx)
            {
                gui.review_old_downloads_insight(path, min_age_days);
            }
        }
        GuiAction::PlanUniversalUpgrade => {
            gui.status_message = tr(gui.active_lang(), "upgrade.preview_plan").to_string();
        }
        GuiAction::RequestApplyUniversalUpgrade { dry_run } => {
            if let Some(plan) = gui.filtered_universal_upgrade_plan() {
                if dry_run {
                    gui.status_message = format!(
                        "Dry-run universal upgrade ({} ready item(s))...",
                        plan.ready_count
                    );
                } else if let Some(modal) =
                    build_apply_universal_upgrade_modal(gui.active_lang(), &plan)
                {
                    gui.confirm_modal = Some(modal);
                } else {
                    gui.status_message = "No ready upgrades in plan".to_string();
                }
            }
        }
        GuiAction::ExportMachineBundle { .. } => {
            gui.status_message = tr(gui.active_lang(), "upgrade.bundle_export").to_string();
        }
        GuiAction::DiffMachineBundles { .. } => {
            gui.status_message = tr(gui.active_lang(), "upgrade.bundle_diff").to_string();
        }
        GuiAction::StartDdrescueImage => {
            if gui.recovery.can_start_imaging() {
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
        GuiAction::RefreshProcessBandwidth => {
            gui.status_message = tr(gui.active_lang(), "telemetry.bandwidth.title").to_string();
        }
        GuiAction::RefreshDeepSensors => {
            gui.status_message = tr(gui.active_lang(), "telemetry.sensors.title").to_string();
        }
        GuiAction::RefreshBootProfile => {
            gui.status_message = tr(gui.active_lang(), "telemetry.boot.title").to_string();
        }
        GuiAction::RequestCleanFactoryResetRemnants => {
            if let Some(modal) = build_clean_factory_reset_modal(gui) {
                gui.confirm_modal = Some(modal);
            }
        }
        GuiAction::RequestCleanForcedUninstallRemnants => {
            if let Some(modal) = build_clean_forced_uninstall_modal(gui) {
                gui.confirm_modal = Some(modal);
            }
        }
        GuiAction::RequestOverrideFailingDrive => {
            if gui.recovery.allow_failing_drive {
                gui.recovery.allow_failing_drive = false;
                gui.status_message = "Failing-drive scan override disabled".to_string();
            } else if let Some(src) = &gui.recovery.selected_source_path {
                gui.confirm_modal = Some(build_override_failing_drive_modal(gui.config.lang, src));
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
                gui.config.lang,
                session_id,
            ));
        }
        GuiAction::StartRecoveryScan => {
            if !gui.recovery.is_source_locked_encrypted()
                && gui.recovery.selected_source_path.is_some()
            {
                gui.recovery.scanning = true;
                gui.status_message = tr(gui.config.lang, "recovery.status.scanning").to_string();
            }
        }
        GuiAction::CancelRecoveryScan => {
            gui.recovery.scanning = false;
            gui.status_message = "Recovery scan cancelled".to_string();
        }
        GuiAction::StartRecoveryDiskImage => {
            if gui.recovery.can_start_imaging() {
                gui.recovery.imaging = true;
                gui.status_message = tr(gui.config.lang, "recovery.status.imaging").to_string();
            }
        }
        GuiAction::CancelRecoveryDiskImage => {
            gui.recovery.imaging = false;
            gui.status_message = "Disk imaging cancelled".to_string();
        }
        GuiAction::RequestCleanAiOrphans => {
            let items = gui.ai_model_orphan_clean_items();
            let mode = gui.deletion_mode;
            if items.is_empty() {
                gui.status_message = "No orphaned AI model blobs to clean".to_string();
            } else {
                gui.confirm_modal = Some(confirm_modal_for_clean(
                    gui,
                    items.clone(),
                    mode,
                    GuiConfirmAction::CleanItems {
                        section: GuiSection::DevCaches,
                        items,
                        mode,
                    },
                ));
            }
        }
        GuiAction::RequestCleanAgentStorage => {
            let items = gui.selected_agent_storage_clean_items();
            let mode = gui.deletion_mode;
            if items.is_empty() {
                gui.status_message = "No agent storage entries selected".to_string();
            } else {
                gui.confirm_modal = Some(confirm_modal_for_clean(
                    gui,
                    items.clone(),
                    mode,
                    GuiConfirmAction::CleanItems {
                        section: GuiSection::DevCaches,
                        items,
                        mode,
                    },
                ));
            }
        }
        GuiAction::RequestCleanOrphanedWorktrees => {
            let items = gui.orphaned_worktree_clean_items();
            let mode = gui.deletion_mode;
            if items.is_empty() {
                gui.status_message = "No orphaned Git worktrees to clean".to_string();
            } else {
                gui.confirm_modal = Some(confirm_modal_for_clean(
                    gui,
                    items.clone(),
                    mode,
                    GuiConfirmAction::CleanItems {
                        section: GuiSection::DevCaches,
                        items,
                        mode,
                    },
                ));
            }
        }
        GuiAction::RequestCleanOsTraces => {
            let items = gui.os_trace_clean_items();
            let mode = gui.deletion_mode;
            if items.is_empty() {
                gui.status_message = "No cleanable OS activity traces found".to_string();
            } else {
                gui.confirm_modal = Some(confirm_modal_for_clean(
                    gui,
                    items.clone(),
                    mode,
                    GuiConfirmAction::CleanItems {
                        section: GuiSection::Cleaner,
                        items,
                        mode,
                    },
                ));
            }
        }
        GuiAction::RequestFixSshKeyPermissions { path, dry_run } => {
            if dry_run {
                gui.status_message =
                    format!("Dry-run SSH permission check on {}...", path.display());
            } else {
                gui.confirm_modal = Some(build_fix_ssh_perms_modal(gui.active_lang(), path));
            }
        }
        GuiAction::RequestScrubFileMetadata { paths, dry_run } => {
            if paths.is_empty() {
                gui.status_message = "No files selected for metadata scrub".to_string();
            } else if dry_run {
                gui.status_message =
                    format!("Dry-run metadata scrub on {} file(s)...", paths.len());
            } else {
                gui.confirm_modal = Some(build_scrub_metadata_modal(gui.active_lang(), paths));
            }
        }
        GuiAction::GenerateCleanupPlan => {
            gui.status_message = tr(gui.active_lang(), "plan.title").to_string();
        }
        GuiAction::DryRunCleanupPlan => {
            gui.status_message = tr(gui.active_lang(), "plan.apply_dry_run").to_string();
        }
        GuiAction::ScanAiModels => {
            gui.status_message = "Scanning local AI/LLM models...".to_string();
        }
        GuiAction::DedupeAiClusterReflink { .. } => {
            gui.status_message = tr(gui.active_lang(), "ai_models.dedupe_reflink").to_string();
        }
        GuiAction::ScanAgentStorage => {
            gui.status_message = "Scanning coding agent storage...".to_string();
        }
        GuiAction::ScanGitHygiene => {
            gui.status_message = "Scanning Git worktree & repository hygiene...".to_string();
        }
        GuiAction::ScanDevInfra => {
            gui.status_message = "Scanning Mobile SDKs, containers, and VM disks...".to_string();
        }
        GuiAction::AuditPersistence | GuiAction::TogglePersistenceHideVerifiedOs => {
            gui.status_message = "Auditing persistence & code signatures...".to_string();
        }
        GuiAction::LookupVirusTotalHash(_) => {
            gui.status_message = tr(gui.active_lang(), "persistence.vt_lookup").to_string();
        }
        GuiAction::ScanOsTraces => {
            gui.status_message = "Scanning OS activity traces...".to_string();
        }
        GuiAction::AuditSecretHygiene => {
            gui.status_message = "Auditing secret hygiene (redacted)...".to_string();
        }
        GuiAction::AuditPrivacyPermissions => {
            gui.status_message = "Auditing application privacy permissions...".to_string();
        }
        GuiAction::ProbeVolumeSanitization => {
            gui.status_message = "Probing volume sanitization profile...".to_string();
        }
        GuiAction::InspectFileMetadata(path) => {
            gui.status_message = format!("Inspecting metadata for {}...", path.display());
        }
        GuiAction::CaptureInstallBaseline { label } => {
            gui.status_message = format!("Capturing install baseline '{label}'...");
        }
        GuiAction::DiffInstallTrace { app_name } => {
            gui.status_message = format!("Diffing install changes for '{app_name}'...");
        }
        GuiAction::RefreshInstallTraces => {
            gui.status_message = tr(gui.active_lang(), "install_trace.saved_traces").to_string();
        }
        GuiAction::RequestDeleteInstallTrace(id) => {
            let app_name = gui
                .install_traces
                .iter()
                .find(|t| t.id == id)
                .map(|t| t.app_name.clone())
                .unwrap_or_else(|| id.clone());
            gui.confirm_modal = Some(build_delete_install_trace_modal(
                gui.active_lang(),
                id,
                &app_name,
            ));
        }
        GuiAction::CleanInstallTrace(id) => {
            if let Some(modal) = build_clean_install_trace_modal(gui, &id) {
                gui.confirm_modal = Some(modal);
            } else {
                gui.status_message = "No added files to clean in this trace".to_string();
            }
        }
        GuiAction::RefreshVaultEntries => {
            gui.status_message = tr(gui.active_lang(), "vault.title").to_string();
        }
        GuiAction::RequestProtectFileInVault { path, .. } => {
            gui.status_message = format!("Protecting {} in Recovery Vault...", path.display());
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
            gui.status_message = format!(
                "{}{}...",
                tr(gui.active_lang(), "recovery.mp4_repair.run"),
                if dry_run { " (dry-run)" } else { "" }
            );
        }
        GuiAction::RefreshSpaceReclaimedAnalytics { days } => {
            gui.status_message = format!("Loading space-reclaimed analytics ({days}d)...");
        }
        GuiAction::EvaluateSmartCareContext => {
            gui.status_message = "Evaluating Smart Care context policy...".to_string();
        }
        GuiAction::ImportCleanerMlXml { source_label, .. } => {
            gui.status_message = format!("Linting CleanerML '{source_label}'...");
        }
        GuiAction::InstallCommunityRulePack {
            filename,
            raw_toml,
            dry_run,
        } => {
            if dry_run {
                gui.status_message = format!("Dry-run linting rule pack '{filename}'...");
            } else {
                gui.confirm_modal = Some(build_install_community_rule_modal(
                    gui.active_lang(),
                    filename,
                    raw_toml,
                ));
            }
        }
        GuiAction::InspectPackageDiskOwnership => {
            gui.status_message = tr(gui.active_lang(), "pkg_lens.title").to_string();
        }
        _ => {}
    }
    schedule_toast_prune(gui, tx);
}

pub(super) fn dispatch_live(s: &mut RuneAppState, tx: &mut Tx, action: GuiAction) {
    apply_shared_sync_action(&mut s.gui, &action);

    match action {
        GuiAction::Navigate(section) => {
            if section == GuiSection::Recovery && s.gui.recovery.loaded_once {
                s.sync_task_state();
                s.sync_tray_menu();
                schedule_toast_prune(&s.gui, tx);
                return;
            }
            if section == GuiSection::Disk {
                s.gui.disk_drill_scanning_path = None;
                s.gui.disk_drill_scanned_paths.clear();
            }
            let (slot, cmds) = build_section_commands(&s.gui, &s.home_dir, section);
            s.gui.busy = true;
            s.spawn_commands(slot, cmds);
            if section == GuiSection::Update {
                s.gui.update_checking = true;
            }
            if section == GuiSection::Settings {
                s.refresh_daemon_jobs_async();
                spawn_permissions_task(
                    s,
                    PermissionsTaskOp::Inspect {
                        probe_folders: false,
                    },
                );
            }
            s.gui.active_slot_count = s.tasks.active_count();
        }
        GuiAction::SetSettingsTab(tab) => {
            if tab == crate::state::SettingsTab::Permissions {
                spawn_permissions_task(
                    s,
                    PermissionsTaskOp::Inspect {
                        probe_folders: s.gui.permissions_snapshot.folders_probed,
                    },
                );
            }
            if tab == crate::state::SettingsTab::UpdatesAbout
                && s.gui.update_check.is_none()
                && !s.gui.update_checking
            {
                s.spawn_command(
                    TaskSlot::Update,
                    CoreCommand::CheckUpdate {
                        repo: DEFAULT_UPDATE_REPO.to_string(),
                        target_package: UpdatePackage::Gui,
                        force: false,
                        current_version: Some(env!("CARGO_PKG_VERSION").to_string()),
                    },
                );
                s.gui.update_checking = true;
                s.gui.active_slot_count = s.tasks.active_count();
            }
        }
        GuiAction::RefreshActiveSection => {
            let section = s.gui.section;
            if section == GuiSection::Update
                || (section == GuiSection::Settings
                    && s.gui.settings_tab == crate::state::SettingsTab::UpdatesAbout)
            {
                s.spawn_command(
                    TaskSlot::Update,
                    CoreCommand::CheckUpdate {
                        repo: DEFAULT_UPDATE_REPO.to_string(),
                        target_package: UpdatePackage::Gui,
                        force: true,
                        current_version: Some(env!("CARGO_PKG_VERSION").to_string()),
                    },
                );
                s.gui.update_checking = true;
                s.gui.status_message = tr(s.gui.config.lang, "update.checking").to_string();
                if section == GuiSection::Settings {
                    s.refresh_daemon_jobs_async();
                }
                s.gui.active_slot_count = s.tasks.active_count();
            } else {
                if section == GuiSection::Disk {
                    s.gui.disk_drill_scanning_path = None;
                    s.gui.disk_drill_scanned_paths.clear();
                }
                if matches!(section, GuiSection::Cleaner | GuiSection::DevCaches) {
                    s.gui.clean_banner_visible = false;
                    s.gui.cleaner_item_outcomes.clear();
                }
                let (slot, cmds) = build_section_commands(&s.gui, &s.home_dir, section);
                s.gui.busy = true;
                s.gui.status_message = format!("Refreshing {}...", section.label());
                s.spawn_commands(slot, cmds);
                if section == GuiSection::Settings {
                    s.refresh_daemon_jobs_async();
                    spawn_permissions_task(
                        s,
                        PermissionsTaskOp::Inspect {
                            probe_folders: s.gui.permissions_snapshot.folders_probed,
                        },
                    );
                }
                s.gui.active_slot_count = s.tasks.active_count();
            }
        }
        GuiAction::CancelActiveSlot => {
            for slot in s.tasks.cancel_all() {
                on_slot_cancelled(&mut s.gui, slot);
            }
            for slot in [
                TaskSlot::Update,
                TaskSlot::RecoveryScan,
                TaskSlot::RecoveryImage,
                TaskSlot::RecoveryExport,
                TaskSlot::Mutation,
            ] {
                on_slot_cancelled(&mut s.gui, slot);
            }
            s.sync_task_state();
            s.gui.disk_drill_scanning_path = None;
            s.gui.busy = !s.gui.running_tasks.is_empty();
            s.gui.status_message = "Cancelled active tasks".to_string();
        }
        GuiAction::CancelRunningTask(slot) => {
            if slot == TaskSlot::DiskTree {
                s.gui.disk_drill_scanning_path = None;
            }
            s.cancel_slot(slot);
            s.gui.status_message = format!("Cancelled {}", slot.default_label(s.gui.active_lang()));
        }
        GuiAction::ToggleJobsDrawer => {
            if s.gui.jobs_drawer_open {
                s.tasks.last_jobs_poll = Instant::now();
                s.refresh_daemon_jobs_async();
                tx.wake_after(Duration::from_secs(1));
            }
        }
        GuiAction::ExecutePaletteAction(act) => {
            s.gui.command_palette.open = false;
            s.gui.command_palette.query.clear();
            s.gui.widgets.palette_edit.clear();
            match act {
                CommandPaletteAction::Navigate(sec) => {
                    dispatch_live(s, tx, GuiAction::Navigate(sec))
                }
                CommandPaletteAction::RefreshCurrentSection => {
                    dispatch_live(s, tx, GuiAction::RefreshActiveSection)
                }
                CommandPaletteAction::SmartCareScan => {
                    dispatch_live(s, tx, GuiAction::SmartCareScan)
                }
                CommandPaletteAction::TakeJunkSnapshot => {
                    dispatch_live(s, tx, GuiAction::TakeJunkSnapshot)
                }
                CommandPaletteAction::OpenJobsDrawer => {
                    s.gui.jobs_drawer_open = true;
                    s.tasks.last_jobs_poll = Instant::now();
                    s.refresh_daemon_jobs_async();
                    tx.wake_after(Duration::from_secs(1));
                }
                CommandPaletteAction::CheckForUpdates => {
                    dispatch_live(s, tx, GuiAction::CheckForUpdates);
                }
                CommandPaletteAction::ExportCleanReport => {
                    dispatch_live(s, tx, GuiAction::PickExportReportPath);
                }
                CommandPaletteAction::CycleTheme => {
                    let all = [
                        ThemeKind::Adaptive,
                        ThemeKind::Catppuccin,
                        ThemeKind::TokyoNight,
                        ThemeKind::Gruvbox,
                        ThemeKind::Dracula,
                        ThemeKind::Nord,
                        ThemeKind::HighContrast,
                    ];
                    let current = s.gui.active_theme();
                    let idx = all.iter().position(|&t| t == current).unwrap_or(0);
                    let next = all[(idx + 1) % all.len()];
                    dispatch_live(s, tx, GuiAction::SetThemePreview(next));
                }
                CommandPaletteAction::ToggleLanguage => {
                    let next = next_language(s.gui.active_lang());
                    dispatch_live(s, tx, GuiAction::SetLanguagePreview(next));
                }
                CommandPaletteAction::SampleProcessBandwidth => {
                    dispatch_live(s, tx, GuiAction::Navigate(GuiSection::Monitor));
                    dispatch_live(s, tx, GuiAction::RefreshProcessBandwidth);
                }
                CommandPaletteAction::SampleDeepSensors => {
                    dispatch_live(s, tx, GuiAction::Navigate(GuiSection::Monitor));
                    dispatch_live(s, tx, GuiAction::RefreshDeepSensors);
                }
                CommandPaletteAction::ProfileBootTime => {
                    dispatch_live(s, tx, GuiAction::Navigate(GuiSection::Monitor));
                    dispatch_live(s, tx, GuiAction::RefreshBootProfile);
                }
            }
        }
        GuiAction::SetThemePreview(tk) => {
            let resolved = BroomieTheme::resolve(tk, false);
            tx.set_color_scheme(resolved.color_scheme());
        }
        GuiAction::ResetSettingsDraft => {
            let resolved = BroomieTheme::resolve(s.gui.config.theme, false);
            tx.set_color_scheme(resolved.color_scheme());
            s.ensure_tray();
        }
        GuiAction::SetAutoStartMode(mode) => {
            if s.gui
                .auto_start_status
                .as_ref()
                .is_some_and(|st| st.enabled && st.mode != mode)
            {
                s.spawn_command(
                    TaskSlot::Startup,
                    CoreCommand::SetAutoStart {
                        enabled: true,
                        mode,
                    },
                );
            }
        }
        GuiAction::ToggleMinimizeToTray => {
            s.ensure_tray();
            if s.gui.active_minimize_to_tray() && s.tray.is_none() {
                s.gui.push_toast(
                    GuiToastLevel::Warn,
                    "System Tray",
                    "System tray is unavailable in this desktop session; closing the window will quit normally.",
                    None,
                );
            }
        }
        GuiAction::ConfirmModalExecute => {
            let Some(modal) = s.gui.confirm_modal.take() else {
                return;
            };
            execute_confirmed_action(s, modal.action);
        }
        GuiAction::SubmitPasswordElevation => {
            submit_password_elevation(s);
        }
        GuiAction::SubmitNativeElevation => {
            submit_native_elevation(s);
        }
        GuiAction::CopyText {
            text: payload,
            toast_message,
        } => {
            tx.copy(payload);
            s.gui
                .push_toast(GuiToastLevel::Info, "Clipboard", toast_message, None);
        }
        GuiAction::CopyBugReport => {
            if let Some(entry) = s.gui.selected_diagnostic() {
                let report = format_bug_report(entry, &s.gui.profile);
                tx.copy(report);
                s.gui.push_toast(
                    GuiToastLevel::Success,
                    "Logs",
                    tr(s.gui.config.lang, "gui.logs.copied_toast"),
                    None,
                );
            }
        }
        GuiAction::PickFolder(target) => handle_pick_folder(s, tx, target),
        GuiAction::PickFile(target) => handle_pick_file(s, tx, target),
        GuiAction::PickSaveDiskImage => handle_pick_save_disk_image(s, tx),
        GuiAction::PickExportReportPath => handle_pick_export_report_path(s, tx),
        GuiAction::SmartCareScan => {
            s.gui.busy = true;
            s.tasks
                .spawn_command(TaskSlot::CleanerScan, CoreCommand::RunSmartCareScan);
        }
        GuiAction::SmartCarePreviewDryRun => {
            if let Some(report) = &s.gui.smart_care_report {
                s.tasks.spawn_command(
                    TaskSlot::Mutation,
                    CoreCommand::ApplySmartCareSafe {
                        items: report.safe_clean_items.clone(),
                        dry_run: true,
                    },
                );
            }
        }
        GuiAction::SmartCareRunSafeFixes => {
            let Some(report) = &s.gui.smart_care_report else {
                s.gui.status_message = "Run Smart Care scan first".to_string();
                return;
            };
            let items = report.safe_clean_items.clone();
            if items.is_empty() {
                s.gui.status_message = "No safe Smart Care items to fix".to_string();
                return;
            }
            let total_bytes = report.safe_reclaimable_bytes;
            s.gui.confirm_modal = Some(GuiConfirmModal {
                title: tr(s.gui.config.lang, "modal.confirm_smart_care_title").to_string(),
                message: format!(
                    "Move {} safe item(s) ({}) to Trash?",
                    items.len(),
                    format_bytes(total_bytes)
                ),
                is_danger: false,
                requires_checkbox: false,
                danger_acknowledged: false,
                item_count: items.len(),
                total_bytes,
                mode: Some(DeletionMode::Trash),
                action: GuiConfirmAction::SmartCareApply {
                    items,
                    dry_run: false,
                },
            });
        }
        GuiAction::ToggleAutoStart => {
            let (enabled, mode) = next_autostart_toggle_target(&s.gui);
            s.tasks.spawn_command(
                TaskSlot::Startup,
                CoreCommand::SetAutoStart { enabled, mode },
            );
        }
        GuiAction::RequestCleanCleaner => {
            let mode = s.gui.deletion_mode;
            if let GuiCleanAction::Ready(items) =
                s.gui.begin_clean_section(GuiSection::Cleaner, mode)
            {
                s.gui.confirm_modal = Some(confirm_modal_for_clean(
                    &s.gui,
                    items.clone(),
                    mode,
                    GuiConfirmAction::CleanItems {
                        section: GuiSection::Cleaner,
                        items,
                        mode,
                    },
                ));
            }
        }
        GuiAction::ScanExternalVolume => {
            if let Some(root) = s.gui.external_volume_root.clone() {
                s.gui.clean_banner_visible = false;
                s.gui.cleaner_item_outcomes.clear();
                s.tasks.spawn_command(
                    TaskSlot::ExternalScan,
                    CoreCommand::ScanExternalVolume { root },
                );
            }
        }
        GuiAction::RequestCleanExternalVolume => {
            let items = s.gui.selected_external_clean_items();
            let mode = s.gui.deletion_mode;
            if !items.is_empty() {
                s.gui.confirm_modal = Some(confirm_modal_for_clean(
                    &s.gui,
                    items.clone(),
                    mode,
                    GuiConfirmAction::CleanExternalVolume { items, mode },
                ));
            }
        }
        GuiAction::ScanDevCaches => {
            s.gui.clean_banner_visible = false;
            s.gui.cleaner_item_outcomes.clear();
            s.tasks.spawn_command(
                TaskSlot::DevScan,
                CoreCommand::ScanCleaners {
                    profile: ScanProfile::Dev,
                    filter: None,
                    idle_days_override: Some(s.gui.dev_idle_days),
                    include_recent_projects: s.gui.dev_include_recent,
                    sweep_days: s.gui.dev_sweep_days.days(),
                },
            );
        }
        GuiAction::RequestCleanDevCaches => {
            let mode = s.gui.deletion_mode;
            if let GuiCleanAction::Ready(items) =
                s.gui.begin_clean_section(GuiSection::DevCaches, mode)
            {
                s.gui.confirm_modal = Some(confirm_modal_for_clean(
                    &s.gui,
                    items.clone(),
                    mode,
                    GuiConfirmAction::CleanItems {
                        section: GuiSection::DevCaches,
                        items,
                        mode,
                    },
                ));
            }
        }
        GuiAction::ScanDiskRoot => {
            s.gui.disk_drill_scanning_path = None;
            s.gui.disk_drill_scanned_paths.clear();
            let (_, cmds) = build_section_commands(&s.gui, &s.home_dir, GuiSection::Disk);
            s.tasks.spawn_commands(TaskSlot::DiskTree, cmds);
        }
        GuiAction::DrillIntoDiskPath(_) | GuiAction::NavigateDiskBreadcrumb(_) => {
            if let Some(scan_path) = s.gui.active_disk_node_needs_drill_scan() {
                s.gui.disk_drill_scanning_path = Some(scan_path.clone());
                s.gui.busy = true;
                s.gui.status_message = format!("Scanning {}...", scan_path.display());
                s.spawn_command(
                    TaskSlot::DiskTree,
                    CoreCommand::ScanDisk {
                        root: scan_path,
                        max_depth: Some(3),
                    },
                );
                s.gui.active_slot_count = s.tasks.active_count();
            }
        }
        GuiAction::RequestCleanHiddenSpaceInsight(idx) => {
            if let Err(msg) = s.gui.request_clean_hidden_space_insight(idx) {
                s.gui
                    .push_toast(GuiToastLevel::Warn, "Hidden Space Insights", msg, None);
            }
        }
        GuiAction::ReviewHiddenSpaceInsight(idx) => {
            if let Some(broomie_core::HiddenSpaceInsightGuidance::ReviewInLargeOld {
                path,
                min_age_days,
            }) = s.gui.hidden_space_insight_guidance(idx)
            {
                s.gui
                    .review_old_downloads_insight(path.clone(), min_age_days);
                s.tasks.spawn_command(
                    TaskSlot::LargeFiles,
                    CoreCommand::FindLargeOld {
                        root: path,
                        filter: LargeOldFilter {
                            min_size_bytes: 0,
                            min_age_days: Some(min_age_days),
                            top: 100,
                        },
                    },
                );
            }
        }
        GuiAction::SubmitDiskBackgroundJob => {
            let root = if s.gui.disk_root.as_os_str().is_empty() {
                s.home_dir.clone()
            } else {
                s.gui.disk_root.clone()
            };
            submit_daemon_job_helper(
                s,
                format!("Disk scan: {}", root.display()),
                CoreCommand::ScanDisk {
                    root,
                    max_depth: Some(4),
                },
            );
        }
        GuiAction::SetLargeMinSizeMb(mb) => {
            let root = if s.gui.disk_root.as_os_str().is_empty() {
                s.home_dir.clone()
            } else {
                s.gui.disk_root.clone()
            };
            s.tasks.spawn_command(
                TaskSlot::LargeFiles,
                CoreCommand::FindLargeOld {
                    root,
                    filter: LargeOldFilter {
                        min_size_bytes: mb.saturating_mul(1024 * 1024),
                        min_age_days: s.gui.large_age_filter.min_age_days(),
                        top: 50,
                    },
                },
            );
        }
        GuiAction::SetLargeAgeFilter(af) => {
            let root = if s.gui.disk_root.as_os_str().is_empty() {
                s.home_dir.clone()
            } else {
                s.gui.disk_root.clone()
            };
            s.tasks.spawn_command(
                TaskSlot::LargeFiles,
                CoreCommand::FindLargeOld {
                    root,
                    filter: LargeOldFilter {
                        min_size_bytes: s.gui.large_min_size_mb.saturating_mul(1024 * 1024),
                        min_age_days: af.min_age_days(),
                        top: 50,
                    },
                },
            );
        }
        GuiAction::RequestCleanLargeFiles => {
            let mode = s.gui.deletion_mode;
            let items = s.gui.selected_large_file_clean_items();
            if !items.is_empty() {
                s.gui.confirm_modal = Some(confirm_modal_for_clean(
                    &s.gui,
                    items.clone(),
                    mode,
                    GuiConfirmAction::CleanItems {
                        section: GuiSection::Disk,
                        items,
                        mode,
                    },
                ));
            }
        }
        GuiAction::ScanExactDuplicates => {
            let root = if s.gui.disk_root.as_os_str().is_empty() {
                s.home_dir.clone()
            } else {
                s.gui.disk_root.clone()
            };
            s.tasks.spawn_command(
                TaskSlot::Dupes,
                CoreCommand::FindDuplicates {
                    root,
                    min_size_bytes: 1024,
                    include_empty_broken: true,
                },
            );
        }
        GuiAction::RequestCleanExactDuplicates => {
            let items = s.gui.selected_exact_duplicate_clean_items();
            let mode = s.gui.deletion_mode;
            if !items.is_empty() {
                s.gui.confirm_modal = Some(confirm_modal_for_clean(
                    &s.gui,
                    items.clone(),
                    mode,
                    GuiConfirmAction::CleanExactDuplicates { items, mode },
                ));
            }
        }
        GuiAction::RequestCleanHygiene => {
            let items = s.gui.selected_hygiene_clean_items();
            let mode = s.gui.deletion_mode;
            if !items.is_empty() {
                s.gui.confirm_modal = Some(confirm_modal_for_clean(
                    &s.gui,
                    items.clone(),
                    mode,
                    GuiConfirmAction::CleanHygiene { items, mode },
                ));
            }
        }
        GuiAction::ScanMediaDuplicates => {
            let root = if s.gui.disk_root.as_os_str().is_empty() {
                s.home_dir.clone()
            } else {
                s.gui.disk_root.clone()
            };
            s.tasks.spawn_command(
                TaskSlot::MediaDupes,
                CoreCommand::FindMediaDuplicates {
                    root,
                    max_hamming_distance: s.gui.media_max_distance,
                    include_video: s.gui.media_include_video,
                },
            );
        }
        GuiAction::RequestCleanMediaDuplicates => {
            handle_request_clean_media_duplicates(&mut s.gui);
        }
        GuiAction::ScanBrokenFiles => {
            let root = if s.gui.disk_root.as_os_str().is_empty() {
                s.home_dir.clone()
            } else {
                s.gui.disk_root.clone()
            };
            s.tasks.spawn_command(
                TaskSlot::BrokenFiles,
                CoreCommand::ScanBrokenFiles {
                    root,
                    check_bad_extensions: true,
                },
            );
        }
        GuiAction::RequestCleanBrokenFiles => {
            let items = s.gui.selected_broken_clean_items();
            let mode = s.gui.deletion_mode;
            if !items.is_empty() {
                s.gui.confirm_modal = Some(confirm_modal_for_clean(
                    &s.gui,
                    items.clone(),
                    mode,
                    GuiConfirmAction::CleanBrokenFiles { items, mode },
                ));
            }
        }
        GuiAction::RequestDedupeZeroLoss { action } => {
            let groups = s.gui.selected_zero_loss_dedupe_groups();
            if groups.is_empty() {
                s.gui.status_message = "No duplicates selected".to_string();
            } else {
                let dry_run = s.gui.deletion_mode == DeletionMode::DryRun;
                if action == DedupeAction::Reflink {
                    let cmds: Vec<CoreCommand> = groups
                        .into_iter()
                        .map(|(keep, targets, _)| CoreCommand::DeduplicateGroupZeroLoss {
                            keep,
                            targets,
                            action: DedupeAction::Reflink,
                            dry_run,
                        })
                        .collect();
                    s.tasks.spawn_commands(TaskSlot::Mutation, cmds);
                } else {
                    s.gui.confirm_modal = build_zero_loss_dedupe_modal(&s.gui, action, dry_run);
                }
            }
        }
        GuiAction::SaveDiskSnapshot { label } => {
            let root = effective_disk_root(&s.gui, &s.home_dir);
            s.tasks.spawn_command(
                TaskSlot::DiskTree,
                CoreCommand::SaveDiskSnapshot {
                    root,
                    label,
                    max_depth: None,
                },
            );
        }
        GuiAction::RefreshDiskSnapshots => {
            let root = effective_disk_root(&s.gui, &s.home_dir);
            s.tasks.spawn_command(
                TaskSlot::DiskTree,
                CoreCommand::ListDiskSnapshots {
                    root: Some(root),
                    limit: 30,
                },
            );
        }
        GuiAction::DiffDiskSnapshotVsLive { before_id } => {
            let root = effective_disk_root(&s.gui, &s.home_dir);
            s.tasks.spawn_command(
                TaskSlot::DiskTree,
                CoreCommand::DiffDiskSnapshots {
                    before_id,
                    after_id: None,
                    root: Some(root),
                    max_entries: 25,
                },
            );
        }
        GuiAction::ExportDiskSnapshotNcdu {
            snapshot_id,
            out_path,
        } => {
            if let Some(path) = out_path {
                let root = if snapshot_id.is_none() {
                    Some(effective_disk_root(&s.gui, &s.home_dir))
                } else {
                    None
                };
                s.tasks.spawn_command(
                    TaskSlot::DiskTree,
                    CoreCommand::ExportDiskSnapshotNcdu {
                        snapshot_id,
                        root,
                        out_path: path,
                    },
                );
            } else {
                let mut opts = FileDialogOptions::default().filter("ncdu JSON", &["json"]);
                opts.title = tr(s.gui.active_lang(), "snapshot.export_ncdu").to_string();
                opts.directory = Some(s.home_dir.clone());
                opts.file_name = Some("broomie-disk-snapshot.ncdu.json".to_string());
                tx.save_file(
                    opts,
                    move |app: &mut RuneAppState, res, inner_tx: &mut Tx| {
                        if let Ok(Some(path)) = res {
                            dispatch_live(
                                app,
                                inner_tx,
                                GuiAction::ExportDiskSnapshotNcdu {
                                    snapshot_id: snapshot_id.clone(),
                                    out_path: Some(path),
                                },
                            );
                        }
                    },
                );
            }
        }
        GuiAction::RequestDeleteDiskSnapshot(id) => {
            s.gui.confirm_modal = Some(build_delete_disk_snapshot_modal(s.gui.active_lang(), id));
        }
        GuiAction::InspectVolumeSpaceBreakdown => {
            let root = effective_disk_root(&s.gui, &s.home_dir);
            let scanned_bytes = s.gui.disk_tree.as_ref().map_or(0, |t| t.size_bytes);
            s.tasks.spawn_command(
                TaskSlot::DiskTree,
                CoreCommand::InspectVolumeSpaceBreakdown {
                    root,
                    scanned_bytes,
                    cloud_apparent_bytes: 0,
                },
            );
        }
        GuiAction::RequestCleanCollectorBasket => {
            if let Some(modal) = build_clean_collector_basket_modal(&s.gui) {
                s.gui.confirm_modal = Some(modal);
            } else {
                s.gui.status_message =
                    tr(s.gui.active_lang(), "space_lens.basket_empty").to_string();
            }
        }
        GuiAction::ScanCloudStorage => {
            s.tasks
                .spawn_command(TaskSlot::CleanerScan, CoreCommand::ScanCloudStorage);
        }
        GuiAction::InspectBrowserDomainStorage => {
            s.tasks.spawn_command(
                TaskSlot::CleanerScan,
                CoreCommand::InspectBrowserDomainStorage,
            );
        }
        GuiAction::ToggleDomainAllowlist(_) => {
            let cfg = s.gui.config.clone();
            s.tasks.spawn_commands(
                TaskSlot::Mutation,
                vec![
                    CoreCommand::SaveConfig(cfg),
                    CoreCommand::InspectBrowserDomainStorage,
                ],
            );
        }
        GuiAction::ListBrowserExtensions => {
            s.tasks
                .spawn_command(TaskSlot::Apps, CoreCommand::ListBrowserExtensions);
        }
        GuiAction::RefreshMonitorNow => {
            let (slot, cmds) = build_section_commands(&s.gui, &s.home_dir, GuiSection::Monitor);
            s.spawn_commands(slot, cmds);
        }
        GuiAction::SamplePredictiveSmart => {
            s.tasks
                .spawn_command(TaskSlot::MonitorInit, CoreCommand::SamplePredictiveSmart);
        }
        GuiAction::RefreshProcessBandwidth => {
            s.tasks.spawn_command(
                TaskSlot::MonitorInit,
                CoreCommand::SampleProcessBandwidth {
                    enable_packet_probe: None,
                },
            );
        }
        GuiAction::RefreshDeepSensors => {
            s.tasks
                .spawn_command(TaskSlot::MonitorInit, CoreCommand::SampleDeepSensors);
        }
        GuiAction::RefreshBootProfile => {
            s.tasks
                .spawn_command(TaskSlot::MonitorInit, CoreCommand::ProfileBootTime);
        }
        GuiAction::RequestReapAgents { action, dry_run } => {
            if dry_run {
                s.tasks.spawn_command(
                    TaskSlot::Mutation,
                    CoreCommand::ReapAgents {
                        action,
                        dry_run: true,
                    },
                );
            } else {
                s.gui.confirm_modal = Some(GuiConfirmModal {
                    title: tr(s.gui.config.lang, "gui.modal.confirm_reap_title").to_string(),
                    message: format!("Execute agent signal action ({action:?})?"),
                    is_danger: true,
                    requires_checkbox: false,
                    danger_acknowledged: false,
                    item_count: 1,
                    total_bytes: 0,
                    mode: None,
                    action: GuiConfirmAction::ReapAgents { action, dry_run },
                });
            }
        }
        GuiAction::SetRadarWindow(win) => {
            s.tasks.spawn_command(
                TaskSlot::Radar,
                CoreCommand::GenerateJunkReport {
                    since_hours: win.since_hours(),
                },
            );
        }
        GuiAction::TakeJunkSnapshot => {
            s.tasks.spawn_commands(
                TaskSlot::Radar,
                vec![
                    CoreCommand::TakeJunkSnapshot,
                    CoreCommand::GenerateJunkReport {
                        since_hours: s.gui.radar_since_hours,
                    },
                ],
            );
        }
        GuiAction::InstallRadarTimer => {
            let interval = s.gui.config.radar_interval_minutes.max(5);
            s.tasks.spawn_command(
                TaskSlot::Radar,
                CoreCommand::InstallRadarTimer {
                    interval_minutes: interval,
                },
            );
        }
        GuiAction::UninstallRadarTimer => {
            s.tasks
                .spawn_command(TaskSlot::Radar, CoreCommand::UninstallRadarTimer);
        }
        GuiAction::ToggleSentinelService => {
            let installed = s
                .gui
                .sentinel_status
                .as_ref()
                .is_some_and(|st| st.service_installed);
            let cmd = if installed {
                CoreCommand::UninstallSentinelService
            } else {
                CoreCommand::InstallSentinelService
            };
            s.tasks.spawn_command(TaskSlot::Radar, cmd);
        }
        GuiAction::AcknowledgeSentinelEvent(id) => {
            s.tasks.spawn_command(
                TaskSlot::Mutation,
                CoreCommand::AcknowledgeSentinelEvent { id },
            );
        }
        GuiAction::BuildSentinelLeftoverItems(event_id) => {
            s.tasks.spawn_command(
                TaskSlot::Radar,
                CoreCommand::BuildSentinelLeftoverItems { event_id },
            );
        }
        GuiAction::InspectSentinelAppInUninstaller(app_name) => {
            s.gui.section = GuiSection::AppsStartup;
            s.gui.apps_subview = crate::state::AppsSubView::Uninstaller;
            s.gui.search_query = app_name.clone();
            s.gui.list_pages.clear();
            s.gui.rebuild_filtered_agent_cache();
            s.gui.widgets.search_edit.text = app_name;
            let (slot, cmds) = build_section_commands(&s.gui, &s.home_dir, GuiSection::AppsStartup);
            s.tasks.spawn_commands(slot, cmds);
        }
        GuiAction::RefreshAuditLogs => {
            s.tasks
                .spawn_command(TaskSlot::Radar, CoreCommand::ListAuditLogs { limit: 100 });
        }
        GuiAction::RequestUninstallApp => {
            if let Some(review) = &mut s.gui.uninstall_review {
                review.scanning = true;
                review.scan_error = None;
                let app_identifier = review.app.identifier.clone();
                s.tasks.spawn_command(
                    TaskSlot::Apps,
                    CoreCommand::ScanAppLeftovers { app_identifier },
                );
            }
        }
        GuiAction::RequestCleanOrphans => {
            handle_request_clean_orphans(&mut s.gui);
        }
        GuiAction::ScanAppFactoryReset => {
            if let Some(app) = s.gui.selected_installed_app().cloned() {
                s.tasks.spawn_command(
                    TaskSlot::Apps,
                    CoreCommand::ScanAppFactoryReset { app: Box::new(app) },
                );
            }
        }
        GuiAction::RequestCleanFactoryResetRemnants => {
            if let Some(modal) = build_clean_factory_reset_modal(&s.gui) {
                s.gui.confirm_modal = Some(modal);
            }
        }
        GuiAction::ScanForcedUninstall(target) => {
            s.tasks
                .spawn_command(TaskSlot::Apps, CoreCommand::ScanForcedUninstall { target });
        }
        GuiAction::RequestCleanForcedUninstallRemnants => {
            if let Some(modal) = build_clean_forced_uninstall_modal(&s.gui) {
                s.gui.confirm_modal = Some(modal);
            }
        }
        GuiAction::PlanUniversalUpgrade => {
            s.tasks.spawn_command(
                TaskSlot::Apps,
                CoreCommand::PlanUniversalUpgrade {
                    policy_override: None,
                },
            );
        }
        GuiAction::RequestApplyUniversalUpgrade { dry_run } => {
            if let Some(plan) = s.gui.filtered_universal_upgrade_plan() {
                if dry_run {
                    s.tasks.spawn_command(
                        TaskSlot::Mutation,
                        CoreCommand::ApplyUniversalUpgrade {
                            plan: Box::new(plan),
                            dry_run: true,
                        },
                    );
                } else if let Some(modal) =
                    build_apply_universal_upgrade_modal(s.gui.active_lang(), &plan)
                {
                    s.gui.confirm_modal = Some(modal);
                } else {
                    s.gui.status_message = "No ready upgrades in plan".to_string();
                }
            }
        }
        GuiAction::ExportMachineBundle { out_path } => {
            s.tasks.spawn_command(
                TaskSlot::Apps,
                CoreCommand::ExportMachineBundle { out_path },
            );
        }
        GuiAction::DiffMachineBundles { baseline_path } => {
            s.tasks.spawn_command(
                TaskSlot::Apps,
                CoreCommand::DiffMachineBundles { baseline_path },
            );
        }
        GuiAction::SetStartupEnabled { id, enabled } => {
            if let Some(entry) = s.gui.startup_entries.iter().find(|e| e.id == id).cloned() {
                s.tasks.spawn_command(
                    TaskSlot::Startup,
                    CoreCommand::SetStartupEnabled { entry, enabled },
                );
            }
        }
        GuiAction::DryRunOptimization(id) => {
            if let Some(rec) = s
                .gui
                .optimizations
                .as_ref()
                .and_then(|r| r.recommendations.iter().find(|x| x.id == id))
                .cloned()
            {
                s.tasks.spawn_command(
                    TaskSlot::Optimize,
                    CoreCommand::ApplyOptimization {
                        recommendation: Box::new(rec),
                        dry_run: true,
                        credential: ElevationCredential::NativePrompt,
                    },
                );
            }
        }
        GuiAction::ConfirmPendingOptimization => match s.gui.confirm_pending_optimization() {
            GuiOptimizeConfirmOutcome::NonePending => {
                s.gui.status_message = "No pending optimization to apply".to_string();
            }
            GuiOptimizeConfirmOutcome::NeedsElevation => {
                s.gui.widgets.clear_password();
                s.gui.status_message = "Administrator elevation required".to_string();
            }
            GuiOptimizeConfirmOutcome::Ready(rec) => {
                s.tasks.spawn_command(
                    TaskSlot::Mutation,
                    CoreCommand::ApplyOptimization {
                        recommendation: rec,
                        dry_run: false,
                        credential: ElevationCredential::NativePrompt,
                    },
                );
            }
        },
        GuiAction::RunHygieneProfile {
            profile_name,
            dry_run,
        } => {
            if dry_run {
                s.tasks.spawn_command(
                    TaskSlot::Hygiene,
                    CoreCommand::RunHygieneProfile {
                        profile_name,
                        dry_run: true,
                    },
                );
            } else {
                s.gui.confirm_modal = Some(GuiConfirmModal {
                    title: tr(s.gui.config.lang, "gui.modal.confirm_clean_title").to_string(),
                    message: format!("Run Auto-Hygiene profile '{profile_name}' now?"),
                    is_danger: false,
                    requires_checkbox: false,
                    danger_acknowledged: false,
                    item_count: 1,
                    total_bytes: 0,
                    mode: Some(DeletionMode::Trash),
                    action: GuiConfirmAction::RunHygieneProfile {
                        profile_name,
                        dry_run: false,
                    },
                });
            }
        }
        GuiAction::InstallHygieneTimer {
            profile_name,
            interval_hours,
        } => {
            s.tasks.spawn_command(
                TaskSlot::Hygiene,
                CoreCommand::InstallHygieneTimer {
                    profile_name,
                    interval_hours,
                },
            );
        }
        GuiAction::UninstallHygieneTimer(profile_name) => {
            s.tasks.spawn_command(
                TaskSlot::Hygiene,
                CoreCommand::UninstallHygieneTimer { profile_name },
            );
        }
        GuiAction::RefreshDoctor => {
            s.tasks
                .spawn_command(TaskSlot::Optimize, CoreCommand::DetectPlatform);
        }
        GuiAction::RefreshTouchIdStatus => {
            s.tasks
                .spawn_command(TaskSlot::Optimize, CoreCommand::GetTouchIdStatus);
        }
        GuiAction::RunTouchId { enabled, dry_run } => {
            if dry_run || s.gui.profile.privilege != PrivilegeLevel::User {
                s.tasks.spawn_command(
                    TaskSlot::Mutation,
                    CoreCommand::SetTouchId {
                        enabled,
                        dry_run,
                        credential: ElevationCredential::NativePrompt,
                    },
                );
            } else {
                s.gui.widgets.clear_password();
                s.gui.elevation_prompt = Some(GuiElevationPrompt {
                    target: ElevationTarget::TouchId { enabled, dry_run },
                    items: Vec::new(),
                    elevated_items: Vec::new(),
                    optimization: None,
                    mode: None,
                    password_supported: s.gui.profile.supports_password_elevation(),
                    error: None,
                    attempts: 0,
                    submitting: false,
                });
            }
        }
        GuiAction::ScanUniversalApps => {
            s.tasks.spawn_command(
                TaskSlot::Optimize,
                CoreCommand::ScanUniversalApps {
                    root: s.gui.slim_root.clone(),
                },
            );
        }
        GuiAction::DryRunSlimSelected => {
            let paths: Vec<PathBuf> = s.gui.selected_slim_paths.iter().cloned().collect();
            if !paths.is_empty() {
                s.tasks.spawn_command(
                    TaskSlot::Mutation,
                    CoreCommand::SlimUniversalApps {
                        paths,
                        dry_run: true,
                        credential: ElevationCredential::NativePrompt,
                    },
                );
            }
        }
        GuiAction::RequestApplySlimSelected => {
            let paths: Vec<PathBuf> = s.gui.selected_slim_paths.iter().cloned().collect();
            if !paths.is_empty() {
                s.gui.confirm_modal = Some(GuiConfirmModal {
                    title: tr(s.gui.config.lang, "macos.slimmer_title").to_string(),
                    message: format!(
                        "Strip unused x86_64 architecture slices from {} .app bundle(s)?",
                        paths.len()
                    ),
                    is_danger: false,
                    requires_checkbox: false,
                    danger_acknowledged: false,
                    item_count: paths.len(),
                    total_bytes: 0,
                    mode: None,
                    action: GuiConfirmAction::SlimUniversalApps {
                        paths,
                        dry_run: false,
                    },
                });
            }
        }
        GuiAction::SaveSettings => {
            let cfg = s.gui.settings_draft.clone();
            s.gui.widgets.clear_vt_api_key();
            s.tasks
                .spawn_command(TaskSlot::Mutation, CoreCommand::SaveConfig(cfg));
        }
        GuiAction::SetDeletionMode(DeletionMode::Shred) => {
            if s.gui.volume_sanitization.is_none() {
                s.tasks.spawn_command(
                    TaskSlot::Privacy,
                    CoreCommand::ProbeVolumeSanitization {
                        path: s.home_dir.clone(),
                    },
                );
            }
        }
        GuiAction::ScanAiModels => {
            s.tasks
                .spawn_command(TaskSlot::DevAiModels, CoreCommand::ScanAiModels);
        }
        GuiAction::DedupeAiClusterReflink { keep, targets } => {
            if !targets.is_empty() {
                let dry_run = s.gui.deletion_mode == DeletionMode::DryRun;
                s.tasks.spawn_command(
                    TaskSlot::Mutation,
                    CoreCommand::DeduplicateGroupZeroLoss {
                        keep,
                        targets,
                        action: DedupeAction::Reflink,
                        dry_run,
                    },
                );
            }
        }
        GuiAction::RequestCleanAiOrphans => {
            let items = s.gui.ai_model_orphan_clean_items();
            let mode = s.gui.deletion_mode;
            if items.is_empty() {
                s.gui.status_message = "No orphaned AI model blobs to clean".to_string();
            } else {
                s.gui.confirm_modal = Some(confirm_modal_for_clean(
                    &s.gui,
                    items.clone(),
                    mode,
                    GuiConfirmAction::CleanItems {
                        section: GuiSection::DevCaches,
                        items,
                        mode,
                    },
                ));
            }
        }
        GuiAction::ScanAgentStorage => {
            s.tasks
                .spawn_command(TaskSlot::DevAgentStorage, CoreCommand::ScanAgentStorage);
        }
        GuiAction::RequestCleanAgentStorage => {
            let items = s.gui.selected_agent_storage_clean_items();
            let mode = s.gui.deletion_mode;
            if items.is_empty() {
                s.gui.status_message = "No agent storage entries selected".to_string();
            } else {
                s.gui.confirm_modal = Some(confirm_modal_for_clean(
                    &s.gui,
                    items.clone(),
                    mode,
                    GuiConfirmAction::CleanItems {
                        section: GuiSection::DevCaches,
                        items,
                        mode,
                    },
                ));
            }
        }
        GuiAction::ScanGitHygiene => {
            s.tasks.spawn_command(
                TaskSlot::DevGitHygiene,
                CoreCommand::ScanGitHygiene { roots: Vec::new() },
            );
        }
        GuiAction::RequestCleanOrphanedWorktrees => {
            let items = s.gui.orphaned_worktree_clean_items();
            let mode = s.gui.deletion_mode;
            if items.is_empty() {
                s.gui.status_message = "No orphaned Git worktrees to clean".to_string();
            } else {
                s.gui.confirm_modal = Some(confirm_modal_for_clean(
                    &s.gui,
                    items.clone(),
                    mode,
                    GuiConfirmAction::CleanItems {
                        section: GuiSection::DevCaches,
                        items,
                        mode,
                    },
                ));
            }
        }
        GuiAction::ScanDevInfra => {
            s.tasks
                .spawn_command(TaskSlot::DevInfra, CoreCommand::ScanDevInfra);
        }
        GuiAction::AuditPersistence | GuiAction::TogglePersistenceHideVerifiedOs => {
            s.tasks.spawn_command(
                TaskSlot::Persistence,
                CoreCommand::AuditPersistence {
                    hide_verified_os: s.gui.persistence_hide_verified_os,
                },
            );
        }
        GuiAction::LookupVirusTotalHash(sha256) => {
            let has_key = s
                .gui
                .config
                .virustotal_api_key
                .as_deref()
                .is_some_and(|k| !k.trim().is_empty());
            if !has_key {
                s.gui.push_toast(
                    GuiToastLevel::Warn,
                    "VirusTotal",
                    "Configure and save a VirusTotal API Key in Settings first.",
                    None,
                );
            } else {
                s.tasks.spawn_command(
                    TaskSlot::VirusTotal,
                    CoreCommand::LookupVirusTotalHash { sha256 },
                );
            }
        }
        GuiAction::GenerateCleanupPlan => {
            let profile = if s.gui.section == GuiSection::DevCaches {
                ScanProfile::Dev
            } else {
                ScanProfile::Quick
            };
            s.tasks.spawn_command(
                TaskSlot::Plan,
                CoreCommand::GenerateCleanupPlan {
                    profile,
                    deletion_mode: s.gui.deletion_mode,
                    filter: None,
                },
            );
        }
        GuiAction::DryRunCleanupPlan => {
            if let Some(plan) = s.gui.last_cleanup_plan.clone() {
                match verify_cleanup_plan(&plan, None) {
                    Ok(()) => {
                        s.tasks.spawn_command(
                            TaskSlot::Plan,
                            CoreCommand::CleanItems {
                                items: plan.items,
                                mode: DeletionMode::DryRun,
                                allow_active: false,
                            },
                        );
                    }
                    Err(err) => {
                        s.gui.record_command_error(
                            "broomie_core::plan",
                            "Plan -> VerifyCleanupPlan",
                            TaskSlot::Plan,
                            err.to_string(),
                        );
                    }
                }
            }
        }
        GuiAction::ProbeVolumeSanitization => {
            s.tasks.spawn_command(
                TaskSlot::Privacy,
                CoreCommand::ProbeVolumeSanitization {
                    path: s.home_dir.clone(),
                },
            );
        }
        GuiAction::ScanOsTraces => {
            s.tasks
                .spawn_command(TaskSlot::Privacy, CoreCommand::ScanOsTraces);
        }
        GuiAction::RequestCleanOsTraces => {
            let items = s.gui.os_trace_clean_items();
            let mode = s.gui.deletion_mode;
            if items.is_empty() {
                s.gui.status_message = "No cleanable OS activity traces found".to_string();
            } else {
                s.gui.confirm_modal = Some(confirm_modal_for_clean(
                    &s.gui,
                    items.clone(),
                    mode,
                    GuiConfirmAction::CleanItems {
                        section: GuiSection::Cleaner,
                        items,
                        mode,
                    },
                ));
            }
        }
        GuiAction::AuditSecretHygiene => {
            s.tasks.spawn_command(
                TaskSlot::Privacy,
                CoreCommand::AuditSecretHygiene { max_files: 64 },
            );
        }
        GuiAction::RequestFixSshKeyPermissions { path, dry_run } => {
            if dry_run {
                s.tasks.spawn_command(
                    TaskSlot::Mutation,
                    CoreCommand::FixSshKeyPermissions {
                        path,
                        dry_run: true,
                    },
                );
            } else {
                s.gui.confirm_modal = Some(build_fix_ssh_perms_modal(s.gui.active_lang(), path));
            }
        }
        GuiAction::AuditPrivacyPermissions => {
            s.tasks
                .spawn_command(TaskSlot::Privacy, CoreCommand::AuditPrivacyPermissions);
        }
        GuiAction::InspectFileMetadata(path) => {
            s.tasks
                .spawn_command(TaskSlot::Privacy, CoreCommand::InspectFileMetadata { path });
        }
        GuiAction::RequestScrubFileMetadata { paths, dry_run } => {
            if paths.is_empty() {
                s.gui.status_message = "No files selected for metadata scrub".to_string();
            } else if dry_run {
                s.tasks.spawn_command(
                    TaskSlot::Mutation,
                    CoreCommand::ScrubFileMetadata {
                        paths,
                        dry_run: true,
                    },
                );
            } else {
                s.gui.confirm_modal = Some(build_scrub_metadata_modal(s.gui.active_lang(), paths));
            }
        }
        GuiAction::CheckForUpdates => {
            s.spawn_command(
                TaskSlot::Update,
                CoreCommand::CheckUpdate {
                    repo: DEFAULT_UPDATE_REPO.to_string(),
                    target_package: UpdatePackage::Gui,
                    force: true,
                    current_version: Some(env!("CARGO_PKG_VERSION").to_string()),
                },
            );
            s.gui.update_checking = true;
            s.gui.status_message = tr(s.gui.config.lang, "update.checking").to_string();
        }
        GuiAction::RefreshPermissions => {
            s.tasks
                .spawn_command(TaskSlot::Startup, CoreCommand::GetTouchIdStatus);
            spawn_permissions_task(
                s,
                PermissionsTaskOp::Inspect {
                    probe_folders: true,
                },
            );
            s.gui.status_message = match s.gui.active_lang() {
                Language::En => "Checking system permissions...".to_string(),
                Language::Vi => "Đang kiểm tra quyền hệ thống...".to_string(),
            };
        }
        GuiAction::GrantPermission(id) => {
            if id == PermissionId::TouchIdSudo
                && matches!(s.gui.profile.os, OsKind::MacOs { .. })
                && !s.gui.touchid_status.as_ref().is_some_and(|t| t.enabled)
            {
                dispatch_live(
                    s,
                    tx,
                    GuiAction::RunTouchId {
                        enabled: true,
                        dry_run: false,
                    },
                );
            } else {
                spawn_permissions_task(s, PermissionsTaskOp::GrantOne(id));
            }
        }
        GuiAction::GrantAllPermissions => {
            s.tasks
                .spawn_command(TaskSlot::Startup, CoreCommand::GetTouchIdStatus);
            spawn_permissions_task(s, PermissionsTaskOp::GrantAll);
        }
        GuiAction::ApplyVerifiedUpdate => {
            open_update_confirm_if_available(&mut s.gui);
        }
        GuiAction::CheckAndUpdate => {
            if !open_update_confirm_if_available(&mut s.gui) && !s.gui.update_applying {
                s.spawn_command(
                    TaskSlot::Update,
                    CoreCommand::CheckUpdate {
                        repo: DEFAULT_UPDATE_REPO.to_string(),
                        target_package: UpdatePackage::Gui,
                        force: true,
                        current_version: Some(env!("CARGO_PKG_VERSION").to_string()),
                    },
                );
                s.gui.update_prompt_after_check = true;
                s.gui.update_checking = true;
                s.gui.status_message = tr(s.gui.config.lang, "update.checking").to_string();
            }
        }
        GuiAction::RestartAfterUpdate => {
            restart_after_update(s, tx);
        }
        GuiAction::RefreshDaemonJobs => {
            s.refresh_daemon_jobs_async();
        }
        GuiAction::AttachBackgroundJob(job_id) => {
            let Some(ctrl) = s.backend.daemon_control() else {
                return;
            };
            let handle = s.app_handle.clone();
            let cancel = CancellationToken::new();
            s.rt_handle.spawn(async move {
                let (ev_tx, ev_rx) = mpsc::channel(64);
                let attach_fut = ctrl.attach_background_job(job_id, ev_tx, cancel);
                let drain_fut = async {
                    let h = handle.clone();
                    drain_batched_events(ev_rx, move |prog, candidates, ev| {
                        let has_ev = ev.is_some();
                        h.update(move |app: &mut RuneAppState, tx: &mut Tx| {
                            if let Some(p) = prog {
                                app.gui.apply_event(p);
                            }
                            if !candidates.is_empty() {
                                app.gui.apply_recovery_candidate_batch(candidates);
                            }
                            if let Some(ev) = ev {
                                app.gui
                                    .apply_event(super::tasks::reconcile_live_update_event(
                                        ev,
                                        env!("CARGO_PKG_VERSION"),
                                    ));
                            }
                            if has_ev {
                                schedule_toast_prune(&app.gui, tx);
                            }
                        });
                    })
                    .await;
                };
                let (res, ()) = tokio::join!(attach_fut, drain_fut);
                if let Err(err) = res {
                    let is_disconnect = is_daemon_ipc_disconnect_error(&err);
                    let msg = err.to_string();
                    handle.update(move |app: &mut RuneAppState, tx: &mut Tx| {
                        if is_disconnect {
                            app.fallback_to_standalone(
                                Some(format!(
                                    "Disconnected from daemon ({msg}); switched to standalone mode."
                                )),
                                GuiToastLevel::Warn,
                                tx,
                            );
                        } else {
                            app.gui.record_command_error(
                                "broomie_core::daemon",
                                "Daemon -> AttachBackgroundJob",
                                TaskSlot::DaemonJobs,
                                msg,
                            );
                        }
                        schedule_toast_prune(&app.gui, tx);
                    });
                }
            });
        }
        GuiAction::CancelBackgroundJob(job_id) => {
            let Some(ctrl) = s.backend.daemon_control() else {
                return;
            };
            let handle = s.app_handle.clone();
            s.rt_handle.spawn(async move {
                if let Err(err) = ctrl.cancel_background_job(job_id).await {
                    tracing::warn!(%err, "failed to cancel background job");
                }
                let jobs = ctrl.list_background_jobs().await.unwrap_or_default();
                handle.update(move |app: &mut RuneAppState, _tx: &mut Tx| {
                    app.gui.background_jobs = jobs;
                });
            });
        }
        GuiAction::RequestStopDaemon => {
            s.gui.confirm_modal = Some(GuiConfirmModal {
                title: tr(s.gui.config.lang, "jobs.stop_daemon").to_string(),
                message: "Stop the shared background Broomie daemon?".to_string(),
                is_danger: true,
                requires_checkbox: false,
                danger_acknowledged: false,
                item_count: 0,
                total_bytes: 0,
                mode: None,
                action: GuiConfirmAction::StopDaemon,
            });
        }
        GuiAction::ReloadFileLogs => {
            let log_path = s.backend.paths().broomie_log_file();
            let handle = s.app_handle.clone();
            s.rt_handle.spawn(async move {
                let entries = tokio::task::spawn_blocking(move || {
                    read_recent_log_file(&log_path, 200)
                        .into_iter()
                        .map(|mut e| {
                            e.id = 0;
                            e
                        })
                        .collect::<Vec<_>>()
                })
                .await
                .unwrap_or_default();
                handle.update(move |app: &mut RuneAppState, _tx: &mut Tx| {
                    app.gui.merge_diagnostic_logs(entries);
                });
            });
        }
        GuiAction::RefreshRecoveryTrash => {
            s.tasks
                .spawn_command(TaskSlot::RecoveryMeta, CoreCommand::ScanTrashAndAuditUndo);
        }
        GuiAction::RequestUndoAuditSession(session_id) => {
            if let Some(modal) = build_recovery_undo_audit_modal(&s.gui, &session_id) {
                s.gui.confirm_modal = Some(modal);
            }
        }
        GuiAction::RequestRestoreSelectedTrash => {
            if let Some(modal) = build_recovery_restore_trash_modal(&s.gui) {
                s.gui.confirm_modal = Some(modal);
            }
        }
        GuiAction::SetRecoverySubTab(
            RecoverySubTab::Snapshots | RecoverySubTab::DeepScan | RecoverySubTab::Imaging,
        ) => {
            s.maybe_auto_fetch_recovery_details();
        }
        GuiAction::RefreshRecoverySnapshots => {
            s.spawn_command(TaskSlot::RecoveryMeta, CoreCommand::ListSnapshots);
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
                s.tasks.spawn_command(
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
                s.tasks.spawn_command(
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
        GuiAction::RefreshRecoveryDrives => {
            s.tasks.spawn_commands(
                TaskSlot::RecoveryMeta,
                vec![
                    CoreCommand::ListRecoveryDrives,
                    CoreCommand::SamplePredictiveSmart,
                ],
            );
        }
        GuiAction::SelectRecoverySource(source_path) => {
            s.last_auto_fetched_source = Some(source_path.clone());
            let mut cmds = vec![
                CoreCommand::InspectRecoverySource {
                    source_path: source_path.clone(),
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
                s.gui.status_message = "Failing-drive scan override disabled".to_string();
            } else if let Some(src) = &s.gui.recovery.selected_source_path {
                s.gui.confirm_modal =
                    Some(build_override_failing_drive_modal(s.gui.active_lang(), src));
            }
        }
        GuiAction::StartRecoveryScan => {
            if !s.gui.recovery.is_source_locked_encrypted()
                && let Some(source_path) = s.gui.recovery.selected_source_path.clone()
            {
                s.gui.recovery.clear_candidates();
                s.gui.recovery.virtual_tree.clear();
                #[cfg(feature = "rune-ui")]
                {
                    s.gui.widgets.sync_recovery_tree(&[]);
                    s.gui.widgets.recovery_preview_pixels = None;
                }
                s.gui.recovery.selected_candidate_ids.clear();
                s.gui.recovery.focused_candidate_id = None;
                s.gui.recovery.preview = None;
                s.gui.status_message =
                    tr(s.gui.active_lang(), "recovery.status.scanning").to_string();
                let categories = recovery_scan_categories(&s.gui.recovery.selected_categories);
                s.spawn_command(
                    TaskSlot::RecoveryScan,
                    CoreCommand::StartRecoveryScan {
                        source_path,
                        mode: s.gui.recovery.scan_mode,
                        categories,
                        resume_session_id: None,
                        allow_failing_drive: s.gui.recovery.allow_failing_drive,
                    },
                );
                s.gui.recovery.scanning = true;
            }
        }
        GuiAction::SubmitRecoveryScanBackgroundJob => {
            if !s.gui.recovery.is_source_locked_encrypted()
                && let Some(source_path) = s.gui.recovery.selected_source_path.clone()
            {
                let categories = recovery_scan_categories(&s.gui.recovery.selected_categories);
                submit_daemon_job_helper(
                    s,
                    format!("Recovery scan: {}", source_path.display()),
                    CoreCommand::StartRecoveryScan {
                        source_path,
                        mode: s.gui.recovery.scan_mode,
                        categories,
                        resume_session_id: None,
                        allow_failing_drive: s.gui.recovery.allow_failing_drive,
                    },
                );
            }
        }
        GuiAction::CancelRecoveryScan => {
            s.cancel_slot(TaskSlot::RecoveryScan);
            s.gui.status_message = "Recovery scan cancelled".to_string();
        }
        GuiAction::FocusRecoveryCandidate(candidate_id) => {
            if let Some(session_id) = s.gui.recovery.active_session_id.clone() {
                s.tasks.spawn_command(
                    TaskSlot::RecoveryPreview,
                    CoreCommand::PreviewRecoveryCandidate {
                        session_id,
                        candidate_id,
                    },
                );
            }
        }
        GuiAction::SetRecoveryExportDest(dest_dir) => {
            if let Some(source_path) = s.gui.recovery.selected_source_path.clone() {
                s.tasks.spawn_command(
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
        GuiAction::SetRecoveryImageDest(dest_dir) => {
            if let Some(source_path) = s.gui.recovery.selected_source_path.clone() {
                s.tasks.spawn_command(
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
                            options: DdrescueOptions {
                                max_retries: s.gui.recovery.ddrescue_retries,
                                allow_unknown_destination: s.gui.recovery.image_allow_unknown_dest,
                                ..DdrescueOptions::default()
                            },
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
            if s.gui.recovery.can_start_imaging()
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
                        options: DdrescueOptions {
                            max_retries: s.gui.recovery.ddrescue_retries,
                            allow_unknown_destination: s.gui.recovery.image_allow_unknown_dest,
                            ..DdrescueOptions::default()
                        },
                    },
                );
                s.gui.recovery.imaging = true;
            }
        }
        GuiAction::SearchLostPartitions => {
            if let Some(source_path) = s.gui.recovery.selected_source_path.clone() {
                s.spawn_command(
                    TaskSlot::RecoveryMeta,
                    CoreCommand::SearchLostPartitions { source_path },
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
                s.gui.recovery.sub_tab = RecoverySubTab::DeepScan;
                s.gui.recovery.clear_candidates();
                s.gui.recovery.virtual_tree.clear();
                #[cfg(feature = "rune-ui")]
                {
                    s.gui.widgets.sync_recovery_tree(&[]);
                    s.gui.widgets.recovery_preview_pixels = None;
                }
                s.gui.recovery.scanning = true;
                s.spawn_command(
                    TaskSlot::RecoveryScan,
                    CoreCommand::ScanLostPartition {
                        source_path,
                        partition_offset: start_offset,
                        partition_length: size_bytes,
                        config,
                    },
                );
            }
        }
        GuiAction::SubmitRecoveryImageBackgroundJob => {
            if s.gui.recovery.can_start_imaging()
                && let (Some(source_path), Some(dest_img_path)) = (
                    s.gui.recovery.selected_source_path.clone(),
                    s.gui.recovery.image_dest_path.clone(),
                )
            {
                submit_daemon_job_helper(
                    s,
                    format!("Disk image: {}", source_path.display()),
                    CoreCommand::CreateDiskImage {
                        source_path,
                        dest_img_path,
                        resume_map_path: s.gui.recovery.image_resume_map_path.clone(),
                        allow_unknown_destination: s.gui.recovery.image_allow_unknown_dest,
                    },
                );
            }
        }
        GuiAction::CancelRecoveryDiskImage => {
            s.cancel_slot(TaskSlot::RecoveryImage);
            s.gui.status_message = "Disk imaging cancelled".to_string();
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
            if let Some(sess) = s
                .gui
                .recovery
                .sessions
                .iter()
                .find(|sess| sess.id == session_id)
                .cloned()
            {
                s.gui.recovery.sub_tab = crate::state::RecoverySubTab::DeepScan;
                s.gui.recovery.selected_source_path = Some(PathBuf::from(&sess.source_path));
                let categories = recovery_scan_categories(&s.gui.recovery.selected_categories);
                s.spawn_command(
                    TaskSlot::RecoveryScan,
                    CoreCommand::StartRecoveryScan {
                        source_path: PathBuf::from(sess.source_path),
                        mode: s.gui.recovery.scan_mode,
                        categories,
                        resume_session_id: Some(session_id),
                        allow_failing_drive: s.gui.recovery.allow_failing_drive,
                    },
                );
                s.gui.recovery.scanning = true;
            }
        }
        GuiAction::RequestDeleteRecoverySession(session_id) => {
            s.gui.confirm_modal = Some(build_delete_recovery_session_modal(
                s.gui.config.lang,
                session_id,
            ));
        }
        GuiAction::StepRecoveryHexSector(_) | GuiAction::SetRecoveryHexOffset(_) => {
            if let Some(source_path) = s.gui.recovery.selected_source_path.clone() {
                s.tasks.spawn_command(
                    TaskSlot::RecoveryMeta,
                    CoreCommand::ReadRecoverySourceHex {
                        source_path,
                        offset: s.gui.recovery.sector_hex_offset,
                        length: 512,
                    },
                );
            }
        }
        GuiAction::CaptureInstallBaseline { label } => {
            let clean_label = if label.trim().is_empty() {
                "pre-install".to_string()
            } else {
                label.trim().to_string()
            };
            s.gui.busy = true;
            s.spawn_command(
                TaskSlot::Apps,
                CoreCommand::CaptureInstallBaseline {
                    label: clean_label,
                    roots: None,
                },
            );
        }
        GuiAction::DiffInstallTrace { app_name } => {
            if let Some(before) = s.gui.install_baseline.clone() {
                let resolved_name = if app_name.trim().is_empty() {
                    before.label.clone()
                } else {
                    app_name.trim().to_string()
                };
                s.gui.busy = true;
                s.spawn_command(
                    TaskSlot::Apps,
                    CoreCommand::DiffAndSaveInstallTrace {
                        app_name: resolved_name,
                        before: Box::new(before),
                    },
                );
            }
        }
        GuiAction::RefreshInstallTraces => {
            s.spawn_command(TaskSlot::Apps, CoreCommand::ListInstallTraces { limit: 50 });
        }
        GuiAction::RequestDeleteInstallTrace(id) => {
            let app_name = s
                .gui
                .install_traces
                .iter()
                .find(|t| t.id == id)
                .map(|t| t.app_name.clone())
                .unwrap_or_else(|| id.clone());
            s.gui.confirm_modal = Some(build_delete_install_trace_modal(
                s.gui.active_lang(),
                id,
                &app_name,
            ));
        }
        GuiAction::CleanInstallTrace(id) => {
            if let Some(modal) = build_clean_install_trace_modal(&s.gui, &id) {
                s.gui.confirm_modal = Some(modal);
            } else {
                s.gui.status_message = "No added files to clean in this trace".to_string();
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
        GuiAction::RefreshSpaceReclaimedAnalytics { days } => {
            s.spawn_command(
                TaskSlot::DashboardInit,
                CoreCommand::GetSpaceReclaimedAnalytics { days },
            );
        }
        GuiAction::EvaluateSmartCareContext => {
            s.spawn_command(
                TaskSlot::DashboardInit,
                CoreCommand::EvaluateSmartCareContext {
                    policy_override: None,
                },
            );
        }
        GuiAction::ImportCleanerMlXml { source_label, xml } => {
            if !xml.trim().is_empty() {
                s.spawn_command(
                    TaskSlot::Optimize,
                    CoreCommand::ImportCleanerMlXml { source_label, xml },
                );
            }
        }
        GuiAction::InstallCommunityRulePack {
            filename,
            raw_toml,
            dry_run,
        } => {
            if dry_run {
                s.spawn_command(
                    TaskSlot::Optimize,
                    CoreCommand::InstallCommunityRulePack {
                        filename,
                        raw_toml,
                        dry_run: true,
                    },
                );
            } else {
                s.gui.confirm_modal = Some(build_install_community_rule_modal(
                    s.gui.active_lang(),
                    filename,
                    raw_toml,
                ));
            }
        }
        GuiAction::InspectPackageDiskOwnership => {
            let root = if s.gui.disk_root.as_os_str().is_empty() {
                s.home_dir.clone()
            } else {
                s.gui.disk_root.clone()
            };
            s.spawn_command(
                TaskSlot::DiskTree,
                CoreCommand::InspectPackageDiskOwnership {
                    root,
                    max_files: 5_000,
                },
            );
        }
        _ => {}
    }

    s.sync_task_state();
    s.sync_tray_menu();
    schedule_toast_prune(&s.gui, tx);
}

fn submit_daemon_job_helper(s: &mut RuneAppState, label: String, cmd: CoreCommand) {
    let Some(ctrl) = s.backend.daemon_control() else {
        s.gui.push_toast(
            GuiToastLevel::Warn,
            "Jobs",
            tr(s.gui.active_lang(), "jobs.daemon_offline"),
            None,
        );
        return;
    };
    let (cmd_module, cmd_feature) = cmd.feature_context();
    let handle = s.app_handle.clone();
    s.rt_handle.spawn(async move {
        match ctrl.submit_background_job(label, cmd).await {
            Ok(info) => {
                let jobs = ctrl.list_background_jobs().await.unwrap_or_default();
                handle.update(move |app: &mut RuneAppState, tx: &mut Tx| {
                    app.gui.background_jobs = jobs;
                    app.gui.jobs_drawer_open = true;
                    app.gui.push_toast(
                        GuiToastLevel::Info,
                        "Jobs",
                        format!("Submitted job: {}", info.label),
                        None,
                    );
                    schedule_toast_prune(&app.gui, tx);
                });
            }
            Err(err) => {
                let is_disconnect = is_daemon_ipc_disconnect_error(&err);
                let msg = err.to_string();
                handle.update(move |app: &mut RuneAppState, tx: &mut Tx| {
                    if is_disconnect {
                        app.fallback_to_standalone(
                            Some(format!(
                                "Disconnected from daemon ({msg}); switched to standalone mode."
                            )),
                            GuiToastLevel::Warn,
                            tx,
                        );
                    } else {
                        app.gui.record_command_error(
                            cmd_module,
                            cmd_feature,
                            TaskSlot::DaemonJobs,
                            msg,
                        );
                    }
                    schedule_toast_prune(&app.gui, tx);
                });
            }
        }
    });
}

fn execute_confirmed_action(s: &mut RuneAppState, action: GuiConfirmAction) {
    match action {
        GuiConfirmAction::CleanItems { items, mode, .. }
        | GuiConfirmAction::CleanMediaDuplicates { items, mode }
        | GuiConfirmAction::CleanExactDuplicates { items, mode }
        | GuiConfirmAction::CleanHygiene { items, mode }
        | GuiConfirmAction::CleanBrokenFiles { items, mode }
        | GuiConfirmAction::CleanOrphans { items, mode }
        | GuiConfirmAction::CleanExternalVolume { items, mode } => {
            s.tasks.spawn_command(
                TaskSlot::Mutation,
                CoreCommand::CleanItems {
                    items,
                    mode,
                    allow_active: false,
                },
            );
        }
        GuiConfirmAction::SmartCareApply { items, dry_run } => {
            s.tasks.spawn_command(
                TaskSlot::Mutation,
                CoreCommand::ApplySmartCareSafe { items, dry_run },
            );
        }
        GuiConfirmAction::ReapAgents { action, dry_run } => {
            s.tasks.spawn_command(
                TaskSlot::Mutation,
                CoreCommand::ReapAgents { action, dry_run },
            );
        }
        GuiConfirmAction::UninstallApp {
            app_identifier,
            remnants_only,
            mode,
            keep_data,
        } => {
            let selected_remnant_paths = s.gui.uninstall_review.take().map(|r| r.selected_paths());
            let reset_mode = matches!(mode, DeletionMode::Permanent | DeletionMode::Shred);
            s.tasks.spawn_command(
                TaskSlot::Mutation,
                CoreCommand::UninstallApp {
                    app_identifier,
                    remnants_only,
                    mode,
                    keep_data,
                    selected_remnant_paths,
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
            s.tasks.spawn_command(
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
            s.tasks.spawn_command(
                TaskSlot::Hygiene,
                CoreCommand::RunHygieneProfile {
                    profile_name,
                    dry_run,
                },
            );
        }
        GuiConfirmAction::SlimUniversalApps { paths, dry_run } => {
            if dry_run || s.gui.profile.privilege != PrivilegeLevel::User {
                s.tasks.spawn_command(
                    TaskSlot::Mutation,
                    CoreCommand::SlimUniversalApps {
                        paths,
                        dry_run,
                        credential: ElevationCredential::NativePrompt,
                    },
                );
            } else {
                s.gui.widgets.clear_password();
                s.gui.elevation_prompt = Some(GuiElevationPrompt {
                    target: ElevationTarget::Slim { paths, dry_run },
                    items: Vec::new(),
                    elevated_items: Vec::new(),
                    optimization: None,
                    mode: None,
                    password_supported: s.gui.profile.supports_password_elevation(),
                    error: None,
                    attempts: 0,
                    submitting: false,
                });
            }
        }
        GuiConfirmAction::RestoreTrashItems {
            item_ids,
            dest_dir,
            conflict_policy,
            dry_run,
        } => {
            s.gui.busy = true;
            s.tasks.spawn_command(
                TaskSlot::RecoveryExport,
                CoreCommand::RestoreTrashItems {
                    item_ids,
                    dest_dir,
                    conflict_policy,
                    dry_run,
                },
            );
        }
        GuiConfirmAction::RestoreSnapshotItems {
            snapshot_id,
            rel_paths,
            dest_dir,
            conflict_policy,
            dry_run,
        } => {
            s.gui.busy = true;
            s.tasks.spawn_command(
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
            s.tasks.spawn_commands(TaskSlot::Mutation, cmds);
        }
        GuiConfirmAction::DeleteDiskSnapshot { id } => {
            s.tasks
                .spawn_command(TaskSlot::DiskTree, CoreCommand::DeleteDiskSnapshot { id });
        }
        GuiConfirmAction::EnableAllowFailingDriveOverride => {
            s.gui.recovery.allow_failing_drive = true;
            s.gui.status_message = tr(s.gui.active_lang(), "smart.override_failing").to_string();
        }
        GuiConfirmAction::ScrubFileMetadata { paths, dry_run } => {
            s.tasks.spawn_command(
                TaskSlot::Mutation,
                CoreCommand::ScrubFileMetadata { paths, dry_run },
            );
        }
        GuiConfirmAction::FixSshKeyPermissions { path, dry_run } => {
            s.tasks.spawn_command(
                TaskSlot::Mutation,
                CoreCommand::FixSshKeyPermissions { path, dry_run },
            );
        }
        GuiConfirmAction::CleanCollectorBasket { items, mode } => {
            s.tasks.spawn_command(
                TaskSlot::Mutation,
                CoreCommand::CleanCollectorBasket { items, mode },
            );
        }
        GuiConfirmAction::ApplyUniversalUpgrade { plan, dry_run } => {
            s.tasks.spawn_command(
                TaskSlot::Mutation,
                CoreCommand::ApplyUniversalUpgrade { plan, dry_run },
            );
        }
        GuiConfirmAction::DeleteInstallTrace { id } => {
            s.tasks
                .spawn_command(TaskSlot::Apps, CoreCommand::DeleteInstallTrace { id });
        }
        GuiConfirmAction::RestoreVaultEntry {
            entry_id,
            dest_override,
            conflict_policy,
            dry_run,
        } => {
            s.tasks.spawn_command(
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
            s.tasks
                .spawn_command(TaskSlot::RecoveryMeta, CoreCommand::PruneVaultExpired);
        }
        GuiConfirmAction::InstallCommunityRulePack {
            filename,
            raw_toml,
            dry_run,
        } => {
            s.tasks.spawn_command(
                TaskSlot::Mutation,
                CoreCommand::InstallCommunityRulePack {
                    filename,
                    raw_toml,
                    dry_run,
                },
            );
        }
        GuiConfirmAction::ApplyUpdate => {
            s.gui.busy = true;
            // Self-update always runs in this GUI process (never a detached daemon) so the
            // install target is the running Broomie executable / `.app` bundle and the
            // relaunch helper can wait on this PID.
            s.spawn_local_command(
                TaskSlot::Update,
                CoreCommand::ApplyUpdate {
                    repo: DEFAULT_UPDATE_REPO.to_string(),
                    target_package: UpdatePackage::Gui,
                },
            );
            s.gui.update_applying = true;
            s.gui.update_progress = Some(UpdateProgress::stage(
                UpdateStage::Checking,
                tr(s.gui.config.lang, "update.stage.checking"),
            ));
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
                                app.gui.push_toast(GuiToastLevel::Warn, "Daemon", msg, None);
                            }
                            Err(err) if is_daemon_ipc_disconnect_error(&err) => {
                                app.fallback_to_standalone(
                                    Some(
                                        "Daemon stopped; switched to standalone mode.".to_string(),
                                    ),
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
                let msg = tr(s.gui.active_lang(), "disk.hidden_insight_busy").to_string();
                s.gui.status_message = msg.clone();
                s.gui
                    .push_toast(GuiToastLevel::Warn, "Hidden Space Insights", msg, None);
                return;
            }
            s.gui.hidden_insight_running = Some(insight_id.clone());
            s.gui.last_hidden_insight_result = None;
            s.gui.busy = true;
            s.gui.status_message = format!("Running cleanup for {label}...");
            s.tasks.spawn_command(
                TaskSlot::DiskInsightCleanup,
                CoreCommand::RunHiddenSpaceInsightCleanup { insight_id, action },
            );
        }
    }
}

fn submit_password_elevation(s: &mut RuneAppState) {
    let Some(prompt) = &s.gui.elevation_prompt else {
        return;
    };
    if prompt.submitting || !prompt.password_supported {
        return;
    }
    if s.gui.widgets.password_edit.text.is_empty() {
        if let Some(p) = &mut s.gui.elevation_prompt {
            p.error = Some("Enter your administrator password".to_string());
        }
        return;
    }
    let password = std::mem::take(&mut s.gui.widgets.password_edit.text);
    s.gui.widgets.clear_password();
    let credential = ElevationCredential::Password(ElevationPassword::new(password));
    dispatch_elevation_command(s, credential);
}

fn submit_native_elevation(s: &mut RuneAppState) {
    let Some(prompt) = &s.gui.elevation_prompt else {
        return;
    };
    if prompt.submitting {
        return;
    }
    s.gui.widgets.clear_password();
    dispatch_elevation_command(s, ElevationCredential::NativePrompt);
}

fn dispatch_elevation_command(s: &mut RuneAppState, credential: ElevationCredential) {
    let target = {
        let Some(prompt) = &mut s.gui.elevation_prompt else {
            return;
        };
        prompt.error = None;
        prompt.target.clone()
    };

    let cmd = match target {
        ElevationTarget::CleanBatch { items, mode, .. } => CoreCommand::CleanItemsElevated {
            items,
            mode,
            allow_active: false,
            credential,
        },
        ElevationTarget::Optimize(recommendation) => CoreCommand::ApplyOptimization {
            recommendation,
            dry_run: false,
            credential,
        },
        ElevationTarget::TouchId { enabled, dry_run } => CoreCommand::SetTouchId {
            enabled,
            dry_run,
            credential,
        },
        ElevationTarget::Slim { paths, dry_run } => CoreCommand::SlimUniversalApps {
            paths,
            dry_run,
            credential,
        },
    };
    s.gui.busy = true;
    s.spawn_command(TaskSlot::Mutation, cmd);
    if let Some(prompt) = &mut s.gui.elevation_prompt {
        prompt.submitting = true;
    }
}

enum PermissionsTaskOp {
    Inspect { probe_folders: bool },
    GrantOne(PermissionId),
    GrantAll,
}

/// Opens the self-update confirmation dialog when a newer release is already known and no
/// self-update is running. Returns `true` if the dialog was opened.
pub(crate) fn open_update_confirm_if_available(gui: &mut GuiState) -> bool {
    if gui.update_applying {
        return false;
    }
    let Some(upd) = gui.update_check.as_ref().filter(|u| u.update_available) else {
        return false;
    };
    gui.confirm_modal = Some(build_apply_update_confirm_modal(
        gui.config.lang,
        upd,
        gui.update_method,
    ));
    true
}

/// Spawns the detached relaunch helper (waits for this PID, runs any pending verified
/// installer, relaunches the upgraded Broomie), asks a stale daemon to shut down so the new
/// build spawns a fresh one, then quits the GUI.
fn restart_after_update(s: &mut RuneAppState, tx: &mut Tx) {
    let lang = s.gui.config.lang;
    let Some(applied) = s.gui.last_update_apply.clone() else {
        s.gui.push_toast(
            GuiToastLevel::Warn,
            "Update",
            tr(lang, "update.restart_unavailable"),
            None,
        );
        schedule_toast_prune(&s.gui, tx);
        return;
    };
    if let Err(err) = broomie_core::spawn_relaunch_after_exit(&applied) {
        s.gui.push_toast(
            GuiToastLevel::Error,
            "Update",
            format!("{}: {err}", tr(lang, "update.restart_failed")),
            None,
        );
        schedule_toast_prune(&s.gui, tx);
        return;
    }
    s.gui.status_message = tr(lang, "update.restarting").to_string();
    if let Some(ctrl) = s.backend.daemon_control() {
        let handle = s.app_handle.clone();
        s.rt_handle.spawn(async move {
            match tokio::time::timeout(Duration::from_secs(3), ctrl.request_shutdown(true, false))
                .await
            {
                Ok(Ok(_)) => {}
                Ok(Err(err)) => {
                    tracing::debug!(%err, "stale daemon shutdown before relaunch failed")
                }
                Err(_) => tracing::debug!("stale daemon shutdown before relaunch timed out"),
            }
            handle.update(|_app: &mut RuneAppState, tx: &mut Tx| tx.quit());
        });
    } else {
        tx.quit();
    }
}

fn spawn_permissions_task(s: &mut RuneAppState, op: PermissionsTaskOp) {
    if s.gui.permissions_busy {
        return;
    }
    s.gui.permissions_busy = true;
    let is_grant_action = !matches!(op, PermissionsTaskOp::Inspect { .. });
    let profile = s.gui.profile.clone();
    let paths = s.backend.paths();
    let has_passwordless = s.backend.has_passwordless_elevation();
    let lang = s.gui.active_lang();
    let prev_note = s.gui.permissions_snapshot.last_action_note.clone();
    let prev_probed = s.gui.permissions_snapshot.folders_probed;
    let handle = s.app_handle.clone();

    s.rt_handle.spawn(async move {
        let snapshot = tokio::task::spawn_blocking(move || match op {
            PermissionsTaskOp::Inspect { probe_folders } => inspect_system_permissions_with(
                &SystemPermissionProbe,
                &profile,
                &paths,
                has_passwordless,
                probe_folders || prev_probed,
                prev_note,
            ),
            PermissionsTaskOp::GrantOne(id) => grant_single_permission_with(
                &SystemPermissionProbe,
                &profile,
                &paths,
                has_passwordless,
                id,
                lang,
            ),
            PermissionsTaskOp::GrantAll => grant_all_missing_permissions_with(
                &SystemPermissionProbe,
                &profile,
                &paths,
                has_passwordless,
                lang,
            ),
        })
        .await;

        handle.update(move |app: &mut RuneAppState, tx: &mut Tx| {
            app.gui.permissions_busy = false;
            match snapshot {
                Ok(snap) => {
                    let note = snap.last_action_note.clone();
                    let all_ok = snap.all_required_granted();
                    app.gui.permissions_snapshot = snap;
                    if is_grant_action && let Some(msg) = note {
                        app.gui.status_message = msg.clone();
                        app.gui.push_toast(
                            if all_ok {
                                GuiToastLevel::Success
                            } else {
                                GuiToastLevel::Info
                            },
                            match lang {
                                Language::En => "Permissions",
                                Language::Vi => "Quyền truy cập",
                            },
                            msg,
                            None,
                        );
                    }
                }
                Err(err) => {
                    app.gui.status_message = format!("Permission probe failed: {err}");
                }
            }
            schedule_toast_prune(&app.gui, tx);
        });
    });
}
