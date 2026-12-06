use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use broomie_core::analyzer::{DedupeAction, LargeOldFilter, UpgradePlan};
use broomie_core::cleaners::{CleanItem, CleanMethod, CleanerCategory, RiskLevel};
use broomie_core::platform::{
    ElevationCredential, ElevationPassword, OsKind, PrivilegeLevel, SysProcessBackend,
};
use broomie_core::recovery::{
    MediaCategory, RecoveryScanConfig, RecoverySourceKind, ScanCategories,
};
use broomie_core::{
    BackendMode, CoreBackend, CoreCommand, DEFAULT_UPDATE_REPO, DaemonEndpoint, DeletionMode,
    ElevationPreference, Language, OptimizationAction, ScanProfile, ThemeKind, UpdateMethod,
    UpdatePackage, UpdateProgress, UpdateStage, clear_persisted_logs, format_bug_report,
    load_logs_cleared_after, prepare_daemon_for_self_update, read_recent_log_file_after,
    resolve_daemon_endpoint, verify_cleanup_plan,
};
use broomie_i18n::{next_language, tr};
use rune::{FileDialogOptions, Tx};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use super::tasks::{
    TaskSlot, build_disk_meta_commands, build_section_commands, drain_batched_events,
    on_slot_cancelled,
};
use super::tray_poll::{
    RuneAppState, handle_pick_export_report_path, handle_pick_file, handle_pick_folder,
    handle_pick_save_disk_image, is_daemon_ipc_disconnect_error, schedule_toast_prune,
};
use crate::components::modals::filtered_palette_entries;
use crate::state::{
    ALL_MEDIA_CATEGORIES, AppsSubView, BasketRiskReviewState, CleanerCategoryFilter,
    CleanerSubView, CommandPaletteAction, DevCachesSubView, DiskSubView, ElevationTarget,
    GuiAction, GuiConfirmAction, GuiConfirmModal, GuiElevationPrompt, GuiListKind,
    GuiOptimizeAction, GuiOptimizeConfirmOutcome, GuiSection, GuiState, GuiToastLevel,
    MonitorChartKind, OptimizeSubView, PermissionId, PermissionStatus, RecoveryInspectorTarget,
    RecoverySubTab, SystemPermissionProbe, SystemPermissionsSnapshot,
    build_apply_update_confirm_modal_with_background, build_clean_items_confirm_modal,
    build_empty_trash_confirm_modal, build_run_hygiene_confirm_modal, build_touchid_confirm_modal,
    format_bytes, format_deletion_mode, grant_all_missing_permissions_with,
    grant_single_permission_with, inspect_system_permissions_with, match_installed_app_for_bundle,
    next_autostart_toggle_target,
};
use crate::theme::BroomieTheme;

fn confirm_modal_for_clean(
    gui: &GuiState,
    items: Vec<CleanItem>,
    mode: DeletionMode,
    action: GuiConfirmAction,
) -> GuiConfirmModal {
    build_clean_items_confirm_modal(gui.active_lang(), items, mode, action)
}

fn build_clean_git_worktrees_modal(
    gui: &GuiState,
    items: Vec<CleanItem>,
    dirty_names: Vec<String>,
    unmerged_names: Vec<String>,
    untracked_names: Vec<String>,
    mode: DeletionMode,
) -> GuiConfirmModal {
    let lang = gui.active_lang();
    let total_bytes: u64 = items
        .iter()
        .fold(0u64, |acc, i| acc.saturating_add(i.size_bytes));
    let has_dirty = !dirty_names.is_empty();
    let has_untracked = !untracked_names.is_empty();
    let is_danger =
        has_dirty || has_untracked || matches!(mode, DeletionMode::Permanent | DeletionMode::Shred);
    GuiConfirmModal {
        title: tr(lang, "git_hygiene.confirm_title").to_string(),
        message: match lang {
            Language::En => format!(
                "Remove {} selected Git worktree(s) ({}) via `git worktree` commands?",
                items.len(),
                format_bytes(total_bytes)
            ),
            Language::Vi => format!(
                "Xóa {} Git worktree đã chọn ({}) bằng lệnh `git worktree` an toàn?",
                items.len(),
                format_bytes(total_bytes)
            ),
        },
        is_danger,
        requires_checkbox: is_danger,
        danger_acknowledged: false,
        item_count: items.len(),
        total_bytes,
        mode: Some(mode),
        action: GuiConfirmAction::CleanGitWorktrees {
            items,
            dirty_names,
            unmerged_names,
            untracked_names,
            mode,
        },
    }
}

fn build_optimize_git_repos_modal(
    gui: &GuiState,
    targets: Vec<broomie_core::cleaners::GitRepoOptimizeRequest>,
    estimated_git_bytes: u64,
    dry_run: bool,
) -> GuiConfirmModal {
    let lang = gui.active_lang();
    let mode = if dry_run {
        DeletionMode::DryRun
    } else {
        DeletionMode::Trash
    };
    GuiConfirmModal {
        title: tr(lang, "git_hygiene.repo.confirm_title").to_string(),
        message: match (lang, dry_run) {
            (Language::En, true) => format!(
                "Preview non-destructive Git optimization (`git gc` / `repack` / `commit-graph`) on {} repository(s) ({})?",
                targets.len(),
                format_bytes(estimated_git_bytes)
            ),
            (Language::En, false) => format!(
                "Optimize {} Git repository(s) ({}) using safe `git gc` / `repack` / `commit-graph` maintenance (14-day object grace window)?",
                targets.len(),
                format_bytes(estimated_git_bytes)
            ),
            (Language::Vi, true) => format!(
                "Xem trước tối ưu không mất dữ liệu (`git gc` / `repack` / `commit-graph`) cho {} kho Git ({})?",
                targets.len(),
                format_bytes(estimated_git_bytes)
            ),
            (Language::Vi, false) => format!(
                "Tối ưu {} kho Git ({}) bằng lệnh bảo trì an toàn `git gc` / `repack` / `commit-graph` (giữ ân hạn 14 ngày)?",
                targets.len(),
                format_bytes(estimated_git_bytes)
            ),
        },
        is_danger: false,
        requires_checkbox: false,
        danger_acknowledged: false,
        item_count: targets.len(),
        total_bytes: estimated_git_bytes,
        mode: Some(mode),
        action: GuiConfirmAction::OptimizeGitRepos {
            targets,
            dry_run,
            estimated_git_bytes,
        },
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
    let lang = gui.active_lang();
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
    let lang = gui.active_lang();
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
    let lang = gui.active_lang();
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
    let lang = gui.active_lang();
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
            guard_process_names: Vec::new(),
            guard_app_label: None,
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
    let mode = gui.deletion_mode;
    let is_danger = matches!(mode, DeletionMode::Permanent | DeletionMode::Shred);
    let message = match lang {
        Language::En => format!(
            "Execute {} on {} staged Collector Basket item(s) ({})?",
            format_deletion_mode(mode),
            items.len(),
            format_bytes(total_bytes)
        ),
        Language::Vi => format!(
            "Thực hiện {} cho {} mục đã chọn trong Giỏ thu gom ({})?",
            format_deletion_mode(mode),
            items.len(),
            format_bytes(total_bytes)
        ),
    };
    Some(GuiConfirmModal {
        title: tr(lang, "space_lens.basket_confirm_title").to_string(),
        message,
        is_danger,
        requires_checkbox: is_danger,
        danger_acknowledged: false,
        item_count: items.len(),
        total_bytes,
        mode: Some(mode),
        action: GuiConfirmAction::CleanCollectorBasket { items, mode },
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

#[derive(Debug, Clone, PartialEq, Eq)]
enum DropRouteOutcome {
    None,
    Apps(PathBuf),
    Directory(PathBuf),
    Unsupported,
}

fn is_app_bundle_path(path: &Path) -> bool {
    path.extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("app"))
}

fn handle_drop_files(gui: &mut GuiState, paths: &[PathBuf]) -> DropRouteOutcome {
    gui.drag_drop_hover = false;
    crate::components::charts::clear_treemap_ephemeral_state();
    if paths.is_empty() {
        return DropRouteOutcome::None;
    }
    let lang = gui.active_lang();

    if let Some(app_path) = paths.iter().find(|p| is_app_bundle_path(p)) {
        let stem = app_path
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or_default()
            .trim()
            .to_string();
        gui.section = GuiSection::AppsStartup;
        gui.apps_subview = AppsSubView::Uninstaller;
        gui.keyboard_list_cursor = None;

        let matched_id = match_installed_app_for_bundle(&gui.installed_apps, app_path);

        if let Some(id) = matched_id {
            gui.pending_dropped_app_path = None;
            gui.selected_app_id = Some(id);
            gui.apps_search_query.clear();
            gui.widgets.apps_search_edit.clear();
            gui.widgets.inspector_pane.set_open(true);
        } else {
            gui.pending_dropped_app_path = if gui.installed_apps.is_empty() {
                Some(app_path.clone())
            } else {
                None
            };
            gui.selected_app_id = None;
            gui.apps_search_query = stem.clone();
            gui.widgets.apps_search_edit.text = stem.clone();
        }

        let label = if stem.is_empty() {
            app_path.display().to_string()
        } else {
            stem
        };
        let msg = format!("{}: {label}", tr(lang, "gui.drop.routed_app"));
        gui.status_message = msg.clone();
        gui.push_toast(
            GuiToastLevel::Success,
            tr(lang, "gui.drop.routed_app"),
            msg,
            None,
        );
        return DropRouteOutcome::Apps(app_path.clone());
    }

    if let Some(dir_path) = paths.iter().find(|p| p.is_dir()) {
        gui.section = GuiSection::Disk;
        gui.disk_subview = DiskSubView::SpaceLens;
        gui.disk_root = dir_path.clone();
        gui.disk_breadcrumb.clear();
        gui.disk_drill_scanning_path = None;
        gui.disk_drill_scanned_paths.clear();
        gui.disk_rescan_needed = true;
        gui.large_files_scanned_root = None;
        gui.pending_large_files_root = None;
        gui.treemap_hovered_path = None;
        gui.treemap_cache.invalidate();
        gui.keyboard_list_cursor = None;

        let msg = format!(
            "{}: {}",
            tr(lang, "gui.drop.routed_dir"),
            dir_path.display()
        );
        gui.status_message = msg.clone();
        gui.push_toast(
            GuiToastLevel::Info,
            tr(lang, "gui.drop.routed_dir"),
            msg,
            None,
        );
        return DropRouteOutcome::Directory(dir_path.clone());
    }

    let msg = tr(lang, "gui.drop.unsupported").to_string();
    gui.status_message = msg.clone();
    gui.push_toast(
        GuiToastLevel::Warn,
        tr(lang, "gui.drop.overlay_title"),
        msg,
        None,
    );
    DropRouteOutcome::Unsupported
}

fn keyboard_nav_len(gui: &GuiState) -> usize {
    match gui.section {
        GuiSection::Cleaner => match gui.cleaner_subview {
            CleanerSubView::CachesJunk | CleanerSubView::UserCache => {
                gui.filtered_cleaner_items().len()
            }
            CleanerSubView::DomainPrivacy => gui.filtered_browser_domains().len(),
            CleanerSubView::CloudStorage => gui.filtered_cloud_clean_items().len(),
            CleanerSubView::ExternalVolume => gui.sorted_external_items().len(),
            CleanerSubView::PrivacyHygiene => 0,
        },
        GuiSection::DevCaches => match gui.dev_caches_subview {
            DevCachesSubView::DevCaches => gui.visual_dev_cache_items().len(),
            DevCachesSubView::AiModels => gui.sorted_ai_models().len(),
            DevCachesSubView::AgentStorage => gui.sorted_agent_storage_entries().len(),
            DevCachesSubView::GitHygiene => gui.sorted_git_worktrees().len(),
            DevCachesSubView::DevInfra => 0,
        },
        GuiSection::Disk => match gui.disk_subview {
            DiskSubView::SpaceLens => gui.active_disk_node().map_or(0, |n| n.children.len()),
            DiskSubView::LargeOld => gui.filtered_large_files().len(),
            _ => 0,
        },
        GuiSection::Recovery => match gui.recovery.sub_tab {
            RecoverySubTab::TrashUndo => gui.recovery.filtered_trash_items(&gui.search_query).len(),
            RecoverySubTab::Vault => gui.recovery.vault_entries.len(),
            RecoverySubTab::Snapshots => gui.recovery.snapshots.len(),
            RecoverySubTab::DeepScan | RecoverySubTab::Imaging => {
                gui.recovery.filtered_candidates(&gui.search_query).len()
            }
        },
        GuiSection::AppsStartup if gui.apps_subview == AppsSubView::Uninstaller => {
            gui.filtered_installed_apps().len()
        }
        GuiSection::Agents => gui.cached_filtered_agent_indices.len(),
        GuiSection::Logs => gui.filtered_diagnostics().len(),
        _ => 0,
    }
}

fn apply_keyboard_nav_toggle(gui: &mut GuiState) {
    let len = keyboard_nav_len(gui);
    if len == 0 {
        return;
    }
    let idx = gui.keyboard_list_cursor.unwrap_or(0).min(len - 1);
    match gui.section {
        GuiSection::Cleaner => match gui.cleaner_subview {
            CleanerSubView::CachesJunk | CleanerSubView::UserCache => {
                if let Some(id) = gui.filtered_cleaner_items().get(idx).map(|i| i.id.clone()) {
                    gui.toggle_item_selection(&id);
                }
            }
            CleanerSubView::DomainPrivacy => {
                if let Some(dom) = gui
                    .filtered_browser_domains()
                    .get(idx)
                    .map(|d| d.domain.clone())
                {
                    gui.toggle_domain_selection(&dom);
                }
            }
            CleanerSubView::CloudStorage => {
                if let Some(id) = gui
                    .filtered_cloud_clean_items()
                    .get(idx)
                    .map(|i| i.id.clone())
                {
                    gui.toggle_item_selection(&id);
                }
            }
            CleanerSubView::ExternalVolume => {
                if let Some(id) = gui.sorted_external_items().get(idx).map(|i| i.id.clone()) {
                    gui.toggle_external_item_selection(&id);
                }
            }
            CleanerSubView::PrivacyHygiene => {}
        },
        GuiSection::DevCaches => match gui.dev_caches_subview {
            DevCachesSubView::DevCaches => {
                if let Some(id) = gui.visual_dev_cache_items().get(idx).map(|i| i.id.clone()) {
                    gui.toggle_item_selection(&id);
                }
            }
            DevCachesSubView::AgentStorage => {
                if let Some(id) = gui
                    .sorted_agent_storage_entries()
                    .get(idx)
                    .map(|e| e.id.clone())
                {
                    gui.toggle_agent_storage_selection(&id);
                }
            }
            DevCachesSubView::GitHygiene => {
                if let Some(id) = gui
                    .sorted_git_worktrees()
                    .get(idx)
                    .map(|wt| wt.clean_item_id())
                {
                    gui.toggle_worktree_selection(&id);
                }
            }
            DevCachesSubView::AiModels | DevCachesSubView::DevInfra => {}
        },
        GuiSection::Disk if gui.disk_subview == DiskSubView::LargeOld => {
            if let Some(path) = gui.filtered_large_files().get(idx).map(|f| f.path.clone()) {
                gui.toggle_large_file_selection(&path);
            }
        }
        GuiSection::Recovery => match gui.recovery.sub_tab {
            RecoverySubTab::TrashUndo => {
                if let Some(id) = gui
                    .recovery
                    .filtered_trash_items(&gui.search_query)
                    .get(idx)
                    .map(|t| t.id.clone())
                {
                    if !gui.recovery.selected_trash_ids.remove(&id) {
                        gui.recovery.selected_trash_ids.insert(id.clone());
                    }
                    gui.selected_recovery_inspector_target =
                        Some(RecoveryInspectorTarget::TrashItem(id));
                }
            }
            RecoverySubTab::DeepScan | RecoverySubTab::Imaging => {
                if let Some(cid) = gui
                    .recovery
                    .filtered_candidates(&gui.search_query)
                    .get(idx)
                    .map(|c| c.id)
                    && !gui.recovery.selected_candidate_ids.remove(&cid)
                {
                    gui.recovery.selected_candidate_ids.insert(cid);
                }
            }
            _ => {}
        },
        _ => {}
    }
}

/// Returns `Some(path)` when Space Lens drilled into a subdirectory that may need lazy scanning.
fn apply_keyboard_nav_activate(gui: &mut GuiState) -> Option<PathBuf> {
    let len = keyboard_nav_len(gui);
    if len == 0 {
        return None;
    }
    let idx = gui.keyboard_list_cursor.unwrap_or(0).min(len - 1);
    match gui.section {
        GuiSection::Cleaner => match gui.cleaner_subview {
            CleanerSubView::CachesJunk | CleanerSubView::UserCache => {
                if let Some(id) = gui.filtered_cleaner_items().get(idx).map(|i| i.id.clone()) {
                    gui.selected_cleaner_item_id = Some(id);
                    gui.selected_browser_domain = None;
                    gui.widgets.inspector_pane.set_open(true);
                }
            }
            CleanerSubView::DomainPrivacy => {
                if let Some(dom) = gui
                    .filtered_browser_domains()
                    .get(idx)
                    .map(|d| d.domain.clone())
                {
                    gui.selected_browser_domain = Some(dom);
                    gui.selected_cleaner_item_id = None;
                    gui.widgets.inspector_pane.set_open(true);
                }
            }
            CleanerSubView::CloudStorage => {
                if let Some(id) = gui
                    .filtered_cloud_clean_items()
                    .get(idx)
                    .map(|i| i.id.clone())
                {
                    gui.selected_cleaner_item_id = Some(id);
                    gui.selected_browser_domain = None;
                    gui.widgets.inspector_pane.set_open(true);
                }
            }
            CleanerSubView::ExternalVolume => {
                if let Some(id) = gui.sorted_external_items().get(idx).map(|i| i.id.clone()) {
                    gui.selected_cleaner_item_id = Some(id);
                    gui.selected_browser_domain = None;
                    gui.widgets.inspector_pane.set_open(true);
                }
            }
            CleanerSubView::PrivacyHygiene => {}
        },
        GuiSection::DevCaches => match gui.dev_caches_subview {
            DevCachesSubView::DevCaches => {
                if let Some(id) = gui.visual_dev_cache_items().get(idx).map(|i| i.id.clone()) {
                    gui.selected_dev_item_id = Some(id);
                    gui.widgets.inspector_pane.set_open(true);
                }
            }
            DevCachesSubView::AiModels => {
                if let Some(id) = gui.sorted_ai_models().get(idx).map(|m| m.id.clone()) {
                    gui.selected_dev_item_id = Some(id);
                    gui.widgets.inspector_pane.set_open(true);
                }
            }
            DevCachesSubView::AgentStorage => {
                if let Some(id) = gui
                    .sorted_agent_storage_entries()
                    .get(idx)
                    .map(|e| e.id.clone())
                {
                    gui.selected_dev_item_id = Some(id);
                    gui.widgets.inspector_pane.set_open(true);
                }
            }
            DevCachesSubView::GitHygiene => {
                if let Some(id) = gui
                    .sorted_git_worktrees()
                    .get(idx)
                    .map(|wt| wt.clean_item_id())
                {
                    gui.selected_dev_item_id = Some(id);
                    gui.widgets.inspector_pane.set_open(true);
                }
            }
            DevCachesSubView::DevInfra => {}
        },
        GuiSection::Disk if gui.disk_subview == DiskSubView::SpaceLens => {
            let child = gui
                .active_disk_node()
                .and_then(|n| n.children.get(idx))
                .map(|c| (c.is_dir, c.path.clone()));
            if let Some((is_dir, path)) = child
                && is_dir
            {
                gui.drill_into_disk_path(&path);
                gui.keyboard_list_cursor = None;
                return Some(path);
            }
        }
        GuiSection::Recovery => match gui.recovery.sub_tab {
            RecoverySubTab::TrashUndo => {
                if let Some(id) = gui
                    .recovery
                    .filtered_trash_items(&gui.search_query)
                    .get(idx)
                    .map(|t| t.id.clone())
                {
                    gui.selected_recovery_inspector_target =
                        Some(RecoveryInspectorTarget::TrashItem(id));
                    gui.widgets.inspector_pane.set_open(true);
                }
            }
            RecoverySubTab::Vault => {
                if let Some(id) = gui.recovery.vault_entries.get(idx).map(|v| v.id.clone()) {
                    gui.selected_recovery_inspector_target =
                        Some(RecoveryInspectorTarget::VaultEntry(id));
                    gui.widgets.inspector_pane.set_open(true);
                }
            }
            RecoverySubTab::Snapshots => {
                if let Some(id) = gui.recovery.snapshots.get(idx).map(|s| s.id.clone()) {
                    gui.recovery.selected_snapshot_id = Some(id.clone());
                    gui.selected_recovery_inspector_target =
                        Some(RecoveryInspectorTarget::Snapshot(id));
                    gui.widgets.inspector_pane.set_open(true);
                }
            }
            RecoverySubTab::DeepScan | RecoverySubTab::Imaging => {
                if let Some(cid) = gui
                    .recovery
                    .filtered_candidates(&gui.search_query)
                    .get(idx)
                    .map(|c| c.id)
                {
                    gui.recovery.focused_candidate_id = Some(cid);
                    gui.selected_recovery_inspector_target =
                        Some(RecoveryInspectorTarget::DeepScanCandidate(cid));
                    gui.widgets.inspector_pane.set_open(true);
                }
            }
        },
        GuiSection::AppsStartup if gui.apps_subview == AppsSubView::Uninstaller => {
            if let Some(id) = gui
                .filtered_installed_apps()
                .get(idx)
                .map(|a| a.identifier.clone())
            {
                gui.selected_app_id = Some(id);
                gui.widgets.inspector_pane.set_open(true);
            }
        }
        GuiSection::Agents => {
            if let Some(&row_idx) = gui.cached_filtered_agent_indices.get(idx)
                && let Some(pid) = gui.cached_flattened_agents.get(row_idx).map(|r| r.pid)
            {
                gui.selected_agent_pid = Some(pid);
                gui.widgets.inspector_pane.set_open(true);
            }
        }
        GuiSection::Logs => {
            if let Some(id) = gui.filtered_diagnostics().get(idx).map(|d| d.id) {
                gui.selected_log_id = Some(id);
                gui.open_log_detail_modal();
            }
        }
        _ => {}
    }
    None
}

fn ensure_builtin_hygiene_profiles(profiles: &mut Vec<broomie_core::config::HygieneProfile>) {
    for builtin in broomie_core::config::default_hygiene_profiles() {
        if !profiles.iter().any(|p| p.name == builtin.name) {
            profiles.push(builtin);
        }
    }
}

fn apply_hygiene_schedule_fields(
    profiles: &mut Vec<broomie_core::config::HygieneProfile>,
    profile_name: &str,
    enabled: bool,
    interval_hours: u64,
    stale_days: Option<u64>,
) {
    ensure_builtin_hygiene_profiles(profiles);
    if let Some(p) = profiles.iter_mut().find(|p| p.name == profile_name) {
        p.enabled = enabled;
        p.interval_hours = interval_hours.max(1);
        p.stale_days = stale_days.map(|d| d.max(1));
    }
}

fn handle_request_elevate_item(gui: &mut GuiState, item_id: &str) {
    if gui.backend_read_only {
        let lang = gui.active_lang();
        let msg = tr(lang, "gui.cleaner.read_only_blocked").to_string();
        gui.status_message = msg.clone();
        gui.push_toast(
            GuiToastLevel::Warn,
            tr(lang, gui.section.i18n_key()),
            msg,
            None,
        );
    } else if let Some(item) = gui
        .scan_summary
        .as_ref()
        .and_then(|summary| summary.items.iter().find(|i| i.id == item_id))
        .filter(|item| item.requires_elevation.is_some())
        .cloned()
    {
        let mode = gui.active_deletion_mode();
        gui.confirm_modal = Some(confirm_modal_for_clean(
            gui,
            vec![item.clone()],
            mode,
            GuiConfirmAction::CleanItems {
                section: gui.section,
                items: vec![item],
                mode,
            },
        ));
    }
}

fn next_dev_cache_sweep_toggle_action(gui: &GuiState) -> GuiAction {
    let prof = gui
        .ensured_hygiene_profiles()
        .into_iter()
        .find(|p| p.is_dev_cache_sweep())
        .unwrap_or_else(broomie_core::config::default_dev_cache_sweep_profile);
    let installed = gui
        .hygiene_timers
        .get(&prof.name)
        .is_some_and(|t| t.installed);
    let next_enabled = !(installed || prof.enabled);
    GuiAction::SetHygieneSchedule {
        profile_name: prof.name,
        enabled: next_enabled,
        interval_hours: prof.interval_hours.max(1),
        stale_days: prof.stale_days,
    }
}

fn apply_shared_sync_action(gui: &mut GuiState, action: &GuiAction) {
    match action {
        GuiAction::Navigate(section) => {
            crate::components::charts::clear_treemap_ephemeral_state();
            gui.section = *section;
            gui.keyboard_list_cursor = None;
            gui.dev_settings_popover_open = false;
            gui.close_log_detail_modal();
            if *section == GuiSection::Update {
                gui.settings_tab = crate::state::SettingsTab::UpdatesAbout;
                gui.update_available_modal = None;
                gui.update_modal_pending = false;
            }
            if *section == GuiSection::Logs {
                gui.mark_logs_read();
            }
            if matches!(section, GuiSection::Optimize | GuiSection::DevCaches) {
                gui.refresh_dev_sweep_steps();
            }
            if !section.supports_inspector() {
                gui.widgets.inspector_pane.set_open(false);
            }
            gui.status_message = format!("Loading {}...", section.label());
        }
        GuiAction::SetSearchQuery(q) => {
            gui.search_query = q.clone();
            gui.agents_catalog_user_collapsed = false;
            gui.keyboard_list_cursor = None;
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
            on_slot_cancelled(gui, *slot);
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
            gui.set_active_deletion_mode(*mode);
        }
        GuiAction::SetConfirmDangerAck(ack) => {
            if let Some(m) = &mut gui.confirm_modal {
                m.danger_acknowledged = *ack;
            }
        }
        GuiAction::ConfirmModalCancel => {
            gui.clear_confirm_modal_state();
            gui.status_message = "Action cancelled".to_string();
        }
        GuiAction::ToggleRunningAppGroup(group_key) => {
            if let Some(modal) = &mut gui.running_apps_modal {
                modal.toggle_group(group_key);
            }
        }
        GuiAction::RunningAppsCancel => {
            gui.running_apps_modal = None;
            gui.pending_blocker_check = None;
            gui.ready_action_after_blocker_check = None;
            gui.busy = false;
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
        GuiAction::CancelElevation => {
            gui.widgets.clear_password();
            gui.cancel_elevation_prompt();
            gui.status_message = "Elevation cancelled".to_string();
        }
        GuiAction::ClearSessionElevationPassword => {
            let had_cached = gui.has_cached_session_elevation_password();
            gui.clear_session_elevation_password();
            gui.widgets.clear_password();
            let msg = tr(
                gui.active_lang(),
                if had_cached {
                    "elevation.session.locked_notice"
                } else {
                    "elevation.session.none_notice"
                },
            )
            .to_string();
            gui.status_message = msg.clone();
            gui.push_toast(GuiToastLevel::Info, "Elevation", msg, None);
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
        GuiAction::ToastStackPointerOver => {
            gui.toast_stack_pointer_over();
        }
        GuiAction::ToastStackPointerLeft => {
            gui.toast_stack_pointer_left();
        }
        GuiAction::ToastStackUndo {
            toast_id,
            session_id,
        } => {
            gui.dismiss_toast(*toast_id);
            if let Some(modal) = build_recovery_undo_audit_modal(gui, session_id) {
                gui.confirm_modal = Some(modal);
            } else {
                gui.section = GuiSection::Recovery;
                gui.recovery.sub_tab = RecoverySubTab::TrashUndo;
                gui.status_message =
                    tr(gui.active_lang(), "recovery.undo.sessions_title").to_string();
            }
        }
        GuiAction::DismissUpdateBanner => {
            gui.update_banner_dismissed = true;
        }
        GuiAction::RemindLaterUpdatePopup => {
            gui.remind_later_update_popup();
        }
        GuiAction::SkipUpdateVersion => {
            gui.skip_current_update_version();
            gui.status_message = tr(gui.active_lang(), "update.version_skipped_notice").to_string();
        }
        GuiAction::ResetSkippedUpdateVersion => {
            gui.config.skipped_update_version = None;
            gui.settings_draft.skipped_update_version = None;
        }
        GuiAction::ToggleAutoCheckUpdates => {
            gui.settings_draft.auto_check_updates = !gui.settings_draft.auto_check_updates;
            gui.settings_dirty = true;
        }
        GuiAction::SetCleanerCategoryFilter(cat) => {
            gui.cleaner_category_filter = *cat;
            gui.keyboard_list_cursor = None;
            gui.reset_list_page(GuiListKind::Cleaner);
        }
        GuiAction::SetCleanerSubView(sv) => {
            gui.cleaner_subview = *sv;
            gui.keyboard_list_cursor = None;
            match sv {
                CleanerSubView::CachesJunk => {
                    if matches!(
                        gui.cleaner_category_filter,
                        CleanerCategoryFilter::UserCache | CleanerCategoryFilter::ExternalVolume
                    ) {
                        gui.cleaner_category_filter = CleanerCategoryFilter::All;
                    }
                }
                CleanerSubView::UserCache => {
                    gui.cleaner_category_filter = CleanerCategoryFilter::UserCache;
                }
                CleanerSubView::ExternalVolume => {
                    gui.cleaner_category_filter = CleanerCategoryFilter::ExternalVolume;
                }
                _ => {}
            }
            gui.reset_list_page(GuiListKind::Cleaner);
        }
        GuiAction::SetCleanerRiskFilter(rf) => {
            gui.cleaner_risk_filter = *rf;
            gui.keyboard_list_cursor = None;
            gui.reset_list_page(GuiListKind::Cleaner);
        }
        GuiAction::ToggleCleanerAdminOnly => {
            gui.cleaner_admin_only = !gui.cleaner_admin_only;
            gui.keyboard_list_cursor = None;
            gui.reset_list_page(GuiListKind::Cleaner);
        }
        GuiAction::SetCleanerSortBy(sort) => {
            if gui.cleaner_sort_by == *sort {
                gui.cleaner_sort_desc = !gui.cleaner_sort_desc;
            } else {
                gui.cleaner_sort_by = *sort;
                gui.cleaner_sort_desc = sort.default_desc();
            }
            gui.keyboard_list_cursor = None;
            gui.reset_list_page(GuiListKind::Cleaner);
        }
        GuiAction::ToggleCleanerSortDir => {
            gui.cleaner_sort_desc = !gui.cleaner_sort_desc;
            gui.keyboard_list_cursor = None;
            gui.reset_list_page(GuiListKind::Cleaner);
        }
        GuiAction::ToggleCleanItem(id) => {
            gui.toggle_item_selection(id);
        }
        GuiAction::SelectSafeCleanerItems => {
            let selected = gui.select_safe_cleaner_items_counted();
            let lang = gui.active_lang();
            if selected == 0 {
                let msg = tr(lang, "gui.cleaner.select_safe_empty").to_string();
                gui.status_message = msg.clone();
                gui.push_toast(
                    GuiToastLevel::Info,
                    tr(lang, "nav.section.cleaner"),
                    msg,
                    None,
                );
            } else {
                gui.status_message = match lang {
                    Language::En => format!("Selected {selected} safe item(s)."),
                    Language::Vi => format!("Đã chọn {selected} mục an toàn."),
                };
            }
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
        GuiAction::DismissDevCleanReport => {
            gui.clear_dev_clean_report();
        }
        GuiAction::ToggleDevCleanReportDetails => {
            gui.dev_clean_report_expanded = !gui.dev_clean_report_expanded;
        }
        GuiAction::SetGitHygieneDryRun(dry_run) => {
            gui.git_worktree_deletion_mode = if *dry_run {
                DeletionMode::DryRun
            } else {
                DeletionMode::Trash
            };
        }
        GuiAction::ToggleWorktreeSelection(id) => {
            gui.toggle_worktree_selection(id);
        }
        GuiAction::ToggleSelectAllWorktrees => {
            gui.toggle_select_all_worktrees();
        }
        GuiAction::ToggleGitRepoSelection(repo_root) => {
            gui.toggle_git_repo_selection(repo_root);
        }
        GuiAction::ToggleSelectBloatedGitRepos => {
            gui.toggle_select_bloated_git_repos();
        }
        GuiAction::SetGitRepoOptimizePreset { repo_root, preset } => {
            gui.set_git_repo_preset(repo_root.clone(), *preset);
        }
        GuiAction::InspectGitRepo(repo_root) => {
            gui.selected_git_repo_inspect = Some(repo_root.clone());
            gui.selected_dev_item_id = None;
            gui.widgets.inspector_pane.set_open(true);
        }
        GuiAction::DismissGitOptimizeSummary => {
            gui.last_git_optimize_summary = None;
        }
        GuiAction::SetDevEcosystemFilter(eco) => {
            gui.dev_ecosystem_filter = *eco;
            gui.keyboard_list_cursor = None;
            gui.reset_list_page(GuiListKind::DevCaches);
        }
        GuiAction::SetDevSortBy(sort) => {
            if gui.dev_sort_by == *sort {
                gui.dev_sort_desc = !gui.dev_sort_desc;
            } else {
                gui.dev_sort_by = *sort;
                gui.dev_sort_desc = sort.default_desc();
            }
            gui.keyboard_list_cursor = None;
            gui.reset_list_page(GuiListKind::DevCaches);
        }
        GuiAction::ToggleDevSortDir => {
            gui.dev_sort_desc = !gui.dev_sort_desc;
            gui.keyboard_list_cursor = None;
            gui.reset_list_page(GuiListKind::DevCaches);
        }
        GuiAction::SetDevGroupBy(group_by) => {
            gui.dev_group_by = *group_by;
            gui.keyboard_list_cursor = None;
            gui.reset_list_page(GuiListKind::DevCaches);
        }
        GuiAction::ToggleDevGroupCollapsed(group_key) => {
            gui.toggle_dev_group_collapsed(group_key);
            gui.keyboard_list_cursor = None;
        }
        GuiAction::SetAllDevGroupsExpanded(expanded) => {
            gui.set_all_dev_groups_expanded(*expanded);
            gui.keyboard_list_cursor = None;
            gui.reset_list_page(GuiListKind::DevCaches);
        }
        GuiAction::ToggleSelectDevGroup(group_key) => {
            gui.toggle_select_dev_group(group_key);
        }
        GuiAction::SetAiModelSortBy(sort) => {
            if gui.ai_model_sort_by == *sort {
                gui.ai_model_sort_desc = !gui.ai_model_sort_desc;
            } else {
                gui.ai_model_sort_by = *sort;
                gui.ai_model_sort_desc = sort.default_desc();
            }
            gui.keyboard_list_cursor = None;
        }
        GuiAction::ToggleAiModelSortDir => {
            gui.ai_model_sort_desc = !gui.ai_model_sort_desc;
            gui.keyboard_list_cursor = None;
        }
        GuiAction::SetAgentStorageSortBy(sort) => {
            if gui.agent_storage_sort_by == *sort {
                gui.agent_storage_sort_desc = !gui.agent_storage_sort_desc;
            } else {
                gui.agent_storage_sort_by = *sort;
                gui.agent_storage_sort_desc = sort.default_desc();
            }
            gui.keyboard_list_cursor = None;
        }
        GuiAction::ToggleAgentStorageSortDir => {
            gui.agent_storage_sort_desc = !gui.agent_storage_sort_desc;
            gui.keyboard_list_cursor = None;
        }
        GuiAction::SetGitHygieneSortBy(sort) => {
            if gui.git_hygiene_sort_by == *sort {
                gui.git_hygiene_sort_desc = !gui.git_hygiene_sort_desc;
            } else {
                gui.git_hygiene_sort_by = *sort;
                gui.git_hygiene_sort_desc = sort.default_desc();
            }
            gui.keyboard_list_cursor = None;
        }
        GuiAction::ToggleGitHygieneSortDir => {
            gui.git_hygiene_sort_desc = !gui.git_hygiene_sort_desc;
            gui.keyboard_list_cursor = None;
        }
        GuiAction::SetExternalVolumeRoot(root) => {
            gui.external_volume_root = Some(root.clone());
        }
        GuiAction::SetExternalSortBy(sort) => {
            if gui.external_sort_by == *sort {
                gui.external_sort_desc = !gui.external_sort_desc;
            } else {
                gui.external_sort_by = *sort;
                gui.external_sort_desc = sort.default_desc();
            }
            gui.keyboard_list_cursor = None;
        }
        GuiAction::ToggleExternalSortDir => {
            gui.external_sort_desc = !gui.external_sort_desc;
            gui.keyboard_list_cursor = None;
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
            gui.keyboard_list_cursor = None;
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
            crate::components::charts::clear_treemap_ephemeral_state();
            gui.disk_subview = *sv;
        }
        GuiAction::SetDiskRoot(root) => {
            crate::components::charts::clear_treemap_ephemeral_state();
            gui.disk_root = root.clone();
            gui.disk_breadcrumb.clear();
            gui.disk_drill_scanning_path = None;
            gui.disk_drill_scanned_paths.clear();
            gui.disk_rescan_needed = true;
            gui.large_files_scanned_root = None;
            gui.pending_large_files_root = None;
            gui.treemap_hovered_path = None;
            gui.treemap_cache.invalidate();
        }
        GuiAction::DrillIntoDiskPath(path) => {
            crate::components::charts::clear_treemap_ephemeral_state();
            gui.drill_into_disk_path(path);
        }
        GuiAction::NavigateDiskBreadcrumb(depth) => {
            crate::components::charts::clear_treemap_ephemeral_state();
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
        GuiAction::ToggleCollectorBasketItem {
            path,
            size_bytes,
            is_dir,
        } => {
            gui.toggle_collector_basket_item(path.clone(), *size_bytes, *is_dir);
        }
        GuiAction::RemoveFromCollectorBasket(path) => {
            gui.remove_from_collector_basket(path);
        }
        GuiAction::ClearCollectorBasket => {
            gui.clear_collector_basket();
        }
        GuiAction::ToggleBasketPanelExpanded => {
            gui.basket_panel_expanded = !gui.basket_panel_expanded;
        }
        GuiAction::DismissBasketCleanSummary => {
            gui.basket_clean_summary = None;
        }
        GuiAction::DismissHiddenSpaceInsightResult => {
            gui.dismiss_hidden_insight_result();
        }
        GuiAction::ToggleDomainAllowlist(domain) => {
            let trimmed = domain.trim();
            if !trimmed.is_empty() {
                let exists = gui.is_domain_allowlisted(trimmed);
                gui.set_allowlist_for_domains(&[trimmed.to_string()], !exists);
                gui.status_message = if exists {
                    format!("Removed {trimmed} from login cookie allowlist")
                } else {
                    format!("Added {trimmed} to login cookie allowlist")
                };
            }
        }
        GuiAction::SetDomainSearchQuery(query) => {
            gui.domain_search_query = query.clone();
            gui.keyboard_list_cursor = None;
            gui.reset_list_page(GuiListKind::BrowserDomains);
        }
        GuiAction::SetDomainFilterMode(mode) => {
            gui.domain_filter_mode = *mode;
            gui.keyboard_list_cursor = None;
            gui.reset_list_page(GuiListKind::BrowserDomains);
        }
        GuiAction::SetDomainBrowserFilter(browser) => {
            gui.domain_browser_filter = browser.clone();
            gui.keyboard_list_cursor = None;
            gui.reset_list_page(GuiListKind::BrowserDomains);
        }
        GuiAction::SetDomainSortBy(sort) => {
            if gui.domain_sort_by == *sort {
                gui.domain_sort_desc = !gui.domain_sort_desc;
            } else {
                gui.domain_sort_by = *sort;
                gui.domain_sort_desc = sort.default_desc();
            }
            gui.keyboard_list_cursor = None;
            gui.reset_list_page(GuiListKind::BrowserDomains);
        }
        GuiAction::ToggleDomainSortDir => {
            gui.domain_sort_desc = !gui.domain_sort_desc;
            gui.keyboard_list_cursor = None;
            gui.reset_list_page(GuiListKind::BrowserDomains);
        }
        GuiAction::ToggleDomainSelection(domain) => {
            gui.toggle_domain_selection(domain);
        }
        GuiAction::ToggleSelectAllDomains => {
            gui.toggle_select_all_filtered_domains();
        }
        GuiAction::ClearDomainSelection => {
            gui.clear_domain_selection();
        }
        GuiAction::BatchSetDomainAllowlist { domains, protect } => {
            let changed = gui.set_allowlist_for_domains(domains, *protect);
            gui.status_message = if *protect {
                format!("Protected {changed} domain(s) in login cookie allowlist")
            } else {
                format!("Removed {changed} domain(s) from login cookie allowlist")
            };
        }
        GuiAction::SelectBrowserDomain(domain) => {
            gui.selected_browser_domain = domain.clone();
            if domain.is_some() {
                gui.selected_cleaner_item_id = None;
                gui.widgets.inspector_pane.set_open(true);
            }
        }
        GuiAction::RequestCleanBrowserPrivacy => {
            if gui.backend_read_only {
                let lang = gui.active_lang();
                let msg = tr(lang, "gui.cleaner.read_only_blocked").to_string();
                gui.status_message = msg.clone();
                gui.push_toast(
                    GuiToastLevel::Warn,
                    tr(lang, "nav.section.cleaner"),
                    msg,
                    None,
                );
            } else {
                let items = gui.browser_privacy_clean_items();
                let mode = gui.deletion_mode;
                if items.is_empty() {
                    gui.status_message =
                        "Run Refresh in Cleaner to detect prunable browser cookie/history databases."
                            .to_string();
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
        }
        GuiAction::SetCloudSearchQuery(query) => {
            gui.cloud_search_query = query.clone();
            gui.keyboard_list_cursor = None;
            gui.reset_list_page(GuiListKind::CloudItems);
        }
        GuiAction::SetCloudProviderFilter(provider) => {
            gui.cloud_provider_filter = *provider;
            gui.keyboard_list_cursor = None;
            gui.reset_list_page(GuiListKind::CloudItems);
        }
        GuiAction::SetCloudSortBy(sort) => {
            if gui.cloud_sort_by == *sort {
                gui.cloud_sort_desc = !gui.cloud_sort_desc;
            } else {
                gui.cloud_sort_by = *sort;
                gui.cloud_sort_desc = sort.default_desc();
            }
            gui.keyboard_list_cursor = None;
            gui.reset_list_page(GuiListKind::CloudItems);
        }
        GuiAction::ToggleCloudSortDir => {
            gui.cloud_sort_desc = !gui.cloud_sort_desc;
            gui.keyboard_list_cursor = None;
            gui.reset_list_page(GuiListKind::CloudItems);
        }
        GuiAction::ToggleSelectAllCloudItems => {
            gui.toggle_select_all_cloud_items();
        }
        GuiAction::RequestCleanCloudItems => {
            if gui.backend_read_only {
                let lang = gui.active_lang();
                let msg = tr(lang, "gui.cleaner.read_only_blocked").to_string();
                gui.status_message = msg.clone();
                gui.push_toast(
                    GuiToastLevel::Warn,
                    tr(lang, "nav.section.cleaner"),
                    msg,
                    None,
                );
            } else {
                let items = gui.selected_cloud_clean_items();
                if items.is_empty() {
                    gui.status_message = "No cloud storage cache items selected".to_string();
                } else {
                    let mode = gui.deletion_mode;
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
        GuiAction::SelectCleanerItem(item_id) => {
            gui.selected_cleaner_item_id = item_id.clone();
            if item_id.is_some() {
                gui.selected_browser_domain = None;
                gui.widgets.inspector_pane.set_open(true);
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
        GuiAction::SetOrphanKindFilter(kind) => {
            gui.orphan_kind_filter = *kind;
            gui.reset_list_page(GuiListKind::AppsOrphans);
        }
        GuiAction::SetOrphanSearchQuery(q) => {
            gui.orphan_search_query = q.clone();
            gui.reset_list_page(GuiListKind::AppsOrphans);
            #[cfg(feature = "rune-ui")]
            if gui.widgets.orphan_search_edit.text != *q {
                gui.widgets.orphan_search_edit.text = q.clone();
            }
        }
        GuiAction::SetOrphanSortBy(sort) => {
            if gui.orphan_sort_by == *sort {
                gui.orphan_sort_desc = !gui.orphan_sort_desc;
            } else {
                gui.orphan_sort_by = *sort;
                gui.orphan_sort_desc = sort.default_desc();
            }
            gui.reset_list_page(GuiListKind::AppsOrphans);
        }
        GuiAction::ToggleOrphanSortDir => {
            gui.orphan_sort_desc = !gui.orphan_sort_desc;
            gui.reset_list_page(GuiListKind::AppsOrphans);
        }
        GuiAction::ResetOrphanFilters => {
            gui.reset_orphan_filters();
            gui.reset_list_page(GuiListKind::AppsOrphans);
        }
        GuiAction::InspectOrphanEntry(id) => {
            gui.selected_orphan_id = Some(id.clone());
            #[cfg(feature = "rune-ui")]
            gui.widgets.inspector_pane.set_open(true);
        }
        GuiAction::ToggleOrphanEntry(id) => {
            gui.toggle_orphan_selection(id);
        }
        GuiAction::SelectHighConfidenceOrphans => {
            gui.select_high_confidence_orphans();
        }
        GuiAction::ToggleSelectAllOrphans => {
            gui.toggle_select_all_visible_orphans();
        }
        GuiAction::ClearOrphanSelection => {
            gui.clear_orphan_selection();
        }
        GuiAction::SetOutdatedManagerFilter(mgr) => {
            gui.outdated_manager_filter = mgr.clone();
            gui.reset_list_page(GuiListKind::AppsOutdated);
        }
        GuiAction::TogglePackagePin { manager, name } => {
            let pinned = gui.toggle_package_pin(manager, name);
            gui.status_message = match gui.active_lang() {
                Language::En => {
                    if pinned {
                        format!("Pinned {manager}:{name}")
                    } else {
                        format!("Unpinned {manager}:{name}")
                    }
                }
                Language::Vi => {
                    if pinned {
                        format!("Đã ghim {manager}:{name}")
                    } else {
                        format!("Đã bỏ ghim {manager}:{name}")
                    }
                }
            };
        }
        GuiAction::SetOptimizeSubView(sv) => {
            gui.optimize_subview = *sv;
            if *sv == OptimizeSubView::Hygiene {
                gui.refresh_dev_sweep_steps();
            }
        }
        GuiAction::OpenDevCacheSweepSchedule => {
            gui.section = GuiSection::Optimize;
            gui.optimize_subview = OptimizeSubView::Hygiene;
            gui.keyboard_list_cursor = None;
            gui.dev_settings_popover_open = false;
            gui.widgets.inspector_pane.set_open(false);
            gui.refresh_dev_sweep_steps();
            gui.status_message = format!(
                "{}...",
                tr(gui.active_lang(), "hygiene.profile_dev_cache_sweep")
            );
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
            ensure_builtin_hygiene_profiles(&mut gui.settings_draft.hygiene_profiles);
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
            ensure_builtin_hygiene_profiles(&mut gui.settings_draft.hygiene_profiles);
            for p in &mut gui.settings_draft.hygiene_profiles {
                if &p.name == profile_name {
                    p.interval_hours = (*interval_hours).max(1);
                    gui.settings_dirty = true;
                }
            }
        }
        GuiAction::SetHygieneSchedule {
            profile_name,
            enabled,
            interval_hours,
            stale_days,
        } => {
            apply_hygiene_schedule_fields(
                &mut gui.config.hygiene_profiles,
                profile_name,
                *enabled,
                *interval_hours,
                *stale_days,
            );
            apply_hygiene_schedule_fields(
                &mut gui.settings_draft.hygiene_profiles,
                profile_name,
                *enabled,
                *interval_hours,
                *stale_days,
            );
            gui.refresh_dev_sweep_steps();
            gui.status_message = if *enabled {
                format!(
                    "Scheduled '{profile_name}' every {}h",
                    (*interval_hours).max(1)
                )
            } else {
                format!("Schedule disabled for '{profile_name}'")
            };
        }
        GuiAction::SetHygieneStaleDays {
            profile_name,
            stale_days,
        } => {
            let days = Some((*stale_days).max(1));
            ensure_builtin_hygiene_profiles(&mut gui.config.hygiene_profiles);
            for p in &mut gui.config.hygiene_profiles {
                if &p.name == profile_name {
                    p.stale_days = days;
                }
            }
            ensure_builtin_hygiene_profiles(&mut gui.settings_draft.hygiene_profiles);
            for p in &mut gui.settings_draft.hygiene_profiles {
                if &p.name == profile_name {
                    p.stale_days = days;
                }
            }
            gui.refresh_dev_sweep_steps();
            gui.status_message = format!("{profile_name}: stale age {}d", (*stale_days).max(1));
        }
        GuiAction::RunHygieneProfile {
            profile_name,
            dry_run,
        } => {
            if *dry_run {
                gui.busy = true;
                gui.status_message = format!("Dry-running Auto-Hygiene '{profile_name}'...");
            } else {
                let permanent = gui
                    .ensured_hygiene_profiles()
                    .iter()
                    .find(|p| &p.name == profile_name)
                    .is_some_and(|p| p.uses_permanent_delete());
                gui.confirm_modal = Some(build_run_hygiene_confirm_modal(
                    gui.active_lang(),
                    profile_name.clone(),
                    permanent,
                ));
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
        GuiAction::SetElevationPreference(pref) => {
            gui.settings_draft.elevation_preference = *pref;
            gui.settings_dirty = true;
            if let Some(prompt) = &mut gui.elevation_prompt {
                prompt.error = None;
            }
            gui.status_message = match gui.active_lang() {
                Language::En => {
                    format!(
                        "Elevation preference: {}",
                        gui.elevation_preference_label(*pref)
                    )
                }
                Language::Vi => format!(
                    "Chế độ cấp quyền: {}",
                    gui.elevation_preference_label(*pref)
                ),
            };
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
        GuiAction::SetLogSessionFilter(filter) => {
            gui.set_log_session_filter(*filter);
            gui.reset_list_page(GuiListKind::Logs);
        }
        GuiAction::SelectLog(id) => {
            gui.select_log(*id);
            gui.open_log_detail_modal();
        }
        GuiAction::ToggleLogRawDetail(id) => {
            if !gui.log_raw_detail_expanded.remove(id) {
                gui.log_raw_detail_expanded.insert(*id);
            }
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
            gui.selected_recovery_inspector_target =
                Some(RecoveryInspectorTarget::TrashItem(id.clone()));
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
            if dest.is_none() {
                gui.recovery.trash_dest_check = None;
            }
        }
        GuiAction::SelectRecoverySnapshot(id) => {
            gui.recovery.selected_snapshot_id = Some(id.clone());
            gui.recovery.snapshot_rel_path = PathBuf::new();
            gui.recovery.selected_snapshot_paths.clear();
            gui.selected_recovery_inspector_target =
                Some(RecoveryInspectorTarget::Snapshot(id.clone()));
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
            if *tab == crate::state::SettingsTab::UpdatesAbout {
                gui.update_available_modal = None;
                gui.update_modal_pending = false;
            }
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
            gui.selected_recovery_inspector_target =
                Some(RecoveryInspectorTarget::DeepScanCandidate(*id));
            gui.widgets.inspector_pane.set_open(true);
        }
        GuiAction::SetRecoveryExportDest(dest) => {
            gui.recovery.export_dest_dir = Some(dest.clone());
            gui.recovery.allow_unknown_destination = false;
            #[cfg(feature = "rune-ui")]
            {
                let next_text = dest.display().to_string();
                if gui.widgets.recovery_export_dest_edit.text.trim() != next_text {
                    gui.widgets.recovery_export_dest_edit.text = next_text;
                }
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
                let next_text = dest.display().to_string();
                if gui.widgets.recovery_image_dest_edit.text.trim() != next_text {
                    gui.widgets.recovery_image_dest_edit.text = next_text;
                }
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
        GuiAction::SetDdrescueBlockSize(size) => {
            gui.recovery.ddrescue_block_size = size.clone();
        }
        GuiAction::SetDdrescueSkipSize(size) => {
            gui.recovery.ddrescue_skip_size = size.clone();
        }
        GuiAction::ToggleDdrescueForce => {
            gui.recovery.ddrescue_force = !gui.recovery.ddrescue_force;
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
        GuiAction::InspectCleanerItem(item_id) => {
            gui.selected_cleaner_item_id = Some(item_id.clone());
            gui.selected_browser_domain = None;
            gui.widgets.inspector_pane.set_open(true);
        }
        GuiAction::InspectDevItem(item_id) => {
            gui.selected_dev_item_id = Some(item_id.clone());
            gui.selected_git_repo_inspect = None;
            gui.widgets.inspector_pane.set_open(true);
        }
        GuiAction::InspectRecoveryItem(target) => {
            gui.selected_recovery_inspector_target = Some(target.clone());
            if let RecoveryInspectorTarget::DeepScanCandidate(cid) = target {
                gui.recovery.focused_candidate_id = Some(*cid);
            }
            gui.widgets.inspector_pane.set_open(true);
        }
        GuiAction::ToggleDevSettingsPopover => {
            gui.dev_settings_popover_open = !gui.dev_settings_popover_open;
        }
        GuiAction::CloseDevSettingsPopover => {
            gui.dev_settings_popover_open = false;
        }
        GuiAction::SetDashboardChartHover(idx) => {
            gui.dashboard_chart_hover = *idx;
        }
        GuiAction::SetLargeFilesSizeBucket(bucket) => {
            gui.large_files_size_bucket = *bucket;
        }
        GuiAction::SetMonitorChartHover { chart, idx } => match chart {
            MonitorChartKind::Cpu => gui.monitor_cpu_chart_hover = *idx,
            MonitorChartKind::Memory => gui.monitor_mem_chart_hover = *idx,
            MonitorChartKind::Network => gui.monitor_net_chart_hover = *idx,
            MonitorChartKind::CpuCore => gui.monitor_cpu_core_hover = *idx,
        },
        GuiAction::DismissPostCleanImpact => {
            gui.post_clean_impact_dismissed = true;
        }
        GuiAction::ToggleAgentsCatalogExpanded => {
            let currently_open = !gui.agents_catalog_user_collapsed
                && (gui.agents_catalog_expanded
                    || !gui.agents_catalog_filter.trim().is_empty()
                    || !gui.search_query.trim().is_empty());
            if currently_open {
                gui.agents_catalog_expanded = false;
                gui.agents_catalog_user_collapsed = true;
            } else {
                gui.agents_catalog_expanded = true;
                gui.agents_catalog_user_collapsed = false;
            }
        }
        GuiAction::SetAgentsCatalogFilter(q) => {
            gui.agents_catalog_filter = q.clone();
            gui.agents_catalog_user_collapsed = false;
        }
        GuiAction::ToggleShortcutsModal => {
            gui.shortcuts_modal_open = !gui.shortcuts_modal_open;
        }
        GuiAction::CloseShortcutsModal => {
            gui.shortcuts_modal_open = false;
        }
        GuiAction::OpenOnboarding => {
            gui.onboarding_open = true;
            gui.onboarding_step = 0;
        }
        GuiAction::SetOnboardingStep(step) => {
            gui.onboarding_step = (*step).min(2);
        }
        GuiAction::SetOnboardingDeletionMode(mode) => {
            gui.deletion_mode = *mode;
        }
        GuiAction::CompleteOnboarding | GuiAction::SkipOnboarding => {
            gui.onboarding_open = false;
            gui.config.onboarding_completed = true;
            gui.settings_draft.onboarding_completed = true;
        }
        GuiAction::SetDragDropHover(over) => {
            gui.drag_drop_hover = *over;
        }
        GuiAction::KeyboardNavMove(delta) => {
            let len = keyboard_nav_len(gui);
            if len == 0 {
                gui.keyboard_list_cursor = None;
            } else {
                let next = match gui.keyboard_list_cursor {
                    None => {
                        if *delta < 0 {
                            len - 1
                        } else {
                            0
                        }
                    }
                    Some(cur) => {
                        let cur = cur.min(len - 1) as isize;
                        (cur + (*delta as isize)).clamp(0, (len - 1) as isize) as usize
                    }
                };
                gui.keyboard_list_cursor = Some(next);
            }
        }
        GuiAction::KeyboardNavToggle => {
            apply_keyboard_nav_toggle(gui);
        }
        GuiAction::KeyboardNavBack => {
            if gui.section == GuiSection::Disk
                && gui.disk_subview == DiskSubView::SpaceLens
                && !gui.disk_breadcrumb.is_empty()
            {
                let depth = gui.disk_breadcrumb.len().saturating_sub(1);
                gui.navigate_disk_breadcrumb(depth);
                gui.keyboard_list_cursor = None;
            }
        }
        GuiAction::CommandPaletteMove(delta) => {
            let entries = filtered_palette_entries(gui.active_lang(), &gui.command_palette.query);
            if !entries.is_empty() {
                let len = entries.len() as isize;
                let cur = (gui.command_palette.active_index.min(entries.len() - 1)) as isize;
                let next = (cur + (*delta as isize)).rem_euclid(len) as usize;
                gui.command_palette.active_index = next;
            }
        }
        _ => {}
    }
}

pub(super) fn handle_request_clean_media_duplicates(gui: &mut GuiState) {
    let lang = gui.active_lang();
    if gui.backend_read_only {
        let msg = tr(lang, "gui.cleaner.read_only_blocked").to_string();
        gui.status_message = msg.clone();
        gui.push_toast(GuiToastLevel::Warn, tr(lang, "nav.section.disk"), msg, None);
        return;
    }
    let mode = DeletionMode::Trash;
    let items = gui.selected_media_clean_items();
    if items.is_empty() {
        let msg = tr(lang, "status.nothing_selected").to_string();
        gui.status_message = msg.clone();
        gui.push_toast(GuiToastLevel::Warn, tr(lang, "nav.section.disk"), msg, None);
    } else {
        gui.status_message = format!("Ready to trash {} media duplicate(s)", items.len());
        gui.confirm_modal = Some(confirm_modal_for_clean(
            gui,
            items.clone(),
            mode,
            GuiConfirmAction::CleanMediaDuplicates { items, mode },
        ));
    }
}

fn handle_request_clean_section(gui: &mut GuiState, section: GuiSection) {
    let mode = if section == GuiSection::DevCaches {
        gui.dev_deletion_mode
    } else {
        gui.deletion_mode
    };
    handle_request_clean_section_with_mode(gui, section, mode);
}

fn handle_request_empty_trash(gui: &mut GuiState) {
    let lang = gui.active_lang();
    if gui.backend_read_only {
        let msg = tr(lang, "gui.cleaner.read_only_blocked").to_string();
        gui.status_message = msg.clone();
        gui.push_toast(
            GuiToastLevel::Warn,
            tr(lang, "recovery.trash.empty_btn"),
            msg,
            None,
        );
        return;
    }
    if gui.recovery.loaded_once && gui.recovery.trash_items.is_empty() {
        let msg = tr(lang, "recovery.trash.empty_already").to_string();
        gui.status_message = msg.clone();
        gui.push_toast(
            GuiToastLevel::Info,
            tr(lang, "recovery.trash.empty_btn"),
            msg,
            None,
        );
        return;
    }
    let item_count = gui.recovery.trash_items.len();
    let total_bytes = if item_count > 0 {
        gui.recovery
            .trash_items
            .iter()
            .fold(0u64, |acc, item| acc.saturating_add(item.size_bytes))
    } else {
        gui.post_clean_trash_pending_bytes
    };
    gui.confirm_modal = Some(build_empty_trash_confirm_modal(
        lang,
        item_count,
        total_bytes,
    ));
}

fn next_dry_run_toggle_mode(gui: &GuiState) -> DeletionMode {
    if gui.active_deletion_mode() == DeletionMode::DryRun {
        if gui.section == GuiSection::DevCaches
            && gui.dev_caches_subview != DevCachesSubView::GitHygiene
        {
            DeletionMode::Permanent
        } else {
            DeletionMode::Trash
        }
    } else {
        DeletionMode::DryRun
    }
}

fn handle_request_clean_section_with_mode(
    gui: &mut GuiState,
    section: GuiSection,
    mode: DeletionMode,
) {
    let lang = gui.active_lang();
    if gui.backend_read_only {
        let msg = tr(lang, "gui.cleaner.read_only_blocked").to_string();
        gui.status_message = msg.clone();
        gui.push_toast(GuiToastLevel::Warn, tr(lang, section.i18n_key()), msg, None);
        return;
    }
    let items = gui.selected_items_for_section(section);
    if items.is_empty() {
        let msg = tr(lang, "status.nothing_selected").to_string();
        gui.status_message = msg.clone();
        gui.push_toast(GuiToastLevel::Warn, tr(lang, section.i18n_key()), msg, None);
    } else {
        gui.confirm_modal = Some(confirm_modal_for_clean(
            gui,
            items.clone(),
            mode,
            GuiConfirmAction::CleanItems {
                section,
                items,
                mode,
            },
        ));
    }
}

fn open_clean_items_modal_or_feedback(
    gui: &mut GuiState,
    section_key: &str,
    items: Vec<CleanItem>,
    make_action: impl FnOnce(Vec<CleanItem>, DeletionMode) -> GuiConfirmAction,
) {
    let lang = gui.active_lang();
    if gui.backend_read_only {
        let msg = tr(lang, "gui.cleaner.read_only_blocked").to_string();
        gui.status_message = msg.clone();
        gui.push_toast(GuiToastLevel::Warn, tr(lang, section_key), msg, None);
        return;
    }
    if items.is_empty() {
        let msg = tr(lang, "status.nothing_selected").to_string();
        gui.status_message = msg.clone();
        gui.push_toast(GuiToastLevel::Warn, tr(lang, section_key), msg, None);
        return;
    }
    let mode = gui.deletion_mode;
    let action = make_action(items.clone(), mode);
    gui.confirm_modal = Some(confirm_modal_for_clean(gui, items, mode, action));
}

fn clean_item_from_orphan(o: &broomie_core::analyzer::OrphanedAppEntry) -> CleanItem {
    broomie_core::cleaners::CleanItem {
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
        guard_process_names: Vec::new(),
        guard_app_label: None,
        notes: Some(o.reason.clone()),
    }
}

fn selected_orphan_clean_items(gui: &GuiState) -> Vec<CleanItem> {
    gui.orphaned_app_data
        .iter()
        .filter(|o| gui.selected_orphan_ids.contains(&o.id))
        .map(clean_item_from_orphan)
        .collect()
}

pub(super) fn handle_request_clean_orphans(gui: &mut GuiState) {
    let lang = gui.active_lang();
    if gui.backend_read_only {
        let msg = tr(lang, "gui.cleaner.read_only_blocked").to_string();
        gui.status_message = msg.clone();
        gui.push_toast(GuiToastLevel::Warn, tr(lang, "nav.section.apps"), msg, None);
        return;
    }
    let items = selected_orphan_clean_items(gui);
    let mode = DeletionMode::Trash;
    if items.is_empty() {
        let msg = tr(lang, "status.nothing_selected").to_string();
        gui.status_message = msg.clone();
        gui.push_toast(GuiToastLevel::Warn, tr(lang, "nav.section.apps"), msg, None);
    } else {
        gui.confirm_modal = Some(confirm_modal_for_clean(
            gui,
            items.clone(),
            mode,
            GuiConfirmAction::CleanOrphans { items, mode },
        ));
    }
}

pub(super) fn handle_request_clean_single_orphan(gui: &mut GuiState, orphan_id: &str) {
    let lang = gui.active_lang();
    if gui.backend_read_only {
        let msg = tr(lang, "gui.cleaner.read_only_blocked").to_string();
        gui.status_message = msg.clone();
        gui.push_toast(GuiToastLevel::Warn, tr(lang, "nav.section.apps"), msg, None);
        return;
    }
    let Some(entry) = gui.orphaned_app_data.iter().find(|o| o.id == orphan_id) else {
        let msg = tr(lang, "status.nothing_selected").to_string();
        gui.status_message = msg.clone();
        gui.push_toast(GuiToastLevel::Warn, tr(lang, "nav.section.apps"), msg, None);
        return;
    };
    let items = vec![clean_item_from_orphan(entry)];
    let mode = DeletionMode::Trash;
    gui.confirm_modal = Some(confirm_modal_for_clean(
        gui,
        items.clone(),
        mode,
        GuiConfirmAction::CleanOrphans { items, mode },
    ));
}

pub(crate) fn dispatch_headless(gui: &mut GuiState, tx: &mut Tx, action: GuiAction) {
    apply_shared_sync_action(gui, &action);
    match action {
        GuiAction::RefreshActiveSection => {
            if matches!(gui.section, GuiSection::Optimize | GuiSection::DevCaches) {
                gui.refresh_dev_sweep_steps();
            }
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
        GuiAction::RequestElevateItem(item_id) => {
            handle_request_elevate_item(gui, &item_id);
        }
        GuiAction::RunTouchId { enabled, dry_run } => {
            if !dry_run && gui.profile.privilege == PrivilegeLevel::User {
                gui.confirm_modal = Some(build_touchid_confirm_modal(gui.active_lang(), enabled));
            } else {
                gui.status_message = if enabled {
                    "Enabling Touch ID for sudo...".to_string()
                } else {
                    "Disabling Touch ID for sudo...".to_string()
                };
            }
        }
        GuiAction::RequestCleanCleaner => {
            handle_request_clean_section(gui, GuiSection::Cleaner);
        }
        GuiAction::RequestCleanSafeItems => {
            let _ = gui.open_clean_safe_confirm_modal_or_feedback();
        }
        GuiAction::RequestCleanExternalVolume => {
            let items = gui.selected_external_clean_items();
            open_clean_items_modal_or_feedback(gui, "nav.section.cleaner", items, |items, mode| {
                GuiConfirmAction::CleanExternalVolume { items, mode }
            });
        }
        GuiAction::RequestDryRunDevCaches => {
            handle_request_clean_section_with_mode(
                gui,
                GuiSection::DevCaches,
                DeletionMode::DryRun,
            );
        }
        GuiAction::RequestCleanDevCaches => {
            handle_request_clean_section(gui, GuiSection::DevCaches);
        }
        GuiAction::RequestCleanMediaDuplicates => {
            handle_request_clean_media_duplicates(gui);
        }
        GuiAction::RequestCleanOrphans => {
            handle_request_clean_orphans(gui);
        }
        GuiAction::RequestCleanSingleOrphan(id) => {
            handle_request_clean_single_orphan(gui, &id);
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
            gui.smart_care_auto_prompt_after_scan = false;
            gui.smart_care_scanning = true;
            gui.busy = true;
            gui.status_message = "Running Smart Care scan...".to_string();
        }
        GuiAction::SmartCarePreviewDryRun => {
            let lang = gui.active_lang();
            if let Some(report) = &gui.smart_care_report {
                if report.safe_clean_items.is_empty() {
                    let msg = tr(lang, "gui.dash.smart_care_empty_msg").to_string();
                    gui.status_message = msg.clone();
                    gui.push_toast(GuiToastLevel::Info, "Smart Care", msg, None);
                } else {
                    gui.smart_care_applying = true;
                    gui.busy = true;
                    gui.status_message = tr(lang, "gui.dash.smart_care_previewing").to_string();
                }
            } else {
                let msg = tr(lang, "gui.dash.smart_care_unscanned_hint").to_string();
                gui.status_message = msg.clone();
                gui.push_toast(GuiToastLevel::Info, "Smart Care", msg, None);
            }
        }
        GuiAction::SmartCareRunSafeFixes => {
            let _ = gui.open_smart_care_confirm_modal_or_feedback();
        }
        GuiAction::CopyBugReport => {
            if let Some(entry) = gui.selected_diagnostic() {
                let report = format_bug_report(entry, &gui.profile);
                tx.copy(report);
                gui.status_message = tr(gui.active_lang(), "gui.logs.copied_toast").to_string();
            }
        }
        GuiAction::CheckForUpdates => {
            prepare_manual_update_check(gui, false, false);
        }
        GuiAction::OpenUpdateReleaseUrl => {
            let url = resolve_safe_update_release_url(gui);
            tx.copy(url.clone());
            gui.status_message = url;
        }
        GuiAction::CopyExternalUpgradeCommand => {
            if let Some((_, _, cmd)) = gui.external_update_manager_details() {
                tx.copy(cmd);
                let msg = tr(gui.active_lang(), "update.external_pkg_copied").to_string();
                gui.status_message = msg.clone();
                gui.push_toast(GuiToastLevel::Info, "Update", msg, None);
            }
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
                dispatch_headless(
                    gui,
                    tx,
                    GuiAction::RunTouchId {
                        enabled: true,
                        dry_run: false,
                    },
                );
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
            open_update_confirm_if_available(gui, false);
        }
        GuiAction::ForceApplyUpdate => {
            let _ = handle_update_check_or_prompt(gui, true, false);
        }
        GuiAction::ConfirmForceUpdate => {
            let lang = gui.active_lang();
            if gui
                .confirm_modal
                .as_ref()
                .is_some_and(|m| matches!(m.action, GuiConfirmAction::ApplyUpdate { .. }))
            {
                gui.confirm_modal = None;
                gui.running_tasks.retain(|t| t.slot == TaskSlot::Update);
                gui.hidden_insight_running = None;
                gui.disk_drill_scanning_path = None;
                gui.update_applying = true;
                gui.update_progress = Some(UpdateProgress::stage(
                    UpdateStage::Checking,
                    tr(lang, "update.stage.checking"),
                ));
                gui.status_message = tr(lang, "update.force_applying").to_string();
            }
        }
        GuiAction::CheckAndUpdate => {
            let _ = handle_update_check_or_prompt(gui, false, true);
        }
        GuiAction::RestartAfterUpdate => {
            gui.status_message = tr(gui.active_lang(), "update.restarting").to_string();
        }
        GuiAction::ConfirmModalExecute => {
            let lang = gui.active_lang();
            if let Some(modal) = gui.confirm_modal.take() {
                if modal.requires_checkbox && !modal.danger_acknowledged {
                    gui.confirm_modal = Some(modal);
                    return;
                }
                if let Some(prompt) = gui.build_elevation_prompt_for_confirm(&modal.action) {
                    gui.widgets.clear_password();
                    gui.elevation_prompt = Some(prompt);
                    gui.status_message = "Administrator elevation required".to_string();
                    return;
                }
                let selected_leftovers = gui.uninstall_review.take().map(|r| r.selected_paths());
                gui.basket_risk_review = None;
                match modal.action {
                    GuiConfirmAction::UninstallApp { app_identifier, .. } => {
                        let count = selected_leftovers.as_ref().map_or(0, Vec::len);
                        gui.status_message = format!(
                            "Confirmed uninstall for {app_identifier} ({count} leftover item(s))..."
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
                            gui.status_message = "Administrator elevation required".to_string();
                        } else {
                            gui.busy = true;
                            gui.status_message = if enabled {
                                "Enabling Touch ID for sudo...".to_string()
                            } else {
                                "Disabling Touch ID for sudo...".to_string()
                            };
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
                        gui.status_message =
                            format!("Running Auto-Hygiene profile '{profile_name}'...");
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
                let msg = tr(gui.active_lang(), "running_apps.all_skipped_notice").to_string();
                gui.status_message = msg.clone();
                gui.push_toast(GuiToastLevel::Warn, "Cleaner", msg, None);
            }
        }
        GuiAction::RequestDedupeZeroLoss { action } => {
            let groups = gui.selected_zero_loss_dedupe_groups();
            if groups.is_empty() {
                gui.status_message = "No duplicates selected".to_string();
            } else if action == DedupeAction::Reflink {
                gui.status_message = tr(gui.active_lang(), "dedupe.action_reflink").to_string();
            } else {
                let dry_run = gui.deletion_mode == DeletionMode::DryRun;
                gui.confirm_modal = build_zero_loss_dedupe_modal(gui, action, dry_run);
            }
        }
        GuiAction::RequestDeleteDiskSnapshot(id) => {
            gui.confirm_modal = Some(build_delete_disk_snapshot_modal(gui.active_lang(), id));
        }
        GuiAction::InspectVolumeSpaceBreakdown => {
            gui.status_message = tr(gui.active_lang(), "space_lens.breakdown_title").to_string();
        }
        GuiAction::RequestCleanCollectorBasket => {
            if let Some(modal) = build_clean_collector_basket_modal(gui) {
                gui.basket_risk_review = None;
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
        GuiAction::DiffDiskSnapshotVsLive { before_id } => {
            gui.status_message = format!("Diffing snapshot {before_id} vs live disk...");
        }
        GuiAction::DiffDiskSnapshots {
            before_id,
            after_id,
        } => {
            gui.status_message = match &after_id {
                Some(after) => format!("Diffing snapshots {before_id} -> {after}..."),
                None => format!("Diffing snapshot {before_id} vs live disk..."),
            };
        }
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
            if !gui.recovery.is_source_locked_encrypted()
                && gui.recovery.selected_source_path.is_some()
            {
                gui.recovery.scanning = true;
                gui.status_message = tr(gui.active_lang(), "recovery.status.scanning").to_string();
            }
        }
        GuiAction::CancelRecoveryScan => {
            gui.recovery.scanning = false;
            gui.status_message = "Recovery scan cancelled".to_string();
        }
        GuiAction::StartRecoveryDiskImage => {
            if gui.recovery.can_start_imaging() {
                gui.recovery.imaging = true;
                gui.status_message = tr(gui.active_lang(), "recovery.status.imaging").to_string();
            }
        }
        GuiAction::CancelRecoveryDiskImage => {
            gui.recovery.imaging = false;
            gui.status_message = "Disk imaging cancelled".to_string();
        }
        GuiAction::RequestCleanAiOrphans => {
            let items = gui.ai_model_orphan_clean_items();
            let mode = gui.dev_deletion_mode;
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
            let mode = gui.dev_deletion_mode;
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
        GuiAction::RequestCleanSelectedWorktrees => {
            let (items, dirty_names, unmerged_names) = gui.selected_worktrees_for_clean();
            let untracked_names = gui.selected_worktrees_untracked_names();
            let mode = gui.git_worktree_deletion_mode;
            if items.is_empty() {
                gui.status_message = tr(gui.active_lang(), "git_hygiene.none_selected").to_string();
            } else {
                gui.confirm_modal = Some(build_clean_git_worktrees_modal(
                    gui,
                    items,
                    dirty_names,
                    unmerged_names,
                    untracked_names,
                    mode,
                ));
            }
        }
        GuiAction::RequestCleanSingleWorktree(wt_id) => {
            let mode = gui.git_worktree_deletion_mode;
            if let Some(payload) = gui.single_worktree_for_clean(&wt_id) {
                gui.confirm_modal = Some(build_clean_git_worktrees_modal(
                    gui,
                    payload.items,
                    payload.dirty_names,
                    payload.unmerged_names,
                    payload.untracked_names,
                    mode,
                ));
            } else {
                gui.status_message = tr(gui.active_lang(), "git_hygiene.none_selected").to_string();
            }
        }
        GuiAction::RequestOptimizeGitRepos {
            repo_roots,
            dry_run,
        } => {
            let (targets, est_bytes) = gui.git_repo_optimize_requests_for(repo_roots.as_deref());
            if targets.is_empty() {
                gui.status_message =
                    tr(gui.active_lang(), "git_hygiene.repo.none_selected").to_string();
            } else {
                gui.confirm_modal = Some(build_optimize_git_repos_modal(
                    gui, targets, est_bytes, dry_run,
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
        GuiAction::DropFiles(paths) => {
            let _ = handle_drop_files(gui, &paths);
        }
        GuiAction::CopyPathToClipboard(path) => {
            let value = path.display().to_string();
            tx.copy(value.clone());
            gui.status_message = format!("Copied {value}");
            gui.push_toast(
                GuiToastLevel::Success,
                tr(gui.active_lang(), "dev.inspector.copy_path"),
                value,
                None,
            );
        }
        GuiAction::RevealPath(path) => {
            gui.status_message = format!("Reveal: {}", path.display());
        }
        GuiAction::KeyboardNavActivate => {
            let _ = apply_keyboard_nav_activate(gui);
        }
        GuiAction::CommandPaletteActivate => {
            let entries = filtered_palette_entries(gui.active_lang(), &gui.command_palette.query);
            if !entries.is_empty() {
                let idx = gui.command_palette.active_index.min(entries.len() - 1);
                let act = entries[idx].action.clone();
                dispatch_headless(gui, tx, GuiAction::ExecutePaletteAction(act));
            }
        }
        GuiAction::ExecutePaletteAction(act) => {
            gui.command_palette.open = false;
            gui.command_palette.query.clear();
            gui.widgets.palette_edit.clear();
            match act {
                CommandPaletteAction::Navigate(sec) => {
                    dispatch_headless(gui, tx, GuiAction::Navigate(sec));
                }
                CommandPaletteAction::SwitchTheme(tk) => {
                    gui.config.theme = tk;
                    gui.settings_draft.theme = tk;
                }
                CommandPaletteAction::CycleTheme => {
                    let all = [
                        ThemeKind::Adaptive,
                        ThemeKind::StudioLight,
                        ThemeKind::Catppuccin,
                        ThemeKind::TokyoNight,
                        ThemeKind::Gruvbox,
                        ThemeKind::Dracula,
                        ThemeKind::Nord,
                        ThemeKind::HighContrast,
                    ];
                    let current = gui.active_theme();
                    let idx = all.iter().position(|&t| t == current).unwrap_or(0);
                    let next = all[(idx + 1) % all.len()];
                    gui.config.theme = next;
                    gui.settings_draft.theme = next;
                }
                CommandPaletteAction::ToggleLanguage => {
                    let next = next_language(gui.active_lang());
                    gui.config.lang = next;
                    gui.settings_draft.lang = next;
                }
                CommandPaletteAction::OpenShortcuts => {
                    gui.shortcuts_modal_open = true;
                }
                CommandPaletteAction::OpenOnboarding => {
                    dispatch_headless(gui, tx, GuiAction::OpenOnboarding);
                }
                CommandPaletteAction::ToggleDryRunMode => {
                    let next = next_dry_run_toggle_mode(gui);
                    dispatch_headless(gui, tx, GuiAction::SetDeletionMode(next));
                }
                CommandPaletteAction::CleanSafeItems => {
                    dispatch_headless(gui, tx, GuiAction::RequestCleanSafeItems);
                }
                CommandPaletteAction::EmptyTrash => {
                    dispatch_headless(gui, tx, GuiAction::RequestEmptyTrash);
                }
                CommandPaletteAction::OpenJobsDrawer => {
                    gui.jobs_drawer_open = true;
                }
                CommandPaletteAction::RefreshCurrentSection => {
                    dispatch_headless(gui, tx, GuiAction::RefreshActiveSection);
                }
                CommandPaletteAction::SmartCareScan => {
                    dispatch_headless(gui, tx, GuiAction::SmartCareScan);
                }
                CommandPaletteAction::TakeJunkSnapshot => {
                    dispatch_headless(gui, tx, GuiAction::TakeJunkSnapshot);
                }
                CommandPaletteAction::CheckForUpdates => {
                    dispatch_headless(gui, tx, GuiAction::CheckForUpdates);
                }
                CommandPaletteAction::ExportCleanReport => {
                    gui.status_message =
                        tr(gui.active_lang(), "gui.palette.export_report").to_string();
                }
                CommandPaletteAction::SampleProcessBandwidth
                | CommandPaletteAction::SampleDeepSensors
                | CommandPaletteAction::ProfileBootTime => {
                    dispatch_headless(gui, tx, GuiAction::Navigate(GuiSection::Monitor));
                }
                CommandPaletteAction::ToggleDevCacheSweepSchedule => {
                    dispatch_headless(gui, tx, GuiAction::OpenDevCacheSweepSchedule);
                    let toggle_action = next_dev_cache_sweep_toggle_action(gui);
                    dispatch_headless(gui, tx, toggle_action);
                }
                CommandPaletteAction::RunDevCacheSweepNow => {
                    dispatch_headless(gui, tx, GuiAction::OpenDevCacheSweepSchedule);
                    dispatch_headless(
                        gui,
                        tx,
                        GuiAction::RunHygieneProfile {
                            profile_name: broomie_core::DEV_CACHE_SWEEP_PROFILE_NAME.to_string(),
                            dry_run: false,
                        },
                    );
                }
                CommandPaletteAction::DryRunDevCacheSweep => {
                    dispatch_headless(gui, tx, GuiAction::OpenDevCacheSweepSchedule);
                    dispatch_headless(
                        gui,
                        tx,
                        GuiAction::RunHygieneProfile {
                            profile_name: broomie_core::DEV_CACHE_SWEEP_PROFILE_NAME.to_string(),
                            dry_run: true,
                        },
                    );
                }
                CommandPaletteAction::ClearSessionElevationPassword => {
                    dispatch_headless(gui, tx, GuiAction::ClearSessionElevationPassword);
                }
            }
        }
        _ => {}
    }
    gui.maybe_flush_pending_update_popup();
    schedule_toast_prune(gui, tx);
}

fn resolve_safe_update_release_url(gui: &GuiState) -> String {
    let url = gui
        .update_available_modal
        .as_ref()
        .or(gui.update_check.as_ref())
        .map(|u| u.release_url.trim())
        .filter(|u| !u.is_empty())
        .unwrap_or("https://github.com/era-oss/broomie/releases");
    if url.starts_with("https://") && !url.chars().any(|c| c.is_control() || c.is_whitespace()) {
        url.to_string()
    } else {
        "https://github.com/era-oss/broomie/releases".to_string()
    }
}

fn spawn_large_old_scan(
    s: &mut RuneAppState,
    root: PathBuf,
    min_size_mb: u64,
    min_age_days: Option<u64>,
    top: usize,
) {
    s.gui.pending_large_files_root = Some(root.clone());
    s.spawn_command(
        TaskSlot::LargeFiles,
        CoreCommand::FindLargeOld {
            root,
            filter: LargeOldFilter {
                min_size_bytes: min_size_mb.saturating_mul(1024 * 1024),
                min_age_days,
                top,
            },
        },
    );
}

fn spawn_disk_section_tasks(s: &mut RuneAppState, force_rescan: bool) -> bool {
    let root = effective_disk_root(&s.gui, &s.home_dir);
    let tree_is_fresh = !force_rescan
        && s.gui.disk_tree.is_some()
        && !s.gui.disk_rescan_needed
        && s.gui.disk_scanned_root.as_deref() == Some(root.as_path());

    if tree_is_fresh {
        if !s.tasks.slots.contains_key(&TaskSlot::DiskTree) {
            s.gui.disk_drill_scanning_path = None;
        }
        let mut started = false;
        if s.gui.disk_subview == DiskSubView::LargeOld
            && s.gui.large_files_scanned_root.as_deref() != Some(root.as_path())
            && !s.tasks.slots.contains_key(&TaskSlot::LargeFiles)
        {
            let min_mb = s.gui.large_min_size_mb;
            let min_age = s.gui.large_age_filter.min_age_days();
            s.gui.busy = true;
            spawn_large_old_scan(s, root, min_mb, min_age, 50);
            started = true;
        }
        return started;
    }

    s.gui.disk_drill_scanning_path = None;
    s.gui.disk_drill_scanned_paths.clear();
    if force_rescan {
        s.gui.disk_rescan_needed = true;
        s.gui.large_files_scanned_root = None;
    }

    let (slot, cmds) = build_section_commands(&s.gui, &s.home_dir, GuiSection::Disk);
    s.gui.busy = true;
    s.spawn_commands(slot, cmds);

    let meta_cmds = build_disk_meta_commands(&s.gui, &s.home_dir, force_rescan);
    if !meta_cmds.is_empty() {
        s.spawn_commands(TaskSlot::DiskMeta, meta_cmds);
    }

    if s.gui.disk_subview == DiskSubView::LargeOld
        && (force_rescan
            || s.gui.disk_rescan_needed
            || s.gui.large_files_scanned_root.as_deref() != Some(root.as_path()))
    {
        let min_mb = s.gui.large_min_size_mb;
        let min_age = s.gui.large_age_filter.min_age_days();
        spawn_large_old_scan(s, root, min_mb, min_age, 50);
    }

    true
}

pub(super) fn dispatch_live(s: &mut RuneAppState, tx: &mut Tx, action: GuiAction) {
    let probe_due_to_pref = matches!(&action, GuiAction::SetElevationPreference(_));
    let probe_due_to_modal_open = matches!(
        &action,
        GuiAction::RequestCleanCleaner
            | GuiAction::RequestCleanDevCaches
            | GuiAction::RequestCleanMediaDuplicates
            | GuiAction::RequestCleanBrowserPrivacy
            | GuiAction::RequestCleanCloudItems
            | GuiAction::RequestCleanExternalVolume
            | GuiAction::RequestCleanAiOrphans
            | GuiAction::RequestCleanAgentStorage
            | GuiAction::RequestCleanSelectedWorktrees
            | GuiAction::RequestCleanSingleWorktree(_)
            | GuiAction::RequestCleanOsTraces
            | GuiAction::RequestCleanBrokenFiles
            | GuiAction::RequestCleanExactDuplicates
            | GuiAction::RequestCleanHygiene
            | GuiAction::RequestCleanLargeFiles
            | GuiAction::RequestCleanOrphans
            | GuiAction::RequestCleanSingleOrphan(_)
            | GuiAction::RequestCleanCollectorBasket
            | GuiAction::RequestCleanHiddenSpaceInsight(_)
            | GuiAction::RequestElevateItem(_)
            | GuiAction::RequestApplySlimSelected
            | GuiAction::RequestApplyOptimization(_)
            | GuiAction::RunTouchId { dry_run: false, .. }
            | GuiAction::GrantPermission(PermissionId::TouchIdSudo)
    );
    apply_shared_sync_action(&mut s.gui, &action);

    match action {
        GuiAction::Navigate(section) => {
            if section == GuiSection::Recovery && s.gui.recovery.loaded_once {
                s.spawn_commands(
                    TaskSlot::RecoveryMeta,
                    vec![
                        CoreCommand::ScanTrashAndAuditUndo,
                        CoreCommand::ListVaultEntries { limit: 100 },
                    ],
                );
                s.sync_task_state();
                s.gui.busy = !s.gui.running_tasks.is_empty();
                s.sync_tray_menu();
                schedule_toast_prune(&s.gui, tx);
                return;
            }
            if section == GuiSection::Disk {
                if !spawn_disk_section_tasks(s, false) {
                    s.sync_task_state();
                    s.gui.busy = !s.gui.running_tasks.is_empty();
                    s.sync_tray_menu();
                    schedule_toast_prune(&s.gui, tx);
                    return;
                }
                s.gui.active_slot_count = s.tasks.active_count();
                s.sync_task_state();
                s.gui.busy = !s.gui.running_tasks.is_empty();
                s.sync_tray_menu();
                schedule_toast_prune(&s.gui, tx);
                return;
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
                && s.gui.config.auto_check_updates
            {
                s.gui.update_silent_auto_check = true;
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
                s.gui.update_silent_auto_check = false;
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
                s.gui.status_message = tr(s.gui.active_lang(), "update.checking").to_string();
                if section == GuiSection::Settings {
                    s.refresh_daemon_jobs_async();
                }
                s.gui.active_slot_count = s.tasks.active_count();
            } else if section == GuiSection::Disk {
                s.gui.status_message = format!("Refreshing {}...", section.label());
                let _ = spawn_disk_section_tasks(s, true);
                s.gui.active_slot_count = s.tasks.active_count();
            } else {
                if matches!(section, GuiSection::Cleaner | GuiSection::DevCaches) {
                    s.gui.clean_banner_visible = false;
                    s.gui.cleaner_item_outcomes.clear();
                }
                if section == GuiSection::DevCaches {
                    s.gui.clear_dev_clean_report();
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
            s.force_update_prep_gen = s.force_update_prep_gen.wrapping_add(1);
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
                CommandPaletteAction::SwitchTheme(tk) => {
                    s.gui.config.theme = tk;
                    s.gui.settings_draft.theme = tk;
                    let resolved = BroomieTheme::resolve(tk, false);
                    tx.set_color_scheme(resolved.color_scheme());
                    let cfg = s.gui.config.clone();
                    s.spawn_command(TaskSlot::Mutation, CoreCommand::SaveConfig(cfg));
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
                        ThemeKind::StudioLight,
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
                    s.gui.config.theme = next;
                    s.gui.settings_draft.theme = next;
                    let resolved = BroomieTheme::resolve(next, false);
                    tx.set_color_scheme(resolved.color_scheme());
                    let cfg = s.gui.config.clone();
                    s.spawn_command(TaskSlot::Mutation, CoreCommand::SaveConfig(cfg));
                }
                CommandPaletteAction::ToggleLanguage => {
                    let next = next_language(s.gui.active_lang());
                    s.gui.config.lang = next;
                    s.gui.settings_draft.lang = next;
                    let cfg = s.gui.config.clone();
                    s.spawn_command(TaskSlot::Mutation, CoreCommand::SaveConfig(cfg));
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
                CommandPaletteAction::OpenShortcuts => {
                    s.gui.shortcuts_modal_open = true;
                }
                CommandPaletteAction::OpenOnboarding => {
                    dispatch_live(s, tx, GuiAction::OpenOnboarding);
                }
                CommandPaletteAction::ToggleDryRunMode => {
                    let next = next_dry_run_toggle_mode(&s.gui);
                    dispatch_live(s, tx, GuiAction::SetDeletionMode(next));
                }
                CommandPaletteAction::CleanSafeItems => {
                    dispatch_live(s, tx, GuiAction::RequestCleanSafeItems);
                }
                CommandPaletteAction::EmptyTrash => {
                    dispatch_live(s, tx, GuiAction::RequestEmptyTrash);
                }
                CommandPaletteAction::ToggleDevCacheSweepSchedule => {
                    dispatch_live(s, tx, GuiAction::OpenDevCacheSweepSchedule);
                    let toggle_action = next_dev_cache_sweep_toggle_action(&s.gui);
                    dispatch_live(s, tx, toggle_action);
                }
                CommandPaletteAction::RunDevCacheSweepNow => {
                    dispatch_live(s, tx, GuiAction::OpenDevCacheSweepSchedule);
                    dispatch_live(
                        s,
                        tx,
                        GuiAction::RunHygieneProfile {
                            profile_name: broomie_core::DEV_CACHE_SWEEP_PROFILE_NAME.to_string(),
                            dry_run: false,
                        },
                    );
                }
                CommandPaletteAction::DryRunDevCacheSweep => {
                    dispatch_live(s, tx, GuiAction::OpenDevCacheSweepSchedule);
                    dispatch_live(
                        s,
                        tx,
                        GuiAction::RunHygieneProfile {
                            profile_name: broomie_core::DEV_CACHE_SWEEP_PROFILE_NAME.to_string(),
                            dry_run: true,
                        },
                    );
                }
                CommandPaletteAction::ClearSessionElevationPassword => {
                    dispatch_live(s, tx, GuiAction::ClearSessionElevationPassword);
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
        GuiAction::ConfirmModalCancel => {
            s.tasks.cancel_slot(TaskSlot::BasketRisk);
        }
        GuiAction::ConfirmModalExecute => {
            let Some(modal) = s.gui.confirm_modal.take() else {
                return;
            };
            if let GuiConfirmAction::CleanCollectorBasket { items, .. } = &modal.action {
                if s.gui
                    .basket_risk_review
                    .as_ref()
                    .is_some_and(|r| r.scanning)
                {
                    s.gui.confirm_modal = Some(modal);
                    s.gui.status_message =
                        tr(s.gui.active_lang(), "space_lens.basket_risk_error_wait").to_string();
                    return;
                }
                if let Some(review) = &s.gui.basket_risk_review
                    && !review.is_ready_for(items)
                {
                    let err_msg = review.error.clone().unwrap_or_else(|| {
                        tr(s.gui.active_lang(), "space_lens.basket_risk_error_wait").to_string()
                    });
                    s.gui.confirm_modal = Some(modal);
                    s.gui.status_message = err_msg;
                    return;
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
                    return;
                }
            }
            if modal.requires_checkbox && !modal.danger_acknowledged {
                s.gui.confirm_modal = Some(modal);
                return;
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
                return;
            };
            if modal.busy {
                return;
            }
            let targets = modal.selected_quit_targets();
            if targets.is_empty() {
                return;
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
                return;
            };
            if modal.busy {
                return;
            }
            let Some(items) = modal
                .pending_action
                .clean_items_for_blocker_check()
                .map(|slice| slice.to_vec())
            else {
                return;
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
                return;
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
                let msg = tr(s.gui.active_lang(), "running_apps.all_skipped_notice").to_string();
                s.gui.busy = false;
                s.gui.status_message = msg.clone();
                s.gui.push_toast(GuiToastLevel::Warn, "Cleaner", msg, None);
            }
        }
        GuiAction::RunningAppsCancel => {
            s.gui.running_apps_modal = None;
            s.gui.pending_blocker_check = None;
            s.gui.ready_action_after_blocker_check = None;
            s.tasks.cancel_slot(TaskSlot::BlockerInspect);
            s.tasks.cancel_slot(TaskSlot::BlockerQuit);
            s.gui.busy = false;
            s.gui.status_message = "Action cancelled".to_string();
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
                    tr(s.gui.active_lang(), "gui.logs.copied_toast"),
                    None,
                );
            }
        }
        GuiAction::PickFolder(target) => handle_pick_folder(s, tx, target),
        GuiAction::PickFile(target) => handle_pick_file(s, tx, target),
        GuiAction::PickSaveDiskImage => handle_pick_save_disk_image(s, tx),
        GuiAction::PickExportReportPath => handle_pick_export_report_path(s, tx),
        GuiAction::SmartCareScan => {
            let lang = s.gui.active_lang();
            s.gui.smart_care_auto_prompt_after_scan = false;
            s.gui.smart_care_scanning = true;
            s.gui.busy = true;
            s.gui.status_message = "Running Smart Care scan...".to_string();
            s.gui.push_toast(
                GuiToastLevel::Info,
                "Smart Care",
                tr(lang, "gui.dash.smart_care_scanning"),
                None,
            );
            s.tasks
                .spawn_command(TaskSlot::CleanerScan, CoreCommand::RunSmartCareScan);
        }
        GuiAction::SmartCarePreviewDryRun => {
            let lang = s.gui.active_lang();
            if let Some(report) = &s.gui.smart_care_report {
                if report.safe_clean_items.is_empty() {
                    let msg = tr(lang, "gui.dash.smart_care_empty_msg").to_string();
                    s.gui.status_message = msg.clone();
                    s.gui
                        .push_toast(GuiToastLevel::Info, "Smart Care", msg, None);
                } else {
                    let items = report.safe_clean_items.clone();
                    s.spawn_command(
                        TaskSlot::Mutation,
                        CoreCommand::ApplySmartCareSafe {
                            items,
                            dry_run: true,
                        },
                    );
                    s.gui.smart_care_applying = true;
                    s.gui.busy = true;
                    let msg = tr(lang, "gui.dash.smart_care_previewing").to_string();
                    s.gui.status_message = msg.clone();
                    s.gui
                        .push_toast(GuiToastLevel::Info, "Smart Care", msg, None);
                }
            } else {
                let msg = tr(lang, "gui.dash.smart_care_unscanned_hint").to_string();
                s.gui.status_message = msg.clone();
                s.gui
                    .push_toast(GuiToastLevel::Info, "Smart Care", msg, None);
            }
        }
        GuiAction::SmartCareRunSafeFixes => {
            let lang = s.gui.active_lang();
            if s.gui.backend_read_only {
                let _ = s.gui.open_smart_care_confirm_modal_or_feedback();
            } else if s.gui.smart_care_report.is_none() {
                s.gui.smart_care_auto_prompt_after_scan = true;
                if s.gui.smart_care_scanning && s.tasks.is_slot_active(TaskSlot::CleanerScan) {
                    let msg = tr(lang, "gui.dash.smart_care_scan_queued").to_string();
                    s.gui.status_message = msg.clone();
                    s.gui
                        .push_toast(GuiToastLevel::Info, "Smart Care", msg, None);
                } else {
                    s.gui.smart_care_scanning = true;
                    s.gui.busy = true;
                    let msg = tr(lang, "gui.dash.smart_care_scanning_to_fix").to_string();
                    s.gui.status_message = msg.clone();
                    s.gui
                        .push_toast(GuiToastLevel::Info, "Smart Care", msg, None);
                    s.tasks
                        .spawn_command(TaskSlot::CleanerScan, CoreCommand::RunSmartCareScan);
                }
            } else {
                let _ = s.gui.open_smart_care_confirm_modal_or_feedback();
            }
        }
        GuiAction::ToggleAutoStart => {
            let (enabled, mode) = next_autostart_toggle_target(&s.gui);
            s.tasks.spawn_command(
                TaskSlot::Startup,
                CoreCommand::SetAutoStart { enabled, mode },
            );
        }
        GuiAction::RequestElevateItem(item_id) => {
            handle_request_elevate_item(&mut s.gui, &item_id);
        }
        GuiAction::RequestCleanCleaner => {
            handle_request_clean_section(&mut s.gui, GuiSection::Cleaner);
        }
        GuiAction::RequestCleanSafeItems => {
            let lang = s.gui.active_lang();
            if s.gui.backend_read_only {
                let _ = s.gui.open_clean_safe_confirm_modal_or_feedback();
            } else if s.gui.scan_summary.is_none() {
                let already_scanning_cleaners = s.gui.clean_safe_auto_prompt_after_scan
                    && s.tasks.is_slot_active(TaskSlot::CleanerScan)
                    && !s.gui.smart_care_scanning;
                s.gui.clean_safe_auto_prompt_after_scan = true;
                if already_scanning_cleaners {
                    let msg = tr(lang, "gui.cleaner.clean_safe_scan_queued").to_string();
                    s.gui.status_message = msg.clone();
                    s.gui.push_toast(
                        GuiToastLevel::Info,
                        tr(lang, "nav.section.cleaner"),
                        msg,
                        None,
                    );
                } else {
                    s.gui.smart_care_scanning = false;
                    s.gui.smart_care_auto_prompt_after_scan = false;
                    s.gui.busy = true;
                    let msg = tr(lang, "gui.cleaner.clean_safe_scanning").to_string();
                    s.gui.status_message = msg.clone();
                    s.gui.push_toast(
                        GuiToastLevel::Info,
                        tr(lang, "nav.section.cleaner"),
                        msg,
                        None,
                    );
                    s.tasks.spawn_command(
                        TaskSlot::CleanerScan,
                        CoreCommand::ScanCleaners {
                            profile: ScanProfile::Quick,
                            filter: None,
                            idle_days_override: None,
                            include_recent_projects: false,
                            sweep_days: None,
                        },
                    );
                }
            } else {
                let _ = s.gui.open_clean_safe_confirm_modal_or_feedback();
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
            open_clean_items_modal_or_feedback(
                &mut s.gui,
                "nav.section.cleaner",
                items,
                |items, mode| GuiConfirmAction::CleanExternalVolume { items, mode },
            );
        }
        GuiAction::ScanDevCaches => {
            s.gui.clean_banner_visible = false;
            s.gui.cleaner_item_outcomes.clear();
            s.gui.clear_dev_clean_report();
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
        GuiAction::RequestDryRunDevCaches => {
            handle_request_clean_section_with_mode(
                &mut s.gui,
                GuiSection::DevCaches,
                DeletionMode::DryRun,
            );
        }
        GuiAction::RequestCleanDevCaches => {
            handle_request_clean_section(&mut s.gui, GuiSection::DevCaches);
        }
        GuiAction::SetDiskSubView(sv) => {
            if sv == DiskSubView::LargeOld {
                let root = effective_disk_root(&s.gui, &s.home_dir);
                if !s.tasks.slots.contains_key(&TaskSlot::LargeFiles)
                    && (s.gui.disk_rescan_needed
                        || s.gui.large_files_scanned_root.as_deref() != Some(root.as_path()))
                {
                    let min_mb = s.gui.large_min_size_mb;
                    let min_age = s.gui.large_age_filter.min_age_days();
                    s.gui.busy = true;
                    spawn_large_old_scan(s, root, min_mb, min_age, 50);
                    s.gui.active_slot_count = s.tasks.active_count();
                }
            }
        }
        GuiAction::ScanDiskRoot => {
            s.gui.status_message = "Scanning disk...".to_string();
            let _ = spawn_disk_section_tasks(s, true);
            s.gui.active_slot_count = s.tasks.active_count();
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
                    max_depth: Some(3),
                },
            );
        }
        GuiAction::SetLargeMinSizeMb(mb) => {
            let root = effective_disk_root(&s.gui, &s.home_dir);
            let min_age = s.gui.large_age_filter.min_age_days();
            spawn_large_old_scan(s, root, mb, min_age, 50);
        }
        GuiAction::SetLargeAgeFilter(af) => {
            let root = effective_disk_root(&s.gui, &s.home_dir);
            let min_mb = s.gui.large_min_size_mb;
            spawn_large_old_scan(s, root, min_mb, af.min_age_days(), 50);
        }
        GuiAction::RequestCleanLargeFiles => {
            let items = s.gui.selected_large_file_clean_items();
            open_clean_items_modal_or_feedback(
                &mut s.gui,
                "nav.section.disk",
                items,
                |items, mode| GuiConfirmAction::CleanItems {
                    section: GuiSection::Disk,
                    items,
                    mode,
                },
            );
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
            open_clean_items_modal_or_feedback(
                &mut s.gui,
                "nav.section.disk",
                items,
                |items, mode| GuiConfirmAction::CleanExactDuplicates { items, mode },
            );
        }
        GuiAction::RequestCleanHygiene => {
            let items = s.gui.selected_hygiene_clean_items();
            open_clean_items_modal_or_feedback(
                &mut s.gui,
                "nav.section.disk",
                items,
                |items, mode| GuiConfirmAction::CleanHygiene { items, mode },
            );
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
            open_clean_items_modal_or_feedback(
                &mut s.gui,
                "nav.section.disk",
                items,
                |items, mode| GuiConfirmAction::CleanBrokenFiles { items, mode },
            );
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
                    s.spawn_commands(TaskSlot::Mutation, cmds);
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
            s.spawn_command(
                TaskSlot::DiskMeta,
                CoreCommand::ListDiskSnapshots {
                    root: Some(root),
                    limit: 30,
                },
            );
        }
        GuiAction::DiffDiskSnapshotVsLive { before_id } => {
            let root = effective_disk_root(&s.gui, &s.home_dir);
            s.spawn_command(
                TaskSlot::DiskMeta,
                CoreCommand::DiffDiskSnapshots {
                    before_id,
                    after_id: None,
                    root: Some(root),
                    max_entries: 25,
                },
            );
        }
        GuiAction::DiffDiskSnapshots {
            before_id,
            after_id,
        } => {
            let root = effective_disk_root(&s.gui, &s.home_dir);
            s.spawn_command(
                TaskSlot::DiskMeta,
                CoreCommand::DiffDiskSnapshots {
                    before_id,
                    after_id,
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
            s.spawn_command(
                TaskSlot::DiskMeta,
                CoreCommand::InspectVolumeSpaceBreakdown {
                    root,
                    scanned_bytes,
                    cloud_apparent_bytes: 0,
                },
            );
        }
        GuiAction::RequestCleanCollectorBasket => {
            if let Some(modal) = build_clean_collector_basket_modal(&s.gui) {
                let items = s.gui.collector_basket.items().to_vec();
                s.gui.confirm_modal = Some(modal);
                s.gui.basket_risk_review = Some(BasketRiskReviewState {
                    scanning: true,
                    reports: Vec::new(),
                    error: None,
                });
                s.spawn_command(
                    TaskSlot::BasketRisk,
                    CoreCommand::InspectCollectorBasketRisks { items },
                );
            } else {
                s.gui.status_message =
                    tr(s.gui.active_lang(), "space_lens.basket_empty").to_string();
            }
        }
        GuiAction::ScanCloudStorage => {
            s.tasks
                .spawn_command(TaskSlot::CleanerScan, CoreCommand::ScanCloudStorage);
        }
        GuiAction::ScanCloudCleanItems => {
            s.tasks.spawn_commands(
                TaskSlot::CleanerScan,
                vec![
                    CoreCommand::ScanCleaners {
                        profile: ScanProfile::Quick,
                        filter: None,
                        idle_days_override: None,
                        include_recent_projects: false,
                        sweep_days: None,
                    },
                    CoreCommand::ScanCloudStorage,
                ],
            );
        }
        GuiAction::InspectBrowserDomainStorage => {
            s.tasks.spawn_command(
                TaskSlot::CleanerScan,
                CoreCommand::InspectBrowserDomainStorage,
            );
        }
        GuiAction::ToggleDomainAllowlist(_) | GuiAction::BatchSetDomainAllowlist { .. } => {
            let cfg = s.gui.config.clone();
            s.spawn_commands(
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
                s.spawn_command(
                    TaskSlot::Mutation,
                    CoreCommand::ReapAgents {
                        action,
                        dry_run: true,
                    },
                );
            } else {
                s.gui.confirm_modal = Some(GuiConfirmModal {
                    title: tr(s.gui.active_lang(), "gui.modal.confirm_reap_title").to_string(),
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
            s.spawn_command(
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
            s.gui.apps_subview = AppsSubView::Uninstaller;
            s.gui.apps_search_query = app_name.clone();
            s.gui.list_pages.clear();
            s.gui.widgets.apps_search_edit.text = app_name;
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
        GuiAction::RequestCleanSingleOrphan(id) => {
            handle_request_clean_single_orphan(&mut s.gui, &id);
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
                    s.spawn_command(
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
        GuiAction::ConfirmPendingOptimization => {
            if let Some(rec) = s.gui.pending_opt_confirm.take() {
                if matches!(rec.action, OptimizationAction::Command { .. }) {
                    let action = GuiConfirmAction::ApplyOptimization {
                        recommendation: Box::new(rec),
                        dry_run: false,
                    };
                    if let Some(prompt) = s.gui.build_elevation_prompt_for_confirm(&action) {
                        dispatch_or_resolve_elevated_prompt(s, prompt);
                    } else {
                        execute_confirmed_action(s, action);
                    }
                } else {
                    s.gui.status_message = "No pending optimization to apply".to_string();
                }
            } else {
                s.gui.status_message = "No pending optimization to apply".to_string();
            }
        }
        GuiAction::OpenDevCacheSweepSchedule => {
            let (slot, cmds) = build_section_commands(&s.gui, &s.home_dir, GuiSection::Optimize);
            s.spawn_commands(slot, cmds);
        }
        GuiAction::SetHygieneSchedule {
            profile_name,
            enabled,
            interval_hours,
            stale_days,
        } => {
            s.tasks.spawn_command(
                TaskSlot::Hygiene,
                CoreCommand::SetHygieneSchedule {
                    profile_name,
                    enabled,
                    interval_hours,
                    stale_days,
                },
            );
        }
        GuiAction::SetHygieneStaleDays {
            profile_name,
            stale_days,
        } => {
            if let Some(prof) = s
                .gui
                .ensured_hygiene_profiles()
                .into_iter()
                .find(|p| p.name == profile_name)
            {
                let installed = s
                    .gui
                    .hygiene_timers
                    .get(&prof.name)
                    .is_some_and(|t| t.installed);
                s.tasks.spawn_command(
                    TaskSlot::Hygiene,
                    CoreCommand::SetHygieneSchedule {
                        profile_name,
                        enabled: installed || prof.enabled,
                        interval_hours: prof.interval_hours.max(1),
                        stale_days: Some(stale_days.max(1)),
                    },
                );
            }
        }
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
            if !dry_run && s.gui.profile.privilege == PrivilegeLevel::User {
                s.gui.confirm_modal =
                    Some(build_touchid_confirm_modal(s.gui.active_lang(), enabled));
            } else {
                s.spawn_command(
                    TaskSlot::Mutation,
                    CoreCommand::SetTouchId {
                        enabled,
                        dry_run,
                        credential: ElevationCredential::NativePrompt,
                    },
                );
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
                s.spawn_command(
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
                    title: tr(s.gui.active_lang(), "macos.slimmer_title").to_string(),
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
            s.spawn_command(TaskSlot::Mutation, CoreCommand::SaveConfig(cfg));
            s.gui.settings_save_pending = true;
        }
        GuiAction::TogglePackagePin { .. } => {
            let cfg = s.gui.config.clone();
            s.spawn_command(TaskSlot::Mutation, CoreCommand::SaveConfig(cfg));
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
            s.gui.clear_dev_clean_report();
            s.tasks
                .spawn_command(TaskSlot::DevAiModels, CoreCommand::ScanAiModels);
        }
        GuiAction::DedupeAiClusterReflink { keep, targets } => {
            if !targets.is_empty() {
                let dry_run = s.gui.dev_deletion_mode == DeletionMode::DryRun;
                s.spawn_command(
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
            let mode = s.gui.dev_deletion_mode;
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
            s.gui.clear_dev_clean_report();
            s.tasks
                .spawn_command(TaskSlot::DevAgentStorage, CoreCommand::ScanAgentStorage);
        }
        GuiAction::RequestCleanAgentStorage => {
            let items = s.gui.selected_agent_storage_clean_items();
            let mode = s.gui.dev_deletion_mode;
            if items.is_empty() {
                let msg = "No agent storage entries selected".to_string();
                s.gui.status_message = msg.clone();
                s.gui.push_toast(
                    GuiToastLevel::Warn,
                    tr(s.gui.active_lang(), "agent_storage.title"),
                    msg,
                    None,
                );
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
            s.gui.clear_dev_clean_report();
            s.tasks.spawn_command(
                TaskSlot::DevGitHygiene,
                CoreCommand::ScanGitHygiene { roots: Vec::new() },
            );
        }
        GuiAction::RequestCleanSelectedWorktrees => {
            let (items, dirty_names, unmerged_names) = s.gui.selected_worktrees_for_clean();
            let untracked_names = s.gui.selected_worktrees_untracked_names();
            let mode = s.gui.git_worktree_deletion_mode;
            if items.is_empty() {
                let msg = tr(s.gui.active_lang(), "git_hygiene.none_selected").to_string();
                s.gui.status_message = msg.clone();
                s.gui.push_toast(
                    GuiToastLevel::Warn,
                    tr(s.gui.active_lang(), "git_hygiene.title"),
                    msg,
                    None,
                );
            } else {
                s.gui.confirm_modal = Some(build_clean_git_worktrees_modal(
                    &s.gui,
                    items,
                    dirty_names,
                    unmerged_names,
                    untracked_names,
                    mode,
                ));
            }
        }
        GuiAction::RequestCleanSingleWorktree(wt_id) => {
            let mode = s.gui.git_worktree_deletion_mode;
            if let Some(payload) = s.gui.single_worktree_for_clean(&wt_id) {
                s.gui.confirm_modal = Some(build_clean_git_worktrees_modal(
                    &s.gui,
                    payload.items,
                    payload.dirty_names,
                    payload.unmerged_names,
                    payload.untracked_names,
                    mode,
                ));
            } else {
                let msg = tr(s.gui.active_lang(), "git_hygiene.none_selected").to_string();
                s.gui.status_message = msg.clone();
                s.gui.push_toast(
                    GuiToastLevel::Warn,
                    tr(s.gui.active_lang(), "git_hygiene.title"),
                    msg,
                    None,
                );
            }
        }
        GuiAction::RequestOptimizeGitRepos {
            repo_roots,
            dry_run,
        } => {
            let (targets, est_bytes) = s.gui.git_repo_optimize_requests_for(repo_roots.as_deref());
            if targets.is_empty() {
                let msg = tr(s.gui.active_lang(), "git_hygiene.repo.none_selected").to_string();
                s.gui.status_message = msg.clone();
                s.gui.push_toast(
                    GuiToastLevel::Warn,
                    tr(s.gui.active_lang(), "git_hygiene.title"),
                    msg,
                    None,
                );
            } else {
                s.gui.confirm_modal = Some(build_optimize_git_repos_modal(
                    &s.gui, targets, est_bytes, dry_run,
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
                    deletion_mode: s.gui.active_deletion_mode(),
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
                s.spawn_command(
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
                s.spawn_command(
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
        GuiAction::SkipUpdateVersion | GuiAction::ResetSkippedUpdateVersion => {
            let cfg = s.gui.config.clone();
            s.spawn_command(TaskSlot::Mutation, CoreCommand::SaveConfig(cfg));
        }
        GuiAction::OpenUpdateReleaseUrl => {
            let url = resolve_safe_update_release_url(&s.gui);
            tx.copy(url.clone());
            s.gui.status_message = url.clone();
            spawn_open_external_url(url);
        }
        GuiAction::CopyExternalUpgradeCommand => {
            if let Some((_, _, cmd)) = s.gui.external_update_manager_details() {
                tx.copy(cmd);
                let msg = tr(s.gui.active_lang(), "update.external_pkg_copied").to_string();
                s.gui.status_message = msg.clone();
                s.gui.push_toast(GuiToastLevel::Info, "Update", msg, None);
            }
        }
        GuiAction::CheckForUpdates => {
            prepare_manual_update_check(&mut s.gui, false, false);
            s.spawn_command(TaskSlot::Update, build_manual_update_check_cmd());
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
            open_update_confirm_if_available(&mut s.gui, false);
        }
        GuiAction::ForceApplyUpdate => {
            if let Some(cmd) = handle_update_check_or_prompt(&mut s.gui, true, false) {
                s.spawn_command(TaskSlot::Update, cmd);
            }
        }
        GuiAction::ConfirmForceUpdate => {
            if s.gui
                .confirm_modal
                .as_ref()
                .is_some_and(|m| matches!(m.action, GuiConfirmAction::ApplyUpdate { .. }))
            {
                s.gui.confirm_modal = None;
                execute_force_self_update(s);
            }
        }
        GuiAction::CheckAndUpdate => {
            if let Some(cmd) = handle_update_check_or_prompt(&mut s.gui, false, true) {
                s.spawn_command(TaskSlot::Update, cmd);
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
                        if is_disconnect
                            && !matches!(
                                app.backend.runtime_info().mode,
                                broomie_core::BackendMode::Daemon { .. }
                            )
                        {
                            app.fallback_to_standalone(
                                Some(format!(
                                    "Disconnected from daemon ({msg}); switched to standalone mode."
                                )),
                                GuiToastLevel::Warn,
                                tx,
                            );
                        } else {
                            app.gui.runtime_info = app.backend.runtime_info();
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
                title: tr(s.gui.active_lang(), "jobs.stop_daemon").to_string(),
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
        GuiAction::ClearLogs => {
            let cleared_at = s.gui.logs_cleared_after.unwrap_or_else(chrono::Utc::now);
            let paths = s.backend.paths();
            let backend = std::sync::Arc::clone(&s.backend);
            let handle = s.app_handle.clone();
            s.rt_handle.spawn(async move {
                let (ev_tx, mut ev_rx) = mpsc::channel(8);
                if let Err(err) = backend
                    .execute(
                        CoreCommand::ClearDiagnosticLogs {
                            cleared_after: Some(cleared_at),
                        },
                        ev_tx,
                        CancellationToken::new(),
                    )
                    .await
                {
                    tracing::debug!(%err, "failed to clear diagnostic logs on backend");
                }
                while ev_rx.recv().await.is_some() {}
                let local_paths = paths.clone();
                if let Ok(Err(err)) = tokio::task::spawn_blocking(move || {
                    if load_logs_cleared_after(&local_paths).is_none_or(|ts| ts < cleared_at) {
                        clear_persisted_logs(&local_paths, cleared_at)
                    } else {
                        Ok(())
                    }
                })
                .await
                {
                    tracing::debug!(%err, "failed to persist diagnostic clear watermark locally");
                }
                handle.update(move |_app: &mut RuneAppState, _tx: &mut Tx| {});
            });
        }
        GuiAction::ReloadFileLogs => {
            let paths = s.backend.paths();
            let log_path = paths.broomie_log_file();
            let handle = s.app_handle.clone();
            s.rt_handle.spawn(async move {
                let (cleared_after, entries) = tokio::task::spawn_blocking(move || {
                    let cleared_after = load_logs_cleared_after(&paths);
                    let entries = read_recent_log_file_after(&log_path, 200, cleared_after)
                        .into_iter()
                        .map(|mut e| {
                            e.id = 0;
                            e
                        })
                        .collect::<Vec<_>>();
                    (cleared_after, entries)
                })
                .await
                .unwrap_or_default();
                handle.update(move |app: &mut RuneAppState, _tx: &mut Tx| {
                    if let Some(ts) = cleared_after {
                        app.gui.logs_cleared_after = Some(
                            app.gui
                                .logs_cleared_after
                                .map_or(ts, |existing| existing.max(ts)),
                        );
                    }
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
        GuiAction::ToastStackUndo { session_id, .. } => {
            if s.gui.confirm_modal.is_none() {
                if let Some(modal) = build_recovery_undo_audit_modal(&s.gui, &session_id) {
                    s.gui.confirm_modal = Some(modal);
                } else {
                    s.tasks
                        .spawn_command(TaskSlot::RecoveryMeta, CoreCommand::ScanTrashAndAuditUndo);
                }
            }
        }
        GuiAction::RequestRestoreSelectedTrash => {
            if let Some(modal) = build_recovery_restore_trash_modal(&s.gui) {
                s.gui.confirm_modal = Some(modal);
            }
        }
        GuiAction::RequestEmptyTrash => {
            handle_request_empty_trash(&mut s.gui);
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
        GuiAction::InspectRecoveryItem(RecoveryInspectorTarget::DeepScanCandidate(
            candidate_id,
        ))
        | GuiAction::FocusRecoveryCandidate(candidate_id) => {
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
                s.tasks.spawn_command(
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
                if s.gui.recovery.ddrescue_mode {
                    let mapfile_path = s
                        .gui
                        .recovery
                        .image_resume_map_path
                        .clone()
                        .unwrap_or_else(|| dest_img_path.with_extension("mapfile"));
                    submit_daemon_job_helper(
                        s,
                        format!("ddrescue image: {}", source_path.display()),
                        CoreCommand::CreateDdrescueImage {
                            source_path,
                            image_path: dest_img_path,
                            mapfile_path,
                            options: s.gui.recovery.ddrescue_options(),
                        },
                    );
                } else {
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
                s.gui.active_lang(),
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
            let root = effective_disk_root(&s.gui, &s.home_dir);
            s.spawn_command(
                TaskSlot::DiskMeta,
                CoreCommand::InspectPackageDiskOwnership {
                    root,
                    max_files: 5_000,
                },
            );
        }
        GuiAction::CompleteOnboarding | GuiAction::SkipOnboarding => {
            let cfg = s.gui.config.clone();
            s.spawn_command(TaskSlot::Mutation, CoreCommand::SaveConfig(cfg));
        }
        GuiAction::DropFiles(paths) => match handle_drop_files(&mut s.gui, &paths) {
            DropRouteOutcome::Apps(app_path) => {
                if s.gui.installed_apps.is_empty() {
                    s.tasks
                        .spawn_command(TaskSlot::Apps, CoreCommand::ListInstalledApps);
                } else if s.gui.selected_app_id.is_none() && app_path.exists() {
                    s.gui.widgets.inspector_pane.set_open(true);
                    s.tasks.spawn_command(
                        TaskSlot::Apps,
                        CoreCommand::ScanForcedUninstall { target: app_path },
                    );
                }
            }
            DropRouteOutcome::Directory(_) => {
                let _ = spawn_disk_section_tasks(s, true);
            }
            DropRouteOutcome::None | DropRouteOutcome::Unsupported => {}
        },
        GuiAction::CopyPathToClipboard(path) => {
            let value = path.display().to_string();
            tx.copy(value.clone());
            s.gui.status_message = format!("Copied {value}");
            s.gui.push_toast(
                GuiToastLevel::Success,
                tr(s.gui.active_lang(), "dev.inspector.copy_path"),
                value,
                None,
            );
        }
        GuiAction::RevealPath(path) => {
            s.gui.status_message = format!("Revealing {}...", path.display());
            spawn_reveal_in_file_manager(path);
        }
        GuiAction::KeyboardNavActivate => {
            if let Some(_path) = apply_keyboard_nav_activate(&mut s.gui)
                && let Some(scan_path) = s.gui.active_disk_node_needs_drill_scan()
            {
                s.gui.disk_drill_scanning_path = Some(scan_path.clone());
                s.gui.busy = true;
                s.spawn_command(
                    TaskSlot::DiskTree,
                    CoreCommand::ScanDisk {
                        root: scan_path,
                        max_depth: Some(2),
                    },
                );
            } else if s.gui.section == GuiSection::Recovery
                && matches!(
                    s.gui.recovery.sub_tab,
                    RecoverySubTab::DeepScan | RecoverySubTab::Imaging
                )
                && let (Some(RecoveryInspectorTarget::DeepScanCandidate(cid)), Some(session_id)) = (
                    s.gui.selected_recovery_inspector_target.clone(),
                    s.gui.recovery.active_session_id.clone(),
                )
            {
                s.spawn_command(
                    TaskSlot::RecoveryPreview,
                    CoreCommand::PreviewRecoveryCandidate {
                        session_id,
                        candidate_id: cid,
                    },
                );
            }
        }
        GuiAction::CommandPaletteActivate => {
            let entries =
                filtered_palette_entries(s.gui.active_lang(), &s.gui.command_palette.query);
            if !entries.is_empty() {
                let idx = s.gui.command_palette.active_index.min(entries.len() - 1);
                let act = entries[idx].action.clone();
                dispatch_live(s, tx, GuiAction::ExecutePaletteAction(act));
            }
        }
        _ => {}
    }

    let has_elevated_confirm = s.gui.confirm_modal.as_ref().is_some_and(|m| {
        m.action
            .requires_elevation(&s.gui.profile, &s.gui.slim_candidates)
    }) || s.gui.pending_opt_confirm.as_ref().is_some_and(|rec| {
        matches!(
            rec.action,
            OptimizationAction::Command {
                requires_elevation: Some(_),
                ..
            }
        )
    });
    if probe_due_to_pref || (probe_due_to_modal_open && has_elevated_confirm) {
        spawn_elevation_status_probe(s);
    }

    s.gui.maybe_flush_pending_update_popup();
    s.sync_task_state();
    s.sync_tray_menu();
    schedule_toast_prune(&s.gui, tx);
}

fn spawn_open_external_url(url: String) {
    if !url.starts_with("https://") || url.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return;
    }
    if let Err(err) = std::thread::Builder::new()
        .name("broomie-open-url".to_string())
        .spawn(move || {
            #[cfg(target_os = "macos")]
            let res = std::process::Command::new("open").arg(&url).status();
            #[cfg(target_os = "linux")]
            let res = std::process::Command::new("xdg-open").arg(&url).status();
            #[cfg(target_os = "windows")]
            let res = std::process::Command::new("rundll32.exe")
                .args(["url.dll,FileProtocolHandler", url.as_str()])
                .status();
            #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
            let res: std::io::Result<std::process::ExitStatus> = Err(std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                "unsupported OS",
            ));
            if let Err(err) = res {
                tracing::debug!(%err, "failed to launch external browser for URL");
            }
        })
    {
        tracing::debug!(%err, "failed to spawn broomie-open-url thread");
    }
}

fn spawn_reveal_in_file_manager(path: PathBuf) {
    if let Err(err) = std::thread::Builder::new()
        .name("broomie-reveal".to_string())
        .spawn(move || {
            #[cfg(target_os = "macos")]
            {
                let mut cmd = std::process::Command::new("open");
                if path.is_dir() {
                    cmd.arg(&path);
                } else {
                    cmd.arg("-R").arg(&path);
                }
                if let Err(err) = cmd.status() {
                    tracing::debug!(%err, "failed to launch Finder reveal");
                }
            }
            #[cfg(target_os = "linux")]
            {
                let target = if path.is_dir() {
                    path.as_path()
                } else {
                    path.parent().unwrap_or(path.as_path())
                };
                if let Err(err) = std::process::Command::new("xdg-open").arg(target).status() {
                    tracing::debug!(%err, "failed to launch xdg-open");
                }
            }
            #[cfg(target_os = "windows")]
            {
                let mut cmd = std::process::Command::new("explorer");
                if path.is_dir() {
                    cmd.arg(&path);
                } else {
                    cmd.arg("/select,").arg(&path);
                }
                if let Err(err) = cmd.status() {
                    tracing::debug!(%err, "failed to launch explorer");
                }
            }
        })
    {
        tracing::debug!(%err, "failed to spawn broomie-reveal thread");
    }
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
                    if is_disconnect
                        && !matches!(
                            app.backend.runtime_info().mode,
                            broomie_core::BackendMode::Daemon { .. }
                        )
                    {
                        app.fallback_to_standalone(
                            Some(format!(
                                "Disconnected from daemon ({msg}); switched to standalone mode."
                            )),
                            GuiToastLevel::Warn,
                            tx,
                        );
                    } else {
                        app.gui.runtime_info = app.backend.runtime_info();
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

pub(super) fn proceed_confirmed_action_after_blocker_check(
    s: &mut RuneAppState,
    action: GuiConfirmAction,
    allow_nested_project_markers: bool,
) {
    if let Some(prompt) = s.gui.build_elevation_prompt_for_confirm(&action) {
        dispatch_or_resolve_elevated_prompt(s, prompt);
    } else {
        execute_confirmed_action_with_basket_flag(s, action, allow_nested_project_markers);
    }
}

fn execute_confirmed_action(s: &mut RuneAppState, action: GuiConfirmAction) {
    execute_confirmed_action_with_basket_flag(s, action, false);
}

fn execute_confirmed_action_with_basket_flag(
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
            s.spawn_command(
                TaskSlot::Mutation,
                CoreCommand::CleanItems {
                    items,
                    mode,
                    allow_active: false,
                },
            );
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
            s.spawn_command(
                TaskSlot::Mutation,
                CoreCommand::CleanItems {
                    items,
                    mode,
                    allow_active: false,
                },
            );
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
            s.spawn_command(
                TaskSlot::Mutation,
                CoreCommand::CleanItems {
                    items,
                    mode,
                    allow_active: false,
                },
            );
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
            s.tasks.spawn_command(
                TaskSlot::Hygiene,
                CoreCommand::RunHygieneProfile {
                    profile_name,
                    dry_run,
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
        GuiConfirmAction::EmptyTrash => {
            s.gui.busy = true;
            s.gui.status_message =
                tr(s.gui.active_lang(), "recovery.trash.emptying_in_progress").to_string();
            s.tasks.spawn_command(
                TaskSlot::RecoveryEmptyTrash,
                CoreCommand::EmptyTrash { dry_run: false },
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
            s.spawn_commands(TaskSlot::Mutation, cmds);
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
            s.spawn_command(
                TaskSlot::Mutation,
                CoreCommand::CleanCollectorBasket {
                    items,
                    mode,
                    allow_nested_project_markers,
                },
            );
        }
        GuiConfirmAction::ApplyUniversalUpgrade { plan, dry_run } => {
            s.spawn_command(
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
                    s.gui.confirm_modal = Some(build_apply_update_confirm_modal_with_background(
                        lang,
                        &upd,
                        s.gui.update_method,
                        &bg_items,
                        false,
                    ));
                }
                s.gui.status_message = tr(lang, "update.gui_bg_pause_hint").to_string();
            } else if force {
                execute_force_self_update(s);
            } else {
                s.gui.busy = true;
                // Self-update always runs in this GUI process (never a detached daemon) so the
                // install target is the running Broomie executable / `.app` bundle and the
                // relaunch helper can wait on this PID.
                s.spawn_local_command(
                    TaskSlot::Update,
                    CoreCommand::ApplyUpdate {
                        repo: DEFAULT_UPDATE_REPO.to_string(),
                        target_package: UpdatePackage::Gui,
                        force: false,
                    },
                );
                s.gui.update_applying = true;
                s.gui.update_progress = Some(UpdateProgress::stage(
                    UpdateStage::Checking,
                    tr(s.gui.active_lang(), "update.stage.checking"),
                ));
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

fn open_gui_elevation_prompt(
    s: &mut RuneAppState,
    mut prompt: GuiElevationPrompt,
    error_note: Option<String>,
) {
    s.gui.clear_pending_passwordless_fallback();
    s.gui.widgets.clear_password();
    if let Some(err) = error_note {
        prompt.error = Some(err);
    }
    s.gui.elevation_prompt = Some(prompt);
    s.gui.status_message = "Administrator elevation required".to_string();
}

pub(super) fn apply_elevation_probe_result(s: &mut RuneAppState, probe_gen: u64, active: bool) {
    if s.gui.elevation_probe_gen == probe_gen {
        s.gui.passwordless_elevation_active = active;
    }
}

pub(super) fn apply_elevation_confirm_resolution(
    s: &mut RuneAppState,
    probe_gen: u64,
    active: bool,
    prompt: GuiElevationPrompt,
) {
    apply_elevation_probe_result(s, probe_gen, active);
    let active_pref = s.gui.active_elevation_preference();
    if active && active_pref.allows_passwordless_sudo() {
        let target = prompt.target.clone();
        let credential = ElevationCredential::Password(ElevationPassword::new(String::new()));
        execute_elevation_target(
            s,
            target,
            credential,
            ElevationLaunchMode::PasswordlessFallback(prompt),
        );
    } else if active_pref != ElevationPreference::NativePrompt
        && prompt.password_supported
        && let Some(cached) = s.gui.cached_session_elevation_password()
    {
        let target = prompt.target.clone();
        execute_elevation_target(
            s,
            target,
            ElevationCredential::Password(cached),
            ElevationLaunchMode::CachedFallback(prompt),
        );
    } else if !prompt.password_supported
        && active_pref == ElevationPreference::Auto
        && !prompt.native_prompt_requires_tty(&s.gui.profile)
    {
        execute_elevation_target(
            s,
            prompt.target,
            ElevationCredential::NativePrompt,
            ElevationLaunchMode::DirectNative,
        );
    } else {
        open_gui_elevation_prompt(s, prompt, None);
    }
}

pub(super) fn spawn_elevation_status_probe(s: &mut RuneAppState) {
    if !s.gui.profile.supports_password_elevation()
        || !s
            .gui
            .active_elevation_preference()
            .allows_passwordless_sudo()
    {
        s.gui.passwordless_elevation_active = false;
        return;
    }
    s.gui.elevation_probe_gen = s.gui.elevation_probe_gen.wrapping_add(1);
    let probe_gen = s.gui.elevation_probe_gen;
    let backend = s.backend.clone();
    let handle = s.app_handle.clone();
    s.rt_handle.spawn(async move {
        let active = tokio::task::spawn_blocking(move || backend.has_passwordless_elevation())
            .await
            .unwrap_or(false);
        handle.update(move |app: &mut RuneAppState, _tx: &mut Tx| {
            apply_elevation_probe_result(app, probe_gen, active);
        });
    });
}

enum ElevationLaunchMode {
    PasswordlessFallback(GuiElevationPrompt),
    CachedFallback(GuiElevationPrompt),
    PasswordPrompt(ElevationPassword),
    NativeFromModal,
    DirectNative,
}

fn execute_elevation_target(
    s: &mut RuneAppState,
    target: ElevationTarget,
    credential: ElevationCredential,
    launch_mode: ElevationLaunchMode,
) {
    // Cancel any previous Mutation task BEFORE recording new pending elevation auth/fallback state
    // so `on_slot_cancelled(TaskSlot::Mutation)` cannot clear the newly installed attempt state.
    if s.tasks.cancel_slot(TaskSlot::Mutation) {
        on_slot_cancelled(&mut s.gui, TaskSlot::Mutation);
    }
    match launch_mode {
        ElevationLaunchMode::PasswordlessFallback(prompt) => {
            s.gui.clear_pending_elevation_auth();
            s.gui.pending_passwordless_fallback = Some(prompt);
        }
        ElevationLaunchMode::CachedFallback(prompt) => {
            s.gui.clear_pending_passwordless_fallback();
            s.gui.clear_pending_elevation_password_only();
            s.gui.widgets.clear_password();
            s.gui.pending_cached_elevation_fallback = Some(prompt);
        }
        ElevationLaunchMode::PasswordPrompt(pwd) => {
            s.gui.clear_pending_passwordless_fallback();
            s.gui.pending_cached_elevation_fallback = None;
            if !pwd.is_empty() {
                s.gui.pending_elevation_password = Some(pwd);
            } else {
                s.gui.clear_pending_elevation_password_only();
            }
            if let Some(prompt) = &mut s.gui.elevation_prompt {
                prompt.error = None;
                prompt.submitting = true;
            }
        }
        ElevationLaunchMode::NativeFromModal => {
            s.gui.clear_pending_passwordless_fallback();
            s.gui.clear_pending_elevation_auth();
            s.gui.widgets.clear_password();
            if let Some(prompt) = &mut s.gui.elevation_prompt {
                prompt.error = None;
                prompt.submitting = true;
            }
        }
        ElevationLaunchMode::DirectNative => {
            s.gui.clear_pending_passwordless_fallback();
            s.gui.clear_pending_elevation_auth();
        }
    }
    let cmd = match target {
        ElevationTarget::CleanBatch { items, mode, .. } => {
            if mode != DeletionMode::DryRun {
                s.gui.last_health_score_before_clean = s.gui.health_score().map(|h| h.score);
            }
            let section = s.gui.section;
            s.gui.record_pending_dev_clean_batch(section, None, &items);
            CoreCommand::CleanItemsElevated {
                items,
                mode,
                allow_active: false,
                credential,
            }
        }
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
    s.gui.status_message = match &cmd {
        CoreCommand::CleanItemsElevated { .. } => {
            tr(s.gui.active_lang(), "gui.cleaner.cleaning_in_progress").to_string()
        }
        CoreCommand::ApplyOptimization { recommendation, .. } => {
            format!("Applying optimization: {}...", recommendation.title)
        }
        CoreCommand::SetTouchId { enabled, .. } => {
            if *enabled {
                "Enabling Touch ID for sudo...".to_string()
            } else {
                "Disabling Touch ID for sudo...".to_string()
            }
        }
        CoreCommand::SlimUniversalApps { paths, .. } => {
            format!("Slimming {} universal app(s)...", paths.len())
        }
        _ => String::new(),
    };
    s.spawn_command(TaskSlot::Mutation, cmd);
}

fn dispatch_or_resolve_elevated_prompt(s: &mut RuneAppState, prompt: GuiElevationPrompt) {
    let pref = s.gui.active_elevation_preference();
    let lang = s.gui.active_lang();
    if pref == ElevationPreference::NativePrompt {
        if prompt.native_prompt_requires_tty(&s.gui.profile) {
            let note = tr(lang, "elevation.fallback.tty_required").to_string();
            open_gui_elevation_prompt(s, prompt, Some(note));
        } else {
            execute_elevation_target(
                s,
                prompt.target,
                ElevationCredential::NativePrompt,
                ElevationLaunchMode::DirectNative,
            );
        }
        return;
    }

    if pref.allows_passwordless_sudo() && s.gui.profile.supports_password_elevation() {
        s.gui.elevation_probe_gen = s.gui.elevation_probe_gen.wrapping_add(1);
        let probe_gen = s.gui.elevation_probe_gen;
        let backend = s.backend.clone();
        let handle = s.app_handle.clone();
        s.rt_handle.spawn(async move {
            let active = tokio::task::spawn_blocking(move || backend.has_passwordless_elevation())
                .await
                .unwrap_or(false);
            handle.update(move |app: &mut RuneAppState, tx: &mut Tx| {
                apply_elevation_confirm_resolution(app, probe_gen, active, prompt);
                app.sync_task_state();
                app.sync_tray_menu();
                schedule_toast_prune(&app.gui, tx);
            });
        });
        return;
    }

    apply_elevation_confirm_resolution(s, s.gui.elevation_probe_gen, false, prompt);
}

fn submit_password_elevation(s: &mut RuneAppState) {
    let target = {
        let Some(prompt) = &s.gui.elevation_prompt else {
            return;
        };
        if prompt.submitting || !prompt.password_supported {
            return;
        }
        prompt.target.clone()
    };
    if s.gui.widgets.password_edit.text.is_empty() {
        if let Some(p) = &mut s.gui.elevation_prompt {
            p.error = Some("Enter your administrator password".to_string());
        }
        return;
    }
    let password = std::mem::take(&mut s.gui.widgets.password_edit.text);
    s.gui.widgets.clear_password();
    let pwd = ElevationPassword::new(password);
    let credential = ElevationCredential::Password(pwd.clone());
    execute_elevation_target(
        s,
        target,
        credential,
        ElevationLaunchMode::PasswordPrompt(pwd),
    );
}

fn submit_native_elevation(s: &mut RuneAppState) {
    let target = {
        let Some(prompt) = &s.gui.elevation_prompt else {
            return;
        };
        if prompt.submitting {
            return;
        }
        prompt.target.clone()
    };
    execute_elevation_target(
        s,
        target,
        ElevationCredential::NativePrompt,
        ElevationLaunchMode::NativeFromModal,
    );
}

enum PermissionsTaskOp {
    Inspect { probe_folders: bool },
    GrantOne(PermissionId),
    GrantAll,
}

/// Opens the self-update confirmation dialog when a newer release is already known and no
/// self-update is running. Returns `true` if the dialog was opened.
fn build_manual_update_check_cmd() -> CoreCommand {
    CoreCommand::CheckUpdate {
        repo: DEFAULT_UPDATE_REPO.to_string(),
        target_package: UpdatePackage::Gui,
        force: true,
        current_version: Some(env!("CARGO_PKG_VERSION").to_string()),
    }
}

fn prepare_manual_update_check(gui: &mut GuiState, prompt_after: bool, force_after: bool) {
    gui.update_silent_auto_check = false;
    gui.update_force_after_check = force_after;
    gui.update_prompt_after_check = prompt_after;
    gui.update_checking = true;
    gui.status_message = tr(gui.active_lang(), "update.checking").to_string();
}

fn handle_update_check_or_prompt(
    gui: &mut GuiState,
    force: bool,
    prompt_after_check: bool,
) -> Option<CoreCommand> {
    if open_update_confirm_if_available(gui, force) || gui.update_applying {
        return None;
    }
    if gui.update_method == UpdateMethod::ExternalPackageManager {
        if gui
            .update_check
            .as_ref()
            .is_some_and(|u| u.update_available)
        {
            return None;
        }
        gui.section = GuiSection::Update;
        gui.settings_tab = crate::state::SettingsTab::UpdatesAbout;
        prepare_manual_update_check(gui, false, false);
        return Some(build_manual_update_check_cmd());
    }
    prepare_manual_update_check(gui, prompt_after_check, force);
    Some(build_manual_update_check_cmd())
}

pub(crate) fn open_update_confirm_if_available(gui: &mut GuiState, force: bool) -> bool {
    if gui.update_applying {
        return false;
    }
    let Some(upd) = gui
        .update_check
        .as_ref()
        .filter(|u| u.update_available)
        .cloned()
    else {
        return false;
    };
    if gui.update_method == UpdateMethod::ExternalPackageManager {
        gui.update_available_modal = Some(upd);
        gui.update_modal_pending = false;
        return false;
    }
    gui.remind_later_update_popup();
    let bg_items = gui.active_background_work_for_update();
    gui.confirm_modal = Some(build_apply_update_confirm_modal_with_background(
        gui.active_lang(),
        &upd,
        gui.update_method,
        &bg_items,
        force,
    ));
    true
}

/// Returns `true` when an async force-update daemon shutdown callback still matches the
/// active force-update request and the user has not cancelled the update.
pub(crate) fn should_proceed_after_force_update_prep(
    current_prep_gen: u64,
    expected_prep_gen: u64,
    update_applying: bool,
) -> bool {
    current_prep_gen == expected_prep_gen && update_applying
}

fn resolve_force_update_daemon_endpoint(backend: &dyn CoreBackend) -> Option<DaemonEndpoint> {
    let paths = backend.paths();
    if let BackendMode::Daemon { socket_path, .. } = backend.runtime_info().mode
        && !socket_path.is_empty()
    {
        let sock = PathBuf::from(socket_path);
        #[cfg(unix)]
        let lock_path = sock.with_extension("lock");
        #[cfg(not(unix))]
        let lock_path = paths.state_dir.join("daemon.lock");
        return Some(DaemonEndpoint {
            socket_path: sock,
            lock_path,
        });
    }
    resolve_daemon_endpoint(&paths).ok()
}

/// Cancels active non-update background tasks, force-stops any running daemon, and starts
/// `ApplyUpdate { force: true }` cleanly on the local GUI process.
fn execute_force_self_update(s: &mut RuneAppState) {
    let lang = s.gui.active_lang();
    let cancelled_slots = s.tasks.cancel_all();
    for slot in cancelled_slots {
        on_slot_cancelled(&mut s.gui, slot);
    }
    s.sync_task_state();
    s.gui.running_tasks.retain(|t| t.slot == TaskSlot::Update);
    s.gui.hidden_insight_running = None;
    s.gui.disk_drill_scanning_path = None;
    s.gui.busy = true;
    s.gui.update_applying = true;
    s.gui.update_progress = Some(UpdateProgress::stage(
        UpdateStage::Checking,
        tr(lang, "update.stage.checking"),
    ));
    s.gui.status_message = tr(lang, "update.force_applying").to_string();

    if s.backend.daemon_control().is_some() {
        s.force_update_prep_gen = s.force_update_prep_gen.wrapping_add(1);
        let prep_gen = s.force_update_prep_gen;
        s.force_update_detaching_gen = Some(prep_gen);
        let endpoint = resolve_force_update_daemon_endpoint(s.backend.as_ref());
        let handle = s.app_handle.clone();
        s.rt_handle.spawn(async move {
            if let Some(ep) = endpoint {
                let sys = SysProcessBackend::new();
                if let Err(err) =
                    prepare_daemon_for_self_update(&ep, true, Some(&sys), Some(&sys)).await
                {
                    tracing::debug!(%err, "force update daemon preparation returned error");
                }
            }
            handle.update(move |app: &mut RuneAppState, tx: &mut Tx| {
                let cancelled = !should_proceed_after_force_update_prep(
                    app.force_update_prep_gen,
                    prep_gen,
                    app.gui.update_applying,
                );
                app.fallback_to_standalone(None, GuiToastLevel::Info, tx);
                if app.force_update_detaching_gen == Some(prep_gen) {
                    app.force_update_detaching_gen = None;
                }
                if cancelled {
                    return;
                }
                let lang = app.gui.active_lang();
                app.gui.busy = true;
                app.gui.update_applying = true;
                app.gui.update_progress = Some(UpdateProgress::stage(
                    UpdateStage::Checking,
                    tr(lang, "update.stage.checking"),
                ));
                app.gui.status_message = tr(lang, "update.force_applying").to_string();
                app.spawn_local_command(
                    TaskSlot::Update,
                    CoreCommand::ApplyUpdate {
                        repo: DEFAULT_UPDATE_REPO.to_string(),
                        target_package: UpdatePackage::Gui,
                        force: true,
                    },
                );
            });
        });
    } else {
        s.spawn_local_command(
            TaskSlot::Update,
            CoreCommand::ApplyUpdate {
                repo: DEFAULT_UPDATE_REPO.to_string(),
                target_package: UpdatePackage::Gui,
                force: true,
            },
        );
    }
}

/// Spawns the detached relaunch helper (waits for this PID, runs any pending verified
/// installer, relaunches the upgraded Broomie), asks a stale daemon to shut down so the new
/// build spawns a fresh one, then quits the GUI.
fn restart_after_update(s: &mut RuneAppState, tx: &mut Tx) {
    let lang = s.gui.active_lang();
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
    s.gui.clear_session_elevation_password();
    s.gui.widgets.clear_password();
    s.gui.status_message = tr(lang, "update.restarting").to_string();
    if let Some(ctrl) = s.backend.daemon_control() {
        let handle = s.app_handle.clone();
        s.rt_handle.spawn(async move {
            match tokio::time::timeout(Duration::from_secs(3), ctrl.request_shutdown(true, true))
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
    s.gui.elevation_probe_gen = s.gui.elevation_probe_gen.wrapping_add(1);
    let probe_gen = s.gui.elevation_probe_gen;
    let is_grant_action = !matches!(op, PermissionsTaskOp::Inspect { .. });
    let profile = s.gui.profile.clone();
    let paths = s.backend.paths();
    let backend = s.backend.clone();
    let lang = s.gui.active_lang();
    let prev_note = s.gui.permissions_snapshot.last_action_note.clone();
    let prev_probed = s.gui.permissions_snapshot.folders_probed;
    let handle = s.app_handle.clone();

    s.rt_handle.spawn(async move {
        let result = tokio::task::spawn_blocking(move || {
            let has_passwordless = backend.has_passwordless_elevation();
            let snap = match op {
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
            };
            (has_passwordless, snap)
        })
        .await;

        handle.update(move |app: &mut RuneAppState, tx: &mut Tx| {
            app.gui.permissions_busy = false;
            match result {
                Ok((has_passwordless, snap)) => {
                    if app.gui.elevation_probe_gen == probe_gen {
                        app.gui.passwordless_elevation_active = has_passwordless;
                    }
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
