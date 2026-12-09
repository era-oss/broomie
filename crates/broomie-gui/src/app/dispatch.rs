use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use broomie_core::analyzer::{BasketItem, DedupeAction, LargeOldFilter, UpgradePlan};
use broomie_core::cleaners::{CleanItem, CleanMethod, CleanerCategory, RiskLevel};
use broomie_core::monitor::{EcmpProbeConfig, ForensicsRemediationAction, ReapAction};
use broomie_core::platform::{ElevationCredential, ElevationPassword, OsKind, PrivilegeLevel};
use broomie_core::recovery::{
    KeywordSearchRequest, MediaCategory, RecoveryScanConfig, RecoverySourceKind, ScanCategories,
    SecretRecoveryKey, UnlockCredential,
};
use broomie_core::{
    BackendMode, BreadcrumbKind, CoreBackend, CoreCommand, DEFAULT_UPDATE_REPO, DaemonEndpoint,
    DeletionMode, DiagnosticEntry, ElevationPreference, Language, OptimizationAction,
    ProposalVerifyStatus, ScanProfile, ThemeKind, UpdateMethod, UpdatePackage, UpdateProgress,
    UpdateStage, clear_persisted_logs, diagnostic_reports_dir, format_bug_report_with_env,
    format_bundle_report, load_logs_cleared_after, prepare_daemon_for_self_update,
    read_recent_log_file_after, record_breadcrumb, redact_diagnostic_text, resolve_daemon_endpoint,
    save_diagnostic_report_to_dir, verify_cleanup_plan,
};
use broomie_i18n::{next_language, tr, tr_fmt, tr_pick};
use rune::{FileDialogOptions, Tx};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use super::tasks::{
    SpawnOutcome, TaskSlot, build_disk_meta_commands, build_section_commands, drain_batched_events,
    on_slot_cancelled,
};
use super::tray_poll::{
    RuneAppState, handle_pick_export_report_path, handle_pick_file, handle_pick_folder,
    handle_pick_save_disk_image, is_daemon_ipc_disconnect_error, schedule_toast_prune,
};
use crate::components::modals::filtered_palette_entries;
use crate::state::{
    ALL_MEDIA_CATEGORIES, AgentsSubView, AppsSubView, BasketRiskReviewState, CleanerCategoryFilter,
    CleanerSubView, CommandPaletteAction, DevCachesSubView, DiskSubView, ElevationTarget,
    GuiAction, GuiConfirmAction, GuiConfirmModal, GuiElevationPrompt, GuiListKind,
    GuiOptimizeAction, GuiOptimizeConfirmOutcome, GuiSection, GuiState, GuiToastLevel,
    MonitorChartKind, OptimizeSubView, PermissionId, PermissionStatus, RadarSubView,
    RecoveryInspectorTarget, RecoverySubTab, SystemPermissionProbe, SystemPermissionsSnapshot,
    build_acr_stitch_confirm_modal, build_apply_signed_proposal_confirm_modal,
    build_apply_update_confirm_modal_with_asset, build_batch_uninstall_confirm_modal,
    build_clean_items_confirm_modal, build_compact_wsl_vhdx_confirm_modal,
    build_ddrescue_fill_mode_confirm_modal, build_dedupe_worktree_reflinks_confirm_modal,
    build_emergency_evacuation_confirm_modal, build_empty_trash_confirm_modal,
    build_forensics_remediate_confirm_modal, build_install_helper_confirm_modal,
    build_migrate_mcp_secret_confirm_modal, build_mp4_repair_streaming_confirm_modal,
    build_purge_quarantine_confirm_modal, build_quarantine_file_confirm_modal,
    build_remote_upgrade_confirm_modal, build_restore_quarantine_confirm_modal,
    build_rewind_flight_confirm_modal, build_run_custom_disk_hook_confirm_modal,
    build_run_hygiene_confirm_modal, build_sleep_app_confirm_modal,
    build_snapper_rollback_confirm_modal, build_touchid_confirm_modal,
    build_uninstall_helper_confirm_modal, build_winapp2_import_confirm_modal,
    build_wipe_free_space_confirm_modal, format_bytes, format_deletion_mode_localized,
    grant_all_missing_permissions_with, grant_single_permission_with,
    inspect_system_permissions_with_lang, is_likely_protected_large_path,
    match_installed_app_for_bundle, next_autostart_toggle_target,
};
use crate::theme::theme_color_scheme;

const LARGE_OLD_DEFAULT_TOP: usize = 500;

fn confirm_modal_for_clean(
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
        message: broomie_i18n::tr_args(
            lang,
            "gui.dispatch.remove_selected_git_worktree_s",
            &[&items.len().to_string(), &format_bytes(total_bytes)],
        ),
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
        message: broomie_i18n::tr_args(
            lang,
            if dry_run {
                "gui.dispatch.preview_non_destructive_git_optimiza"
            } else {
                "gui.dispatch.optimize_git_repository_s_using"
            },
            &[
                &targets.len().to_string(),
                &format_bytes(estimated_git_bytes),
            ],
        ),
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
            !dry_run,
            !dry_run,
            dry_run.then_some(DeletionMode::DryRun),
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
                "{}\n({item_count} file(s), {}{})",
                tr(lang, "dedupe.reflink_desc"),
                format_bytes(total_bytes),
                if dry_run { " [Dry-Run]" } else { "" }
            ),
            false,
            false,
            dry_run.then_some(DeletionMode::DryRun),
        ),
        DedupeAction::ExtentDedupe => (
            tr(lang, "dedupe.action_extent").to_string(),
            format!(
                "{}\n({item_count} file(s), {}{})",
                tr(lang, "dedupe.extent_desc"),
                format_bytes(total_bytes),
                if dry_run { " [Dry-Run]" } else { "" }
            ),
            false,
            false,
            dry_run.then_some(DeletionMode::DryRun),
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
    let message = broomie_i18n::tr_args(
        lang,
        "gui.dispatch.execute_on_staged_collector_basket",
        &[
            format_deletion_mode_localized(lang, mode),
            &items.len().to_string(),
            &format_bytes(total_bytes),
        ],
    );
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

fn auto_promote_to_power_for_target(gui: &mut GuiState, target_label: &str) {
    if gui.ui_mode == crate::state::GuiUiMode::Power {
        return;
    }
    let lang = gui.active_lang();
    gui.ui_mode = crate::state::GuiUiMode::Power;
    gui.config.ui_mode = broomie_core::UiMode::Power;
    gui.settings_draft.ui_mode = broomie_core::UiMode::Power;
    let title = tr(lang, "ui_mode.toast_power_title");
    let detail = tr_fmt(
        lang,
        "ui_mode.toast_auto_promoted_detail",
        &[("target", target_label)],
    );
    gui.replace_toast_by_source(
        GuiToastLevel::Info,
        tr(lang, "ui_mode.label"),
        title,
        Some(detail.clone()),
    );
    gui.status_message = detail;
}

fn reconcile_standard_mode_invariants(gui: &mut GuiState) -> Option<&'static str> {
    let lang = gui.active_lang();
    let mut bounced_from: Option<&'static str> = None;

    if gui.dev_caches_subview.is_power_only() {
        if gui.section == GuiSection::DevCaches {
            bounced_from = Some(tr(lang, gui.dev_caches_subview.i18n_key()));
        }
        gui.dev_caches_subview = DevCachesSubView::DevCaches;
    }
    if gui.disk_view_mode.is_power_only() {
        if gui.section == GuiSection::Disk && gui.disk_subview == DiskSubView::SpaceLens {
            bounced_from = Some(tr(lang, gui.disk_view_mode.i18n_key()));
        }
        gui.disk_view_mode = crate::state::SpaceLensViewMode::Treemap;
    }
    gui.disk_size_basis = broomie_core::analyzer::DiskSizeBasis::Allocated;
    gui.disk_include_readonly_mounts = false;

    if gui.recovery.sub_tab.is_power_only() {
        if gui.section == GuiSection::Recovery {
            bounced_from = Some(tr(lang, gui.recovery.sub_tab.i18n_key()));
        }
        gui.recovery.sub_tab = RecoverySubTab::TrashUndo;
    }
    gui.recovery.evacuation_wizard_open = false;
    if matches!(
        gui.selected_recovery_inspector_target,
        Some(
            RecoveryInspectorTarget::QuarantineEntry(_)
                | RecoveryInspectorTarget::DeepScanCandidate(_)
        )
    ) {
        gui.selected_recovery_inspector_target = None;
    }

    if gui.monitor_subview.is_power_only() {
        if gui.section == GuiSection::Monitor {
            bounced_from = Some(tr(lang, gui.monitor_subview.i18n_key()));
        }
        gui.monitor_subview = crate::state::MonitorSubView::Overview;
    }
    gui.triggers_modal_open = false;

    if gui.agents_subview.is_power_only() {
        if gui.section == GuiSection::Agents {
            bounced_from = Some(tr(lang, gui.agents_subview.i18n_key()));
        }
        gui.agents_subview = AgentsSubView::LiveTree;
    }
    if gui.radar_subview.is_power_only() {
        if gui.section == GuiSection::JunkRadar {
            bounced_from = Some(tr(lang, gui.radar_subview.i18n_key()));
        }
        gui.radar_subview = RadarSubView::WritersGrowth;
    }
    if gui.apps_subview.is_power_only() {
        if gui.section == GuiSection::AppsStartup {
            bounced_from = Some(tr(lang, gui.apps_subview.i18n_key()));
        }
        gui.apps_subview = AppsSubView::Uninstaller;
    }
    if gui.settings_tab.is_power_only() {
        if gui.section == GuiSection::Settings {
            bounced_from = Some(tr(lang, gui.settings_tab.i18n_key()));
        }
        gui.settings_tab = crate::state::SettingsTab::Appearance;
    }

    if gui.deletion_mode == DeletionMode::Shred {
        gui.deletion_mode = DeletionMode::Trash;
    }
    if gui.dev_deletion_mode == DeletionMode::Shred {
        gui.dev_deletion_mode = DeletionMode::Permanent;
    }
    if gui.git_worktree_deletion_mode == DeletionMode::Shred {
        gui.git_worktree_deletion_mode = DeletionMode::Trash;
    }
    if gui.cleaner_admin_only {
        gui.cleaner_admin_only = false;
        gui.rebuild_cleaner_cache();
    }
    gui.winapp2_panel_open = false;

    bounced_from
}

fn apply_ui_mode_change(gui: &mut GuiState, next: crate::state::GuiUiMode) -> bool {
    if gui.ui_mode == next {
        return false;
    }
    let lang = gui.active_lang();
    gui.ui_mode = next;
    gui.config.ui_mode = next.into();
    gui.settings_draft.ui_mode = next.into();

    let (title, detail) = match next {
        crate::state::GuiUiMode::Power => (
            tr(lang, "ui_mode.toast_power_title").to_string(),
            tr(lang, "ui_mode.toast_power_detail").to_string(),
        ),
        crate::state::GuiUiMode::Standard => {
            let bounced_from = reconcile_standard_mode_invariants(gui);
            let detail = match bounced_from {
                Some(from) => tr_fmt(
                    lang,
                    "ui_mode.toast_standard_bounced_detail",
                    &[("from", from)],
                ),
                None => tr(lang, "ui_mode.toast_standard_detail").to_string(),
            };
            (tr(lang, "ui_mode.toast_standard_title").to_string(), detail)
        }
    };

    gui.replace_toast_by_source(
        GuiToastLevel::Info,
        tr(lang, "ui_mode.label"),
        title.clone(),
        Some(detail),
    );
    gui.status_message = title;
    true
}

fn apply_command_palette_deep_link(
    gui: &mut GuiState,
    link: crate::state::CommandPaletteDeepLink,
) -> GuiSection {
    let lang = gui.active_lang();
    match link {
        crate::state::CommandPaletteDeepLink::Orphans => {
            gui.apps_subview = AppsSubView::Orphans;
            GuiSection::AppsStartup
        }
        crate::state::CommandPaletteDeepLink::AiModels => {
            gui.dev_caches_subview = DevCachesSubView::AiModels;
            GuiSection::DevCaches
        }
        crate::state::CommandPaletteDeepLink::AgentStorage => {
            gui.dev_caches_subview = DevCachesSubView::AgentStorage;
            GuiSection::DevCaches
        }
        crate::state::CommandPaletteDeepLink::GitHygiene => {
            auto_promote_to_power_for_target(
                gui,
                tr(lang, DevCachesSubView::GitHygiene.i18n_key()),
            );
            gui.dev_caches_subview = DevCachesSubView::GitHygiene;
            GuiSection::DevCaches
        }
        crate::state::CommandPaletteDeepLink::CowVault => {
            gui.recovery.sub_tab = RecoverySubTab::Vault;
            GuiSection::Recovery
        }
        crate::state::CommandPaletteDeepLink::BootProfile => {
            auto_promote_to_power_for_target(
                gui,
                tr(lang, crate::state::MonitorSubView::NetworkBoot.i18n_key()),
            );
            gui.monitor_subview = crate::state::MonitorSubView::NetworkBoot;
            GuiSection::Monitor
        }
        crate::state::CommandPaletteDeepLink::Permissions => {
            gui.settings_tab = crate::state::SettingsTab::Permissions;
            GuiSection::Settings
        }
        crate::state::CommandPaletteDeepLink::UpdatesAbout => {
            gui.settings_tab = crate::state::SettingsTab::UpdatesAbout;
            GuiSection::Settings
        }
        crate::state::CommandPaletteDeepLink::Persistence => {
            auto_promote_to_power_for_target(gui, tr(lang, AppsSubView::Persistence.i18n_key()));
            gui.apps_subview = AppsSubView::Persistence;
            GuiSection::AppsStartup
        }
        crate::state::CommandPaletteDeepLink::Secrets => {
            auto_promote_to_power_for_target(gui, tr(lang, "privacy.secret_audit"));
            gui.cleaner_subview = CleanerSubView::PrivacyHygiene;
            GuiSection::Cleaner
        }
        crate::state::CommandPaletteDeepLink::Duplicates => {
            gui.disk_subview = DiskSubView::Duplicates;
            GuiSection::Disk
        }
        crate::state::CommandPaletteDeepLink::LargeOld => {
            gui.disk_subview = DiskSubView::LargeOld;
            GuiSection::Disk
        }
    }
}

fn apply_command_palette_v12_deep_link(
    gui: &mut GuiState,
    link: crate::state::CommandPaletteV12DeepLink,
) -> GuiSection {
    let lang = gui.active_lang();
    match link {
        crate::state::CommandPaletteV12DeepLink::AgentUsageCost => {
            gui.agents_subview = AgentsSubView::UsageCost;
            GuiSection::Agents
        }
        crate::state::CommandPaletteV12DeepLink::McpSecurity => {
            auto_promote_to_power_for_target(gui, tr(lang, AgentsSubView::McpSecurity.i18n_key()));
            gui.agents_subview = AgentsSubView::McpSecurity;
            GuiSection::Agents
        }
        crate::state::CommandPaletteV12DeepLink::FlightRecorder => {
            auto_promote_to_power_for_target(
                gui,
                tr(lang, AgentsSubView::FlightRecorder.i18n_key()),
            );
            gui.agents_subview = AgentsSubView::FlightRecorder;
            GuiSection::Agents
        }
        crate::state::CommandPaletteV12DeepLink::SignedProposals => {
            auto_promote_to_power_for_target(gui, tr(lang, AgentsSubView::Proposals.i18n_key()));
            gui.agents_subview = AgentsSubView::Proposals;
            GuiSection::Agents
        }
        crate::state::CommandPaletteV12DeepLink::CausalForensics => {
            auto_promote_to_power_for_target(
                gui,
                tr(lang, RadarSubView::CausalForensics.i18n_key()),
            );
            gui.radar_subview = RadarSubView::CausalForensics;
            GuiSection::JunkRadar
        }
        crate::state::CommandPaletteV12DeepLink::SystemHelper => {
            auto_promote_to_power_for_target(
                gui,
                tr(lang, crate::state::SettingsTab::SystemHelper.i18n_key()),
            );
            gui.settings_tab = crate::state::SettingsTab::SystemHelper;
            GuiSection::Settings
        }
    }
}

fn apply_command_palette_v13_deep_link(
    gui: &mut GuiState,
    link: crate::state::CommandPaletteV13DeepLink,
) -> GuiSection {
    let lang = gui.active_lang();
    match link {
        crate::state::CommandPaletteV13DeepLink::SettingsDatasets => {
            auto_promote_to_power_for_target(
                gui,
                tr(lang, crate::state::SettingsTab::Datasets.i18n_key()),
            );
            gui.settings_tab = crate::state::SettingsTab::Datasets;
            GuiSection::Settings
        }
        crate::state::CommandPaletteV13DeepLink::NetworkTimeMachine => {
            auto_promote_to_power_for_target(
                gui,
                tr(lang, crate::state::MonitorSubView::NetworkBoot.i18n_key()),
            );
            gui.monitor_subview = crate::state::MonitorSubView::NetworkBoot;
            GuiSection::Monitor
        }
        crate::state::CommandPaletteV13DeepLink::TriggerRules => {
            auto_promote_to_power_for_target(gui, tr(lang, "triggers.title"));
            gui.monitor_subview = crate::state::MonitorSubView::Processes;
            gui.triggers_modal_open = true;
            GuiSection::Monitor
        }
        crate::state::CommandPaletteV13DeepLink::QuarantineVault => {
            auto_promote_to_power_for_target(
                gui,
                tr(lang, RecoverySubTab::QuarantineVault.i18n_key()),
            );
            gui.recovery.sub_tab = RecoverySubTab::QuarantineVault;
            GuiSection::Recovery
        }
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
    gui.ephemeral.clear_treemap();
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
        gui.large_files_scanned_min_age = None;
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
            DiskSubView::LargeOld => gui.filtered_large_files_with_bucket_len(),
            _ => 0,
        },
        GuiSection::Recovery => match gui.recovery.sub_tab {
            RecoverySubTab::TrashUndo => gui.recovery.filtered_trash_items(&gui.search_query).len(),
            RecoverySubTab::Vault => gui.recovery.vault_entries.len(),
            RecoverySubTab::Snapshots => gui.recovery.snapshots.len(),
            RecoverySubTab::DeepScan | RecoverySubTab::Imaging => {
                gui.recovery.filtered_candidates(&gui.search_query).len()
            }
            RecoverySubTab::QuarantineVault => gui.quarantine_entries.len(),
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
            if let Some(path) = gui
                .filtered_large_file_with_bucket_at(idx)
                .map(|f| f.path.clone())
            {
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
        GuiSection::Disk if gui.disk_subview == DiskSubView::LargeOld => {
            if let Some(path) = gui
                .filtered_large_file_with_bucket_at(idx)
                .map(|f| f.path.clone())
            {
                gui.large_inspect_path = Some(path);
                gui.widgets.inspector_pane.set_open(true);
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
            RecoverySubTab::QuarantineVault => {
                if let Some(id) = gui.quarantine_entries.get(idx).map(|q| q.id.clone()) {
                    gui.selected_recovery_inspector_target =
                        Some(RecoveryInspectorTarget::QuarantineEntry(id));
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

fn build_clean_large_files_modal(
    gui: &GuiState,
    items: Vec<BasketItem>,
    mode: DeletionMode,
) -> Option<GuiConfirmModal> {
    if items.is_empty() {
        return None;
    }
    let total_bytes: u64 = items
        .iter()
        .fold(0u64, |acc, item| acc.saturating_add(item.size_bytes));
    let lang = gui.active_lang();
    let is_danger = matches!(mode, DeletionMode::Permanent | DeletionMode::Shred);
    let message = broomie_i18n::tr_args(
        lang,
        "gui.modal.execute_on_selected_item_s",
        &[
            format_deletion_mode_localized(lang, mode),
            &items.len().to_string(),
            &format_bytes(total_bytes),
        ],
    );
    Some(GuiConfirmModal {
        title: tr(lang, "gui.disk.large_confirm_title").to_string(),
        message,
        is_danger,
        requires_checkbox: is_danger,
        danger_acknowledged: false,
        item_count: items.len(),
        total_bytes,
        mode: Some(mode),
        action: GuiConfirmAction::CleanLargeFiles { items, mode },
    })
}

fn spawn_preview_file_safe(gui: &mut GuiState, path: PathBuf) {
    let lang = gui.active_lang();
    if let Some(entry) = gui.large_files.iter().find(|e| e.path == path)
        && entry.is_cloud_placeholder
    {
        let msg = tr(lang, "gui.disk.quick_look_cloud_disabled").to_string();
        gui.status_message = msg.clone();
        gui.push_toast(
            GuiToastLevel::Warn,
            tr(lang, "gui.disk.quick_look"),
            msg,
            None,
        );
        return;
    }
    #[cfg(target_os = "macos")]
    {
        let preview_path = path;
        if let Err(err) = std::thread::Builder::new()
            .name("broomie-preview".to_string())
            .spawn(move || {
                if let Err(err) = std::process::Command::new("qlmanage")
                    .arg("-p")
                    .arg(&preview_path)
                    .stdin(std::process::Stdio::null())
                    .stdout(std::process::Stdio::null())
                    .stderr(std::process::Stdio::null())
                    .spawn()
                {
                    tracing::debug!(%err, "failed to preview file via qlmanage");
                }
            })
        {
            tracing::debug!(%err, "failed to spawn broomie-preview thread");
        }
    }
    #[cfg(not(target_os = "macos"))]
    {
        let ext = path
            .extension()
            .and_then(|e| e.to_str())
            .unwrap_or_default()
            .to_ascii_lowercase();
        let safe_preview_ext = matches!(
            ext.as_str(),
            "png"
                | "jpg"
                | "jpeg"
                | "gif"
                | "webp"
                | "bmp"
                | "svg"
                | "pdf"
                | "txt"
                | "md"
                | "json"
                | "toml"
                | "yaml"
                | "yml"
                | "csv"
                | "log"
                | "mp4"
                | "mov"
                | "mkv"
                | "webm"
                | "mp3"
                | "wav"
                | "flac"
                | "m4a"
        );
        let target = if safe_preview_ext {
            path
        } else {
            path.parent().map(Path::to_path_buf).unwrap_or(path)
        };
        if let Err(err) = std::thread::Builder::new()
            .name("broomie-preview".to_string())
            .spawn(move || {
                #[cfg(target_os = "linux")]
                {
                    if let Err(err) = std::process::Command::new("xdg-open").arg(&target).status() {
                        tracing::debug!(%err, "failed to preview file via xdg-open");
                    }
                }
                #[cfg(target_os = "windows")]
                {
                    if let Err(err) = std::process::Command::new("explorer").arg(&target).status() {
                        tracing::debug!(%err, "failed to preview file via explorer");
                    }
                }
            })
        {
            tracing::debug!(%err, "failed to spawn broomie-preview thread");
        }
    }
}

fn apply_shared_sync_action(gui: &mut GuiState, action: &GuiAction) {
    match action {
        GuiAction::Navigate(section) => {
            record_breadcrumb(BreadcrumbKind::Nav, format!("{section:?}"));
            gui.ephemeral.clear_treemap();
            gui.section = *section;
            gui.keyboard_list_cursor = None;
            gui.active_filter_menu = None;
            gui.dev_settings_popover_open = false;
            gui.close_log_detail_modal();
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
        GuiAction::OpenSettingsTab(tab) => {
            gui.ephemeral.clear_treemap();
            gui.section = GuiSection::Settings;
            gui.settings_tab = *tab;
            gui.keyboard_list_cursor = None;
            gui.active_filter_menu = None;
            gui.dev_settings_popover_open = false;
            gui.close_log_detail_modal();
            gui.widgets.inspector_pane.set_open(false);
            if *tab == crate::state::SettingsTab::UpdatesAbout {
                gui.update_available_modal = None;
                gui.update_modal_pending = false;
            }
            gui.status_message = format!("Loading {}...", GuiSection::Settings.label());
        }
        GuiAction::SetUiMode(mode) => {
            gui.active_filter_menu = None;
            let _ = apply_ui_mode_change(gui, *mode);
        }
        GuiAction::ToggleUiMode => {
            gui.active_filter_menu = None;
            let next = gui.ui_mode.toggle();
            let _ = apply_ui_mode_change(gui, next);
        }
        GuiAction::OpenRecoveryPowerDeepScan => {
            gui.active_filter_menu = None;
            let _ = apply_ui_mode_change(gui, crate::state::GuiUiMode::Power);
            gui.section = GuiSection::Recovery;
            gui.recovery.sub_tab = RecoverySubTab::DeepScan;
        }
        GuiAction::SetSearchQuery(q) => {
            gui.search_query = q.clone();
            gui.agents_catalog_user_collapsed = false;
            gui.keyboard_list_cursor = None;
            gui.list_pages.clear();
            gui.rebuild_filtered_agent_cache();
            gui.rebuild_cleaner_cache();
            gui.rebuild_apps_cache();
            gui.rebuild_large_files_cache();
            gui.rebuild_process_cache();
            gui.rebuild_audit_cache();
            let q_clone = gui.search_query.clone();
            gui.recovery.rebuild_trash_cache(&q_clone);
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
        GuiAction::OpenJobsDrawer => {
            gui.jobs_drawer_open = true;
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
            let lang = gui.active_lang();
            let had_cached = gui.has_cached_session_elevation_password();
            gui.clear_session_elevation_password();
            gui.widgets.clear_password();
            let msg = tr(
                lang,
                if had_cached {
                    "elevation.session.locked_notice"
                } else {
                    "elevation.session.none_notice"
                },
            )
            .to_string();
            gui.status_message = msg.clone();
            gui.push_toast(
                GuiToastLevel::Info,
                tr(lang, "gui.detail.elevation"),
                msg,
                None,
            );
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
            gui.rebuild_cleaner_cache();
        }
        GuiAction::SetCleanerSubView(sv) => {
            gui.active_filter_menu = None;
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
            gui.rebuild_cleaner_cache();
        }
        GuiAction::SetCleanerRiskFilter(rf) => {
            gui.cleaner_risk_filter = *rf;
            gui.keyboard_list_cursor = None;
            gui.reset_list_page(GuiListKind::Cleaner);
            gui.rebuild_cleaner_cache();
        }
        GuiAction::ToggleCleanerAdminOnly => {
            gui.cleaner_admin_only = !gui.cleaner_admin_only;
            gui.keyboard_list_cursor = None;
            gui.reset_list_page(GuiListKind::Cleaner);
            gui.rebuild_cleaner_cache();
        }
        GuiAction::ResetCleanerFilters => {
            if gui.cleaner_subview == CleanerSubView::CachesJunk {
                gui.cleaner_category_filter = CleanerCategoryFilter::All;
            }
            gui.cleaner_risk_filter = crate::state::RiskFilter::All;
            gui.cleaner_admin_only = false;
            gui.active_filter_menu = None;
            gui.keyboard_list_cursor = None;
            gui.reset_list_page(GuiListKind::Cleaner);
            gui.rebuild_cleaner_cache();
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
            gui.rebuild_cleaner_cache();
        }
        GuiAction::ToggleCleanerSortDir => {
            gui.cleaner_sort_desc = !gui.cleaner_sort_desc;
            gui.keyboard_list_cursor = None;
            gui.reset_list_page(GuiListKind::Cleaner);
            gui.rebuild_cleaner_cache();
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
                gui.status_message = broomie_i18n::tr_fmt(
                    lang,
                    "gui.dispatch.selected_safe_item_s",
                    &[("selected", &selected.to_string())],
                );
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
        GuiAction::ResetDevCacheFilters => {
            gui.dev_ecosystem_filter = crate::state::DevEcosystem::All;
            gui.dev_group_by = crate::state::DevGroupBy::default();
            gui.active_filter_menu = None;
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
            gui.active_filter_menu = None;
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
            gui.active_filter_menu = None;
            gui.ephemeral.clear_treemap();
            gui.disk_subview = *sv;
        }
        GuiAction::SetDiskRoot(root) => {
            gui.ephemeral.clear_treemap();
            gui.disk_root = root.clone();
            gui.disk_breadcrumb.clear();
            gui.disk_drill_scanning_path = None;
            gui.disk_drill_scanned_paths.clear();
            gui.disk_rescan_needed = true;
            gui.mark_section_dirty(GuiSection::Disk);
            gui.large_files_scanned_root = None;
            gui.large_files_scanned_min_age = None;
            gui.pending_large_files_root = None;
            gui.treemap_hovered_path = None;
            gui.treemap_cache.invalidate();
        }
        GuiAction::DrillIntoDiskPath(path) => {
            gui.ephemeral.clear_treemap();
            gui.drill_into_disk_path(path);
        }
        GuiAction::NavigateDiskBreadcrumb(depth) => {
            gui.ephemeral.clear_treemap();
            gui.navigate_disk_breadcrumb(*depth);
        }
        GuiAction::SetDiskTreemapHover(hovered) => {
            gui.treemap_hovered_path = hovered.clone();
        }
        GuiAction::SetLargeMinSizeMb(mb) => {
            gui.set_large_min_size_mb(*mb);
            gui.rebuild_large_files_cache();
        }
        GuiAction::SetLargeAgeFilter(af) => {
            gui.large_age_filter = *af;
            gui.rebuild_large_files_cache();
        }
        GuiAction::SetLargeSearchQuery(q) => {
            gui.set_large_search_query(q.clone());
        }
        GuiAction::SetLargeCategoryFilter(cat) => {
            gui.set_large_category_filter(*cat);
        }
        GuiAction::SetLargeSortBy(sort_by) => {
            gui.set_large_sort_by(*sort_by);
        }
        GuiAction::ToggleLargeSortDir => {
            gui.toggle_large_sort_dir();
        }
        GuiAction::ToggleLargeIncludeCloudPlaceholders => {
            gui.toggle_large_include_cloud_placeholders();
        }
        GuiAction::ResetLargeFileFilters => {
            gui.reset_large_file_filters();
        }
        GuiAction::ToggleLargeHistogramCollapsed => {
            gui.toggle_large_histogram_collapsed();
        }
        GuiAction::SelectLargeInspectPath(path) => {
            gui.large_inspect_path = path.clone();
            if path.is_some() {
                gui.widgets.inspector_pane.set_open(true);
            }
        }
        GuiAction::ToggleSelectVisibleLargeFiles => {
            gui.toggle_select_visible_large_files();
        }
        GuiAction::SelectOldLargeFiles { min_age_days } => {
            gui.select_old_large_files(*min_age_days);
        }
        GuiAction::ClearLargeFileSelection => {
            gui.clear_large_file_selection();
        }
        GuiAction::ToggleLargeFile(path) => {
            gui.toggle_large_file_selection(path);
        }
        GuiAction::SetDupesMode(mode) => {
            gui.dupes_mode = *mode;
        }
        GuiAction::ToggleExactDuplicate(path) => {
            if !gui.toggle_exact_duplicate_selection(path) {
                let lang = gui.active_lang();
                let msg = tr(lang, "toast.media_keep_one").to_string();
                gui.status_message = msg.clone();
                gui.push_toast(
                    GuiToastLevel::Warn,
                    tr(lang, "toast.source.duplicates"),
                    msg,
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
        GuiAction::ResetMediaDuplicateFilters => {
            gui.reset_media_duplicate_filters();
            gui.reset_list_page(GuiListKind::DiskMediaDupes);
        }
        GuiAction::ToggleMediaDuplicate(path) => {
            if !gui.toggle_media_duplicate_selection(path) {
                let lang = gui.active_lang();
                let msg = tr(lang, "toast.media_keep_one").to_string();
                gui.status_message = msg.clone();
                gui.push_toast(
                    GuiToastLevel::Warn,
                    tr(lang, "toast.source.media_duplicates"),
                    msg,
                    None,
                );
            } else {
                gui.record_media_manual_override(path);
            }
        }
        GuiAction::SelectMediaSimilars(strategy) => {
            gui.select_media_similars(*strategy);
        }
        GuiAction::SelectAllMediaNonKeep => {
            gui.select_all_media_non_keep();
        }
        GuiAction::ApplyMediaLearningPreference(accept) => {
            gui.apply_media_learning_preference(*accept);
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
            gui.rebuild_process_cache();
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
            gui.active_filter_menu = None;
            gui.radar_subview = *sv;
        }
        GuiAction::SetRadarWindow(win) => {
            gui.radar_window = *win;
            gui.radar_since_hours = win.since_hours();
        }
        GuiAction::SetAuditModeFilter(f) => {
            gui.audit_mode_filter = f.clone();
            gui.rebuild_audit_cache();
        }
        GuiAction::SetAuditOutcomeFilter(f) => {
            gui.audit_outcome_filter = f.clone();
            gui.rebuild_audit_cache();
        }
        GuiAction::SelectAuditRecord(id) => {
            gui.selected_audit_id = *id;
        }
        GuiAction::SetAppsSubView(sv) => {
            gui.active_filter_menu = None;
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
            gui.rebuild_apps_cache();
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
            gui.rebuild_apps_cache();
        }
        GuiAction::ToggleAppsSortDir => {
            gui.apps_sort_desc = !gui.apps_sort_desc;
            gui.reset_list_page(GuiListKind::AppsInstalled);
            gui.rebuild_apps_cache();
        }
        GuiAction::SetAppsSourceFilter(src) => {
            gui.apps_source_filter = src.clone();
            gui.reset_list_page(GuiListKind::AppsInstalled);
            gui.rebuild_apps_cache();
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
            gui.status_message = broomie_i18n::tr_fmt(
                gui.active_lang(),
                if pinned {
                    "gui.dispatch.pinned_pkg"
                } else {
                    "gui.dispatch.unpinned_pkg"
                },
                &[("manager", manager), ("name", name)],
            );
        }
        GuiAction::SetOptimizeSubView(sv) => {
            gui.active_filter_menu = None;
            gui.optimize_subview = *sv;
            if *sv == OptimizeSubView::Hygiene {
                gui.refresh_dev_sweep_steps();
            }
        }
        GuiAction::OpenDevCacheSweepSchedule => {
            gui.section = GuiSection::Optimize;
            gui.optimize_subview = OptimizeSubView::Hygiene;
            gui.keyboard_list_cursor = None;
            gui.active_filter_menu = None;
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
        GuiAction::ResetOptimizeFilters => {
            gui.reset_optimize_filters();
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
            gui.status_message = broomie_i18n::tr_args(
                gui.active_lang(),
                "gui.dispatch.elevation_preference",
                &[gui.elevation_preference_label(*pref)],
            );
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
            gui.active_filter_menu = None;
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
            let q_clone = gui.search_query.clone();
            gui.recovery.rebuild_trash_cache(&q_clone);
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
            gui.active_filter_menu = None;
            gui.settings_tab = *tab;
            if *tab == crate::state::SettingsTab::UpdatesAbout {
                gui.update_available_modal = None;
                gui.update_modal_pending = false;
            }
        }
        GuiAction::SetMonitorSubView(sub) => {
            gui.active_filter_menu = None;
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
            gui.active_filter_menu = None;
            gui.dev_settings_popover_open = !gui.dev_settings_popover_open;
        }
        GuiAction::CloseDevSettingsPopover => {
            gui.dev_settings_popover_open = false;
        }
        GuiAction::ToggleFilterMenu(key) => {
            gui.dev_settings_popover_open = false;
            if gui.active_filter_menu.as_deref() == Some(key.as_str()) {
                gui.active_filter_menu = None;
            } else {
                gui.active_filter_menu = Some(key.clone());
            }
        }
        GuiAction::CloseFilterMenu => {
            gui.active_filter_menu = None;
        }
        GuiAction::SetDashboardChartHover(idx) => {
            gui.dashboard_chart_hover = *idx;
        }
        GuiAction::SetLargeFilesSizeBucket(bucket) => {
            gui.large_files_size_bucket = *bucket;
            gui.rebuild_large_files_cache();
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
                if gui.section == GuiSection::Disk && gui.disk_subview == DiskSubView::LargeOld {
                    gui.large_inspect_path = gui
                        .filtered_large_file_with_bucket_at(next)
                        .map(|f| f.path.clone());
                }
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
        _ => {
            apply_v11_sync_action(gui, action);
        }
    }
}

fn now_ms_epoch() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

#[inline(never)]
fn apply_v11_sync_action(gui: &mut GuiState, action: &GuiAction) {
    match action {
        GuiAction::SetSpaceLensViewMode(mode) => {
            gui.disk_view_mode = *mode;
        }
        GuiAction::SetDiskSizeBasis(basis) => {
            gui.disk_size_basis = *basis;
            gui.treemap_cache.invalidate();
            gui.space_lens_cache.invalidate();
        }
        GuiAction::SetDiskSortBy(col) => {
            gui.disk_sort_by = *col;
            gui.reset_list_page(GuiListKind::DiskChildren);
        }
        GuiAction::ToggleDiskSortDir => {
            gui.disk_sort_desc = !gui.disk_sort_desc;
            gui.reset_list_page(GuiListKind::DiskChildren);
        }
        GuiAction::SetDiskSelectedPath(path) => {
            gui.disk_selected_path = path.clone();
        }
        GuiAction::ToggleDiskTreemapOtherExpanded => {
            gui.disk_treemap_other_expanded = !gui.disk_treemap_other_expanded;
            gui.reset_list_page(GuiListKind::DiskChildren);
        }
        GuiAction::ToggleDiskWideTree => {
            gui.disk_show_wide_tree = !gui.disk_show_wide_tree;
        }
        GuiAction::ToggleDiskUnreadableDrawer => {
            gui.disk_unreadable_drawer_open = !gui.disk_unreadable_drawer_open;
        }
        GuiAction::ToggleDiskIncludeReadonlyMounts => {
            gui.disk_include_readonly_mounts = !gui.disk_include_readonly_mounts;
        }
        GuiAction::RefreshMountedVolumes => {
            gui.mounted_volumes = broomie_core::platform::list_mounted_volumes();
        }
        GuiAction::SwitchDiskSessionCache(root) => {
            let _ = gui.restore_disk_session_cache(root);
        }
        GuiAction::MillerMoveColumn(delta) => {
            gui.miller_move_column(*delta);
        }
        GuiAction::MillerMoveRow(delta) => {
            gui.miller_move_row(*delta);
        }
        GuiAction::SetDiskExtensionFilter(ext) => {
            gui.disk_selected_ext_filter = ext.clone();
            gui.reset_list_page(GuiListKind::DiskFlatFiles);
            gui.reset_list_page(GuiListKind::DiskChildren);
        }
        GuiAction::SetDiskAgeYmFilter(ym) => {
            gui.disk_selected_age_ym = *ym;
            gui.reset_list_page(GuiListKind::DiskChildren);
        }
        GuiAction::SetDiskMimeGroupFilter(group) => {
            gui.disk_selected_mime_group = group.clone();
            gui.reset_list_page(GuiListKind::DiskChildren);
        }
        GuiAction::ClearSpaceLensFilters => {
            gui.disk_selected_ext_filter = None;
            gui.disk_selected_age_ym = None;
            gui.disk_selected_mime_group = None;
            gui.disk_treemap_other_expanded = false;
            gui.reset_list_page(GuiListKind::DiskChildren);
            gui.reset_list_page(GuiListKind::DiskFlatFiles);
        }
        GuiAction::SetCustomDiskHookLabelDraft(val) => {
            gui.disk_hook_label_draft = val.clone();
        }
        GuiAction::SetCustomDiskHookTemplateDraft(val) => {
            gui.disk_hook_template_draft = val.clone();
        }
        GuiAction::SaveCustomDiskHook => {
            let tmpl = gui.disk_hook_template_draft.trim().to_string();
            if !tmpl.is_empty() {
                let label = if gui.disk_hook_label_draft.trim().is_empty() {
                    tmpl.clone()
                } else {
                    gui.disk_hook_label_draft.trim().to_string()
                };
                let next_id = gui
                    .config
                    .custom_disk_hooks
                    .iter()
                    .filter_map(|h| h.id.strip_prefix("hook-")?.parse::<u64>().ok())
                    .max()
                    .unwrap_or(0)
                    .saturating_add(1);
                let id = format!("hook-{next_id}");
                gui.config
                    .custom_disk_hooks
                    .push(broomie_core::CustomDiskActionHook {
                        id,
                        label,
                        command_template: tmpl,
                        dry_run_supported: false,
                    });
                gui.settings_draft.custom_disk_hooks = gui.config.custom_disk_hooks.clone();
                gui.disk_hook_label_draft.clear();
                gui.disk_hook_template_draft.clear();
                #[cfg(feature = "rune-ui")]
                {
                    gui.widgets.disk_hook_label_edit.clear();
                    gui.widgets.disk_hook_template_edit.clear();
                }
            }
        }
        GuiAction::DeleteCustomDiskHook(id) => {
            gui.config.custom_disk_hooks.retain(|h| &h.id != id);
            gui.settings_draft.custom_disk_hooks = gui.config.custom_disk_hooks.clone();
        }
        GuiAction::RunCustomDiskHook {
            hook_id,
            command_template,
            target_path,
        } => {
            let lang = gui.active_lang();
            if gui.backend_read_only {
                let msg = tr(lang, "gui.cleaner.read_only_blocked").to_string();
                gui.status_message = msg.clone();
                gui.push_toast(
                    GuiToastLevel::Warn,
                    tr(lang, "custom_hook.title"),
                    msg,
                    None,
                );
            } else if let Some(hook) = gui
                .config
                .custom_disk_hooks
                .iter()
                .find(|h| h.id == *hook_id && h.command_template == *command_template)
            {
                gui.confirm_modal = Some(build_run_custom_disk_hook_confirm_modal(
                    lang,
                    hook.id.clone(),
                    hook.label.clone(),
                    hook.command_template.clone(),
                    target_path.clone(),
                ));
            } else {
                let msg = tr_fmt(
                    lang,
                    "custom_hook.not_registered",
                    &[("id", hook_id.as_str())],
                );
                gui.status_message = msg.clone();
                gui.push_toast(
                    GuiToastLevel::Warn,
                    tr(lang, "custom_hook.title"),
                    msg,
                    None,
                );
            }
        }
        GuiAction::CompactWslVhdx {
            prune_docker,
            distros,
        } => {
            let lang = gui.active_lang();
            if gui.backend_read_only {
                let msg = tr(lang, "gui.cleaner.read_only_blocked").to_string();
                gui.status_message = msg.clone();
                gui.push_toast(
                    GuiToastLevel::Warn,
                    tr(lang, "wsl_compact.title"),
                    msg,
                    None,
                );
            } else {
                gui.confirm_modal = Some(build_compact_wsl_vhdx_confirm_modal(
                    lang,
                    *prune_docker,
                    distros.clone(),
                ));
            }
        }
        GuiAction::CancelIrreversibleCountdown => {
            gui.cancel_irreversible_countdown();
        }
        _ => {
            apply_v12_sync_action(gui, action);
        }
    }
}

fn apply_v12_sync_action(gui: &mut GuiState, action: &GuiAction) {
    match action {
        GuiAction::SetAgentsSubView(sv) => {
            gui.active_filter_menu = None;
            gui.agents_subview = *sv;
            gui.keyboard_list_cursor = None;
        }
        GuiAction::OpenSupportedAgentsCatalog => {
            gui.supported_agents_catalog_open = true;
        }
        GuiAction::CloseSupportedAgentsCatalog => {
            gui.supported_agents_catalog_open = false;
        }
        GuiAction::ToggleMcpProbeLive => {
            gui.mcp_probe_live = !gui.mcp_probe_live;
        }
        GuiAction::SetSecretCelFilter(filter) => {
            gui.secret_cel_filter = filter
                .as_ref()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty());
        }
        GuiAction::ToggleSecretVerifyLive => {
            gui.secret_verify_live = !gui.secret_verify_live;
        }
        GuiAction::ToggleAgentFlightRecorderEnabled => {
            let next = !gui.settings_draft.agent_flight_recorder_enabled;
            gui.settings_draft.agent_flight_recorder_enabled = next;
            gui.config.agent_flight_recorder_enabled = next;
        }
        GuiAction::ToggleMcpFirewallEnabled => {
            let next = !gui.settings_draft.mcp_firewall_enabled;
            gui.settings_draft.mcp_firewall_enabled = next;
            gui.config.mcp_firewall_enabled = next;
        }
        GuiAction::ToggleTerminateOnFlightRewind => {
            gui.flight_terminate_on_rewind = !gui.flight_terminate_on_rewind;
        }
        GuiAction::SetProposalUriDraft(uri) => {
            gui.proposal_uri_draft = uri.clone();
            #[cfg(feature = "rune-ui")]
            if gui.v14_edits.proposal_uri.text != *uri {
                gui.v14_edits.proposal_uri.text = uri.clone();
            }
        }
        GuiAction::ToggleDiskReflinkOverlay => {
            gui.disk_reflink_overlay_enabled = !gui.disk_reflink_overlay_enabled;
            gui.treemap_cache.invalidate();
        }
        GuiAction::ToggleHelperOptIn => {
            let next = !gui.settings_draft.helper_opt_in_enabled;
            gui.settings_draft.helper_opt_in_enabled = next;
            gui.config.helper_opt_in_enabled = next;
        }
        GuiAction::RequestImportWinapp2Ini {
            source_label,
            ini_content,
            expected_sha256,
        } => {
            let lang = gui.active_lang();
            if gui.backend_read_only {
                let msg = tr(lang, "gui.cleaner.read_only_blocked").to_string();
                gui.status_message = msg.clone();
                gui.push_toast(GuiToastLevel::Warn, tr(lang, "winapp2.title"), msg, None);
            } else {
                gui.confirm_modal = Some(build_winapp2_import_confirm_modal(
                    lang,
                    source_label.clone(),
                    ini_content.clone(),
                    expected_sha256.clone(),
                ));
            }
        }
        _ => {
            apply_v13_sync_action(gui, action);
        }
    }
}

#[inline(never)]
fn apply_v13_sync_action(gui: &mut GuiState, action: &GuiAction) {
    let lang = gui.active_lang();
    match action {
        GuiAction::ToggleTrayPopover => {
            gui.tray_popover_open = !gui.tray_popover_open;
        }
        GuiAction::ShowTrayPopover => {
            gui.tray_popover_open = true;
        }
        GuiAction::HideTrayPopover => {
            gui.tray_popover_open = false;
        }
        GuiAction::ToggleTrayPopoverEnabled => {
            let next = !gui.config.tray_popover_enabled;
            gui.config.tray_popover_enabled = next;
            gui.settings_draft.tray_popover_enabled = next;
        }
        GuiAction::ToggleTrayFloatingWidget => {
            let next = !gui.config.tray_floating_widget_enabled;
            gui.config.tray_floating_widget_enabled = next;
            gui.settings_draft.tray_floating_widget_enabled = next;
        }
        GuiAction::StartScreenCleanMode => {
            gui.tray_popover_open = false;
            gui.screen_clean_active = true;
            gui.status_message = tr(lang, "screen_clean.title").to_string();
        }
        GuiAction::StopScreenCleanMode { cancelled } => {
            gui.screen_clean_active = false;
            let key = if *cancelled {
                "screen_clean.cancelled"
            } else {
                "screen_clean.completed"
            };
            gui.status_message = tr(lang, key).to_string();
        }
        GuiAction::KillProcessPid(pid) => {
            let modal_title = tr_pick(
                lang,
                "Confirm Process Termination",
                "Xác nhận kết thúc tiến trình",
            )
            .to_string();
            if gui.backend_read_only {
                let msg = tr(lang, "gui.cleaner.read_only_blocked").to_string();
                gui.status_message = msg.clone();
                gui.push_toast(GuiToastLevel::Warn, modal_title, msg, None);
            } else {
                let action = broomie_core::monitor::ReapAction::GracefulKill { pid: *pid };
                let message = match resolve_process_display_name(gui, *pid) {
                    Some(name) => tr_pick(
                        lang,
                        &format!(
                            "Send graceful termination signal (SIGTERM) to process {name} (PID {pid})?"
                        ),
                        &format!(
                            "Gửi tín hiệu kết thúc êm dịu (SIGTERM) tới tiến trình {name} (PID {pid})?"
                        ),
                    )
                    .to_string(),
                    None => tr_pick(
                        lang,
                        &format!(
                            "Send graceful termination signal (SIGTERM) to process PID {pid}?"
                        ),
                        &format!(
                            "Gửi tín hiệu kết thúc êm dịu (SIGTERM) tới tiến trình PID {pid}?"
                        ),
                    )
                    .to_string(),
                };
                gui.confirm_modal = Some(GuiConfirmModal {
                    title: modal_title,
                    message,
                    is_danger: true,
                    requires_checkbox: false,
                    danger_acknowledged: false,
                    item_count: 1,
                    total_bytes: 0,
                    mode: None,
                    action: GuiConfirmAction::ReapAgents {
                        action,
                        dry_run: false,
                    },
                });
            }
        }
        GuiAction::SafeRenicePid { pid, nice } => {
            if gui.backend_read_only {
                let msg = tr(lang, "gui.cleaner.read_only_blocked").to_string();
                gui.status_message = msg.clone();
                gui.push_toast(
                    GuiToastLevel::Warn,
                    tr(lang, "app_group.action_renice"),
                    msg,
                    None,
                );
            } else {
                gui.status_message = format!("Safe Renice PID {pid} -> nice {nice}");
            }
        }
        GuiAction::SetMonitorAppsView(v) => {
            gui.monitor_apps_view = *v;
        }
        GuiAction::ToggleMonitorShowBgServices => {
            gui.monitor_show_bg_services = !gui.monitor_show_bg_services;
        }
        GuiAction::SetMonitorPortFilter(q) => {
            gui.monitor_port_filter = q.clone();
            gui.rebuild_process_cache();
        }
        GuiAction::SetFileLockInspectPath(p) => {
            gui.file_lock_inspect_path = p.clone();
        }
        GuiAction::ToggleTriggersModal(open) => {
            gui.triggers_modal_open = *open;
        }
        GuiAction::SetTriggerDraftName(v) => {
            gui.trigger_draft.name = v.clone();
        }
        GuiAction::SetTriggerDraftMetric(v) => {
            gui.trigger_draft.metric = *v;
        }
        GuiAction::SetTriggerDraftComparator(v) => {
            gui.trigger_draft.comparator = *v;
        }
        GuiAction::SetTriggerDraftThreshold(v) => {
            gui.trigger_draft.threshold_str = v.clone();
        }
        GuiAction::SetTriggerDraftSustainedSecs(v) => {
            gui.trigger_draft.sustained_secs_str = v.clone();
        }
        GuiAction::SetTriggerDraftCooldownSecs(v) => {
            gui.trigger_draft.cooldown_secs_str = v.clone();
        }
        GuiAction::SetTriggerDraftActionKind(v) => {
            gui.trigger_draft.action_kind = *v;
        }
        GuiAction::SetTriggerDraftActionTarget(v) => {
            gui.trigger_draft.action_target = v.clone();
        }
        GuiAction::RequestSleepApp {
            app_id,
            display_name,
            pids,
            unit_names,
        } => {
            if gui.backend_read_only {
                let msg = tr(lang, "gui.cleaner.read_only_blocked").to_string();
                gui.status_message = msg.clone();
                gui.push_toast(GuiToastLevel::Warn, tr(lang, "sleep.sleep_btn"), msg, None);
            } else {
                gui.confirm_modal = Some(build_sleep_app_confirm_modal(
                    lang,
                    app_id.clone(),
                    display_name.clone(),
                    pids.clone(),
                    unit_names.clone(),
                ));
            }
        }
        GuiAction::ToggleProBalanceEnabled => {
            let next = !gui.config.probalance_policy.enabled;
            gui.config.probalance_policy.enabled = next;
            gui.settings_draft.probalance_policy.enabled = next;
        }
        GuiAction::SetProBalanceThreshold(pct) => {
            let clamped = pct.clamp(5.0, 100.0);
            gui.config.probalance_policy.cpu_hog_percent_threshold = clamped;
            gui.settings_draft
                .probalance_policy
                .cpu_hog_percent_threshold = clamped;
        }
        GuiAction::SetProBalanceSustainedSecs(secs) => {
            let clamped = (*secs).clamp(1, 3600);
            gui.config.probalance_policy.sustained_secs = clamped;
            gui.settings_draft.probalance_policy.sustained_secs = clamped;
        }
        GuiAction::SetProBalanceTargetNice(nice) => {
            let clamped = (*nice).clamp(1, 19);
            gui.config.probalance_policy.target_nice = clamped;
            gui.settings_draft.probalance_policy.target_nice = clamped;
        }
        GuiAction::ToggleProBalanceFgPressure => {
            let next = !gui.config.probalance_policy.require_foreground_pressure;
            gui.config.probalance_policy.require_foreground_pressure = next;
            gui.settings_draft
                .probalance_policy
                .require_foreground_pressure = next;
        }
        GuiAction::SetNetworkTimeMachineWindow(hours) => {
            gui.net_tm_since_hours = (*hours).clamp(1, 720);
            gui.net_tm_bucket_idx = None;
        }
        GuiAction::SetNetworkTimeMachineBucket(idx) => {
            gui.net_tm_bucket_idx = *idx;
        }
        GuiAction::SetNetworkTimeMachineProcessFilter(f) => {
            gui.net_tm_process_filter = f.clone();
        }
        GuiAction::SetNetworkTimeMachineCountryFilter(f) => {
            gui.net_tm_country_filter = f.clone();
        }
        GuiAction::ToggleNetworkSilentMode => {
            let next = !gui.config.network_silent_mode;
            gui.config.network_silent_mode = next;
            gui.settings_draft.network_silent_mode = next;
        }
        GuiAction::EmitCleanAuditScript { format } => {
            let selected: Vec<broomie_core::cleaners::traits::CleanItem> = gui
                .scan_summary
                .as_ref()
                .map(|s| {
                    let chosen: Vec<_> = s
                        .items
                        .iter()
                        .filter(|i| gui.selected_clean_ids.contains(&i.id))
                        .cloned()
                        .collect();
                    if chosen.is_empty() {
                        s.items
                            .iter()
                            .filter(|i| i.risk == RiskLevel::Safe)
                            .cloned()
                            .collect()
                    } else {
                        chosen
                    }
                })
                .unwrap_or_default();
            let actions = broomie_core::script_emit::clean_items_to_script_actions(
                &selected,
                gui.deletion_mode,
            );
            if let Ok(rendered) = broomie_core::script_emit::emit_script(
                *format,
                "Broomie Cleaner Audit Script",
                &actions,
            ) {
                let ext = match format {
                    broomie_core::script_emit::ScriptFormat::Sh => "sh",
                    broomie_core::script_emit::ScriptFormat::Ps1 => "ps1",
                };
                gui.emitted_script_preview = Some(Box::new((
                    *format,
                    PathBuf::from(format!("broomie-cleanup-audit.{ext}")),
                    rendered,
                )));
            }
        }
        GuiAction::ToggleWinapp2Panel(open) => {
            gui.winapp2_panel_open = *open;
        }
        GuiAction::SetWinapp2IniDraft(v) => {
            gui.winapp2_ini_draft = v.clone();
        }
        GuiAction::SetWinapp2Sha256Draft(v) => {
            gui.winapp2_sha256_draft = v.clone();
        }
        GuiAction::SetWipeFreeTargetDir(dir) => {
            gui.wipe_free_target_dir = dir.clone();
        }
        GuiAction::SetWipeFreeMaxMb(mb) => {
            gui.wipe_free_max_mb = (*mb).clamp(16, 65536);
        }
        GuiAction::ToggleWipeFreeZeroFill => {
            gui.wipe_free_zero_fill = !gui.wipe_free_zero_fill;
        }
        GuiAction::RequestWipeFreeSpace { dry_run } => {
            if !*dry_run && gui.backend_read_only {
                let msg = tr(lang, "gui.cleaner.read_only_blocked").to_string();
                gui.status_message = msg.clone();
                gui.push_toast(
                    GuiToastLevel::Warn,
                    tr(lang, "cleaner.wipe_free_title"),
                    msg,
                    None,
                );
            } else {
                let target_dir = if gui.wipe_free_target_dir.as_os_str().is_empty() {
                    gui.disk_root.clone()
                } else {
                    gui.wipe_free_target_dir.clone()
                };
                let opts = broomie_core::cleaners::WipeFreeSpaceOptions {
                    target_dir,
                    max_bytes: Some(gui.wipe_free_max_mb.saturating_mul(1024 * 1024)),
                    zero_fill: gui.wipe_free_zero_fill,
                    dry_run: *dry_run,
                    ..Default::default()
                };
                gui.confirm_modal = Some(build_wipe_free_space_confirm_modal(lang, opts));
            }
        }
        GuiAction::ToggleExplainerAiOptIn => {
            let next = !gui.config.explainer_ai_opt_in;
            gui.config.explainer_ai_opt_in = next;
            gui.settings_draft.explainer_ai_opt_in = next;
        }
        GuiAction::AddToBatchUninstallQueue(item) => {
            if !gui
                .batch_uninstall_queue
                .iter()
                .any(|x| x.app.identifier == item.app.identifier)
            {
                gui.batch_uninstall_queue.push(*item.clone());
            }
        }
        GuiAction::RemoveFromBatchUninstallQueue(identifier) => {
            gui.batch_uninstall_queue
                .retain(|x| &x.app.identifier != identifier);
        }
        GuiAction::ClearBatchUninstallQueue => {
            gui.batch_uninstall_queue.clear();
        }
        GuiAction::RequestRunBatchSilentUninstall { dry_run } => {
            if !*dry_run && gui.backend_read_only {
                let msg = tr(lang, "gui.cleaner.read_only_blocked").to_string();
                gui.status_message = msg.clone();
                gui.push_toast(
                    GuiToastLevel::Warn,
                    tr(lang, "uninstaller.batch_title"),
                    msg,
                    None,
                );
            } else if !gui.batch_uninstall_queue.is_empty() {
                gui.confirm_modal = Some(build_batch_uninstall_confirm_modal(
                    lang,
                    gui.batch_uninstall_queue.clone(),
                    *dry_run,
                ));
            }
        }
        GuiAction::SetHygieneScanRoot(root) => {
            gui.hygiene_scan_root = root.clone();
        }
        GuiAction::RequestApplyFilenameSanitize { dry_run } => {
            if !*dry_run && gui.backend_read_only {
                let msg = tr(lang, "gui.cleaner.read_only_blocked").to_string();
                gui.status_message = msg.clone();
                gui.push_toast(
                    GuiToastLevel::Warn,
                    tr(lang, "hygiene.sanitizer_apply_btn"),
                    msg,
                    None,
                );
            } else if let Some(ref rep) = gui.filename_sanitize_report {
                let count = rep.candidates.len();
                let target_str = rep.root.display().to_string();
                gui.confirm_modal = Some(GuiConfirmModal {
                    title: tr(lang, "hygiene.sanitizer_apply_btn").to_string(),
                    message: target_str,
                    is_danger: !*dry_run,
                    requires_checkbox: !*dry_run,
                    danger_acknowledged: false,
                    item_count: count,
                    total_bytes: 0,
                    mode: dry_run.then_some(DeletionMode::DryRun),
                    action: GuiConfirmAction::ApplyFilenameSanitize {
                        report: rep.clone(),
                        dry_run: *dry_run,
                    },
                });
            }
        }
        GuiAction::RequestQuarantineFile {
            path,
            reason,
            rule_id,
            severity,
        } => {
            if gui.backend_read_only {
                let msg = tr(lang, "gui.cleaner.read_only_blocked").to_string();
                gui.status_message = msg.clone();
                gui.push_toast(GuiToastLevel::Warn, tr(lang, "quarantine.title"), msg, None);
            } else {
                gui.confirm_modal = Some(build_quarantine_file_confirm_modal(
                    lang,
                    path.clone(),
                    reason.clone(),
                    rule_id.clone(),
                    severity.clone(),
                ));
            }
        }
        GuiAction::RequestRestoreQuarantinedFile {
            entry_id,
            original_path,
            dest_override,
            size_bytes,
            dry_run,
        } => {
            if !*dry_run && gui.backend_read_only {
                let msg = tr(lang, "gui.cleaner.read_only_blocked").to_string();
                gui.status_message = msg.clone();
                gui.push_toast(GuiToastLevel::Warn, tr(lang, "quarantine.title"), msg, None);
            } else {
                gui.confirm_modal = Some(build_restore_quarantine_confirm_modal(
                    lang,
                    entry_id.clone(),
                    original_path.clone(),
                    dest_override.clone(),
                    *size_bytes,
                    *dry_run,
                ));
            }
        }
        GuiAction::RequestPurgeQuarantinedFile {
            entry_id,
            size_bytes,
        } => {
            if gui.backend_read_only {
                let msg = tr(lang, "gui.cleaner.read_only_blocked").to_string();
                gui.status_message = msg.clone();
                gui.push_toast(GuiToastLevel::Warn, tr(lang, "quarantine.title"), msg, None);
            } else {
                gui.confirm_modal = Some(build_purge_quarantine_confirm_modal(
                    lang,
                    entry_id.clone(),
                    *size_bytes,
                ));
            }
        }
        GuiAction::SetDatasetSelectedKind(kind) => {
            gui.dataset_selected_kind = *kind;
        }
        GuiAction::SetDatasetLocalPathDraft(v) => {
            gui.dataset_local_path_draft = v.clone();
        }
        GuiAction::SetDatasetUrlDraft(v) => {
            gui.dataset_url_draft = v.clone();
        }
        GuiAction::SetDatasetSha256Draft(v) => {
            gui.dataset_sha256_draft = v.clone();
        }
        _ => {
            apply_v14_sync_action(gui, action);
        }
    }
}

#[inline(never)]
fn apply_v14_sync_action(gui: &mut GuiState, action: &GuiAction) {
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

pub(super) fn handle_request_clean_media_duplicates(gui: &mut GuiState) {
    let lang = gui.active_lang();
    if gui.backend_read_only {
        let msg = tr(lang, "gui.cleaner.read_only_blocked").to_string();
        gui.status_message = msg.clone();
        gui.push_toast(GuiToastLevel::Warn, tr(lang, "nav.section.disk"), msg, None);
        return;
    }
    let mode = gui.deletion_mode;
    let items = gui.selected_media_clean_items();
    if items.is_empty() {
        let msg = tr(lang, "status.nothing_selected").to_string();
        gui.status_message = msg.clone();
        gui.push_toast(GuiToastLevel::Warn, tr(lang, "nav.section.disk"), msg, None);
    } else {
        let count_str = items.len().to_string();
        gui.status_message = match mode {
            DeletionMode::DryRun => tr_fmt(
                lang,
                "gui.disk.media_clean_dry_run_ready",
                &[("count", &count_str)],
            ),
            DeletionMode::Trash => tr_fmt(
                lang,
                "gui.disk.media_clean_trash_ready",
                &[("count", &count_str)],
            ),
            DeletionMode::Permanent | DeletionMode::Shred => tr_fmt(
                lang,
                "gui.disk.media_clean_danger_ready",
                &[
                    ("mode", format_deletion_mode_localized(lang, mode)),
                    ("count", &count_str),
                ],
            ),
        };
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
            gui.status_message = "Scanning exact duplicates...".to_string();
        }
        GuiAction::ScanHygiene => {
            gui.status_message = "Scanning broken files & hygiene...".to_string();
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
                    gui.push_toast(
                        GuiToastLevel::Info,
                        tr(lang, "dash.smart_care_label"),
                        msg,
                        None,
                    );
                } else {
                    gui.smart_care_applying = true;
                    gui.busy = true;
                    gui.status_message = tr(lang, "gui.dash.smart_care_previewing").to_string();
                }
            } else {
                let msg = tr(lang, "gui.dash.smart_care_unscanned_hint").to_string();
                gui.status_message = msg.clone();
                gui.push_toast(
                    GuiToastLevel::Info,
                    tr(lang, "dash.smart_care_label"),
                    msg,
                    None,
                );
            }
        }
        GuiAction::SmartCareRunSafeFixes => {
            let _ = gui.open_smart_care_confirm_modal_or_feedback();
        }
        GuiAction::CopyBugReport => {
            if let Some(entry) = gui.selected_diagnostic() {
                let env = gui.build_diagnostic_environment();
                let raw = format_bug_report_with_env(entry, &gui.profile, Some(&env));
                let report = redact_diagnostic_text(&raw, true);
                tx.copy(report);
                gui.status_message = tr(gui.active_lang(), "gui.logs.copied_toast").to_string();
            }
        }
        GuiAction::CopyAllBugReports => {
            let entries = gui.filtered_diagnostics();
            let count = entries.len();
            if count > 0 {
                let env = gui.build_diagnostic_environment();
                let filter_summary = format!(
                    "filter={:?}, session={:?}",
                    gui.log_filter, gui.log_session_filter
                );
                let raw =
                    format_bundle_report(&entries, &gui.profile, Some(&env), Some(&filter_summary));
                let report = redact_diagnostic_text(&raw, true);
                tx.copy(report);
                let lang = gui.active_lang();
                let msg = tr_fmt(
                    lang,
                    "logs.copied_all_toast",
                    &[("count", &count.to_string())],
                );
                gui.status_message = msg.clone();
                gui.push_toast(
                    GuiToastLevel::Success,
                    tr(lang, "nav.section.logs"),
                    msg,
                    None,
                );
            }
        }
        GuiAction::SaveDiagnosticReport => {
            let entries = gui.filtered_diagnostics();
            if !entries.is_empty() {
                let env = gui.build_diagnostic_environment();
                let filter_summary = format!(
                    "filter={:?}, session={:?}",
                    gui.log_filter, gui.log_session_filter
                );
                let raw =
                    format_bundle_report(&entries, &gui.profile, Some(&env), Some(&filter_summary));
                let _redacted = redact_diagnostic_text(&raw, true);
                let lang = gui.active_lang();
                let msg = tr(lang, "logs.save_report_btn").to_string();
                gui.status_message = msg;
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
                let lang = gui.active_lang();
                let msg = tr(lang, "update.external_pkg_copied").to_string();
                gui.status_message = msg.clone();
                gui.push_toast(
                    GuiToastLevel::Info,
                    tr(lang, "nav.section.update"),
                    msg,
                    None,
                );
            }
        }
        GuiAction::RefreshPermissions => {
            let mut snap = SystemPermissionsSnapshot::baseline_for_profile(
                &gui.profile,
                gui.touchid_status.as_ref(),
            );
            snap.folders_probed = gui.permissions_snapshot.folders_probed;
            snap.last_action_note = Some(
                tr(
                    gui.active_lang(),
                    "gui.dispatch.refreshed_permission_readiness_status",
                )
                .to_string(),
            );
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
            let note =
                broomie_i18n::tr_args(lang, "gui.dispatch.requested_permission", &[id.title(lang)]);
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
            let note = broomie_i18n::tr_args(
                lang,
                "gui.dispatch.requested_all_missing_permissions_re",
                &[
                    &gui.permissions_snapshot.granted_count().to_string(),
                    &gui.permissions_snapshot.applicable_count().to_string(),
                ],
            );
            gui.permissions_snapshot.last_action_note = Some(note.clone());
            gui.status_message = note;
        }
        GuiAction::StabilizeMacosSigning => {
            let lang = gui.active_lang();
            gui.status_message = tr(lang, "permissions.signing_stabilizing").to_string();
        }
        GuiAction::ApplyVerifiedUpdate => {
            open_update_confirm_if_available(gui, false);
        }
        GuiAction::ApplyVerifiedUpdateFromPopup => {
            if gui.active_background_work_for_update().is_empty() {
                start_headless_normal_self_update_from_popup(gui);
            } else {
                open_update_confirm_if_available(gui, false);
            }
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
                if GuiState::is_irreversible_confirm_action(&modal.action) {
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
                    GuiConfirmAction::CleanCollectorBasket { items, mode }
                    | GuiConfirmAction::CleanLargeFiles { items, mode } => {
                        gui.status_message = format!(
                            "Cleaning {} basket item(s) ({})...",
                            items.len(),
                            format_deletion_mode_localized(lang, mode)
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
                    GuiConfirmAction::MigrateMcpSecretToKeychain {
                        server_name,
                        env_var,
                        ..
                    } => {
                        gui.busy = true;
                        gui.status_message =
                            format!("Migrating {server_name}:{env_var} to OS Keychain...");
                    }
                    GuiConfirmAction::RewindAgentFlightSession { session_id, .. } => {
                        gui.busy = true;
                        gui.status_message = format!("Rewinding flight session {session_id}...");
                    }
                    GuiConfirmAction::ApplySignedCleanupProposal { proposal_hash, .. } => {
                        gui.busy = true;
                        gui.status_message = format!("Applying signed proposal {proposal_hash}...");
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
        GuiAction::RequestDedupeZeroLoss { action } => {
            let lang = gui.active_lang();
            let dry_run = gui.deletion_mode == DeletionMode::DryRun;
            if !dry_run && gui.backend_read_only {
                let msg = tr(lang, "gui.cleaner.read_only_blocked").to_string();
                gui.status_message = msg.clone();
                gui.push_toast(GuiToastLevel::Warn, tr(lang, "nav.section.disk"), msg, None);
            } else if gui.selected_zero_loss_dedupe_groups().is_empty() {
                gui.status_message = "No duplicates selected".to_string();
            } else {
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
        GuiAction::RequestCleanLargeFiles => {
            let lang = gui.active_lang();
            if gui.backend_read_only {
                let msg = tr(lang, "gui.cleaner.read_only_blocked").to_string();
                gui.status_message = msg.clone();
                gui.push_toast(GuiToastLevel::Warn, tr(lang, "nav.section.disk"), msg, None);
            } else {
                let items = gui.selected_large_files_as_basket_items();
                if let Some(modal) = build_clean_large_files_modal(gui, items, gui.deletion_mode) {
                    gui.basket_risk_review = None;
                    gui.confirm_modal = Some(modal);
                } else {
                    let msg = tr(lang, "status.nothing_selected").to_string();
                    gui.status_message = msg.clone();
                    gui.push_toast(GuiToastLevel::Warn, tr(lang, "nav.section.disk"), msg, None);
                }
            }
        }
        GuiAction::RequestCleanSingleLargeFile(path) => {
            let lang = gui.active_lang();
            if gui.backend_read_only {
                let msg = tr(lang, "gui.cleaner.read_only_blocked").to_string();
                gui.status_message = msg.clone();
                gui.push_toast(GuiToastLevel::Warn, tr(lang, "nav.section.disk"), msg, None);
            } else if is_likely_protected_large_path(&path) {
                let msg = tr(lang, "gui.disk.protected_badge").to_string();
                gui.status_message = msg.clone();
                gui.push_toast(GuiToastLevel::Warn, tr(lang, "nav.section.disk"), msg, None);
            } else if let Some(entry) = gui.large_files.iter().find(|e| e.path == path) {
                let item = GuiState::large_file_to_basket_item(entry);
                gui.basket_risk_review = None;
                gui.confirm_modal =
                    build_clean_large_files_modal(gui, vec![item], DeletionMode::Trash);
            }
        }
        GuiAction::PreviewLargeFile(path) => {
            if let Some(entry) = gui.large_files.iter().find(|e| e.path == *path)
                && entry.is_cloud_placeholder
            {
                let lang = gui.active_lang();
                let msg = tr(lang, "gui.disk.quick_look_cloud_disabled").to_string();
                gui.status_message = msg.clone();
                gui.push_toast(
                    GuiToastLevel::Warn,
                    tr(lang, "gui.disk.quick_look"),
                    msg,
                    None,
                );
            }
        }
        GuiAction::RequestCleanHiddenSpaceInsight(idx) => {
            if let Err(msg) = gui.request_clean_hidden_space_insight(idx) {
                let lang = gui.active_lang();
                gui.push_toast(
                    GuiToastLevel::Warn,
                    tr(lang, "disk.hidden_insights_title"),
                    msg,
                    None,
                );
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
            if !gui.recovery.blocks_deep_scan_until_unlocked()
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
                CommandPaletteAction::NavigateSubView(link) => {
                    let sec = apply_command_palette_deep_link(gui, link);
                    dispatch_headless(gui, tx, GuiAction::Navigate(sec));
                }
                CommandPaletteAction::NavigateV12SubView(link) => {
                    let sec = apply_command_palette_v12_deep_link(gui, link);
                    dispatch_headless(gui, tx, GuiAction::Navigate(sec));
                }
                CommandPaletteAction::NavigateV13SubView(link) => {
                    let sec = apply_command_palette_v13_deep_link(gui, link);
                    dispatch_headless(gui, tx, GuiAction::Navigate(sec));
                }
                CommandPaletteAction::ToggleUiMode => {
                    dispatch_headless(gui, tx, GuiAction::ToggleUiMode);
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
                CommandPaletteAction::DeduplicateWorktreeReflinks => {
                    dispatch_headless(
                        gui,
                        tx,
                        GuiAction::RequestDeduplicateWorktreeReflinks { repo_root: None },
                    );
                }
                CommandPaletteAction::RefreshHelperStatus => {
                    dispatch_headless(
                        gui,
                        tx,
                        GuiAction::OpenSettingsTab(crate::state::SettingsTab::SystemHelper),
                    );
                    dispatch_headless(gui, tx, GuiAction::RefreshHelperStatus);
                }
                CommandPaletteAction::StartScreenClean => {
                    dispatch_headless(gui, tx, GuiAction::StartScreenCleanMode);
                }
                CommandPaletteAction::ToggleNetworkSilentMode => {
                    dispatch_headless(gui, tx, GuiAction::ToggleNetworkSilentMode);
                }
                CommandPaletteAction::EvaluateTriggersNow => {
                    dispatch_headless(gui, tx, GuiAction::EvaluateTriggersNow);
                }
            }
        }
        GuiAction::FlushIrreversibleCountdownNow => {
            if let Some(cd) = gui.pending_irreversible_countdown.take() {
                gui.status_message = format!("Executing {}...", cd.label);
            }
        }
        GuiAction::TickIrreversibleCountdown => {
            if let Some((action, _allow_nested)) = gui.tick_irreversible_countdown(now_ms_epoch()) {
                gui.status_message = format!("Executing {:?}...", action);
            }
        }
        GuiAction::ScanAgentUsage { .. } => {
            gui.status_message = tr(gui.active_lang(), "agent_usage.title").to_string();
        }
        GuiAction::AuditMcpSecurity { .. } => {
            gui.status_message = tr(gui.active_lang(), "mcp_sec.title").to_string();
        }
        GuiAction::MigrateMcpSecret {
            config_path,
            server_name,
            env_var,
            dry_run,
        } => {
            if dry_run {
                gui.status_message =
                    format!("Dry-run migrating {server_name}:{env_var} to keychain...");
            } else {
                gui.confirm_modal = Some(build_migrate_mcp_secret_confirm_modal(
                    gui.active_lang(),
                    config_path,
                    server_name,
                    env_var,
                ));
            }
        }
        GuiAction::AuditSecretHygieneAdvanced => {
            gui.status_message = tr(gui.active_lang(), "mcp_sec.title").to_string();
        }
        GuiAction::SampleMcpFirewall => {
            gui.status_message = tr(gui.active_lang(), "firewall.title").to_string();
        }
        GuiAction::RequestReapAgents { action, dry_run } => {
            if dry_run {
                gui.status_message = format!("Dry-run agent reap ({action:?})...");
            } else {
                gui.confirm_modal = Some(GuiConfirmModal {
                    title: tr(gui.active_lang(), "gui.modal.confirm_reap_title").to_string(),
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
        GuiAction::RefreshAgentFlightSessions | GuiAction::CaptureAgentFlightCheckpoint(_) => {
            gui.status_message = tr(gui.active_lang(), "flight.title").to_string();
        }
        GuiAction::RequestRewindAgentFlightSession {
            session_id,
            harness_id,
            checkpoint_file_count,
        } => {
            let cwd_label = gui
                .flight_sessions
                .iter()
                .find(|sess| sess.session_id == session_id)
                .and_then(|sess| sess.cwd.as_deref())
                .map(|p| p.display().to_string())
                .unwrap_or_else(|| ".".to_string());
            gui.confirm_modal = Some(build_rewind_flight_confirm_modal(
                gui.active_lang(),
                session_id,
                &harness_id,
                &cwd_label,
                checkpoint_file_count,
                gui.flight_terminate_on_rewind,
            ));
        }
        GuiAction::DryRunRewindAgentFlightSession { session_id } => {
            gui.status_message = format!("Dry-run rewinding {session_id}...");
        }
        GuiAction::ProposeSignedCleanupPlan { .. }
        | GuiAction::VerifySignedCleanupProposal { .. } => {
            gui.status_message = tr(gui.active_lang(), "proposal.title").to_string();
        }
        GuiAction::RequestApplySignedProposal => {
            open_signed_proposal_confirm_or_feedback(gui);
        }
        GuiAction::DryRunSignedProposal { proposal_hash } => {
            gui.status_message = format!("Dry-run proposal {proposal_hash}...");
        }
        GuiAction::BuildCausalForensicsGraph { .. } => {
            gui.status_message = tr(gui.active_lang(), "forensics.title").to_string();
        }
        GuiAction::RequestForensicsRemediate(action) => {
            gui.confirm_modal = Some(build_forensics_remediate_confirm_modal(
                gui.active_lang(),
                action.clone(),
            ));
        }
        GuiAction::RequestDeduplicateWorktreeReflinks { repo_root } => {
            let reclaimable = gui
                .disk_tree_extras
                .as_ref()
                .map(|e| e.reflink_reclaimable_bytes)
                .unwrap_or(0);
            gui.confirm_modal = Some(build_dedupe_worktree_reflinks_confirm_modal(
                gui.active_lang(),
                repo_root.clone(),
                reclaimable,
            ));
        }
        GuiAction::DryRunDeduplicateWorktreeReflinks { .. } => {
            gui.status_message = tr(gui.active_lang(), "worktree.dedupe_btn").to_string();
        }
        GuiAction::RefreshHelperStatus | GuiAction::DryRunInstallHelperService => {
            gui.status_message = tr(gui.active_lang(), "helper.title").to_string();
        }
        GuiAction::RequestInstallHelperService => {
            gui.confirm_modal = Some(build_install_helper_confirm_modal(gui.active_lang()));
        }
        GuiAction::RequestUninstallHelperService => {
            gui.confirm_modal = Some(build_uninstall_helper_confirm_modal(gui.active_lang()));
        }
        other => {
            dispatch_headless_v14(gui, other);
        }
    }
    gui.maybe_flush_pending_update_popup();
    schedule_toast_prune(gui, tx);
}

#[inline(never)]
fn dispatch_headless_v14(gui: &mut GuiState, action: GuiAction) {
    match action {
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
            gui.status_message = format!(
                "{} (dry-run)...",
                tr(gui.active_lang(), "recovery.mp4_repair.run")
            );
        }
        GuiAction::StitchCameraVideoAcr { dry_run: true } => {
            gui.status_message = format!("{} (dry-run)", tr(gui.active_lang(), "acr.stitch_btn"));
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
        GuiAction::RunEcmpTraceroute => {
            gui.status_message = tr(gui.active_lang(), "ecmp.run_btn").to_string();
        }
        GuiAction::RenderPrometheusMetrics => {
            gui.status_message = tr(gui.active_lang(), "prometheus.preview_btn").to_string();
        }
        GuiAction::CancelBackgroundJob(job_id) => {
            if let Some(job) = gui.background_jobs.iter_mut().find(|j| j.job_id == job_id) {
                job.state = broomie_core::BackgroundJobState::Cancelled;
            }
        }
        _ => {}
    }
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
    notify_if_busy: bool,
) -> SpawnOutcome {
    let include_cloud_placeholders = s.gui.large_include_cloud_placeholders;
    let outcome = s.try_spawn_scan_cmd(
        TaskSlot::LargeFiles,
        CoreCommand::FindLargeOld {
            root: root.clone(),
            filter: LargeOldFilter {
                min_size_bytes: min_size_mb.saturating_mul(1024 * 1024),
                min_age_days,
                top,
                include_cloud_placeholders,
            },
        },
        notify_if_busy,
    );
    if outcome == SpawnOutcome::Spawned {
        s.gui.pending_large_files_root = Some(root);
        s.gui.large_files_scanned_min_age = min_age_days;
    }
    outcome
}

fn spawn_disk_section_tasks(s: &mut RuneAppState, force_rescan: bool) -> bool {
    let root = effective_disk_root(&s.gui, &s.home_dir);
    if !force_rescan
        && !s.gui.section_needs_refresh(GuiSection::Disk)
        && !s.gui.disk_rescan_needed
        && (s.gui.disk_subview != DiskSubView::LargeOld
            || s.gui.large_files_scanned_root.as_deref() == Some(root.as_path()))
    {
        if !s.tasks.slots.contains_key(&TaskSlot::DiskTree) {
            s.gui.disk_drill_scanning_path = None;
        }
        return false;
    }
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
            started = spawn_large_old_scan(s, root, min_mb, min_age, LARGE_OLD_DEFAULT_TOP, false)
                == SpawnOutcome::Spawned;
        }
        return started;
    }

    if s.gui.mounted_volumes.is_empty() {
        s.gui.mounted_volumes = broomie_core::platform::list_mounted_volumes();
    }

    let (slot, cmds) = build_section_commands(&s.gui, &s.home_dir, GuiSection::Disk);
    let tree_outcome = s.try_spawn_scan(slot, cmds, force_rescan);
    let mut started = tree_outcome == SpawnOutcome::Spawned;
    if tree_outcome == SpawnOutcome::Spawned {
        s.gui.disk_drill_scanning_path = None;
        s.gui.disk_drill_scanned_paths.clear();
        if force_rescan {
            if s.gui.disk_tree.is_some() {
                s.gui.disk_rescanning = true;
            }
            s.gui.disk_rescan_needed = true;
        }
    }

    let meta_cmds = build_disk_meta_commands(&s.gui, &s.home_dir, force_rescan);
    if !meta_cmds.is_empty()
        && s.try_spawn_scan(TaskSlot::DiskMeta, meta_cmds, false) == SpawnOutcome::Spawned
    {
        started = true;
    }

    if s.gui.disk_subview == DiskSubView::LargeOld
        && (force_rescan
            || s.gui.disk_rescan_needed
            || s.gui.large_files_scanned_root.as_deref() != Some(root.as_path()))
    {
        let min_mb = s.gui.large_min_size_mb;
        let min_age = s.gui.large_age_filter.min_age_days();
        if spawn_large_old_scan(s, root, min_mb, min_age, LARGE_OLD_DEFAULT_TOP, false)
            == SpawnOutcome::Spawned
        {
            s.gui.large_files_scanned_root = None;
            s.gui.large_files_scanned_min_age = None;
            started = true;
        }
    }

    started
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
            | GuiAction::RequestCleanSingleLargeFile(_)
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
    let prev_ui_mode = s.gui.ui_mode;
    let prev_large_include_cloud = s.gui.large_include_cloud_placeholders;
    let prev_large_scanned_min_age = s.gui.large_files_scanned_min_age;
    apply_shared_sync_action(&mut s.gui, &action);

    match action {
        GuiAction::Navigate(section) => {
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
            if !s.gui.section_needs_refresh(section) {
                s.sync_task_state();
                s.gui.busy = !s.gui.running_tasks.is_empty();
                s.sync_tray_menu();
                schedule_toast_prune(&s.gui, tx);
                return;
            }
            let (slot, cmds) = build_section_commands(&s.gui, &s.home_dir, section);
            if s.try_spawn_scan(slot, cmds, false) == SpawnOutcome::Spawned
                && section == GuiSection::Settings
                && s.gui.settings_tab == crate::state::SettingsTab::UpdatesAbout
                && s.gui.update_check.is_none()
                && !s.gui.update_checking
                && s.gui.config.auto_check_updates
            {
                s.gui.update_silent_auto_check = true;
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
                s.gui.mark_section_loaded(GuiSection::Settings);
            }
            s.gui.active_slot_count = s.tasks.active_count();
        }
        GuiAction::OpenSettingsTab(tab) => {
            if s.gui.section_needs_refresh(GuiSection::Settings) {
                let (slot, cmds) =
                    build_section_commands(&s.gui, &s.home_dir, GuiSection::Settings);
                let has_check = cmds
                    .iter()
                    .any(|c| matches!(c, CoreCommand::CheckUpdate { .. }));
                if s.try_spawn_scan(slot, cmds, false) == SpawnOutcome::Spawned && has_check {
                    s.gui.update_silent_auto_check = true;
                    s.gui.update_checking = true;
                }
                s.refresh_daemon_jobs_async();
                s.gui.mark_section_loaded(GuiSection::Settings);
            }
            dispatch_live(s, tx, GuiAction::SetSettingsTab(tab));
            return;
        }
        GuiAction::SetUiMode(_)
        | GuiAction::ToggleUiMode
        | GuiAction::OpenRecoveryPowerDeepScan => {
            if s.gui.ui_mode != prev_ui_mode {
                let cfg = s.gui.config.clone();
                s.spawn_command(TaskSlot::Mutation, CoreCommand::SaveConfig(cfg));
            }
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
            if tab == crate::state::SettingsTab::SystemHelper && s.gui.helper_status.is_none() {
                let _ =
                    s.try_spawn_scan_cmd(TaskSlot::Startup, CoreCommand::GetHelperStatus, false);
            }
            if tab == crate::state::SettingsTab::UpdatesAbout
                && s.gui.update_check.is_none()
                && !s.gui.update_checking
                && s.gui.config.auto_check_updates
            {
                let cmd = CoreCommand::CheckUpdate {
                    repo: DEFAULT_UPDATE_REPO.to_string(),
                    target_package: UpdatePackage::Gui,
                    force: false,
                    current_version: Some(env!("CARGO_PKG_VERSION").to_string()),
                };
                if s.try_spawn_scan_cmd(TaskSlot::Update, cmd, false) == SpawnOutcome::Spawned {
                    s.gui.update_silent_auto_check = true;
                    s.gui.update_checking = true;
                }
                s.gui.active_slot_count = s.tasks.active_count();
            }
        }
        GuiAction::RefreshActiveSection => {
            let section = s.gui.section;
            if section == GuiSection::Settings
                && s.gui.settings_tab == crate::state::SettingsTab::UpdatesAbout
            {
                let cmd = CoreCommand::CheckUpdate {
                    repo: DEFAULT_UPDATE_REPO.to_string(),
                    target_package: UpdatePackage::Gui,
                    force: true,
                    current_version: Some(env!("CARGO_PKG_VERSION").to_string()),
                };
                if s.try_spawn_scan_cmd(TaskSlot::Update, cmd, true) == SpawnOutcome::Spawned {
                    s.gui.mark_section_dirty(section);
                    s.gui.update_silent_auto_check = false;
                    s.gui.update_checking = true;
                    s.gui.status_message = tr(s.gui.active_lang(), "update.checking").to_string();
                }
                s.refresh_daemon_jobs_async();
                s.gui.active_slot_count = s.tasks.active_count();
            } else if section == GuiSection::Disk {
                if spawn_disk_section_tasks(s, true) {
                    s.gui.mark_section_dirty(section);
                    s.gui.status_message = format!("Refreshing {}...", section.label());
                }
                s.gui.active_slot_count = s.tasks.active_count();
            } else {
                let (slot, cmds) = build_section_commands(&s.gui, &s.home_dir, section);
                if s.try_spawn_scan(slot, cmds, true) == SpawnOutcome::Spawned {
                    s.gui.mark_section_dirty(section);
                    if matches!(section, GuiSection::Cleaner | GuiSection::DevCaches) {
                        s.gui.clean_banner_visible = false;
                        s.gui.cleaner_item_outcomes.clear();
                    }
                    if section == GuiSection::DevCaches {
                        s.gui.clear_dev_clean_report();
                    }
                    s.gui.status_message = format!("Refreshing {}...", section.label());
                    if section == GuiSection::Settings {
                        s.refresh_daemon_jobs_async();
                        spawn_permissions_task(
                            s,
                            PermissionsTaskOp::Inspect {
                                probe_folders: s.gui.permissions_snapshot.folders_probed,
                            },
                        );
                    }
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
            if let Some(notice) = &s.gui.last_completed_job {
                let remaining_ms = notice
                    .expires_at_ms
                    .saturating_sub(crate::state::now_epoch_ms());
                if remaining_ms > 0 {
                    tx.wake_after(Duration::from_millis(remaining_ms));
                }
            }
            s.gui.status_message = format!("Cancelled {}", slot.default_label(s.gui.active_lang()));
        }
        GuiAction::ToggleJobsDrawer | GuiAction::OpenJobsDrawer => {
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
                CommandPaletteAction::NavigateSubView(link) => {
                    let sec = apply_command_palette_deep_link(&mut s.gui, link);
                    if s.gui.ui_mode != prev_ui_mode {
                        let cfg = s.gui.config.clone();
                        s.spawn_command(TaskSlot::Mutation, CoreCommand::SaveConfig(cfg));
                    }
                    if sec == GuiSection::Settings {
                        dispatch_live(s, tx, GuiAction::OpenSettingsTab(s.gui.settings_tab));
                    } else {
                        dispatch_live(s, tx, GuiAction::Navigate(sec));
                        if link == crate::state::CommandPaletteDeepLink::BootProfile {
                            dispatch_live(s, tx, GuiAction::RefreshBootProfile);
                        }
                    }
                }
                CommandPaletteAction::NavigateV12SubView(link) => {
                    let sec = apply_command_palette_v12_deep_link(&mut s.gui, link);
                    if s.gui.ui_mode != prev_ui_mode {
                        let cfg = s.gui.config.clone();
                        s.spawn_command(TaskSlot::Mutation, CoreCommand::SaveConfig(cfg));
                    }
                    if sec == GuiSection::Settings {
                        dispatch_live(s, tx, GuiAction::OpenSettingsTab(s.gui.settings_tab));
                    } else {
                        dispatch_live(s, tx, GuiAction::Navigate(sec));
                    }
                }
                CommandPaletteAction::NavigateV13SubView(link) => {
                    let sec = apply_command_palette_v13_deep_link(&mut s.gui, link);
                    if s.gui.ui_mode != prev_ui_mode {
                        let cfg = s.gui.config.clone();
                        s.spawn_command(TaskSlot::Mutation, CoreCommand::SaveConfig(cfg));
                    }
                    if sec == GuiSection::Settings {
                        dispatch_live(s, tx, GuiAction::OpenSettingsTab(s.gui.settings_tab));
                    } else {
                        dispatch_live(s, tx, GuiAction::Navigate(sec));
                    }
                    match link {
                        crate::state::CommandPaletteV13DeepLink::SettingsDatasets => {
                            dispatch_live(s, tx, GuiAction::RefreshDatasetStatuses);
                        }
                        crate::state::CommandPaletteV13DeepLink::NetworkTimeMachine => {
                            dispatch_live(s, tx, GuiAction::RefreshNetworkTimeMachine);
                        }
                        crate::state::CommandPaletteV13DeepLink::TriggerRules => {
                            dispatch_live(s, tx, GuiAction::RefreshTriggerRules);
                        }
                        crate::state::CommandPaletteV13DeepLink::QuarantineVault => {
                            dispatch_live(s, tx, GuiAction::RefreshQuarantineEntries);
                        }
                    }
                }
                CommandPaletteAction::ToggleUiMode => {
                    dispatch_live(s, tx, GuiAction::ToggleUiMode);
                }
                CommandPaletteAction::SwitchTheme(tk) => {
                    s.gui.config.theme = tk;
                    s.gui.settings_draft.theme = tk;
                    tx.set_color_scheme(theme_color_scheme(tk));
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
                    tx.set_color_scheme(theme_color_scheme(next));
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
                CommandPaletteAction::DeduplicateWorktreeReflinks => {
                    dispatch_live(
                        s,
                        tx,
                        GuiAction::RequestDeduplicateWorktreeReflinks { repo_root: None },
                    );
                }
                CommandPaletteAction::RefreshHelperStatus => {
                    dispatch_live(
                        s,
                        tx,
                        GuiAction::OpenSettingsTab(crate::state::SettingsTab::SystemHelper),
                    );
                    dispatch_live(s, tx, GuiAction::RefreshHelperStatus);
                }
                CommandPaletteAction::StartScreenClean => {
                    dispatch_live(s, tx, GuiAction::StartScreenCleanMode);
                }
                CommandPaletteAction::ToggleNetworkSilentMode => {
                    dispatch_live(s, tx, GuiAction::ToggleNetworkSilentMode);
                }
                CommandPaletteAction::EvaluateTriggersNow => {
                    dispatch_live(s, tx, GuiAction::Navigate(GuiSection::Monitor));
                    s.gui.triggers_modal_open = true;
                    dispatch_live(s, tx, GuiAction::EvaluateTriggersNow);
                }
            }
        }
        GuiAction::SetThemePreview(tk) => {
            tx.set_color_scheme(theme_color_scheme(tk));
        }
        GuiAction::ResetSettingsDraft => {
            tx.set_color_scheme(theme_color_scheme(s.gui.config.theme));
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
            let lang = s.gui.active_lang();
            s.gui.push_toast(
                GuiToastLevel::Info,
                tr(lang, "toast.source.clipboard"),
                toast_message,
                None,
            );
        }
        GuiAction::CopyBugReport => {
            if let Some(entry) = s.gui.selected_diagnostic() {
                let env = s.gui.build_diagnostic_environment();
                let raw = format_bug_report_with_env(entry, &s.gui.profile, Some(&env));
                let report = redact_diagnostic_text(&raw, true);
                tx.copy(report);
                let lang = s.gui.active_lang();
                s.gui.push_toast(
                    GuiToastLevel::Success,
                    tr(lang, "nav.section.logs"),
                    tr(lang, "gui.logs.copied_toast"),
                    None,
                );
            }
        }
        GuiAction::CopyAllBugReports => {
            let entries = s.gui.filtered_diagnostics();
            let count = entries.len();
            if count > 0 {
                let env = s.gui.build_diagnostic_environment();
                let filter_summary = format!(
                    "filter={:?}, session={:?}",
                    s.gui.log_filter, s.gui.log_session_filter
                );
                let raw = format_bundle_report(
                    &entries,
                    &s.gui.profile,
                    Some(&env),
                    Some(&filter_summary),
                );
                let report = redact_diagnostic_text(&raw, true);
                tx.copy(report);
                let lang = s.gui.active_lang();
                let msg = tr_fmt(
                    lang,
                    "logs.copied_all_toast",
                    &[("count", &count.to_string())],
                );
                s.gui.status_message = msg.clone();
                s.gui.push_toast(
                    GuiToastLevel::Success,
                    tr(lang, "nav.section.logs"),
                    msg,
                    None,
                );
            }
        }
        GuiAction::SaveDiagnosticReport => {
            let owned_entries: Vec<DiagnosticEntry> =
                s.gui.filtered_diagnostics().into_iter().cloned().collect();
            if !owned_entries.is_empty() {
                let profile = s.gui.profile.clone();
                let env = s.gui.build_diagnostic_environment();
                let filter_summary = format!(
                    "filter={:?}, session={:?}",
                    s.gui.log_filter, s.gui.log_session_filter
                );
                let paths = s.backend.paths();
                let handle = s.app_handle.clone();
                s.rt_handle.spawn_blocking(move || {
                    let refs: Vec<&DiagnosticEntry> = owned_entries.iter().collect();
                    let raw =
                        format_bundle_report(&refs, &profile, Some(&env), Some(&filter_summary));
                    let redacted = redact_diagnostic_text(&raw, true);
                    let dir = diagnostic_reports_dir(&paths);
                    let saved = save_diagnostic_report_to_dir(&dir, &redacted, chrono::Utc::now());
                    handle.update(move |st: &mut RuneAppState, _tx: &mut Tx| {
                        let lang = st.gui.active_lang();
                        match saved {
                            Ok(path) => {
                                let path_str = path.display().to_string();
                                let msg =
                                    tr_fmt(lang, "logs.saved_report_toast", &[("path", &path_str)]);
                                st.gui.status_message = msg.clone();
                                st.gui.push_toast(
                                    GuiToastLevel::Success,
                                    tr(lang, "nav.section.logs"),
                                    msg,
                                    None,
                                );
                            }
                            Err(err) => {
                                st.gui.push_toast(
                                    GuiToastLevel::Error,
                                    tr(lang, "nav.section.logs"),
                                    err.to_string(),
                                    None,
                                );
                            }
                        }
                    });
                });
            }
        }
        GuiAction::PickFolder(target) => handle_pick_folder(s, tx, target),
        GuiAction::PickFile(target) => handle_pick_file(s, tx, target),
        GuiAction::PickSaveDiskImage => handle_pick_save_disk_image(s, tx),
        GuiAction::PickExportReportPath => handle_pick_export_report_path(s, tx),
        GuiAction::SmartCareScan => {
            let lang = s.gui.active_lang();
            if s.try_spawn_scan_cmd(TaskSlot::SmartCareScan, CoreCommand::RunSmartCareScan, true)
                == SpawnOutcome::Spawned
            {
                s.gui.smart_care_auto_prompt_after_scan = false;
                s.gui.smart_care_scanning = true;
                s.gui.busy = true;
                s.gui.status_message = "Running Smart Care scan...".to_string();
                s.gui.push_toast(
                    GuiToastLevel::Info,
                    tr(lang, "dash.smart_care_label"),
                    tr(lang, "gui.dash.smart_care_scanning"),
                    None,
                );
            }
        }
        GuiAction::SmartCarePreviewDryRun => {
            let lang = s.gui.active_lang();
            if let Some(report) = &s.gui.smart_care_report {
                if report.safe_clean_items.is_empty() {
                    let msg = tr(lang, "gui.dash.smart_care_empty_msg").to_string();
                    s.gui.status_message = msg.clone();
                    s.gui.push_toast(
                        GuiToastLevel::Info,
                        tr(lang, "dash.smart_care_label"),
                        msg,
                        None,
                    );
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
                    s.gui.push_toast(
                        GuiToastLevel::Info,
                        tr(lang, "dash.smart_care_label"),
                        msg,
                        None,
                    );
                }
            } else {
                let msg = tr(lang, "gui.dash.smart_care_unscanned_hint").to_string();
                s.gui.status_message = msg.clone();
                s.gui.push_toast(
                    GuiToastLevel::Info,
                    tr(lang, "dash.smart_care_label"),
                    msg,
                    None,
                );
            }
        }
        GuiAction::SmartCareRunSafeFixes => {
            let lang = s.gui.active_lang();
            if s.gui.backend_read_only {
                let _ = s.gui.open_smart_care_confirm_modal_or_feedback();
            } else if s.gui.smart_care_report.is_none() {
                s.gui.smart_care_auto_prompt_after_scan = true;
                if s.try_spawn_scan_cmd(
                    TaskSlot::SmartCareScan,
                    CoreCommand::RunSmartCareScan,
                    false,
                ) == SpawnOutcome::AlreadyRunning
                {
                    let msg = tr(lang, "gui.dash.smart_care_scan_queued").to_string();
                    s.gui.status_message = msg;
                } else {
                    s.gui.smart_care_scanning = true;
                    s.gui.busy = true;
                    let msg = tr(lang, "gui.dash.smart_care_scanning_to_fix").to_string();
                    s.gui.status_message = msg.clone();
                    s.gui.push_toast(
                        GuiToastLevel::Info,
                        tr(lang, "dash.smart_care_label"),
                        msg,
                        None,
                    );
                }
            } else {
                let _ = s.gui.open_smart_care_confirm_modal_or_feedback();
            }
        }
        GuiAction::ToggleAutoStart => {
            let (enabled, mode) = next_autostart_toggle_target(&s.gui);
            s.spawn_command(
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
                s.gui.clean_safe_auto_prompt_after_scan = true;
                let cmd = CoreCommand::ScanCleaners {
                    profile: ScanProfile::Quick,
                    filter: None,
                    idle_days_override: None,
                    include_recent_projects: false,
                    sweep_days: None,
                };
                if s.try_spawn_scan_cmd(TaskSlot::CleanerScan, cmd, false)
                    == SpawnOutcome::AlreadyRunning
                {
                    s.gui.status_message =
                        tr(lang, "gui.cleaner.clean_safe_scan_queued").to_string();
                } else {
                    s.gui.busy = true;
                    let msg = tr(lang, "gui.cleaner.clean_safe_scanning").to_string();
                    s.gui.status_message = msg.clone();
                    s.gui.push_toast(
                        GuiToastLevel::Info,
                        tr(lang, "nav.section.cleaner"),
                        msg,
                        None,
                    );
                }
            } else {
                let _ = s.gui.open_clean_safe_confirm_modal_or_feedback();
            }
        }
        GuiAction::ScanExternalVolume => {
            if let Some(root) = s.gui.external_volume_root.clone()
                && s.try_spawn_scan_cmd(
                    TaskSlot::ExternalScan,
                    CoreCommand::ScanExternalVolume { root },
                    true,
                ) == SpawnOutcome::Spawned
            {
                s.gui.clean_banner_visible = false;
                s.gui.cleaner_item_outcomes.clear();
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
            let cmd = CoreCommand::ScanCleaners {
                profile: ScanProfile::Dev,
                filter: None,
                idle_days_override: Some(s.gui.dev_idle_days),
                include_recent_projects: s.gui.dev_include_recent,
                sweep_days: s.gui.dev_sweep_days.days(),
            };
            if s.try_spawn_scan_cmd(TaskSlot::DevScan, cmd, true) == SpawnOutcome::Spawned {
                s.gui.clean_banner_visible = false;
                s.gui.cleaner_item_outcomes.clear();
                s.gui.clear_dev_clean_report();
            }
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
                    let _ = spawn_large_old_scan(s, root, min_mb, min_age, 50, false);
                    s.gui.active_slot_count = s.tasks.active_count();
                }
            }
        }
        GuiAction::ScanDiskRoot => {
            if spawn_disk_section_tasks(s, true) {
                s.gui.status_message = "Scanning disk...".to_string();
            }
            s.gui.active_slot_count = s.tasks.active_count();
        }
        GuiAction::DrillIntoDiskPath(_) | GuiAction::NavigateDiskBreadcrumb(_) => {
            if let Some(scan_path) = s.gui.active_disk_node_needs_drill_scan() {
                if s.try_spawn_scan_cmd(
                    TaskSlot::DiskTree,
                    CoreCommand::ScanDisk {
                        root: scan_path.clone(),
                        max_depth: Some(3),
                    },
                    true,
                ) == SpawnOutcome::Spawned
                {
                    s.gui.disk_drill_scanning_path = Some(scan_path.clone());
                    s.gui.busy = true;
                    s.gui.status_message = format!("Scanning {}...", scan_path.display());
                }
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
                if s.try_spawn_scan_cmd(
                    TaskSlot::LargeFiles,
                    CoreCommand::FindLargeOld {
                        root: path,
                        filter: LargeOldFilter {
                            min_size_bytes: 0,
                            min_age_days: Some(min_age_days),
                            top: 100,
                            include_cloud_placeholders: false,
                        },
                    },
                    true,
                ) == SpawnOutcome::Spawned
                {
                    s.gui.large_files_scanned_min_age = Some(min_age_days);
                }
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
            let _ = spawn_large_old_scan(s, root, mb, min_age, LARGE_OLD_DEFAULT_TOP, true);
        }
        GuiAction::SetLargeAgeFilter(af) => {
            let root = effective_disk_root(&s.gui, &s.home_dir);
            let scanned_age_narrower = prev_large_scanned_min_age.is_some_and(|scanned| {
                af.min_age_days()
                    .is_none_or(|requested| requested < scanned)
            });
            if s.gui.large_files_scanned_root.as_deref() != Some(root.as_path())
                || s.gui.large_files.is_empty()
                || scanned_age_narrower
            {
                let min_mb = s.gui.large_min_size_mb;
                let _ = spawn_large_old_scan(
                    s,
                    root,
                    min_mb,
                    af.min_age_days(),
                    LARGE_OLD_DEFAULT_TOP,
                    true,
                );
            }
        }
        GuiAction::ToggleLargeIncludeCloudPlaceholders => {
            if s.gui.large_include_cloud_placeholders {
                let root = effective_disk_root(&s.gui, &s.home_dir);
                let min_mb = s.gui.large_min_size_mb;
                let min_age = s.gui.large_age_filter.min_age_days();
                let _ = spawn_large_old_scan(s, root, min_mb, min_age, LARGE_OLD_DEFAULT_TOP, true);
            }
        }
        GuiAction::ResetLargeFileFilters => {
            if prev_large_include_cloud || prev_large_scanned_min_age.is_some() {
                let root = effective_disk_root(&s.gui, &s.home_dir);
                let min_mb = s.gui.large_min_size_mb;
                let _ = spawn_large_old_scan(s, root, min_mb, None, LARGE_OLD_DEFAULT_TOP, true);
            }
        }
        GuiAction::PreviewLargeFile(path) => {
            spawn_preview_file_safe(&mut s.gui, path);
        }
        GuiAction::RequestCleanLargeFiles => {
            let lang = s.gui.active_lang();
            if s.gui.backend_read_only {
                let msg = tr(lang, "gui.cleaner.read_only_blocked").to_string();
                s.gui.status_message = msg.clone();
                s.gui
                    .push_toast(GuiToastLevel::Warn, tr(lang, "nav.section.disk"), msg, None);
            } else {
                let items = s.gui.selected_large_files_as_basket_items();
                if let Some(modal) =
                    build_clean_large_files_modal(&s.gui, items.clone(), s.gui.deletion_mode)
                {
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
                    let msg = tr(lang, "status.nothing_selected").to_string();
                    s.gui.status_message = msg.clone();
                    s.gui
                        .push_toast(GuiToastLevel::Warn, tr(lang, "nav.section.disk"), msg, None);
                }
            }
        }
        GuiAction::RequestCleanSingleLargeFile(path) => {
            let lang = s.gui.active_lang();
            if s.gui.backend_read_only {
                let msg = tr(lang, "gui.cleaner.read_only_blocked").to_string();
                s.gui.status_message = msg.clone();
                s.gui
                    .push_toast(GuiToastLevel::Warn, tr(lang, "nav.section.disk"), msg, None);
            } else if is_likely_protected_large_path(&path) {
                let msg = tr(lang, "gui.disk.protected_badge").to_string();
                s.gui.status_message = msg.clone();
                s.gui
                    .push_toast(GuiToastLevel::Warn, tr(lang, "nav.section.disk"), msg, None);
            } else if let Some(entry) = s.gui.large_files.iter().find(|e| e.path == path) {
                let item = GuiState::large_file_to_basket_item(entry);
                let items = vec![item];
                if let Some(modal) =
                    build_clean_large_files_modal(&s.gui, items.clone(), DeletionMode::Trash)
                {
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
                }
            }
        }
        GuiAction::ScanExactDuplicates => {
            let root = if s.gui.disk_root.as_os_str().is_empty() {
                s.home_dir.clone()
            } else {
                s.gui.disk_root.clone()
            };
            let _ = s.try_spawn_scan_cmd(
                TaskSlot::Dupes,
                CoreCommand::FindDuplicates {
                    root,
                    min_size_bytes: 1024,
                    include_empty_broken: false,
                },
                true,
            );
        }
        GuiAction::ScanHygiene => {
            let root = if s.gui.disk_root.as_os_str().is_empty() {
                s.home_dir.clone()
            } else {
                s.gui.disk_root.clone()
            };
            let _ = s.try_spawn_scan_cmd(
                TaskSlot::HygieneScan,
                CoreCommand::ScanHygiene { root },
                true,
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
            let _ = s.try_spawn_scan_cmd(
                TaskSlot::MediaDupes,
                CoreCommand::FindMediaDuplicates {
                    root,
                    max_hamming_distance: s.gui.media_max_distance,
                    include_video: s.gui.media_include_video,
                },
                true,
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
            let _ = s.try_spawn_scan_cmd(
                TaskSlot::BrokenFiles,
                CoreCommand::ScanBrokenFiles {
                    root,
                    check_bad_extensions: true,
                },
                true,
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
            let lang = s.gui.active_lang();
            let dry_run = s.gui.deletion_mode == DeletionMode::DryRun;
            if !dry_run && s.gui.backend_read_only {
                let msg = tr(lang, "gui.cleaner.read_only_blocked").to_string();
                s.gui.status_message = msg.clone();
                s.gui
                    .push_toast(GuiToastLevel::Warn, tr(lang, "nav.section.disk"), msg, None);
            } else if s.gui.selected_zero_loss_dedupe_groups().is_empty() {
                s.gui.status_message = "No duplicates selected".to_string();
            } else {
                s.gui.confirm_modal = build_zero_loss_dedupe_modal(&s.gui, action, dry_run);
            }
        }
        GuiAction::SaveDiskSnapshot { label } => {
            let root = effective_disk_root(&s.gui, &s.home_dir);
            s.spawn_command(
                TaskSlot::Mutation,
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
                s.spawn_command(
                    TaskSlot::Mutation,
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
            let scanned_bytes = s
                .gui
                .disk_tree
                .as_ref()
                .filter(|t| t.path == root)
                .map(|t| t.size_bytes)
                .unwrap_or(0);
            let cloud_apparent_bytes = s
                .gui
                .disk_tree_extras
                .as_ref()
                .map(|e| e.cloud_stats.placeholder_apparent_bytes)
                .unwrap_or(0);
            let _ = s.try_spawn_scan_cmd(
                TaskSlot::DiskMeta,
                CoreCommand::InspectVolumeSpaceBreakdown {
                    root,
                    scanned_bytes,
                    cloud_apparent_bytes,
                },
                true,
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
            let _ =
                s.try_spawn_scan_cmd(TaskSlot::CleanerScan, CoreCommand::ScanCloudStorage, true);
        }
        GuiAction::ScanCloudCleanItems => {
            let _ = s.try_spawn_scan(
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
                true,
            );
        }
        GuiAction::InspectBrowserDomainStorage => {
            let _ = s.try_spawn_scan_cmd(
                TaskSlot::CleanerScan,
                CoreCommand::InspectBrowserDomainStorage,
                true,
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
            let _ = s.try_spawn_scan_cmd(TaskSlot::Apps, CoreCommand::ListBrowserExtensions, true);
        }
        GuiAction::RefreshMonitorNow => {
            let (slot, cmds) = build_section_commands(&s.gui, &s.home_dir, GuiSection::Monitor);
            let _ = s.try_spawn_scan(slot, cmds, true);
        }
        GuiAction::SamplePredictiveSmart => {
            let _ = s.try_spawn_scan_cmd(
                TaskSlot::MonitorInit,
                CoreCommand::SamplePredictiveSmart,
                true,
            );
        }
        GuiAction::RefreshProcessBandwidth => {
            let _ = s.try_spawn_scan_cmd(
                TaskSlot::MonitorInit,
                CoreCommand::SampleProcessBandwidth {
                    enable_packet_probe: None,
                },
                true,
            );
        }
        GuiAction::RefreshDeepSensors => {
            let _ =
                s.try_spawn_scan_cmd(TaskSlot::MonitorInit, CoreCommand::SampleDeepSensors, true);
        }
        GuiAction::RefreshBootProfile => {
            let _ = s.try_spawn_scan_cmd(TaskSlot::MonitorInit, CoreCommand::ProfileBootTime, true);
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
            let _ = s.try_spawn_scan_cmd(
                TaskSlot::Radar,
                CoreCommand::GenerateJunkReport {
                    since_hours: win.since_hours(),
                },
                true,
            );
        }
        GuiAction::TakeJunkSnapshot => {
            let _ = s.try_spawn_scan(
                TaskSlot::Radar,
                vec![
                    CoreCommand::TakeJunkSnapshot,
                    CoreCommand::GenerateJunkReport {
                        since_hours: s.gui.radar_since_hours,
                    },
                ],
                true,
            );
        }
        GuiAction::InstallRadarTimer => {
            let interval = s.gui.config.radar_interval_minutes.max(5);
            s.spawn_command(
                TaskSlot::Radar,
                CoreCommand::InstallRadarTimer {
                    interval_minutes: interval,
                },
            );
        }
        GuiAction::UninstallRadarTimer => {
            s.spawn_command(TaskSlot::Radar, CoreCommand::UninstallRadarTimer);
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
            s.spawn_command(TaskSlot::Radar, cmd);
        }
        GuiAction::AcknowledgeSentinelEvent(id) => {
            s.spawn_command(
                TaskSlot::Mutation,
                CoreCommand::AcknowledgeSentinelEvent { id },
            );
        }
        GuiAction::BuildSentinelLeftoverItems(event_id) => {
            s.spawn_command(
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
            let _ = s.try_spawn_scan(slot, cmds, false);
        }
        GuiAction::RefreshAuditLogs => {
            s.spawn_command(TaskSlot::Radar, CoreCommand::ListAuditLogs { limit: 100 });
        }
        GuiAction::RequestUninstallApp => {
            if let Some(review) = &mut s.gui.uninstall_review {
                let app_identifier = review.app.identifier.clone();
                if s.try_spawn_scan_cmd(
                    TaskSlot::Apps,
                    CoreCommand::ScanAppLeftovers { app_identifier },
                    true,
                ) == SpawnOutcome::Spawned
                    && let Some(rev) = &mut s.gui.uninstall_review
                {
                    rev.scanning = true;
                    rev.scan_error = None;
                }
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
                let _ = s.try_spawn_scan_cmd(
                    TaskSlot::Apps,
                    CoreCommand::ScanAppFactoryReset { app: Box::new(app) },
                    true,
                );
            }
        }
        GuiAction::RequestCleanFactoryResetRemnants => {
            if let Some(modal) = build_clean_factory_reset_modal(&s.gui) {
                s.gui.confirm_modal = Some(modal);
            }
        }
        GuiAction::ScanForcedUninstall(target) => {
            let _ = s.try_spawn_scan_cmd(
                TaskSlot::Apps,
                CoreCommand::ScanForcedUninstall { target },
                true,
            );
        }
        GuiAction::RequestCleanForcedUninstallRemnants => {
            if let Some(modal) = build_clean_forced_uninstall_modal(&s.gui) {
                s.gui.confirm_modal = Some(modal);
            }
        }
        GuiAction::PlanUniversalUpgrade => {
            let _ = s.try_spawn_scan_cmd(
                TaskSlot::Apps,
                CoreCommand::PlanUniversalUpgrade {
                    policy_override: None,
                },
                true,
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
            s.spawn_command(
                TaskSlot::Apps,
                CoreCommand::ExportMachineBundle { out_path },
            );
        }
        GuiAction::DiffMachineBundles { baseline_path } => {
            s.spawn_command(
                TaskSlot::Apps,
                CoreCommand::DiffMachineBundles { baseline_path },
            );
        }
        GuiAction::SetStartupEnabled { id, enabled } => {
            if let Some(entry) = s.gui.startup_entries.iter().find(|e| e.id == id).cloned() {
                s.spawn_command(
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
                s.spawn_command(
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
            let _ = s.try_spawn_scan(slot, cmds, false);
        }
        GuiAction::SetHygieneSchedule {
            profile_name,
            enabled,
            interval_hours,
            stale_days,
        } => {
            s.spawn_command(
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
                s.spawn_command(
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
                s.spawn_command(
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
            s.spawn_command(
                TaskSlot::Hygiene,
                CoreCommand::InstallHygieneTimer {
                    profile_name,
                    interval_hours,
                },
            );
        }
        GuiAction::UninstallHygieneTimer(profile_name) => {
            s.spawn_command(
                TaskSlot::Hygiene,
                CoreCommand::UninstallHygieneTimer { profile_name },
            );
        }
        GuiAction::RefreshDoctor => {
            s.spawn_command(TaskSlot::Optimize, CoreCommand::DetectPlatform);
        }
        GuiAction::RefreshTouchIdStatus => {
            s.spawn_command(TaskSlot::Optimize, CoreCommand::GetTouchIdStatus);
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
            let _ = s.try_spawn_scan_cmd(
                TaskSlot::Optimize,
                CoreCommand::ScanUniversalApps {
                    root: s.gui.slim_root.clone(),
                },
                true,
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
                s.spawn_command(
                    TaskSlot::Privacy,
                    CoreCommand::ProbeVolumeSanitization {
                        path: s.home_dir.clone(),
                    },
                );
            }
        }
        GuiAction::ScanAiModels => {
            if s.try_spawn_scan_cmd(TaskSlot::DevAiModels, CoreCommand::ScanAiModels, true)
                == SpawnOutcome::Spawned
            {
                s.gui.clear_dev_clean_report();
            }
        }
        GuiAction::DedupeAiClusterReflink { keep, targets } => {
            if !targets.is_empty() {
                let dry_run = s.gui.dev_deletion_mode == DeletionMode::DryRun;
                if !dry_run && s.gui.backend_read_only {
                    let lang = s.gui.active_lang();
                    let msg = tr(lang, "gui.cleaner.read_only_blocked").to_string();
                    s.gui.status_message = msg.clone();
                    s.gui.push_toast(
                        GuiToastLevel::Warn,
                        tr(lang, "nav.section.dev_caches"),
                        msg,
                        None,
                    );
                } else {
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
            if s.try_spawn_scan_cmd(
                TaskSlot::DevAgentStorage,
                CoreCommand::ScanAgentStorage,
                true,
            ) == SpawnOutcome::Spawned
            {
                s.gui.clear_dev_clean_report();
            }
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
            if s.try_spawn_scan_cmd(
                TaskSlot::DevGitHygiene,
                CoreCommand::ScanGitHygiene { roots: Vec::new() },
                true,
            ) == SpawnOutcome::Spawned
            {
                s.gui.clear_dev_clean_report();
            }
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
            let _ = s.try_spawn_scan_cmd(TaskSlot::DevInfra, CoreCommand::ScanDevInfra, true);
        }
        GuiAction::AuditPersistence | GuiAction::TogglePersistenceHideVerifiedOs => {
            let _ = s.try_spawn_scan_cmd(
                TaskSlot::Persistence,
                CoreCommand::AuditPersistence {
                    hide_verified_os: s.gui.persistence_hide_verified_os,
                },
                true,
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
                let lang = s.gui.active_lang();
                s.gui.push_toast(
                    GuiToastLevel::Warn,
                    tr(lang, "toast.source.virustotal"),
                    tr(lang, "toast.vt_missing_key"),
                    None,
                );
            } else {
                s.spawn_command(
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
            s.spawn_command(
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
                        s.spawn_command(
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
            s.spawn_command(
                TaskSlot::Privacy,
                CoreCommand::ProbeVolumeSanitization {
                    path: s.home_dir.clone(),
                },
            );
        }
        GuiAction::ScanOsTraces => {
            let _ = s.try_spawn_scan_cmd(TaskSlot::Privacy, CoreCommand::ScanOsTraces, true);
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
            let _ = s.try_spawn_scan_cmd(
                TaskSlot::Privacy,
                CoreCommand::AuditSecretHygiene { max_files: 64 },
                true,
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
            let _ = s.try_spawn_scan_cmd(
                TaskSlot::Privacy,
                CoreCommand::AuditPrivacyPermissions,
                true,
            );
        }
        GuiAction::InspectFileMetadata(path) => {
            s.spawn_command(TaskSlot::Privacy, CoreCommand::InspectFileMetadata { path });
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
                let lang = s.gui.active_lang();
                let msg = tr(lang, "update.external_pkg_copied").to_string();
                s.gui.status_message = msg.clone();
                s.gui.push_toast(
                    GuiToastLevel::Info,
                    tr(lang, "nav.section.update"),
                    msg,
                    None,
                );
            }
        }
        GuiAction::CheckForUpdates => {
            if s.try_spawn_scan_cmd(TaskSlot::Update, build_manual_update_check_cmd(), true)
                == SpawnOutcome::Spawned
            {
                prepare_manual_update_check(&mut s.gui, false, false);
            }
        }
        GuiAction::RefreshPermissions => {
            s.spawn_command(TaskSlot::Startup, CoreCommand::GetTouchIdStatus);
            spawn_permissions_task(
                s,
                PermissionsTaskOp::Inspect {
                    probe_folders: true,
                },
            );
            s.gui.status_message = tr(
                s.gui.active_lang(),
                "gui.dispatch.checking_system_permissions",
            )
            .to_string();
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
            s.spawn_command(TaskSlot::Startup, CoreCommand::GetTouchIdStatus);
            spawn_permissions_task(s, PermissionsTaskOp::GrantAll);
        }
        GuiAction::StabilizeMacosSigning => {
            spawn_stabilize_macos_signing(s);
        }
        GuiAction::ApplyVerifiedUpdate => {
            open_update_confirm_if_available(&mut s.gui, false);
        }
        GuiAction::ApplyVerifiedUpdateFromPopup => {
            if s.gui.active_background_work_for_update().is_empty() {
                if !s.gui.update_applying
                    && s.gui
                        .update_check
                        .as_ref()
                        .is_some_and(|u| u.update_available)
                {
                    if s.gui.update_method == UpdateMethod::ExternalPackageManager {
                        s.gui.update_modal_pending = false;
                    } else {
                        s.gui.update_available_modal = None;
                        s.gui.update_modal_pending = false;
                        start_local_normal_self_update(s);
                    }
                }
            } else {
                open_update_confirm_if_available(&mut s.gui, false);
            }
        }
        GuiAction::ForceApplyUpdate => {
            if let Some(cmd) = handle_update_check_or_prompt(&mut s.gui, true, false) {
                if matches!(cmd, CoreCommand::CheckUpdate { .. }) {
                    let _ = s.try_spawn_scan_cmd(TaskSlot::Update, cmd, true);
                } else {
                    s.spawn_command(TaskSlot::Update, cmd);
                }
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
                if matches!(cmd, CoreCommand::CheckUpdate { .. }) {
                    let _ = s.try_spawn_scan_cmd(TaskSlot::Update, cmd, true);
                } else {
                    s.spawn_command(TaskSlot::Update, cmd);
                }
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
                        .filter(|e| e.level >= broomie_core::DiagnosticLevel::Warn)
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
            handle_request_empty_trash(&mut s.gui);
        }
        GuiAction::SetRecoverySubTab(
            RecoverySubTab::Snapshots | RecoverySubTab::DeepScan | RecoverySubTab::Imaging,
        ) => {
            s.maybe_auto_fetch_recovery_details();
        }
        GuiAction::RefreshRecoverySnapshots => {
            let _ = s.try_spawn_scan_cmd(TaskSlot::RecoveryMeta, CoreCommand::ListSnapshots, true);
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
                s.gui.status_message = "Failing-drive scan override disabled".to_string();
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
                        s.gui.widgets.sync_recovery_tree(&[]);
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
                submit_daemon_job_helper(
                    s,
                    format!("Recovery scan: {}", source_path.display()),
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
            s.gui.status_message = "Recovery scan cancelled".to_string();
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
                        s.gui.widgets.sync_recovery_tree(&[]);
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
        GuiAction::StepRecoveryHexSector(_) | GuiAction::SetRecoveryHexOffset(_) => {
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
            let _ = s.try_spawn_scan_cmd(
                TaskSlot::DiskMeta,
                CoreCommand::InspectPackageDiskOwnership {
                    root,
                    max_files: 5_000,
                },
                true,
            );
        }
        GuiAction::CompleteOnboarding | GuiAction::SkipOnboarding => {
            let cfg = s.gui.config.clone();
            s.spawn_command(TaskSlot::Mutation, CoreCommand::SaveConfig(cfg));
        }
        GuiAction::DropFiles(paths) => match handle_drop_files(&mut s.gui, &paths) {
            DropRouteOutcome::Apps(app_path) => {
                if s.gui.installed_apps.is_empty() {
                    let _ =
                        s.try_spawn_scan_cmd(TaskSlot::Apps, CoreCommand::ListInstalledApps, false);
                } else if s.gui.selected_app_id.is_none()
                    && app_path.exists()
                    && s.try_spawn_scan_cmd(
                        TaskSlot::Apps,
                        CoreCommand::ScanForcedUninstall { target: app_path },
                        true,
                    ) == SpawnOutcome::Spawned
                {
                    s.gui.widgets.inspector_pane.set_open(true);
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
                if s.try_spawn_scan_cmd(
                    TaskSlot::DiskTree,
                    CoreCommand::ScanDisk {
                        root: scan_path.clone(),
                        max_depth: Some(2),
                    },
                    true,
                ) == SpawnOutcome::Spawned
                {
                    s.gui.disk_drill_scanning_path = Some(scan_path);
                    s.gui.busy = true;
                }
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
                        unlocked_session_id: s.gui.recovery.active_unlocked_session_id.clone(),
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
        GuiAction::SelectMountedVolume(vol_root) => {
            if !s.gui.restore_disk_session_cache(&vol_root) {
                s.gui.disk_root = vol_root;
                s.gui.disk_breadcrumb.clear();
                s.gui.disk_rescan_needed = true;
                let _ = spawn_disk_section_tasks(s, true);
            }
        }
        GuiAction::ExportDiskSnapshotNcdu2 { root, out_path } => {
            let target_root = root.unwrap_or_else(|| effective_disk_root(&s.gui, &s.home_dir));
            if let Some(path) = out_path {
                s.spawn_command(
                    TaskSlot::Mutation,
                    CoreCommand::ExportDiskSnapshotNcdu2 {
                        root: target_root,
                        out_path: path,
                    },
                );
            } else {
                let mut opts = FileDialogOptions::default().filter("ncdu2 Zstd", &["ncdu2", "zst"]);
                opts.title = tr(s.gui.active_lang(), "snapshot.export_ncdu2").to_string();
                opts.directory = Some(s.home_dir.clone());
                opts.file_name = Some("broomie-disk-snapshot.ncdu2".to_string());
                tx.save_file(
                    opts,
                    move |app: &mut RuneAppState, res, inner_tx: &mut Tx| {
                        if let Ok(Some(path)) = res {
                            dispatch_live(
                                app,
                                inner_tx,
                                GuiAction::ExportDiskSnapshotNcdu2 {
                                    root: Some(target_root.clone()),
                                    out_path: Some(path),
                                },
                            );
                        }
                    },
                );
            }
        }
        GuiAction::InspectBtrfsCompsize(path) => {
            let target = path.unwrap_or_else(|| effective_disk_root(&s.gui, &s.home_dir));
            if s.try_spawn_scan_cmd(
                TaskSlot::DiskMeta,
                CoreCommand::InspectBtrfsCompsize { path: target },
                true,
            ) == SpawnOutcome::Spawned
            {
                s.gui.busy = true;
            }
        }
        GuiAction::SaveCustomDiskHook | GuiAction::DeleteCustomDiskHook(_) => {
            let cfg = s.gui.config.clone();
            s.spawn_command(TaskSlot::Mutation, CoreCommand::SaveConfig(cfg));
        }
        GuiAction::ApplyMediaLearningPreference(accept) if accept => {
            let cfg = s.gui.config.clone();
            s.spawn_command(TaskSlot::Mutation, CoreCommand::SaveConfig(cfg));
        }
        GuiAction::LoadVisibleMediaThumbnails => {
            if let Some(rep) = s.gui.media_duplicates.clone() {
                let (_, _, m_start, m_end) = s.gui.list_page_window(
                    GuiListKind::DiskMediaDupes,
                    rep.groups.len(),
                    crate::state::GUI_LIST_PAGE_SIZE,
                );
                let mut cmds = Vec::new();
                for grp in &rep.groups[m_start..m_end] {
                    for item in &grp.items {
                        if !s.gui.has_or_touch_media_thumbnail(&item.path)
                            && s.gui.media_thumbnails_requested.insert(item.path.clone())
                        {
                            cmds.push(CoreCommand::LoadMediaThumbnail {
                                path: item.path.clone(),
                                max_dim: 160,
                            });
                        }
                    }
                }
                if !cmds.is_empty() {
                    s.spawn_commands(TaskSlot::MediaThumbnails, cmds);
                }
            }
        }
        GuiAction::FlushIrreversibleCountdownNow => {
            if let Some(cd) = s.gui.pending_irreversible_countdown.take() {
                if let Some(prompt) = s.gui.build_elevation_prompt_for_confirm(&cd.action) {
                    dispatch_or_resolve_elevated_prompt(s, prompt);
                } else {
                    execute_confirmed_action_with_basket_flag(
                        s,
                        cd.action,
                        cd.allow_nested_project_markers,
                    );
                }
            }
        }
        GuiAction::TickIrreversibleCountdown => {
            if let Some((action, allow_nested)) = s.gui.tick_irreversible_countdown(now_ms_epoch())
            {
                if let Some(prompt) = s.gui.build_elevation_prompt_for_confirm(&action) {
                    dispatch_or_resolve_elevated_prompt(s, prompt);
                } else {
                    execute_confirmed_action_with_basket_flag(s, action, allow_nested);
                }
            }
        }
        GuiAction::OpenPrivacySettings => {
            #[cfg(target_os = "macos")]
            spawn_open_macos_system_settings(crate::state::MACOS_SETTINGS_FULL_DISK_ACCESS);
            #[cfg(not(target_os = "macos"))]
            dispatch_live(s, tx, GuiAction::Navigate(GuiSection::Settings));
        }
        GuiAction::RevealAppBundle => {
            if let Ok(exe) = std::env::current_exe() {
                spawn_reveal_in_file_manager(exe);
            }
        }
        GuiAction::SetAgentsSubView(sv) => match sv {
            AgentsSubView::UsageCost if s.gui.agent_usage.is_none() => {
                let _ = s.try_spawn_scan_cmd(
                    TaskSlot::Agents,
                    CoreCommand::ScanAgentUsage {
                        persist_offsets: false,
                    },
                    false,
                );
            }
            AgentsSubView::McpSecurity if s.gui.mcp_security.is_none() => {
                let _ = s.try_spawn_scan_cmd(
                    TaskSlot::Agents,
                    CoreCommand::AuditMcpSecurity {
                        probe_live_schemas: s.gui.mcp_probe_live,
                        project_roots: Vec::new(),
                    },
                    false,
                );
            }
            AgentsSubView::FlightRecorder
                if s.gui.flight_sessions.is_empty() || s.gui.mcp_firewall.is_none() =>
            {
                let _ = s.try_spawn_scan(
                    TaskSlot::Agents,
                    vec![
                        CoreCommand::ListAgentFlightSessions { limit: 30 },
                        CoreCommand::SampleMcpFirewall,
                    ],
                    false,
                );
            }
            _ => {}
        },
        GuiAction::SetRadarSubView(RadarSubView::CausalForensics)
            if s.gui.causal_forensics.is_none() =>
        {
            let _ = s.try_spawn_scan_cmd(
                TaskSlot::Radar,
                CoreCommand::BuildCausalForensicsGraph {
                    since_hours: s.gui.radar_since_hours,
                },
                false,
            );
        }
        GuiAction::ScanAgentUsage { persist_offsets } => {
            if s.try_spawn_scan_cmd(
                TaskSlot::Agents,
                CoreCommand::ScanAgentUsage { persist_offsets },
                true,
            ) == SpawnOutcome::Spawned
            {
                s.gui.busy = true;
            }
        }
        GuiAction::AuditMcpSecurity { probe_live_schemas } => {
            if s.try_spawn_scan_cmd(
                TaskSlot::Agents,
                CoreCommand::AuditMcpSecurity {
                    probe_live_schemas,
                    project_roots: Vec::new(),
                },
                true,
            ) == SpawnOutcome::Spawned
            {
                s.gui.busy = true;
            }
        }
        GuiAction::PinMcpBaseline { server_id, approve } => {
            s.spawn_command(
                TaskSlot::Mutation,
                CoreCommand::PinMcpBaseline { server_id, approve },
            );
        }
        GuiAction::MigrateMcpSecret {
            config_path,
            server_name,
            env_var,
            dry_run,
        } => {
            if dry_run {
                s.spawn_command(
                    TaskSlot::Mutation,
                    CoreCommand::MigrateMcpSecretToKeychain {
                        config_path,
                        server_name,
                        env_var,
                        dry_run: true,
                    },
                );
            } else {
                s.gui.confirm_modal = Some(build_migrate_mcp_secret_confirm_modal(
                    s.gui.active_lang(),
                    config_path,
                    server_name,
                    env_var,
                ));
            }
        }
        GuiAction::AuditSecretHygieneAdvanced => {
            if s.try_spawn_scan_cmd(
                TaskSlot::Privacy,
                CoreCommand::AuditSecretHygieneAdvanced {
                    max_files: 64,
                    cel_filter: s.gui.secret_cel_filter.clone(),
                    verify_live: s.gui.secret_verify_live,
                },
                true,
            ) == SpawnOutcome::Spawned
            {
                s.gui.busy = true;
            }
        }
        GuiAction::SampleMcpFirewall => {
            let _ = s.try_spawn_scan_cmd(TaskSlot::Agents, CoreCommand::SampleMcpFirewall, true);
        }
        GuiAction::RefreshAgentFlightSessions => {
            s.spawn_command(
                TaskSlot::Agents,
                CoreCommand::ListAgentFlightSessions { limit: 30 },
            );
        }
        GuiAction::CaptureAgentFlightCheckpoint(pid) => {
            s.gui.busy = true;
            s.spawn_command(
                TaskSlot::Mutation,
                CoreCommand::CaptureAgentFlightCheckpoint { pid },
            );
        }
        GuiAction::RequestRewindAgentFlightSession {
            session_id,
            harness_id,
            checkpoint_file_count,
        } => {
            let cwd_label = s
                .gui
                .flight_sessions
                .iter()
                .find(|sess| sess.session_id == session_id)
                .and_then(|sess| sess.cwd.as_deref())
                .map(|p| p.display().to_string())
                .unwrap_or_else(|| ".".to_string());
            s.gui.confirm_modal = Some(build_rewind_flight_confirm_modal(
                s.gui.active_lang(),
                session_id,
                &harness_id,
                &cwd_label,
                checkpoint_file_count,
                s.gui.flight_terminate_on_rewind,
            ));
        }
        GuiAction::DryRunRewindAgentFlightSession { session_id } => {
            s.gui.busy = true;
            s.spawn_command(
                TaskSlot::Mutation,
                CoreCommand::RewindAgentFlightSession {
                    session_id,
                    terminate_agent: false,
                    dry_run: true,
                },
            );
        }
        GuiAction::ToggleAgentFlightRecorderEnabled
        | GuiAction::ToggleMcpFirewallEnabled
        | GuiAction::ToggleHelperOptIn => {
            let cfg = s.gui.config.clone();
            s.spawn_command(TaskSlot::Mutation, CoreCommand::SaveConfig(cfg));
        }
        GuiAction::ProposeSignedCleanupPlan { profile, summary } => {
            s.gui.busy = true;
            s.spawn_command(
                TaskSlot::Plan,
                CoreCommand::ProposeSignedCleanupPlan {
                    profile,
                    deletion_mode: s.gui.deletion_mode,
                    summary,
                    persist: true,
                },
            );
        }
        GuiAction::VerifySignedCleanupProposal { uri_or_hash } => {
            let target = if uri_or_hash.trim().is_empty() {
                s.gui.proposal_uri_draft.trim().to_string()
            } else {
                uri_or_hash.trim().to_string()
            };
            if !target.is_empty() {
                s.gui.busy = true;
                s.spawn_command(
                    TaskSlot::Plan,
                    CoreCommand::VerifySignedCleanupProposal {
                        uri_or_hash: target,
                        raw_json: None,
                    },
                );
            }
        }
        GuiAction::RequestApplySignedProposal => {
            open_signed_proposal_confirm_or_feedback(&mut s.gui);
        }
        GuiAction::DryRunSignedProposal { proposal_hash } => {
            s.gui.busy = true;
            s.spawn_command(
                TaskSlot::Mutation,
                CoreCommand::ApplySignedCleanupProposal {
                    proposal_hash,
                    dry_run: true,
                },
            );
        }
        GuiAction::BuildCausalForensicsGraph { since_hours } => {
            if s.try_spawn_scan_cmd(
                TaskSlot::Radar,
                CoreCommand::BuildCausalForensicsGraph { since_hours },
                true,
            ) == SpawnOutcome::Spawned
            {
                s.gui.busy = true;
            }
        }
        GuiAction::RequestForensicsRemediate(action) => {
            s.gui.confirm_modal = Some(build_forensics_remediate_confirm_modal(
                s.gui.active_lang(),
                action,
            ));
        }
        GuiAction::RequestDeduplicateWorktreeReflinks { repo_root } => {
            let reclaimable = s
                .gui
                .disk_tree_extras
                .as_ref()
                .map(|e| e.reflink_reclaimable_bytes)
                .unwrap_or(0);
            s.gui.confirm_modal = Some(build_dedupe_worktree_reflinks_confirm_modal(
                s.gui.active_lang(),
                repo_root,
                reclaimable,
            ));
        }
        GuiAction::DryRunDeduplicateWorktreeReflinks { repo_root } => {
            s.gui.busy = true;
            s.spawn_command(
                TaskSlot::Mutation,
                CoreCommand::DeduplicateWorktreeReflinks {
                    repo_root,
                    dry_run: true,
                },
            );
        }
        GuiAction::RefreshHelperStatus => {
            s.spawn_command(TaskSlot::Startup, CoreCommand::GetHelperStatus);
        }
        GuiAction::RequestInstallHelperService => {
            s.gui.confirm_modal = Some(build_install_helper_confirm_modal(s.gui.active_lang()));
        }
        GuiAction::RequestUninstallHelperService => {
            s.gui.confirm_modal = Some(build_uninstall_helper_confirm_modal(s.gui.active_lang()));
        }
        GuiAction::DryRunInstallHelperService => {
            s.gui.busy = true;
            s.spawn_command(
                TaskSlot::Mutation,
                CoreCommand::InstallHelperService { dry_run: true },
            );
        }
        GuiAction::ToggleTrayPopover => {
            s.tray_overlays.ensure_prewarmed(&s.app_handle, &s.gui);
            if s.gui.tray_popover_open {
                s.tray_overlays.show_popover(&mut s.gui);
            } else {
                s.tray_overlays.hide_popover(&mut s.gui);
            }
        }
        GuiAction::ShowTrayPopover => {
            s.tray_overlays.ensure_prewarmed(&s.app_handle, &s.gui);
            s.tray_overlays.show_popover(&mut s.gui);
        }
        GuiAction::HideTrayPopover => {
            s.tray_overlays.hide_popover(&mut s.gui);
        }
        GuiAction::ToggleTrayPopoverEnabled | GuiAction::ToggleTrayFloatingWidget => {
            let cfg = s.gui.config.clone();
            s.spawn_command(TaskSlot::Mutation, CoreCommand::SaveConfig(cfg));
            s.tray_overlays.ensure_prewarmed(&s.app_handle, &s.gui);
            s.tray_overlays.sync_from_gui(&s.gui);
        }
        GuiAction::StartScreenCleanMode => {
            s.tray_overlays.ensure_prewarmed(&s.app_handle, &s.gui);
            s.tray_overlays.start_screen_clean(&mut s.gui);
        }
        GuiAction::StopScreenCleanMode { cancelled } => {
            s.tray_overlays.stop_screen_clean(&mut s.gui);
            let lang = s.gui.active_lang();
            let msg = tr(
                lang,
                if cancelled {
                    "screen_clean.cancelled"
                } else {
                    "screen_clean.completed"
                },
            )
            .to_string();
            s.gui.status_message = msg.clone();
            s.gui.push_toast(
                GuiToastLevel::Info,
                tr(lang, "screen_clean.title"),
                msg,
                None,
            );
        }
        GuiAction::KillProcessPid(_) => {}
        GuiAction::SafeRenicePid { pid, nice } => {
            let lang = s.gui.active_lang();
            if s.gui.backend_read_only {
                let msg = tr(lang, "gui.cleaner.read_only_blocked").to_string();
                s.gui.status_message = msg.clone();
                s.gui.push_toast(
                    GuiToastLevel::Warn,
                    tr(lang, "app_group.action_renice"),
                    msg,
                    None,
                );
            } else {
                match broomie_core::platform::lower_process_priority_unprivileged(pid, nice) {
                    Ok(applied_nice) => {
                        let msg = format!("PID {pid} -> nice {applied_nice}");
                        s.gui.status_message = msg.clone();
                        s.gui.push_toast(
                            GuiToastLevel::Success,
                            tr(lang, "app_group.action_renice"),
                            msg,
                            None,
                        );
                    }
                    Err(err) => {
                        let msg = format!("PID {pid}: {err}");
                        s.gui.status_message = msg.clone();
                        s.gui.push_toast(
                            GuiToastLevel::Warn,
                            tr(lang, "app_group.action_renice"),
                            msg,
                            None,
                        );
                    }
                }
            }
        }
        GuiAction::SetMonitorAppsView(v) => {
            s.gui.monitor_apps_view = v;
            if v {
                let inc = s.gui.monitor_show_bg_services;
                let _ = s.try_spawn_scan_cmd(
                    TaskSlot::MonitorProbe,
                    CoreCommand::SampleAggregatedApps {
                        include_background_services: inc,
                    },
                    false,
                );
            }
        }
        GuiAction::ToggleMonitorShowBgServices => {
            let inc = s.gui.monitor_show_bg_services;
            let _ = s.try_spawn_scan_cmd(
                TaskSlot::MonitorProbe,
                CoreCommand::SampleAggregatedApps {
                    include_background_services: inc,
                },
                true,
            );
        }
        GuiAction::RefreshAggregatedApps => {
            let inc = s.gui.monitor_show_bg_services;
            let _ = s.try_spawn_scan_cmd(
                TaskSlot::MonitorProbe,
                CoreCommand::SampleAggregatedApps {
                    include_background_services: inc,
                },
                true,
            );
        }
        GuiAction::InspectFileLocks(target_paths) => {
            s.spawn_command(
                TaskSlot::Startup,
                CoreCommand::InspectFileLocks { target_paths },
            );
        }
        GuiAction::ToggleTriggersModal(open) => {
            if open {
                s.spawn_command(TaskSlot::Startup, CoreCommand::ListTriggerRules);
            }
        }
        GuiAction::RefreshTriggerRules => {
            s.spawn_command(TaskSlot::Startup, CoreCommand::ListTriggerRules);
        }
        GuiAction::EvaluateTriggersNow => {
            s.spawn_command(TaskSlot::Startup, CoreCommand::EvaluateTriggersNow);
        }
        GuiAction::UpsertTriggerRule(rule) => {
            s.spawn_command(
                TaskSlot::Mutation,
                CoreCommand::UpsertTriggerRule { rule: *rule },
            );
        }
        GuiAction::DeleteTriggerRule(id) => {
            s.spawn_command(TaskSlot::Mutation, CoreCommand::DeleteTriggerRule { id });
        }
        GuiAction::SaveTriggerRuleDraft => {
            let now_ms = chrono::Utc::now().timestamp_millis();
            let threshold_value = s
                .gui
                .trigger_draft
                .threshold_str
                .trim()
                .parse::<f64>()
                .unwrap_or(90.0);
            let sustained_secs = s
                .gui
                .trigger_draft
                .sustained_secs_str
                .trim()
                .parse::<u64>()
                .unwrap_or(60);
            let cooldown_secs = s
                .gui
                .trigger_draft
                .cooldown_secs_str
                .trim()
                .parse::<u64>()
                .unwrap_or(300);
            let target = s.gui.trigger_draft.action_target.trim();
            let rule = broomie_core::storage::TriggerRuleRecord {
                id: format!("rule-{now_ms}"),
                name: if s.gui.trigger_draft.name.trim().is_empty() {
                    "Custom Rule".to_string()
                } else {
                    s.gui.trigger_draft.name.trim().to_string()
                },
                enabled: true,
                metric: s.gui.trigger_draft.metric.as_str().to_string(),
                comparator: s.gui.trigger_draft.comparator.as_str().to_string(),
                threshold_value,
                sustained_secs,
                action_kind: s.gui.trigger_draft.action_kind.as_str().to_string(),
                action_target: (!target.is_empty()).then(|| target.to_string()),
                cooldown_secs,
                last_triggered_ms: None,
                created_at_ms: now_ms,
                updated_at_ms: now_ms,
            };
            s.spawn_command(TaskSlot::Mutation, CoreCommand::UpsertTriggerRule { rule });
        }
        GuiAction::WakeApp(app_id) => {
            s.spawn_command(
                TaskSlot::Mutation,
                CoreCommand::WakeApp {
                    app_id,
                    dry_run: false,
                },
            );
        }
        GuiAction::RefreshAppSleepStates => {
            s.spawn_command(TaskSlot::Startup, CoreCommand::ListAppSleepStates);
        }
        GuiAction::ToggleProBalanceEnabled
        | GuiAction::SetProBalanceThreshold(_)
        | GuiAction::SetProBalanceSustainedSecs(_)
        | GuiAction::SetProBalanceTargetNice(_)
        | GuiAction::ToggleProBalanceFgPressure => {
            let cfg = s.gui.config.clone();
            s.spawn_command(TaskSlot::Mutation, CoreCommand::SaveConfig(cfg));
        }
        GuiAction::RunProBalancePass { dry_run } => {
            if !dry_run && s.gui.backend_read_only {
                let lang = s.gui.active_lang();
                let msg = tr(lang, "gui.cleaner.read_only_blocked").to_string();
                s.gui.status_message = msg.clone();
                s.gui
                    .push_toast(GuiToastLevel::Warn, tr(lang, "probalance.title"), msg, None);
            } else {
                s.gui.busy = true;
                s.spawn_command(
                    TaskSlot::Mutation,
                    CoreCommand::RunProBalancePass { dry_run },
                );
            }
        }
        GuiAction::SetNetworkTimeMachineWindow(_)
        | GuiAction::SetNetworkTimeMachineProcessFilter(_)
        | GuiAction::SetNetworkTimeMachineCountryFilter(_)
        | GuiAction::RefreshNetworkTimeMachine => {
            let proc_f = s.gui.net_tm_process_filter.trim();
            let country_f = s.gui.net_tm_country_filter.trim();
            let notify = matches!(
                action,
                GuiAction::SetNetworkTimeMachineWindow(_) | GuiAction::RefreshNetworkTimeMachine
            );
            let _ = s.try_spawn_scan_cmd(
                TaskSlot::MonitorProbe,
                CoreCommand::SampleNetworkTimeline {
                    since_hours: s.gui.net_tm_since_hours,
                    bucket_secs: 60,
                    process_filter: (!proc_f.is_empty()).then(|| proc_f.to_string()),
                    country_filter: (!country_f.is_empty()).then(|| country_f.to_string()),
                },
                notify,
            );
        }
        GuiAction::RefreshNetworkAnomalies => {
            let _ = s.try_spawn_scan_cmd(
                TaskSlot::MonitorProbe,
                CoreCommand::SampleNetworkAnomalies,
                true,
            );
        }
        GuiAction::ToggleNetworkSilentMode => {
            let cfg = s.gui.config.clone();
            s.spawn_command(TaskSlot::Mutation, CoreCommand::SaveConfig(cfg));
            let _ = s.try_spawn_scan_cmd(
                TaskSlot::MonitorProbe,
                CoreCommand::SampleNetworkAnomalies,
                false,
            );
        }
        GuiAction::ExportNetworkPcap {
            out_path,
            max_packets,
        } => {
            let dest = out_path.unwrap_or_else(|| {
                let ts = chrono::Utc::now().format("%Y%m%d-%H%M%S");
                s.backend
                    .paths()
                    .data_dir
                    .join("exports")
                    .join(format!("broomie-net-{ts}.pcap"))
            });
            s.spawn_command(
                TaskSlot::MonitorTick,
                CoreCommand::ExportNetworkPcap {
                    out_path: dest,
                    max_packets,
                },
            );
        }
        GuiAction::InspectNetworkPcap { path, limit } => {
            s.spawn_command(
                TaskSlot::MonitorTick,
                CoreCommand::InspectNetworkPcap { path, limit },
            );
        }
        GuiAction::ImportWinapp2Ini {
            source_label,
            ini_content,
            expected_sha256,
            dry_run,
        } => {
            s.gui.busy = true;
            s.spawn_command(
                TaskSlot::Mutation,
                CoreCommand::ImportWinapp2Ini {
                    source_label,
                    ini_content,
                    expected_sha256,
                    dry_run,
                },
            );
        }
        GuiAction::ExplainEntity {
            kind,
            identifier,
            detail,
            use_ai_fallback,
        } => {
            s.spawn_command(
                TaskSlot::Startup,
                CoreCommand::ExplainEntity {
                    kind,
                    identifier,
                    detail,
                    use_ai_fallback,
                },
            );
        }
        GuiAction::ToggleExplainerAiOptIn => {
            let cfg = s.gui.config.clone();
            s.spawn_command(TaskSlot::Mutation, CoreCommand::SaveConfig(cfg));
        }
        GuiAction::PickWindowTarget => {
            s.spawn_command(TaskSlot::Startup, CoreCommand::PickWindowTarget);
        }
        GuiAction::ScanFilenameSanitize => {
            let root = if s.gui.hygiene_scan_root.as_os_str().is_empty() {
                s.gui.disk_root.clone()
            } else {
                s.gui.hygiene_scan_root.clone()
            };
            if s.try_spawn_scan_cmd(
                TaskSlot::HygieneScan,
                CoreCommand::ScanFilenameSanitize { root },
                true,
            ) == SpawnOutcome::Spawned
            {
                s.gui.busy = true;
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
        GuiAction::ScanPupThreats => {
            let custom_roots = if s.gui.hygiene_scan_root.as_os_str().is_empty() {
                Vec::new()
            } else {
                vec![s.gui.hygiene_scan_root.clone()]
            };
            if s.try_spawn_scan_cmd(
                TaskSlot::CleanerScan,
                CoreCommand::ScanPupThreats { custom_roots },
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
        GuiAction::VerifyMachineBundle { baseline_path } => {
            s.gui.busy = true;
            s.spawn_command(
                TaskSlot::Startup,
                CoreCommand::VerifyMachineBundle { baseline_path },
            );
        }
        GuiAction::RefreshDatasetStatuses => {
            s.spawn_command(TaskSlot::Startup, CoreCommand::ListDatasetStatuses);
        }
        GuiAction::InstallSelectedDatasetPack => {
            let lp = s.gui.dataset_local_path_draft.trim();
            let u = s.gui.dataset_url_draft.trim();
            let sha = s.gui.dataset_sha256_draft.trim();
            s.gui.busy = true;
            s.spawn_command(
                TaskSlot::Mutation,
                CoreCommand::InstallDatasetPack {
                    kind: s.gui.dataset_selected_kind,
                    local_path: (!lp.is_empty()).then(|| PathBuf::from(lp)),
                    url: (!u.is_empty()).then(|| u.to_string()),
                    expected_sha256: (!sha.is_empty()).then(|| sha.to_string()),
                },
            );
        }
        other => {
            dispatch_live_v14(s, other);
        }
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

#[inline(never)]
fn dispatch_live_v14(s: &mut RuneAppState, action: GuiAction) {
    match action {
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
                                let msg = tr_fmt(
                                    lang,
                                    "forensics.macb_exported",
                                    &[("count", &count_s), ("path", &path_s)],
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
        GuiAction::RunEcmpTraceroute => {
            let target = s.gui.ecmp_target_host.trim().to_string();
            if !target.is_empty()
                && s.try_spawn_scan_cmd(
                    TaskSlot::MonitorProbe,
                    CoreCommand::RunEcmpTraceroute {
                        config: EcmpProbeConfig {
                            target,
                            flows: s.gui.ecmp_probe_count.clamp(1, 16),
                            ..EcmpProbeConfig::default()
                        },
                    },
                    true,
                ) == SpawnOutcome::Spawned
            {
                s.gui.busy = true;
            }
        }
        GuiAction::ApplyPrometheusBindSetting => {
            let cfg = s.gui.config.clone();
            s.spawn_command(TaskSlot::Mutation, CoreCommand::SaveConfig(cfg));
        }
        GuiAction::RenderPrometheusMetrics => {
            s.gui.busy = true;
            s.spawn_command(TaskSlot::MonitorProbe, CoreCommand::RenderPrometheusMetrics);
        }
        GuiAction::SetDdrescueThermalPauseCelsius(_) => {
            let cfg = s.gui.config.clone();
            s.spawn_command(TaskSlot::Mutation, CoreCommand::SaveConfig(cfg));
        }
        GuiAction::PlanRemoteUpgrade => {
            let hosts: Vec<String> = s
                .gui
                .remote_upgrade_hosts
                .split(',')
                .map(str::trim)
                .filter(|h| !h.is_empty())
                .map(str::to_string)
                .collect();
            if !hosts.is_empty()
                && s.try_spawn_scan_cmd(
                    TaskSlot::Plan,
                    CoreCommand::PlanRemoteUpgrade {
                        hosts,
                        pre_hook: None,
                        post_hook: None,
                    },
                    true,
                ) == SpawnOutcome::Spawned
            {
                s.gui.busy = true;
            }
        }
        GuiAction::ApplyRemoteUpgrade { dry_run: true } => {
            let hosts: Vec<String> = s
                .gui
                .remote_upgrade_hosts
                .split(',')
                .map(str::trim)
                .filter(|h| !h.is_empty())
                .map(str::to_string)
                .collect();
            if !hosts.is_empty() {
                s.gui.busy = true;
                s.spawn_command(
                    TaskSlot::Mutation,
                    CoreCommand::ApplyRemoteUpgrade {
                        hosts,
                        pre_hook: None,
                        post_hook: None,
                        confirmed: false,
                        dry_run: true,
                    },
                );
            }
        }
        _ => {}
    }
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

#[cfg(target_os = "macos")]
fn spawn_open_macos_system_settings(pane_uri: &str) {
    if !pane_uri.starts_with("x-apple.systempreferences:")
        || pane_uri
            .chars()
            .any(|c| c.is_control() || c.is_whitespace())
    {
        return;
    }
    let target = pane_uri.to_string();
    if let Err(err) = std::thread::Builder::new()
        .name("broomie-open-macos-settings".to_string())
        .spawn(move || {
            if let Err(err) = std::process::Command::new("open").arg(&target).status() {
                tracing::debug!(%err, "failed to launch macOS System Settings pane");
            }
        })
    {
        tracing::debug!(%err, "failed to spawn broomie-open-macos-settings thread");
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
    if let Some(key) = broomie_core::scan_dedup_key(&cmd) {
        let running_locally = s.tasks.has_active_dedup_key(key);
        let running_in_daemon = s.gui.background_jobs.iter().any(|j| {
            j.state == broomie_core::BackgroundJobState::Running
                && j.dedup_key.as_deref() == Some(key)
        });
        if running_locally || running_in_daemon {
            let lang = s.gui.active_lang();
            s.gui.status_message = tr_fmt(lang, "tasks.already_running", &[("label", &label)]);
            return;
        }
    }
    let Some(ctrl) = s.backend.daemon_control() else {
        let lang = s.gui.active_lang();
        s.gui.push_toast(
            GuiToastLevel::Warn,
            tr(lang, "jobs.title"),
            tr(lang, "jobs.daemon_offline"),
            None,
        );
        return;
    };
    let (cmd_module, cmd_feature) = cmd.feature_context();
    let submitted_at = chrono::Utc::now();
    let submitted_label = label.clone();
    let handle = s.app_handle.clone();
    s.rt_handle.spawn(async move {
        match ctrl.submit_background_job(label, cmd).await {
            Ok(info) => {
                let jobs = ctrl.list_background_jobs().await.unwrap_or_default();
                handle.update(move |app: &mut RuneAppState, tx: &mut Tx| {
                    let lang = app.gui.active_lang();
                    let already_known = app.gui.background_jobs.iter().any(|j| {
                        j.job_id == info.job_id
                            && j.state == broomie_core::BackgroundJobState::Running
                    });
                    let looks_preexisting = info.event_count > 0
                        || info.label != submitted_label
                        || (submitted_at - info.started_at) > chrono::TimeDelta::milliseconds(250);
                    app.gui.background_jobs = jobs;
                    if already_known || looks_preexisting {
                        app.gui.status_message =
                            tr_fmt(lang, "tasks.already_running", &[("label", &info.label)]);
                    } else {
                        app.gui.jobs_drawer_open = true;
                        app.gui.push_toast(
                            GuiToastLevel::Info,
                            tr(lang, "jobs.title"),
                            tr_fmt(lang, "toast.jobs.submitted", &[("label", &info.label)]),
                            None,
                        );
                    }
                    app.sync_tray_menu();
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
            s.spawn_command(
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
            s.spawn_command(
                TaskSlot::Mutation,
                CoreCommand::ApplyUniversalUpgrade { plan, dry_run },
            );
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
            s.gui.status_message = format!("Running cleanup for {label}...");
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
            s.spawn_command(
                TaskSlot::Mutation,
                CoreCommand::ImportWinapp2Ini {
                    source_label,
                    ini_content,
                    expected_sha256,
                    dry_run: false,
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
                    CoreCommand::SaveConfig(cfg),
                    CoreCommand::RunCustomDiskHook {
                        hook_id: registered.id,
                        command_template: registered.command_template,
                        target_path,
                    },
                ],
            );
        }
    }
}

fn open_signed_proposal_confirm_or_feedback(gui: &mut GuiState) {
    let lang = gui.active_lang();
    if gui.backend_read_only {
        let msg = tr(lang, "proposal.readonly_mcp_hint").to_string();
        gui.status_message = msg.clone();
        gui.push_toast(GuiToastLevel::Warn, tr(lang, "proposal.title"), msg, None);
        return;
    }
    let Some(insp) = gui.verified_proposal.as_ref() else {
        gui.status_message = tr(lang, "proposal.empty").to_string();
        return;
    };
    if insp.expired || matches!(insp.status, ProposalVerifyStatus::Expired) {
        let msg = tr(lang, "proposal.expired_warning").to_string();
        gui.status_message = msg.clone();
        gui.push_toast(GuiToastLevel::Error, tr(lang, "proposal.title"), msg, None);
        return;
    }
    if matches!(insp.status, ProposalVerifyStatus::UnsignedNoDeviceKey) {
        let msg = tr(lang, "proposal.mac_unverified_readonly").to_string();
        gui.status_message = msg.clone();
        gui.push_toast(GuiToastLevel::Warn, tr(lang, "proposal.title"), msg, None);
        return;
    }
    if matches!(
        insp.status,
        ProposalVerifyStatus::SignatureMismatch | ProposalVerifyStatus::HashMismatch
    ) {
        let msg = tr(lang, "proposal.tampered_warning").to_string();
        gui.status_message = msg.clone();
        gui.push_toast(GuiToastLevel::Error, tr(lang, "proposal.title"), msg, None);
        return;
    }
    if !insp.can_apply
        || insp.status != ProposalVerifyStatus::Verified
        || insp.hard_blocked_count > 0
    {
        let msg = tr(lang, "proposal.tampered_warning").to_string();
        gui.status_message = msg.clone();
        gui.push_toast(GuiToastLevel::Warn, tr(lang, "proposal.title"), msg, None);
        return;
    }
    gui.confirm_modal = Some(build_apply_signed_proposal_confirm_modal(
        lang,
        insp.proposal.proposal_hash.clone(),
        &insp.proposal.uri,
        insp.proposal.summary.clone(),
        insp.proposal.plan.items.len(),
        insp.proposal.plan.total_bytes,
        insp.proposal.deletion_mode,
    ));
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
        ElevationTarget::CleanBatch {
            items,
            mode,
            allow_permanent_for_elevated,
            ..
        } => {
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
                allow_permanent_for_elevated,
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
        gui.section = GuiSection::Settings;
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
    let (planned_asset, _, _) = gui.planned_update_asset_display(&upd);
    gui.confirm_modal = Some(build_apply_update_confirm_modal_with_asset(
        gui.active_lang(),
        &upd,
        gui.update_method,
        planned_asset.as_deref(),
        &bg_items,
        force,
    ));
    true
}

fn start_headless_normal_self_update_from_popup(gui: &mut GuiState) {
    if gui.update_applying
        || !gui
            .update_check
            .as_ref()
            .is_some_and(|u| u.update_available)
    {
        return;
    }
    if gui.update_method == UpdateMethod::ExternalPackageManager {
        gui.update_modal_pending = false;
        return;
    }
    gui.update_available_modal = None;
    gui.update_modal_pending = false;
    let lang = gui.active_lang();
    gui.update_applying = true;
    gui.update_progress = Some(UpdateProgress::stage(
        UpdateStage::Checking,
        tr(lang, "update.stage.checking"),
    ));
    gui.status_message = tr(lang, "update.applying").to_string();
}

fn start_local_normal_self_update(s: &mut RuneAppState) {
    let lang = s.gui.active_lang();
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
        tr(lang, "update.stage.checking"),
    ));
    s.gui.status_message = tr(lang, "update.applying").to_string();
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
                let sys = broomie_core::platform::SysProcessBackend::new();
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
            tr(lang, "nav.section.update"),
            tr(lang, "update.restart_unavailable"),
            None,
        );
        schedule_toast_prune(&s.gui, tx);
        return;
    };
    if let Err(err) = broomie_core::spawn_relaunch_after_exit(&applied) {
        s.gui.push_toast(
            GuiToastLevel::Error,
            tr(lang, "nav.section.update"),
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
    } else if let Ok(ep) = resolve_daemon_endpoint(&s.backend.paths()) {
        let handle = s.app_handle.clone();
        s.rt_handle.spawn(async move {
            let sys = broomie_core::platform::SysProcessBackend::new();
            match tokio::time::timeout(
                Duration::from_secs(3),
                broomie_core::force_stop_running_daemon(&ep, Some(&sys), Some(&sys)),
            )
            .await
            {
                Ok(Ok(_)) => {}
                Ok(Err(err)) => {
                    tracing::debug!(%err, "detached daemon probe/stop before relaunch failed")
                }
                Err(_) => tracing::debug!("detached daemon probe/stop before relaunch timed out"),
            }
            handle.update(|_app: &mut RuneAppState, tx: &mut Tx| tx.quit());
        });
    } else {
        tx.quit();
    }
}

fn spawn_stabilize_macos_signing(s: &mut RuneAppState) {
    if s.gui.permissions_busy || !matches!(s.gui.profile.os, OsKind::MacOs { .. }) {
        return;
    }
    let lang = s.gui.active_lang();
    let target = match &s.gui.update_install_target {
        broomie_core::UpdateInstallTarget::MacAppBundle { bundle, .. } => bundle.clone(),
        _ => match std::env::current_exe() {
            Ok(p) => p,
            Err(err) => {
                s.gui.status_message = err.to_string();
                return;
            }
        },
    };
    s.gui.permissions_busy = true;
    s.gui.status_message = tr(lang, "permissions.signing_stabilizing").to_string();
    let profile = s.gui.profile.clone();
    let paths = s.backend.paths();
    let backend = s.backend.clone();
    let prev_probed = s.gui.permissions_snapshot.folders_probed;
    let handle = s.app_handle.clone();
    s.rt_handle.spawn(async move {
        let res = tokio::task::spawn_blocking(move || {
            let report = broomie_core::stabilize_installed_target(&target, false, false)?;
            let has_passwordless = backend.has_passwordless_elevation();
            let snap = inspect_system_permissions_with_lang(
                &SystemPermissionProbe,
                &profile,
                &paths,
                has_passwordless,
                prev_probed,
                Some(tr(lang, "permissions.signing_stabilized_ok").to_string()),
                lang,
            );
            Ok::<_, broomie_core::BroomieError>((report, has_passwordless, snap))
        })
        .await;

        handle.update(move |app: &mut RuneAppState, tx: &mut Tx| {
            app.gui.permissions_busy = false;
            match res {
                Ok(Ok((_report, has_passwordless, snap))) => {
                    app.gui.passwordless_elevation_active = has_passwordless;
                    app.gui.permissions_snapshot = snap;
                    let msg = tr(lang, "permissions.signing_stabilized_ok").to_string();
                    app.gui.status_message = msg.clone();
                    app.gui.push_toast(
                        GuiToastLevel::Success,
                        tr(lang, "permissions.signing_title"),
                        msg,
                        None,
                    );
                }
                Ok(Err(err)) => {
                    let msg = err.to_string();
                    app.gui.status_message = msg.clone();
                    app.gui.push_toast(
                        GuiToastLevel::Error,
                        tr(lang, "permissions.signing_title"),
                        msg,
                        None,
                    );
                }
                Err(err) => {
                    app.gui.status_message = format!("Signing stabilization task failed: {err}");
                }
            }
            schedule_toast_prune(&app.gui, tx);
        });
    });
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
                PermissionsTaskOp::Inspect { probe_folders } => {
                    inspect_system_permissions_with_lang(
                        &SystemPermissionProbe,
                        &profile,
                        &paths,
                        has_passwordless,
                        probe_folders || prev_probed,
                        prev_note,
                        lang,
                    )
                }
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
                            tr(lang, "gui.state.permissions"),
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

fn find_agent_node_name(nodes: &[broomie_core::monitor::AgentNode], pid: u32) -> Option<String> {
    for node in nodes {
        if node.pid == pid {
            return Some(node.name.clone());
        }
        if let Some(found) = find_agent_node_name(&node.children, pid) {
            return Some(found);
        }
    }
    None
}

fn resolve_process_display_name(gui: &GuiState, pid: u32) -> Option<String> {
    if let Some(res) = &gui.resources
        && let Some(proc_entry) = res.top_processes.iter().find(|p| p.pid == pid)
    {
        return Some(proc_entry.name.clone());
    }
    if let Some(app) = gui.aggregated_apps.iter().find(|g| g.pids.contains(&pid)) {
        return Some(app.display_name.clone());
    }
    if let Some(bw) = &gui.process_bandwidth
        && let Some(entry) = bw.processes.iter().find(|p| p.pid == pid)
    {
        return Some(entry.process_name.clone());
    }
    if let Some(tree) = &gui.agents
        && let Some(name) = find_agent_node_name(&tree.roots, pid)
    {
        return Some(name);
    }
    None
}
