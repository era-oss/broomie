use std::path::PathBuf;

use broomie_core::analyzer::{DedupeAction, UpgradePlan};
use broomie_core::cleaners::{CleanItem, CleanMethod, CleanerCategory, RiskLevel};
use broomie_core::platform::{ElevationCredential, PrivilegeLevel};
use broomie_core::{
    CoreCommand, DeletionMode, Language, OptimizationAction, ScanProfile, verify_cleanup_plan,
};
use broomie_i18n::{tr, tr_fmt, tr_plural_fmt};

use crate::app::tasks::{SpawnOutcome, TaskSlot};
use crate::app::tray_poll::RuneAppState;
use crate::state::{
    DevCachesSubView, GuiAction, GuiConfirmAction, GuiConfirmModal, GuiOptimizeConfirmOutcome,
    GuiSection, GuiState, GuiToastLevel, build_empty_trash_confirm_modal,
    build_touchid_confirm_modal, format_bytes_localized, format_deletion_mode_localized,
};

use super::*;

pub(in crate::app) fn build_clean_git_worktrees_modal(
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
        message: tr_plural_fmt(
            lang,
            "gui_p.git_worktrees_remove",
            items.len(),
            &[("bytes", &format_bytes_localized(lang, total_bytes))],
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

pub(in crate::app) fn build_optimize_git_repos_modal(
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
        message: tr_plural_fmt(
            lang,
            if dry_run {
                "gui_p.git_repos_preview"
            } else {
                "gui_p.git_repos_optimize"
            },
            targets.len(),
            &[("bytes", &format_bytes_localized(lang, estimated_git_bytes))],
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

pub(in crate::app) fn build_delete_install_trace_modal(
    lang: broomie_core::Language,
    id: String,
    app_name: &str,
) -> GuiConfirmModal {
    GuiConfirmModal {
        title: tr(lang, "install_trace.saved_traces").to_string(),
        message: tr_fmt(
            lang,
            "gui_m.dispatch.delete_install_trace",
            &[("app", app_name), ("id", &id)],
        ),
        is_danger: true,
        requires_checkbox: false,
        danger_acknowledged: false,
        item_count: 1,
        total_bytes: 0,
        mode: None,
        action: GuiConfirmAction::DeleteInstallTrace { id },
    }
}

pub(in crate::app) fn build_clean_install_trace_modal(
    gui: &GuiState,
    trace_id: &str,
) -> Option<GuiConfirmModal> {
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
            notes: Some(tr_fmt(
                gui.active_lang(),
                "gui_m.dispatch.captured_install_trace",
                &[("app", &trace.app_name)],
            )),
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

pub(in crate::app) fn build_install_community_rule_modal(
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

pub(in crate::app) fn build_clean_factory_reset_modal(gui: &GuiState) -> Option<GuiConfirmModal> {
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

pub(in crate::app) fn build_clean_forced_uninstall_modal(
    gui: &GuiState,
) -> Option<GuiConfirmModal> {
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

pub(in crate::app) fn build_scrub_metadata_modal(
    lang: Language,
    paths: Vec<PathBuf>,
) -> GuiConfirmModal {
    GuiConfirmModal {
        title: tr(lang, "privacy.scrub_metadata").to_string(),
        message: tr_plural_fmt(lang, "gui_p.scrub_metadata_prompt", paths.len(), &[]),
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

pub(in crate::app) fn build_fix_ssh_perms_modal(lang: Language, path: PathBuf) -> GuiConfirmModal {
    GuiConfirmModal {
        title: tr(lang, "privacy.fix_ssh_perms").to_string(),
        message: tr_fmt(
            lang,
            "gui_m.dispatch.fix_ssh_prompt",
            &[("path", &path.display().to_string())],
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

pub(in crate::app) fn build_apply_universal_upgrade_modal(
    lang: Language,
    plan: &UpgradePlan,
) -> Option<GuiConfirmModal> {
    if plan.ready_count == 0 {
        return None;
    }
    let upgrades_phrase = tr_plural_fmt(lang, "gui_p.upgrade_pkg", plan.ready_count, &[]);
    let managers_phrase = tr_plural_fmt(
        lang,
        "gui_p.upgrade_managers",
        plan.checked_managers.len(),
        &[],
    );
    let snapshot_note = if plan.policy.pre_upgrade_snapshot {
        tr(lang, "gui_m.dispatch.upgrade_pre_snapshot_note")
    } else {
        ""
    };
    Some(GuiConfirmModal {
        title: tr(lang, "upgrade.apply_ready").to_string(),
        message: tr_fmt(
            lang,
            "gui_m.dispatch.upgrade_execute_confirm",
            &[
                ("upgrades", &upgrades_phrase),
                ("managers", &managers_phrase),
                ("snapshot", snapshot_note),
            ],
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

pub(in crate::app) fn ensure_builtin_hygiene_profiles(
    profiles: &mut Vec<broomie_core::config::HygieneProfile>,
) {
    for builtin in broomie_core::config::default_hygiene_profiles() {
        if !profiles.iter().any(|p| p.name == builtin.name) {
            profiles.push(builtin);
        }
    }
}

pub(in crate::app) fn apply_hygiene_schedule_fields(
    profiles: &mut Vec<broomie_core::config::HygieneProfile>,
    profile_name: &str,
    enabled: bool,
    interval_hours: u64,
    stale_days: Option<u64>,
    run_hour: Option<u8>,
    run_weekday: Option<u8>,
) {
    ensure_builtin_hygiene_profiles(profiles);
    if let Some(p) = profiles.iter_mut().find(|p| p.name == profile_name) {
        p.enabled = enabled;
        p.interval_hours = interval_hours.max(1);
        p.stale_days = stale_days.map(|d| d.max(1));
        p.run_hour = run_hour.map(|h| h % 24);
        p.run_weekday = run_weekday.map(|d| d.clamp(1, 7));
    }
}

pub(in crate::app) fn handle_request_elevate_item(gui: &mut GuiState, item_id: &str) {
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

pub(in crate::app) fn next_dev_cache_sweep_toggle_action(gui: &GuiState) -> GuiAction {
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
        run_hour: prof.run_hour,
        run_weekday: prof.run_weekday,
    }
}

pub(crate) fn handle_request_clean_media_duplicates(gui: &mut GuiState) {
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
        let count = items.len();
        gui.status_message = match mode {
            DeletionMode::DryRun => {
                tr_plural_fmt(lang, "gui_p.media_clean_dry_run_ready", count, &[])
            }
            DeletionMode::Trash => tr_plural_fmt(lang, "gui_p.media_clean_trash_ready", count, &[]),
            DeletionMode::Permanent | DeletionMode::Shred => tr_plural_fmt(
                lang,
                "gui_p.media_clean_danger_ready",
                count,
                &[("mode", format_deletion_mode_localized(lang, mode))],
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

pub(in crate::app) fn handle_request_clean_section(gui: &mut GuiState, section: GuiSection) {
    let mode = if section == GuiSection::DevCaches {
        gui.active_dev_deletion_mode()
    } else {
        gui.deletion_mode
    };
    handle_request_clean_section_with_mode(gui, section, mode);
}

pub(in crate::app) fn handle_request_empty_trash(gui: &mut GuiState) {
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
    let needs_preflight = !gui.recovery.loaded_once || gui.recovery_trash_reload_needed;
    let (item_count, total_bytes) = gui.os_trash_totals();
    if !needs_preflight
        && item_count == 0
        && gui.post_clean_trash_pending_bytes == 0
        && gui.recovery.trash_permission_notices.is_empty()
    {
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
    let effective_mode =
        if gui.is_trash_capable_view() && gui.active_deletion_mode() == DeletionMode::DryRun {
            DeletionMode::DryRun
        } else {
            DeletionMode::Permanent
        };
    if needs_preflight {
        gui.recovery_trash_scanning = true;
    }
    let mut modal = build_empty_trash_confirm_modal(
        lang,
        item_count,
        total_bytes,
        gui.post_clean_trash_pending_bytes,
        effective_mode,
        needs_preflight,
    );
    if !needs_preflight && !gui.recovery.trash_permission_notices.is_empty() {
        modal.message.push_str("\n\n");
        modal.message.push_str(
            &gui.recovery
                .trash_permission_notices
                .iter()
                .map(|n| n.hint.as_str())
                .collect::<Vec<_>>()
                .join("\n"),
        );
    }
    gui.confirm_modal = Some(modal);
}

pub(in crate::app) fn request_empty_trash_live(s: &mut RuneAppState) {
    handle_request_empty_trash(&mut s.gui);
    if s.gui.recovery_trash_scanning && !s.tasks.slots.contains_key(&TaskSlot::RecoveryMeta) {
        let _ = s.try_spawn_scan_cmd(
            TaskSlot::RecoveryMeta,
            CoreCommand::ScanTrashAndAuditUndo,
            true,
        );
    }
}

pub(in crate::app) fn next_dry_run_toggle_mode(gui: &GuiState) -> DeletionMode {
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

pub(in crate::app) fn handle_request_clean_section_with_mode(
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

pub(in crate::app) fn open_clean_items_modal_or_feedback(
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

pub(in crate::app) fn clean_item_from_orphan(
    lang: Language,
    o: &broomie_core::analyzer::OrphanedAppEntry,
) -> CleanItem {
    broomie_core::cleaners::CleanItem {
        id: format!("orphan:{}", o.id),
        cleaner_id: "uninstaller.orphan".to_string(),
        label: tr_fmt(
            lang,
            "gui_m.dispatch.orphan_item_label",
            &[
                ("app", &o.app_guess),
                ("path", &o.path.display().to_string()),
            ],
        ),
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

pub(in crate::app) fn selected_orphan_clean_items(gui: &GuiState) -> Vec<CleanItem> {
    let lang = gui.active_lang();
    gui.orphaned_app_data
        .iter()
        .filter(|o| gui.selected_orphan_ids.contains(&o.id))
        .map(|o| clean_item_from_orphan(lang, o))
        .collect()
}

pub(crate) fn handle_request_clean_orphans(gui: &mut GuiState) {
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

pub(in crate::app) fn handle_request_clean_single_orphan(gui: &mut GuiState, orphan_id: &str) {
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
    let items = vec![clean_item_from_orphan(lang, entry)];
    let mode = DeletionMode::Trash;
    gui.confirm_modal = Some(confirm_modal_for_clean(
        gui,
        items.clone(),
        mode,
        GuiConfirmAction::CleanOrphans { items, mode },
    ));
}

pub(super) fn try_dispatch_headless(gui: &mut GuiState, action: GuiAction) -> DispatchOutcome {
    match action {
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
        GuiAction::RequestCleanOrphans => {
            handle_request_clean_orphans(gui);
        }
        GuiAction::RequestCleanSingleOrphan(id) => {
            handle_request_clean_single_orphan(gui, &id);
        }
        GuiAction::ConfirmPendingOptimization => match gui.confirm_pending_optimization() {
            GuiOptimizeConfirmOutcome::NonePending => {
                gui.status_message =
                    tr(gui.active_lang(), "gui_m.dispatch.no_pending_opt").to_string();
            }
            GuiOptimizeConfirmOutcome::NeedsElevation => {
                gui.status_message =
                    tr(gui.active_lang(), "gui_m.dispatch.admin_elevation_required").to_string();
            }
            GuiOptimizeConfirmOutcome::Ready(rec) => {
                gui.status_message = tr_fmt(
                    gui.active_lang(),
                    "gui_m.dispatch.applying_opt",
                    &[("title", &rec.title)],
                );
            }
        },
        GuiAction::SmartCareScan => {
            gui.smart_care_auto_prompt_after_scan = false;
            gui.smart_care_scanning = true;
            gui.busy = true;
            gui.status_message =
                tr(gui.active_lang(), "gui_m.dispatch.running_smart_care").to_string();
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
        GuiAction::PlanUniversalUpgrade => {
            gui.status_message = tr(gui.active_lang(), "upgrade.preview_plan").to_string();
        }
        GuiAction::RequestApplyUniversalUpgrade { dry_run } => {
            if let Some(plan) = gui.filtered_universal_upgrade_plan() {
                if dry_run {
                    gui.status_message = tr_plural_fmt(
                        gui.active_lang(),
                        "gui_p.upgrade_dry_run_status",
                        plan.ready_count,
                        &[],
                    );
                } else if let Some(modal) =
                    build_apply_universal_upgrade_modal(gui.active_lang(), &plan)
                {
                    gui.confirm_modal = Some(modal);
                } else {
                    gui.status_message =
                        tr(gui.active_lang(), "gui_m.dispatch.no_ready_upgrades").to_string();
                }
            }
        }
        GuiAction::ExportMachineBundle { .. } => {
            gui.status_message = tr(gui.active_lang(), "upgrade.bundle_export").to_string();
        }
        GuiAction::DiffMachineBundles { .. } => {
            gui.status_message = tr(gui.active_lang(), "upgrade.bundle_diff").to_string();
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
        GuiAction::RequestCleanAiOrphans => {
            let items = gui.ai_model_orphan_clean_items();
            let mode = gui.effective_dev_cache_deletion_mode();
            if items.is_empty() {
                gui.status_message =
                    tr(gui.active_lang(), "gui_m.dispatch.no_ai_orphans").to_string();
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
            let mode = gui.effective_dev_cache_deletion_mode();
            if items.is_empty() {
                gui.status_message =
                    tr(gui.active_lang(), "gui_m.dispatch.no_agent_storage").to_string();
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
                gui.status_message =
                    tr(gui.active_lang(), "gui_m.dispatch.no_os_traces").to_string();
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
                gui.status_message = tr_fmt(
                    gui.active_lang(),
                    "gui_m.dispatch.ssh_dry_run",
                    &[("path", &path.display().to_string())],
                );
            } else {
                gui.confirm_modal = Some(build_fix_ssh_perms_modal(gui.active_lang(), path));
            }
        }
        GuiAction::RequestScrubFileMetadata { paths, dry_run } => {
            if paths.is_empty() {
                gui.status_message =
                    tr(gui.active_lang(), "gui_m.dispatch.no_metadata_files").to_string();
            } else if dry_run {
                gui.status_message = tr_plural_fmt(
                    gui.active_lang(),
                    "gui_p.scrub_metadata_dry_run",
                    paths.len(),
                    &[],
                );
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
            gui.status_message =
                tr(gui.active_lang(), "gui_m.dispatch.scanning_ai_models").to_string();
        }
        GuiAction::DedupeAiClusterReflink { .. } => {
            gui.status_message = tr(gui.active_lang(), "ai_models.dedupe_reflink").to_string();
        }
        GuiAction::ScanAgentStorage => {
            gui.status_message =
                tr(gui.active_lang(), "gui_m.dispatch.scanning_agent_storage").to_string();
        }
        GuiAction::ScanGitHygiene => {
            gui.status_message =
                tr(gui.active_lang(), "gui_m.dispatch.scanning_git_hygiene").to_string();
        }
        GuiAction::ScanDevInfra => {
            gui.status_message =
                tr(gui.active_lang(), "gui_m.dispatch.scanning_dev_infra").to_string();
        }
        GuiAction::AuditPersistence | GuiAction::TogglePersistenceHideVerifiedOs => {
            gui.status_message =
                tr(gui.active_lang(), "gui_m.dispatch.auditing_persistence").to_string();
        }
        GuiAction::LookupVirusTotalHash(_) => {
            gui.status_message = tr(gui.active_lang(), "persistence.vt_lookup").to_string();
        }
        GuiAction::ScanOsTraces => {
            gui.status_message =
                tr(gui.active_lang(), "gui_m.dispatch.scanning_os_traces").to_string();
        }
        GuiAction::AuditSecretHygiene => {
            gui.status_message =
                tr(gui.active_lang(), "gui_m.dispatch.auditing_secrets").to_string();
        }
        GuiAction::AuditPrivacyPermissions => {
            gui.status_message =
                tr(gui.active_lang(), "gui_m.dispatch.auditing_privacy_perms").to_string();
        }
        GuiAction::ProbeVolumeSanitization => {
            gui.status_message =
                tr(gui.active_lang(), "gui_m.dispatch.probing_sanitization").to_string();
        }
        GuiAction::InspectFileMetadata(path) => {
            gui.status_message = tr_fmt(
                gui.active_lang(),
                "gui_m.dispatch.inspecting_metadata",
                &[("path", &path.display().to_string())],
            );
        }
        GuiAction::CaptureInstallBaseline { label } => {
            gui.status_message = tr_fmt(
                gui.active_lang(),
                "gui_m.dispatch.capturing_baseline",
                &[("label", &label)],
            );
        }
        GuiAction::DiffInstallTrace { app_name } => {
            gui.status_message = tr_fmt(
                gui.active_lang(),
                "gui_m.dispatch.diffing_install_trace",
                &[("app", &app_name)],
            );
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
                gui.status_message =
                    tr(gui.active_lang(), "gui_m.dispatch.no_trace_added_files").to_string();
            }
        }
        GuiAction::EvaluateSmartCareContext => {
            gui.status_message =
                tr(gui.active_lang(), "gui_m.dispatch.evaluating_smart_care").to_string();
        }
        GuiAction::ImportCleanerMlXml { source_label, .. } => {
            gui.status_message = tr_fmt(
                gui.active_lang(),
                "gui_m.dispatch.linting_cleanerml",
                &[("label", &source_label)],
            );
        }
        GuiAction::InstallCommunityRulePack {
            filename,
            raw_toml,
            dry_run,
        } => {
            if dry_run {
                gui.status_message = tr_fmt(
                    gui.active_lang(),
                    "gui_m.dispatch.linting_community_pack",
                    &[("filename", &filename)],
                );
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
        other => return DispatchOutcome::Unhandled(other),
    }
    DispatchOutcome::Handled
}

pub(super) fn try_dispatch_live(s: &mut RuneAppState, action: GuiAction) -> DispatchOutcome {
    match action {
        GuiAction::SmartCareScan => {
            let lang = s.gui.active_lang();
            if s.try_spawn_scan_cmd(TaskSlot::SmartCareScan, CoreCommand::RunSmartCareScan, true)
                == SpawnOutcome::Spawned
            {
                s.gui.smart_care_auto_prompt_after_scan = false;
                s.gui.smart_care_scanning = true;
                s.gui.busy = true;
                s.gui.status_message = tr(lang, "gui_m.dispatch.running_smart_care").to_string();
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
                    CoreCommand::SaveConfig(Box::new(cfg)),
                    CoreCommand::InspectBrowserDomainStorage,
                ],
            );
        }
        GuiAction::ListBrowserExtensions => {
            let _ = s.try_spawn_scan_cmd(TaskSlot::Apps, CoreCommand::ListBrowserExtensions, true);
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
                    s.gui.status_message =
                        tr(s.gui.active_lang(), "gui_m.dispatch.no_ready_upgrades").to_string();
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
                    s.gui.status_message =
                        tr(s.gui.active_lang(), "gui_m.dispatch.no_pending_opt").to_string();
                }
            } else {
                s.gui.status_message =
                    tr(s.gui.active_lang(), "gui_m.dispatch.no_pending_opt").to_string();
            }
        }
        GuiAction::OpenDevCacheSweepSchedule => {
            let cmds: Vec<CoreCommand> = s
                .gui
                .ensured_hygiene_profiles()
                .into_iter()
                .map(|profile| CoreCommand::HygieneTimerStatus {
                    profile_name: profile.name,
                })
                .collect();
            if !cmds.is_empty() {
                let _ = s.try_spawn_scan(TaskSlot::Hygiene, cmds, false);
            }
        }
        GuiAction::SaveSmartCareRulesNow => {
            s.spawn_command(
                TaskSlot::ConfigSave,
                CoreCommand::SaveConfig(Box::new(s.gui.config.clone())),
            );
        }
        GuiAction::SetHygieneScheduleTiming {
            profile_name,
            interval_hours,
            run_hour,
            run_weekday,
        } => {
            let installed = s
                .gui
                .hygiene_timers
                .get(&profile_name)
                .is_some_and(|t| t.installed);
            if installed {
                let stale_days = s
                    .gui
                    .ensured_hygiene_profiles()
                    .into_iter()
                    .find(|p| p.name == profile_name)
                    .and_then(|p| p.stale_days);
                s.spawn_command(
                    TaskSlot::Hygiene,
                    CoreCommand::SetHygieneSchedule {
                        profile_name,
                        enabled: true,
                        interval_hours: interval_hours.max(1),
                        stale_days,
                        run_hour: run_hour.map(|h| h % 24),
                        run_weekday: run_weekday.map(|d| d.clamp(1, 7)),
                    },
                );
            } else {
                s.spawn_command(
                    TaskSlot::ConfigSave,
                    CoreCommand::SaveConfig(Box::new(s.gui.config.clone())),
                );
            }
        }
        GuiAction::SetHygieneSchedule {
            profile_name,
            enabled,
            interval_hours,
            stale_days,
            run_hour,
            run_weekday,
        } => {
            s.spawn_command(
                TaskSlot::Hygiene,
                CoreCommand::SetHygieneSchedule {
                    profile_name,
                    enabled,
                    interval_hours,
                    stale_days,
                    run_hour,
                    run_weekday,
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
                if installed {
                    s.spawn_command(
                        TaskSlot::Hygiene,
                        CoreCommand::SetHygieneSchedule {
                            profile_name,
                            enabled: true,
                            interval_hours: prof.interval_hours.max(1),
                            stale_days: Some(stale_days.max(1)),
                            run_hour: prof.run_hour,
                            run_weekday: prof.run_weekday,
                        },
                    );
                } else {
                    s.spawn_command(
                        TaskSlot::ConfigSave,
                        CoreCommand::SaveConfig(Box::new(s.gui.config.clone())),
                    );
                }
            }
        }
        GuiAction::ToggleHygieneProfileCategory { profile_name, .. } => {
            if let Some(prof) = s
                .gui
                .ensured_draft_hygiene_profiles()
                .into_iter()
                .find(|p| p.name == profile_name)
                && let Ok(normalized) = broomie_core::normalize_hygiene_categories(&prof.categories)
            {
                s.spawn_command(
                    TaskSlot::Hygiene,
                    CoreCommand::SetHygieneProfileCategories {
                        profile_name,
                        categories: normalized,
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
                        scheduled: false,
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
                let lang = s.gui.active_lang();
                s.gui.confirm_modal = Some(GuiConfirmModal {
                    title: tr(lang, "macos.slimmer_title").to_string(),
                    message: tr_plural_fmt(lang, "gui_p.slimmer_confirm", paths.len(), &[]),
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
        GuiAction::TogglePackagePin { .. } | GuiAction::SkipPackageVersion { .. } => {
            let cfg = s.gui.config.clone();
            s.spawn_command(TaskSlot::ConfigSave, CoreCommand::SaveConfig(Box::new(cfg)));
        }
        GuiAction::TogglePackageReleaseNotes {
            manager,
            name,
            url,
            inline_notes: _,
        } => {
            let key = (manager.to_ascii_lowercase(), name.to_ascii_lowercase());
            if s.gui.expanded_release_notes.contains(&key)
                && !s.gui.package_release_notes.contains_key(&key)
                && !s.gui.package_release_notes_loading.contains(&key)
                && let Some(u) = url
            {
                s.gui.package_release_notes_loading.insert(key);
                s.spawn_command(
                    TaskSlot::Apps,
                    CoreCommand::FetchPackageReleaseNotes {
                        manager,
                        name,
                        url: u,
                    },
                );
            }
        }
        GuiAction::FetchPackageReleaseNotes { manager, name, url } => {
            let key = (manager.to_ascii_lowercase(), name.to_ascii_lowercase());
            s.gui.package_release_notes_loading.insert(key);
            s.spawn_command(
                TaskSlot::Apps,
                CoreCommand::FetchPackageReleaseNotes { manager, name, url },
            );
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
            let mode = s.gui.effective_dev_cache_deletion_mode();
            if items.is_empty() {
                s.gui.status_message =
                    tr(s.gui.active_lang(), "gui_m.dispatch.no_ai_orphans").to_string();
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
            let mode = s.gui.effective_dev_cache_deletion_mode();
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
                s.gui.status_message =
                    tr(s.gui.active_lang(), "gui_m.dispatch.no_os_traces").to_string();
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
                s.gui.status_message =
                    tr(s.gui.active_lang(), "gui_m.dispatch.no_metadata_files").to_string();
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
                s.gui.status_message =
                    tr(s.gui.active_lang(), "gui_m.dispatch.no_trace_added_files").to_string();
            }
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
        GuiAction::RevealAppBundle => {
            if let Ok(exe) = std::env::current_exe() {
                spawn_reveal_in_file_manager(exe);
            }
        }
        GuiAction::ImportWinapp2Ini {
            source_label,
            ini_content,
            expected_sha256,
            dry_run,
        } => {
            s.gui.busy = true;
            let trim_installed = s.gui.config.winapp2_trim_installed;
            s.spawn_command(
                TaskSlot::Mutation,
                CoreCommand::ImportWinapp2Ini {
                    source_label,
                    ini_content,
                    expected_sha256,
                    dry_run,
                    trim_installed,
                },
            );
        }
        GuiAction::ExplainEntity {
            kind,
            identifier,
            detail,
            use_ai_fallback,
        } => {
            let ai_enabled = s.gui.config.explainer_ai_opt_in || s.gui.config.llm.enabled;
            if !use_ai_fallback || ai_enabled {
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
        }
        GuiAction::AskAiForLastExplanation => {
            let target = s.gui.last_explainer_request.clone().or_else(|| {
                s.gui
                    .last_explanation
                    .as_ref()
                    .map(|exp| (exp.kind, exp.identifier.clone(), None))
            });
            let ai_enabled = s.gui.config.explainer_ai_opt_in || s.gui.config.llm.enabled;
            if let Some((kind, identifier, detail)) = target
                && ai_enabled
            {
                s.spawn_command(
                    TaskSlot::Startup,
                    CoreCommand::ExplainEntity {
                        kind,
                        identifier,
                        detail,
                        use_ai_fallback: true,
                    },
                );
            }
        }
        GuiAction::ToggleExplainerAiOptIn | GuiAction::ToggleWinapp2TrimInstalled => {
            let cfg = s.gui.config.clone();
            s.spawn_command(TaskSlot::ConfigSave, CoreCommand::SaveConfig(Box::new(cfg)));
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
        GuiAction::SyncCatalogDatasetPack(kind) => {
            if let Some(entry) = broomie_core::find_curated_dataset_entry(kind) {
                s.gui.dataset_selected_kind = kind;
                s.gui.busy = true;
                s.spawn_command(
                    TaskSlot::Mutation,
                    CoreCommand::InstallDatasetPack {
                        kind,
                        local_path: None,
                        url: Some(entry.default_url),
                        expected_sha256: entry.default_sha256,
                    },
                );
            }
        }
        GuiAction::SetDevCachesSubView(_)
        | GuiAction::OpenDevInfraFromDocker
        | GuiAction::SetCleanerSubView(_)
        | GuiAction::SetAppsSubView(_) => {}
        other => return DispatchOutcome::Unhandled(other),
    }
    DispatchOutcome::Handled
}
