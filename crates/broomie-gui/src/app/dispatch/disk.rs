use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use broomie_core::analyzer::{BasketItem, DedupeAction, LargeOldFilter};
use broomie_core::{CoreCommand, DeletionMode, Language};
use broomie_i18n::{tr, tr_fmt, tr_plural_fmt};
use rune::{FileDialogOptions, Tx};

use crate::app::tasks::{SpawnOutcome, TaskSlot, build_disk_meta_commands, build_section_commands};
use crate::app::tray_poll::RuneAppState;
use crate::state::{
    BasketRiskReviewState, DiskSubView, GuiAction, GuiConfirmAction, GuiConfirmModal, GuiListKind,
    GuiSection, GuiState, GuiToastLevel, build_compact_wsl_vhdx_confirm_modal,
    build_run_custom_disk_hook_confirm_modal, format_bytes_localized,
    format_deletion_mode_localized, is_likely_protected_large_path,
};

use super::*;

pub(in crate::app) const LARGE_OLD_DEFAULT_TOP: usize = 500;

pub(in crate::app) fn build_zero_loss_dedupe_modal(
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
    let dry_suffix = if dry_run {
        tr(lang, "gui_m.dispatch.dry_run_suffix")
    } else {
        ""
    };
    let files_phrase = tr_plural_fmt(lang, "gui_p.files_count", item_count, &[]);
    let bytes_str = format_bytes_localized(lang, total_bytes);
    let (title, message, is_danger, requires_checkbox, mode) = match action {
        DedupeAction::Hardlink => (
            tr(lang, "dedupe.action_hardlink").to_string(),
            tr_fmt(
                lang,
                "gui_m.dispatch.dedupe_warn_summary",
                &[
                    ("warn", tr(lang, "dedupe.hardlink_warn")),
                    ("files", &files_phrase),
                    ("bytes", &bytes_str),
                    ("dry", dry_suffix),
                ],
            ),
            !dry_run,
            !dry_run,
            dry_run.then_some(DeletionMode::DryRun),
        ),
        DedupeAction::Trash => (
            tr(lang, "dedupe.action_trash").to_string(),
            tr_plural_fmt(
                lang,
                "gui_p.move_dupes_trash",
                item_count,
                &[("bytes", &bytes_str), ("dry", dry_suffix)],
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
            tr_fmt(
                lang,
                "gui_m.dispatch.dedupe_warn_summary",
                &[
                    ("warn", tr(lang, "dedupe.reflink_desc")),
                    ("files", &files_phrase),
                    ("bytes", &bytes_str),
                    ("dry", dry_suffix),
                ],
            ),
            false,
            false,
            dry_run.then_some(DeletionMode::DryRun),
        ),
        DedupeAction::ExtentDedupe => (
            tr(lang, "dedupe.action_extent").to_string(),
            tr_fmt(
                lang,
                "gui_m.dispatch.dedupe_warn_summary",
                &[
                    ("warn", tr(lang, "dedupe.extent_desc")),
                    ("files", &files_phrase),
                    ("bytes", &bytes_str),
                    ("dry", dry_suffix),
                ],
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

pub(in crate::app) fn build_delete_disk_snapshot_modal(
    lang: Language,
    id: String,
) -> GuiConfirmModal {
    GuiConfirmModal {
        title: tr(lang, "snapshot.list").to_string(),
        message: tr_fmt(lang, "gui_m.dispatch.delete_disk_snapshot", &[("id", &id)]),
        is_danger: true,
        requires_checkbox: false,
        danger_acknowledged: false,
        item_count: 1,
        total_bytes: 0,
        mode: None,
        action: GuiConfirmAction::DeleteDiskSnapshot { id },
    }
}

pub(in crate::app) fn build_clean_collector_basket_modal(
    gui: &GuiState,
) -> Option<GuiConfirmModal> {
    if gui.collector_basket.is_empty() {
        return None;
    }
    let items = gui.collector_basket.items().to_vec();
    let total_bytes = gui.collector_basket.total_bytes();
    let lang = gui.active_lang();
    let mode = gui.deletion_mode;
    let is_danger = matches!(mode, DeletionMode::Permanent | DeletionMode::Shred);
    let message = tr_plural_fmt(
        lang,
        "gui_p.basket_confirm",
        items.len(),
        &[
            ("mode", format_deletion_mode_localized(lang, mode)),
            ("bytes", &format_bytes_localized(lang, total_bytes)),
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

pub(in crate::app) fn effective_disk_root(gui: &GuiState, home_dir: &Path) -> PathBuf {
    if gui.disk_root.as_os_str().is_empty() {
        home_dir.to_path_buf()
    } else {
        gui.disk_root.clone()
    }
}

pub(in crate::app) fn build_clean_large_files_modal(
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
    let message = tr_plural_fmt(
        lang,
        "gui_p.exec_selected_items",
        items.len(),
        &[
            ("mode", format_deletion_mode_localized(lang, mode)),
            ("bytes", &format_bytes_localized(lang, total_bytes)),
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

pub(in crate::app) fn now_ms_epoch() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

#[inline(never)]
pub(in crate::app) fn apply_v11_sync_action(gui: &mut GuiState, action: &GuiAction) {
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
            super::agents::apply_v12_sync_action(gui, action);
        }
    }
}

pub(in crate::app) fn spawn_large_old_scan(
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

pub(in crate::app) fn spawn_disk_section_tasks(s: &mut RuneAppState, force_rescan: bool) -> bool {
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

pub(super) fn try_dispatch_headless(gui: &mut GuiState, action: GuiAction) -> DispatchOutcome {
    match action {
        GuiAction::RequestCleanMediaDuplicates => {
            handle_request_clean_media_duplicates(gui);
        }
        GuiAction::ScanDiskRoot => {
            gui.status_message =
                tr(gui.active_lang(), "gui_m.dispatch.scanning_disk_usage").to_string();
        }
        GuiAction::ScanExactDuplicates => {
            gui.status_message = tr(gui.active_lang(), "gui_m.dispatch.scanning_dupes").to_string();
        }
        GuiAction::ScanHygiene => {
            gui.status_message =
                tr(gui.active_lang(), "gui_m.dispatch.scanning_hygiene").to_string();
        }
        GuiAction::RequestDedupeZeroLoss { action } => {
            let lang = gui.active_lang();
            let dry_run = gui.deletion_mode == DeletionMode::DryRun;
            if !dry_run && gui.backend_read_only {
                let msg = tr(lang, "gui.cleaner.read_only_blocked").to_string();
                gui.status_message = msg.clone();
                gui.push_toast(GuiToastLevel::Warn, tr(lang, "nav.section.disk"), msg, None);
            } else if gui.selected_zero_loss_dedupe_groups().is_empty() {
                gui.status_message = tr(lang, "gui_m.dispatch.no_dupes_selected").to_string();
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
            } else {
                gui.open_quick_look_for_path(&path);
            }
        }
        GuiAction::OpenQuickLook(path) => {
            gui.open_quick_look_for_path(&path);
        }
        GuiAction::CloseQuickLook => {
            gui.close_quick_look();
        }
        GuiAction::ToggleSpacebarQuickLook => {
            if gui.quick_look.is_some() {
                gui.close_quick_look();
            } else if let Some(target) = gui.quick_look_target_for_current_view() {
                gui.open_quick_look_for_path(&target);
            }
        }
        GuiAction::SetSpaceLensQuery(query) => {
            gui.set_space_lens_query(query.clone());
        }
        GuiAction::ClearSpaceLensQuery => {
            gui.set_space_lens_query(String::new());
            #[cfg(feature = "rune-ui")]
            gui.widgets.space_lens_query_edit.clear();
        }
        GuiAction::SetRcloneTargetInput(val) => {
            gui.rclone_target_input = val.clone();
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
        GuiAction::DiffDiskSnapshotVsLive { before_id } => {
            gui.status_message = tr_fmt(
                gui.active_lang(),
                "gui_m.dispatch.diffing_snapshot_live",
                &[("before", &before_id)],
            );
        }
        GuiAction::DiffDiskSnapshots {
            before_id,
            after_id,
        } => {
            let lang = gui.active_lang();
            gui.status_message = match &after_id {
                Some(after) => tr_fmt(
                    lang,
                    "gui_m.dispatch.diffing_snapshots",
                    &[("before", &before_id), ("after", after)],
                ),
                None => tr_fmt(
                    lang,
                    "gui_m.dispatch.diffing_snapshot_live",
                    &[("before", &before_id)],
                ),
            };
        }
        GuiAction::FlushIrreversibleCountdownNow => {
            if let Some(cd) = gui.pending_irreversible_countdown.take() {
                gui.status_message = tr_fmt(
                    gui.active_lang(),
                    "gui_m.dispatch.executing",
                    &[("label", &cd.label)],
                );
            }
        }
        GuiAction::TickIrreversibleCountdown => {
            if let Some((action, _allow_nested)) = gui.tick_irreversible_countdown(now_ms_epoch()) {
                let lang = gui.active_lang();
                let target_label = match &action {
                    GuiConfirmAction::EmptyTrash => tr(lang, "recovery.empty_trash"),
                    _ => tr(lang, "gui.cleaner.run_clean"),
                };
                gui.status_message =
                    tr_fmt(lang, "gui_m.dispatch.executing", &[("label", target_label)]);
            }
        }
        other => return DispatchOutcome::Unhandled(other),
    }
    DispatchOutcome::Handled
}

pub(super) fn try_dispatch_live(
    s: &mut RuneAppState,
    tx: &mut Tx,
    pre: &LivePreSync,
    action: GuiAction,
) -> DispatchOutcome {
    match action {
        GuiAction::SetDiskSubView(_) => {}
        GuiAction::ScanDiskRoot => {
            if spawn_disk_section_tasks(s, true) {
                s.gui.status_message =
                    tr(s.gui.active_lang(), "gui_m.dispatch.scanning_disk").to_string();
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
                    s.gui.status_message = tr_fmt(
                        s.gui.active_lang(),
                        "gui_m.dispatch.scanning_path",
                        &[("path", &scan_path.display().to_string())],
                    );
                }
                s.gui.active_slot_count = s.tasks.active_count();
            }
        }
        GuiAction::RequestCleanHiddenSpaceInsight(idx) => {
            if let Err(msg) = s.gui.request_clean_hidden_space_insight(idx) {
                let lang = s.gui.active_lang();
                s.gui.push_toast(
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
            let label = tr_fmt(
                s.gui.active_lang(),
                "gui_m.dispatch.disk_scan_job",
                &[("path", &root.display().to_string())],
            );
            submit_daemon_job_helper(
                s,
                label,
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
            let scanned_age_narrower = pre.large_scanned_min_age.is_some_and(|scanned| {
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
            if pre.large_include_cloud || pre.large_scanned_min_age.is_some() {
                let root = effective_disk_root(&s.gui, &s.home_dir);
                let min_mb = s.gui.large_min_size_mb;
                let _ = spawn_large_old_scan(s, root, min_mb, None, LARGE_OLD_DEFAULT_TOP, true);
            }
        }
        GuiAction::PreviewLargeFile(path) => {
            if !s
                .gui
                .large_files
                .iter()
                .any(|e| e.path == path && e.is_cloud_placeholder)
            {
                let (_, req) = s.gui.open_quick_look_immediate(&path);
                if !req.skip {
                    let handle = s.app_handle.clone();
                    s.rt_handle.spawn_blocking(move || {
                        let res = crate::state::load_quick_look_background_details(req);
                        handle.update_if(move |app: &mut RuneAppState, _tx: &mut Tx| {
                            app.gui.apply_quick_look_bg_result(res)
                        });
                    });
                }
            }
        }
        GuiAction::OpenQuickLook(path) => {
            let (_, req) = s.gui.open_quick_look_immediate(&path);
            if !req.skip {
                let handle = s.app_handle.clone();
                s.rt_handle.spawn_blocking(move || {
                    let res = crate::state::load_quick_look_background_details(req);
                    handle.update_if(move |app: &mut RuneAppState, _tx: &mut Tx| {
                        app.gui.apply_quick_look_bg_result(res)
                    });
                });
            }
        }
        GuiAction::CloseQuickLook => {
            s.gui.close_quick_look();
        }
        GuiAction::ToggleSpacebarQuickLook => {
            if s.gui.quick_look.is_some() {
                s.gui.close_quick_look();
            } else if let Some(target) = s.gui.quick_look_target_for_current_view() {
                let (_, req) = s.gui.open_quick_look_immediate(&target);
                if !req.skip {
                    let handle = s.app_handle.clone();
                    s.rt_handle.spawn_blocking(move || {
                        let res = crate::state::load_quick_look_background_details(req);
                        handle.update_if(move |app: &mut RuneAppState, _tx: &mut Tx| {
                            app.gui.apply_quick_look_bg_result(res)
                        });
                    });
                }
            }
        }
        GuiAction::SetSpaceLensQuery(_)
        | GuiAction::ClearSpaceLensQuery
        | GuiAction::SetRcloneTargetInput(_) => {}
        GuiAction::ScanRcloneDisk(target_uri) => {
            let trimmed = target_uri.trim().to_string();
            let normalized = if trimmed.starts_with("rclone:") {
                trimmed
            } else {
                format!("rclone:{trimmed}")
            };
            match broomie_core::analyzer::RcloneTarget::parse(&normalized) {
                Ok(_) => {
                    if s.try_spawn_scan_cmd(
                        TaskSlot::DiskTree,
                        CoreCommand::ScanRcloneDisk {
                            target_uri: normalized.clone(),
                        },
                        true,
                    ) == SpawnOutcome::Spawned
                    {
                        s.gui.busy = true;
                        s.gui.status_message = tr_fmt(
                            s.gui.active_lang(),
                            "gui.disk.rclone_scanning",
                            &[("target", &normalized)],
                        );
                    }
                    s.gui.active_slot_count = s.tasks.active_count();
                }
                Err(err) => {
                    let msg = err.to_string();
                    s.gui.status_message = msg.clone();
                    s.gui.push_toast(
                        GuiToastLevel::Warn,
                        tr(s.gui.active_lang(), "gui.disk.rclone_title"),
                        msg,
                        None,
                    );
                }
            }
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
                        acknowledged: false,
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
                        acknowledged: false,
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
            s.gui.media_thumbnails_failed.clear();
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
                s.gui.status_message =
                    tr(s.gui.active_lang(), "gui_m.dispatch.no_dupes_selected").to_string();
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
                    acknowledged: false,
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
            s.spawn_command(TaskSlot::ConfigSave, CoreCommand::SaveConfig(Box::new(cfg)));
        }
        GuiAction::ApplyMediaLearningPreference(accept) if accept => {
            let cfg = s.gui.config.clone();
            s.spawn_command(TaskSlot::ConfigSave, CoreCommand::SaveConfig(Box::new(cfg)));
        }
        GuiAction::LoadVisibleMediaThumbnails | GuiAction::RetryVisibleMediaThumbnails => {
            let force_retry = matches!(action, GuiAction::RetryVisibleMediaThumbnails);
            let visible_paths: Vec<PathBuf> = if let Some(rep) = &s.gui.media_duplicates {
                let (_, _, m_start, m_end) = s.gui.list_page_window(
                    GuiListKind::DiskMediaDupes,
                    rep.groups.len(),
                    crate::state::GUI_LIST_PAGE_SIZE,
                );
                rep.groups[m_start..m_end]
                    .iter()
                    .flat_map(|grp| grp.items.iter())
                    .take(crate::state::MEDIA_THUMBNAIL_CACHE_CAP)
                    .map(|item| item.path.clone())
                    .collect()
            } else {
                Vec::new()
            };
            if force_retry {
                for path in &visible_paths {
                    s.gui.media_thumbnails_failed.remove(path);
                }
            }
            let mut to_touch = Vec::new();
            let mut requested_paths = Vec::new();
            let mut seen_req = BTreeSet::new();
            for path in visible_paths {
                if s.gui.has_media_thumbnail(&path) {
                    to_touch.push(path);
                } else if !s.gui.media_thumbnails_failed.contains(&path)
                    && !s.gui.media_thumbnails_requested.contains(&path)
                    && seen_req.insert(path.clone())
                {
                    requested_paths.push(path);
                }
            }
            for path in to_touch {
                s.gui.has_or_touch_media_thumbnail(&path);
            }
            if !requested_paths.is_empty() {
                let cmds: Vec<CoreCommand> = requested_paths
                    .iter()
                    .map(|path| CoreCommand::LoadMediaThumbnail {
                        path: path.clone(),
                        max_dim: 160,
                    })
                    .collect();
                s.spawn_commands(TaskSlot::MediaThumbnails, cmds);
                s.gui.media_thumbnails_requested.extend(requested_paths);
            }
        }
        GuiAction::FlushIrreversibleCountdownNow => {
            if let Some(cd) = s.gui.pending_irreversible_countdown.take() {
                if let Some(prompt) = s.gui.build_elevation_prompt_for_confirm(&cd.action) {
                    if matches!(
                        prompt.target,
                        crate::state::ElevationTarget::UninstallApp { .. }
                    ) {
                        s.gui.uninstall_review = None;
                    }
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
                    if matches!(
                        prompt.target,
                        crate::state::ElevationTarget::UninstallApp { .. }
                    ) {
                        s.gui.uninstall_review = None;
                    }
                    dispatch_or_resolve_elevated_prompt(s, prompt);
                } else {
                    execute_confirmed_action_with_basket_flag(s, action, allow_nested);
                }
            }
        }
        other => return DispatchOutcome::Unhandled(other),
    }
    DispatchOutcome::Handled
}
