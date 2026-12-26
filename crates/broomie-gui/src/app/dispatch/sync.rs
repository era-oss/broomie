use broomie_core::{BreadcrumbKind, DeletionMode, record_breadcrumb};
use broomie_i18n::{format_number, tr, tr_fmt, tr_plural_fmt};

use crate::app::tasks::{TaskSlot, on_slot_cancelled};
use crate::components::modals::filtered_palette_entries;
use crate::state::{
    AutomationSubTab, CleanerCategoryFilter, CleanerSubView, DiskSubView, GuiAction,
    GuiConfirmAction, GuiGuidedRecipe, GuiListKind, GuiNavContext, GuiOptimizeAction, GuiSection,
    GuiState, GuiSubViewTarget, GuiToastLevel, HardwareSubTab, MonitorChartKind,
    MonitorInspectorSection, MonitorPreset, MonitorSubView, NetworkSubTab, ProcessQuickFilter,
    ProcessSort, ProcessViewMode, RecoveryInspectorTarget, RecoverySubTab, SortDirection,
    build_run_hygiene_confirm_modal,
};

use super::*;

pub(in crate::app) fn apply_navigation_with_context(
    gui: &mut GuiState,
    section: GuiSection,
    context: Option<&GuiNavContext>,
) {
    let lang = gui.active_lang();
    if let Some(ctx) = context {
        if let Some(subview) = ctx.subview {
            match subview {
                GuiSubViewTarget::Cleaner(sv) => {
                    gui.cleaner_subview = sv;
                }
                GuiSubViewTarget::DevCaches(sv) => {
                    if sv.is_power_only() {
                        auto_promote_to_power_for_target(gui, tr(lang, sv.i18n_key()));
                    }
                    gui.dev_caches_subview = sv;
                }
                GuiSubViewTarget::Disk(sv) => {
                    gui.disk_subview = sv;
                }
                GuiSubViewTarget::Apps(sv) => {
                    if sv.is_power_only() {
                        auto_promote_to_power_for_target(gui, tr(lang, sv.i18n_key()));
                    }
                    gui.apps_subview = sv;
                }
                GuiSubViewTarget::Optimize(sv) => {
                    gui.optimize_subview = sv;
                }
                GuiSubViewTarget::Recovery(tab) => {
                    if tab.is_power_only() {
                        auto_promote_to_power_for_target(gui, tr(lang, tab.i18n_key()));
                    }
                    gui.recovery.sub_tab = tab;
                }
                GuiSubViewTarget::Monitor(sv) => {
                    if sv.is_power_only() {
                        auto_promote_to_power_for_target(gui, tr(lang, sv.i18n_key()));
                    }
                    gui.monitor_subview = sv;
                }
                GuiSubViewTarget::MonitorHardware(tab) => {
                    gui.monitor_subview = MonitorSubView::Hardware;
                    gui.hardware_subtab = tab;
                }
                GuiSubViewTarget::MonitorNetwork(tab) => {
                    if tab.is_power_only() {
                        auto_promote_to_power_for_target(gui, tr(lang, tab.i18n_key()));
                    }
                    gui.monitor_subview = MonitorSubView::Network;
                    gui.network_subtab = tab;
                }
                GuiSubViewTarget::MonitorAutomation(tab) => {
                    auto_promote_to_power_for_target(
                        gui,
                        tr(lang, MonitorSubView::Automation.i18n_key()),
                    );
                    gui.monitor_subview = MonitorSubView::Automation;
                    gui.automation_subtab = tab;
                }
                GuiSubViewTarget::Agents(sv) => {
                    if sv.is_power_only() {
                        auto_promote_to_power_for_target(gui, tr(lang, sv.i18n_key()));
                    }
                    gui.agents_subview = sv;
                }
                GuiSubViewTarget::Radar(sv) => {
                    if sv.is_power_only() {
                        auto_promote_to_power_for_target(gui, tr(lang, sv.i18n_key()));
                    }
                    gui.radar_subview = sv;
                }
                GuiSubViewTarget::Settings(tab) => {
                    if tab.is_power_only() {
                        auto_promote_to_power_for_target(gui, tr(lang, tab.i18n_key()));
                    }
                    gui.settings_tab = tab;
                }
            }
        }
        if ctx.open_evacuation && section == GuiSection::Recovery {
            auto_promote_to_power_for_target(gui, tr(lang, RecoverySubTab::Imaging.i18n_key()));
            gui.recovery.sub_tab = RecoverySubTab::Imaging;
            gui.recovery.evacuation_wizard_open = true;
        }
    }

    record_breadcrumb(BreadcrumbKind::Nav, format!("{section:?}"));
    gui.ephemeral.clear_treemap();
    gui.section = section;
    gui.keyboard_list_cursor = None;
    gui.active_filter_menu = None;
    gui.dev_settings_popover_open = false;
    gui.close_log_detail_modal();
    if section == GuiSection::Logs {
        gui.mark_logs_read();
    }
    if section == GuiSection::Update {
        gui.update_available_modal = None;
        gui.update_modal_pending = false;
    }
    if matches!(section, GuiSection::Schedules | GuiSection::DevCaches) {
        gui.refresh_dev_sweep_steps();
    }
    if !section.supports_inspector() {
        gui.widgets.inspector_pane.set_open(false);
    }

    if let Some(ctx) = context {
        if let Some(path) = &ctx.path {
            match section {
                GuiSection::Disk => {
                    gui.disk_subview = DiskSubView::SpaceLens;
                    gui.disk_root = path.clone();
                    gui.disk_breadcrumb.clear();
                    gui.disk_drill_scanning_path = None;
                    gui.disk_drill_scanned_paths.clear();
                    gui.disk_rescan_needed = true;
                    gui.mark_section_dirty(GuiSection::Disk);
                    gui.treemap_hovered_path = None;
                    gui.treemap_cache.invalidate();
                }
                GuiSection::Cleaner | GuiSection::DevCaches if ctx.filter.is_none() => {
                    let derived = path
                        .file_name()
                        .map(|n| n.to_string_lossy().into_owned())
                        .filter(|s| !s.is_empty())
                        .unwrap_or_else(|| path.display().to_string());
                    gui.search_query = derived.clone();
                    #[cfg(feature = "rune-ui")]
                    {
                        gui.widgets.search_edit = rune::TextEdit::new(&derived);
                    }
                    gui.list_pages.clear();
                    gui.rebuild_cleaner_cache();
                }
                _ => {}
            }
        }
        if let Some(filter) = &ctx.filter {
            gui.search_query = filter.clone();
            #[cfg(feature = "rune-ui")]
            {
                gui.widgets.search_edit = rune::TextEdit::new(filter);
            }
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
        if let Some(pid) = ctx.pid {
            match section {
                GuiSection::Agents => {
                    gui.agents_subview = AgentsSubView::LiveTree;
                    gui.selected_agent_pid = Some(pid);
                    if section.supports_inspector() {
                        gui.widgets.inspector_pane.set_open(true);
                    }
                }
                GuiSection::Monitor => {
                    gui.monitor_subview = MonitorSubView::Processes;
                    gui.selected_process_pid = Some(pid);
                    if section.supports_inspector() {
                        gui.widgets.inspector_pane.set_open(true);
                    }
                }
                _ => {}
            }
        }
    }

    gui.status_message = tr_fmt(
        lang,
        "gui_m.dispatch.loading_section",
        &[("section", section.localized_label(lang))],
    );
}

pub(in crate::app) fn apply_guided_recipe_sync(
    gui: &mut GuiState,
    recipe: GuiGuidedRecipe,
) -> GuiSection {
    let lang = gui.active_lang();
    let (section, ctx) = match recipe {
        GuiGuidedRecipe::ReclaimDevDockerAiSpace => (
            GuiSection::DevCaches,
            GuiNavContext::default()
                .with_subview(GuiSubViewTarget::DevCaches(DevCachesSubView::DevCaches)),
        ),
        GuiGuidedRecipe::HardenCodingAgentsMcp => (
            GuiSection::Agents,
            GuiNavContext::default()
                .with_subview(GuiSubViewTarget::Agents(AgentsSubView::McpSecurity)),
        ),
        GuiGuidedRecipe::DiagnoseRapidDiskGrowth => (
            GuiSection::JunkRadar,
            GuiNavContext::default()
                .with_subview(GuiSubViewTarget::Radar(RadarSubView::WritersGrowth)),
        ),
        GuiGuidedRecipe::PreFailureDriveEvacuation => (
            GuiSection::Recovery,
            GuiNavContext::default()
                .with_subview(GuiSubViewTarget::Recovery(RecoverySubTab::Imaging))
                .with_evacuation(),
        ),
        GuiGuidedRecipe::AuditHomelabFleet => (
            GuiSection::Monitor,
            GuiNavContext::default().with_subview(GuiSubViewTarget::MonitorAutomation(
                AutomationSubTab::FleetRemote,
            )),
        ),
    };
    apply_navigation_with_context(gui, section, Some(&ctx));
    let title = tr(lang, recipe.title_i18n_key()).to_string();
    let desc = tr(lang, recipe.desc_i18n_key()).to_string();
    gui.status_message = title.clone();
    gui.push_toast(
        GuiToastLevel::Info,
        tr(lang, "gui.recipe.section_title"),
        title,
        Some(desc),
    );
    section
}

pub(in crate::app) fn apply_shared_sync_action(gui: &mut GuiState, action: &GuiAction) {
    match action {
        GuiAction::Navigate(section) => {
            apply_navigation_with_context(gui, *section, None);
        }
        GuiAction::NavigateContext { section, context } => {
            apply_navigation_with_context(gui, *section, Some(context));
        }
        GuiAction::RunGuidedRecipe(recipe) => {
            let _ = apply_guided_recipe_sync(gui, *recipe);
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
            let lang = gui.active_lang();
            gui.status_message = tr_fmt(
                lang,
                "gui_m.dispatch.loading_section",
                &[("section", GuiSection::Settings.localized_label(lang))],
            );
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
            let lang = gui.active_lang();
            gui.status_message = tr_fmt(
                lang,
                "gui_m.dispatch.cancelled_slot",
                &[("label", slot.default_label(lang))],
            );
        }
        GuiAction::CancelActiveSlot => {
            let slots: Vec<TaskSlot> = gui.running_tasks.drain(..).map(|t| t.slot).collect();
            for slot in slots {
                on_slot_cancelled(gui, slot);
            }
            for slot in [
                TaskSlot::Update,
                TaskSlot::RecoveryScan,
                TaskSlot::RecoveryImage,
                TaskSlot::RecoveryExport,
                TaskSlot::Mutation,
                TaskSlot::ConfigSave,
                TaskSlot::MediaThumbnails,
            ] {
                on_slot_cancelled(gui, slot);
            }
            gui.disk_drill_scanning_path = None;
            gui.active_slot_count = 0;
            gui.busy = false;
            gui.status_message = tr(gui.active_lang(), "gui_m.dispatch.cancelled_all").to_string();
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
            gui.status_message =
                tr(gui.active_lang(), "gui_m.dispatch.action_cancelled").to_string();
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
            gui.status_message =
                tr(gui.active_lang(), "gui_m.dispatch.action_cancelled").to_string();
        }
        GuiAction::RequestUninstallApp => {
            if let Some(app_id) = gui.open_uninstall_review_modal(false) {
                gui.status_message = tr_fmt(
                    gui.active_lang(),
                    "gui_m.dispatch.reviewing_uninstall",
                    &[("app", &app_id)],
                );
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
            gui.status_message =
                tr(gui.active_lang(), "gui_m.dispatch.elevation_cancelled").to_string();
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
            let next = !gui.config.auto_check_updates;
            gui.config.auto_check_updates = next;
            gui.settings_draft.auto_check_updates = next;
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
                gui.status_message =
                    tr_plural_fmt(lang, "gui_p.selected_safe_items", selected, &[]);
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
        GuiAction::SetAgentStorageAgeFilter(filter) => {
            gui.active_filter_menu = None;
            gui.agent_storage_age_filter = *filter;
            gui.keyboard_list_cursor = None;
            gui.reset_list_page(GuiListKind::DevAgentStorage);
        }
        GuiAction::SetAgentStorageSortBy(sort) => {
            if gui.agent_storage_sort_by == *sort {
                gui.agent_storage_sort_desc = !gui.agent_storage_sort_desc;
            } else {
                gui.agent_storage_sort_by = *sort;
                gui.agent_storage_sort_desc = sort.default_desc();
            }
            gui.keyboard_list_cursor = None;
            gui.reset_list_page(GuiListKind::DevAgentStorage);
        }
        GuiAction::ToggleAgentStorageSortDir => {
            gui.agent_storage_sort_desc = !gui.agent_storage_sort_desc;
            gui.keyboard_list_cursor = None;
            gui.reset_list_page(GuiListKind::DevAgentStorage);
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
        GuiAction::SetDockerRuntimeFilter(rt) => {
            gui.active_filter_menu = None;
            gui.docker_runtime_filter = rt.clone();
            gui.keyboard_list_cursor = None;
        }
        GuiAction::SelectSafeDockerItems => {
            gui.select_safe_docker_items();
        }
        GuiAction::ToggleSelectAllDockerItems => {
            gui.toggle_select_all_docker_items();
        }
        GuiAction::ClearDockerSelection => {
            gui.clear_docker_selection();
        }
        GuiAction::OpenDevInfraFromDocker => {
            gui.active_filter_menu = None;
            gui.ui_mode = crate::state::GuiUiMode::Power;
            gui.dev_caches_subview = DevCachesSubView::DevInfra;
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
            if gui.dev_caches_subview == DevCachesSubView::Docker {
                gui.select_safe_docker_items();
            } else {
                gui.select_safe_stale_dev_items();
            }
        }
        GuiAction::ToggleSelectAllDevCacheItems => {
            if gui.dev_caches_subview == DevCachesSubView::Docker {
                gui.toggle_select_all_docker_items();
            } else {
                gui.toggle_select_all_dev_cache_items();
            }
        }
        GuiAction::ClearDevCacheSelection => {
            if gui.dev_caches_subview == DevCachesSubView::Docker {
                gui.clear_docker_selection();
            } else {
                gui.clear_dev_cache_selection();
            }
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
                let lang = gui.active_lang();
                gui.status_message = tr_fmt(
                    lang,
                    if exists {
                        "gui_m.dispatch.allowlist_removed_one"
                    } else {
                        "gui_m.dispatch.allowlist_added_one"
                    },
                    &[("domain", trimmed)],
                );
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
            let lang = gui.active_lang();
            gui.status_message = tr_plural_fmt(
                lang,
                if *protect {
                    "gui_p.allowlist_protected"
                } else {
                    "gui_p.allowlist_removed"
                },
                changed,
                &[],
            );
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
                    gui.status_message =
                        tr(gui.active_lang(), "gui_m.dispatch.cloud_none_selected").to_string();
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
            let lang = gui.active_lang();
            gui.status_message = tr(
                lang,
                if gui.monitor_live {
                    "gui.monitor.live_resumed"
                } else {
                    "gui.monitor.live_paused"
                },
            )
            .to_string();
        }
        GuiAction::SetProcessSort(ps) => {
            gui.process_sort = *ps;
            gui.rebuild_process_cache();
        }
        GuiAction::ToggleProcessSortDirection => {
            gui.process_sort_dir = gui.process_sort_dir.flipped();
            gui.rebuild_process_cache();
        }
        GuiAction::SetProcessSortDirection(dir) => {
            gui.process_sort_dir = *dir;
            gui.rebuild_process_cache();
        }
        GuiAction::SetProcessViewMode(mode) => {
            gui.process_view_mode = *mode;
            gui.monitor_apps_view = *mode == ProcessViewMode::GroupedApps;
        }
        GuiAction::SetProcessQuickFilter(filter) => {
            gui.process_quick_filter = *filter;
            gui.rebuild_process_cache();
        }
        GuiAction::ToggleProcessTreeBranch(pid) => {
            if !gui.collapsed_process_pids.remove(pid) {
                gui.collapsed_process_pids.insert(*pid);
            }
        }
        GuiAction::SetHardwareSubTab(tab) => {
            gui.hardware_subtab = *tab;
            gui.active_filter_menu = None;
        }
        GuiAction::SetNetworkSubTab(tab) => {
            gui.network_subtab = *tab;
            gui.active_filter_menu = None;
        }
        GuiAction::SetAutomationSubTab(tab) => {
            gui.automation_subtab = *tab;
            gui.active_filter_menu = None;
        }
        GuiAction::SetProcessSparklineMetric(metric) => {
            gui.process_sparkline_metric = *metric;
        }
        GuiAction::ToggleMonitorInspectorSection(sec) => match sec {
            MonitorInspectorSection::Ports => {
                gui.monitor_inspector_sections.ports = !gui.monitor_inspector_sections.ports;
            }
            MonitorInspectorSection::Paths => {
                gui.monitor_inspector_sections.paths = !gui.monitor_inspector_sections.paths;
            }
            MonitorInspectorSection::Cmdline => {
                gui.monitor_inspector_sections.cmdline = !gui.monitor_inspector_sections.cmdline;
            }
        },
        GuiAction::SetMonitorTimeWindow(win) => {
            gui.monitor_window = *win;
        }
        GuiAction::SetMonitorRefreshCadence(cad) => {
            gui.monitor_cadence = *cad;
        }
        GuiAction::SelectMonitorProcess(pid_opt) => {
            if gui.selected_process_pid != *pid_opt {
                gui.selected_process_pid = *pid_opt;
                gui.selected_process_detail = None;
                gui.selected_process_cpu_history.clear();
                gui.selected_process_ram_history.clear();
            }
            if pid_opt.is_some() {
                gui.widgets.inspector_pane.set_open(true);
            }
        }
        GuiAction::ApplyMonitorPreset(preset) => {
            gui.active_monitor_preset = Some(*preset);
            let sub = MonitorSubView::from_core(preset.default_subview());
            if sub.visible_in(gui.ui_mode) {
                gui.monitor_subview = sub;
            }
            let (sort, dir) = preset.default_sort();
            gui.process_sort = sort;
            gui.process_sort_dir = dir;
            gui.monitor_window = preset.default_window();
            if *preset == MonitorPreset::DevHeavy {
                gui.process_view_mode = ProcessViewMode::Tree;
                gui.monitor_apps_view = false;
            } else if *preset == MonitorPreset::NetworkDebug {
                gui.network_subtab = NetworkSubTab::LiveTrafficPorts;
            } else if *preset == MonitorPreset::ThermalBattery {
                gui.hardware_subtab = HardwareSubTab::PowerThermals;
            } else if *preset == MonitorPreset::Compact {
                gui.process_view_mode = ProcessViewMode::Flat;
                gui.monitor_apps_view = false;
                gui.widgets.inspector_pane.set_open(false);
            }
            gui.rebuild_process_cache();
            let lang = gui.active_lang();
            let preset_name = match preset {
                MonitorPreset::DevHeavy => tr(lang, "monitor.preset.dev_heavy"),
                MonitorPreset::NetworkDebug => tr(lang, "monitor.preset.network_debug"),
                MonitorPreset::ThermalBattery => tr(lang, "monitor.preset.thermal_battery"),
                MonitorPreset::Compact => tr(lang, "monitor.preset.compact"),
            };
            gui.status_message = tr_fmt(lang, "monitor.preset_applied", &[("preset", preset_name)]);
        }
        GuiAction::MonitorJumpProcessesByRam => {
            gui.monitor_subview = MonitorSubView::Processes;
            gui.process_view_mode = ProcessViewMode::Flat;
            gui.monitor_apps_view = false;
            gui.process_sort = ProcessSort::Ram;
            gui.process_sort_dir = SortDirection::Desc;
            gui.process_quick_filter = ProcessQuickFilter::All;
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
        GuiAction::SkipPackageVersion {
            manager,
            name,
            version,
        } => {
            let _ = gui.skip_package_version(manager, name, version);
            gui.status_message = broomie_i18n::tr_fmt(
                gui.active_lang(),
                "gui.apps.skipped_version_status",
                &[("manager", manager), ("name", name), ("version", version)],
            );
        }
        GuiAction::TogglePackageReleaseNotes {
            manager,
            name,
            url: _,
            inline_notes,
        } => {
            let key = (manager.to_ascii_lowercase(), name.to_ascii_lowercase());
            if let Some(notes) = inline_notes
                && !notes.is_empty()
            {
                gui.package_release_notes
                    .entry(key.clone())
                    .or_insert_with(|| notes.clone());
            }
            if !gui.expanded_release_notes.remove(&key) {
                gui.expanded_release_notes.insert(key);
            }
        }
        GuiAction::FetchPackageReleaseNotes {
            manager,
            name,
            url: _,
        } => {
            let key = (manager.to_ascii_lowercase(), name.to_ascii_lowercase());
            gui.expanded_release_notes.insert(key.clone());
            gui.package_release_notes_loading.insert(key);
        }
        GuiAction::SetOptimizeSubView(sv) => {
            gui.active_filter_menu = None;
            gui.optimize_subview = *sv;
        }
        GuiAction::OpenDevCacheSweepSchedule => {
            gui.section = GuiSection::Schedules;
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
            gui.reset_list_page(GuiListKind::OptimizeRules);
        }
        GuiAction::SetOptSeverityFilter(sev) => {
            gui.opt_severity_filter = *sev;
            gui.reset_list_page(GuiListKind::OptimizeRules);
        }
        GuiAction::ToggleOptActionableOnly => {
            gui.opt_actionable_only = !gui.opt_actionable_only;
            gui.reset_list_page(GuiListKind::OptimizeRules);
        }
        GuiAction::ResetOptimizeFilters => {
            gui.reset_optimize_filters();
            gui.reset_list_page(GuiListKind::OptimizeRules);
        }
        GuiAction::SelectOptimization(id) => {
            gui.select_optimization(id);
            gui.widgets.inspector_pane.set_open(true);
        }
        GuiAction::RequestApplyOptimization(id) => match gui.request_apply_optimization(id) {
            GuiOptimizeAction::NotFound => {
                gui.status_message =
                    tr(gui.active_lang(), "gui_m.dispatch.opt_not_found").to_string();
            }
            GuiOptimizeAction::AdvisoryOnly => {
                gui.status_message =
                    tr(gui.active_lang(), "gui_m.dispatch.opt_advisory").to_string();
            }
            GuiOptimizeAction::NeedsConfirmation => {
                gui.status_message =
                    tr(gui.active_lang(), "gui_m.dispatch.opt_needs_confirm").to_string();
            }
        },
        GuiAction::CancelPendingOptimization => {
            gui.cancel_pending_optimization();
            gui.status_message = tr(gui.active_lang(), "gui_m.dispatch.opt_cancelled").to_string();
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
        GuiAction::SelectScheduleProfile(name) => {
            gui.schedules_selected_profile = name.clone();
            gui.schedules_tech_expanded = false;
        }
        GuiAction::ToggleSchedulesTechDetails => {
            gui.schedules_tech_expanded = !gui.schedules_tech_expanded;
        }
        GuiAction::SaveSmartCareRulesNow => {
            gui.config.smart_care_schedule = gui.settings_draft.smart_care_schedule.clone();
            gui.settings_dirty = false;
        }
        GuiAction::SetHygieneScheduleTiming {
            profile_name,
            interval_hours,
            run_hour,
            run_weekday,
        } => {
            let hours = (*interval_hours).max(1);
            let h = run_hour.map(|x| x % 24);
            let wd = run_weekday.map(|d| d.clamp(1, 7));
            ensure_builtin_hygiene_profiles(&mut gui.config.hygiene_profiles);
            for p in &mut gui.config.hygiene_profiles {
                if &p.name == profile_name {
                    p.interval_hours = hours;
                    p.run_hour = h;
                    p.run_weekday = wd;
                }
            }
            ensure_builtin_hygiene_profiles(&mut gui.settings_draft.hygiene_profiles);
            for p in &mut gui.settings_draft.hygiene_profiles {
                if &p.name == profile_name {
                    p.interval_hours = hours;
                    p.run_hour = h;
                    p.run_weekday = wd;
                }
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
            apply_hygiene_schedule_fields(
                &mut gui.config.hygiene_profiles,
                profile_name,
                *enabled,
                *interval_hours,
                *stale_days,
                *run_hour,
                *run_weekday,
            );
            apply_hygiene_schedule_fields(
                &mut gui.settings_draft.hygiene_profiles,
                profile_name,
                *enabled,
                *interval_hours,
                *stale_days,
                *run_hour,
                *run_weekday,
            );
            gui.refresh_dev_sweep_steps();
            let lang = gui.active_lang();
            gui.status_message = if *enabled {
                tr_fmt(
                    lang,
                    "gui_m.dispatch.hygiene_scheduled",
                    &[
                        ("profile", profile_name),
                        ("hours", &format_number(lang, (*interval_hours).max(1))),
                    ],
                )
            } else {
                tr_fmt(
                    lang,
                    "gui_m.dispatch.hygiene_schedule_disabled",
                    &[("profile", profile_name)],
                )
            };
        }
        GuiAction::ToggleHygieneProfileCategory {
            profile_name,
            category,
        } => {
            if !broomie_core::is_hygiene_schedule_category(*category) {
                return;
            }
            let mut rejected_too_few = false;
            let mut toggle = |profiles: &mut Vec<broomie_core::config::HygieneProfile>,
                              dirty: bool| {
                ensure_builtin_hygiene_profiles(profiles);
                for p in profiles.iter_mut() {
                    if &p.name != profile_name {
                        continue;
                    }
                    if let Some(pos) = p.categories.iter().position(|c| c == category) {
                        if p.categories.len() <= 1 {
                            rejected_too_few = true;
                            continue;
                        }
                        p.categories.remove(pos);
                    } else {
                        p.categories.push(*category);
                    }
                    if let Ok(normalized) =
                        broomie_core::normalize_hygiene_categories(&p.categories)
                    {
                        p.categories = normalized;
                        if dirty {
                            gui.settings_dirty = true;
                        }
                    }
                }
            };
            toggle(&mut gui.config.hygiene_profiles, false);
            toggle(&mut gui.settings_draft.hygiene_profiles, true);
            if rejected_too_few {
                let lang = gui.active_lang();
                gui.status_message = tr(lang, "hygiene.category_min_one").to_string();
            }
            gui.refresh_dev_sweep_steps();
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
            let lang = gui.active_lang();
            gui.status_message = tr_fmt(
                lang,
                "gui_m.dispatch.hygiene_stale_age",
                &[
                    ("profile", profile_name),
                    ("days", &format_number(lang, (*stale_days).max(1))),
                ],
            );
        }
        GuiAction::RunHygieneProfile {
            profile_name,
            dry_run,
        } => {
            if *dry_run {
                gui.busy = true;
                gui.status_message = tr_fmt(
                    gui.active_lang(),
                    "gui_m.dispatch.hygiene_dry_run",
                    &[("profile", profile_name)],
                );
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
        GuiAction::SetUiFontScale(scale) => {
            gui.set_ui_font_scale(*scale);
        }
        GuiAction::StepUiFontScale(delta) => {
            gui.step_ui_font_scale(*delta);
        }
        GuiAction::ResetUiFontScale => {
            gui.reset_ui_font_scale();
        }
        GuiAction::SetUiReducedMotion(enabled) => {
            gui.set_ui_reduced_motion(*enabled);
        }
        GuiAction::ToggleUiReducedMotion => {
            gui.toggle_ui_reduced_motion();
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
            gui.status_message = tr(gui.active_lang(), "gui_m.dispatch.logs_cleared").to_string();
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
            gui.recovery.select_snapshot_root(Some(id.clone()));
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
        GuiAction::ToggleRecoveryTriageGuide => {
            gui.recovery.triage_guide_open = !gui.recovery.triage_guide_open;
        }
        GuiAction::SelectRecoveryTriageScenario(scenario) => {
            match scenario {
                0 => {
                    // Accidentally deleted files -> Tier 1 Trash & Undo (safe default)
                    gui.recovery.sub_tab = RecoverySubTab::TrashUndo;
                }
                1 => {
                    // Formatted / missing partition -> Power mode + Drive Check & Lost Partitions
                    gui.ui_mode = crate::GuiUiMode::Power;
                    gui.recovery.sub_tab = RecoverySubTab::Imaging;
                }
                2 => {
                    // Failing / slow drive -> Power mode + Resilient 4-phase ddrescue Imaging
                    gui.ui_mode = crate::GuiUiMode::Power;
                    gui.recovery.sub_tab = RecoverySubTab::Imaging;
                    gui.recovery.ddrescue_mode = true;
                }
                _ => {
                    // Corrupted video, DB, or virtual disk -> Power mode + Deep Scan & Repair tools
                    gui.ui_mode = crate::GuiUiMode::Power;
                    gui.recovery.sub_tab = RecoverySubTab::DeepScan;
                }
            }
        }
        GuiAction::ToggleRecoveryHideNoiseAndCorrupt => {
            gui.recovery.hide_noise_and_corrupt = !gui.recovery.hide_noise_and_corrupt;
            if gui.recovery.hide_noise_and_corrupt {
                gui.recovery.nsrl_skip_known_good = true;
            }
            gui.recovery.cached_filtered_candidate_indices.invalidate();
        }
        GuiAction::ToggleRecoveryWriteCustodyManifest => {
            gui.recovery.write_custody_manifest = !gui.recovery.write_custody_manifest;
        }
        GuiAction::ToggleRecoveryInlineUnlockDrawer => {
            gui.recovery.inline_unlock_drawer_open = !gui.recovery.inline_unlock_drawer_open;
        }
        GuiAction::InspectBadSectorHeatmapBin(bin_idx) => {
            gui.recovery.selected_heatmap_bin = Some(*bin_idx);
            if gui.recovery.bad_sector_impact_reports.is_empty() {
                gui.recovery.compute_local_bad_sector_impact();
            }
        }
        GuiAction::SetRecoveryHexSearchQuery(q) => {
            gui.recovery.hex_search_query = q.clone();
        }
        GuiAction::SetRecoveryHexSearchMode(is_hex) => {
            gui.recovery.hex_search_is_hex = *is_hex;
        }
        GuiAction::RunRecoveryHexSearch => {
            let query_str = gui.recovery.hex_search_query.trim().to_string();
            if query_str.is_empty() {
                gui.recovery.hex_search_hits.clear();
            } else {
                let query_res = if gui.recovery.hex_search_is_hex {
                    broomie_core::recovery::parse_hex_pattern(&query_str)
                        .map(broomie_core::recovery::HexSearchQuery::HexBytes)
                } else {
                    Ok(broomie_core::recovery::HexSearchQuery::Ascii {
                        text: query_str,
                        case_insensitive: true,
                    })
                };
                if let Ok(query) = query_res {
                    let hits = if let Some(ref src) = gui.recovery.selected_source_path
                        && let Ok(sf) = broomie_core::recovery::SourceFile::open(src)
                    {
                        broomie_core::recovery::search_hex_or_ascii(
                            &sf,
                            &query,
                            gui.recovery.sector_hex_offset,
                            16 * 1024 * 1024,
                            32,
                        )
                        .unwrap_or_default()
                    } else {
                        let mem = broomie_core::recovery::MemorySource::new(
                            gui.recovery.sector_hex_bytes.clone(),
                        );
                        broomie_core::recovery::search_hex_or_ascii(&mem, &query, 0, 64 * 1024, 32)
                            .unwrap_or_default()
                            .into_iter()
                            .map(|mut h| {
                                h.offset = h.offset.saturating_add(gui.recovery.sector_hex_offset);
                                h
                            })
                            .collect()
                    };
                    if let Some(first) = hits.first() {
                        gui.recovery.sector_hex_offset = first.offset;
                        #[cfg(feature = "rune-ui")]
                        {
                            gui.widgets.recovery_hex_offset_edit.text = first.offset.to_string();
                        }
                    }
                    gui.recovery.hex_search_hits = hits;
                }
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
            MonitorChartKind::DiskIo => gui.monitor_disk_chart_hover = *idx,
            MonitorChartKind::Network => gui.monitor_net_chart_hover = *idx,
            MonitorChartKind::Gpu => gui.monitor_gpu_chart_hover = *idx,
            MonitorChartKind::Thermals => gui.monitor_thermals_chart_hover = *idx,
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
        GuiAction::SetOnboardingPersona(persona) => {
            gui.config.onboarding_persona = Some(*persona);
            gui.settings_draft.onboarding_persona = Some(*persona);
            let target_mode = crate::state::GuiUiMode::from(persona.ui_mode());
            let _ = apply_ui_mode_change(gui, target_mode);
        }
        GuiAction::CompleteOnboarding | GuiAction::SkipOnboarding => {
            gui.onboarding_open = false;
            gui.config.onboarding_completed = true;
            gui.config.gui_onboarding_completed = true;
            gui.settings_draft.onboarding_completed = true;
            gui.settings_draft.gui_onboarding_completed = true;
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
        GuiAction::ExplainEntity {
            kind,
            identifier,
            detail,
            use_ai_fallback,
        } => {
            gui.last_explainer_request = Some((*kind, identifier.clone(), detail.clone()));
            if *use_ai_fallback && !(gui.config.explainer_ai_opt_in || gui.config.llm.enabled) {
                let lang = gui.active_lang();
                let hint = tr(lang, "explainer.ai_not_configured_hint").to_string();
                gui.status_message = hint.clone();
                gui.push_toast(GuiToastLevel::Info, tr(lang, "explainer.title"), hint, None);
            }
        }
        GuiAction::AskAiForLastExplanation => {
            if !(gui.config.explainer_ai_opt_in || gui.config.llm.enabled)
                && (gui.last_explainer_request.is_some() || gui.last_explanation.is_some())
            {
                let lang = gui.active_lang();
                let hint = tr(lang, "explainer.ai_not_configured_hint").to_string();
                gui.status_message = hint.clone();
                gui.push_toast(GuiToastLevel::Info, tr(lang, "explainer.title"), hint, None);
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
            super::disk::apply_v11_sync_action(gui, action);
        }
    }
}
