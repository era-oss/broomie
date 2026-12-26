use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use broomie_core::{CoreCommand, DeletionMode, OptimizationAction, ThemeKind};
use broomie_i18n::{next_language, tr, tr_fmt};
use rune::Tx;

use crate::app::tasks::{SpawnOutcome, TaskSlot, build_section_navigation_hydration_commands};
use crate::app::tray_poll::{
    RuneAppState, WAKE_JOBS_DRAWER, schedule_toast_prune, sync_live_or_tray_wakes,
};
use crate::components::modals::filtered_palette_entries;
use crate::state::{
    AgentsSubView, AppsSubView, CleanerSubView, CommandPaletteAction, DevCachesSubView,
    DiskSubView, GuiAction, GuiSection, GuiState, GuiToastLevel, PermissionId, RadarSubView,
    RecoveryInspectorTarget, RecoverySubTab, match_installed_app_for_bundle,
};
use crate::theme::theme_color_scheme;

mod agents;
mod clean;
mod confirm;
mod disk;
mod m3;
mod monitor;
mod recovery;
mod sync;
mod system;

pub(crate) use clean::handle_request_clean_media_duplicates;
#[cfg(test)]
pub(crate) use clean::handle_request_clean_orphans;
pub(super) use confirm::proceed_confirmed_action_after_blocker_check;
pub(super) use system::spawn_elevation_status_probe;
#[cfg(test)]
pub(super) use system::{
    apply_elevation_confirm_resolution, apply_elevation_probe_result,
    should_proceed_after_force_update_prep,
};

pub(super) use agents::resolve_process_display_name;
pub(super) use clean::{
    apply_hygiene_schedule_fields, ensure_builtin_hygiene_profiles, handle_request_empty_trash,
    next_dev_cache_sweep_toggle_action, next_dry_run_toggle_mode,
    open_clean_items_modal_or_feedback,
};
pub(super) use confirm::{
    confirm_modal_for_clean, execute_confirmed_action, execute_confirmed_action_with_basket_flag,
};
pub(super) use disk::{effective_disk_root, now_ms_epoch, spawn_disk_section_tasks};
pub(super) use recovery::build_recovery_undo_audit_modal;
pub(super) use system::{
    dispatch_or_resolve_elevated_prompt, execute_force_self_update, open_gui_elevation_prompt,
    restart_after_update, spawn_reveal_in_file_manager, start_local_normal_self_update,
    submit_daemon_job_helper,
};

pub(super) enum DispatchOutcome {
    Handled,
    EarlyReturn,
    Unhandled(GuiAction),
}

pub(super) struct LivePreSync {
    pub ui_mode: crate::state::GuiUiMode,
    pub large_include_cloud: bool,
    pub large_scanned_min_age: Option<u64>,
}

pub(super) fn auto_promote_to_power_for_target(gui: &mut GuiState, target_label: &str) {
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

pub(super) fn reconcile_standard_mode_invariants(gui: &mut GuiState) -> Option<&'static str> {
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
    if matches!(
        gui.dev_deletion_mode,
        DeletionMode::Shred | DeletionMode::Trash
    ) {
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

pub(super) fn apply_ui_mode_change(gui: &mut GuiState, next: crate::state::GuiUiMode) -> bool {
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

pub(super) fn apply_command_palette_deep_link(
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
                tr(lang, crate::state::MonitorSubView::Automation.i18n_key()),
            );
            gui.monitor_subview = crate::state::MonitorSubView::Automation;
            GuiSection::Monitor
        }
        crate::state::CommandPaletteDeepLink::Permissions => {
            gui.settings_tab = crate::state::SettingsTab::Permissions;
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

pub(super) fn apply_command_palette_v12_deep_link(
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

pub(super) fn apply_command_palette_v13_deep_link(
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
                tr(lang, crate::state::MonitorSubView::Network.i18n_key()),
            );
            gui.monitor_subview = crate::state::MonitorSubView::Network;
            GuiSection::Monitor
        }
        crate::state::CommandPaletteV13DeepLink::TriggerRules => {
            auto_promote_to_power_for_target(gui, tr(lang, "triggers.title"));
            gui.monitor_subview = crate::state::MonitorSubView::Automation;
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
        crate::state::CommandPaletteV13DeepLink::HomelabFleet => {
            auto_promote_to_power_for_target(
                gui,
                tr(lang, crate::state::MonitorSubView::Automation.i18n_key()),
            );
            gui.monitor_subview = crate::state::MonitorSubView::Automation;
            gui.automation_subtab = crate::state::AutomationSubTab::FleetRemote;
            GuiSection::Monitor
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum DropRouteOutcome {
    None,
    Apps(PathBuf),
    Directory(PathBuf),
    Unsupported,
}

pub(super) fn is_app_bundle_path(path: &Path) -> bool {
    path.extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("app"))
}

pub(super) fn handle_drop_files(gui: &mut GuiState, paths: &[PathBuf]) -> DropRouteOutcome {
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

pub(super) fn keyboard_nav_len(gui: &GuiState) -> usize {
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
            DevCachesSubView::Docker => gui.filtered_docker_clean_items().len(),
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
                gui.recovery.filtered_candidates_len(&gui.search_query)
            }
            RecoverySubTab::QuarantineVault => gui.quarantine_entries.len(),
        },
        GuiSection::AppsStartup if gui.apps_subview == AppsSubView::Uninstaller => {
            gui.filtered_installed_apps().len()
        }
        GuiSection::Monitor if gui.monitor_subview == crate::state::MonitorSubView::Processes => {
            match gui.process_view_mode {
                crate::state::ProcessViewMode::Flat => gui.sorted_processes_len(),
                crate::state::ProcessViewMode::Tree => gui.process_tree_rows().len(),
                crate::state::ProcessViewMode::GroupedApps => gui.aggregated_apps.len(),
            }
        }
        GuiSection::Agents => gui.cached_filtered_agent_indices.len(),
        GuiSection::Logs => gui.filtered_diagnostics().len(),
        _ => 0,
    }
}

pub(super) fn apply_keyboard_nav_toggle(gui: &mut GuiState) {
    if gui.section == GuiSection::Monitor {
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
        return;
    }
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
            DevCachesSubView::Docker => {
                if let Some(id) = gui
                    .filtered_docker_clean_items()
                    .get(idx)
                    .map(|i| i.id.clone())
                {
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
pub(super) fn apply_keyboard_nav_activate(gui: &mut GuiState) -> Option<PathBuf> {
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
            DevCachesSubView::Docker => {
                if let Some(id) = gui
                    .filtered_docker_clean_items()
                    .get(idx)
                    .map(|i| i.id.clone())
                {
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
        GuiSection::Monitor if gui.monitor_subview == crate::state::MonitorSubView::Processes => {
            let pid_opt = match gui.process_view_mode {
                crate::state::ProcessViewMode::Flat => gui.sorted_process_at(idx).map(|p| p.pid),
                crate::state::ProcessViewMode::Tree => {
                    gui.process_tree_rows().get(idx).map(|r| r.pid)
                }
                crate::state::ProcessViewMode::GroupedApps => gui
                    .aggregated_apps
                    .get(idx)
                    .and_then(|g| g.pids.first().copied()),
            };
            if let Some(pid) = pid_opt {
                if gui.selected_process_pid != Some(pid) {
                    gui.selected_process_pid = Some(pid);
                    gui.selected_process_detail = None;
                    gui.selected_process_cpu_history.clear();
                    gui.selected_process_ram_history.clear();
                }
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

pub(super) fn try_dispatch_headless(
    gui: &mut GuiState,
    tx: &mut Tx,
    action: GuiAction,
) -> DispatchOutcome {
    match action {
        GuiAction::DropFiles(paths) => {
            let _ = handle_drop_files(gui, &paths);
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
                CommandPaletteAction::RunGuidedRecipe(recipe) => {
                    dispatch_headless(gui, tx, GuiAction::RunGuidedRecipe(recipe));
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
        GuiAction::ExportViewSnapshot { view, format } => {
            let export_dir = gui.resolved_export_dir();
            let res = crate::export::save_view_snapshot(gui, &export_dir, view, format, true);
            apply_export_snapshot_outcome(gui, res);
        }
        other => return DispatchOutcome::Unhandled(other),
    }
    DispatchOutcome::Handled
}

fn apply_export_snapshot_outcome(gui: &mut GuiState, res: Result<std::path::PathBuf, String>) {
    let lang = gui.active_lang();
    match res {
        Ok(path) => {
            let path_str = path.display().to_string();
            let msg = tr_fmt(lang, "gui_m.export.snapshot_saved", &[("path", &path_str)]);
            gui.status_message = msg.clone();
            gui.push_toast(
                GuiToastLevel::Success,
                tr(lang, "toast.source.report"),
                msg,
                Some(path_str),
            );
        }
        Err(err) => {
            let msg = tr_fmt(lang, "gui_m.export.snapshot_failed", &[("err", &err)]);
            gui.status_message = msg.clone();
            gui.push_toast(
                GuiToastLevel::Error,
                tr(lang, "toast.source.report"),
                msg,
                Some(err),
            );
        }
    }
}

pub(super) fn try_dispatch_live(
    s: &mut RuneAppState,
    tx: &mut Tx,
    pre: &LivePreSync,
    action: GuiAction,
) -> DispatchOutcome {
    match action {
        GuiAction::Navigate(section) => {
            if section == GuiSection::Update {
                s.gui.runtime_info = s.backend.runtime_info();
                s.maybe_spawn_automatic_update_check(Instant::now());
            }
            if !s.gui.section_needs_refresh(section) {
                s.sync_task_state();
                s.gui.busy = !s.gui.running_tasks.is_empty();
                s.sync_tray_menu();
                sync_live_or_tray_wakes(s, tx, Instant::now());
                schedule_toast_prune(&s.gui, tx);
                return DispatchOutcome::EarlyReturn;
            }
            if let Some((slot, cmds)) = build_section_navigation_hydration_commands(&s.gui, section)
                && !cmds.is_empty()
            {
                let _ = s.try_spawn_scan(slot, cmds, false);
            }
            if section == GuiSection::Settings {
                s.refresh_daemon_jobs_async();
                if s.gui.settings_tab == crate::state::SettingsTab::Permissions {
                    s.gui.permissions_busy = true;
                    let _ = s.try_spawn_scan_cmd(
                        TaskSlot::Startup,
                        CoreCommand::ProbeSystemPermissions,
                        false,
                    );
                }
                s.gui.mark_section_loaded(GuiSection::Settings);
            } else if section == GuiSection::Update {
                s.gui.mark_section_loaded(GuiSection::Update);
            } else if section == GuiSection::About {
                s.gui.runtime_info = s.backend.runtime_info();
                s.refresh_daemon_jobs_async();
                s.gui.mark_section_loaded(GuiSection::About);
            }
            s.gui.active_slot_count = s.tasks.active_count();
        }
        GuiAction::NavigateContext { section, context } => {
            if s.gui.ui_mode != pre.ui_mode {
                let cfg = s.gui.config.clone();
                s.spawn_command(TaskSlot::ConfigSave, CoreCommand::SaveConfig(Box::new(cfg)));
            }
            if section == GuiSection::Disk
                && let Some(path) = context.path.clone()
            {
                let _ = s.try_spawn_scan_cmd(
                    TaskSlot::DiskTree,
                    CoreCommand::ScanDisk {
                        root: path,
                        max_depth: Some(3),
                    },
                    true,
                );
            }
            if section == GuiSection::Recovery && context.open_evacuation {
                let _ = s.try_spawn_scan(
                    TaskSlot::RecoveryMeta,
                    vec![
                        CoreCommand::ListRecoveryDrives,
                        CoreCommand::SamplePredictiveSmart,
                    ],
                    false,
                );
            }
            if section == GuiSection::Settings {
                dispatch_live(s, tx, GuiAction::OpenSettingsTab(s.gui.settings_tab));
            } else {
                dispatch_live(s, tx, GuiAction::Navigate(section));
            }
            return DispatchOutcome::EarlyReturn;
        }
        GuiAction::RunGuidedRecipe(recipe) => {
            if s.gui.ui_mode != pre.ui_mode {
                let cfg = s.gui.config.clone();
                s.spawn_command(TaskSlot::ConfigSave, CoreCommand::SaveConfig(Box::new(cfg)));
            }
            match recipe {
                crate::state::GuiGuidedRecipe::ReclaimDevDockerAiSpace => {
                    dispatch_live(s, tx, GuiAction::Navigate(GuiSection::DevCaches));
                }
                crate::state::GuiGuidedRecipe::HardenCodingAgentsMcp => {
                    dispatch_live(s, tx, GuiAction::Navigate(GuiSection::Agents));
                    let _ = s.try_spawn_scan(
                        TaskSlot::Agents,
                        vec![
                            CoreCommand::AuditMcpSecurity {
                                probe_live_schemas: false,
                                project_roots: Vec::new(),
                            },
                            CoreCommand::SampleMcpFirewall,
                        ],
                        true,
                    );
                }
                crate::state::GuiGuidedRecipe::DiagnoseRapidDiskGrowth => {
                    dispatch_live(s, tx, GuiAction::Navigate(GuiSection::JunkRadar));
                    let _ = s.try_spawn_scan_cmd(
                        TaskSlot::MonitorProbe,
                        CoreCommand::ForecastDiskExhaustion {
                            mount: None,
                            lookback_days: Some(30),
                        },
                        true,
                    );
                }
                crate::state::GuiGuidedRecipe::PreFailureDriveEvacuation => {
                    dispatch_live(s, tx, GuiAction::Navigate(GuiSection::Recovery));
                    let _ = s.try_spawn_scan(
                        TaskSlot::RecoveryMeta,
                        vec![
                            CoreCommand::ListRecoveryDrives,
                            CoreCommand::SamplePredictiveSmart,
                        ],
                        true,
                    );
                }
                crate::state::GuiGuidedRecipe::AuditHomelabFleet => {
                    dispatch_live(s, tx, GuiAction::Navigate(GuiSection::Monitor));
                    dispatch_live(s, tx, GuiAction::RunFleetStatus);
                    dispatch_live(s, tx, GuiAction::RunFleetProposals);
                }
            }
            return DispatchOutcome::EarlyReturn;
        }
        GuiAction::OpenSettingsTab(tab) => {
            if s.gui.section_needs_refresh(GuiSection::Settings) {
                if let Some((slot, cmds)) =
                    build_section_navigation_hydration_commands(&s.gui, GuiSection::Settings)
                {
                    let _ = s.try_spawn_scan(slot, cmds, false);
                }
                s.refresh_daemon_jobs_async();
                s.gui.mark_section_loaded(GuiSection::Settings);
            }
            dispatch_live(s, tx, GuiAction::SetSettingsTab(tab));
            return DispatchOutcome::EarlyReturn;
        }
        GuiAction::SetUiMode(_)
        | GuiAction::ToggleUiMode
        | GuiAction::SetOnboardingPersona(_)
        | GuiAction::OpenRecoveryPowerDeepScan => {
            if s.gui.ui_mode != pre.ui_mode {
                let cfg = s.gui.config.clone();
                s.spawn_command(TaskSlot::ConfigSave, CoreCommand::SaveConfig(Box::new(cfg)));
            }
        }
        GuiAction::SetSettingsTab(tab) => {
            if tab == crate::state::SettingsTab::Permissions {
                s.gui.permissions_busy = true;
                let _ = s.try_spawn_scan_cmd(
                    TaskSlot::Startup,
                    CoreCommand::ProbeSystemPermissions,
                    false,
                );
            }
            if tab == crate::state::SettingsTab::SystemHelper && s.gui.helper_status.is_none() {
                let _ =
                    s.try_spawn_scan_cmd(TaskSlot::Startup, CoreCommand::GetHelperStatus, false);
            }
            if tab == crate::state::SettingsTab::DaemonStartup
                && s.gui.context_menu_status.is_none()
                && !s.gui.context_menu_busy
            {
                dispatch_live(s, tx, GuiAction::RefreshContextMenus);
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
                    if s.gui.ui_mode != pre.ui_mode {
                        let cfg = s.gui.config.clone();
                        s.spawn_command(
                            TaskSlot::ConfigSave,
                            CoreCommand::SaveConfig(Box::new(cfg)),
                        );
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
                    if s.gui.ui_mode != pre.ui_mode {
                        let cfg = s.gui.config.clone();
                        s.spawn_command(
                            TaskSlot::ConfigSave,
                            CoreCommand::SaveConfig(Box::new(cfg)),
                        );
                    }
                    if sec == GuiSection::Settings {
                        dispatch_live(s, tx, GuiAction::OpenSettingsTab(s.gui.settings_tab));
                    } else {
                        dispatch_live(s, tx, GuiAction::Navigate(sec));
                    }
                }
                CommandPaletteAction::NavigateV13SubView(link) => {
                    let sec = apply_command_palette_v13_deep_link(&mut s.gui, link);
                    if s.gui.ui_mode != pre.ui_mode {
                        let cfg = s.gui.config.clone();
                        s.spawn_command(
                            TaskSlot::ConfigSave,
                            CoreCommand::SaveConfig(Box::new(cfg)),
                        );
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
                        crate::state::CommandPaletteV13DeepLink::HomelabFleet => {
                            dispatch_live(s, tx, GuiAction::RunFleetStatus);
                        }
                    }
                }
                CommandPaletteAction::RunGuidedRecipe(recipe) => {
                    dispatch_live(s, tx, GuiAction::RunGuidedRecipe(recipe));
                }
                CommandPaletteAction::ToggleUiMode => {
                    dispatch_live(s, tx, GuiAction::ToggleUiMode);
                }
                CommandPaletteAction::SwitchTheme(tk) => {
                    s.gui.config.theme = tk;
                    s.gui.settings_draft.theme = tk;
                    tx.set_color_scheme(theme_color_scheme(tk));
                    let cfg = s.gui.config.clone();
                    s.spawn_command(TaskSlot::ConfigSave, CoreCommand::SaveConfig(Box::new(cfg)));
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
                    tx.wake_after_key(WAKE_JOBS_DRAWER, Duration::from_secs(1));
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
                    s.spawn_command(TaskSlot::ConfigSave, CoreCommand::SaveConfig(Box::new(cfg)));
                }
                CommandPaletteAction::ToggleLanguage => {
                    let next = next_language(s.gui.active_lang());
                    s.gui.config.lang = next;
                    s.gui.settings_draft.lang = next;
                    let cfg = s.gui.config.clone();
                    s.spawn_command(TaskSlot::ConfigSave, CoreCommand::SaveConfig(Box::new(cfg)));
                }
                CommandPaletteAction::SampleProcessBandwidth => {
                    dispatch_live(s, tx, GuiAction::Navigate(GuiSection::Monitor));
                    dispatch_live(
                        s,
                        tx,
                        GuiAction::SetMonitorSubView(crate::state::MonitorSubView::Network),
                    );
                    dispatch_live(s, tx, GuiAction::RefreshProcessBandwidth);
                }
                CommandPaletteAction::SampleDeepSensors => {
                    dispatch_live(s, tx, GuiAction::Navigate(GuiSection::Monitor));
                    dispatch_live(
                        s,
                        tx,
                        GuiAction::SetMonitorSubView(crate::state::MonitorSubView::Hardware),
                    );
                    dispatch_live(s, tx, GuiAction::RefreshDeepSensors);
                }
                CommandPaletteAction::ProfileBootTime => {
                    let target_lbl = tr(
                        s.gui.active_lang(),
                        crate::state::MonitorSubView::Automation.i18n_key(),
                    );
                    auto_promote_to_power_for_target(&mut s.gui, target_lbl);
                    s.gui.monitor_subview = crate::state::MonitorSubView::Automation;
                    s.gui.automation_subtab = crate::state::AutomationSubTab::BootProfiler;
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
                    let target_lbl = tr(
                        s.gui.active_lang(),
                        crate::state::MonitorSubView::Automation.i18n_key(),
                    );
                    auto_promote_to_power_for_target(&mut s.gui, target_lbl);
                    s.gui.monitor_subview = crate::state::MonitorSubView::Automation;
                    s.gui.automation_subtab = crate::state::AutomationSubTab::TriggersProBalance;
                    dispatch_live(s, tx, GuiAction::Navigate(GuiSection::Monitor));
                    dispatch_live(s, tx, GuiAction::EvaluateTriggersNow);
                }
            }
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
            } else if s.gui.section == GuiSection::Monitor
                && s.gui.monitor_subview == crate::state::MonitorSubView::Processes
                && let Some(pid) = s.gui.selected_process_pid
            {
                s.spawn_command(
                    TaskSlot::MonitorProcessInspect,
                    CoreCommand::InspectProcessDetail { pid },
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
        GuiAction::ExportViewSnapshot { view, format } => {
            let export_dir = s.gui.resolved_export_dir();
            let prepared =
                crate::export::prepare_view_snapshot_bytes(&s.gui, &export_dir, view, format, true);
            let handle = s.app_handle.clone();
            s.rt_handle.spawn(async move {
                let save_res = match prepared {
                    Ok((dest, bytes)) => tokio::task::spawn_blocking(move || {
                        crate::state::atomic_write_bytes(&dest, &bytes)
                            .map(|()| dest)
                            .map_err(|e| e.to_string())
                    })
                    .await
                    .unwrap_or_else(|e| Err(e.to_string())),
                    Err(err) => Err(err),
                };
                handle.update(move |state: &mut RuneAppState, tx_upd: &mut Tx| {
                    apply_export_snapshot_outcome(&mut state.gui, save_res);
                    schedule_toast_prune(&state.gui, tx_upd);
                });
            });
        }
        other => return DispatchOutcome::Unhandled(other),
    }
    DispatchOutcome::Handled
}

macro_rules! route_step {
    ($call:expr) => {
        match $call {
            DispatchOutcome::Handled => None,
            DispatchOutcome::EarlyReturn => return,
            DispatchOutcome::Unhandled(next) => Some(next),
        }
    };
}

pub(crate) fn dispatch_headless(gui: &mut GuiState, tx: &mut Tx, action: GuiAction) {
    sync::apply_shared_sync_action(gui, &action);
    let mut rem = Some(action);
    if let Some(a) = rem.take() {
        rem = route_step!(try_dispatch_headless(gui, tx, a));
    }
    if let Some(a) = rem.take() {
        rem = route_step!(confirm::try_dispatch_headless(gui, tx, a));
    }
    if let Some(a) = rem.take() {
        rem = route_step!(clean::try_dispatch_headless(gui, a));
    }
    if let Some(a) = rem.take() {
        rem = route_step!(disk::try_dispatch_headless(gui, a));
    }
    if let Some(a) = rem.take() {
        rem = route_step!(recovery::try_dispatch_headless(gui, a));
    }
    if let Some(a) = rem.take() {
        rem = route_step!(monitor::try_dispatch_headless(gui, a));
    }
    if let Some(a) = rem.take() {
        rem = route_step!(agents::try_dispatch_headless(gui, a));
    }
    if let Some(a) = rem.take() {
        rem = route_step!(m3::try_dispatch_headless(gui, tx, a));
    }
    if let Some(a) = rem.take() {
        let _ = route_step!(system::try_dispatch_headless(gui, tx, a));
    }
    gui.maybe_flush_pending_update_popup();
    schedule_toast_prune(gui, tx);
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
            | GuiAction::RequestUninstallApp
            | GuiAction::RequestApplySlimSelected
            | GuiAction::RequestApplyOptimization(_)
            | GuiAction::RunTouchId { dry_run: false, .. }
            | GuiAction::GrantPermission(PermissionId::TouchIdSudo)
    );
    let pre = LivePreSync {
        ui_mode: s.gui.ui_mode,
        large_include_cloud: s.gui.large_include_cloud_placeholders,
        large_scanned_min_age: s.gui.large_files_scanned_min_age,
    };
    sync::apply_shared_sync_action(&mut s.gui, &action);

    let mut rem = Some(action);
    if let Some(a) = rem.take() {
        rem = route_step!(try_dispatch_live(s, tx, &pre, a));
    }
    if let Some(a) = rem.take() {
        rem = route_step!(confirm::try_dispatch_live(s, a));
    }
    if let Some(a) = rem.take() {
        rem = route_step!(clean::try_dispatch_live(s, a));
    }
    if let Some(a) = rem.take() {
        rem = route_step!(disk::try_dispatch_live(s, tx, &pre, a));
    }
    if let Some(a) = rem.take() {
        rem = route_step!(recovery::try_dispatch_live(s, a));
    }
    if let Some(a) = rem.take() {
        rem = route_step!(monitor::try_dispatch_live(s, a));
    }
    if let Some(a) = rem.take() {
        rem = route_step!(agents::try_dispatch_live(s, a));
    }
    if let Some(a) = rem.take() {
        rem = route_step!(m3::try_dispatch_live(s, tx, a));
    }
    if let Some(a) = rem.take() {
        let _ = route_step!(system::try_dispatch_live(s, tx, a));
    }

    let has_elevated_confirm = s
        .gui
        .confirm_modal
        .as_ref()
        .is_some_and(|m| s.gui.confirm_action_requires_elevation(&m.action))
        || s.gui.pending_opt_confirm.as_ref().is_some_and(|rec| {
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
    sync_live_or_tray_wakes(s, tx, Instant::now());
    schedule_toast_prune(&s.gui, tx);
}
