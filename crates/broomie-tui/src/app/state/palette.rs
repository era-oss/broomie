use broomie_core::Language;
use broomie_core::ui_model::{CleanupSortBy, DevSortBy, OrphanSortBy};
use tui_input::Input;

use crate::action::Action;
use crate::i18n::tr;

use super::*;

/// Entry inside the `Ctrl+P` Command Palette.
#[derive(Debug, Clone)]
pub struct PaletteCommand {
    pub id: &'static str,
    pub label: &'static str,
    pub hint: &'static str,
    pub action: Action,
}

/// State of the searchable `Ctrl+P` Command Palette.
#[derive(Debug, Clone)]
pub struct CommandPaletteState {
    pub input: Input,
    pub selected: usize,
    pub commands: Vec<PaletteCommand>,
}

impl Default for CommandPaletteState {
    fn default() -> Self {
        Self::for_language(Language::En)
    }
}

impl CommandPaletteState {
    /// Builds a localized [`CommandPaletteState`] for the given [`Language`].
    pub fn for_language(lang: Language) -> Self {
        Self {
            input: Input::default(),
            selected: 0,
            commands: localized_palette_commands(lang),
        }
    }
}

fn localized_palette_commands(lang: Language) -> Vec<PaletteCommand> {
    vec![
        PaletteCommand {
            id: "scan.smart",
            label: tr(lang, "palette.scan_smart"),
            hint: "s",
            action: Action::TriggerScan,
        },
        PaletteCommand {
            id: "clean.selected",
            label: tr(lang, "palette.clean_selected"),
            hint: "c",
            action: Action::TriggerClean,
        },
        PaletteCommand {
            id: "clean.safe",
            label: tr(lang, "gui.cleaner.clean_safe"),
            hint: "F",
            action: Action::CleanSafeItems,
        },
        PaletteCommand {
            id: "select.safe",
            label: tr(lang, "palette.select_safe"),
            hint: "a",
            action: Action::SelectSafe,
        },
        PaletteCommand {
            id: "tab.dashboard",
            label: tr(lang, "palette.tab_dashboard"),
            hint: "1",
            action: Action::SelectTab(TabId::Dashboard),
        },
        PaletteCommand {
            id: "tab.cleaner",
            label: tr(lang, "palette.tab_cleaner"),
            hint: "2",
            action: Action::SelectTab(TabId::Cleaner),
        },
        PaletteCommand {
            id: "tab.dev",
            label: tr(lang, "palette.tab_dev"),
            hint: "3",
            action: Action::SelectTab(TabId::DevCaches),
        },
        PaletteCommand {
            id: "tab.disk",
            label: tr(lang, "palette.tab_disk"),
            hint: "4",
            action: Action::SelectTab(TabId::Disk),
        },
        PaletteCommand {
            id: "tab.schedules",
            label: tr(lang, "nav.section.schedules"),
            hint: "",
            action: Action::SelectTab(TabId::Schedules),
        },
        PaletteCommand {
            id: "tab.apps",
            label: tr(lang, "palette.tab_apps"),
            hint: "5",
            action: Action::SelectTab(TabId::Apps),
        },
        PaletteCommand {
            id: "tab.optimize",
            label: tr(lang, "palette.tab_optimize"),
            hint: "6",
            action: Action::SelectTab(TabId::Optimize),
        },
        PaletteCommand {
            id: "tab.recovery",
            label: tr(lang, "palette.tab_recovery"),
            hint: "7/R",
            action: Action::SelectTab(TabId::Recovery),
        },
        PaletteCommand {
            id: "tab.monitor",
            label: tr(lang, "palette.tab_monitor"),
            hint: "8",
            action: Action::SelectTab(TabId::Monitor),
        },
        PaletteCommand {
            id: "tab.agents",
            label: tr(lang, "palette.tab_agents"),
            hint: "9",
            action: Action::SelectTab(TabId::Agents),
        },
        PaletteCommand {
            id: "tab.radar",
            label: tr(lang, "palette.tab_radar"),
            hint: "",
            action: Action::SelectTab(TabId::JunkRadar),
        },
        PaletteCommand {
            id: "tab.settings",
            label: tr(lang, "palette.tab_settings"),
            hint: "0 / ,",
            action: Action::SelectTab(TabId::Settings),
        },
        PaletteCommand {
            id: "overlay.logs_jobs",
            label: tr(lang, "tui.palette.open_logs_jobs"),
            hint: "L/F9",
            action: Action::ToggleLogsJobsOverlay,
        },
        PaletteCommand {
            id: "tab.update",
            label: tr(lang, "palette.tab_update"),
            hint: "",
            action: Action::SelectTab(TabId::Update),
        },
        PaletteCommand {
            id: "tab.about",
            label: tr(lang, "palette.tab_about"),
            hint: "",
            action: Action::SelectTab(TabId::About),
        },
        PaletteCommand {
            id: "update.force",
            label: tr(lang, "update.force_btn"),
            hint: "F",
            action: Action::ForceUpdate,
        },
        PaletteCommand {
            id: "recovery.empty_trash",
            label: tr(lang, "tui.state.empty_os_trash_recycle_bin"),
            hint: "E",
            action: Action::RecoveryEmptyTrash,
        },
        PaletteCommand {
            id: "logs.copy_selected",
            label: tr(lang, "tui.state.copy_selected_diagnostic_report"),
            hint: "y",
            action: Action::CopyBugReport,
        },
        PaletteCommand {
            id: "logs.copy_all",
            label: tr(lang, "tui.state.copy_all_visible_diagnostic_logs"),
            hint: "Y",
            action: Action::CopyAllBugReports,
        },
        PaletteCommand {
            id: "logs.save_report",
            label: tr(lang, "logs.save_report"),
            hint: "e",
            action: Action::SaveDiagnosticReport,
        },
        PaletteCommand {
            id: "logs.clear",
            label: tr(lang, "palette.logs_clear"),
            hint: "x",
            action: Action::ClearDiagnosticLogs,
        },
        PaletteCommand {
            id: "toasts.dismiss",
            label: tr(lang, "palette.toasts_dismiss"),
            hint: "d",
            action: Action::DismissToasts,
        },
        PaletteCommand {
            id: "agents.reap_orphans",
            label: tr(lang, "palette.agents_reap_orphans"),
            hint: "R",
            action: Action::ReapAllOrphans,
        },
        PaletteCommand {
            id: "radar.snapshot",
            label: tr(lang, "palette.radar_snapshot"),
            hint: "n",
            action: Action::TakeSnapshot,
        },
        PaletteCommand {
            id: "radar.timer_install",
            label: tr(lang, "palette.radar_timer_install"),
            hint: "i",
            action: Action::InstallRadarTimer,
        },
        PaletteCommand {
            id: "radar.timer_uninstall",
            label: tr(lang, "palette.radar_timer_uninstall"),
            hint: "u",
            action: Action::UninstallRadarTimer,
        },
        PaletteCommand {
            id: "config.save",
            label: tr(lang, "palette.config_save"),
            hint: "S",
            action: Action::SaveConfig,
        },
        PaletteCommand {
            id: "hygiene.dev_sweep_toggle",
            label: tr(lang, "hygiene.palette_toggle"),
            hint: "n",
            action: Action::ToggleDevCacheSweepSchedule,
        },
        PaletteCommand {
            id: "hygiene.dev_sweep_run",
            label: tr(lang, "hygiene.palette_run"),
            hint: "p",
            action: Action::RunDevCacheSweep { dry_run: false },
        },
        PaletteCommand {
            id: "hygiene.dev_sweep_dry",
            label: tr(lang, "hygiene.palette_dry"),
            hint: "P",
            action: Action::RunDevCacheSweep { dry_run: true },
        },
        PaletteCommand {
            id: "ui.theme",
            label: tr(lang, "palette.ui_theme"),
            hint: "t",
            action: Action::CycleTheme,
        },
        PaletteCommand {
            id: "ui.lang",
            label: tr(lang, "palette.ui_lang"),
            hint: "L",
            action: Action::CycleLanguage,
        },
        PaletteCommand {
            id: "ui.icons",
            label: tr(lang, "palette.ui_icons"),
            hint: "I",
            action: Action::CycleIconSet,
        },
        PaletteCommand {
            id: "ui.focus",
            label: tr(lang, "palette.ui_focus"),
            hint: "w",
            action: Action::ToggleFocusPane,
        },
        PaletteCommand {
            id: "ui.help",
            label: tr(lang, "palette.ui_help"),
            hint: "?",
            action: Action::ToggleHelp,
        },
        PaletteCommand {
            id: "tools.sentinel_toggle",
            label: tr(lang, "palette.sentinel_toggle"),
            hint: "W",
            action: Action::ToggleSentinelService,
        },
        PaletteCommand {
            id: "tools.autostart_toggle",
            label: tr(lang, "palette.autostart_toggle"),
            hint: "",
            action: Action::ToggleAutoStart,
        },
        PaletteCommand {
            id: "disk.snapshot_save",
            label: tr(lang, "snapshot.save"),
            hint: "n",
            action: Action::SaveDiskSnapshot,
        },
        PaletteCommand {
            id: "disk.snapshot_list",
            label: tr(lang, "snapshot.list"),
            hint: "",
            action: Action::ListDiskSnapshots,
        },
        PaletteCommand {
            id: "disk.snapshot_diff",
            label: tr(lang, "snapshot.diff"),
            hint: "D",
            action: Action::DiffDiskSnapshots,
        },
        PaletteCommand {
            id: "disk.snapshot_export",
            label: tr(lang, "snapshot.export_ncdu"),
            hint: "E",
            action: Action::ExportDiskSnapshotNcdu,
        },
        PaletteCommand {
            id: "plan.generate",
            label: tr(lang, "plan.title"),
            hint: "P",
            action: Action::GenerateCleanupPlan,
        },
        PaletteCommand {
            id: "cleaner.os_traces",
            label: tr(lang, "privacy.os_traces"),
            hint: "x",
            action: Action::ScanOsTraces,
        },
        PaletteCommand {
            id: "cleaner.sort_cycle",
            label: tr(lang, "tui.state.cleaner_cycle_sort_size_name"),
            hint: "o",
            action: Action::CycleCleanupSort,
        },
        PaletteCommand {
            id: "cleaner.sort_dir",
            label: tr(lang, "tui.state.cleaner_toggle_sort_direction_asc"),
            hint: "O",
            action: Action::ToggleCleanupSortDir,
        },
        PaletteCommand {
            id: "dev.sort_cycle",
            label: tr(lang, "tui.state.developer_cleanup_cycle_sort_size"),
            hint: "o",
            action: Action::CycleDevSort,
        },
        PaletteCommand {
            id: "dev.sort_dir",
            label: tr(lang, "tui.state.developer_cleanup_toggle_sort_direct"),
            hint: "O",
            action: Action::ToggleDevSortDir,
        },
        PaletteCommand {
            id: "cleaner.sort_size",
            label: tr(lang, "tui_m.palette_cleaner_sort_size"),
            hint: "",
            action: Action::SetCleanerItemsSort(CleanupSortBy::Size),
        },
        PaletteCommand {
            id: "domains.sort_size",
            label: tr(lang, "tui_m.palette_domains_sort_size"),
            hint: "",
            action: Action::SetDomainSort(DomainSortBy::Size),
        },
        PaletteCommand {
            id: "dev.sort_size",
            label: tr(lang, "tui.state.developer_cleanup_sort_by_size"),
            hint: "",
            action: Action::SetDevSort(DevSortBy::Size),
        },
        PaletteCommand {
            id: "orphans.sort_cycle",
            label: tr(lang, "tui.state.orphaned_app_data_cycle_sort"),
            hint: "o",
            action: Action::CycleOrphanSort,
        },
        PaletteCommand {
            id: "orphans.sort_dir",
            label: tr(lang, "tui.state.orphaned_app_data_toggle_sort"),
            hint: "O",
            action: Action::ToggleOrphanSortDir,
        },
        PaletteCommand {
            id: "orphans.sort_size",
            label: tr(lang, "tui_m.palette_orphans_sort_size"),
            hint: "",
            action: Action::SetOrphanSort(OrphanSortBy::Size),
        },
        PaletteCommand {
            id: "ai.models",
            label: tr(lang, "ai_models.title"),
            hint: "",
            action: Action::ScanAiModels,
        },
        PaletteCommand {
            id: "ai.dedupe",
            label: tr(lang, "ai_models.dedupe_reflink"),
            hint: "f",
            action: Action::DedupeAiModelsReflink,
        },
        PaletteCommand {
            id: "agent_store.scan",
            label: tr(lang, "agent_storage.title"),
            hint: "",
            action: Action::ScanAgentStorage,
        },
        PaletteCommand {
            id: "git.hygiene",
            label: tr(lang, "git_hygiene.title"),
            hint: "",
            action: Action::ScanGitHygiene,
        },
        PaletteCommand {
            id: "infra.mobile_sdk",
            label: tr(lang, "dev_infra.mobile_sdk"),
            hint: "",
            action: Action::ScanDevInfra,
        },
        PaletteCommand {
            id: "dev.nix_gcroots",
            label: tr(lang, "tui_m.nix.title"),
            hint: "N",
            action: Action::InspectNixGcRoots,
        },
        PaletteCommand {
            id: "monitor.disk_forecast",
            label: tr(lang, "tui_m.forecast.title"),
            hint: "D",
            action: Action::ForecastDiskExhaustion,
        },
        PaletteCommand {
            id: "monitor.storage_pools",
            label: tr(lang, "tui_m.pools.title"),
            hint: "Z",
            action: Action::InspectStoragePools,
        },
        PaletteCommand {
            id: "homelab.fleet_status",
            label: tr(lang, "tui_m.fleet.title"),
            hint: "Y",
            action: Action::RunFleetStatus,
        },
        PaletteCommand {
            id: "homelab.fleet_proposals",
            label: tr(lang, "tui_m.fleet.proposals_action"),
            hint: "Q",
            action: Action::RunFleetProposals,
        },
        PaletteCommand {
            id: "tools.persistence",
            label: tr(lang, "persistence.title"),
            hint: "",
            action: Action::AuditPersistence,
        },
        PaletteCommand {
            id: "recovery.unlock_volume",
            label: tr(lang, "unlock.title"),
            hint: "z",
            action: Action::RecoveryPromptUnlockVolume,
        },
        PaletteCommand {
            id: "recovery.macb_timeline",
            label: tr(lang, "forensics.macb_title"),
            hint: "B",
            action: Action::RecoveryBuildMacbTimeline,
        },
        PaletteCommand {
            id: "recovery.keyword_search",
            label: tr(lang, "forensics.keyword_title"),
            hint: "Q",
            action: Action::RecoveryPromptKeywordSearch,
        },
        PaletteCommand {
            id: "recovery.acr_stitch",
            label: tr(lang, "acr.title"),
            hint: "A",
            action: Action::RecoveryPromptAcrStitch,
        },
        PaletteCommand {
            id: "recovery.virtual_raid",
            label: tr(lang, "raid.title"),
            hint: "V",
            action: Action::RecoveryPromptVirtualRaid,
        },
        PaletteCommand {
            id: "recovery.evacuate_plan",
            label: tr(lang, "evac.wizard_title"),
            hint: "J",
            action: Action::RecoveryPromptEvacuationPlan,
        },
        PaletteCommand {
            id: "monitor.smart_story",
            label: tr(lang, "smart_story.title"),
            hint: "m",
            action: Action::ProbeSmartStoryAndBenchmark,
        },
        PaletteCommand {
            id: "monitor.ssd_read_benchmark",
            label: tr(lang, "smart_story.run_bench_btn"),
            hint: "B",
            action: Action::ProbeSsdReadBenchmark,
        },
        PaletteCommand {
            id: "monitor.ecmp_traceroute",
            label: tr(lang, "ecmp.title"),
            hint: "U",
            action: Action::PromptEcmpTraceroute,
        },
        PaletteCommand {
            id: "monitor.prometheus",
            label: tr(lang, "prometheus.title"),
            hint: "K",
            action: Action::PreviewPrometheusMetrics,
        },
        PaletteCommand {
            id: "disk.remote_ssh",
            label: tr(lang, "homelab.ssh_analyze_title"),
            hint: "U",
            action: Action::PromptRemoteDiskSsh,
        },
        PaletteCommand {
            id: "tools.persistence_hide_os",
            label: tr(lang, "persistence.hide_verified_os"),
            hint: "v",
            action: Action::TogglePersistenceHideVerifiedOs,
        },
        PaletteCommand {
            id: "tools.persistence_vt",
            label: tr(lang, "persistence.vt_lookup"),
            hint: "V",
            action: Action::LookupVirusTotalHash,
        },
        PaletteCommand {
            id: "tools.secret_audit",
            label: tr(lang, "privacy.secret_audit"),
            hint: "",
            action: Action::AuditSecretHygiene,
        },
        PaletteCommand {
            id: "tools.fix_ssh_perms",
            label: tr(lang, "privacy.fix_ssh_perms"),
            hint: "f",
            action: Action::FixSshKeyPermissions,
        },
        PaletteCommand {
            id: "tools.privacy_permissions",
            label: tr(lang, "privacy.permissions_audit"),
            hint: "",
            action: Action::AuditPrivacyPermissions,
        },
        PaletteCommand {
            id: "tools.scrub_metadata",
            label: tr(lang, "privacy.scrub_metadata"),
            hint: "x",
            action: Action::ScrubFileMetadata,
        },
        // v0.5.0 actions
        PaletteCommand {
            id: "disk.space_breakdown",
            label: tr(lang, "space_lens.breakdown_title"),
            hint: "v",
            action: Action::InspectVolumeSpaceBreakdown,
        },
        PaletteCommand {
            id: "disk.color_mode",
            label: tr(lang, "space_lens.color_by_type"),
            hint: "c",
            action: Action::CycleDiskColorMode,
        },
        PaletteCommand {
            id: "disk.basket_add",
            label: tr(lang, "space_lens.basket_add"),
            hint: "a",
            action: Action::BasketAddFocused,
        },
        PaletteCommand {
            id: "disk.basket_execute",
            label: tr(lang, "space_lens.basket_execute"),
            hint: "B",
            action: Action::BasketConfirmClean,
        },
        PaletteCommand {
            id: "disk.basket_clear",
            label: tr(lang, "space_lens.basket_clear"),
            hint: "X",
            action: Action::BasketClear,
        },
        PaletteCommand {
            id: "tools.upgrades",
            label: tr(lang, "upgrade.title"),
            hint: "",
            action: Action::OpenUpgradesSubView,
        },
        PaletteCommand {
            id: "tools.upgrade_preview",
            label: tr(lang, "upgrade.preview_plan"),
            hint: "r",
            action: Action::PlanUniversalUpgrade,
        },
        PaletteCommand {
            id: "tools.upgrade_apply",
            label: tr(lang, "upgrade.apply_ready"),
            hint: "Enter",
            action: Action::ApplyUniversalUpgrade,
        },
        PaletteCommand {
            id: "tools.bundle_export",
            label: tr(lang, "upgrade.bundle_export"),
            hint: "e",
            action: Action::ExportMachineBundle,
        },
        PaletteCommand {
            id: "recovery.ddrescue",
            label: tr(lang, "recovery.ddrescue.title"),
            hint: "D",
            action: Action::RecoveryCreateDdrescueImage,
        },
        PaletteCommand {
            id: "recovery.partitions_search",
            label: tr(lang, "recovery.partitions.search"),
            hint: "P",
            action: Action::RecoverySearchLostPartitions,
        },
        PaletteCommand {
            id: "recovery.partitions_scan",
            label: tr(lang, "recovery.partitions.virtual_scan"),
            hint: "v",
            action: Action::RecoveryScanSelectedPartition,
        },
        PaletteCommand {
            id: "monitor.processes",
            label: tr(lang, "monitor.tab.processes"),
            hint: "t/i",
            action: Action::SelectMonitorSubView(MonitorSubView::Processes),
        },
        PaletteCommand {
            id: "monitor.hardware",
            label: tr(lang, "telemetry.sensors.title"),
            hint: "",
            action: Action::SelectMonitorSubView(MonitorSubView::Hardware),
        },
        PaletteCommand {
            id: "monitor.network",
            label: tr(lang, "telemetry.bandwidth.title"),
            hint: "",
            action: Action::SelectMonitorSubView(MonitorSubView::Network),
        },
        PaletteCommand {
            id: "monitor.automation",
            label: tr(lang, "telemetry.boot.title"),
            hint: "",
            action: Action::SelectMonitorSubView(MonitorSubView::Automation),
        },
        PaletteCommand {
            id: "monitor.export_json",
            label: tr(lang, "monitor.export_json_btn"),
            hint: "J",
            action: Action::ExportMonitorSnapshot(broomie_core::MonitorExportFormat::Json),
        },
        PaletteCommand {
            id: "monitor.export_markdown",
            label: tr(lang, "monitor.export_md_btn"),
            hint: "C-e",
            action: Action::ExportMonitorSnapshot(broomie_core::MonitorExportFormat::Markdown),
        },
        PaletteCommand {
            id: "monitor.otlp_push_now",
            label: tr(lang, "otlp.push_now_btn"),
            hint: "O",
            action: Action::PushOtlpMetricsNow,
        },
        PaletteCommand {
            id: "monitor.test_alert_sinks",
            label: tr(lang, "alert_sinks.test_btn"),
            hint: "W",
            action: Action::TestAlertSinksNow,
        },
        PaletteCommand {
            id: "monitor.toggle_pin_proc",
            label: tr(lang, "monitor.pin_btn"),
            hint: "*",
            action: Action::TogglePinSelectedMonitorProcess,
        },
        PaletteCommand {
            id: "monitor.toggle_listening_ports",
            label: tr(lang, "network.listening_ports_title"),
            hint: "L",
            action: Action::ToggleMonitorNetworkPortsView,
        },
        PaletteCommand {
            id: "monitor.export_boot_csv",
            label: tr(lang, "telemetry.boot.export_csv"),
            hint: "X",
            action: Action::ExportBootProfileCsv,
        },
        PaletteCommand {
            id: "monitor.preset.dev_heavy",
            label: tr(lang, "monitor.preset.dev_heavy"),
            hint: "Alt+2",
            action: Action::ApplyNamedMonitorPreset(crate::app::MonitorPreset::DevHeavy),
        },
        PaletteCommand {
            id: "monitor.preset.network_debug",
            label: tr(lang, "monitor.preset.network_debug"),
            hint: "Alt+4",
            action: Action::ApplyNamedMonitorPreset(crate::app::MonitorPreset::NetworkDebug),
        },
        PaletteCommand {
            id: "monitor.preset.thermal_battery",
            label: tr(lang, "monitor.preset.thermal_battery"),
            hint: "Alt+5",
            action: Action::ApplyNamedMonitorPreset(crate::app::MonitorPreset::ThermalBattery),
        },
        PaletteCommand {
            id: "monitor.preset.compact",
            label: tr(lang, "monitor.preset.compact"),
            hint: "Alt+1",
            action: Action::ApplyNamedMonitorPreset(crate::app::MonitorPreset::Compact),
        },
        // v0.6.0 actions
        PaletteCommand {
            id: "analytics.space",
            label: tr(lang, "analytics.title"),
            hint: "",
            action: Action::RefreshSpaceAnalytics,
        },
        PaletteCommand {
            id: "smart_care.context",
            label: tr(lang, "tui.state.smart_care_context"),
            hint: "",
            action: Action::EvaluateSmartCareContext,
        },
        PaletteCommand {
            id: "recovery.vault",
            label: tr(lang, "vault.title"),
            hint: "",
            action: Action::OpenRecoveryVault,
        },
        PaletteCommand {
            id: "tools.install_traces",
            label: tr(lang, "install_trace.title"),
            hint: "b",
            action: Action::OpenInstallTraces,
        },
        PaletteCommand {
            id: "tools.install_baseline",
            label: tr(lang, "install_trace.capture_before"),
            hint: "b",
            action: Action::CaptureInstallBaseline,
        },
        PaletteCommand {
            id: "tools.install_diff",
            label: tr(lang, "install_trace.diff_after"),
            hint: "D",
            action: Action::DiffInstallTrace,
        },
        PaletteCommand {
            id: "disk.pkg_lens",
            label: tr(lang, "pkg_lens.title"),
            hint: "P",
            action: Action::InspectPackageDiskOwnership,
        },
        PaletteCommand {
            id: "recovery.mp4_repair",
            label: tr(lang, "recovery.mp4_repair.title"),
            hint: "M",
            action: Action::RecoveryRepairMp4,
        },
        PaletteCommand {
            id: "elevation.lock_session",
            label: tr(lang, "elevation.session.lock_btn"),
            hint: "K",
            action: Action::ClearSessionElevationPassword,
        },
        PaletteCommand {
            id: "agents.sub_usage",
            label: tr(lang, "tui_m.palette_agents_sub_usage"),
            hint: "",
            action: Action::SelectAgentsSubView(AgentsSubView::UsageCost),
        },
        PaletteCommand {
            id: "agents.sub_mcp",
            label: tr(lang, "tui_m.palette_agents_sub_mcp"),
            hint: "",
            action: Action::SelectAgentsSubView(AgentsSubView::McpSecurity),
        },
        PaletteCommand {
            id: "recovery.vault_restore",
            label: tr(lang, "vault.restore"),
            hint: "Enter/c",
            action: Action::RecoveryVaultRestore,
        },
        // v0.13.0 actions
        PaletteCommand {
            id: "monitor.network_intel",
            label: tr(lang, "net_tm.title"),
            hint: "p 8",
            action: Action::SelectMonitorSubView(MonitorSubView::Network),
        },
        PaletteCommand {
            id: "monitor.triggers_locks",
            label: tr(lang, "triggers.title"),
            hint: "p 9",
            action: Action::SelectMonitorSubView(MonitorSubView::Automation),
        },
        PaletteCommand {
            id: "monitor.app_groups",
            label: tr(lang, "app_group.view_apps"),
            hint: "g",
            action: Action::ToggleMonitorAppGroups,
        },
        PaletteCommand {
            id: "monitor.locks_inspect",
            label: tr(lang, "locks.title"),
            hint: "f",
            action: Action::PromptInspectFileLocks,
        },
        PaletteCommand {
            id: "monitor.probalance_run",
            label: tr(lang, "probalance.run_pass_btn"),
            hint: "P",
            action: Action::RunProBalancePass { dry_run: false },
        },
        PaletteCommand {
            id: "cleaner.emit_script",
            label: tr(lang, "cleaner.emit_script_btn"),
            hint: "K",
            action: Action::PromptEmitCleanupScript,
        },
        PaletteCommand {
            id: "cleaner.import_winapp2",
            label: tr(lang, "winapp2.import_btn"),
            hint: "Y",
            action: Action::PromptImportWinapp2Ini,
        },
        PaletteCommand {
            id: "cleaner.wipe_free",
            label: tr(lang, "cleaner.wipe_free_title"),
            hint: "W",
            action: Action::PromptWipeFreeSpace,
        },
        PaletteCommand {
            id: "security.pup_scan",
            label: tr(lang, "pup.title"),
            hint: "Z",
            action: Action::ScanPupThreats,
        },
        PaletteCommand {
            id: "apps.hunter_pick",
            label: tr(lang, "uninstaller.hunter_btn"),
            hint: "H",
            action: Action::PickWindowTarget,
        },
        PaletteCommand {
            id: "recovery.quarantine",
            label: tr(lang, "quarantine.title"),
            hint: "",
            action: Action::OpenQuarantineVault,
        },
        PaletteCommand {
            id: "ui.toggle_mode",
            label: tr(lang, "gui.palette.toggle_ui_mode"),
            hint: "F8",
            action: Action::ToggleUiMode,
        },
        PaletteCommand {
            id: "disk.snapshot_export_ncdu2",
            label: tr(lang, "snapshot.export_ncdu"),
            hint: "J",
            action: Action::ExportDiskSnapshotNcdu2,
        },
        PaletteCommand {
            id: "settings.datasets",
            label: tr(lang, "tui.settings.datasets"),
            hint: "",
            action: Action::SelectTab(TabId::Settings),
        },
    ]
}

impl AppState {
    pub fn filtered_palette_commands(&self) -> Vec<&PaletteCommand> {
        let Some(palette) = &self.command_palette else {
            return Vec::new();
        };
        let needle = palette.input.value().trim().to_ascii_lowercase();
        palette
            .commands
            .iter()
            .filter(|cmd| {
                needle.is_empty()
                    || cmd.label.to_ascii_lowercase().contains(&needle)
                    || cmd.id.to_ascii_lowercase().contains(&needle)
            })
            .collect()
    }
}
