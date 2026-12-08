#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::Arc;

use broomie_core::analyzer::LargeOldFilter;
use broomie_core::monitor::HealthGrade;
use broomie_core::platform::ElevationCredential;
use broomie_core::{
    CoreBackend, CoreCommand, CoreEvent, Language, MockCoreBackend, OptimizationAction,
    OptimizationOutcome, ScanProfile, ThemeKind,
};
use broomie_tui::{
    APPS_UPGRADES_SUBVIEWS, Action, AgentsSubView, AppState, CleanerSubView, ConfirmAction,
    ConfirmModal, DevSubView, DiskSubView, ElevationModal, ElevationTarget, FocusPane, LayoutTier,
    LogsJobsOverlayTab, MonitorSubView, RadarSubView, RecoverySubView, SYSTEM_SETTINGS_SUBVIEWS,
    StatusLevel, TabId, ThemePalette, ToolsSubView, TuiEffect, map_key_event, render_app,
};
use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use ratatui::Terminal;
use ratatui::backend::TestBackend;
use ratatui::buffer::Buffer;
use ratatui::style::Color;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

const VIEWPORTS: [(u16, u16); 3] = [(80, 24), (120, 35), (160, 45)];

const FORBIDDEN_DEBUG_STRINGS: &[&str] = &[
    "Linux(",
    "Windows {",
    "MacOs {",
    "CliCommand {",
    "FileDelete",
    ":[3000",
    "SystemdUser",
    "XdgAutostart",
    "OptimizationCategory::",
    "OptimizationSeverity::",
    "OptimizationRisk::",
    "HealthGrade::",
    "MediaKind::",
    "MediaDuplicateReport",
    "BrokenFilesReport",
    "SentinelStatus",
    "SentinelEventRecord",
    "AutoStartBackend::",
    "AutoStartMode::",
    "AutoStartStatus",
    "LinuxXdgAutostart",
    "MacOsLaunchAgent",
    "WindowsRegistryRun",
    "BackendMode::",
    "BackendRuntimeInfo",
    "Daemon {",
    "StandaloneBinary",
    "PackagedBundle",
    "AcpAdapter",
    "SandboxRuntime",
    "AgentDaemon",
    "AgentHook",
    "AgentMcpPlaintextSecret",
    "WeakAgentAuthPermissions",
    "AgentDangerousAutoApprove",
    "UntrustedAgentMcpOrHook",
    "InstallSnapshot",
    "InstallDiffReport",
    "VaultEntryRecord",
    "Mp4RepairReport",
    "SpaceReclaimedAnalytics",
    "SmartCareContextEvaluation",
    "PackageOwnershipReport",
];

fn buffer_to_string(buf: &Buffer) -> String {
    let area = buf.area;
    let mut out = String::new();
    for y in area.y..area.bottom() {
        for x in area.x..area.right() {
            out.push_str(buf[(x, y)].symbol());
        }
        out.push('\n');
    }
    out
}

fn draw_to_string(state: &mut AppState, width: u16, height: u16) -> (Buffer, String) {
    let backend = TestBackend::new(width, height);
    let mut terminal = Terminal::new(backend).expect("create TestBackend terminal");
    terminal
        .draw(|frame| render_app(frame, state))
        .expect("draw must not fail");
    let buf = terminal.backend().buffer().clone();
    let txt = buffer_to_string(&buf);
    (buf, txt)
}

async fn dispatch_into_state(
    backend: &Arc<dyn CoreBackend>,
    state: &mut AppState,
    cmd: CoreCommand,
) -> Result<(), broomie_core::BroomieError> {
    let (tx, mut rx) = mpsc::channel(64);
    let cancel = CancellationToken::new();
    let res = backend.execute(cmd, tx, cancel).await;
    while let Ok(evt) = rx.try_recv() {
        state.apply_event(evt);
    }
    res
}

async fn run_effects(
    backend: &Arc<dyn CoreBackend>,
    state: &mut AppState,
    effects: Vec<TuiEffect>,
) -> Vec<Result<(), broomie_core::BroomieError>> {
    let mut results = Vec::new();
    let mut queue = std::collections::VecDeque::from(effects);
    while let Some(effect) = queue.pop_front() {
        match effect {
            TuiEffect::DispatchCore(cmd) => {
                results.push(dispatch_into_state(backend, state, cmd).await);
            }
            TuiEffect::ProbePasswordlessElevation { probe_gen } => {
                let active = backend.has_passwordless_elevation();
                state.apply_passwordless_probe_result(probe_gen, active);
            }
            TuiEffect::ResolveElevationAfterConfirm(modal) => {
                let active = backend.has_passwordless_elevation();
                queue.extend(state.apply_elevation_confirm_resolution(*modal, active));
            }
            _ => {}
        }
    }
    results
}

async fn populated_state_with(backend: Arc<dyn CoreBackend>) -> (Arc<dyn CoreBackend>, AppState) {
    let mut state = AppState::new(
        backend.profile(),
        backend.config(),
        backend.paths(),
        Some(TabId::Dashboard),
    );
    let cmds = vec![
        CoreCommand::DetectPlatform,
        CoreCommand::SampleResources,
        CoreCommand::SampleHardwareHealth,
        CoreCommand::SampleProcessNetwork { top: 10 },
        CoreCommand::SampleProcessBandwidth {
            enable_packet_probe: Some(true),
        },
        CoreCommand::SampleDeepSensors,
        CoreCommand::ProfileBootTime,
        CoreCommand::InspectVolumeSpaceBreakdown {
            root: backend.paths().home,
            scanned_bytes: 2_100 * 1024 * 1024,
            cloud_apparent_bytes: 0,
        },
        CoreCommand::PlanUniversalUpgrade {
            policy_override: None,
        },
        CoreCommand::ExportMachineBundle { out_path: None },
        CoreCommand::SearchLostPartitions {
            source_path: backend.paths().home.join("disk.img"),
        },
        CoreCommand::ScanCleaners {
            profile: ScanProfile::Deep,
            filter: None,
            idle_days_override: None,
            include_recent_projects: true,
            sweep_days: None,
        },
        CoreCommand::ScanAgents,
        CoreCommand::ScanDisk {
            root: backend.paths().home,
            max_depth: Some(3),
        },
        CoreCommand::ListHiddenSpaceInsights,
        CoreCommand::FindLargeOld {
            root: backend.paths().home,
            filter: LargeOldFilter {
                min_size_bytes: 1024,
                min_age_days: Some(30),
                top: 10,
                include_cloud_placeholders: false,
            },
        },
        CoreCommand::FindDuplicates {
            root: backend.paths().home,
            min_size_bytes: 1024,
            include_empty_broken: true,
        },
        CoreCommand::FindMediaDuplicates {
            root: backend.paths().home,
            max_hamming_distance: 6,
            include_video: false,
        },
        CoreCommand::ScanBrokenFiles {
            root: backend.paths().home,
            check_bad_extensions: true,
        },
        CoreCommand::GenerateJunkReport { since_hours: 24 },
        CoreCommand::ListAuditLogs { limit: 20 },
        CoreCommand::FindAppRemnants { app_filter: None },
        CoreCommand::ScanOrphanedAppData,
        CoreCommand::ScanOutdatedPackages,
        CoreCommand::ListStartup,
        CoreCommand::SentinelStatus,
        CoreCommand::ListSentinelEvents { limit: 20 },
        CoreCommand::GetAutoStartStatus,
        CoreCommand::ScanOptimizations,
        CoreCommand::ListDiagnosticLogs { limit: 50 },
        CoreCommand::CheckUpdate {
            repo: broomie_core::DEFAULT_UPDATE_REPO.to_string(),
            target_package: broomie_core::UpdatePackage::Cli,
            force: false,
            current_version: None,
        },
        CoreCommand::GenerateCleanupPlan {
            profile: ScanProfile::Deep,
            deletion_mode: broomie_core::DeletionMode::Trash,
            filter: None,
        },
        CoreCommand::ScanAiModels,
        CoreCommand::ScanAgentStorage,
        CoreCommand::ScanGitHygiene {
            roots: vec![backend.paths().home],
        },
        CoreCommand::ScanDevInfra,
        CoreCommand::AuditPersistence {
            hide_verified_os: false,
        },
        CoreCommand::ScanOsTraces,
        CoreCommand::AuditSecretHygiene { max_files: 200 },
        CoreCommand::AuditPrivacyPermissions,
        CoreCommand::ListInstallTraces { limit: 20 },
        CoreCommand::ListVaultEntries { limit: 20 },
        CoreCommand::GetSpaceReclaimedAnalytics { days: 30 },
        CoreCommand::EvaluateSmartCareContext {
            policy_override: None,
        },
        CoreCommand::InspectPackageDiskOwnership {
            root: backend.paths().home,
            max_files: 1000,
        },
        CoreCommand::ScanCloudStorage,
        CoreCommand::InspectBrowserDomainStorage,
    ];
    for cmd in cmds {
        dispatch_into_state(&backend, &mut state, cmd)
            .await
            .unwrap();
    }
    (backend, state)
}

fn assert_chrome_geometry(state: &AppState, width: u16) {
    assert_eq!(
        state.tab_bar_areas.len(),
        TabId::ALL.len(),
        "all {} tabs must have hit areas at width={width}",
        TabId::ALL.len()
    );
    if width >= 120 {
        assert_eq!(state.last_layout_tier, LayoutTier::Wide);
        let first_x = state.tab_bar_areas[0].1.x;
        let mut prev_y: Option<u16> = None;
        for (tab, rect) in &state.tab_bar_areas {
            assert_eq!(
                rect.x, first_x,
                "rail tab {tab:?} must share x={first_x} at width={width}"
            );
            if let Some(py) = prev_y {
                assert!(
                    rect.y > py,
                    "rail tab {tab:?} y={} must increase above prev_y={py}",
                    rect.y
                );
            }
            prev_y = Some(rect.y);
        }
    } else {
        assert_eq!(state.last_layout_tier, LayoutTier::Compact);
        let first_y = state.tab_bar_areas[0].1.y;
        let mut prev_x: Option<u16> = None;
        for (tab, rect) in &state.tab_bar_areas {
            assert_eq!(
                rect.y, first_y,
                "header tab {tab:?} must share y={first_y} at width={width}"
            );
            if let Some(px) = prev_x {
                assert!(
                    rect.x > px,
                    "header tab {tab:?} x={} must increase after prev_x={px}",
                    rect.x
                );
            }
            prev_x = Some(rect.x);
        }
    }
}

fn assert_no_debug_leaks(txt: &str, context: &str) {
    for needle in FORBIDDEN_DEBUG_STRINGS {
        assert!(
            !txt.contains(needle),
            "Raw Rust Debug leak `{needle}` found in {context}:\n{txt}"
        );
    }
}

fn srgb_channel_to_linear(c: u8) -> f64 {
    let s = f64::from(c) / 255.0;
    if s <= 0.04045 {
        s / 12.92
    } else {
        ((s + 0.055) / 1.055).powf(2.4)
    }
}

fn relative_luminance(color: Color) -> f64 {
    match color {
        Color::Rgb(r, g, b) => {
            0.2126 * srgb_channel_to_linear(r)
                + 0.7152 * srgb_channel_to_linear(g)
                + 0.0722 * srgb_channel_to_linear(b)
        }
        other => panic!("Expected Color::Rgb for luminance calculation, got {other:?}"),
    }
}

fn wcag_contrast_ratio(a: Color, b: Color) -> f64 {
    let la = relative_luminance(a);
    let lb = relative_luminance(b);
    let (hi, lo) = if la >= lb { (la, lb) } else { (lb, la) };
    (hi + 0.05) / (lo + 0.05)
}

#[tokio::test]
async fn phase_d_visual_geometry_i18n_and_debug_leak_matrix() {
    let mock_empty = MockCoreBackend::new();
    let mut empty_state = AppState::new(
        mock_empty.profile(),
        mock_empty.config(),
        mock_empty.paths(),
        Some(TabId::Dashboard),
    );
    let (_backend, mut pop_state) = populated_state_with(Arc::new(MockCoreBackend::new())).await;

    for lang in [Language::En, Language::Vi] {
        empty_state.language = lang;
        pop_state.language = lang;

        for &(w, h) in &VIEWPORTS {
            // Empty state across all 9 tabs + subviews
            for tab in TabId::ALL {
                empty_state.active_tab = tab;
                empty_state.focus_pane = FocusPane::Master;
                match tab {
                    TabId::Disk => {
                        for sub in [
                            DiskSubView::Tree,
                            DiskSubView::LargeOld,
                            DiskSubView::Duplicates,
                            DiskSubView::Basket,
                            DiskSubView::Insights,
                        ] {
                            empty_state.disk_subview = sub;
                            let (_buf, txt) = draw_to_string(&mut empty_state, w, h);
                            assert_chrome_geometry(&empty_state, w);
                            assert_no_debug_leaks(
                                &txt,
                                &format!("empty {tab:?}/{sub:?} {lang:?} {w}x{h}"),
                            );
                        }
                    }
                    TabId::Agents => {
                        for sub_agent in [AgentsSubView::Agents, AgentsSubView::JunkRadar] {
                            empty_state.agents_subview = sub_agent;
                            if sub_agent == AgentsSubView::JunkRadar {
                                for sub in [
                                    RadarSubView::Writers,
                                    RadarSubView::Growth,
                                    RadarSubView::Audit,
                                ] {
                                    empty_state.radar_subview = sub;
                                    let (_buf, txt) = draw_to_string(&mut empty_state, w, h);
                                    assert_chrome_geometry(&empty_state, w);
                                    assert_no_debug_leaks(
                                        &txt,
                                        &format!("empty {tab:?}/{sub:?} {lang:?} {w}x{h}"),
                                    );
                                }
                            } else {
                                let (_buf, txt) = draw_to_string(&mut empty_state, w, h);
                                assert_chrome_geometry(&empty_state, w);
                                assert_no_debug_leaks(
                                    &txt,
                                    &format!("empty {tab:?} {lang:?} {w}x{h}"),
                                );
                            }
                        }
                        empty_state.agents_subview = AgentsSubView::Agents;
                    }
                    TabId::Cleaner => {
                        for sub in [
                            CleanerSubView::Items,
                            CleanerSubView::OsTraces,
                            CleanerSubView::DomainPrivacy,
                            CleanerSubView::CloudStorage,
                            CleanerSubView::External,
                        ] {
                            empty_state.cleaner_subview = sub;
                            let (_buf, txt) = draw_to_string(&mut empty_state, w, h);
                            assert_chrome_geometry(&empty_state, w);
                            assert_no_debug_leaks(
                                &txt,
                                &format!("empty {tab:?}/{sub:?} {lang:?} {w}x{h}"),
                            );
                        }
                    }
                    TabId::DevCaches => {
                        for sub in [
                            DevSubView::Caches,
                            DevSubView::AiModels,
                            DevSubView::AgentStorage,
                            DevSubView::GitHygiene,
                            DevSubView::DevInfra,
                        ] {
                            empty_state.dev_subview = sub;
                            let (_buf, txt) = draw_to_string(&mut empty_state, w, h);
                            assert_chrome_geometry(&empty_state, w);
                            assert_no_debug_leaks(
                                &txt,
                                &format!("empty {tab:?}/{sub:?} {lang:?} {w}x{h}"),
                            );
                        }
                    }
                    TabId::AppsUpgrades => {
                        for sub in APPS_UPGRADES_SUBVIEWS {
                            empty_state.tools_subview = sub;
                            let (_buf, txt) = draw_to_string(&mut empty_state, w, h);
                            assert_chrome_geometry(&empty_state, w);
                            assert_no_debug_leaks(
                                &txt,
                                &format!("empty {tab:?}/{sub:?} {lang:?} {w}x{h}"),
                            );
                        }
                    }
                    TabId::SystemSettings => {
                        for sub in SYSTEM_SETTINGS_SUBVIEWS {
                            empty_state.tools_subview = sub;
                            let (_buf, txt) = draw_to_string(&mut empty_state, w, h);
                            assert_chrome_geometry(&empty_state, w);
                            assert_no_debug_leaks(
                                &txt,
                                &format!("empty {tab:?}/{sub:?} {lang:?} {w}x{h}"),
                            );
                        }
                    }
                    TabId::Recovery => {
                        for sub in [
                            RecoverySubView::TrashUndo,
                            RecoverySubView::Snapshots,
                            RecoverySubView::DeepScan,
                            RecoverySubView::SessionsImaging,
                            RecoverySubView::Partitions,
                            RecoverySubView::Vault,
                        ] {
                            empty_state.recovery_subview = sub;
                            let (_buf, txt) = draw_to_string(&mut empty_state, w, h);
                            assert_chrome_geometry(&empty_state, w);
                            assert_no_debug_leaks(
                                &txt,
                                &format!("empty {tab:?}/{sub:?} {lang:?} {w}x{h}"),
                            );
                        }
                    }
                    _ => {
                        let (_buf, txt) = draw_to_string(&mut empty_state, w, h);
                        assert_chrome_geometry(&empty_state, w);
                        assert_no_debug_leaks(&txt, &format!("empty {tab:?} {lang:?} {w}x{h}"));
                    }
                }
            }

            // Populated state across all 9 tabs + subviews + floating Toasts
            pop_state.dismiss_toasts();
            pop_state.push_toast(StatusLevel::Info, "matrix", "Matrix status toast");
            pop_state.push_toast(StatusLevel::Warning, "matrix", "Matrix warning toast");

            for tab in TabId::ALL {
                pop_state.active_tab = tab;
                pop_state.focus_pane = FocusPane::Master;
                match tab {
                    TabId::Disk => {
                        for sub in [
                            DiskSubView::Tree,
                            DiskSubView::LargeOld,
                            DiskSubView::Duplicates,
                            DiskSubView::Basket,
                            DiskSubView::Insights,
                        ] {
                            pop_state.disk_subview = sub;
                            let (_buf, txt) = draw_to_string(&mut pop_state, w, h);
                            assert_chrome_geometry(&pop_state, w);
                            assert_no_debug_leaks(
                                &txt,
                                &format!("pop {tab:?}/{sub:?} {lang:?} {w}x{h}"),
                            );
                            if sub == DiskSubView::Tree {
                                pop_state.disk_bar_mode = true;
                                let (_buf_bar, txt_bar) = draw_to_string(&mut pop_state, w, h);
                                assert_chrome_geometry(&pop_state, w);
                                assert_no_debug_leaks(
                                    &txt_bar,
                                    &format!("pop {tab:?}/{sub:?}/bars {lang:?} {w}x{h}"),
                                );
                                pop_state.disk_bar_mode = false;
                            }
                            if sub == DiskSubView::Duplicates {
                                pop_state.media_dupe_mode = true;
                                let (_buf_med, txt_med) = draw_to_string(&mut pop_state, w, h);
                                assert_chrome_geometry(&pop_state, w);
                                assert_no_debug_leaks(
                                    &txt_med,
                                    &format!("pop {tab:?}/{sub:?}/media {lang:?} {w}x{h}"),
                                );
                                pop_state.media_dupe_mode = false;
                            }
                        }
                    }
                    TabId::Agents => {
                        for sub_agent in [AgentsSubView::Agents, AgentsSubView::JunkRadar] {
                            pop_state.agents_subview = sub_agent;
                            if sub_agent == AgentsSubView::JunkRadar {
                                for sub in [
                                    RadarSubView::Writers,
                                    RadarSubView::Growth,
                                    RadarSubView::Audit,
                                ] {
                                    pop_state.radar_subview = sub;
                                    let (_buf, txt) = draw_to_string(&mut pop_state, w, h);
                                    assert_chrome_geometry(&pop_state, w);
                                    assert_no_debug_leaks(
                                        &txt,
                                        &format!("pop {tab:?}/{sub:?} {lang:?} {w}x{h}"),
                                    );
                                }
                            } else {
                                let (_buf, txt) = draw_to_string(&mut pop_state, w, h);
                                assert_chrome_geometry(&pop_state, w);
                                assert_no_debug_leaks(
                                    &txt,
                                    &format!("pop {tab:?} {lang:?} {w}x{h}"),
                                );
                            }
                        }
                        pop_state.agents_subview = AgentsSubView::Agents;
                    }
                    TabId::Cleaner => {
                        for sub in [
                            CleanerSubView::Items,
                            CleanerSubView::OsTraces,
                            CleanerSubView::DomainPrivacy,
                            CleanerSubView::CloudStorage,
                            CleanerSubView::External,
                        ] {
                            pop_state.cleaner_subview = sub;
                            let (_buf, txt) = draw_to_string(&mut pop_state, w, h);
                            assert_chrome_geometry(&pop_state, w);
                            assert_no_debug_leaks(
                                &txt,
                                &format!("pop {tab:?}/{sub:?} {lang:?} {w}x{h}"),
                            );
                        }
                    }
                    TabId::DevCaches => {
                        for sub in [
                            DevSubView::Caches,
                            DevSubView::AiModels,
                            DevSubView::AgentStorage,
                            DevSubView::GitHygiene,
                            DevSubView::DevInfra,
                        ] {
                            pop_state.dev_subview = sub;
                            let (_buf, txt) = draw_to_string(&mut pop_state, w, h);
                            assert_chrome_geometry(&pop_state, w);
                            assert_no_debug_leaks(
                                &txt,
                                &format!("pop {tab:?}/{sub:?} {lang:?} {w}x{h}"),
                            );
                        }
                    }
                    TabId::AppsUpgrades => {
                        for sub in APPS_UPGRADES_SUBVIEWS {
                            pop_state.tools_subview = sub;
                            let (_buf, txt) = draw_to_string(&mut pop_state, w, h);
                            assert_chrome_geometry(&pop_state, w);
                            assert_no_debug_leaks(
                                &txt,
                                &format!("pop {tab:?}/{sub:?} {lang:?} {w}x{h}"),
                            );
                        }
                    }
                    TabId::SystemSettings => {
                        for sub in SYSTEM_SETTINGS_SUBVIEWS {
                            pop_state.tools_subview = sub;
                            let (_buf, txt) = draw_to_string(&mut pop_state, w, h);
                            assert_chrome_geometry(&pop_state, w);
                            assert_no_debug_leaks(
                                &txt,
                                &format!("pop {tab:?}/{sub:?} {lang:?} {w}x{h}"),
                            );
                        }
                    }
                    TabId::Recovery => {
                        for sub in [
                            RecoverySubView::TrashUndo,
                            RecoverySubView::Snapshots,
                            RecoverySubView::DeepScan,
                            RecoverySubView::SessionsImaging,
                            RecoverySubView::Partitions,
                            RecoverySubView::Vault,
                        ] {
                            pop_state.recovery_subview = sub;
                            let (_buf, txt) = draw_to_string(&mut pop_state, w, h);
                            assert_chrome_geometry(&pop_state, w);
                            assert_no_debug_leaks(
                                &txt,
                                &format!("pop {tab:?}/{sub:?} {lang:?} {w}x{h}"),
                            );
                        }
                    }
                    TabId::Monitor => {
                        for sub in [
                            MonitorSubView::Overview,
                            MonitorSubView::Bandwidth,
                            MonitorSubView::Sensors,
                            MonitorSubView::Boot,
                        ] {
                            pop_state.monitor_subview = sub;
                            let (_buf, txt) = draw_to_string(&mut pop_state, w, h);
                            assert_chrome_geometry(&pop_state, w);
                            assert_no_debug_leaks(
                                &txt,
                                &format!("pop {tab:?}/{sub:?} {lang:?} {w}x{h}"),
                            );
                            if sub == MonitorSubView::Overview && w == 80 && h == 24 {
                                let expected_hdr = match lang {
                                    Language::En => "Top Processes",
                                    Language::Vi => "Tiến trình hàng đầu",
                                };
                                assert!(
                                    txt.contains(expected_hdr),
                                    "Monitor 80x24 missing `{expected_hdr}`:\n{txt}"
                                );
                                let procs = pop_state.filtered_top_processes();
                                assert!(
                                    !procs.is_empty(),
                                    "MockCoreBackend should populate top_processes"
                                );
                                assert!(
                                    txt.contains(&procs[0].name),
                                    "Monitor 80x24 must render visible process `{}`:\n{txt}",
                                    procs[0].name
                                );
                            }
                        }
                        pop_state.monitor_subview = MonitorSubView::Overview;
                    }
                    _ => {
                        let (_buf, txt) = draw_to_string(&mut pop_state, w, h);
                        assert_chrome_geometry(&pop_state, w);
                        assert_no_debug_leaks(&txt, &format!("pop {tab:?} {lang:?} {w}x{h}"));
                    }
                }
            }

            // Active Modals & Logs/Jobs Overlay across all 3 viewports in both EN & VI
            pop_state.active_tab = TabId::SystemSettings;
            pop_state.tools_subview = ToolsSubView::Optimize;

            pop_state.show_logs_jobs_overlay = true;
            for overlay_tab in [LogsJobsOverlayTab::Logs, LogsJobsOverlayTab::Jobs] {
                pop_state.logs_jobs_tab = overlay_tab;
                let (_buf, ov_txt) = draw_to_string(&mut pop_state, w, h);
                assert_no_debug_leaks(
                    &ov_txt,
                    &format!("LogsJobsOverlay/{overlay_tab:?} {lang:?} {w}x{h}"),
                );
            }
            pop_state.show_logs_jobs_overlay = false;

            // ConfirmModal
            pop_state.confirm_modal = Some(ConfirmModal {
                title: "Confirm Optimization".to_string(),
                message: "Reclaim Unused Storage Blocks Now\nCommand: sudo fstrim -av".to_string(),
                action: ConfirmAction::CleanSelected,
            });
            let (_buf, confirm_txt) = draw_to_string(&mut pop_state, w, h);
            assert_no_debug_leaks(&confirm_txt, &format!("ConfirmModal {lang:?} {w}x{h}"));
            pop_state.confirm_modal = None;

            // ElevationModal (for Optimization)
            let elevated_rec = pop_state
                .optimizations
                .as_ref()
                .unwrap()
                .recommendations
                .iter()
                .find(|r| {
                    matches!(
                        &r.action,
                        OptimizationAction::Command {
                            requires_elevation: Some(_),
                            ..
                        }
                    )
                })
                .cloned()
                .expect("fixture elevated optimization");
            if let OptimizationAction::Command {
                requires_elevation: Some(plan),
                ..
            } = &elevated_rec.action
            {
                let pwd_ok = pop_state.profile.supports_password_elevation()
                    && plan.sudo_stdin_command().is_some();
                pop_state.elevation_modal = Some(ElevationModal::for_optimization(
                    elevated_rec.clone(),
                    plan.clone(),
                    pwd_ok,
                ));
                let (_buf, elev_txt) = draw_to_string(&mut pop_state, w, h);
                assert_no_debug_leaks(&elev_txt, &format!("ElevationModal {lang:?} {w}x{h}"));
                pop_state.elevation_modal = None;
            }

            // CommandPalette
            pop_state.apply_action(Action::OpenCommandPalette);
            let (_buf, pal_txt) = draw_to_string(&mut pop_state, w, h);
            assert_no_debug_leaks(&pal_txt, &format!("CommandPalette {lang:?} {w}x{h}"));
            pop_state.command_palette = None;

            // HelpOverlay
            pop_state.show_help = true;
            let (_buf, help_txt) = draw_to_string(&mut pop_state, w, h);
            assert_no_debug_leaks(&help_txt, &format!("HelpOverlay {lang:?} {w}x{h}"));
            pop_state.show_help = false;
        }
    }
}

#[test]
fn phase_d_wcag_luminance_contrast_audit_all_seven_themes() {
    let themes = [
        ThemeKind::Adaptive,
        ThemeKind::StudioLight,
        ThemeKind::Catppuccin,
        ThemeKind::TokyoNight,
        ThemeKind::Gruvbox,
        ThemeKind::Dracula,
        ThemeKind::Nord,
        ThemeKind::HighContrast,
    ];

    for kind in themes {
        let p = ThemePalette::from_kind(kind);
        if kind == ThemeKind::Adaptive {
            assert_eq!(
                p.surface,
                Color::Reset,
                "Adaptive surface must be terminal-native Color::Reset"
            );
            assert_eq!(
                p.surface_elevated,
                Color::Reset,
                "Adaptive surface_elevated must be terminal-native Color::Reset"
            );
            assert_eq!(
                p.surface_fg(),
                Color::Reset,
                "Adaptive surface_fg() must be terminal-native Color::Reset"
            );
            assert_eq!(
                p.border,
                Color::DarkGray,
                "Adaptive border must be terminal-safe Color::DarkGray"
            );
            continue;
        }

        let min_ratio = if kind == ThemeKind::HighContrast {
            7.0
        } else {
            4.5
        };

        let pairs = [
            ("fg/bg", p.fg, p.bg),
            ("on_accent/accent", p.on_accent, p.accent),
            (
                "on_accent_secondary/accent_secondary",
                p.on_accent_secondary,
                p.accent_secondary,
            ),
            ("on_warning/warning", p.on_warning, p.warning),
            ("on_danger/danger", p.on_danger, p.danger),
            ("on_success/success", p.on_success, p.success),
        ];

        for (name, fg, bg) in pairs {
            let ratio = wcag_contrast_ratio(fg, bg);
            assert!(
                ratio >= min_ratio,
                "Theme {kind:?} pair {name} contrast {ratio:.2}:1 is below {min_ratio:.1}:1"
            );
        }
    }
}

#[tokio::test]
async fn phase_d_optimize_flow_consent_elevation_retry_and_advisory() {
    let backend: Arc<dyn CoreBackend> =
        Arc::new(MockCoreBackend::new().with_elevation_password("opensesame"));
    let mut state = AppState::new(
        backend.profile(),
        backend.config(),
        backend.paths(),
        Some(TabId::Dashboard),
    );

    // Entering Dashboard initially triggers SampleResources + ScanOptimizations so badges populate
    let init_effects = state.apply_action(Action::SelectTab(TabId::Dashboard));
    assert!(
        init_effects
            .iter()
            .any(|e| matches!(e, TuiEffect::DispatchCore(CoreCommand::ScanOptimizations)))
    );
    run_effects(&backend, &mut state, init_effects).await;
    assert!(state.optimizations.is_some());

    // Navigating to SystemSettings -> Optimize triggers ScanOptimizations & renders 4 mandatory inspector sections
    let tools_effects = state.apply_action(Action::SelectTab(TabId::SystemSettings));
    assert!(
        tools_effects
            .iter()
            .any(|e| matches!(e, TuiEffect::DispatchCore(CoreCommand::ScanOptimizations)))
    );
    run_effects(&backend, &mut state, tools_effects).await;
    state.tools_subview = ToolsSubView::Optimize;
    state.tools_selected = 0;

    // Verify EN inspector renders Root Cause / Evidence / Why It Matters / Expected Outcome
    state.language = Language::En;
    let (_buf_en, txt_en) = draw_to_string(&mut state, 140, 40);
    assert!(txt_en.contains("[WARN]"));
    assert!(txt_en.contains("[Admin]"));
    assert!(txt_en.contains("Root Cause"));
    assert!(txt_en.contains("Evidence"));
    assert!(txt_en.contains("Why It Matters"));
    assert!(txt_en.contains("Expected Outcome"));
    assert!(txt_en.contains("Rollback / Safety Note"));
    assert!(txt_en.contains("fstrim -av"));
    // Verify KeycapBar shows Optimize verbs
    assert!(txt_en.contains("[Enter]"));
    assert!(txt_en.contains("Apply"));

    // Verify VI localized inspector headers
    state.language = Language::Vi;
    let (_buf_vi, txt_vi) = draw_to_string(&mut state, 140, 40);
    assert!(txt_vi.contains("Nguyên nhân"));
    assert!(txt_vi.contains("Bằng chứng"));
    assert!(txt_vi.contains("Tại sao cần xử lý"));
    assert!(txt_vi.contains("Kết quả kỳ vọng"));
    assert!(txt_vi.contains("Lưu ý an toàn"));
    state.language = Language::En;

    // 1. Elevated Command rule (`opt.storage.fstrim_now`): Enter opens ConfirmModal -> Confirm opens ElevationModal
    let enter_key = KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE);
    let act_enter = map_key_event(enter_key, &state);
    assert_eq!(act_enter, Action::EnterItem);
    let eff = state.apply_action(act_enter);
    assert!(
        !eff.iter().any(|e| matches!(
            e,
            TuiEffect::DispatchCore(_)
                | TuiEffect::RunElevated { .. }
                | TuiEffect::RunElevatedCore(_)
        )),
        "Enter must open ConfirmModal, never execute directly"
    );
    let confirm = state.confirm_modal.as_ref().expect("ConfirmModal opened");
    assert!(matches!(
        confirm.action,
        ConfirmAction::ApplyOptimization(_)
    ));
    assert!(confirm.message.contains("fstrim -av"));

    // Confirm resolves async live check -> opens ElevationModal when sudo -n is inactive
    let eff_confirm = state.apply_action(Action::Confirm);
    assert!(matches!(
        eff_confirm.as_slice(),
        [TuiEffect::ResolveElevationAfterConfirm(_)]
    ));
    let resolve_res = run_effects(&backend, &mut state, eff_confirm).await;
    assert!(resolve_res.is_empty());
    let modal = state
        .elevation_modal
        .as_ref()
        .expect("ElevationModal opened");
    assert!(matches!(modal.target, ElevationTarget::Optimize(_)));
    assert!(modal.password_supported);
    assert!(modal.entering_password);

    // Wrong password retry flow
    for ch in "wrongpass".chars() {
        let act = map_key_event(KeyEvent::new(KeyCode::Char(ch), KeyModifiers::NONE), &state);
        state.apply_action(act);
    }
    let wrong_eff = state.apply_action(Action::SubmitElevationPassword);
    assert!(wrong_eff.iter().any(|e| matches!(
        e,
        TuiEffect::DispatchCore(CoreCommand::ApplyOptimization {
            credential: ElevationCredential::Password(_),
            ..
        })
    )));
    let results = run_effects(&backend, &mut state, wrong_eff).await;
    assert!(results.iter().any(|r| r.is_err()));
    let modal_after_wrong = state
        .elevation_modal
        .as_ref()
        .expect("ElevationModal stays open after wrong password");
    assert_eq!(modal_after_wrong.attempts, 1);
    assert!(!modal_after_wrong.submitting);
    assert!(modal_after_wrong.error_message.is_some());
    assert!(modal_after_wrong.entering_password);

    // Right password succeeds, closes ElevationModal, pushes Success Toast
    state.dismiss_toasts();
    for ch in "opensesame".chars() {
        let act = map_key_event(KeyEvent::new(KeyCode::Char(ch), KeyModifiers::NONE), &state);
        state.apply_action(act);
    }
    let right_eff = state.apply_action(Action::SubmitElevationPassword);
    let results = run_effects(&backend, &mut state, right_eff).await;
    assert!(results.iter().all(|r| r.is_ok()));
    assert!(state.elevation_modal.is_none());
    assert!(
        state
            .toasts
            .iter()
            .any(|t| t.level == StatusLevel::Success && t.message.contains("fstrim"))
    );

    // 2. Non-elevated Command rule (`opt.system.user_cache_tune`): `a` opens ConfirmModal -> Confirm dispatches ApplyOptimization directly
    state.tools_selected = 1;
    let act_a = map_key_event(
        KeyEvent::new(KeyCode::Char('a'), KeyModifiers::NONE),
        &state,
    );
    state.apply_action(act_a);
    assert!(matches!(
        state.confirm_modal.as_ref().map(|m| &m.action),
        Some(ConfirmAction::ApplyOptimization(r)) if r.id == "opt.system.user_cache_tune"
    ));
    let eff_user = state.apply_action(Action::Confirm);
    assert!(state.elevation_modal.is_none());
    assert!(eff_user.iter().any(|e| matches!(
        e,
        TuiEffect::DispatchCore(CoreCommand::ApplyOptimization {
            dry_run: false,
            credential: ElevationCredential::NativePrompt,
            ..
        })
    )));
    run_effects(&backend, &mut state, eff_user).await;

    // 3. Advisory rule (`opt.storage.vm_discard_advisory`): Enter NEVER executes or opens ConfirmModal, pushes Info Toast; `y` copies steps
    state.tools_selected = 2;
    state.dismiss_toasts();
    let eff_adv = state.apply_action(Action::EnterItem);
    assert!(eff_adv.is_empty());
    assert!(state.confirm_modal.is_none());
    assert!(state.elevation_modal.is_none());
    assert!(state.toasts.iter().any(|t| t.level == StatusLevel::Info));

    let act_y = map_key_event(
        KeyEvent::new(KeyCode::Char('y'), KeyModifiers::NONE),
        &state,
    );
    let eff_copy = state.apply_action(act_y);
    assert!(eff_copy.iter().any(|e| matches!(
        e,
        TuiEffect::CopyClipboard(s) if s.contains("1. Enable")
    )));

    // 4. Failed OptimizationOutcome logs to diagnostic_logs + pushes Error toast
    state.diagnostic_logs.clear();
    state.apply_event(CoreEvent::OptimizationApplied(
        broomie_core::OptimizationApplyResult {
            id: "opt.fail.test".to_string(),
            title: "Test Failing Rule".to_string(),
            outcome: OptimizationOutcome::Failed,
            detail: "exit status 1".to_string(),
            dry_run: false,
        },
    ));
    assert_eq!(state.diagnostic_logs.len(), 1);
    assert_eq!(state.diagnostic_logs[0].source, "opt.fail.test");
    assert!(state.toasts.iter().any(|t| t.level == StatusLevel::Error));
}

#[tokio::test]
async fn phase_d_system_health_score_displays_across_dashboard_monitor_and_hud() {
    let (_backend, mut state) = populated_state_with(Arc::new(MockCoreBackend::new())).await;
    let health = state
        .system_health_score()
        .expect("health score computed when resources exist");
    let expected_badge = format!("{}/100", health.score);

    // Dashboard displays Health: XX/100
    state.active_tab = TabId::Dashboard;
    let (_buf_dash, txt_dash) = draw_to_string(&mut state, 120, 35);
    assert!(
        txt_dash.contains("Health:") && txt_dash.contains(&expected_badge),
        "Dashboard must show Health: {expected_badge}:\n{txt_dash}"
    );

    // Monitor header summary displays Health: XX/100
    state.active_tab = TabId::Monitor;
    let (_buf_mon, txt_mon) = draw_to_string(&mut state, 120, 35);
    assert!(
        txt_mon.contains("Health:") && txt_mon.contains(&expected_badge),
        "Monitor must show Health: {expected_badge}:\n{txt_mon}"
    );

    // Mini-HUD shows Health: XX/100 on Medium/Wide (120 cols) and omits it on Compact (80 cols)
    assert!(
        txt_mon.contains(&format!("Health: {expected_badge}")),
        "Medium/Wide Mini-HUD must include Health badge"
    );
    state.active_tab = TabId::Cleaner;
    let (_buf_120, txt_120) = draw_to_string(&mut state, 120, 35);
    assert!(
        txt_120.contains(&format!("Health: {expected_badge}")),
        "Wide Mini-HUD must include Health: {expected_badge} even on Cleaner tab:\n{txt_120}"
    );
    let (_buf_80, txt_80) = draw_to_string(&mut state, 80, 24);
    assert!(
        !txt_80.contains("Health:"),
        "Compact 80-col Mini-HUD should omit Health badge to stay crisp:\n{txt_80}"
    );

    // Force a Critical health score via low disk free space (< 30 GiB) + high CPU/RAM load
    if let Some(res) = state.resources.as_mut() {
        res.cpu_total_percent = 96.0;
        res.mem_used_bytes = (res.mem_total_bytes * 95) / 100;
        if let Some(disk) = res.disks.first_mut() {
            disk.total_bytes = 200 * 1024 * 1024 * 1024;
            disk.available_bytes = 5 * 1024 * 1024 * 1024;
        }
    }
    let crit_health = state.system_health_score().unwrap();
    assert_eq!(crit_health.grade, HealthGrade::Critical);
    state.active_tab = TabId::Dashboard;
    let (_buf_crit, txt_crit) = draw_to_string(&mut state, 120, 35);
    assert!(txt_crit.contains(&format!("{}/100 (Critical)", crit_health.score)));
}

#[tokio::test]
async fn visual_compact_monitor_hw_net_and_vi_localization_matrix() {
    let (_backend, mut state) = populated_state_with(Arc::new(MockCoreBackend::new())).await;

    // 1. 80x24 Monitor HW/Net detail toggle in EN and VI
    state.active_tab = TabId::Monitor;
    for lang in [Language::En, Language::Vi] {
        state.language = lang;
        state.focus_pane = FocusPane::Master;
        let (_buf_m, txt_m) = draw_to_string(&mut state, 80, 24);
        let expected_keycap = match lang {
            Language::En => "[w] HW/Net",
            Language::Vi => "[w] HW/Mạng",
        };
        assert!(
            txt_m.contains(expected_keycap),
            "80x24 Monitor must show `{expected_keycap}`:\n{txt_m}"
        );

        state.apply_action(Action::ToggleFocusPane);
        assert_eq!(state.focus_pane, FocusPane::Inspector);
        let (_buf_i, txt_i) = draw_to_string(&mut state, 80, 24);
        assert_no_debug_leaks(&txt_i, &format!("Monitor HW/Net 80x24 {lang:?}"));
        match lang {
            Language::En => assert!(txt_i.contains("Hardware Health & Battery")),
            Language::Vi => assert!(txt_i.contains("Sức khỏe phần cứng & Pin")),
        }
    }

    // 2. Vietnamese localized headers/pills across Tools, JunkRadar, Logs, Disk Hygiene, and ElevationModal
    state.language = Language::Vi;
    state.focus_pane = FocusPane::Master;

    state.active_tab = TabId::AppsUpgrades;
    state.tools_subview = ToolsSubView::Apps;
    let (_b_apps, txt_apps) = draw_to_string(&mut state, 140, 40);
    assert!(txt_apps.contains("Ứng dụng đã cài"));
    assert!(txt_apps.contains("[W] Sentinel"));
    assert_no_debug_leaks(&txt_apps, "VI AppsUpgrades Apps");

    state.tools_subview = ToolsSubView::Startup;
    let (_b_st, txt_st) = draw_to_string(&mut state, 140, 40);
    assert!(txt_st.contains("Trạng thái"));
    assert_no_debug_leaks(&txt_st, "VI AppsUpgrades Startup");

    state.active_tab = TabId::SystemSettings;
    state.tools_subview = ToolsSubView::Optimize;
    let (_b_opt, txt_opt) = draw_to_string(&mut state, 140, 40);
    assert!(
        txt_opt.contains("[Khuyến nghị]")
            || txt_opt.contains("[Tự động]")
            || txt_opt.contains("[Admin]")
    );
    assert_no_debug_leaks(&txt_opt, "VI SystemSettings Optimize");

    state.active_tab = TabId::Agents;
    state.agents_subview = AgentsSubView::JunkRadar;
    state.radar_subview = RadarSubView::Writers;
    let (_b_rad, txt_rad) = draw_to_string(&mut state, 140, 40);
    assert!(txt_rad.contains("Hẹn giờ:"));
    assert!(txt_rad.contains("Nhóm"));
    assert_no_debug_leaks(&txt_rad, "VI Agents/JunkRadar");
    state.agents_subview = AgentsSubView::Agents;

    state.show_logs_jobs_overlay = true;
    state.logs_jobs_tab = LogsJobsOverlayTab::Logs;
    let (_b_log, txt_log) = draw_to_string(&mut state, 140, 40);
    assert!(txt_log.contains("Mức") && txt_log.contains("Thông báo"));
    assert_no_debug_leaks(&txt_log, "VI Logs Overlay");
    state.show_logs_jobs_overlay = false;

    state.active_tab = TabId::SystemSettings;
    state.tools_subview = ToolsSubView::Update;
    let (_b_upd_vi_80, txt_upd_vi_80) = draw_to_string(&mut state, 80, 24);
    assert_chrome_geometry(&state, 80);
    assert!(txt_upd_vi_80.contains("Cập nhật phần mềm"));
    assert_no_debug_leaks(&txt_upd_vi_80, "VI Update 80x24");

    state.language = Language::En;
    let (_b_upd_en_80, txt_upd_en_80) = draw_to_string(&mut state, 80, 24);
    assert_chrome_geometry(&state, 80);
    assert!(txt_upd_en_80.contains("Software Updates"));
    assert_no_debug_leaks(&txt_upd_en_80, "EN Update 80x24");
    state.language = Language::Vi;

    state.active_tab = TabId::Disk;
    state.disk_subview = DiskSubView::Duplicates;
    let (_b_hyg, txt_hyg) = draw_to_string(&mut state, 140, 40);
    assert!(txt_hyg.contains("Thư mục rỗng"));
    assert_no_debug_leaks(&txt_hyg, "VI Disk Hygiene");

    let locked = state
        .scan_summary
        .as_ref()
        .unwrap()
        .items
        .iter()
        .find(|i| i.requires_elevation.is_some())
        .cloned()
        .expect("mock scan has elevated item");
    let plan = locked.requires_elevation.clone().unwrap();
    state.elevation_modal = Some(ElevationModal::for_single(locked, plan, false));
    let (_b_el, txt_el) = draw_to_string(&mut state, 120, 35);
    assert!(txt_el.contains("[e] Nâng quyền & Chạy"));
    assert!(txt_el.contains("[y] Chép lệnh"));
    assert!(txt_el.contains("[Esc] Đóng"));
    assert_no_debug_leaks(&txt_el, "VI ElevationModal");
    state.elevation_modal = None;
}

#[tokio::test]
async fn v0_6_0_visual_matrix_zero_debug_leaks_and_overflow() {
    let (backend, mut state) = populated_state_with(Arc::new(MockCoreBackend::new())).await;

    // Populate additional v0.6.0 state variants for full visual matrix coverage.
    dispatch_into_state(
        &backend,
        &mut state,
        CoreCommand::ProtectFileInVault {
            path: backend.paths().home.join("Documents/protected.docx"),
            watched_root: None,
        },
    )
    .await
    .unwrap();
    dispatch_into_state(
        &backend,
        &mut state,
        CoreCommand::CaptureInstallBaseline {
            label: "matrix-base".to_string(),
            roots: None,
        },
    )
    .await
    .unwrap();
    if let Some(before) = state.install_baseline.clone() {
        dispatch_into_state(
            &backend,
            &mut state,
            CoreCommand::DiffAndSaveInstallTrace {
                app_name: "MatrixApp".to_string(),
                before: Box::new(before),
            },
        )
        .await
        .unwrap();
    }
    dispatch_into_state(
        &backend,
        &mut state,
        CoreCommand::RepairMp4WithReference {
            broken_path: backend.paths().home.join("broken.mp4"),
            reference_path: backend.paths().home.join("ref.mp4"),
            output_path: backend.paths().home.join("out.mp4"),
            dry_run: true,
        },
    )
    .await
    .unwrap();

    for lang in [Language::En, Language::Vi] {
        state.language = lang;
        for (w, h) in VIEWPORTS {
            for (tab, sub_rec, sub_tools, sub_disk) in [
                (TabId::Dashboard, None, None, None),
                (TabId::Disk, None, None, Some(DiskSubView::Tree)),
                (TabId::Agents, None, None, None),
                (TabId::AppsUpgrades, None, Some(ToolsSubView::Apps), None),
                (
                    TabId::SystemSettings,
                    None,
                    Some(ToolsSubView::Settings),
                    None,
                ),
                (TabId::Recovery, Some(RecoverySubView::DeepScan), None, None),
                (TabId::Recovery, Some(RecoverySubView::Vault), None, None),
            ] {
                state.active_tab = tab;
                state.focus_pane = FocusPane::Master;
                if let Some(r) = sub_rec {
                    state.recovery_subview = r;
                }
                if let Some(t) = sub_tools {
                    state.tools_subview = t;
                }
                if let Some(d) = sub_disk {
                    state.disk_subview = d;
                }
                let (_buf, txt) = draw_to_string(&mut state, w, h);
                assert_chrome_geometry(&state, w);
                assert_no_debug_leaks(&txt, &format!("v0.6 {tab:?} {lang:?} {w}x{h}"));
            }
        }
    }
}

#[tokio::test]
async fn batch3_and_ui2_visual_matrix_studio_light_and_new_subviews() {
    let (_backend, mut state) = populated_state_with(Arc::new(MockCoreBackend::new())).await;
    state.theme_kind = ThemeKind::StudioLight;

    // Seed DiskTree + Basket + Permission Notice so every new Batch 3 / UI 2.0 path renders
    let staged = state.paths.home.join("target");
    state.collector_basket.add(&staged, 4096, true);

    for lang in [Language::En, Language::Vi] {
        state.language = lang;
        for &(w, h) in &VIEWPORTS {
            for (tab, sub_cln, sub_dev, sub_disk, sub_tools, sub_rec) in [
                (TabId::Dashboard, None, None, None, None, None),
                (
                    TabId::Cleaner,
                    Some(CleanerSubView::Items),
                    None,
                    None,
                    None,
                    None,
                ),
                (
                    TabId::Cleaner,
                    Some(CleanerSubView::DomainPrivacy),
                    None,
                    None,
                    None,
                    None,
                ),
                (
                    TabId::Cleaner,
                    Some(CleanerSubView::CloudStorage),
                    None,
                    None,
                    None,
                    None,
                ),
                (
                    TabId::Cleaner,
                    Some(CleanerSubView::External),
                    None,
                    None,
                    None,
                    None,
                ),
                (
                    TabId::DevCaches,
                    None,
                    Some(DevSubView::Caches),
                    None,
                    None,
                    None,
                ),
                (
                    TabId::DevCaches,
                    None,
                    Some(DevSubView::GitHygiene),
                    None,
                    None,
                    None,
                ),
                (TabId::Disk, None, None, Some(DiskSubView::Tree), None, None),
                (
                    TabId::Disk,
                    None,
                    None,
                    Some(DiskSubView::LargeOld),
                    None,
                    None,
                ),
                (
                    TabId::Disk,
                    None,
                    None,
                    Some(DiskSubView::Basket),
                    None,
                    None,
                ),
                (
                    TabId::Disk,
                    None,
                    None,
                    Some(DiskSubView::Insights),
                    None,
                    None,
                ),
                (
                    TabId::Dupes,
                    None,
                    None,
                    Some(DiskSubView::Duplicates),
                    None,
                    None,
                ),
                (
                    TabId::AppsUpgrades,
                    None,
                    None,
                    None,
                    Some(ToolsSubView::Upgrades),
                    None,
                ),
                (
                    TabId::AppsUpgrades,
                    None,
                    None,
                    None,
                    Some(ToolsSubView::Orphans),
                    None,
                ),
                (
                    TabId::AppsUpgrades,
                    None,
                    None,
                    None,
                    Some(ToolsSubView::Extensions),
                    None,
                ),
                (
                    TabId::SystemSettings,
                    None,
                    None,
                    None,
                    Some(ToolsSubView::Permissions),
                    None,
                ),
                (
                    TabId::Recovery,
                    None,
                    None,
                    None,
                    None,
                    Some(RecoverySubView::DeepScan),
                ),
                (TabId::Agents, None, None, None, None, None),
                (TabId::Monitor, None, None, None, None, None),
            ] {
                state.active_tab = tab;
                state.focus_pane = FocusPane::Master;
                if let Some(c) = sub_cln {
                    state.cleaner_subview = c;
                }
                if let Some(d) = sub_dev {
                    state.dev_subview = d;
                }
                if let Some(k) = sub_disk {
                    state.disk_subview = k;
                }
                if let Some(t) = sub_tools {
                    state.tools_subview = t;
                }
                if let Some(r) = sub_rec {
                    state.recovery_subview = r;
                }
                let (_buf, txt) = draw_to_string(&mut state, w, h);
                assert_chrome_geometry(&state, w);
                assert_no_debug_leaks(
                    &txt,
                    &format!("StudioLight batch3 {tab:?} {lang:?} {w}x{h}"),
                );
            }
        }
    }
}
