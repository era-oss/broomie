use std::future::Future;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::Arc;

use broomie_core::analyzer::{ConfigReference, DiskTreeNode, DuplicateReport, HygieneScanReport};
use broomie_core::cleaners::dev::docker::{
    DOCKER_CONTAINER_PRUNE_ID, DOCKER_IMAGE_PRUNE_ID, DOCKER_SYSTEM_PRUNE_ID,
};
use broomie_core::cleaners::{CleanItem, CleanMethod, CleanerCategory, RiskLevel};
use broomie_core::monitor::{
    BatteryHealth, DiskSmartHealth, HardwareHealthSnapshot, HealthGrade, ReapAction, ReapReport,
    TimerStatus,
};
use broomie_core::platform::{
    ElevationCredential, ElevationPassword, ElevationPlan, ElevationTool, OsKind, PlatformProfile,
    PrivilegeLevel, StandardPaths,
};
use broomie_core::{
    AutoStartBackend, AutoStartMode, AutoStartStatus, BackendMode, BackendRuntimeInfo,
    BroomieConfig, BroomieError, CleanItemOutcome, CleanSummary, CoreBackend, CoreCommand,
    CoreEvent, DeletionMode, DiagnosticEntry, DiagnosticLevel, DiagnosticOrigin, MockCoreBackend,
    OptimizationApplyResult, OptimizationOutcome, ScanProfile, ScanSummary,
};
use broomie_gui::{
    GUI_LARGE_FILE_THRESHOLDS_MB, GuiAdapter, GuiCleanAction, GuiError, GuiLogFilter,
    GuiLogSessionFilter, GuiOptimizeAction, GuiOptimizeConfirmOutcome, GuiSection, GuiState,
    GuiToastLevel, format_autostart_mode, format_runtime_mode_badge, format_tray_menu_summary,
    format_tray_tooltip, next_autostart_toggle_target,
};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

#[tokio::test]
async fn adapter_refreshes_all_gui_sections_with_mock_backend() {
    let backend: Arc<dyn CoreBackend> = Arc::new(MockCoreBackend::new());
    let adapter = GuiAdapter::new(backend);
    let mut state = adapter.initial_state();

    adapter
        .refresh_section(&mut state, GuiSection::Dashboard)
        .await
        .expect("refresh dashboard");
    assert_eq!(state.section, GuiSection::Dashboard);
    assert!(!state.busy);
    assert!(state.scan_summary.is_some());
    assert!(state.resources.is_some());
    assert!(state.hardware_health.is_some());
    assert!(state.auto_start_status.is_some());
    assert!(state.agents.is_some());

    adapter
        .refresh_section(&mut state, GuiSection::Cleaner)
        .await
        .expect("refresh cleaner");
    assert_eq!(state.section, GuiSection::Cleaner);
    assert!(!state.cleaner_items().is_empty());

    adapter
        .refresh_section(&mut state, GuiSection::DevCaches)
        .await
        .expect("refresh dev caches");
    assert_eq!(state.section, GuiSection::DevCaches);
    assert!(!state.dev_cache_items().is_empty());

    adapter
        .refresh_section(&mut state, GuiSection::Monitor)
        .await
        .expect("refresh monitor");
    assert_eq!(state.section, GuiSection::Monitor);
    let resources = state.resources.as_ref().expect("resources snapshot");
    assert!(resources.cpu_total_percent > 0.0);
    assert!(!resources.disks.is_empty());
    assert!(!resources.top_processes.is_empty());
    assert!(state.hardware_health.is_some());
    assert!(!state.process_network.is_empty());

    adapter
        .refresh_section(&mut state, GuiSection::Agents)
        .await
        .expect("refresh agents");
    assert_eq!(state.section, GuiSection::Agents);
    let agents = state.agents.as_ref().expect("agents snapshot");
    assert_eq!(agents.total_agents, 4);
    assert_eq!(state.flattened_agents().len(), 4);

    adapter
        .refresh_section(&mut state, GuiSection::JunkRadar)
        .await
        .expect("refresh junk radar");
    assert_eq!(state.section, GuiSection::JunkRadar);
    let junk = state.junk_report.as_ref().expect("junk report");
    assert!(!junk.top_writers.is_empty());
    assert!(!junk.dir_growth.is_empty());

    adapter
        .refresh_section(&mut state, GuiSection::Disk)
        .await
        .expect("refresh disk");
    assert_eq!(state.section, GuiSection::Disk);
    assert!(state.disk_tree.is_some());
    assert!(!state.large_files.is_empty());
    assert!(!state.hidden_space_insights.is_empty());

    adapter
        .refresh_section(&mut state, GuiSection::Optimize)
        .await
        .expect("refresh optimize");
    assert_eq!(state.section, GuiSection::Optimize);
    assert!(
        state
            .optimizations
            .as_ref()
            .is_some_and(|r| !r.recommendations.is_empty())
    );

    adapter
        .refresh_section(&mut state, GuiSection::Logs)
        .await
        .expect("refresh logs");
    assert_eq!(state.section, GuiSection::Logs);
    assert!(!state.diagnostic_logs.is_empty());
    assert_eq!(state.unread_error_count, 0);
}

#[tokio::test]
async fn adapter_dispatches_explicit_core_commands() {
    let backend: Arc<dyn CoreBackend> = Arc::new(MockCoreBackend::new());
    let adapter = GuiAdapter::new(backend);
    let mut state = adapter.initial_state();

    adapter
        .dispatch_command(&mut state, CoreCommand::DetectPlatform)
        .await
        .expect("detect platform");
    assert_eq!(state.profile.hostname, "broomie-mock");

    adapter
        .dispatch_command(
            &mut state,
            CoreCommand::ScanCleaners {
                profile: ScanProfile::Deep,
                filter: None,
                idle_days_override: None,
                include_recent_projects: true,
                sweep_days: None,
            },
        )
        .await
        .expect("scan cleaners");
    let items = state
        .scan_summary
        .as_ref()
        .expect("scan summary")
        .items
        .clone();
    assert!(!items.is_empty());

    adapter
        .dispatch_command(
            &mut state,
            CoreCommand::CleanItems {
                items: items.into_iter().take(2).collect(),
                mode: DeletionMode::DryRun,
                allow_active: false,
            },
        )
        .await
        .expect("clean items dry run");
    let clean = state.clean_summary.as_ref().expect("clean summary");
    assert_eq!(clean.mode, DeletionMode::DryRun);

    adapter
        .dispatch_command(&mut state, CoreCommand::SampleResources)
        .await
        .expect("sample resources");
    assert!(state.resources.is_some());

    adapter
        .dispatch_command(&mut state, CoreCommand::ScanAgents)
        .await
        .expect("scan agents");
    assert!(state.agents.is_some());

    adapter
        .dispatch_command(
            &mut state,
            CoreCommand::ReapAgents {
                action: ReapAction::ReapAllOrphans { force: false },
                dry_run: true,
            },
        )
        .await
        .expect("reap agents dry run");
    assert!(state.last_reap.as_ref().is_some_and(|r| r.dry_run));

    adapter
        .dispatch_command(
            &mut state,
            CoreCommand::GenerateJunkReport { since_hours: 24 },
        )
        .await
        .expect("generate junk report");
    assert!(state.junk_report.is_some());

    let updated_cfg = BroomieConfig {
        idle_days: 21,
        ..state.config.clone()
    };
    adapter
        .dispatch_command(&mut state, CoreCommand::SaveConfig(Box::new(updated_cfg)))
        .await
        .expect("save config");
    assert_eq!(state.config.idle_days, 21);

    let cancelled = CancellationToken::new();
    cancelled.cancel();
    let res = adapter
        .dispatch_command_cancellable(&mut state, CoreCommand::SampleResources, cancelled)
        .await;
    assert!(matches!(res, Err(GuiError::Cancelled)));
    assert!(!state.busy);

    let cancelled_section = CancellationToken::new();
    cancelled_section.cancel();
    let sec_res = adapter
        .refresh_section_cancellable(&mut state, GuiSection::Dashboard, cancelled_section)
        .await;
    assert!(matches!(sec_res, Err(GuiError::Cancelled)));
}

#[tokio::test]
async fn switching_between_cleaner_and_dev_caches_preserves_other_section_items() {
    let backend: Arc<dyn CoreBackend> = Arc::new(MockCoreBackend::new());
    let adapter = GuiAdapter::new(backend);
    let mut state = adapter.initial_state();

    adapter
        .refresh_section(&mut state, GuiSection::Cleaner)
        .await
        .expect("refresh cleaner");
    let cleaner_count = state.cleaner_items().len();
    assert!(cleaner_count > 0);

    adapter
        .refresh_section(&mut state, GuiSection::DevCaches)
        .await
        .expect("refresh dev caches");
    let dev_count = state.dev_cache_items().len();
    assert!(dev_count > 0);
    assert_eq!(
        state.cleaner_items().len(),
        cleaner_count,
        "DevCaches scan must not wipe Cleaner items"
    );

    adapter
        .refresh_section(&mut state, GuiSection::Cleaner)
        .await
        .expect("refresh cleaner again");
    assert_eq!(
        state.dev_cache_items().len(),
        dev_count,
        "Cleaner scan must not wipe DevCaches items"
    );
}

struct FailingScanBackend {
    inner: MockCoreBackend,
}

impl CoreBackend for FailingScanBackend {
    fn execute<'life0, 'async_trait>(
        &'life0 self,
        cmd: CoreCommand,
        events: mpsc::Sender<CoreEvent>,
        cancel: CancellationToken,
    ) -> Pin<Box<dyn Future<Output = Result<(), BroomieError>> + Send + 'async_trait>>
    where
        'life0: 'async_trait,
        Self: 'async_trait,
    {
        Box::pin(async move {
            if matches!(cmd, CoreCommand::ScanCleaners { .. }) {
                return Err(BroomieError::Other("synthetic scan failure".to_string()));
            }
            self.inner.execute(cmd, events, cancel).await
        })
    }

    fn profile(&self) -> PlatformProfile {
        self.inner.profile()
    }

    fn config(&self) -> BroomieConfig {
        self.inner.config()
    }

    fn paths(&self) -> StandardPaths {
        self.inner.paths()
    }
}

#[tokio::test]
async fn dashboard_refresh_runs_remaining_commands_even_if_scan_fails() {
    let backend: Arc<dyn CoreBackend> = Arc::new(FailingScanBackend {
        inner: MockCoreBackend::new(),
    });
    let adapter = GuiAdapter::new(backend);
    let mut state = adapter.initial_state();

    let res = adapter
        .refresh_section(&mut state, GuiSection::Dashboard)
        .await;
    assert!(res.is_err());
    assert!(
        state.resources.is_some(),
        "SampleResources should still run on Dashboard when ScanCleaners fails"
    );
    assert!(
        state.agents.is_some(),
        "ScanAgents should still run on Dashboard when ScanCleaners fails"
    );
}

#[test]
fn state_apply_event_handles_auxiliary_events() {
    let backend = MockCoreBackend::new();
    let mut state = GuiState::from_backend(&backend);

    state.apply_event(CoreEvent::ScanProgress {
        module_id: "dev.project".to_string(),
        scanned_files: 42,
        found_bytes: 2048,
    });
    assert!(state.status_message.contains("dev.project"));

    state.apply_event(CoreEvent::CleanProgress {
        completed: 1,
        total: 3,
        freed_bytes: 1024 * 1024,
    });
    assert!(state.status_message.contains("1/3"));

    state.apply_event(CoreEvent::DiskTreeReady(DiskTreeNode {
        name: "home".to_string(),
        path: PathBuf::from("/home/mock-user"),
        size_bytes: 4096,
        apparent_bytes: 4096,
        file_count: 10,
        dir_count: 2,
        is_dir: true,
        modified_at: None,
        children: Vec::new(),
    }));
    assert!(state.status_message.contains("home"));

    state.apply_event(CoreEvent::DuplicatesReady {
        duplicates: DuplicateReport::default(),
        hygiene: HygieneScanReport::default(),
    });
    assert!(state.status_message.contains("Duplicates"));

    state.apply_event(CoreEvent::RadarTimerUpdated(TimerStatus {
        installed: true,
        backend: "systemd-user".to_string(),
        unit_path: None,
        interval_minutes: Some(60),
        detail: "active".to_string(),
        active: Some(true),
        ..Default::default()
    }));
    assert!(state.status_message.contains("systemd-user"));

    state.apply_event(CoreEvent::Error("synthetic failure".to_string()));
    assert_eq!(state.status_message, "Error: synthetic failure");
    assert!(!state.busy);
}

#[tokio::test]
async fn state_selection_toggle_docker_mutual_exclusion_and_needs_elevation() {
    let backend: Arc<dyn CoreBackend> = Arc::new(MockCoreBackend::new());
    let adapter = GuiAdapter::new(backend);
    let mut state = adapter.initial_state();

    adapter
        .refresh_section(&mut state, GuiSection::Cleaner)
        .await
        .expect("refresh cleaner");

    assert!(state.is_item_selected("system.common:thumbnails"));
    assert!(!state.is_item_selected("system.linux:journalctl"));

    // Only non-elevated items are selected initially -> Ready.
    match state.begin_clean_section(GuiSection::Cleaner, DeletionMode::Trash) {
        GuiCleanAction::Ready(items) => {
            assert!(!items.is_empty());
            assert!(items.iter().all(|i| i.requires_elevation.is_none()));
        }
        other => panic!("expected Ready, got {other:?}"),
    }
    assert!(state.elevation_prompt.is_none());

    // Toggle the elevated journalctl item -> NeedsElevation.
    state.toggle_item_selection("system.linux:journalctl");
    assert!(state.is_item_selected("system.linux:journalctl"));
    match state.begin_clean_section(GuiSection::Cleaner, DeletionMode::Trash) {
        GuiCleanAction::NeedsElevation => {
            let prompt = state.elevation_prompt.as_ref().expect("elevation prompt");
            assert!(prompt.password_supported);
            assert_eq!(prompt.elevated_items.len(), 1);
            assert_eq!(prompt.elevated_items[0].0.id, "system.linux:journalctl");
        }
        other => panic!("expected NeedsElevation, got {other:?}"),
    }

    // DryRun bypasses elevation prompt even when an elevated item is selected.
    state.cancel_elevation_prompt();
    assert!(state.elevation_prompt.is_none());
    match state.begin_clean_section(GuiSection::Cleaner, DeletionMode::DryRun) {
        GuiCleanAction::Ready(items) => {
            assert!(items.iter().any(|i| i.id == "system.linux:journalctl"));
        }
        other => panic!("expected Ready on DryRun, got {other:?}"),
    }

    // Docker Full vs Granular mutual exclusion.
    let make_docker = |id: &str, size_bytes: u64, selected_by_default: bool| CleanItem {
        id: id.to_string(),
        cleaner_id: "dev.docker".to_string(),
        label: id.to_string(),
        path: PathBuf::from("/var/lib/docker"),
        allowed_root: None,
        size_bytes,
        file_count: 1,
        category: CleanerCategory::DevGlobal,
        risk: RiskLevel::Moderate,
        method: CleanMethod::CliCommand {
            program: "docker".to_string(),
            args: vec!["system".to_string(), "prune".to_string()],
        },
        selected_by_default,
        requires_elevation: None,
        active_pids: Vec::new(),
        activity: None,
        guard_process_names: Vec::new(),
        guard_app_label: None,
        notes: None,
    };
    state.apply_event(CoreEvent::ScanCompleted(ScanSummary {
        profile: ScanProfile::Dev,
        items: vec![
            make_docker(DOCKER_IMAGE_PRUNE_ID, 100, true),
            make_docker(DOCKER_CONTAINER_PRUNE_ID, 200, true),
            make_docker(DOCKER_SYSTEM_PRUNE_ID, 500, false),
        ],
        total_bytes: 500,
        selected_bytes: 300,
        duration_ms: 5,
    }));
    assert!(state.is_item_selected(DOCKER_IMAGE_PRUNE_ID));
    assert!(state.is_item_selected(DOCKER_CONTAINER_PRUNE_ID));
    assert!(!state.is_item_selected(DOCKER_SYSTEM_PRUNE_ID));

    // Selecting Full system prune deselects conflicting granular prunes.
    state.toggle_item_selection(DOCKER_SYSTEM_PRUNE_ID);
    assert!(state.is_item_selected(DOCKER_SYSTEM_PRUNE_ID));
    assert!(!state.is_item_selected(DOCKER_IMAGE_PRUNE_ID));
    assert!(!state.is_item_selected(DOCKER_CONTAINER_PRUNE_ID));

    // Selecting a granular prune deselects Full system prune.
    state.toggle_item_selection(DOCKER_IMAGE_PRUNE_ID);
    assert!(state.is_item_selected(DOCKER_IMAGE_PRUNE_ID));
    assert!(!state.is_item_selected(DOCKER_SYSTEM_PRUNE_ID));
}

#[tokio::test]
async fn elevated_clean_password_retry_and_prune_on_success() {
    let backend: Arc<dyn CoreBackend> =
        Arc::new(MockCoreBackend::new().with_elevation_password("secret"));
    let adapter = GuiAdapter::new(backend);
    let mut state = adapter.initial_state();

    adapter
        .refresh_section(&mut state, GuiSection::Cleaner)
        .await
        .expect("refresh cleaner");
    state.toggle_item_selection("system.linux:journalctl");

    assert!(matches!(
        state.begin_clean_section(GuiSection::Cleaner, DeletionMode::Permanent),
        GuiCleanAction::NeedsElevation
    ));
    let items = state
        .elevation_prompt
        .as_ref()
        .expect("prompt open")
        .items
        .clone();
    assert!(items.iter().any(|i| i.id == "system.linux:journalctl"));

    // Wrong password -> ElevationAuthFailed, prompt stays open with inline error & attempts == 1.
    if let Some(prompt) = &mut state.elevation_prompt {
        prompt.submitting = true;
    }
    let err = adapter
        .clean_items_elevated(
            &mut state,
            items.clone(),
            DeletionMode::Permanent,
            false,
            ElevationCredential::Password(ElevationPassword::new("wrong".to_string())),
        )
        .await
        .expect_err("wrong password must fail");
    assert!(matches!(err, GuiError::ElevationAuthFailed(_)));
    let prompt = state
        .elevation_prompt
        .as_ref()
        .expect("prompt must remain open after auth failure");
    assert!(!prompt.submitting);
    assert_eq!(prompt.attempts, 1);
    assert!(prompt.error.is_some());
    assert!(state.status_message.starts_with("Authentication failed:"));

    // Correct password -> succeeds, closes prompt, prunes cleaned items.
    if let Some(prompt) = &mut state.elevation_prompt {
        prompt.submitting = true;
    }
    adapter
        .clean_items_elevated(
            &mut state,
            items,
            DeletionMode::Permanent,
            false,
            ElevationCredential::Password(ElevationPassword::new("secret".to_string())),
        )
        .await
        .expect("correct password succeeds");

    assert!(state.elevation_prompt.is_none());
    assert!(!state.busy);
    assert!(!state.is_item_selected("system.linux:journalctl"));
    let remaining = state.cleaner_items();
    assert!(
        remaining
            .iter()
            .all(|i| i.id != "system.linux:journalctl" && i.id != "system.common:thumbnails"),
        "cleaned items should be pruned from scan_summary"
    );
}

struct WindowsMockBackend {
    inner: MockCoreBackend,
    win_profile: PlatformProfile,
}

impl CoreBackend for WindowsMockBackend {
    fn execute<'life0, 'async_trait>(
        &'life0 self,
        cmd: CoreCommand,
        events: mpsc::Sender<CoreEvent>,
        cancel: CancellationToken,
    ) -> Pin<Box<dyn Future<Output = Result<(), BroomieError>> + Send + 'async_trait>>
    where
        'life0: 'async_trait,
        Self: 'async_trait,
    {
        self.inner.execute(cmd, events, cancel)
    }

    fn profile(&self) -> PlatformProfile {
        self.win_profile.clone()
    }

    fn config(&self) -> BroomieConfig {
        self.inner.config()
    }

    fn paths(&self) -> StandardPaths {
        self.inner.paths()
    }
}

#[tokio::test]
async fn native_prompt_succeeds_on_windows_profile_without_password_support() {
    let win_profile = PlatformProfile {
        os: OsKind::Windows {
            build: "22631".to_string(),
        },
        arch: "x86_64".to_string(),
        hostname: "broomie-win".to_string(),
        is_wsl: false,
        is_container: false,
        desktop_env: None,
        privilege: PrivilegeLevel::User,
        package_managers: Vec::new(),
        toolchains: Vec::new(),
        elevation_tools: vec![ElevationTool::WindowsUac],
    };
    assert!(!win_profile.supports_password_elevation());

    let backend: Arc<dyn CoreBackend> = Arc::new(WindowsMockBackend {
        inner: MockCoreBackend::new(),
        win_profile: win_profile.clone(),
    });
    let adapter = GuiAdapter::new(backend);
    let mut state = adapter.initial_state();
    assert!(!state.profile.supports_password_elevation());

    let win_plan = ElevationPlan::for_command(
        &win_profile,
        "cleanmgr.exe",
        &["/sagerun:1"],
        "Run Windows Disk Cleanup",
    )
    .expect("windows uac plan");
    state.apply_event(CoreEvent::ScanCompleted(ScanSummary {
        profile: ScanProfile::Quick,
        items: vec![CleanItem {
            id: "system.windows:cleanmgr".to_string(),
            cleaner_id: "system.windows".to_string(),
            label: "Windows Disk Cleanup".to_string(),
            path: PathBuf::from("C:\\Windows\\Temp"),
            allowed_root: None,
            size_bytes: 256 * 1024 * 1024,
            file_count: 10,
            category: CleanerCategory::System,
            risk: RiskLevel::Moderate,
            method: CleanMethod::CliCommand {
                program: "cleanmgr.exe".to_string(),
                args: vec!["/sagerun:1".to_string()],
            },
            selected_by_default: true,
            requires_elevation: Some(win_plan),
            active_pids: Vec::new(),
            activity: None,
            guard_process_names: Vec::new(),
            guard_app_label: None,
            notes: None,
        }],
        total_bytes: 256 * 1024 * 1024,
        selected_bytes: 256 * 1024 * 1024,
        duration_ms: 10,
    }));

    assert!(matches!(
        state.begin_clean_section(GuiSection::Cleaner, DeletionMode::Permanent),
        GuiCleanAction::NeedsElevation
    ));
    let prompt = state.elevation_prompt.as_ref().expect("windows prompt");
    assert!(!prompt.password_supported);
    let items = prompt.items.clone();

    adapter
        .clean_items_elevated(
            &mut state,
            items,
            DeletionMode::Permanent,
            false,
            ElevationCredential::NativePrompt,
        )
        .await
        .expect("native prompt succeeds");

    assert!(state.elevation_prompt.is_none());
    assert!(state.cleaner_items().is_empty());
}

#[tokio::test]
async fn disk_section_thresholds_selection_and_clean_prunes_large_files() {
    let backend: Arc<dyn CoreBackend> = Arc::new(MockCoreBackend::new());
    let adapter = GuiAdapter::new(backend);
    let mut state = adapter.initial_state();

    assert_eq!(GUI_LARGE_FILE_THRESHOLDS_MB, [50, 100, 500, 1024]);
    assert_eq!(state.large_min_size_mb, 50);

    adapter
        .refresh_section(&mut state, GuiSection::Disk)
        .await
        .expect("refresh disk");
    assert!(state.disk_tree.is_some());
    assert_eq!(state.large_files.len(), 1);
    let file_path = state.large_files[0].path.clone();

    state.toggle_large_file_selection(&file_path);
    assert!(state.is_large_file_selected(&file_path));

    let clean_items = state.selected_large_file_clean_items();
    assert_eq!(clean_items.len(), 1);
    assert_eq!(clean_items[0].path, file_path);
    assert_eq!(
        clean_items[0].allowed_root,
        file_path.parent().map(std::path::Path::to_path_buf)
    );
    assert_eq!(clean_items[0].risk, RiskLevel::Caution);
    assert_eq!(clean_items[0].method, CleanMethod::FileDelete);
    assert!(clean_items[0].requires_elevation.is_none());

    // Raising threshold above mock file size (1200 MiB) clears matches and prunes selection.
    state.set_large_min_size_mb(2048);
    assert_eq!(state.large_min_size_mb, 2048);
    adapter
        .refresh_section(&mut state, GuiSection::Disk)
        .await
        .expect("refresh disk with 2048 MiB threshold");
    assert!(state.large_files.is_empty());
    assert!(!state.is_large_file_selected(&file_path));

    // Lower back to 500 MiB, select, and trash via GuiAdapter.
    state.set_large_min_size_mb(500);
    adapter
        .refresh_section(&mut state, GuiSection::Disk)
        .await
        .expect("refresh disk with 500 MiB threshold");
    assert_eq!(state.large_files.len(), 1);
    let file_path = state.large_files[0].path.clone();
    state.toggle_large_file_selection(&file_path);

    let items = match state.begin_clean_section(GuiSection::Disk, DeletionMode::Trash) {
        GuiCleanAction::Ready(items) => items,
        other => panic!("expected Ready for disk large files, got {other:?}"),
    };
    adapter
        .clean_items(&mut state, items, DeletionMode::Trash, false)
        .await
        .expect("trash selected large file");

    assert!(state.large_files.is_empty());
    assert!(!state.is_large_file_selected(&file_path));
    assert!(
        state
            .toasts
            .iter()
            .any(|t| t.level == GuiToastLevel::Success),
        "expected success toast after trashing large file"
    );
}

#[tokio::test]
async fn disk_refresh_populates_hidden_space_insights_and_uninstall_refs_emit_toasts() {
    let backend: Arc<dyn CoreBackend> = Arc::new(MockCoreBackend::new());
    let adapter = GuiAdapter::new(backend);
    let mut state = adapter.initial_state();

    adapter
        .refresh_section(&mut state, GuiSection::Disk)
        .await
        .expect("refresh disk");
    assert_eq!(state.hidden_space_insights.len(), 2);
    assert_eq!(state.hidden_space_insights[0].label, "Old Downloads (90d+)");
    assert_eq!(state.hidden_space_insights[1].label, "Docker Data");

    // Official vendor warning emits a Warning toast and stores last_uninstall_refs.
    state.apply_event(CoreEvent::UninstallConfigRefsReady {
        app_identifier: "CrowdStrike Falcon".to_string(),
        refs: Vec::new(),
        official_warning: Some("Use CrowdStrike Falcon official uninstaller.".to_string()),
    });
    assert_eq!(
        state.last_uninstall_refs,
        Some((
            "CrowdStrike Falcon".to_string(),
            Vec::new(),
            Some("Use CrowdStrike Falcon official uninstaller.".to_string()),
        ))
    );
    assert!(state.toasts.iter().any(|t| {
        t.level == GuiToastLevel::Warn
            && t.message.contains("CrowdStrike Falcon")
            && t.message.contains("official uninstaller")
    }));

    // Remaining config references emit an Info toast and update last_uninstall_refs.
    let cfg_ref = ConfigReference {
        file: PathBuf::from("/home/user/.zshrc"),
        line: 14,
        matched_token: "GhostApp".to_string(),
    };
    state.apply_event(CoreEvent::UninstallConfigRefsReady {
        app_identifier: "GhostApp".to_string(),
        refs: vec![cfg_ref.clone()],
        official_warning: None,
    });
    assert_eq!(
        state.last_uninstall_refs,
        Some(("GhostApp".to_string(), vec![cfg_ref], None))
    );
    assert!(state.toasts.iter().any(|t| {
        t.level == GuiToastLevel::Info
            && t.message.contains("GhostApp")
            && t.message.contains("1 config reference")
    }));

    // End-to-end UninstallApp through MockCoreBackend triggers UninstallConfigRefsReady.
    state.dismiss_all_toasts();
    adapter
        .dispatch_command(
            &mut state,
            CoreCommand::UninstallApp {
                app_identifier: "GhostApp".to_string(),
                remnants_only: false,
                mode: DeletionMode::DryRun,
                keep_data: false,
                selected_remnant_paths: None,
                credential: broomie_core::platform::ElevationCredential::NativePrompt,
                allow_permanent_for_elevated: false,
            },
        )
        .await
        .expect("uninstall dry-run");
    let (app_id, refs, warning) = state
        .last_uninstall_refs
        .as_ref()
        .expect("last_uninstall_refs set by UninstallApp");
    assert_eq!(app_id, "GhostApp");
    assert!(!refs.is_empty());
    assert!(warning.is_none());
    assert!(
        state
            .toasts
            .iter()
            .any(|t| t.level == GuiToastLevel::Info && t.message.contains("GhostApp"))
    );
}

#[tokio::test]
async fn logs_section_diagnostics_dedup_filters_and_toasts() {
    let backend: Arc<dyn CoreBackend> = Arc::new(MockCoreBackend::new());
    let adapter = GuiAdapter::new(backend);
    let mut state = adapter.initial_state();
    state.section = GuiSection::Dashboard;

    // CoreEvent::Error pushes diagnostic, increments unread count, and emits Error toast.
    state.apply_event(CoreEvent::Error("disk read failed".to_string()));
    assert_eq!(state.unread_error_count, 1);
    assert_eq!(state.diagnostic_counts().errors, 1);
    assert_eq!(state.toasts.len(), 1);
    assert_eq!(state.toasts[0].level, GuiToastLevel::Error);

    // Failed CleanCompleted pushes 1 diagnostic per failed outcome + 1 Error toast.
    state.apply_event(CoreEvent::CleanCompleted(CleanSummary {
        session_id: "s1".to_string(),
        mode: DeletionMode::Trash,
        freed_bytes: 0,
        succeeded_count: 0,
        failed_count: 1,
        skipped_count: 0,
        outcomes: vec![CleanItemOutcome {
            item_id: "item-1".to_string(),
            path: PathBuf::from("/tmp/locked"),
            size_bytes: 128,
            outcome: "Failed".to_string(),
            error: Some("permission denied".to_string()),
        }],
    }));
    assert_eq!(state.unread_error_count, 2);
    assert_eq!(state.diagnostic_counts().errors, 2);

    // AgentsReaped failure pushes diagnostic per failed PID + Error toast.
    state.apply_event(CoreEvent::AgentsReaped(ReapReport {
        dry_run: false,
        attempted_pids: vec![4242],
        reaped_pids: Vec::new(),
        skipped_protected_pids: Vec::new(),
        failed: vec![(4242, "EPERM".to_string())],
    }));
    assert_eq!(state.unread_error_count, 3);
    assert_eq!(state.diagnostic_counts().errors, 3);

    // ElevationAuthFailed pushes Warn diagnostic + Warn toast.
    state.apply_event(CoreEvent::ElevationAuthFailed("bad password".to_string()));
    assert_eq!(state.diagnostic_counts().warnings, 1);
    assert!(state.toasts.iter().any(|t| t.level == GuiToastLevel::Warn));

    // Navigating to Logs via refresh_section resets unread_error_count and loads backend logs
    // without spamming extra toasts for historical entries.
    let toasts_before_logs = state.toasts.len();
    adapter
        .refresh_section(&mut state, GuiSection::Logs)
        .await
        .expect("refresh logs");
    assert_eq!(state.section, GuiSection::Logs);
    assert_eq!(state.unread_error_count, 0);
    assert_eq!(state.toasts.len(), toasts_before_logs);
    assert!(state.diagnostic_counts().errors >= 4);
    assert!(state.diagnostic_counts().warnings >= 2);

    // Deduplication by live id > 0 and recent (level, source, message).
    let before_len = state.diagnostic_logs.len();
    let existing_live = state
        .diagnostic_logs
        .iter()
        .find(|e| e.id > 0 && e.id < (1u64 << 63))
        .expect("live entry from mock backend")
        .clone();
    state.push_diagnostic(existing_live, true);
    assert_eq!(state.diagnostic_logs.len(), before_len);

    let now = chrono::Utc::now();
    state.push_diagnostic(
        DiagnosticEntry {
            id: 0,
            timestamp: now,
            level: DiagnosticLevel::Info,
            source: "gui.test".to_string(),
            message: "same message".to_string(),
            detail: None,
            origin: DiagnosticOrigin::Live,
            ..Default::default()
        },
        true,
    );
    state.push_diagnostic(
        DiagnosticEntry {
            id: 0,
            timestamp: now,
            level: DiagnosticLevel::Info,
            source: "gui.test".to_string(),
            message: "same message".to_string(),
            detail: None,
            origin: DiagnosticOrigin::Live,
            ..Default::default()
        },
        true,
    );
    assert_eq!(state.diagnostic_logs.len(), before_len + 1);

    // Filtering and selection.
    state.set_log_filter(GuiLogFilter::Errors);
    assert!(
        state
            .filtered_diagnostics()
            .iter()
            .all(|e| e.level == DiagnosticLevel::Error)
    );
    state.set_log_filter(GuiLogFilter::Warnings);
    assert!(
        state
            .filtered_diagnostics()
            .iter()
            .all(|e| e.level == DiagnosticLevel::Warn)
    );
    state.set_log_filter(GuiLogFilter::All);
    let first_id = state.filtered_diagnostics()[0].id;
    state.select_log(first_id);
    assert_eq!(state.selected_log_id, Some(first_id));

    // Session filtering works alongside severity filtering.
    state.set_log_session_filter(GuiLogSessionFilter::History);
    assert!(
        state
            .filtered_diagnostics()
            .iter()
            .all(|e| e.is_persisted_history())
    );
    state.set_log_session_filter(GuiLogSessionFilter::CurrentSession);
    assert!(
        state
            .filtered_diagnostics()
            .iter()
            .all(|e| !e.is_persisted_history())
    );
    state.set_log_session_filter(GuiLogSessionFilter::All);

    // Clear resets logs, selection, and unread count.
    state.clear_diagnostics();
    assert!(state.diagnostic_logs.is_empty());
    assert_eq!(state.selected_log_id, None);
    assert_eq!(state.unread_error_count, 0);

    // Toast deduplication, cap at 6, TTL expiry, and dismissal.
    state.dismiss_all_toasts();
    assert!(state.toasts.is_empty());
    state.push_toast(GuiToastLevel::Info, "src", "hello", None);
    state.push_toast(GuiToastLevel::Info, "src", "hello", None);
    assert_eq!(state.toasts.len(), 1);
    assert_eq!(state.toasts[0].repeat_count, 2);
    assert_eq!(state.toasts[0].ttl_ms, 4_000);

    let info_created = state.toasts[0].created_at_ms;
    state.push_toast(GuiToastLevel::Warn, "src", "warn-1", None);
    let warn_created = state.toasts[1].created_at_ms;
    assert_eq!(state.toasts[1].ttl_ms, 6_000);
    state.push_toast(GuiToastLevel::Error, "src", "err-1", None);
    assert_eq!(state.toasts[2].ttl_ms, 8_000);

    // Expiry at info_created + 4000 drops Info while keeping Warn and Error.
    state.prune_expired_toasts(info_created.saturating_add(4_000));
    assert_eq!(state.toasts.len(), 2);
    assert_eq!(state.toasts[0].level, GuiToastLevel::Warn);

    // Expiry at warn_created + 6000 drops Warn while keeping Error.
    state.prune_expired_toasts(warn_created.saturating_add(6_000));
    assert_eq!(state.toasts.len(), 1);
    assert_eq!(state.toasts[0].level, GuiToastLevel::Error);

    let err_id = state.toasts[0].id;
    state.dismiss_toast(err_id);
    assert!(state.toasts.is_empty());

    for idx in 0..8 {
        state.push_toast(GuiToastLevel::Info, "src", format!("msg-{idx}"), None);
    }
    assert_eq!(state.toasts.len(), 6);
    assert_eq!(state.toasts[0].message, "msg-2");
    assert_eq!(state.toasts[5].message, "msg-7");
}

#[tokio::test]
async fn optimize_explicit_consent_advisory_and_elevation_password_flow() {
    let backend: Arc<dyn CoreBackend> =
        Arc::new(MockCoreBackend::new().with_elevation_password("secret"));
    let adapter = GuiAdapter::new(backend);
    let mut state = adapter.initial_state();

    adapter
        .refresh_section(&mut state, GuiSection::Optimize)
        .await
        .expect("refresh optimize");
    assert_eq!(state.section, GuiSection::Optimize);
    let report = state.optimizations.as_ref().expect("optimization report");
    assert_eq!(report.recommendations.len(), 3);
    assert_eq!(
        state.selected_opt_id.as_deref(),
        Some("opt.storage.fstrim_now")
    );

    // Advisory item cannot be auto-applied and never sets pending_opt_confirm.
    assert_eq!(
        state.request_apply_optimization("opt.storage.vm_discard_advisory"),
        GuiOptimizeAction::AdvisoryOnly
    );
    assert!(state.pending_opt_confirm.is_none());
    assert!(matches!(
        state.confirm_pending_optimization(),
        GuiOptimizeConfirmOutcome::NonePending
    ));

    // Missing ID returns NotFound.
    assert_eq!(
        state.request_apply_optimization("opt.does.not.exist"),
        GuiOptimizeAction::NotFound
    );

    // Non-elevated command requires explicit consent, then Ready without elevation prompt.
    assert_eq!(
        state.request_apply_optimization("opt.system.user_cache_tune"),
        GuiOptimizeAction::NeedsConfirmation
    );
    assert!(state.pending_opt_confirm.is_some());
    state.cancel_pending_optimization();
    assert!(state.pending_opt_confirm.is_none());

    assert_eq!(
        state.request_apply_optimization("opt.system.user_cache_tune"),
        GuiOptimizeAction::NeedsConfirmation
    );
    let user_rec = match state.confirm_pending_optimization() {
        GuiOptimizeConfirmOutcome::Ready(rec) => *rec,
        other => panic!("expected Ready for non-elevated command, got {other:?}"),
    };
    assert!(state.elevation_prompt.is_none());
    adapter
        .apply_optimization(
            &mut state,
            user_rec,
            false,
            ElevationCredential::NativePrompt,
        )
        .await
        .expect("apply non-elevated optimization");
    assert!(state.pending_opt_confirm.is_none());
    let last_res = state.last_opt_result.as_ref().expect("last_opt_result");
    assert_eq!(last_res.outcome, OptimizationOutcome::Applied);

    // Elevated command: explicit consent -> NeedsElevation -> wrong password fails -> right password applies!
    assert_eq!(
        state.request_apply_optimization("opt.storage.fstrim_now"),
        GuiOptimizeAction::NeedsConfirmation
    );
    assert!(matches!(
        state.confirm_pending_optimization(),
        GuiOptimizeConfirmOutcome::NeedsElevation
    ));
    let prompt = state
        .elevation_prompt
        .as_ref()
        .expect("elevation prompt opened for elevated optimization");
    assert!(prompt.password_supported);
    let elevated_rec = prompt
        .optimization
        .clone()
        .expect("optimization attached to elevation prompt");

    if let Some(prompt) = &mut state.elevation_prompt {
        prompt.submitting = true;
    }
    let err = adapter
        .apply_optimization(
            &mut state,
            elevated_rec.clone(),
            false,
            ElevationCredential::Password(ElevationPassword::new("wrong".to_string())),
        )
        .await
        .expect_err("wrong password must fail");
    assert!(matches!(err, GuiError::ElevationAuthFailed(_)));
    let prompt = state
        .elevation_prompt
        .as_ref()
        .expect("prompt remains open after wrong password");
    assert!(!prompt.submitting);
    assert_eq!(prompt.attempts, 1);
    assert!(prompt.error.is_some());
    assert!(state.status_message.starts_with("Authentication failed:"));

    if let Some(prompt) = &mut state.elevation_prompt {
        prompt.submitting = true;
    }
    adapter
        .apply_optimization(
            &mut state,
            elevated_rec,
            false,
            ElevationCredential::Password(ElevationPassword::new("secret".to_string())),
        )
        .await
        .expect("correct password applies optimization");
    assert!(state.elevation_prompt.is_none());
    assert!(state.pending_opt_confirm.is_none());
    assert!(!state.busy);
    let last_res = state.last_opt_result.as_ref().expect("last_opt_result");
    assert_eq!(last_res.id, "opt.storage.fstrim_now");
    assert_eq!(last_res.outcome, OptimizationOutcome::Applied);
    assert!(state.toasts.iter().any(|t| {
        t.level == GuiToastLevel::Success
            && t.source == broomie_i18n::tr(broomie_core::Language::En, "nav.section.optimize")
    }));

    // Failed outcome records diagnostic log and error toast.
    let before_errors = state.diagnostic_counts().errors;
    state.apply_event(CoreEvent::OptimizationApplied(OptimizationApplyResult {
        id: "opt.storage.fstrim_now".to_string(),
        title: "Reclaim Unused Storage Blocks Now (fstrim -av)".to_string(),
        outcome: OptimizationOutcome::Failed,
        detail: "exit status 1".to_string(),
        dry_run: false,
    }));
    assert_eq!(state.diagnostic_counts().errors, before_errors + 1);
    assert!(state.toasts.iter().any(|t| {
        t.level == GuiToastLevel::Error
            && t.source == broomie_i18n::tr(broomie_core::Language::En, "nav.section.optimize")
    }));
}

#[tokio::test]
async fn health_score_returns_deterministic_score_on_populated_state() {
    let backend: Arc<dyn CoreBackend> = Arc::new(MockCoreBackend::new());
    let adapter = GuiAdapter::new(backend);
    let mut state = adapter.initial_state();

    assert!(state.health_score().is_none());

    adapter
        .refresh_section(&mut state, GuiSection::Dashboard)
        .await
        .expect("refresh dashboard");

    let score_a = state.health_score().expect("health score populated");
    let score_b = state.health_score().expect("health score deterministic");
    assert_eq!(score_a, score_b);
    assert!(score_a.score <= 100);
    assert_eq!(score_a.factors.len(), 5);

    let res = state.resources.as_ref().expect("resources");
    let ag = state.agents.as_ref().expect("agents");
    let anomalies = ag.zombie_count + ag.orphan_count + ag.runaway_count;
    assert_eq!(score_a, res.health_score(anomalies));
    assert_eq!(score_a.grade, HealthGrade::from_score(score_a.score));
}

#[tokio::test]
async fn adapter_runs_smart_care_scan_and_apply_safe_with_toast() {
    let backend: Arc<dyn CoreBackend> = Arc::new(MockCoreBackend::new());
    let adapter = GuiAdapter::new(backend);
    let mut state = adapter.initial_state();

    adapter
        .run_smart_care_scan(&mut state)
        .await
        .expect("run smart care scan");
    assert!(!state.busy);

    let report = state
        .smart_care_report
        .as_ref()
        .expect("smart_care_report populated")
        .clone();
    assert!(report.pre_health.is_some());
    assert!(!report.safe_clean_items.is_empty());
    assert!(report.safe_reclaimable_bytes > 0);
    assert!(report.skipped_non_safe_count > 0);
    assert!(!report.optimizations.recommendations.is_empty());
    assert!(
        report
            .safe_clean_items
            .iter()
            .all(|item| item.risk == RiskLevel::Safe && item.requires_elevation.is_none())
    );

    let cancelled = CancellationToken::new();
    cancelled.cancel();
    assert!(matches!(
        adapter
            .run_smart_care_scan_cancellable(&mut state, cancelled.clone())
            .await,
        Err(GuiError::Cancelled)
    ));
    assert!(!state.busy);
    assert!(matches!(
        adapter
            .apply_smart_care_safe_cancellable(&mut state, Vec::new(), true, cancelled)
            .await,
        Err(GuiError::Cancelled)
    ));
    assert!(!state.busy);

    let mut candidate_items = report.safe_clean_items.clone();
    candidate_items.push(CleanItem {
        id: "synthetic.moderate".to_string(),
        cleaner_id: "test".to_string(),
        label: "Moderate Non-Safe Item".to_string(),
        path: PathBuf::from("/tmp/synthetic-moderate"),
        allowed_root: Some(PathBuf::from("/tmp")),
        size_bytes: 4096,
        file_count: 1,
        category: CleanerCategory::System,
        risk: RiskLevel::Moderate,
        method: CleanMethod::FileDelete,
        selected_by_default: false,
        requires_elevation: None,
        active_pids: Vec::new(),
        activity: None,
        guard_process_names: Vec::new(),
        guard_app_label: None,
        notes: None,
    });

    adapter
        .apply_smart_care_safe(&mut state, candidate_items, false)
        .await
        .expect("apply smart care safe");
    assert!(!state.busy);

    let apply_res = state
        .last_smart_care_result
        .as_ref()
        .expect("last_smart_care_result populated");
    assert!(!apply_res.dry_run);
    assert!(apply_res.post_health.is_some());
    assert_eq!(apply_res.skipped_non_safe_or_elevated, 1);
    assert!(apply_res.clean_summary.freed_bytes > 0);

    let pre_score = report.pre_health.as_ref().expect("pre health").score;
    let post_score = apply_res.post_health.as_ref().expect("post health").score;
    let freed_str = broomie_gui::state::format_bytes(apply_res.clean_summary.freed_bytes);
    let expected_health_delta = format!("Health {pre_score} -> {post_score}");
    assert!(
        state.toasts.iter().any(|toast| {
            toast.level == GuiToastLevel::Success
                && toast.source == "Smart Care"
                && toast.message.contains(&expected_health_delta)
                && toast.message.contains(&freed_str)
        }),
        "expected Success toast with Pre -> Post Health Score and freed bytes, got {:?}",
        state.toasts
    );
}

#[test]
fn state_handles_hygiene_profile_completed_event() {
    let backend = MockCoreBackend::new();
    let mut state = GuiState::from_backend(&backend);
    state.busy = true;

    state.apply_event(CoreEvent::HygieneProfileCompleted {
        profile_name: "daily-safe".to_string(),
        summary: CleanSummary {
            session_id: "hyg-daily-safe".to_string(),
            mode: DeletionMode::Trash,
            freed_bytes: 2 * 1024 * 1024,
            succeeded_count: 3,
            skipped_count: 1,
            failed_count: 0,
            outcomes: Vec::new(),
        },
    });
    assert!(!state.busy);
    assert!(state.status_message.contains("daily-safe"));
    assert!(
        state
            .toasts
            .iter()
            .any(|t| t.level == GuiToastLevel::Success
                && t.source
                    == broomie_i18n::tr(broomie_core::Language::En, "toast.source.hygiene")
                && t.message.contains("daily-safe")
                && t.message.contains("2.0 MiB"))
    );

    let before_errors = state.diagnostic_counts().errors;
    state.apply_event(CoreEvent::HygieneProfileCompleted {
        profile_name: "weekly-dev".to_string(),
        summary: CleanSummary {
            session_id: "hyg-weekly-dev".to_string(),
            mode: DeletionMode::Trash,
            freed_bytes: 0,
            succeeded_count: 0,
            skipped_count: 0,
            failed_count: 1,
            outcomes: vec![CleanItemOutcome {
                item_id: "hyg.fail".to_string(),
                path: PathBuf::from("/tmp/hyg-fail"),
                size_bytes: 512,
                outcome: "Failed".to_string(),
                error: Some("permission denied".to_string()),
            }],
        },
    });
    assert_eq!(state.diagnostic_counts().errors, before_errors + 1);
    assert!(state.toasts.iter().any(|t| {
        t.level == GuiToastLevel::Error
            && t.source == broomie_i18n::tr(broomie_core::Language::En, "toast.source.hygiene")
    }));
}

#[tokio::test]
async fn refresh_monitor_populates_hardware_health_and_network_and_smart_failure_caps_health() {
    let backend: Arc<dyn CoreBackend> = Arc::new(MockCoreBackend::new());
    let adapter = GuiAdapter::new(backend);
    let mut state = adapter.initial_state();

    adapter
        .refresh_section(&mut state, GuiSection::Monitor)
        .await
        .expect("refresh monitor");

    let hw = state
        .hardware_health
        .as_ref()
        .expect("hardware health populated");
    assert!(hw.battery.as_ref().is_some_and(|b| b.present));
    assert!(!hw.smart_disks.is_empty());
    assert!(!state.process_network.is_empty());
    assert!(state.process_network.len() <= 10);

    let baseline = state.health_score().expect("baseline health score");
    assert!(baseline.score > 44);

    state.apply_event(CoreEvent::HardwareHealthReady(HardwareHealthSnapshot {
        battery: Some(BatteryHealth {
            present: true,
            percent: Some(50.0),
            charging: false,
            cycle_count: Some(500),
            max_capacity_percent: Some(68.0),
            detail: "50% (discharging), health 68.0%, 500 cycles".to_string(),
            ..Default::default()
        }),
        smart_disks: vec![DiskSmartHealth {
            device: "/dev/nvme0n1".to_string(),
            model: Some("NVMe Drive".to_string()),
            wear_percent_used: Some(98),
            temperature_celsius: Some(65.0),
            power_on_hours: Some(25000),
            data_units_written_tb: Some(900.0),
            healthy: Some(false),
            detail: "Failing (98% wear)".to_string(),
        }],
        bluetooth_batteries: Vec::new(),
    }));

    let degraded = state.health_score().expect("degraded health score");
    assert!(
        degraded.score <= 44,
        "expected SMART failure to cap score <= 44, got {}",
        degraded.score
    );
    assert_eq!(degraded.grade, HealthGrade::Critical);
    assert!(
        degraded
            .warnings
            .iter()
            .any(|w| w.contains("S.M.A.R.T.") || w.contains("Critical")),
        "expected SMART critical warning, got {:?}",
        degraded.warnings
    );
    assert!(
        degraded.warnings.iter().any(|w| w.contains("Battery")),
        "expected battery degradation warning, got {:?}",
        degraded.warnings
    );
}

#[tokio::test]
async fn adapter_dispatches_orphaned_app_data_and_outdated_packages() {
    let backend: Arc<dyn CoreBackend> = Arc::new(MockCoreBackend::new());
    let adapter = GuiAdapter::new(backend);
    let mut state = adapter.initial_state();

    adapter
        .dispatch_command(&mut state, CoreCommand::ScanOrphanedAppData)
        .await
        .expect("scan orphaned app data");
    assert_eq!(state.orphaned_app_data.len(), 2);
    assert!(state.status_message.contains("Orphaned app data: 2"));

    adapter
        .dispatch_command(&mut state, CoreCommand::ScanOutdatedPackages)
        .await
        .expect("scan outdated packages");
    let report = state
        .outdated_report
        .as_ref()
        .expect("outdated report populated");
    assert_eq!(report.packages.len(), 2);
    assert_eq!(report.checked_managers.len(), 2);
    assert!(state.status_message.contains("Outdated packages: 2"));
}

#[tokio::test]
async fn state_disk_treemap_rects_produces_bounded_non_overlapping_rects() {
    let backend: Arc<dyn CoreBackend> = Arc::new(MockCoreBackend::new());
    let adapter = GuiAdapter::new(backend);
    let mut state = adapter.initial_state();

    assert!(state.disk_treemap_rects(680.0, 220.0, 14).is_empty());

    adapter
        .refresh_section(&mut state, GuiSection::Disk)
        .await
        .expect("refresh disk");

    let rects = state.disk_treemap_rects(680.0, 220.0, 14);
    assert_eq!(rects.len(), 2);
    for r in &rects {
        assert!(r.w > 0.0 && r.h > 0.0);
        assert!(r.x >= -0.01 && r.y >= -0.01);
        assert!(r.x + r.w <= 680.01 && r.y + r.h <= 220.01);
        assert!(r.ratio > 0.0 && r.ratio <= 1.0);
    }
    for i in 0..rects.len() {
        for j in (i + 1)..rects.len() {
            let a = &rects[i];
            let b = &rects[j];
            let sep_x = (a.x + a.w) <= b.x + 0.01 || (b.x + b.w) <= a.x + 0.01;
            let sep_y = (a.y + a.h) <= b.y + 0.01 || (b.y + b.h) <= a.y + 0.01;
            assert!(sep_x || sep_y, "treemap rects overlap: {a:?} vs {b:?}");
        }
    }
}

#[tokio::test]
async fn media_duplicate_selection_and_clean_items_enforce_keep_one_copy_invariant() {
    let backend: Arc<dyn CoreBackend> = Arc::new(MockCoreBackend::new());
    let adapter = GuiAdapter::new(backend.clone());
    let mut state = adapter.initial_state();
    let root = backend.paths().home;

    adapter
        .scan_media_duplicates(&mut state, root.clone(), 4, true)
        .await
        .expect("scan media duplicates");

    let report = state
        .media_duplicates
        .as_ref()
        .expect("media duplicates report");
    assert_eq!(report.groups.len(), 1);
    assert_eq!(report.groups[0].items.len(), 2);
    let keep_path = report.groups[0].items[0].path.clone();
    let dup_path = report.groups[0].items[1].path.clone();

    // Recommended [Keep] item MUST be refused even when no other copies are selected.
    assert!(report.groups[0].items[0].is_recommended_keep);
    assert!(!state.toggle_media_duplicate_selection(&keep_path));
    assert!(!state.is_media_duplicate_selected(&keep_path));

    // Selecting one duplicate copy succeeds.
    assert!(state.toggle_media_duplicate_selection(&dup_path));
    assert!(state.is_media_duplicate_selected(&dup_path));

    // Selecting the remaining copy in the group MUST be refused (keep >= 1 copy invariant).
    assert!(!state.toggle_media_duplicate_selection(&keep_path));
    assert!(!state.is_media_duplicate_selected(&keep_path));

    let clean_items = state.selected_media_clean_items();
    assert_eq!(clean_items.len(), 1);
    assert_eq!(clean_items[0].path, dup_path);
    assert_eq!(clean_items[0].risk, RiskLevel::Moderate);
    assert_eq!(clean_items[0].category, CleanerCategory::Duplicate);

    // Even if `selected_media_paths` is forcefully mutated to select ALL items in the group,
    // `selected_media_clean_items` re-verifies the invariant and refuses to return all copies.
    state.selected_media_paths.insert(keep_path.clone());
    let guarded = state.selected_media_clean_items();
    assert_eq!(guarded.len(), 1);
    assert_eq!(guarded[0].path, dup_path);

    // Deselecting works unconditionally, and unknown paths are rejected.
    assert!(state.toggle_media_duplicate_selection(&keep_path));
    assert!(state.toggle_media_duplicate_selection(&dup_path));
    assert!(state.selected_media_clean_items().is_empty());
    assert!(!state.toggle_media_duplicate_selection(&root.join("nonexistent.png")));

    // Cleaning selected duplicate prunes both `selected_media_paths` and `media_duplicates`.
    assert!(state.toggle_media_duplicate_selection(&dup_path));
    state.apply_event(CoreEvent::CleanCompleted(CleanSummary {
        session_id: "media-clean".to_string(),
        mode: DeletionMode::Trash,
        freed_bytes: 1_100_000,
        succeeded_count: 1,
        skipped_count: 0,
        failed_count: 0,
        outcomes: vec![CleanItemOutcome {
            item_id: format!("media_duplicate:{}", dup_path.to_string_lossy()),
            path: dup_path.clone(),
            size_bytes: 1_100_000,
            outcome: "Trashed".to_string(),
            error: None,
        }],
    }));
    assert!(!state.is_media_duplicate_selected(&dup_path));
    assert!(
        state
            .media_duplicates
            .as_ref()
            .is_some_and(|r| r.groups.is_empty()),
        "group with 1 remaining item should be removed after duplicate is trashed"
    );
}

#[tokio::test]
async fn adapter_dispatches_broken_files_sentinel_and_refresh_all() {
    let backend: Arc<dyn CoreBackend> = Arc::new(MockCoreBackend::new());
    let adapter = GuiAdapter::new(backend.clone());
    let mut state = adapter.initial_state();
    let root = backend.paths().home;

    adapter
        .scan_broken_files(&mut state, root, true)
        .await
        .expect("scan broken files");
    let broken = state.broken_files.as_ref().expect("broken files report");
    assert_eq!(broken.scanned_files, 64);
    assert_eq!(broken.broken_files.len(), 1);
    assert_eq!(broken.bad_extensions.len(), 1);
    assert!(state.status_message.contains("Integrity scan: 1 broken"));

    adapter
        .refresh_sentinel(&mut state)
        .await
        .expect("refresh sentinel");
    assert!(
        state
            .sentinel_status
            .as_ref()
            .is_some_and(|s| !s.service_installed)
    );
    assert_eq!(state.sentinel_events.len(), 1);
    assert_eq!(state.sentinel_events[0].app_name, "Slack");

    adapter
        .install_sentinel(&mut state)
        .await
        .expect("install sentinel");
    assert!(
        state
            .sentinel_status
            .as_ref()
            .is_some_and(|s| s.service_installed)
    );

    adapter
        .uninstall_sentinel(&mut state)
        .await
        .expect("uninstall sentinel");
    assert!(
        state
            .sentinel_status
            .as_ref()
            .is_some_and(|s| !s.service_installed)
    );

    // `refresh_all` preserves current section and populates sentinel status + events.
    state.section = GuiSection::Monitor;
    let mut fresh_state = adapter.initial_state();
    fresh_state.section = GuiSection::Dashboard;
    adapter
        .refresh_all(&mut fresh_state)
        .await
        .expect("refresh all");
    assert_eq!(fresh_state.section, GuiSection::Dashboard);
    assert!(fresh_state.sentinel_status.is_some());
    assert!(!fresh_state.sentinel_events.is_empty());
}

#[cfg(feature = "rune-ui")]
mod rune_headless_tests {
    use super::*;
    use broomie_core::analyzer::HiddenSpaceInsight;
    use broomie_gui::{GuiAction, GuiConfirmAction, GuiHost, new_headless_runtime};

    fn collect_a11y_labels(rt: &rune::Runtime<GuiState>) -> Vec<String> {
        let tree = rt.accessibility_tree();
        tree.nodes
            .iter()
            .filter_map(|(_, node)| node.label().map(str::to_owned))
            .collect()
    }

    async fn build_populated_state() -> Result<GuiState, GuiError> {
        let backend: Arc<dyn CoreBackend> = Arc::new(MockCoreBackend::new());
        let adapter = GuiAdapter::new(backend);
        let mut state = adapter.initial_state();
        adapter
            .dispatch_command(
                &mut state,
                CoreCommand::ScanCleaners {
                    profile: ScanProfile::Deep,
                    filter: None,
                    idle_days_override: None,
                    include_recent_projects: true,
                    sweep_days: None,
                },
            )
            .await?;
        adapter
            .dispatch_command(&mut state, CoreCommand::SampleResources)
            .await?;
        adapter
            .dispatch_command(&mut state, CoreCommand::ScanAgents)
            .await?;
        adapter
            .dispatch_command(
                &mut state,
                CoreCommand::GenerateJunkReport { since_hours: 24 },
            )
            .await?;
        adapter
            .refresh_section(&mut state, GuiSection::Disk)
            .await?;
        adapter
            .refresh_section(&mut state, GuiSection::AppsStartup)
            .await?;
        adapter
            .refresh_section(&mut state, GuiSection::Optimize)
            .await?;
        adapter
            .refresh_section(&mut state, GuiSection::Logs)
            .await?;
        state.section = GuiSection::Dashboard;
        Ok(state)
    }

    #[tokio::test]
    async fn headless_rune_runtime_renders_all_sections_and_metrics() {
        let state = build_populated_state()
            .await
            .expect("build populated state");
        let mut rt = new_headless_runtime(state, (1280.0, 800.0));
        rt.frame(0.0);

        // Verify 5-group sidebar navigation elements + Activity & Logs footer + dashboard metrics.
        for section in GuiSection::ALL {
            let nav_key = section.nav_key();
            assert!(
                rt.find(nav_key).is_some(),
                "missing sidebar nav element {nav_key}"
            );
        }
        assert!(rt.find("section-title").is_some());
        assert!(rt.find("action-refresh").is_some());
        assert!(rt.find("dashboard-metrics").is_some());
        assert!(rt.find("metric-reclaimable").is_some());
        assert!(rt.find("metric-health").is_some());
        assert!(rt.find("metric-cpu-ram").is_some());
        assert!(rt.find("metric-agents").is_some());

        let dashboard_labels = collect_a11y_labels(&rt);
        assert!(
            dashboard_labels.iter().any(|l| l.contains("Health Score")),
            "expected Health score in dashboard labels: {dashboard_labels:?}"
        );
        assert!(
            dashboard_labels.iter().any(|l| l.contains("23.5% CPU")),
            "expected CPU metric in dashboard labels: {dashboard_labels:?}"
        );
        assert!(
            dashboard_labels.iter().any(|l| l.contains("4 agents")),
            "expected agent count in dashboard labels: {dashboard_labels:?}"
        );

        // Navigate through each hub by clicking its Rune sidebar button & sub-tabs.
        let (x, y) = rt.find(GuiSection::Cleaner.nav_key()).expect("nav-cleaner");
        rt.pointer_down(x, y);
        rt.pointer_up(x, y);
        rt.frame(0.0);
        rt.frame(0.05);
        assert_eq!(rt.state.section, GuiSection::Cleaner);
        assert!(rt.find("cleaner-summary").is_some());
        assert!(rt.find("cleaner-item-0").is_some());
        let cleaner_labels = collect_a11y_labels(&rt);
        assert!(
            cleaner_labels.iter().any(|l| l.contains("Thumbnail Cache")),
            "expected Thumbnail Cache in cleaner labels"
        );

        rt.update(|s, tx| {
            GuiHost::dispatch_action(s, tx, GuiAction::Navigate(GuiSection::DevCaches));
        });
        rt.frame(0.0);
        assert_eq!(rt.state.section, GuiSection::DevCaches);
        assert!(rt.find("dev-caches-summary").is_some());
        assert!(rt.find("dev-item-0").is_some());
        let dev_labels = collect_a11y_labels(&rt);
        assert!(
            dev_labels
                .iter()
                .any(|l| l.contains("Cargo Registry Cache")),
            "expected Cargo Registry Cache in dev cache labels"
        );

        let (x, y) = rt.find(GuiSection::Monitor.nav_key()).expect("nav-monitor");
        rt.pointer_down(x, y);
        rt.pointer_up(x, y);
        rt.frame(0.0);
        assert_eq!(rt.state.section, GuiSection::Monitor);
        assert!(rt.find("monitor-health").is_some());
        assert!(rt.find("monitor-cpu").is_some());
        assert!(rt.find("monitor-ram").is_some());
        assert!(rt.find("disk-0").is_some());
        rt.update(|s, tx| {
            GuiHost::dispatch_action(
                s,
                tx,
                GuiAction::SetMonitorSubView(broomie_gui::state::MonitorSubView::Processes),
            );
        });
        rt.frame(0.0);
        rt.frame(0.05);
        assert!(rt.find("proc-0").is_some());
        let monitor_labels = collect_a11y_labels(&rt);
        assert!(
            monitor_labels.iter().any(|l| l.contains("rust-analyzer")),
            "expected rust-analyzer in monitor labels"
        );

        rt.update(|s, tx| {
            GuiHost::dispatch_action(s, tx, GuiAction::Navigate(GuiSection::Agents));
        });
        rt.frame(0.0);
        assert_eq!(rt.state.section, GuiSection::Agents);
        assert!(rt.find("agents-summary").is_some());
        assert!(rt.find("agents-table").is_some());
        assert!(rt.find("agent-row-3110").is_some());
        assert!(rt.find("agent-row-5402").is_some());
        assert!(rt.find("agent-row-6011").is_some());
        let agent_labels = collect_a11y_labels(&rt);
        assert!(
            agent_labels.iter().any(|l| l.contains("Orphaned Helper")),
            "expected Orphaned Helper in agent labels"
        );
        assert!(
            agent_labels.iter().any(|l| l.contains("Runaway")),
            "expected Runaway in agent labels"
        );

        rt.update(|s, tx| {
            GuiHost::dispatch_action(s, tx, GuiAction::Navigate(GuiSection::JunkRadar));
        });
        rt.frame(0.0);
        assert_eq!(rt.state.section, GuiSection::JunkRadar);
        assert!(rt.find("junk-summary").is_some());
        assert!(rt.find("writer-0").is_some());
        assert!(rt.find("growth-dir-0").is_some());
        let junk_labels = collect_a11y_labels(&rt);
        assert!(
            junk_labels.iter().any(|l| l.contains("cargo")),
            "expected cargo writer in junk radar labels"
        );

        let (x, y) = rt.find(GuiSection::Disk.nav_key()).expect("nav-disk");
        rt.pointer_down(x, y);
        rt.pointer_up(x, y);
        rt.frame(0.0);
        assert_eq!(rt.state.section, GuiSection::Disk);
        assert!(rt.find("disk-summary").is_some());
        assert!(rt.find("disk-tree-dirs").is_some());
        assert!(rt.find("disk-tree-dir-0").is_some());

        // Hidden Space Insights now lives under DiskSubView::Insights
        rt.update(|s, tx| {
            GuiHost::dispatch_action(
                s,
                tx,
                GuiAction::SetDiskSubView(broomie_gui::state::DiskSubView::Insights),
            );
        });
        rt.frame(0.0);
        rt.frame(0.05);
        assert!(rt.find("disk-hidden-insights").is_some());
        assert!(rt.find("disk-hidden-insight-0").is_some());
        assert!(rt.find("disk-hidden-insight-1").is_some());
        let disk_labels = collect_a11y_labels(&rt);
        assert!(
            disk_labels
                .iter()
                .any(|l| l.contains("Old Downloads (90d+)") && l.contains("1.42 GiB")),
            "expected hidden space insight label and formatted size in disk labels: {disk_labels:?}"
        );

        // Switch Disk subview to Large & Old Files
        rt.update(|s, tx| {
            GuiHost::dispatch_action(
                s,
                tx,
                GuiAction::SetDiskSubView(broomie_gui::state::DiskSubView::LargeOld),
            );
        });
        rt.frame(0.0);
        rt.frame(0.05);
        assert!(rt.find("disk-threshold-50").is_some());
        assert!(rt.find("disk-threshold-100").is_some());
        assert!(rt.find("disk-threshold-500").is_some());
        assert!(rt.find("disk-threshold-1024").is_some());
        assert!(rt.find("disk-clean-large-btn").is_some());
        assert!(rt.find("large-file-0").is_some());

        // Navigate directly to separate Recovery hub via sidebar
        let (rx, ry) = rt
            .find(GuiSection::Recovery.nav_key())
            .expect("nav-recovery");
        rt.pointer_down(rx, ry);
        rt.pointer_up(rx, ry);
        rt.frame(0.0);
        rt.frame(0.05);
        assert_eq!(rt.state.section, GuiSection::Recovery);
        assert!(rt.find("view-recovery").is_some());
        assert!(rt.find("hub-section-tabs").is_none());

        // Navigate across App & Tune and App & System sections directly via sidebar (no hub-section-tabs)
        assert!(rt.find("hub-section-tabs").is_none());
        let (ax, ay) = rt.find("nav-apps").expect("nav-apps");
        rt.pointer_down(ax, ay);
        rt.pointer_up(ax, ay);
        rt.frame(0.0);
        rt.frame(0.05);
        assert_eq!(rt.state.section, GuiSection::AppsStartup);
        assert!(rt.find("hub-section-tabs").is_none());

        let (ox, oy) = rt.find("nav-optimize").expect("nav-optimize");
        rt.pointer_down(ox, oy);
        rt.pointer_up(ox, oy);
        rt.frame(0.0);
        rt.frame(0.05);
        assert_eq!(rt.state.section, GuiSection::Optimize);

        let (sx, sy) = rt.find("nav-settings").expect("nav-settings");
        rt.pointer_down(sx, sy);
        rt.pointer_up(sx, sy);
        rt.frame(0.0);
        rt.frame(0.05);
        assert_eq!(rt.state.section, GuiSection::Settings);

        let (ux, uy) = rt.find("nav-update").expect("nav-update");
        rt.pointer_down(ux, uy);
        rt.pointer_up(ux, uy);
        rt.frame(0.0);
        rt.frame(0.05);
        assert_eq!(rt.state.section, GuiSection::Update);

        let (abx, aby) = rt.find("nav-about").expect("nav-about");
        rt.pointer_down(abx, aby);
        rt.pointer_up(abx, aby);
        rt.frame(0.0);
        rt.frame(0.05);
        assert_eq!(rt.state.section, GuiSection::About);

        let (x, y) = rt.find(GuiSection::Logs.nav_key()).expect("nav-logs");
        rt.pointer_down(x, y);
        rt.pointer_up(x, y);
        rt.frame(0.0);
        assert_eq!(rt.state.section, GuiSection::Logs);
        assert!(rt.find("logs-summary").is_some());
        assert!(rt.find("log-filter-all").is_some());
        assert!(rt.find("log-filter-errors").is_some());
        assert!(rt.find("log-filter-warnings").is_some());
        assert!(rt.find("log-clear-btn").is_some());
        assert!(rt.find("log-entry-0").is_some());
        assert!(rt.find("right-inspector-pane").is_none());
        let (lx, ly) = rt.find("log-entry-0").expect("log-entry-0");
        rt.pointer_down(lx, ly);
        rt.pointer_up(lx, ly);
        rt.frame(0.0);
        assert!(rt.find("log-detail-dialog").is_some());
        assert!(rt.find("log-detail-panel").is_some());
        assert!(rt.find("log-bug-report-preview").is_some());
        let (cx, cy) = rt
            .find("log-detail-close-btn")
            .expect("log-detail-close-btn");
        rt.pointer_down(cx, cy);
        rt.pointer_up(cx, cy);
        rt.frame(0.0);
        assert!(rt.find("log-detail-dialog").is_none());
    }

    #[tokio::test]
    async fn headless_rune_runtime_renders_elevation_modal_and_error() {
        let mut state = build_populated_state()
            .await
            .expect("build populated state");
        state.section = GuiSection::Cleaner;

        let mut rt = new_headless_runtime(state, (1280.0, 800.0));
        rt.frame(0.0);

        assert!(rt.find("cleaner-clean-btn").is_some());
        // Cleaner items render in filtered_cleaner_items() sort order; find the elevated item index.
        let elev_idx = rt
            .state
            .filtered_cleaner_items()
            .iter()
            .position(|item| item.requires_elevation.is_some())
            .expect("elevated cleaner item present");
        let elev_btn_key = format!("elevate-item-{elev_idx}");
        let (x, y) = rt.find(&elev_btn_key).expect("elevate item button");
        rt.pointer_down(x, y);
        rt.pointer_up(x, y);
        rt.frame(0.0);

        // Clicking Elevate opens the Confirm Modal first (matching live dispatch),
        // and confirming opens the shared Elevation Modal.
        assert!(rt.state.confirm_modal.is_some());
        assert!(rt.state.elevation_prompt.is_none());
        let (cfx, cfy) = rt.find("confirm-execute-btn").expect("confirm-execute-btn");
        rt.pointer_down(cfx, cfy);
        rt.pointer_up(cfx, cfy);
        rt.frame(0.0);

        assert!(rt.state.elevation_prompt.is_some());
        assert!(rt.find("elevation-modal").is_some());
        assert!(rt.find("elevation-password-input").is_some());
        assert!(rt.find("elevation-submit-password").is_some());
        assert!(rt.find("elevation-native-prompt").is_some());
        assert!(rt.find("elevation-cancel").is_some());
        assert!(rt.find("elevation-error").is_none());

        // Simulate ElevationAuthFailed event -> inline elevation-error renders inside modal.
        rt.update(|s, _tx| {
            s.apply_event(CoreEvent::ElevationAuthFailed(
                "Sorry, try again.".to_string(),
            ));
        });
        rt.frame(0.0);
        assert!(rt.find("elevation-modal").is_some());
        assert!(rt.find("elevation-error").is_some());
        let labels = collect_labels(&rt);
        assert!(
            labels.iter().any(|l| l.contains("Sorry, try again.")),
            "expected inline elevation error in accessibility labels: {labels:?}"
        );

        // Clicking Cancel closes the elevation modal.
        let (cx, cy) = rt.find("elevation-cancel").expect("elevation-cancel");
        rt.pointer_down(cx, cy);
        rt.pointer_up(cx, cy);
        rt.frame(0.0);
        assert!(rt.state.elevation_prompt.is_none());
        assert!(rt.find("elevation-modal").is_none());
    }

    #[tokio::test]
    async fn headless_rune_runtime_renders_disk_selection_logs_badge_and_toast_stack() {
        let mut state = build_populated_state()
            .await
            .expect("build populated state");
        state.section = GuiSection::Dashboard;
        state.apply_event(CoreEvent::Error("synthetic boom".to_string()));
        state.push_toast(
            GuiToastLevel::Error,
            "broomie_gui::core",
            "synthetic boom",
            None,
        );

        let mut rt = new_headless_runtime(state, (1280.0, 800.0));
        rt.frame(0.0);

        let nav_labels = collect_a11y_labels(&rt);
        assert!(
            nav_labels
                .iter()
                .any(|l| l == "Activity & Logs (1)" || l == "Error Logs (1)"),
            "expected unread badge on Activity & Logs nav item: {nav_labels:?}"
        );
        assert!(rt.find("toast-stack").is_some());
        let toast_id = rt.state.toasts[0].id;
        assert_eq!(rt.state.toasts[0].repeat_count, 2);
        let open_logs_key = format!("toast-open-logs-{toast_id}");
        let dismiss_key = format!("toast-dismiss-{toast_id}");
        assert!(rt.find(&open_logs_key).is_some());
        assert!(rt.find(&dismiss_key).is_some());
        assert!(
            nav_labels
                .iter()
                .any(|l| l.contains("(x2)") || l.contains("synthetic boom")),
            "expected toast content in labels"
        );

        // Clicking Open Logs navigates to Logs, marks read, and dismisses the toast.
        let (ox, oy) = rt.find(&open_logs_key).expect("toast open logs");
        rt.pointer_down(ox, oy);
        rt.pointer_up(ox, oy);
        rt.frame(0.0);
        assert_eq!(rt.state.section, GuiSection::Logs);
        assert_eq!(rt.state.unread_error_count, 0);
        assert!(rt.find("toast-stack").is_none());

        // Filter Errors and click log-entry-0.
        let (fx, fy) = rt.find("log-filter-errors").expect("log-filter-errors");
        rt.pointer_down(fx, fy);
        rt.pointer_up(fx, fy);
        rt.frame(0.0);
        assert_eq!(rt.state.log_filter, GuiLogFilter::Errors);

        let (lx, ly) = rt.find("log-entry-0").expect("log-entry-0");
        rt.pointer_down(lx, ly);
        rt.pointer_up(lx, ly);
        rt.frame(0.0);
        assert!(rt.state.selected_log_id.is_some());
        assert!(rt.state.log_detail_modal_open);
        assert!(rt.find("log-detail-dialog").is_some());
        assert!(rt.find("log-detail-panel").is_some());

        let (cx, cy) = rt
            .find("log-detail-close-btn")
            .expect("log-detail-close-btn");
        rt.pointer_down(cx, cy);
        rt.pointer_up(cx, cy);
        rt.frame(0.0);
        assert!(!rt.state.log_detail_modal_open);

        // Navigate to Disk, change threshold preset, and toggle large-file-0.
        let (dx, dy) = rt.find(GuiSection::Disk.nav_key()).expect("nav-disk");
        rt.pointer_down(dx, dy);
        rt.pointer_up(dx, dy);
        rt.frame(0.0);
        assert_eq!(rt.state.section, GuiSection::Disk);
        rt.update(|s, tx| {
            GuiHost::dispatch_action(
                s,
                tx,
                GuiAction::SetDiskSubView(broomie_gui::state::DiskSubView::LargeOld),
            );
        });
        rt.frame(0.0);

        let (tx, ty) = rt.find("disk-threshold-500").expect("disk-threshold-500");
        rt.pointer_down(tx, ty);
        rt.pointer_up(tx, ty);
        rt.frame(0.0);
        rt.frame(0.05);
        assert_eq!(rt.state.large_min_size_mb, 500);

        let (fx, fy) = rt.find("large-file-check-0").expect("large-file-check-0");
        rt.pointer_down(fx, fy);
        rt.pointer_up(fx, fy);
        rt.frame(0.0);
        assert_eq!(rt.state.selected_large_paths.len(), 1);
    }

    #[tokio::test]
    async fn headless_rune_runtime_renders_optimize_detail_consent_and_elevation() {
        let mut state = build_populated_state()
            .await
            .expect("build populated state");
        state.section = GuiSection::Optimize;
        state.widgets.inspector_pane.set_open(true);

        state.radar_subview = broomie_gui::state::RadarSubView::Sentinel;
        let mut rt = new_headless_runtime(state, (1280.0, 960.0));
        rt.frame(0.0);
        rt.frame(0.5);

        assert!(rt.find("opt-summary").is_some());
        assert!(rt.find("opt-item-0").is_some());
        assert!(rt.find("opt-item-1").is_some());
        assert!(rt.find("opt-item-2").is_some());
        assert!(rt.find("opt-detail").is_some());
        assert!(rt.find("opt-detail-root-cause").is_some());
        assert!(rt.find("opt-detail-evidence").is_some());
        assert!(rt.find("opt-detail-why").is_some());
        assert!(rt.find("opt-detail-outcome").is_some());
        assert!(rt.find("opt-detail-rollback").is_some());
        assert!(rt.find("opt-apply-btn").is_some());
        assert!(rt.find("opt-confirm-box").is_none());

        let opt_labels = collect_a11y_labels(&rt);
        assert!(
            opt_labels.iter().any(|l| l.contains("Root Cause:")),
            "expected 4-part summary in opt-detail accessibility labels"
        );
        assert!(
            opt_labels.iter().any(|l| l.contains("[Admin]")),
            "expected [Admin] badge in Optimize labels"
        );
        assert!(
            opt_labels.iter().any(|l| l.contains("[Advisory]")),
            "expected [Advisory] badge in Optimize labels"
        );

        // Select advisory item (opt-item-2) -> manual steps render and no apply button.
        let (ax, ay) = rt.find("opt-item-2").expect("opt-item-2");
        rt.pointer_down(ax, ay);
        rt.pointer_up(ax, ay);
        rt.frame(1.0);
        assert_eq!(
            rt.state.selected_opt_id.as_deref(),
            Some("opt.storage.vm_discard_advisory")
        );
        assert!(rt.find("opt-detail-advisory").is_some());
        assert!(rt.find("opt-apply-btn").is_none());

        // Select elevated command item (opt-item-0) -> click Apply -> explicit consent box opens.
        let (cx, cy) = rt.find("opt-item-0").expect("opt-item-0");
        rt.pointer_down(cx, cy);
        rt.pointer_up(cx, cy);
        rt.frame(1.0);
        assert!(rt.find("opt-apply-btn").is_some());

        let (bx, by) = rt.find("opt-apply-btn").expect("opt-apply-btn");
        rt.pointer_down(bx, by);
        rt.pointer_up(bx, by);
        rt.frame(1.0);
        assert!(rt.state.pending_opt_confirm.is_some());
        assert!(rt.find("opt-confirm-box").is_some());
        assert!(rt.find("opt-confirm-apply").is_some());
        assert!(rt.find("opt-confirm-cancel").is_some());

        // Click Confirm & Apply -> opens shared elevation modal for elevated optimization!
        let (kx, ky) = rt.find("opt-confirm-apply").expect("opt-confirm-apply");
        rt.pointer_down(kx, ky);
        rt.pointer_up(kx, ky);
        rt.frame(1.0);
        assert!(
            rt.state
                .elevation_prompt
                .as_ref()
                .is_some_and(|p| p.optimization.is_some())
        );
        assert!(rt.find("elevation-modal").is_some());
        assert!(rt.find("elevation-password-input").is_some());
        assert!(rt.find("elevation-submit-password").is_some());
    }

    #[tokio::test]
    async fn headless_rune_runtime_renders_hidden_insights_without_tree_and_uninstall_warning_toast()
     {
        let backend: Arc<dyn CoreBackend> = Arc::new(MockCoreBackend::new());
        let adapter = GuiAdapter::new(backend);
        let mut state = adapter.initial_state();
        state.section = GuiSection::Disk;
        state.apply_event(CoreEvent::HiddenSpaceInsightsReady(vec![
            HiddenSpaceInsight {
                id: "docker_data".to_string(),
                label: "Docker Data".to_string(),
                path: PathBuf::from("/home/dev/.local/share/docker"),
                size_bytes: 2 * 1024 * 1024 * 1024,
                hint: "Prune unused containers and images.".to_string(),
            },
        ]));
        state.apply_event(CoreEvent::UninstallConfigRefsReady {
            app_identifier: "com.crowdstrike.falcon".to_string(),
            refs: Vec::new(),
            official_warning: Some("Use vendor uninstaller tool.".to_string()),
        });

        state.disk_subview = broomie_gui::state::DiskSubView::Insights;
        let mut rt = new_headless_runtime(state, (1280.0, 800.0));
        rt.frame(0.0);

        assert!(rt.find("disk-empty").is_none());
        assert!(rt.find("disk-hidden-insights").is_some());
        assert!(rt.find("disk-hidden-insight-0").is_some());
        assert!(rt.find("toast-stack").is_some());
        let labels = collect_labels(&rt);
        assert!(
            labels.iter().any(|l| {
                l.contains("Docker Data")
                    && l.contains("2.00 GiB")
                    && l.contains("/home/dev/.local/share/docker")
                    && l.contains("Prune unused containers and images.")
            }),
            "expected complete hidden insight details in labels: {labels:?}"
        );
        assert!(
            labels.iter().any(|l| l.contains("com.crowdstrike.falcon")
                && l.contains("Use vendor uninstaller tool.")),
            "expected uninstaller warning toast in labels: {labels:?}"
        );
    }

    #[tokio::test]
    async fn headless_rune_runtime_renders_dashboard_smart_care_card() {
        let backend: Arc<dyn CoreBackend> = Arc::new(MockCoreBackend::new());
        let adapter = GuiAdapter::new(backend);
        let mut state = adapter.initial_state();
        state.section = GuiSection::Dashboard;

        adapter
            .run_smart_care_scan(&mut state)
            .await
            .expect("run smart care scan");
        let report = state
            .smart_care_report
            .as_ref()
            .expect("smart care report")
            .clone();
        let safe_reclaimable_str = broomie_gui::state::format_bytes(report.safe_reclaimable_bytes);
        let pre_score = report.pre_health.as_ref().expect("pre health").score;

        let mut rt = new_headless_runtime(state, (1280.0, 800.0));
        rt.frame(0.0);

        assert!(rt.find("dashboard-smart-care-card").is_some());
        assert!(rt.find("dashboard-smart-care-scan-btn").is_some());
        assert!(rt.find("dashboard-smart-care-apply-btn").is_some());

        let labels_pre = collect_a11y_labels(&rt);
        assert!(
            labels_pre.iter().any(|l| l.contains(&safe_reclaimable_str))
                && labels_pre.iter().any(|l| {
                    l.contains(&format!(
                        "Skipped non-safe: {}",
                        report.skipped_non_safe_count
                    )) && l.contains(&format!(
                        "Optimizations: {}",
                        report.optimizations.recommendations.len()
                    )) && l.contains(&format!("Health: {pre_score}/100"))
                }),
            "expected Smart Care scan metrics in dashboard labels: {labels_pre:?}"
        );

        // Apply safe fixes and verify Pre -> Post Health Score + freed bytes render on the card.
        let mut apply_state = rt.state.clone();
        adapter
            .apply_smart_care_safe(&mut apply_state, report.safe_clean_items.clone(), false)
            .await
            .expect("apply smart care safe");
        let apply_res = apply_state
            .last_smart_care_result
            .as_ref()
            .expect("apply result")
            .clone();
        let post_score = apply_res.post_health.as_ref().expect("post health").score;
        let freed_str = broomie_gui::state::format_bytes(apply_res.clean_summary.freed_bytes);

        rt.update(move |s, _tx| {
            *s = apply_state;
        });
        rt.frame(0.0);

        let labels_post = collect_a11y_labels(&rt);
        assert!(
            labels_post.iter().any(|l| {
                l.contains(&format!("Pre {pre_score}/100"))
                    && l.contains(&format!("Post {post_score}/100"))
                    && l.contains(&format!("Freed {freed_str}"))
            }),
            "expected Pre -> Post Health Score and Freed bytes in dashboard labels: {labels_post:?}"
        );

        // Click Scan Smart Care and Run Safe Fixes buttons in headless runtime.
        let (sx, sy) = rt
            .find("dashboard-smart-care-scan-btn")
            .expect("smart care scan btn");
        rt.pointer_down(sx, sy);
        rt.pointer_up(sx, sy);
        rt.frame(0.0);
        assert_eq!(rt.state.status_message, "Running Smart Care scan...");

        let (ax, ay) = rt
            .find("dashboard-smart-care-apply-btn")
            .expect("smart care apply btn");
        rt.pointer_down(ax, ay);
        rt.pointer_up(ax, ay);
        rt.frame(0.0);
        assert!(rt.state.status_message.contains("Smart Care"));
    }

    #[tokio::test]
    async fn headless_rune_runtime_renders_monitor_hardware_health_and_process_network() {
        let backend: Arc<dyn CoreBackend> = Arc::new(MockCoreBackend::new());
        let adapter = GuiAdapter::new(backend);
        let mut state = adapter.initial_state();

        adapter
            .refresh_section(&mut state, GuiSection::Monitor)
            .await
            .expect("refresh monitor");

        state.monitor_subview = broomie_gui::MonitorSubView::Hardware;
        let mut rt = new_headless_runtime(state, (1280.0, 960.0));
        rt.frame(0.0);

        assert!(rt.find("monitor-hardware-health").is_some());
        assert!(rt.find("monitor-hardware-battery").is_some());

        let hw_labels = collect_a11y_labels(&rt);
        assert!(
            hw_labels
                .iter()
                .any(|l| l.contains("Battery:") && l.contains("86%")),
            "expected battery health details in labels: {hw_labels:?}"
        );

        rt.update(|s, _tx| {
            s.hardware_subtab = broomie_gui::state::HardwareSubTab::StorageSmart;
        });
        rt.frame(0.0);
        assert!(rt.find("monitor-smart-disk-0").is_some());

        let hw_smart_labels = collect_a11y_labels(&rt);
        assert!(
            hw_smart_labels
                .iter()
                .any(|l| l.contains("/dev/nvme0n1") && l.contains("Samsung SSD 990 PRO 2TB")),
            "expected NVMe SMART details in labels: {hw_smart_labels:?}"
        );

        rt.update(|s, _tx| {
            s.monitor_subview = broomie_gui::MonitorSubView::Network;
        });
        rt.frame(0.0);
        assert!(rt.find("monitor-process-network").is_some());
        assert!(rt.find("net-proc-0").is_some());
        assert!(rt.find("net-proc-1").is_some());

        let net_labels = collect_a11y_labels(&rt);
        assert!(
            net_labels
                .iter()
                .any(|l| l.contains("firefox") && l.contains("TCP 14 est")),
            "expected firefox network summary in labels: {net_labels:?}"
        );
        assert!(
            net_labels
                .iter()
                .any(|l| l.contains("node") && l.contains("1 listen")),
            "expected node network summary in labels: {net_labels:?}"
        );
    }

    #[tokio::test]
    async fn headless_rune_runtime_renders_disk_treemap_media_dupes_and_broken_files() {
        let backend: Arc<dyn CoreBackend> = Arc::new(MockCoreBackend::new());
        let adapter = GuiAdapter::new(backend.clone());
        let mut state = adapter.initial_state();
        let root = backend.paths().home;

        adapter
            .refresh_section(&mut state, GuiSection::Disk)
            .await
            .expect("refresh disk");
        adapter
            .scan_media_duplicates(&mut state, root.clone(), 4, true)
            .await
            .expect("scan media duplicates");
        adapter
            .scan_broken_files(&mut state, root, true)
            .await
            .expect("scan broken files");

        let mut rt = new_headless_runtime(state, (1280.0, 1400.0));
        rt.frame(0.0);

        // Space Lens / Squarified Treemap
        assert!(rt.find("disk-treemap").is_some());
        assert!(rt.find("disk-treemap-canvas").is_some());
        assert!(rt.find("disk-treemap-tile-0").is_some());
        assert!(rt.find("disk-treemap-tile-1").is_some());
        let space_labels = collect_a11y_labels(&rt);
        assert!(
            space_labels
                .iter()
                .any(|l| l.contains("target") && l.contains('%')),
            "expected treemap tile label with percentage: {space_labels:?}"
        );

        // Switch Disk subview to Duplicates & Hygiene (Perceptual Media mode)
        rt.update(|s, tx| {
            GuiHost::dispatch_action(
                s,
                tx,
                GuiAction::SetDiskSubView(broomie_gui::state::DiskSubView::Duplicates),
            );
            GuiHost::dispatch_action(
                s,
                tx,
                GuiAction::SetDupesMode(broomie_gui::state::DupesMode::Media),
            );
        });
        rt.frame(0.0);

        // Perceptual Media Duplicates
        assert!(rt.find("disk-media-dupes").is_some());
        assert!(rt.find("disk-media-scan-btn").is_some());
        assert!(rt.find("disk-media-trash-btn").is_some());
        assert!(rt.find("disk-media-summary").is_some());
        assert!(rt.find("disk-media-group-0").is_some());
        assert!(rt.find("disk-media-item-0-0").is_some());
        assert!(rt.find("disk-media-item-0-1").is_some());

        // Broken Files & Bad Extensions
        assert!(rt.find("disk-broken-files").is_some());
        assert!(rt.find("disk-broken-scan-btn").is_some());
        assert!(rt.find("disk-broken-summary").is_some());
        assert!(rt.find("disk-broken-file-0").is_some());
        assert!(rt.find("disk-bad-ext-0").is_some());

        let labels = collect_labels(&rt);
        assert!(
            labels.iter().any(|l| l.contains("[Keep]")),
            "expected [Keep] badge on recommended keep copy: {labels:?}"
        );
        assert!(
            labels
                .iter()
                .any(|l| l.contains("pdf") && l.contains("missing PDF %%EOF trailer")),
            "expected broken PDF details in labels: {labels:?}"
        );
        assert!(
            labels.iter().any(|l| l.contains("jpg -> png")),
            "expected bad extension mismatch in labels: {labels:?}"
        );

        // Click duplicate item (index 1) -> selects it; then click [Keep] item (index 0) -> guard refuses!
        let (dx, dy) = rt.find("disk-media-item-0-1").expect("disk-media-item-0-1");
        rt.pointer_down(dx, dy);
        rt.pointer_up(dx, dy);
        rt.frame(0.0);
        assert_eq!(rt.state.selected_media_paths.len(), 1);

        let (kx, ky) = rt.find("disk-media-item-0-0").expect("disk-media-item-0-0");
        rt.pointer_down(kx, ky);
        rt.pointer_up(kx, ky);
        rt.frame(0.0);
        assert_eq!(rt.state.selected_media_paths.len(), 1);
        assert!(
            rt.state
                .status_message
                .contains("At least one copy in each duplicate group must be kept")
        );

        // Click Move Selected to Trash -> prepares 1 item.
        let (tx, ty) = rt
            .find("disk-media-trash-btn")
            .expect("disk-media-trash-btn");
        rt.pointer_down(tx, ty);
        rt.pointer_up(tx, ty);
        rt.frame(0.0);
        assert_eq!(rt.state.status_message, "Ready to trash 1 media duplicate");
    }

    #[tokio::test]
    async fn headless_rune_runtime_renders_junk_radar_sentinel_watcher() {
        let backend: Arc<dyn CoreBackend> = Arc::new(MockCoreBackend::new());
        let adapter = GuiAdapter::new(backend);
        let mut state = adapter.initial_state();

        adapter
            .refresh_section(&mut state, GuiSection::JunkRadar)
            .await
            .expect("refresh junk radar");

        state.radar_subview = broomie_gui::state::RadarSubView::Sentinel;
        let mut rt = new_headless_runtime(state, (1280.0, 960.0));
        rt.frame(0.0);

        assert!(rt.find("sentinel-watcher").is_some());
        assert!(rt.find("sentinel-toggle-btn").is_some());
        assert!(rt.find("sentinel-notice").is_some());
        assert!(rt.find("sentinel-status").is_some());
        assert!(rt.find("sentinel-events").is_some());
        assert!(rt.find("sentinel-event-0").is_some());

        let labels = collect_labels(&rt);
        assert!(
            labels.iter().any(|l| l
                .contains("Read-only detector: notifies on uninstalled apps, never auto-deletes")),
            "expected explicit non-destructive Sentinel notice in labels: {labels:?}"
        );
        assert!(
            labels
                .iter()
                .any(|l| l.contains("systemd-user") && l.contains("Status: Off")),
            "expected Sentinel status in labels: {labels:?}"
        );
        assert!(
            labels
                .iter()
                .any(|l| l.contains("Slack") && l.contains("2 remnants") && l.contains("18.0 MiB")),
            "expected Sentinel event details in labels: {labels:?}"
        );

        // Toggle install button while off -> Installing message.
        let (bx, by) = rt.find("sentinel-toggle-btn").expect("sentinel-toggle-btn");
        rt.pointer_down(bx, by);
        rt.pointer_up(bx, by);
        rt.frame(0.0);
        assert_eq!(
            rt.state.status_message,
            "Installing opt-in Sentinel service..."
        );

        // Install via adapter and verify button toggles to Uninstall Service.
        let mut installed_state = rt.state.clone();
        adapter
            .install_sentinel(&mut installed_state)
            .await
            .expect("install sentinel");
        rt.update(move |s, _tx| {
            *s = installed_state;
        });
        rt.frame(0.0);

        let installed_labels = collect_a11y_labels(&rt);
        assert!(
            installed_labels
                .iter()
                .any(|l| l.contains("Status: Installed")),
            "expected Installed status after opt-in: {installed_labels:?}"
        );
        let (ux, uy) = rt.find("sentinel-toggle-btn").expect("sentinel-toggle-btn");
        rt.pointer_down(ux, uy);
        rt.pointer_up(ux, uy);
        rt.frame(0.0);
        assert_eq!(rt.state.status_message, "Uninstalling Sentinel service...");
    }

    #[tokio::test]
    async fn headless_rune_runtime_treemap_narrow_window_and_optimize_orphans_outdated() {
        let backend: Arc<dyn CoreBackend> = Arc::new(MockCoreBackend::new());
        let adapter = GuiAdapter::new(backend);
        let mut state = adapter.initial_state();

        adapter
            .refresh_section(&mut state, GuiSection::Disk)
            .await
            .expect("refresh disk");
        let mut rt_narrow = new_headless_runtime(state.clone(), (800.0, 900.0));
        rt_narrow.frame(0.0);
        assert!(rt_narrow.find("disk-treemap").is_some());
        assert!(rt_narrow.find("disk-treemap-viewport").is_some());
        assert!(rt_narrow.find("disk-treemap-canvas").is_some());

        adapter
            .refresh_section(&mut state, GuiSection::AppsStartup)
            .await
            .expect("refresh apps startup");
        adapter
            .refresh_orphans_and_outdated(&mut state)
            .await
            .expect("refresh orphans and outdated");
        assert!(!state.orphaned_app_data.is_empty());
        assert!(state.outdated_report.is_some());

        state.section = GuiSection::AppsStartup;
        state.apps_subview = broomie_gui::state::AppsSubView::Orphans;
        let mut rt_apps = new_headless_runtime(state, (1280.0, 960.0));
        rt_apps.frame(0.0);
        let orphan_labels = collect_a11y_labels(&rt_apps);
        assert!(
            orphan_labels.iter().any(|l| !l.is_empty()),
            "expected orphaned app entries in AppsStartup::Orphans labels"
        );

        rt_apps.update(|s, tx| {
            GuiHost::dispatch_action(
                s,
                tx,
                GuiAction::SetAppsSubView(broomie_gui::state::AppsSubView::Outdated),
            );
        });
        rt_apps.frame(0.0);
        assert!(rt_apps.find("outdated-pkg-0").is_some());
    }

    #[tokio::test]
    async fn headless_rune_runtime_renders_dashboard_autostart_card() {
        let backend: Arc<dyn CoreBackend> = Arc::new(MockCoreBackend::new());
        let adapter = GuiAdapter::new(backend);
        let mut state = adapter.initial_state();

        adapter
            .refresh_section(&mut state, GuiSection::Dashboard)
            .await
            .expect("refresh dashboard");
        let initial_status = state
            .auto_start_status
            .as_ref()
            .expect("dashboard refresh populates auto_start_status")
            .clone();
        assert!(!initial_status.enabled);
        let expected_mechanism =
            broomie_gui::state::format_autostart_backend(initial_status.backend);

        // Start with System lives cleanly under Settings -> Daemon & Startup.
        state.section = GuiSection::Settings;
        state.settings_tab = broomie_gui::SettingsTab::DaemonStartup;
        let mut rt = new_headless_runtime(state, (1280.0, 960.0));
        rt.frame(0.0);

        assert!(rt.find("settings-autostart-box").is_some());
        assert!(rt.find("settings-autostart-switch").is_some());

        let labels_disabled = collect_a11y_labels(&rt);
        assert!(
            labels_disabled
                .iter()
                .any(|l| l.contains("Start with System")),
            "expected Start with System in Settings -> Daemon & Startup labels: {labels_disabled:?}"
        );
        assert!(
            labels_disabled
                .iter()
                .any(|l| l.contains(expected_mechanism)),
            "expected autostart mechanism {expected_mechanism} in labels: {labels_disabled:?}"
        );
        assert!(
            labels_disabled
                .iter()
                .any(|l| l.contains(&initial_status.location)),
            "expected autostart location in labels: {labels_disabled:?}"
        );

        // Toggling switch updates status message for headless test handler.
        let (tx, ty) = rt
            .find("settings-autostart-switch")
            .expect("settings-autostart-switch");
        rt.pointer_down(tx, ty);
        rt.pointer_up(tx, ty);
        rt.frame(0.0);
        assert_eq!(rt.state.status_message, "Enabling Start with System...");

        // Enabling via adapter updates autostart status cleanly.
        let mut enabled_state = rt.state.clone();
        adapter
            .set_auto_start(&mut enabled_state, true, AutoStartMode::Gui)
            .await
            .expect("set auto start enabled");
        enabled_state.section = GuiSection::Settings;
        enabled_state.settings_tab = broomie_gui::SettingsTab::DaemonStartup;
        rt.update(move |s, _tx| {
            *s = enabled_state;
        });
        rt.frame(0.0);
        assert!(
            rt.state
                .auto_start_status
                .as_ref()
                .is_some_and(|st| st.enabled)
        );

        let labels_enabled = collect_a11y_labels(&rt);
        assert!(
            labels_enabled
                .iter()
                .any(|l| l.contains("Start with System")),
            "expected Start with System in Settings -> Daemon & Startup enabled labels: {labels_enabled:?}"
        );
        assert!(
            labels_enabled
                .iter()
                .any(|l| l.contains(expected_mechanism)),
            "expected autostart mechanism {expected_mechanism} in enabled labels: {labels_enabled:?}"
        );

        let (dx, dy) = rt
            .find("settings-autostart-switch")
            .expect("settings-autostart-switch");
        rt.pointer_down(dx, dy);
        rt.pointer_up(dx, dy);
        rt.frame(0.0);
        assert_eq!(rt.state.status_message, "Disabling Start with System...");
    }

    #[tokio::test]
    async fn headless_rune_runtime_renders_runtime_mode_pill() {
        let backend: Arc<dyn CoreBackend> = Arc::new(MockCoreBackend::new());
        let adapter = GuiAdapter::new(backend);
        let state = adapter.initial_state();
        assert_eq!(state.runtime_info.mode, BackendMode::Standalone);

        let mut rt = new_headless_runtime(state, (1280.0, 960.0));
        rt.frame(0.0);
        assert!(rt.find("runtime-mode-pill").is_some());
        let standalone_labels = collect_a11y_labels(&rt);
        assert!(
            standalone_labels.iter().any(|l| l == "Standalone"),
            "expected Standalone runtime pill label: {standalone_labels:?}"
        );

        rt.update(|s, _tx| {
            s.runtime_info.mode = BackendMode::Daemon {
                pid: 9876,
                uptime_secs: 42,
                active_jobs: 2,
                persistent: false,
                socket_path: "/tmp/broomie.sock".to_string(),
            };
        });
        rt.frame(0.0);
        assert!(rt.find("runtime-mode-pill").is_some());
        let daemon_labels = collect_a11y_labels(&rt);
        assert!(
            daemon_labels
                .iter()
                .any(|l| l == "Daemon • PID 9876 • 2 jobs"),
            "expected Daemon runtime pill label: {daemon_labels:?}"
        );
    }

    #[test]
    fn headless_confirm_modal_requires_danger_checkbox_for_permanent_and_shred() {
        let backend = MockCoreBackend::new();
        let mut state = GuiState::from_backend(&backend);
        state.section = GuiSection::Cleaner;
        state.deletion_mode = DeletionMode::Permanent;
        state.apply_event(CoreEvent::ScanCompleted(ScanSummary {
            profile: ScanProfile::Quick,
            items: vec![CleanItem {
                id: "tmp:cache".to_string(),
                cleaner_id: "tmp".to_string(),
                label: "Temp Cache".to_string(),
                path: std::path::PathBuf::from("/tmp/cache"),
                allowed_root: Some(std::path::PathBuf::from("/tmp")),
                size_bytes: 1024,
                file_count: 1,
                category: CleanerCategory::System,
                risk: RiskLevel::Safe,
                method: CleanMethod::FileDelete,
                selected_by_default: true,
                requires_elevation: None,
                active_pids: Vec::new(),
                activity: None,
                guard_process_names: Vec::new(),
                guard_app_label: None,
                notes: None,
            }],
            total_bytes: 1024,
            selected_bytes: 1024,
            duration_ms: 5,
        }));

        let mut rt = new_headless_runtime(state, (1280.0, 800.0));
        rt.frame(0.0);

        let (bx, by) = rt.find("cleaner-clean-btn").expect("cleaner-clean-btn");
        rt.pointer_down(bx, by);
        rt.pointer_up(bx, by);
        rt.frame(0.0);

        let modal = rt
            .state
            .confirm_modal
            .as_ref()
            .expect("confirm modal opened");
        assert!(modal.is_danger);
        assert!(modal.requires_checkbox);
        assert!(!modal.danger_acknowledged);
        assert!(rt.find("confirm-danger-ack").is_some());
        assert!(rt.find("confirm-execute-btn").is_some());

        // Acknowledge checkbox and cancel cleanly.
        rt.update(|s, tx| {
            GuiHost::dispatch_action(s, tx, GuiAction::SetConfirmDangerAck(true));
        });
        rt.frame(0.0);
        assert!(
            rt.state
                .confirm_modal
                .as_ref()
                .is_some_and(|m| m.danger_acknowledged)
        );

        let (cx, cy) = rt.find("confirm-cancel-btn").expect("confirm-cancel-btn");
        rt.pointer_down(cx, cy);
        rt.pointer_up(cx, cy);
        rt.frame(0.0);
        assert!(rt.state.confirm_modal.is_none());
    }

    #[tokio::test]
    async fn headless_renders_all_11_sections_and_5_groups_across_en_vi_and_7_themes() {
        use broomie_core::{Language, ThemeKind};

        let mut state = build_populated_state()
            .await
            .expect("build populated state");
        state.config.lang = Language::Vi;
        state.settings_draft.lang = Language::Vi;

        if let Some(scan) = &mut state.scan_summary {
            scan.items.push(CleanItem {
                id: "test:safe_confirm".to_string(),
                cleaner_id: "test.safe".to_string(),
                label: "Safe Confirm Item".to_string(),
                path: PathBuf::from("/tmp/safe_confirm.cache"),
                allowed_root: Some(PathBuf::from("/tmp")),
                size_bytes: 2048,
                file_count: 1,
                category: CleanerCategory::System,
                risk: RiskLevel::Safe,
                method: CleanMethod::FileDelete,
                selected_by_default: true,
                requires_elevation: None,
                active_pids: Vec::new(),
                activity: None,
                guard_process_names: Vec::new(),
                guard_app_label: None,
                notes: None,
            });
        }
        state.clear_cleaner_selection();
        state.toggle_item_selection("test:safe_confirm");

        let mut rt = new_headless_runtime(state, (1280.0, 900.0));
        rt.frame(0.0);

        let vi_labels = collect_a11y_labels(&rt);
        for group in broomie_gui::GuiSidebarGroup::ALL {
            let expected = group.localized_label(Language::Vi);
            assert!(
                vi_labels.iter().any(|l| l == expected),
                "missing VI sidebar group label '{expected}': {vi_labels:?}"
            );
        }
        for section in GuiSection::ALL {
            if section == GuiSection::Logs {
                continue;
            }
            let expected = section.localized_label(Language::Vi);
            assert!(
                vi_labels.iter().any(|l| l == expected),
                "missing VI section sidebar label '{expected}': {vi_labels:?}"
            );
        }

        // Switch across all 7 ThemeKind palettes + EN/VI and walk all 11 sections.
        for kind in [
            ThemeKind::Adaptive,
            ThemeKind::Catppuccin,
            ThemeKind::TokyoNight,
            ThemeKind::Gruvbox,
            ThemeKind::Dracula,
            ThemeKind::Nord,
            ThemeKind::HighContrast,
        ] {
            let lang = if kind == ThemeKind::Nord {
                Language::En
            } else {
                Language::Vi
            };
            rt.update(move |s, tx| {
                GuiHost::dispatch_action(s, tx, GuiAction::SetThemePreview(kind));
                GuiHost::dispatch_action(s, tx, GuiAction::SetLanguagePreview(lang));
            });
            rt.frame(0.0);
        }

        for section in GuiSection::ALL {
            rt.update(move |s, tx| {
                GuiHost::dispatch_action(s, tx, GuiAction::Navigate(section));
            });
            rt.frame(0.0);
            assert_eq!(rt.state.section, section);
        }
    }

    #[tokio::test]
    async fn headless_unified_confirm_modal_gates_actions_and_enforces_danger_checkbox() {
        use broomie_core::analyzer::{DuplicateGroup, DuplicateReport};
        use broomie_core::monitor::ReapAction;

        let mut state = build_populated_state()
            .await
            .expect("build populated state");
        state
            .installed_apps
            .push(broomie_core::analyzer::InstalledApp {
                name: "SampleApp".to_string(),
                identifier: "com.example.sample".to_string(),
                version: Some("1.0.0".to_string()),
                install_path: Some(PathBuf::from("/Applications/SampleApp.app")),
                estimated_size_bytes: Some(1_048_576),
                installed_at: None,
                source: broomie_core::analyzer::AppSource::MacAppBundle,
                icon_path: None,
            });
        state.selected_app_id = Some("com.example.sample".to_string());
        state.duplicates = Some(DuplicateReport {
            groups: vec![DuplicateGroup {
                hash_hex: "deadbeef".to_string(),
                file_size: 2048,
                paths: vec![
                    PathBuf::from("/tmp/dup_a.bin"),
                    PathBuf::from("/tmp/dup_b.bin"),
                ],
                wasted_bytes: 2048,
            }],
            total_wasted_bytes: 2048,
            scanned_files: 10,
        });
        state
            .selected_dupe_paths
            .insert(PathBuf::from("/tmp/dup_b.bin"));
        state
            .selected_large_paths
            .insert(state.large_files[0].path.clone());
        let adapter = GuiAdapter::new(Arc::new(MockCoreBackend::new()));
        adapter
            .run_smart_care_scan(&mut state)
            .await
            .expect("smart care scan");

        if let Some(scan) = &mut state.scan_summary {
            scan.items.push(CleanItem {
                id: "test:safe_confirm".to_string(),
                cleaner_id: "test.safe".to_string(),
                label: "Safe Confirm Item".to_string(),
                path: PathBuf::from("/tmp/safe_confirm.cache"),
                allowed_root: Some(PathBuf::from("/tmp")),
                size_bytes: 2048,
                file_count: 1,
                category: CleanerCategory::System,
                risk: RiskLevel::Safe,
                method: CleanMethod::FileDelete,
                selected_by_default: true,
                requires_elevation: None,
                active_pids: Vec::new(),
                activity: None,
                guard_process_names: Vec::new(),
                guard_app_label: None,
                notes: None,
            });
        }
        state.clear_cleaner_selection();
        state.toggle_item_selection("test:safe_confirm");

        let mut rt = new_headless_runtime(state, (1280.0, 900.0));
        rt.frame(0.0);

        // Clean items + Media Duplicates open confirm_modal via GuiHost::dispatch_action
        rt.update(|s, tx| {
            GuiHost::dispatch_action(s, tx, GuiAction::RequestCleanCleaner);
        });
        rt.frame(0.0);
        assert!(rt.state.confirm_modal.is_some());
        assert!(rt.find("confirm-modal").is_some());
        rt.update(|s, tx| {
            GuiHost::dispatch_action(s, tx, GuiAction::ConfirmModalCancel);
        });
        rt.frame(0.0);
        assert!(rt.state.confirm_modal.is_none());

        // Verify unified GuiConfirmModal gates & renders all remaining GuiConfirmAction kinds cleanly
        let large_clean_items = rt.state.selected_large_file_clean_items();
        let exact_clean_items = rt.state.selected_exact_duplicate_clean_items();
        for (title, is_danger, mode, act) in [
            (
                "Clean Large Files",
                false,
                Some(DeletionMode::Trash),
                GuiConfirmAction::CleanItems {
                    section: GuiSection::Disk,
                    items: large_clean_items,
                    mode: DeletionMode::Trash,
                },
            ),
            (
                "Clean Exact Duplicates",
                false,
                Some(DeletionMode::Trash),
                GuiConfirmAction::CleanExactDuplicates {
                    items: exact_clean_items,
                    mode: DeletionMode::Trash,
                },
            ),
            (
                "Clean Media Duplicates",
                false,
                Some(DeletionMode::Trash),
                GuiConfirmAction::CleanMediaDuplicates {
                    items: Vec::new(),
                    mode: DeletionMode::Trash,
                },
            ),
            (
                "Run Smart Care Safe Fixes",
                false,
                Some(DeletionMode::Trash),
                GuiConfirmAction::SmartCareApply {
                    items: Vec::new(),
                    dry_run: false,
                },
            ),
            (
                "Reap Agents",
                true,
                None,
                GuiConfirmAction::ReapAgents {
                    action: ReapAction::ReapAllOrphans { force: false },
                    dry_run: false,
                },
            ),
            (
                "Uninstall App",
                true,
                Some(DeletionMode::Trash),
                GuiConfirmAction::UninstallApp {
                    app_identifier: "com.example.sample".to_string(),
                    remnants_only: false,
                    mode: DeletionMode::Trash,
                    keep_data: true,
                },
            ),
        ] {
            rt.update(move |s, _tx| {
                s.confirm_modal = Some(broomie_gui::GuiConfirmModal {
                    title: title.to_string(),
                    message: format!("Confirm {title}?"),
                    is_danger,
                    requires_checkbox: false,
                    danger_acknowledged: false,
                    item_count: 1,
                    total_bytes: 2048,
                    mode,
                    action: act,
                });
            });
            rt.frame(0.0);
            assert!(rt.state.confirm_modal.is_some());
            assert!(rt.find("confirm-modal").is_some());
            rt.update(|s, tx| {
                GuiHost::dispatch_action(s, tx, GuiAction::ConfirmModalCancel);
            });
            rt.frame(0.0);
            assert!(rt.state.confirm_modal.is_none());
        }

        // Permanent & Shred require danger_acknowledged == true and auto-reset to Trash after clean!
        for danger_mode in [DeletionMode::Permanent, DeletionMode::Shred] {
            rt.update(move |s, tx| {
                GuiHost::dispatch_action(s, tx, GuiAction::SetDeletionMode(danger_mode));
                GuiHost::dispatch_action(s, tx, GuiAction::RequestCleanCleaner);
            });
            rt.frame(0.0);
            let modal = rt.state.confirm_modal.as_ref().expect("danger modal");
            assert!(modal.is_danger);
            assert!(modal.requires_checkbox);
            assert!(!modal.danger_acknowledged);
            rt.update(|s, tx| {
                GuiHost::dispatch_action(s, tx, GuiAction::SetConfirmDangerAck(true));
            });
            assert!(
                rt.state
                    .confirm_modal
                    .as_ref()
                    .is_some_and(|m| m.danger_acknowledged)
            );
            rt.update(move |s, _tx| {
                s.confirm_modal = None;
                s.apply_event(CoreEvent::CleanCompleted(CleanSummary {
                    session_id: "test-session".to_string(),
                    mode: danger_mode,
                    freed_bytes: 512,
                    succeeded_count: 1,
                    failed_count: 0,
                    skipped_count: 0,
                    outcomes: Vec::new(),
                }));
            });
            assert_eq!(rt.state.deletion_mode, DeletionMode::Trash);
        }
    }

    #[tokio::test]
    async fn headless_sibling_elevate_button_no_double_toggle_and_orphans_outdated_full_list() {
        use broomie_core::analyzer::{
            OrphanedAppEntry, OutdatedPackage, OutdatedReport, RemnantConfidence, RemnantKind,
        };

        let mut state = build_populated_state()
            .await
            .expect("build populated state");
        state.section = GuiSection::Cleaner;
        state.orphaned_app_data = (0..8)
            .map(|i| OrphanedAppEntry {
                id: format!("orphan-{i}"),
                app_guess: format!("OrphanApp{i}"),
                path: PathBuf::from(format!("/tmp/orphan-{i}")),
                size_bytes: 1024 * (i as u64 + 1),
                kind: RemnantKind::Cache,
                confidence: RemnantConfidence::High,
                reason: "No installed app".to_string(),
                selected_by_default: false,
            })
            .collect();
        state.outdated_report = Some(OutdatedReport {
            packages: (0..8)
                .map(|i| OutdatedPackage {
                    manager: "cargo".to_string(),
                    name: format!("pkg-{i}"),
                    current_version: "0.1.0".to_string(),
                    latest_version: "0.2.0".to_string(),
                    update_command: format!("cargo install pkg-{i}"),
                })
                .collect(),
            checked_managers: vec!["cargo".to_string()],
            duration_ms: 10,
        });

        let elev_idx = state
            .filtered_cleaner_items()
            .iter()
            .position(|item| item.requires_elevation.is_some())
            .expect("elevated item");
        let elev_id = state.filtered_cleaner_items()[elev_idx].id.clone();
        let was_selected = state.is_item_selected(&elev_id);

        let mut rt = new_headless_runtime(state, (1280.0, 960.0));
        rt.frame(0.0);

        // Clicking sibling Elevate opens confirm modal WITHOUT toggling item selection,
        // and confirming opens elevation prompt cleanly!
        let (ex, ey) = rt
            .find(&format!("elevate-item-{elev_idx}"))
            .expect("sibling elevate button");
        rt.pointer_down(ex, ey);
        rt.pointer_up(ex, ey);
        rt.frame(0.0);
        assert!(rt.state.confirm_modal.is_some());
        assert_eq!(rt.state.is_item_selected(&elev_id), was_selected);
        let (cfx, cfy) = rt.find("confirm-execute-btn").expect("confirm-execute-btn");
        rt.pointer_down(cfx, cfy);
        rt.pointer_up(cfx, cfy);
        rt.frame(0.0);
        assert!(rt.state.elevation_prompt.is_some());
        assert_eq!(rt.state.is_item_selected(&elev_id), was_selected);

        rt.update(|s, tx| {
            GuiHost::dispatch_action(s, tx, GuiAction::CancelElevation);
            GuiHost::dispatch_action(s, tx, GuiAction::Navigate(GuiSection::AppsStartup));
            GuiHost::dispatch_action(
                s,
                tx,
                GuiAction::SetAppsSubView(broomie_gui::state::AppsSubView::Orphans),
            );
        });
        rt.frame(0.0);
        // Verify >5 items render without .take(5) truncation!
        assert!(rt.find("orphan-row-7").is_some());

        rt.update(|s, tx| {
            GuiHost::dispatch_action(
                s,
                tx,
                GuiAction::SetAppsSubView(broomie_gui::state::AppsSubView::Outdated),
            );
        });
        rt.frame(0.0);
        assert!(rt.find("outdated-pkg-7").is_some());
    }

    #[tokio::test]
    async fn headless_disk_treemap_drilldown_breadcrumbs_dupes_and_hygiene() {
        use broomie_core::analyzer::{DuplicateGroup, DuplicateReport, HygieneScanReport};

        let mut state = build_populated_state()
            .await
            .expect("build populated state");
        state.section = GuiSection::Disk;
        state.duplicates = Some(DuplicateReport {
            groups: vec![DuplicateGroup {
                hash_hex: "abc".to_string(),
                file_size: 4096,
                paths: vec![
                    PathBuf::from("/tmp/exact_keep.bin"),
                    PathBuf::from("/tmp/exact_drop.bin"),
                ],
                wasted_bytes: 4096,
            }],
            total_wasted_bytes: 4096,
            scanned_files: 4,
        });
        state.hygiene = Some(HygieneScanReport {
            empty_dirs: vec![PathBuf::from("/tmp/empty_dir_1")],
            broken_symlinks: vec![PathBuf::from("/tmp/broken_link_1")],
        });

        if let Some(scan) = &mut state.scan_summary {
            scan.items.push(CleanItem {
                id: "test:safe_confirm".to_string(),
                cleaner_id: "test.safe".to_string(),
                label: "Safe Confirm Item".to_string(),
                path: PathBuf::from("/tmp/safe_confirm.cache"),
                allowed_root: Some(PathBuf::from("/tmp")),
                size_bytes: 2048,
                file_count: 1,
                category: CleanerCategory::System,
                risk: RiskLevel::Safe,
                method: CleanMethod::FileDelete,
                selected_by_default: true,
                requires_elevation: None,
                active_pids: Vec::new(),
                activity: None,
                guard_process_names: Vec::new(),
                guard_app_label: None,
                notes: None,
            });
        }
        state.clear_cleaner_selection();
        state.toggle_item_selection("test:safe_confirm");

        let mut rt = new_headless_runtime(state, (1280.0, 900.0));
        rt.frame(0.0);

        // Click first treemap tile to drill down and assert breadcrumb + Up button appear!
        assert!(rt.state.disk_breadcrumb.is_empty());
        let (tx, ty) = rt.find("disk-treemap-tile-0").expect("disk-treemap-tile-0");
        rt.pointer_down(tx, ty);
        rt.pointer_up(tx, ty);
        rt.frame(0.0);
        assert!(!rt.state.disk_breadcrumb.is_empty());
        let (ux, uy) = rt.find("disk-breadcrumb-up").expect("disk-breadcrumb-up");
        rt.pointer_down(ux, uy);
        rt.pointer_up(ux, uy);
        rt.frame(0.0);
        assert!(rt.state.disk_breadcrumb.is_empty());

        // Switch to Duplicates & Hygiene, verify keep-1 guard and hygiene selection
        rt.update(|s, tx| {
            GuiHost::dispatch_action(
                s,
                tx,
                GuiAction::SetDiskSubView(broomie_gui::state::DiskSubView::Duplicates),
            );
            GuiHost::dispatch_action(
                s,
                tx,
                GuiAction::ToggleExactDuplicate(PathBuf::from("/tmp/exact_drop.bin")),
            );
            GuiHost::dispatch_action(
                s,
                tx,
                GuiAction::ToggleHygienePath(PathBuf::from("/tmp/empty_dir_1")),
            );
        });
        rt.frame(0.0);
        assert!(rt.find("disk-exact-dupes").is_some());
        assert!(
            !rt.state
                .toggle_exact_duplicate_selection(&PathBuf::from("/tmp/exact_keep.bin"))
        );
        assert_eq!(rt.state.selected_hygiene_clean_items().len(), 1);
    }

    #[tokio::test]
    async fn headless_agents_reap_controls_and_junk_radar_window_timer_sentinel_audit() {
        use broomie_core::monitor::{ReapReport, TimerStatus};
        use broomie_core::storage::AuditRecord;
        use chrono::Utc;

        let mut state = build_populated_state()
            .await
            .expect("build populated state");
        let adapter = GuiAdapter::new(Arc::new(MockCoreBackend::new()));
        adapter
            .refresh_section(&mut state, GuiSection::JunkRadar)
            .await
            .expect("refresh junk radar");
        state.section = GuiSection::Agents;
        state.selected_agent_pid = Some(5402);
        state.last_reap = Some(ReapReport {
            dry_run: true,
            attempted_pids: vec![5402],
            reaped_pids: vec![5402],
            skipped_protected_pids: Vec::new(),
            failed: Vec::new(),
        });
        state.radar_timer = Some(TimerStatus {
            installed: true,
            backend: "systemd-user".to_string(),
            unit_path: Some(PathBuf::from("/tmp/broomie-radar.timer")),
            interval_minutes: Some(60),
            detail: "Active".to_string(),
            active: Some(true),
            ..Default::default()
        });
        state.audit_logs = vec![AuditRecord {
            id: Some(1),
            session_id: "sess-audit".to_string(),
            timestamp: Utc::now(),
            cleaner_id: "sys.tmp".to_string(),
            path: "/tmp/stale.log".to_string(),
            size_bytes: 2048,
            deletion_mode: "Trash".to_string(),
            risk_level: "Safe".to_string(),
            outcome: "Trashed".to_string(),
            error_msg: None,
        }];

        let mut rt = new_headless_runtime(state, (1280.0, 960.0));
        rt.frame(0.0);

        assert!(rt.find("agent-graceful-kill-btn").is_some());
        assert!(rt.find("agent-force-kill-btn").is_some());
        assert!(rt.find("agent-reap-zombie-parent-btn").is_some());
        assert!(rt.find("agents-reap-orphans-btn").is_some());

        // Navigate to Junk Radar: Writers & Window, Sentinel Acknowledge, Audit History
        rt.update(|s, tx| {
            GuiHost::dispatch_action(s, tx, GuiAction::Navigate(GuiSection::JunkRadar));
            GuiHost::dispatch_action(
                s,
                tx,
                GuiAction::SetRadarWindow(broomie_gui::state::RadarWindow::Days30),
            );
        });
        rt.frame(0.0);
        assert_eq!(rt.state.radar_since_hours, 24 * 30);
        assert!(rt.find("radar-window-tabs").is_some());
        assert!(rt.find("radar-take-snapshot-btn").is_some());
        assert!(rt.find("radar-timer-toggle-btn").is_some());

        rt.update(|s, tx| {
            GuiHost::dispatch_action(
                s,
                tx,
                GuiAction::SetRadarSubView(broomie_gui::state::RadarSubView::Sentinel),
            );
        });
        rt.frame(0.0);
        assert!(rt.find("sentinel-ack-0").is_some());
        rt.update(|s, _tx| {
            if let Some(id) = s.sentinel_events.first().and_then(|e| e.id) {
                s.apply_event(CoreEvent::SentinelEventAcknowledged { id });
            }
        });
        assert!(rt.state.sentinel_events[0].acknowledged);

        rt.update(|s, tx| {
            GuiHost::dispatch_action(
                s,
                tx,
                GuiAction::SetRadarSubView(broomie_gui::state::RadarSubView::Audit),
            );
        });
        rt.frame(0.0);
        rt.frame(0.05);
        assert!(rt.find("audit-row-0").is_some());
        assert!(rt.find("audit-detail-panel").is_some());
    }

    #[tokio::test]
    async fn headless_apps_optimize_macos_utilities_settings_palette_and_jobs_drawer() {
        use broomie_core::analyzer::{InstalledApp, StartupBackend, StartupEntry};
        use broomie_core::{
            BackgroundJobInfo, BackgroundJobState, DaemonStatusInfo, InstallPackaging,
            SlimCandidate, TouchIdStatus, UpdateCheckResult,
        };
        use chrono::Utc;

        let mut state = build_populated_state()
            .await
            .expect("build populated state");
        // Mock macOS profile to verify Touch ID + Universal App Slimmer cards render cleanly
        state.profile.os = OsKind::MacOs {
            version: "15.2".to_string(),
        };
        state.touchid_status = Some(TouchIdStatus {
            supported_os: true,
            enabled: false,
            legacy_sudo_has_tid: false,
            sudo_local_path: PathBuf::from("/etc/pam.d/sudo_local"),
        });
        state.slim_candidates = vec![SlimCandidate {
            app_name: "UniversalDemo".to_string(),
            bundle_path: PathBuf::from("/Applications/UniversalDemo.app"),
            binary_paths: vec![PathBuf::from(
                "/Applications/UniversalDemo.app/Contents/MacOS/Demo",
            )],
            reclaimable_bytes: 8_388_608,
            skipped_reason: None,
        }];
        state.installed_apps = vec![InstalledApp {
            name: "Falcon".to_string(),
            identifier: "com.crowdstrike.falcon".to_string(),
            version: Some("7.0".to_string()),
            install_path: Some(PathBuf::from("/Applications/Falcon.app")),
            estimated_size_bytes: Some(50_000_000),
            installed_at: None,
            source: broomie_core::analyzer::AppSource::MacAppBundle,
            icon_path: None,
        }];
        state.selected_app_id = Some("com.crowdstrike.falcon".to_string());
        state.apply_event(CoreEvent::UninstallConfigRefsReady {
            app_identifier: "com.crowdstrike.falcon".to_string(),
            official_warning: Some("Use official vendor uninstaller.".to_string()),
            refs: vec![ConfigReference {
                file: PathBuf::from("/Users/test/.zshrc"),
                line: 42,
                matched_token: "falcon".to_string(),
            }],
        });
        state.startup_entries = vec![StartupEntry {
            id: "com.example.agent".to_string(),
            name: "Example Agent".to_string(),
            command: "/usr/local/bin/example-agent".to_string(),
            enabled: true,
            backend: StartupBackend::LaunchAgent,
            source_path: Some(PathBuf::from(
                "~/Library/LaunchAgents/com.example.agent.plist",
            )),
        }];
        state.daemon_status = Some(DaemonStatusInfo {
            pid: 7777,
            binary_version: "0.1.1".to_string(),
            build_id: "test-fp".to_string(),
            protocol_version: 1,
            uptime_secs: 600,
            persistent: true,
            idle_timeout_secs: None,
            connected_clients: 1,
            active_commands: 0,
            active_jobs: 1,
            total_jobs: 1,
            sentinel_embedded: true,
            socket_path: "/tmp/broomie.sock".to_string(),
            warm_telemetry_ready: true,
        });
        state.background_jobs = vec![BackgroundJobInfo {
            job_id: "job-disk-1".to_string(),
            label: "Space Lens scan".to_string(),
            state: BackgroundJobState::Running,
            started_at: Utc::now(),
            finished_at: None,
            event_count: 5,
            error: None,
            dedup_key: None,
        }];
        state.update_check = Some(UpdateCheckResult {
            current_version: "0.1.1".to_string(),
            latest_version: "0.2.0".to_string(),
            update_available: true,
            release_url: "https://github.com/era-oss/broomie/releases/tag/v0.2.0".to_string(),
            asset_name: Some("broomie-gui-v0.2.0.tar.xz".to_string()),
            asset_url: Some("https://example.test/broomie-gui.tar.xz".to_string()),
            sha256_url: None,
            notes_excerpt: Some("GUI overhaul".to_string()),
            checked_at: Some(Utc::now() - chrono::Duration::hours(2)),
            from_cache: true,
            next_check_at: Some(Utc::now() + chrono::Duration::hours(10)),
            assets: Vec::new(),
            ..Default::default()
        });

        let mut rt = new_headless_runtime(state, (1280.0, 960.0));

        // 1. AppsStartup: toggles, official warning, config refs (in Right Inspector), Startup Switch
        rt.update(|s, tx| {
            GuiHost::dispatch_action(s, tx, GuiAction::Navigate(GuiSection::AppsStartup));
            s.widgets.inspector_pane.set_open(true);
        });
        rt.frame(0.0);
        rt.frame(0.5);
        assert!(rt.find("apps-keep-personal-data").is_some());
        assert!(rt.find("apps-remnants-only").is_some());
        assert!(rt.find("app-official-uninstaller-warning").is_some());
        assert!(rt.find("app-config-ref-0").is_some());

        rt.update(|s, tx| {
            GuiHost::dispatch_action(
                s,
                tx,
                GuiAction::SetAppsSubView(broomie_gui::state::AppsSubView::Startup),
            );
        });
        rt.frame(0.0);
        assert!(rt.find("startup-switch-0").is_some());

        // 2. Schedules (Auto-Hygiene profiles) + Optimize (System Doctor & TouchID/Slimmer)
        rt.update(|s, tx| {
            GuiHost::dispatch_action(s, tx, GuiAction::Navigate(GuiSection::Schedules));
        });
        rt.frame(0.0);
        assert!(rt.find("view-schedules").is_some());
        assert!(rt.find("schedules-profile-item-daily-safe").is_some());

        rt.update(|s, tx| {
            GuiHost::dispatch_action(s, tx, GuiAction::Navigate(GuiSection::Optimize));
            GuiHost::dispatch_action(
                s,
                tx,
                GuiAction::SetOptimizeSubView(broomie_gui::state::OptimizeSubView::Utilities),
            );
        });
        rt.frame(0.0);
        assert!(rt.find("doctor-card").is_some());
        assert!(rt.find("macos-touchid-card").is_some());
        assert!(rt.find("macos-slimmer-card").is_some());

        // 3. Settings: draft dirty/reset/excludes/whitelist/tray/autostart/Self-Update packaging
        rt.update(|s, tx| {
            GuiHost::dispatch_action(s, tx, GuiAction::Navigate(GuiSection::Settings));
            s.settings_tab = broomie_gui::SettingsTab::CleaningVault;
            GuiHost::dispatch_action(
                s,
                tx,
                GuiAction::AddExcludePattern("/tmp/ignore".to_string()),
            );
            GuiHost::dispatch_action(
                s,
                tx,
                GuiAction::AddWhitelistDomain("example.org".to_string()),
            );
            GuiHost::dispatch_action(s, tx, GuiAction::ToggleMinimizeToTray);
            GuiHost::dispatch_action(s, tx, GuiAction::SetAutoStartMode(AutoStartMode::Sentinel));
        });
        rt.frame(0.0);
        assert!(rt.state.settings_dirty);
        assert!(rt.find("settings-unsaved-badge").is_some());
        assert!(rt.find("settings-exclude-row-0").is_some());
        assert!(rt.find("settings-whitelist-row-0").is_some());
        // Global update banner should be visible while on Settings (non-UpdatesAbout tab).
        assert!(rt.find("update-available-banner").is_some());
        assert!(rt.find("update-banner-open-btn").is_some());
        assert!(rt.find("update-banner-dismiss-btn").is_some());

        // Navigate to Update section: banner hides when already on GuiSection::Update.
        rt.update(|s, tx| {
            GuiHost::dispatch_action(s, tx, GuiAction::ResetSettingsDraft);
            GuiHost::dispatch_action(s, tx, GuiAction::Navigate(GuiSection::Update));
        });
        rt.frame(0.0);
        assert!(!rt.state.settings_dirty);
        assert!(rt.find("update-available-banner").is_none());
        assert!(rt.find("update-view").is_some());
        assert!(rt.find("update-apply-btn").is_some());
        assert!(rt.find("update-cooldown-notice").is_some());
        let standalone_labels = collect_a11y_labels(&rt);
        assert!(standalone_labels.iter().any(|l| l == "Update Now"));

        // Packaged installs (e.g. macOS Broomie.app) now self-update in place as well:
        // same one-click "Update Now" action, with the detected install method shown.
        rt.update(|s, _tx| {
            s.update_packaging = InstallPackaging::PackagedBundle;
            s.update_method = broomie_core::UpdateMethod::MacAppBundle;
        });
        rt.frame(0.0);
        let packaged_labels = collect_a11y_labels(&rt);
        assert!(packaged_labels.iter().any(|l| l == "Update Now"));
        assert!(
            packaged_labels
                .iter()
                .any(|l| l.contains("macOS app (verified DMG"))
        );

        // 4. Command Palette (`Ctrl+P`) & Daemon Jobs Drawer
        rt.update(|s, tx| {
            GuiHost::dispatch_action(s, tx, GuiAction::ToggleCommandPalette);
            GuiHost::dispatch_action(s, tx, GuiAction::SetCommandPaletteQuery("Logs".to_string()));
        });
        rt.frame(0.0);
        assert!(rt.find("command-palette-modal").is_some());
        rt.update(|s, tx| {
            GuiHost::dispatch_action(s, tx, GuiAction::CloseCommandPalette);
            GuiHost::dispatch_action(s, tx, GuiAction::Navigate(GuiSection::Logs));
            GuiHost::dispatch_action(s, tx, GuiAction::ToggleJobsDrawer);
        });
        rt.frame(0.0);
        assert_eq!(rt.state.section, GuiSection::Logs);
        assert!(rt.find("jobs-drawer-modal").is_some());
        assert!(rt.find("job-row-job-disk-1").is_some());
    }
}

#[test]
fn apply_event_auto_start_status_ready_syncs_config_and_formats_cleanly() {
    assert_eq!(
        broomie_gui::state::format_autostart_backend(AutoStartBackend::LinuxXdgAutostart),
        "Linux XDG Autostart"
    );
    assert_eq!(
        broomie_gui::state::format_autostart_backend(AutoStartBackend::MacOsLaunchAgent),
        "macOS LaunchAgent"
    );
    assert_eq!(
        broomie_gui::state::format_autostart_backend(AutoStartBackend::WindowsRegistryRun),
        "Windows Registry Run"
    );
    assert_eq!(
        broomie_gui::state::format_autostart_mode(AutoStartMode::Daemon),
        "Daemon (Background)"
    );
    assert_eq!(
        broomie_gui::state::format_autostart_mode(AutoStartMode::Gui),
        "Desktop App"
    );
    assert_eq!(
        broomie_gui::state::format_autostart_mode(AutoStartMode::Sentinel),
        "Sentinel Watcher"
    );

    let backend = MockCoreBackend::new();
    let mut state = GuiState::from_backend(&backend);
    state.busy = true;
    assert!(!state.config.start_with_system);
    assert!(state.auto_start_status.is_none());

    let enabled = AutoStartStatus {
        enabled: true,
        mode: AutoStartMode::Gui,
        backend: AutoStartBackend::MacOsLaunchAgent,
        command: Some("/Applications/Broomie.app/Contents/MacOS/broomie".to_string()),
        location: "~/Library/LaunchAgents/com.broomie.autostart.plist".to_string(),
        detail: "LaunchAgent installed".to_string(),
    };
    state.apply_event(CoreEvent::AutoStartStatusReady(enabled.clone()));
    assert!(!state.busy);
    assert!(state.config.start_with_system);
    assert_eq!(state.auto_start_status.as_ref(), Some(&enabled));
    assert!(state.status_message.contains("enabled"));
    assert!(state.status_message.contains("macOS LaunchAgent"));
    assert!(!state.status_message.contains("MacOsLaunchAgent"));

    let disabled = AutoStartStatus {
        enabled: false,
        mode: AutoStartMode::Sentinel,
        backend: AutoStartBackend::WindowsRegistryRun,
        command: None,
        location: r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run\Broomie".to_string(),
        detail: "Registry entry removed".to_string(),
    };
    state.apply_event(CoreEvent::AutoStartStatusReady(disabled.clone()));
    assert!(!state.config.start_with_system);
    assert_eq!(state.auto_start_status.as_ref(), Some(&disabled));
    assert!(state.status_message.contains("disabled"));
    assert!(state.status_message.contains("Windows Registry Run"));
    assert!(!state.status_message.contains("WindowsRegistryRun"));
}

#[tokio::test]
async fn adapter_refreshes_and_toggles_auto_start() {
    let backend: Arc<dyn CoreBackend> = Arc::new(MockCoreBackend::new());
    let adapter = GuiAdapter::new(backend);
    let mut state = adapter.initial_state();

    adapter
        .refresh_auto_start(&mut state)
        .await
        .expect("refresh auto start");
    assert!(
        state
            .auto_start_status
            .as_ref()
            .is_some_and(|st| !st.enabled)
    );
    assert!(!state.config.start_with_system);

    adapter
        .set_auto_start(&mut state, true, AutoStartMode::Gui)
        .await
        .expect("enable auto start");
    let enabled_status = state
        .auto_start_status
        .as_ref()
        .expect("enabled auto start status");
    assert!(enabled_status.enabled);
    assert_eq!(enabled_status.mode, AutoStartMode::Gui);
    assert!(enabled_status.command.is_some());
    assert!(!enabled_status.location.is_empty());
    assert!(state.config.start_with_system);

    adapter
        .set_auto_start(&mut state, false, AutoStartMode::Gui)
        .await
        .expect("disable auto start");
    let disabled_status = state
        .auto_start_status
        .as_ref()
        .expect("disabled auto start status");
    assert!(!disabled_status.enabled);
    assert!(disabled_status.command.is_none());
    assert!(!state.config.start_with_system);
}

#[tokio::test]
async fn adapter_refreshes_orphaned_app_data_and_outdated_packages() {
    let backend: Arc<dyn CoreBackend> = Arc::new(MockCoreBackend::new());
    let adapter = GuiAdapter::new(backend);
    let mut state = adapter.initial_state();

    adapter
        .refresh_orphans_and_outdated(&mut state)
        .await
        .expect("refresh orphans and outdated");
    assert!(!state.orphaned_app_data.is_empty());
    let outdated = state
        .outdated_report
        .as_ref()
        .expect("outdated report populated");
    assert!(!outdated.packages.is_empty());
}

struct DaemonStubBackend {
    inner: MockCoreBackend,
    runtime: BackendRuntimeInfo,
}

impl CoreBackend for DaemonStubBackend {
    fn execute<'life0, 'async_trait>(
        &'life0 self,
        cmd: CoreCommand,
        events: mpsc::Sender<CoreEvent>,
        cancel: CancellationToken,
    ) -> Pin<Box<dyn Future<Output = Result<(), BroomieError>> + Send + 'async_trait>>
    where
        'life0: 'async_trait,
        Self: 'async_trait,
    {
        self.inner.execute(cmd, events, cancel)
    }

    fn profile(&self) -> PlatformProfile {
        self.inner.profile()
    }

    fn config(&self) -> BroomieConfig {
        self.inner.config()
    }

    fn paths(&self) -> StandardPaths {
        self.inner.paths()
    }

    fn runtime_info(&self) -> BackendRuntimeInfo {
        self.runtime.clone()
    }
}

#[test]
fn runtime_info_and_badge_formatters_cover_daemon_and_standalone() {
    let standalone_backend = MockCoreBackend::new();
    let standalone_state = GuiState::from_backend(&standalone_backend);
    assert_eq!(standalone_state.runtime_info.mode, BackendMode::Standalone);
    assert_eq!(
        format_runtime_mode_badge(&standalone_state.runtime_info.mode),
        "Standalone"
    );

    let daemon_info = BackendRuntimeInfo {
        mode: BackendMode::Daemon {
            pid: 4242,
            uptime_secs: 120,
            active_jobs: 0,
            persistent: true,
            socket_path: "/run/user/1000/broomie/daemon.sock".to_string(),
        },
        build_id: "test-build".to_string(),
    };
    let daemon_backend: Arc<dyn CoreBackend> = Arc::new(DaemonStubBackend {
        inner: MockCoreBackend::new(),
        runtime: daemon_info.clone(),
    });
    let adapter = GuiAdapter::new(daemon_backend);
    let mut daemon_state = adapter.initial_state();
    assert_eq!(adapter.runtime_info(), daemon_info);
    assert_eq!(daemon_state.runtime_info, daemon_info);
    assert_eq!(
        format_runtime_mode_badge(&daemon_state.runtime_info.mode),
        "Daemon • PID 4242"
    );

    let one_job = BackendMode::Daemon {
        pid: 4242,
        uptime_secs: 125,
        active_jobs: 1,
        persistent: false,
        socket_path: "/run/user/1000/broomie/daemon.sock".to_string(),
    };
    assert_eq!(
        format_runtime_mode_badge(&one_job),
        "Daemon • PID 4242 • 1 job"
    );

    let multi_jobs = BackendMode::Daemon {
        pid: 4242,
        uptime_secs: 130,
        active_jobs: 3,
        persistent: false,
        socket_path: "/run/user/1000/broomie/daemon.sock".to_string(),
    };
    assert_eq!(
        format_runtime_mode_badge(&multi_jobs),
        "Daemon • PID 4242 • 3 jobs"
    );

    assert_eq!(
        format_autostart_mode(AutoStartMode::Daemon),
        "Daemon (Background)"
    );

    // Enabling autostart from disabled defaults to AutoStartMode::Daemon.
    assert_eq!(
        next_autostart_toggle_target(&daemon_state),
        (true, AutoStartMode::Daemon)
    );
    daemon_state.auto_start_status = Some(AutoStartStatus {
        enabled: false,
        mode: AutoStartMode::Gui,
        backend: AutoStartBackend::LinuxXdgAutostart,
        command: None,
        location: "/tmp/broomie.desktop".to_string(),
        detail: "Disabled".to_string(),
    });
    assert_eq!(
        next_autostart_toggle_target(&daemon_state),
        (true, AutoStartMode::Daemon)
    );

    // Disabling an enabled autostart preserves the existing mode.
    daemon_state.auto_start_status = Some(AutoStartStatus {
        enabled: true,
        mode: AutoStartMode::Sentinel,
        backend: AutoStartBackend::LinuxXdgAutostart,
        command: Some("/usr/bin/broomie sentinel run".to_string()),
        location: "/tmp/broomie.desktop".to_string(),
        detail: "Enabled".to_string(),
    });
    assert_eq!(
        next_autostart_toggle_target(&daemon_state),
        (false, AutoStartMode::Sentinel)
    );
}

#[test]
fn state_handles_phase0_events_confirm_modal_reset_toast_ttl_and_log_clear_fence() {
    use broomie_core::{
        DeletionMode, HygieneProfile, Language, SlimCandidate, SlimExecutionOutcome, ThemeKind,
        TouchIdStatus, UpdateApplyResult, UpdateCheckResult,
    };
    use chrono::Utc;

    let backend = MockCoreBackend::new();
    let mut state = GuiState::from_backend(&backend);
    assert_eq!(state.deletion_mode, DeletionMode::Trash);

    // Phase 0 events populate clean typed fields without panicking or dropping payloads.
    state.apply_event(CoreEvent::SentinelEventAcknowledged { id: 99 });
    state.apply_event(CoreEvent::HygieneTimerUpdated {
        profile_name: "weekly-dev".to_string(),
        status: TimerStatus {
            installed: true,
            backend: "systemd-user".to_string(),
            unit_path: Some(PathBuf::from("/tmp/broomie-hygiene-weekly-dev.timer")),
            interval_minutes: Some(10_080),
            detail: "Enabled".to_string(),
            active: Some(true),
            ..Default::default()
        },
    });
    assert!(state.hygiene_timers.contains_key("weekly-dev"));

    state.apply_event(CoreEvent::ExternalVolumeScanned {
        root: PathBuf::from("/Volumes/USB"),
        items: vec![CleanItem {
            id: "ext:ds_store".to_string(),
            cleaner_id: "external".to_string(),
            label: ".DS_Store".to_string(),
            path: PathBuf::from("/Volumes/USB/.DS_Store"),
            allowed_root: Some(PathBuf::from("/Volumes/USB")),
            size_bytes: 4096,
            file_count: 1,
            category: CleanerCategory::System,
            risk: RiskLevel::Safe,
            method: CleanMethod::FileDelete,
            selected_by_default: true,
            requires_elevation: None,
            active_pids: Vec::new(),
            activity: None,
            guard_process_names: Vec::new(),
            guard_app_label: None,
            notes: None,
        }],
        total_bytes: 4096,
        duration_ms: 12,
    });
    assert_eq!(state.external_items.len(), 1);
    assert_eq!(
        state.external_volume_root,
        Some(PathBuf::from("/Volumes/USB"))
    );

    state.apply_event(CoreEvent::UpdateCheckReady(Box::new(UpdateCheckResult {
        current_version: "0.1.0".to_string(),
        latest_version: "0.2.0".to_string(),
        update_available: true,
        release_url: "https://example.test/release".to_string(),
        asset_name: Some("broomie-gui-x86_64.tar.xz".to_string()),
        asset_url: Some("https://example.test/broomie-gui.tar.xz".to_string()),
        sha256_url: None,
        notes_excerpt: Some("Bug fixes".to_string()),
        checked_at: Some(chrono::Utc::now()),
        from_cache: false,
        next_check_at: Some(chrono::Utc::now() + chrono::Duration::hours(12)),
        assets: Vec::new(),
        ..Default::default()
    })));
    assert!(
        state
            .update_check
            .as_ref()
            .is_some_and(|u| u.update_available)
    );

    state.apply_event(CoreEvent::UpdateApplied(UpdateApplyResult {
        previous_version: "0.1.0".to_string(),
        new_version: "0.2.0".to_string(),
        binary_path: PathBuf::from("/usr/local/bin/broomie-gui"),
        sha256_verified: "abc123".to_string(),
        backup_path: None,
        method: broomie_core::UpdateMethod::BinarySwap,
        restart_required: true,
        relaunch_path: None,
        pending_installer: None,
        ..Default::default()
    }));
    assert!(state.last_update_apply.is_some());

    state.apply_event(CoreEvent::TouchIdStatusReady(TouchIdStatus {
        supported_os: true,
        enabled: true,
        legacy_sudo_has_tid: false,
        sudo_local_path: PathBuf::from("/etc/pam.d/sudo_local"),
    }));
    assert!(state.touchid_status.as_ref().is_some_and(|t| t.enabled));

    state.apply_event(CoreEvent::SlimCandidatesReady(vec![SlimCandidate {
        app_name: "Demo".to_string(),
        bundle_path: PathBuf::from("/Applications/Demo.app"),
        binary_paths: vec![PathBuf::from("/Applications/Demo.app/Contents/MacOS/Demo")],
        reclaimable_bytes: 12_000_000,
        skipped_reason: None,
    }]));
    assert_eq!(state.slim_candidates.len(), 1);

    state.apply_event(CoreEvent::SlimApplied(vec![SlimExecutionOutcome {
        bundle_path: PathBuf::from("/Applications/Demo.app"),
        backup_path: PathBuf::from("/tmp/Demo.app.bak"),
        binaries_slimmed: 1,
        rolled_back: false,
        backup_trashed: true,
        error: None,
    }]));
    assert_eq!(state.last_slim_outcomes.len(), 1);

    // Dangerous deletion modes (Permanent/Shred) auto-reset to Trash after execution!
    state.deletion_mode = DeletionMode::Shred;
    state.apply_event(CoreEvent::CleanCompleted(CleanSummary {
        session_id: "sess-1".to_string(),
        mode: DeletionMode::Shred,
        freed_bytes: 4096,
        succeeded_count: 1,
        failed_count: 0,
        skipped_count: 0,
        outcomes: Vec::new(),
    }));
    assert_eq!(state.deletion_mode, DeletionMode::Trash);

    // Toast TTL pruning removes expired toasts while keeping recent ones.
    state.toasts.clear();
    state.push_toast(GuiToastLevel::Info, "test", "msg-1", None);
    if let Some(first) = state.toasts.first_mut() {
        first.created_at_ms = 0;
        first.ttl_ms = 100;
    }
    state.push_toast(GuiToastLevel::Warn, "test", "msg-2", None);
    if let Some(second) = state.toasts.last_mut() {
        second.created_at_ms = 500;
        second.ttl_ms = 10_000;
    }
    state.prune_expired_toasts(1_000);
    assert_eq!(state.toasts.len(), 1);
    assert_eq!(state.toasts[0].message, "msg-2");

    // logs_cleared_after prevents old file logs from resurrecting after Clear.
    let old_ts = Utc::now() - chrono::Duration::minutes(10);
    let new_ts = Utc::now() + chrono::Duration::minutes(1);
    state.clear_diagnostics();
    assert!(state.logs_cleared_after.is_some());
    state.merge_diagnostic_logs(vec![
        DiagnosticEntry {
            id: 1001,
            timestamp: old_ts,
            level: DiagnosticLevel::Error,
            source: "old".to_string(),
            message: "stale".to_string(),
            detail: None,
            origin: DiagnosticOrigin::PersistedFile,
            ..Default::default()
        },
        DiagnosticEntry {
            id: 1002,
            timestamp: new_ts,
            level: DiagnosticLevel::Warn,
            source: "fresh".to_string(),
            message: "fresh warning".to_string(),
            detail: None,
            origin: DiagnosticOrigin::PersistedFile,
            ..Default::default()
        },
    ]);
    assert_eq!(state.diagnostic_logs.len(), 1);
    assert_eq!(state.diagnostic_logs[0].source, "fresh");

    // Verify all 7 ThemeKind & EN/VI translation keys on GuiSection::ALL.
    for theme in [
        ThemeKind::Adaptive,
        ThemeKind::Catppuccin,
        ThemeKind::TokyoNight,
        ThemeKind::Gruvbox,
        ThemeKind::Dracula,
        ThemeKind::Nord,
        ThemeKind::HighContrast,
    ] {
        let _ = theme;
    }
    for sec in GuiSection::ALL {
        for lang in [Language::En, Language::Vi] {
            let text = broomie_i18n::tr(lang, sec.i18n_key());
            assert_ne!(text, "Unknown", "missing i18n key for {:?}", sec);
        }
    }
    let _ = HygieneProfile {
        name: "daily".to_string(),
        description: "Daily safe clean".to_string(),
        enabled: true,
        interval_hours: 24,
        categories: vec![CleanerCategory::System],
        max_bytes_per_run: None,
        dry_run_only: false,
        permanent_delete: false,
        stale_days: None,
        run_hour: None,
        run_weekday: None,
    };
}

#[cfg(feature = "rune-ui")]
#[test]
fn theme_resolves_all_seven_palettes_and_color_schemes() {
    use broomie_core::ThemeKind;
    use broomie_gui::BroomieTheme;

    for kind in [
        ThemeKind::Adaptive,
        ThemeKind::Catppuccin,
        ThemeKind::TokyoNight,
        ThemeKind::Gruvbox,
        ThemeKind::Dracula,
        ThemeKind::Nord,
        ThemeKind::HighContrast,
    ] {
        let dark = BroomieTheme::resolve(kind, true);
        let light = BroomieTheme::resolve(kind, false);
        assert_eq!(dark.kind, kind);
        assert_eq!(light.kind, kind);
        assert!(!dark.treemap_palette.is_empty());
    }
}

#[test]
fn state_exact_duplicates_keep_one_invariant_hygiene_and_toast_expiry_timing() {
    use broomie_core::analyzer::{DuplicateGroup, DuplicateReport, HygieneScanReport};

    let backend = MockCoreBackend::new();
    let mut state = GuiState::from_backend(&backend);
    let keep = PathBuf::from("/tmp/exact_keep.bin");
    let drop = PathBuf::from("/tmp/exact_drop.bin");
    state.duplicates = Some(DuplicateReport {
        groups: vec![DuplicateGroup {
            hash_hex: "bead1234".to_string(),
            file_size: 8192,
            paths: vec![keep.clone(), drop.clone()],
            wasted_bytes: 8192,
        }],
        total_wasted_bytes: 8192,
        scanned_files: 2,
    });

    assert!(state.toggle_exact_duplicate_selection(&drop));
    assert!(!state.toggle_exact_duplicate_selection(&keep));
    let exact_items = state.selected_exact_duplicate_clean_items();
    assert_eq!(exact_items.len(), 1);
    assert_eq!(exact_items[0].path, drop);

    state.hygiene = Some(HygieneScanReport {
        empty_dirs: vec![PathBuf::from("/tmp/empty_dir")],
        broken_symlinks: vec![PathBuf::from("/tmp/broken_symlink")],
    });
    state.toggle_hygiene_selection(&PathBuf::from("/tmp/empty_dir"));
    state.toggle_hygiene_selection(&PathBuf::from("/tmp/broken_symlink"));
    assert_eq!(state.selected_hygiene_clean_items().len(), 2);

    state.toasts.clear();
    state.push_toast(GuiToastLevel::Info, "test", "short-toast", None);
    if let Some(t) = state.toasts.first_mut() {
        t.created_at_ms = 1_000;
        t.ttl_ms = 5_000;
    }
    assert_eq!(state.next_toast_expiry_ms(2_000), Some(4_000));
    assert!(state.prune_expired_toasts(7_000));
    assert!(state.toasts.is_empty());
}

#[test]
fn update_section_registration_and_banner_dismiss_state() {
    use broomie_core::{Language, UpdateCheckResult};
    use broomie_gui::GuiSidebarGroup;

    assert_eq!(GuiSection::ALL.len(), 15);
    assert_eq!(GuiSidebarGroup::ALL.len(), 5);
    assert_eq!(
        GuiSidebarGroup::from_section(GuiSection::Settings),
        Some(GuiSidebarGroup::AppSystem)
    );
    assert_eq!(
        GuiSidebarGroup::from_section(GuiSection::Update),
        Some(GuiSidebarGroup::AppSystem)
    );
    assert_eq!(
        GuiSidebarGroup::from_section(GuiSection::About),
        Some(GuiSidebarGroup::AppSystem)
    );
    assert_eq!(GuiSection::Settings.nav_key(), "nav-settings");
    assert_eq!(GuiSection::Update.nav_key(), "nav-update");
    assert_eq!(GuiSection::About.nav_key(), "nav-about");
    for lang in [Language::En, Language::Vi] {
        for key in [
            "nav.section.update",
            "nav.section.about",
            "update.banner_available",
            "update.banner_action",
            "update.tab_title",
            "update.rate_limit_note",
            "update.cooldown_notice",
            "update.apply_confirm_title",
        ] {
            assert_ne!(broomie_i18n::tr(lang, key), "Unknown");
        }
    }

    let backend = MockCoreBackend::new();
    let mut state = GuiState::from_backend(&backend);
    assert!(!state.update_banner_dismissed);

    state.apply_event(CoreEvent::UpdateCheckReady(Box::new(UpdateCheckResult {
        current_version: "0.1.1".to_string(),
        latest_version: "0.2.0".to_string(),
        update_available: true,
        release_url: "https://github.com/era-oss/broomie/releases/tag/v0.2.0".to_string(),
        asset_name: Some("broomie-gui-v0.2.0.tar.xz".to_string()),
        asset_url: Some("https://example.test/broomie-gui.tar.xz".to_string()),
        sha256_url: Some("https://example.test/SHA256SUMS".to_string()),
        notes_excerpt: Some("Update notes".to_string()),
        checked_at: Some(chrono::Utc::now()),
        from_cache: false,
        next_check_at: Some(chrono::Utc::now() + chrono::Duration::hours(12)),
        assets: Vec::new(),
        ..Default::default()
    })));
    assert!(!state.update_banner_dismissed);

    // Dismissing stays dismissed for repeated cached checks of the same version.
    state.update_banner_dismissed = true;
    state.apply_event(CoreEvent::UpdateCheckReady(Box::new(UpdateCheckResult {
        current_version: "0.1.1".to_string(),
        latest_version: "0.2.0".to_string(),
        update_available: true,
        release_url: "https://github.com/era-oss/broomie/releases/tag/v0.2.0".to_string(),
        asset_name: Some("broomie-gui-v0.2.0.tar.xz".to_string()),
        asset_url: Some("https://example.test/broomie-gui.tar.xz".to_string()),
        sha256_url: None,
        notes_excerpt: None,
        checked_at: Some(chrono::Utc::now() - chrono::Duration::hours(1)),
        from_cache: true,
        next_check_at: Some(chrono::Utc::now() + chrono::Duration::hours(11)),
        assets: Vec::new(),
        ..Default::default()
    })));
    assert!(state.update_banner_dismissed);

    // Newer version resets banner dismissal.
    state.apply_event(CoreEvent::UpdateCheckReady(Box::new(UpdateCheckResult {
        current_version: "0.1.1".to_string(),
        latest_version: "0.3.0".to_string(),
        update_available: true,
        release_url: "https://github.com/era-oss/broomie/releases/tag/v0.3.0".to_string(),
        asset_name: None,
        asset_url: None,
        sha256_url: None,
        notes_excerpt: None,
        checked_at: Some(chrono::Utc::now()),
        from_cache: false,
        next_check_at: Some(chrono::Utc::now() + chrono::Duration::hours(12)),
        assets: Vec::new(),
        ..Default::default()
    })));
    assert!(!state.update_banner_dismissed);
}

#[cfg(feature = "rune-ui")]
fn self_update_release(available: bool) -> broomie_core::UpdateCheckResult {
    broomie_core::UpdateCheckResult {
        current_version: "0.6.0".to_string(),
        latest_version: if available { "0.7.0" } else { "0.6.0" }.to_string(),
        update_available: available,
        release_url: "https://github.com/era-oss/broomie/releases/tag/v0.7.0".to_string(),
        asset_name: Some("broomie-gui-aarch64-apple-darwin.tar.xz".to_string()),
        asset_url: Some(
            "https://github.com/era-oss/broomie/releases/download/v0.7.0/broomie-gui-aarch64-apple-darwin.tar.xz"
                .to_string(),
        ),
        sha256_url: Some(
            "https://github.com/era-oss/broomie/releases/download/v0.7.0/broomie-gui-aarch64-apple-darwin.tar.xz.sha256"
                .to_string(),
        ),
        notes_excerpt: Some(
            "## What's Changed\n\n- **feat**: Self-update `Broomie.app` via verified DMG ([#123](https://github.com/era-oss/broomie/pull/123))\n- *fix*: Atomic rollback on failure\n\n```sh\nxattr -dr com.apple.quarantine /Applications/Broomie.app\n```"
                .to_string(),
        ),
        checked_at: Some(chrono::Utc::now()),
        ..Default::default()
    }
}

#[cfg(feature = "rune-ui")]
#[test]
fn headless_self_update_check_confirm_cancel_progress_and_restart_flow() {
    use broomie_core::{UpdateApplyResult, UpdateMethod, UpdateProgress, UpdateStage};
    use broomie_gui::state::GuiAction;
    use broomie_gui::{GuiConfirmAction, GuiHost, new_headless_runtime};

    let backend = MockCoreBackend::new();
    let mut state = GuiState::from_backend(&backend);
    state.update_method = UpdateMethod::MacAppBundle;
    state.section = GuiSection::Update;
    let mut rt = new_headless_runtime(state, (1280.0, 900.0));
    rt.frame(0.0);

    // 1. No update known yet: the primary action is the one-click "Check & Update".
    assert!(rt.find("update-check-and-update-btn").is_some());
    assert!(rt.find("update-apply-btn").is_none());
    rt.update(|s, tx| GuiHost::dispatch_action(s, tx, GuiAction::CheckAndUpdate));
    rt.frame(0.0);
    assert!(rt.state.update_checking);
    assert!(rt.state.update_prompt_after_check);
    assert!(rt.state.confirm_modal.is_none());

    // 2. Check finds v0.7.0 -> confirmation dialog opens automatically with the version
    //    transition, install method, and formatted Markdown changelog.
    rt.update(|s, _tx| {
        s.apply_event(CoreEvent::UpdateCheckReady(Box::new(self_update_release(
            true,
        ))));
    });
    rt.frame(0.0);
    let modal = rt
        .state
        .confirm_modal
        .clone()
        .expect("confirm modal opened");
    assert!(matches!(
        modal.action,
        GuiConfirmAction::ApplyUpdate { force: false }
    ));
    assert_eq!(modal.title, "Update Broomie");
    assert!(modal.message.contains("v0.6.0 -> v0.7.0"));
    assert!(modal.message.contains("macOS app (verified DMG"));
    assert!(modal.message.contains("SHA-256"));
    assert!(!rt.state.update_prompt_after_check);
    assert!(rt.find("confirm-modal").is_some());
    assert!(rt.find("confirm-update-changelog").is_some());
    assert!(rt.find("confirm-update-changelog-md").is_some());
    assert!(rt.find("update-notes-md").is_some());

    // Formatted Markdown must strip raw markers (##, **, `, ``` and markdown links) in BOTH
    // the Update view changelog and the Confirmation modal changelog.
    let elements = rt.elements();
    let rendered_texts: Vec<&str> = elements
        .iter()
        .flat_map(|el| el.text.as_deref().into_iter().chain(el.label.as_deref()))
        .collect();
    assert!(elements.iter().any(
        |el| el.key.as_deref() == Some("confirm-update-changelog-md-b0")
            && el.text.as_deref() == Some("What's Changed")
    ));
    assert!(
        elements
            .iter()
            .any(|el| el.key.as_deref() == Some("update-notes-md-b0")
                && el.text.as_deref() == Some("What's Changed"))
    );
    assert!(rendered_texts.contains(&"feat: Self-update Broomie.app via verified DMG (#123)"));
    assert!(rendered_texts.contains(&"fix: Atomic rollback on failure"));
    assert!(
        rendered_texts
            .iter()
            .any(|t| t.contains("xattr -dr com.apple.quarantine"))
    );
    for raw_marker in ["## ", "**feat**", "`Broomie.app`", "[#123](", "```"] {
        assert!(
            !rendered_texts.iter().any(|t| t.contains(raw_marker)),
            "raw markdown marker `{raw_marker}` leaked into UI elements"
        );
    }

    // 3. Cancel -> nothing is downloaded or installed.
    rt.update(|s, tx| GuiHost::dispatch_action(s, tx, GuiAction::ConfirmModalCancel));
    rt.frame(0.0);
    assert!(rt.state.confirm_modal.is_none());
    assert!(!rt.state.update_applying);
    assert!(rt.state.update_progress.is_none());
    assert!(rt.find("update-apply-btn").is_some());

    // 4. "Update Now" reopens the dialog; confirming starts the self-update.
    rt.update(|s, tx| GuiHost::dispatch_action(s, tx, GuiAction::ApplyVerifiedUpdate));
    rt.frame(0.0);
    assert!(rt.state.confirm_modal.is_some());
    rt.update(|s, tx| GuiHost::dispatch_action(s, tx, GuiAction::ConfirmModalExecute));
    rt.frame(0.0);
    assert!(rt.state.update_applying);
    assert_eq!(
        rt.state.update_progress.as_ref().map(|p| p.stage),
        Some(UpdateStage::Checking)
    );
    // While applying, a second "Update Now" must not reopen the dialog.
    rt.update(|s, tx| GuiHost::dispatch_action(s, tx, GuiAction::ApplyVerifiedUpdate));
    assert!(rt.state.confirm_modal.is_none());

    // 5. Live download progress renders a progress card with bytes + cancel.
    rt.update(|s, _tx| {
        s.apply_event(CoreEvent::UpdateProgress(UpdateProgress {
            stage: UpdateStage::Downloading,
            downloaded_bytes: 10 * 1024 * 1024,
            total_bytes: Some(40 * 1024 * 1024),
            detail: "broomie-gui-v0.7.0-aarch64-apple-darwin.dmg".to_string(),
        }));
    });
    rt.frame(0.0);
    assert!(rt.find("update-progress-card").is_some());
    assert!(rt.find("update-progress-bar").is_some());
    assert!(rt.find("update-progress-bytes").is_some());
    assert!(rt.find("update-cancel-btn").is_some());
    let labels = collect_labels(&rt);
    assert!(labels.iter().any(|l| l == "Downloading update"));
    assert!(labels.iter().any(|l| l == "Cancel Update"));

    rt.update(|s, _tx| {
        s.apply_event(CoreEvent::UpdateProgress(UpdateProgress::stage(
            UpdateStage::Verifying,
            "SHA-256",
        )));
    });
    rt.frame(0.0);
    assert!(
        collect_labels(&rt)
            .iter()
            .any(|l| l == "Verifying SHA-256 checksum")
    );

    // 6. Installed -> progress card replaced by success card with "Restart Now".
    rt.update(|s, _tx| {
        s.apply_event(CoreEvent::UpdateApplied(UpdateApplyResult {
            previous_version: "0.6.0".to_string(),
            new_version: "0.7.0".to_string(),
            binary_path: PathBuf::from("/Applications/Broomie.app/Contents/MacOS/broomie-gui"),
            sha256_verified: "a".repeat(64),
            backup_path: None,
            method: UpdateMethod::MacAppBundle,
            restart_required: true,
            relaunch_path: Some(PathBuf::from("/Applications/Broomie.app")),
            pending_installer: None,
            ..Default::default()
        }));
    });
    rt.frame(0.0);
    assert!(!rt.state.update_applying);
    assert!(rt.find("update-progress-card").is_none());
    assert!(rt.find("update-applied-card").is_some());
    assert!(rt.find("update-restart-btn").is_some());
    assert!(collect_labels(&rt).iter().any(|l| l == "Restart Now"));
    rt.update(|s, tx| GuiHost::dispatch_action(s, tx, GuiAction::RestartAfterUpdate));
    assert!(rt.state.status_message.contains("Restarting"));

    // 7. Vietnamese labels.
    rt.update(|s, _tx| s.config.lang = broomie_core::Language::Vi);
    rt.frame(0.0);
    assert!(
        collect_labels(&rt)
            .iter()
            .any(|l| l == "Khởi động lại ngay")
    );
}

#[cfg(feature = "rune-ui")]
#[test]
fn headless_self_update_check_when_up_to_date_shows_toast_without_dialog() {
    use broomie_gui::state::GuiAction;
    use broomie_gui::{GuiHost, new_headless_runtime};

    let backend = MockCoreBackend::new();
    let mut state = GuiState::from_backend(&backend);
    state.section = GuiSection::Update;
    let mut rt = new_headless_runtime(state, (1280.0, 900.0));
    rt.frame(0.0);
    rt.update(|s, tx| GuiHost::dispatch_action(s, tx, GuiAction::CheckAndUpdate));
    let toasts_before = rt.state.toasts.len();
    rt.update(|s, _tx| {
        s.apply_event(CoreEvent::UpdateCheckReady(Box::new(self_update_release(
            false,
        ))));
    });
    rt.frame(0.0);
    assert!(rt.state.confirm_modal.is_none());
    assert!(!rt.state.update_prompt_after_check);
    assert_eq!(rt.state.toasts.len(), toasts_before + 1);

    // A failed self-update clears progress and leaves no stale modal/flags behind.
    rt.update(|s, _tx| {
        s.update_applying = true;
        s.update_progress = Some(broomie_core::UpdateProgress::stage(
            broomie_core::UpdateStage::Downloading,
            "",
        ));
        s.apply_event(CoreEvent::Error("SHA-256 verification failed".to_string()));
    });
    assert!(!rt.state.update_applying);
    assert!(rt.state.update_progress.is_none());
}

#[cfg(feature = "rune-ui")]
fn collect_labels(rt: &rune::Runtime<GuiState>) -> Vec<String> {
    rt.accessibility_tree()
        .nodes
        .iter()
        .filter_map(|(_, node)| node.label().map(str::to_owned))
        .collect()
}

#[cfg(feature = "rune-ui")]
#[test]
fn headless_update_tab_banner_cooldown_and_confirm_modal() {
    use broomie_core::{InstallPackaging, UpdateCheckResult};
    use broomie_gui::state::GuiAction;
    use broomie_gui::{GuiHost, new_headless_runtime};

    let backend = MockCoreBackend::new();
    let mut state = GuiState::from_backend(&backend);
    state.update_packaging = InstallPackaging::StandaloneBinary;
    state.apply_event(CoreEvent::UpdateCheckReady(Box::new(UpdateCheckResult {
        current_version: "0.1.1".to_string(),
        latest_version: "0.2.5".to_string(),
        update_available: true,
        release_url: "https://github.com/era-oss/broomie/releases/tag/v0.2.5".to_string(),
        asset_name: Some("broomie-gui-x86_64-unknown-linux-gnu.tar.xz".to_string()),
        asset_url: Some("https://example.test/broomie-gui.tar.xz".to_string()),
        sha256_url: Some("https://example.test/SHA256SUMS".to_string()),
        notes_excerpt: Some("12h cache rate limit + dedicated Update tab".to_string()),
        checked_at: Some(chrono::Utc::now() - chrono::Duration::hours(3)),
        from_cache: true,
        next_check_at: Some(chrono::Utc::now() + chrono::Duration::hours(9)),
        assets: Vec::new(),
        ..Default::default()
    })));

    let mut rt = new_headless_runtime(state, (1280.0, 900.0));
    rt.frame(0.0);

    // On Dashboard, top update-available-banner and Settings hub appear.
    assert!(rt.find("nav-settings").is_some());
    assert!(rt.find("update-available-banner").is_some());

    // Dismissing banner hides it on Dashboard.
    rt.update(|s, tx| {
        GuiHost::dispatch_action(s, tx, GuiAction::DismissUpdateBanner);
    });
    rt.frame(0.0);
    assert!(rt.find("update-available-banner").is_none());

    // Navigate to Update section and verify cooldown notice + confirm modal flow.
    rt.update(|s, tx| {
        GuiHost::dispatch_action(s, tx, GuiAction::Navigate(GuiSection::Update));
    });
    rt.frame(0.0);
    assert!(rt.find("update-view").is_some());
    assert!(rt.find("update-hero-card").is_some());
    assert!(rt.find("update-rate-limit-card").is_some());
    assert!(rt.find("update-cache-badge").is_some());
    assert!(rt.find("update-cooldown-notice").is_some());
    assert!(rt.find("update-packaging-card").is_some());
    assert!(rt.find("update-notes-card").is_some());

    // ApplyVerifiedUpdate in StandaloneBinary opens ConfirmModal; ConfirmModalExecute triggers apply.
    rt.update(|s, tx| {
        GuiHost::dispatch_action(s, tx, GuiAction::ApplyVerifiedUpdate);
    });
    rt.frame(0.0);
    assert!(rt.state.confirm_modal.is_some());
    assert!(rt.find("confirm-modal").is_some());

    rt.update(|s, tx| {
        GuiHost::dispatch_action(s, tx, GuiAction::ConfirmModalExecute);
    });
    rt.frame(0.0);
    assert!(rt.state.confirm_modal.is_none());
    assert!(rt.state.update_applying);

    // Up-to-date live check shows fresh badge and hides Apply button / cooldown notice.
    rt.update(|s, _tx| {
        s.apply_event(CoreEvent::UpdateCheckReady(Box::new(UpdateCheckResult {
            current_version: "0.2.5".to_string(),
            latest_version: "0.2.5".to_string(),
            update_available: false,
            release_url: "https://github.com/era-oss/broomie/releases/tag/v0.2.5".to_string(),
            asset_name: None,
            asset_url: None,
            sha256_url: None,
            notes_excerpt: None,
            checked_at: Some(chrono::Utc::now()),
            from_cache: false,
            next_check_at: Some(chrono::Utc::now() + chrono::Duration::hours(12)),
            assets: Vec::new(),
            ..Default::default()
        })));
    });
    rt.frame(0.0);
    assert!(rt.find("update-apply-btn").is_none());
    assert!(rt.find("update-cooldown-notice").is_none());
}

#[tokio::test]
async fn adapter_recovery_section_and_destination_guard_logic() {
    use broomie_core::recovery::{
        DestinationCheck, DriveEntry, EncryptionStatus, MediaCategory, PartitionScheme,
        PreviewKind, PreviewPayload, Recoverability, RecoveryCandidate, RecoveryTier,
        RecoveryTimestamps, ScanMode, ValidationLevel, VirtualTreeNode,
    };
    use broomie_core::{Language, RecoverySessionSummary};
    use broomie_gui::GuiSidebarGroup;
    use broomie_gui::state::format_sector_hex_dump;

    assert_eq!(
        GuiSidebarGroup::from_section(GuiSection::Recovery),
        Some(GuiSidebarGroup::SafetyRecovery)
    );
    assert_eq!(GuiSection::Recovery.nav_key(), "nav-recovery");
    assert_eq!(GuiSection::Recovery.i18n_key(), "nav.section.recovery");
    for lang in [Language::En, Language::Vi] {
        assert_ne!(broomie_i18n::tr(lang, "nav.section.recovery"), "Unknown");
        assert_ne!(broomie_i18n::tr(lang, "recovery.tab.deep_scan"), "Unknown");
        assert_ne!(
            broomie_i18n::tr(lang, "recovery.warn.same_drive_blocked"),
            "Unknown"
        );
    }

    let backend: Arc<dyn CoreBackend> = Arc::new(MockCoreBackend::new());
    let adapter = GuiAdapter::new(backend.clone());
    let mut state = GuiState::from_backend(backend.as_ref());

    adapter
        .refresh_section(&mut state, GuiSection::Recovery)
        .await
        .expect("refresh recovery section");
    assert!(state.recovery.loaded_once);
    assert!(!state.recovery.drives.is_empty());

    // Destination guard: SameDrive hard blocks; Unknown requires allow_unknown_destination; Separate passes.
    let src = PathBuf::from("/dev/sdb1");
    let dst = PathBuf::from("/mnt/recover");
    state.recovery.selected_source_path = Some(src.clone());
    state.recovery.active_session_id = Some("sess-r1".to_string());
    state.recovery.export_dest_dir = Some(dst.clone());
    state.recovery.selected_candidate_ids.insert(1);

    state.apply_event(CoreEvent::RecoveryDestinationChecked {
        source_path: src.clone(),
        dest_dir: dst.clone(),
        check: DestinationCheck::SameDrive {
            reason: "same filesystem".to_string(),
        },
    });
    assert!(!state.recovery.can_export_candidates());

    state.apply_event(CoreEvent::RecoveryDestinationChecked {
        source_path: src.clone(),
        dest_dir: dst.clone(),
        check: DestinationCheck::Unknown {
            reason: "FUSE mount".to_string(),
        },
    });
    assert!(!state.recovery.can_export_candidates());
    state.recovery.allow_unknown_destination = true;
    assert!(state.recovery.can_export_candidates());

    state.recovery.allow_unknown_destination = false;
    state.apply_event(CoreEvent::RecoveryDestinationChecked {
        source_path: src.clone(),
        dest_dir: dst.clone(),
        check: DestinationCheck::Separate,
    });
    assert!(state.recovery.can_export_candidates());

    // Locked encryption gate check
    state.recovery.drives = vec![DriveEntry {
        id: "nvme0n1p3".to_string(),
        name: "Encrypted Root".to_string(),
        device_path: src.clone(),
        mount_points: vec![],
        total_bytes: 1_000_000,
        sector_size: 512,
        filesystem: Some("crypto_LUKS".to_string()),
        removable: false,
        is_ssd: Some(true),
        is_system_volume: true,
        encryption: EncryptionStatus::Luks { version: 2 },
        scheme: PartitionScheme::Gpt,
    }];
    assert!(state.recovery.is_source_locked_encrypted());

    // Session loaded + preview + hex dump formatter
    let cand = RecoveryCandidate {
        id: 1,
        tier: RecoveryTier::FilesystemMetadata,
        kind: "PNG".to_string(),
        category: MediaCategory::Image,
        extension: "png".to_string(),
        original_name: Some("photo.png".to_string()),
        virtual_path: Some("<Deleted Root>/photo.png".to_string()),
        offset: 4096,
        extents: vec![],
        size_bytes: 2048,
        validation: ValidationLevel::Validated,
        recoverability: Recoverability::High,
        timestamps: RecoveryTimestamps::default(),
        resident_data: None,
    };
    state.apply_event(CoreEvent::RecoverySessionLoaded {
        session: Box::new(RecoverySessionSummary {
            id: "sess-r1".to_string(),
            source_path: src.display().to_string(),
            source_kind: "Volume".to_string(),
            filesystem: "NTFS".to_string(),
            scan_mode: format!("{:?}", ScanMode::UnusedOnly),
            tier_mask: 0b1100,
            total_bytes: 1_000_000,
            scanned_bytes: 500_000,
            status: "Completed".to_string(),
            bad_ranges: vec![],
            candidate_count: 1,
            created_at_ms: 1000,
            updated_at_ms: 2000,
        }),
        candidates: vec![cand],
        virtual_tree: vec![VirtualTreeNode {
            name: "<Deleted Root>".to_string(),
            virtual_path: "<Deleted Root>".to_string(),
            is_dir: true,
            candidate_id: None,
            size_bytes: 2048,
            children: vec![],
        }],
    });
    assert_eq!(state.recovery.candidates.len(), 1);

    state.apply_event(CoreEvent::RecoveryPreviewReady {
        session_id: "sess-r1".to_string(),
        candidate_id: 1,
        preview: PreviewPayload {
            candidate_id: 1,
            kind: PreviewKind::HexDump,
            data: vec![0x89, b'P', b'N', b'G'],
            text: Some("00000000  89 50 4e 47".to_string()),
            width: None,
            height: None,
            truncated: false,
            note: None,
        },
    });
    assert!(state.recovery.preview.is_some());

    let hex = format_sector_hex_dump(512, b"HelloSector");
    assert!(hex.contains("00000200"));
    assert!(hex.contains("|HelloSector|"));
}

#[cfg(feature = "rune-ui")]
#[tokio::test]
async fn headless_recovery_all_four_subtabs_safety_gates_and_preview() {
    use broomie_core::recovery::{
        DestinationCheck, DriveEntry, DriveInspection, EncryptionStatus, Extent, MediaCategory,
        PartitionEntry, PartitionScheme, PreviewKind, PreviewPayload, Recoverability,
        RecoveryCandidate, RecoveryScanProgress, RecoveryScanSummary, RecoverySourceKind,
        RecoveryTier, RecoveryTimestamps, ScanMode, ValidationLevel, VirtualTreeNode,
    };
    use broomie_gui::state::{GuiAction, RecoverySubTab, RecoveryViewMode};
    use broomie_gui::{GuiHost, new_headless_runtime};

    let backend: Arc<dyn CoreBackend> = Arc::new(MockCoreBackend::new());
    let adapter = GuiAdapter::new(backend.clone());
    let mut state = GuiState::from_backend(backend.as_ref());
    adapter
        .refresh_section(&mut state, GuiSection::Recovery)
        .await
        .expect("populate mock recovery data");

    let mut rt = new_headless_runtime(state, (1280.0, 960.0));
    rt.update(|s, tx| {
        GuiHost::dispatch_action(s, tx, GuiAction::Navigate(GuiSection::Recovery));
    });
    rt.frame(0.0);
    assert!(rt.find("nav-disk").is_some());
    assert!(rt.find("view-recovery").is_some());
    assert!(rt.find("recovery-subtab-tabs").is_some());

    // 1. Sub-tab 1: Trash & Undo -> 1-Click Undo modal flow
    assert!(rt.find("recovery-tab-trash-undo").is_some());
    assert!(rt.find("recovery-undo-sessions-card").is_some());
    assert!(rt.find("recovery-trash-card").is_some());
    if let Some(sid) = rt
        .state
        .recovery
        .audit_undo_sessions
        .iter()
        .find(|u| !u.matched_items.is_empty())
        .map(|u| u.session_id.clone())
    {
        rt.update(move |s, tx| {
            GuiHost::dispatch_action(s, tx, GuiAction::RequestUndoAuditSession(sid.clone()));
        });
        rt.frame(0.0);
        assert!(rt.find("confirm-modal").is_some());
        rt.update(|s, tx| {
            GuiHost::dispatch_action(s, tx, GuiAction::ConfirmModalExecute);
        });
        rt.frame(0.0);
        assert!(rt.state.confirm_modal.is_none());
    }

    // 2. Sub-tab 2: Snapshots
    rt.update(|s, tx| {
        GuiHost::dispatch_action(
            s,
            tx,
            GuiAction::SetRecoverySubTab(RecoverySubTab::Snapshots),
        );
    });
    rt.frame(0.0);
    assert!(rt.find("recovery-tab-snapshots").is_some());
    assert!(rt.find("recovery-snapshots-readonly-banner").is_some());
    assert!(rt.find("recovery-snapshot-inspector").is_some());

    // 3. Sub-tab 3: Deep Scan & Carving (SSD TRIM + System + Locked Encryption + Tree <-> List + Preview + Dest Guard)
    rt.update(|s, tx| {
        GuiHost::dispatch_action(
            s,
            tx,
            GuiAction::SetRecoverySubTab(RecoverySubTab::DeepScan),
        );
        s.apply_event(CoreEvent::DriveInspectionReady(Box::new(DriveInspection {
            drive: DriveEntry {
                id: "nvme0n1p2".to_string(),
                name: "System SSD".to_string(),
                device_path: PathBuf::from("/dev/nvme0n1p2"),
                mount_points: vec![PathBuf::from("/")],
                total_bytes: 512_000_000_000,
                sector_size: 4096,
                filesystem: Some("ext4".to_string()),
                removable: false,
                is_ssd: Some(true),
                is_system_volume: true,
                encryption: EncryptionStatus::Luks { version: 2 },
                scheme: PartitionScheme::Gpt,
            },
            partitions: vec![PartitionEntry {
                index: 1,
                name: Some("Linux Root".to_string()),
                type_name: "Linux filesystem".to_string(),
                type_guid: None,
                start_offset: 1_048_576,
                size_bytes: 512_000_000_000,
                bootable: false,
                filesystem_hint: Some("ext4".to_string()),
            }],
            header_hex: None,
            warnings: vec![],
            free_bytes_estimate: Some(128_000_000_000),
            permission_notice: None,
        })));
    });
    rt.frame(0.0);
    assert!(rt.find("recovery-tab-deep-scan").is_some());
    assert!(rt.find("recovery-warn-encrypted").is_some());
    assert!(rt.find("recovery-warn-trim").is_some());
    assert!(rt.find("recovery-warn-system").is_some());

    // Unlock volume and populate scan progress + tree + candidates + PNG preview
    let cand = RecoveryCandidate {
        id: 42,
        tier: RecoveryTier::RawCarving,
        kind: "PNG".to_string(),
        category: MediaCategory::Image,
        extension: "png".to_string(),
        original_name: Some("recovered.png".to_string()),
        virtual_path: Some("<Carved>/recovered.png".to_string()),
        offset: 8192,
        extents: vec![Extent {
            offset: 8192,
            length: 4096,
        }],
        size_bytes: 4096,
        validation: ValidationLevel::Unverified,
        recoverability: Recoverability::Unverified,
        timestamps: RecoveryTimestamps::default(),
        resident_data: None,
    };
    // Valid 1x1 RGBA PNG encoded in-memory via image crate
    let mut png_bytes = Vec::new();
    let img = image::RgbaImage::from_pixel(1, 1, image::Rgba([0, 200, 120, 255]));
    image::DynamicImage::ImageRgba8(img)
        .write_to(
            &mut std::io::Cursor::new(&mut png_bytes),
            image::ImageFormat::Png,
        )
        .expect("encode 1x1 test png");

    rt.update(move |s, tx| {
        if let Some(insp) = &mut s.recovery.inspection {
            insp.drive.encryption = EncryptionStatus::Unencrypted;
        }
        s.apply_event(CoreEvent::RecoveryScanProgress {
            session_id: "sess-deep-1".to_string(),
            progress: RecoveryScanProgress {
                phase: "carving".to_string(),
                bytes_scanned: 500,
                total_bytes: 1000,
                candidates_found: 1,
                bad_sector_ranges: 0,
            },
        });
        s.apply_event(CoreEvent::RecoveryScanCompleted {
            session_id: "sess-deep-1".to_string(),
            summary: Box::new(RecoveryScanSummary {
                source_path: PathBuf::from("/dev/nvme0n1p2"),
                source_kind: RecoverySourceKind::Volume,
                filesystem: "ext4".to_string(),
                mode: ScanMode::UnusedOnly,
                total_bytes: 1000,
                bytes_scanned: 1000,
                candidates: vec![cand.clone()],
                virtual_tree: None,
                bad_ranges: vec![],
                warnings: vec![],
                cancelled: false,
            }),
            virtual_tree: vec![VirtualTreeNode {
                name: "<Carved>".to_string(),
                virtual_path: "<Carved>".to_string(),
                is_dir: true,
                candidate_id: None,
                size_bytes: 4096,
                children: vec![VirtualTreeNode {
                    name: "recovered.png".to_string(),
                    virtual_path: "<Carved>/recovered.png".to_string(),
                    is_dir: false,
                    candidate_id: Some(42),
                    size_bytes: 4096,
                    children: vec![],
                }],
            }],
        });
        GuiHost::dispatch_action(s, tx, GuiAction::ToggleRecoveryCandidate(42));
        GuiHost::dispatch_action(s, tx, GuiAction::FocusRecoveryCandidate(42));
        s.apply_event(CoreEvent::RecoveryPreviewReady {
            session_id: "sess-deep-1".to_string(),
            candidate_id: 42,
            preview: PreviewPayload {
                candidate_id: 42,
                kind: PreviewKind::ImageThumbnailPng,
                data: png_bytes,
                text: None,
                width: Some(1),
                height: Some(1),
                truncated: false,
                note: None,
            },
        });
    });
    rt.frame(0.0);
    assert!(rt.find("recovery-virtual-tree").is_some());
    assert!(rt.find("recovery-warn-unverified").is_some());
    assert!(rt.find("recovery-inspector-preview-image").is_some());

    // Switch to TypeList and verify SameDrive / Unknown / Separate destination gates
    rt.update(|s, tx| {
        GuiHost::dispatch_action(
            s,
            tx,
            GuiAction::SetRecoveryViewMode(RecoveryViewMode::TypeList),
        );
        GuiHost::dispatch_action(
            s,
            tx,
            GuiAction::SetRecoveryExportDest(PathBuf::from("/mnt/backup")),
        );
        s.apply_event(CoreEvent::RecoveryDestinationChecked {
            source_path: PathBuf::from("/dev/nvme0n1p2"),
            dest_dir: PathBuf::from("/mnt/backup"),
            check: DestinationCheck::SameDrive {
                reason: "same block device".to_string(),
            },
        });
    });
    rt.frame(0.0);
    assert!(rt.find("recovery-cand-row-42").is_some());
    assert!(rt.find("recovery-dest-same-drive-banner").is_some());
    assert!(!rt.state.recovery.can_export_candidates());

    rt.update(|s, _tx| {
        s.apply_event(CoreEvent::RecoveryDestinationChecked {
            source_path: PathBuf::from("/dev/nvme0n1p2"),
            dest_dir: PathBuf::from("/mnt/backup"),
            check: DestinationCheck::Unknown {
                reason: "unknown mount".to_string(),
            },
        });
    });
    rt.frame(0.0);
    assert!(rt.find("recovery-dest-unknown-banner").is_some());
    assert!(rt.find("recovery-dest-allow-unknown-checkbox").is_some());
    assert!(!rt.state.recovery.can_export_candidates());

    rt.update(|s, tx| {
        GuiHost::dispatch_action(s, tx, GuiAction::ToggleRecoveryAllowUnknownDest);
    });
    rt.frame(0.0);
    assert!(rt.state.recovery.can_export_candidates());

    rt.update(|s, tx| {
        GuiHost::dispatch_action(s, tx, GuiAction::RequestExportRecoveryCandidates);
    });
    rt.frame(0.0);
    assert!(rt.find("confirm-modal").is_some());
    rt.update(|s, tx| {
        GuiHost::dispatch_action(s, tx, GuiAction::ConfirmModalCancel);
    });

    // 4. Sub-tab 4: Drive Check & Imaging, Saved Sessions & Sector Hex Viewer (Power mode)
    rt.update(|s, tx| {
        s.ui_mode = broomie_gui::GuiUiMode::Power;
        GuiHost::dispatch_action(s, tx, GuiAction::SetRecoverySubTab(RecoverySubTab::Imaging));
        s.apply_event(CoreEvent::RecoverySourceHexReady {
            source_path: PathBuf::from("/dev/nvme0n1p2"),
            offset: 0,
            bytes: b"SECTOR0_MAGIC".to_vec(),
        });
    });
    rt.frame(0.0);
    assert!(rt.find("recovery-tab-imaging").is_some());
    assert!(rt.find("recovery-partitions-card").is_some());
    assert!(rt.find("recovery-part-row-1").is_some());
    assert!(rt.find("recovery-imaging-card").is_some());
    assert!(rt.find("recovery-sessions-card").is_some());
    assert!(rt.find("recovery-hex-card").is_some());
    assert!(rt.find("recovery-hex-dump").is_some());

    rt.update(|s, tx| {
        GuiHost::dispatch_action(s, tx, GuiAction::StepRecoveryHexSector(1));
    });
    rt.frame(0.0);
    assert_eq!(rt.state.recovery.sector_hex_offset, 512);
}

#[test]
fn i18n_palette_cycle_theme_and_toggle_lang_keys_resolve() {
    use broomie_core::Language;
    use broomie_i18n::tr;

    for lang in [Language::En, Language::Vi] {
        let cycle = tr(lang, "palette.cycle_theme");
        assert_ne!(cycle, "palette.cycle_theme");
        assert!(!cycle.trim().is_empty());

        let toggle = tr(lang, "palette.toggle_lang");
        assert_ne!(toggle, "palette.toggle_lang");
        assert!(!toggle.trim().is_empty());
    }
}

#[tokio::test]
async fn adapter_recovery_auto_fetches_snapshot_entries_and_drive_inspection() {
    let backend: Arc<dyn CoreBackend> = Arc::new(MockCoreBackend::new());
    let adapter = GuiAdapter::new(backend);
    let mut state = adapter.initial_state();
    state.daemon_status = Some(broomie_core::DaemonStatusInfo {
        pid: 1,
        binary_version: "0.2.0".into(),
        build_id: "old".into(),
        protocol_version: 1,
        uptime_secs: 5,
        persistent: false,
        idle_timeout_secs: Some(300),
        connected_clients: 1,
        active_commands: 0,
        active_jobs: 0,
        total_jobs: 0,
        sentinel_embedded: false,
        socket_path: "/tmp/old.sock".into(),
        warm_telemetry_ready: true,
    });

    adapter
        .refresh_section(&mut state, GuiSection::Settings)
        .await
        .expect("refresh settings");
    assert!(
        state.daemon_status.is_none(),
        "stale daemon_status must clear when standalone"
    );

    state.recovery.sub_tab = broomie_gui::state::RecoverySubTab::Snapshots;
    adapter
        .refresh_section(&mut state, GuiSection::Recovery)
        .await
        .expect("refresh recovery");
    assert!(!state.recovery.snapshot_entries.is_empty());
    if state.recovery.selected_source_path.is_some() {
        assert!(state.recovery.inspection.is_some());
    }
}

#[cfg(feature = "rune-ui")]
#[test]
fn headless_command_palette_renders_all_entries_without_clipping_and_settings_reset_reverts() {
    use broomie_core::{Language, ThemeKind};
    use broomie_gui::state::GuiAction;
    use broomie_gui::{GuiHost, new_headless_runtime};

    let backend = MockCoreBackend::new();
    let state = GuiState::new(backend.profile(), backend.config());
    let orig_theme = state.config.theme;
    let orig_lang = state.config.lang;
    let orig_tray = state.config.minimize_to_tray;
    let orig_hygiene_enabled = state.config.hygiene_profiles[0].enabled;

    let mut rt = new_headless_runtime(state, (1280.0, 900.0));
    rt.update(|s, tx| {
        GuiHost::dispatch_action(s, tx, GuiAction::ToggleCommandPalette);
    });
    rt.frame(0.0);
    assert!(rt.find("command-palette-list").is_some());
    // Entries past index 12 (previously clipped by `.take(12)`) must render!
    assert!(rt.find("palette-row-app:theme").is_some());
    assert!(rt.find("palette-row-app:lang").is_some());

    // Preview edits must NOT overwrite config, and Reset must revert them cleanly
    rt.update(|s, tx| {
        GuiHost::dispatch_action(s, tx, GuiAction::CloseCommandPalette);
        GuiHost::dispatch_action(s, tx, GuiAction::SetThemePreview(ThemeKind::Dracula));
        GuiHost::dispatch_action(s, tx, GuiAction::SetLanguagePreview(Language::Vi));
        GuiHost::dispatch_action(s, tx, GuiAction::ToggleMinimizeToTray);
        let first_prof = s.settings_draft.hygiene_profiles[0].name.clone();
        GuiHost::dispatch_action(s, tx, GuiAction::ToggleHygieneProfileEnabled(first_prof));
        GuiHost::dispatch_action(s, tx, GuiAction::SetAutoStartMode(AutoStartMode::Sentinel));
    });
    rt.frame(0.0);
    assert!(rt.state.settings_dirty);
    assert_eq!(rt.state.config.theme, orig_theme);
    assert_eq!(rt.state.config.lang, orig_lang);
    assert_eq!(rt.state.config.minimize_to_tray, orig_tray);
    assert_eq!(
        rt.state.config.hygiene_profiles[0].enabled,
        orig_hygiene_enabled
    );
    assert_eq!(rt.state.selected_autostart_mode, AutoStartMode::Sentinel);

    rt.update(|s, tx| {
        GuiHost::dispatch_action(s, tx, GuiAction::ResetSettingsDraft);
    });
    rt.frame(0.0);
    assert!(!rt.state.settings_dirty);
    assert_eq!(rt.state.settings_draft.theme, orig_theme);
    assert_eq!(rt.state.settings_draft.lang, orig_lang);
    assert_eq!(rt.state.settings_draft.minimize_to_tray, orig_tray);
    assert_eq!(
        rt.state.settings_draft.hygiene_profiles[0].enabled,
        orig_hygiene_enabled
    );

    // Dedicated Schedules section exposes auto-saving Master-Detail controls
    rt.update(|s, tx| {
        GuiHost::dispatch_action(s, tx, GuiAction::Navigate(GuiSection::Schedules));
    });
    rt.frame(0.0);
    assert!(rt.find("view-schedules").is_some());
    assert!(rt.find("schedules-profiles-card").is_some());
    assert!(rt.find("schedules-detail-card").is_some());
    assert!(rt.find("schedules-detail-switch").is_some());
    assert!(rt.find("schedules-smart-care-card").is_some());

    // Deleting active recovery session must clear tree & pixel caches
    rt.update(|s, _tx| {
        use broomie_core::recovery::{
            Extent, MediaCategory, PreviewKind, PreviewPayload, Recoverability, RecoveryCandidate,
            RecoveryTier, RecoveryTimestamps, ValidationLevel, VirtualTreeNode,
        };
        s.apply_event(CoreEvent::RecoverySessionLoaded {
            session: Box::new(broomie_core::RecoverySessionSummary {
                id: "sess-del".to_string(),
                source_path: "/dev/nvme0n1p2".to_string(),
                source_kind: "block_device".to_string(),
                filesystem: "ext4".to_string(),
                scan_mode: "unused_only".to_string(),
                tier_mask: 0x0f,
                total_bytes: 1024,
                scanned_bytes: 1024,
                status: "completed".to_string(),
                bad_ranges: Vec::new(),
                candidate_count: 1,
                created_at_ms: 1,
                updated_at_ms: 2,
            }),
            candidates: vec![RecoveryCandidate {
                id: 7,
                tier: RecoveryTier::RawCarving,
                category: MediaCategory::Image,
                kind: "png".to_string(),
                extension: "png".to_string(),
                original_name: Some("pic.png".to_string()),
                virtual_path: Some("/pic.png".to_string()),
                offset: 0,
                size_bytes: 64,
                extents: vec![Extent {
                    offset: 0,
                    length: 64,
                }],
                recoverability: Recoverability::High,
                validation: ValidationLevel::Validated,
                timestamps: RecoveryTimestamps::default(),
                resident_data: None,
            }],
            virtual_tree: vec![VirtualTreeNode {
                name: "pic.png".to_string(),
                virtual_path: "/pic.png".to_string(),
                is_dir: false,
                size_bytes: 64,
                candidate_id: Some(7),
                children: Vec::new(),
            }],
        });
        s.apply_event(CoreEvent::RecoveryPreviewReady {
            session_id: "sess-del".to_string(),
            candidate_id: 7,
            preview: PreviewPayload {
                candidate_id: 7,
                kind: PreviewKind::ImageThumbnailPng,
                data: vec![
                    0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x00, 0x00, 0x0D, 0x49,
                    0x48, 0x44, 0x52, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x08, 0x06,
                    0x00, 0x00, 0x00, 0x1F, 0x15, 0xC4, 0x89, 0x00, 0x00, 0x00, 0x0D, 0x49, 0x44,
                    0x41, 0x54, 0x78, 0x9C, 0x63, 0xF8, 0xCF, 0xC0, 0xF0, 0x1F, 0x00, 0x05, 0x00,
                    0x01, 0xFF, 0x89, 0x99, 0x3D, 0x1D, 0x00, 0x00, 0x00, 0x00, 0x49, 0x45, 0x4E,
                    0x44, 0xAE, 0x42, 0x60, 0x82,
                ],
                text: None,
                width: Some(1),
                height: Some(1),
                truncated: false,
                note: None,
            },
        });
        assert!(!s.widgets.recovery_tree_model.is_empty());
        assert!(s.widgets.recovery_preview_pixels.is_some());

        s.apply_event(CoreEvent::RecoverySessionDeleted {
            session_id: "sess-del".to_string(),
            deleted: true,
        });
        assert!(s.widgets.recovery_tree_model.is_empty());
        assert!(s.widgets.recovery_preview_pixels.is_none());
    });
}

#[test]
fn recovery_batch_upsert_o1_and_non_duplication_and_single_copy_completed() {
    use broomie_core::recovery::{
        Extent, MediaCategory, Recoverability, RecoveryCandidate, RecoveryScanSummary,
        RecoverySourceKind, RecoveryTier, RecoveryTimestamps, ScanMode, ValidationLevel,
    };

    let backend = MockCoreBackend::new();
    let mut state = GuiState::from_backend(&backend);
    let make = |id: u64, name: &str| RecoveryCandidate {
        id,
        tier: RecoveryTier::RawCarving,
        category: MediaCategory::Document,
        kind: "pdf".to_string(),
        extension: "pdf".to_string(),
        original_name: Some(name.to_string()),
        virtual_path: Some(format!("/{name}")),
        offset: id * 4096,
        extents: vec![Extent {
            offset: id * 4096,
            length: 2048,
        }],
        size_bytes: 2048,
        validation: ValidationLevel::Validated,
        recoverability: Recoverability::High,
        timestamps: RecoveryTimestamps::default(),
        resident_data: None,
    };

    state.apply_recovery_candidate_batch(vec![
        ("sess-1".to_string(), make(10, "a.pdf")),
        ("sess-1".to_string(), make(20, "b.pdf")),
        ("sess-1".to_string(), make(10, "a_v2.pdf")),
    ]);
    assert_eq!(state.recovery.candidates.len(), 2);
    assert_eq!(state.recovery.candidate_index.get(&10).copied(), Some(0));
    assert_eq!(state.recovery.candidate_index.get(&20).copied(), Some(1));
    assert_eq!(
        state.recovery.candidates[0].original_name.as_deref(),
        Some("a_v2.pdf")
    );

    state.recovery.focused_candidate_id = Some(20);
    assert_eq!(
        state
            .recovery
            .focused_candidate()
            .and_then(|c| c.original_name.as_deref()),
        Some("b.pdf")
    );

    state.apply_event(CoreEvent::RecoveryScanCompleted {
        session_id: "sess-1".to_string(),
        summary: Box::new(RecoveryScanSummary {
            source_path: PathBuf::from("/dev/loop1"),
            source_kind: RecoverySourceKind::Volume,
            filesystem: "NTFS".to_string(),
            mode: ScanMode::UnusedOnly,
            total_bytes: 16384,
            bytes_scanned: 16384,
            candidates: vec![make(10, "a_final.pdf"), make(20, "b_final.pdf")],
            virtual_tree: None,
            bad_ranges: Vec::new(),
            warnings: Vec::new(),
            cancelled: false,
        }),
        virtual_tree: Vec::new(),
    });

    assert_eq!(state.recovery.candidates.len(), 2);
    assert!(
        state
            .recovery
            .scan_summary
            .as_ref()
            .is_some_and(|s| s.candidates.is_empty()),
        "RecoveryScanCompleted must move candidates without keeping a second copy"
    );
}

#[test]
fn agent_cache_and_treemap_memoization_work_across_repeated_queries() {
    use broomie_core::monitor::{AgentNode, AgentRole, AgentState, AgentTreeSnapshot};

    let backend = MockCoreBackend::new();
    let mut state = GuiState::from_backend(&backend);
    state.apply_event(CoreEvent::AgentTick(AgentTreeSnapshot {
        captured_at: chrono::Utc::now(),
        total_agents: 2,
        active_count: 1,
        zombie_count: 1,
        orphan_count: 0,
        runaway_count: 0,
        duplicate_mcp_alerts: Vec::new(),
        roots: vec![AgentNode {
            pid: 101,
            ppid: Some(1),
            pgid: Some(101),
            name: "claude".to_string(),
            harness_id: "claude".to_string(),
            role: AgentRole::Harness,
            state: AgentState::Active,
            cpu_percent: 2.5,
            memory_bytes: 1024,
            age_secs: 60,
            start_time_secs: 1000,
            cwd: None,
            git_branch: None,
            is_git_worktree: false,
            listening_ports: Vec::new(),
            reason: "running".to_string(),
            children: vec![AgentNode {
                pid: 102,
                ppid: Some(101),
                pgid: Some(101),
                name: "helper".to_string(),
                harness_id: "helper".to_string(),
                role: AgentRole::Helper,
                state: AgentState::TrueZombie,
                cpu_percent: 0.0,
                memory_bytes: 512,
                age_secs: 30,
                start_time_secs: 1030,
                cwd: None,
                git_branch: None,
                is_git_worktree: false,
                listening_ports: Vec::new(),
                reason: "defunct".to_string(),
                children: Vec::new(),
            }],
        }],
    }));
    assert_eq!(state.cached_flattened_agents.len(), 2);
    assert_eq!(state.filtered_agent_rows().len(), 2);

    state.agents_anomalies_only = true;
    state.rebuild_filtered_agent_cache();
    let filtered = state.filtered_agent_rows();
    assert_eq!(filtered.len(), 1);
    assert_eq!(filtered[0].pid, 102);

    state.apply_event(CoreEvent::DiskTreeReady(DiskTreeNode {
        name: "root".to_string(),
        path: PathBuf::from("/tmp/memo"),
        size_bytes: 1000,
        apparent_bytes: 1000,
        file_count: 5,
        dir_count: 1,
        is_dir: true,
        modified_at: None,
        children: vec![DiskTreeNode {
            name: "sub".to_string(),
            path: PathBuf::from("/tmp/memo/sub"),
            size_bytes: 1000,
            apparent_bytes: 1000,
            file_count: 5,
            dir_count: 0,
            is_dir: true,
            modified_at: None,
            children: Vec::new(),
        }],
    }));

    let r1 = state.disk_treemap_rects(640.0, 220.0, 14);
    let r2 = state.disk_treemap_rects(640.0, 220.0, 14);
    assert_eq!(r1.len(), r2.len());
    assert_eq!(state.treemap_cache_stats(), (1, 1));

    // Different dimensions trigger cache miss
    let _r3 = state.disk_treemap_rects(800.0, 220.0, 14);
    assert_eq!(state.treemap_cache_stats(), (1, 2));
}

#[tokio::test]
async fn v0_3_0_adapter_commands_and_events_headless_integration() {
    use broomie_core::analyzer::{DedupeAction, InstalledApp};
    use broomie_core::monitor::SmartHealthGrade;
    use broomie_core::recovery::{MediaCategory, ScanMode};

    let backend: Arc<dyn CoreBackend> = Arc::new(MockCoreBackend::new());
    let adapter = GuiAdapter::new(backend);
    let mut state = adapter.initial_state();

    // allow_failing_drive must default to false
    assert!(!state.recovery.allow_failing_drive);

    // Cleaner refresh populates cloud_storage & browser_domains
    adapter
        .refresh_section(&mut state, GuiSection::Cleaner)
        .await
        .expect("refresh cleaner");
    assert!(state.cloud_storage.is_some());
    assert!(!state.browser_domains.is_empty());

    // Disk refresh populates disk_snapshots & cloud_storage
    adapter
        .refresh_section(&mut state, GuiSection::Disk)
        .await
        .expect("refresh disk");
    assert!(!state.disk_snapshots.is_empty());

    // Monitor refresh populates predictive_smart_reports & trends
    adapter
        .refresh_section(&mut state, GuiSection::Monitor)
        .await
        .expect("refresh monitor");
    assert_eq!(state.predictive_smart_reports.len(), 2);
    assert_eq!(state.predictive_smart_trends.len(), 2);
    assert!(state.predictive_smart_trends[1].worsening);

    // AppsStartup refresh populates browser_extensions
    adapter
        .refresh_section(&mut state, GuiSection::AppsStartup)
        .await
        .expect("refresh apps");
    assert_eq!(state.browser_extensions.len(), 2);

    // Recovery refresh populates predictive_smart_reports and keeps allow_failing_drive false
    adapter
        .refresh_section(&mut state, GuiSection::Recovery)
        .await
        .expect("refresh recovery");
    assert!(!state.recovery.allow_failing_drive);
    assert_eq!(state.predictive_smart_reports.len(), 2);

    // Matching smart report works on partition device path and ignores .img files
    state.recovery.selected_source_path = Some(PathBuf::from("/dev/sda1"));
    let (matched_rep, matched_trend) = state
        .recovery
        .matching_smart_report(
            &state.predictive_smart_reports,
            &state.predictive_smart_trends,
        )
        .expect("should match /dev/sda for /dev/sda1");
    assert_eq!(matched_rep.grade, SmartHealthGrade::Warning);
    assert!(matched_trend.is_some_and(|t| t.worsening));

    state.recovery.selected_source_path = Some(PathBuf::from("/tmp/backup.img"));
    assert!(
        state
            .recovery
            .matching_smart_report(
                &state.predictive_smart_reports,
                &state.predictive_smart_trends
            )
            .is_none()
    );

    // F01: DeduplicateGroupZeroLoss -> ZeroLossDedupeCompleted
    let home = adapter.backend().paths().home;
    adapter
        .dispatch_command(
            &mut state,
            CoreCommand::DeduplicateGroupZeroLoss {
                keep: home.join("keep.bin"),
                targets: vec![home.join("dup.bin")],
                action: DedupeAction::Reflink,
                dry_run: true,
            },
        )
        .await
        .expect("zero-loss dedupe");
    let dedupe_rep = state
        .last_zero_loss_dedupe
        .as_ref()
        .expect("ZeroLossDedupeCompleted");
    assert_eq!(dedupe_rep.succeeded_count, 1);
    assert_eq!(dedupe_rep.action, DedupeAction::Reflink);

    // F04: DiskSnapshot* commands
    adapter
        .dispatch_command(
            &mut state,
            CoreCommand::SaveDiskSnapshot {
                root: home.clone(),
                label: Some("TestSnap".to_string()),
                max_depth: Some(2),
            },
        )
        .await
        .expect("save disk snapshot");
    let saved_id = state.disk_snapshots[0].id.clone();

    adapter
        .dispatch_command(
            &mut state,
            CoreCommand::DiffDiskSnapshots {
                before_id: saved_id.clone(),
                after_id: None,
                root: Some(home.clone()),
                max_entries: 10,
            },
        )
        .await
        .expect("diff disk snapshots");
    assert!(state.disk_snapshot_diff.is_some());

    adapter
        .dispatch_command(
            &mut state,
            CoreCommand::ExportDiskSnapshotNcdu {
                snapshot_id: Some(saved_id.clone()),
                root: None,
                out_path: home.join("snap.ncdu.json"),
            },
        )
        .await
        .expect("export ncdu");
    assert!(
        state
            .last_disk_snapshot_export
            .as_ref()
            .is_some_and(|(_, bytes)| *bytes > 0)
    );

    let before_count = state.disk_snapshots.len();
    adapter
        .dispatch_command(&mut state, CoreCommand::DeleteDiskSnapshot { id: saved_id })
        .await
        .expect("delete disk snapshot");
    assert_eq!(state.disk_snapshots.len(), before_count - 1);

    // F09: ScanAppFactoryReset, ScanForcedUninstall, BuildSentinelLeftoverItems
    let app: InstalledApp = state.installed_apps[0].clone();
    adapter
        .dispatch_command(
            &mut state,
            CoreCommand::ScanAppFactoryReset { app: Box::new(app) },
        )
        .await
        .expect("scan app factory reset");
    assert!(
        state
            .factory_reset_preview
            .as_ref()
            .is_some_and(|(_, r)| !r.is_empty())
    );
    assert!(!state.factory_reset_clean_items().is_empty());

    adapter
        .dispatch_command(
            &mut state,
            CoreCommand::ScanForcedUninstall {
                target: home.join("Applications/OldApp.app"),
            },
        )
        .await
        .expect("scan forced uninstall");
    assert!(
        state
            .forced_uninstall_preview
            .as_ref()
            .is_some_and(|(_, r)| !r.is_empty())
    );

    adapter
        .dispatch_command(
            &mut state,
            CoreCommand::BuildSentinelLeftoverItems { event_id: 1 },
        )
        .await
        .expect("build sentinel leftover items");
    assert!(
        state
            .sentinel_leftover_items
            .as_ref()
            .is_some_and(|(id, items)| *id == 1 && !items.is_empty())
    );
    assert_eq!(
        state.confirm_modal.as_ref().and_then(|m| m.mode),
        Some(DeletionMode::Trash)
    );
    state.confirm_modal = None;

    // F16: StartRecoveryScan passes allow_failing_drive
    let allow_failing = state.recovery.allow_failing_drive;
    adapter
        .dispatch_command(
            &mut state,
            CoreCommand::StartRecoveryScan {
                source_path: PathBuf::from("/dev/loop0"),
                mode: ScanMode::UnusedOnly,
                categories: vec![MediaCategory::Image],
                resume_session_id: None,
                allow_failing_drive: allow_failing,
                unlocked_session_id: None,
                nsrl_skip_known_good: None,
            },
        )
        .await
        .expect("start recovery scan");
    assert!(state.recovery.scan_summary.is_some());

    // CloudDehydrate CleanCompleted outcome ("Dehydrated") prunes item from scan_summary
    let dehydrated_path = home.join("iCloud/big.iso");
    state.apply_event(CoreEvent::ScanCompleted(ScanSummary {
        profile: ScanProfile::Quick,
        items: vec![CleanItem {
            id: "cloud:big_iso".to_string(),
            cleaner_id: "cloud.dehydrate".to_string(),
            label: "big.iso".to_string(),
            path: dehydrated_path.clone(),
            allowed_root: None,
            size_bytes: 1024,
            file_count: 1,
            category: CleanerCategory::Disk,
            risk: RiskLevel::Safe,
            method: CleanMethod::CloudDehydrate,
            selected_by_default: false,
            requires_elevation: None,
            active_pids: Vec::new(),
            activity: None,
            guard_process_names: Vec::new(),
            guard_app_label: None,
            notes: None,
        }],
        total_bytes: 1024,
        selected_bytes: 0,
        duration_ms: 1,
    }));
    state.apply_event(CoreEvent::CleanCompleted(CleanSummary {
        session_id: "dehydrate-1".to_string(),
        mode: DeletionMode::Trash,
        freed_bytes: 1024,
        succeeded_count: 1,
        failed_count: 0,
        skipped_count: 0,
        outcomes: vec![CleanItemOutcome {
            item_id: "cloud:big_iso".to_string(),
            path: dehydrated_path,
            size_bytes: 1024,
            outcome: "Dehydrated".to_string(),
            error: None,
        }],
    }));
    assert!(
        state
            .scan_summary
            .as_ref()
            .is_some_and(|s| !s.items.iter().any(|i| i.id == "cloud:big_iso"))
    );
}

#[tokio::test]
async fn v0_4_0_adapter_exercises_all_14_commands_and_events() {
    let backend: Arc<dyn CoreBackend> = Arc::new(MockCoreBackend::new());
    let home = backend.paths().home;
    let adapter = GuiAdapter::new(backend);
    let mut state = adapter.initial_state();
    assert!(state.persistence_hide_verified_os);

    // Refreshing sections populates v0.4.0 state automatically
    adapter
        .refresh_section(&mut state, GuiSection::Cleaner)
        .await
        .expect("refresh cleaner v0.4.0");
    assert!(!state.os_traces.is_empty());
    assert!(state.secret_hygiene.is_some());
    assert!(state.privacy_permissions.is_some());
    assert!(state.volume_sanitization.is_some());

    adapter
        .refresh_section(&mut state, GuiSection::DevCaches)
        .await
        .expect("refresh dev caches v0.4.0");
    assert!(state.ai_models.is_some());
    assert!(state.agent_storage.is_some());
    assert!(state.git_hygiene.is_some());
    assert!(state.dev_infra.is_some());
    assert!(!state.ai_model_orphan_clean_items().is_empty());
    // Ensure AgentStorageEntry transcript path satisfies hardened `.claude/projects/<proj>/<file>.jsonl` check
    if state.selected_agent_storage_clean_items().is_empty() {
        use broomie_core::cleaners::{AgentStorageEntry, AgentStorageKind, AgentStorageReport};
        let transcript = home.join(".claude/projects/sample-proj/stale-session.jsonl");
        state.apply_event(CoreEvent::AgentStorageReady(Box::new(AgentStorageReport {
            total_bytes: 84 * 1024 * 1024,
            entries: vec![AgentStorageEntry {
                id: "agent.claude:transcripts:sample".to_string(),
                agent_name: "Claude Code".to_string(),
                kind: AgentStorageKind::ClaudeTranscripts,
                path: transcript,
                size_bytes: 84 * 1024 * 1024,
                item_count: 1,
                age_days: 45,
                safe_action_hint: "Trash stale >30d .jsonl transcripts".to_string(),
                can_vacuum: false,
                is_selected_by_default: true,
                active_pids: Vec::new(),
                guard_process_names: vec!["claude".to_string(), "claude-code".to_string()],
            }],
            advisories: Vec::new(),
        })));
    }
    assert!(!state.selected_agent_storage_clean_items().is_empty());
    assert!(!state.orphaned_worktree_clean_items().is_empty());

    adapter
        .refresh_section(&mut state, GuiSection::AppsStartup)
        .await
        .expect("refresh apps startup v0.4.0");
    let pers_hidden = state
        .persistence_audit
        .as_ref()
        .expect("persistence audit hidden");
    assert_eq!(pers_hidden.total_count, 2);
    assert_eq!(pers_hidden.entries.len(), 1);

    // Explicit PersistenceAudit with hide_verified_os = false reveals VerifiedOs entry
    adapter
        .audit_persistence(&mut state, false)
        .await
        .expect("audit persistence all");
    assert_eq!(
        state
            .persistence_audit
            .as_ref()
            .expect("persistence audit all")
            .entries
            .len(),
        2
    );
    state.persistence_hide_verified_os = true;
    assert_eq!(state.filtered_persistence_entries().len(), 1);

    // CleanupPlan SHA-256 verification
    adapter
        .generate_cleanup_plan(&mut state, ScanProfile::Quick, DeletionMode::Trash, None)
        .await
        .expect("generate cleanup plan");
    let plan = state.last_cleanup_plan.as_ref().expect("cleanup plan");
    assert_eq!(plan.plan_sha256.len(), 64);
    broomie_core::verify_cleanup_plan(plan, None).expect("verify cleanup plan sha256");

    // VirusTotal hash lookup fails closed without API key, succeeds when opted in
    let vt_err = adapter
        .lookup_virustotal_hash(&mut state, "e".repeat(64))
        .await;
    assert!(vt_err.is_err());

    let raw_key = "vt-opt-in-secret-key-0001";
    let mut cfg = state.config.clone();
    cfg.virustotal_api_key = Some(raw_key.to_string());
    adapter
        .save_config(&mut state, cfg)
        .await
        .expect("save vt config");
    adapter
        .lookup_virustotal_hash(&mut state, "e".repeat(64))
        .await
        .expect("lookup virustotal hash");
    assert!(state.last_vt_verdict.is_some());
    assert!(!state.status_message.contains(raw_key));
    assert!(!format!("{:?}", state.config).contains(raw_key));

    // Metadata inspect + scrub
    let photo = home.join("Pictures/vacation.jpg");
    adapter
        .inspect_file_metadata(&mut state, photo.clone())
        .await
        .expect("inspect metadata");
    assert!(state.metadata_report.as_ref().is_some_and(|r| r.has_gps));

    adapter
        .scrub_file_metadata(&mut state, vec![photo], true)
        .await
        .expect("scrub metadata dry run");
    assert_eq!(state.last_scrub_results.len(), 1);
    assert!(state.last_scrub_results[0].dry_run);

    // Secret hygiene redacted preview & SSH key permission fix
    adapter
        .audit_secret_hygiene(&mut state, 32)
        .await
        .expect("audit secret hygiene");
    let sec = state.secret_hygiene.as_ref().expect("secret hygiene");
    assert!(
        sec.findings
            .iter()
            .any(|f| f.redacted_preview == "ghp_****9z")
    );
    assert!(sec.findings.iter().any(|f| f.can_fix_permissions));

    let ssh_key = home.join(".ssh/id_ed25519");
    adapter
        .fix_ssh_key_permissions(&mut state, ssh_key.clone(), false)
        .await
        .expect("fix ssh permissions");
    let ssh_finding = state
        .secret_hygiene
        .as_ref()
        .expect("secret hygiene")
        .findings
        .iter()
        .find(|f| f.path == ssh_key)
        .expect("ssh finding");
    assert!(!ssh_finding.can_fix_permissions);

    // Explicit wrappers for remaining read-only v0.4.0 commands
    adapter
        .scan_ai_models(&mut state)
        .await
        .expect("scan ai models");
    adapter
        .scan_agent_storage(&mut state)
        .await
        .expect("scan agent storage");
    adapter
        .scan_git_hygiene(&mut state, Vec::new())
        .await
        .expect("scan git hygiene");
    adapter
        .scan_dev_infra(&mut state)
        .await
        .expect("scan dev infra");
    adapter
        .scan_os_traces(&mut state)
        .await
        .expect("scan os traces");
    adapter
        .audit_privacy_permissions(&mut state)
        .await
        .expect("audit privacy permissions");
    adapter
        .probe_volume_sanitization(&mut state, home)
        .await
        .expect("probe volume sanitization");
}

#[tokio::test]
async fn gui_v0_5_0_commands_uninstall_ux_and_error_traceability() {
    use broomie_core::analyzer::{AppSource, BasketAddOutcome, DiskColorMode, InstalledApp};
    use broomie_core::{CoreBackend, CoreCommand, CoreEvent, DeletionMode};
    use broomie_gui::AppSortBy;
    use chrono::{TimeZone, Utc};

    let backend = Arc::new(MockCoreBackend::new());
    let adapter = GuiAdapter::new(backend.clone());
    let mut state = adapter.initial_state();
    let home = backend.paths().home;

    // 1. Structured error traceability + CoreEvent::Error enrichment
    state.section = GuiSection::Disk;
    state.record_command_error(
        "broomie_analyzer::disk_tree",
        "Disk / Space Lens -> ScanDisk",
        broomie_gui::state::TaskSlot::DiskTree,
        "mock disk error",
    );
    let first = state.diagnostic_logs.first().expect("recorded error");
    assert_eq!(first.source, "broomie_gui::core");
    assert_eq!(
        first.message,
        "[Disk / Space Lens -> ScanDisk] mock disk error"
    );
    let detail = first.detail.as_deref().expect("detail");
    assert!(detail.contains("module=broomie_analyzer::disk_tree"));
    assert!(detail.contains("feature=Disk / Space Lens -> ScanDisk"));
    assert!(detail.contains("section=Disk"));
    assert!(detail.contains("task_slot="));
    assert!(detail.contains("backend=Standalone"));

    state.apply_event(CoreEvent::Error("fallback error".to_string()));
    let fallback = state.diagnostic_logs.first().expect("fallback diag");
    let fb_detail = fallback.detail.as_deref().expect("fallback detail");
    assert!(fb_detail.contains("section=Disk"));
    assert!(fb_detail.contains("backend=Standalone"));

    // 2. Uninstall UX state: search query & AppSortBy
    state.installed_apps = vec![
        InstalledApp {
            name: "Alpha".to_string(),
            identifier: "com.test.alpha".to_string(),
            version: Some("1.2.3".to_string()),
            install_path: Some(PathBuf::from("/opt/alpha-unique")),
            estimated_size_bytes: Some(100),
            installed_at: Some(Utc.with_ymd_and_hms(2025, 5, 1, 0, 0, 0).unwrap()),
            source: AppSource::Pacman,
            icon_path: None,
        },
        InstalledApp {
            name: "Beta".to_string(),
            identifier: "com.test.beta".to_string(),
            version: Some("9.9.9".to_string()),
            install_path: Some(PathBuf::from("/opt/beta")),
            estimated_size_bytes: Some(500),
            installed_at: Some(Utc.with_ymd_and_hms(2026, 2, 1, 0, 0, 0).unwrap()),
            source: AppSource::Flatpak,
            icon_path: None,
        },
    ];
    state.apps_sort_by = AppSortBy::Size;
    state.apps_sort_desc = true;
    assert_eq!(state.filtered_installed_apps()[0].name, "Beta");
    state.apps_sort_by = AppSortBy::InstallDate;
    state.apps_sort_desc = false;
    assert_eq!(state.filtered_installed_apps()[0].name, "Alpha");
    state.apps_search_query = "alpha-unique".to_string();
    assert_eq!(state.filtered_installed_apps().len(), 1);
    state.apps_search_query = "9.9.9".to_string();
    assert_eq!(state.filtered_installed_apps()[0].name, "Beta");
    state.apps_search_query.clear();

    // 3. F03 Space Lens Breakdown & Collector Basket via MockCoreBackend
    state.disk_color_mode = DiskColorMode::BySize;
    adapter
        .dispatch_command(
            &mut state,
            CoreCommand::InspectVolumeSpaceBreakdown {
                root: home.clone(),
                scanned_bytes: 1024,
                cloud_apparent_bytes: 0,
            },
        )
        .await
        .expect("inspect volume breakdown");
    assert!(state.volume_space_breakdown.is_some());

    let p = home.join("Downloads/archive.tar.gz");
    assert_eq!(
        state.collector_basket.add(&p, 4096, false),
        BasketAddOutcome::Added
    );
    let basket_items = state.collector_basket.items().to_vec();
    adapter
        .dispatch_command(
            &mut state,
            CoreCommand::CleanCollectorBasket {
                items: basket_items,
                mode: DeletionMode::DryRun,
                allow_nested_project_markers: false,
            },
        )
        .await
        .expect("clean collector basket dry run");

    // 4. F11 Universal Upgrade & Machine Bundle via MockCoreBackend
    adapter
        .dispatch_command(
            &mut state,
            CoreCommand::PlanUniversalUpgrade {
                policy_override: None,
            },
        )
        .await
        .expect("plan universal upgrade");
    let plan = state
        .universal_upgrade_plan
        .clone()
        .expect("universal upgrade plan");
    assert!(plan.ready_count >= 1);

    adapter
        .dispatch_command(
            &mut state,
            CoreCommand::ApplyUniversalUpgrade {
                plan: Box::new(plan),
                dry_run: true,
            },
        )
        .await
        .expect("apply universal upgrade dry run");
    assert!(state.universal_upgrade_result.is_some());

    adapter
        .dispatch_command(
            &mut state,
            CoreCommand::ExportMachineBundle { out_path: None },
        )
        .await
        .expect("export machine bundle");
    assert!(state.machine_bundle.is_some());

    // 5. F17 Lost Partition Search via MockCoreBackend
    let img_tmp = tempfile::NamedTempFile::new().expect("tmp img");
    std::fs::write(img_tmp.path(), vec![0u8; 4096]).expect("write img");
    adapter
        .dispatch_command(
            &mut state,
            CoreCommand::SearchLostPartitions {
                source_path: img_tmp.path().to_path_buf(),
            },
        )
        .await
        .expect("search lost partitions");
    assert!(state.recovery.lost_partitions.is_some());

    // 6. F20 Bandwidth, Deep Sensors & Boot Profile via MockCoreBackend
    adapter
        .dispatch_command(
            &mut state,
            CoreCommand::SampleProcessBandwidth {
                enable_packet_probe: Some(false),
            },
        )
        .await
        .expect("sample process bandwidth");
    assert!(state.process_bandwidth.is_some());

    adapter
        .dispatch_command(&mut state, CoreCommand::SampleDeepSensors)
        .await
        .expect("sample deep sensors");
    assert!(state.deep_sensors.is_some());

    adapter
        .dispatch_command(&mut state, CoreCommand::ProfileBootTime)
        .await
        .expect("profile boot time");
    assert!(state.boot_profile.is_some());
}

#[tokio::test]
async fn v0_6_0_all_14_core_commands_and_tray_formatting_headless() {
    use broomie_core::Language;
    use broomie_core::monitor::{
        AgentNode, AgentRole, AgentState, AgentTreeSnapshot, DuplicateMcpAlert, LowDiskAlert,
        SmartCareContextEvaluation, SmartCareSchedulePolicy,
    };
    use broomie_core::recovery::ConflictPolicy;

    let backend: Arc<dyn CoreBackend> = Arc::new(MockCoreBackend::new());
    let adapter = GuiAdapter::new(backend);
    let mut state = adapter.initial_state();
    let home = adapter.backend().paths().home;

    // Section refreshes populate v0.6.0 state
    adapter
        .refresh_section(&mut state, GuiSection::Dashboard)
        .await
        .expect("refresh dashboard");
    assert!(state.space_reclaimed_analytics.is_some());
    assert!(state.smart_care_context.is_some());

    adapter
        .refresh_section(&mut state, GuiSection::Disk)
        .await
        .expect("refresh disk");
    assert!(state.package_ownership.is_some());

    adapter
        .refresh_section(&mut state, GuiSection::Recovery)
        .await
        .expect("refresh recovery");

    adapter
        .refresh_section(&mut state, GuiSection::AppsStartup)
        .await
        .expect("refresh apps");

    // 1-4. F12 Install Trace lifecycle
    adapter
        .dispatch_command(
            &mut state,
            CoreCommand::CaptureInstallBaseline {
                label: "TestApp".to_string(),
                roots: None,
            },
        )
        .await
        .expect("capture baseline");
    let before = state
        .install_baseline
        .clone()
        .expect("install baseline ready");

    adapter
        .dispatch_command(
            &mut state,
            CoreCommand::DiffAndSaveInstallTrace {
                app_name: "TestApp".to_string(),
                before: Box::new(before),
            },
        )
        .await
        .expect("diff install trace");
    assert!(state.install_diff_report.is_some());

    adapter
        .dispatch_command(&mut state, CoreCommand::ListInstallTraces { limit: 20 })
        .await
        .expect("list install traces");
    assert!(!state.install_traces.is_empty());
    let trace_id = state.install_traces[0].id.clone();

    let deleted_id = trace_id.clone();
    adapter
        .dispatch_command(&mut state, CoreCommand::DeleteInstallTrace { id: trace_id })
        .await
        .expect("delete install trace");
    assert!(!state.install_traces.iter().any(|t| t.id == deleted_id));

    // 5-8. F18 Opt-In CoW Recovery Vault lifecycle
    adapter
        .dispatch_command(
            &mut state,
            CoreCommand::ProtectFileInVault {
                path: home.join("Documents/important.txt"),
                watched_root: Some(home.join("Documents")),
            },
        )
        .await
        .expect("protect file in vault");
    assert!(state.recovery.last_vault_protect.is_some());

    adapter
        .dispatch_command(&mut state, CoreCommand::ListVaultEntries { limit: 50 })
        .await
        .expect("list vault entries");
    assert!(!state.recovery.vault_entries.is_empty());
    let entry_id = state.recovery.vault_entries[0].id.clone();

    adapter
        .dispatch_command(
            &mut state,
            CoreCommand::RestoreVaultEntry {
                entry_id,
                dest_override: None,
                conflict_policy: ConflictPolicy::Rename,
                dry_run: true,
            },
        )
        .await
        .expect("restore vault entry");
    assert!(state.recovery.last_vault_restore.is_some());

    adapter
        .dispatch_command(&mut state, CoreCommand::PruneVaultExpired)
        .await
        .expect("prune vault expired");
    assert!(state.recovery.last_vault_prune.is_some());

    // 9. F19 Reference-Guided MP4 Repair
    adapter
        .dispatch_command(
            &mut state,
            CoreCommand::RepairMp4WithReference {
                broken_path: home.join("broken.mp4"),
                reference_path: home.join("reference.mp4"),
                output_path: home.join("repaired.mp4"),
                dry_run: true,
            },
        )
        .await
        .expect("repair mp4");
    assert!(state.recovery.last_mp4_repair.is_some());

    // 10-11. F21 Analytics & Smart Care Context
    adapter
        .dispatch_command(
            &mut state,
            CoreCommand::GetSpaceReclaimedAnalytics { days: 30 },
        )
        .await
        .expect("get analytics");
    let analytics = state
        .space_reclaimed_analytics
        .as_ref()
        .expect("analytics present");
    assert_eq!(analytics.days, 30);

    adapter
        .dispatch_command(
            &mut state,
            CoreCommand::EvaluateSmartCareContext {
                policy_override: Some(SmartCareSchedulePolicy {
                    low_disk_alert_free_percent: 90,
                    ..SmartCareSchedulePolicy::default()
                }),
            },
        )
        .await
        .expect("evaluate smart care context");
    assert!(
        state
            .smart_care_context
            .as_ref()
            .is_some_and(|c| !c.low_disk_alerts.is_empty())
    );

    // 12-14. F22b CleanerML, Community Rule Pack, Package Disk Ownership
    adapter
        .dispatch_command(
            &mut state,
            CoreCommand::ImportCleanerMlXml {
                source_label: "sample.xml".to_string(),
                xml: "<cleaner id=\"sample\"><label>Sample</label><option id=\"cache\"><label>Cache</label><action command=\"delete\" search=\"glob\" path=\"~/.cache/sample/*.tmp\"/></option></cleaner>".to_string(),
            },
        )
        .await
        .expect("import cleanerml");
    assert!(state.cleanerml_import_report.is_some());

    let valid_toml = r#"
id = "community.demo_pack"
name = "Demo Pack"
description = "Demo cache rule"
category = "App"
risk = "Safe"

[[targets]]
label = "Demo cache"
paths = ["~/.cache/demo-pack/*.tmp"]
"#;
    adapter
        .dispatch_command(
            &mut state,
            CoreCommand::InstallCommunityRulePack {
                filename: "demo-pack.toml".to_string(),
                raw_toml: valid_toml.to_string(),
                dry_run: true,
            },
        )
        .await
        .expect("install community rule pack dry run");
    assert!(
        state
            .community_rule_install_outcome
            .as_ref()
            .is_some_and(|(_, id, _, dry)| id == "community.demo_pack" && *dry)
    );

    adapter
        .dispatch_command(
            &mut state,
            CoreCommand::InspectPackageDiskOwnership {
                root: home.clone(),
                max_files: 1_000,
            },
        )
        .await
        .expect("inspect package ownership");
    assert!(state.package_ownership.is_some());

    // Tray formatting (both EN & VI) reflects Health Score, 30d Reclaimed, Low-Disk Alert
    state.smart_care_context = Some(SmartCareContextEvaluation {
        should_run: false,
        defer_reasons: Vec::new(),
        low_disk_alerts: vec![LowDiskAlert {
            mount_point: "/".to_string(),
            total_bytes: 100 * 1024 * 1024 * 1024,
            available_bytes: 5 * 1024 * 1024 * 1024,
            free_percent: 5.0,
            threshold_percent: 10,
        }],
        evaluated_at: chrono::Utc::now(),
    });
    let tooltip_en = format_tray_tooltip(&state);
    assert!(tooltip_en.contains("Total Space Reclaimed"));
    assert!(tooltip_en.contains("Low Disk Space Alert"));
    let menu_en = format_tray_menu_summary(&state);
    assert!(menu_en.low_disk_text.is_some());
    assert!(menu_en.reclaimed_30d_text.contains("30d"));

    state.config.lang = Language::Vi;
    let tooltip_vi = format_tray_tooltip(&state);
    assert!(tooltip_vi.contains("Cảnh báo dung lượng ổ đĩa thấp"));

    // Coding Agent Expansion roles + DuplicateMcpAlert in headless GuiState
    state.apply_event(CoreEvent::AgentTick(AgentTreeSnapshot {
        captured_at: chrono::Utc::now(),
        total_agents: 3,
        active_count: 3,
        zombie_count: 0,
        orphan_count: 0,
        runaway_count: 0,
        duplicate_mcp_alerts: vec![DuplicateMcpAlert {
            server_signature: "mcp-storm".to_string(),
            pids: vec![11, 12, 13],
            total_rss_bytes: 128 * 1024 * 1024,
            harnesses: vec!["claude".to_string()],
        }],
        roots: vec![
            AgentNode {
                pid: 1,
                ppid: None,
                pgid: None,
                name: "acp".to_string(),
                harness_id: "claude".to_string(),
                role: AgentRole::AcpAdapter,
                state: AgentState::Active,
                cpu_percent: 1.0,
                memory_bytes: 1024,
                age_secs: 10,
                start_time_secs: 10,
                cwd: None,
                git_branch: None,
                is_git_worktree: false,
                listening_ports: Vec::new(),
                reason: "acp".to_string(),
                children: Vec::new(),
            },
            AgentNode {
                pid: 2,
                ppid: None,
                pgid: None,
                name: "sandbox".to_string(),
                harness_id: "openhands".to_string(),
                role: AgentRole::SandboxRuntime,
                state: AgentState::Active,
                cpu_percent: 1.0,
                memory_bytes: 1024,
                age_secs: 10,
                start_time_secs: 10,
                cwd: None,
                git_branch: None,
                is_git_worktree: false,
                listening_ports: Vec::new(),
                reason: "sandbox".to_string(),
                children: Vec::new(),
            },
            AgentNode {
                pid: 3,
                ppid: None,
                pgid: None,
                name: "daemon".to_string(),
                harness_id: "openclaw".to_string(),
                role: AgentRole::AgentDaemon,
                state: AgentState::Active,
                cpu_percent: 1.0,
                memory_bytes: 1024,
                age_secs: 10,
                start_time_secs: 10,
                cwd: None,
                git_branch: None,
                is_git_worktree: false,
                listening_ports: Vec::new(),
                reason: "daemon".to_string(),
                children: Vec::new(),
            },
        ],
    }));
    let rows = state.flattened_agents();
    assert_eq!(rows.len(), 3);
    assert_eq!(rows[0].role_label, "ACP Adapter");
    assert_eq!(rows[1].role_label, "Sandbox Runtime");
    assert_eq!(rows[2].role_label, "Agent Daemon");
}

#[test]
fn cleanup_select_all_deselect_all_respects_filters_mutual_exclusion_and_sizes() {
    use broomie_core::Language;
    use broomie_core::cleaners::dev::docker::DOCKER_DANGLING_IMAGE_PRUNE_ID;
    use broomie_core::cleaners::{AgentStorageEntry, AgentStorageKind, AgentStorageReport};
    use broomie_gui::state::cleaner::{CleanSelectionStats, format_selection_summary};
    use broomie_gui::state::{CleanerCategoryFilter, RiskFilter};

    let backend = MockCoreBackend::new();
    let mut state = GuiState::new(backend.profile(), backend.config());

    // Empty state edge case: all-selected checks must return false and toggles must not panic.
    assert!(!state.are_all_filtered_cleaner_items_selected());
    assert!(!state.are_all_filtered_dev_cache_items_selected());
    assert!(!state.are_all_external_items_selected());
    assert!(!state.are_all_agent_storage_selected());
    assert_eq!(
        state.cleaner_selection_stats(),
        CleanSelectionStats::default()
    );
    assert_eq!(
        format_selection_summary(Language::En, false, state.cleaner_selection_stats()),
        "Not scanned yet"
    );
    assert_eq!(
        format_selection_summary(Language::Vi, false, state.cleaner_selection_stats()),
        "Chưa quét"
    );
    state.toggle_select_all_cleaner_items();
    state.toggle_select_all_dev_cache_items();
    state.toggle_select_all_external_items();
    state.toggle_select_all_agent_storage();
    assert!(state.selected_clean_ids.is_empty());
    assert!(state.selected_external_ids.is_empty());
    assert!(state.selected_agent_storage_ids.is_empty());

    let elev_plan = Some(ElevationPlan {
        tool: ElevationTool::Sudo,
        command: "sudo".to_string(),
        args: vec!["journalctl".to_string(), "--vacuum-time=7d".to_string()],
        description: "Requires admin access".to_string(),
        requires_tty: true,
        target_program: "journalctl".to_string(),
        target_args: vec!["--vacuum-time=7d".to_string()],
        supports_password_stdin: true,
    });
    let make_item = |id: &str,
                     category: CleanerCategory,
                     risk: RiskLevel,
                     size_bytes: u64,
                     selected_by_default: bool,
                     elev: Option<ElevationPlan>| CleanItem {
        id: id.to_string(),
        cleaner_id: "test.cleaner".to_string(),
        label: id.to_string(),
        path: PathBuf::from(format!("/tmp/{id}")),
        allowed_root: Some(PathBuf::from("/tmp")),
        size_bytes,
        file_count: 1,
        category,
        risk,
        method: CleanMethod::FileDelete,
        selected_by_default,
        requires_elevation: elev,
        active_pids: Vec::new(),
        activity: None,
        guard_process_names: Vec::new(),
        guard_app_label: None,
        notes: None,
    };

    // Populate both Cleaner and Dev Caches (including conflicting Docker prune items).
    state.apply_event(CoreEvent::ScanCompleted(ScanSummary {
        profile: ScanProfile::Deep,
        items: vec![
            make_item(
                "sys:cache",
                CleanerCategory::System,
                RiskLevel::Safe,
                100,
                true,
                None,
            ),
            make_item(
                "sys:journal",
                CleanerCategory::System,
                RiskLevel::Moderate,
                400,
                false,
                elev_plan,
            ),
            make_item(
                "brw:cache",
                CleanerCategory::Browser,
                RiskLevel::Safe,
                200,
                true,
                None,
            ),
            make_item(
                "brw:cookies",
                CleanerCategory::Browser,
                RiskLevel::Caution,
                50,
                false,
                None,
            ),
            make_item(
                DOCKER_IMAGE_PRUNE_ID,
                CleanerCategory::DevGlobal,
                RiskLevel::Moderate,
                1_000,
                true,
                None,
            ),
            make_item(
                DOCKER_DANGLING_IMAGE_PRUNE_ID,
                CleanerCategory::DevGlobal,
                RiskLevel::Safe,
                300,
                false,
                None,
            ),
            make_item(
                DOCKER_CONTAINER_PRUNE_ID,
                CleanerCategory::DevGlobal,
                RiskLevel::Moderate,
                500,
                true,
                None,
            ),
            make_item(
                DOCKER_SYSTEM_PRUNE_ID,
                CleanerCategory::DevGlobal,
                RiskLevel::Caution,
                2_000,
                false,
                None,
            ),
            make_item(
                "dev:cargo",
                CleanerCategory::DevGlobal,
                RiskLevel::Safe,
                700,
                true,
                None,
            ),
        ],
        total_bytes: 0,
        selected_bytes: 0,
        duration_ms: 1,
    }));

    // Cleaner stats must count ONLY cleaner items (750 B total, 300 B default selected) — NOT Dev Caches.
    let c_stats0 = state.cleaner_selection_stats();
    assert_eq!(c_stats0.section_count, 4);
    assert_eq!(c_stats0.section_selected_count, 2);
    assert_eq!(c_stats0.section_total_bytes, 750);
    assert_eq!(c_stats0.section_selected_bytes, 300);
    assert!(!state.are_all_filtered_cleaner_items_selected());

    // Toggle Select All in Cleaner -> selects all 4 cleaner items (750 B), leaving Dev selection intact.
    state.toggle_select_all_cleaner_items();
    assert!(state.are_all_filtered_cleaner_items_selected());
    let c_stats_all = state.cleaner_selection_stats();
    assert_eq!(c_stats_all.visible_selected_count, 4);
    assert_eq!(c_stats_all.visible_selected_bytes, 750);
    assert!(state.is_item_selected("dev:cargo"));
    assert_eq!(
        state.scan_summary.as_ref().unwrap().selected_bytes,
        750 + 1_000 + 500 + 700
    );

    // Toggle again -> Deselect All clears all 4 cleaner items, keeping Dev items selected.
    state.toggle_select_all_cleaner_items();
    assert!(!state.are_all_filtered_cleaner_items_selected());
    let c_stats_none = state.cleaner_selection_stats();
    assert_eq!(c_stats_none.visible_selected_count, 0);
    assert_eq!(c_stats_none.visible_selected_bytes, 0);
    assert!(state.is_item_selected("dev:cargo"));

    // Filter to Browser only -> Select All selects ONLY Browser items, preserving System selections.
    state.toggle_item_selection("sys:cache");
    state.cleaner_category_filter = CleanerCategoryFilter::Browser;
    assert!(!state.are_all_filtered_cleaner_items_selected());
    state.toggle_select_all_cleaner_items();
    assert!(state.are_all_filtered_cleaner_items_selected());
    assert!(state.is_item_selected("brw:cache"));
    assert!(state.is_item_selected("brw:cookies"));
    assert!(state.is_item_selected("sys:cache"));
    assert!(!state.is_item_selected("sys:journal"));
    let filtered_stats = state.cleaner_selection_stats();
    assert_eq!(filtered_stats.visible_count, 2);
    assert_eq!(filtered_stats.visible_selected_count, 2);
    assert_eq!(filtered_stats.visible_selected_bytes, 250);
    assert_eq!(filtered_stats.section_selected_count, 3);
    assert_eq!(filtered_stats.section_selected_bytes, 350);
    assert!(
        format_selection_summary(Language::En, true, filtered_stats)
            .contains("Shown: 2 / 2 selected")
    );
    assert!(
        format_selection_summary(Language::Vi, true, filtered_stats)
            .contains("Đang hiện: 2 / 2 đã chọn")
    );

    // Toggle again while filtered to Browser -> deselects ONLY Browser items; sys:cache stays selected.
    state.toggle_select_all_cleaner_items();
    assert!(!state.are_all_filtered_cleaner_items_selected());
    assert!(!state.is_item_selected("brw:cache"));
    assert!(!state.is_item_selected("brw:cookies"));
    assert!(state.is_item_selected("sys:cache"));

    // Select Safe with RiskFilter::All & Category::All selects only safe non-elevated items.
    state.cleaner_category_filter = CleanerCategoryFilter::All;
    state.cleaner_risk_filter = RiskFilter::All;
    state.clear_cleaner_selection();
    state.select_safe_cleaner_items();
    assert!(state.is_item_selected("sys:cache"));
    assert!(state.is_item_selected("brw:cache"));
    assert!(!state.is_item_selected("sys:journal"));
    assert!(!state.is_item_selected("brw:cookies"));

    // Dev Caches (DevCaches + Docker) Select All / Deselect All respects Docker Full vs Granular
    // mutual exclusion and separates `dev.docker` into `DevCachesSubView::Docker`.
    assert_eq!(state.dev_cache_items().len(), 1);
    assert_eq!(state.docker_clean_items().len(), 4);
    assert!(state.are_all_filtered_dev_cache_items_selected());
    state.toggle_select_all_dev_cache_items();
    assert!(!state.are_all_filtered_dev_cache_items_selected());
    assert!(!state.is_item_selected("dev:cargo"));
    state.toggle_select_all_dev_cache_items();
    assert!(state.are_all_filtered_dev_cache_items_selected());
    assert!(state.is_item_selected("dev:cargo"));

    state.dev_caches_subview = broomie_gui::state::DevCachesSubView::Docker;
    state.clear_docker_selection();
    assert!(!state.are_all_safe_mod_docker_items_selected());
    state.toggle_select_all_docker_items();
    assert!(
        state.are_all_safe_mod_docker_items_selected(),
        "must treat mutually exclusive prune items as fully selected"
    );
    let has_full = state.is_item_selected(DOCKER_SYSTEM_PRUNE_ID);
    let has_granular = state.is_item_selected(DOCKER_IMAGE_PRUNE_ID)
        || state.is_item_selected(DOCKER_DANGLING_IMAGE_PRUNE_ID)
        || state.is_item_selected(DOCKER_CONTAINER_PRUNE_ID);
    assert!(has_full ^ has_granular);
    assert!(
        !(state.is_item_selected(DOCKER_IMAGE_PRUNE_ID)
            && state.is_item_selected(DOCKER_DANGLING_IMAGE_PRUNE_ID))
    );
    assert!(state.is_item_selected("dev:cargo"));
    let d_stats = state.docker_selection_stats();
    assert!(d_stats.visible_selected_bytes > 0);
    assert!(d_stats.visible_selected_bytes <= d_stats.visible_total_bytes);

    // Toggling again deselects all Docker items without disturbing Cleaner or DevCaches selections.
    state.toggle_select_all_docker_items();
    assert!(!state.are_all_safe_mod_docker_items_selected());
    assert_eq!(state.docker_selection_stats().visible_selected_count, 0);
    assert_eq!(state.docker_selection_stats().visible_selected_bytes, 0);
    assert!(state.is_item_selected("sys:cache"));
    assert!(state.is_item_selected("dev:cargo"));

    // External Volume Select All / Deselect All.
    state.external_items = vec![
        make_item(
            "ext:1",
            CleanerCategory::Disk,
            RiskLevel::Safe,
            128,
            false,
            None,
        ),
        make_item(
            "ext:2",
            CleanerCategory::Disk,
            RiskLevel::Moderate,
            256,
            true,
            None,
        ),
    ];
    state.selected_external_ids.insert("ext:2".to_string());
    assert!(!state.are_all_external_items_selected());
    state.toggle_select_all_external_items();
    assert!(state.are_all_external_items_selected());
    assert_eq!(state.external_selection_stats(), (2, 2, 384, 384));
    state.toggle_select_all_external_items();
    assert!(!state.are_all_external_items_selected());
    assert_eq!(state.external_selection_stats(), (0, 2, 0, 384));

    // Agent Storage Select All / Deselect All.
    state.agent_storage = Some(AgentStorageReport {
        entries: vec![
            AgentStorageEntry {
                id: "ag:1".to_string(),
                agent_name: "Claude".to_string(),
                kind: AgentStorageKind::ClaudeTranscripts,
                path: PathBuf::from("/tmp/ag1"),
                size_bytes: 512,
                item_count: 3,
                age_days: 10,
                can_vacuum: false,
                is_selected_by_default: true,
                safe_action_hint: "Archive".to_string(),
                active_pids: Vec::new(),
                guard_process_names: Vec::new(),
            },
            AgentStorageEntry {
                id: "ag:2".to_string(),
                agent_name: "Codex".to_string(),
                kind: AgentStorageKind::CodexLogs,
                path: PathBuf::from("/tmp/ag2"),
                size_bytes: 1024,
                item_count: 5,
                age_days: 20,
                can_vacuum: false,
                is_selected_by_default: false,
                safe_action_hint: "Trash".to_string(),
                active_pids: Vec::new(),
                guard_process_names: Vec::new(),
            },
        ],
        total_bytes: 1536,
        advisories: Vec::new(),
    });
    state.selected_agent_storage_ids.insert("ag:1".to_string());
    assert!(!state.are_all_agent_storage_selected());
    state.toggle_select_all_agent_storage();
    assert!(state.are_all_agent_storage_selected());
    assert_eq!(state.agent_storage_selection_stats(), (2, 2, 1536, 1536));
    state.toggle_select_all_agent_storage();
    assert!(!state.are_all_agent_storage_selected());
    assert_eq!(state.agent_storage_selection_stats(), (0, 2, 0, 1536));
}

#[cfg(feature = "rune-ui")]
#[tokio::test]
async fn headless_cleanup_select_all_button_visible_above_table_and_toggles_across_views() {
    use broomie_gui::state::{CleanerCategoryFilter, DevCachesSubView, GuiAction};
    use broomie_gui::{GuiHost, new_headless_runtime};

    let backend: Arc<dyn CoreBackend> = Arc::new(MockCoreBackend::new());
    let adapter = GuiAdapter::new(backend);
    let mut state = adapter.initial_state();
    adapter
        .refresh_section(&mut state, GuiSection::Cleaner)
        .await
        .expect("refresh cleaner");
    adapter
        .refresh_section(&mut state, GuiSection::DevCaches)
        .await
        .expect("refresh dev caches");

    // Add enough Cleaner items to force the table to max height (480px) so Select All MUST live above it.
    if let Some(scan) = &mut state.scan_summary {
        for idx in 0..25 {
            scan.items.push(CleanItem {
                id: format!("extra:cache:{idx:02}"),
                cleaner_id: "test.extra".to_string(),
                label: format!("Extra Cache {idx:02}"),
                path: PathBuf::from(format!("/tmp/extra_{idx:02}")),
                allowed_root: Some(PathBuf::from("/tmp")),
                size_bytes: 1024 * 1024,
                file_count: 1,
                category: CleanerCategory::System,
                risk: if idx % 2 == 0 {
                    RiskLevel::Safe
                } else {
                    RiskLevel::Moderate
                },
                method: CleanMethod::FileDelete,
                selected_by_default: false,
                requires_elevation: None,
                active_pids: Vec::new(),
                activity: None,
                guard_process_names: Vec::new(),
                guard_app_label: None,
                notes: None,
            });
        }
    }
    state.section = GuiSection::Cleaner;

    let mut rt = new_headless_runtime(state, (1280.0, 820.0));
    rt.frame(0.0);
    rt.frame(0.05);

    let sel_btn_y = rt
        .elements()
        .into_iter()
        .find(|e| e.key.as_deref() == Some("cleaner-select-all-btn"))
        .expect("cleaner-select-all-btn rendered")
        .rect[1];
    let first_row_y = rt
        .elements()
        .into_iter()
        .find(|e| e.key.as_deref() == Some("cleaner-item-0"))
        .expect("cleaner-item-0 rendered")
        .rect[1];
    assert!(
        sel_btn_y < first_row_y && sel_btn_y < 320.0,
        "Select All button (y={sel_btn_y}) must appear visibly above the table (first row y={first_row_y})"
    );

    let btn_text_before = rt
        .accessibility_tree()
        .nodes
        .iter()
        .filter_map(|(_, n)| n.label().map(str::to_owned))
        .collect::<Vec<_>>();
    assert!(btn_text_before.iter().any(|l| l == "Select All"));

    // Click Select All -> selects all Cleaner items and flips label to Deselect All.
    let (sx, sy) = rt
        .find("cleaner-select-all-btn")
        .expect("cleaner-select-all-btn");
    rt.pointer_down(sx, sy);
    rt.pointer_up(sx, sy);
    rt.frame(0.0);
    assert!(rt.state.are_all_filtered_cleaner_items_selected());
    let stats_all = rt.state.cleaner_selection_stats();
    assert_eq!(stats_all.visible_selected_count, stats_all.visible_count);
    let labels_after_select = rt
        .accessibility_tree()
        .nodes
        .iter()
        .filter_map(|(_, n)| n.label().map(str::to_owned))
        .collect::<Vec<_>>();
    assert!(labels_after_select.iter().any(|l| l == "Deselect All"));

    // Click Deselect All -> clears visible Cleaner selections and flips back to Select All.
    let (dx, dy) = rt
        .find("cleaner-select-all-btn")
        .expect("cleaner-select-all-btn");
    rt.pointer_down(dx, dy);
    rt.pointer_up(dx, dy);
    rt.frame(0.0);
    assert!(!rt.state.are_all_filtered_cleaner_items_selected());
    assert_eq!(rt.state.cleaner_selection_stats().visible_selected_count, 0);

    // Vietnamese locale switches Select All <-> Deselect All labels properly and renders cleanly at narrow 960x620.
    rt.update(|s, tx| {
        GuiHost::dispatch_action(
            s,
            tx,
            GuiAction::SetLanguagePreview(broomie_core::Language::Vi),
        );
    });
    rt.frame(0.0);
    let vi_before = rt
        .accessibility_tree()
        .nodes
        .iter()
        .filter_map(|(_, n)| n.label().map(str::to_owned))
        .collect::<Vec<_>>();
    assert!(vi_before.iter().any(|l| l == "Chọn tất cả"));
    let (vx, vy) = rt
        .find("cleaner-select-all-btn")
        .expect("cleaner-select-all-btn");
    rt.pointer_down(vx, vy);
    rt.pointer_up(vx, vy);
    rt.frame(0.0);
    let vi_after = rt
        .accessibility_tree()
        .nodes
        .iter()
        .filter_map(|(_, n)| n.label().map(str::to_owned))
        .collect::<Vec<_>>();
    assert!(vi_after.iter().any(|l| l == "Bỏ chọn tất cả"));
    rt.set_viewport((960.0, 620.0), 1.0);
    rt.frame(0.0);
    let narrow_audit = broomie_gui::preview::audit_runtime_layout(&rt, (960.0, 620.0));
    assert!(
        narrow_audit.overflow_elements.is_empty(),
        "narrow cleaner overflow: {:?}",
        narrow_audit.overflow_elements
    );
    rt.set_viewport((1280.0, 820.0), 1.0);
    rt.update(|s, tx| {
        GuiHost::dispatch_action(
            s,
            tx,
            GuiAction::SetLanguagePreview(broomie_core::Language::En),
        );
    });
    rt.frame(0.0);

    // Switch to External Volume tab -> verify Select All / Deselect All button works with zero overflows.
    rt.update(|s, tx| {
        s.external_items = vec![CleanItem {
            id: "ext:test:1".to_string(),
            cleaner_id: "external".to_string(),
            label: "Ext Junk".to_string(),
            path: PathBuf::from("/mnt/usb/.Trashes"),
            allowed_root: Some(PathBuf::from("/mnt/usb")),
            size_bytes: 4096,
            file_count: 2,
            category: CleanerCategory::Disk,
            risk: RiskLevel::Safe,
            method: CleanMethod::FileDelete,
            selected_by_default: false,
            requires_elevation: None,
            active_pids: Vec::new(),
            activity: None,
            guard_process_names: Vec::new(),
            guard_app_label: None,
            notes: None,
        }];
        GuiHost::dispatch_action(
            s,
            tx,
            GuiAction::SetCleanerCategoryFilter(CleanerCategoryFilter::ExternalVolume),
        );
    });
    rt.frame(0.0);
    let ext_audit = broomie_gui::preview::audit_runtime_layout(&rt, (1280.0, 820.0));
    assert!(
        ext_audit.overflow_elements.is_empty(),
        "external volume overflow: {:?}",
        ext_audit.overflow_elements
    );
    let (ex, ey) = rt
        .find("external-select-all-btn")
        .expect("external-select-all-btn");
    rt.pointer_down(ex, ey);
    rt.pointer_up(ex, ey);
    rt.frame(0.0);
    assert!(rt.state.are_all_external_items_selected());
    let (ex2, ey2) = rt
        .find("external-select-all-btn")
        .expect("external-select-all-btn");
    rt.pointer_down(ex2, ey2);
    rt.pointer_up(ex2, ey2);
    rt.frame(0.0);
    assert!(!rt.state.are_all_external_items_selected());

    // Switch to Dev & AI Caches -> verify Select All / Deselect All button works with zero overflows.
    rt.update(|s, tx| {
        GuiHost::dispatch_action(s, tx, GuiAction::Navigate(GuiSection::DevCaches));
    });
    rt.frame(0.0);
    assert!(rt.find("dev-selection-bar-summary").is_some());
    let dev_audit = broomie_gui::preview::audit_runtime_layout(&rt, (1280.0, 820.0));
    assert!(
        dev_audit.overflow_elements.is_empty(),
        "dev caches overflow: {:?}",
        dev_audit.overflow_elements
    );
    let (dvx, dvy) = rt.find("dev-select-all-btn").expect("dev-select-all-btn");
    rt.pointer_down(dvx, dvy);
    rt.pointer_up(dvx, dvy);
    rt.frame(0.0);
    assert!(rt.state.are_all_filtered_dev_cache_items_selected());
    let (dvx2, dvy2) = rt.find("dev-select-all-btn").expect("dev-select-all-btn");
    rt.pointer_down(dvx2, dvy2);
    rt.pointer_up(dvx2, dvy2);
    rt.frame(0.0);
    assert!(!rt.state.are_all_filtered_dev_cache_items_selected());

    // Switch to Agent Storage subview -> verify Select All / Deselect All button works with zero overflows.
    rt.update(|s, tx| {
        GuiHost::dispatch_action(
            s,
            tx,
            GuiAction::SetDevCachesSubView(DevCachesSubView::AgentStorage),
        );
    });
    rt.frame(0.0);
    let ag_audit = broomie_gui::preview::audit_runtime_layout(&rt, (1280.0, 820.0));
    assert!(
        ag_audit.overflow_elements.is_empty(),
        "agent storage overflow: {:?}",
        ag_audit.overflow_elements
    );
    let (ax, ay) = rt
        .find("agent-storage-select-all-btn")
        .expect("agent-storage-select-all-btn");
    rt.pointer_down(ax, ay);
    rt.pointer_up(ax, ay);
    rt.frame(0.0);
    assert!(rt.state.are_all_agent_storage_selected());
    let (ax2, ay2) = rt
        .find("agent-storage-select-all-btn")
        .expect("agent-storage-select-all-btn");
    rt.pointer_down(ax2, ay2);
    rt.pointer_up(ax2, ay2);
    rt.frame(0.0);
    assert!(!rt.state.are_all_agent_storage_selected());
}

#[test]
fn trash_undo_ready_with_permission_notice_preserves_audit_sessions_without_error_logs() {
    use broomie_core::recovery::{
        AuditUndoSession, MACOS_TRASH_FDA_HINT, TrashItem, TrashPermissionNotice,
    };

    let backend = MockCoreBackend::new();
    let mut state = GuiState::new(backend.profile(), backend.config());
    state.section = GuiSection::Recovery;
    state.busy = true;

    let now = chrono::Utc::now();
    let notice = TrashPermissionNotice {
        path: PathBuf::from("/Users/alice/.Trash"),
        hint: MACOS_TRASH_FDA_HINT.to_string(),
    };
    let session = AuditUndoSession {
        session_id: "sess-audit-1".to_string(),
        cleaner_ids: vec!["system.downloads".to_string()],
        timestamp: now,
        matched_items: Vec::new(),
        unmatched_paths: vec!["/Users/alice/Downloads/old.dmg".to_string()],
        total_bytes: 0,
    };

    state.apply_event(CoreEvent::TrashUndoReady {
        sessions: vec![session],
        items: Vec::new(),
        permission_notices: vec![notice.clone()],
    });

    assert!(state.recovery.loaded_once);
    assert!(!state.busy);
    assert!(state.diagnostic_logs.is_empty());
    assert_eq!(state.unread_error_count, 0);
    assert!(state.toasts.is_empty());
    assert_eq!(state.recovery.audit_undo_sessions.len(), 1);
    assert_eq!(state.recovery.trash_permission_notices, vec![notice]);
    assert!(state.status_message.contains("Full Disk Access"));

    // Subsequent scan after FDA is granted clears permission notices and populates Trash items.
    let item = TrashItem {
        id: "macos:/Users/alice/.Trash/old.dmg".to_string(),
        name: "old.dmg".to_string(),
        trash_path: PathBuf::from("/Users/alice/.Trash/old.dmg"),
        metadata_path: None,
        original_path: Some(PathBuf::from("/Users/alice/Downloads/old.dmg")),
        deleted_at: Some(now),
        size_bytes: 1024,
        is_dir: false,
        source_trash_dir: PathBuf::from("/Users/alice/.Trash"),
    };
    state.apply_event(CoreEvent::TrashUndoReady {
        sessions: vec![AuditUndoSession {
            session_id: "sess-audit-1".to_string(),
            cleaner_ids: vec!["system.downloads".to_string()],
            timestamp: now,
            matched_items: vec![item.clone()],
            unmatched_paths: Vec::new(),
            total_bytes: 1024,
        }],
        items: vec![item],
        permission_notices: Vec::new(),
    });
    assert!(state.recovery.trash_permission_notices.is_empty());
    assert_eq!(state.recovery.trash_items.len(), 1);
    assert!(!state.status_message.contains("Full Disk Access"));
}

#[cfg(feature = "rune-ui")]
#[tokio::test]
#[allow(clippy::expect_used)]
async fn headless_hidden_space_insights_confirm_execute_and_result_flow() {
    use broomie_core::analyzer::HiddenSpaceInsight;
    use broomie_core::{HiddenSpaceInsightAction, HiddenSpaceInsightCleanResult, Language};
    use broomie_gui::new_headless_runtime;
    use broomie_gui::state::{AgeThresholdFilter, DiskSubView, GuiConfirmAction, GuiToastLevel};

    let backend: Arc<dyn CoreBackend> = Arc::new(MockCoreBackend::new());
    let adapter = GuiAdapter::new(backend);
    let mut state = adapter.initial_state();
    state.section = GuiSection::Disk;
    state.disk_subview = DiskSubView::Insights;
    state.hidden_space_insights = vec![
        HiddenSpaceInsight {
            id: "xcode_simulators".to_string(),
            label: "Xcode Simulators".to_string(),
            path: PathBuf::from("/Users/test/Library/Developer/CoreSimulator/Devices"),
            size_bytes: 12 * 1024 * 1024 * 1024,
            hint: "Run: xcrun simctl delete unavailable".to_string(),
        },
        HiddenSpaceInsight {
            id: "xcode_derived_data".to_string(),
            label: "Xcode DerivedData".to_string(),
            path: PathBuf::from("/Users/test/Library/Developer/Xcode/DerivedData"),
            size_bytes: 4 * 1024 * 1024 * 1024,
            hint: "Safe to delete stale build intermediates.".to_string(),
        },
        HiddenSpaceInsight {
            id: "old_downloads_90d".to_string(),
            label: "Downloads (90d+ old)".to_string(),
            path: PathBuf::from("/Users/test/Downloads"),
            size_bytes: 2 * 1024 * 1024 * 1024,
            hint: "Review old installers and archives.".to_string(),
        },
        HiddenSpaceInsight {
            id: "ios_backups".to_string(),
            label: "iOS Device Backups".to_string(),
            path: PathBuf::from("/Users/test/Library/Application Support/MobileSync/Backup"),
            size_bytes: 8 * 1024 * 1024 * 1024,
            hint: "Manage encrypted device backups in Finder.".to_string(),
        },
    ];

    let mut rt = new_headless_runtime(state, (1280.0, 2800.0));
    rt.frame(0.0);
    rt.frame(0.05);

    // 1. Insight card, Run buttons, command previews, Review button, and Manual badge render.
    let elems = rt.elements();
    for key in [
        "disk-insights-card",
        "disk-hidden-insight-0",
        "disk-hidden-insight-run-0",
        "disk-hidden-insight-cmd-0",
        "disk-hidden-insight-1",
        "disk-hidden-insight-run-1",
        "disk-hidden-insight-cmd-1",
        "disk-hidden-insight-2",
        "disk-hidden-insight-review-2",
        "disk-hidden-insight-3",
        "disk-hidden-insight-manual-3",
    ] {
        assert!(
            elems.iter().any(|e| e.key.as_deref() == Some(key)),
            "expected key `{key}` in Disk insights card"
        );
    }
    let labels_en: Vec<String> = rt
        .accessibility_tree()
        .nodes
        .iter()
        .filter_map(|(_, n)| n.label().map(str::to_owned))
        .collect();
    assert!(labels_en.iter().any(|l| l == "Run Command"));
    assert!(labels_en.iter().any(|l| l == "Review 90d+ Files"));

    // 2. Clicking Run on Xcode DerivedData opens confirmation modal without executing immediately.
    let (rx1, ry1) = rt
        .find("disk-hidden-insight-run-1")
        .expect("disk-hidden-insight-run-1");
    rt.pointer_down(rx1, ry1);
    rt.pointer_up(rx1, ry1);
    rt.frame(0.0);

    assert!(rt.state.hidden_insight_running.is_none());
    match rt.state.confirm_modal.as_ref().map(|m| &m.action) {
        Some(GuiConfirmAction::RunHiddenSpaceInsightCleanup {
            insight_id,
            action,
            command_display,
            ..
        }) => {
            assert_eq!(insight_id, "xcode_derived_data");
            assert_eq!(*action, HiddenSpaceInsightAction::TrashXcodeDerivedData);
            assert!(command_display.contains("Move to Trash:"));
        }
        other => panic!("expected insight confirm modal, got {other:?}"),
    }
    let modal_elems = rt.elements();
    assert!(
        modal_elems
            .iter()
            .any(|e| e.key.as_deref() == Some("confirm-modal"))
    );
    assert!(
        modal_elems
            .iter()
            .any(|e| e.key.as_deref() == Some("confirm-insight-details"))
    );
    assert!(
        modal_elems
            .iter()
            .any(|e| e.key.as_deref() == Some("confirm-insight-command-box"))
    );

    // 3. Clicking Cancel closes the modal and never marks cleanup as running.
    let (cx, cy) = rt.find("confirm-cancel-btn").expect("confirm-cancel-btn");
    rt.pointer_down(cx, cy);
    rt.pointer_up(cx, cy);
    rt.frame(0.0);
    assert!(rt.state.confirm_modal.is_none());
    assert!(rt.state.hidden_insight_running.is_none());

    // 4. Clicking Run on Xcode Simulators -> Confirm executes cleanup and activates running guard.
    let (rx0, ry0) = rt
        .find("disk-hidden-insight-run-0")
        .expect("disk-hidden-insight-run-0");
    rt.pointer_down(rx0, ry0);
    rt.pointer_up(rx0, ry0);
    rt.frame(0.0);
    assert!(matches!(
        rt.state.confirm_modal.as_ref().map(|m| &m.action),
        Some(GuiConfirmAction::RunHiddenSpaceInsightCleanup {
            insight_id,
            command_display,
            ..
        }) if insight_id == "xcode_simulators" && command_display == "xcrun simctl delete unavailable"
    ));

    let (ex, ey) = rt.find("confirm-execute-btn").expect("confirm-execute-btn");
    rt.pointer_down(ex, ey);
    rt.pointer_up(ex, ey);
    rt.frame(0.0);

    assert!(rt.state.confirm_modal.is_none());
    assert_eq!(
        rt.state.hidden_insight_running.as_deref(),
        Some("xcode_simulators")
    );
    assert!(
        rt.elements()
            .iter()
            .any(|e| e.key.as_deref() == Some("disk-hidden-insight-running-pill"))
    );

    // Clicking another insight's Run button while busy is disabled at the UI layer,
    // and direct action dispatch must reject double-execution without opening a modal.
    let (rx1b, ry1b) = rt
        .find("disk-hidden-insight-run-1")
        .expect("disk-hidden-insight-run-1 while busy");
    rt.pointer_down(rx1b, ry1b);
    rt.pointer_up(rx1b, ry1b);
    rt.frame(0.0);
    assert!(rt.state.confirm_modal.is_none());
    assert_eq!(
        rt.state.hidden_insight_running.as_deref(),
        Some("xcode_simulators")
    );
    rt.update(|s, tx| {
        use broomie_gui::GuiHost;
        GuiHost::dispatch_action(
            s,
            tx,
            broomie_gui::state::GuiAction::RequestCleanHiddenSpaceInsight(1),
        );
    });
    rt.frame(0.0);
    assert!(rt.state.confirm_modal.is_none());
    assert!(rt.state.status_message.contains("already running"));

    // 5. Failure event shows result banner with dismiss button; dismissing clears banner.
    rt.update(|s, _tx| {
        s.apply_event(CoreEvent::HiddenSpaceInsightCleaned(
            HiddenSpaceInsightCleanResult {
                insight_id: "xcode_simulators".to_string(),
                action: HiddenSpaceInsightAction::PruneUnavailableSimulators,
                command_display: "xcrun simctl delete unavailable".to_string(),
                succeeded: false,
                exit_code: Some(72),
                stdout: String::new(),
                stderr: "xcrun: error: unable to find utility simctl".to_string(),
                reclaimed_bytes: 0,
                error: Some("Command failed with exit code 72".to_string()),
            },
        ));
    });
    rt.frame(0.0);
    rt.frame(0.35);
    assert!(rt.state.hidden_insight_running.is_none());
    assert!(
        rt.elements()
            .iter()
            .any(|e| e.key.as_deref() == Some("disk-hidden-insight-result"))
    );
    let (dx, dy) = rt
        .find("disk-hidden-insight-result-dismiss")
        .expect("disk-hidden-insight-result-dismiss");
    rt.pointer_down(dx, dy);
    rt.pointer_up(dx, dy);
    rt.frame(0.0);
    rt.frame(0.35);
    assert!(rt.state.last_hidden_insight_result.is_none());
    assert!(
        !rt.elements()
            .iter()
            .any(|e| e.key.as_deref() == Some("disk-hidden-insight-result"))
    );

    // 6. Success event emits Success toast and result banner.
    rt.update(|s, _tx| {
        s.hidden_insight_running = Some("xcode_simulators".to_string());
        s.apply_event(CoreEvent::HiddenSpaceInsightCleaned(
            HiddenSpaceInsightCleanResult {
                insight_id: "xcode_simulators".to_string(),
                action: HiddenSpaceInsightAction::PruneUnavailableSimulators,
                command_display: "xcrun simctl delete unavailable".to_string(),
                succeeded: true,
                exit_code: Some(0),
                stdout: "Removed 3 unavailable simulators.".to_string(),
                stderr: String::new(),
                reclaimed_bytes: 0,
                error: None,
            },
        ));
    });
    rt.frame(0.0);
    rt.frame(0.35);
    assert!(
        rt.state
            .toasts
            .iter()
            .any(|t| t.level == GuiToastLevel::Success)
    );
    assert!(
        rt.elements()
            .iter()
            .any(|e| e.key.as_deref() == Some("disk-hidden-insight-result"))
    );

    // 7. Vietnamese localization renders insight action labels cleanly.
    rt.update(|s, _tx| {
        s.config.lang = Language::Vi;
    });
    rt.frame(0.0);
    let labels_vi: Vec<String> = rt
        .accessibility_tree()
        .nodes
        .iter()
        .filter_map(|(_, n)| n.label().map(str::to_owned))
        .collect();
    assert!(labels_vi.iter().any(|l| l == "Chạy lệnh"));
    assert!(labels_vi.iter().any(|l| l == "Xem tệp cũ 90+ ngày"));

    // 8. Clicking Review 90d+ Files navigates to LargeOld subview with Days90 filter.
    let (rev_x, rev_y) = rt
        .find("disk-hidden-insight-review-2")
        .expect("disk-hidden-insight-review-2");
    rt.pointer_down(rev_x, rev_y);
    rt.pointer_up(rev_x, rev_y);
    rt.frame(0.0);
    assert_eq!(rt.state.disk_subview, DiskSubView::LargeOld);
    assert_eq!(rt.state.large_age_filter, AgeThresholdFilter::Days90);
    assert_eq!(rt.state.disk_root, PathBuf::from("/Users/test/Downloads"));
}

#[cfg(feature = "rune-ui")]
#[test]
fn headless_space_lens_deep_drilldown_preserves_cards_and_zero_overflow() {
    use broomie_core::analyzer::scan_disk_tree;
    use broomie_gui::preview::audit_runtime_layout;
    use broomie_gui::state::{DiskSubView, GuiAction};
    use broomie_gui::{GuiHost, new_headless_runtime};

    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    let lvl3 = root
        .join("WorkspaceAlpha")
        .join("ProjectsBeta")
        .join("ArtifactsGamma");
    let lvl6 = lvl3
        .join("BuildsDelta")
        .join("TargetEpsilon")
        .join("ReleaseZeta");
    std::fs::create_dir_all(&lvl6).expect("create 6-level directory tree");
    std::fs::write(lvl6.join("bundle.tar"), vec![b'a'; 16 * 1024]).expect("write lvl6 file");
    std::fs::write(lvl3.join("index.bin"), vec![b'b'; 4 * 1024]).expect("write lvl3 file");

    let cancel = CancellationToken::new();
    let initial_tree = scan_disk_tree(root, Some(3), &cancel).expect("initial max_depth=3 scan");

    let backend = MockCoreBackend::new();
    let mut state = GuiState::from_backend(&backend);
    state.section = GuiSection::Disk;
    state.disk_subview = DiskSubView::SpaceLens;
    state.apply_event(CoreEvent::DiskTreeReady(initial_tree));

    let mut rt = new_headless_runtime(state, (960.0, 620.0));
    rt.frame(0.0);

    // Drill down levels 1 -> 2 -> 3 by clicking directory cards in Space Lens.
    for depth in 1..=3 {
        let (dx, dy) = rt
            .find("disk-tree-dir-0")
            .unwrap_or_else(|| panic!("expected disk-tree-dir-0 at depth {depth}"));
        rt.pointer_down(dx, dy);
        rt.pointer_up(dx, dy);
        rt.frame(0.0);
        assert_eq!(rt.state.disk_breadcrumb.len(), depth);
    }

    // At pruned depth 3 (before lazy scan arrives), cards MUST remain rendered (never vanish
    // or degrade into a bare Tree widget without Space Lens card containers).
    rt.update(|s, _tx| {
        s.disk_drill_scanning_path = Some(lvl3.clone());
    });
    rt.frame(0.0);
    assert!(rt.find("disk-treemap-card").is_some());
    assert!(rt.find("disk-treemap-empty-placeholder").is_some());
    assert!(rt.find("disk-tree-card").is_some());
    assert!(rt.find("disk-tree-empty-card").is_some());
    let loading_audit = audit_runtime_layout(&rt, (960.0, 620.0));
    assert!(
        loading_audit.overflow_elements.is_empty(),
        "narrow loading overflow: {:?}",
        loading_audit.overflow_elements
    );

    // Deliver lazy scan subtree for level 3 -> breadcrumbs preserved & level 4/5/6 cards appear!
    let subtree = scan_disk_tree(&lvl3, Some(3), &cancel).expect("lazy lvl3 scan");
    rt.update(|s, _tx| {
        s.apply_event(CoreEvent::DiskTreeReady(subtree));
    });
    rt.frame(0.0);
    assert_eq!(rt.state.disk_breadcrumb.len(), 3);
    assert!(rt.find("disk-treemap-card").is_some());
    assert!(rt.find("disk-treemap-tile-0").is_some());
    assert!(rt.find("disk-tree-dir-0").is_some());

    // Continue drilling down levels 4 -> 5 -> 6!
    for depth in 4..=6 {
        let (dx, dy) = rt
            .find("disk-tree-dir-0")
            .unwrap_or_else(|| panic!("expected disk-tree-dir-0 at depth {depth}"));
        rt.pointer_down(dx, dy);
        rt.pointer_up(dx, dy);
        rt.frame(0.0);
        assert_eq!(rt.state.disk_breadcrumb.len(), depth);
        assert!(
            rt.find("disk-treemap-card").is_some(),
            "treemap card missing at depth {depth}"
        );
        assert!(
            rt.find("disk-tree-card").is_some(),
            "directory card missing at depth {depth}"
        );
    }

    // Depth 6 was at depth 3 of the lvl3 lazy scan, so it triggers a second chained lazy scan!
    assert_eq!(
        rt.state.active_disk_node_needs_drill_scan(),
        Some(lvl6.clone())
    );
    rt.update(|s, _tx| {
        s.disk_drill_scanning_path = Some(lvl6.clone());
    });
    let subtree6 = scan_disk_tree(&lvl6, Some(3), &cancel).expect("lazy lvl6 scan");
    rt.update(|s, _tx| {
        s.apply_event(CoreEvent::DiskTreeReady(subtree6));
    });
    rt.frame(0.0);

    // Verify level 6 (deepest nested folder) still shows Space Lens cards & zero overflow
    // on both narrow (960x620) and wide (1440x900) viewports.
    assert_eq!(rt.state.disk_breadcrumb.len(), 6);
    assert!(rt.find("disk-breadcrumbs").is_some());
    assert!(rt.find("disk-breadcrumb-up").is_some());
    assert!(rt.find("disk-treemap-tile-0").is_some());
    assert!(rt.find("disk-tree-dir-0").is_some());

    let narrow_deep_audit = audit_runtime_layout(&rt, (960.0, 620.0));
    assert!(
        narrow_deep_audit.overflow_elements.is_empty(),
        "narrow deep Space Lens overflow: {:?}",
        narrow_deep_audit.overflow_elements
    );

    rt.set_viewport((1440.0, 900.0), 1.0);
    rt.frame(0.0);
    let wide_deep_audit = audit_runtime_layout(&rt, (1440.0, 900.0));
    assert!(
        wide_deep_audit.overflow_elements.is_empty(),
        "wide deep Space Lens overflow: {:?}",
        wide_deep_audit.overflow_elements
    );

    // Navigate back via `.. Up` button and direct breadcrumb action.
    let (ux, uy) = rt.find("disk-breadcrumb-up").expect("disk-breadcrumb-up");
    rt.pointer_down(ux, uy);
    rt.pointer_up(ux, uy);
    rt.frame(0.0);
    assert_eq!(rt.state.disk_breadcrumb.len(), 5);
    assert!(rt.find("disk-treemap-card").is_some());
    assert!(rt.find("disk-tree-dir-0").is_some());

    rt.update(|s, tx| {
        GuiHost::dispatch_action(s, tx, GuiAction::NavigateDiskBreadcrumb(0));
    });
    rt.frame(0.0);
    assert!(rt.state.disk_breadcrumb.is_empty());
    assert!(rt.find("disk-treemap-card").is_some());
    assert!(rt.find("disk-tree-dir-0").is_some());
}

#[cfg(feature = "rune-ui")]
#[test]
fn headless_uninstall_system_app_warning_and_leftover_review_modal() {
    use broomie_core::Language;
    use broomie_core::analyzer::{AppRemnant, AppSource, InstalledApp, RemnantKind};
    use broomie_gui::preview::audit_runtime_layout;
    use broomie_gui::state::GuiAction;
    use broomie_gui::{GuiHost, new_headless_runtime};

    let backend = MockCoreBackend::new();
    let mut state = GuiState::from_backend(&backend);
    state.section = GuiSection::AppsStartup;

    let safari = InstalledApp {
        name: "Safari".to_string(),
        identifier: "com.apple.Safari".to_string(),
        version: Some("18.0".to_string()),
        install_path: Some(PathBuf::from("/System/Applications/Safari.app")),
        estimated_size_bytes: Some(40 * 1024 * 1024),
        installed_at: None,
        source: AppSource::MacAppBundle,
        icon_path: None,
    };
    let brave_temp = tempfile::tempdir().unwrap();
    let brave_bundle = brave_temp.path().join("Applications/Brave Browser.app");
    std::fs::create_dir_all(brave_bundle.join("Contents/MacOS")).unwrap();
    let brave = InstalledApp {
        name: "Brave Browser".to_string(),
        identifier: "com.brave.Browser".to_string(),
        version: Some("1.75.0".to_string()),
        install_path: Some(brave_bundle),
        estimated_size_bytes: Some(250 * 1024 * 1024),
        installed_at: None,
        source: AppSource::MacAppBundle,
        icon_path: None,
    };
    let remnants = vec![
        AppRemnant {
            app_name: "Brave Browser".to_string(),
            path: PathBuf::from("/Users/test/Library/Application Support/BraveSoftware"),
            size_bytes: 12 * 1024 * 1024,
            kind: RemnantKind::Data,
        },
        AppRemnant {
            app_name: "Brave Browser".to_string(),
            path: PathBuf::from("/Users/test/Library/Caches/com.brave.Browser"),
            size_bytes: 5 * 1024 * 1024,
            kind: RemnantKind::Cache,
        },
    ];
    state.apply_event(CoreEvent::UninstallerReady {
        apps: vec![safari.clone(), brave.clone()],
        remnants: Vec::new(),
    });
    state.selected_app_id = Some("com.apple.Safari".to_string());
    state.widgets.inspector_pane.set_open(true);

    let mut rt = new_headless_runtime(state, (1280.0, 820.0));
    rt.frame(0.0);
    rt.frame(0.35);

    // 1. System app shows System App badge in table and inspector warning.
    assert!(rt.find("installed-app-system-badge-1").is_some());
    assert!(rt.find("inspector-app-system-badge").is_some());
    assert!(rt.find("inspector-app-system-warning").is_some());

    // 2. RequestUninstallApp on system app opens modal WITH system app warning callout.
    rt.update(|s, tx| {
        GuiHost::dispatch_action(s, tx, GuiAction::RequestUninstallApp);
    });
    rt.frame(0.0);
    assert!(rt.find("confirm-modal").is_some());
    assert!(rt.find("confirm-system-app-warning").is_some());
    assert!(rt.find("confirm-uninstall-app-card").is_some());
    assert!(rt.find("confirm-leftovers-empty").is_some());

    // Simulate AppLeftoversReady for system app + verify EN & VI narrow layout has zero overflows.
    rt.update(|s, _tx| {
        s.apply_event(CoreEvent::AppLeftoversReady {
            app_identifier: "com.apple.Safari".to_string(),
            remnants: vec![AppRemnant {
                app_name: "Safari".to_string(),
                path: PathBuf::from("/Users/test/Library/Preferences/com.apple.Safari.plist"),
                size_bytes: 4096,
                kind: RemnantKind::Config,
            }],
        });
    });
    rt.frame(0.0);
    assert!(rt.find("confirm-leftover-row-0").is_some());
    for lang in [Language::En, Language::Vi] {
        let mut narrow_state = rt.state.clone();
        narrow_state.config.lang = lang;
        let mut narrow_rt = new_headless_runtime(narrow_state, (960.0, 620.0));
        narrow_rt.frame(0.0);
        narrow_rt.frame(0.05);
        assert!(narrow_rt.find("confirm-system-app-warning").is_some());
        assert!(narrow_rt.find("confirm-leftover-row-0").is_some());
        let audit = audit_runtime_layout(&narrow_rt, (960.0, 620.0));
        assert!(
            audit.overflow_elements.is_empty(),
            "[{lang:?}] system-app uninstall modal overflow: {:?}",
            audit.overflow_elements
        );
    }

    // Cancel closes modal & clears uninstall_review without uninstalling.
    rt.update(|s, tx| {
        GuiHost::dispatch_action(s, tx, GuiAction::ConfirmModalCancel);
    });
    rt.frame(0.0);
    assert!(rt.state.confirm_modal.is_none());
    assert!(rt.state.uninstall_review.is_none());

    // 3. Regular third-party app (Brave Browser) has NO system-app warning, shows leftovers with checkboxes.
    rt.set_viewport((1280.0, 820.0), 1.0);
    rt.update(|s, tx| {
        GuiHost::dispatch_action(
            s,
            tx,
            GuiAction::SelectInstalledApp(Some("com.brave.Browser".to_string())),
        );
    });
    rt.frame(0.0);
    assert!(rt.find("inspector-app-system-badge").is_none());
    assert!(rt.find("inspector-app-system-warning").is_none());

    rt.update(|s, tx| {
        GuiHost::dispatch_action(s, tx, GuiAction::RequestUninstallApp);
    });
    rt.frame(0.0);
    assert!(rt.find("confirm-modal").is_some());
    assert!(rt.find("confirm-system-app-warning").is_none());

    rt.update(|s, _tx| {
        s.apply_event(CoreEvent::AppLeftoversReady {
            app_identifier: "com.brave.Browser".to_string(),
            remnants,
        });
    });
    rt.frame(0.0);
    assert!(rt.find("confirm-leftover-row-0").is_some());
    assert!(rt.find("confirm-leftover-row-1").is_some());

    // With uninstall_keep_data = true (default), personal data row 0 is unchecked while cache row 1 is checked.
    let review = rt
        .state
        .uninstall_review
        .as_ref()
        .expect("uninstall_review open");
    assert_eq!(review.leftovers.len(), 2);
    assert!(!review.leftovers[0].selected);
    assert!(review.leftovers[1].selected);

    // Select All checks both; toggling row 1 unchecks it leaving only row 0.
    rt.update(|s, tx| {
        GuiHost::dispatch_action(s, tx, GuiAction::SetAllUninstallLeftovers(true));
    });
    rt.frame(0.0);
    assert_eq!(
        rt.state
            .uninstall_review
            .as_ref()
            .unwrap()
            .selected_paths()
            .len(),
        2
    );
    rt.update(|s, tx| {
        GuiHost::dispatch_action(s, tx, GuiAction::ToggleUninstallLeftover(1));
    });
    rt.frame(0.0);
    let selected_paths = rt.state.uninstall_review.as_ref().unwrap().selected_paths();
    assert_eq!(
        selected_paths,
        vec![PathBuf::from(
            "/Users/test/Library/Application Support/BraveSoftware"
        )]
    );
    assert_eq!(rt.state.confirm_modal.as_ref().unwrap().item_count, 2);

    // Confirm closes modal and clears uninstall_review.
    rt.update(|s, tx| {
        GuiHost::dispatch_action(s, tx, GuiAction::ConfirmModalExecute);
    });
    rt.frame(0.0);
    assert!(rt.state.confirm_modal.is_none());
    assert!(rt.state.uninstall_review.is_none());
    assert!(rt.state.status_message.contains("1 leftover item"));
}

#[tokio::test]
async fn adapter_recovery_permission_denied_inspect_skips_hex_and_emits_zero_error_logs() {
    use broomie_core::recovery::{
        DriveEntry, DriveInspection, DrivePermissionNotice, EncryptionStatus, PartitionScheme,
    };
    use std::sync::{Arc, Mutex};

    struct DeniedDisk0Backend {
        inner: MockCoreBackend,
        commands: Mutex<Vec<CoreCommand>>,
    }

    impl CoreBackend for DeniedDisk0Backend {
        fn execute<'life0, 'async_trait>(
            &'life0 self,
            cmd: CoreCommand,
            events: mpsc::Sender<CoreEvent>,
            cancel: CancellationToken,
        ) -> Pin<Box<dyn Future<Output = Result<(), BroomieError>> + Send + 'async_trait>>
        where
            'life0: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async move {
                self.commands
                    .lock()
                    .expect("lock commands")
                    .push(cmd.clone());
                match cmd {
                    CoreCommand::ListRecoveryDrives => {
                        drop(
                            events
                                .send(CoreEvent::RecoveryDrivesReady(vec![DriveEntry {
                                    id: "disk0".to_string(),
                                    name: "disk0".to_string(),
                                    device_path: PathBuf::from("/dev/disk0"),
                                    mount_points: Vec::new(),
                                    total_bytes: 0,
                                    sector_size: 512,
                                    filesystem: None,
                                    removable: false,
                                    is_ssd: None,
                                    is_system_volume: false,
                                    encryption: EncryptionStatus::Unknown,
                                    scheme: PartitionScheme::Unknown,
                                }]))
                                .await,
                        );
                        Ok(())
                    }
                    CoreCommand::InspectRecoverySource { source_path, .. } => {
                        drop(
                            events
                                .send(CoreEvent::DriveInspectionReady(Box::new(DriveInspection {
                                    drive: DriveEntry {
                                        id: "disk0".to_string(),
                                        name: "disk0".to_string(),
                                        device_path: source_path.clone(),
                                        mount_points: Vec::new(),
                                        total_bytes: 0,
                                        sector_size: 512,
                                        filesystem: None,
                                        removable: false,
                                        is_ssd: None,
                                        is_system_volume: false,
                                        encryption: EncryptionStatus::Unknown,
                                        scheme: PartitionScheme::Unknown,
                                    },
                                    partitions: Vec::new(),
                                    header_hex: None,
                                    warnings: Vec::new(),
                                    free_bytes_estimate: None,
                                    permission_notice: Some(DrivePermissionNotice {
                                        path: source_path,
                                        hint: "Raw disk nodes on macOS (/dev/disk* and /dev/rdisk*) require root elevation (sudo), and System Integrity Protection (SIP) restricts direct raw access to the active boot disk.".to_string(),
                                        requires_elevation: true,
                                        access_denied_reason: Some(
                                            "permission denied opening raw block device /dev/disk0"
                                                .to_string(),
                                        ),
                                    }),
                                })))
                                .await,
                        );
                        Ok(())
                    }
                    other => self.inner.execute(other, events, cancel).await,
                }
            })
        }

        fn profile(&self) -> PlatformProfile {
            self.inner.profile()
        }

        fn config(&self) -> BroomieConfig {
            self.inner.config()
        }

        fn paths(&self) -> StandardPaths {
            self.inner.paths()
        }
    }

    let backend = Arc::new(DeniedDisk0Backend {
        inner: MockCoreBackend::new(),
        commands: Mutex::new(Vec::new()),
    });
    let adapter = GuiAdapter::new(backend.clone());
    let mut state = adapter.initial_state();
    adapter
        .refresh_section(&mut state, GuiSection::Recovery)
        .await
        .expect("refresh recovery");

    let dispatched = backend.commands.lock().expect("lock commands").clone();
    assert!(
        dispatched
            .iter()
            .any(|c| matches!(c, CoreCommand::InspectRecoverySource { .. }))
    );
    assert!(
        !dispatched
            .iter()
            .any(|c| matches!(c, CoreCommand::ReadRecoverySourceHex { .. })),
        "ReadRecoverySourceHex must be skipped when InspectRecoverySource reports permission_notice; saw: {dispatched:?}"
    );
    assert!(state.recovery.active_permission_notice().is_some());
    assert_eq!(state.diagnostic_counts().errors, 0);
    assert!(!state.status_message.starts_with("Error:"));
}

#[cfg(feature = "rune-ui")]
#[test]
fn headless_recovery_drive_permission_notice_renders_inline_without_error_logs() {
    use broomie_core::Language;
    use broomie_core::recovery::{
        DriveEntry, DriveInspection, DrivePermissionNotice, EncryptionStatus, PartitionScheme,
    };
    use broomie_gui::preview::audit_runtime_layout;
    use broomie_gui::state::{GuiAction, RecoverySubTab};
    use broomie_gui::{GuiHost, new_headless_runtime};

    // Graceful DriveInspectionReady with permission_notice emits zero ERROR logs and renders
    // cleanly in both DeepScan and Imaging tabs (EN + VI, narrow + wide viewports).
    let mut state = GuiState::from_backend(&MockCoreBackend::new());
    state.profile.os = OsKind::MacOs {
        version: "27.2".to_string(),
    };
    state.section = GuiSection::Recovery;
    state.recovery.sub_tab = RecoverySubTab::DeepScan;
    let disk0 = PathBuf::from("/dev/disk0");
    let drive0 = DriveEntry {
        id: "disk0".to_string(),
        name: "disk0".to_string(),
        device_path: disk0.clone(),
        mount_points: Vec::new(),
        total_bytes: 0,
        sector_size: 512,
        filesystem: None,
        removable: false,
        is_ssd: None,
        is_system_volume: false,
        encryption: EncryptionStatus::Unknown,
        scheme: PartitionScheme::Unknown,
    };
    state.apply_event(CoreEvent::RecoveryDrivesReady(vec![drive0.clone()]));
    state.apply_event(CoreEvent::DriveInspectionReady(Box::new(DriveInspection {
        drive: drive0,
        partitions: Vec::new(),
        header_hex: None,
        warnings: Vec::new(),
        free_bytes_estimate: None,
        permission_notice: Some(DrivePermissionNotice {
            path: disk0,
            hint: "Raw disk nodes on macOS (/dev/disk* and /dev/rdisk*) require root elevation (sudo), and System Integrity Protection (SIP) restricts direct raw access to the active boot disk.".to_string(),
            requires_elevation: true,
            access_denied_reason: Some(
                "permission denied opening raw block device /dev/disk0".to_string(),
            ),
        }),
    })));
    assert_eq!(state.diagnostic_counts().errors, 0);
    assert!(!state.status_message.starts_with("Error:"));
    assert!(state.recovery.active_permission_notice().is_some());

    let mut rt = new_headless_runtime(state, (1280.0, 820.0));
    rt.frame(0.0);
    assert!(rt.find("recovery-drive-permission-banner").is_some());
    assert!(
        rt.find("recovery-drive-permission-banner-choose-image-btn")
            .is_some()
    );

    let labels_en = rt
        .accessibility_tree()
        .nodes
        .iter()
        .filter_map(|(_, n)| n.label().map(str::to_owned))
        .collect::<Vec<_>>();
    assert!(
        labels_en
            .iter()
            .any(|l| l.contains("Root Elevation Required")
                && l.contains("sudo")
                && l.contains("SIP")),
        "expected macOS sudo+SIP permission banner copy in EN, got: {labels_en:?}"
    );

    // Switch to Imaging sub-tab -> shows imaging permission banner too.
    rt.update(|s, tx| {
        GuiHost::dispatch_action(s, tx, GuiAction::SetRecoverySubTab(RecoverySubTab::Imaging));
    });
    rt.frame(0.0);
    assert!(rt.find("imaging-drive-permission-banner").is_some());

    let wide_audit = audit_runtime_layout(&rt, (1280.0, 820.0));
    assert!(
        wide_audit.overflow_elements.is_empty(),
        "wide recovery permission banner overflow: {:?}",
        wide_audit.overflow_elements
    );

    // Narrow viewport & Vietnamese localization audit -> zero overflows.
    let mut narrow_state = rt.state.clone();
    narrow_state.recovery.sub_tab = RecoverySubTab::DeepScan;
    narrow_state.config.lang = Language::Vi;
    let mut narrow_rt = new_headless_runtime(narrow_state, (960.0, 620.0));
    narrow_rt.frame(0.0);
    assert!(narrow_rt.find("recovery-drive-permission-banner").is_some());
    let labels_vi = narrow_rt
        .accessibility_tree()
        .nodes
        .iter()
        .filter_map(|(_, n)| n.label().map(str::to_owned))
        .collect::<Vec<_>>();
    assert!(
        labels_vi
            .iter()
            .any(|l| l.contains("Cần quyền quản trị (Root)") && l.contains("sudo")),
        "expected localized VI permission banner copy, got: {labels_vi:?}"
    );
    let narrow_audit = audit_runtime_layout(&narrow_rt, (960.0, 620.0));
    assert!(
        narrow_audit.overflow_elements.is_empty(),
        "narrow recovery permission banner overflow: {:?}",
        narrow_audit.overflow_elements
    );
}

#[cfg(feature = "rune-ui")]
#[tokio::test]
async fn headless_sidebar_splits_storage_recovery_and_optimize_into_five_groups() {
    use broomie_core::Language;
    use broomie_gui::state::GuiAction;
    use broomie_gui::{GuiHost, GuiSidebarGroup, new_headless_runtime};

    assert_eq!(GuiSidebarGroup::ALL.len(), 5);
    assert_eq!(
        GuiSidebarGroup::from_section(GuiSection::Disk),
        Some(GuiSidebarGroup::CleanStorage)
    );
    assert_eq!(
        GuiSidebarGroup::from_section(GuiSection::Recovery),
        Some(GuiSidebarGroup::SafetyRecovery)
    );
    assert_eq!(
        GuiSidebarGroup::from_section(GuiSection::AppsStartup),
        Some(GuiSidebarGroup::AppsTune)
    );
    assert_eq!(
        GuiSidebarGroup::from_section(GuiSection::Optimize),
        Some(GuiSidebarGroup::AppsTune)
    );
    assert_eq!(
        GuiSidebarGroup::CleanStorage.default_section(),
        GuiSection::Cleaner
    );
    assert_eq!(
        GuiSidebarGroup::SafetyRecovery.default_section(),
        GuiSection::Recovery
    );
    assert_eq!(
        GuiSidebarGroup::AppSystem.default_section(),
        GuiSection::Settings
    );

    let backend = Arc::new(MockCoreBackend::new());
    let adapter = GuiAdapter::new(backend);
    let mut base = adapter.initial_state();
    for section in [
        GuiSection::Disk,
        GuiSection::Recovery,
        GuiSection::AppsStartup,
        GuiSection::Optimize,
    ] {
        adapter
            .refresh_section(&mut base, section)
            .await
            .expect("refresh section");
    }

    for lang in [Language::En, Language::Vi] {
        let storage_label = GuiSection::Disk.localized_label(lang);
        let recovery_label = GuiSection::Recovery.localized_label(lang);
        let apps_label = GuiSection::AppsStartup.localized_label(lang);
        let settings_label = GuiSection::Settings.localized_label(lang);
        let update_label = GuiSection::Update.localized_label(lang);
        let about_label = GuiSection::About.localized_label(lang);

        let mut state = base.clone();
        state.config.lang = lang;
        state.settings_draft.lang = lang;
        state.section = GuiSection::Dashboard;

        let mut rt = new_headless_runtime(state, (1280.0, 820.0));
        rt.frame(0.0);
        rt.frame(0.05);

        let labels = collect_labels(&rt);
        for expected in [
            storage_label,
            recovery_label,
            apps_label,
            settings_label,
            update_label,
            about_label,
        ] {
            assert!(
                labels.iter().any(|l| l == expected),
                "[{lang:?}] expected '{expected}' sidebar item: {labels:?}"
            );
        }
        assert!(
            !labels.iter().any(|l| {
                matches!(
                    l.as_str(),
                    "Storage & Recovery"
                        | "Ổ đĩa & Khôi phục"
                        | "Apps & Security"
                        | "Ứng dụng & Bảo mật"
                )
            }),
            "[{lang:?}] old combined hub labels should no longer exist: {labels:?}"
        );

        let nav_cases = [
            (
                "nav-disk",
                GuiSection::Disk,
                storage_label,
                "view-disk",
                "disk-subview-tabs",
            ),
            (
                "nav-recovery",
                GuiSection::Recovery,
                recovery_label,
                "view-recovery",
                "recovery-subtab-tabs",
            ),
            (
                "nav-apps",
                GuiSection::AppsStartup,
                apps_label,
                "view-apps-startup",
                "apps-subview-tabs",
            ),
            (
                "nav-settings",
                GuiSection::Settings,
                settings_label,
                "view-settings",
                "settings-tabs",
            ),
        ];

        for (nav_key, expected_section, expected_title, view_key, subtabs_key) in nav_cases {
            let (nx, ny) = rt.find(nav_key).expect(nav_key);
            rt.pointer_down(nx, ny);
            rt.pointer_up(nx, ny);
            rt.frame(0.0);
            rt.settle_all();
            rt.frame(0.0);
            assert_eq!(rt.state.section, expected_section);
            assert!(rt.find(view_key).is_some(), "[{lang:?}] missing {view_key}");
            assert!(
                rt.find(subtabs_key).is_some(),
                "[{lang:?}] missing {subtabs_key}"
            );
            assert!(
                rt.find("hub-section-tabs").is_none(),
                "[{lang:?}] {nav_key} must not render removed hub-section-tabs"
            );

            let els = rt.elements();
            let title_el = els
                .iter()
                .find(|e| e.key.as_deref() == Some("section-title"))
                .expect("section-title element");
            assert_eq!(title_el.text.as_deref(), Some(expected_title));

            for other_key in ["nav-disk", "nav-recovery", "nav-apps", "nav-settings"] {
                let row = els
                    .iter()
                    .find(|e| e.key.as_deref() == Some(other_key))
                    .expect(other_key);
                if other_key == nav_key {
                    assert!(
                        row.fill.a > 0.01,
                        "[{lang:?}] {other_key} should be highlighted when active"
                    );
                } else {
                    assert!(
                        row.fill.a <= 0.01,
                        "[{lang:?}] {other_key} should NOT be highlighted when {nav_key} active"
                    );
                }
            }
        }

        // Command Palette exposes Disk, Recovery, Update, and About navigation entries
        rt.update(|s, tx| {
            GuiHost::dispatch_action(s, tx, GuiAction::ToggleCommandPalette);
        });
        rt.frame(0.0);
        let els = rt.elements();
        for (palette_key, expected_substr) in [
            ("palette-row-nav:nav-disk", storage_label),
            ("palette-row-nav:nav-recovery", recovery_label),
            ("palette-row-nav:nav-update", update_label),
            ("palette-row-nav:nav-about", about_label),
        ] {
            let entry = els
                .iter()
                .find(|e| e.key.as_deref() == Some(palette_key))
                .unwrap_or_else(|| panic!("[{lang:?}] missing {palette_key}"));
            assert!(
                entry
                    .label
                    .as_deref()
                    .is_some_and(|l| l.contains(expected_substr)),
                "[{lang:?}] {palette_key} label {:?} should contain '{expected_substr}'",
                entry.label
            );
        }
        assert!(
            els.iter()
                .any(|e| e.key.as_deref() == Some("palette-row-nav:nav-apps"))
        );
        assert!(
            els.iter()
                .any(|e| e.key.as_deref() == Some("palette-row-nav:nav-optimize"))
        );
        rt.update(|s, tx| {
            GuiHost::dispatch_action(s, tx, GuiAction::CloseCommandPalette);
        });
        rt.frame(0.0);

        // Collapsed sidebar mode still preserves clean header title and zero overflows
        rt.update(|s, _tx| {
            s.widgets.sidebar_pane.set_open(false);
        });
        rt.frame(0.0);
        rt.settle_all();
        rt.frame(0.0);
        let audit = broomie_gui::preview::audit_runtime_layout(&rt, (1280.0, 820.0));
        assert!(
            audit.overflow_elements.is_empty(),
            "[{lang:?}] collapsed sidebar overflow: {:?}",
            audit.overflow_elements
        );
        let collapsed_title = rt
            .elements()
            .into_iter()
            .find(|e| e.key.as_deref() == Some("section-title"))
            .and_then(|e| e.text);
        assert_eq!(collapsed_title.as_deref(), Some(settings_label));
    }
}

#[cfg(feature = "rune-ui")]
#[tokio::test]
#[allow(clippy::expect_used)]
async fn headless_space_lens_staging_basket_and_collector_basket_tab_end_to_end() {
    use broomie_core::analyzer::DiskTreeNode;
    use broomie_core::{CleanItemOutcome, CleanSummary, DeletionMode, Language};
    use broomie_gui::new_headless_runtime;
    use broomie_gui::preview::audit_runtime_layout;
    use broomie_gui::state::{DiskSubView, GuiConfirmAction};

    let backend: Arc<dyn CoreBackend> = Arc::new(MockCoreBackend::new());
    let adapter = GuiAdapter::new(backend);
    let mut state = adapter.initial_state();
    state.section = GuiSection::Disk;
    state.disk_subview = DiskSubView::SpaceLens;
    state.apply_event(CoreEvent::DiskTreeReady(DiskTreeNode {
        name: "home".to_string(),
        path: PathBuf::from("/home/user"),
        size_bytes: 12_000_000,
        apparent_bytes: 12_000_000,
        file_count: 10,
        dir_count: 3,
        is_dir: true,
        modified_at: None,
        children: vec![
            DiskTreeNode {
                name: "Projects".to_string(),
                path: PathBuf::from("/home/user/Projects"),
                size_bytes: 8_000_000,
                apparent_bytes: 8_000_000,
                file_count: 6,
                dir_count: 1,
                is_dir: true,
                modified_at: None,
                children: vec![
                    DiskTreeNode {
                        name: "OldBuild".to_string(),
                        path: PathBuf::from("/home/user/Projects/OldBuild"),
                        size_bytes: 5_000_000,
                        apparent_bytes: 5_000_000,
                        file_count: 3,
                        dir_count: 0,
                        is_dir: true,
                        modified_at: None,
                        children: Vec::new(),
                    },
                    DiskTreeNode {
                        name: "KeepSrc".to_string(),
                        path: PathBuf::from("/home/user/Projects/KeepSrc"),
                        size_bytes: 3_000_000,
                        apparent_bytes: 3_000_000,
                        file_count: 3,
                        dir_count: 0,
                        is_dir: true,
                        modified_at: None,
                        children: Vec::new(),
                    },
                ],
            },
            DiskTreeNode {
                name: "Downloads".to_string(),
                path: PathBuf::from("/home/user/Downloads"),
                size_bytes: 4_000_000,
                apparent_bytes: 4_000_000,
                file_count: 4,
                dir_count: 0,
                is_dir: true,
                modified_at: None,
                children: Vec::new(),
            },
        ],
    }));

    let mut rt = new_headless_runtime(state, (1280.0, 1400.0));
    rt.frame(0.0);
    rt.frame(0.05);

    // 1. Persistent Staging Basket card is visible in Space Lens even when empty.
    assert!(rt.find("disk-collector-basket-card").is_some());
    assert!(rt.find("disk-basket-empty").is_some());

    // 2. Drill into Projects by clicking the card body (must drill down), then stage OldBuild
    //    using the card stage button (must NOT drill down into OldBuild!).
    let (dx, dy) = rt.find("disk-tree-dir-0").expect("Projects card");
    rt.pointer_down(dx, dy);
    rt.pointer_up(dx, dy);
    rt.frame(0.0);
    assert_eq!(rt.state.disk_breadcrumb, vec!["Projects".to_string()]);

    let (sx, sy) = rt.find("disk-stage-basket-0").expect("stage OldBuild btn");
    rt.pointer_down(sx, sy);
    rt.pointer_up(sx, sy);
    rt.frame(0.0);
    assert_eq!(rt.state.disk_breadcrumb, vec!["Projects".to_string()]);
    assert_eq!(rt.state.collector_basket.len(), 1);
    assert_eq!(rt.state.collector_basket.total_bytes(), 5_000_000);
    assert!(rt.find("disk-basket-item-0").is_some());

    // 3. Navigate back up via breadcrumb: OldBuild stays staged across navigation.
    let (ux, uy) = rt.find("disk-breadcrumb-up").expect("breadcrumb up");
    rt.pointer_down(ux, uy);
    rt.pointer_up(ux, uy);
    rt.frame(0.0);
    assert!(rt.state.disk_breadcrumb.is_empty());
    assert_eq!(rt.state.collector_basket.len(), 1);

    // Stage Downloads, then stage Projects -> deduplicates OldBuild into Projects!
    let (dlx, dly) = rt.find("disk-stage-basket-1").expect("stage Downloads");
    rt.pointer_down(dlx, dly);
    rt.pointer_up(dlx, dly);
    rt.frame(0.0);
    assert_eq!(rt.state.collector_basket.len(), 2);
    assert_eq!(rt.state.collector_basket.total_bytes(), 9_000_000);

    let (px, py) = rt.find("disk-stage-basket-0").expect("stage Projects");
    rt.pointer_down(px, py);
    rt.pointer_up(px, py);
    rt.frame(0.0);
    assert_eq!(rt.state.collector_basket.len(), 2);
    assert_eq!(rt.state.collector_basket.total_bytes(), 12_000_000);

    // 4. Open Collector Basket tab via button in Staging Basket card, verify visible items,
    //    remove Downloads, then switch back and re-open Confirmation Modal.
    let (tab_x, tab_y) = rt
        .find("disk-basket-open-tab-btn")
        .expect("open basket tab btn");
    rt.pointer_down(tab_x, tab_y);
    rt.pointer_up(tab_x, tab_y);
    rt.frame(0.0);
    assert_eq!(rt.state.disk_subview, DiskSubView::Basket);
    assert!(rt.find("disk-collector-basket-tab").is_some());
    assert!(rt.find("disk-basket-tab-item-0").is_some());
    assert!(rt.find("disk-basket-tab-item-1").is_some());

    // Remove first item (Downloads)
    let (rx, ry) = rt
        .find("disk-basket-tab-remove-0")
        .expect("remove basket item 0");
    rt.pointer_down(rx, ry);
    rt.pointer_up(rx, ry);
    rt.frame(0.0);
    assert_eq!(rt.state.collector_basket.len(), 1);
    assert_eq!(rt.state.collector_basket.total_bytes(), 8_000_000);

    // 5. Click Review & Clean Staged -> Confirmation Modal lists staged items; Cancel keeps basket.
    let (ex, ey) = rt
        .find("disk-basket-tab-execute-btn")
        .expect("execute basket tab btn");
    rt.pointer_down(ex, ey);
    rt.pointer_up(ex, ey);
    rt.frame(0.0);
    assert!(matches!(
        rt.state.confirm_modal.as_ref().map(|m| &m.action),
        Some(GuiConfirmAction::CleanCollectorBasket { items, mode: DeletionMode::Trash }) if items.len() == 1
    ));
    assert!(rt.find("confirm-basket-items-box").is_some());
    assert!(rt.find("confirm-basket-item-0").is_some());

    let (cx, cy) = rt.find("confirm-cancel-btn").expect("cancel btn");
    rt.pointer_down(cx, cy);
    rt.pointer_up(cx, cy);
    rt.frame(0.0);
    assert!(rt.state.confirm_modal.is_none());
    assert_eq!(rt.state.collector_basket.len(), 1);

    // 6. Confirm does NOT clear basket prematurely; CleanCompleted prunes cleaned & keeps failed!
    rt.update(|s, _tx| {
        s.add_to_collector_basket(PathBuf::from("/home/user/Locked"), 500_000, true);
    });
    rt.frame(0.0);
    let (ex2, ey2) = rt
        .find("disk-basket-tab-execute-btn")
        .expect("execute basket tab btn 2");
    rt.pointer_down(ex2, ey2);
    rt.pointer_up(ex2, ey2);
    rt.frame(0.0);
    let (cfx, cfy) = rt.find("confirm-execute-btn").expect("confirm execute");
    rt.pointer_down(cfx, cfy);
    rt.pointer_up(cfx, cfy);
    rt.frame(0.0);
    assert_eq!(
        rt.state.collector_basket.len(),
        2,
        "confirm must not clear basket before CleanCompleted arrives"
    );

    rt.update(|s, _tx| {
        s.apply_event(CoreEvent::CleanCompleted(CleanSummary {
            session_id: "basket-test".to_string(),
            mode: DeletionMode::Trash,
            freed_bytes: 8_000_000,
            succeeded_count: 1,
            failed_count: 1,
            skipped_count: 0,
            outcomes: vec![
                CleanItemOutcome {
                    item_id: "basket:/home/user/Projects".to_string(),
                    path: PathBuf::from("/home/user/Projects"),
                    size_bytes: 8_000_000,
                    outcome: "Trashed".to_string(),
                    error: None,
                },
                CleanItemOutcome {
                    item_id: "basket:/home/user/Locked".to_string(),
                    path: PathBuf::from("/home/user/Locked"),
                    size_bytes: 500_000,
                    outcome: "Failed".to_string(),
                    error: Some("Permission denied".to_string()),
                },
            ],
        }));
    });
    rt.frame(0.0);
    assert_eq!(rt.state.collector_basket.len(), 1);
    assert_eq!(
        rt.state.collector_basket.items()[0].path,
        PathBuf::from("/home/user/Locked")
    );
    assert!(rt.find("disk-basket-clean-summary").is_some());

    // 7. Clear Basket reveals non-blank empty state with 1-click Browse Space Lens button (EN & VI).
    let (clx, cly) = rt
        .find("disk-basket-tab-clear-btn")
        .expect("clear basket tab btn");
    rt.pointer_down(clx, cly);
    rt.pointer_up(clx, cly);
    rt.frame(0.0);
    assert!(rt.state.collector_basket.is_empty());
    assert!(rt.find("disk-basket-tab-empty").is_some());
    assert!(rt.find("disk-basket-goto-lens-btn").is_some());

    rt.update(|s, _tx| {
        s.config.lang = Language::Vi;
        s.settings_draft.lang = Language::Vi;
    });
    rt.frame(0.0);
    let report_vi = audit_runtime_layout(&rt, (1280.0, 1400.0));
    assert!(
        report_vi.overflow_elements.is_empty(),
        "VI Collector Basket tab overflow: {:?}",
        report_vi.overflow_elements
    );
    let (glx, gly) = rt
        .find("disk-basket-goto-lens-btn")
        .expect("goto lens btn VI");
    rt.pointer_down(glx, gly);
    rt.pointer_up(glx, gly);
    rt.frame(0.0);
    assert_eq!(rt.state.disk_subview, DiskSubView::SpaceLens);

    // 8. Collector Basket confirmation modal renders nested `.git`/`.env` warnings + mandatory
    //    checkbox even in Trash mode, plus hard-blocked callout disabling Execute when all blocked.
    rt.update(|s, _tx| {
        s.deletion_mode = DeletionMode::Trash;
        s.add_to_collector_basket(PathBuf::from("/home/user/ArchivedRepo"), 1024, true);
    });
    rt.frame(0.0);
    let (bx, by) = rt
        .find("disk-basket-open-tab-btn")
        .expect("disk-basket-open-tab-btn");
    rt.pointer_down(bx, by);
    rt.pointer_up(bx, by);
    rt.frame(0.0);
    let (ex3, ey3) = rt
        .find("disk-basket-tab-execute-btn")
        .expect("disk-basket-tab-execute-btn 3");
    rt.pointer_down(ex3, ey3);
    rt.pointer_up(ex3, ey3);
    rt.frame(0.0);
    rt.update(|s, _tx| {
        s.apply_event(CoreEvent::CollectorBasketRisksReady(vec![
            broomie_core::BasketItemRiskReport {
                path: PathBuf::from("/home/user/ArchivedRepo"),
                hard_blocked_reason: None,
                nested_git_samples: vec![PathBuf::from("/home/user/ArchivedRepo/.git")],
                nested_git_count: 1,
                nested_env_samples: vec![PathBuf::from("/home/user/ArchivedRepo/.env")],
                nested_env_count: 1,
                scan_truncated: false,
                is_cloud_placeholder: false,
                cloud_provider: None,
            },
        ]));
    });
    rt.frame(0.0);
    assert!(rt.find("confirm-basket-marker-warning").is_some());
    assert!(rt.find("confirm-danger-ack").is_some());
    assert!(
        rt.state
            .confirm_modal
            .as_ref()
            .is_some_and(|m| m.requires_checkbox && m.is_danger && !m.danger_acknowledged)
    );
    let (ex_btn_x, ex_btn_y) = rt.find("confirm-execute-btn").expect("confirm-execute-btn");
    rt.pointer_down(ex_btn_x, ex_btn_y);
    rt.pointer_up(ex_btn_x, ex_btn_y);
    rt.frame(0.0);
    assert!(
        rt.state.confirm_modal.is_some(),
        "execute must stay disabled before danger checkbox is checked"
    );

    let (ack_x, ack_y) = rt.find("confirm-danger-ack").expect("confirm-danger-ack");
    rt.pointer_down(ack_x, ack_y);
    rt.pointer_up(ack_x, ack_y);
    rt.frame(0.0);
    assert!(
        rt.state
            .confirm_modal
            .as_ref()
            .is_some_and(|m| m.danger_acknowledged)
    );

    rt.update(|s, _tx| {
        s.apply_event(CoreEvent::CollectorBasketRisksReady(vec![
            broomie_core::BasketItemRiskReport {
                path: PathBuf::from("/home/user/ArchivedRepo"),
                hard_blocked_reason: Some("protected OS/credential path".to_string()),
                nested_git_samples: Vec::new(),
                nested_git_count: 0,
                nested_env_samples: Vec::new(),
                nested_env_count: 0,
                scan_truncated: false,
                is_cloud_placeholder: false,
                cloud_provider: None,
            },
        ]));
    });
    rt.frame(0.0);
    assert!(rt.find("confirm-basket-hard-blocked-warning").is_some());
    let (ex_btn_x2, ex_btn_y2) = rt.find("confirm-execute-btn").expect("confirm-execute-btn");
    rt.pointer_down(ex_btn_x2, ex_btn_y2);
    rt.pointer_up(ex_btn_x2, ex_btn_y2);
    rt.frame(0.0);
    assert!(
        rt.state.confirm_modal.is_some(),
        "execute button must stay disabled when all basket items are hard-blocked"
    );

    // Cloud-only placeholder report renders non-blocking cloud warning callout and enables Execute.
    rt.update(|s, _tx| {
        if let Some(m) = &mut s.confirm_modal {
            m.requires_checkbox = false;
            m.is_danger = false;
        }
        s.apply_event(CoreEvent::CollectorBasketRisksReady(vec![
            broomie_core::BasketItemRiskReport {
                path: PathBuf::from("/home/user/ArchivedRepo"),
                hard_blocked_reason: None,
                nested_git_samples: Vec::new(),
                nested_git_count: 0,
                nested_env_samples: Vec::new(),
                nested_env_count: 0,
                scan_truncated: false,
                is_cloud_placeholder: true,
                cloud_provider: Some("OneDrive".to_string()),
            },
        ]));
    });
    rt.frame(0.0);
    assert!(
        rt.find("confirm-basket-cloud-placeholder-warning")
            .is_some()
    );
    assert!(
        rt.state
            .confirm_modal
            .as_ref()
            .is_some_and(|m| !m.requires_checkbox)
    );
    let (ex_btn_x3, ex_btn_y3) = rt.find("confirm-execute-btn").expect("confirm-execute-btn");
    rt.pointer_down(ex_btn_x3, ex_btn_y3);
    rt.pointer_up(ex_btn_x3, ex_btn_y3);
    rt.frame(0.0);
    assert!(
        rt.state.confirm_modal.is_none(),
        "cloud-only placeholder warning must be non-blocking so Execute runs"
    );
}

#[cfg(feature = "rune-ui")]
#[tokio::test]
#[allow(clippy::expect_used)]
async fn headless_dashboard_and_cleaner_safe_fix_buttons_open_confirm_and_audit_layout() {
    use broomie_core::cleaners::{CleanItem, CleanMethod, CleanerCategory, RiskLevel};
    use broomie_core::{Language, OptimizationReport, ScanSummary, SmartCareReport};
    use broomie_gui::new_headless_runtime;
    use broomie_gui::preview::audit_runtime_layout;
    use broomie_gui::state::GuiConfirmAction;

    let backend: Arc<dyn CoreBackend> = Arc::new(MockCoreBackend::new());
    let adapter = GuiAdapter::new(backend);
    let mut state = adapter.initial_state();
    state.section = GuiSection::Dashboard;

    // 1. Unscanned Dashboard renders both Run Safe Fixes and Clean Safe Items cleanly with hint.
    let mut rt = new_headless_runtime(state, (960.0, 620.0));
    rt.frame(0.0);
    assert!(rt.find("dashboard-smart-care-apply-btn").is_some());
    assert!(rt.find("dashboard-clean-safe-btn").is_some());
    assert!(rt.find("dashboard-smart-care-unscanned-hint").is_some());

    let layout_en = audit_runtime_layout(&rt, (960.0, 620.0));
    assert!(
        layout_en.overflow_elements.is_empty(),
        "Dashboard safe CTAs EN 960x620 overflow: {:?}",
        layout_en.overflow_elements
    );

    // Clicking Run Safe Fixes while unscanned emits feedback + toast (never silent).
    let (ax, ay) = rt
        .find("dashboard-smart-care-apply-btn")
        .expect("smart care apply btn");
    rt.pointer_down(ax, ay);
    rt.pointer_up(ax, ay);
    rt.frame(0.0);
    assert!(rt.state.status_message.contains("Smart Care"));
    assert!(!rt.state.toasts.is_empty());

    // 2. Populating SmartCareReport + clicking Run Safe Fixes opens Confirm Modal -> Execute updates state.
    let safe_item = CleanItem {
        id: "test:safe_ui".to_string(),
        cleaner_id: "system.cache".to_string(),
        label: "Safe Cache UI".to_string(),
        path: PathBuf::from("/tmp/safe-ui-cache"),
        allowed_root: Some(PathBuf::from("/tmp")),
        size_bytes: 8_192,
        file_count: 2,
        category: CleanerCategory::System,
        risk: RiskLevel::Safe,
        method: CleanMethod::FileDelete,
        selected_by_default: false,
        requires_elevation: None,
        active_pids: Vec::new(),
        activity: None,
        guard_process_names: Vec::new(),
        guard_app_label: None,
        notes: None,
    };
    rt.update({
        let safe_item = safe_item.clone();
        move |s, _tx| {
            s.toasts.clear();
            s.smart_care_report = Some(SmartCareReport {
                pre_health: None,
                safe_clean_items: vec![safe_item],
                safe_reclaimable_bytes: 8_192,
                skipped_non_safe_count: 0,
                optimizations: OptimizationReport {
                    recommendations: Vec::new(),
                    scanned_rules: 0,
                    duration_ms: 1,
                },
                agent_anomalies: 0,
                hygiene_count: 0,
                duration_ms: 5,
            });
        }
    });
    rt.frame(0.0);
    let (ax2, ay2) = rt
        .find("dashboard-smart-care-apply-btn")
        .expect("smart care apply btn");
    rt.pointer_down(ax2, ay2);
    rt.pointer_up(ax2, ay2);
    rt.frame(0.0);
    assert!(matches!(
        rt.state.confirm_modal.as_ref().map(|m| &m.action),
        Some(GuiConfirmAction::SmartCareApply { items, dry_run: false }) if items.len() == 1
    ));
    assert!(rt.find("confirm-modal").is_some());
    let (ex, ey) = rt.find("confirm-execute-btn").expect("confirm execute btn");
    rt.pointer_down(ex, ey);
    rt.pointer_up(ex, ey);
    rt.frame(0.0);
    assert!(rt.state.confirm_modal.is_none());
    assert!(rt.state.smart_care_applying);
    assert!(rt.state.busy);

    // 3. Navigate to Cleaner, populate scan_summary, audit layout in EN & VI, click Clean Safe Items -> Confirm!
    rt.update(move |s, _tx| {
        s.section = GuiSection::Cleaner;
        s.smart_care_applying = false;
        s.busy = false;
        s.toasts.clear();
        s.apply_event(CoreEvent::ScanCompleted(ScanSummary {
            profile: ScanProfile::Quick,
            items: vec![safe_item],
            total_bytes: 8_192,
            selected_bytes: 0,
            duration_ms: 2,
        }));
    });
    rt.frame(0.0);
    assert!(rt.find("cleaner-clean-safe-btn").is_some());
    assert!(rt.find("cleaner-clean-btn").is_some());

    for lang in [Language::En, Language::Vi] {
        rt.update(move |s, _tx| {
            s.config.lang = lang;
            s.settings_draft.lang = lang;
        });
        rt.frame(0.0);
        let rep = audit_runtime_layout(&rt, (960.0, 620.0));
        assert!(
            rep.overflow_elements.is_empty(),
            "Cleaner Clean Safe button overflow ({lang:?} 960x620): {:?}",
            rep.overflow_elements
        );
    }

    let (csx, csy) = rt.find("cleaner-clean-safe-btn").expect("clean safe btn");
    rt.pointer_down(csx, csy);
    rt.pointer_up(csx, csy);
    rt.frame(0.0);
    assert!(matches!(
        rt.state.confirm_modal.as_ref().map(|m| &m.action),
        Some(GuiConfirmAction::CleanItems {
            section: GuiSection::Cleaner,
            items,
            ..
        }) if items.len() == 1 && items[0].id == "test:safe_ui"
    ));
    let (cx2, cy2) = rt.find("confirm-execute-btn").expect("confirm execute btn");
    rt.pointer_down(cx2, cy2);
    rt.pointer_up(cx2, cy2);
    rt.frame(0.0);
    assert!(rt.state.confirm_modal.is_none());
    assert!(rt.state.busy);

    // 4. When Cleaner has 0 eligible safe items and 0 selected, Clean Safe Items & Run Clean still emit toasts.
    rt.update(|s, _tx| {
        s.busy = false;
        s.toasts.clear();
        s.selected_clean_ids.clear();
        s.scan_summary = Some(ScanSummary {
            profile: ScanProfile::Quick,
            items: Vec::new(),
            total_bytes: 0,
            selected_bytes: 0,
            duration_ms: 1,
        });
    });
    rt.frame(0.0);
    let (csx2, csy2) = rt.find("cleaner-clean-safe-btn").expect("clean safe btn");
    rt.pointer_down(csx2, csy2);
    rt.pointer_up(csx2, csy2);
    rt.frame(0.0);
    assert!(rt.state.confirm_modal.is_none());
    assert!(!rt.state.toasts.is_empty());

    rt.update(|s, _tx| s.toasts.clear());
    let (rcx, rcy) = rt.find("cleaner-clean-btn").expect("run clean btn");
    rt.pointer_down(rcx, rcy);
    rt.pointer_up(rcx, rcy);
    rt.frame(0.0);
    assert!(rt.state.confirm_modal.is_none());
    assert!(!rt.state.toasts.is_empty());
}

#[cfg(feature = "rune-ui")]
#[test]
fn dev_caches_and_recovery_right_inspectors_render_real_details_without_empty_panes() {
    use broomie_core::cleaners::ProjectActivityStatus;
    use broomie_core::recovery::{
        DestinationCheck, MediaCategory, PreviewKind, PreviewPayload, Recoverability,
        RecoveryCandidate, RecoveryTier, SnapshotInfo, SnapshotProvider, TrashItem,
        ValidationLevel,
    };
    use broomie_core::storage::VaultEntryRecord;
    use broomie_gui::{RecoveryInspectorTarget, new_headless_runtime};
    use chrono::Utc;

    let backend = MockCoreBackend::new();
    let mut state = GuiState::new(backend.profile(), backend.config());

    // 1. DevCaches inspector: empty fallback CTA -> real item inspector with ecosystem accent.
    state.section = GuiSection::DevCaches;
    state.widgets.inspector_pane.set_open(true);
    let mut rt = new_headless_runtime(state, (1280.0, 820.0));
    rt.frame(0.0);
    assert!(rt.find("dev-inspector-empty").is_some());
    assert!(rt.find("dev-inspector-scan-btn").is_some());

    rt.update(|s, _tx| {
        s.scan_summary = Some(ScanSummary {
            profile: ScanProfile::Quick,
            items: vec![CleanItem {
                id: "dev.cargo:target".to_string(),
                cleaner_id: "dev.rust_cargo".to_string(),
                label: "Cargo target cache".to_string(),
                path: PathBuf::from("/tmp/project/target"),
                allowed_root: None,
                size_bytes: 512 * 1024 * 1024,
                file_count: 1400,
                category: CleanerCategory::DevGlobal,
                risk: RiskLevel::Safe,
                method: CleanMethod::CliCommand {
                    program: "cargo".to_string(),
                    args: vec!["sweep".to_string(), "--time".to_string(), "14".to_string()],
                },
                selected_by_default: false,
                requires_elevation: None,
                active_pids: Vec::new(),
                activity: Some(ProjectActivityStatus::Stale { idle_days: 30 }),
                guard_process_names: Vec::new(),
                guard_app_label: None,
                notes: None,
            }],
            total_bytes: 512 * 1024 * 1024,
            selected_bytes: 0,
            duration_ms: 5,
        });
        s.selected_dev_item_id = Some("dev.cargo:target".to_string());
    });
    rt.frame(0.0);
    assert!(rt.find("dev-inspector-card").is_some());
    assert!(rt.find("dev-inspector-eco-accent").is_some());
    assert!(rt.find("dev-inspector-clean-btn").is_some());
    assert!(rt.find("dev-inspector-reveal-btn").is_some());
    assert!(rt.find("dev-inspector-copy-btn").is_some());
    assert!(rt.find("dev-inspector-exclude-btn").is_some());

    // 2. Recovery inspector: DeepScan candidate (score + text preview + safe dest), Trash, Vault, Snapshot.
    rt.update(|s, _tx| {
        s.section = GuiSection::Recovery;
        s.widgets.inspector_pane.set_open(true);
    });
    rt.frame(0.0);
    assert!(rt.find("recovery-inspector-empty").is_some());

    rt.update(|s, _tx| {
        s.recovery.candidates.push(RecoveryCandidate {
            id: 77,
            tier: RecoveryTier::FilesystemMetadata,
            kind: "Rust Source".to_string(),
            category: MediaCategory::Document,
            extension: "rs".to_string(),
            original_name: Some("main.rs".to_string()),
            virtual_path: Some("src/main.rs".to_string()),
            offset: 0x4000,
            extents: Vec::new(),
            size_bytes: 2048,
            recoverability: Recoverability::Partial { intact_pct: 84 },
            validation: ValidationLevel::Validated,
            timestamps: Default::default(),
            resident_data: None,
        });
        s.recovery.candidate_index.insert(77, 0);
        s.recovery.preview = Some(PreviewPayload {
            candidate_id: 77,
            kind: PreviewKind::TextSnippet,
            data: Vec::new(),
            text: Some("fn main() { println!(\"hello\"); }".to_string()),
            width: None,
            height: None,
            truncated: false,
            note: None,
        });
        s.recovery.export_dest_dir = Some(PathBuf::from("/mnt/external/recover"));
        s.recovery.dest_check = Some((
            PathBuf::from("/dev/nvme0n1p1"),
            PathBuf::from("/mnt/external/recover"),
            DestinationCheck::Separate,
        ));
        s.selected_recovery_inspector_target = Some(RecoveryInspectorTarget::DeepScanCandidate(77));
    });
    rt.frame(0.0);
    assert!(rt.find("recovery-inspector-candidate").is_some());
    assert!(rt.find("recovery-inspector-score-bar").is_some());
    assert!(rt.find("recovery-inspector-preview-box").is_some());
    assert!(rt.find("recovery-inspector-preview-text").is_some());
    assert!(rt.find("recovery-inspector-export-btn").is_some());

    rt.update(|s, _tx| {
        s.recovery.trash_items.push(TrashItem {
            id: "trash-1".to_string(),
            name: "notes.md".to_string(),
            trash_path: PathBuf::from("/tmp/.Trash/notes.md"),
            metadata_path: None,
            original_path: Some(PathBuf::from("/home/user/notes.md")),
            deleted_at: Some(Utc::now()),
            size_bytes: 512,
            is_dir: false,
            source_trash_dir: PathBuf::from("/tmp/.Trash"),
        });
        s.selected_recovery_inspector_target =
            Some(RecoveryInspectorTarget::TrashItem("trash-1".to_string()));
    });
    rt.frame(0.0);
    assert!(rt.find("recovery-inspector-trash").is_some());

    rt.update(|s, _tx| {
        s.recovery.vault_entries.push(VaultEntryRecord {
            id: "vault-1".to_string(),
            original_path: "/home/user/Cargo.lock".to_string(),
            vault_path: "/home/user/.local/share/broomie/vault/vault-1".to_string(),
            size_bytes: 1024,
            blake3_hex: "0123456789abcdef0123456789abcdef".to_string(),
            created_at: Utc::now(),
            expires_at: Utc::now(),
            watched_root: "/home/user".to_string(),
            used_cow_clone: true,
        });
        s.selected_recovery_inspector_target =
            Some(RecoveryInspectorTarget::VaultEntry("vault-1".to_string()));
    });
    rt.frame(0.0);
    assert!(rt.find("recovery-inspector-vault").is_some());

    rt.update(|s, _tx| {
        s.recovery.snapshots.push(SnapshotInfo {
            id: "snap-1".to_string(),
            provider: SnapshotProvider::Snapper,
            name: "@daily-2026".to_string(),
            created_at: Some(Utc::now()),
            root_path: PathBuf::from("/.snapshots/daily"),
            volume: "/".to_string(),
            description: None,
            is_read_only: true,
        });
        s.selected_recovery_inspector_target =
            Some(RecoveryInspectorTarget::Snapshot("snap-1".to_string()));
    });
    rt.frame(0.0);
    assert!(rt.find("recovery-inspector-snapshot").is_some());
}

#[cfg(feature = "rune-ui")]
#[test]
fn shell_960x620_sidebar_groups_header_search_and_modals_have_zero_overflow() {
    use broomie_core::Language;
    use broomie_gui::{GuiSidebarGroup, new_headless_runtime};

    let backend = MockCoreBackend::new();
    let mut state = GuiState::new(backend.profile(), backend.config());
    state.section = GuiSection::Cleaner;
    let mut rt = new_headless_runtime(state, (960.0, 620.0));

    for lang in [Language::En, Language::Vi] {
        rt.update(move |s, _tx| {
            s.config.lang = lang;
            s.settings_draft.lang = lang;
        });
        rt.frame(0.0);

        // Verify all 5 sidebar groups + 14 sections inside sidebar + footer + header inline search + breadcrumb.
        for group in GuiSidebarGroup::ALL {
            assert!(
                rt.find(group.group_key()).is_some(),
                "missing group {}",
                group.group_key()
            );
        }
        for section in GuiSection::ALL {
            assert!(
                rt.find(section.nav_key()).is_some(),
                "missing section {}",
                section.nav_key()
            );
        }
        assert!(rt.find("sidebar-ui-mode-toggle").is_some());
        assert!(rt.find("section-title").is_some());
        assert!(rt.find("section-breadcrumb").is_some());
        assert!(rt.find("header-search-input").is_some());

        let rep = broomie_gui::preview::audit_runtime_layout(&rt, (960.0, 620.0));
        assert!(
            rep.overflow_elements.is_empty(),
            "Shell 960x620 overflow ({lang:?}): {:?}",
            rep.overflow_elements
        );

        // Verify Shortcuts Cheatsheet modal has zero overflow at 960x620.
        rt.update(|s, _tx| s.shortcuts_modal_open = true);
        rt.frame(0.0);
        assert!(rt.find("shortcuts-cheatsheet-modal").is_some());
        let sc_rep = broomie_gui::preview::audit_runtime_layout(&rt, (960.0, 620.0));
        assert!(
            sc_rep.overflow_elements.is_empty(),
            "Shortcuts modal 960x620 overflow ({lang:?}): {:?}",
            sc_rep.overflow_elements
        );
        rt.update(|s, _tx| s.shortcuts_modal_open = false);

        // Verify 3-Step Onboarding Wizard has zero overflow across all 3 steps.
        rt.update(|s, _tx| {
            s.onboarding_open = true;
            s.onboarding_step = 0;
        });
        for step in 0u8..=2 {
            rt.update(move |s, _tx| s.onboarding_step = step);
            rt.frame(0.0);
            assert!(rt.find("onboarding-modal").is_some());
            let ob_rep = broomie_gui::preview::audit_runtime_layout(&rt, (960.0, 620.0));
            assert!(
                ob_rep.overflow_elements.is_empty(),
                "Onboarding step {step} 960x620 overflow ({lang:?}): {:?}",
                ob_rep.overflow_elements
            );
        }
        rt.update(|s, _tx| s.onboarding_open = false);

        // Verify Command Palette has StudioLight theme entry and zero overflow.
        rt.update(|s, _tx| s.command_palette.open = true);
        rt.frame(0.0);
        assert!(rt.find("palette-row-theme:studio-light").is_some());
        let pal_rep = broomie_gui::preview::audit_runtime_layout(&rt, (960.0, 620.0));
        assert!(
            pal_rep.overflow_elements.is_empty(),
            "Command Palette 960x620 overflow ({lang:?}): {:?}",
            pal_rep.overflow_elements
        );
        rt.update(|s, _tx| s.command_palette.open = false);
    }
}

#[tokio::test]
async fn adapter_apply_gui_update_rejects_busy_daemon_and_force_overrides() {
    use broomie_core::{DEFAULT_UPDATE_REPO, is_daemon_busy_error_message};

    let backend = Arc::new(MockCoreBackend::new().with_simulated_daemon_busy(2, 0));
    let adapter = GuiAdapter::new(backend);
    let mut state = adapter.initial_state();

    let err = adapter
        .apply_gui_update(&mut state, DEFAULT_UPDATE_REPO.to_string())
        .await
        .expect_err("non-forced GUI self-update must reject busy daemon");
    assert!(
        is_daemon_busy_error_message(&err.to_string()),
        "unexpected error message: {err}"
    );

    adapter
        .apply_gui_update_with_force(&mut state, DEFAULT_UPDATE_REPO.to_string(), true)
        .await
        .expect("forced GUI self-update must succeed");
    assert!(state.last_update_apply.is_some());
}

#[cfg(feature = "rune-ui")]
#[test]
fn headless_self_update_with_background_work_surfaces_force_update_en_vi() {
    use broomie_core::{
        BackgroundJobInfo, BackgroundJobState, Language, UpdateCheckResult, UpdateMethod,
    };
    use broomie_gui::state::{GuiAction, RunningTaskInfo, TaskSlot};
    use broomie_gui::{GuiConfirmAction, GuiHost, new_headless_runtime};

    let backend = MockCoreBackend::new();
    let release = UpdateCheckResult {
        current_version: "0.8.0".to_string(),
        latest_version: "0.9.0".to_string(),
        update_available: true,
        release_url: "https://github.com/era-oss/broomie/releases/tag/v0.9.0".to_string(),
        asset_name: Some("broomie-gui-x86_64-unknown-linux-gnu.AppImage".to_string()),
        notes_excerpt: Some("## Release\n\n- Force update test".to_string()),
        checked_at: Some(chrono::Utc::now()),
        ..Default::default()
    };

    for lang in [Language::En, Language::Vi] {
        let mut state = GuiState::from_backend(&backend);
        state.config.lang = lang;
        state.update_method = UpdateMethod::BinarySwap;
        state.section = GuiSection::Update;
        state.update_check = Some(release.clone());
        state.running_tasks.push(RunningTaskInfo {
            slot: TaskSlot::CleanerScan,
            label: "Cleaner Scan".to_string(),
            detail: String::new(),
            total_steps: 1,
            completed_steps: 0,
            started_at_ms: 0,
            progress_fraction: None,
        });
        state.background_jobs.push(BackgroundJobInfo {
            job_id: "job-42".to_string(),
            label: "Smart Care scan".to_string(),
            state: BackgroundJobState::Running,
            started_at: chrono::Utc::now(),
            finished_at: None,
            event_count: 1,
            error: None,
            dedup_key: None,
        });

        let mut rt = new_headless_runtime(state, (1280.0, 900.0));
        rt.frame(0.0);

        // 1. Update view surfaces background warning banner & Force Update buttons.
        assert!(rt.find("update-bg-running-banner").is_some());
        assert!(rt.find("update-apply-btn").is_some());
        assert!(rt.find("update-force-btn").is_some());
        assert!(rt.find("update-bg-force-btn").is_some());

        // 2. Normal Apply opens modal with background warning & confirm-force-update-btn.
        rt.update(|s, tx| GuiHost::dispatch_action(s, tx, GuiAction::ApplyVerifiedUpdate));
        rt.frame(0.0);
        let modal = rt.state.confirm_modal.clone().expect("modal open");
        assert!(matches!(
            modal.action,
            GuiConfirmAction::ApplyUpdate { force: false }
        ));
        assert!(rt.find("confirm-update-bg-warning").is_some());
        assert!(rt.find("confirm-force-update-btn").is_some());

        // Normal execute while blocked keeps modal open and refuses to start applying.
        rt.update(|s, tx| GuiHost::dispatch_action(s, tx, GuiAction::ConfirmModalExecute));
        rt.frame(0.0);
        assert!(rt.state.confirm_modal.is_some());
        assert!(!rt.state.update_applying);

        // Clicking ConfirmForceUpdate cancels non-update running tasks and starts applying.
        rt.update(|s, tx| GuiHost::dispatch_action(s, tx, GuiAction::ConfirmForceUpdate));
        rt.frame(0.0);
        assert!(rt.state.confirm_modal.is_none());
        assert!(rt.state.update_applying);
        assert!(
            rt.state
                .running_tasks
                .iter()
                .all(|t| t.slot == TaskSlot::Update)
        );

        // 3. Direct ForceApplyUpdate opens danger Force Update confirmation.
        rt.update(|s, _tx| {
            s.update_applying = false;
            s.update_progress = None;
        });
        rt.update(|s, tx| GuiHost::dispatch_action(s, tx, GuiAction::ForceApplyUpdate));
        rt.frame(0.0);
        let force_modal = rt.state.confirm_modal.clone().expect("force modal open");
        assert!(matches!(
            force_modal.action,
            GuiConfirmAction::ApplyUpdate { force: true }
        ));
        assert!(force_modal.is_danger);

        // 4. Runtime DaemonBusy error redirects cleanly to Force Update confirm modal.
        rt.update(|s, _tx| {
            s.confirm_modal = None;
            s.apply_event(CoreEvent::Error(
                broomie_core::BroomieError::DaemonBusy {
                    active_jobs: 2,
                    active_mutating_tasks: 0,
                }
                .to_string(),
            ));
        });
        rt.frame(0.0);
        assert!(matches!(
            rt.state.confirm_modal.as_ref().map(|m| &m.action),
            Some(GuiConfirmAction::ApplyUpdate { force: true })
        ));
    }
}

#[cfg(feature = "rune-ui")]
#[tokio::test]
async fn headless_empty_trash_recovery_cleaner_cta_and_screenshot_audit() {
    use broomie_core::cleaners::{CleanItem, CleanMethod, CleanerCategory, RiskLevel};
    use broomie_core::recovery::{EmptyTrashSummary, TrashItem};
    use broomie_core::{
        CleanItemOutcome, CleanSummary, DeletionMode, Language, ScanProfile, ScanSummary, ThemeKind,
    };
    use broomie_gui::preview::{audit_runtime_layout, render_runtime_png_cpu};
    use broomie_gui::state::RecoverySubTab;
    use broomie_gui::{GuiAction, GuiConfirmAction, GuiHost, new_headless_runtime};
    use std::path::Path;

    fn is_el_disabled(rt: &rune::Runtime<GuiState>, key: &str) -> bool {
        !rt.elements()
            .into_iter()
            .find(|el| el.key.as_deref() == Some(key))
            .expect("element present")
            .focusable
    }

    let screenshot_dir = std::env::var_os("BROOMIE_EMPTY_TRASH_SCREENSHOT_DIR")
        .filter(|v| !v.is_empty())
        .map(std::path::PathBuf::from);
    if let Some(dir) = &screenshot_dir {
        std::fs::create_dir_all(dir).expect("create screenshot dir");
    }

    let trash_items = vec![
        TrashItem {
            id: "t-1".to_string(),
            name: "build-artifacts.tar.zst".to_string(),
            trash_path: PathBuf::from("/tmp/mock-trash/files/build-artifacts.tar.zst"),
            metadata_path: None,
            original_path: Some(PathBuf::from("/Users/dev/project/build-artifacts.tar.zst")),
            deleted_at: None,
            size_bytes: 84_000_000,
            is_dir: false,
            source_trash_dir: PathBuf::from("/tmp/mock-trash"),
        },
        TrashItem {
            id: "t-2".to_string(),
            name: "old-dmg-installer.dmg".to_string(),
            trash_path: PathBuf::from("/tmp/mock-trash/files/old-dmg-installer.dmg"),
            metadata_path: None,
            original_path: Some(PathBuf::from("/Users/dev/Downloads/old-dmg-installer.dmg")),
            deleted_at: None,
            size_bytes: 156_000_000,
            is_dir: false,
            source_trash_dir: PathBuf::from("/tmp/mock-trash"),
        },
    ];

    // 1. Recovery -> TrashUndo: disabled when empty or read-only; Danger confirm modal & live cleanup when populated.
    let ro_backend: Arc<dyn CoreBackend> = Arc::new(MockCoreBackend::new().with_read_only(true));
    let mut ro_state = GuiState::from_backend(ro_backend.as_ref());
    ro_state.section = GuiSection::Recovery;
    ro_state.recovery.sub_tab = RecoverySubTab::TrashUndo;
    ro_state.recovery.loaded_once = true;
    ro_state.recovery.trash_items = trash_items.clone();
    let mut ro_rt = new_headless_runtime(ro_state, (1280.0, 820.0));
    ro_rt.frame(0.0);
    assert!(is_el_disabled(&ro_rt, "recovery-trash-empty-btn"));

    let empty_backend: Arc<dyn CoreBackend> = Arc::new(MockCoreBackend::new());
    let mut empty_state = GuiState::from_backend(empty_backend.as_ref());
    empty_state.section = GuiSection::Recovery;
    empty_state.recovery.sub_tab = RecoverySubTab::TrashUndo;
    empty_state.recovery.loaded_once = true;
    empty_state.recovery.trash_items.clear();
    let mut empty_rt = new_headless_runtime(empty_state, (1280.0, 820.0));
    empty_rt.frame(0.0);
    assert!(is_el_disabled(&empty_rt, "recovery-trash-empty-btn"));

    let backend: Arc<dyn CoreBackend> = Arc::new(MockCoreBackend::new());
    let mut state = GuiState::from_backend(backend.as_ref());
    state.config.theme = ThemeKind::Adaptive;
    state.config.lang = Language::En;
    state.section = GuiSection::Recovery;
    state.recovery.sub_tab = RecoverySubTab::TrashUndo;
    state.recovery.loaded_once = true;
    state.recovery.trash_items = trash_items;

    let mut rt = new_headless_runtime(state, (1280.0, 820.0));
    rt.frame(0.0);
    rt.frame(0.05);
    assert!(!is_el_disabled(&rt, "recovery-trash-empty-btn"));
    let recovery_audit = audit_runtime_layout(&rt, (1280.0, 820.0));
    assert_eq!(recovery_audit.toolbar_count, 1);
    assert!(
        recovery_audit.overflow_elements.is_empty(),
        "Recovery TrashUndo overflow: {:#?}",
        recovery_audit.overflow_elements
    );
    if let Some(dir) = &screenshot_dir {
        let p = Path::new(dir).join("recovery_trash_undo_empty_btn.png");
        render_runtime_png_cpu(&mut rt, &p).expect("render recovery PNG");
    }

    // Click Empty Trash -> opens Danger Confirm Modal with disabled Execute until checkbox checked.
    let (ex, ey) = rt
        .find("recovery-trash-empty-btn")
        .expect("recovery-trash-empty-btn");
    rt.pointer_down(ex, ey);
    rt.pointer_up(ex, ey);
    rt.frame(0.0);
    rt.settle_all();
    rt.frame(0.0);
    let modal = rt
        .state
        .confirm_modal
        .as_ref()
        .expect("empty trash modal open");
    assert!(matches!(modal.action, GuiConfirmAction::EmptyTrash));
    assert!(modal.is_danger);
    assert!(modal.requires_checkbox);
    assert!(is_el_disabled(&rt, "confirm-execute-btn"));

    let modal_audit = audit_runtime_layout(&rt, (1280.0, 820.0));
    assert!(
        modal_audit.overflow_elements.is_empty(),
        "EmptyTrash modal overflow: {:#?}",
        modal_audit.overflow_elements
    );
    if let Some(dir) = &screenshot_dir {
        let p = Path::new(dir).join("empty_trash_danger_modal.png");
        render_runtime_png_cpu(&mut rt, &p).expect("render empty trash modal PNG");
    }

    // Toggle danger checkbox -> enables confirm-execute-btn; simulate TrashEmptied event.
    let (ax, ay) = rt.find("confirm-danger-ack").expect("confirm-danger-ack");
    rt.pointer_down(ax, ay);
    rt.pointer_up(ax, ay);
    rt.frame(0.0);
    assert!(!is_el_disabled(&rt, "confirm-execute-btn"));

    rt.update(|s, tx| {
        GuiHost::dispatch_action(s, tx, GuiAction::ConfirmModalExecute);
        s.apply_event(CoreEvent::TrashEmptied(EmptyTrashSummary {
            dry_run: false,
            items_removed: 2,
            bytes_freed: 240_000_000,
            failed_count: 0,
            errors: Vec::new(),
            permission_notices: Vec::new(),
            trash_roots: vec![PathBuf::from("/tmp/mock-trash")],
        }));
    });
    rt.frame(0.0);
    assert!(rt.state.confirm_modal.is_none());
    assert!(rt.find("recovery-trash-last-empty-pill").is_some());
    assert!(is_el_disabled(&rt, "recovery-trash-empty-btn"));

    // 2. Cleaner after Trash-mode clean: surfaces pending Trash notice + CTA & zero overflow on 960x620 VI StudioLight.
    let mut cleaner_state = GuiState::from_backend(backend.as_ref());
    cleaner_state.config.theme = ThemeKind::StudioLight;
    cleaner_state.config.lang = Language::Vi;
    cleaner_state.section = GuiSection::Cleaner;
    cleaner_state.apply_event(CoreEvent::ScanCompleted(ScanSummary {
        profile: ScanProfile::Quick,
        items: vec![CleanItem {
            id: "sys.cache:1".to_string(),
            cleaner_id: "system.cache".to_string(),
            label: "Shader Cache".to_string(),
            path: PathBuf::from("/tmp/shader-cache"),
            allowed_root: None,
            size_bytes: 120_000_000,
            file_count: 42,
            category: CleanerCategory::System,
            risk: RiskLevel::Safe,
            method: CleanMethod::FileDelete,
            selected_by_default: true,
            requires_elevation: None,
            active_pids: Vec::new(),
            activity: None,
            guard_process_names: Vec::new(),
            guard_app_label: None,
            notes: None,
        }],
        total_bytes: 120_000_000,
        selected_bytes: 120_000_000,
        duration_ms: 4,
    }));
    cleaner_state.apply_event(CoreEvent::CleanCompleted(CleanSummary {
        session_id: "clean-vi-1".to_string(),
        mode: DeletionMode::Trash,
        freed_bytes: 120_000_000,
        succeeded_count: 1,
        failed_count: 0,
        skipped_count: 0,
        outcomes: vec![CleanItemOutcome {
            item_id: "sys.cache:1".to_string(),
            path: PathBuf::from("/tmp/shader-cache"),
            size_bytes: 120_000_000,
            outcome: "Trashed".to_string(),
            error: None,
        }],
    }));
    let mut cleaner_rt = new_headless_runtime(cleaner_state, (960.0, 620.0));
    cleaner_rt.frame(0.0);
    cleaner_rt.frame(0.05);
    assert!(cleaner_rt.find("cleaner-trash-pending-banner").is_some());
    assert!(cleaner_rt.find("cleaner-trash-pending-empty-btn").is_some());
    assert!(cleaner_rt.find("cleaner-tools-trigger").is_some());
    let (tx, ty) = cleaner_rt
        .find("cleaner-tools-trigger")
        .expect("cleaner-tools-trigger");
    cleaner_rt.pointer_down(tx, ty);
    cleaner_rt.pointer_up(tx, ty);
    cleaner_rt.frame(0.0);
    assert!(cleaner_rt.find("cleaner-empty-trash-btn").is_some());
    // Close overflow menu before interacting with post-clean banner
    cleaner_rt.pointer_down(tx, ty);
    cleaner_rt.pointer_up(tx, ty);
    cleaner_rt.frame(0.0);
    assert!(
        cleaner_rt
            .find("cleaner-post-clean-impact-empty-trash-btn")
            .is_some()
    );
    let cleaner_audit = audit_runtime_layout(&cleaner_rt, (960.0, 620.0));
    assert_eq!(cleaner_audit.toolbar_count, 1);
    assert!(
        cleaner_audit.overflow_elements.is_empty(),
        "Cleaner 960x620 VI post-clean overflow: {:#?}",
        cleaner_audit.overflow_elements
    );
    if let Some(dir) = &screenshot_dir {
        let p = Path::new(dir).join("cleaner_post_clean_trash_pending_vi.png");
        render_runtime_png_cpu(&mut cleaner_rt, &p).expect("render cleaner VI PNG");
    }

    // Clicking Cleaner pending Empty Trash CTA opens EmptyTrash danger confirmation modal.
    let (bx, by) = cleaner_rt
        .find("cleaner-trash-pending-empty-btn")
        .expect("cleaner-trash-pending-empty-btn");
    cleaner_rt.pointer_down(bx, by);
    cleaner_rt.pointer_up(bx, by);
    cleaner_rt.frame(0.0);
    assert!(matches!(
        cleaner_rt.state.confirm_modal.as_ref().map(|m| &m.action),
        Some(GuiConfirmAction::EmptyTrash)
    ));

    // 3. DevCaches default Permanent mode + calm confirm modal screenshot at 1280x820 Dark EN.
    if let Some(dir) = &screenshot_dir {
        let mut dev_state = GuiState::from_backend(backend.as_ref());
        dev_state.config.theme = ThemeKind::Adaptive;
        dev_state.config.lang = Language::En;
        dev_state.section = GuiSection::DevCaches;
        dev_state.apply_event(CoreEvent::ScanCompleted(ScanSummary {
            profile: ScanProfile::Dev,
            items: vec![CleanItem {
                id: "dev.rust:cargo-cache".to_string(),
                cleaner_id: "dev.rust".to_string(),
                label: "Cargo Registry Cache".to_string(),
                path: PathBuf::from("/Users/dev/.cargo/registry/cache"),
                allowed_root: None,
                size_bytes: 950_000_000,
                file_count: 340,
                category: CleanerCategory::DevGlobal,
                risk: RiskLevel::Safe,
                method: CleanMethod::FileDelete,
                selected_by_default: true,
                requires_elevation: None,
                active_pids: Vec::new(),
                activity: None,
                guard_process_names: Vec::new(),
                guard_app_label: None,
                notes: None,
            }],
            total_bytes: 950_000_000,
            selected_bytes: 950_000_000,
            duration_ms: 4,
        }));
        let mut dev_rt = new_headless_runtime(dev_state, (1280.0, 820.0));
        dev_rt.frame(0.0);
        let (dx, dy) = dev_rt.find("dev-clean-btn").expect("dev-clean-btn");
        dev_rt.pointer_down(dx, dy);
        dev_rt.pointer_up(dx, dy);
        dev_rt.frame(0.0);
        dev_rt.settle_all();
        dev_rt.frame(0.0);
        let dev_audit = audit_runtime_layout(&dev_rt, (1280.0, 820.0));
        assert!(
            dev_audit.overflow_elements.is_empty(),
            "DevCaches calm permanent modal overflow: {:#?}",
            dev_audit.overflow_elements
        );
        let p = Path::new(dir).join("dev_caches_permanent_default_modal.png");
        render_runtime_png_cpu(&mut dev_rt, &p).expect("render dev caches permanent modal PNG");
    }
}

#[test]
fn state_dev_cache_sweep_schedule_and_ensured_profiles() {
    use broomie_core::{
        CleanItemOutcome, CleanSummary, DeletionMode, Language, monitor::TimerStatus,
    };
    use broomie_gui::state::build_run_hygiene_confirm_modal;

    let backend = MockCoreBackend::new();
    let mut state = GuiState::from_backend(&backend);
    state
        .config
        .hygiene_profiles
        .retain(|p| p.name != "dev-cache-sweep");
    state
        .settings_draft
        .hygiene_profiles
        .retain(|p| p.name != "dev-cache-sweep");
    let ensured = state.ensured_hygiene_profiles();
    assert_eq!(ensured.len(), 4);
    assert!(
        ensured
            .iter()
            .any(|p| p.is_dev_cache_sweep() && p.uses_permanent_delete())
    );

    let confirm_en =
        build_run_hygiene_confirm_modal(Language::En, "dev-cache-sweep".to_string(), true);
    assert_eq!(confirm_en.mode, Some(DeletionMode::Permanent));
    assert!(!confirm_en.is_danger);
    assert!(!confirm_en.requires_checkbox);
    assert!(confirm_en.message.contains("permanently deleted"));

    let confirm_vi =
        build_run_hygiene_confirm_modal(Language::Vi, "dev-cache-sweep".to_string(), true);
    assert_eq!(confirm_vi.mode, Some(DeletionMode::Permanent));
    assert!(confirm_vi.message.contains("xóa vĩnh viễn"));

    state.apply_event(CoreEvent::HygieneProfileCompleted {
        profile_name: "dev-cache-sweep".to_string(),
        summary: CleanSummary {
            session_id: "hyg-dev-sweep-1".to_string(),
            mode: DeletionMode::Permanent,
            succeeded_count: 1,
            skipped_count: 0,
            failed_count: 0,
            freed_bytes: 4096,
            outcomes: vec![CleanItemOutcome {
                item_id: "dev.rust:target".to_string(),
                path: PathBuf::from("/tmp/target"),
                outcome: "Deleted".to_string(),
                size_bytes: 4096,
                error: None,
            }],
        },
    });
    assert!(state.hygiene_last_runs.contains_key("dev-cache-sweep"));

    state.apply_event(CoreEvent::HygieneTimerUpdated {
        profile_name: "dev-cache-sweep".to_string(),
        status: TimerStatus {
            installed: true,
            backend: "systemd-user".to_string(),
            unit_path: Some(PathBuf::from("/tmp/broomie-hygiene-dev-cache-sweep.timer")),
            interval_minutes: Some(72 * 60),
            detail: "active".to_string(),
            active: Some(true),
            last_run_at: Some("2026-12-05T10:00:00Z".to_string()),
            next_run_at: Some("2026-12-08T10:00:00Z".to_string()),
            ..Default::default()
        },
    });
    assert_eq!(
        state
            .hygiene_last_runs
            .get("dev-cache-sweep")
            .map(String::as_str),
        Some("2026-12-05T10:00:00Z")
    );
}

#[cfg(feature = "rune-ui")]
#[tokio::test]
async fn headless_dev_cache_sweep_schedule_cadence_permanent_confirm_and_screenshots() {
    use broomie_core::cleaners::{CleanItem, CleanMethod, CleanerCategory, RiskLevel};
    use broomie_core::monitor::TimerStatus;
    use broomie_core::{DeletionMode, Language, ScanProfile, ScanSummary, ThemeKind};
    use broomie_gui::preview::{audit_runtime_layout, render_runtime_png_cpu};
    use broomie_gui::state::CommandPaletteAction;
    use broomie_gui::{GuiAction, GuiConfirmAction, GuiHost, new_headless_runtime};
    use std::path::Path;

    let screenshot_dir = std::env::var_os("BROOMIE_DEV_SWEEP_SCREENSHOT_DIR")
        .filter(|v| !v.is_empty())
        .map(std::path::PathBuf::from);
    if let Some(dir) = &screenshot_dir {
        std::fs::create_dir_all(dir).expect("create dev sweep screenshot dir");
    }

    let backend = MockCoreBackend::new();
    let mut state = GuiState::from_backend(&backend);
    state.config.theme = ThemeKind::Adaptive;
    state.config.lang = Language::En;
    state.section = GuiSection::DevCaches;
    state.apply_event(CoreEvent::ScanCompleted(ScanSummary {
        profile: ScanProfile::Dev,
        items: vec![CleanItem {
            id: "dev.rust:cargo-cache".to_string(),
            cleaner_id: "dev.rust".to_string(),
            label: "Cargo Registry Cache".to_string(),
            path: PathBuf::from("/Users/dev/.cargo/registry/cache"),
            allowed_root: None,
            size_bytes: 1_250_000_000,
            file_count: 420,
            category: CleanerCategory::DevGlobal,
            risk: RiskLevel::Safe,
            method: CleanMethod::FileDelete,
            selected_by_default: true,
            requires_elevation: None,
            active_pids: Vec::new(),
            activity: None,
            guard_process_names: Vec::new(),
            guard_app_label: None,
            notes: None,
        }],
        total_bytes: 1_250_000_000,
        selected_bytes: 1_250_000_000,
        duration_ms: 4,
    }));
    state.apply_event(CoreEvent::HygieneTimerUpdated {
        profile_name: "dev-cache-sweep".to_string(),
        status: TimerStatus {
            installed: true,
            backend: "systemd-user".to_string(),
            unit_path: Some(PathBuf::from("/tmp/broomie-hygiene-dev-cache-sweep.timer")),
            interval_minutes: Some(72 * 60),
            detail: "active".to_string(),
            active: Some(true),
            last_run_at: Some("2026-12-05T10:00:00Z".to_string()),
            next_run_at: Some("2026-12-08T10:00:00Z".to_string()),
            ..Default::default()
        },
    });
    // Trigger Dev Caches -> Manage Schedule banner CTA
    state.refresh_dev_sweep_steps();
    let mut rt = new_headless_runtime(state, (1280.0, 820.0));
    rt.frame(0.0);
    assert!(rt.find("dev-cache-schedule-banner").is_some());
    assert!(rt.find("dev-manage-schedule-btn").is_some());
    let dev_banner_audit = audit_runtime_layout(&rt, (1280.0, 820.0));
    assert!(
        dev_banner_audit.overflow_elements.is_empty(),
        "DevCaches schedule banner overflow: {:#?}",
        dev_banner_audit.overflow_elements
    );
    if let Some(dir) = &screenshot_dir {
        let p = Path::new(dir).join("dev_caches_schedule_banner_1280x820.png");
        render_runtime_png_cpu(&mut rt, &p).expect("render dev caches schedule banner PNG");
    }

    let (mx, my) = rt
        .find("dev-manage-schedule-btn")
        .expect("dev-manage-schedule-btn");
    rt.pointer_down(mx, my);
    rt.pointer_up(mx, my);
    rt.frame(0.0);
    rt.settle_all();
    rt.frame(0.0);

    assert_eq!(rt.state.section, GuiSection::Schedules);
    assert!(rt.find("view-schedules").is_some());
    assert!(rt.find("schedules-detail-card").is_some());
    assert!(rt.find("schedules-profile-item-daily-safe").is_some());
    assert!(rt.find("schedules-tech-toggle").is_some());
    assert!(rt.find("schedules-detail-switch").is_some());
    assert!(rt.find("schedules-cadence-24").is_some());
    assert!(rt.find("schedules-cadence-72").is_some());
    assert!(rt.find("schedules-cadence-168").is_some());
    assert!(rt.find("schedules-stale-3").is_some());
    assert!(rt.find("schedules-stale-7").is_some());
    assert!(rt.find("schedules-stale-14").is_some());
    assert!(rt.find("schedules-mode-fixed").is_some());
    assert!(rt.find("schedules-mode-interval").is_some());
    assert!(rt.find("hygiene-cat-dev-cache-sweep-system").is_some());
    assert!(rt.find("hygiene-cat-dev-cache-sweep-dev_global").is_some());
    assert!(rt.find("hygiene-cat-dev-cache-sweep-dev_project").is_some());
    assert!(rt.find("hygiene-cat-dev-cache-sweep-ai_agent").is_some());

    let dark_audit = audit_runtime_layout(&rt, (1280.0, 820.0));
    assert!(
        dark_audit.overflow_elements.is_empty(),
        "Dev Cache Sweep Dark EN 1280x820 overflow: {:#?}",
        dark_audit.overflow_elements
    );
    if let Some(dir) = &screenshot_dir {
        let p = Path::new(dir).join("dev_cache_sweep_dark_en_1280x820.png");
        render_runtime_png_cpu(&mut rt, &p).expect("render dark EN dev cache sweep PNG");
    }

    // Switch cadence -> Weekly (168h) & Stale Age -> 14d & Disable Schedule
    let (cx, cy) = rt.find("schedules-cadence-168").expect("cadence-168 btn");
    rt.pointer_down(cx, cy);
    rt.pointer_up(cx, cy);
    rt.frame(0.0);
    assert_eq!(
        rt.state
            .config
            .hygiene_profiles
            .iter()
            .find(|p| p.name == "dev-cache-sweep")
            .expect("profile")
            .interval_hours,
        168
    );

    let (sx, sy) = rt.find("schedules-stale-14").expect("stale-14 btn");
    rt.pointer_down(sx, sy);
    rt.pointer_up(sx, sy);
    rt.frame(0.0);
    assert_eq!(
        rt.state
            .config
            .hygiene_profiles
            .iter()
            .find(|p| p.name == "dev-cache-sweep")
            .expect("profile")
            .stale_days,
        Some(14)
    );

    // Run Now opens calm Permanent Delete confirm modal without checkbox friction
    let (rx, ry) = rt
        .find("schedules-run-now-btn")
        .expect("schedules-run-now-btn");
    rt.pointer_down(rx, ry);
    rt.pointer_up(rx, ry);
    rt.frame(0.0);
    let modal = rt
        .state
        .confirm_modal
        .as_ref()
        .expect("run confirm modal open");
    assert_eq!(modal.mode, Some(DeletionMode::Permanent));
    assert!(!modal.is_danger);
    assert!(!modal.requires_checkbox);
    assert!(matches!(
        modal.action,
        GuiConfirmAction::RunHygieneProfile {
            ref profile_name,
            dry_run: false,
        } if profile_name == "dev-cache-sweep"
    ));
    assert!(rt.find("confirm-dev-permanent-hint").is_some());
    rt.update(|s, _| s.confirm_modal = None);
    rt.frame(0.0);

    // Command palette DryRunDevCacheSweep works cleanly
    rt.update(|s, tx| {
        GuiHost::dispatch_action(
            s,
            tx,
            GuiAction::ExecutePaletteAction(CommandPaletteAction::DryRunDevCacheSweep),
        );
    });
    assert!(rt.state.status_message.contains("Dry-running"));

    // Verify compact 960x620 StudioLight Vietnamese layout has zero overflow
    let mut vi_state = GuiState::from_backend(&backend);
    vi_state.config.theme = ThemeKind::StudioLight;
    vi_state.config.lang = Language::Vi;
    vi_state.settings_draft.theme = ThemeKind::StudioLight;
    vi_state.settings_draft.lang = Language::Vi;
    vi_state.section = GuiSection::Schedules;
    vi_state.refresh_dev_sweep_steps();
    let mut vi_rt = new_headless_runtime(vi_state, (960.0, 620.0));
    vi_rt.frame(0.0);
    vi_rt.settle_all();
    vi_rt.frame(0.0);
    let vi_audit = audit_runtime_layout(&vi_rt, (960.0, 620.0));
    assert!(
        vi_audit.overflow_elements.is_empty(),
        "Dev Cache Sweep StudioLight VI 960x620 overflow: {:#?}",
        vi_audit.overflow_elements
    );
    if let Some(dir) = &screenshot_dir {
        let p = Path::new(dir).join("dev_cache_sweep_light_vi_960x620.png");
        render_runtime_png_cpu(&mut vi_rt, &p).expect("render studio light VI dev cache sweep PNG");
    }
}

#[cfg(feature = "rune-ui")]
#[tokio::test]
async fn gui_btrfs_volume_breakdown_and_optimize_inspector_cross_platform() {
    use broomie_core::analyzer::VolumeSpaceBreakdown;
    use broomie_core::analyzer::btrfs::{
        BtrfsMetadataAllocation, BtrfsMountEntry, BtrfsVolumeAudit, SnapperConfigSummary,
    };
    use broomie_core::platform::{
        ElevationPlan, LinuxDistro, OsKind, PlatformProfile, PrivilegeLevel,
    };
    use broomie_core::{
        Language, OptimizationAction, OptimizationCategory, OptimizationRecommendation,
        OptimizationReport, OptimizationRisk, OptimizationSeverity, OptimizationSummary,
    };
    use broomie_gui::preview::audit_runtime_layout;
    use broomie_gui::state::OptimizeSubView;
    use broomie_gui::{GuiAction, GuiHost, new_headless_runtime};

    let backend = MockCoreBackend::new();
    let mut state = GuiState::from_backend(&backend);
    let base_profile = state.profile.clone();
    let gib = 1024_u64 * 1024 * 1024;
    state.volume_space_breakdown = Some(VolumeSpaceBreakdown {
        mount_point: PathBuf::from("/"),
        filesystem: "btrfs".to_string(),
        total_bytes: 500 * gib,
        used_bytes: 200 * gib,
        available_bytes: 300 * gib,
        scanned_bytes: 150 * gib,
        purgeable_bytes: 0,
        apfs_local_snapshots_bytes: 0,
        apfs_snapshots: Vec::new(),
        container_other_volumes_bytes: 0,
        unreadable_or_hidden_bytes: 0,
        cloud_placeholder_apparent_bytes: 0,
        btrfs_audit: Some(BtrfsVolumeAudit {
            mounts: vec![BtrfsMountEntry {
                device: "/dev/mapper/root".to_string(),
                mount_point: PathBuf::from("/"),
                subvol: Some("/@".to_string()),
                options: "rw,compress=zstd:3".to_string(),
            }],
            metadata: Some(BtrfsMetadataAllocation {
                uuid: "11111111-2222-3333-4444-555555555555".to_string(),
                mount_point: PathBuf::from("/"),
                profile_label: "DUP".to_string(),
                is_dup: true,
                dup_multiplier: 2,
                bytes_used: 18 * gib,
                total_bytes: 28 * gib,
                disk_used: 36 * gib,
                disk_total: 56 * gib,
                sparse_bytes: 10 * gib,
                physical_sparse_bytes: 20 * gib,
                data_bytes_used: None,
                data_total_bytes: None,
                exclusive_operation: Some("none".to_string()),
            }),
            snapper_configs: vec![SnapperConfigSummary {
                name: "root".to_string(),
                subvolume: PathBuf::from("/"),
                fstype: "btrfs".to_string(),
                number_limit: Some("5".to_string()),
                timeline_create: true,
            }],
            snapper_snapshots: Vec::new(),
            btrfs_subvolumes: Vec::new(),
            accessible_snapshot_count: None,
            root_required_for_snapshots: true,
            cli_hints: vec!["sudo snapper -c root list".to_string()],
            qgroups: Vec::new(),
        }),
        reconciliation: None,
        notes: Vec::new(),
        ..Default::default()
    });
    state.section = GuiSection::Disk;

    let mut disk_rt = new_headless_runtime(state, (1280.0, 800.0));
    disk_rt.frame(0.0);
    disk_rt.settle_all();
    disk_rt.frame(0.0);
    let disk_audit = audit_runtime_layout(&disk_rt, (1280.0, 800.0));
    assert!(
        disk_audit.overflow_elements.is_empty(),
        "GUI Disk Btrfs audit overflow: {:#?}",
        disk_audit.overflow_elements
    );

    let linux_prof = PlatformProfile {
        os: OsKind::Linux(LinuxDistro::Arch),
        privilege: PrivilegeLevel::User,
        ..base_profile
    };
    let btrfs_rec = OptimizationRecommendation {
        id: "opt.storage.btrfs_metadata_balance".to_string(),
        title: "Light Btrfs Metadata Balance (-musage=50 /)".to_string(),
        category: OptimizationCategory::Filesystem,
        severity: OptimizationSeverity::Warning,
        risk: OptimizationRisk::Caution,
        summary: OptimizationSummary {
            root_cause: "Sparse Btrfs metadata chunks".to_string(),
            evidence: vec!["18.0 GiB used / 28.0 GiB allocated".to_string()],
            why_it_matters: "Prevent false ENOSPC".to_string(),
            expected_outcome: "Runs btrfs balance start -musage=50 /".to_string(),
            rollback_note: None,
        },
        action: OptimizationAction::Command {
            program: "btrfs".to_string(),
            args: vec![
                "balance".to_string(),
                "start".to_string(),
                "-musage=50".to_string(),
                "/".to_string(),
            ],
            requires_elevation: ElevationPlan::for_command(
                &linux_prof,
                "btrfs",
                &["balance", "start", "-musage=50", "/"],
                "Run safe light Btrfs metadata balance",
            ),
        },
        reversible: false,
    };
    let pac_rec = OptimizationRecommendation {
        id: "opt.system.paccache_keep1".to_string(),
        title: "Prune Installed Pacman Cache Keeping Latest 1".to_string(),
        category: OptimizationCategory::System,
        severity: OptimizationSeverity::Info,
        risk: OptimizationRisk::Safe,
        summary: OptimizationSummary {
            root_cause: "Old package archives cached".to_string(),
            evidence: vec!["124 candidates (2.15 GiB)".to_string()],
            why_it_matters: "Save disk space safely".to_string(),
            expected_outcome: "Runs paccache -rk1".to_string(),
            rollback_note: None,
        },
        action: OptimizationAction::Command {
            program: "paccache".to_string(),
            args: vec!["-rk1".to_string()],
            requires_elevation: ElevationPlan::for_command(
                &linux_prof,
                "paccache",
                &["-rk1"],
                "Prune pacman cache",
            ),
        },
        reversible: false,
    };

    let mut opt_state = GuiState::from_backend(&backend);
    opt_state.section = GuiSection::Optimize;
    opt_state.optimize_subview = OptimizeSubView::Rules;
    opt_state.optimizations = Some(OptimizationReport {
        recommendations: vec![btrfs_rec, pac_rec],
        scanned_rules: 2,
        duration_ms: 1,
    });
    opt_state.selected_opt_id = Some("opt.storage.btrfs_metadata_balance".to_string());

    let mut opt_rt = new_headless_runtime(opt_state, (1280.0, 800.0));
    opt_rt.frame(0.0);
    opt_rt.settle_all();
    opt_rt.frame(0.0);
    assert!(opt_rt.find("opt-command-box").is_some());
    assert!(opt_rt.find("opt-btrfs-balance-explain").is_some());
    let opt_audit = audit_runtime_layout(&opt_rt, (1280.0, 800.0));
    assert!(
        opt_audit.overflow_elements.is_empty(),
        "GUI Optimize Btrfs inspector overflow: {:#?}",
        opt_audit.overflow_elements
    );

    // Selecting paccache shows its safe downgrade explanation banner, and RequestApplyOptimization
    // always opens a confirmation modal before elevating.
    opt_rt.update(|s, tx| {
        GuiHost::dispatch_action(
            s,
            tx,
            GuiAction::SelectOptimization("opt.system.paccache_keep1".to_string()),
        );
    });
    opt_rt.frame(0.0);
    assert!(opt_rt.find("opt-paccache-explain").is_some());

    opt_rt.update(|s, tx| {
        s.config.lang = Language::Vi;
        s.settings_draft.lang = Language::Vi;
        GuiHost::dispatch_action(
            s,
            tx,
            GuiAction::SelectOptimization("opt.storage.btrfs_metadata_balance".to_string()),
        );
        GuiHost::dispatch_action(
            s,
            tx,
            GuiAction::RequestApplyOptimization("opt.storage.btrfs_metadata_balance".to_string()),
        );
    });
    opt_rt.frame(0.0);
    opt_rt.settle_all();
    opt_rt.frame(0.0);
    assert!(
        opt_rt
            .state
            .pending_opt_confirm
            .as_ref()
            .is_some_and(|p| p.id == "opt.storage.btrfs_metadata_balance")
    );
    let vi_opt_audit = audit_runtime_layout(&opt_rt, (1280.0, 800.0));
    assert!(
        vi_opt_audit.overflow_elements.is_empty(),
        "GUI Optimize VI pending confirm overflow: {:#?}",
        vi_opt_audit.overflow_elements
    );
}

#[test]
fn gui_state_btrfs_audit_and_optimize_metadata_cross_platform() {
    use broomie_core::analyzer::VolumeSpaceBreakdown;
    use broomie_core::analyzer::btrfs::{BtrfsMetadataAllocation, BtrfsVolumeAudit};

    let backend = MockCoreBackend::new();
    let mut state = GuiState::from_backend(&backend);
    let gib = 1024_u64 * 1024 * 1024;
    state.apply_event(CoreEvent::VolumeSpaceBreakdownReady(Box::new(
        VolumeSpaceBreakdown {
            mount_point: PathBuf::from("/"),
            filesystem: "btrfs".to_string(),
            total_bytes: 500 * gib,
            used_bytes: 200 * gib,
            available_bytes: 300 * gib,
            scanned_bytes: 150 * gib,
            purgeable_bytes: 0,
            apfs_local_snapshots_bytes: 0,
            apfs_snapshots: Vec::new(),
            container_other_volumes_bytes: 0,
            unreadable_or_hidden_bytes: 0,
            cloud_placeholder_apparent_bytes: 0,
            btrfs_audit: Some(BtrfsVolumeAudit {
                mounts: Vec::new(),
                metadata: Some(BtrfsMetadataAllocation {
                    uuid: "11111111-2222-3333-4444-555555555555".to_string(),
                    mount_point: PathBuf::from("/"),
                    profile_label: "DUP".to_string(),
                    is_dup: true,
                    dup_multiplier: 2,
                    bytes_used: 18 * gib,
                    total_bytes: 28 * gib,
                    disk_used: 36 * gib,
                    disk_total: 56 * gib,
                    sparse_bytes: 10 * gib,
                    physical_sparse_bytes: 20 * gib,
                    data_bytes_used: None,
                    data_total_bytes: None,
                    exclusive_operation: Some("none".to_string()),
                }),
                snapper_configs: Vec::new(),
                snapper_snapshots: Vec::new(),
                btrfs_subvolumes: Vec::new(),
                accessible_snapshot_count: None,
                root_required_for_snapshots: true,
                cli_hints: vec!["sudo btrfs subvolume list /".to_string()],
                qgroups: Vec::new(),
            }),
            reconciliation: None,
            notes: Vec::new(),
            ..Default::default()
        },
    )));
    let vb = state
        .volume_space_breakdown
        .as_ref()
        .expect("btrfs volume breakdown stored");
    assert!(
        vb.btrfs_audit
            .as_ref()
            .unwrap()
            .metadata
            .as_ref()
            .unwrap()
            .is_bloated()
    );
}

#[test]
fn gui_state_session_elevation_password_redacts_debug_and_handles_invalidation() {
    use broomie_core::{ElevationPreference, OptimizationRecommendation};
    use broomie_gui::{GuiAction, GuiConfirmAction};

    let backend = MockCoreBackend::new();
    let mut state = GuiState::from_backend(&backend);
    state.profile.privilege = PrivilegeLevel::User;
    state.profile.elevation_tools = vec![ElevationTool::Pkexec, ElevationTool::Sudo];
    assert!(!state.has_cached_session_elevation_password());

    // Never promote on DryRun or Trash-mode failed CleanCompleted.
    state.pending_elevation_password = Some(ElevationPassword::new("unverified".to_string()));
    state.apply_event(CoreEvent::CleanCompleted(CleanSummary {
        session_id: "dry-run-sess".to_string(),
        mode: DeletionMode::DryRun,
        freed_bytes: 0,
        succeeded_count: 1,
        failed_count: 0,
        skipped_count: 0,
        outcomes: Vec::new(),
    }));
    assert!(!state.has_cached_session_elevation_password());
    assert!(state.pending_elevation_password.is_none());

    state.pending_elevation_password = Some(ElevationPassword::new("trash-unverified".to_string()));
    state.apply_event(CoreEvent::CleanCompleted(CleanSummary {
        session_id: "trash-sess".to_string(),
        mode: DeletionMode::Trash,
        freed_bytes: 0,
        succeeded_count: 0,
        failed_count: 1,
        skipped_count: 0,
        outcomes: Vec::new(),
    }));
    assert!(!state.has_cached_session_elevation_password());
    assert!(state.pending_elevation_password.is_none());

    // Promote only on verified Applied / Permanent completion.
    state.pending_elevation_password = Some(ElevationPassword::new("super-secret-42".to_string()));
    state.apply_event(CoreEvent::OptimizationApplied(OptimizationApplyResult {
        id: "opt.test".to_string(),
        title: "Test".to_string(),
        outcome: OptimizationOutcome::Applied,
        detail: "ok".to_string(),
        dry_run: false,
    }));
    assert!(state.has_cached_session_elevation_password());
    assert!(state.pending_elevation_password.is_none());

    // Debug output must NEVER leak cached secret.
    let dbg = format!("{state:?}");
    assert!(!dbg.contains("super-secret-42"));

    // Confirm badge reflects cached session password when sudo -n is inactive.
    state.config.elevation_preference = ElevationPreference::Auto;
    state.passwordless_elevation_active = false;
    let plan = ElevationPlan::for_command(
        &state.profile,
        "journalctl",
        &["--vacuum-size=1M"],
        "Vacuum journal",
    )
    .expect("plan");
    let item = CleanItem {
        id: "elev-cache-badge".to_string(),
        cleaner_id: "system.journal".to_string(),
        label: "Journal".to_string(),
        path: PathBuf::from("/var/log/journal"),
        allowed_root: None,
        size_bytes: 1024,
        file_count: 1,
        category: CleanerCategory::System,
        risk: RiskLevel::Moderate,
        method: CleanMethod::CliCommand {
            program: "journalctl".to_string(),
            args: vec!["--vacuum-size=1M".to_string()],
        },
        selected_by_default: false,
        requires_elevation: Some(plan),
        active_pids: Vec::new(),
        activity: None,
        guard_process_names: Vec::new(),
        guard_app_label: None,
        notes: None,
    };
    let action = GuiConfirmAction::CleanItems {
        section: GuiSection::Cleaner,
        items: vec![item],
        mode: DeletionMode::Permanent,
    };
    let prompt = state
        .build_elevation_prompt_for_confirm(&action)
        .expect("prompt");
    state.confirm_modal = Some(broomie_gui::GuiConfirmModal {
        title: "Confirm".to_string(),
        message: "Confirm".to_string(),
        is_danger: true,
        requires_checkbox: false,
        danger_acknowledged: false,
        item_count: 1,
        total_bytes: 1024,
        mode: Some(DeletionMode::Permanent),
        action,
    });
    let (lvl, badge) = state
        .confirm_modal_elevation_badge()
        .expect("session cached badge");
    assert_eq!(lvl, GuiToastLevel::Success);
    assert!(badge.contains("cached for this session"));

    // Cached-password auth failure invalidates cache and opens prompt cleanly.
    state.pending_cached_elevation_fallback = Some(prompt);
    state.apply_event(CoreEvent::ElevationAuthFailed(
        "sudo: incorrect password".to_string(),
    ));
    assert!(!state.has_cached_session_elevation_password());
    let reopened = state
        .elevation_prompt
        .as_ref()
        .expect("reopened prompt on cached failure");
    assert_eq!(reopened.attempts, 1);
    assert!(
        reopened
            .error
            .as_deref()
            .is_some_and(|e| e.contains("no longer valid"))
    );

    // Manual clear zeros & clears cached password.
    state.session_elevation_password = Some(ElevationPassword::new("another".to_string()));
    state.clear_session_elevation_password();
    assert!(!state.has_cached_session_elevation_password());
    let _unused: Option<OptimizationRecommendation> = None;
    let _unused_act = GuiAction::ClearSessionElevationPassword;
}

#[cfg(feature = "rune-ui")]
#[test]
fn headless_update_available_popup_lifecycle_external_pkg_and_settings_controls() {
    use broomie_core::{InstallPackaging, UpdateCheckResult, UpdateInstallTarget, UpdateMethod};
    use broomie_gui::state::GuiAction;
    use broomie_gui::{GuiHost, new_headless_runtime};

    let backend = MockCoreBackend::new();
    let mut state = GuiState::from_backend(&backend);
    state.update_method = UpdateMethod::BinarySwap;
    state.update_install_target = UpdateInstallTarget::StandaloneBinary {
        exe: PathBuf::from("/usr/local/bin/broomie-gui"),
    };
    state.update_packaging = InstallPackaging::StandaloneBinary;

    let mk_release = |ver: &str, notes: &str| {
        Box::new(UpdateCheckResult {
            current_version: "0.1.1".to_string(),
            latest_version: ver.to_string(),
            update_available: true,
            release_url: format!("https://github.com/era-oss/broomie/releases/tag/v{ver}"),
            asset_name: Some("broomie-gui-x86_64-unknown-linux-gnu.tar.xz".to_string()),
            asset_url: Some("https://example.test/broomie-gui.tar.xz".to_string()),
            sha256_url: Some("https://example.test/SHA256SUMS".to_string()),
            notes_excerpt: Some(notes.to_string()),
            ..UpdateCheckResult::default()
        })
    };

    // 1. UpdateCheckReady on Dashboard opens the queued popup with changelog & all action buttons.
    state.apply_event(CoreEvent::UpdateCheckReady(mk_release(
        "0.2.5",
        "### Highlights\n- Faster Btrfs scan\n- Lower daemon RSS",
    )));
    assert_eq!(
        state
            .update_available_modal
            .as_ref()
            .map(|r| r.latest_version.as_str()),
        Some("0.2.5")
    );

    let mut rt = new_headless_runtime(state, (1280.0, 900.0));
    rt.frame(0.0);
    assert!(rt.find("update-available-modal").is_some());
    assert!(rt.find("update-popup-changelog-md").is_some());
    assert!(rt.find("update-popup-skip-btn").is_some());
    assert!(rt.find("update-popup-later-btn").is_some());
    assert!(rt.find("update-popup-open-release-btn").is_some());
    assert!(rt.find("update-popup-update-btn").is_some());

    // 2. Clicking Download & Restart when idle keeps update-available-modal open with inline progress bar
    //    + Cancel + channel selector; when background work is active it opens the Force confirm modal.
    assert!(rt.find("update-popup-channel-seg").is_some());
    let (ux, uy) = rt.find("update-popup-update-btn").expect("update btn");
    rt.pointer_down(ux, uy);
    rt.pointer_up(ux, uy);
    rt.frame(0.0);
    assert!(rt.state.update_available_modal.is_some());
    assert!(rt.state.auto_restart_after_update);
    assert!(rt.find("confirm-modal").is_none());
    assert!(rt.state.update_applying);
    assert!(rt.find("update-popup-progress-bar").is_some());
    assert!(rt.find("update-popup-cancel-btn").is_some());
    assert!(rt.find("bottom-progress-bar").is_some());
    assert!(rt.find("update-applying-strip").is_none());
    rt.update(|s, _| {
        s.update_applying = false;
        s.auto_restart_after_update = false;
        s.update_progress = None;
        s.update_available_modal = None;
    });
    rt.frame(0.0);

    // 3. Re-delivering 0.2.5 opens again only if not dismissed; Remind Later on 0.2.6 suppresses 0.2.6.
    rt.update(|s, _| {
        s.dismissed_update_version = Some("0.2.5".to_string());
        s.apply_event(CoreEvent::UpdateCheckReady(mk_release(
            "0.2.5",
            "Repeat notes",
        )));
    });
    assert!(rt.state.update_available_modal.is_none());

    rt.update(|s, _| {
        s.apply_event(CoreEvent::UpdateCheckReady(mk_release(
            "0.2.6",
            "Bugfix release",
        )));
    });
    rt.frame(0.0);
    assert!(rt.find("update-available-modal").is_some());

    // 4. Clicking Remind Me Later suppresses 0.2.6 for this session.
    let (lx, ly) = rt.find("update-popup-later-btn").expect("later btn");
    rt.pointer_down(lx, ly);
    rt.pointer_up(lx, ly);
    rt.frame(0.0);
    assert!(rt.find("update-available-modal").is_none());
    assert_eq!(rt.state.dismissed_update_version.as_deref(), Some("0.2.6"));

    // 5. Newer 0.2.7 opens, Skip This Version records skip and suppresses 0.2.7; 0.3.0 breaks skip.
    rt.update(|s, _| {
        s.apply_event(CoreEvent::UpdateCheckReady(mk_release(
            "0.2.7",
            "0.2.7 notes",
        )));
    });
    rt.frame(0.0);
    let (sx, sy) = rt.find("update-popup-skip-btn").expect("skip btn");
    rt.pointer_down(sx, sy);
    rt.pointer_up(sx, sy);
    rt.frame(0.0);
    assert!(rt.state.update_available_modal.is_none());
    assert_eq!(
        rt.state.config.skipped_update_version.as_deref(),
        Some("0.2.7")
    );

    rt.update(|s, _| {
        s.apply_event(CoreEvent::UpdateCheckReady(mk_release(
            "0.2.7",
            "0.2.7 again",
        )));
    });
    assert!(rt.state.update_available_modal.is_none());

    rt.update(|s, _| {
        s.apply_event(CoreEvent::UpdateCheckReady(mk_release(
            "0.3.0",
            "Major release",
        )));
    });
    assert_eq!(
        rt.state
            .update_available_modal
            .as_ref()
            .map(|r| r.latest_version.as_str()),
        Some("0.3.0")
    );

    // 6. ExternalPackageManager replaces Update Now with copyable command + Open Release Page
    //    across popup, top banner, and Update view.
    rt.update(|s, _| {
        s.update_method = UpdateMethod::ExternalPackageManager;
        s.update_install_target = UpdateInstallTarget::ExternalPackageManager {
            manager: "pacman".to_string(),
            package: "broomie".to_string(),
            upgrade_command: "sudo pacman -Syu broomie".to_string(),
        };
    });
    rt.frame(0.0);
    assert!(rt.find("update-popup-external-banner").is_some());
    assert!(rt.find("update-popup-external-cmd").is_some());
    assert!(rt.find("update-popup-open-release-btn").is_some());
    assert!(rt.find("update-popup-update-btn").is_none());

    rt.update(|s, tx| GuiHost::dispatch_action(s, tx, GuiAction::RemindLaterUpdatePopup));
    rt.frame(0.0);
    assert!(rt.find("update-available-banner").is_some());
    assert!(rt.find("update-banner-open-release-btn").is_some());

    rt.update(|s, tx| {
        GuiHost::dispatch_action(s, tx, GuiAction::Navigate(GuiSection::Update));
    });
    rt.frame(0.0);
    assert!(rt.find("update-external-pkg-banner").is_some());
    assert!(rt.find("update-external-copy-cmd-btn").is_some());
    assert!(rt.find("update-external-open-release-btn").is_some());
    assert!(rt.find("update-apply-btn").is_none());

    // 7. GuiSection::Update renders auto-check switch and Reset Skipped Version control.
    rt.update(|s, tx| {
        GuiHost::dispatch_action(s, tx, GuiAction::Navigate(GuiSection::Update));
    });
    rt.frame(0.0);
    assert!(rt.find("settings-auto-check-updates-switch").is_some());
    assert!(rt.find("settings-clear-skipped-version-btn").is_some());
    rt.update(|s, tx| GuiHost::dispatch_action(s, tx, GuiAction::ResetSkippedUpdateVersion));
    rt.frame(0.0);
    assert!(rt.state.config.skipped_update_version.is_none());
    assert!(rt.find("settings-clear-skipped-version-btn").is_none());
}

#[cfg(feature = "rune-ui")]
#[test]
fn v11_space_lens_four_views_sticky_dock_gating_and_media_dupes_render_cleanly() {
    use broomie_core::analyzer::{
        DiskTreeNode, DiskTreeScanExtras, HiddenSpaceReconciliation, MediaDuplicateGroup,
        MediaDuplicateReport, MediaItem, MediaKind, NodeProvenanceFlags, VolumeSpaceBreakdown,
    };
    use broomie_gui::preview::audit_runtime_layout;
    use broomie_gui::state::{DiskSubView, DupesMode, SpaceLensViewMode};
    use broomie_gui::{GuiAction, GuiHost, new_headless_runtime};

    let backend = MockCoreBackend::new();
    let mut state = GuiState::from_backend(&backend);
    state.section = GuiSection::Disk;
    state.disk_subview = DiskSubView::SpaceLens;

    let children: Vec<DiskTreeNode> = (0..65)
        .map(|i| DiskTreeNode {
            name: format!("folder_{i:02}"),
            path: PathBuf::from(format!("/root/folder_{i:02}")),
            size_bytes: ((65 - i) as u64) * 1_000_000,
            apparent_bytes: ((65 - i) as u64) * 1_500_000,
            file_count: 10,
            dir_count: 1,
            is_dir: true,
            modified_at: None,
            children: vec![DiskTreeNode {
                name: "payload.bin".to_string(),
                path: PathBuf::from(format!("/root/folder_{i:02}/payload.bin")),
                size_bytes: ((65 - i) as u64) * 1_000_000,
                apparent_bytes: ((65 - i) as u64) * 1_500_000,
                file_count: 1,
                dir_count: 0,
                is_dir: false,
                modified_at: None,
                children: Vec::new(),
            }],
        })
        .collect();
    state.apply_event(CoreEvent::DiskTreeReady(DiskTreeNode {
        name: "root".to_string(),
        path: PathBuf::from("/root"),
        size_bytes: 2_200_000_000,
        apparent_bytes: 3_300_000_000,
        file_count: 65,
        dir_count: 65,
        is_dir: true,
        modified_at: None,
        children,
    }));
    let mut extras = DiskTreeScanExtras {
        permission_denied_count: 2,
        unreadable_paths: vec![PathBuf::from("/root/locked")],
        ..Default::default()
    };
    extras.provenance_by_path.insert(
        PathBuf::from("/root/folder_00"),
        NodeProvenanceFlags::FIRMLINK_TWIN,
    );
    state.apply_event(CoreEvent::DiskTreeExtrasReady(extras));
    state.apply_event(CoreEvent::VolumeSpaceBreakdownReady(Box::new(
        VolumeSpaceBreakdown {
            mount_point: PathBuf::from("/"),
            filesystem: "apfs".to_string(),
            total_bytes: 500 * 1024 * 1024 * 1024,
            used_bytes: 200 * 1024 * 1024 * 1024,
            available_bytes: 300 * 1024 * 1024 * 1024,
            scanned_bytes: 150 * 1024 * 1024 * 1024,
            purgeable_bytes: 0,
            apfs_local_snapshots_bytes: 0,
            apfs_snapshots: Vec::new(),
            container_other_volumes_bytes: 0,
            unreadable_or_hidden_bytes: 0,
            cloud_placeholder_apparent_bytes: 0,
            btrfs_audit: None,
            reconciliation: Some(HiddenSpaceReconciliation {
                volume_used_bytes: 200 * 1024 * 1024 * 1024,
                scanned_allocated_bytes: 150 * 1024 * 1024 * 1024,
                has_significant_discrepancy: true,
                reconciled_percent: 100.0,
                ..Default::default()
            }),
            notes: Vec::new(),
            ..Default::default()
        },
    )));

    let mut rt = new_headless_runtime(state, (1280.0, 900.0));
    for mode in SpaceLensViewMode::ALL {
        rt.update(|s, tx| GuiHost::dispatch_action(s, tx, GuiAction::SetSpaceLensViewMode(mode)));
        rt.frame(0.0);
        let audit = audit_runtime_layout(&rt, (1280.0, 900.0));
        assert!(
            audit.overflow_elements.is_empty(),
            "[{mode:?}] overflow: {:?}",
            audit.overflow_elements
        );
        assert!(rt.find("disk-collector-basket-card").is_some());
        assert!(rt.find("disk-discrepancy-badge").is_some());
        assert!(rt.find("disk-fda-banner").is_some());
    }

    // StickyActionDock MUST NOT duplicate in Basket or leak onto Dashboard.
    rt.update(|s, tx| {
        GuiHost::dispatch_action(s, tx, GuiAction::SetDiskSubView(DiskSubView::Basket))
    });
    rt.frame(0.0);
    rt.settle_all();
    rt.frame(0.0);
    let basket_cards: Vec<_> = rt
        .elements()
        .into_iter()
        .filter(|e| e.key.as_deref() == Some("disk-collector-basket-card"))
        .collect();
    assert_eq!(
        basket_cards.len(),
        1,
        "Basket subview must render exactly 1 card, got: {basket_cards:#?}"
    );

    rt.update(|s, tx| GuiHost::dispatch_action(s, tx, GuiAction::Navigate(GuiSection::Dashboard)));
    rt.frame(0.0);
    assert!(rt.find("disk-collector-basket-card").is_none());

    // Media Dupes 2.0 renders side-by-side 160x160 thumbs + "Select Similars" + zero auto-select.
    rt.update(|s, tx| {
        GuiHost::dispatch_action(s, tx, GuiAction::Navigate(GuiSection::Disk));
        GuiHost::dispatch_action(s, tx, GuiAction::SetDiskSubView(DiskSubView::Duplicates));
        GuiHost::dispatch_action(s, tx, GuiAction::SetDupesMode(DupesMode::Media));
        s.apply_event(CoreEvent::MediaDuplicatesReady(MediaDuplicateReport {
            scanned_images: 2,
            scanned_audio: 0,
            scanned_video: 0,
            video_skipped_no_ffmpeg: false,
            cache_hits: 0,
            groups: vec![MediaDuplicateGroup {
                group_key: "g1".to_string(),
                kind: MediaKind::Image,
                max_hamming_distance: 2,
                wasted_bytes: 2048,
                items: vec![
                    MediaItem {
                        path: PathBuf::from("/Photos/orig.jpg"),
                        kind: MediaKind::Image,
                        size_bytes: 4096,
                        width: Some(2000),
                        height: Some(1500),
                        bitrate: None,
                        duration_ms: None,
                        is_lossless: true,
                        dhash: Some(1),
                        audio_key: None,
                        exif_taken_at: None,
                        acoustic_fp: None,
                        is_recommended_keep: true,
                    },
                    MediaItem {
                        path: PathBuf::from("/Downloads/copy.jpg"),
                        kind: MediaKind::Image,
                        size_bytes: 2048,
                        width: Some(800),
                        height: Some(600),
                        bitrate: None,
                        duration_ms: None,
                        is_lossless: false,
                        dhash: Some(2),
                        audio_key: None,
                        exif_taken_at: None,
                        acoustic_fp: None,
                        is_recommended_keep: false,
                    },
                ],
            }],
            total_wasted_bytes: 2048,
        }));
    });
    rt.frame(0.0);
    assert!(rt.find("disk-media-select-similars-bar").is_some());
    assert!(rt.find("disk-media-thumb-0-0").is_some());
    assert!(rt.state.selected_media_paths.is_empty());
}

#[tokio::test]
async fn gui_adapter_elevated_trash_guard_refuses_unconsented_and_succeeds_with_consent() {
    use broomie_core::{DiagnosticCategory, ELEVATED_TRASH_UNSUPPORTED_ERROR_CODE};

    let backend: Arc<dyn CoreBackend> =
        Arc::new(MockCoreBackend::new().with_elevation_password("secret"));
    let adapter = GuiAdapter::new(backend);
    let mut state = adapter.initial_state();

    adapter
        .refresh_section(&mut state, GuiSection::Cleaner)
        .await
        .expect("refresh cleaner");
    state.toggle_item_selection("system.linux:journalctl");
    let items = state.selected_items_for_section(GuiSection::Cleaner);
    let expected_trashed_bytes: u64 = items
        .iter()
        .filter(|i| i.requires_elevation.is_none())
        .map(|i| i.size_bytes)
        .sum();
    assert!(items.iter().any(|i| i.id == "system.linux:journalctl"));
    assert!(expected_trashed_bytes > 0);

    // 1. Unconsented Trash call fails closed on elevated item and records ELEVATED_TRASH_UNSUPPORTED.
    adapter
        .clean_items_elevated(
            &mut state,
            items.clone(),
            DeletionMode::Trash,
            false,
            ElevationCredential::Password(ElevationPassword::new("secret".to_string())),
        )
        .await
        .expect("clean completes with partial failure");
    let unconsented_sum = state.clean_summary.as_ref().expect("summary");
    assert_eq!(unconsented_sum.failed_count, 1);
    assert!(
        state
            .diagnostic_logs
            .iter()
            .any(|d| d.category == DiagnosticCategory::Elevation
                && d.error_code.as_deref() == Some(ELEVATED_TRASH_UNSUPPORTED_ERROR_CODE))
    );

    // 2. Consented Trash call (`allow_permanent_for_elevated = true`) succeeds with 0 failures
    //    and tracks ONLY the user Trash bytes in `post_clean_trash_pending_bytes`.
    state.post_clean_trash_pending_bytes = 0;
    adapter
        .clean_items_elevated_with_options(
            &mut state,
            items,
            DeletionMode::Trash,
            false,
            true,
            ElevationCredential::Password(ElevationPassword::new("secret".to_string())),
            CancellationToken::new(),
        )
        .await
        .expect("consented mixed clean succeeds");
    let ok_sum = state.clean_summary.as_ref().expect("ok summary");
    assert_eq!(ok_sum.failed_count, 0);
    assert!(ok_sum.succeeded_count >= 2);
    assert_eq!(state.post_clean_trash_pending_bytes, expected_trashed_bytes);
}

#[cfg(feature = "rune-ui")]
#[test]
fn gui_impact_card_hides_undo_for_elevated_only_trash_and_shows_for_mixed_trash() {
    let backend = MockCoreBackend::new();
    let elev_only_summary = CleanSummary {
        session_id: "sess-elev-only".to_string(),
        mode: DeletionMode::Trash,
        freed_bytes: 32 * 1024 * 1024,
        succeeded_count: 1,
        failed_count: 0,
        skipped_count: 0,
        outcomes: vec![CleanItemOutcome {
            item_id: "system.linux:coredump".to_string(),
            path: PathBuf::from("/var/lib/systemd/coredump"),
            size_bytes: 32 * 1024 * 1024,
            outcome: "Deleted".to_string(),
            error: None,
        }],
    };
    assert_eq!(elev_only_summary.trashed_totals(), (0, 0));

    let mixed_summary = CleanSummary {
        session_id: "sess-mixed".to_string(),
        mode: DeletionMode::Trash,
        freed_bytes: 32 * 1024 * 1024 + 8192,
        succeeded_count: 2,
        failed_count: 0,
        skipped_count: 0,
        outcomes: vec![
            CleanItemOutcome {
                item_id: "system.common:thumbnails".to_string(),
                path: PathBuf::from("/tmp/thumbs"),
                size_bytes: 8192,
                outcome: "Trashed".to_string(),
                error: None,
            },
            CleanItemOutcome {
                item_id: "system.linux:coredump".to_string(),
                path: PathBuf::from("/var/lib/systemd/coredump"),
                size_bytes: 32 * 1024 * 1024,
                outcome: "Deleted".to_string(),
                error: None,
            },
        ],
    };
    assert_eq!(mixed_summary.trashed_totals(), (1, 8192));

    for (section, undo_key) in [
        (GuiSection::Cleaner, "cleaner-post-clean-impact-undo-btn"),
        (
            GuiSection::Dashboard,
            "dashboard-post-clean-impact-undo-btn",
        ),
        (GuiSection::DevCaches, "dev-post-clean-impact-undo-btn"),
    ] {
        let mut elev_state = GuiState::from_backend(&backend);
        elev_state.section = section;
        elev_state.apply_event(CoreEvent::CleanCompleted(elev_only_summary.clone()));
        if section == GuiSection::DevCaches {
            elev_state.dev_clean_report = Some(elev_only_summary.clone());
        }
        let mut elev_rt = broomie_gui::new_headless_runtime(elev_state, (1100.0, 760.0));
        elev_rt.frame(0.0);
        assert!(
            elev_rt.find(undo_key).is_none(),
            "section {section:?} must hide Undo (Trash) for elevated-only Trash batch"
        );

        let mut mixed_state = GuiState::from_backend(&backend);
        mixed_state.section = section;
        mixed_state.apply_event(CoreEvent::CleanCompleted(mixed_summary.clone()));
        if section == GuiSection::DevCaches {
            mixed_state.dev_clean_report = Some(mixed_summary.clone());
        }
        let mut mixed_rt = broomie_gui::new_headless_runtime(mixed_state, (1100.0, 760.0));
        mixed_rt.frame(0.0);
        assert!(
            mixed_rt.find(undo_key).is_some(),
            "section {section:?} must show Undo (Trash) for mixed Trash batch"
        );
    }
}

#[cfg(feature = "rune-ui")]
#[test]
fn wave3_empty_trash_pill_visibility_and_post_clean_banner_reuse() {
    use broomie_core::recovery::TrashItem;
    use broomie_gui::new_headless_runtime;
    use broomie_gui::preview::audit_runtime_layout;
    use broomie_gui::state::{AppsSubView, CleanerSubView, DevCachesSubView, DiskSubView};

    fn is_el_disabled(rt: &rune::Runtime<GuiState>, key: &str) -> bool {
        !rt.elements()
            .into_iter()
            .find(|el| el.key.as_deref() == Some(key))
            .expect("element present")
            .focusable
    }

    let backend: Arc<dyn CoreBackend> = Arc::new(MockCoreBackend::new());
    let trashed_summary = CleanSummary {
        session_id: "wave3-trash-1".to_string(),
        mode: DeletionMode::Trash,
        freed_bytes: 8 * 1024 * 1024,
        succeeded_count: 1,
        failed_count: 0,
        skipped_count: 0,
        outcomes: vec![CleanItemOutcome {
            item_id: "trash-item-1".to_string(),
            path: PathBuf::from("/tmp/wave3-trash.bin"),
            size_bytes: 8 * 1024 * 1024,
            outcome: "Trashed".to_string(),
            error: None,
        }],
    };
    let trash_items = vec![TrashItem {
        id: "trash-1".to_string(),
        name: "wave3-trash.bin".to_string(),
        trash_path: PathBuf::from("/tmp/mock-trash/files/wave3-trash.bin"),
        metadata_path: None,
        original_path: Some(PathBuf::from("/tmp/wave3-trash.bin")),
        deleted_at: None,
        size_bytes: 8 * 1024 * 1024,
        is_dir: false,
        source_trash_dir: PathBuf::from("/tmp/mock-trash"),
    }];

    // 1. All Trash-capable views show `empty-trash-quick-pill` AND disabled when loaded & empty (`0 B`).
    let trash_views = [
        (
            GuiSection::Cleaner,
            CleanerSubView::CachesJunk,
            DiskSubView::LargeOld,
            AppsSubView::Uninstaller,
            DevCachesSubView::GitHygiene,
        ),
        (
            GuiSection::Cleaner,
            CleanerSubView::PrivacyHygiene,
            DiskSubView::LargeOld,
            AppsSubView::Uninstaller,
            DevCachesSubView::GitHygiene,
        ),
        (
            GuiSection::Disk,
            CleanerSubView::CachesJunk,
            DiskSubView::LargeOld,
            AppsSubView::Uninstaller,
            DevCachesSubView::GitHygiene,
        ),
        (
            GuiSection::Disk,
            CleanerSubView::CachesJunk,
            DiskSubView::Duplicates,
            AppsSubView::Uninstaller,
            DevCachesSubView::GitHygiene,
        ),
        (
            GuiSection::Disk,
            CleanerSubView::CachesJunk,
            DiskSubView::Basket,
            AppsSubView::Uninstaller,
            DevCachesSubView::GitHygiene,
        ),
        (
            GuiSection::AppsStartup,
            CleanerSubView::CachesJunk,
            DiskSubView::LargeOld,
            AppsSubView::Uninstaller,
            DevCachesSubView::GitHygiene,
        ),
        (
            GuiSection::AppsStartup,
            CleanerSubView::CachesJunk,
            DiskSubView::LargeOld,
            AppsSubView::Orphans,
            DevCachesSubView::GitHygiene,
        ),
        (
            GuiSection::DevCaches,
            CleanerSubView::CachesJunk,
            DiskSubView::LargeOld,
            AppsSubView::Uninstaller,
            DevCachesSubView::GitHygiene,
        ),
    ];

    for (sec, cl_sub, disk_sub, app_sub, dev_sub) in trash_views {
        let mut empty_st = GuiState::from_backend(backend.as_ref());
        empty_st.section = sec;
        empty_st.cleaner_subview = cl_sub;
        empty_st.disk_subview = disk_sub;
        empty_st.apps_subview = app_sub;
        empty_st.dev_caches_subview = dev_sub;
        empty_st.recovery.loaded_once = true;
        let mut empty_rt = new_headless_runtime(empty_st, (1280.0, 820.0));
        empty_rt.frame(0.0);
        assert!(
            empty_rt.find("empty-trash-quick-pill").is_some(),
            "expected empty-trash-quick-pill on ({sec:?}, {cl_sub:?}, {disk_sub:?}, {app_sub:?}, {dev_sub:?})"
        );
        assert!(
            is_el_disabled(&empty_rt, "empty-trash-quick-pill"),
            "empty-trash-quick-pill should be disabled at 0 B when loaded & empty"
        );
    }

    // 2. With post_clean_trash_pending_bytes > 0: Trash-capable views render pill + banner + Celebration CTA
    //    with zero layout overflow at 1280x820.
    let expected_impact_ctas = [
        (
            GuiSection::Disk,
            DiskSubView::LargeOld,
            AppsSubView::Uninstaller,
            DevCachesSubView::GitHygiene,
            "disk-post-clean-impact-empty-trash-btn",
        ),
        (
            GuiSection::Disk,
            DiskSubView::Duplicates,
            AppsSubView::Uninstaller,
            DevCachesSubView::GitHygiene,
            "disk-post-clean-impact-empty-trash-btn",
        ),
        (
            GuiSection::Disk,
            DiskSubView::Basket,
            AppsSubView::Uninstaller,
            DevCachesSubView::GitHygiene,
            "disk-post-clean-impact-empty-trash-btn",
        ),
        (
            GuiSection::AppsStartup,
            DiskSubView::LargeOld,
            AppsSubView::Uninstaller,
            DevCachesSubView::GitHygiene,
            "apps-post-clean-impact-empty-trash-btn",
        ),
        (
            GuiSection::AppsStartup,
            DiskSubView::LargeOld,
            AppsSubView::Orphans,
            DevCachesSubView::GitHygiene,
            "apps-post-clean-impact-empty-trash-btn",
        ),
        (
            GuiSection::DevCaches,
            DiskSubView::LargeOld,
            AppsSubView::Uninstaller,
            DevCachesSubView::GitHygiene,
            "dev-post-clean-impact-empty-trash-btn",
        ),
    ];
    for (sec, disk_sub, app_sub, dev_sub, impact_btn_key) in expected_impact_ctas {
        let mut st = GuiState::from_backend(backend.as_ref());
        st.section = sec;
        st.disk_subview = disk_sub;
        st.apps_subview = app_sub;
        st.dev_caches_subview = dev_sub;
        st.recovery.loaded_once = true;
        st.recovery.trash_items = trash_items.clone();
        st.apply_event(CoreEvent::CleanCompleted(trashed_summary.clone()));
        if sec == GuiSection::DevCaches {
            st.dev_clean_report = Some(trashed_summary.clone());
        }
        let mut rt = new_headless_runtime(st, (1280.0, 820.0));
        rt.frame(0.0);
        rt.frame(0.05);
        assert!(!is_el_disabled(&rt, "empty-trash-quick-pill"));
        assert!(
            rt.find("cleaner-trash-pending-banner").is_some(),
            "missing cleaner-trash-pending-banner on {sec:?}/{disk_sub:?}/{app_sub:?}/{dev_sub:?}"
        );
        assert!(rt.find("cleaner-trash-pending-empty-btn").is_some());
        assert!(
            rt.find(impact_btn_key).is_some(),
            "missing Celebration Empty Trash CTA {impact_btn_key} on {sec:?}/{disk_sub:?}/{app_sub:?}/{dev_sub:?}"
        );
        let audit = audit_runtime_layout(&rt, (1280.0, 820.0));
        assert!(
            audit.overflow_elements.is_empty(),
            "layout overflow on {sec:?}/{disk_sub:?}/{app_sub:?}/{dev_sub:?}: {:#?}",
            audit.overflow_elements
        );
    }

    // 3. Permanent-only DevCaches views OMIT `empty-trash-quick-pill` AND `cleaner-trash-pending-banner`.
    for perm_sub in [
        DevCachesSubView::DevCaches,
        DevCachesSubView::Docker,
        DevCachesSubView::AiModels,
        DevCachesSubView::AgentStorage,
    ] {
        let mut st = GuiState::from_backend(backend.as_ref());
        st.section = GuiSection::DevCaches;
        st.dev_caches_subview = perm_sub;
        st.recovery.loaded_once = true;
        st.recovery.trash_items = trash_items.clone();
        st.post_clean_trash_pending_bytes = 8 * 1024 * 1024;
        let mut rt = new_headless_runtime(st, (1280.0, 820.0));
        rt.frame(0.0);
        assert!(
            rt.find("empty-trash-quick-pill").is_none(),
            "Permanent-only {perm_sub:?} must omit empty-trash-quick-pill"
        );
        assert!(
            rt.find("cleaner-trash-pending-banner").is_none(),
            "Permanent-only {perm_sub:?} must omit cleaner-trash-pending-banner"
        );
    }
}
