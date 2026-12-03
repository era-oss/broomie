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
    CoreEvent, DeletionMode, DiagnosticEntry, DiagnosticLevel, MockCoreBackend,
    OptimizationApplyResult, OptimizationOutcome, ScanProfile, ScanSummary,
};
use broomie_gui::{
    GUI_LARGE_FILE_THRESHOLDS_MB, GuiAdapter, GuiCleanAction, GuiError, GuiLogFilter,
    GuiOptimizeAction, GuiOptimizeConfirmOutcome, GuiSection, GuiState, GuiToastLevel,
    format_autostart_mode, format_runtime_mode_badge, next_autostart_toggle_target,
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
        .dispatch_command(&mut state, CoreCommand::SaveConfig(updated_cfg))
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
        state.begin_clean_section(GuiSection::Cleaner, DeletionMode::Trash),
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
            DeletionMode::Trash,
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
            DeletionMode::Trash,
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
    assert_eq!(clean_items[0].risk, RiskLevel::Moderate);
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
            && t.message.contains("1 config reference(s)")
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
        GuiOptimizeConfirmOutcome::Ready(rec) => rec,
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
    assert!(
        state
            .toasts
            .iter()
            .any(|t| t.level == GuiToastLevel::Success && t.source == "Optimize")
    );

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
    assert!(
        state
            .toasts
            .iter()
            .any(|t| t.level == GuiToastLevel::Error && t.source == "Optimize")
    );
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
                && t.source == "Hygiene"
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
    assert!(
        state
            .toasts
            .iter()
            .any(|t| t.level == GuiToastLevel::Error && t.source == "Hygiene")
    );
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
    use broomie_gui::new_headless_runtime;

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

        // Verify sidebar navigation elements and dashboard metrics exist in layout tree.
        for section in GuiSection::ALL {
            assert!(
                rt.find(section.nav_key()).is_some(),
                "missing nav element {}",
                section.nav_key()
            );
        }
        assert!(rt.find("section-title").is_some());
        assert!(rt.find("action-refresh").is_some());
        assert!(rt.find("dashboard-metrics").is_some());
        assert!(rt.find("metric-reclaimable").is_some());
        assert!(rt.find("metric-health").is_some());
        assert!(rt.find("metric-cpu-ram").is_some());
        assert!(rt.find("metric-agents").is_some());
        assert!(rt.find("metric-junk-growth").is_some());

        let dashboard_labels = collect_a11y_labels(&rt);
        assert!(
            dashboard_labels.iter().any(|l| l.contains("Health:")),
            "expected Health score in dashboard labels: {dashboard_labels:?}"
        );
        assert!(
            dashboard_labels.iter().any(|l| l.contains("CPU 23.5%")),
            "expected CPU metric in dashboard labels: {dashboard_labels:?}"
        );
        assert!(
            dashboard_labels.iter().any(|l| l.contains("4 agents")),
            "expected agent count in dashboard labels: {dashboard_labels:?}"
        );

        // Navigate through each section by clicking its Rune sidebar button.
        let (x, y) = rt.find(GuiSection::Cleaner.nav_key()).expect("nav-cleaner");
        rt.pointer_down(x, y);
        rt.pointer_up(x, y);
        rt.frame(0.0);
        assert_eq!(rt.state.section, GuiSection::Cleaner);
        assert!(rt.find("cleaner-summary").is_some());
        assert!(rt.find("cleaner-item-0").is_some());
        let cleaner_labels = collect_a11y_labels(&rt);
        assert!(
            cleaner_labels.iter().any(|l| l.contains("Thumbnail Cache")),
            "expected Thumbnail Cache in cleaner labels"
        );

        let (x, y) = rt
            .find(GuiSection::DevCaches.nav_key())
            .expect("nav-dev-caches");
        rt.pointer_down(x, y);
        rt.pointer_up(x, y);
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
        assert!(rt.find("proc-0").is_some());
        let monitor_labels = collect_a11y_labels(&rt);
        assert!(
            monitor_labels.iter().any(|l| l.contains("rust-analyzer")),
            "expected rust-analyzer in monitor labels"
        );

        let (x, y) = rt.find(GuiSection::Agents.nav_key()).expect("nav-agents");
        rt.pointer_down(x, y);
        rt.pointer_up(x, y);
        rt.frame(0.0);
        assert_eq!(rt.state.section, GuiSection::Agents);
        assert!(rt.find("agents-summary").is_some());
        assert!(rt.find("agents-table").is_some());
        assert!(rt.find("agent-row-3110").is_some());
        assert!(rt.find("agent-row-5402").is_some());
        assert!(rt.find("agent-row-6011").is_some());
        let agent_labels = collect_a11y_labels(&rt);
        assert!(
            agent_labels.iter().any(|l| l.contains("OrphanedHelper")),
            "expected OrphanedHelper in agent labels"
        );
        assert!(
            agent_labels.iter().any(|l| l.contains("Runaway")),
            "expected Runaway in agent labels"
        );

        let (x, y) = rt
            .find(GuiSection::JunkRadar.nav_key())
            .expect("nav-junk-radar");
        rt.pointer_down(x, y);
        rt.pointer_up(x, y);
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
        assert!(rt.find("disk-threshold-50").is_some());
        assert!(rt.find("disk-threshold-100").is_some());
        assert!(rt.find("disk-threshold-500").is_some());
        assert!(rt.find("disk-threshold-1024").is_some());
        assert!(rt.find("disk-clean-large-btn").is_some());
        assert!(rt.find("large-file-0").is_some());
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
        assert!(rt.find("disk-tree-dirs").is_some());
        assert!(rt.find("disk-tree-dir-0").is_some());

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
        assert!(rt.find("log-detail-panel").is_some());
        assert!(rt.find("log-bug-report-preview").is_some());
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
        // Cleaner items are sorted by id in MockCoreBackend/merge_scan_summary; find the elevated item index.
        let elev_idx = rt
            .state
            .cleaner_items()
            .iter()
            .position(|item| item.requires_elevation.is_some())
            .expect("elevated cleaner item present");
        let elev_btn_key = format!("elevate-item-{elev_idx}");
        let (x, y) = rt.find(&elev_btn_key).expect("elevate item button");
        rt.pointer_down(x, y);
        rt.pointer_up(x, y);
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
        let labels = collect_a11y_labels(&rt);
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
            nav_labels.iter().any(|l| l == "Error Logs (1)"),
            "expected unread badge on Error Logs nav item: {nav_labels:?}"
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
        assert!(rt.find("log-detail-panel").is_some());

        // Navigate to Disk, change threshold preset, and toggle large-file-0.
        let (dx, dy) = rt.find(GuiSection::Disk.nav_key()).expect("nav-disk");
        rt.pointer_down(dx, dy);
        rt.pointer_up(dx, dy);
        rt.frame(0.0);
        assert_eq!(rt.state.section, GuiSection::Disk);

        let (tx, ty) = rt.find("disk-threshold-500").expect("disk-threshold-500");
        rt.pointer_down(tx, ty);
        rt.pointer_up(tx, ty);
        rt.frame(0.0);
        assert_eq!(rt.state.large_min_size_mb, 500);

        let (fx, fy) = rt.find("large-file-0").expect("large-file-0");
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

        let mut rt = new_headless_runtime(state, (1280.0, 960.0));
        rt.frame(0.0);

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

        let mut rt = new_headless_runtime(state, (1280.0, 800.0));
        rt.frame(0.0);

        assert!(rt.find("disk-empty").is_none());
        assert!(rt.find("disk-hidden-insights").is_some());
        assert!(rt.find("disk-hidden-insight-0").is_some());
        assert!(rt.find("toast-stack").is_some());
        let labels = collect_a11y_labels(&rt);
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
            labels_pre.iter().any(|l| {
                l.contains(&safe_reclaimable_str)
                    && l.contains(&format!(
                        "Skipped non-safe: {}",
                        report.skipped_non_safe_count
                    ))
                    && l.contains(&format!(
                        "Optimizations: {}",
                        report.optimizations.recommendations.len()
                    ))
                    && l.contains(&format!("Pre Health Score: {pre_score}/100"))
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
                    && l.contains(&format!("Freed: {freed_str}"))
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

        let mut rt = new_headless_runtime(state, (1280.0, 960.0));
        rt.frame(0.0);

        assert!(rt.find("monitor-hardware-health").is_some());
        assert!(rt.find("monitor-hardware-battery").is_some());
        assert!(rt.find("monitor-smart-disk-0").is_some());
        assert!(rt.find("monitor-process-network").is_some());
        assert!(rt.find("net-proc-0").is_some());
        assert!(rt.find("net-proc-1").is_some());

        let labels = collect_a11y_labels(&rt);
        assert!(
            labels
                .iter()
                .any(|l| l.contains("Battery:") && l.contains("86%")),
            "expected battery health details in labels: {labels:?}"
        );
        assert!(
            labels
                .iter()
                .any(|l| l.contains("/dev/nvme0n1") && l.contains("Samsung SSD 990 PRO 2TB")),
            "expected NVMe SMART details in labels: {labels:?}"
        );
        assert!(
            labels
                .iter()
                .any(|l| l.contains("firefox") && l.contains("TCP 14 est")),
            "expected firefox network summary in labels: {labels:?}"
        );
        assert!(
            labels
                .iter()
                .any(|l| l.contains("node") && l.contains("1 listen")),
            "expected node network summary in labels: {labels:?}"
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

        let labels = collect_a11y_labels(&rt);
        assert!(
            labels
                .iter()
                .any(|l| l.contains("target") && l.contains('%')),
            "expected treemap tile label with percentage: {labels:?}"
        );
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
        assert_eq!(
            rt.state.status_message,
            "Ready to trash 1 media duplicate(s)"
        );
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

        let mut rt = new_headless_runtime(state, (1280.0, 960.0));
        rt.frame(0.0);

        assert!(rt.find("sentinel-watcher").is_some());
        assert!(rt.find("sentinel-toggle-btn").is_some());
        assert!(rt.find("sentinel-notice").is_some());
        assert!(rt.find("sentinel-status").is_some());
        assert!(rt.find("sentinel-events").is_some());
        assert!(rt.find("sentinel-event-0").is_some());

        let labels = collect_a11y_labels(&rt);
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
            labels.iter().any(|l| l.contains("Slack")
                && l.contains("2 remnant(s)")
                && l.contains("18.0 MiB")),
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
            .refresh_section(&mut state, GuiSection::Optimize)
            .await
            .expect("refresh optimize");
        adapter
            .refresh_orphans_and_outdated(&mut state)
            .await
            .expect("refresh orphans and outdated");
        assert!(!state.orphaned_app_data.is_empty());
        assert!(state.outdated_report.is_some());

        let mut rt_opt = new_headless_runtime(state, (1280.0, 960.0));
        rt_opt.frame(0.0);
        assert!(rt_opt.find("opt-orphans-outdated").is_some());
        assert!(rt_opt.find("opt-scan-orphans-outdated-btn").is_some());
        assert!(rt_opt.find("opt-orphan-0").is_some());
        assert!(rt_opt.find("opt-outdated-0").is_some());

        let (bx, by) = rt_opt
            .find("opt-scan-orphans-outdated-btn")
            .expect("opt-scan-orphans-outdated-btn");
        rt_opt.pointer_down(bx, by);
        rt_opt.pointer_up(bx, by);
        rt_opt.frame(0.0);
        assert_eq!(
            rt_opt.state.status_message,
            "Scanning orphaned app data and outdated packages..."
        );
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

        let mut rt = new_headless_runtime(state, (1280.0, 960.0));
        rt.frame(0.0);

        assert!(rt.find("dashboard-autostart-card").is_some());
        assert!(rt.find("dashboard-autostart-pill").is_some());
        assert!(rt.find("dashboard-autostart-toggle").is_some());

        let labels_disabled = collect_a11y_labels(&rt);
        assert!(
            labels_disabled.iter().any(|l| {
                l.contains("Start with System")
                    && l.contains("Disabled")
                    && l.contains(expected_mechanism)
                    && l.contains(&initial_status.location)
            }),
            "expected Start with System disabled details in dashboard labels: {labels_disabled:?}"
        );
        assert!(
            labels_disabled.iter().any(|l| l == "Enable"),
            "expected Enable toggle label when autostart is disabled: {labels_disabled:?}"
        );

        // Clicking Enable updates status message for headless test handler.
        let (tx, ty) = rt
            .find("dashboard-autostart-toggle")
            .expect("dashboard-autostart-toggle");
        rt.pointer_down(tx, ty);
        rt.pointer_up(tx, ty);
        rt.frame(0.0);
        assert_eq!(rt.state.status_message, "Enabling Start with System...");

        // Enabling via adapter updates the card pill to Enabled and button to Disable.
        let mut enabled_state = rt.state.clone();
        adapter
            .set_auto_start(&mut enabled_state, true, AutoStartMode::Gui)
            .await
            .expect("set auto start enabled");
        rt.update(move |s, _tx| {
            *s = enabled_state;
        });
        rt.frame(0.0);

        let labels_enabled = collect_a11y_labels(&rt);
        assert!(
            labels_enabled.iter().any(|l| {
                l.contains("Start with System")
                    && l.contains("Enabled")
                    && l.contains(expected_mechanism)
                    && l.contains(&initial_status.location)
            }),
            "expected Start with System enabled details in dashboard labels: {labels_enabled:?}"
        );
        assert!(
            labels_enabled.iter().any(|l| l == "Disable"),
            "expected Disable toggle label when autostart is enabled: {labels_enabled:?}"
        );

        let (dx, dy) = rt
            .find("dashboard-autostart-toggle")
            .expect("dashboard-autostart-toggle");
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
