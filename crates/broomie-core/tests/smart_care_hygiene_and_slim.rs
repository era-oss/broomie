use std::path::{Path, PathBuf};
use std::sync::Mutex;

use broomie_core::cleaners::{
    CleanItem, CleanMethod, CleanerCategory, ProjectActivityStatus, RiskLevel,
};
use broomie_core::monitor::{MonitorError, TimerCommandRunner};
use broomie_core::platform::{
    ElevationPlan, ElevationTool, LinuxDistro, OsKind, PlatformProfile, PrivilegeLevel,
    StandardPaths,
};
use broomie_core::storage::StorageDb;
use broomie_core::{
    BroomieConfig, BroomieError, CoreBackend, CoreCommand, CoreEvent, DeletionMode, HygieneProfile,
    MockCoreBackend, OptimizationAction, OptimizationCategory, OptimizationRegistry,
    OptimizationRisk, OptimizationSeverity, OptimizeContext, PreMutationSnapshotProvider,
    RealCoreBackend, SlimCandidate, build_slim_execution_plan, build_wsl_vhdx_recommendation,
    default_hygiene_profiles, filter_smart_care_safe_items, install_hygiene_timer,
    install_hygiene_timer_with_runner, parse_wslconfig_sparse_vhd, render_launchd_hygiene_plist,
    render_schtasks_hygiene_args, render_systemd_hygiene_service, render_systemd_hygiene_timer,
    select_hygiene_items, uninstall_hygiene_timer, uninstall_hygiene_timer_with_runner,
};
use tempfile::TempDir;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

fn linux_user_profile() -> PlatformProfile {
    PlatformProfile {
        os: OsKind::Linux(LinuxDistro::Arch),
        arch: "x86_64".to_string(),
        hostname: "test-host".to_string(),
        is_wsl: false,
        is_container: false,
        desktop_env: None,
        privilege: PrivilegeLevel::User,
        package_managers: Vec::new(),
        toolchains: Vec::new(),
        elevation_tools: vec![ElevationTool::Sudo],
    }
}

fn macos_arm64_profile() -> PlatformProfile {
    PlatformProfile {
        os: OsKind::MacOs {
            version: "15.2".to_string(),
        },
        arch: "aarch64".to_string(),
        hostname: "mac-arm64".to_string(),
        is_wsl: false,
        is_container: false,
        desktop_env: None,
        privilege: PrivilegeLevel::User,
        package_managers: Vec::new(),
        toolchains: Vec::new(),
        elevation_tools: vec![ElevationTool::Sudo, ElevationTool::Osascript],
    }
}

fn windows_user_profile() -> PlatformProfile {
    PlatformProfile {
        os: OsKind::Windows {
            build: "26100".to_string(),
        },
        arch: "x86_64".to_string(),
        hostname: "win-host".to_string(),
        is_wsl: false,
        is_container: false,
        desktop_env: None,
        privilege: PrivilegeLevel::User,
        package_managers: Vec::new(),
        toolchains: Vec::new(),
        elevation_tools: vec![ElevationTool::WindowsUac],
    }
}

fn make_item(
    id: &str,
    path: PathBuf,
    allowed_root: Option<PathBuf>,
    category: CleanerCategory,
    risk: RiskLevel,
    size_bytes: u64,
) -> CleanItem {
    CleanItem {
        id: id.to_string(),
        cleaner_id: "test.cleaner".to_string(),
        label: id.to_string(),
        path,
        allowed_root,
        size_bytes,
        file_count: 1,
        category,
        risk,
        method: CleanMethod::FileDelete,
        selected_by_default: risk == RiskLevel::Safe,
        requires_elevation: None,
        active_pids: Vec::new(),
        activity: None,
        guard_process_names: Vec::new(),
        guard_app_label: None,
        notes: None,
    }
}

async fn dispatch(backend: &dyn CoreBackend, cmd: CoreCommand) -> Vec<CoreEvent> {
    let (tx, mut rx) = mpsc::channel(64);
    let cancel = CancellationToken::new();
    if let Err(err) = backend.execute(cmd, tx, cancel).await {
        panic!("backend command should succeed: {err}");
    }
    let mut events = Vec::new();
    while let Ok(ev) = rx.try_recv() {
        events.push(ev);
    }
    events
}

#[derive(Default)]
struct RecordingTimerRunner {
    calls: Mutex<Vec<(String, Vec<String>)>>,
}

impl TimerCommandRunner for RecordingTimerRunner {
    fn run(&self, program: &str, args: &[&str]) -> Result<String, MonitorError> {
        if let Ok(mut guard) = self.calls.lock() {
            guard.push((
                program.to_string(),
                args.iter().map(|s| (*s).to_string()).collect(),
            ));
        }
        Ok(String::new())
    }
}

#[test]
fn filter_smart_care_safe_items_strictly_rejects_unsafe_elevated_and_active() {
    let profile = linux_user_profile();
    let root = PathBuf::from("/tmp/smart-care-filter");

    let safe = make_item(
        "safe",
        root.join("safe.bin"),
        Some(root.clone()),
        CleanerCategory::System,
        RiskLevel::Safe,
        1024,
    );
    let moderate = make_item(
        "moderate",
        root.join("moderate.bin"),
        Some(root.clone()),
        CleanerCategory::System,
        RiskLevel::Moderate,
        2048,
    );
    let caution = make_item(
        "caution",
        root.join("caution.bin"),
        Some(root.clone()),
        CleanerCategory::Privacy,
        RiskLevel::Caution,
        4096,
    );
    let mut elevated = make_item(
        "elevated",
        root.join("elevated.bin"),
        Some(root.clone()),
        CleanerCategory::System,
        RiskLevel::Safe,
        512,
    );
    elevated.requires_elevation =
        ElevationPlan::for_command(&profile, "rm", &["-f", "/var/cache/x"], "Elevated");

    let mut active_pid = make_item(
        "active-pid",
        root.join("active.bin"),
        Some(root.clone()),
        CleanerCategory::Browser,
        RiskLevel::Safe,
        512,
    );
    active_pid.active_pids = vec![4242];

    let mut active_project = make_item(
        "active-project",
        root.join("proj.bin"),
        Some(root),
        CleanerCategory::DevProject,
        RiskLevel::Safe,
        512,
    );
    active_project.activity = Some(ProjectActivityStatus::Active { pids: vec![9001] });

    let (accepted, skipped) = filter_smart_care_safe_items(&[
        safe.clone(),
        moderate,
        caution,
        elevated,
        active_pid,
        active_project,
    ]);

    assert_eq!(skipped, 5);
    assert_eq!(accepted.len(), 1);
    assert_eq!(accepted[0].id, safe.id);
}

#[tokio::test]
async fn smart_care_real_backend_read_only_and_defense_in_depth() {
    let tmp = TempDir::new().expect("tempdir");
    let home = tmp.path().to_path_buf();
    let paths = StandardPaths::for_home(home.clone());
    let cache_root = home.join(".cache/test-smart-care");
    std::fs::create_dir_all(&cache_root).expect("mkdir");

    let safe_file = cache_root.join("safe.tmp");
    let caution_file = cache_root.join("caution.db");
    let moderate_file = cache_root.join("moderate.tar");
    let elevated_file = cache_root.join("elevated.log");
    let active_file = cache_root.join("active.lock");
    for f in [
        &safe_file,
        &caution_file,
        &moderate_file,
        &elevated_file,
        &active_file,
    ] {
        std::fs::write(f, b"broomie-test-payload").expect("write file");
    }

    let profile = linux_user_profile();
    let safe_item = make_item(
        "safe.item",
        safe_file.clone(),
        Some(cache_root.clone()),
        CleanerCategory::System,
        RiskLevel::Safe,
        20,
    );
    let caution_item = make_item(
        "caution.smuggled",
        caution_file.clone(),
        Some(cache_root.clone()),
        CleanerCategory::Privacy,
        RiskLevel::Caution,
        20,
    );
    let moderate_item = make_item(
        "moderate.smuggled",
        moderate_file.clone(),
        Some(cache_root.clone()),
        CleanerCategory::DevProject,
        RiskLevel::Moderate,
        20,
    );
    let mut elevated_item = make_item(
        "elevated.smuggled",
        elevated_file.clone(),
        Some(cache_root.clone()),
        CleanerCategory::System,
        RiskLevel::Safe,
        20,
    );
    elevated_item.requires_elevation =
        ElevationPlan::for_command(&profile, "rm", &["-f"], "Elevated");
    let mut active_item = make_item(
        "active.smuggled",
        active_file.clone(),
        Some(cache_root.clone()),
        CleanerCategory::Browser,
        RiskLevel::Safe,
        20,
    );
    active_item.active_pids = vec![1];

    // 1. Read-only backend permits RunSmartCareScan and rejects ApplySmartCareSafe.
    let ro_backend = RealCoreBackend::with_context(
        profile.clone(),
        paths.clone(),
        BroomieConfig::default(),
        None,
    )
    .expect("ro backend")
    .with_read_only(true);

    let ro_scan_evs = dispatch(&ro_backend, CoreCommand::RunSmartCareScan).await;
    assert!(
        ro_scan_evs
            .iter()
            .any(|ev| matches!(ev, CoreEvent::SmartCareReady(_))),
        "expected SmartCareReady in read-only mode, got {ro_scan_evs:?}"
    );

    let (tx, _rx) = mpsc::channel(8);
    let ro_apply_err = ro_backend
        .execute(
            CoreCommand::ApplySmartCareSafe {
                items: vec![safe_item.clone()],
                dry_run: true,
            },
            tx,
            CancellationToken::new(),
        )
        .await
        .expect_err("ApplySmartCareSafe must fail on read_only backend");
    assert!(matches!(ro_apply_err, BroomieError::ReadOnly(_)));
    assert!(safe_file.exists(), "read_only rejection must not delete");

    // 2. Writable backend with StorageDb rejects smuggled Caution/Moderate/Elevated/Active items
    // and executes only Safe items via SafetyGuard + SQLite audit log.
    let db = StorageDb::open(&paths.broomie_telemetry_db()).expect("open db");
    let rw_backend =
        RealCoreBackend::with_context(profile, paths, BroomieConfig::default(), Some(db))
            .expect("rw backend");

    let smuggled = vec![
        safe_item,
        caution_item,
        moderate_item,
        elevated_item,
        active_item,
    ];

    // Dry-run first: leaves safe_file intact and skips 4 smuggled items.
    let dry_evs = dispatch(
        &rw_backend,
        CoreCommand::ApplySmartCareSafe {
            items: smuggled.clone(),
            dry_run: true,
        },
    )
    .await;
    let dry_res = dry_evs
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::SmartCareApplied(res) => Some(res),
            _ => None,
        })
        .expect("SmartCareApplied dry-run");
    assert!(dry_res.dry_run);
    assert_eq!(dry_res.skipped_non_safe_or_elevated, 4);
    assert_eq!(dry_res.clean_summary.mode, DeletionMode::DryRun);
    assert_eq!(dry_res.clean_summary.succeeded_count, 1);
    assert!(safe_file.exists());

    // Real Trash execution: deletes/trashes ONLY safe_file (or removes it); smuggled files remain.
    let apply_evs = dispatch(
        &rw_backend,
        CoreCommand::ApplySmartCareSafe {
            items: smuggled,
            dry_run: false,
        },
    )
    .await;
    let apply_res = apply_evs
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::SmartCareApplied(res) => Some(res),
            _ => None,
        })
        .expect("SmartCareApplied");
    assert!(!apply_res.dry_run);
    assert_eq!(apply_res.skipped_non_safe_or_elevated, 4);
    assert_eq!(apply_res.clean_summary.mode, DeletionMode::Trash);
    assert_eq!(apply_res.clean_summary.outcomes.len(), 1);
    assert_eq!(apply_res.clean_summary.outcomes[0].item_id, "safe.item");
    assert!(caution_file.exists(), "Caution item must NEVER be touched");
    assert!(
        moderate_file.exists(),
        "Moderate item must NEVER be touched"
    );
    assert!(
        elevated_file.exists(),
        "Elevated item must NEVER be touched"
    );
    assert!(active_file.exists(), "Active item must NEVER be touched");

    let audits = rw_backend
        .storage()
        .expect("storage")
        .list_audit_logs(10)
        .expect("list audits");
    assert!(!audits.is_empty());
    assert!(
        audits
            .iter()
            .all(|a| !a.path.contains("caution.db") && !a.path.contains("elevated.log")),
        "smuggled items must never reach execution/audit: {audits:?}"
    );
}

#[tokio::test]
async fn smart_care_mock_backend_scan_and_apply() {
    let mock = MockCoreBackend::new();

    let scan_evs = dispatch(&mock, CoreCommand::RunSmartCareScan).await;
    let report = scan_evs
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::SmartCareReady(r) => Some(r),
            _ => None,
        })
        .expect("SmartCareReady");

    assert!(report.pre_health.is_some());
    assert!(!report.safe_clean_items.is_empty());
    assert!(
        report
            .safe_clean_items
            .iter()
            .all(|i| i.risk == RiskLevel::Safe
                && i.requires_elevation.is_none()
                && i.active_pids.is_empty())
    );
    assert!(report.skipped_non_safe_count >= 3);
    assert!(report.agent_anomalies >= 2);
    assert_eq!(report.hygiene_count, 2);

    // Attempt to smuggle a Caution item alongside a Safe item.
    let mut smuggled = report.safe_clean_items.clone();
    smuggled.push(make_item(
        "smuggled.caution",
        PathBuf::from("/tmp/mock-caution"),
        None,
        CleanerCategory::Privacy,
        RiskLevel::Caution,
        9999,
    ));

    let apply_evs = dispatch(
        &mock,
        CoreCommand::ApplySmartCareSafe {
            items: smuggled,
            dry_run: true,
        },
    )
    .await;
    let applied = apply_evs
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::SmartCareApplied(r) => Some(r),
            _ => None,
        })
        .expect("SmartCareApplied");

    assert!(applied.dry_run);
    assert_eq!(applied.skipped_non_safe_or_elevated, 1);
    assert_eq!(
        applied.clean_summary.succeeded_count,
        report.safe_clean_items.len()
    );
    assert!(applied.post_health.is_some());
}

#[test]
fn hygiene_config_defaults_and_item_selection_contracts() {
    let cfg = BroomieConfig::default();
    assert_eq!(cfg.hygiene_profiles, default_hygiene_profiles());
    assert_eq!(cfg.hygiene_profiles.len(), 4);
    assert!(cfg.hygiene_profiles.iter().all(|p| !p.enabled));
    let names: Vec<&str> = cfg
        .hygiene_profiles
        .iter()
        .map(|p| p.name.as_str())
        .collect();
    assert_eq!(
        names,
        vec![
            "daily-safe",
            "weekly-dev",
            "privacy-safe",
            "dev-cache-sweep"
        ]
    );
    assert_eq!(cfg.hygiene_profiles[0].interval_hours, 24);
    assert_eq!(cfg.hygiene_profiles[1].interval_hours, 168);
    assert_eq!(cfg.hygiene_profiles[2].interval_hours, 168);
    assert_eq!(cfg.hygiene_profiles[3].interval_hours, 72);
    assert!(cfg.hygiene_profiles[3].permanent_delete);
    assert_eq!(cfg.hygiene_profiles[3].stale_days, Some(7));

    // Legacy TOML without hygiene_profiles deserializes with defaults.
    let legacy: BroomieConfig = toml::from_str("idle_days = 7\n").expect("parse legacy");
    assert_eq!(legacy.hygiene_profiles.len(), 4);
    assert!(legacy.hygiene_profiles.iter().all(|p| !p.enabled));

    let root = PathBuf::from("/tmp/hygiene-select");
    let sys_small = make_item(
        "sys.small",
        root.join("sys1"),
        Some(root.clone()),
        CleanerCategory::System,
        RiskLevel::Safe,
        400,
    );
    let browser_fit = make_item(
        "browser.fit",
        root.join("br1"),
        Some(root.clone()),
        CleanerCategory::Browser,
        RiskLevel::Safe,
        500,
    );
    let browser_too_big = make_item(
        "browser.big",
        root.join("br2"),
        Some(root.clone()),
        CleanerCategory::Browser,
        RiskLevel::Safe,
        800,
    );
    let sys_moderate = make_item(
        "sys.moderate",
        root.join("sys2"),
        Some(root.clone()),
        CleanerCategory::System,
        RiskLevel::Moderate,
        100,
    );
    let dev_wrong_cat = make_item(
        "dev.safe",
        root.join("dev1"),
        Some(root.clone()),
        CleanerCategory::DevGlobal,
        RiskLevel::Safe,
        100,
    );
    let mut app_elevated = make_item(
        "app.elevated",
        root.join("app1"),
        Some(root.clone()),
        CleanerCategory::App,
        RiskLevel::Safe,
        100,
    );
    app_elevated.requires_elevation =
        ElevationPlan::for_command(&linux_user_profile(), "rm", &["-f"], "Elevated");
    let mut app_active = make_item(
        "app.active",
        root.join("app2"),
        Some(root),
        CleanerCategory::App,
        RiskLevel::Safe,
        100,
    );
    app_active.active_pids = vec![88];

    let profile = HygieneProfile {
        name: "daily-safe".to_string(),
        description: "Test".to_string(),
        enabled: true,
        interval_hours: 24,
        categories: vec![
            CleanerCategory::System,
            CleanerCategory::Browser,
            CleanerCategory::App,
        ],
        max_bytes_per_run: Some(1000),
        dry_run_only: false,
        permanent_delete: false,
        stale_days: None,
        run_hour: None,
        run_weekday: None,
    };

    let selected = select_hygiene_items(
        &[
            sys_small,
            browser_too_big,
            browser_fit,
            sys_moderate,
            dev_wrong_cat,
            app_elevated,
            app_active,
        ],
        &profile,
    );
    let selected_ids: Vec<&str> = selected.iter().map(|i| i.id.as_str()).collect();
    assert_eq!(selected_ids, vec!["sys.small", "browser.fit"]);
    let total_bytes: u64 = selected.iter().map(|i| i.size_bytes).sum();
    assert!(total_bytes <= 1000);
}

#[test]
fn hygiene_timer_rendering_and_injection_rejection() {
    let bin = Path::new("/usr/local/bin/broomie");

    let svc = render_systemd_hygiene_service(bin, "daily-safe");
    assert!(svc.contains("Type=oneshot"));
    assert!(svc.contains("\"/usr/local/bin/broomie\" hygiene run daily-safe"));

    let tmr = render_systemd_hygiene_timer("daily-safe", 24);
    assert!(tmr.contains("OnUnitActiveSec=24h"));
    assert!(tmr.contains("WantedBy=timers.target"));

    let plist = render_launchd_hygiene_plist(bin, "weekly-dev", 168);
    assert!(plist.contains("<string>com.broomie.hygiene.weekly-dev</string>"));
    assert!(plist.contains("<integer>604800</integer>"));
    assert!(plist.contains("<string>weekly-dev</string>"));

    let schtasks_hourly = render_schtasks_hygiene_args(bin, "daily-safe", 6);
    assert!(schtasks_hourly.contains(&"HOURLY".to_string()));
    assert!(schtasks_hourly.contains(&"6".to_string()));

    let schtasks_daily = render_schtasks_hygiene_args(bin, "daily-safe", 24);
    assert!(schtasks_daily.contains(&"DAILY".to_string()));
    assert!(schtasks_daily.contains(&"1".to_string()));

    // Profile-name injection rejection across install & uninstall.
    let tmp = TempDir::new().expect("tempdir");
    let paths = StandardPaths::for_home(tmp.path().to_path_buf());
    let linux_prof = linux_user_profile();
    let runner = RecordingTimerRunner::default();

    for bad_name in [
        "",
        "../escape",
        "bad name",
        "semi;rm -rf /",
        "newline\nExecStart=/bin/sh",
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", // 33 chars
    ] {
        assert!(
            install_hygiene_timer(&linux_prof, &paths, bad_name, 24).is_err(),
            "install must reject `{bad_name}`"
        );
        assert!(
            uninstall_hygiene_timer(&linux_prof, &paths, bad_name).is_err(),
            "uninstall must reject `{bad_name}`"
        );
    }

    let status =
        install_hygiene_timer_with_runner(&linux_prof, &paths, "daily-safe", 24, bin, &runner)
            .expect("install valid hygiene timer");
    assert!(status.installed);
    assert_eq!(status.interval_minutes, Some(24 * 60));
    let timer_unit = status.unit_path.expect("unit path");
    assert!(timer_unit.is_file());

    let uninstalled =
        uninstall_hygiene_timer_with_runner(&linux_prof, &paths, "daily-safe", &runner)
            .expect("uninstall valid hygiene timer");
    assert!(!uninstalled.installed);
    assert!(!timer_unit.exists());
}

#[tokio::test]
async fn hygiene_profile_command_runs_on_mock_backend() {
    let mock = MockCoreBackend::new();
    let evs = dispatch(
        &mock,
        CoreCommand::RunHygieneProfile {
            profile_name: "daily-safe".to_string(),
            dry_run: true,
            scheduled: false,
        },
    )
    .await;

    let (name, summary) = evs
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::HygieneProfileCompleted {
                profile_name,
                summary,
            } => Some((profile_name, summary)),
            _ => None,
        })
        .expect("HygieneProfileCompleted");

    assert_eq!(name, "daily-safe");
    assert_eq!(summary.mode, DeletionMode::DryRun);
    // Mock has Safe items in System, Browser, and App (3 items); Moderate/Caution excluded.
    assert_eq!(summary.succeeded_count, 3);

    // Mock SetHygieneSchedule enables dev-cache-sweep and runs live in Permanent mode.
    let sched_evs = dispatch(
        &mock,
        CoreCommand::SetHygieneSchedule {
            profile_name: "dev-cache-sweep".to_string(),
            enabled: true,
            interval_hours: 72,
            stale_days: Some(3),
            run_hour: None,
            run_weekday: None,
        },
    )
    .await;
    assert!(sched_evs.iter().any(|ev| matches!(
        ev,
        CoreEvent::ConfigUpdated(cfg)
            if cfg.hygiene_profiles.iter().any(|p| p.name == "dev-cache-sweep" && p.enabled && p.interval_hours == 72 && p.stale_days == Some(3))
    )));
    assert!(sched_evs.iter().any(|ev| matches!(
        ev,
        CoreEvent::HygieneTimerUpdated { profile_name, status }
            if profile_name == "dev-cache-sweep" && status.installed && status.active == Some(true)
    )));

    let sweep_evs = dispatch(
        &mock,
        CoreCommand::RunHygieneProfile {
            profile_name: "dev-cache-sweep".to_string(),
            dry_run: false,
            scheduled: false,
        },
    )
    .await;
    let sweep_summary = sweep_evs
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::HygieneProfileCompleted {
                profile_name,
                summary,
            } if profile_name == "dev-cache-sweep" => Some(summary),
            _ => None,
        })
        .expect("dev-cache-sweep summary");
    assert_eq!(sweep_summary.mode, DeletionMode::Permanent);
    assert!(sweep_summary.succeeded_count >= 2);

    // Mock dev-cache-sweep only ever selects Safe items; Moderate Rust target artifacts and
    // non-Safe items must never appear in the outcomes even though they are in the fixture.
    let unsafe_outcome = sweep_summary
        .outcomes
        .iter()
        .find(|o| o.item_id == "dev.project:stale_rust" || o.item_id == "dev.project:recent_node");
    assert!(
        unsafe_outcome.is_none(),
        "scheduled sweep must never delete Moderate project artifacts: {unsafe_outcome:?}"
    );
}

#[tokio::test]
async fn set_hygiene_profile_categories_validates_and_persists() {
    use broomie_core::HYGIENE_SCHEDULE_CATEGORIES;
    use broomie_core::normalize_hygiene_categories;

    assert!(normalize_hygiene_categories(&[]).is_err());
    assert!(
        normalize_hygiene_categories(&[
            CleanerCategory::Remnant,
            CleanerCategory::Duplicate,
            CleanerCategory::Disk,
        ])
        .is_err()
    );
    assert_eq!(
        normalize_hygiene_categories(&[
            CleanerCategory::AiAgent,
            CleanerCategory::System,
            CleanerCategory::System,
        ])
        .expect("normalize"),
        vec![CleanerCategory::System, CleanerCategory::AiAgent]
    );
    assert_eq!(HYGIENE_SCHEDULE_CATEGORIES.len(), 7);

    // Mock backend rejects invalid selections and persists valid ones.
    let mock = MockCoreBackend::new();
    let (tx_bad, _rx_bad) = mpsc::channel(4);
    let bad = mock
        .execute(
            CoreCommand::SetHygieneProfileCategories {
                profile_name: "daily-safe".to_string(),
                categories: vec![CleanerCategory::Remnant],
            },
            tx_bad,
            CancellationToken::new(),
        )
        .await;
    assert!(bad.is_err());

    let evs = dispatch(
        &mock,
        CoreCommand::SetHygieneProfileCategories {
            profile_name: "daily-safe".to_string(),
            categories: vec![CleanerCategory::DevProject, CleanerCategory::System],
        },
    )
    .await;
    assert!(evs.iter().any(|ev| matches!(
        ev,
        CoreEvent::ConfigUpdated(cfg)
            if cfg
                .hygiene_profiles
                .iter()
                .find(|p| p.name == "daily-safe")
                .is_some_and(|p| p.categories == vec![CleanerCategory::System, CleanerCategory::DevProject])
    )));
    let mock_prof = mock
        .config()
        .hygiene_profiles
        .into_iter()
        .find(|p| p.name == "daily-safe")
        .expect("daily-safe");
    assert_eq!(
        mock_prof.categories,
        vec![CleanerCategory::System, CleanerCategory::DevProject]
    );

    // Real backend persists normalized categories to config.toml.
    let tmp = TempDir::new().expect("tempdir");
    let paths = StandardPaths::for_home(tmp.path().join("home"));
    let backend = RealCoreBackend::with_context(
        linux_user_profile(),
        paths.clone(),
        BroomieConfig::default(),
        None,
    )
    .expect("real backend");
    let real_evs = dispatch(
        &backend,
        CoreCommand::SetHygieneProfileCategories {
            profile_name: "dev-cache-sweep".to_string(),
            categories: vec![CleanerCategory::AiAgent, CleanerCategory::DevGlobal],
        },
    )
    .await;
    assert!(real_evs.iter().any(|ev| matches!(
        ev,
        CoreEvent::ConfigUpdated(cfg)
            if cfg
                .hygiene_profiles
                .iter()
                .find(|p| p.name == "dev-cache-sweep")
                .is_some_and(|p| p.categories == vec![CleanerCategory::DevGlobal, CleanerCategory::AiAgent])
    )));
    let saved = BroomieConfig::load_or_default(&paths).expect("reload");
    let saved_prof = saved
        .hygiene_profiles
        .into_iter()
        .find(|p| p.name == "dev-cache-sweep")
        .expect("saved dev-cache-sweep");
    assert_eq!(
        saved_prof.categories,
        vec![CleanerCategory::DevGlobal, CleanerCategory::AiAgent]
    );
}

struct RecordingHygieneCliRunner {
    available: Vec<&'static str>,
    calls: std::sync::Mutex<Vec<(String, Vec<String>)>>,
}

impl RecordingHygieneCliRunner {
    fn new(available: Vec<&'static str>) -> Self {
        Self {
            available,
            calls: std::sync::Mutex::new(Vec::new()),
        }
    }

    fn take_calls(&self) -> Vec<(String, Vec<String>)> {
        match self.calls.lock() {
            Ok(mut guard) => std::mem::take(&mut *guard),
            Err(poisoned) => std::mem::take(&mut *poisoned.into_inner()),
        }
    }
}

impl broomie_core::HygieneCliRunner for RecordingHygieneCliRunner {
    fn is_available(&self, program: &str) -> bool {
        self.available.contains(&program)
    }

    fn run(
        &self,
        program: &str,
        args: &[&str],
        _cancel: &CancellationToken,
    ) -> Result<String, BroomieError> {
        let mut guard = match self.calls.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        guard.push((
            program.to_string(),
            args.iter().map(|s| (*s).to_string()).collect(),
        ));
        Ok(String::new())
    }
}

fn backdate_path(path: &Path, days_ago: u64) {
    let ts = std::time::SystemTime::now()
        - std::time::Duration::from_secs(days_ago.saturating_mul(86_400) + 3600);
    #[cfg(unix)]
    if path.is_dir() {
        let stamp = chrono::DateTime::<chrono::Utc>::from(ts)
            .format("%Y%m%d%H%M.%S")
            .to_string();
        let Ok(status) = std::process::Command::new("touch")
            .env("TZ", "UTC")
            .args(["-t", &stamp])
            .arg(path)
            .status()
        else {
            panic!("invoke touch for {}", path.display());
        };
        assert!(status.success(), "touch -t failed for {}", path.display());
        return;
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;

        const FILE_WRITE_ATTRIBUTES: u32 = 0x0100;
        const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
        let Ok(file) = std::fs::File::options()
            .access_mode(FILE_WRITE_ATTRIBUTES)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
            .open(path)
        else {
            panic!("open path for mtime: {}", path.display());
        };
        assert!(
            file.set_times(std::fs::FileTimes::new().set_modified(ts))
                .is_ok(),
            "set_times failed for {}",
            path.display()
        );
    }
    #[cfg(not(windows))]
    {
        let Ok(file) = std::fs::File::options().write(true).open(path) else {
            panic!("open file for mtime: {}", path.display());
        };
        assert!(
            file.set_times(std::fs::FileTimes::new().set_modified(ts))
                .is_ok(),
            "set_times failed for {}",
            path.display()
        );
    }
}

#[tokio::test]
async fn dev_cache_sweep_executes_permanent_delete_never_trash_and_respects_guardrails() {
    use std::sync::Arc;

    let tmp = TempDir::new().expect("tempdir");
    let home = tmp.path().join("home");
    std::fs::create_dir_all(&home).expect("mkdir home");
    let paths = StandardPaths::for_home(home.clone());
    let profile = linux_user_profile();

    // 1. Stale Zig project cache (10d old) + fresh Zig project cache (now)
    let stale_zig_proj = home.join("code/zig-old");
    let stale_zig_cache = stale_zig_proj.join(".zig-cache/o");
    std::fs::create_dir_all(&stale_zig_cache).expect("mkdir stale zig");
    let stale_zig_file = stale_zig_cache.join("obj.o");
    std::fs::write(stale_zig_proj.join("build.zig"), b"// zig").expect("write build.zig");
    std::fs::write(&stale_zig_file, vec![0xAAu8; 4096]).expect("write zig obj");
    backdate_path(&stale_zig_file, 10);
    backdate_path(&stale_zig_cache, 10);
    backdate_path(&stale_zig_proj.join(".zig-cache"), 10);

    let fresh_zig_proj = home.join("code/zig-fresh");
    let fresh_zig_cache = fresh_zig_proj.join(".zig-cache/o");
    std::fs::create_dir_all(&fresh_zig_cache).expect("mkdir fresh zig");
    std::fs::write(fresh_zig_proj.join("build.zig"), b"// zig").expect("write build.zig");
    std::fs::write(fresh_zig_cache.join("fresh.o"), vec![0xBBu8; 2048]).expect("write fresh zig");

    // 2. Stale Moonrepo & Turborepo caches (10d old) + fresh Turborepo cache (now)
    let moon_proj = home.join("code/moon-repo");
    let moon_cache = moon_proj.join(".moon/cache/outputs");
    std::fs::create_dir_all(&moon_cache).expect("mkdir moon");
    std::fs::write(moon_proj.join("moon.yml"), b"projects: {}\n").expect("write moon.yml");
    let moon_file = moon_cache.join("hash.tar");
    std::fs::write(&moon_file, vec![0xCCu8; 4096]).expect("write moon cache");
    backdate_path(&moon_file, 10);
    backdate_path(&moon_cache, 10);
    backdate_path(&moon_proj.join(".moon/cache"), 10);

    let stale_turbo_proj = home.join("code/turbo-old");
    let stale_turbo_cache = stale_turbo_proj.join(".turbo/cache");
    std::fs::create_dir_all(&stale_turbo_cache).expect("mkdir stale turbo");
    std::fs::write(stale_turbo_proj.join("turbo.json"), b"{}\n").expect("write turbo.json");
    let turbo_hash = stale_turbo_cache.join("abc123.tar.zst");
    std::fs::write(&turbo_hash, vec![0xCDu8; 4096]).expect("write stale turbo cache");
    backdate_path(&turbo_hash, 10);
    backdate_path(&stale_turbo_cache, 10);

    let fresh_turbo_proj = home.join("code/turbo-fresh");
    let fresh_turbo_cache = fresh_turbo_proj.join(".turbo/cache");
    std::fs::create_dir_all(&fresh_turbo_cache).expect("mkdir fresh turbo");
    std::fs::write(fresh_turbo_proj.join("turbo.json"), b"{}\n").expect("write turbo.json");
    std::fs::write(fresh_turbo_cache.join("new456.tar.zst"), vec![0xCEu8; 2048])
        .expect("write fresh turbo cache");

    // 3. Rust target with stale incremental dir (10d) + fresh incremental dir (now) + Cargo.toml
    let rust_proj = home.join("code/rust-app");
    let rust_old_inc = rust_proj.join("target/debug/incremental/old_crate-abc");
    let rust_fresh_inc = rust_proj.join("target/debug/incremental/new_crate-xyz");
    std::fs::create_dir_all(&rust_old_inc).expect("mkdir rust old inc");
    std::fs::create_dir_all(&rust_fresh_inc).expect("mkdir rust fresh inc");
    std::fs::write(rust_proj.join("Cargo.toml"), b"[package]\nname = \"app\"\n").expect("Cargo");
    let old_dep = rust_old_inc.join("s-1.dep");
    std::fs::write(&old_dep, vec![0xDDu8; 4096]).expect("write old inc");
    std::fs::write(rust_fresh_inc.join("s-2.dep"), vec![0xEEu8; 1024]).expect("write fresh inc");
    backdate_path(&old_dep, 10);
    backdate_path(&rust_old_inc, 10);

    // 4. Global dev caches (mise cache + zig global cache)
    let mise_cache = home.join(".cache/mise");
    std::fs::create_dir_all(&mise_cache).expect("mkdir mise cache");
    std::fs::write(mise_cache.join("index.json"), vec![0x11u8; 1024]).expect("write mise cache");
    let zig_global = home.join(".cache/zig/z");
    std::fs::create_dir_all(&zig_global).expect("mkdir zig global");
    std::fs::write(zig_global.join("artifact.bin"), vec![0x22u8; 1024]).expect("write zig global");

    // 5. Antigravity CLI scratch: stale (>48h) cleaned, fresh (<1h) preserved, artifacts/DB untouched!
    let brain_old = home.join(".gemini/antigravity-cli/brain/conv-old");
    let brain_old_scratch = brain_old.join("scratch");
    std::fs::create_dir_all(&brain_old_scratch).expect("mkdir old scratch");
    let old_scratch_file = brain_old_scratch.join("tmp.txt");
    std::fs::write(&old_scratch_file, vec![0x33u8; 1024]).expect("write old scratch");
    backdate_path(&old_scratch_file, 2);
    backdate_path(&brain_old_scratch, 2);
    let artifact_md = brain_old.join("plan.md");
    std::fs::write(&artifact_md, b"# Keep Artifact\n").expect("write plan.md");

    let brain_fresh_scratch = home.join(".gemini/antigravity-cli/brain/conv-active/scratch");
    std::fs::create_dir_all(&brain_fresh_scratch).expect("mkdir fresh scratch");
    std::fs::write(brain_fresh_scratch.join("live.txt"), b"active").expect("write fresh scratch");

    let conv_db = home.join(".gemini/antigravity-cli/conversations/main.db");
    std::fs::create_dir_all(conv_db.parent().expect("parent")).expect("mkdir conv");
    std::fs::write(&conv_db, b"SQLite format 3\0").expect("write db");

    let cli_runner = Arc::new(RecordingHygieneCliRunner::new(vec!["mise", "go"]));
    let timer_runner = Arc::new(RecordingTimerRunner::default());

    let mut cfg = BroomieConfig::default();
    cfg.pre_mutation_policy.preferred_provider = Some(PreMutationSnapshotProvider::CowVault);
    let backend = RealCoreBackend::with_context(profile, paths.clone(), cfg, None)
        .expect("real backend")
        .with_process_backends(
            Arc::new(broomie_platform::MockProcessBackend::new(
                Vec::new(),
                std::process::id(),
            )),
            Arc::new(broomie_platform::MockProcessBackend::new(
                Vec::new(),
                std::process::id(),
            )),
        )
        .with_hygiene_cli_runner(cli_runner.clone())
        .with_timer_runner(timer_runner);

    // A) Dry-Run works even before enabling schedule and mutates ZERO files/CLI tools!
    let dry_evs = dispatch(
        &backend,
        CoreCommand::RunHygieneProfile {
            profile_name: "dev-cache-sweep".to_string(),
            dry_run: true,
            scheduled: false,
        },
    )
    .await;
    let dry_summary = dry_evs
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::HygieneProfileCompleted {
                profile_name,
                summary,
            } if profile_name == "dev-cache-sweep" => Some(summary),
            _ => None,
        })
        .expect("dry summary");
    assert_eq!(dry_summary.mode, DeletionMode::DryRun);
    assert!(dry_summary.succeeded_count >= 4);
    assert!(
        cli_runner.take_calls().is_empty(),
        "dry-run must never invoke CLI tools"
    );
    assert!(stale_zig_proj.join(".zig-cache").exists());
    assert!(rust_old_inc.exists());
    assert!(brain_old_scratch.exists());

    // B) Enable schedule via SetHygieneSchedule (daily 24h) -> installs timer + persists config
    let sched_evs = dispatch(
        &backend,
        CoreCommand::SetHygieneSchedule {
            profile_name: "dev-cache-sweep".to_string(),
            enabled: true,
            interval_hours: 24,
            stale_days: Some(7),
            run_hour: None,
            run_weekday: None,
        },
    )
    .await;
    assert!(sched_evs.iter().any(|ev| matches!(
        ev,
        CoreEvent::HygieneTimerUpdated { profile_name, status }
            if profile_name == "dev-cache-sweep" && status.installed && status.interval_minutes == Some(24 * 60)
    )));
    let disk_cfg = BroomieConfig::load_or_default(&paths).expect("reload saved cfg");
    let saved_prof = disk_cfg
        .hygiene_profiles
        .iter()
        .find(|p| p.name == "dev-cache-sweep")
        .expect("saved profile");
    assert!(saved_prof.enabled);
    assert_eq!(saved_prof.interval_hours, 24);

    // C) Live Run -> Permanent Delete (NOT Trash!) + invokes `mise prune -y` & `go clean -cache`
    let live_evs = dispatch(
        &backend,
        CoreCommand::RunHygieneProfile {
            profile_name: "dev-cache-sweep".to_string(),
            dry_run: false,
            scheduled: false,
        },
    )
    .await;
    let live_summary = live_evs
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::HygieneProfileCompleted {
                profile_name,
                summary,
            } if profile_name == "dev-cache-sweep" => Some(summary),
            _ => None,
        })
        .expect("live summary");
    assert_eq!(live_summary.mode, DeletionMode::Permanent);
    assert_eq!(live_summary.failed_count, 0);

    let cli_calls = cli_runner.take_calls();
    assert!(
        cli_calls
            .iter()
            .any(|(p, a)| p == "mise" && a == &vec!["prune", "-y"])
    );
    assert!(
        cli_calls
            .iter()
            .any(|(p, a)| p == "go" && a == &vec!["clean", "-cache"])
    );

    // Stale targets are permanently deleted (and Trash remains untouched)
    assert!(!stale_zig_proj.join(".zig-cache").exists());
    assert!(!moon_proj.join(".moon/cache").exists());
    assert!(!stale_turbo_proj.join(".turbo/cache").exists());
    assert!(
        stale_turbo_proj.join("turbo.json").exists(),
        "turbo.json manifest preserved"
    );
    assert!(
        rust_old_inc.exists(),
        "Moderate Rust cargo artifacts must never be auto-deleted by scheduled cleanup"
    );
    assert!(!mise_cache.exists());
    assert!(!home.join(".cache/zig").exists());
    assert!(!brain_old_scratch.exists());
    assert!(
        stale_zig_proj.join("build.zig").exists(),
        "source/manifest preserved"
    );
    assert!(
        rust_proj.join("Cargo.toml").exists(),
        "Cargo.toml preserved"
    );

    // Recent caches, artifacts, and DBs remain untouched!
    assert!(
        fresh_zig_proj.join(".zig-cache").exists(),
        "recent .zig-cache preserved"
    );
    assert!(
        fresh_turbo_proj.join(".turbo/cache").exists(),
        "recent .turbo/cache preserved"
    );
    assert!(rust_fresh_inc.exists(), "recent incremental preserved");
    assert!(
        brain_fresh_scratch.exists(),
        "active <24h scratch preserved"
    );
    assert!(
        artifact_md.exists(),
        "brain/*.md artifact must NEVER be touched"
    );
    assert!(conv_db.exists(), "conversations/*.db must NEVER be touched");

    // TimerStatus now reports last_run_at
    let status_evs = dispatch(
        &backend,
        CoreCommand::HygieneTimerStatus {
            profile_name: "dev-cache-sweep".to_string(),
        },
    )
    .await;
    assert!(status_evs.iter().any(|ev| matches!(
        ev,
        CoreEvent::HygieneTimerUpdated { profile_name, status }
            if profile_name == "dev-cache-sweep" && status.installed && status.last_run_at.is_some()
    )));

    // D) Missing `mise` & `go` binaries gracefully skip without errors
    let backend_no_tools =
        RealCoreBackend::with_context(linux_user_profile(), paths, disk_cfg, None)
            .expect("backend no tools")
            .with_hygiene_cli_runner(Arc::new(RecordingHygieneCliRunner::new(Vec::new())));
    let no_tool_evs = dispatch(
        &backend_no_tools,
        CoreCommand::RunHygieneProfile {
            profile_name: "dev-cache-sweep".to_string(),
            dry_run: false,
            scheduled: false,
        },
    )
    .await;
    let no_tool_sum = no_tool_evs
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::HygieneProfileCompleted { summary, .. } => Some(summary),
            _ => None,
        })
        .expect("no-tool summary");
    assert_eq!(no_tool_sum.failed_count, 0);
    assert!(no_tool_sum.skipped_count >= 2);
}

#[test]
fn wsl_vhdx_compaction_optimizer_checks_sparse_vhd_and_warns_on_shutdown() {
    assert!(parse_wslconfig_sparse_vhd("[wsl2]\nsparseVhd=true\n"));
    assert!(parse_wslconfig_sparse_vhd(
        "[experimental]\nautoMemoryReclaim=gradual\n[WSL2]\n# comment\n  sparsevhd = TRUE ; inline\n"
    ));
    assert!(!parse_wslconfig_sparse_vhd("[wsl2]\nsparseVhd=false\n"));
    assert!(!parse_wslconfig_sparse_vhd("[other]\nsparseVhd=true\n"));

    let small_vhdx = vec![(PathBuf::from("C:\\wsl\\ext4.vhdx"), 4 * 1024 * 1024 * 1024)];
    assert!(build_wsl_vhdx_recommendation(&small_vhdx, false).is_none());

    let big_path = PathBuf::from(r"C:\Users\alice\AppData\Local\Docker\wsl\disk\docker_data.vhdx");
    let big_vhdx = vec![(big_path.clone(), 42 * 1024 * 1024 * 1024)];
    let rec = build_wsl_vhdx_recommendation(&big_vhdx, false).expect("should recommend compaction");

    assert_eq!(rec.id, "opt.vm.wsl_vhdx_compact");
    assert_eq!(rec.category, OptimizationCategory::Virtualization);
    assert_eq!(rec.severity, OptimizationSeverity::Warning);
    assert_eq!(rec.risk, OptimizationRisk::Caution);

    let evidence_joined = rec.summary.evidence.join("\n");
    assert!(evidence_joined.contains("docker_data.vhdx"));
    assert!(evidence_joined.contains("sparseVhd"));

    let rollback = rec
        .summary
        .rollback_note
        .as_deref()
        .expect("rollback note required");
    assert!(rollback.contains("wsl --shutdown"));
    assert!(rollback.contains("terminates ALL active WSL2 distributions"));

    match &rec.action {
        OptimizationAction::Advisory { manual_steps, .. } => {
            let steps_joined = manual_steps.join("\n");
            assert!(steps_joined.contains("wsl --shutdown"));
            assert!(steps_joined.contains("Optimize-VHD"));
            assert!(steps_joined.contains("diskpart"));
            assert!(steps_joined.contains("--set-sparse true"));
        }
        other => panic!("expected Advisory action to protect active WSL sessions, got {other:?}"),
    }

    // Verify rule registration & Windows-only support gating.
    let reg = OptimizationRegistry::with_builtins();
    let win_prof = windows_user_profile();
    let linux_prof = linux_user_profile();
    let rule = reg
        .rules()
        .iter()
        .find(|r| r.id() == "opt.vm.wsl_vhdx_compact")
        .expect("opt.vm.wsl_vhdx_compact registered");
    assert!(rule.is_supported(&win_prof));
    assert!(!rule.is_supported(&linux_prof));

    // Also inspect synthetic Windows home tempdir with no VHDX files -> 0 recommendations.
    let tmp = TempDir::new().expect("tempdir");
    let paths = StandardPaths::for_home(tmp.path().to_path_buf());
    let ctx = OptimizeContext {
        profile: &win_prof,
        paths: &paths,
    };
    assert!(rule.inspect(&ctx).is_empty());
}

#[test]
fn slim_execution_plan_hardening_covers_clone_xattr_lipo_verify_and_elevation() {
    let profile = macos_arm64_profile();

    // 1. User-owned bundle -> no elevation plan.
    let user_bundle = PathBuf::from("/Users/alice/Applications/MyApp.app");
    let user_bin = PathBuf::from("/Users/alice/Applications/MyApp.app/Contents/MacOS/MyApp");
    let user_candidate = SlimCandidate {
        app_name: "MyApp".to_string(),
        bundle_path: user_bundle.clone(),
        binary_paths: vec![user_bin.clone()],
        reclaimable_bytes: 12_000_000,
        skipped_reason: None,
    };
    let user_plan = build_slim_execution_plan(&user_candidate, &profile, true);
    assert!(!user_plan.requires_elevation);
    assert!(user_plan.elevation_plan.is_none());
    assert_eq!(user_plan.bundle_path, user_bundle);
    assert_eq!(
        user_plan.backup_path,
        PathBuf::from("/Users/alice/Applications/MyApp.app.broomie-backup")
    );
    assert_eq!(user_plan.clone_backup_cmd.0, "ditto");
    assert_eq!(user_plan.clone_backup_cmd.1[0], "--clone");
    assert_eq!(user_plan.strip_xattr_cmd.0, "xattr");
    assert_eq!(user_plan.strip_xattr_cmd.1[0], "-cr");
    assert_eq!(user_plan.lipo_steps.len(), 1);
    assert_eq!(user_plan.lipo_steps[0].0, user_bin);
    assert_eq!(user_plan.lipo_steps[0].1, "lipo");
    assert_eq!(
        user_plan.lipo_steps[0].2,
        vec![
            "-thin",
            "arm64",
            "/Users/alice/Applications/MyApp.app/Contents/MacOS/MyApp",
            "-output",
            "/Users/alice/Applications/MyApp.app/Contents/MacOS/MyApp.arm64",
        ]
    );
    assert_eq!(user_plan.verify_cmd.0, "codesign");
    assert_eq!(
        user_plan.verify_cmd.1,
        vec![
            "--verify",
            "--deep",
            "--strict",
            "/Users/alice/Applications/MyApp.app"
        ]
    );

    // 2. Root-owned `/Applications/*.app` -> requires_elevation && elevation_plan.is_some().
    let root_bundle = PathBuf::from("/Applications/ExampleApp.app");
    let root_bin = PathBuf::from("/Applications/ExampleApp.app/Contents/MacOS/ExampleApp");
    let root_candidate = SlimCandidate {
        app_name: "ExampleApp".to_string(),
        bundle_path: root_bundle,
        binary_paths: vec![root_bin],
        reclaimable_bytes: 24_000_000,
        skipped_reason: None,
    };
    let root_plan = build_slim_execution_plan(&root_candidate, &profile, false);
    assert!(root_plan.requires_elevation);
    let elev = root_plan
        .elevation_plan
        .as_ref()
        .expect("root-owned /Applications bundle must produce ElevationPlan");
    assert_eq!(elev.target_program, "sh");
    let script = elev.target_args.join(" ");
    assert!(script.contains("ditto --clone"));
    assert!(script.contains("xattr -cr"));
    assert!(script.contains("lipo -thin arm64"));
    assert!(script.contains("codesign --verify --deep --strict"));
}
