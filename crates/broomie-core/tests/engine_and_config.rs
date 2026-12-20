use std::sync::Arc;

use broomie_core::analyzer::{LargeOldFilter, StartupBackend, StartupEntry};
use broomie_core::cleaners::{CleanItem, CleanMethod, CleanerCategory, RiskLevel};
use broomie_core::monitor::{AgentState, ReapAction};
use broomie_core::platform::{
    DevToolchain, ElevationCredential, ElevationPassword, ElevationTool, LinuxDistro,
    MockElevationRunner, MockProcessBackend, OsKind, PlatformProfile, PrivilegeLevel, ProcessInfo,
    ProcessStatus, StandardPaths,
};
use broomie_core::recovery::PreMutationSnapshotProvider;
use broomie_core::storage::StorageDb;
use broomie_core::{
    AutoStartBackend, AutoStartMode, BroomieConfig, BroomieError, CleanItemOutcome, CleanSummary,
    CoreBackend, CoreCommand, CoreEvent, DeletionMode, DiagnosticLevel, ElevationPreference,
    IconSet, Language, MockCoreBackend, RealCoreBackend, ScanProfile, ThemeKind, UpdatePackage,
    hygiene_timer_status, record_diagnostic, write_clean_report_ledger,
};
use tempfile::TempDir;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

fn cow_vault_test_config() -> BroomieConfig {
    let mut cfg = BroomieConfig::default();
    cfg.pre_mutation_policy.preferred_provider = Some(PreMutationSnapshotProvider::CowVault);
    cfg
}

#[allow(clippy::expect_used)]
async fn dispatch(backend: &dyn CoreBackend, cmd: CoreCommand) -> Vec<CoreEvent> {
    let (tx, mut rx) = mpsc::channel(64);
    let cancel = CancellationToken::new();
    backend
        .execute(cmd, tx, cancel)
        .await
        .expect("backend command should succeed");
    let mut events = Vec::new();
    while let Ok(ev) = rx.try_recv() {
        events.push(ev);
    }
    events
}

#[test]
fn broomie_config_defaults_and_roundtrip() {
    let tmp = TempDir::new().expect("tempdir");
    let paths = StandardPaths::for_home(tmp.path().to_path_buf());

    let default_cfg = BroomieConfig::load_or_default(&paths).expect("load default");
    assert_eq!(default_cfg.idle_days, 14);
    assert_eq!(default_cfg.theme, ThemeKind::Adaptive);
    assert_eq!(default_cfg.icon_set, IconSet::NerdFont);
    assert_eq!(default_cfg.lang, Language::En);
    assert_eq!(default_cfg.default_profile, ScanProfile::Quick);
    assert_eq!(default_cfg.runaway_rss_mb, 2048);
    assert_eq!(default_cfg.radar_interval_minutes, 60);

    let custom = BroomieConfig {
        idle_days: 30,
        excludes: vec!["*.keep".to_string()],
        whitelist_domains: vec!["github.com".to_string()],
        theme: ThemeKind::Catppuccin,
        lang: Language::Vi,
        icon_set: IconSet::UnicodeSafe,
        default_profile: ScanProfile::Dev,
        runaway_cpu_percent: 85.0,
        runaway_rss_mb: 4096,
        radar_interval_minutes: 15,
        ..BroomieConfig::default()
    };
    custom.save(&paths).expect("save config");

    let loaded = BroomieConfig::load_or_default(&paths).expect("reload config");
    assert_eq!(loaded.idle_days, 30);
    assert_eq!(loaded.excludes, vec!["*.keep".to_string()]);
    assert_eq!(loaded.whitelist_domains, vec!["github.com".to_string()]);
    assert_eq!(loaded.theme, ThemeKind::Catppuccin);
    assert_eq!(loaded.lang, Language::Vi);
    assert_eq!(loaded.icon_set, IconSet::UnicodeSafe);
    assert_eq!(loaded.default_profile, ScanProfile::Dev);
    assert!((loaded.runaway_cpu_percent - 85.0).abs() < f32::EPSILON);
    assert_eq!(loaded.runaway_rss_mb, 4096);
    assert_eq!(loaded.radar_interval_minutes, 15);
}

#[test]
fn auto_check_updates_defaults_legacy_toml_and_skipped_version_roundtrip() {
    let tmp = TempDir::new().expect("tempdir");
    let paths = StandardPaths::for_home(tmp.path().to_path_buf());

    let default_cfg = BroomieConfig::default();
    assert!(default_cfg.auto_check_updates);
    assert_eq!(default_cfg.skipped_update_version, None);
    assert!(!default_cfg.is_update_version_skipped("0.10.0"));

    // Legacy TOML without the Wave 5 update-popup fields keeps auto_check_updates enabled.
    let legacy_toml = "idle_days = 21\ntheme = \"Catppuccin\"\n";
    let parsed: BroomieConfig = toml::from_str(legacy_toml).expect("parse legacy config");
    assert!(parsed.auto_check_updates);
    assert_eq!(parsed.skipped_update_version, None);

    let custom = BroomieConfig {
        auto_check_updates: false,
        skipped_update_version: Some("v0.10.0".to_string()),
        ..BroomieConfig::default()
    };
    custom.save(&paths).expect("save custom config");
    let loaded = BroomieConfig::load_or_default(&paths).expect("reload custom config");
    assert!(!loaded.auto_check_updates);
    assert_eq!(loaded.skipped_update_version.as_deref(), Some("v0.10.0"));
    assert!(loaded.is_update_version_skipped("0.10.0"));
    assert!(loaded.is_update_version_skipped("V0.10.0"));
    assert!(!loaded.is_update_version_skipped("0.10.1"));
}

#[test]
fn legacy_toml_without_icon_set_defaults_to_nerd_font_and_new_themes_roundtrip() {
    let legacy_toml = r#"
idle_days = 21
excludes = ["*.bak"]
whitelist_domains = ["example.com"]
theme = "TokyoNight"
lang = "Vi"
default_profile = "Dev"
runaway_cpu_percent = 80.0
runaway_rss_mb = 1024
radar_interval_minutes = 30
"#;
    let parsed: BroomieConfig = toml::from_str(legacy_toml).expect("parse legacy config");
    assert_eq!(parsed.icon_set, IconSet::NerdFont);
    assert_eq!(parsed.theme, ThemeKind::TokyoNight);
    assert_eq!(parsed.lang, Language::Vi);
    assert_eq!(parsed.idle_days, 21);
    assert!(!parsed.onboarding_completed);
    assert_eq!(parsed.elevation_preference, ElevationPreference::Auto);
    assert!(ElevationPreference::Auto.allows_passwordless_sudo());
    assert!(ElevationPreference::InAppPassword.allows_passwordless_sudo());
    assert!(!ElevationPreference::NativePrompt.allows_passwordless_sudo());
    assert_eq!(
        ElevationPreference::Auto.next(),
        ElevationPreference::InAppPassword
    );
    assert_eq!(
        ElevationPreference::InAppPassword.next(),
        ElevationPreference::NativePrompt
    );
    assert_eq!(
        ElevationPreference::NativePrompt.next(),
        ElevationPreference::Auto
    );

    for (raw, expected) in [
        ("Auto", ElevationPreference::Auto),
        ("auto", ElevationPreference::Auto),
        ("InAppPassword", ElevationPreference::InAppPassword),
        ("in_app_password", ElevationPreference::InAppPassword),
        ("NativePrompt", ElevationPreference::NativePrompt),
        ("native_prompt", ElevationPreference::NativePrompt),
    ] {
        let toml_str = format!("elevation_preference = \"{raw}\"\n");
        let parsed_pref: BroomieConfig =
            toml::from_str(&toml_str).expect("parse elevation_preference");
        assert_eq!(parsed_pref.elevation_preference, expected);
    }

    let tmp = TempDir::new().expect("tempdir");
    let paths = StandardPaths::for_home(tmp.path().to_path_buf());
    for (theme, icon_set, elevation_preference) in [
        (
            ThemeKind::StudioLight,
            IconSet::NerdFont,
            ElevationPreference::Auto,
        ),
        (
            ThemeKind::Dracula,
            IconSet::NerdFont,
            ElevationPreference::InAppPassword,
        ),
        (
            ThemeKind::Nord,
            IconSet::UnicodeSafe,
            ElevationPreference::NativePrompt,
        ),
        (
            ThemeKind::HighContrast,
            IconSet::Ascii,
            ElevationPreference::Auto,
        ),
    ] {
        let cfg = BroomieConfig {
            theme,
            icon_set,
            elevation_preference,
            ..BroomieConfig::default()
        };
        cfg.save(&paths).expect("save new theme/icon config");
        let reloaded = BroomieConfig::load_or_default(&paths).expect("reload new config");
        assert_eq!(reloaded.theme, theme);
        assert_eq!(reloaded.icon_set, icon_set);
        assert_eq!(reloaded.elevation_preference, elevation_preference);
    }

    // Backward-compatible serde aliases for StudioLight
    for alias in ["StudioLight", "Light", "light", "studio_light"] {
        let toml_str = format!("theme = \"{alias}\"\n");
        let parsed: BroomieConfig = toml::from_str(&toml_str).expect("parse theme alias");
        assert_eq!(parsed.theme, ThemeKind::StudioLight);
    }
}

#[tokio::test]
async fn mock_core_backend_executes_all_commands() {
    let mock = MockCoreBackend::new();

    let evs = dispatch(&mock, CoreCommand::DetectPlatform).await;
    assert!(matches!(evs.as_slice(), [CoreEvent::PlatformDetected(_)]));

    let scan_evs = dispatch(
        &mock,
        CoreCommand::ScanCleaners {
            profile: ScanProfile::Deep,
            filter: None,
            idle_days_override: None,
            include_recent_projects: true,
            sweep_days: None,
        },
    )
    .await;
    let summary = scan_evs
        .iter()
        .find_map(|e| match e {
            CoreEvent::ScanCompleted(s) => Some(s.clone()),
            _ => None,
        })
        .expect("ScanCompleted emitted");
    assert!(!summary.items.is_empty());

    let clean_evs = dispatch(
        &mock,
        CoreCommand::CleanItems {
            items: summary.items.clone(),
            mode: DeletionMode::DryRun,
            allow_active: false,
        },
    )
    .await;
    let clean_sum = clean_evs
        .iter()
        .find_map(|e| match e {
            CoreEvent::CleanCompleted(s) => Some(s.clone()),
            _ => None,
        })
        .expect("CleanCompleted emitted");
    assert_eq!(clean_sum.skipped_count, 1);
    assert!(clean_sum.succeeded_count >= 1);

    let audit_evs = dispatch(&mock, CoreCommand::ListAuditLogs { limit: 20 }).await;
    assert!(matches!(
        audit_evs.as_slice(),
        [CoreEvent::AuditLogsReady(logs)] if !logs.is_empty()
    ));

    let res_evs = dispatch(&mock, CoreCommand::SampleResources).await;
    assert!(matches!(res_evs.as_slice(), [CoreEvent::ResourceTick(_)]));

    let agent_evs = dispatch(&mock, CoreCommand::ScanAgents).await;
    assert!(matches!(
        agent_evs.as_slice(),
        [CoreEvent::AgentTick(snap)] if snap.total_agents >= 3
    ));

    let reap_evs = dispatch(
        &mock,
        CoreCommand::ReapAgents {
            action: ReapAction::ReapAllOrphans { force: false },
            dry_run: true,
        },
    )
    .await;
    assert!(matches!(
        reap_evs.as_slice(),
        [CoreEvent::AgentsReaped(rep)] if rep.dry_run
    ));

    let disk_evs = dispatch(
        &mock,
        CoreCommand::ScanDisk {
            root: mock.paths().home,
            max_depth: Some(2),
        },
    )
    .await;
    assert!(matches!(
        disk_evs.as_slice(),
        [
            CoreEvent::DiskTreeReady(_),
            CoreEvent::DiskTreeExtrasReady(_)
        ]
    ));

    let large_evs = dispatch(
        &mock,
        CoreCommand::FindLargeOld {
            root: mock.paths().home,
            filter: LargeOldFilter {
                min_size_bytes: 1024,
                min_age_days: Some(30),
                top: 10,
                include_cloud_placeholders: false,
            },
        },
    )
    .await;
    assert!(matches!(
        large_evs.as_slice(),
        [CoreEvent::LargeOldReady(v)] if !v.is_empty()
    ));

    let dup_evs = dispatch(
        &mock,
        CoreCommand::FindDuplicates {
            root: mock.paths().home,
            min_size_bytes: 1024,
            include_empty_broken: true,
        },
    )
    .await;
    assert!(matches!(
        dup_evs.as_slice(),
        [CoreEvent::DuplicatesReady { .. }]
    ));

    let snap_evs = dispatch(&mock, CoreCommand::TakeJunkSnapshot).await;
    assert!(matches!(
        snap_evs.as_slice(),
        [CoreEvent::JunkSnapshotSaved { count }] if *count > 0
    ));

    let rep_evs = dispatch(&mock, CoreCommand::GenerateJunkReport { since_hours: 24 }).await;
    assert!(matches!(
        rep_evs.as_slice(),
        [CoreEvent::JunkReportReady(_)]
    ));

    let timer_on = dispatch(
        &mock,
        CoreCommand::InstallRadarTimer {
            interval_minutes: 30,
        },
    )
    .await;
    assert!(matches!(
        timer_on.as_slice(),
        [CoreEvent::RadarTimerUpdated(t)] if t.installed
    ));

    let timer_off = dispatch(&mock, CoreCommand::UninstallRadarTimer).await;
    assert!(matches!(
        timer_off.as_slice(),
        [CoreEvent::RadarTimerUpdated(t)] if !t.installed
    ));

    let startup_evs = dispatch(&mock, CoreCommand::ListStartup).await;
    let first_startup = match startup_evs.as_slice() {
        [CoreEvent::StartupListReady(list)] => list[0].clone(),
        _ => panic!("expected StartupListReady"),
    };
    let toggled = dispatch(
        &mock,
        CoreCommand::SetStartupEnabled {
            entry: first_startup,
            enabled: false,
        },
    )
    .await;
    assert!(matches!(
        toggled.as_slice(),
        [CoreEvent::StartupUpdated { enabled: false, .. }]
    ));

    let rem_evs = dispatch(
        &mock,
        CoreCommand::FindAppRemnants {
            app_filter: Some("old-editor".to_string()),
        },
    )
    .await;
    assert!(matches!(
        rem_evs.as_slice(),
        [CoreEvent::UninstallerReady { remnants, .. }] if remnants.len() == 1
    ));

    let uninst_evs = dispatch(
        &mock,
        CoreCommand::UninstallApp {
            app_identifier: "old-editor".to_string(),
            remnants_only: true,
            mode: DeletionMode::DryRun,
            keep_data: false,
            selected_remnant_paths: None,
            credential: Default::default(),
            allow_permanent_for_elevated: false,
        },
    )
    .await;
    assert!(uninst_evs.iter().any(|e| matches!(
        e,
        CoreEvent::CleanCompleted(s) if s.succeeded_count == 1
    )));
    assert!(uninst_evs.iter().any(|e| matches!(
        e,
        CoreEvent::UninstallConfigRefsReady { app_identifier, official_warning: None, .. }
            if app_identifier == "old-editor"
    )));

    let insights_evs = dispatch(&mock, CoreCommand::ListHiddenSpaceInsights).await;
    assert!(matches!(
        insights_evs.as_slice(),
        [CoreEvent::HiddenSpaceInsightsReady(items)] if items.len() == 2
    ));

    let mut cfg = mock.config();
    cfg.lang = Language::Vi;
    let cfg_evs = dispatch(&mock, CoreCommand::SaveConfig(cfg)).await;
    assert!(matches!(
        cfg_evs.as_slice(),
        [CoreEvent::ConfigUpdated(c)] if c.lang == Language::Vi
    ));
    assert_eq!(mock.config().lang, Language::Vi);
}

#[tokio::test]
async fn real_core_backend_isolated_end_to_end_flows() {
    let tmp = TempDir::new().expect("tempdir");
    let home = tmp.path().join("home");
    let proj_dir = home.join("Projects/stale-rust");
    let target_dir = proj_dir.join("target");
    std::fs::create_dir_all(&target_dir).expect("mkdir target");
    std::fs::write(proj_dir.join("Cargo.toml"), "[package]\nname = \"stale\"\n")
        .expect("write cargo");
    std::fs::write(target_dir.join("artifact.rlib"), vec![7_u8; 4096]).expect("write artifact");

    // Duplicate files & large file in home/Downloads
    let downloads = home.join("Downloads");
    std::fs::create_dir_all(&downloads).expect("mkdir downloads");
    std::fs::write(downloads.join("dup1.bin"), vec![9_u8; 2048]).expect("dup1");
    std::fs::write(downloads.join("dup2.bin"), vec![9_u8; 2048]).expect("dup2");

    // Startup autostart entry
    let autostart_dir = home.join(".config/autostart");
    std::fs::create_dir_all(&autostart_dir).expect("mkdir autostart");
    let desktop_file = autostart_dir.join("demo.desktop");
    std::fs::write(
        &desktop_file,
        "[Desktop Entry]\nType=Application\nName=DemoApp\nExec=/usr/bin/demo\nHidden=false\n",
    )
    .expect("write desktop");

    // App remnant directory
    let remnant_dir = home.join(".config/GhostApp");
    std::fs::create_dir_all(&remnant_dir).expect("mkdir remnant");
    std::fs::write(remnant_dir.join("settings.json"), b"{}").expect("write remnant");

    let paths = StandardPaths::for_home(home.clone());
    let profile = PlatformProfile {
        os: OsKind::Linux(LinuxDistro::Arch),
        arch: "x86_64".to_string(),
        hostname: "real-test".to_string(),
        is_wsl: false,
        is_container: false,
        desktop_env: None,
        privilege: PrivilegeLevel::User,
        package_managers: Vec::new(),
        toolchains: vec![DevToolchain::Rust],
        elevation_tools: vec![ElevationTool::Sudo],
    };

    // MockProcessBackend with a coding agent orphan so ScanAgents/ReapAgents are deterministic
    let procs = vec![
        ProcessInfo {
            pid: 1,
            ppid: None,
            pgid: Some(1),
            name: "systemd".to_string(),
            cmd: vec!["systemd".to_string()],
            exe: None,
            cwd: None,
            status: ProcessStatus::Sleeping,
            cpu_percent: 0.0,
            memory_bytes: 1024,
            written_bytes: 0,
            start_time_secs: 1,
            run_time_secs: 1000,
            listening_ports: Vec::new(),
        },
        ProcessInfo {
            pid: 7001,
            ppid: Some(1),
            pgid: Some(7001),
            name: "mcp-server".to_string(),
            cmd: vec!["mcp-server".to_string(), "git".to_string()],
            exe: None,
            cwd: Some(proj_dir.clone()),
            status: ProcessStatus::Sleeping,
            cpu_percent: 0.2,
            memory_bytes: 10_000_000,
            written_bytes: 0,
            start_time_secs: 10,
            run_time_secs: 500,
            listening_ports: Vec::new(),
        },
    ];
    let mock_proc = Arc::new(MockProcessBackend::new(procs, 9999));

    let db = StorageDb::open_in_memory().expect("in-memory db");
    let backend =
        RealCoreBackend::with_context(profile, paths.clone(), cow_vault_test_config(), Some(db))
            .expect("backend init")
            .with_process_backends(mock_proc.clone(), mock_proc);

    // 1. DetectPlatform + SaveConfig
    let plat_evs = dispatch(&backend, CoreCommand::DetectPlatform).await;
    assert!(matches!(
        plat_evs.as_slice(),
        [CoreEvent::PlatformDetected(_)]
    ));

    let mut cfg = backend.config();
    cfg.idle_days = 10;
    let cfg_evs = dispatch(&backend, CoreCommand::SaveConfig(cfg)).await;
    assert!(matches!(cfg_evs.as_slice(), [CoreEvent::ConfigUpdated(_)]));
    assert!(paths.broomie_config_path().is_file());

    // 2. ScanCleaners (Dev) finds target/ inside temp home
    let scan_evs = dispatch(
        &backend,
        CoreCommand::ScanCleaners {
            profile: ScanProfile::Dev,
            filter: None,
            idle_days_override: Some(0),
            include_recent_projects: true,
            sweep_days: None,
        },
    )
    .await;
    let scan_sum = scan_evs
        .iter()
        .find_map(|e| match e {
            CoreEvent::ScanCompleted(s) => Some(s.clone()),
            _ => None,
        })
        .expect("ScanCompleted");
    let target_item = scan_sum
        .items
        .iter()
        .find(|i| i.category == CleanerCategory::DevProject && i.path == target_dir)
        .cloned()
        .expect("HomeProjectScanner should find synthetic target/");

    // 3. CleanItems DryRun then Permanent + audit check
    let dry_evs = dispatch(
        &backend,
        CoreCommand::CleanItems {
            items: vec![target_item.clone()],
            mode: DeletionMode::DryRun,
            allow_active: false,
        },
    )
    .await;
    assert!(matches!(
        dry_evs.last(),
        Some(CoreEvent::CleanCompleted(s)) if s.succeeded_count == 1
    ));
    assert!(target_dir.exists());

    let clean_evs = dispatch(
        &backend,
        CoreCommand::CleanItems {
            items: vec![target_item.clone()],
            mode: DeletionMode::Permanent,
            allow_active: false,
        },
    )
    .await;
    assert!(matches!(
        clean_evs.last(),
        Some(CoreEvent::CleanCompleted(s)) if s.succeeded_count == 1
    ));
    assert!(!target_dir.exists());

    // RecordElevatedAudit + ListAuditLogs
    dispatch(
        &backend,
        CoreCommand::RecordElevatedAudit {
            item: Box::new(target_item),
            outcome: "Deleted".to_string(),
            error: None,
        },
    )
    .await;
    let audit_evs = dispatch(&backend, CoreCommand::ListAuditLogs { limit: 10 }).await;
    let logs = match audit_evs.as_slice() {
        [CoreEvent::AuditLogsReady(l)] => l,
        _ => panic!("expected AuditLogsReady"),
    };
    assert_eq!(logs.len(), 3);

    // 4. Analyzer commands: ScanDisk, FindLargeOld, FindDuplicates
    let disk_evs = dispatch(
        &backend,
        CoreCommand::ScanDisk {
            root: downloads.clone(),
            max_depth: Some(2),
        },
    )
    .await;
    assert!(matches!(
        disk_evs.as_slice(),
        [
            CoreEvent::DiskTreeReady(node),
            CoreEvent::DiskTreeExtrasReady(_)
        ] if node.file_count == 2
    ));

    let large_evs = dispatch(
        &backend,
        CoreCommand::FindLargeOld {
            root: downloads.clone(),
            filter: LargeOldFilter {
                min_size_bytes: 1000,
                min_age_days: None,
                top: 5,
                include_cloud_placeholders: false,
            },
        },
    )
    .await;
    assert!(matches!(
        large_evs.as_slice(),
        [CoreEvent::LargeOldReady(list)] if list.len() == 2
    ));

    let dup_evs = dispatch(
        &backend,
        CoreCommand::FindDuplicates {
            root: downloads,
            min_size_bytes: 1000,
            include_empty_broken: true,
        },
    )
    .await;
    assert!(matches!(
        dup_evs.as_slice(),
        [CoreEvent::DuplicatesReady { duplicates, .. }] if duplicates.groups.len() == 1
    ));

    // 5. Junk Radar snapshot + report (ensure a hot cache dir exists in isolated home)
    let paths_cache = home.join(".cache/broomie");
    std::fs::create_dir_all(&paths_cache).expect("mkdir cache");
    std::fs::write(paths_cache.join("hot.log"), vec![1_u8; 512]).expect("write hot.log");
    let snap_evs = dispatch(&backend, CoreCommand::TakeJunkSnapshot).await;
    assert!(matches!(
        snap_evs.as_slice(),
        [CoreEvent::JunkSnapshotSaved { count }] if *count >= 1
    ));
    let jrep_evs = dispatch(
        &backend,
        CoreCommand::GenerateJunkReport { since_hours: 24 },
    )
    .await;
    assert!(matches!(
        jrep_evs.as_slice(),
        [CoreEvent::JunkReportReady(_)]
    ));

    // 6. Startup list & toggle
    let st_evs = dispatch(&backend, CoreCommand::ListStartup).await;
    let entries = match st_evs.as_slice() {
        [CoreEvent::StartupListReady(v)] => v.clone(),
        _ => panic!("expected StartupListReady"),
    };
    let demo_entry: StartupEntry = entries
        .into_iter()
        .find(|e| e.id == "demo" && e.backend == StartupBackend::XdgAutostart)
        .expect("demo.desktop listed");
    assert!(demo_entry.enabled);
    dispatch(
        &backend,
        CoreCommand::SetStartupEnabled {
            entry: demo_entry,
            enabled: false,
        },
    )
    .await;
    let desktop_after = std::fs::read_to_string(&desktop_file).expect("read desktop");
    assert!(desktop_after.contains("Hidden=true"));

    // 7. Uninstaller remnant scan & cleanup (DryRun then Permanent)
    let rem_evs = dispatch(
        &backend,
        CoreCommand::FindAppRemnants {
            app_filter: Some("GhostApp".to_string()),
        },
    )
    .await;
    assert!(matches!(
        rem_evs.as_slice(),
        [CoreEvent::UninstallerReady { remnants, .. }] if remnants.len() == 1
    ));

    let uninst_dry = dispatch(
        &backend,
        CoreCommand::UninstallApp {
            app_identifier: "GhostApp".to_string(),
            remnants_only: true,
            mode: DeletionMode::DryRun,
            keep_data: false,
            selected_remnant_paths: None,
            credential: Default::default(),
            allow_permanent_for_elevated: false,
        },
    )
    .await;
    assert!(uninst_dry.iter().any(|e| matches!(
        e,
        CoreEvent::CleanCompleted(s) if s.succeeded_count == 1
    )));
    assert!(uninst_dry.iter().any(|e| matches!(
        e,
        CoreEvent::UninstallConfigRefsReady { app_identifier, .. } if app_identifier == "GhostApp"
    )));
    assert!(remnant_dir.exists());

    let uninst_real = dispatch(
        &backend,
        CoreCommand::UninstallApp {
            app_identifier: "GhostApp".to_string(),
            remnants_only: true,
            mode: DeletionMode::Permanent,
            keep_data: false,
            selected_remnant_paths: None,
            credential: Default::default(),
            allow_permanent_for_elevated: false,
        },
    )
    .await;
    assert!(uninst_real.iter().any(|e| matches!(
        e,
        CoreEvent::CleanCompleted(s) if s.succeeded_count == 1
    )));
    assert!(!remnant_dir.exists());

    // 8. Agents scan & reap via MockProcessBackend
    let agent_evs = dispatch(&backend, CoreCommand::ScanAgents).await;
    let agent_snap = match agent_evs.as_slice() {
        [CoreEvent::AgentTick(s)] => s.clone(),
        _ => panic!("expected AgentTick"),
    };
    assert_eq!(agent_snap.orphan_count, 1);
    assert_eq!(agent_snap.roots[0].state, AgentState::OrphanedHelper);

    let reap_evs = dispatch(
        &backend,
        CoreCommand::ReapAgents {
            action: ReapAction::ReapAllOrphans { force: false },
            dry_run: false,
        },
    )
    .await;
    assert!(matches!(
        reap_evs.as_slice(),
        [CoreEvent::AgentsReaped(rep)] if rep.reaped_pids == vec![7001]
    ));

    // 9. SampleResources via dedicated monitor thread
    let res_evs = dispatch(&backend, CoreCommand::SampleResources).await;
    assert!(matches!(
        res_evs.as_slice(),
        [CoreEvent::ResourceTick(r)] if r.mem_total_bytes > 0
    ));

    // Clean up unused method check
    let _ = CleanMethod::FileDelete;
}

#[tokio::test]
async fn read_only_backend_and_extreme_since_hours_are_safe() {
    let tmp = TempDir::new().expect("tempdir");
    let home = tmp.path().join("home");
    let paths = StandardPaths::for_home(home);
    let db_path = paths.broomie_telemetry_db();

    // Seed DB first, then reopen strictly read-only
    {
        let rw = StorageDb::open(&db_path).expect("open rw");
        rw.record_audit(&broomie_core::storage::AuditRecord {
            id: None,
            session_id: "seed".to_string(),
            timestamp: chrono::Utc::now(),
            cleaner_id: "test".to_string(),
            path: "/tmp/a".to_string(),
            size_bytes: 10,
            deletion_mode: "DryRun".to_string(),
            risk_level: "Safe".to_string(),
            outcome: "DryRun".to_string(),
            error_msg: None,
        })
        .expect("seed");
    }

    let ro_db = StorageDb::open_read_only(&db_path)
        .expect("open ro")
        .expect("db exists");
    let profile = PlatformProfile {
        os: OsKind::Linux(LinuxDistro::Arch),
        arch: "x86_64".to_string(),
        hostname: "ro-test".to_string(),
        is_wsl: false,
        is_container: false,
        desktop_env: None,
        privilege: PrivilegeLevel::User,
        package_managers: Vec::new(),
        toolchains: Vec::new(),
        elevation_tools: Vec::new(),
    };
    let backend =
        RealCoreBackend::with_context(profile, paths, BroomieConfig::default(), Some(ro_db))
            .expect("backend")
            .with_read_only(true);

    // Extreme since_hours must not panic
    let rep_evs = dispatch(
        &backend,
        CoreCommand::GenerateJunkReport {
            since_hours: i64::MAX,
        },
    )
    .await;
    assert!(matches!(
        rep_evs.as_slice(),
        [CoreEvent::JunkReportReady(_)]
    ));

    // SampleResources twice in read-only mode must succeed without writing process samples
    let _ = dispatch(&backend, CoreCommand::SampleResources).await;
    let _ = dispatch(&backend, CoreCommand::SampleResources).await;

    // Read-only backend must refuse CleanItemsElevated
    let (tx, _rx) = mpsc::channel(8);
    let err = backend
        .execute(
            CoreCommand::CleanItemsElevated {
                items: Vec::new(),
                mode: DeletionMode::DryRun,
                allow_active: false,
                credential: ElevationCredential::NativePrompt,
                allow_permanent_for_elevated: false,
            },
            tx,
            CancellationToken::new(),
        )
        .await
        .expect_err("read-only backend must reject CleanItemsElevated");
    assert!(err.to_string().contains("read-only"));
}

#[tokio::test]
async fn read_only_backend_fails_closed_for_all_mutating_commands_with_zero_side_effects() {
    let tmp = TempDir::new().expect("tempdir");
    let home = tmp.path().join("ro_home");
    std::fs::create_dir_all(&home).expect("mkdir ro_home");
    let target_file = tmp.path().join("do_not_delete.txt");
    std::fs::write(&target_file, b"important").expect("write target");

    let paths = StandardPaths::for_home(home.clone());
    let ro =
        RealCoreBackend::new_read_only_with_paths(paths.clone()).expect("new_read_only_with_paths");

    let sample_item = broomie_core::cleaners::CleanItem {
        id: "ro.test.item".to_string(),
        cleaner_id: "test".to_string(),
        label: "Test Item".to_string(),
        path: target_file.clone(),
        allowed_root: Some(tmp.path().to_path_buf()),
        size_bytes: 9,
        file_count: 1,
        category: broomie_core::cleaners::CleanerCategory::System,
        risk: broomie_core::cleaners::RiskLevel::Safe,
        method: CleanMethod::FileDelete,
        selected_by_default: true,
        requires_elevation: None,
        active_pids: Vec::new(),
        activity: None,
        guard_process_names: Vec::new(),
        guard_app_label: None,
        notes: None,
    };

    let startup_entry = broomie_core::analyzer::StartupEntry {
        id: "ro.startup".to_string(),
        name: "ro-startup".to_string(),
        command: "/bin/true".to_string(),
        enabled: true,
        backend: broomie_core::analyzer::StartupBackend::SystemdUser,
        source_path: Some(home.join(".config/systemd/user/ro.service")),
    };

    let opt_rec = broomie_core::OptimizationRecommendation {
        id: "opt.test.ro".to_string(),
        title: "Test".to_string(),
        category: broomie_core::OptimizationCategory::System,
        severity: broomie_core::OptimizationSeverity::Info,
        risk: broomie_core::OptimizationRisk::Safe,
        summary: broomie_core::OptimizationSummary {
            root_cause: "test".to_string(),
            evidence: vec!["test".to_string()],
            why_it_matters: "test".to_string(),
            expected_outcome: "test".to_string(),
            rollback_note: None,
        },
        action: broomie_core::OptimizationAction::Command {
            program: "true".to_string(),
            args: Vec::new(),
            requires_elevation: None,
        },
        reversible: true,
    };

    let mutating_cmds: Vec<(&str, CoreCommand)> = vec![
        (
            "CleanItems",
            CoreCommand::CleanItems {
                items: vec![sample_item.clone()],
                mode: DeletionMode::Permanent,
                allow_active: true,
            },
        ),
        (
            "CleanItemsElevated",
            CoreCommand::CleanItemsElevated {
                items: vec![sample_item.clone()],
                mode: DeletionMode::Permanent,
                allow_active: true,
                credential: ElevationCredential::NativePrompt,
                allow_permanent_for_elevated: false,
            },
        ),
        (
            "RecordElevatedAudit",
            CoreCommand::RecordElevatedAudit {
                item: Box::new(sample_item.clone()),
                outcome: "Deleted".to_string(),
                error: None,
            },
        ),
        (
            "ReapAgents(!dry_run)",
            CoreCommand::ReapAgents {
                action: broomie_core::monitor::ReapAction::GracefulKill { pid: 999_999 },
                dry_run: false,
            },
        ),
        (
            "InstallSentinelService",
            CoreCommand::InstallSentinelService,
        ),
        (
            "UninstallSentinelService",
            CoreCommand::UninstallSentinelService,
        ),
        ("TakeJunkSnapshot", CoreCommand::TakeJunkSnapshot),
        (
            "InstallRadarTimer",
            CoreCommand::InstallRadarTimer {
                interval_minutes: 60,
            },
        ),
        ("UninstallRadarTimer", CoreCommand::UninstallRadarTimer),
        (
            "SetStartupEnabled",
            CoreCommand::SetStartupEnabled {
                entry: startup_entry,
                enabled: false,
            },
        ),
        (
            "UninstallApp",
            CoreCommand::UninstallApp {
                app_identifier: "nonexistent-app".to_string(),
                remnants_only: true,
                mode: DeletionMode::Permanent,
                keep_data: false,
                selected_remnant_paths: None,
                credential: Default::default(),
                allow_permanent_for_elevated: false,
            },
        ),
        (
            "ApplyOptimization",
            CoreCommand::ApplyOptimization {
                recommendation: Box::new(opt_rec),
                dry_run: false,
                credential: ElevationCredential::NativePrompt,
            },
        ),
        (
            "ApplySmartCareSafe",
            CoreCommand::ApplySmartCareSafe {
                items: vec![sample_item],
                dry_run: false,
            },
        ),
        (
            "RunHygieneProfile",
            CoreCommand::RunHygieneProfile {
                profile_name: "daily-safe".to_string(),
                dry_run: false,
                scheduled: false,
            },
        ),
        (
            "SaveConfig",
            CoreCommand::SaveConfig(BroomieConfig::default()),
        ),
    ];

    for (label, cmd) in mutating_cmds {
        let (tx, _rx) = mpsc::channel(8);
        let err = ro
            .execute(cmd, tx, CancellationToken::new())
            .await
            .expect_err(&format!("expected {label} to fail closed on read-only"));
        assert!(
            err.to_string().contains("read-only"),
            "expected read-only error for {label}, got: {err}"
        );
    }

    // ReapAgents with dry_run: true MUST still work in read-only mode!
    let reap_dry = dispatch(
        &ro,
        CoreCommand::ReapAgents {
            action: broomie_core::monitor::ReapAction::GracefulKill { pid: 999_999 },
            dry_run: true,
        },
    )
    .await;
    assert!(matches!(reap_dry.as_slice(), [CoreEvent::AgentsReaped(_)]));

    // Target file untouched and zero files/dirs created in home.
    assert!(target_file.exists());
    assert!(!paths.broomie_telemetry_db().exists());
    assert!(!paths.broomie_config_path().exists());
    let home_entries: Vec<_> = std::fs::read_dir(&home)
        .expect("read ro_home")
        .collect::<Result<Vec<_>, _>>()
        .expect("collect ro_home");
    assert!(
        home_entries.is_empty(),
        "read-only backend created unexpected entries in home: {home_entries:?}"
    );
}

#[tokio::test]
async fn hygiene_profile_refuses_non_dry_run_when_disabled() {
    let mock = MockCoreBackend::new();
    let (tx, _rx) = mpsc::channel(8);
    let err = mock
        .execute(
            CoreCommand::RunHygieneProfile {
                profile_name: "daily-safe".to_string(),
                dry_run: false,
                scheduled: false,
            },
            tx,
            CancellationToken::new(),
        )
        .await
        .expect_err("disabled hygiene profile must refuse non-dry-run");
    assert!(err.to_string().contains("disabled"));

    // Enabling the profile allows non-dry-run execution.
    let mut cfg = mock.config();
    cfg.hygiene_profiles
        .iter_mut()
        .find(|p| p.name == "daily-safe")
        .expect("daily-safe")
        .enabled = true;
    let _ = dispatch(&mock, CoreCommand::SaveConfig(cfg)).await;
    let evs = dispatch(
        &mock,
        CoreCommand::RunHygieneProfile {
            profile_name: "daily-safe".to_string(),
            dry_run: false,
            scheduled: false,
        },
    )
    .await;
    assert!(evs.iter().any(|e| matches!(
        e,
        CoreEvent::HygieneProfileCompleted { profile_name, .. } if profile_name == "daily-safe"
    )));
}

#[tokio::test]
async fn core_command_clean_items_elevated_skips_credential_in_json_and_mock_backend() {
    let secret = "top-secret-sudo-pass-42";
    let mock = MockCoreBackend::new()
        .with_elevation_password(secret)
        .with_passwordless_elevation(true);
    assert!(mock.has_passwordless_elevation());

    let scan_evs = dispatch(
        &mock,
        CoreCommand::ScanCleaners {
            profile: ScanProfile::Deep,
            filter: None,
            idle_days_override: None,
            include_recent_projects: false,
            sweep_days: None,
        },
    )
    .await;
    let scan_sum = scan_evs
        .iter()
        .find_map(|e| match e {
            CoreEvent::ScanCompleted(s) => Some(s.clone()),
            _ => None,
        })
        .expect("ScanCompleted");
    let elev_item = scan_sum
        .items
        .iter()
        .find(|i| i.requires_elevation.is_some())
        .cloned()
        .expect("fixture has elevated item");
    let normal_item = scan_sum
        .items
        .iter()
        .find(|i| i.requires_elevation.is_none())
        .cloned()
        .expect("fixture has normal item");

    // JSON serialization of CleanItemsElevated must omit the password credential
    let cmd_for_json = CoreCommand::CleanItemsElevated {
        items: vec![elev_item.clone()],
        mode: DeletionMode::Permanent,
        allow_active: false,
        credential: ElevationCredential::Password(ElevationPassword::new(secret.to_string())),
        allow_permanent_for_elevated: false,
    };
    let json = serde_json::to_string(&cmd_for_json).expect("serialize CleanItemsElevated");
    assert!(!json.contains(secret));
    let deserialized: CoreCommand =
        serde_json::from_str(&json).expect("deserialize CleanItemsElevated");
    assert!(matches!(
        deserialized,
        CoreCommand::CleanItemsElevated {
            credential: ElevationCredential::NativePrompt,
            allow_permanent_for_elevated: false,
            ..
        }
    ));

    // Legacy wire JSON without `allow_permanent_for_elevated` also defaults fail-closed to false,
    // while `allow_permanent_for_elevated: true` round-trips cleanly.
    let consented_json = serde_json::to_string(&CoreCommand::CleanItemsElevated {
        items: vec![elev_item.clone()],
        mode: DeletionMode::Trash,
        allow_active: false,
        credential: ElevationCredential::NativePrompt,
        allow_permanent_for_elevated: true,
    })
    .expect("serialize consented CleanItemsElevated");
    assert!(consented_json.contains("\"allow_permanent_for_elevated\":true"));
    let consented_de: CoreCommand =
        serde_json::from_str(&consented_json).expect("deserialize consented CleanItemsElevated");
    assert!(matches!(
        consented_de,
        CoreCommand::CleanItemsElevated {
            allow_permanent_for_elevated: true,
            ..
        }
    ));

    // Wrong password emits ElevationAuthFailed and returns Err(ElevationAuthFailed)
    let (tx_bad, mut rx_bad) = mpsc::channel(16);
    let err = mock
        .execute(
            CoreCommand::CleanItemsElevated {
                items: vec![normal_item.clone(), elev_item.clone()],
                mode: DeletionMode::Permanent,
                allow_active: false,
                credential: ElevationCredential::Password(ElevationPassword::new(
                    "wrong".to_string(),
                )),
                allow_permanent_for_elevated: false,
            },
            tx_bad,
            CancellationToken::new(),
        )
        .await
        .expect_err("wrong password must fail");
    assert!(matches!(err, BroomieError::ElevationAuthFailed(_)));
    let bad_ev = rx_bad.try_recv().expect("ElevationAuthFailed event");
    assert!(matches!(bad_ev, CoreEvent::ElevationAuthFailed(_)));

    // Unconsented Trash mode refuses elevated item fail-closed while trashing normal item
    let refused_evs = dispatch(
        &mock,
        CoreCommand::CleanItemsElevated {
            items: vec![normal_item.clone(), elev_item.clone()],
            mode: DeletionMode::Trash,
            allow_active: false,
            credential: ElevationCredential::Password(ElevationPassword::new(secret.to_string())),
            allow_permanent_for_elevated: false,
        },
    )
    .await;
    let refused_sum = refused_evs
        .iter()
        .find_map(|e| match e {
            CoreEvent::CleanCompleted(s) => Some(s.clone()),
            _ => None,
        })
        .expect("CleanCompleted");
    assert_eq!(refused_sum.succeeded_count, 1);
    assert_eq!(refused_sum.failed_count, 1);

    // Explicit consent (`allow_permanent_for_elevated: true`) succeeds for mixed normal + elevated batch in Trash mode
    let ok_evs = dispatch(
        &mock,
        CoreCommand::CleanItemsElevated {
            items: vec![normal_item.clone(), elev_item.clone()],
            mode: DeletionMode::Trash,
            allow_active: false,
            credential: ElevationCredential::Password(ElevationPassword::new(secret.to_string())),
            allow_permanent_for_elevated: true,
        },
    )
    .await;
    let clean_sum = ok_evs
        .iter()
        .find_map(|e| match e {
            CoreEvent::CleanCompleted(s) => Some(s.clone()),
            _ => None,
        })
        .expect("CleanCompleted");
    assert_eq!(clean_sum.succeeded_count, 2);
    assert_eq!(clean_sum.failed_count, 0);

    let audit_evs = dispatch(&mock, CoreCommand::ListAuditLogs { limit: 10 }).await;
    let logs = match audit_evs.as_slice() {
        [CoreEvent::AuditLogsReady(logs)] => logs,
        other => panic!("unexpected audit events: {other:?}"),
    };
    assert!(logs.iter().any(|l| l.deletion_mode == "Elevated"));
    assert!(
        logs.iter()
            .all(|l| l.error_msg.as_deref().is_none_or(|m| !m.contains(secret)))
    );

    // NativePrompt credential also succeeds on MockCoreBackend
    let native_evs = dispatch(
        &mock,
        CoreCommand::CleanItemsElevated {
            items: vec![elev_item],
            mode: DeletionMode::Permanent,
            allow_active: false,
            credential: ElevationCredential::NativePrompt,
            allow_permanent_for_elevated: false,
        },
    )
    .await;
    assert!(matches!(
        native_evs.last(),
        Some(CoreEvent::CleanCompleted(s)) if s.succeeded_count == 1
    ));
}

#[tokio::test]
async fn real_core_backend_clean_items_elevated_with_mock_runner() {
    let tmp = TempDir::new().expect("tempdir");
    let home = tmp.path().join("home");
    let paths = StandardPaths::for_home(home);
    let profile = PlatformProfile {
        os: OsKind::Linux(LinuxDistro::Arch),
        arch: "x86_64".to_string(),
        hostname: "elev-test".to_string(),
        is_wsl: false,
        is_container: false,
        desktop_env: None,
        privilege: PrivilegeLevel::User,
        package_managers: Vec::new(),
        toolchains: Vec::new(),
        elevation_tools: vec![ElevationTool::Pkexec, ElevationTool::Sudo],
    };
    let db = StorageDb::open_in_memory().expect("in-memory db");
    let runner = Arc::new(
        MockElevationRunner::new()
            .with_expected_password("hunter2")
            .with_passwordless(true),
    );
    let backend =
        RealCoreBackend::with_context(profile.clone(), paths, cow_vault_test_config(), Some(db))
            .expect("backend")
            .with_elevation_runner(runner.clone());

    assert!(backend.has_passwordless_elevation());

    let item = broomie_core::cleaners::CleanItem {
        id: "sys.journal".to_string(),
        cleaner_id: "system.linux".to_string(),
        label: "Journal".to_string(),
        path: std::path::PathBuf::from("/var/log/journal"),
        allowed_root: None,
        size_bytes: 512,
        file_count: 1,
        category: broomie_core::cleaners::CleanerCategory::System,
        risk: broomie_core::cleaners::RiskLevel::Moderate,
        method: CleanMethod::CliCommand {
            program: "journalctl".to_string(),
            args: vec!["--vacuum-time=7d".to_string()],
        },
        selected_by_default: false,
        requires_elevation: broomie_core::platform::ElevationPlan::for_command(
            &profile,
            "journalctl",
            &["--vacuum-time=7d"],
            "Vacuum journal",
        ),
        active_pids: Vec::new(),
        activity: None,
        guard_process_names: Vec::new(),
        guard_app_label: None,
        notes: None,
    };

    let (tx_bad, mut rx_bad) = mpsc::channel(16);
    let err = backend
        .execute(
            CoreCommand::CleanItemsElevated {
                items: vec![item.clone()],
                mode: DeletionMode::Permanent,
                allow_active: false,
                credential: ElevationCredential::Password(ElevationPassword::new(
                    "nope".to_string(),
                )),
                allow_permanent_for_elevated: false,
            },
            tx_bad,
            CancellationToken::new(),
        )
        .await
        .expect_err("bad password must fail");
    assert!(matches!(err, BroomieError::ElevationAuthFailed(_)));
    assert!(matches!(
        rx_bad.try_recv().ok(),
        Some(CoreEvent::ElevationAuthFailed(_))
    ));
    assert!(runner.executed_commands().is_empty());

    let ok_evs = dispatch(
        &backend,
        CoreCommand::CleanItemsElevated {
            items: vec![item.clone()],
            mode: DeletionMode::Permanent,
            allow_active: false,
            credential: ElevationCredential::Password(ElevationPassword::new(
                "hunter2".to_string(),
            )),
            allow_permanent_for_elevated: false,
        },
    )
    .await;
    assert!(matches!(
        ok_evs.last(),
        Some(CoreEvent::CleanCompleted(s)) if s.succeeded_count == 1 && s.freed_bytes == 512
    ));
    assert_eq!(runner.executed_commands().len(), 1);

    // TOCTOU safeguard: when `sudo -n` is NOT active (`passwordless == false`), passing an empty
    // password must fail immediately with ElevationAuthFailed WITHOUT calling `validate_password`
    // (`sudo -S -k`), avoiding spurious PAM failure lockouts.
    let expired_runner = Arc::new(
        MockElevationRunner::new()
            .with_expected_password("hunter2")
            .with_passwordless(false),
    );
    let expired_backend = RealCoreBackend::with_context(
        profile,
        StandardPaths::for_home(tmp.path().join("home2")),
        cow_vault_test_config(),
        None,
    )
    .expect("expired backend")
    .with_elevation_runner(expired_runner.clone());
    assert!(!expired_backend.has_passwordless_elevation());
    let (tx_empty, mut rx_empty) = mpsc::channel(16);
    let empty_err = expired_backend
        .execute(
            CoreCommand::CleanItemsElevated {
                items: vec![item],
                mode: DeletionMode::Permanent,
                allow_active: false,
                credential: ElevationCredential::Password(ElevationPassword::new(String::new())),
                allow_permanent_for_elevated: false,
            },
            tx_empty,
            CancellationToken::new(),
        )
        .await
        .expect_err("expired empty passwordless session must abort");
    assert!(matches!(empty_err, BroomieError::ElevationAuthFailed(_)));
    assert!(matches!(
        rx_empty.try_recv().ok(),
        Some(CoreEvent::ElevationAuthFailed(_))
    ));
    assert_eq!(expired_runner.validate_calls(), 0);
    assert!(expired_runner.executed_commands().is_empty());
}

#[tokio::test]
async fn list_diagnostic_logs_mock_and_real_backend() {
    // 1. MockCoreBackend seeds 2 entries and records errors/warnings on clean ops.
    let mock = MockCoreBackend::new().with_elevation_password("secret");
    let mock_evs = dispatch(&mock, CoreCommand::ListDiagnosticLogs { limit: 10 }).await;
    let initial = match mock_evs.as_slice() {
        [CoreEvent::DiagnosticLogsReady(entries)] => entries,
        other => panic!("unexpected mock diagnostic events: {other:?}"),
    };
    assert_eq!(initial.len(), 2);
    assert_eq!(initial[0].level, DiagnosticLevel::Error);
    assert_eq!(initial[0].source, "broomie_core::safety");
    assert_eq!(initial[1].level, DiagnosticLevel::Warn);
    assert_eq!(initial[1].source, "broomie_cleaners::dev::docker");

    // 2. RealCoreBackend merges live diagnostics with broomie.log tail, deduplicates,
    //    and never creates broomie.log when absent.
    let tmp = TempDir::new().expect("tempdir");
    let paths = StandardPaths::for_home(tmp.path().join("home"));
    let profile = PlatformProfile {
        os: OsKind::Linux(LinuxDistro::Arch),
        arch: "x86_64".to_string(),
        hostname: "diag-test".to_string(),
        is_wsl: false,
        is_container: false,
        desktop_env: None,
        privilege: PrivilegeLevel::User,
        package_managers: Vec::new(),
        toolchains: Vec::new(),
        elevation_tools: Vec::new(),
    };
    let backend =
        RealCoreBackend::with_context(profile, paths.clone(), BroomieConfig::default(), None)
            .expect("backend")
            .with_read_only(true);

    let log_file = paths.broomie_log_file();
    assert!(!log_file.exists());
    let no_file_evs = dispatch(&backend, CoreCommand::ListDiagnosticLogs { limit: 50 }).await;
    assert!(matches!(
        no_file_evs.as_slice(),
        [CoreEvent::DiagnosticLogsReady(_)]
    ));
    assert!(
        !log_file.exists(),
        "ListDiagnosticLogs must never create broomie.log"
    );

    // Seed unique live entry and persisted log file with one duplicate and one file-only error.
    let unique_dup_msg = format!(
        "live-and-file-dup-{}",
        chrono::Utc::now().timestamp_nanos_opt().unwrap_or(1)
    );
    let unique_file_msg = format!(
        "file-only-err-{}",
        chrono::Utc::now().timestamp_nanos_opt().unwrap_or(2)
    );
    record_diagnostic(
        DiagnosticLevel::Warn,
        "broomie_core::diag_test",
        &unique_dup_msg,
        None,
    );

    std::fs::create_dir_all(log_file.parent().expect("log parent")).expect("mkdir");
    std::fs::write(
        &log_file,
        format!(
            "2026-12-02T12:00:00Z  WARN broomie_core::diag_test: {unique_dup_msg}\n\
             2026-12-02T12:01:00Z  INFO broomie_core::diag_test: info line filtered from file\n\
             2026-12-02T12:02:00Z ERROR broomie_core::diag_file: {unique_file_msg}\n"
        ),
    )
    .expect("write log file");

    let merged_evs = dispatch(&backend, CoreCommand::ListDiagnosticLogs { limit: 100 }).await;
    let merged = match merged_evs.as_slice() {
        [CoreEvent::DiagnosticLogsReady(entries)] => entries,
        other => panic!("unexpected merged diagnostic events: {other:?}"),
    };

    let dup_matches: Vec<_> = merged
        .iter()
        .filter(|e| e.message == unique_dup_msg)
        .collect();
    assert_eq!(
        dup_matches.len(),
        1,
        "duplicate (level, source, message) must be deduped"
    );
    assert!(
        dup_matches[0].id >= 1,
        "live in-memory entry should win over file entry"
    );

    let file_only = merged
        .iter()
        .find(|e| e.message == unique_file_msg)
        .expect("file-only ERROR should be included");
    assert_eq!(file_only.id, 0, "persisted entry must use synthetic id 0");
    assert_eq!(file_only.level, DiagnosticLevel::Error);
    assert!(
        file_only.is_persisted_history(),
        "file-only entry must be marked as persisted history"
    );
    assert!(
        !dup_matches[0].is_persisted_history(),
        "live winning entry must remain live origin"
    );
    assert!(
        !merged
            .iter()
            .any(|e| e.message == "info line filtered from file"),
        "INFO lines from log file should be excluded"
    );
}

#[tokio::test]
async fn clear_diagnostic_logs_persists_watermark_and_suppresses_old_file_entries() {
    let tmp = TempDir::new().expect("tempdir");
    let paths = StandardPaths::for_home(tmp.path().join("home"));
    let profile = PlatformProfile {
        os: OsKind::Linux(LinuxDistro::Arch),
        arch: "x86_64".to_string(),
        hostname: "diag-clear-test".to_string(),
        is_wsl: false,
        is_container: false,
        desktop_env: None,
        privilege: PrivilegeLevel::User,
        package_managers: Vec::new(),
        toolchains: Vec::new(),
        elevation_tools: Vec::new(),
    };
    let backend =
        RealCoreBackend::with_context(profile, paths.clone(), BroomieConfig::default(), None)
            .expect("backend");

    let log_file = paths.broomie_log_file();
    std::fs::create_dir_all(log_file.parent().expect("log parent")).expect("mkdir");
    let old_msg = format!(
        "old-cleared-error-{}",
        chrono::Utc::now().timestamp_nanos_opt().unwrap_or(10)
    );
    std::fs::write(
        &log_file,
        format!("2026-12-04T14:17:00Z ERROR broomie_core::old: {old_msg}\n"),
    )
    .expect("write log file");

    let cleared_at = chrono::DateTime::parse_from_rfc3339("2026-12-05T01:00:00Z")
        .expect("valid ts")
        .with_timezone(&chrono::Utc);
    let _ = dispatch(
        &backend,
        CoreCommand::ClearDiagnosticLogs {
            cleared_after: Some(cleared_at),
        },
    )
    .await;

    assert_eq!(
        broomie_core::load_logs_cleared_after(&paths),
        Some(cleared_at)
    );
    assert_eq!(
        std::fs::read_to_string(&log_file).expect("read truncated log"),
        ""
    );

    // Simulate a locked log file (e.g. Windows handle lock preventing truncation) where old
    // lines still sit alongside a newer line written after `cleared_at`.
    let fresh_msg = format!(
        "fresh-post-clear-error-{}",
        chrono::Utc::now().timestamp_nanos_opt().unwrap_or(20)
    );
    std::fs::write(
        &log_file,
        format!(
            "2026-12-04T14:17:00Z ERROR broomie_core::old: {old_msg}\n\
             2026-12-05T01:00:05Z ERROR broomie_core::new: {fresh_msg}\n"
        ),
    )
    .expect("write simulated locked + new log lines");

    let evs = dispatch(&backend, CoreCommand::ListDiagnosticLogs { limit: 100 }).await;
    let listed = match evs.as_slice() {
        [CoreEvent::DiagnosticLogsReady(entries)] => entries,
        other => panic!("unexpected events: {other:?}"),
    };
    assert!(
        !listed.iter().any(|e| e.message == old_msg),
        "old lines <= watermark must remain suppressed even if log file was not truncated"
    );
    let fresh = listed
        .iter()
        .find(|e| e.message == fresh_msg)
        .expect("fresh entry after watermark should load");
    assert!(fresh.is_persisted_history());

    // Read-only RealCoreBackend must refuse ClearDiagnosticLogs without mutating watermark.
    let ro_real =
        RealCoreBackend::new_read_only_with_paths(paths.clone()).expect("read-only real backend");
    let (tx, _rx) = mpsc::channel(4);
    let real_err = ro_real
        .execute(
            CoreCommand::ClearDiagnosticLogs {
                cleared_after: None,
            },
            tx,
            CancellationToken::new(),
        )
        .await
        .expect_err("read-only RealCoreBackend must refuse ClearDiagnosticLogs");
    assert!(real_err.to_string().contains("read-only"));
    assert_eq!(
        broomie_core::load_logs_cleared_after(&paths),
        Some(cleared_at)
    );
}

#[test]
fn broomie_config_load_from_is_fail_closed_on_corrupt_or_unreadable_config() {
    let tmp = TempDir::new().expect("tempdir");
    let home = tmp.path().join("home");
    let paths = StandardPaths::for_home(home);
    let cfg_path = paths.broomie_config_path();

    // Missing config returns default cleanly.
    assert!(!cfg_path.exists());
    let missing_cfg = BroomieConfig::load_from(&cfg_path).expect("missing config uses default");
    assert_eq!(missing_cfg.idle_days, 14);
    assert!(missing_cfg.excludes.is_empty());

    // Corrupt TOML on disk MUST fail closed rather than silently falling back to empty excludes.
    std::fs::create_dir_all(cfg_path.parent().expect("parent")).expect("mkdir");
    std::fs::write(&cfg_path, b"excludes = [\"unterminated\n").expect("write corrupt toml");
    let parse_err = BroomieConfig::load_from(&cfg_path).expect_err("corrupt TOML must return Err");
    assert!(matches!(parse_err, BroomieError::ConfigParse(_)));
    let load_or_err =
        BroomieConfig::load_or_default(&paths).expect_err("load_or_default must fail closed");
    assert!(matches!(load_or_err, BroomieError::ConfigParse(_)));

    // Broken symlink at config.toml also exists on disk and must fail closed.
    #[cfg(unix)]
    {
        let broken_path = tmp.path().join("broken_config.toml");
        std::os::unix::fs::symlink(tmp.path().join("does_not_exist.toml"), &broken_path)
            .expect("broken symlink");
        let sym_err =
            BroomieConfig::load_from(&broken_path).expect_err("broken symlink must fail closed");
        assert!(matches!(sym_err, BroomieError::Io(_)));
    }

    // Directory at config path must fail closed with Io error.
    let dir_cfg = tmp.path().join("dir_config.toml");
    std::fs::create_dir_all(&dir_cfg).expect("mkdir dir_cfg");
    let dir_err = BroomieConfig::load_from(&dir_cfg).expect_err("directory config must fail");
    assert!(matches!(dir_err, BroomieError::Io(_)));
}

#[tokio::test]
async fn hidden_space_insights_and_uninstaller_edr_guard_and_config_refs() {
    let tmp = TempDir::new().expect("tempdir");
    let home = tmp.path().join("home");
    std::fs::create_dir_all(home.join(".local/share/mise/installs/node/22")).expect("mkdir mise");
    std::fs::write(
        home.join(".local/share/mise/installs/node/22/bin"),
        vec![0u8; 4096],
    )
    .expect("write mise");
    std::fs::write(
        home.join(".zshrc"),
        "export PATH=\"$HOME/.legacy-tool/bin:$PATH\"\n# CrowdStrike Falcon sensor note\n",
    )
    .expect("write .zshrc");
    std::fs::create_dir_all(home.join(".config/falcon-sensor")).expect("mkdir remnant");
    std::fs::write(home.join(".config/falcon-sensor/state.json"), b"{}").expect("write state");
    std::fs::create_dir_all(home.join(".config/legacy-tool")).expect("mkdir legacy remnant");
    std::fs::write(home.join(".config/legacy-tool/cfg.toml"), b"x=1").expect("write legacy cfg");

    let paths = StandardPaths::for_home(home.clone());
    let profile = PlatformProfile {
        os: OsKind::Linux(LinuxDistro::Arch),
        arch: "x86_64".to_string(),
        hostname: "uninst-test".to_string(),
        is_wsl: false,
        is_container: false,
        desktop_env: None,
        privilege: PrivilegeLevel::User,
        package_managers: Vec::new(),
        toolchains: Vec::new(),
        elevation_tools: Vec::new(),
    };
    let db = StorageDb::open_in_memory().expect("in-memory db");
    let ro_backend = RealCoreBackend::with_context(
        profile.clone(),
        paths.clone(),
        BroomieConfig::default(),
        None,
    )
    .expect("ro backend")
    .with_read_only(true);
    let backend = RealCoreBackend::with_context(profile, paths, cow_vault_test_config(), Some(db))
        .expect("backend");

    // 1. ListHiddenSpaceInsights is strictly read-only and returns real insights on disk.
    let insight_evs = dispatch(&ro_backend, CoreCommand::ListHiddenSpaceInsights).await;
    let insights = match insight_evs.as_slice() {
        [CoreEvent::HiddenSpaceInsightsReady(list)] => list,
        other => panic!("unexpected hidden space events: {other:?}"),
    };
    assert!(insights.iter().any(|i| i.id == "mise_installs"));

    // 2. Vendor-managed EDR/MDM software refuses automated non-dry-run uninstall cleanly.
    let edr_evs = dispatch(
        &backend,
        CoreCommand::UninstallApp {
            app_identifier: "CrowdStrike Falcon".to_string(),
            remnants_only: false,
            mode: DeletionMode::Permanent,
            keep_data: false,
            selected_remnant_paths: None,
            credential: Default::default(),
            allow_permanent_for_elevated: false,
        },
    )
    .await;
    let clean_sum = edr_evs
        .iter()
        .find_map(|e| match e {
            CoreEvent::CleanCompleted(s) => Some(s),
            _ => None,
        })
        .expect("CleanCompleted emitted");
    assert_eq!(clean_sum.skipped_count, 1);
    assert_eq!(clean_sum.succeeded_count, 0);
    assert!(
        clean_sum.outcomes[0]
            .error
            .as_deref()
            .is_some_and(|m| m.contains("CrowdStrike"))
    );
    assert!(home.join(".config/falcon-sensor/state.json").exists());

    let refs_ev = edr_evs
        .iter()
        .find_map(|e| match e {
            CoreEvent::UninstallConfigRefsReady {
                app_identifier,
                refs,
                official_warning,
            } => Some((app_identifier, refs, official_warning)),
            _ => None,
        })
        .expect("UninstallConfigRefsReady emitted");
    assert_eq!(refs_ev.0, "CrowdStrike Falcon");
    assert!(
        refs_ev
            .2
            .as_deref()
            .is_some_and(|w| w.contains("CrowdStrike"))
    );
    assert_eq!(refs_ev.1.len(), 1);
    assert_eq!(refs_ev.1[0].line, 2);

    // 2b. Normal uninstall runs config reference scan and cleans remnant cleanly.
    let norm_evs = dispatch(
        &backend,
        CoreCommand::UninstallApp {
            app_identifier: "legacy-tool".to_string(),
            remnants_only: true,
            mode: DeletionMode::Permanent,
            keep_data: false,
            selected_remnant_paths: None,
            credential: Default::default(),
            allow_permanent_for_elevated: false,
        },
    )
    .await;
    assert!(norm_evs.iter().any(|e| matches!(
        e,
        CoreEvent::CleanCompleted(s) if s.succeeded_count == 1
    )));
    assert!(norm_evs.iter().any(|e| matches!(
        e,
        CoreEvent::UninstallConfigRefsReady {
            app_identifier,
            refs,
            official_warning: None,
        } if app_identifier == "legacy-tool" && refs.len() == 1 && refs[0].line == 1
    )));
    assert!(!home.join(".config/legacy-tool").exists());

    // 3. MockCoreBackend also refuses CrowdStrike Falcon non-dry-run uninstall cleanly.
    let mock = MockCoreBackend::new();
    let mock_edr = dispatch(
        &mock,
        CoreCommand::UninstallApp {
            app_identifier: "com.crowdstrike.falcon".to_string(),
            remnants_only: false,
            mode: DeletionMode::Trash,
            keep_data: false,
            selected_remnant_paths: None,
            credential: Default::default(),
            allow_permanent_for_elevated: false,
        },
    )
    .await;
    assert!(mock_edr.iter().any(|e| matches!(
        e,
        CoreEvent::CleanCompleted(s) if s.skipped_count == 1 && s.succeeded_count == 0
    )));
    assert!(mock_edr.iter().any(|e| matches!(
        e,
        CoreEvent::UninstallConfigRefsReady { official_warning: Some(w), .. } if w.contains("CrowdStrike")
    )));
}

#[tokio::test]
async fn autostart_read_only_real_and_mock_backend_roundtrips() {
    // 1. RealCoreBackend::new_read_only_with_paths: GetAutoStartStatus is zero-mutation;
    //    SetAutoStart fails closed and creates zero files or directories.
    let ro_tmp = TempDir::new().expect("ro tempdir");
    let ro_home = ro_tmp.path().join("home");
    let ro_paths = StandardPaths::for_home(ro_home.clone());
    let ro_backend =
        RealCoreBackend::new_read_only_with_paths(ro_paths.clone()).expect("read-only backend");

    let status_evs = dispatch(&ro_backend, CoreCommand::GetAutoStartStatus).await;
    assert!(matches!(
        status_evs.as_slice(),
        [CoreEvent::AutoStartStatusReady(s)] if !s.enabled
    ));
    assert!(!ro_home.exists());

    let (tx, mut rx) = mpsc::channel(8);
    let err = ro_backend
        .execute(
            CoreCommand::SetAutoStart {
                enabled: true,
                mode: AutoStartMode::Gui,
            },
            tx,
            CancellationToken::new(),
        )
        .await
        .expect_err("SetAutoStart must fail closed on read-only backend");
    assert!(err.to_string().contains("read-only"));
    assert!(rx.try_recv().is_err());
    assert!(!ro_home.exists());

    // 2. RealCoreBackend::with_context enables, syncs config.start_with_system, and disables cleanly.
    let rw_tmp = TempDir::new().expect("rw tempdir");
    let rw_home = rw_tmp.path().join("home");
    let rw_paths = StandardPaths::for_home(rw_home.clone());
    let linux_profile = PlatformProfile {
        os: OsKind::Linux(LinuxDistro::Arch),
        arch: "x86_64".to_string(),
        hostname: "autostart-test".to_string(),
        is_wsl: false,
        is_container: false,
        desktop_env: Some("Hyprland".to_string()),
        privilege: PrivilegeLevel::User,
        package_managers: Vec::new(),
        toolchains: Vec::new(),
        elevation_tools: Vec::new(),
    };
    let db = StorageDb::open_in_memory().expect("in-memory db");
    let rw_backend = RealCoreBackend::with_context(
        linux_profile,
        rw_paths.clone(),
        BroomieConfig::default(),
        Some(db),
    )
    .expect("rw backend");

    assert!(!rw_backend.config().start_with_system);
    let en_evs = dispatch(
        &rw_backend,
        CoreCommand::SetAutoStart {
            enabled: true,
            mode: AutoStartMode::Sentinel,
        },
    )
    .await;
    assert!(matches!(
        en_evs.as_slice(),
        [CoreEvent::AutoStartStatusReady(s)]
            if s.enabled
                && s.mode == AutoStartMode::Sentinel
                && s.backend == AutoStartBackend::LinuxXdgAutostart
    ));
    assert!(rw_backend.config().start_with_system);
    assert!(
        BroomieConfig::load_or_default(&rw_paths)
            .expect("reload config")
            .start_with_system
    );
    assert!(rw_home.join(".config/autostart/broomie.desktop").is_file());

    let dis_evs = dispatch(
        &rw_backend,
        CoreCommand::SetAutoStart {
            enabled: false,
            mode: AutoStartMode::Gui,
        },
    )
    .await;
    assert!(matches!(
        dis_evs.as_slice(),
        [CoreEvent::AutoStartStatusReady(s)] if !s.enabled
    ));
    assert!(!rw_backend.config().start_with_system);
    assert!(
        !BroomieConfig::load_or_default(&rw_paths)
            .expect("reload config")
            .start_with_system
    );
    assert!(!rw_home.join(".config/autostart/broomie.desktop").exists());

    // 3. MockCoreBackend toggle roundtrip.
    let mock = MockCoreBackend::new();
    let m0 = dispatch(&mock, CoreCommand::GetAutoStartStatus).await;
    assert!(matches!(
        m0.as_slice(),
        [CoreEvent::AutoStartStatusReady(s)] if !s.enabled && s.mode == AutoStartMode::Gui
    ));
    assert!(!mock.config().start_with_system);

    let m1 = dispatch(
        &mock,
        CoreCommand::SetAutoStart {
            enabled: true,
            mode: AutoStartMode::Sentinel,
        },
    )
    .await;
    assert!(matches!(
        m1.as_slice(),
        [CoreEvent::AutoStartStatusReady(s)]
            if s.enabled && s.mode == AutoStartMode::Sentinel && s.command.is_some()
    ));
    assert!(mock.config().start_with_system);

    let m2 = dispatch(&mock, CoreCommand::GetAutoStartStatus).await;
    assert!(matches!(
        m2.as_slice(),
        [CoreEvent::AutoStartStatusReady(s)] if s.enabled && s.mode == AutoStartMode::Sentinel
    ));

    let m3 = dispatch(
        &mock,
        CoreCommand::SetAutoStart {
            enabled: false,
            mode: AutoStartMode::Gui,
        },
    )
    .await;
    assert!(matches!(
        m3.as_slice(),
        [CoreEvent::AutoStartStatusReady(s)] if !s.enabled && s.command.is_none()
    ));
    assert!(!mock.config().start_with_system);
}

#[test]
fn minimize_to_tray_defaults_false_and_write_clean_report_ledger_writes_summary() {
    let default_cfg = BroomieConfig::default();
    assert!(!default_cfg.minimize_to_tray);

    let parsed: BroomieConfig = toml::from_str("minimize_to_tray = true\n").expect("parse toml");
    assert!(parsed.minimize_to_tray);

    let legacy_parsed: BroomieConfig = toml::from_str("idle_days = 7\n").expect("parse legacy");
    assert!(!legacy_parsed.minimize_to_tray);
    assert_eq!(legacy_parsed.idle_days, 7);

    let tmp = TempDir::new().expect("tempdir");
    let ledger_path = tmp.path().join("reports/ledger.txt");
    let item = CleanItem {
        id: "system.common:thumbs".to_string(),
        cleaner_id: "system.common".to_string(),
        label: "Thumbnails".to_string(),
        path: tmp.path().join("thumbs"),
        allowed_root: Some(tmp.path().to_path_buf()),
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
    };
    let summary = CleanSummary {
        session_id: "sess-ledger-1".to_string(),
        mode: DeletionMode::Trash,
        freed_bytes: 2048,
        succeeded_count: 1,
        failed_count: 0,
        skipped_count: 0,
        outcomes: vec![CleanItemOutcome {
            item_id: item.id.clone(),
            path: item.path.clone(),
            size_bytes: 2048,
            outcome: "Trashed".to_string(),
            error: None,
        }],
    };
    write_clean_report_ledger(&ledger_path, &summary, &[item]).expect("write ledger");
    let content = std::fs::read_to_string(&ledger_path).expect("read ledger");
    assert!(content.contains("Broomie Clean Ledger"));
    assert!(content.contains("sess-ledger-1"));
    assert!(content.contains("2.0 KiB"));
    assert!(content.contains("Safe"));
    assert!(content.contains("Trashed"));
}

#[tokio::test]
async fn phase0_new_core_commands_and_cargo_sweep_parity() {
    let tmp = TempDir::new().expect("tempdir");
    let home = tmp.path().join("home");
    std::fs::create_dir_all(&home).expect("mkdir home");
    let paths = StandardPaths::for_home(home.clone());
    let profile = PlatformProfile {
        os: OsKind::Linux(LinuxDistro::Arch),
        arch: "x86_64".to_string(),
        hostname: "phase0-test".to_string(),
        is_wsl: false,
        is_container: false,
        desktop_env: None,
        privilege: PrivilegeLevel::User,
        package_managers: Vec::new(),
        toolchains: Vec::new(),
        elevation_tools: Vec::new(),
    };

    // RealCoreBackend tests: hygiene_timer_status, RadarTimerStatus, HygieneTimerStatus,
    // AcknowledgeSentinelEvent, ScanExternalVolume, GetTouchIdStatus, ScanUniversalApps,
    // and ScanCleaners with sweep_days.
    let db = StorageDb::open_in_memory().expect("in-memory db");
    let ev_id = db
        .record_sentinel_event(&broomie_storage::SentinelEventRecord {
            id: None,
            captured_at: chrono::Utc::now(),
            app_name: "DemoApp".to_string(),
            trigger_path: "/tmp/DemoApp.desktop".to_string(),
            event_kind: "app_trashed".to_string(),
            remnant_count: 1,
            remnant_bytes: 1024,
            detail_json: "{}".to_string(),
            acknowledged: false,
        })
        .expect("insert sentinel event");

    let backend = RealCoreBackend::with_context(
        profile.clone(),
        paths.clone(),
        BroomieConfig::default(),
        Some(db),
    )
    .expect("real backend");

    let radar_evs = dispatch(&backend, CoreCommand::RadarTimerStatus).await;
    assert!(matches!(
        radar_evs.as_slice(),
        [CoreEvent::RadarTimerUpdated(s)] if !s.installed
    ));

    let hyg_status = hygiene_timer_status(&profile, &paths, "daily-safe").expect("hygiene status");
    assert!(!hyg_status.installed);

    let hyg_evs = dispatch(
        &backend,
        CoreCommand::HygieneTimerStatus {
            profile_name: "daily-safe".to_string(),
        },
    )
    .await;
    assert!(matches!(
        hyg_evs.as_slice(),
        [CoreEvent::HygieneTimerUpdated { profile_name, status }]
            if profile_name == "daily-safe" && !status.installed
    ));

    let ack_evs = dispatch(
        &backend,
        CoreCommand::AcknowledgeSentinelEvent { id: ev_id },
    )
    .await;
    assert!(matches!(
        ack_evs.as_slice(),
        [CoreEvent::SentinelEventAcknowledged { id }] if *id == ev_id
    ));
    let listed = dispatch(&backend, CoreCommand::ListSentinelEvents { limit: 10 }).await;
    assert!(matches!(
        listed.as_slice(),
        [CoreEvent::SentinelEventsReady(rows)] if rows.len() == 1 && rows[0].acknowledged
    ));

    let ext_root = tmp.path().join("usb_drive");
    std::fs::create_dir_all(&ext_root).expect("mkdir ext");
    std::fs::write(ext_root.join(".DS_Store"), b"ds").expect("write ds");
    let ext_evs = dispatch(
        &backend,
        CoreCommand::ScanExternalVolume {
            root: ext_root.clone(),
        },
    )
    .await;
    assert!(matches!(
        ext_evs.as_slice(),
        [CoreEvent::ExternalVolumeScanned { root, items, total_bytes, .. }]
            if root == &ext_root && items.len() == 1 && *total_bytes == 2
    ));

    let tid_evs = dispatch(&backend, CoreCommand::GetTouchIdStatus).await;
    assert!(matches!(
        tid_evs.as_slice(),
        [CoreEvent::TouchIdStatusReady(s)] if !s.supported_os
    ));

    let slim_evs = dispatch(&backend, CoreCommand::ScanUniversalApps { root: None }).await;
    assert!(matches!(
        slim_evs.as_slice(),
        [CoreEvent::SlimCandidatesReady(c)] if c.is_empty()
    ));

    // ScanCleaners with sweep_days on a Rust project
    let rust_proj = home.join("code/sample_rust");
    let inc_dir = rust_proj.join("target/debug/incremental");
    std::fs::create_dir_all(&inc_dir).expect("mkdir inc");
    std::fs::write(rust_proj.join("Cargo.toml"), "[package]\nname=\"sample\"\n").expect("cargo");
    std::fs::write(inc_dir.join("old.bin"), vec![1u8; 64]).expect("write bin");
    let sweep_evs = dispatch(
        &backend,
        CoreCommand::ScanCleaners {
            profile: ScanProfile::Dev,
            filter: None,
            idle_days_override: None,
            include_recent_projects: true,
            sweep_days: Some(3650),
        },
    )
    .await;
    let sweep_summary = sweep_evs
        .iter()
        .find_map(|e| match e {
            CoreEvent::ScanCompleted(s) => Some(s),
            _ => None,
        })
        .expect("ScanCompleted");
    assert!(
        !sweep_summary
            .items
            .iter()
            .any(|i| i.cleaner_id == "dev.rust.sweep"),
        "newly written incremental file must not be swept with 3650d threshold"
    );

    // Zero-day threshold collects stale incremental artifacts in one pass alongside `dev.projects`
    std::thread::sleep(std::time::Duration::from_millis(10));
    let zero_sweep_evs = dispatch(
        &backend,
        CoreCommand::ScanCleaners {
            profile: ScanProfile::Dev,
            filter: None,
            idle_days_override: None,
            include_recent_projects: true,
            sweep_days: Some(0),
        },
    )
    .await;
    let zero_sweep_summary = zero_sweep_evs
        .iter()
        .find_map(|e| match e {
            CoreEvent::ScanCompleted(s) => Some(s),
            _ => None,
        })
        .expect("ScanCompleted zero sweep");
    assert!(
        zero_sweep_summary
            .items
            .iter()
            .any(|i| i.cleaner_id == "dev.projects" && i.path == rust_proj.join("target")),
        "expected dev.projects Rust target item"
    );
    assert!(
        zero_sweep_summary
            .items
            .iter()
            .any(|i| i.cleaner_id == "dev.rust.sweep" && i.path == inc_dir.join("old.bin")),
        "sweep_days=0 must emit dev.rust.sweep item in single pass"
    );

    // MockCoreBackend parity for all new commands
    let mock = MockCoreBackend::new();
    assert!(matches!(
        dispatch(&mock, CoreCommand::RadarTimerStatus)
            .await
            .as_slice(),
        [CoreEvent::RadarTimerUpdated(_)]
    ));
    assert!(matches!(
        dispatch(&mock, CoreCommand::AcknowledgeSentinelEvent { id: 1 })
            .await
            .as_slice(),
        [CoreEvent::SentinelEventAcknowledged { id: 1 }]
    ));
    assert!(matches!(
        dispatch(
            &mock,
            CoreCommand::InstallHygieneTimer {
                profile_name: "daily-safe".to_string(),
                interval_hours: None,
            }
        )
        .await
        .as_slice(),
        [CoreEvent::HygieneTimerUpdated { profile_name, status }]
            if profile_name == "daily-safe" && status.installed
    ));
    assert!(matches!(
        dispatch(
            &mock,
            CoreCommand::UninstallHygieneTimer {
                profile_name: "daily-safe".to_string(),
            }
        )
        .await
        .as_slice(),
        [CoreEvent::HygieneTimerUpdated { profile_name, status }]
            if profile_name == "daily-safe" && !status.installed
    ));
    assert!(matches!(
        dispatch(
            &mock,
            CoreCommand::ScanExternalVolume {
                root: std::path::PathBuf::from("/media/usb")
            }
        )
        .await
        .as_slice(),
        [CoreEvent::ExternalVolumeScanned { .. }]
    ));
    assert!(matches!(
        dispatch(
            &mock,
            CoreCommand::CheckUpdate {
                repo: "era-oss/broomie".to_string(),
                target_package: UpdatePackage::Gui,
                force: false,
                current_version: None,
            }
        )
        .await
        .as_slice(),
        [CoreEvent::UpdateCheckReady(_)]
    ));
    let apply_events = dispatch(
        &mock,
        CoreCommand::ApplyUpdate {
            repo: "era-oss/broomie".to_string(),
            target_package: UpdatePackage::Gui,
            force: false,
        },
    )
    .await;
    assert!(
        apply_events
            .iter()
            .any(|ev| matches!(ev, CoreEvent::UpdateProgress(_))),
        "ApplyUpdate must emit UpdateProgress events: {apply_events:?}"
    );
    assert!(matches!(
        apply_events.last(),
        Some(CoreEvent::UpdateApplied(res)) if res.binary_path.ends_with("broomie-gui")
    ));
    assert!(matches!(
        dispatch(&mock, CoreCommand::GetTouchIdStatus)
            .await
            .as_slice(),
        [CoreEvent::TouchIdStatusReady(_)]
    ));
    assert!(matches!(
        dispatch(
            &mock,
            CoreCommand::SetTouchId {
                enabled: true,
                dry_run: true,
                credential: ElevationCredential::NativePrompt,
            }
        )
        .await
        .as_slice(),
        [CoreEvent::TouchIdUpdated { dry_run: true, .. }]
    ));
    assert!(matches!(
        dispatch(&mock, CoreCommand::ScanUniversalApps { root: None })
            .await
            .as_slice(),
        [CoreEvent::SlimCandidatesReady(_)]
    ));
    assert!(matches!(
        dispatch(
            &mock,
            CoreCommand::SlimUniversalApps {
                paths: vec![std::path::PathBuf::from("/Applications/Demo.app")],
                dry_run: true,
                credential: ElevationCredential::NativePrompt,
            }
        )
        .await
        .as_slice(),
        [CoreEvent::SlimApplied(outcomes)] if outcomes.len() == 1 && outcomes[0].error.is_none()
    ));
}

#[tokio::test]
async fn sample_resources_uses_list_processes_light_for_io_tracker() {
    use broomie_core::platform::{PlatformError, ProcessInspector, ProcessSignaler, SignalKind};
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct SpyProcessBackend {
        full_calls: AtomicUsize,
        light_calls: AtomicUsize,
        written: AtomicUsize,
    }

    impl ProcessInspector for SpyProcessBackend {
        fn list_processes(&self) -> Result<Vec<ProcessInfo>, PlatformError> {
            self.full_calls.fetch_add(1, Ordering::SeqCst);
            Ok(Vec::new())
        }

        fn list_processes_light(&self) -> Result<Vec<ProcessInfo>, PlatformError> {
            self.light_calls.fetch_add(1, Ordering::SeqCst);
            let bytes = self.written.fetch_add(4096, Ordering::SeqCst) as u64 + 4096;
            Ok(vec![ProcessInfo {
                pid: 4242,
                ppid: Some(1),
                pgid: Some(4242),
                name: "cargo".to_string(),
                cmd: vec!["cargo".to_string()],
                exe: None,
                cwd: None,
                status: ProcessStatus::Running,
                cpu_percent: 5.0,
                memory_bytes: 1024,
                written_bytes: bytes,
                start_time_secs: 1000,
                run_time_secs: 10,
                listening_ports: Vec::new(),
            }])
        }

        fn is_process_alive(&self, pid: u32) -> bool {
            pid == 4242
        }

        fn current_pid(&self) -> u32 {
            9999
        }

        fn protected_ancestor_pids(&self) -> Vec<u32> {
            vec![0, 1, 9999]
        }
    }

    impl ProcessSignaler for SpyProcessBackend {
        fn send_signal(&self, _pid: u32, _signal: SignalKind) -> Result<(), PlatformError> {
            Ok(())
        }
        fn send_signal_pgid(&self, _pgid: u32, _signal: SignalKind) -> Result<(), PlatformError> {
            Ok(())
        }
        fn terminate_tree(&self, _root_pid: u32, _force: bool) -> Result<Vec<u32>, PlatformError> {
            Ok(Vec::new())
        }
    }

    let tmp = TempDir::new().expect("tempdir");
    let home = tmp.path().join("home");
    std::fs::create_dir_all(&home).expect("mkdir home");
    let paths = StandardPaths::for_home(home);
    let db = StorageDb::open_in_memory().expect("in-memory db");
    let spy = Arc::new(SpyProcessBackend {
        full_calls: AtomicUsize::new(0),
        light_calls: AtomicUsize::new(0),
        written: AtomicUsize::new(0),
    });

    let backend = RealCoreBackend::with_context(
        PlatformProfile::detect(),
        paths,
        BroomieConfig::default(),
        Some(db),
    )
    .expect("real backend")
    .with_process_backends(spy.clone(), spy.clone());

    let evs1 = dispatch(&backend, CoreCommand::SampleResources).await;
    assert!(matches!(evs1.as_slice(), [CoreEvent::ResourceTick(_)]));
    let evs2 = dispatch(&backend, CoreCommand::SampleResources).await;
    assert!(matches!(evs2.as_slice(), [CoreEvent::ResourceTick(_)]));

    assert_eq!(spy.full_calls.load(Ordering::SeqCst), 0);
    assert_eq!(spy.light_calls.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn real_backend_heals_mixed_v090_v080_db_and_degrades_cleanly_on_future_db() {
    use broomie_core::storage::{AuditRecord, LATEST_SCHEMA_VERSION};

    let tmp = TempDir::new().expect("tempdir");

    // 1. Mixed v0.9.0 + v0.8.0 state (`user_version = 1`, `schema_migrations = [1..=7]`) heals on startup.
    let mixed_home = tmp.path().join("mixed_home");
    std::fs::create_dir_all(&mixed_home).expect("mkdir mixed_home");
    let mixed_paths = StandardPaths::for_home(mixed_home);
    let mixed_db_path = mixed_paths.broomie_telemetry_db();
    {
        let seeded = StorageDb::open(&mixed_db_path).expect("seed baseline");
        seeded
            .record_audit(&AuditRecord {
                id: None,
                session_id: "mixed-s1".to_string(),
                timestamp: chrono::Utc::now(),
                cleaner_id: "system.temp".to_string(),
                path: "/tmp/mixed".to_string(),
                size_bytes: 512,
                deletion_mode: "Trash".to_string(),
                risk_level: "Safe".to_string(),
                outcome: "Trashed".to_string(),
                error_msg: None,
            })
            .expect("seed audit");
        drop(seeded);

        let conn = rusqlite::Connection::open(&mixed_db_path).expect("raw open mixed");
        conn.execute("DELETE FROM schema_migrations", [])
            .expect("clear schema_migrations");
        for v in 1..=7_i64 {
            conn.execute("INSERT INTO schema_migrations (version) VALUES (?1)", [v])
                .expect("seed legacy row");
        }
        conn.pragma_update(None, "user_version", 1_i64)
            .expect("set user_version=1");
    }

    let healed_backend = RealCoreBackend::new_with_paths(mixed_paths.clone())
        .expect("mixed v0.9.0/v0.8.0 db heals cleanly");
    assert!(healed_backend.storage().is_some());
    let logs = dispatch(&healed_backend, CoreCommand::ListAuditLogs { limit: 10 }).await;
    match logs.as_slice() {
        [CoreEvent::AuditLogsReady(entries)] => {
            assert_eq!(entries.len(), 1);
            assert_eq!(entries[0].session_id, "mixed-s1");
        }
        other => panic!("unexpected ListAuditLogs event: {other:?}"),
    }

    // 2. Future schema (v9) fails closed: Sentinel leftover build returns NotFound (not raw SQLite
    //    DataCorruption) and ProtectFileInVault fails fast without creating orphan clone files.
    let future_home = tmp.path().join("future_home");
    std::fs::create_dir_all(&future_home).expect("mkdir future_home");
    let future_paths = StandardPaths::for_home(future_home);
    let future_db_path = future_paths.broomie_telemetry_db();
    {
        let db = StorageDb::open(&future_db_path).expect("seed baseline");
        drop(db);
        let conn = rusqlite::Connection::open(&future_db_path).expect("raw open future");
        conn.pragma_update(None, "user_version", LATEST_SCHEMA_VERSION + 1)
            .expect("set future user_version");
    }

    let watched_dir = tmp.path().join("watched");
    let sample_file = watched_dir.join("keep.txt");
    std::fs::create_dir_all(&watched_dir).expect("mkdir watched");
    std::fs::write(&sample_file, b"important").expect("write watched file");

    let mut cfg = BroomieConfig::default();
    cfg.vault_config.enabled = true;
    cfg.vault_config.watched_dirs = vec![watched_dir.clone()];
    cfg.vault_config.vault_root = tmp.path().join("vault_store");
    cfg.save(&future_paths).expect("save config");

    let future_backend =
        RealCoreBackend::new_with_paths(future_paths).expect("degrade cleanly on v9");
    assert!(future_backend.storage().is_none());

    let (tx_sent, _rx_sent) = mpsc::channel(4);
    let sent_err = future_backend
        .execute(
            CoreCommand::BuildSentinelLeftoverItems { event_id: 42 },
            tx_sent,
            CancellationToken::new(),
        )
        .await
        .expect_err("sentinel leftover lookup must return NotFound when storage disabled");
    assert!(
        matches!(sent_err, BroomieError::NotFound(_)),
        "expected NotFound, got {sent_err:?}"
    );

    let (tx_vault, _rx_vault) = mpsc::channel(4);
    let vault_err = future_backend
        .execute(
            CoreCommand::ProtectFileInVault {
                path: sample_file,
                watched_root: Some(watched_dir),
            },
            tx_vault,
            CancellationToken::new(),
        )
        .await
        .expect_err("vault protect must fail fast when storage unavailable");
    assert!(
        matches!(vault_err, BroomieError::Other(_)),
        "expected storage-unavailable error, got {vault_err:?}"
    );
    assert!(
        !cfg.vault_config.vault_root.exists(),
        "vault must not leave untracked orphan files on disk when DB is unavailable"
    );
}
