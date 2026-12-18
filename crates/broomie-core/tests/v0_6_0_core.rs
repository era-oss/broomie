#![allow(clippy::expect_used)]

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use broomie_core::analyzer::InstallSnapshot;
use broomie_core::daemon::server::{is_background_job_allowed, is_mutating_command};
use broomie_core::monitor::{SmartCareDeferReason, SmartCareSchedulePolicy};
use broomie_core::platform::{
    ElevationTool, LinuxDistro, MockProcessBackend, OsKind, PlatformProfile, PrivilegeLevel,
    ProcessInfo, ProcessStatus, StandardPaths,
};
use broomie_core::recovery::{ConflictPolicy, VaultConfig};
use broomie_core::storage::{AuditRecord, StorageDb, VaultEntryRecord};
use broomie_core::{
    BroomieConfig, BroomieError, CoreBackend, CoreCommand, CoreEvent, MockCoreBackend,
    RealCoreBackend,
};
use chrono::{Duration as ChronoDuration, Utc};
use tempfile::TempDir;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

fn linux_profile() -> PlatformProfile {
    PlatformProfile {
        os: OsKind::Linux(LinuxDistro::Arch),
        arch: "x86_64".to_string(),
        hostname: "v060-test".to_string(),
        is_wsl: false,
        is_container: false,
        desktop_env: None,
        privilege: PrivilegeLevel::User,
        package_managers: Vec::new(),
        toolchains: Vec::new(),
        elevation_tools: vec![ElevationTool::Pkexec, ElevationTool::Sudo],
    }
}

async fn dispatch(backend: &dyn CoreBackend, cmd: CoreCommand) -> Vec<CoreEvent> {
    let (tx, mut rx) = mpsc::channel(64);
    backend
        .execute(cmd, tx, CancellationToken::new())
        .await
        .expect("backend command should succeed");
    let mut events = Vec::new();
    while let Ok(ev) = rx.try_recv() {
        events.push(ev);
    }
    events
}

async fn dispatch_err(backend: &dyn CoreBackend, cmd: CoreCommand) -> BroomieError {
    let (tx, _rx) = mpsc::channel(64);
    backend
        .execute(cmd, tx, CancellationToken::new())
        .await
        .expect_err("backend command should fail")
}

fn write_file(path: &Path, data: &[u8]) {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).expect("mkdir parent");
    }
    std::fs::write(path, data).expect("write test file");
}

fn mp4_box(fourcc: &[u8; 4], payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(8 + payload.len());
    out.extend_from_slice(&((8 + payload.len()) as u32).to_be_bytes());
    out.extend_from_slice(fourcc);
    out.extend_from_slice(payload);
    out
}

fn mp4_full_box(fourcc: &[u8; 4], version: u8, flags: u32, body: &[u8]) -> Vec<u8> {
    let mut payload = Vec::with_capacity(4 + body.len());
    payload.push(version);
    payload.push(((flags >> 16) & 0xFF) as u8);
    payload.push(((flags >> 8) & 0xFF) as u8);
    payload.push((flags & 0xFF) as u8);
    payload.extend_from_slice(body);
    mp4_box(fourcc, &payload)
}

fn build_synthetic_mp4(nalus: &[Vec<u8>]) -> (Vec<u8>, Vec<u8>) {
    let mut ftyp_body = Vec::new();
    ftyp_body.extend_from_slice(b"isom");
    ftyp_body.extend_from_slice(&512u32.to_be_bytes());
    ftyp_body.extend_from_slice(b"isom");
    ftyp_body.extend_from_slice(b"avc1");
    let ftyp = mp4_box(b"ftyp", &ftyp_body);

    let mut mdat_body = Vec::new();
    let mut offsets = Vec::new();
    let mut sizes = Vec::new();
    let mdat_data_start = ftyp.len() + 8;
    for nalu in nalus {
        offsets.push((mdat_data_start + mdat_body.len()) as u32);
        sizes.push((4 + nalu.len()) as u32);
        mdat_body.extend_from_slice(&(nalu.len() as u32).to_be_bytes());
        mdat_body.extend_from_slice(nalu);
    }
    let mdat = mp4_box(b"mdat", &mdat_body);

    let mut ftyp_plus_mdat = Vec::with_capacity(ftyp.len() + mdat.len());
    ftyp_plus_mdat.extend_from_slice(&ftyp);
    ftyp_plus_mdat.extend_from_slice(&mdat);

    let mut avc1_body = vec![0u8; 78];
    avc1_body[6..8].copy_from_slice(&1u16.to_be_bytes());
    avc1_body[24..26].copy_from_slice(&1280u16.to_be_bytes());
    avc1_body[26..28].copy_from_slice(&720u16.to_be_bytes());
    let avc1 = mp4_box(b"avc1", &avc1_body);
    let mut stsd_body = Vec::new();
    stsd_body.extend_from_slice(&1u32.to_be_bytes());
    stsd_body.extend_from_slice(&avc1);
    let stsd = mp4_full_box(b"stsd", 0, 0, &stsd_body);

    let mut stts_body = Vec::new();
    stts_body.extend_from_slice(&1u32.to_be_bytes());
    stts_body.extend_from_slice(&(nalus.len() as u32).to_be_bytes());
    stts_body.extend_from_slice(&3000u32.to_be_bytes());
    let stts = mp4_full_box(b"stts", 0, 0, &stts_body);

    let mut stsc_body = Vec::new();
    stsc_body.extend_from_slice(&1u32.to_be_bytes());
    stsc_body.extend_from_slice(&1u32.to_be_bytes());
    stsc_body.extend_from_slice(&1u32.to_be_bytes());
    stsc_body.extend_from_slice(&1u32.to_be_bytes());
    let stsc = mp4_full_box(b"stsc", 0, 0, &stsc_body);

    let mut stsz_body = Vec::new();
    stsz_body.extend_from_slice(&0u32.to_be_bytes());
    stsz_body.extend_from_slice(&(sizes.len() as u32).to_be_bytes());
    for sz in sizes {
        stsz_body.extend_from_slice(&sz.to_be_bytes());
    }
    let stsz = mp4_full_box(b"stsz", 0, 0, &stsz_body);

    let mut stco_body = Vec::new();
    stco_body.extend_from_slice(&(offsets.len() as u32).to_be_bytes());
    for off in offsets {
        stco_body.extend_from_slice(&off.to_be_bytes());
    }
    let stco = mp4_full_box(b"stco", 0, 0, &stco_body);

    let mut stbl_body = Vec::new();
    stbl_body.extend_from_slice(&stsd);
    stbl_body.extend_from_slice(&stts);
    stbl_body.extend_from_slice(&stsc);
    stbl_body.extend_from_slice(&stsz);
    stbl_body.extend_from_slice(&stco);
    let stbl = mp4_box(b"stbl", &stbl_body);

    let minf = mp4_box(b"minf", &stbl);

    let mut mdhd_body = vec![0u8; 20];
    mdhd_body[8..12].copy_from_slice(&90_000u32.to_be_bytes());
    mdhd_body[12..16].copy_from_slice(&((nalus.len() as u32) * 3000).to_be_bytes());
    let mdhd = mp4_full_box(b"mdhd", 0, 0, &mdhd_body);

    let mut hdlr_body = vec![0u8; 24];
    hdlr_body[4..8].copy_from_slice(b"vide");
    let hdlr = mp4_full_box(b"hdlr", 0, 0, &hdlr_body);

    let mut mdia_body = Vec::new();
    mdia_body.extend_from_slice(&mdhd);
    mdia_body.extend_from_slice(&hdlr);
    mdia_body.extend_from_slice(&minf);
    let mdia = mp4_box(b"mdia", &mdia_body);

    let mut tkhd_body = vec![0u8; 80];
    tkhd_body[8..12].copy_from_slice(&1u32.to_be_bytes());
    let tkhd = mp4_full_box(b"tkhd", 0, 7, &tkhd_body);

    let mut trak_body = Vec::new();
    trak_body.extend_from_slice(&tkhd);
    trak_body.extend_from_slice(&mdia);
    let trak = mp4_box(b"trak", &trak_body);

    let mut mvhd_body = vec![0u8; 96];
    mvhd_body[8..12].copy_from_slice(&1000u32.to_be_bytes());
    let mvhd = mp4_full_box(b"mvhd", 0, 0, &mvhd_body);

    let mut moov_body = Vec::new();
    moov_body.extend_from_slice(&mvhd);
    moov_body.extend_from_slice(&trak);
    let moov = mp4_box(b"moov", &moov_body);

    let mut full = ftyp_plus_mdat.clone();
    full.extend_from_slice(&moov);
    (full, ftyp_plus_mdat)
}

const VALID_COMMUNITY_RULE_TOML: &str = r#"
id = "community.v060_demo"
name = "v0.6.0 Demo Cache"
category = "App"
description = "Demo cache cleaner"
risk = "Safe"
platforms = ["linux", "macos", "windows"]

[[targets]]
label = "Demo cache files"
paths = ["~/.cache/v060-demo/cache.db"]
method = "Delete"
"#;

const GLOB_WARNING_RULE_TOML: &str = r#"
id = "community.v060_glob"
name = "v0.6.0 Glob Cache"
category = "App"
description = "Glob cache cleaner"
risk = "Safe"
platforms = ["linux", "macos", "windows"]

[[targets]]
label = "Glob cache files"
paths = ["~/.cache/v060-glob/*"]
method = "Delete"
"#;

const VALID_CLEANERML_XML: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<cleaner id="demo_app" os="linux">
  <label>Demo App</label>
  <description>Demo CleanerML rule</description>
  <option id="cache">
    <label>Cache</label>
    <action command="delete" search="glob" path="~/.cache/demo-app/*"/>
  </option>
</cleaner>
"#;

#[test]
fn v060_config_defaults_backward_compat_roundtrip_and_debug() {
    let default_cfg = BroomieConfig::default();
    assert!(!default_cfg.vault_config.enabled);
    assert!(default_cfg.vault_config.watched_dirs.is_empty());
    assert!(!default_cfg.smart_care_schedule.enabled);
    assert_eq!(default_cfg.smart_care_schedule.interval_hours, 24);
    assert!(default_cfg.smart_care_schedule.defer_on_battery);
    assert!(default_cfg.smart_care_schedule.defer_when_agents_active);

    // Legacy TOML missing v0.6.0 fields must deserialize cleanly with disabled defaults.
    let legacy_toml = r#"
idle_days = 30
runaway_cpu_percent = 80.0
"#;
    let tmp = TempDir::new().expect("tempdir");
    let legacy_path = tmp.path().join("legacy.toml");
    std::fs::write(&legacy_path, legacy_toml).expect("write legacy toml");
    let loaded = BroomieConfig::load_from(&legacy_path).expect("load legacy toml");
    assert_eq!(loaded.idle_days, 30);
    assert!(!loaded.vault_config.enabled);
    assert!(!loaded.smart_care_schedule.enabled);

    let custom_vault_root = tmp.path().join("vault-store");
    let watched = tmp.path().join("docs");
    let custom = BroomieConfig {
        vault_config: VaultConfig {
            enabled: true,
            watched_dirs: vec![watched.clone()],
            max_total_bytes: 1_048_576,
            retention_days: 7,
            vault_root: custom_vault_root.clone(),
            allow_hardlink_mode: false,
        },
        smart_care_schedule: SmartCareSchedulePolicy {
            enabled: true,
            interval_hours: 12,
            defer_on_battery: false,
            quiet_hours_start: Some(23),
            quiet_hours_end: Some(6),
            defer_when_agents_active: true,
            low_disk_alert_free_percent: 15,
        },
        ..BroomieConfig::default()
    };

    let paths = StandardPaths::for_home(tmp.path().join("home"));
    custom.save(&paths).expect("save config");
    let reloaded = BroomieConfig::load_or_default(&paths).expect("reload config");
    assert_eq!(reloaded.vault_config, custom.vault_config);
    assert_eq!(reloaded.smart_care_schedule, custom.smart_care_schedule);

    let dbg = format!("{reloaded:?}");
    assert!(dbg.contains("vault_config"));
    assert!(dbg.contains("smart_care_schedule"));
    assert!(dbg.contains("retention_days: 7"));
    assert!(dbg.contains("interval_hours: 12"));
}

#[test]
fn v060_daemon_background_job_allowlist_and_feature_context() {
    let dummy_snapshot = Box::new(InstallSnapshot {
        id: "trace-1".to_string(),
        label: "before".to_string(),
        captured_at: Utc::now(),
        roots: vec![PathBuf::from("/tmp/root")],
        entries: BTreeMap::new(),
        truncated: false,
    });

    let allowed = [
        CoreCommand::CaptureInstallBaseline {
            label: "before".to_string(),
            roots: None,
        },
        CoreCommand::ListInstallTraces { limit: 10 },
        CoreCommand::ListVaultEntries { limit: 10 },
        CoreCommand::GetSpaceReclaimedAnalytics { days: 30 },
        CoreCommand::EvaluateSmartCareContext {
            policy_override: None,
        },
        CoreCommand::ImportCleanerMlXml {
            source_label: "pack.xml".to_string(),
            xml: VALID_CLEANERML_XML.to_string(),
        },
        CoreCommand::InspectPackageDiskOwnership {
            root: PathBuf::from("/tmp"),
            max_files: 100,
        },
    ];
    for cmd in &allowed {
        assert!(
            is_background_job_allowed(cmd),
            "read-only command must be allowed as background job: {cmd:?}"
        );
        assert!(
            !is_mutating_command(cmd),
            "read-only command must not be marked mutating: {cmd:?}"
        );
        let (module, action) = cmd.feature_context();
        assert!(!module.is_empty());
        assert!(!action.is_empty());
    }

    let rejected = [
        CoreCommand::DiffAndSaveInstallTrace {
            app_name: "Demo".to_string(),
            before: dummy_snapshot,
        },
        CoreCommand::DeleteInstallTrace {
            id: "trace-1".to_string(),
        },
        CoreCommand::ProtectFileInVault {
            path: PathBuf::from("/tmp/file.txt"),
            watched_root: None,
        },
        CoreCommand::RestoreVaultEntry {
            entry_id: "vault-1".to_string(),
            dest_override: None,
            conflict_policy: ConflictPolicy::Skip,
            dry_run: true,
        },
        CoreCommand::PruneVaultExpired,
        CoreCommand::RepairMp4WithReference {
            broken_path: PathBuf::from("/tmp/broken.mp4"),
            reference_path: PathBuf::from("/tmp/ref.mp4"),
            output_path: PathBuf::from("/tmp/out.mp4"),
            dry_run: true,
        },
        CoreCommand::InstallCommunityRulePack {
            filename: "demo.toml".to_string(),
            raw_toml: VALID_COMMUNITY_RULE_TOML.to_string(),
            dry_run: true,
        },
    ];
    for cmd in &rejected {
        assert!(
            !is_background_job_allowed(cmd),
            "mutating command must be rejected as background job: {cmd:?}"
        );
        assert!(
            is_mutating_command(cmd),
            "mutating command must be classified mutating: {cmd:?}"
        );
        let (module, action) = cmd.feature_context();
        assert!(!module.is_empty());
        assert!(!action.is_empty());
    }
}

#[tokio::test]
async fn v060_mock_backend_executes_all_14_commands() {
    let mock = MockCoreBackend::new();

    // F12
    let evs = dispatch(
        &mock,
        CoreCommand::CaptureInstallBaseline {
            label: "before-demo".to_string(),
            roots: None,
        },
    )
    .await;
    let baseline = match evs.as_slice() {
        [CoreEvent::InstallBaselineReady(snap)] => snap.clone(),
        other => panic!("unexpected baseline events: {other:?}"),
    };
    assert_eq!(baseline.label, "before-demo");

    let evs = dispatch(
        &mock,
        CoreCommand::DiffAndSaveInstallTrace {
            app_name: "DemoApp".to_string(),
            before: baseline.clone(),
        },
    )
    .await;
    let trace_id = match evs.as_slice() {
        [CoreEvent::InstallDiffReady(report)] => {
            assert_eq!(report.app_name, "DemoApp");
            assert_eq!(report.trace_id, baseline.id);
            assert!(!report.added_paths.is_empty());
            report.trace_id.clone()
        }
        other => panic!("unexpected diff events: {other:?}"),
    };

    let evs = dispatch(&mock, CoreCommand::ListInstallTraces { limit: 10 }).await;
    match evs.as_slice() {
        [CoreEvent::InstallTracesReady(list)] => {
            assert!(list.iter().any(|rec| rec.id == trace_id));
        }
        other => panic!("unexpected list traces events: {other:?}"),
    }

    let evs = dispatch(
        &mock,
        CoreCommand::DeleteInstallTrace {
            id: trace_id.clone(),
        },
    )
    .await;
    assert!(matches!(
        evs.as_slice(),
        [CoreEvent::InstallTraceDeleted { id, deleted: true }] if *id == trace_id
    ));

    // F18
    let evs = dispatch(
        &mock,
        CoreCommand::ProtectFileInVault {
            path: mock.paths().home.join("Documents/spec.pdf"),
            watched_root: None,
        },
    )
    .await;
    let protected_id = match evs.as_slice() {
        [CoreEvent::VaultProtected(outcome)] => {
            assert!(outcome.entry.used_cow_clone);
            outcome.entry.id.clone()
        }
        other => panic!("unexpected protect events: {other:?}"),
    };

    let evs = dispatch(&mock, CoreCommand::ListVaultEntries { limit: 10 }).await;
    match evs.as_slice() {
        [CoreEvent::VaultEntriesReady(entries)] => {
            assert!(entries.iter().any(|e| e.id == protected_id));
        }
        other => panic!("unexpected list vault events: {other:?}"),
    }

    let evs = dispatch(
        &mock,
        CoreCommand::RestoreVaultEntry {
            entry_id: protected_id.clone(),
            dest_override: None,
            conflict_policy: ConflictPolicy::Rename,
            dry_run: true,
        },
    )
    .await;
    match evs.as_slice() {
        [CoreEvent::VaultRestored(outcome)] => {
            assert_eq!(outcome.entry_id, protected_id);
            assert!(outcome.dry_run);
            assert!(outcome.bytes_written > 0);
        }
        other => panic!("unexpected restore vault events: {other:?}"),
    }

    let evs = dispatch(&mock, CoreCommand::PruneVaultExpired).await;
    match evs.as_slice() {
        [CoreEvent::VaultPruned(summary)] => {
            assert_eq!(summary.removed_count, 1);
            assert_eq!(summary.freed_bytes, 4_096);
        }
        other => panic!("unexpected prune vault events: {other:?}"),
    }

    // F19
    let evs = dispatch(
        &mock,
        CoreCommand::RepairMp4WithReference {
            broken_path: PathBuf::from("/tmp/broken.mp4"),
            reference_path: PathBuf::from("/tmp/ref.mp4"),
            output_path: PathBuf::from("/tmp/repaired.mp4"),
            dry_run: true,
        },
    )
    .await;
    match evs.as_slice() {
        [CoreEvent::Mp4RepairCompleted(report)] => {
            assert!(report.dry_run);
            assert_eq!(report.reference_tracks, 2);
            assert!(report.reconstructed_video_samples > 0);
        }
        other => panic!("unexpected mp4 repair events: {other:?}"),
    }

    // F21
    let evs = dispatch(&mock, CoreCommand::GetSpaceReclaimedAnalytics { days: 30 }).await;
    match evs.as_slice() {
        [CoreEvent::SpaceReclaimedAnalyticsReady(analytics)] => {
            assert_eq!(analytics.days, 30);
            assert!(analytics.total_bytes > 0);
            assert!(!analytics.by_cleaner.is_empty());
        }
        other => panic!("unexpected analytics events: {other:?}"),
    }

    let evs = dispatch(
        &mock,
        CoreCommand::EvaluateSmartCareContext {
            policy_override: Some(SmartCareSchedulePolicy {
                defer_when_agents_active: false,
                low_disk_alert_free_percent: 0,
                ..SmartCareSchedulePolicy::default()
            }),
        },
    )
    .await;
    match evs.as_slice() {
        [CoreEvent::SmartCareContextReady(eval)] => {
            assert!(eval.should_run);
            assert!(eval.defer_reasons.is_empty());
        }
        other => panic!("unexpected smart care context events: {other:?}"),
    }

    // F22b
    let evs = dispatch(
        &mock,
        CoreCommand::ImportCleanerMlXml {
            source_label: "demo.xml".to_string(),
            xml: VALID_CLEANERML_XML.to_string(),
        },
    )
    .await;
    match evs.as_slice() {
        [CoreEvent::CleanerMlImported(report)] => {
            assert_eq!(report.source_label, "demo.xml");
            assert_eq!(report.imported_rules.len(), 1);
            assert!(report.rejected_entries.is_empty());
        }
        other => panic!("unexpected cleanerml events: {other:?}"),
    }

    let evs = dispatch(
        &mock,
        CoreCommand::InstallCommunityRulePack {
            filename: "v060_demo.toml".to_string(),
            raw_toml: VALID_COMMUNITY_RULE_TOML.to_string(),
            dry_run: true,
        },
    )
    .await;
    match evs.as_slice() {
        [
            CoreEvent::CommunityRuleInstalled {
                path,
                rule_id,
                warnings,
                dry_run,
            },
        ] => {
            assert!(path.ends_with("v060_demo.toml"));
            assert_eq!(rule_id, "community.v060_demo");
            assert!(warnings.is_empty());
            assert!(*dry_run);
        }
        other => panic!("unexpected community rule events: {other:?}"),
    }

    let evs = dispatch(
        &mock,
        CoreCommand::InspectPackageDiskOwnership {
            root: PathBuf::from("/usr"),
            max_files: 500,
        },
    )
    .await;
    match evs.as_slice() {
        [CoreEvent::PackageOwnershipReady(report)] => {
            assert_eq!(report.package_manager.as_deref(), Some("pacman"));
            assert!(!report.top_packages.is_empty());
        }
        other => panic!("unexpected pkg ownership events: {other:?}"),
    }
}

#[tokio::test]
async fn v060_real_backend_f12_f21_f22b_end_to_end() {
    let tmp = TempDir::new().expect("tempdir");
    let home = tmp.path().join("home");
    std::fs::create_dir_all(&home).expect("mkdir home");
    let paths = StandardPaths::for_home(home.clone());
    let db = StorageDb::open_in_memory().expect("in-memory db");

    let now = Utc::now();
    db.record_audit(&AuditRecord {
        id: None,
        session_id: "sess-real".to_string(),
        timestamp: now,
        cleaner_id: "system.cache".to_string(),
        path: home.join(".cache/test.bin").to_string_lossy().into_owned(),
        size_bytes: 2048,
        deletion_mode: "Trash".to_string(),
        risk_level: "Safe".to_string(),
        outcome: "Trashed".to_string(),
        error_msg: None,
    })
    .expect("record audit record");
    db.record_audit(&AuditRecord {
        id: None,
        session_id: "sess-dry".to_string(),
        timestamp: now,
        cleaner_id: "system.cache".to_string(),
        path: home.join(".cache/dry.bin").to_string_lossy().into_owned(),
        size_bytes: 9999,
        deletion_mode: "DryRun".to_string(),
        risk_level: "Safe".to_string(),
        outcome: "DryRun".to_string(),
        error_msg: None,
    })
    .expect("record dryrun audit record");

    let procs = vec![ProcessInfo {
        pid: 4242,
        ppid: Some(1),
        pgid: Some(4242),
        name: "claude".to_string(),
        cmd: vec!["claude".to_string()],
        exe: None,
        cwd: Some(home.clone()),
        status: ProcessStatus::Running,
        cpu_percent: 5.0,
        memory_bytes: 128 * 1024 * 1024,
        written_bytes: 0,
        start_time_secs: 100,
        run_time_secs: 30,
        listening_ports: Vec::new(),
    }];
    let mock_proc = Arc::new(MockProcessBackend::new(procs, 1000));

    let backend = RealCoreBackend::with_context(
        linux_profile(),
        paths.clone(),
        BroomieConfig::default(),
        Some(db),
    )
    .expect("real backend")
    .with_process_backends(mock_proc.clone(), mock_proc);

    // F12: Baseline -> install files -> Diff & Save -> List -> Delete
    let install_root = tmp.path().join("watched-install");
    write_file(&install_root.join("existing.txt"), b"hello");

    let evs = dispatch(
        &backend,
        CoreCommand::CaptureInstallBaseline {
            label: "before-mytool".to_string(),
            roots: Some(vec![install_root.clone()]),
        },
    )
    .await;
    let baseline = match evs.as_slice() {
        [CoreEvent::InstallBaselineReady(snap)] => snap.clone(),
        other => panic!("unexpected baseline events: {other:?}"),
    };

    write_file(&install_root.join("mytool/bin/mytool"), b"1234567890");
    write_file(&install_root.join("existing.txt"), b"hello-modified");

    let evs = dispatch(
        &backend,
        CoreCommand::DiffAndSaveInstallTrace {
            app_name: "MyTool".to_string(),
            before: baseline.clone(),
        },
    )
    .await;
    match evs.as_slice() {
        [CoreEvent::InstallDiffReady(report)] => {
            assert_eq!(report.trace_id, baseline.id);
            assert_eq!(report.app_name, "MyTool");
            assert_eq!(report.total_added_bytes, 10);
            assert!(
                report
                    .added_paths
                    .iter()
                    .any(|p| p.path == install_root.join("mytool"))
            );
            assert!(
                report
                    .modified_paths
                    .iter()
                    .any(|p| p.path == install_root.join("existing.txt"))
            );
        }
        other => panic!("unexpected diff events: {other:?}"),
    }

    let evs = dispatch(&backend, CoreCommand::ListInstallTraces { limit: 10 }).await;
    match evs.as_slice() {
        [CoreEvent::InstallTracesReady(traces)] => {
            assert_eq!(traces.len(), 1);
            assert_eq!(traces[0].id, baseline.id);
        }
        other => panic!("unexpected list traces events: {other:?}"),
    }

    let evs = dispatch(
        &backend,
        CoreCommand::DeleteInstallTrace {
            id: baseline.id.clone(),
        },
    )
    .await;
    assert!(matches!(
        evs.as_slice(),
        [CoreEvent::InstallTraceDeleted { id, deleted: true }] if *id == baseline.id
    ));

    let evs = dispatch(&backend, CoreCommand::ListInstallTraces { limit: 10 }).await;
    assert!(matches!(
        evs.as_slice(),
        [CoreEvent::InstallTracesReady(traces)] if traces.is_empty()
    ));

    // F21: SpaceReclaimedAnalytics filters out DryRun
    let evs = dispatch(
        &backend,
        CoreCommand::GetSpaceReclaimedAnalytics { days: 30 },
    )
    .await;
    match evs.as_slice() {
        [CoreEvent::SpaceReclaimedAnalyticsReady(analytics)] => {
            assert_eq!(analytics.days, 30);
            assert_eq!(analytics.total_bytes, 2048);
            assert_eq!(analytics.total_items, 1);
        }
        other => panic!("unexpected analytics events: {other:?}"),
    }

    // F21: EvaluateSmartCareContext detects active agent via MockProcessBackend
    let evs = dispatch(
        &backend,
        CoreCommand::EvaluateSmartCareContext {
            policy_override: Some(SmartCareSchedulePolicy {
                enabled: true,
                interval_hours: 24,
                defer_on_battery: false,
                quiet_hours_start: None,
                quiet_hours_end: None,
                defer_when_agents_active: true,
                low_disk_alert_free_percent: 0,
            }),
        },
    )
    .await;
    match evs.as_slice() {
        [CoreEvent::SmartCareContextReady(eval)] => {
            assert!(!eval.should_run);
            assert!(eval.defer_reasons.iter().any(|r| matches!(
                r,
                SmartCareDeferReason::ActiveCodingAgents { harnesses, .. }
                    if harnesses.iter().any(|h| h == "claude")
            )));
        }
        other => panic!("unexpected smart care context events: {other:?}"),
    }

    // F22b: CleanerML import
    let evs = dispatch(
        &backend,
        CoreCommand::ImportCleanerMlXml {
            source_label: "community.xml".to_string(),
            xml: VALID_CLEANERML_XML.to_string(),
        },
    )
    .await;
    match evs.as_slice() {
        [CoreEvent::CleanerMlImported(report)] => {
            assert_eq!(report.imported_rules.len(), 1);
            assert_eq!(report.imported_rules[0].id, "community.demo_app");
        }
        other => panic!("unexpected cleanerml events: {other:?}"),
    }

    // F22b: Community Rule Pack dry-run vs live install + lint rejection
    let evs = dispatch(
        &backend,
        CoreCommand::InstallCommunityRulePack {
            filename: "v060_demo.toml".to_string(),
            raw_toml: VALID_COMMUNITY_RULE_TOML.to_string(),
            dry_run: true,
        },
    )
    .await;
    match evs.as_slice() {
        [
            CoreEvent::CommunityRuleInstalled {
                path,
                rule_id,
                dry_run: true,
                ..
            },
        ] => {
            assert!(!path.exists());
            assert_eq!(rule_id, "community.v060_demo");
        }
        other => panic!("unexpected community rule dry-run events: {other:?}"),
    }

    let evs = dispatch(
        &backend,
        CoreCommand::InstallCommunityRulePack {
            filename: "v060_demo.toml".to_string(),
            raw_toml: VALID_COMMUNITY_RULE_TOML.to_string(),
            dry_run: false,
        },
    )
    .await;
    match evs.as_slice() {
        [
            CoreEvent::CommunityRuleInstalled {
                path,
                rule_id,
                dry_run: false,
                ..
            },
        ] => {
            assert!(path.exists());
            assert_eq!(rule_id, "community.v060_demo");
        }
        other => panic!("unexpected community rule install events: {other:?}"),
    }

    let evs = dispatch(
        &backend,
        CoreCommand::InstallCommunityRulePack {
            filename: "v060_glob.toml".to_string(),
            raw_toml: GLOB_WARNING_RULE_TOML.to_string(),
            dry_run: true,
        },
    )
    .await;
    match evs.as_slice() {
        [
            CoreEvent::CommunityRuleInstalled {
                rule_id,
                warnings,
                dry_run: true,
                ..
            },
        ] => {
            assert_eq!(rule_id, "community.v060_glob");
            assert!(!warnings.is_empty());
        }
        other => panic!("unexpected community rule glob events: {other:?}"),
    }

    let unsafe_toml = r#"
id = "community.bad"
name = "Bad"
category = "App"
description = "Bad"
risk = "Safe"
[[targets]]
label = "SSH"
paths = ["~/.ssh/*"]
method = "Delete"
"#;
    let _err = dispatch_err(
        &backend,
        CoreCommand::InstallCommunityRulePack {
            filename: "bad.toml".to_string(),
            raw_toml: unsafe_toml.to_string(),
            dry_run: false,
        },
    )
    .await;

    // F22b: Package disk ownership inspection
    let pkg_walk_dir = tmp.path().join("pkg-walk");
    write_file(&pkg_walk_dir.join("payload.bin"), b"abcdef");
    let evs = dispatch(
        &backend,
        CoreCommand::InspectPackageDiskOwnership {
            root: pkg_walk_dir,
            max_files: 100,
        },
    )
    .await;
    match evs.as_slice() {
        [CoreEvent::PackageOwnershipReady(report)] => {
            assert_eq!(report.total_files, 1);
            assert_eq!(report.unpackaged_files, 1);
        }
        other => panic!("unexpected pkg ownership events: {other:?}"),
    }
}

#[tokio::test]
async fn v060_real_backend_f18_vault_and_f19_mp4_repair() {
    let tmp = TempDir::new().expect("tempdir");
    let home = tmp.path().join("home");
    std::fs::create_dir_all(&home).expect("mkdir home");
    let paths = StandardPaths::for_home(home.clone());
    let watched_dir = tmp.path().join("watched");
    let file_a = watched_dir.join("a.txt");
    let file_b = watched_dir.join("b.txt");
    write_file(&file_a, &[b'A'; 64]);
    write_file(&file_b, &[b'B'; 64]);

    let db = StorageDb::open_in_memory().expect("in-memory db");

    // Disabled by default -> ProtectFileInVault rejects
    let backend_disabled = RealCoreBackend::with_context(
        linux_profile(),
        paths.clone(),
        BroomieConfig::default(),
        Some(db),
    )
    .expect("real backend");
    let _err = dispatch_err(
        &backend_disabled,
        CoreCommand::ProtectFileInVault {
            path: file_a.clone(),
            watched_root: Some(watched_dir.clone()),
        },
    )
    .await;

    // Enabled with empty vault_root -> defaults to paths.data_dir.join("vault"), quota = 96 bytes
    let db2 = StorageDb::open_in_memory().expect("in-memory db 2");
    let cfg = BroomieConfig {
        vault_config: VaultConfig {
            enabled: true,
            watched_dirs: vec![watched_dir.clone()],
            max_total_bytes: 96,
            retention_days: 14,
            vault_root: PathBuf::new(),
            allow_hardlink_mode: false,
        },
        ..BroomieConfig::default()
    };
    let backend = RealCoreBackend::with_context(linux_profile(), paths.clone(), cfg, Some(db2))
        .expect("real backend enabled");

    let evs = dispatch(
        &backend,
        CoreCommand::ProtectFileInVault {
            path: file_a.clone(),
            watched_root: None,
        },
    )
    .await;
    let first_entry = match evs.as_slice() {
        [CoreEvent::VaultProtected(outcome)] => {
            assert!(
                outcome
                    .entry
                    .vault_path
                    .starts_with(paths.data_dir.join("vault"))
            );
            assert!(outcome.entry.vault_path.exists());
            assert_eq!(outcome.evicted_count, 0);
            outcome.entry.clone()
        }
        other => panic!("unexpected protect events: {other:?}"),
    };

    // Protecting file_b (64 bytes) with 96-byte quota evicts file_a from disk & DB!
    let evs = dispatch(
        &backend,
        CoreCommand::ProtectFileInVault {
            path: file_b.clone(),
            watched_root: Some(watched_dir.clone()),
        },
    )
    .await;
    let second_entry = match evs.as_slice() {
        [CoreEvent::VaultProtected(outcome)] => {
            assert_eq!(outcome.evicted_count, 1);
            assert_eq!(outcome.evicted_bytes, 64);
            assert!(!first_entry.vault_path.exists());
            outcome.entry.clone()
        }
        other => panic!("unexpected second protect events: {other:?}"),
    };

    let evs = dispatch(&backend, CoreCommand::ListVaultEntries { limit: 10 }).await;
    match evs.as_slice() {
        [CoreEvent::VaultEntriesReady(list)] => {
            assert_eq!(list.len(), 1);
            assert_eq!(list[0].id, second_entry.id);
        }
        other => panic!("unexpected list vault events: {other:?}"),
    }

    // Restore dry-run & live + SafetyGuard forbidden prefix check
    let restore_dest = tmp.path().join("restored/b_restored.txt");
    let evs = dispatch(
        &backend,
        CoreCommand::RestoreVaultEntry {
            entry_id: second_entry.id.clone(),
            dest_override: Some(restore_dest.clone()),
            conflict_policy: ConflictPolicy::Skip,
            dry_run: true,
        },
    )
    .await;
    assert!(matches!(
        evs.as_slice(),
        [CoreEvent::VaultRestored(outcome)] if outcome.dry_run && !restore_dest.exists()
    ));

    let evs = dispatch(
        &backend,
        CoreCommand::RestoreVaultEntry {
            entry_id: second_entry.id.clone(),
            dest_override: Some(restore_dest.clone()),
            conflict_policy: ConflictPolicy::Skip,
            dry_run: false,
        },
    )
    .await;
    assert!(matches!(
        evs.as_slice(),
        [CoreEvent::VaultRestored(outcome)] if !outcome.dry_run && outcome.bytes_written == 64
    ));
    assert_eq!(
        std::fs::read(&restore_dest).expect("read restored"),
        vec![b'B'; 64]
    );

    let _err = dispatch_err(
        &backend,
        CoreCommand::RestoreVaultEntry {
            entry_id: second_entry.id.clone(),
            dest_override: Some(home.join(".ssh/evil_key")),
            conflict_policy: ConflictPolicy::Rename,
            dry_run: false,
        },
    )
    .await;

    // Seed an expired vault entry on disk + DB, then PruneVaultExpired
    let expired_vault_file = paths.data_dir.join("vault/expired-item.bin");
    write_file(&expired_vault_file, b"expired-data");
    backend
        .storage()
        .expect("storage")
        .insert_vault_entry(&VaultEntryRecord {
            id: "vault-expired-test".to_string(),
            original_path: watched_dir.join("old.txt").to_string_lossy().into_owned(),
            vault_path: expired_vault_file.to_string_lossy().into_owned(),
            size_bytes: 12,
            blake3_hex: "f".repeat(64),
            created_at: Utc::now() - ChronoDuration::days(20),
            expires_at: Utc::now() - ChronoDuration::days(1),
            watched_root: watched_dir.to_string_lossy().into_owned(),
            used_cow_clone: false,
        })
        .expect("insert expired vault entry");

    let evs = dispatch(&backend, CoreCommand::PruneVaultExpired).await;
    match evs.as_slice() {
        [CoreEvent::VaultPruned(summary)] => {
            assert_eq!(summary.removed_count, 1);
            assert_eq!(summary.freed_bytes, 12);
            assert!(!expired_vault_file.exists());
        }
        other => panic!("unexpected prune events: {other:?}"),
    }

    // F19: MP4 repair dry-run, live, and SafetyGuard forbidden target rejection
    let samples = vec![
        vec![0x67, 0x42, 0x00, 0x1E, 0xAA, 0xBB],
        vec![0x68, 0xCE, 0x3C, 0x80],
        vec![0x65, 0x88, 0x84, 0x21, 0x11, 0x22],
    ];
    let (ref_mp4, broken_mp4) = build_synthetic_mp4(&samples);
    let broken_path = tmp.path().join("broken.mp4");
    let ref_path = tmp.path().join("reference.mp4");
    let repaired_path = tmp.path().join("repaired.mp4");
    write_file(&broken_path, &broken_mp4);
    write_file(&ref_path, &ref_mp4);

    let evs = dispatch(
        &backend,
        CoreCommand::RepairMp4WithReference {
            broken_path: broken_path.clone(),
            reference_path: ref_path.clone(),
            output_path: repaired_path.clone(),
            dry_run: true,
        },
    )
    .await;
    match evs.as_slice() {
        [CoreEvent::Mp4RepairCompleted(report)] => {
            assert!(report.dry_run);
            assert!(!repaired_path.exists());
            assert_eq!(report.reconstructed_video_samples, 3);
        }
        other => panic!("unexpected mp4 dry-run events: {other:?}"),
    }

    let evs = dispatch(
        &backend,
        CoreCommand::RepairMp4WithReference {
            broken_path: broken_path.clone(),
            reference_path: ref_path.clone(),
            output_path: repaired_path.clone(),
            dry_run: false,
        },
    )
    .await;
    match evs.as_slice() {
        [CoreEvent::Mp4RepairCompleted(report)] => {
            assert!(!report.dry_run);
            assert!(repaired_path.exists());
            assert_eq!(report.reconstructed_video_samples, 3);
        }
        other => panic!("unexpected mp4 live events: {other:?}"),
    }

    let _err = dispatch_err(
        &backend,
        CoreCommand::RepairMp4WithReference {
            broken_path,
            reference_path: ref_path,
            output_path: home.join(".ssh/repaired.mp4"),
            dry_run: false,
        },
    )
    .await;
}

#[tokio::test]
async fn v060_real_backend_read_only_rejects_mutating_and_allows_reads_and_dry_runs() {
    let tmp = TempDir::new().expect("tempdir");
    let home = tmp.path().join("home");
    std::fs::create_dir_all(&home).expect("mkdir home");
    let paths = StandardPaths::for_home(home.clone());

    let db_path = paths.broomie_telemetry_db();
    let rw_db = StorageDb::open(&db_path).expect("open rw db");
    let watched_dir = tmp.path().join("watched");
    let vault_file = tmp.path().join("vault/v1.bin");
    write_file(&vault_file, b"vault-payload");
    rw_db
        .insert_vault_entry(&VaultEntryRecord {
            id: "ro-vault-1".to_string(),
            original_path: watched_dir.join("doc.txt").to_string_lossy().into_owned(),
            vault_path: vault_file.to_string_lossy().into_owned(),
            size_bytes: 13,
            blake3_hex: "e".repeat(64),
            created_at: Utc::now(),
            expires_at: Utc::now() + ChronoDuration::days(7),
            watched_root: watched_dir.to_string_lossy().into_owned(),
            used_cow_clone: false,
        })
        .expect("insert vault entry");
    drop(rw_db);

    let ro_backend = RealCoreBackend::with_context(
        linux_profile(),
        paths.clone(),
        BroomieConfig::default(),
        None,
    )
    .expect("ro backend")
    .with_read_only(true);

    // Mutating commands must fail on read-only backend
    let _ = dispatch_err(
        &ro_backend,
        CoreCommand::DeleteInstallTrace {
            id: "any".to_string(),
        },
    )
    .await;
    let _ = dispatch_err(
        &ro_backend,
        CoreCommand::ProtectFileInVault {
            path: watched_dir.join("doc.txt"),
            watched_root: Some(watched_dir.clone()),
        },
    )
    .await;
    let _ = dispatch_err(
        &ro_backend,
        CoreCommand::RestoreVaultEntry {
            entry_id: "ro-vault-1".to_string(),
            dest_override: Some(tmp.path().join("out/doc.txt")),
            conflict_policy: ConflictPolicy::Skip,
            dry_run: false,
        },
    )
    .await;
    let _ = dispatch_err(&ro_backend, CoreCommand::PruneVaultExpired).await;
    let _ = dispatch_err(
        &ro_backend,
        CoreCommand::RepairMp4WithReference {
            broken_path: tmp.path().join("broken.mp4"),
            reference_path: tmp.path().join("ref.mp4"),
            output_path: tmp.path().join("out.mp4"),
            dry_run: false,
        },
    )
    .await;
    let _ = dispatch_err(
        &ro_backend,
        CoreCommand::InstallCommunityRulePack {
            filename: "demo.toml".to_string(),
            raw_toml: VALID_COMMUNITY_RULE_TOML.to_string(),
            dry_run: false,
        },
    )
    .await;

    // Dry-run variants and read-only commands succeed on read-only backend
    let evs = dispatch(
        &ro_backend,
        CoreCommand::RestoreVaultEntry {
            entry_id: "ro-vault-1".to_string(),
            dest_override: Some(tmp.path().join("out/doc.txt")),
            conflict_policy: ConflictPolicy::Skip,
            dry_run: true,
        },
    )
    .await;
    assert!(matches!(
        evs.as_slice(),
        [CoreEvent::VaultRestored(outcome)] if outcome.dry_run
    ));

    let samples = vec![
        vec![0x67, 0x42, 0x00, 0x1E, 0xAA, 0xBB],
        vec![0x68, 0xCE, 0x3C, 0x80],
        vec![0x65, 0x88, 0x84, 0x21, 0x11, 0x22],
    ];
    let (ref_mp4, broken_mp4) = build_synthetic_mp4(&samples);
    write_file(&tmp.path().join("broken.mp4"), &broken_mp4);
    write_file(&tmp.path().join("ref.mp4"), &ref_mp4);
    let evs = dispatch(
        &ro_backend,
        CoreCommand::RepairMp4WithReference {
            broken_path: tmp.path().join("broken.mp4"),
            reference_path: tmp.path().join("ref.mp4"),
            output_path: tmp.path().join("out.mp4"),
            dry_run: true,
        },
    )
    .await;
    assert!(matches!(
        evs.as_slice(),
        [CoreEvent::Mp4RepairCompleted(report)] if report.dry_run
    ));

    let evs = dispatch(
        &ro_backend,
        CoreCommand::InstallCommunityRulePack {
            filename: "demo.toml".to_string(),
            raw_toml: VALID_COMMUNITY_RULE_TOML.to_string(),
            dry_run: true,
        },
    )
    .await;
    assert!(matches!(
        evs.as_slice(),
        [CoreEvent::CommunityRuleInstalled { dry_run: true, .. }]
    ));

    // DiffAndSaveInstallTrace is classified Mutating: read-only rejects it consistently, while a
    // writable backend without a DB handle still computes the diff without persisting to SQLite.
    let trace_dir = tmp.path().join("ro-trace");
    write_file(&trace_dir.join("a.txt"), b"1");
    let evs = dispatch(
        &ro_backend,
        CoreCommand::CaptureInstallBaseline {
            label: "ro-base".to_string(),
            roots: Some(vec![trace_dir.clone()]),
        },
    )
    .await;
    let baseline = match evs.as_slice() {
        [CoreEvent::InstallBaselineReady(snap)] => snap.clone(),
        other => panic!("unexpected baseline: {other:?}"),
    };
    write_file(&trace_dir.join("b.txt"), b"22");
    let diff_ro_err = dispatch_err(
        &ro_backend,
        CoreCommand::DiffAndSaveInstallTrace {
            app_name: "ReadOnlyDiff".to_string(),
            before: baseline.clone(),
        },
    )
    .await;
    assert!(
        matches!(diff_ro_err, BroomieError::ReadOnly(_)),
        "expected BroomieError::ReadOnly on read-only DiffAndSaveInstallTrace, got {diff_ro_err:?}"
    );
    let no_db_backend = RealCoreBackend::with_context(
        linux_profile(),
        paths.clone(),
        BroomieConfig::default(),
        None,
    )
    .expect("no-db backend");
    let evs = dispatch(
        &no_db_backend,
        CoreCommand::DiffAndSaveInstallTrace {
            app_name: "ReadOnlyDiff".to_string(),
            before: baseline,
        },
    )
    .await;
    assert!(matches!(
        evs.as_slice(),
        [CoreEvent::InstallDiffReady(report)] if report.total_added_bytes == 2
    ));
    let evs = dispatch(&ro_backend, CoreCommand::ListInstallTraces { limit: 10 }).await;
    assert!(matches!(
        evs.as_slice(),
        [CoreEvent::InstallTracesReady(list)] if list.is_empty()
    ));

    // Analytics without DB returns empty struct cleanly
    let ro_no_db = RealCoreBackend::with_context(
        linux_profile(),
        StandardPaths::for_home(tmp.path().join("empty-home")),
        BroomieConfig::default(),
        None,
    )
    .expect("ro no db")
    .with_read_only(true);
    let evs = dispatch(
        &ro_no_db,
        CoreCommand::GetSpaceReclaimedAnalytics { days: 7 },
    )
    .await;
    match evs.as_slice() {
        [CoreEvent::SpaceReclaimedAnalyticsReady(analytics)] => {
            assert_eq!(analytics.days, 7);
            assert_eq!(analytics.total_bytes, 0);
        }
        other => panic!("unexpected empty analytics: {other:?}"),
    }
}

#[cfg(unix)]
#[test]
fn v060_unix_permissions_helper_smoke() {
    use std::os::unix::fs::PermissionsExt;
    let tmp = TempDir::new().expect("tempdir");
    let mode = std::fs::metadata(tmp.path())
        .expect("meta")
        .permissions()
        .mode();
    assert_ne!(mode, 0);
}
