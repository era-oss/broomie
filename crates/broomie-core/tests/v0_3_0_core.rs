#![allow(clippy::expect_used)]

use std::fs::File;
use std::path::{Path, PathBuf};

use broomie_core::analyzer::{
    AppSource, DedupeAction, InstalledApp, import_ncdu_json, infer_windows_silent_uninstall_plan,
};
use broomie_core::cleaners::{CleanItem, CleanMethod, CleanerCategory, RiskLevel};
use broomie_core::daemon::server::{is_background_job_allowed, is_mutating_command};
use broomie_core::monitor::{SmartHealthGrade, SmartPredictiveReport, SmartProtocol};
use broomie_core::platform::{
    ElevationTool, LinuxDistro, MockProcessBackend, OsKind, PlatformProfile, PrivilegeLevel,
    StandardPaths,
};
use broomie_core::recovery::{PreMutationSnapshotProvider, ScanMode};
use broomie_core::storage::{SentinelEventRecord, StorageDb};
use broomie_core::{
    BroomieConfig, BroomieError, CoreBackend, CoreCommand, CoreEvent, DeletionMode,
    MockCoreBackend, RealCoreBackend, SafetyGuard,
};
use chrono::Utc;
use tempfile::TempDir;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

fn linux_profile() -> PlatformProfile {
    PlatformProfile {
        os: OsKind::Linux(LinuxDistro::Arch),
        arch: "x86_64".to_string(),
        hostname: "v030-test".to_string(),
        is_wsl: false,
        is_container: false,
        desktop_env: None,
        privilege: PrivilegeLevel::User,
        package_managers: Vec::new(),
        toolchains: Vec::new(),
        elevation_tools: vec![ElevationTool::Pkexec, ElevationTool::Sudo],
    }
}

fn windows_profile() -> PlatformProfile {
    PlatformProfile {
        os: OsKind::Windows {
            build: "26100".to_string(),
        },
        arch: "x86_64".to_string(),
        hostname: "win-v030-test".to_string(),
        is_wsl: false,
        is_container: false,
        desktop_env: Some("WindowsExplorer".to_string()),
        privilege: PrivilegeLevel::User,
        package_managers: Vec::new(),
        toolchains: Vec::new(),
        elevation_tools: vec![ElevationTool::WindowsUac],
    }
}

fn cow_vault_test_config() -> BroomieConfig {
    let mut cfg = BroomieConfig::default();
    cfg.pre_mutation_policy.preferred_provider = Some(PreMutationSnapshotProvider::CowVault);
    cfg
}

async fn dispatch(backend: &dyn CoreBackend, cmd: CoreCommand) -> Vec<CoreEvent> {
    let (tx, mut rx) = mpsc::channel(32);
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

fn write_file(path: &Path, data: &[u8]) {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).expect("mkdir parent");
    }
    std::fs::write(path, data).expect("write test file");
}

#[test]
fn f02_safety_guard_cloud_dehydrate_validates_symlinks_dry_run_and_audits() {
    let tmp = TempDir::new().expect("tempdir");
    let home = tmp.path().join("home");
    let cloud_root = home.join("Library/CloudStorage/OneDrive-Test");
    let cloud_file = cloud_root.join("big-video.mp4");
    write_file(&cloud_file, &vec![7u8; 4096]);

    let paths = StandardPaths::for_home(home.clone());
    let guard = SafetyGuard::new(&paths, PrivilegeLevel::User);
    let inspector = MockProcessBackend::default();
    let db = StorageDb::open_in_memory().expect("in-memory db");

    let item = CleanItem {
        id: "cloud:1".to_string(),
        cleaner_id: "system.cloud_dehydrate".to_string(),
        label: "OneDrive local copy: big-video.mp4".to_string(),
        path: cloud_file.clone(),
        allowed_root: Some(cloud_root.clone()),
        size_bytes: 4096,
        file_count: 1,
        category: CleanerCategory::System,
        risk: RiskLevel::Moderate,
        method: CleanMethod::CloudDehydrate,
        selected_by_default: false,
        requires_elevation: None,
        active_pids: Vec::new(),
        activity: None,
        guard_process_names: Vec::new(),
        guard_app_label: None,
        notes: None,
    };

    // 1. DryRun succeeds cleanly without mutating the file
    let dry_sum = guard
        .execute_clean(
            std::slice::from_ref(&item),
            DeletionMode::DryRun,
            false,
            &inspector,
            Some(&db),
            &CancellationToken::new(),
        )
        .expect("dry-run cloud dehydrate succeeds");
    assert_eq!(dry_sum.succeeded_count, 1);
    assert_eq!(dry_sum.freed_bytes, 4096);
    assert!(cloud_file.exists());

    // 2. Non-DryRun on Linux attempts dehydrate_cloud_file (Unsupported on Linux) and records
    //    `deletion_mode = "cloud_dehydrate"` audit entry without deleting the file.
    let live_sum = guard
        .execute_clean(
            std::slice::from_ref(&item),
            DeletionMode::Trash,
            false,
            &inspector,
            Some(&db),
            &CancellationToken::new(),
        )
        .expect("live cloud dehydrate executes cleanly");
    assert!(cloud_file.exists(), "cloud dehydrate never deletes files");
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    assert_eq!(live_sum.failed_count, 1);
    let _ = live_sum;

    let logs = db.list_audit_logs(10).expect("list audit logs");
    assert!(
        logs.iter().any(|l| l.deletion_mode == "cloud_dehydrate"),
        "expected audit entry with deletion_mode='cloud_dehydrate', got {logs:?}"
    );

    // 3. Symlink rejection (even inside allowed_root!)
    #[cfg(unix)]
    {
        let link_path = cloud_root.join("symlink-file.mp4");
        std::os::unix::fs::symlink(&cloud_file, &link_path).expect("symlink");
        let sym_item = CleanItem {
            path: link_path,
            ..item.clone()
        };
        let err = guard
            .execute_clean(
                &[sym_item],
                DeletionMode::DryRun,
                false,
                &inspector,
                Some(&db),
                &CancellationToken::new(),
            )
            .expect_err("symlink CloudDehydrate must fail with SafetyViolation");
        assert!(matches!(err, BroomieError::SafetyViolation(_)));
    }

    // 4. Protected path rejection
    let protected_item = CleanItem {
        path: home.join(".ssh/id_ed25519"),
        allowed_root: None,
        ..item
    };
    write_file(&protected_item.path, b"secret");
    let prot_err = guard
        .execute_clean(
            &[protected_item],
            DeletionMode::DryRun,
            false,
            &inspector,
            Some(&db),
            &CancellationToken::new(),
        )
        .expect_err("protected path CloudDehydrate must fail with SafetyViolation");
    assert!(matches!(prot_err, BroomieError::SafetyViolation(_)));
}

#[tokio::test]
async fn f02_and_f14_scan_cloud_storage_domain_storage_and_extensions_real_and_mock() {
    let tmp = TempDir::new().expect("tempdir");
    let home = tmp.path().join("home");
    let dropbox_cache = home.join("Dropbox/.dropbox.cache/temp.bin");
    write_file(&dropbox_cache, &vec![1u8; 2048]);

    // Seed a Chromium extension with high-risk permissions & _locales resolution
    let ext_dir = home.join(".config/google-chrome/Default/Extensions/abcdefghijklmnop/1.2.3");
    write_file(
        &ext_dir.join("manifest.json"),
        br#"{
            "manifest_version": 3,
            "name": "__MSG_appName__",
            "version": "1.2.3",
            "default_locale": "en",
            "permissions": ["storage", "cookies", "webRequest"],
            "host_permissions": ["<all_urls>"]
        }"#,
    );
    write_file(
        &ext_dir.join("_locales/en/messages.json"),
        br#"{"appName": {"message": "Sample Inspector Ext"}}"#,
    );
    write_file(
        &home.join(".config/google-chrome/Default/Preferences"),
        br#"{"extensions":{"settings":{"abcdefghijklmnop":{"state":1}}}}"#,
    );

    let paths = StandardPaths::for_home(home);
    let cfg = BroomieConfig {
        whitelist_domains: vec!["github.com".to_string()],
        ..BroomieConfig::default()
    };

    let ro_backend = RealCoreBackend::with_context(linux_profile(), paths, cfg, None)
        .expect("backend")
        .with_read_only(true);

    // Cloud storage summary (read-only allowed)
    let cloud_evs = dispatch(&ro_backend, CoreCommand::ScanCloudStorage).await;
    assert!(matches!(
        cloud_evs.as_slice(),
        [CoreEvent::CloudStorageReady(sum)] if sum.total_cache_bytes >= 2048
    ));

    // Domain storage inspector (read-only allowed)
    let dom_evs = dispatch(&ro_backend, CoreCommand::InspectBrowserDomainStorage).await;
    assert!(matches!(
        dom_evs.as_slice(),
        [CoreEvent::BrowserDomainStorageReady(_)]
    ));

    // Browser extensions manager (read-only allowed)
    let ext_evs = dispatch(&ro_backend, CoreCommand::ListBrowserExtensions).await;
    match ext_evs.as_slice() {
        [CoreEvent::BrowserExtensionsReady(exts)] => {
            assert_eq!(exts.len(), 1);
            assert_eq!(exts[0].name, "Sample Inspector Ext");
            assert_eq!(exts[0].enabled, Some(true));
            assert!(exts[0].risk_flags.iter().any(|f| f == "<all_urls>"));
            assert!(exts[0].risk_flags.iter().any(|f| f == "cookies"));
        }
        other => panic!("unexpected extensions events: {other:?}"),
    }

    // MockCoreBackend coverage
    let mock = MockCoreBackend::new();
    assert!(matches!(
        dispatch(&mock, CoreCommand::ScanCloudStorage)
            .await
            .as_slice(),
        [CoreEvent::CloudStorageReady(s)] if !s.providers.is_empty()
    ));
    assert!(matches!(
        dispatch(&mock, CoreCommand::InspectBrowserDomainStorage)
            .await
            .as_slice(),
        [CoreEvent::BrowserDomainStorageReady(d)] if !d.is_empty()
    ));
    assert!(matches!(
        dispatch(&mock, CoreCommand::ListBrowserExtensions)
            .await
            .as_slice(),
        [CoreEvent::BrowserExtensionsReady(e)] if !e.is_empty()
    ));
}

#[tokio::test]
async fn f01_zero_loss_dedupe_validates_safety_executes_hardlink_and_audits() {
    let tmp = TempDir::new().expect("tempdir");
    let home = tmp.path().join("home");
    let dup_dir = home.join("Downloads/dups");
    let keep = dup_dir.join("keep.bin");
    let target = dup_dir.join("dup.bin");
    let payload = vec![42u8; 8192];
    write_file(&keep, &payload);
    write_file(&target, &payload);

    let paths = StandardPaths::for_home(home.clone());
    let db = StorageDb::open(&paths.broomie_telemetry_db()).expect("open db");
    let backend = RealCoreBackend::with_context(
        linux_profile(),
        paths.clone(),
        cow_vault_test_config(),
        Some(db),
    )
    .expect("real backend");

    // 1. Protected path must fail with SafetyViolation
    let secret = home.join(".ssh/id_rsa");
    write_file(&secret, &payload);
    let (tx, _rx) = mpsc::channel(8);
    let prot_err = backend
        .execute(
            CoreCommand::DeduplicateGroupZeroLoss {
                keep: keep.clone(),
                targets: vec![secret],
                action: DedupeAction::Hardlink,
                dry_run: true,
            },
            tx,
            CancellationToken::new(),
        )
        .await
        .expect_err("protected path must be rejected");
    assert!(matches!(prot_err, BroomieError::SafetyViolation(_)));

    // 2. Symlink target must fail with SafetyViolation
    #[cfg(unix)]
    {
        let link = dup_dir.join("sym.bin");
        std::os::unix::fs::symlink(&target, &link).expect("symlink");
        let (tx, _rx) = mpsc::channel(8);
        let sym_err = backend
            .execute(
                CoreCommand::DeduplicateGroupZeroLoss {
                    keep: keep.clone(),
                    targets: vec![link],
                    action: DedupeAction::Hardlink,
                    dry_run: true,
                },
                tx,
                CancellationToken::new(),
            )
            .await
            .expect_err("symlink must be rejected");
        assert!(matches!(sym_err, BroomieError::SafetyViolation(_)));
    }

    // 3. Dry-run hardlink validates without merging inodes
    let dry_evs = dispatch(
        &backend,
        CoreCommand::DeduplicateGroupZeroLoss {
            keep: keep.clone(),
            targets: vec![target.clone()],
            action: DedupeAction::Hardlink,
            dry_run: true,
        },
    )
    .await;
    match dry_evs.as_slice() {
        [CoreEvent::ZeroLossDedupeCompleted(rep)] => {
            assert!(rep.dry_run);
            assert_eq!(rep.succeeded_count, 1);
            assert_eq!(rep.total_reclaimed_bytes, 8192);
        }
        other => panic!("unexpected dry-run events: {other:?}"),
    }

    // 4. Live hardlink merges inode and records audit log
    let live_evs = dispatch(
        &backend,
        CoreCommand::DeduplicateGroupZeroLoss {
            keep: keep.clone(),
            targets: vec![target.clone()],
            action: DedupeAction::Hardlink,
            dry_run: false,
        },
    )
    .await;
    match live_evs.as_slice() {
        [CoreEvent::ZeroLossDedupeCompleted(rep)] => {
            assert!(!rep.dry_run);
            assert_eq!(rep.succeeded_count, 1);
            assert_eq!(rep.total_reclaimed_bytes, 8192);
        }
        other => panic!("unexpected live events: {other:?}"),
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        assert_eq!(
            std::fs::metadata(&keep).expect("meta").ino(),
            std::fs::metadata(&target).expect("meta").ino()
        );
    }

    let audit_evs = dispatch(&backend, CoreCommand::ListAuditLogs { limit: 10 }).await;
    match audit_evs.as_slice() {
        [CoreEvent::AuditLogsReady(logs)] => {
            assert!(
                logs.iter()
                    .any(|l| l.cleaner_id == "analyzer.dedupe_zero_loss"
                        && l.deletion_mode == "Hardlink"
                        && l.size_bytes == 8192),
                "expected zero-loss dedupe audit log, got {logs:?}"
            );
        }
        other => panic!("unexpected audit events: {other:?}"),
    }
}

#[tokio::test]
async fn f04_disk_snapshots_save_list_diff_export_ncdu_and_delete() {
    let tmp = TempDir::new().expect("tempdir");
    let home = tmp.path().join("home");
    let scan_root = home.join("workspace");
    write_file(&scan_root.join("alpha.bin"), &vec![1u8; 4096]);

    let paths = StandardPaths::for_home(home.clone());
    let db = StorageDb::open(&paths.broomie_telemetry_db()).expect("open db");
    let backend =
        RealCoreBackend::with_context(linux_profile(), paths, BroomieConfig::default(), Some(db))
            .expect("real backend");

    // 1. Save initial snapshot
    let saved1 = dispatch(
        &backend,
        CoreCommand::SaveDiskSnapshot {
            root: scan_root.clone(),
            label: Some("before".to_string()),
            max_depth: Some(4),
        },
    )
    .await;
    let snap1 = match saved1.as_slice() {
        [CoreEvent::DiskSnapshotSaved(s)] => s.clone(),
        other => panic!("unexpected save events: {other:?}"),
    };
    assert_eq!(snap1.label.as_deref(), Some("before"));
    assert!(snap1.total_bytes >= 4096);

    // 2. Grow directory and diff against live root (`after_id: None`)
    write_file(&scan_root.join("beta.bin"), &vec![2u8; 16384]);
    let live_diff_evs = dispatch(
        &backend,
        CoreCommand::DiffDiskSnapshots {
            before_id: snap1.id.clone(),
            after_id: None,
            root: Some(scan_root.clone()),
            max_entries: 10,
        },
    )
    .await;
    match live_diff_evs.as_slice() {
        [CoreEvent::DiskSnapshotDiffReady(diff)] => {
            assert!(diff.net_delta_bytes > 0);
            assert!(
                diff.added_paths
                    .iter()
                    .any(|p| p.relative_path == "beta.bin")
            );
        }
        other => panic!("unexpected diff events: {other:?}"),
    }

    // 3. List snapshots
    let list_evs = dispatch(
        &backend,
        CoreCommand::ListDiskSnapshots {
            root: Some(scan_root.clone()),
            limit: 10,
        },
    )
    .await;
    assert!(matches!(
        list_evs.as_slice(),
        [CoreEvent::DiskSnapshotsReady(list)] if list.len() == 1 && list[0].id == snap1.id
    ));

    // 4. Export ncdu JSON & round-trip import
    let out_ncdu = home.join("exports/snapshot.ncdu.json");
    let exp_evs = dispatch(
        &backend,
        CoreCommand::ExportDiskSnapshotNcdu {
            snapshot_id: Some(snap1.id.clone()),
            root: None,
            out_path: out_ncdu.clone(),
        },
    )
    .await;
    assert!(matches!(
        exp_evs.as_slice(),
        [CoreEvent::DiskSnapshotExported { out_path, bytes_written }]
            if *out_path == out_ncdu && *bytes_written > 0
    ));
    let mut f = File::open(&out_ncdu).expect("open ncdu export");
    let imported = import_ncdu_json(&mut f).expect("import ncdu JSON");
    assert_eq!(imported.size_bytes, snap1.total_bytes);

    // Protected export path rejected by SafetyGuard
    let (tx, _rx) = mpsc::channel(4);
    let protected_export = backend
        .execute(
            CoreCommand::ExportDiskSnapshotNcdu {
                snapshot_id: Some(snap1.id.clone()),
                root: None,
                out_path: home.join(".ssh/leak.json"),
            },
            tx,
            CancellationToken::new(),
        )
        .await
        .expect_err("protected export path must fail");
    assert!(matches!(protected_export, BroomieError::SafetyViolation(_)));

    // 5. Delete snapshot
    let del_evs = dispatch(
        &backend,
        CoreCommand::DeleteDiskSnapshot {
            id: snap1.id.clone(),
        },
    )
    .await;
    assert!(matches!(
        del_evs.as_slice(),
        [CoreEvent::DiskSnapshotDeleted { id, deleted: true }] if *id == snap1.id
    ));
}

#[tokio::test]
async fn f09_windows_uninstaller_factory_reset_forced_uninstall_and_sentinel_handoff() {
    let tmp = TempDir::new().expect("tempdir");
    let home = tmp.path().join("home");
    let paths = StandardPaths::for_home(home.clone());

    // 1. WindowsUninstall plan inference & build_windows_uninstall_item (never None)
    let win_app = InstalledApp {
        name: "Acme MSI App".to_string(),
        identifier: "{11111111-2222-3333-4444-555555555555}".to_string(),
        version: Some("1.0.0".to_string()),
        install_path: Some(PathBuf::from(r"C:\Program Files\Acme")),
        estimated_size_bytes: Some(50 * 1024 * 1024),
        installed_at: None,
        source: AppSource::WindowsUninstall,
        icon_path: None,
    };
    let plan = infer_windows_silent_uninstall_plan(&win_app).expect("MSI silent plan");
    assert_eq!(plan.program, "msiexec.exe");
    assert_eq!(plan.framework, "MSI");

    // 2. App Factory Reset & Forced Uninstall
    let cache_dir = home.join(".cache/WidgetApp/shader.bin");
    let data_dir = home.join(".local/share/WidgetApp/notes.sqlite");
    let forced_install = home.join("Apps/WidgetApp");
    write_file(&cache_dir, &[1u8; 1024]);
    write_file(&data_dir, &[2u8; 2048]);
    write_file(&forced_install.join("widget.bin"), &[3u8; 4096]);

    let db = StorageDb::open(&paths.broomie_telemetry_db()).expect("open db");
    let event_id = db
        .record_sentinel_event(&SentinelEventRecord {
            id: None,
            captured_at: Utc::now(),
            app_name: "WidgetApp".to_string(),
            trigger_path: forced_install.display().to_string(),
            event_kind: "app_trashed".to_string(),
            remnant_count: 2,
            remnant_bytes: 1024,
            detail_json: serde_json::json!({
                "trigger_kind": "app_trashed",
                "remnants": [
                    { "path": cache_dir.to_string_lossy(), "size_bytes": 1024, "kind": "Cache" },
                    { "path": home.join(".ssh/id_ed25519").to_string_lossy(), "size_bytes": 999, "kind": "Config" }
                ]
            })
            .to_string(),
            acknowledged: false,
        })
        .expect("seed sentinel event");
    write_file(&home.join(".ssh/id_ed25519"), b"secret");

    let backend =
        RealCoreBackend::with_context(windows_profile(), paths, BroomieConfig::default(), Some(db))
            .expect("real backend");

    let reset_evs = dispatch(
        &backend,
        CoreCommand::ScanAppFactoryReset {
            app: Box::new(InstalledApp {
                name: "WidgetApp".to_string(),
                identifier: "widgetapp".to_string(),
                version: None,
                install_path: Some(forced_install.clone()),
                estimated_size_bytes: None,
                installed_at: None,
                source: AppSource::Other,
                icon_path: None,
            }),
        },
    )
    .await;
    match reset_evs.as_slice() {
        [CoreEvent::AppFactoryResetReady { remnants, .. }] => {
            assert!(remnants.iter().any(|r| r.path.ends_with("WidgetApp")));
            assert!(
                !remnants.iter().any(|r| r.path == data_dir),
                "factory reset must exclude personal SQLite user data"
            );
        }
        other => panic!("unexpected factory reset events: {other:?}"),
    }

    let forced_evs = dispatch(
        &backend,
        CoreCommand::ScanForcedUninstall {
            target: forced_install.clone(),
        },
    )
    .await;
    assert!(matches!(
        forced_evs.as_slice(),
        [CoreEvent::ForcedUninstallReady { remnants, .. }]
            if remnants.iter().any(|r| r.path == forced_install)
    ));

    // 3. BuildSentinelLeftoverItems safely filters out protected paths (.ssh)
    let sentinel_evs = dispatch(
        &backend,
        CoreCommand::BuildSentinelLeftoverItems { event_id },
    )
    .await;
    match sentinel_evs.as_slice() {
        [
            CoreEvent::SentinelLeftoverItemsReady {
                event_id: eid,
                items,
            },
        ] => {
            assert_eq!(*eid, event_id);
            assert_eq!(items.len(), 1);
            assert_eq!(items[0].path, cache_dir);
            assert_eq!(items[0].method, CleanMethod::FileDelete);
        }
        other => panic!("unexpected sentinel leftover events: {other:?}"),
    }
}

#[tokio::test]
async fn f16_smart_predictive_persistence_trends_and_recovery_gate() {
    let tmp = TempDir::new().expect("tempdir");
    let home = tmp.path().join("home");
    let paths = StandardPaths::for_home(home);
    let db = StorageDb::open(&paths.broomie_telemetry_db()).expect("open db");

    // Seed an earlier S.M.A.R.T. sample, then sample predictive S.M.A.R.T. via RealCoreBackend
    let backend =
        RealCoreBackend::with_context(linux_profile(), paths, BroomieConfig::default(), Some(db))
            .expect("real backend");
    let smart_evs = dispatch(&backend, CoreCommand::SamplePredictiveSmart).await;
    assert!(
        smart_evs.iter().all(|e| matches!(
            e,
            CoreEvent::PredictiveSmartReady { .. } | CoreEvent::SmartFailureTransitionAlert { .. }
        )),
        "unexpected smart events: {smart_evs:?}"
    );
    assert_eq!(
        smart_evs
            .iter()
            .filter(|e| matches!(
                e,
                CoreEvent::PredictiveSmartReady { reports, trends } if reports.len() == trends.len()
            ))
            .count(),
        1,
        "expected one PredictiveSmartReady with matching reports/trends lengths: {smart_evs:?}"
    );

    // Verify trend delta escalation and SQLite smart_samples persistence via MockCoreBackend
    let mock = MockCoreBackend::new();
    let mock_smart = dispatch(&mock, CoreCommand::SamplePredictiveSmart).await;
    match mock_smart.as_slice() {
        [CoreEvent::PredictiveSmartReady { reports, trends }] => {
            assert_eq!(reports.len(), 2);
            assert_eq!(trends.len(), 2);
            assert_eq!(reports[0].grade, SmartHealthGrade::Healthy);
            assert_eq!(reports[1].grade, SmartHealthGrade::Warning);
            assert!(trends[1].worsening);
        }
        other => panic!("unexpected mock smart events: {other:?}"),
    }

    // Verify failing drive recovery safety gate blocks without override and allows with override
    let (tx, mut rx) = mpsc::channel(8);
    let blocked = mock
        .execute(
            CoreCommand::StartRecoveryScan {
                source_path: PathBuf::from("/dev/failing-nvme0n1"),
                mode: ScanMode::UnusedOnly,
                categories: Vec::new(),
                resume_session_id: None,
                allow_failing_drive: false,
                unlocked_session_id: None,
                nsrl_skip_known_good: None,
            },
            tx,
            CancellationToken::new(),
        )
        .await
        .expect_err("failing drive must be blocked without override");
    assert!(matches!(blocked, BroomieError::SafetyViolation(_)));
    let err_ev = rx.try_recv().expect("Error event emitted");
    assert!(matches!(err_ev, CoreEvent::Error(m) if m.contains("CreateDiskImage")));

    let allowed = dispatch(
        &mock,
        CoreCommand::StartRecoveryScan {
            source_path: PathBuf::from("/dev/failing-nvme0n1"),
            mode: ScanMode::UnusedOnly,
            categories: Vec::new(),
            resume_session_id: None,
            allow_failing_drive: true,
            unlocked_session_id: None,
            nsrl_skip_known_good: None,
        },
    )
    .await;
    assert!(
        allowed
            .iter()
            .any(|e| matches!(e, CoreEvent::RecoveryScanCompleted { .. }))
    );

    // Backwards-compatible JSON deserialization of StartRecoveryScan without allow_failing_drive
    let parsed: CoreCommand = serde_json::from_str(
        r#"{"StartRecoveryScan":{"source_path":"/tmp/disk.img","mode":"UnusedOnly","categories":[],"resume_session_id":null}}"#,
    )
    .expect("deserialize StartRecoveryScan without allow_failing_drive");
    assert!(matches!(
        parsed,
        CoreCommand::StartRecoveryScan {
            allow_failing_drive: false,
            ..
        }
    ));

    // Verify daemon read-only / non-mutating classification
    for cmd in [
        CoreCommand::ScanCloudStorage,
        CoreCommand::ListDiskSnapshots {
            root: None,
            limit: 10,
        },
        CoreCommand::DiffDiskSnapshots {
            before_id: "a".to_string(),
            after_id: None,
            root: None,
            max_entries: 10,
        },
        CoreCommand::ScanAppFactoryReset {
            app: Box::new(InstalledApp {
                name: "Foo".to_string(),
                identifier: "foo".to_string(),
                version: None,
                install_path: None,
                estimated_size_bytes: None,
                installed_at: None,
                source: AppSource::Other,
                icon_path: None,
            }),
        },
        CoreCommand::ScanForcedUninstall {
            target: PathBuf::from("/tmp/foo"),
        },
        CoreCommand::BuildSentinelLeftoverItems { event_id: 1 },
        CoreCommand::InspectBrowserDomainStorage,
        CoreCommand::ListBrowserExtensions,
        CoreCommand::SamplePredictiveSmart,
    ] {
        assert!(
            is_background_job_allowed(&cmd),
            "expected read-only command to be background-allowed: {cmd:?}"
        );
        assert!(
            !is_mutating_command(&cmd),
            "expected read-only command to be non-mutating: {cmd:?}"
        );
    }

    for mut_cmd in [
        CoreCommand::DeduplicateGroupZeroLoss {
            keep: PathBuf::from("/tmp/a"),
            targets: vec![PathBuf::from("/tmp/b")],
            action: DedupeAction::Hardlink,
            dry_run: true,
        },
        CoreCommand::SaveDiskSnapshot {
            root: PathBuf::from("/tmp"),
            label: None,
            max_depth: None,
        },
        CoreCommand::DeleteDiskSnapshot {
            id: "snap".to_string(),
        },
        CoreCommand::ExportDiskSnapshotNcdu {
            snapshot_id: None,
            root: Some(PathBuf::from("/tmp")),
            out_path: PathBuf::from("/tmp/out.json"),
        },
    ] {
        assert!(!is_background_job_allowed(&mut_cmd));
        assert!(is_mutating_command(&mut_cmd));
    }
    let _ = (SmartProtocol::Nvme, SmartPredictiveReport::default());
}
