#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use broomie_core::cleaners::{CleanItem, CleanMethod, CleanerCategory, RiskLevel};
use broomie_core::engine::{is_lock_related_error_message, maybe_emit_failure_locks};
use broomie_core::events::{CoreBackend, CoreCommand, CoreEvent};
use broomie_core::{DeletionMode, RealCoreBackend};
use broomie_platform::{MockProcessBackend, StandardPaths};
use tempfile::TempDir;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

fn isolated_paths(root: &Path) -> StandardPaths {
    let home = root.join("home");
    let config_dir = root.join("config");
    let data_dir = root.join("data");
    let cache_dir = root.join("cache");
    let state_dir = root.join("state");
    let trash_dir = home.join(".local/share/Trash/files");
    let temp_dir = root.join("tmp");
    for d in [
        &home,
        &config_dir,
        &data_dir,
        &cache_dir,
        &state_dir,
        &trash_dir,
        &temp_dir,
    ] {
        fs::create_dir_all(d).expect("create isolated dir");
    }
    StandardPaths {
        home,
        config_dir,
        data_dir,
        cache_dir,
        state_dir,
        temp_dir,
        trash_dirs: vec![trash_dir],
    }
}

#[tokio::test]
async fn challenger_auto_locksmith_emits_only_on_lock_errors_and_surfaces_open_fd_pid() {
    let tmp = TempDir::new().unwrap();
    let paths = isolated_paths(tmp.path());
    let locked_file = paths.home.join("busy_artifact.sqlite");
    fs::write(&locked_file, b"sqlite-lock-probe").unwrap();
    let _held = fs::File::open(&locked_file).unwrap();

    // Non-lock error must NOT emit FileLocksDetectedForFailure.
    let (tx_nonlock, mut rx_nonlock) = mpsc::channel(8);
    let inspector = Arc::new(MockProcessBackend::default());
    maybe_emit_failure_locks(
        "CleanItems",
        vec![locked_file.clone()],
        &["ENOENT: no such file or directory"],
        &tx_nonlock,
        Arc::clone(&inspector) as Arc<dyn broomie_platform::ProcessInspector>,
        false,
        false,
    )
    .await;
    assert!(
        rx_nonlock.try_recv().is_err(),
        "non-lock error must not falsely trigger FileLocksDetectedForFailure"
    );

    // Lock-related errors across CleanItems, CleanCollectorBasket, RestoreTrashItems, EmptyTrash must emit.
    for (op, msg) in [
        ("CleanItems", "EBUSY: resource busy"),
        ("CleanCollectorBasket", "ERROR_SHARING_VIOLATION"),
        ("RestoreTrashItems", "ERROR_LOCK_VIOLATION"),
        ("EmptyTrash", "File is in use by another process"),
    ] {
        let (tx, mut rx) = mpsc::channel(8);
        maybe_emit_failure_locks(
            op,
            vec![locked_file.clone()],
            &[msg],
            &tx,
            Arc::clone(&inspector) as Arc<dyn broomie_platform::ProcessInspector>,
            false,
            false,
        )
        .await;
        let ev = rx
            .try_recv()
            .unwrap_or_else(|_| panic!("expected FileLocksDetectedForFailure for {op}"));
        match ev {
            CoreEvent::FileLocksDetectedForFailure {
                failed_operation,
                target_paths,
                lock_report,
            } => {
                assert_eq!(failed_operation, op);
                assert_eq!(target_paths, vec![locked_file.clone()]);
                let _ = &lock_report;
                #[cfg(target_os = "linux")]
                assert!(
                    lock_report
                        .holders
                        .iter()
                        .any(|h| h.pid == std::process::id()),
                    "Linux /proc/fd probe should identify current PID holding {}",
                    locked_file.display()
                );
            }
            other => panic!("expected FileLocksDetectedForFailure, got {other:?}"),
        }
    }

    // Also verify all documented lock substrings.
    for sig in [
        "ebusy",
        "etxtbsy",
        "error_sharing_violation",
        "error_lock_violation",
        "in use",
        "locked",
        "resource busy",
    ] {
        assert!(is_lock_related_error_message(sig));
    }

    // Verify CleanItems on an actually non-existent / unremovable path doesn't panic in RealCoreBackend.
    let backend = RealCoreBackend::new_with_paths(paths.clone()).unwrap();
    let (tx, mut rx) = mpsc::channel(16);
    let item = CleanItem {
        id: "probe-1".into(),
        cleaner_id: "logs".into(),
        label: "Locked".into(),
        allowed_root: Some(paths.home.clone()),
        path: PathBuf::from("/proc/1/nonexistent_probe_target"),
        size_bytes: 0,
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
    if let Err(err) = backend
        .execute(
            CoreCommand::CleanItems {
                items: vec![item],
                mode: DeletionMode::DryRun,
                allow_active: false,
            },
            tx,
            CancellationToken::new(),
        )
        .await
    {
        assert!(!err.to_string().is_empty());
    }
    while rx.try_recv().is_ok() {}
}
