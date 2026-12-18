#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use broomie_analyzer::{FilenameSanitizeReport, MachineBundle};
use broomie_cleaners::{CleanItem, CleanMethod, CleanerCategory, RiskLevel, WipeFreeSpaceOptions};
use broomie_core::config::{BroomieConfig, DeletionMode};
use broomie_core::daemon::{is_idempotent_retryable_command, server::is_background_job_allowed};
use broomie_core::engine::{is_lock_related_error_message, maybe_emit_failure_locks};
use broomie_core::error::BroomieError;
use broomie_core::events::{CoreBackend, CoreCommand, CoreEvent, DatasetPackKind};
use broomie_core::explainer::{ExplainerKind, explain_entity};
use broomie_core::safety::SafetyGuard;
use broomie_core::script_emit::{
    ScriptAction, ScriptFormat, clean_items_to_script_actions, emit_script, escape_posix_arg,
    escape_powershell_arg,
};
use broomie_core::{MockCoreBackend, PreMutationSnapshotProvider, RealCoreBackend};
use broomie_platform::{MockProcessBackend, PrivilegeLevel, StandardPaths, sha256_hex};
use broomie_recovery::ConflictPolicy;
use broomie_storage::{StorageDb, TriggerRuleRecord};
use chrono::Utc;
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

async fn run_cmd(
    backend: &dyn CoreBackend,
    cmd: CoreCommand,
) -> Result<Vec<CoreEvent>, BroomieError> {
    let (tx, mut rx) = mpsc::channel(64);
    backend.execute(cmd, tx, CancellationToken::new()).await?;
    let mut out = Vec::new();
    while let Ok(ev) = rx.try_recv() {
        out.push(ev);
    }
    Ok(out)
}

#[tokio::test]
async fn read_only_blocks_all_14_mutating_v13_commands_real_and_mock() {
    let tmp = TempDir::new().unwrap();
    let paths = isolated_paths(tmp.path());

    // Initialize an empty telemetry.db so new_read_only_with_paths can open it cleanly read-only.
    let db = StorageDb::open(&paths.broomie_telemetry_db()).unwrap();
    drop(db);

    let real_ro = RealCoreBackend::new_read_only_with_paths(paths.clone()).unwrap();
    let mock_ro = MockCoreBackend::new().with_read_only(true);

    let target_file = paths.home.join("sample.txt");
    fs::write(&target_file, b"keep-me").unwrap();
    let wipe_dir = paths.home.join("wipe_target");
    fs::create_dir_all(&wipe_dir).unwrap();

    let mutating_cmds = vec![
        CoreCommand::UpsertTriggerRule {
            rule: TriggerRuleRecord {
                id: "t1".into(),
                name: "High CPU".into(),
                enabled: true,
                metric: "cpu_percent".into(),
                comparator: "gt".into(),
                threshold_value: 90.0,
                sustained_secs: 5,
                action_kind: "os_notification".into(),
                action_target: None,
                cooldown_secs: 60,
                last_triggered_ms: None,
                created_at_ms: 0,
                updated_at_ms: 0,
            },
        },
        CoreCommand::DeleteTriggerRule { id: "t1".into() },
        CoreCommand::SleepApp {
            app_id: "app1".into(),
            display_name: "App 1".into(),
            pids: vec![999_999],
            unit_names: Vec::new(),
            dry_run: true,
        },
        CoreCommand::WakeApp {
            app_id: "app1".into(),
            dry_run: true,
        },
        CoreCommand::RunProBalancePass { dry_run: true },
        CoreCommand::ExportNetworkPcap {
            out_path: paths.home.join("out.pcap"),
            max_packets: 10,
        },
        CoreCommand::ImportWinapp2Ini {
            source_label: "test.ini".into(),
            ini_content:
                "[TestApp *]\nLangSecRef=3021\nFileKey1=%LocalAppData%\\Test\\Cache|*.tmp\n".into(),
            expected_sha256: None,
            dry_run: true,
            trim_installed: false,
        },
        CoreCommand::RunBatchSilentUninstall {
            items: Vec::new(),
            dry_run: true,
        },
        CoreCommand::ApplyFilenameSanitize {
            report: Box::new(FilenameSanitizeReport {
                root: paths.home.clone(),
                scanned_files: 0,
                candidates: Vec::new(),
                collision_count: 0,
            }),
            dry_run: true,
        },
        CoreCommand::WipeFreeSpace {
            options: WipeFreeSpaceOptions {
                target_dir: wipe_dir.clone(),
                dry_run: true,
                ..Default::default()
            },
        },
        CoreCommand::QuarantineFile {
            path: target_file.clone(),
            reason: "test".into(),
            rule_id: "r1".into(),
            severity: "high".into(),
        },
        CoreCommand::RestoreQuarantinedFile {
            entry_id: "q1".into(),
            dest_override: None,
            conflict_policy: ConflictPolicy::Skip,
            dry_run: true,
        },
        CoreCommand::PurgeQuarantinedFile {
            entry_id: "q1".into(),
        },
        CoreCommand::InstallDatasetPack {
            kind: DatasetPackKind::Winapp2Ini,
            local_path: Some(target_file.clone()),
            url: None,
            expected_sha256: None,
        },
    ];
    assert_eq!(mutating_cmds.len(), 14);

    for cmd in mutating_cmds {
        let err_real = run_cmd(&real_ro, cmd.clone())
            .await
            .expect_err("read-only RealCoreBackend must reject mutating command");
        assert!(
            matches!(err_real, BroomieError::ReadOnly(_)),
            "expected BroomieError::ReadOnly from real backend, got {err_real:?}"
        );

        let err_mock = run_cmd(&mock_ro, cmd)
            .await
            .expect_err("read-only MockCoreBackend must reject mutating command");
        assert!(
            matches!(err_mock, BroomieError::ReadOnly(_)),
            "expected BroomieError::ReadOnly from mock backend, got {err_mock:?}"
        );
    }

    assert!(
        target_file.exists(),
        "read-only quarantine must leave file untouched"
    );
    assert!(!paths.home.join("out.pcap").exists());
    assert!(!paths.data_dir.join("data/Winapp2.ini").exists());
}

#[tokio::test]
async fn auto_locksmith_on_lock_failure_and_inspect_file_locks() {
    let tmp = TempDir::new().unwrap();
    let paths = isolated_paths(tmp.path());
    let backend = RealCoreBackend::new_with_paths(paths.clone()).unwrap();

    // Create a file and keep an open file handle to it in-process so userspace FD probe detects it.
    let locked_path = paths.home.join("held_open.log");
    fs::write(&locked_path, b"open-handle-payload").unwrap();
    let _held_handle = fs::File::open(&locked_path).unwrap();

    // 1. Direct InspectFileLocks detects our own PID holding the file.
    let events = run_cmd(
        &backend,
        CoreCommand::InspectFileLocks {
            target_paths: vec![locked_path.clone()],
        },
    )
    .await
    .unwrap();
    let report = events
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::FileLocksReady(r) => Some(r),
            _ => None,
        })
        .expect("FileLocksReady expected");
    assert_eq!(report.target_paths, vec![locked_path.clone()]);
    #[cfg(target_os = "linux")]
    assert!(
        report.holders.iter().any(|h| h.pid == std::process::id()),
        "expected current PID in Linux /proc/fd FileLockReport, got {:?}",
        report.holders
    );

    // 2. Verify all 7 lock-related error signatures AND end-to-end FileLocksDetectedForFailure emission.
    assert!(is_lock_related_error_message("EBUSY: device busy"));
    assert!(is_lock_related_error_message("ETXTBSY"));
    assert!(is_lock_related_error_message(
        "Windows ERROR_SHARING_VIOLATION"
    ));
    assert!(is_lock_related_error_message("ERROR_LOCK_VIOLATION"));
    assert!(is_lock_related_error_message(
        "File is in use by another process"
    ));
    assert!(is_lock_related_error_message("resource locked"));
    assert!(is_lock_related_error_message("Resource busy"));
    assert!(!is_lock_related_error_message("permission denied"));

    let (tx, mut rx) = mpsc::channel(8);
    let inspector = Arc::new(MockProcessBackend::default());
    maybe_emit_failure_locks(
        "CleanItems",
        vec![locked_path.clone()],
        &["ERROR_SHARING_VIOLATION: file is in use"],
        &tx,
        inspector,
        false,
        false,
    )
    .await;
    let emitted = rx
        .try_recv()
        .expect("expected FileLocksDetectedForFailure event");
    match emitted {
        CoreEvent::FileLocksDetectedForFailure {
            failed_operation,
            target_paths,
            lock_report,
        } => {
            assert_eq!(failed_operation, "CleanItems");
            assert_eq!(target_paths, vec![locked_path]);
            assert_eq!(lock_report.target_paths.len(), 1);
        }
        other => panic!("expected FileLocksDetectedForFailure, got {other:?}"),
    }
}

#[tokio::test]
async fn operations_log_and_whitelist_standard_paths_isolation() {
    let tmp = TempDir::new().unwrap();
    let paths = isolated_paths(tmp.path());

    let protected_file = paths.home.join("keep_whitelisted.cache");
    let removable_file = paths.home.join("clean_me.cache");
    fs::write(&protected_file, b"protected").unwrap();
    fs::write(&removable_file, b"removable-12345").unwrap();

    // Write whitelist strictly inside paths.config_dir/whitelist using $HOME template!
    let whitelist_path = paths.config_dir.join("whitelist");
    fs::write(&whitelist_path, "$HOME/keep_whitelisted.cache\n").unwrap();

    let guard = SafetyGuard::new(&paths, PrivilegeLevel::User);
    assert!(guard.is_whitelisted_path(&protected_file));
    assert!(!guard.is_whitelisted_path(&removable_file));
    assert!(
        guard.validate_path(&protected_file, None).is_err(),
        "whitelisted path must be blocked by SafetyGuard::validate_path"
    );

    let mut cow_cfg = BroomieConfig::default();
    cow_cfg.pre_mutation_policy.preferred_provider = Some(PreMutationSnapshotProvider::CowVault);
    cow_cfg.save(&paths).unwrap();
    let backend = RealCoreBackend::new_with_paths(paths.clone()).unwrap();
    let item = CleanItem {
        id: "test-clean-1".into(),
        cleaner_id: "test.cache".into(),
        label: "Removable cache".into(),
        path: removable_file.clone(),
        allowed_root: Some(paths.home.clone()),
        size_bytes: 15,
        file_count: 1,
        category: CleanerCategory::App,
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

    let events = run_cmd(
        &backend,
        CoreCommand::CleanItems {
            items: vec![item],
            mode: DeletionMode::Permanent,
            allow_active: false,
        },
    )
    .await
    .unwrap();
    assert!(
        events
            .iter()
            .any(|ev| matches!(ev, CoreEvent::CleanCompleted(_)))
    );
    assert!(!removable_file.exists());
    assert!(protected_file.exists());

    let ops_log = paths.state_dir.join("operations.log");
    assert!(
        ops_log.exists(),
        "operations.log must be written in paths.state_dir"
    );
    let content = fs::read_to_string(&ops_log).unwrap();
    assert!(content.contains("cleaner=test.cache"));
    assert!(content.contains("clean_me.cache"));
}

#[tokio::test]
async fn explainer_zero_network_default_and_local_override() {
    let tmp = TempDir::new().unwrap();
    let paths = isolated_paths(tmp.path());
    let cfg = BroomieConfig::default();
    assert!(!cfg.explainer_ai_opt_in);

    // Embedded dictionary hit
    let exp_proc = explain_entity(
        ExplainerKind::Process,
        "systemd",
        None,
        true, // even when requested per-call, config.explainer_ai_opt_in == false forbids network!
        &cfg,
        &paths,
    );
    assert_eq!(exp_proc.source, "embedded");
    assert!(!exp_proc.used_network);
    assert!(!exp_proc.safe_to_disable_or_clean);

    // Embedded persistence & cleaner hits
    let exp_pers = explain_entity(
        ExplainerKind::Persistence,
        "crontab",
        None,
        false,
        &cfg,
        &paths,
    );
    assert_eq!(exp_pers.source, "embedded");
    assert!(!exp_pers.used_network);

    let exp_cleaner = explain_entity(
        ExplainerKind::Cleaner,
        "browser-caches",
        None,
        false,
        &cfg,
        &paths,
    );
    assert_eq!(exp_cleaner.source, "embedded");
    assert!(exp_cleaner.safe_to_disable_or_clean);

    // Unknown entity with use_ai_fallback=true but explainer_ai_opt_in=false -> heuristic, zero network
    let exp_unknown = explain_entity(
        ExplainerKind::Process,
        "unlisted_custom_worker_99",
        Some("--serve"),
        true,
        &cfg,
        &paths,
    );
    assert_eq!(exp_unknown.source, "heuristic");
    assert!(!exp_unknown.used_network);
    assert!(
        exp_unknown
            .ai_note
            .as_deref()
            .is_some_and(|n| n.contains("explainer_ai_opt_in"))
    );

    // Local override at <config_dir>/data/explainer.toml
    let data_dir = paths.config_dir.join("data");
    fs::create_dir_all(&data_dir).unwrap();
    fs::write(
        data_dir.join("explainer.toml"),
        "[processes.\"unlisted_custom_worker_99\"]\ntitle = \"Custom Override Worker\"\nsummary = \"Local test override.\"\ncategory = \"custom\"\nsafe_to_disable_or_clean = true\nsafety_notes = \"Safe.\"\n",
    )
    .unwrap();

    let backend = RealCoreBackend::new_with_paths(paths).unwrap();
    let events = run_cmd(
        &backend,
        CoreCommand::ExplainEntity {
            kind: ExplainerKind::Process,
            identifier: "unlisted_custom_worker_99".into(),
            detail: None,
            use_ai_fallback: true,
        },
    )
    .await
    .unwrap();
    let explained = events
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::EntityExplained(e) => Some(e),
            _ => None,
        })
        .unwrap();
    assert_eq!(explained.source, "local_override");
    assert_eq!(explained.title, "Custom Override Worker");
    assert!(!explained.used_network);
}

#[cfg(unix)]
#[tokio::test]
async fn app_sleep_roundtrip_and_critical_target_rejection() {
    struct ChildGuard(Option<std::process::Child>);
    impl Drop for ChildGuard {
        fn drop(&mut self) {
            if let Some(mut c) = self.0.take() {
                drop(c.kill());
                drop(c.wait());
            }
        }
    }

    let tmp = TempDir::new().unwrap();
    let paths = isolated_paths(tmp.path());
    let backend = RealCoreBackend::new_with_paths(paths.clone()).unwrap();

    let child = std::process::Command::new("sleep")
        .arg("30")
        .spawn()
        .expect("spawn sleep 30");
    let pid = child.id();
    let _guard = ChildGuard(Some(child));

    // Critical target PID 1 and self PID must be rejected!
    let err_init = run_cmd(
        &backend,
        CoreCommand::SleepApp {
            app_id: "bad-init".into(),
            display_name: "Init".into(),
            pids: vec![1],
            unit_names: Vec::new(),
            dry_run: false,
        },
    )
    .await
    .expect_err("sleeping PID 1 must fail");
    assert!(err_init.to_string().contains("protected"));

    // Dry-run does not persist state.
    let dry_events = run_cmd(
        &backend,
        CoreCommand::SleepApp {
            app_id: "test-sleep".into(),
            display_name: "Sleep Child".into(),
            pids: vec![pid],
            unit_names: Vec::new(),
            dry_run: true,
        },
    )
    .await
    .unwrap();
    let dry_rec = dry_events
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::AppSleepUpdated(r) => Some(r),
            _ => None,
        })
        .unwrap();
    assert_eq!(dry_rec.state, "dry_run_sleep");

    // Real SleepApp -> SIGSTOP + SQLite persistence
    let sleep_events = run_cmd(
        &backend,
        CoreCommand::SleepApp {
            app_id: "test-sleep".into(),
            display_name: "Sleep Child".into(),
            pids: vec![pid],
            unit_names: Vec::new(),
            dry_run: false,
        },
    )
    .await
    .unwrap();
    let slept = sleep_events
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::AppSleepUpdated(r) => Some(r),
            _ => None,
        })
        .unwrap();
    assert_eq!(slept.state, "sleeping");

    // ListAppSleepStates reads SQLite row
    let list_events = run_cmd(&backend, CoreCommand::ListAppSleepStates)
        .await
        .unwrap();
    let states = list_events
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::AppSleepStatesReady(s) => Some(s),
            _ => None,
        })
        .unwrap();
    assert_eq!(states.len(), 1);
    assert_eq!(states[0].app_id, "test-sleep");
    assert_eq!(states[0].state, "sleeping");

    // WakeApp -> SIGCONT + SQLite transition to "woken"
    let wake_events = run_cmd(
        &backend,
        CoreCommand::WakeApp {
            app_id: "test-sleep".into(),
            dry_run: false,
        },
    )
    .await
    .unwrap();
    let woken = wake_events
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::AppSleepUpdated(r) => Some(r),
            _ => None,
        })
        .unwrap();
    assert_eq!(woken.state, "woken");
    assert!(woken.woken_at_ms.is_some());
}

#[test]
fn emit_script_sh_and_ps1_safe_escaping_never_executes() {
    let tricky_path = PathBuf::from("/tmp/dir'with spaces/$(whoami); rm -rf /");
    assert_eq!(escape_posix_arg("/tmp/a'b").unwrap(), "'/tmp/a'\\''b'");
    assert_eq!(
        escape_powershell_arg("C:\\Users\\O'Brien\\$test").unwrap(),
        "'C:\\Users\\O''Brien\\$test'"
    );
    assert!(escape_posix_arg("bad\0path").is_err());
    assert!(escape_powershell_arg("bad\0path").is_err());

    let actions = vec![
        ScriptAction::RemoveFile {
            path: tricky_path.clone(),
            reason: Some("test cleanup\ninjected".into()),
        },
        ScriptAction::RenamePath {
            from: PathBuf::from("/tmp/old name.txt"),
            to: PathBuf::from("/tmp/old_name.txt"),
            reason: None,
        },
    ];
    let sh = emit_script(ScriptFormat::Sh, "Preview Cleanup", &actions).unwrap();
    assert!(sh.contains("DRY_RUN=\"${DRY_RUN:-1}\""));
    assert!(sh.contains("'/tmp/dir'\\''with spaces/$(whoami); rm -rf /'"));
    assert!(!sh.contains("\ninjected\n"));

    let ps1 = emit_script(ScriptFormat::Ps1, "Preview Cleanup", &actions).unwrap();
    assert!(ps1.contains("$DryRun = -not $Execute"));
    assert!(ps1.contains(
        "Write-Host '[DRY-RUN] Remove-Item -LiteralPath /tmp/dir''with spaces/$(whoami); rm -rf /'"
    ));
    assert!(!ps1.contains("Write-Host \"[DRY-RUN]"));

    // PowerShell adversarial payloads with quotes, $(), $var, and newlines must never place
    // unescaped double quotes or unescaped $ inside a double-quoted Write-Host string.
    let ps_adv_actions = vec![
        ScriptAction::RemoveFile {
            path: PathBuf::from("/tmp/\"$(whoami)\"$env:PATH"),
            reason: None,
        },
        ScriptAction::RemoveDir {
            path: PathBuf::from("/tmp/ctrl\"$(whoami)\n;Write-Host pwned"),
            reason: None,
        },
        ScriptAction::TrashMove {
            path: PathBuf::from("/tmp/trash\"$(id)\r\n$HOME"),
            reason: None,
        },
        ScriptAction::RenamePath {
            from: PathBuf::from("/tmp/a\"$(whoami)\n1"),
            to: PathBuf::from("/tmp/b\"$(id)\n2"),
            reason: None,
        },
    ];
    let ps1_adv = emit_script(ScriptFormat::Ps1, "Adversarial", &ps_adv_actions).unwrap();
    for line in ps1_adv.lines().filter(|l| l.contains("Write-Host")) {
        // Either single-quoted literal (`Write-Host '[DRY-RUN] ...'`) or double-quoted where
        // every inner `"` and `$` is backtick-escaped (`"` -> `"..."`, `$` -> `` `$ ``).
        if let Some((_, after)) = line.split_once("Write-Host ") {
            if after.starts_with('\'') {
                // Single-quoted literal ends before ` } else {`
                assert!(
                    after.contains(" } else { "),
                    "unexpected line format: {line}"
                );
            } else if after.starts_with('"') {
                let msg_end = after.find(" } else { ").expect("dry-run else clause");
                let quoted = &after[..msg_end];
                assert!(quoted.starts_with('"') && quoted.ends_with('"'));
                let inner = &quoted[1..quoted.len() - 1];
                // No unescaped `"` or `$` inside double-quoted literal
                let chars: Vec<char> = inner.chars().collect();
                for (idx, &ch) in chars.iter().enumerate() {
                    if ch == '"' || ch == '$' {
                        assert!(
                            idx > 0 && chars[idx - 1] == '`',
                            "unescaped {ch:?} inside PowerShell double-quoted literal: {quoted}"
                        );
                    }
                }
            } else {
                panic!("unexpected Write-Host argument quoting: {line}");
            }
        }
    }

    // POSIX UTF-8 with control char must preserve multi-byte UTF-8 without Latin-1 double-encoding.
    let utf8_ctrl = "/tmp/café\n$(whoami)";
    let escaped_utf8 = escape_posix_arg(utf8_ctrl).unwrap();
    assert!(escaped_utf8.starts_with("$'") && escaped_utf8.contains("café"));
    assert!(!escaped_utf8.contains("Ã©"));

    let converted = clean_items_to_script_actions(
        &[CleanItem {
            id: "1".into(),
            cleaner_id: "tmp".into(),
            label: "tmp".into(),
            path: PathBuf::from("/tmp/x"),
            allowed_root: None,
            size_bytes: 42,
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
        DeletionMode::Trash,
    );
    assert!(matches!(converted[0], ScriptAction::TrashMove { .. }));
}

#[tokio::test]
async fn quarantine_restore_and_purge_roundtrip() {
    let tmp = TempDir::new().unwrap();
    let paths = isolated_paths(tmp.path());
    let backend = RealCoreBackend::new_with_paths(paths.clone()).unwrap();

    let payload = b"suspicious-script-bytes-for-vault-test";
    let suspicious_file = paths.home.join("Downloads/fake_dropper.sh");
    fs::create_dir_all(suspicious_file.parent().unwrap()).unwrap();
    fs::write(&suspicious_file, payload).unwrap();

    // 1. QuarantineFile removes source, creates encrypted .bqv, and records in SQLite.
    let q_events = run_cmd(
        &backend,
        CoreCommand::QuarantineFile {
            path: suspicious_file.clone(),
            reason: "Heuristic match".into(),
            rule_id: "pup.dropper".into(),
            severity: "high".into(),
        },
    )
    .await
    .unwrap();
    let rec = q_events
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::QuarantineUpdated(r) => Some(r),
            _ => None,
        })
        .unwrap();
    assert!(!suspicious_file.exists());
    assert!(Path::new(&rec.quarantine_path).exists());
    assert_eq!(rec.status, "quarantined");

    // 2. ListQuarantineEntries finds it
    let list_ev = run_cmd(
        &backend,
        CoreCommand::ListQuarantineEntries {
            status_filter: Some("quarantined".into()),
            limit: 20,
        },
    )
    .await
    .unwrap();
    let listed = list_ev
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::QuarantineEntriesReady(v) => Some(v),
            _ => None,
        })
        .unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].id, rec.id);

    // 3. Restore dry-run does NOT write destination or mark restored
    let dry_restore = run_cmd(
        &backend,
        CoreCommand::RestoreQuarantinedFile {
            entry_id: rec.id.clone(),
            dest_override: None,
            conflict_policy: ConflictPolicy::Skip,
            dry_run: true,
        },
    )
    .await
    .unwrap();
    let dry_out = dry_restore
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::QuarantineRestored(o) => Some(o),
            _ => None,
        })
        .unwrap();
    assert!(dry_out.dry_run);
    assert!(!suspicious_file.exists());

    // 4. Real Restore restores exact plaintext and marks DB status "restored"
    let real_restore = run_cmd(
        &backend,
        CoreCommand::RestoreQuarantinedFile {
            entry_id: rec.id.clone(),
            dest_override: None,
            conflict_policy: ConflictPolicy::Skip,
            dry_run: false,
        },
    )
    .await
    .unwrap();
    let out = real_restore
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::QuarantineRestored(o) => Some(o),
            _ => None,
        })
        .unwrap();
    assert!(!out.dry_run);
    assert_eq!(fs::read(&suspicious_file).unwrap(), payload);

    // 5. Quarantine a second file and Purge it permanently
    let second_file = paths.home.join("Downloads/purge_me.bin");
    fs::write(&second_file, b"purge-payload").unwrap();
    let q2 = run_cmd(
        &backend,
        CoreCommand::QuarantineFile {
            path: second_file,
            reason: "PUP".into(),
            rule_id: "pup.2".into(),
            severity: "medium".into(),
        },
    )
    .await
    .unwrap();
    let rec2 = q2
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::QuarantineUpdated(r) => Some(r),
            _ => None,
        })
        .unwrap();
    let purge_ev = run_cmd(
        &backend,
        CoreCommand::PurgeQuarantinedFile {
            entry_id: rec2.id.clone(),
        },
    )
    .await
    .unwrap();
    assert!(
        purge_ev
            .iter()
            .any(|e| matches!(e, CoreEvent::QuarantinePurged { .. }))
    );
    assert!(!Path::new(&rec2.quarantine_path).exists());
}

#[tokio::test]
async fn import_winapp2_and_install_dataset_pack_sha256_verification() {
    let tmp = TempDir::new().unwrap();
    let paths = isolated_paths(tmp.path());
    let backend = RealCoreBackend::new_with_paths(paths.clone()).unwrap();

    let ini = "[Demo App *]\nLangSecRef=3021\nFileKey1=%LocalAppData%\\DemoApp\\Cache|*.tmp\nRegKey1=HKCU\\Software\\DemoApp\\MRU\n";
    let sha = sha256_hex(ini.as_bytes());

    // Wrong SHA-256 fails closed
    assert!(
        run_cmd(
            &backend,
            CoreCommand::ImportWinapp2Ini {
                source_label: "Winapp2.ini".into(),
                ini_content: ini.into(),
                expected_sha256: Some("f".repeat(64)),
                dry_run: true,
                trim_installed: false,
            },
        )
        .await
        .is_err()
    );

    // Valid dry-run transpiles FileKey1, skips RegKey1, and does NOT write disk
    let dry_ev = run_cmd(
        &backend,
        CoreCommand::ImportWinapp2Ini {
            source_label: "Winapp2.ini".into(),
            ini_content: ini.into(),
            expected_sha256: Some(sha.clone()),
            dry_run: true,
            trim_installed: false,
        },
    )
    .await
    .unwrap();
    let report = dry_ev
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::Winapp2ImportReady(r) => Some(r),
            _ => None,
        })
        .unwrap();
    assert_eq!(report.skipped_regkeys_count, 1);
    assert_eq!(report.imported_rules.len(), 1);
    assert!(!paths.data_dir.join("data/Winapp2.ini").exists());

    // Live ImportWinapp2Ini installs Winapp2.ini
    let live_ev = run_cmd(
        &backend,
        CoreCommand::ImportWinapp2Ini {
            source_label: "Winapp2.ini".into(),
            ini_content: ini.into(),
            expected_sha256: Some(sha.clone()),
            dry_run: false,
            trim_installed: false,
        },
    )
    .await
    .unwrap();
    assert!(
        live_ev
            .iter()
            .any(|ev| matches!(ev, CoreEvent::Winapp2ImportReady(_)))
    );
    assert!(paths.data_dir.join("data/Winapp2.ini").exists());

    // F-05: trim_installed=true trims uninstalled sections while keeping installed ones.
    let installed_dir = paths.cache_dir.join("PresentApp");
    fs::create_dir_all(&installed_dir).unwrap();
    let multi_ini = format!(
        "[PresentApp *]\nLangSecRef=3021\nDetectFile={}\nFileKey1={}|*.tmp\n[MissingApp *]\nLangSecRef=3021\nDetectFile={}\nFileKey1={}|*.tmp\n",
        installed_dir.display(),
        installed_dir.display(),
        paths.cache_dir.join("MissingAppNotHere").display(),
        paths.cache_dir.join("MissingAppNotHere").display(),
    );
    let trimmed_ev = run_cmd(
        &backend,
        CoreCommand::ImportWinapp2Ini {
            source_label: "Winapp2.ini".into(),
            ini_content: multi_ini,
            expected_sha256: None,
            dry_run: true,
            trim_installed: true,
        },
    )
    .await
    .unwrap();
    let trimmed_report = trimmed_ev
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::Winapp2ImportReady(r) => Some(r),
            _ => None,
        })
        .unwrap();
    assert_eq!(trimmed_report.imported_rules.len(), 1);
    assert_eq!(trimmed_report.trimmed_not_installed_count, 1);

    // InstallDatasetPack requires SHA-256 on URL and verifies SHA-256 on local_path
    let bad_url = run_cmd(
        &backend,
        CoreCommand::InstallDatasetPack {
            kind: DatasetPackKind::GeoIpCountryMmdb,
            local_path: None,
            url: Some("https://example.invalid/GeoLite2-Country.mmdb".into()),
            expected_sha256: None,
        },
    )
    .await;
    assert!(bad_url.is_err());

    let local_ini = tmp.path().join("local_winapp2.ini");
    fs::write(&local_ini, ini).unwrap();
    let ds_ev = run_cmd(
        &backend,
        CoreCommand::InstallDatasetPack {
            kind: DatasetPackKind::Winapp2Ini,
            local_path: Some(local_ini),
            url: None,
            expected_sha256: Some(sha),
        },
    )
    .await
    .unwrap();
    let statuses = ds_ev
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::DatasetStatusReady(s) => Some(s),
            _ => None,
        })
        .unwrap();
    assert!(
        statuses
            .iter()
            .any(|s| s.kind == DatasetPackKind::Winapp2Ini && s.installed)
    );
}

#[tokio::test]
async fn wipe_free_space_hygiene_triggers_bundle_and_network_smoke() {
    let tmp = TempDir::new().unwrap();
    let paths = isolated_paths(tmp.path());
    let backend = RealCoreBackend::new_with_paths(paths.clone()).unwrap();

    let wipe_dir = paths.home.join("wipe_space");
    fs::create_dir_all(&wipe_dir).unwrap();
    let wipe_ev = run_cmd(
        &backend,
        CoreCommand::WipeFreeSpace {
            options: WipeFreeSpaceOptions {
                target_dir: wipe_dir,
                dry_run: true,
                ..Default::default()
            },
        },
    )
    .await
    .unwrap();
    let wipe_report = wipe_ev
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::WipeFreeSpaceCompleted(r) => Some(r),
            _ => None,
        })
        .unwrap();
    assert!(wipe_report.dry_run);
    assert!(wipe_report.cleaned_up_temp_file);

    // Trigger rule CRUD + EvaluateTriggersNow (threshold > -1.0 matches CPU >= 0)
    let rule = TriggerRuleRecord {
        id: "always-cpu".into(),
        name: "Always Match CPU".into(),
        enabled: true,
        metric: "cpu_percent".into(),
        comparator: "gte".into(),
        threshold_value: 0.0,
        sustained_secs: 0,
        action_kind: "os_notification".into(),
        action_target: None,
        cooldown_secs: 60,
        last_triggered_ms: None,
        created_at_ms: Utc::now().timestamp_millis(),
        updated_at_ms: Utc::now().timestamp_millis(),
    };
    let rules_ev = run_cmd(&backend, CoreCommand::UpsertTriggerRule { rule })
        .await
        .unwrap();
    assert!(
        rules_ev
            .iter()
            .any(|e| matches!(e, CoreEvent::TriggerRulesReady(v) if v.len() == 1))
    );

    let eval_ev = run_cmd(&backend, CoreCommand::EvaluateTriggersNow)
        .await
        .unwrap();
    let alerts = eval_ev
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::TriggersEvaluated(a) => Some(a),
            _ => None,
        })
        .unwrap();
    assert_eq!(alerts.len(), 1);
    assert_eq!(alerts[0].rule_id, "always-cpu");

    let del_ev = run_cmd(
        &backend,
        CoreCommand::DeleteTriggerRule {
            id: "always-cpu".into(),
        },
    )
    .await
    .unwrap();
    assert!(
        del_ev
            .iter()
            .any(|e| matches!(e, CoreEvent::TriggerRulesReady(v) if v.is_empty()))
    );

    // Filename sanitize scan + dry-run apply
    let dirty_dir = paths.home.join("dirty_names");
    fs::create_dir_all(&dirty_dir).unwrap();
    fs::write(dirty_dir.join("hello   world.txt"), b"hi").unwrap();
    let san_scan = run_cmd(
        &backend,
        CoreCommand::ScanFilenameSanitize {
            root: dirty_dir.clone(),
        },
    )
    .await
    .unwrap();
    let san_report = san_scan
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::FilenameSanitizeReady(r) => Some(r),
            _ => None,
        })
        .unwrap();
    assert_eq!(san_report.candidates.len(), 1);
    let san_apply = run_cmd(
        &backend,
        CoreCommand::ApplyFilenameSanitize {
            report: san_report,
            dry_run: true,
        },
    )
    .await
    .unwrap();
    assert!(
        san_apply
            .into_iter()
            .any(|e| matches!(e, CoreEvent::FilenameSanitizeApplied(r) if r.dry_run))
    );

    // ScanCorruptedVideosAndElf & ScanPupThreats
    let media_elf = run_cmd(
        &backend,
        CoreCommand::ScanCorruptedVideosAndElf {
            root: dirty_dir.clone(),
            min_elf_bytes: 1024,
        },
    )
    .await
    .unwrap();
    assert!(
        media_elf
            .iter()
            .any(|e| matches!(e, CoreEvent::MediaElfHygieneReady(_)))
    );

    let pup = run_cmd(
        &backend,
        CoreCommand::ScanPupThreats {
            custom_roots: vec![dirty_dir],
        },
    )
    .await
    .unwrap();
    assert!(pup.iter().any(|e| matches!(e, CoreEvent::PupScanReady(_))));

    // VerifyMachineBundle
    let bundle_path = tmp.path().join("bundle.json");
    let bundle = MachineBundle {
        schema_version: 1,
        exported_at: Utc::now(),
        os: "linux".into(),
        arch: std::env::consts::ARCH.into(),
        hostname: "test-host".into(),
        managers: Vec::new(),
        packages: Vec::new(),
        sparkle_apps: Vec::new(),
    };
    fs::write(&bundle_path, serde_json::to_string(&bundle).unwrap()).unwrap();
    let bundle_ev = run_cmd(
        &backend,
        CoreCommand::VerifyMachineBundle {
            baseline_path: bundle_path,
        },
    )
    .await
    .unwrap();
    assert!(
        bundle_ev
            .iter()
            .any(|e| matches!(e, CoreEvent::MachineBundleVerified(_)))
    );

    // ExportNetworkPcap & InspectNetworkPcap & SampleNetworkTimeline & SampleNetworkAnomalies
    let pcap_path = paths.home.join("capture.pcap");
    let exp_pcap = run_cmd(
        &backend,
        CoreCommand::ExportNetworkPcap {
            out_path: pcap_path.clone(),
            max_packets: 64,
        },
    )
    .await
    .unwrap();
    assert!(
        exp_pcap
            .iter()
            .any(|e| matches!(e, CoreEvent::NetworkPcapExported { .. }))
    );
    assert!(pcap_path.exists());
    let insp_pcap = run_cmd(
        &backend,
        CoreCommand::InspectNetworkPcap {
            path: pcap_path,
            limit: 16,
        },
    )
    .await
    .unwrap();
    assert!(
        insp_pcap
            .iter()
            .any(|e| matches!(e, CoreEvent::NetworkPcapInspected(_)))
    );
    let tl = run_cmd(
        &backend,
        CoreCommand::SampleNetworkTimeline {
            since_hours: 24,
            bucket_secs: 60,
            process_filter: None,
            country_filter: None,
        },
    )
    .await
    .unwrap();
    assert!(
        tl.iter()
            .any(|e| matches!(e, CoreEvent::NetworkTimelineReady(_)))
    );
    let anom = run_cmd(&backend, CoreCommand::SampleNetworkAnomalies)
        .await
        .unwrap();
    assert!(
        anom.iter()
            .any(|e| matches!(e, CoreEvent::NetworkAnomaliesReady(_)))
    );
}

#[test]
fn daemon_background_job_and_idempotency_classifications() {
    let dummy_path = PathBuf::from("/tmp/x");
    let allowed_14 = vec![
        CoreCommand::InspectFileLocks {
            target_paths: vec![dummy_path.clone()],
        },
        CoreCommand::SampleAggregatedApps {
            include_background_services: false,
        },
        CoreCommand::ListTriggerRules,
        CoreCommand::ListAppSleepStates,
        CoreCommand::SampleNetworkTimeline {
            since_hours: 24,
            bucket_secs: 60,
            process_filter: None,
            country_filter: None,
        },
        CoreCommand::SampleNetworkAnomalies,
        CoreCommand::InspectNetworkPcap {
            path: dummy_path.clone(),
            limit: 10,
        },
        CoreCommand::ExplainEntity {
            kind: ExplainerKind::Process,
            identifier: "systemd".into(),
            detail: None,
            use_ai_fallback: false,
        },
        CoreCommand::ScanFilenameSanitize {
            root: dummy_path.clone(),
        },
        CoreCommand::ScanCorruptedVideosAndElf {
            root: dummy_path.clone(),
            min_elf_bytes: 1024,
        },
        CoreCommand::ScanPupThreats {
            custom_roots: Vec::new(),
        },
        CoreCommand::ListQuarantineEntries {
            status_filter: None,
            limit: 10,
        },
        CoreCommand::VerifyMachineBundle {
            baseline_path: dummy_path.clone(),
        },
        CoreCommand::ListDatasetStatuses,
    ];
    assert_eq!(allowed_14.len(), 14);
    for cmd in &allowed_14 {
        assert!(
            is_background_job_allowed(cmd),
            "expected bg allowed: {cmd:?}"
        );
        assert!(
            is_idempotent_retryable_command(cmd),
            "expected retryable: {cmd:?}"
        );
    }

    assert!(!is_background_job_allowed(
        &CoreCommand::EvaluateTriggersNow
    ));
    assert!(!is_idempotent_retryable_command(
        &CoreCommand::EvaluateTriggersNow
    ));
    assert!(!is_background_job_allowed(&CoreCommand::PickWindowTarget));
    assert!(is_idempotent_retryable_command(
        &CoreCommand::PickWindowTarget
    ));

    let mutating_14 = vec![
        CoreCommand::UpsertTriggerRule {
            rule: TriggerRuleRecord {
                id: "r".into(),
                name: "r".into(),
                enabled: true,
                metric: "cpu_percent".into(),
                comparator: "gt".into(),
                threshold_value: 80.0,
                sustained_secs: 5,
                action_kind: "os_notification".into(),
                action_target: None,
                cooldown_secs: 60,
                last_triggered_ms: None,
                created_at_ms: 0,
                updated_at_ms: 0,
            },
        },
        CoreCommand::DeleteTriggerRule { id: "r".into() },
        CoreCommand::SleepApp {
            app_id: "a".into(),
            display_name: "a".into(),
            pids: vec![123],
            unit_names: Vec::new(),
            dry_run: true,
        },
        CoreCommand::WakeApp {
            app_id: "a".into(),
            dry_run: true,
        },
        CoreCommand::RunProBalancePass { dry_run: true },
        CoreCommand::ExportNetworkPcap {
            out_path: dummy_path.clone(),
            max_packets: 10,
        },
        CoreCommand::ImportWinapp2Ini {
            source_label: "w".into(),
            ini_content: String::new(),
            expected_sha256: None,
            dry_run: true,
            trim_installed: false,
        },
        CoreCommand::RunBatchSilentUninstall {
            items: Vec::new(),
            dry_run: true,
        },
        CoreCommand::ApplyFilenameSanitize {
            report: Box::new(FilenameSanitizeReport {
                root: dummy_path.clone(),
                scanned_files: 0,
                candidates: Vec::new(),
                collision_count: 0,
            }),
            dry_run: true,
        },
        CoreCommand::WipeFreeSpace {
            options: WipeFreeSpaceOptions {
                target_dir: dummy_path.clone(),
                dry_run: true,
                ..Default::default()
            },
        },
        CoreCommand::QuarantineFile {
            path: dummy_path.clone(),
            reason: "r".into(),
            rule_id: "id".into(),
            severity: "low".into(),
        },
        CoreCommand::RestoreQuarantinedFile {
            entry_id: "q".into(),
            dest_override: None,
            conflict_policy: ConflictPolicy::Skip,
            dry_run: true,
        },
        CoreCommand::PurgeQuarantinedFile {
            entry_id: "q".into(),
        },
        CoreCommand::InstallDatasetPack {
            kind: DatasetPackKind::Winapp2Ini,
            local_path: Some(dummy_path),
            url: None,
            expected_sha256: None,
        },
    ];
    assert_eq!(mutating_14.len(), 14);
    for cmd in &mutating_14 {
        assert!(
            !is_background_job_allowed(cmd),
            "expected bg blocked: {cmd:?}"
        );
        assert!(
            !is_idempotent_retryable_command(cmd),
            "expected non-retryable: {cmd:?}"
        );
    }
}

#[tokio::test]
async fn daemon_background_trigger_tick_retains_events_across_polls() {
    let tmp = TempDir::new().unwrap();
    let paths = isolated_paths(tmp.path());
    let backend = Arc::new(RealCoreBackend::new_with_paths(paths.clone()).unwrap());

    run_cmd(
        backend.as_ref(),
        CoreCommand::UpsertTriggerRule {
            rule: TriggerRuleRecord {
                id: "bg-cpu".into(),
                name: "Daemon Warm Trigger".into(),
                enabled: true,
                metric: "cpu_percent".into(),
                comparator: "gte".into(),
                threshold_value: 0.0,
                sustained_secs: 0,
                action_kind: "os_notification".into(),
                action_target: None,
                cooldown_secs: 300,
                last_triggered_ms: None,
                created_at_ms: 0,
                updated_at_ms: 0,
            },
        },
    )
    .await
    .unwrap();

    // Simulate daemon periodic tick firing while client is away.
    let res_ev = run_cmd(backend.as_ref(), CoreCommand::SampleResources)
        .await
        .unwrap();
    let snap = res_ev
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::ResourceTick(s) => Some(s),
            _ => None,
        })
        .expect("expected ResourceTick");
    let fired_in_bg = backend.run_v13_trigger_tick(&snap, None).await.unwrap();
    assert_eq!(fired_in_bg.len(), 1);

    // Next EvaluateTriggersNow must still return the retained background event even during cooldown!
    let polled = run_cmd(backend.as_ref(), CoreCommand::EvaluateTriggersNow)
        .await
        .unwrap();
    let alerts = polled
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::TriggersEvaluated(a) => Some(a),
            _ => None,
        })
        .unwrap();
    assert_eq!(alerts.len(), 1);
    assert_eq!(alerts[0].rule_id, "bg-cpu");

    // Verify 60s network rollup tick persists cleanly without error.
    let _inserted = backend.run_v13_network_rollup_tick().await.unwrap();
}

#[tokio::test]
async fn probalance_app_groups_window_pick_batch_uninstall_and_config_roundtrip() {
    let tmp = TempDir::new().unwrap();
    let paths = isolated_paths(tmp.path());

    // Verify all 11 v0.13.0 config fields deserialize defaults and redact BYOK key in Debug.
    let mut cfg: BroomieConfig = toml::from_str("").unwrap();
    assert!(cfg.tray_popover_enabled);
    assert!(!cfg.tray_floating_widget_enabled);
    assert!(!cfg.network_silent_mode);
    assert!(cfg.network_time_machine_enabled);
    assert!(!cfg.public_ip_trigger_opt_in);
    assert!(!cfg.explainer_ai_opt_in);
    cfg.explainer_byok_api_key = Some("sk-secret-value".into());
    let dbg = format!("{cfg:?}");
    assert!(!dbg.contains("sk-secret-value"));
    assert!(dbg.contains("[REDACTED]"));
    cfg.save(&paths).unwrap();

    let backend = RealCoreBackend::new_with_paths(paths).unwrap();

    // SampleAggregatedApps
    let apps_ev = run_cmd(
        &backend,
        CoreCommand::SampleAggregatedApps {
            include_background_services: true,
        },
    )
    .await
    .unwrap();
    let groups = apps_ev
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::AggregatedAppsReady(g) => Some(g),
            _ => None,
        })
        .unwrap();
    assert!(!groups.is_empty());

    // PickWindowTarget (graceful Some or None even in headless CI)
    let pick_ev = run_cmd(&backend, CoreCommand::PickWindowTarget)
        .await
        .unwrap();
    assert!(
        pick_ev
            .iter()
            .any(|ev| matches!(ev, CoreEvent::WindowTargetPicked(_)))
    );

    // RunProBalancePass { dry_run: true }
    let pb_ev = run_cmd(&backend, CoreCommand::RunProBalancePass { dry_run: true })
        .await
        .unwrap();
    let pb = pb_ev
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::ProBalancePassReady(r) => Some(r),
            _ => None,
        })
        .unwrap();
    assert!(pb.dry_run);

    // RunBatchSilentUninstall { dry_run: true } with empty queue
    let batch_ev = run_cmd(
        &backend,
        CoreCommand::RunBatchSilentUninstall {
            items: Vec::new(),
            dry_run: true,
        },
    )
    .await
    .unwrap();
    let batch = batch_ev
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::BatchUninstallCompleted(r) => Some(r),
            _ => None,
        })
        .unwrap();
    assert!(batch.dry_run);
    assert!(batch.sequential_only);
}
