#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::fs;
use std::path::{Path, PathBuf};

use broomie_analyzer::FilenameSanitizeReport;
use broomie_cleaners::WipeFreeSpaceOptions;
#[cfg(feature = "test-support")]
use broomie_core::MockCoreBackend;
use broomie_core::RealCoreBackend;
use broomie_core::error::BroomieError;
use broomie_core::events::{CoreBackend, CoreCommand, CoreEvent, DatasetPackKind};
use broomie_core::script_emit::{
    ScriptAction, ScriptFormat, emit_script, escape_posix_arg, escape_powershell_arg,
};
#[cfg(unix)]
use broomie_core::sleep_mode::sleep_app;
use broomie_monitor::validate_trigger_hook_target;
#[cfg(unix)]
use broomie_monitor::{ProBalancePolicy, ProBalanceTracker, evaluate_probalance_candidates_at};
use broomie_platform::StandardPaths;
#[cfg(unix)]
use broomie_platform::{
    MockProcessBackend, PlatformError, ProcessInfo, ProcessSignaler, ProcessStatus, SignalKind,
    SysProcessBackend, ensure_not_critical_sleep_target, lower_process_priority_unprivileged,
    validate_unprivileged_renice,
};
use broomie_recovery::ConflictPolicy;
use broomie_storage::{StorageDb, TriggerRuleRecord};
#[cfg(unix)]
use chrono::{Duration as ChronoDuration, Utc};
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
        fs::create_dir_all(d).expect("create dir");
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

fn snapshot_tree_no_shm_wal(root: &Path) -> Vec<(PathBuf, bool, Vec<u8>)> {
    fn walk(dir: &Path, out: &mut Vec<(PathBuf, bool, Vec<u8>)>) {
        let mut entries: Vec<_> = fs::read_dir(dir)
            .expect("read_dir")
            .collect::<Result<Vec<_>, _>>()
            .expect("entries");
        entries.sort_by_key(|e| e.path());
        for entry in entries {
            let path = entry.path();
            if path
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.ends_with("-shm") || n.ends_with("-wal"))
            {
                continue;
            }
            let meta = fs::symlink_metadata(&path).expect("meta");
            if meta.is_dir() {
                out.push((path.clone(), true, Vec::new()));
                walk(&path, out);
            } else {
                out.push((path.clone(), false, fs::read(&path).expect("read")));
            }
        }
    }
    let mut out = Vec::new();
    walk(root, &mut out);
    out
}

async fn run_cmd(
    backend: &dyn CoreBackend,
    cmd: CoreCommand,
) -> Result<Vec<CoreEvent>, BroomieError> {
    let (tx, mut rx) = mpsc::channel(32);
    backend.execute(cmd, tx, CancellationToken::new()).await?;
    let mut out = Vec::new();
    while let Ok(ev) = rx.try_recv() {
        out.push(ev);
    }
    Ok(out)
}

#[cfg(unix)]
fn mk_proc(pid: u32, ppid: Option<u32>, name: &str, cpu_percent: f32) -> ProcessInfo {
    ProcessInfo {
        pid,
        ppid,
        pgid: Some(pid),
        name: name.to_string(),
        cmd: vec![name.to_string()],
        exe: None,
        cwd: None,
        status: ProcessStatus::Running,
        cpu_percent,
        memory_bytes: 16 * 1024 * 1024,
        written_bytes: 0,
        start_time_secs: 1_000,
        run_time_secs: 60,
        listening_ports: Vec::new(),
    }
}

#[tokio::test]
async fn read_only_rejects_all_14_mutating_v13_commands_with_zero_side_effects() {
    let tmp = TempDir::new().unwrap();
    let paths = isolated_paths(tmp.path());
    {
        let _db = StorageDb::open(&paths.broomie_telemetry_db()).unwrap();
    }

    let target_file = paths.home.join("keep.txt");
    fs::write(&target_file, b"immutable-payload").unwrap();
    let wipe_dir = paths.home.join("wipe_dir");
    fs::create_dir_all(&wipe_dir).unwrap();

    let tree_before = snapshot_tree_no_shm_wal(tmp.path());

    let real_ro = RealCoreBackend::new_read_only_with_paths(paths.clone()).unwrap();
    #[cfg(feature = "test-support")]
    let mock_ro = MockCoreBackend::new().with_read_only(true);
    let self_pid = std::process::id();

    let cmds = vec![
        CoreCommand::UpsertTriggerRule {
            rule: TriggerRuleRecord {
                id: "ro-rule".into(),
                name: "RO".into(),
                enabled: true,
                metric: "cpu_percent".into(),
                comparator: "gt".into(),
                threshold_value: 80.0,
                sustained_secs: 10,
                action_kind: "os_notification".into(),
                action_target: None,
                cooldown_secs: 60,
                last_triggered_ms: None,
                created_at_ms: 0,
                updated_at_ms: 0,
            },
        },
        CoreCommand::DeleteTriggerRule {
            id: "ro-rule".into(),
        },
        CoreCommand::SleepApp {
            app_id: "self-sleep".into(),
            display_name: "Self".into(),
            pids: vec![self_pid],
            unit_names: Vec::new(),
            dry_run: false,
        },
        CoreCommand::WakeApp {
            app_id: "self-sleep".into(),
            dry_run: false,
        },
        CoreCommand::RunProBalancePass { dry_run: false },
        CoreCommand::ExportNetworkPcap {
            out_path: paths.home.join("leak.pcap"),
            max_packets: 100,
        },
        CoreCommand::ImportWinapp2Ini {
            source_label: "Winapp2.ini".into(),
            ini_content: "[App *]\nFileKey1=%LocalAppData%\\App\\Cache|*.tmp\n".into(),
            expected_sha256: None,
            dry_run: false,
            trim_installed: false,
        },
        CoreCommand::RunBatchSilentUninstall {
            items: Vec::new(),
            dry_run: false,
        },
        CoreCommand::ApplyFilenameSanitize {
            report: Box::new(FilenameSanitizeReport {
                root: paths.home.clone(),
                scanned_files: 0,
                candidates: Vec::new(),
                collision_count: 0,
            }),
            dry_run: false,
        },
        CoreCommand::WipeFreeSpace {
            options: WipeFreeSpaceOptions {
                target_dir: wipe_dir,
                max_bytes: Some(1024 * 1024),
                reserve_free_bytes: 0,
                zero_fill: true,
                dry_run: false,
            },
        },
        CoreCommand::QuarantineFile {
            path: target_file.clone(),
            reason: "ro".into(),
            rule_id: "r".into(),
            severity: "high".into(),
        },
        CoreCommand::RestoreQuarantinedFile {
            entry_id: "q1".into(),
            dest_override: Some(paths.home.join("restored.txt")),
            conflict_policy: ConflictPolicy::Rename,
            dry_run: false,
        },
        CoreCommand::PurgeQuarantinedFile {
            entry_id: "q1".into(),
        },
        CoreCommand::InstallDatasetPack {
            kind: DatasetPackKind::GeoIpCountryMmdb,
            local_path: None,
            url: Some("https://127.0.0.1:1/should_never_connect.mmdb".into()),
            expected_sha256: Some("0".repeat(64)),
        },
    ];
    assert_eq!(cmds.len(), 14);

    for cmd in cmds {
        let err_real = run_cmd(&real_ro, cmd.clone())
            .await
            .expect_err("RealCoreBackend read_only must reject mutating command");
        assert!(
            matches!(err_real, BroomieError::ReadOnly(_)),
            "expected ReadOnly, got {err_real:?}"
        );

        #[cfg(feature = "test-support")]
        {
            let err_mock = run_cmd(&mock_ro, cmd)
                .await
                .expect_err("MockCoreBackend read_only must reject mutating command");
            assert!(
                matches!(err_mock, BroomieError::ReadOnly(_)),
                "expected ReadOnly, got {err_mock:?}"
            );
        }
    }

    drop(real_ro);
    let tree_after = snapshot_tree_no_shm_wal(tmp.path());
    assert_eq!(
        tree_before, tree_after,
        "read_only commands modified disk or DB state"
    );
}

#[cfg(unix)]
#[test]
fn app_sleep_and_probalance_refuse_protected_pids_critical_targets_and_priority_boosts() {
    let sys = SysProcessBackend::new();
    let self_pid = std::process::id();
    let parent_pid = nix::unistd::getppid().as_raw().cast_unsigned();

    // 1. SigStop refuses PID 0, 1, self, and parent ancestor.
    for protected_pid in [0, 1, self_pid, parent_pid] {
        let err = sys
            .send_signal(protected_pid, SignalKind::SigStop)
            .expect_err("SigStop must refuse protected PID");
        assert!(
            matches!(err, PlatformError::ProtectedProcess { .. }),
            "expected ProtectedProcess for PID {protected_pid}, got {err:?}"
        );
    }

    // 2. sleep_app refuses critical compositor/audio/session processes and protected PIDs.
    let tmp = TempDir::new().unwrap();
    let db = StorageDb::open(&tmp.path().join("sleep.db")).unwrap();
    let critical_procs = vec![
        mk_proc(1, None, "systemd", 10.0),
        mk_proc(400_100, Some(1), "dbus-daemon", 10.0),
        mk_proc(400_200, Some(1), "Hyprland", 80.0),
        mk_proc(400_201, Some(1), "sway", 80.0),
        mk_proc(400_202, Some(1), "kwin_wayland", 80.0),
        mk_proc(400_203, Some(1), "gnome-shell", 80.0),
        mk_proc(400_204, Some(1), "pipewire", 80.0),
        mk_proc(400_205, Some(1), "wireplumber", 80.0),
        mk_proc(400_206, Some(1), "pulseaudio", 80.0),
        mk_proc(400_207, Some(1), "coreaudiod", 80.0),
        mk_proc(400_208, Some(1), "WindowServer", 80.0),
        mk_proc(400_209, Some(1), "dwm.exe", 80.0),
        mk_proc(400_210, Some(1), "csrss.exe", 80.0),
        mk_proc(400_300, Some(1), "fg-app", 95.0),
        mk_proc(400_400, Some(1), "bg-hog", 90.0),
    ];
    let mock = MockProcessBackend::new(critical_procs.clone(), 400_999);

    for p in &critical_procs {
        if p.pid == 1 || p.pid <= 400_210 {
            assert!(
                ensure_not_critical_sleep_target(p).is_err(),
                "expected critical sleep refusal for {}",
                p.name
            );
            assert!(
                sleep_app(
                    &db,
                    &mock,
                    &mock,
                    &format!("sleep-{}", p.pid),
                    &p.name,
                    &[p.pid],
                    &[],
                    false
                )
                .is_err(),
                "sleep_app must refuse {}",
                p.name
            );
        }
    }

    // 3. lower_process_priority_unprivileged refuses <=1, self, out-of-range nice, and nice < current_nice.
    assert!(matches!(
        lower_process_priority_unprivileged(0, 10),
        Err(PlatformError::ProtectedProcess { .. })
    ));
    assert!(matches!(
        lower_process_priority_unprivileged(1, 10),
        Err(PlatformError::ProtectedProcess { .. })
    ));
    assert!(matches!(
        lower_process_priority_unprivileged(self_pid, 10),
        Err(PlatformError::ProtectedProcess { .. })
    ));
    assert!(lower_process_priority_unprivileged(self_pid, -5).is_err());
    assert!(lower_process_priority_unprivileged(self_pid, 20).is_err());

    // Spawn a real child, lower to nice=10, then verify boost to nice=5 (< 10) is rejected!
    struct ChildGuard(Option<std::process::Child>);
    impl Drop for ChildGuard {
        fn drop(&mut self) {
            if let Some(mut c) = self.0.take() {
                drop(c.kill());
                drop(c.wait());
            }
        }
    }
    let child = std::process::Command::new("sleep")
        .arg("30")
        .spawn()
        .expect("spawn child");
    let child_pid = child.id();
    let _guard = ChildGuard(Some(child));

    let lowered = lower_process_priority_unprivileged(child_pid, 10)
        .expect("lowering child priority to nice 10 should succeed");
    assert_eq!(lowered, 10);

    let boost_err = lower_process_priority_unprivileged(child_pid, 5)
        .expect_err("priority boost (nice 5 < current 10) must be denied");
    assert!(
        boost_err.to_string().contains("boost") || boost_err.to_string().contains("denied"),
        "unexpected boost error: {boost_err}"
    );

    // Realtime scheduling refusal in validate_unprivileged_renice
    let rt_err =
        validate_unprivileged_renice(&mk_proc(400_500, Some(1), "worker", 90.0), &[], 0, 10, true)
            .expect_err("realtime process must be refused");
    assert!(matches!(rt_err, PlatformError::ProtectedProcess { .. }));

    // ProBalance clamps hostile negative target_nice and exempts critical/foreground PIDs.
    let policy = ProBalancePolicy {
        enabled: true,
        cpu_hog_percent_threshold: 50.0,
        sustained_secs: 5,
        target_nice: -20,
        require_foreground_pressure: true,
        exempt_process_names: Vec::new(),
        ..ProBalancePolicy::default()
    };
    assert_eq!(policy.clamped_target_nice(), 5);

    let mut tracker = ProBalanceTracker::new();
    let t0 = Utc::now();
    let _ = evaluate_probalance_candidates_at(
        &critical_procs,
        Some(400_300),
        &[0, 1],
        &policy,
        &mut tracker,
        t0,
    );
    let cands = evaluate_probalance_candidates_at(
        &critical_procs,
        Some(400_300),
        &[0, 1],
        &policy,
        &mut tracker,
        t0 + ChronoDuration::seconds(10),
    );
    assert_eq!(cands.len(), 1);
    assert_eq!(cands[0].pid, 400_400);
    assert_eq!(cands[0].target_nice, 5);
}

#[tokio::test]
async fn trigger_hook_rejects_shell_metachars_non_canonical_and_relative_paths() {
    let bad_hooks = [
        "",
        "   ",
        "sh -c 'id'",
        "/bin/sh -c id",
        "/bin/sh",
        "/bin/bash",
        "/usr/bin/env id",
        "relative/path/bin",
        "./local_script",
        "/usr/bin/../bin/true",
        "/bin/true; rm -rf /",
        "/bin/true && id",
        "/bin/true || id",
        "/bin/true | sh",
        "/bin/true $(whoami)",
        "/bin/true `whoami`",
        "/bin/true > /tmp/pwn",
        "/bin/true\nrm -rf /",
        "/bin/true\0arg",
        "/bin/true 'quoted'",
        "/bin/true \"quoted\"",
        "/bin/true -c payload",
        "/bin/true /c payload",
        "/tmp/definitely_nonexistent_broomie_hook_exe",
    ];

    for raw in bad_hooks {
        assert!(
            validate_trigger_hook_target(raw).is_err(),
            "TriggerActionKind::Hook must reject '{raw}'"
        );
    }

    // Also verify CoreCommand::UpsertTriggerRule rejects an unsafe hook before touching DB.
    let tmp = TempDir::new().unwrap();
    let paths = isolated_paths(tmp.path());
    let backend = RealCoreBackend::new_with_paths(paths).unwrap();
    let res = run_cmd(
        &backend,
        CoreCommand::UpsertTriggerRule {
            rule: TriggerRuleRecord {
                id: "evil-hook".into(),
                name: "Evil Hook".into(),
                enabled: true,
                metric: "cpu_percent".into(),
                comparator: "gt".into(),
                threshold_value: 80.0,
                sustained_secs: 10,
                action_kind: "hook".into(),
                action_target: Some("sh -c 'rm -rf /'".into()),
                cooldown_secs: 60,
                last_triggered_ms: None,
                created_at_ms: 0,
                updated_at_ms: 0,
            },
        },
    )
    .await;
    assert!(res.is_err(), "UpsertTriggerRule must reject unsafe hook");
}

#[test]
fn script_emit_safely_quotes_metachars_newlines_utf8_and_rejects_nul_bytes() {
    let tricky_ascii = "/tmp/it's $(id) `uname` ; rm -rf /\nnextline";
    let tricky_utf8 = "/tmp/café_'$(whoami)`id`\nline2";

    // NUL bytes rejected in both POSIX and PowerShell emitters and all ScriptAction variants
    assert!(escape_posix_arg("/tmp/a\0b").is_err());
    assert!(escape_powershell_arg("/tmp/a\0b").is_err());
    assert!(
        emit_script(
            ScriptFormat::Sh,
            "nul",
            &[ScriptAction::RemoveFile {
                path: PathBuf::from("/tmp/bad\0file"),
                reason: None,
            }],
        )
        .is_err()
    );
    assert!(
        emit_script(
            ScriptFormat::Ps1,
            "nul",
            &[ScriptAction::TrashMove {
                path: PathBuf::from("/tmp/bad\0file"),
                reason: None,
            }],
        )
        .is_err()
    );

    let sh_doc = emit_script(
        ScriptFormat::Sh,
        "title\ninjected",
        &[
            ScriptAction::RemoveFile {
                path: PathBuf::from(tricky_ascii),
                reason: Some("reason\n#injected".into()),
            },
            ScriptAction::RemoveDir {
                path: PathBuf::from(tricky_utf8),
                reason: None,
            },
        ],
    )
    .expect("emit sh");
    assert!(sh_doc.contains("DRY_RUN=\"${DRY_RUN:-1}\""));
    assert!(!sh_doc.contains("\ninjected\n"));
    assert!(!sh_doc.contains("\n#injected\n"));

    let ps1_doc = emit_script(
        ScriptFormat::Ps1,
        "title\ninjected",
        &[ScriptAction::RemoveFile {
            path: PathBuf::from(tricky_ascii),
            reason: None,
        }],
    )
    .expect("emit ps1");
    assert!(ps1_doc.contains("$DryRun = -not $Execute"));
    assert!(ps1_doc.contains("`$(") && ps1_doc.contains("``") && ps1_doc.contains("`n"));

    // Reference-differential check with real `bash`: evaluate `printf '%s' <escaped>` and assert
    // exact byte-for-byte roundtrip with ZERO command substitution execution!
    #[cfg(unix)]
    if std::path::Path::new("/bin/bash").exists() || std::path::Path::new("/usr/bin/bash").exists()
    {
        for raw in [tricky_ascii, tricky_utf8] {
            let escaped = escape_posix_arg(raw).expect("escape_posix_arg");
            let cmd_str = format!("printf '%s' {escaped}");
            let out = std::process::Command::new("bash")
                .args(["-c", &cmd_str])
                .output()
                .expect("run bash");
            assert!(out.status.success(), "bash failed on {cmd_str}");
            assert_eq!(
                String::from_utf8_lossy(&out.stdout),
                raw,
                "escaped POSIX arg roundtrip corrupted bytes or executed substitution! escaped={escaped}"
            );
        }
    }
}
