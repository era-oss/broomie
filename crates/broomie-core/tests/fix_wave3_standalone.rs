#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, SystemTime};

use broomie_cleaners::dev::vm_compact::{VmDiskImage, VmDiskKind};
use broomie_cleaners::{CleanItem, CleanMethod, CleanerCategory, RiskLevel};
#[cfg(unix)]
use broomie_core::config::DeletionMode;
use broomie_core::config::{BroomieConfig, default_dev_cache_sweep_profile};
use broomie_core::error::{BroomieError, SafetyError};
use broomie_core::explainer::{ExplainerKind, explain_entity};
use broomie_core::hygiene::{HygieneCliRunner, build_dev_cache_sweep_plan};
use broomie_core::optimizer::{
    OptimizationRegistry, OptimizeContext, WslVhdxCompactRunner,
    execute_wsl_vhdx_compaction_with_runner, parse_luks_missing_discard,
    parse_vss_shadowstorage_output,
};
use broomie_core::remote_upgrade::{
    RemoteSshOutput, RemoteUpgradeHostSpec, RemoteUpgradeRunner, plan_remote_upgrade_with_runner,
    validate_remote_hook,
};
use broomie_core::safety::SafetyGuard;
#[cfg(unix)]
use broomie_core::script_emit::clean_items_to_script_actions;
use broomie_core::script_emit::{ScriptAction, ScriptFormat, emit_script, escape_powershell_arg};
use broomie_core::sleep_mode::{sleep_app, wake_app};
use broomie_platform::{
    MockProcessBackend, OsKind, PlatformError, PlatformProfile, PrivilegeLevel, ProcessInfo,
    ProcessSignaler, ProcessStatus, RecordedSignal, SignalKind, StandardPaths,
};
use broomie_storage::StorageDb;
use rusqlite::Connection;
use tempfile::TempDir;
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
        fs::create_dir_all(d).expect("mkdir");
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

fn test_profile(os: OsKind, privilege: PrivilegeLevel) -> PlatformProfile {
    PlatformProfile {
        os,
        arch: "x86_64".to_string(),
        hostname: "wave3-test".to_string(),
        is_wsl: false,
        is_container: false,
        desktop_env: None,
        privilege,
        package_managers: Vec::new(),
        toolchains: Vec::new(),
        elevation_tools: Vec::new(),
    }
}

fn mk_proc(pid: u32, name: &str, start_time_secs: u64) -> ProcessInfo {
    ProcessInfo {
        pid,
        ppid: Some(1),
        pgid: Some(pid),
        name: name.to_string(),
        cmd: vec![name.to_string()],
        exe: None,
        cwd: None,
        status: ProcessStatus::Running,
        cpu_percent: 5.0,
        memory_bytes: 32 * 1024 * 1024,
        written_bytes: 0,
        start_time_secs,
        run_time_secs: 30,
        listening_ports: Vec::new(),
    }
}

// ---------------------------------------------------------------------------
// CORE-03: script_emit.rs
// ---------------------------------------------------------------------------

#[test]
fn core03_powershell_smart_quotes_escaped_and_recycle_used() {
    // All Unicode single-quote delimiters PowerShell recognizes (U+2018..=U+201B) must be doubled.
    for q in ['\u{2018}', '\u{2019}', '\u{201A}', '\u{201B}'] {
        let payload = format!("C:\\Temp\\evil{q};Invoke-Expression pwn");
        let escaped = escape_powershell_arg(&payload).expect("escape smart single quote");
        assert!(escaped.starts_with('\'') && escaped.ends_with('\''));
        let doubled = format!("{q}{q}");
        assert!(
            escaped.contains(&doubled),
            "expected doubled {q:?} in {escaped}"
        );
    }

    // With control chars, smart double quotes (U+201C..=U+201E) must be backtick-escaped too.
    for dq in ['\u{201C}', '\u{201D}', '\u{201E}'] {
        let payload = format!("C:\\Temp\\evil{dq}\n;Write-Host pwned");
        let escaped = escape_powershell_arg(&payload).expect("escape smart double quote");
        assert!(escaped.starts_with('"') && escaped.ends_with('"'));
        let backticked = format!("`{dq}");
        assert!(
            escaped.contains(&backticked),
            "expected backtick-escaped {dq:?} in {escaped}"
        );
    }

    // PS1 TrashMove must use SendToRecycleBin via Microsoft.VisualBasic, never Remove-Item.
    let ps1 = emit_script(
        ScriptFormat::Ps1,
        "Recycle check",
        &[ScriptAction::TrashMove {
            path: PathBuf::from("C:\\Users\\alice\\old\u{2019}.log"),
            reason: Some("stale log".to_string()),
        }],
    )
    .expect("emit ps1");
    assert!(ps1.contains("Microsoft.VisualBasic.FileIO.FileSystem"));
    assert!(ps1.contains("SendToRecycleBin"));
    assert!(ps1.contains("Invoke-BroomieRecycle"));
    assert!(!ps1.contains("Remove-Item -LiteralPath"));
    assert!(ps1.contains("\u{2019}\u{2019}"));
}

#[cfg(unix)]
#[test]
fn core03_sh_trash_fallback_and_symlink_dir_not_recursed() {
    use std::os::unix::fs::symlink;

    let tmp = TempDir::new().expect("tempdir");
    let real_dir = tmp.path().join("real_dir");
    let target_dir = tmp.path().join("victim_dir");
    let link_dir = tmp.path().join("link_dir");
    fs::create_dir_all(&real_dir).expect("mkdir real_dir");
    fs::create_dir_all(&target_dir).expect("mkdir victim_dir");
    fs::write(target_dir.join("keep.txt"), b"must survive").expect("write keep");
    symlink(&target_dir, &link_dir).expect("symlink dir");

    let mk_item = |id: &str, p: &Path| CleanItem {
        id: id.to_string(),
        cleaner_id: "test".to_string(),
        label: id.to_string(),
        path: p.to_path_buf(),
        allowed_root: Some(tmp.path().to_path_buf()),
        size_bytes: 12,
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

    let actions = clean_items_to_script_actions(
        &[mk_item("real", &real_dir), mk_item("link", &link_dir)],
        DeletionMode::Permanent,
    );
    assert!(matches!(actions[0], ScriptAction::RemoveDir { .. }));
    assert!(
        matches!(actions[1], ScriptAction::RemoveFile { .. }),
        "symlinked dir must emit RemoveFile, not RemoveDir: {:?}",
        actions[1]
    );
    let shred_actions = clean_items_to_script_actions(
        &[mk_item("real", &real_dir), mk_item("link", &link_dir)],
        DeletionMode::Shred,
    );
    assert!(matches!(shred_actions[0], ScriptAction::RemoveDir { .. }));
    assert!(
        matches!(shred_actions[1], ScriptAction::RemoveFile { .. }),
        "symlinked dir in Shred mode must emit RemoveFile, not RemoveDir: {:?}",
        shred_actions[1]
    );

    // Execute generated POSIX TrashMove script with gio absent from PATH (FreeDesktop fallback).
    let fake_home = tmp.path().join("fake_home");
    let xdg_data = tmp.path().join("xdg_data");
    let src_file = tmp.path().join("hello world'1.txt");
    fs::create_dir_all(&fake_home).expect("mkdir home");
    fs::write(&src_file, b"trash-payload").expect("write src");

    let sh_script = emit_script(
        ScriptFormat::Sh,
        "Trash fallback test",
        &[ScriptAction::TrashMove {
            path: src_file.clone(),
            reason: None,
        }],
    )
    .expect("emit sh");
    assert!(sh_script.contains("broomie_trash"));
    assert!(sh_script.contains(".Trash"));
    assert!(sh_script.contains(".trashinfo"));

    let script_path = tmp.path().join("run_trash.sh");
    fs::write(&script_path, &sh_script).expect("write script");

    // Pre-create same filename in Trash/files to verify non-clobbering collision suffixing.
    fs::create_dir_all(xdg_data.join("Trash/files")).expect("mkdir trash files");
    fs::write(
        xdg_data.join("Trash/files/hello world'1.txt"),
        b"existing-entry",
    )
    .expect("write collision");

    // Run on Linux/FreeDesktop fallback when `gio` is not on PATH (`/bin:/usr/bin` may have
    // `gio`, so test with an isolated bin dir containing symlinks to coreutils/bash).
    let bin_dir = tmp.path().join("bin_no_gio");
    fs::create_dir_all(&bin_dir).expect("mkdir bin");
    for tool in ["basename", "mkdir", "mv", "rm", "date", "uname"] {
        if let Some(found) = broomie_platform::find_executable_in_enriched_path(tool) {
            symlink(found, bin_dir.join(tool)).expect("symlink tool");
        }
    }

    if let Some(bash_exe) = broomie_platform::find_executable_in_enriched_path("bash") {
        let out = std::process::Command::new(bash_exe)
            .arg(&script_path)
            .env("DRY_RUN", "0")
            .env("HOME", &fake_home)
            .env("XDG_DATA_HOME", &xdg_data)
            .env("PATH", &bin_dir)
            .output()
            .expect("run trash script");
        assert!(
            out.status.success(),
            "trash script failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(!src_file.exists(), "source must be moved to trash");
        assert_eq!(
            fs::read(xdg_data.join("Trash/files/hello world'1.txt")).expect("read existing"),
            b"existing-entry",
            "existing trash entry must not be overwritten"
        );
        if cfg!(target_os = "macos") {
            assert!(fake_home.join(".Trash/hello world'1.txt").exists());
        } else {
            let moved = xdg_data.join("Trash/files/hello world'1.txt.1");
            let info = xdg_data.join("Trash/info/hello world'1.txt.1.trashinfo");
            assert_eq!(fs::read(&moved).expect("read moved"), b"trash-payload");
            let info_text = fs::read_to_string(&info).expect("read trashinfo");
            assert!(info_text.starts_with("[Trash Info]\nPath="));
            assert!(info_text.contains("hello%20world%271.txt"));
        }
    }

    // Emitted PS1 Permanent script for real_dir + symlinked link_dir uses reparse-safe helpers.
    let perm_ps1 =
        emit_script(ScriptFormat::Ps1, "Reparse-safe Permanent", &actions).expect("emit perm ps1");
    assert!(perm_ps1.contains("function Invoke-BroomieRemoveDir"));
    assert!(perm_ps1.contains("function Invoke-BroomieRemoveFile"));
    assert!(perm_ps1.contains("[System.IO.FileAttributes]::ReparsePoint"));
    assert!(perm_ps1.contains("[System.IO.Directory]::Delete("));
    assert!(perm_ps1.contains("Invoke-BroomieRemoveDir -LiteralPath"));
    assert!(perm_ps1.contains("Invoke-BroomieRemoveFile -LiteralPath"));
    assert!(!perm_ps1.contains("Remove-Item -LiteralPath '"));
}

// ---------------------------------------------------------------------------
// CORE-04: remote_upgrade.rs
// ---------------------------------------------------------------------------

#[derive(Default)]
struct CaptureRunner {
    calls: Mutex<Vec<Vec<String>>>,
}

impl RemoteUpgradeRunner for CaptureRunner {
    fn run_ssh(&self, ssh_args: &[String]) -> Result<RemoteSshOutput, BroomieError> {
        self.calls.lock().unwrap().push(ssh_args.to_vec());
        Ok(RemoteSshOutput {
            exit_code: 0,
            stdout: "MGR=apt-get\nPENDING=4\n".to_string(),
            stderr: String::new(),
        })
    }
}

#[test]
fn core04_ssh_remote_argv_single_quoted_probe_emits_pending_and_hook_blocks_eq_brackets() {
    let spec = RemoteUpgradeHostSpec::parse("ops@host.lan").expect("parse host");
    let args = spec.build_ssh_args(&["printf", "%s|%s", "hi'1", "$HOME"]);
    let dest_idx = args.iter().position(|a| a == "ops@host.lan").unwrap();
    let remote = &args[dest_idx + 1..];
    assert_eq!(remote[0], "'printf'");
    assert_eq!(remote[1], "'%s|%s'");
    assert_eq!(remote[2], "'hi'\\''1'");
    assert_eq!(remote[3], "'$HOME'");

    // Simulate OpenSSH joining remote tokens with spaces before handing to the remote login shell.
    #[cfg(unix)]
    {
        let joined = remote.join(" ");
        let out = std::process::Command::new("sh")
            .args(["-c", &joined])
            .output()
            .expect("run sh");
        assert!(out.status.success());
        assert_eq!(String::from_utf8_lossy(&out.stdout), "hi'1|$HOME");

        // Also verify `sh -c '<script with ; and quotes>'` roundtrips intact through login shell.
        let sh_args =
            spec.build_ssh_args(&["sh", "-c", "for m in a b; do printf '%s;' \"$m\"; done"]);
        let sh_dest = sh_args.iter().position(|a| a == "ops@host.lan").unwrap();
        let sh_joined = sh_args[sh_dest + 1..].join(" ");
        let sh_out = std::process::Command::new("sh")
            .args(["-c", &sh_joined])
            .output()
            .expect("run sh -c probe");
        assert!(sh_out.status.success());
        assert_eq!(String::from_utf8_lossy(&sh_out.stdout), "a;b;");
    }

    // Probe must emit PENDING= as well as MGR= and quote every token.
    let runner = CaptureRunner::default();
    let plan = plan_remote_upgrade_with_runner(&["ops@host.lan".to_string()], None, None, &runner)
        .expect("plan");
    assert_eq!(plan.hosts[0].pending_updates, 4);
    let recorded = runner.calls.lock().unwrap();
    let probe_cmd = recorded[0].last().expect("probe script");
    assert!(probe_cmd.starts_with('\'') && probe_cmd.ends_with('\''));
    assert!(probe_cmd.contains("MGR="));
    assert!(probe_cmd.contains("PENDING="));

    // Hook validator must reject `=`, `[`, `]`.
    for bad in [
        "PATH=/tmp/evil systemctl status",
        "LD_PRELOAD=/tmp/x.so id",
        "FOO=bar",
        "ls [a-z]*",
        "echo ]",
    ] {
        assert!(
            validate_remote_hook(bad).is_err(),
            "must reject env-override or bracket glob hook: {bad:?}"
        );
    }
    assert!(validate_remote_hook("systemctl is-active docker").is_ok());
}

// ---------------------------------------------------------------------------
// CORE-10: sleep_mode.rs
// ---------------------------------------------------------------------------

struct PartialFailSignaler {
    fail_pid: u32,
    sent: Mutex<Vec<(u32, SignalKind)>>,
}

impl ProcessSignaler for PartialFailSignaler {
    fn send_signal(&self, pid: u32, signal: SignalKind) -> Result<(), PlatformError> {
        self.sent.lock().unwrap().push((pid, signal));
        if pid == self.fail_pid && signal == SignalKind::SigCont {
            return Err(PlatformError::SignalFailed {
                pid,
                reason: "simulated EPERM".to_string(),
            });
        }
        Ok(())
    }

    fn send_signal_pgid(&self, _pgid: u32, _signal: SignalKind) -> Result<(), PlatformError> {
        Ok(())
    }

    fn terminate_tree(&self, _root_pid: u32, _force: bool) -> Result<Vec<u32>, PlatformError> {
        Ok(Vec::new())
    }
}

#[test]
fn core10_sleep_mode_unit_reject_missing_pid_pid_reuse_db_rollback_and_partial_wake() {
    let tmp = TempDir::new().expect("tempdir");
    let db_path = tmp.path().join("sleep.db");
    let db = StorageDb::open(&db_path).expect("open db");

    let p1 = mk_proc(5001, "worker-a", 1_000);
    let p2 = mk_proc(5002, "worker-b", 1_000);
    let backend = MockProcessBackend::new(vec![p1.clone(), p2.clone()], 9999);

    // 1. Critical OS service units are rejected explicitly before sending any signals.
    assert!(
        sleep_app(
            &db,
            &backend,
            &backend,
            "svc-app",
            "Service App",
            &[5001],
            &["systemd-journald.service".to_string()],
            false,
        )
        .is_err()
    );
    assert!(db.get_app_sleep_state("svc-app").unwrap().is_none());

    // 2. Missing PID fails closed without sending SigStop.
    assert!(
        sleep_app(
            &db,
            &backend,
            &backend,
            "missing-app",
            "Missing",
            &[5001, 5999],
            &[],
            false,
        )
        .is_err()
    );
    assert!(backend.recorded_signals().is_empty());

    // 3. DB failure rolls back already-stopped processes with SigCont.
    let ro_db_path = tmp.path().join("ro.db");
    drop(StorageDb::open(&ro_db_path).expect("init ro db"));
    let ro_db = StorageDb::open_read_only(&ro_db_path)
        .expect("open ro")
        .expect("exists");
    let rollback_mock = MockProcessBackend::new(vec![p1.clone(), p2.clone()], 9999);
    assert!(
        sleep_app(
            &ro_db,
            &rollback_mock,
            &rollback_mock,
            "rollback-app",
            "Rollback",
            &[5001, 5002],
            &[],
            false,
        )
        .is_err()
    );
    let rb_sigs = rollback_mock.recorded_signals();
    assert!(
        rb_sigs.iter().any(|s| matches!(
            s,
            RecordedSignal::Pid {
                pid: 5001,
                signal: SignalKind::SigCont
            }
        )),
        "DB failure must rollback PID 5001 with SigCont: {rb_sigs:?}"
    );
    assert!(
        rb_sigs.iter().any(|s| matches!(
            s,
            RecordedSignal::Pid {
                pid: 5002,
                signal: SignalKind::SigCont
            }
        )),
        "DB failure must rollback PID 5002 with SigCont: {rb_sigs:?}"
    );

    // 4. Recycled PID (changed start_time_secs) is skipped on wake_app.
    let slept = sleep_app(
        &db,
        &backend,
        &backend,
        "reuse-app",
        "Reuse",
        &[5001],
        &[],
        false,
    )
    .expect("sleep reuse-app");
    assert!(slept.suspended_pids_json.contains("start_time_secs"));
    backend.set_processes(vec![mk_proc(5001, "unrelated-reused", 9_999), p2.clone()]);
    let woken = wake_app(&db, &backend, &backend, "reuse-app", false).expect("wake reuse-app");
    assert_eq!(woken.state, "woken");
    assert!(
        !backend.recorded_signals().iter().any(|s| matches!(
            s,
            RecordedSignal::Pid {
                pid: 5001,
                signal: SignalKind::SigCont
            }
        )),
        "recycled PID 5001 must NOT receive SigCont"
    );

    // 5. Partial wake failure continues waking remaining PIDs and preserves failed PID in DB.
    backend.set_processes(vec![p1.clone(), p2.clone()]);
    sleep_app(
        &db,
        &backend,
        &backend,
        "partial-app",
        "Partial",
        &[5001, 5002],
        &[],
        false,
    )
    .expect("sleep partial-app");
    let partial_sig = PartialFailSignaler {
        fail_pid: 5001,
        sent: Mutex::new(Vec::new()),
    };
    let err =
        wake_app(&db, &backend, &partial_sig, "partial-app", false).expect_err("first PID failed");
    assert!(err.to_string().contains("5001"));
    let sent = partial_sig.sent.lock().unwrap();
    assert!(
        sent.iter()
            .any(|(pid, sig)| *pid == 5002 && *sig == SignalKind::SigCont),
        "second PID 5002 must still be woken when 5001 fails: {sent:?}"
    );
    let remaining = db
        .get_app_sleep_state("partial-app")
        .unwrap()
        .expect("record remains");
    assert_eq!(remaining.state, "sleeping");
    assert!(remaining.suspended_pids_json.contains("5001"));
    assert!(!remaining.suspended_pids_json.contains("5002"));
}

// ---------------------------------------------------------------------------
// CORE-07 & CORE-30: optimizer/windows.rs
// ---------------------------------------------------------------------------

struct RecordingVhdxRunner {
    calls: Mutex<Vec<(String, Vec<String>)>>,
}

impl WslVhdxCompactRunner for RecordingVhdxRunner {
    fn run_step(
        &self,
        program: &str,
        args: &[&str],
        _env: &[(&str, &str)],
        _timeout: Duration,
    ) -> Result<(i32, String, String), BroomieError> {
        self.calls.lock().unwrap().push((
            program.to_string(),
            args.iter().map(|s| (*s).to_string()).collect(),
        ));
        Ok((0, "ok".to_string(), String::new()))
    }
}

#[test]
fn core07_wsl_vhdx_compaction_guards_and_optimize_vhd_path() {
    let tmp = TempDir::new().expect("tempdir");
    let paths = isolated_paths(tmp.path());
    let admin = test_profile(
        OsKind::Windows {
            build: "26100".to_string(),
        },
        PrivilegeLevel::Administrator,
    );
    let user = test_profile(
        OsKind::Windows {
            build: "26100".to_string(),
        },
        PrivilegeLevel::User,
    );

    // 1. Empty targets returns early before docker prune / wsl --shutdown.
    let runner_empty = RecordingVhdxRunner {
        calls: Mutex::new(Vec::new()),
    };
    let rep_empty = execute_wsl_vhdx_compaction_with_runner(
        &paths,
        &admin,
        true,
        &[],
        Some(&[]),
        &runner_empty,
        &CancellationToken::new(),
    )
    .expect("empty targets early return");
    assert!(!rep_empty.pruned_docker);
    assert!(!rep_empty.wsl_shutdown);
    assert!(runner_empty.calls.lock().unwrap().is_empty());

    // 2. Non-Administrator fails closed before docker prune / wsl --shutdown.
    let vhdx = tmp.path().join("ext4.vhdx");
    fs::write(&vhdx, vec![0u8; 64]).expect("write vhdx");
    let img = VmDiskImage {
        id: "wsl-ubuntu".to_string(),
        kind: VmDiskKind::Wsl2Vhdx,
        label: "WSL2: Ubuntu".to_string(),
        path: vhdx.clone(),
        physical_bytes: 64,
        apparent_bytes: 64,
        sparse_vhd_enabled: Some(false),
    };
    let runner_unpriv = RecordingVhdxRunner {
        calls: Mutex::new(Vec::new()),
    };
    let err_priv = execute_wsl_vhdx_compaction_with_runner(
        &paths,
        &user,
        true,
        &[],
        Some(std::slice::from_ref(&img)),
        &runner_unpriv,
        &CancellationToken::new(),
    )
    .expect_err("must reject User privilege");
    assert!(matches!(
        err_priv,
        BroomieError::SafetyViolation(SafetyError::RequiresElevation { .. })
    ));
    assert!(runner_unpriv.calls.lock().unwrap().is_empty());

    // 3. PowerShell wildcard characters in vhdx path rejected before shutdown/Optimize-VHD.
    for bad in [
        "C:\\Users\\a[1]\\ext4.vhdx",
        "C:\\Users\\a]\\ext4.vhdx",
        "C:\\Users\\*\\ext4.vhdx",
        "C:\\Users\\?\\ext4.vhdx",
    ] {
        let bad_img = VmDiskImage {
            path: PathBuf::from(bad),
            ..img.clone()
        };
        let runner_bad = RecordingVhdxRunner {
            calls: Mutex::new(Vec::new()),
        };
        assert!(
            execute_wsl_vhdx_compaction_with_runner(
                &paths,
                &admin,
                true,
                &[],
                Some(&[bad_img]),
                &runner_bad,
                &CancellationToken::new(),
            )
            .is_err()
        );
        assert!(runner_bad.calls.lock().unwrap().is_empty());
    }

    // 4. Valid Admin run passes `Optimize-VHD -Path` (not `-LiteralPath`).
    let runner_ok = RecordingVhdxRunner {
        calls: Mutex::new(Vec::new()),
    };
    let rep_ok = execute_wsl_vhdx_compaction_with_runner(
        &paths,
        &admin,
        false,
        &[],
        Some(&[img]),
        &runner_ok,
        &CancellationToken::new(),
    )
    .expect("admin compaction");
    assert!(rep_ok.wsl_shutdown);
    let calls = runner_ok.calls.lock().unwrap();
    let ps_cmd = calls
        .iter()
        .find(|(p, _)| p == "powershell.exe")
        .expect("powershell call")
        .1
        .join(" ");
    assert!(ps_cmd.contains("Optimize-VHD -Path $env:BROOMIE_VHDX_PATH -Mode Full"));
    assert!(!ps_cmd.contains("-LiteralPath"));
}

#[test]
fn core30_vss_size_parser_handles_english_and_european_thousands_separators() {
    let sample = "\
Shadow Copy Storage association
   For volume: (C:)\\\\?\\Volume{1111}\\
   Allocated Shadow Copy Storage space: 1,024.50 MB (2%)
   Maximum Shadow Copy Storage space: 1,200 MB (5%)

Shadow Copy Storage association
   For volume: (D:)\\\\?\\Volume{2222}\\
   Allocated Shadow Copy Storage space: 1.024,50 MB (2%)
   Maximum Shadow Copy Storage space: 14,5 GB (5%)
";
    let parsed = parse_vss_shadowstorage_output(sample);
    assert_eq!(parsed.len(), 2);
    // 1,024.50 MiB = 1_074_266_112 bytes
    assert_eq!(parsed[0].volume, "C:");
    assert_eq!(parsed[0].allocated_bytes, 1_074_266_112);
    // 1,200 MiB = 1_258_291_200 bytes (NOT 1.2 MiB!)
    assert_eq!(parsed[0].max_bytes, Some(1_258_291_200));

    assert_eq!(parsed[1].volume, "D:");
    assert_eq!(parsed[1].allocated_bytes, 1_074_266_112);
    assert_eq!(
        parsed[1].max_bytes,
        Some((14.5 * 1024.0 * 1024.0 * 1024.0) as u64)
    );
}

// ---------------------------------------------------------------------------
// CORE-31: explainer.rs (public integration check; private unit tests in module)
// ---------------------------------------------------------------------------

#[test]
fn core31_explainer_rejects_backslash_api_key_without_curl_crash() {
    let tmp = TempDir::new().expect("tempdir");
    let paths = isolated_paths(tmp.path());
    let cfg = BroomieConfig {
        explainer_ai_opt_in: true,
        explainer_byok_api_key: Some("sk-evil\\ninjected".to_string()),
        ..Default::default()
    };
    let exp = explain_entity(
        ExplainerKind::Process,
        "unknown-process-xyz-999",
        None,
        true,
        &cfg,
        &paths,
    );
    assert_eq!(exp.source, "heuristic");
    assert!(!exp.used_network);
}

// ---------------------------------------------------------------------------
// CORE-32: hygiene.rs nested artifact_age_days
// ---------------------------------------------------------------------------

struct NoopHygieneRunner;
impl HygieneCliRunner for NoopHygieneRunner {
    fn is_available(&self, _program: &str) -> bool {
        false
    }
    fn run(
        &self,
        _program: &str,
        _args: &[&str],
        _cancel: &CancellationToken,
    ) -> Result<String, BroomieError> {
        Ok(String::new())
    }
}

#[test]
fn core32_nested_recent_file_protects_zig_turbo_nx_caches() {
    let tmp = TempDir::new().expect("tempdir");
    let paths = isolated_paths(tmp.path());
    let old = SystemTime::now() - Duration::from_secs(12 * 86_400);

    // Build .zig-cache/o/sub/fresh.o where root + `o` + `sub` are 12d old, only `fresh.o` is new.
    let zig_root = paths.home.join("proj-a/.zig-cache");
    let zig_sub = zig_root.join("o/sub");
    fs::create_dir_all(&zig_sub).expect("mkdir zig");
    let fresh_obj = zig_sub.join("fresh.o");
    fs::write(&fresh_obj, b"obj").expect("write fresh.o");
    backdate_dir_and_files(&zig_root, old, &[&fresh_obj]);

    // Stale .turbo/cache where every nested file is also 12d old.
    let turbo_root = paths.home.join("proj-b/.turbo/cache");
    let turbo_sub = turbo_root.join("nested");
    fs::create_dir_all(&turbo_sub).expect("mkdir turbo");
    let old_artifact = turbo_sub.join("old.tar.zst");
    fs::write(&old_artifact, b"old").expect("write old");
    backdate_dir_and_files(&turbo_root, old, &[]);

    let mk_cache_item = |id: &str, p: &Path| CleanItem {
        id: id.to_string(),
        cleaner_id: "dev.projects".to_string(),
        label: id.to_string(),
        path: p.to_path_buf(),
        allowed_root: Some(paths.home.clone()),
        size_bytes: 128,
        file_count: 1,
        category: CleanerCategory::DevProject,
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

    let guard = SafetyGuard::new(&paths, PrivilegeLevel::User);
    let plan = build_dev_cache_sweep_plan(
        &[
            mk_cache_item("zig-fresh", &zig_root),
            mk_cache_item("turbo-old", &turbo_root),
        ],
        &paths,
        &default_dev_cache_sweep_profile(),
        7,
        &[],
        &guard,
        &[],
        &NoopHygieneRunner,
        false,
        &CancellationToken::new(),
    )
    .expect("plan");

    let planned_paths: Vec<&PathBuf> = plan.file_items.iter().map(|i| &i.path).collect();
    assert!(
        !planned_paths.contains(&&zig_root),
        "active nested .zig-cache must NOT be scheduled for deletion: {planned_paths:?}"
    );
    assert!(
        planned_paths.contains(&&turbo_root),
        "genuinely stale .turbo/cache should be scheduled: {planned_paths:?}"
    );
}

fn backdate_dir_and_files(root: &Path, ts: SystemTime, keep_fresh: &[&Path]) {
    let mut dirs = vec![root.to_path_buf()];
    let mut all_dirs = Vec::new();
    while let Some(d) = dirs.pop() {
        all_dirs.push(d.clone());
        if let Ok(rd) = fs::read_dir(&d) {
            for ent in rd.flatten() {
                let p = ent.path();
                if p.is_dir() {
                    dirs.push(p);
                } else if !keep_fresh.contains(&p.as_path())
                    && let Ok(f) = fs::File::options().write(true).open(&p)
                {
                    drop(f.set_modified(ts));
                }
            }
        }
    }
    #[cfg(unix)]
    for d in all_dirs.into_iter().rev() {
        let stamp = chrono::DateTime::<chrono::Utc>::from(ts)
            .format("%Y%m%d%H%M.%S")
            .to_string();
        drop(
            std::process::Command::new("touch")
                .env("TZ", "UTC")
                .args(["-t", &stamp])
                .arg(&d)
                .status(),
        );
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
        for d in all_dirs.into_iter().rev() {
            if let Ok(f) = fs::OpenOptions::new()
                .write(true)
                .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
                .open(&d)
            {
                drop(f.set_modified(ts));
            }
        }
    }
}

// ---------------------------------------------------------------------------
// CORE-40: optimizer/dns_network.rs
// ---------------------------------------------------------------------------

fn create_fragmented_sqlite(path: &Path) {
    fs::create_dir_all(path.parent().expect("parent")).expect("mkdir db parent");
    let conn = Connection::open(path).expect("open sqlite");
    conn.execute_batch(
        "PRAGMA auto_vacuum = NONE;
         CREATE TABLE t (id INTEGER PRIMARY KEY, payload TEXT);
         INSERT INTO t (payload) SELECT hex(randomblob(256)) FROM (WITH RECURSIVE cnt(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM cnt WHERE x < 400) SELECT x FROM cnt);
         DELETE FROM t WHERE id > 10;",
    )
    .expect("fragment db");
}

#[test]
fn core40_macos_mail_versions_emit_distinct_recommendation_ids() {
    let tmp = TempDir::new().expect("tempdir");
    let paths = isolated_paths(tmp.path());
    let db_v9 = paths.home.join("Library/Mail/V9/MailData/Envelope Index");
    let db_v10 = paths.home.join("Library/Mail/V10/MailData/Envelope Index");
    create_fragmented_sqlite(&db_v9);
    create_fragmented_sqlite(&db_v10);

    let profile = test_profile(
        OsKind::MacOs {
            version: "15.0".to_string(),
        },
        PrivilegeLevel::User,
    );
    let reg = OptimizationRegistry::with_builtins();
    let rule = reg
        .rules()
        .iter()
        .find(|r| r.id() == "opt.macos.sqlite_vacuum")
        .expect("macos sqlite rule registered");
    let recs = rule.inspect(&OptimizeContext {
        profile: &profile,
        paths: &paths,
    });
    assert_eq!(
        recs.len(),
        2,
        "expected 2 Mail DB recommendations: {recs:?}"
    );
    let ids: Vec<&str> = recs.iter().map(|r| r.id.as_str()).collect();
    assert_ne!(ids[0], ids[1], "IDs must be unique: {ids:?}");
    assert!(ids.contains(&"opt.macos.sqlite_vacuum:apple_mail_envelope_index_v9"));
    assert!(ids.contains(&"opt.macos.sqlite_vacuum:apple_mail_envelope_index_v10"));
}

// ---------------------------------------------------------------------------
// CORE-41: optimizer/linux.rs
// ---------------------------------------------------------------------------

#[test]
fn core41_luks_nodiscard_and_per_uuid_options_do_not_suppress_finding() {
    let mounts = "/dev/mapper/cryptroot / btrfs rw,noatime 0 0\n";

    // Global nodiscard must still flag missing discard.
    let f1 = parse_luks_missing_discard(
        mounts,
        "rd.luks.name=aaaa-bbbb=cryptroot rd.luks.options=nodiscard",
        None,
    );
    assert_eq!(f1.len(), 1);
    assert_eq!(f1[0].mapper_name, "cryptroot");

    // Per-UUID nodiscard must still flag missing discard.
    let f2 = parse_luks_missing_discard(
        mounts,
        "rd.luks.name=aaaa-bbbb=cryptroot rd.luks.options=aaaa-bbbb=nodiscard",
        None,
    );
    assert_eq!(f2.len(), 1);

    // Per-UUID discard on a DIFFERENT UUID must NOT suppress finding for aaaa-bbbb.
    let f3 = parse_luks_missing_discard(
        mounts,
        "rd.luks.name=aaaa-bbbb=cryptroot rd.luks.options=cccc-dddd=discard",
        None,
    );
    assert_eq!(f3.len(), 1);

    // Exact per-UUID discard token suppresses finding.
    let ok = parse_luks_missing_discard(
        mounts,
        "rd.luks.name=aaaa-bbbb=cryptroot rd.luks.options=aaaa-bbbb=nofail,discard",
        None,
    );
    assert!(ok.is_empty());
}
