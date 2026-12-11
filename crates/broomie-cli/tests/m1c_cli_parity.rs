use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};

use serde_json::Value;

fn broomie_cmd_raw(home: &Path) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_broomie"));
    cmd.env("BROOMIE_HOME", home)
        .env("HOME", home)
        .env("USERPROFILE", home)
        .env("XDG_CONFIG_HOME", home.join(".config"))
        .env("XDG_DATA_HOME", home.join(".local/share"))
        .env("XDG_CACHE_HOME", home.join(".cache"))
        .env("XDG_STATE_HOME", home.join(".local/state"));
    cmd
}

fn broomie_cmd(home: &Path) -> Command {
    let mut cmd = broomie_cmd_raw(home);
    cmd.env("BROOMIE_NO_DAEMON", "1");
    cmd
}

#[test]
fn binary_m1c_global_flags_no_color_and_json_error_envelopes() {
    let home = tempfile::tempdir().expect("tempdir");

    // 1. Global flags accepted before subcommands
    let ok_quiet = broomie_cmd(home.path())
        .args(["--json", "--quiet", "--no-color", "doctor"])
        .output()
        .expect("run global flags before doctor");
    assert!(
        ok_quiet.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&ok_quiet.stderr)
    );
    let parsed: Value = serde_json::from_slice(&ok_quiet.stdout).expect("doctor json");
    assert!(parsed["platform"]["arch"].as_str().is_some());

    let ok_verbose = broomie_cmd(home.path())
        .args(["--json", "-vv", "doctor"])
        .output()
        .expect("run verbose global flag before doctor");
    assert!(
        ok_verbose.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&ok_verbose.stderr)
    );

    // 2. NO_COLOR / --no-color suppress ANSI escapes in --help output
    for env_val in [Some("1"), None] {
        let mut cmd = broomie_cmd(home.path());
        if let Some(v) = env_val {
            cmd.env("NO_COLOR", v).args(["--help"]);
        } else {
            cmd.args(["--no-color", "--help"]);
        }
        let help = cmd.output().expect("run help");
        assert!(help.status.success());
        let text = String::from_utf8_lossy(&help.stdout);
        assert!(
            !text.contains("\x1b["),
            "expected zero ANSI escape sequences with NO_COLOR/--no-color"
        );
    }

    // 3. Semantic exit code 2 (Usage) + stderr JSON error envelope on clap parse error
    let parse_err = broomie_cmd(home.path())
        .args(["--json", "scan", "--definitely-invalid-flag"])
        .output()
        .expect("run invalid flag with --json");
    assert_eq!(parse_err.status.code(), Some(2));
    let env: Value = serde_json::from_slice(&parse_err.stderr).expect("stderr json envelope");
    assert_eq!(env["code"], "usage_error");
    assert_eq!(env["exit_code"], 2);
    assert!(!env["error"].as_str().unwrap_or("").is_empty());

    // 4. Semantic exit code 2 on non-TTY mutating clean/scrub without -y or --dry-run
    //    and on runtime conflict `--json status --prometheus`.
    let clean_target = home.path().join("non_tty_target.tmp");
    std::fs::write(&clean_target, b"temp").expect("write target");
    let mut missing_yes_child = broomie_cmd(home.path())
        .args(["--json", "clean", "--paths-from", "-", "-0"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn clean without -y");
    {
        let mut stdin = missing_yes_child.stdin.take().expect("stdin");
        let payload = format!("{}\0", clean_target.display());
        stdin.write_all(payload.as_bytes()).expect("write stdin");
    }
    let missing_yes = missing_yes_child
        .wait_with_output()
        .expect("wait missing_yes");
    assert_eq!(missing_yes.status.code(), Some(2));
    let env_yes: Value = serde_json::from_slice(&missing_yes.stderr).expect("stderr json envelope");
    assert_eq!(env_yes["code"], "non_interactive_confirmation_required");
    assert_eq!(env_yes["exit_code"], 2);

    let prom_conflict = broomie_cmd(home.path())
        .args(["--json", "status", "--prometheus"])
        .output()
        .expect("run --json status --prometheus");
    assert_eq!(prom_conflict.status.code(), Some(2));
    let prom_env: Value = serde_json::from_slice(&prom_conflict.stderr).expect("prom stderr env");
    assert_eq!(prom_env["code"], "conflicting_flags");
    assert_eq!(prom_env["exit_code"], 2);

    // 5. Semantic exit code 3 (Findings) on invalid config.toml & bundle drift
    let cfg_dir = home.path().join(".config/broomie");
    std::fs::create_dir_all(&cfg_dir).expect("mkdir cfg");
    std::fs::write(
        cfg_dir.join("config.toml"),
        "radar_interval_minutes = 0\nrunaway_rss_mb = 0\n",
    )
    .expect("write invalid config");
    let invalid_cfg = broomie_cmd(home.path())
        .args(["--json", "config", "validate"])
        .output()
        .expect("run config validate");
    assert_eq!(invalid_cfg.status.code(), Some(3));
    let val_out: Value = serde_json::from_slice(&invalid_cfg.stdout).expect("stdout validate json");
    assert_eq!(val_out["valid"], false);
    let val_err: Value = serde_json::from_slice(&invalid_cfg.stderr).expect("stderr validate env");
    assert_eq!(val_err["code"], "config_invalid");
    assert_eq!(val_err["exit_code"], 3);

    // 6. Semantic exit code 5 (NotFound) + JSON error envelope
    for (args, expected_code) in [
        (
            vec!["--json", "disk", "hook", "nonexistent-hook"],
            "disk_hook_not_found",
        ),
        (
            vec![
                "--json",
                "analyze",
                "--delete-snapshot",
                "snap-missing-1234",
            ],
            "snapshot_not_found",
        ),
    ] {
        let res = broomie_cmd(home.path())
            .args(&args)
            .output()
            .expect("run not-found cmd");
        assert_eq!(
            res.status.code(),
            Some(5),
            "expected exit 5 for {args:?}, stderr={}",
            String::from_utf8_lossy(&res.stderr)
        );
        let env: Value = serde_json::from_slice(&res.stderr).expect("not-found stderr json");
        assert_eq!(env["exit_code"], 5);
        assert_eq!(env["code"], expected_code);
    }
}

#[test]
fn binary_m1c_new_commands_config_redaction_and_paths_from_stdin() {
    let home = tempfile::tempdir().expect("tempdir");

    // Seed config with a secret + valid settings
    let cfg_dir = home.path().join(".config/broomie");
    std::fs::create_dir_all(&cfg_dir).expect("mkdir cfg");
    std::fs::write(
        cfg_dir.join("config.toml"),
        "idle_days = 14\nvirustotal_api_key = \"vt-super-secret-value\"\n",
    )
    .expect("write config.toml");

    let show = broomie_cmd(home.path())
        .args(["--json", "config", "show"])
        .output()
        .expect("run config show");
    assert!(show.status.success());
    let show_s = String::from_utf8(show.stdout).expect("utf8");
    assert!(!show_s.contains("vt-super-secret-value"));
    assert!(show_s.contains("[REDACTED]"));

    let valid = broomie_cmd(home.path())
        .args(["--json", "config", "validate"])
        .output()
        .expect("run config validate");
    assert!(
        valid.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&valid.stderr)
    );

    // diagnostics bundle --out, datasets list, explain, probalance --dry-run, forensics, radar status
    let diag_out_path = home.path().join("diag-report.md");
    for args in [
        vec!["--json", "diagnostics", "list"],
        vec![
            "--json",
            "diagnostics",
            "bundle",
            "--out",
            diag_out_path.to_str().expect("utf8"),
        ],
        vec!["--json", "datasets", "list"],
        vec!["--json", "explain", "process", "systemd"],
        vec!["--json", "probalance", "--dry-run"],
        vec!["--json", "forensics", "--since", "24h"],
        vec!["--json", "radar", "status"],
    ] {
        let out = broomie_cmd(home.path())
            .args(&args)
            .output()
            .unwrap_or_else(|e| panic!("run {args:?}: {e}"));
        assert!(
            out.status.success(),
            "command {args:?} failed ({:?}): {}",
            out.status.code(),
            String::from_utf8_lossy(&out.stderr)
        );
        let _: Value = serde_json::from_slice(&out.stdout)
            .unwrap_or_else(|e| panic!("invalid json from {args:?}: {e}"));
    }
    assert!(diag_out_path.exists());

    // clean --paths-from - -0 --dry-run -y --json reading NUL-delimited path from stdin
    let scratch_target = home.path().join("cache-item with spaces.tmp");
    std::fs::write(&scratch_target, b"temp-payload").expect("write target");

    let mut clean_child = broomie_cmd(home.path())
        .args([
            "--json",
            "clean",
            "--paths-from",
            "-",
            "-0",
            "--dry-run",
            "-y",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn clean --paths-from - -0");
    {
        let mut stdin = clean_child.stdin.take().expect("stdin");
        let payload = format!("{}\0", scratch_target.display());
        stdin.write_all(payload.as_bytes()).expect("write stdin");
    }
    let clean_out = clean_child.wait_with_output().expect("wait clean");
    assert!(
        clean_out.status.success(),
        "clean --paths-from failed: {}",
        String::from_utf8_lossy(&clean_out.stderr)
    );
    let clean_val: Value = serde_json::from_slice(&clean_out.stdout).expect("clean json");
    assert_eq!(clean_val["succeeded_count"], 1, "clean_val: {clean_val:?}");
    assert!(
        clean_val["outcomes"]
            .as_array()
            .is_some_and(|items| items.iter().any(|o| o["item_id"]
                .as_str()
                .is_some_and(|id| id.starts_with("paths_from:")))),
        "expected targeted item from --paths-from - -0: {clean_val:?}"
    );
}

#[cfg(unix)]
#[test]
fn binary_m1c_daemon_headless_ndjson_attach_and_cancel_not_found() {
    use std::os::unix::fs::PermissionsExt;

    let home = tempfile::tempdir().expect("tempdir");
    let sock_dir = tempfile::tempdir().expect("short sock dir");
    let secure_sock_dir = sock_dir.path().join("s");
    std::fs::create_dir_all(&secure_sock_dir).expect("mkdir secure sock dir");
    std::fs::set_permissions(&secure_sock_dir, std::fs::Permissions::from_mode(0o700))
        .expect("chmod 0700 sock dir");
    let sock_path = secure_sock_dir.join("daemon.sock");

    let workspace = home.path().join("dupes_ws");
    std::fs::create_dir_all(&workspace).expect("mkdir ws");
    std::fs::write(workspace.join("a.bin"), vec![7u8; 2048]).expect("write a");
    std::fs::write(workspace.join("b.bin"), vec![7u8; 2048]).expect("write b");

    struct StopDaemonOnDrop {
        home: std::path::PathBuf,
        sock: std::path::PathBuf,
    }
    impl Drop for StopDaemonOnDrop {
        fn drop(&mut self) {
            drop(
                broomie_cmd_raw(&self.home)
                    .env("BROOMIE_DAEMON_SOCKET", &self.sock)
                    .args(["daemon", "stop", "--force"])
                    .output(),
            );
        }
    }
    let _cleanup = StopDaemonOnDrop {
        home: home.path().to_path_buf(),
        sock: sock_path.clone(),
    };

    let start = broomie_cmd_raw(home.path())
        .env("BROOMIE_DAEMON_SOCKET", &sock_path)
        .args(["daemon", "start", "--headless", "--json"])
        .output()
        .expect("start headless daemon");
    assert!(
        start.status.success(),
        "daemon start --headless failed: {}",
        String::from_utf8_lossy(&start.stderr)
    );
    let start_val: Value = serde_json::from_slice(&start.stdout).expect("start json");
    assert_eq!(start_val["persistent"], true);

    let detach = broomie_cmd_raw(home.path())
        .env("BROOMIE_DAEMON_SOCKET", &sock_path)
        .args([
            "dupes",
            &workspace.to_string_lossy(),
            "--min-size",
            "1K",
            "--detach",
            "--json",
        ])
        .output()
        .expect("detach dupes");
    assert!(detach.status.success());
    let detach_val: Value = serde_json::from_slice(&detach.stdout).expect("detach json");
    let job_id = detach_val["job_id"].as_str().expect("job_id");

    let attach = broomie_cmd_raw(home.path())
        .env("BROOMIE_DAEMON_SOCKET", &sock_path)
        .args(["daemon", "attach", job_id, "--json"])
        .output()
        .expect("attach ndjson");
    assert!(
        attach.status.success(),
        "attach failed: {}",
        String::from_utf8_lossy(&attach.stderr)
    );
    let ndjson: Vec<Value> = String::from_utf8_lossy(&attach.stdout)
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str::<Value>(l).expect("valid NDJSON line"))
        .collect();
    assert!(!ndjson.is_empty());
    assert!(ndjson.last().is_some_and(|v| v.get("job").is_some()));

    // Missing job cancel must return semantic exit code 5 (NotFound)
    let cancel_missing = broomie_cmd_raw(home.path())
        .env("BROOMIE_DAEMON_SOCKET", &sock_path)
        .args(["--json", "daemon", "cancel", "job-999999"])
        .output()
        .expect("cancel missing job");
    assert_eq!(cancel_missing.status.code(), Some(5));
    let cancel_env: Value = serde_json::from_slice(&cancel_missing.stderr).expect("cancel stderr");
    assert_eq!(cancel_env["exit_code"], 5);
    assert_eq!(cancel_env["code"], "job_not_found");
}
