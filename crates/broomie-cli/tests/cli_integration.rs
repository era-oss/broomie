use std::io::{BufRead, BufReader, Write};
use std::process::{Command, Stdio};

use serde_json::Value;

fn broomie_cmd_raw(home: &std::path::Path) -> Command {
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

fn broomie_cmd(home: &std::path::Path) -> Command {
    let mut cmd = broomie_cmd_raw(home);
    cmd.env("BROOMIE_NO_DAEMON", "1");
    cmd
}

#[test]
fn binary_doctor_human_and_json() {
    let home = tempfile::tempdir().expect("tempdir");

    let human = broomie_cmd(home.path())
        .arg("doctor")
        .output()
        .expect("run broomie doctor");
    assert!(
        human.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&human.stderr)
    );
    let stdout = String::from_utf8(human.stdout).expect("utf8");
    assert!(stdout.contains("broomie doctor"));
    assert!(stdout.contains("OS / Distro:"));
    assert!(stdout.contains("Architecture:"));

    let json_out = broomie_cmd(home.path())
        .args(["doctor", "--json"])
        .output()
        .expect("run broomie doctor --json");
    assert!(
        json_out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&json_out.stderr)
    );
    let parsed: Value = serde_json::from_slice(&json_out.stdout).expect("valid doctor json");
    assert!(parsed["platform"]["os"].is_object() || parsed["platform"]["os"].is_string());
    assert!(parsed["platform"]["arch"].as_str().is_some());
    assert!(parsed["paths"]["home"].as_str().is_some());
    assert!(
        home.path()
            .join(".local/state/broomie/broomie.log")
            .exists()
    );
}

#[test]
fn binary_completions_bash() {
    let home = tempfile::tempdir().expect("tempdir");

    let out = broomie_cmd(home.path())
        .args(["completions", "bash"])
        .output()
        .expect("run completions bash");
    assert!(out.status.success());
    let script = String::from_utf8(out.stdout).expect("utf8");
    assert!(script.contains("_broomie"));
    assert!(script.contains("doctor"));
    assert!(script.contains("completions"));
}

#[test]
fn binary_report_since_7d_formats() {
    let home = tempfile::tempdir().expect("tempdir");

    let md_out = broomie_cmd(home.path())
        .args(["report", "--since", "7d", "--format", "md"])
        .output()
        .expect("run report md");
    assert!(
        md_out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&md_out.stderr)
    );
    let md = String::from_utf8(md_out.stdout).expect("utf8");
    assert!(md.contains("# Junk Radar Report"));
    assert!(md.contains("## Top Disk Writers"));
    assert!(md.contains("## Directory Growth"));

    let json_out = broomie_cmd(home.path())
        .args(["report", "--since", "24h", "--format", "json"])
        .output()
        .expect("run report json");
    assert!(json_out.status.success());
    let parsed: Value = serde_json::from_slice(&json_out.stdout).expect("valid json");
    assert!(parsed["top_writers"].is_array());
    assert!(parsed["dir_growth"].is_array());
}

#[test]
fn binary_mcp_stdio_initialize_list_and_call() {
    let home = tempfile::tempdir().expect("tempdir");

    let mut child = broomie_cmd_raw(home.path())
        .arg("mcp")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn broomie mcp");

    let mut stdin = child.stdin.take().expect("stdin");
    let stdout = child.stdout.take().expect("stdout");
    let mut reader = BufReader::new(stdout);

    // 1. initialize
    writeln!(
        stdin,
        r#"{{"jsonrpc":"2.0","id":1,"method":"initialize","params":{{"protocolVersion":"2024-11-05","capabilities":{{}},"clientInfo":{{"name":"cli-test","version":"0.1.0"}}}}}}"#
    )
    .expect("write initialize");
    stdin.flush().expect("flush");

    let mut line = String::new();
    reader.read_line(&mut line).expect("read initialize resp");
    let init_resp: Value = serde_json::from_str(&line).expect("valid init json");
    assert_eq!(init_resp["id"], 1);
    assert_eq!(init_resp["result"]["protocolVersion"], "2024-11-05");
    assert_eq!(init_resp["result"]["serverInfo"]["name"], "broomie");

    // 2. notifications/initialized (no response expected)
    writeln!(
        stdin,
        r#"{{"jsonrpc":"2.0","method":"notifications/initialized"}}"#
    )
    .expect("write notification");
    stdin.flush().expect("flush");

    // 3. tools/list
    writeln!(stdin, r#"{{"jsonrpc":"2.0","id":2,"method":"tools/list"}}"#)
        .expect("write tools/list");
    stdin.flush().expect("flush");

    line.clear();
    reader.read_line(&mut line).expect("read tools/list resp");
    let list_resp: Value = serde_json::from_str(&line).expect("valid tools/list json");
    assert_eq!(list_resp["id"], 2);
    let tools = list_resp["result"]["tools"]
        .as_array()
        .expect("tools array");
    assert!(
        tools.len() >= 22,
        "expected at least 22 MCP tools, got {}: {tools:?}",
        tools.len()
    );
    assert!(
        tools
            .iter()
            .any(|t| t["name"].as_str() == Some("broomie_cloud_storage_summary")),
        "expected broomie_cloud_storage_summary in tools/list: {tools:?}"
    );
    assert!(
        tools
            .iter()
            .any(|t| t["name"].as_str() == Some("broomie_diff_disk_snapshots")),
        "expected broomie_diff_disk_snapshots in tools/list: {tools:?}"
    );
    assert!(
        tools
            .iter()
            .any(|t| t["name"].as_str() == Some("broomie_list_browser_extensions")),
        "expected broomie_list_browser_extensions in tools/list: {tools:?}"
    );
    assert!(
        tools
            .iter()
            .any(|t| t["name"].as_str() == Some("broomie_list_trash")),
        "expected broomie_list_trash in tools/list: {tools:?}"
    );
    assert!(
        tools
            .iter()
            .any(|t| t["name"].as_str() == Some("broomie_list_snapshots")),
        "expected broomie_list_snapshots in tools/list: {tools:?}"
    );
    assert!(
        tools
            .iter()
            .any(|t| t["name"].as_str() == Some("find_large_files")),
        "expected find_large_files in tools/list: {tools:?}"
    );
    assert!(
        tools
            .iter()
            .any(|t| t["name"].as_str() == Some("scan_optimizations")),
        "expected scan_optimizations in tools/list: {tools:?}"
    );
    assert!(
        tools
            .iter()
            .any(|t| t["name"].as_str() == Some("broomie_smart_care")),
        "expected broomie_smart_care in tools/list: {tools:?}"
    );
    assert!(
        tools
            .iter()
            .any(|t| t["name"].as_str() == Some("scan_media_duplicates")),
        "expected scan_media_duplicates in tools/list: {tools:?}"
    );
    assert!(
        tools
            .iter()
            .any(|t| t["name"].as_str() == Some("scan_broken_files")),
        "expected scan_broken_files in tools/list: {tools:?}"
    );

    // 4. tools/call -> broomie_system_health
    writeln!(
        stdin,
        r#"{{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{{"name":"broomie_system_health","arguments":{{}}}}}}"#
    )
    .expect("write tools/call health");
    stdin.flush().expect("flush");

    line.clear();
    reader.read_line(&mut line).expect("read health resp");
    let health_resp: Value = serde_json::from_str(&line).expect("valid health json");
    assert_eq!(health_resp["id"], 3);
    assert_eq!(health_resp["result"]["isError"], false);
    let health_text = health_resp["result"]["content"][0]["text"]
        .as_str()
        .expect("text content");
    let health_payload: Value = serde_json::from_str(health_text).expect("valid health payload");
    assert!(health_payload["platform"].is_object());
    assert!(health_payload["resources"].is_object());

    // 5. tools/call -> broomie_list_agents & broomie_junk_report
    writeln!(
        stdin,
        r#"{{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{{"name":"broomie_list_agents","arguments":{{"anomalies_only":true}}}}}}"#
    )
    .expect("write tools/call agents");
    stdin.flush().expect("flush");

    line.clear();
    reader.read_line(&mut line).expect("read agents resp");
    let agents_resp: Value = serde_json::from_str(&line).expect("valid agents json");
    assert_eq!(agents_resp["id"], 4);
    assert_eq!(agents_resp["result"]["isError"], false);

    writeln!(
        stdin,
        r#"{{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{{"name":"broomie_junk_report","arguments":{{"since":"7d"}}}}}}"#
    )
    .expect("write tools/call report");
    stdin.flush().expect("flush");

    line.clear();
    reader.read_line(&mut line).expect("read report resp");
    let report_resp: Value = serde_json::from_str(&line).expect("valid report json");
    assert_eq!(report_resp["id"], 5);
    assert_eq!(report_resp["result"]["isError"], false);

    drop(stdin);
    let status = child.wait().expect("wait mcp");
    assert!(status.success());
    assert!(
        !home.path().join(".local/share/broomie").exists(),
        "broomie mcp must never create local share/telemetry files"
    );
    assert!(
        !home.path().join(".local/state/broomie").exists(),
        "broomie mcp must never create state/log/daemon files"
    );
}

#[test]
fn binary_analyze_and_dupes_on_synthetic_dir() {
    let home = tempfile::tempdir().expect("tempdir");
    let target = home.path().join("workspace");
    let empty_dir = target.join("empty_sub");
    std::fs::create_dir_all(&empty_dir).expect("create dirs");

    let payload = vec![b'A'; 4096];
    std::fs::write(target.join("file_a.bin"), &payload).expect("write a");
    std::fs::write(target.join("file_b.bin"), &payload).expect("write b");

    #[cfg(unix)]
    std::os::unix::fs::symlink(target.join("missing_target"), target.join("broken_link"))
        .expect("symlink");

    let analyze_out = broomie_cmd(home.path())
        .args([
            "analyze",
            &target.to_string_lossy(),
            "--top",
            "5",
            "--large",
            "2K",
            "--json",
        ])
        .output()
        .expect("run analyze");
    assert!(
        analyze_out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&analyze_out.stderr)
    );
    let analyze_val: Value = serde_json::from_slice(&analyze_out.stdout).expect("valid json");
    assert_eq!(analyze_val["large_files"].as_array().map(Vec::len), Some(2));

    let dupes_out = broomie_cmd(home.path())
        .args([
            "dupes",
            &target.to_string_lossy(),
            "--min-size",
            "1K",
            "--empty",
            "--broken-symlinks",
            "--json",
        ])
        .output()
        .expect("run dupes");
    assert!(
        dupes_out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&dupes_out.stderr)
    );
    let dupes_val: Value = serde_json::from_slice(&dupes_out.stdout).expect("valid json");
    assert_eq!(
        dupes_val["duplicates"]["groups"].as_array().map(Vec::len),
        Some(1)
    );
    assert_eq!(
        dupes_val["hygiene"]["empty_dirs"].as_array().map(Vec::len),
        Some(1)
    );
    #[cfg(unix)]
    assert_eq!(
        dupes_val["hygiene"]["broken_symlinks"]
            .as_array()
            .map(Vec::len),
        Some(1)
    );
}

#[test]
fn binary_clean_non_interactive_permanent_refuses_without_yes() {
    let home = tempfile::tempdir().expect("tempdir");
    let thumb_dir = home.path().join(".cache/thumbnails");
    std::fs::create_dir_all(&thumb_dir).expect("create thumb");
    let sample = thumb_dir.join("sample.png");
    std::fs::write(&sample, b"pngdata").expect("write sample");

    let out = broomie_cmd(home.path())
        .args(["clean", "--permanent"])
        .stdin(Stdio::null())
        .output()
        .expect("run clean permanent");

    assert!(!out.status.success());
    assert!(sample.exists(), "file must not be deleted without -y");
}

#[test]
fn binary_clean_password_stdin_requires_yes_and_elevate_dry_run_skips_prompt() {
    let home = tempfile::tempdir().expect("tempdir");

    let no_yes = broomie_cmd(home.path())
        .args(["clean", "--elevate", "--password-stdin"])
        .stdin(Stdio::null())
        .output()
        .expect("run clean --password-stdin without -y");
    assert!(!no_yes.status.success());
    let stderr = String::from_utf8_lossy(&no_yes.stderr);
    assert!(
        stderr.contains("--password-stdin requires -y/--yes"),
        "unexpected stderr: {stderr}"
    );

    let dry_run = broomie_cmd(home.path())
        .args(["clean", "--elevate", "--dry-run", "--json"])
        .stdin(Stdio::null())
        .output()
        .expect("run clean --elevate --dry-run --json");
    assert!(
        dry_run.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&dry_run.stderr)
    );
    let parsed: Value = serde_json::from_slice(&dry_run.stdout).expect("pure valid JSON");
    assert_eq!(parsed["mode"], "DryRun");
}

fn daemon_endpoint_path(dir: &std::path::Path) -> std::path::PathBuf {
    #[cfg(unix)]
    {
        dir.join("s/d.sock")
    }
    #[cfg(target_os = "windows")]
    {
        use std::sync::atomic::{AtomicU64, Ordering};
        static PIPE_SEQ: AtomicU64 = AtomicU64::new(0);
        let _ = dir;
        let seq = PIPE_SEQ.fetch_add(1, Ordering::Relaxed);
        std::path::PathBuf::from(format!(
            r"\\.\pipe\broomie-cli-test-{}-{seq}",
            std::process::id()
        ))
    }
}

#[test]
fn binary_daemon_schema_status_standalone_autostart_and_detach_rejection() {
    let home = tempfile::tempdir().expect("tempdir");
    let sock_dir = tempfile::tempdir().expect("sock tempdir");
    let sock_path = daemon_endpoint_path(sock_dir.path());

    // 1. `broomie daemon schema --json`
    let schema_out = broomie_cmd_raw(home.path())
        .env("BROOMIE_DAEMON_SOCKET", &sock_path)
        .args(["daemon", "schema", "--json"])
        .output()
        .expect("run daemon schema --json");
    assert!(
        schema_out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&schema_out.stderr)
    );
    let schema: Value = serde_json::from_slice(&schema_out.stdout).expect("valid schema json");
    assert_eq!(schema["protocol_version"], 1);
    assert_eq!(schema["framing"], "ndjson");
    assert!(schema["$defs"]["ClientFrame"].is_object());
    assert!(schema["$defs"]["ServerFrame"].is_object());

    // 2. `broomie daemon status --json` when not running -> running: false
    let status_out = broomie_cmd_raw(home.path())
        .env("BROOMIE_DAEMON_SOCKET", &sock_path)
        .args(["daemon", "status", "--json"])
        .output()
        .expect("run daemon status --json");
    assert!(
        status_out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&status_out.stderr)
    );
    let status_val: Value = serde_json::from_slice(&status_out.stdout).expect("valid status json");
    assert_eq!(status_val["running"], false);
    assert!(status_val["status"].is_null());

    // 3. `broomie --standalone doctor --json`
    let standalone_out = broomie_cmd_raw(home.path())
        .env("BROOMIE_DAEMON_SOCKET", &sock_path)
        .args(["--standalone", "doctor", "--json"])
        .output()
        .expect("run --standalone doctor --json");
    assert!(
        standalone_out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&standalone_out.stderr)
    );
    let doctor_val: Value =
        serde_json::from_slice(&standalone_out.stdout).expect("valid doctor json");
    assert!(doctor_val["platform"]["arch"].as_str().is_some());
    assert!(
        !sock_path.exists(),
        "--standalone must not spawn daemon socket"
    );

    // 4. `broomie autostart enable --json` defaults to Daemon mode
    let autostart_out = broomie_cmd(home.path())
        .args(["autostart", "enable", "--json"])
        .output()
        .expect("run autostart enable --json");
    assert!(
        autostart_out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&autostart_out.stderr)
    );
    let autostart_val: Value =
        serde_json::from_slice(&autostart_out.stdout).expect("valid autostart json");
    assert_eq!(autostart_val["enabled"], true);
    assert_eq!(autostart_val["mode"], "Daemon");
    // Clean up autostart entry in isolated home.
    let disable_out = broomie_cmd(home.path())
        .args(["autostart", "disable", "--json"])
        .output()
        .expect("run autostart disable --json");
    assert!(disable_out.status.success());

    // 4b. `broomie daemon stop --json` when not running is idempotent
    let stop_idle_out = broomie_cmd_raw(home.path())
        .env("BROOMIE_DAEMON_SOCKET", &sock_path)
        .args(["daemon", "stop", "--json"])
        .output()
        .expect("run daemon stop --json when not running");
    assert!(stop_idle_out.status.success());
    let stop_idle_val: Value =
        serde_json::from_slice(&stop_idle_out.stdout).expect("valid stop json");
    assert_eq!(stop_idle_val["running"], false);
    assert_eq!(stop_idle_val["stopped"], false);

    // 5. `broomie --standalone dupes --detach` rejected cleanly
    let reject_out = broomie_cmd_raw(home.path())
        .env("BROOMIE_DAEMON_SOCKET", &sock_path)
        .args(["--standalone", "dupes", "--detach"])
        .output()
        .expect("run --standalone dupes --detach");
    assert!(!reject_out.status.success());
    let stderr = String::from_utf8_lossy(&reject_out.stderr);
    assert!(
        stderr.contains("--detach requires the background daemon"),
        "unexpected stderr: {stderr}"
    );
}

#[test]
fn binary_daemon_e2e_start_detach_jobs_attach_and_stop() {
    let home = tempfile::tempdir().expect("tempdir");
    let sock_dir = tempfile::tempdir().expect("sock tempdir");
    let sock_path = daemon_endpoint_path(sock_dir.path());

    // Seed synthetic duplicate files for `dupes --detach`.
    let workspace = home.path().join("scan_target");
    std::fs::create_dir_all(&workspace).expect("create workspace");
    let payload = vec![b'Z'; 4096];
    std::fs::write(workspace.join("dup1.bin"), &payload).expect("write dup1");
    std::fs::write(workspace.join("dup2.bin"), &payload).expect("write dup2");

    struct StopGuard<'a> {
        home: &'a std::path::Path,
        sock: &'a std::path::Path,
    }
    impl Drop for StopGuard<'_> {
        fn drop(&mut self) {
            drop(
                broomie_cmd_raw(self.home)
                    .env("BROOMIE_DAEMON_SOCKET", self.sock)
                    .args(["daemon", "stop", "--force", "--json"])
                    .output(),
            );
        }
    }
    let _guard = StopGuard {
        home: home.path(),
        sock: &sock_path,
    };

    // 1. Start detached daemon (`--no-idle-exit --json`)
    let start_out = broomie_cmd_raw(home.path())
        .env("BROOMIE_DAEMON_SOCKET", &sock_path)
        .args(["daemon", "start", "--no-idle-exit", "--json"])
        .output()
        .expect("run daemon start");
    assert!(
        start_out.status.success(),
        "daemon start failed: {}",
        String::from_utf8_lossy(&start_out.stderr)
    );
    let start_val: Value = serde_json::from_slice(&start_out.stdout).expect("valid start json");
    assert!(start_val["pid"].as_u64().unwrap_or(0) > 0);
    assert_eq!(start_val["persistent"], true);

    // 2. Check `broomie daemon status --json` -> running: true
    let status_out = broomie_cmd_raw(home.path())
        .env("BROOMIE_DAEMON_SOCKET", &sock_path)
        .args(["daemon", "status", "--json"])
        .output()
        .expect("run daemon status");
    assert!(status_out.status.success());
    let status_val: Value = serde_json::from_slice(&status_out.stdout).expect("valid status json");
    assert_eq!(status_val["running"], true);
    assert_eq!(status_val["status"]["pid"], start_val["pid"]);

    // 3. Submit detached `dupes` job via `--detach --json`
    let detach_out = broomie_cmd_raw(home.path())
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
        .expect("run dupes --detach");
    assert!(
        detach_out.status.success(),
        "dupes --detach failed: {}",
        String::from_utf8_lossy(&detach_out.stderr)
    );
    let job_val: Value = serde_json::from_slice(&detach_out.stdout).expect("valid job json");
    let job_id = job_val["job_id"]
        .as_str()
        .expect("job_id string")
        .to_string();
    assert!(job_id.starts_with("job-"));

    // 4. List jobs via `broomie daemon jobs --json`
    let jobs_out = broomie_cmd_raw(home.path())
        .env("BROOMIE_DAEMON_SOCKET", &sock_path)
        .args(["daemon", "jobs", "--json"])
        .output()
        .expect("run daemon jobs");
    assert!(jobs_out.status.success());
    let jobs_val: Value = serde_json::from_slice(&jobs_out.stdout).expect("valid jobs json");
    let jobs_arr = jobs_val.as_array().expect("jobs array");
    assert!(
        jobs_arr.iter().any(|j| j["job_id"] == job_id),
        "expected {job_id} in jobs list: {jobs_arr:?}"
    );

    // 5. Attach to the background job and verify final result
    let attach_out = broomie_cmd_raw(home.path())
        .env("BROOMIE_DAEMON_SOCKET", &sock_path)
        .args(["daemon", "attach", &job_id, "--json"])
        .output()
        .expect("run daemon attach");
    assert!(
        attach_out.status.success(),
        "daemon attach failed: {}",
        String::from_utf8_lossy(&attach_out.stderr)
    );
    let attach_val: Value = serde_json::from_slice(&attach_out.stdout).expect("valid attach json");
    assert_eq!(attach_val["detached"], false);
    assert_eq!(attach_val["job"]["job_id"], job_id);
    assert_eq!(attach_val["job"]["state"], "completed");
    let events = attach_val["events"].as_array().expect("events array");
    assert!(
        events.iter().any(|ev| ev.get("DuplicatesReady").is_some()),
        "expected DuplicatesReady in attached job events: {events:?}"
    );

    // 6. Stop daemon via `broomie daemon stop --json`
    let stop_out = broomie_cmd_raw(home.path())
        .env("BROOMIE_DAEMON_SOCKET", &sock_path)
        .args(["daemon", "stop", "--json"])
        .output()
        .expect("run daemon stop");
    assert!(
        stop_out.status.success(),
        "daemon stop failed: {}",
        String::from_utf8_lossy(&stop_out.stderr)
    );
    let stop_val: Value = serde_json::from_slice(&stop_out.stdout).expect("valid stop json");
    assert_eq!(stop_val["running"], true);
    assert_eq!(stop_val["stopped"], true);
    assert_eq!(stop_val["accepted"], true);

    // 7. Verify daemon is no longer running (poll briefly for socket shutdown)
    let mut stopped_cleanly = false;
    for _ in 0..25 {
        let after_out = broomie_cmd_raw(home.path())
            .env("BROOMIE_DAEMON_SOCKET", &sock_path)
            .args(["daemon", "status", "--json"])
            .output()
            .expect("run daemon status after stop");
        if after_out.status.success() {
            let after_val: Value =
                serde_json::from_slice(&after_out.stdout).expect("valid status json");
            if after_val["running"] == false {
                stopped_cleanly = true;
                break;
            }
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    assert!(stopped_cleanly, "daemon should exit cleanly after stop");
}

#[test]
fn binary_daemon_start_warns_on_flag_mismatch() {
    let home = tempfile::tempdir().expect("tempdir");
    let sock_dir = tempfile::tempdir().expect("sock tempdir");
    let sock_path = daemon_endpoint_path(sock_dir.path());

    struct StopGuard<'a> {
        home: &'a std::path::Path,
        sock: &'a std::path::Path,
    }
    impl Drop for StopGuard<'_> {
        fn drop(&mut self) {
            drop(
                broomie_cmd_raw(self.home)
                    .env("BROOMIE_DAEMON_SOCKET", self.sock)
                    .args(["daemon", "stop", "--force", "--json"])
                    .output(),
            );
        }
    }
    let _guard = StopGuard {
        home: home.path(),
        sock: &sock_path,
    };

    // 1. Start daemon with --idle-timeout 300
    let start_out = broomie_cmd_raw(home.path())
        .env("BROOMIE_DAEMON_SOCKET", &sock_path)
        .args(["daemon", "start", "--idle-timeout", "300", "--json"])
        .output()
        .expect("run daemon start --idle-timeout 300");
    assert!(
        start_out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&start_out.stderr)
    );
    let start_val: Value = serde_json::from_slice(&start_out.stdout).expect("valid start json");
    assert_eq!(start_val["persistent"], false);
    assert_eq!(start_val["idle_timeout_secs"], 300);

    // 2. Calling `daemon start --no-idle-exit --embed-sentinel --json` warns on stderr and keeps stdout pure JSON
    let mismatch_out = broomie_cmd_raw(home.path())
        .env("BROOMIE_DAEMON_SOCKET", &sock_path)
        .args([
            "daemon",
            "start",
            "--no-idle-exit",
            "--embed-sentinel",
            "--json",
        ])
        .output()
        .expect("run daemon start with differing flags");
    assert!(mismatch_out.status.success());
    let mismatch_val: Value =
        serde_json::from_slice(&mismatch_out.stdout).expect("stdout must remain pure JSON");
    assert_eq!(mismatch_val["pid"], start_val["pid"]);
    let mismatch_stderr = String::from_utf8_lossy(&mismatch_out.stderr);
    assert!(
        mismatch_stderr.contains("Warning:")
            && mismatch_stderr.contains("--no-idle-exit")
            && mismatch_stderr.contains("--embed-sentinel"),
        "expected mismatch warning on stderr, got: {mismatch_stderr}"
    );

    // 3. Calling `daemon start --idle-timeout 60 --json` warns about --idle-timeout 60
    let timeout_out = broomie_cmd_raw(home.path())
        .env("BROOMIE_DAEMON_SOCKET", &sock_path)
        .args(["daemon", "start", "--idle-timeout", "60", "--json"])
        .output()
        .expect("run daemon start with differing idle-timeout");
    assert!(timeout_out.status.success());
    let _: Value = serde_json::from_slice(&timeout_out.stdout).expect("pure JSON");
    let timeout_stderr = String::from_utf8_lossy(&timeout_out.stderr);
    assert!(
        timeout_stderr.contains("--idle-timeout 60"),
        "expected idle-timeout mismatch warning, got: {timeout_stderr}"
    );

    // 4. Calling `daemon start --idle-timeout 300 --json` (matching flags) emits no warning
    let match_out = broomie_cmd_raw(home.path())
        .env("BROOMIE_DAEMON_SOCKET", &sock_path)
        .args(["daemon", "start", "--idle-timeout", "300", "--json"])
        .output()
        .expect("run daemon start with matching flags");
    assert!(match_out.status.success());
    let match_stderr = String::from_utf8_lossy(&match_out.stderr);
    assert!(
        !match_stderr.contains("Warning:"),
        "matching flags should not emit warning, got: {match_stderr}"
    );
}

#[test]
fn binary_v0_3_0_commands_end_to_end() {
    let home = tempfile::tempdir().expect("tempdir");
    let work = home.path().join("work");
    std::fs::create_dir_all(&work).expect("mkdir work");
    let payload = vec![b'Z'; 4096];
    let f1 = work.join("dup1.bin");
    let f2 = work.join("dup2.bin");
    std::fs::write(&f1, &payload).expect("write f1");
    std::fs::write(&f2, &payload).expect("write f2");

    // 1. analyze --save-snapshot, --list-snapshots, --diff, --export-ncdu (relative path), --delete-snapshot
    let save_out = broomie_cmd(home.path())
        .args([
            "analyze",
            &work.to_string_lossy(),
            "--save-snapshot",
            "baseline",
            "--json",
        ])
        .output()
        .expect("analyze save snapshot");
    assert!(
        save_out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&save_out.stderr)
    );
    let save_val: Value = serde_json::from_slice(&save_out.stdout).expect("save json");
    let snap_id = save_val["id"].as_str().expect("id");

    std::fs::write(work.join("added.bin"), vec![b'Y'; 8192]).expect("write added");

    let diff_out = broomie_cmd(home.path())
        .args(["analyze", "--diff", snap_id, "--json"])
        .output()
        .expect("analyze diff");
    assert!(diff_out.status.success());
    let diff_val: Value = serde_json::from_slice(&diff_out.stdout).expect("diff json");
    assert!(diff_val["net_delta_bytes"].as_i64().unwrap_or(0) > 0);

    let export_out = broomie_cmd(home.path())
        .current_dir(&work)
        .args([
            "analyze",
            &work.to_string_lossy(),
            "--export-ncdu",
            "./tree.ncdu.json",
            "--json",
        ])
        .output()
        .expect("analyze export ncdu");
    assert!(
        export_out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&export_out.stderr)
    );
    assert!(work.join("tree.ncdu.json").exists());

    let del_out = broomie_cmd(home.path())
        .args(["analyze", "--delete-snapshot", snap_id, "--json"])
        .output()
        .expect("analyze delete snapshot");
    assert!(del_out.status.success());
    let del_val: Value = serde_json::from_slice(&del_out.stdout).expect("del json");
    assert_eq!(del_val["deleted"], true);

    // 2. dupes --action hardlink -y --json merges inodes on real filesystem
    let dupes_out = broomie_cmd(home.path())
        .args([
            "dupes",
            &work.to_string_lossy(),
            "--min-size",
            "1K",
            "--action",
            "hardlink",
            "-y",
            "--json",
        ])
        .output()
        .expect("dupes hardlink");
    assert!(
        dupes_out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&dupes_out.stderr)
    );
    let dupes_val: Value = serde_json::from_slice(&dupes_out.stdout).expect("dupes json");
    assert_eq!(dupes_val["dedupe_execution"]["action"], "Hardlink");
    assert_eq!(dupes_val["dedupe_execution"]["succeeded_count"], 1);
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        assert_eq!(
            std::fs::metadata(&f1).expect("f1 meta").ino(),
            std::fs::metadata(&f2).expect("f2 meta").ino()
        );
    }

    // 3. Read-only v0.3.0 commands: smart, cloud summary, privacy domains, extensions list
    for args in [
        vec!["smart", "--json"],
        vec!["cloud", "summary", "--json"],
        vec!["privacy", "domains", "--json"],
        vec!["extensions", "list", "--json"],
    ] {
        let out = broomie_cmd(home.path())
            .args(&args)
            .output()
            .unwrap_or_else(|e| panic!("run {args:?}: {e}"));
        assert!(
            out.status.success(),
            "command {args:?} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let _: Value = serde_json::from_slice(&out.stdout)
            .unwrap_or_else(|e| panic!("invalid JSON for {args:?}: {e}"));
    }
}

#[test]
fn binary_v0_4_0_commands_end_to_end() {
    let home = tempfile::tempdir().expect("tempdir");
    let work = home.path().join("work");
    std::fs::create_dir_all(&work).expect("mkdir work");
    let sample = work.join("sample.txt");
    std::fs::write(&sample, b"hello broomie v0.4.0").expect("write sample");

    // 1. Read-only v0.4.0 commands emit valid JSON without creating unwanted errors
    for args in [
        vec!["dev", "models", "--json"],
        vec!["dev", "agent-storage", "--json"],
        vec!["dev", "git", "--root", &work.to_string_lossy(), "--json"],
        vec!["dev", "infra", "--json"],
        vec!["audit", "persistence", "--json"],
        vec!["audit", "secrets", "--max-files", "25", "--json"],
        vec!["audit", "permissions", "--json"],
        vec!["privacy", "traces", "--json"],
        vec!["sanitize", "probe", &sample.to_string_lossy(), "--json"],
        vec!["scrub", &sample.to_string_lossy(), "--inspect", "--json"],
    ] {
        let out = broomie_cmd(home.path())
            .args(&args)
            .output()
            .unwrap_or_else(|e| panic!("run {args:?}: {e}"));
        assert!(
            out.status.success(),
            "command {args:?} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let _: Value = serde_json::from_slice(&out.stdout)
            .unwrap_or_else(|e| panic!("invalid JSON for {args:?}: {e}"));
    }

    // 2. plan --out writes a verified CleanupPlan, and clean --apply-plan --verify-sha256 --dry-run succeeds
    let plan_file = work.join("cleanup-plan.json");
    let plan_out = broomie_cmd(home.path())
        .args([
            "plan",
            "--profile",
            "quick",
            "--mode",
            "trash",
            "--out",
            &plan_file.to_string_lossy(),
            "--json",
        ])
        .output()
        .expect("run broomie plan");
    assert!(
        plan_out.status.success(),
        "broomie plan failed: {}",
        String::from_utf8_lossy(&plan_out.stderr)
    );
    let plan_val: Value = serde_json::from_slice(&plan_out.stdout).expect("valid plan json");
    let sha = plan_val["plan_sha256"].as_str().expect("plan_sha256");
    assert_eq!(sha.len(), 64);
    assert!(plan_file.exists());

    let apply_dry = broomie_cmd(home.path())
        .args([
            "clean",
            "--apply-plan",
            &plan_file.to_string_lossy(),
            "--verify-sha256",
            sha,
            "--dry-run",
            "--json",
        ])
        .output()
        .expect("run broomie clean --apply-plan --dry-run");
    assert!(
        apply_dry.status.success(),
        "apply-plan --dry-run failed: {}",
        String::from_utf8_lossy(&apply_dry.stderr)
    );
    let apply_val: Value = serde_json::from_slice(&apply_dry.stdout).expect("valid apply json");
    assert_eq!(apply_val["mode"], "DryRun");

    // 3. Wrong SHA-256 fails closed
    let bad_sha = "0".repeat(64);
    let bad_apply = broomie_cmd(home.path())
        .args([
            "clean",
            "--apply-plan",
            &plan_file.to_string_lossy(),
            "--verify-sha256",
            &bad_sha,
            "--dry-run",
        ])
        .output()
        .expect("run broomie clean with bad sha");
    assert!(
        !bad_apply.status.success(),
        "mismatched --verify-sha256 must fail closed"
    );
}

fn build_synthetic_lost_fat32_disk_img() -> Vec<u8> {
    let mut disk = vec![0u8; 512 * 1024];
    let fat_off = 64 * 1024usize;
    let fat_len = 64 * 1024usize;
    let p = &mut disk[fat_off..fat_off + fat_len];
    p[11..13].copy_from_slice(&512u16.to_le_bytes()); // bytes per sector
    p[13] = 1; // sectors per cluster
    p[14..16].copy_from_slice(&32u16.to_le_bytes()); // reserved sectors
    p[16] = 1; // num FATs
    p[32..36].copy_from_slice(&128u32.to_le_bytes()); // total sectors
    p[36..40].copy_from_slice(&8u32.to_le_bytes()); // fat_sz_32
    p[44..48].copy_from_slice(&2u32.to_le_bytes()); // root cluster
    p[71..82].copy_from_slice(b"DOCS_FAT   ");
    p[82..90].copy_from_slice(b"FAT32   ");
    p[510] = 0x55;
    p[511] = 0xAA;

    // FAT entry cluster 2 = EOC
    let f_off = 32 * 512;
    p[f_off + 8..f_off + 12].copy_from_slice(&0x0FFF_FFFFu32.to_le_bytes());

    // Root dir at cluster 2 (data_off = 40 * 512)
    let root_off = 40 * 512;
    let payload = b"Recovered from virtual ScanLostPartition inside lost FAT32 partition!";
    let file_off = root_off + 512; // cluster 3
    p[file_off..file_off + payload.len()].copy_from_slice(payload);

    // Deleted short 8.3 entry in root dir: `\xE5OST    TXT` at cluster 3
    let mut ent = [0u8; 32];
    ent[0..11].copy_from_slice(b"\xE5OST    TXT");
    ent[11] = 0x20;
    ent[26..28].copy_from_slice(&3u16.to_le_bytes());
    ent[28..32].copy_from_slice(&(payload.len() as u32).to_le_bytes());
    p[root_off..root_off + 32].copy_from_slice(&ent);

    disk
}

#[test]
fn binary_v0_5_0_commands_end_to_end() {
    let home = tempfile::tempdir().expect("tempdir");
    let work = home.path().join("work");
    std::fs::create_dir_all(&work).expect("mkdir work");
    let sample_rs = work.join("main.rs");
    std::fs::write(&sample_rs, b"fn main() {}\n").expect("write sample.rs");

    // 1. analyze --breakdown --color-by type --json
    let analyze_out = broomie_cmd(home.path())
        .args([
            "analyze",
            &work.to_string_lossy(),
            "--breakdown",
            "--color-by",
            "type",
            "--json",
        ])
        .output()
        .expect("run analyze --breakdown --color-by type");
    assert!(
        analyze_out.status.success(),
        "analyze failed: {}",
        String::from_utf8_lossy(&analyze_out.stderr)
    );
    let analyze_val: Value =
        serde_json::from_slice(&analyze_out.stdout).expect("valid analyze json");
    assert!(analyze_val["volume_breakdown"].is_object());
    assert!(analyze_val["volume_breakdown"]["total_bytes"].is_u64());
    assert_eq!(analyze_val["color_by"], "ByType");
    assert!(analyze_val["colored_entries"].is_array());

    // 2. upgrade preview (read-only), confirmation refusal without -y, and --apply --dry-run
    let upgrade_preview = broomie_cmd(home.path())
        .args([
            "upgrade",
            "--manager",
            "cargo",
            "--min-age-days",
            "7",
            "--json",
        ])
        .output()
        .expect("run broomie upgrade --json");
    assert!(
        upgrade_preview.status.success(),
        "upgrade preview failed: {}",
        String::from_utf8_lossy(&upgrade_preview.stderr)
    );
    let upgrade_val: Value =
        serde_json::from_slice(&upgrade_preview.stdout).expect("valid upgrade json");
    assert!(upgrade_val["plan"]["items"].is_array());
    assert!(upgrade_val.get("apply_result").is_none());

    let upgrade_refuse = broomie_cmd(home.path())
        .args(["upgrade", "--apply", "--manager", "cargo"])
        .stdin(Stdio::null())
        .output()
        .expect("run broomie upgrade --apply non-interactive");
    assert!(
        !upgrade_refuse.status.success(),
        "upgrade --apply without -y or --dry-run must refuse non-interactively"
    );

    let upgrade_dry = broomie_cmd(home.path())
        .args([
            "upgrade",
            "--apply",
            "--dry-run",
            "--manager",
            "cargo",
            "--snapshot",
            "--json",
        ])
        .output()
        .expect("run broomie upgrade --apply --dry-run");
    assert!(
        upgrade_dry.status.success(),
        "upgrade --apply --dry-run failed: {}",
        String::from_utf8_lossy(&upgrade_dry.stderr)
    );
    let upgrade_dry_val: Value =
        serde_json::from_slice(&upgrade_dry.stdout).expect("valid upgrade dry-run json");
    assert_eq!(upgrade_dry_val["apply_result"]["dry_run"], true);

    // 3. bundle export (relative --out) & bundle diff (relative baseline)
    let bundle_export = broomie_cmd(home.path())
        .current_dir(&work)
        .args(["bundle", "export", "--out", "./bundle.json", "--json"])
        .output()
        .expect("run broomie bundle export");
    assert!(
        bundle_export.status.success(),
        "bundle export failed: {}",
        String::from_utf8_lossy(&bundle_export.stderr)
    );
    let bundle_val: Value =
        serde_json::from_slice(&bundle_export.stdout).expect("valid bundle export json");
    assert_eq!(bundle_val["schema_version"], 1);
    assert!(work.join("bundle.json").exists());

    let bundle_diff = broomie_cmd(home.path())
        .current_dir(&work)
        .args(["bundle", "diff", "./bundle.json", "--json"])
        .output()
        .expect("run broomie bundle diff");
    assert!(
        bundle_diff.status.success(),
        "bundle diff failed: {}",
        String::from_utf8_lossy(&bundle_diff.stderr)
    );
    let diff_val: Value =
        serde_json::from_slice(&bundle_diff.stdout).expect("valid bundle diff json");
    assert!(diff_val["added"].is_array());
    assert!(diff_val["removed"].is_array());
    assert!(diff_val["changed"].is_array());

    // 4. recover image --ddrescue --dry-run & recover partitions [--scan-partition]
    let disk_img = work.join("lost_fat32.img");
    std::fs::write(&disk_img, build_synthetic_lost_fat32_disk_img()).expect("write disk img");

    let dd_dry = broomie_cmd(home.path())
        .current_dir(&work)
        .args([
            "recover",
            "image",
            &disk_img.to_string_lossy(),
            "--out",
            "./rescued.img",
            "--ddrescue",
            "--retries",
            "1",
            "--skip-size",
            "4096",
            "--block-size",
            "4096",
            "--dry-run",
            "--json",
        ])
        .output()
        .expect("run recover image --ddrescue --dry-run");
    assert!(
        dd_dry.status.success(),
        "recover image --ddrescue --dry-run failed: {}",
        String::from_utf8_lossy(&dd_dry.stderr)
    );
    let dd_val: Value = serde_json::from_slice(&dd_dry.stdout).expect("valid ddrescue dry json");
    assert_eq!(dd_val["dry_run"], true);
    assert_eq!(dd_val["ddrescue"], true);
    let dd_map = std::path::PathBuf::from(dd_val["map_path"].as_str().expect("map_path"));
    assert_eq!(
        dd_map.file_name().and_then(|n| n.to_str()),
        Some("rescued.img.mapfile")
    );

    let parts_out = broomie_cmd(home.path())
        .args([
            "recover",
            "partitions",
            &disk_img.to_string_lossy(),
            "--scan-partition",
            "1",
            "--mode",
            "unused",
            "--json",
        ])
        .output()
        .expect("run recover partitions --scan-partition 1");
    assert!(
        parts_out.status.success(),
        "recover partitions failed: {}",
        String::from_utf8_lossy(&parts_out.stderr)
    );
    let parts_val: Value =
        serde_json::from_slice(&parts_out.stdout).expect("valid recover partitions json");
    assert!(
        !parts_val["read_only_notice"]
            .as_str()
            .unwrap_or("")
            .is_empty()
    );
    assert_eq!(parts_val["partitions"][0]["filesystem"], "FAT32");
    assert_eq!(parts_val["scanned_partition_index"], 1);
    assert!(parts_val["scan_result"]["summary"]["candidates"].is_array());

    // 5. telemetry bandwidth/sensors/boot & status --bandwidth --sensors --boot
    for args in [
        vec!["telemetry", "bandwidth", "--json"],
        vec!["telemetry", "sensors", "--json"],
        vec!["telemetry", "boot", "--json"],
        vec!["status", "--bandwidth", "--sensors", "--boot", "--json"],
    ] {
        let out = broomie_cmd(home.path())
            .args(&args)
            .output()
            .unwrap_or_else(|e| panic!("run {args:?}: {e}"));
        assert!(
            out.status.success(),
            "command {args:?} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let _: Value = serde_json::from_slice(&out.stdout)
            .unwrap_or_else(|e| panic!("invalid JSON for {args:?}: {e}"));
    }
}
