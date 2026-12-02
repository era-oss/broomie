use std::io::{BufRead, BufReader, Write};
use std::process::{Command, Stdio};

use serde_json::Value;

fn broomie_cmd(home: &std::path::Path) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_broomie"));
    cmd.env("HOME", home)
        .env("XDG_CONFIG_HOME", home.join(".config"))
        .env("XDG_DATA_HOME", home.join(".local/share"))
        .env("XDG_CACHE_HOME", home.join(".cache"))
        .env("XDG_STATE_HOME", home.join(".local/state"));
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

    let mut child = broomie_cmd(home.path())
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
    assert_eq!(tools.len(), 9, "expected exactly 9 MCP tools: {tools:?}");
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
