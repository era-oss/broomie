#![allow(clippy::expect_used)]

use std::fs;
use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};

use serde_json::{Value, json};

fn broomie_cmd(home: &Path) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_broomie"));
    cmd.env("BROOMIE_HOME", home)
        .env("HOME", home)
        .env("USERPROFILE", home)
        .env("XDG_CONFIG_HOME", home.join(".config"))
        .env("XDG_DATA_HOME", home.join(".local/share"))
        .env("XDG_CACHE_HOME", home.join(".cache"))
        .env("XDG_STATE_HOME", home.join(".local/state"))
        .env("BROOMIE_NO_DAEMON", "1")
        .env("BROOMIE_NO_UPDATE_CHECK", "1")
        .env("NO_COLOR", "1");
    cmd
}

#[test]
fn binary_mcp_profile_core_filters_tools_and_writes_zero_files() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let home = tmp.path().join("home");
    fs::create_dir_all(&home).expect("mkdir home");

    let mut child = broomie_cmd(&home)
        .args(["mcp", "--profile", "core"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn broomie mcp --profile core");

    {
        let stdin = child.stdin.as_mut().expect("stdin");
        let msgs = [
            json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2025-06-18",
                    "capabilities": {},
                    "clientInfo": { "name": "cli-test", "version": "1.0" }
                }
            }),
            json!({ "jsonrpc": "2.0", "method": "notifications/initialized" }),
            json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/list" }),
            json!({
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": { "name": "broomie_list_agents", "arguments": {} }
            }),
        ];
        for m in msgs {
            writeln!(stdin, "{m}").expect("write json line");
        }
    }

    let output = child.wait_with_output().expect("wait mcp");
    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8(output.stdout).expect("utf8");
    let lines: Vec<Value> = stdout
        .lines()
        .map(|l| serde_json::from_str(l).expect("valid json line"))
        .collect();
    assert_eq!(lines.len(), 3);
    assert_eq!(
        lines[1]["result"]["tools"].as_array().map(Vec::len),
        Some(12)
    );
    assert_eq!(lines[2]["result"]["isError"], true);
    assert!(!home.join(".local/share/broomie").exists());
    assert!(!home.join(".local/state/broomie").exists());
}

#[test]
fn binary_mcp_install_dry_run_install_and_uninstall_roundtrip() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let home = tmp.path().join("home");
    fs::create_dir_all(home.join(".cursor")).expect("mkdir .cursor");
    fs::create_dir_all(home.join(".codex")).expect("mkdir .codex");

    let cursor_cfg = home.join(".cursor/mcp.json");
    fs::write(
        &cursor_cfg,
        serde_json::to_string_pretty(&json!({
            "mcpServers": {
                "existing": { "command": "node", "args": ["srv.js"] }
            }
        }))
        .expect("json"),
    )
    .expect("write cursor");

    let codex_cfg = home.join(".codex/config.toml");
    fs::write(
        &codex_cfg,
        "[mcp_servers.existing]\ncommand = \"node\"\nargs = [\"srv.js\"]\n",
    )
    .expect("write codex");

    // 1. Dry-run JSON
    let dry = broomie_cmd(&home)
        .args([
            "--json",
            "mcp",
            "install",
            "--client",
            "all",
            "--profile",
            "dev",
            "--dry-run",
        ])
        .output()
        .expect("mcp install dry-run");
    assert!(
        dry.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&dry.stderr)
    );
    let dry_val: Value = serde_json::from_slice(&dry.stdout).expect("dry json");
    assert_eq!(dry_val["dry_run"], true);
    assert_eq!(dry_val["profile"], "dev");
    assert!(!home.join(".local/share/broomie/backups/mcp").exists());

    // 2. Real install
    let install = broomie_cmd(&home)
        .args([
            "--json",
            "mcp",
            "install",
            "--client",
            "all",
            "--profile",
            "dev",
        ])
        .output()
        .expect("mcp install");
    assert!(
        install.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&install.stderr)
    );
    let install_val: Value = serde_json::from_slice(&install.stdout).expect("install json");
    assert_eq!(install_val["dry_run"], false);

    let cursor_parsed: Value =
        serde_json::from_str(&fs::read_to_string(&cursor_cfg).expect("read cursor"))
            .expect("parse cursor");
    assert!(cursor_parsed["mcpServers"]["existing"].is_object());
    assert_eq!(
        cursor_parsed["mcpServers"]["broomie"]["args"],
        json!(["mcp", "--profile", "dev"])
    );

    // 3. Uninstall cursor only
    let uninstall = broomie_cmd(&home)
        .args([
            "--json",
            "mcp",
            "install",
            "--client",
            "cursor",
            "--uninstall",
        ])
        .output()
        .expect("mcp uninstall");
    assert!(
        uninstall.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&uninstall.stderr)
    );
    let cursor_after: Value =
        serde_json::from_str(&fs::read_to_string(&cursor_cfg).expect("read cursor"))
            .expect("parse cursor");
    assert!(cursor_after["mcpServers"]["existing"].is_object());
    assert!(cursor_after["mcpServers"].get("broomie").is_none());

    // 4. Human-readable dry-run
    let human = broomie_cmd(&home)
        .args([
            "mcp",
            "install",
            "--client",
            "cursor",
            "--profile",
            "security",
            "--dry-run",
        ])
        .output()
        .expect("mcp install human dry-run");
    assert!(human.status.success());
    let human_stdout = String::from_utf8_lossy(&human.stdout);
    assert!(human_stdout.contains("--profile security"));
}
