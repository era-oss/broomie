use std::ffi::OsStr;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use broomie_core::platform::{PlatformProfile, StandardPaths};
use broomie_core::storage::{AuditLogFilter, StorageDb};
use serde_json::Value;

mod isolated_scan_env;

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
    cmd.env("BROOMIE_NO_DAEMON", "1")
        .env("BROOMIE_NO_UPDATE_CHECK", "1")
        .env("BROOMIE_LANG", "en");
    isolated_scan_env::isolate_scan_roots(&mut cmd, home);
    cmd
}

#[test]
fn doctor_json_emits_pure_json_even_with_trace_logging_and_unwritable_state_dir() {
    let home = tempfile::tempdir().expect("tempdir");

    // 1. Standard isolated HOME with RUST_LOG=trace
    let out = broomie_cmd(home.path())
        .env("RUST_LOG", "trace")
        .args(["doctor", "--json"])
        .output()
        .expect("run broomie doctor --json");
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8(out.stdout).expect("utf8 stdout");
    let parsed: Value =
        serde_json::from_str(&stdout).expect("stdout must be pure JSON with no log lines");
    let profile: PlatformProfile =
        serde_json::from_value(parsed["platform"].clone()).expect("valid PlatformProfile schema");
    assert!(!profile.arch.is_empty());
    assert!(!profile.hostname.is_empty());

    // Block the actual state directory of a second isolated home, on every OS.
    let fallback_home = tempfile::tempdir().expect("fallback tempdir");
    let paths = StandardPaths::for_home(fallback_home.path().to_path_buf());
    std::fs::create_dir_all(paths.state_dir.parent().expect("state parent"))
        .expect("create state parent");
    std::fs::write(&paths.state_dir, b"not-a-directory").expect("write state blocker");
    let out_stderr_fallback = broomie_cmd(fallback_home.path())
        .env("RUST_LOG", "debug")
        .args(["doctor", "--json"])
        .output()
        .expect("run doctor --json with stderr log fallback");
    let stderr = String::from_utf8_lossy(&out_stderr_fallback.stderr);
    assert!(out_stderr_fallback.status.success(), "{stderr}");
    assert!(stderr.contains("broomie-cli session started"), "{stderr}");
    let fallback_stdout = String::from_utf8(out_stderr_fallback.stdout).expect("utf8");
    let parsed_fallback: Value = serde_json::from_str(&fallback_stdout)
        .expect("stdout must remain pure JSON even when log file fallback hits stderr");
    let _: PlatformProfile =
        serde_json::from_value(parsed_fallback["platform"].clone()).expect("PlatformProfile");
}

#[test]
fn non_interactive_clean_without_yes_refuses_permanent_shred_and_trash() {
    let home = tempfile::tempdir().expect("tempdir");
    let thumb_dir = home.path().join(".cache/thumbnails");
    std::fs::create_dir_all(&thumb_dir).expect("create thumb dir");
    let sample = thumb_dir.join("preserve.png");
    std::fs::write(&sample, b"precious-bytes").expect("write sample");

    for extra_args in [
        ["--permanent"].as_slice(),
        &["--shred"],
        &[],
        &["--permanent", "--json"],
    ] {
        let out = broomie_cmd(home.path())
            .args(["clean", "--only", "system.common"])
            .args(extra_args)
            .stdin(Stdio::null())
            .output()
            .expect("run broomie clean");

        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(2), "clean {extra_args:?}: {stderr}");
        assert!(
            stderr.contains("refusing non-interactive"),
            "expected confirmation refusal for clean {extra_args:?}: {stderr}"
        );
        assert!(
            sample.exists(),
            "file must NOT be deleted by `clean {extra_args:?}` without -y"
        );
        assert_eq!(
            std::fs::read(&sample).expect("read preserved file"),
            b"precious-bytes"
        );
    }
}

#[test]
fn report_since_24h_outputs_valid_json_table_and_markdown() {
    let home = tempfile::tempdir().expect("tempdir");
    let cache_dir = home.path().join(".cache");
    std::fs::create_dir_all(&cache_dir).expect("create cache dir");
    std::fs::write(cache_dir.join("seed.bin"), vec![7_u8; 4096]).expect("write seed");

    // Capture a real snapshot first so telemetry.db exists and has data
    let snap_out = broomie_cmd(home.path())
        .args(["radar", "snapshot", "--json"])
        .output()
        .expect("run radar snapshot");
    assert!(
        snap_out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&snap_out.stderr)
    );
    let snap_val: Value =
        serde_json::from_slice(&snap_out.stdout).expect("snapshot output is pure JSON");
    assert!(snap_val["snapshot_count"].as_u64().unwrap_or(0) >= 1);

    // 1. --since 24h --format json
    let json_out = broomie_cmd(home.path())
        .env("RUST_LOG", "debug")
        .args(["report", "--since", "24h", "--format", "json"])
        .output()
        .expect("run report json");
    assert!(
        json_out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&json_out.stderr)
    );
    let report_json: Value =
        serde_json::from_slice(&json_out.stdout).expect("report --format json must be pure JSON");
    assert!(report_json["generated_at"].as_str().is_some());
    assert!(report_json["since"].as_str().is_some());
    assert!(report_json["top_writers"].is_array());
    assert!(report_json["dir_growth"].is_array());
    assert!(report_json["total_growth_bytes"].as_i64().is_some());

    // 2. --since 24h --format table
    let table_out = broomie_cmd(home.path())
        .args(["report", "--since", "24h", "--format", "table"])
        .output()
        .expect("run report table");
    assert!(table_out.status.success());
    let table = String::from_utf8(table_out.stdout).expect("utf8 table");
    assert!(table.contains("Junk Radar Report"));
    assert!(table.contains("Net Directory Growth:"));
    assert!(table.contains("== Top Disk Writers =="));
    assert!(table.contains("== Directory Growth =="));

    // 3. --since 24h --format md
    let md_out = broomie_cmd(home.path())
        .args(["report", "--since", "24h", "--format", "md"])
        .output()
        .expect("run report md");
    assert!(md_out.status.success());
    let md = String::from_utf8(md_out.stdout).expect("utf8 md");
    assert!(md.contains("# Junk Radar Report"));
    assert!(md.contains("- **Since:**"));
    assert!(md.contains("## Top Disk Writers"));
    assert!(md.contains("## Directory Growth"));
}

#[test]
fn non_interactive_dev_clean_and_uninstall_refuse_without_yes() {
    let home = tempfile::tempdir().expect("tempdir");
    let proj_dir = home.path().join("myproj");
    let target_dir = proj_dir.join("target/debug");
    std::fs::create_dir_all(&target_dir).expect("create target dir");
    std::fs::write(proj_dir.join("Cargo.toml"), "[package]\nname=\"demo\"\n").expect("manifest");
    let artifact_file = target_dir.join("demo.bin");
    std::fs::write(&artifact_file, b"build-bytes").expect("write artifact");

    let dev_out = broomie_cmd(home.path())
        .args(["dev", "--idle-days", "0", "--all", "--clean"])
        .stdin(Stdio::null())
        .output()
        .expect("run dev --clean");
    let dev_stderr = String::from_utf8_lossy(&dev_out.stderr);
    assert_eq!(dev_out.status.code(), Some(2), "{dev_stderr}");
    assert!(
        dev_stderr.contains("refusing non-interactive"),
        "{dev_stderr}"
    );
    assert!(
        artifact_file.exists(),
        "dev --clean must not delete without -y"
    );

    // Nonexistent app exits cleanly without prompting
    let uninst_missing = broomie_cmd(home.path())
        .args(["uninstall", "nonexistent-app"])
        .stdin(Stdio::null())
        .output()
        .expect("run uninstall nonexistent-app");
    assert!(
        uninst_missing.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&uninst_missing.stderr)
    );
    let missing_stdout = String::from_utf8_lossy(&uninst_missing.stdout);
    assert!(
        missing_stdout.contains("No matching app or remnants found"),
        "unexpected stdout: {missing_stdout}"
    );

    // Existing remnant still refuses non-interactive uninstall without -y
    let remnant_dir = home.path().join(".config/demo-orphan-app");
    std::fs::create_dir_all(&remnant_dir).expect("create remnant dir");
    std::fs::write(remnant_dir.join("prefs.json"), b"{}").expect("write remnant file");
    let uninst_out = broomie_cmd(home.path())
        .args(["uninstall", "demo-orphan-app"])
        .stdin(Stdio::null())
        .output()
        .expect("run uninstall");
    assert!(!uninst_out.status.success());
    let stderr = String::from_utf8_lossy(&uninst_out.stderr);
    assert!(stderr.contains("refusing non-interactive"));
    assert!(
        remnant_dir.exists(),
        "uninstall must not delete remnants without -y"
    );
}

#[test]
fn mcp_binary_is_strictly_read_only_and_creates_no_db_or_log_files() {
    let home = tempfile::tempdir().expect("tempdir");
    let telemetry_db = home.path().join(".local/share/broomie/telemetry.db");
    let log_file = home.path().join(".local/state/broomie/broomie.log");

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

    for req in [
        r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"probe","version":"1.0"}}}"#,
        r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
        r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"broomie_system_health","arguments":{}}}"#,
        r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"broomie_system_health","arguments":{}}}"#,
        r#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"broomie_junk_report","arguments":{"since":"24h"}}}"#,
    ] {
        writeln!(stdin, "{req}").expect("write mcp req");
    }
    stdin.flush().expect("flush");
    drop(stdin);

    let mut lines = Vec::new();
    let mut line = String::new();
    while reader.read_line(&mut line).expect("read stdout") > 0 {
        lines.push(line.trim().to_string());
        line.clear();
    }

    let status = child.wait().expect("wait mcp");
    assert!(status.success());
    assert_eq!(lines.len(), 4);
    for l in &lines {
        let v: Value = serde_json::from_str(l).expect("valid JSON-RPC line");
        assert!(v.get("error").is_none(), "unexpected RPC error: {v}");
    }

    assert!(
        !telemetry_db.exists(),
        "broomie mcp must never create telemetry.db on disk"
    );
    assert!(
        !log_file.exists(),
        "broomie mcp must never create broomie.log on disk"
    );
}

#[test]
fn non_interactive_recover_destructive_subcommands_fail_closed_and_guard_overwrite() {
    let home = tempfile::tempdir().expect("tempdir");
    let work = tempfile::tempdir().expect("workdir");
    let existing_img = work.path().join("existing.img");
    std::fs::write(&existing_img, b"keep-existing-image").expect("write existing image");

    for args in [
        vec!["recover", "image", "/dev/null", "--out", "./fresh.img"],
        vec!["recover", "sessions", "delete", "missing-session"],
        vec![
            "recover",
            "export",
            "missing-session",
            "--dest",
            "./export-dir",
            "--ids",
            "1",
        ],
        vec![
            "recover",
            "trash",
            "--restore",
            "trash-item-1",
            "--dest",
            "./restore-dir",
        ],
        vec![
            "recover",
            "snapshots",
            "restore",
            "snapper:1",
            "notes.txt",
            "--dest",
            "./snap-dir",
        ],
    ] {
        let out = broomie_cmd(home.path())
            .current_dir(work.path())
            .args(&args)
            .stdin(Stdio::null())
            .output()
            .expect("run recover command");
        assert!(
            !out.status.success(),
            "expected non-zero exit for `{args:?}` without -y/--dry-run"
        );
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains("refusing non-interactive"),
            "expected non-interactive refusal for `{args:?}`, got stderr: {stderr}"
        );
    }

    // Existing --out refuses overwrite even with --yes when neither --force nor --map is given
    let overwrite_out = broomie_cmd(home.path())
        .current_dir(work.path())
        .args([
            "recover",
            "image",
            "/dev/null",
            "--out",
            "./existing.img",
            "--yes",
        ])
        .stdin(Stdio::null())
        .output()
        .expect("run recover image overwrite");
    assert!(!overwrite_out.status.success());
    let overwrite_stderr = String::from_utf8_lossy(&overwrite_out.stderr);
    assert!(
        overwrite_stderr.contains("refusing to overwrite"),
        "expected overwrite guard, got: {overwrite_stderr}"
    );
    assert_eq!(
        std::fs::read(&existing_img).expect("read preserved image"),
        b"keep-existing-image"
    );

    // Relative --out with --dry-run resolves against CWD cleanly without writing
    let dry_out = broomie_cmd(home.path())
        .current_dir(work.path())
        .args([
            "recover",
            "image",
            "/dev/null",
            "--out",
            "./planned.img",
            "--dry-run",
            "--json",
        ])
        .stdin(Stdio::null())
        .output()
        .expect("run recover image dry-run");
    assert!(
        dry_out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&dry_out.stderr)
    );
    let parsed: Value = serde_json::from_slice(&dry_out.stdout).expect("valid dry-run json");
    assert_eq!(parsed["dry_run"], true);
    let actual_image_path = PathBuf::from(
        parsed["image_path"]
            .as_str()
            .expect("image_path string in dry-run json"),
    );
    assert_eq!(
        actual_image_path.file_name().and_then(|n| n.to_str()),
        Some("planned.img")
    );
    let actual_parent = actual_image_path.parent().expect("image_path parent");
    assert_eq!(
        std::fs::canonicalize(actual_parent).expect("canonicalize actual parent"),
        std::fs::canonicalize(work.path()).expect("canonicalize work dir"),
    );
    assert!(!work.path().join("planned.img").exists());
}

#[test]
fn dry_run_commands_never_mutate_sqlite_audit_logs() {
    let home = tempfile::tempdir().expect("tempdir");
    let thumbs = home.path().join(".cache/thumbnails");
    let downloads = home.path().join("Downloads");
    let target_debug = home.path().join("demo-proj/target/debug");
    std::fs::create_dir_all(&thumbs).expect("mkdir thumbs");
    std::fs::create_dir_all(&downloads).expect("mkdir downloads");
    std::fs::create_dir_all(&target_debug).expect("mkdir target");
    std::fs::write(thumbs.join("thumb.png"), vec![1u8; 1024]).expect("write thumb");
    std::fs::write(downloads.join("pkg.dmg"), vec![2u8; 2048]).expect("write dmg");
    std::fs::write(
        home.path().join("demo-proj/Cargo.toml"),
        "[package]\nname=\"demo\"\n",
    )
    .expect("write Cargo.toml");
    std::fs::write(target_debug.join("demo.bin"), vec![3u8; 1024]).expect("write bin");

    // Exercise dry runs against a real migrated database without an unrelated CLI snapshot.
    let db_path = StandardPaths::for_home(home.path().to_path_buf()).broomie_telemetry_db();
    drop(StorageDb::open(&db_path).expect("create telemetry database"));

    for (args, target) in [
        (
            vec!["clean", "--only", "system.common", "--dry-run", "--json"],
            Some("thumbnails"),
        ),
        (
            vec![
                "dev",
                "--idle-days",
                "0",
                "--all",
                "--clean",
                "--dry-run",
                "--json",
            ],
            Some("target"),
        ),
        (
            vec!["installers", "--clean", "--dry-run", "--json"],
            Some("pkg.dmg"),
        ),
        (vec!["agents", "reap", "--dry-run", "--json"], None),
    ] {
        let out = broomie_cmd(home.path())
            .args(&args)
            .stdin(Stdio::null())
            .output()
            .expect("run dry-run command");
        assert!(
            out.status.success(),
            "dry-run `{args:?}` failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let report: Value =
            serde_json::from_slice(&out.stdout).expect("dry-run --json must emit pure valid JSON");
        if let Some(target) = target {
            assert_eq!(report["mode"], "DryRun");
            let outcomes = report["outcomes"].as_array().expect("cleanup outcomes");
            assert!(
                outcomes.iter().any(|item| {
                    let name = item["path"]
                        .as_str()
                        .and_then(|path| Path::new(path).file_name());
                    name == Some(OsStr::new(target)) && item["outcome"] == "DryRun"
                }),
                "dry-run `{args:?}` did not preview {target}: {report}"
            );
        } else {
            assert_eq!(report["dry_run"], true);
            assert_eq!(report["reaped_pids"].as_array().map(Vec::len), Some(0));
        }
        let db = StorageDb::open_read_only(&db_path)
            .expect("open telemetry database")
            .expect("telemetry database still exists");
        assert_eq!(
            db.count_audit_logs_filtered(&AuditLogFilter::default())
                .expect("count audit rows"),
            0,
            "dry-run `{args:?}` must never write audit rows to SQLite"
        );
    }
    assert!(thumbs.join("thumb.png").is_file());
    assert!(downloads.join("pkg.dmg").is_file());
    assert!(target_debug.join("demo.bin").is_file());
}
