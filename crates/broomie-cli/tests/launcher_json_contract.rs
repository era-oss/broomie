#![allow(clippy::expect_used)]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use serde_json::Value;

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .expect("crates/broomie-cli sits two levels below workspace root")
        .to_path_buf()
}

fn broomie_cmd(home: &Path) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_broomie"));
    // Pin the daemon socket to a path inside the throwaway home: `daemon status` probes the real
    // endpoint even under `BROOMIE_NO_DAEMON`, and a developer's live daemon would otherwise leak
    // into the `running: false` contract assertions.
    #[cfg(unix)]
    let socket = home.join(".broomie-test-daemon/daemon.sock");
    #[cfg(windows)]
    let socket = PathBuf::from(r"\\.\pipe\broomie-test-launcher-json-contract");
    cmd.env("BROOMIE_HOME", home)
        .env("HOME", home)
        .env("USERPROFILE", home)
        .env("XDG_CONFIG_HOME", home.join(".config"))
        .env("XDG_DATA_HOME", home.join(".local/share"))
        .env("XDG_CACHE_HOME", home.join(".cache"))
        .env("XDG_STATE_HOME", home.join(".local/state"))
        .env("BROOMIE_DAEMON_SOCKET", socket)
        .env("BROOMIE_NO_DAEMON", "1")
        .env("BROOMIE_NO_UPDATE_CHECK", "1");
    cmd
}

fn run_json(home: &Path, args: &[&str]) -> Value {
    let out = broomie_cmd(home)
        .args(args)
        .output()
        .unwrap_or_else(|e| panic!("failed to run broomie {args:?}: {e}"));
    assert!(
        out.status.success(),
        "broomie {args:?} failed ({:?}):\nstdout: {}\nstderr: {}",
        out.status,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    serde_json::from_slice(&out.stdout).unwrap_or_else(|e| {
        panic!(
            "invalid JSON from broomie {args:?}: {e}\nstdout: {}",
            String::from_utf8_lossy(&out.stdout)
        )
    })
}

#[test]
fn contract_smart_care_json_schema() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let home = tmp.path().join("home");
    fs::create_dir_all(&home).expect("mkdir home");

    let care = run_json(&home, &["care", "--json"]);
    assert!(care["safe_clean_items"].is_array());
    assert!(care["safe_reclaimable_bytes"].is_u64());
    assert!(care["skipped_non_safe_count"].is_u64());
    assert!(care["optimizations"].is_object());
    assert!(care["agent_anomalies"].is_u64());
    assert!(care["hygiene_count"].is_u64());
    assert!(care["duration_ms"].is_u64());
    if !care["pre_health"].is_null() {
        assert!(care["pre_health"]["score"].is_u64());
        assert!(care["pre_health"]["grade"].is_string());
        assert!(care["pre_health"]["warnings"].is_array());
    }
}

#[test]
fn contract_space_lens_analyze_json_schema() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let home = tmp.path().join("home");
    let target = tmp.path().join("scan_root");
    fs::create_dir_all(target.join("nested")).expect("mkdir scan_root");
    fs::write(target.join("nested/sample.bin"), vec![0xAAu8; 4096]).expect("write sample");

    let lens = run_json(
        &home,
        &[
            "analyze",
            target.to_str().expect("utf8 path"),
            "--top",
            "10",
            "--json",
        ],
    );
    assert!(lens["root"].is_string());
    assert!(lens["basis"].is_string());
    assert!(lens["disk_tree"].is_object());
    assert!(lens["disk_tree"]["name"].is_string());
    assert!(lens["disk_tree"]["path"].is_string());
    assert!(lens["disk_tree"]["size_bytes"].is_u64());
    assert!(lens["disk_tree"]["apparent_bytes"].is_u64());
    assert!(lens["disk_tree"]["file_count"].is_u64());
    assert!(lens["disk_tree"]["dir_count"].is_u64());
    assert!(lens["disk_tree"]["is_dir"].is_boolean());
    assert!(lens["disk_tree"]["children"].is_array());
    assert!(lens["large_files"].is_array());
    assert!(lens["hidden_space_insights"].is_array());
}

#[test]
fn contract_uninstall_and_dev_purge_json_schema() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let home = tmp.path().join("home");
    fs::create_dir_all(&home).expect("mkdir home");

    let uninstall = run_json(&home, &["uninstall", "--json"]);
    assert!(uninstall["apps"].is_array());
    assert!(uninstall["remnants"].is_array());
    if let Some(first_app) = uninstall["apps"].as_array().and_then(|a| a.first()) {
        assert!(first_app["name"].is_string());
        assert!(first_app["identifier"].is_string());
        assert!(first_app["source"].is_string());
    }

    let dev = run_json(&home, &["dev", "--json"]);
    assert_eq!(dev["profile"], "Dev");
    assert!(dev["items"].is_array());
    assert!(dev["total_bytes"].is_u64());
    assert!(dev["selected_bytes"].is_u64());
    assert!(dev["duration_ms"].is_u64());
}

#[test]
fn contract_ai_burn_status_and_system_health_json_schema() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let home = tmp.path().join("home");
    fs::create_dir_all(&home).expect("mkdir home");

    let usage = run_json(&home, &["agents", "usage", "--json"]);
    assert!(usage["totals"].is_object());
    assert!(usage["totals"]["input_tokens"].is_u64());
    assert!(usage["totals"]["output_tokens"].is_u64());
    assert!(usage["totals"]["cache_create_tokens"].is_u64());
    assert!(usage["totals"]["cache_read_tokens"].is_u64());
    assert!(usage["totals"]["total_tokens"].is_u64());
    assert!(usage["totals"]["prompt_cache_hit_ratio_pct"].is_number());
    assert!(usage["totals"]["estimated_usd"].is_number());
    assert!(usage["rolling_window"].is_object());
    assert!(usage["rolling_window"]["window_hours"].is_u64());
    assert!(usage["rolling_window"]["window_tokens"].is_u64());
    assert!(usage["rolling_window"]["window_usd"].is_number());
    assert!(usage["rolling_window"]["burn_rate_usd_per_hour"].is_number());
    assert!(usage["rolling_window"]["burn_rate_tokens_per_min"].is_number());
    assert!(usage["by_harness"].is_array());
    assert!(usage["statusline_compact"].is_string());

    let statusline = run_json(&home, &["agents", "usage", "--statusline", "--json"]);
    assert!(statusline["statusline_compact"].is_string());
    assert!(statusline["totals"]["estimated_usd"].is_number());
    assert!(statusline["rolling_window"]["burn_rate_usd_per_hour"].is_number());

    let sys = run_json(&home, &["status", "--json"]);
    assert!(sys["health"]["score"].is_u64());
    assert!(sys["health"]["grade"].is_string());
    assert!(sys["health"]["factors"].is_array());
    assert!(sys["health"]["warnings"].is_array());
    assert!(sys["resources"]["cpu_total_percent"].is_number());
    assert!(sys["resources"]["mem_used_bytes"].is_u64());
    assert!(sys["resources"]["mem_total_bytes"].is_u64());
    assert!(sys["agent_anomalies"].is_u64());
    assert!(sys["network"].is_array());

    let daemon = run_json(&home, &["daemon", "status", "--json"]);
    assert_eq!(daemon["running"], false);
    assert!(daemon["status"].is_null());

    let doctor = run_json(&home, &["doctor", "--json"]);
    assert!(doctor["platform"]["os"].is_object() || doctor["platform"]["os"].is_string());
    assert!(doctor["paths"]["home"].is_string());
    assert!(doctor["config_path"].is_string());
}

#[test]
fn contract_integrations_context_menu_cli_roundtrip() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let home = tmp.path().join("home");
    fs::create_dir_all(&home).expect("mkdir home");

    let initial = run_json(&home, &["integrations", "context-menu", "status", "--json"]);
    assert!(initial["os"].is_string());
    assert_eq!(initial["installed"], false);
    assert_eq!(initial["dry_run"], false);
    assert!(initial["broomie_exe"].is_string());
    assert!(initial["targets"].as_array().is_some_and(|t| !t.is_empty()));

    let dry = run_json(
        &home,
        &[
            "integrations",
            "context-menu",
            "install",
            "--dry-run",
            "--json",
        ],
    );
    assert_eq!(dry["dry_run"], true);
    assert_eq!(dry["installed"], true);

    let after_dry = run_json(&home, &["integrations", "context-menu", "status", "--json"]);
    assert_eq!(after_dry["installed"], false);

    let installed = run_json(
        &home,
        &["integrations", "context-menu", "install", "--json"],
    );
    assert_eq!(installed["dry_run"], false);
    assert_eq!(installed["installed"], true);
    for target in installed["targets"].as_array().expect("targets array") {
        assert_eq!(target["installed"], true);
        assert!(target["backend"].is_string());
        assert!(target["action"].is_string());
        assert!(target["location"].is_string());
    }

    let uninstalled = run_json(
        &home,
        &["integrations", "context-menu", "uninstall", "--json"],
    );
    assert_eq!(uninstalled["installed"], false);
}

#[test]
fn launcher_plugin_manifests_and_desktop_files_are_valid() {
    let root = repo_root();

    let raycast_raw =
        fs::read_to_string(root.join("integrations/raycast/package.json")).expect("raycast pkg");
    let raycast: Value = serde_json::from_str(&raycast_raw).expect("valid raycast JSON");
    assert_eq!(raycast["name"], "broomie");
    let cmds = raycast["commands"].as_array().expect("raycast commands");
    assert_eq!(cmds.len(), 6);
    for expected in [
        "smart-care",
        "space-lens",
        "uninstall-app",
        "dev-purge",
        "ai-burn-status",
        "system-health",
    ] {
        assert!(
            cmds.iter().any(|c| c["name"] == expected),
            "raycast package.json missing command {expected}"
        );
        assert!(
            root.join(format!("integrations/raycast/src/{expected}.tsx"))
                .is_file(),
            "missing raycast command source {expected}.tsx"
        );
    }

    let pt_raw = fs::read_to_string(root.join("integrations/powertoys-run/plugin.json"))
        .expect("powertoys plugin.json");
    let pt: Value = serde_json::from_str(&pt_raw).expect("valid powertoys JSON");
    assert_eq!(pt["ActionKeyword"], "br");
    assert_eq!(pt["Name"], "Broomie");

    let alfred_plist =
        fs::read_to_string(root.join("integrations/alfred/info.plist")).expect("alfred info.plist");
    let parsed_plist =
        broomie_core::platform::plist::parse_plist_str(&alfred_plist).expect("valid alfred plist");
    assert_eq!(
        parsed_plist
            .as_dict()
            .and_then(|d| d.get("bundleid"))
            .and_then(|v| v.as_str()),
        Some("dev.broomie.alfred")
    );

    let desktop =
        fs::read_to_string(root.join("integrations/linux-launchers/broomie-actions.desktop"))
            .expect("linux desktop actions");
    assert!(desktop.contains("[Desktop Entry]"));
    assert!(
        desktop.contains(
            "Actions=smart-care;space-lens;uninstall-app;dev-purge;ai-burn;system-health;"
        )
    );
}
