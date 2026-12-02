mod cli;
mod commands;
mod output;

use std::fs::OpenOptions;
use std::path::Path;
use std::sync::{Arc, Mutex};

use broomie_core::RealCoreBackend;
use broomie_core::platform::StandardPaths;
use clap::{CommandFactory, Parser};
use miette::IntoDiagnostic;
use tracing_subscriber::EnvFilter;

use crate::cli::{Cli, Commands};
use crate::commands::execute_cli;

fn init_tracing(paths: Option<&StandardPaths>, stderr_only: bool) {
    if !stderr_only
        && let Some(p) = paths
        && let Some(file) = try_open_log_file(&p.broomie_log_file())
    {
        let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
        if tracing_subscriber::fmt()
            .with_env_filter(filter)
            .with_writer(Mutex::new(file))
            .with_ansi(false)
            .try_init()
            .is_err()
        {
            // Subscriber already initialized; ignore.
        }
        return;
    }

    // Fallback to stderr only (never stdout, preserving --json, TUI, and MCP stdio).
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("warn"));
    if tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(std::io::stderr)
        .try_init()
        .is_err()
    {
        // Subscriber already initialized; ignore.
    }
}

fn try_open_log_file(log_path: &Path) -> Option<std::fs::File> {
    if let Some(parent) = log_path.parent()
        && !parent.as_os_str().is_empty()
        && std::fs::create_dir_all(parent).is_err()
    {
        return None;
    }
    OpenOptions::new()
        .create(true)
        .append(true)
        .open(log_path)
        .ok()
}

#[tokio::main]
async fn main() -> miette::Result<()> {
    let cli = Cli::parse();

    if let Some(Commands::Completions(args)) = cli.command {
        let mut cmd = Cli::command();
        let mut stdout = std::io::stdout();
        clap_complete::generate(args.shell, &mut cmd, "broomie", &mut stdout);
        return Ok(());
    }

    let is_mcp = matches!(cli.command, Some(Commands::Mcp));
    let paths = if is_mcp {
        None
    } else {
        StandardPaths::resolve().ok()
    };
    init_tracing(paths.as_ref(), is_mcp);

    let backend: Arc<dyn broomie_core::CoreBackend> = if is_mcp {
        Arc::new(RealCoreBackend::new_read_only().into_diagnostic()?)
    } else {
        Arc::new(RealCoreBackend::new().into_diagnostic()?)
    };
    let mut stdout = std::io::stdout();
    execute_cli(cli, backend, &mut stdout).await
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;
    use std::sync::Arc;

    use broomie_core::{CoreBackend, MockCoreBackend};
    use clap::Parser;

    use crate::cli::{Cli, parse_duration_hours, parse_human_size};
    use crate::commands::{
        ConfirmPolicy, execute_cli, execute_cli_with_confirm, parse_confirmation_answer,
    };

    fn mock_backend() -> Arc<dyn CoreBackend> {
        Arc::new(MockCoreBackend::new())
    }

    #[test]
    fn parse_human_size_handles_units_and_errors() {
        assert_eq!(parse_human_size("1024").expect("bytes"), 1024);
        assert_eq!(parse_human_size("512B").expect("B"), 512);
        assert_eq!(parse_human_size("512K").expect("K"), 512 * 1024);
        assert_eq!(parse_human_size("512kib").expect("KiB"), 512 * 1024);
        assert_eq!(parse_human_size("100M").expect("M"), 100 * 1024 * 1024);
        assert_eq!(parse_human_size("100MB").expect("MB"), 100_000_000);
        assert_eq!(parse_human_size("1G").expect("G"), 1024 * 1024 * 1024);
        assert_eq!(parse_human_size("2TiB").expect("TiB"), 2 * 1024_u64.pow(4));
        assert!(parse_human_size("").is_err());
        assert!(parse_human_size("abc").is_err());
        assert!(parse_human_size("10Z").is_err());
    }

    #[test]
    fn parse_duration_hours_handles_units_and_errors() {
        assert_eq!(parse_duration_hours("24h").expect("24h"), 24);
        assert_eq!(parse_duration_hours("7d").expect("7d"), 168);
        assert_eq!(parse_duration_hours("30d").expect("30d"), 720);
        assert_eq!(parse_duration_hours("2w").expect("2w"), 336);
        assert_eq!(parse_duration_hours("48").expect("48"), 48);
        assert!(parse_duration_hours("0d").is_err());
        assert!(parse_duration_hours("-5h").is_err());
        assert!(parse_duration_hours("7x").is_err());
    }

    #[test]
    fn confirmation_answer_parsing() {
        assert!(parse_confirmation_answer("y\n"));
        assert!(parse_confirmation_answer("YES"));
        assert!(!parse_confirmation_answer("n"));
        assert!(!parse_confirmation_answer(""));
    }

    #[tokio::test]
    async fn doctor_human_and_json() {
        let backend = mock_backend();

        let cli_human = Cli::try_parse_from(["broomie", "doctor"]).expect("parse");
        let mut out = Vec::new();
        execute_cli(cli_human, backend.clone(), &mut out)
            .await
            .expect("doctor");
        let text = String::from_utf8(out).expect("utf8");
        assert!(text.contains("broomie doctor"));
        assert!(text.contains("x86_64"));
        assert!(text.contains("Pacman"));

        let cli_json = Cli::try_parse_from(["broomie", "doctor", "--json"]).expect("parse");
        let mut out_json = Vec::new();
        execute_cli(cli_json, backend, &mut out_json)
            .await
            .expect("doctor json");
        let val: serde_json::Value = serde_json::from_slice(&out_json).expect("valid json");
        assert_eq!(val["platform"]["arch"], "x86_64");
        assert!(val["config_path"].as_str().is_some());
    }

    #[tokio::test]
    async fn scan_all_profiles_json_and_human() {
        let backend = mock_backend();

        for profile in ["quick", "dev", "deep"] {
            let cli = Cli::try_parse_from(["broomie", "scan", "--profile", profile, "--json"])
                .expect("parse");
            let mut out = Vec::new();
            execute_cli(cli, backend.clone(), &mut out)
                .await
                .expect("scan");
            let val: serde_json::Value = serde_json::from_slice(&out).expect("valid json");
            assert!(val["items"].is_array());
            assert!(val["total_bytes"].as_u64().unwrap_or(0) > 0);
        }

        let cli_human =
            Cli::try_parse_from(["broomie", "scan", "--profile", "dev"]).expect("parse");
        let mut out = Vec::new();
        execute_cli(cli_human, backend, &mut out)
            .await
            .expect("scan human");
        let text = String::from_utf8(out).expect("utf8");
        assert!(text.contains("Scan Summary"));
        assert!(text.contains("Stale 34d"));
    }

    #[tokio::test]
    async fn clean_dry_run_yes_only_and_refusal() {
        let backend = mock_backend();

        // Dry run works without -y
        let cli_dry =
            Cli::try_parse_from(["broomie", "clean", "--dry-run", "--json"]).expect("parse");
        let mut out = Vec::new();
        execute_cli_with_confirm(
            cli_dry,
            backend.clone(),
            &ConfirmPolicy::RefuseNonInteractive,
            &mut out,
        )
        .await
        .expect("dry run");
        let val: serde_json::Value = serde_json::from_slice(&out).expect("json");
        assert_eq!(val["mode"], "DryRun");
        assert!(val["succeeded_count"].as_u64().unwrap_or(0) > 0);

        // Non-interactive permanent delete without -y must refuse
        let cli_perm_no_y =
            Cli::try_parse_from(["broomie", "clean", "--permanent"]).expect("parse");
        let mut out_refused = Vec::new();
        let err = execute_cli_with_confirm(
            cli_perm_no_y,
            backend.clone(),
            &ConfirmPolicy::RefuseNonInteractive,
            &mut out_refused,
        )
        .await
        .expect_err("must refuse non-interactive permanent without -y");
        assert!(err.to_string().contains("refusing non-interactive"));

        // User confirming interactive prompt succeeds
        let cli_confirmed = Cli::try_parse_from(["broomie", "clean", "--json"]).expect("parse");
        let mut out_confirmed = Vec::new();
        execute_cli_with_confirm(
            cli_confirmed,
            backend.clone(),
            &ConfirmPolicy::AlwaysYes,
            &mut out_confirmed,
        )
        .await
        .expect("always yes");
        let val_confirmed: serde_json::Value =
            serde_json::from_slice(&out_confirmed).expect("json");
        assert_eq!(val_confirmed["mode"], "Trash");

        // User declining interactive prompt aborts cleanly
        let cli_declined = Cli::try_parse_from(["broomie", "clean"]).expect("parse");
        let mut out_declined = Vec::new();
        let err = execute_cli_with_confirm(
            cli_declined,
            backend.clone(),
            &ConfirmPolicy::AlwaysNo,
            &mut out_declined,
        )
        .await
        .expect_err("should abort");
        assert!(err.to_string().contains("aborted"));

        // --only with -y and --shred targets specific IDs
        let cli_only = Cli::try_parse_from([
            "broomie",
            "clean",
            "--shred",
            "--only",
            "browser.firefox:cache2,dev.rust:cargo_cache",
            "-y",
            "--json",
        ])
        .expect("parse");
        let mut out_only = Vec::new();
        execute_cli(cli_only, backend, &mut out_only)
            .await
            .expect("clean only");
        let val_only: serde_json::Value = serde_json::from_slice(&out_only).expect("json");
        assert_eq!(val_only["mode"], "Shred");
        assert_eq!(val_only["succeeded_count"], 2);
    }

    #[tokio::test]
    async fn dev_scan_and_clean() {
        let backend = mock_backend();

        let cli_scan =
            Cli::try_parse_from(["broomie", "dev", "--idle-days", "10", "--all", "--json"])
                .expect("parse");
        let mut out = Vec::new();
        execute_cli(cli_scan, backend.clone(), &mut out)
            .await
            .expect("dev scan");
        let val: serde_json::Value = serde_json::from_slice(&out).expect("json");
        let items = val["items"].as_array().expect("items array");
        assert!(items.iter().any(|i| i["id"] == "dev.project:recent_node"));

        let cli_clean = Cli::try_parse_from(["broomie", "dev", "--clean", "--dry-run", "--json"])
            .expect("parse");
        let mut out_clean = Vec::new();
        execute_cli(cli_clean, backend, &mut out_clean)
            .await
            .expect("dev clean dry run");
        let val_clean: serde_json::Value = serde_json::from_slice(&out_clean).expect("json");
        assert_eq!(val_clean["mode"], "DryRun");
        assert!(val_clean["succeeded_count"].as_u64().unwrap_or(0) >= 2);
    }

    #[tokio::test]
    async fn analyze_and_dupes_commands() {
        let backend = mock_backend();

        let cli_analyze = Cli::try_parse_from([
            "broomie",
            "analyze",
            "/tmp/mock-root",
            "--top",
            "5",
            "--large",
            "100M",
            "--json",
        ])
        .expect("parse");
        let mut out = Vec::new();
        execute_cli(cli_analyze, backend.clone(), &mut out)
            .await
            .expect("analyze");
        let val: serde_json::Value = serde_json::from_slice(&out).expect("json");
        assert_eq!(val["root"], "/tmp/mock-root");
        assert_eq!(val["large_files"].as_array().map(Vec::len), Some(1));

        let cli_dupes = Cli::try_parse_from([
            "broomie",
            "dupes",
            "/tmp/mock-root",
            "--min-size",
            "2M",
            "--empty",
            "--broken-symlinks",
            "--json",
        ])
        .expect("parse");
        let mut out_dupes = Vec::new();
        execute_cli(cli_dupes, backend, &mut out_dupes)
            .await
            .expect("dupes");
        let val_dupes: serde_json::Value = serde_json::from_slice(&out_dupes).expect("json");
        assert_eq!(val_dupes["min_size_bytes"], 2 * 1024 * 1024);
        assert_eq!(
            val_dupes["hygiene"]["empty_dirs"].as_array().map(Vec::len),
            Some(1)
        );
        assert_eq!(
            val_dupes["hygiene"]["broken_symlinks"]
                .as_array()
                .map(Vec::len),
            Some(1)
        );
    }

    #[tokio::test]
    async fn agents_list_and_reap_commands() {
        let backend = mock_backend();

        let cli_list =
            Cli::try_parse_from(["broomie", "agents", "list", "--anomalies-only", "--json"])
                .expect("parse");
        let mut out = Vec::new();
        execute_cli(cli_list, backend.clone(), &mut out)
            .await
            .expect("agents list");
        let val: serde_json::Value = serde_json::from_slice(&out).expect("json");
        let roots = val["roots"].as_array().expect("roots");
        assert_eq!(roots.len(), 2);

        let cli_reap = Cli::try_parse_from([
            "broomie",
            "agents",
            "reap",
            "--dry-run",
            "--force",
            "--tree",
            "--json",
        ])
        .expect("parse");
        let mut out_reap = Vec::new();
        execute_cli(cli_reap, backend, &mut out_reap)
            .await
            .expect("agents reap");
        let val_reap: serde_json::Value = serde_json::from_slice(&out_reap).expect("json");
        assert_eq!(val_reap["dry_run"], true);
        assert_eq!(val_reap["attempted_pids"], serde_json::json!([5402]));
    }

    #[tokio::test]
    async fn report_and_radar_commands() {
        let backend = mock_backend();

        for (fmt, marker) in [
            ("table", "Junk Radar Report"),
            ("md", "# Junk Radar Report"),
            ("json", "\"top_writers\""),
        ] {
            let cli = Cli::try_parse_from(["broomie", "report", "--since", "7d", "--format", fmt])
                .expect("parse");
            let mut out = Vec::new();
            execute_cli(cli, backend.clone(), &mut out)
                .await
                .expect("report");
            let text = String::from_utf8(out).expect("utf8");
            assert!(text.contains(marker));
        }

        let cli_snap =
            Cli::try_parse_from(["broomie", "radar", "snapshot", "--json"]).expect("parse");
        let mut out_snap = Vec::new();
        execute_cli(cli_snap, backend.clone(), &mut out_snap)
            .await
            .expect("snapshot");
        let val_snap: serde_json::Value = serde_json::from_slice(&out_snap).expect("json");
        assert_eq!(val_snap["snapshot_count"], 6);

        let cli_install = Cli::try_parse_from([
            "broomie",
            "radar",
            "install-timer",
            "--interval",
            "30",
            "--json",
        ])
        .expect("parse");
        let mut out_inst = Vec::new();
        execute_cli(cli_install, backend.clone(), &mut out_inst)
            .await
            .expect("install timer");
        let val_inst: serde_json::Value = serde_json::from_slice(&out_inst).expect("json");
        assert_eq!(val_inst["installed"], true);
        assert_eq!(val_inst["interval_minutes"], 30);

        let cli_uninst =
            Cli::try_parse_from(["broomie", "radar", "install-timer", "--uninstall", "--json"])
                .expect("parse");
        let mut out_uninst = Vec::new();
        execute_cli(cli_uninst, backend, &mut out_uninst)
            .await
            .expect("uninstall timer");
        let val_uninst: serde_json::Value = serde_json::from_slice(&out_uninst).expect("json");
        assert_eq!(val_uninst["installed"], false);
    }

    #[tokio::test]
    async fn startup_uninstall_and_completions_commands() {
        let backend = mock_backend();

        let cli_startup =
            Cli::try_parse_from(["broomie", "startup", "list", "--json"]).expect("parse");
        let mut out = Vec::new();
        execute_cli(cli_startup, backend.clone(), &mut out)
            .await
            .expect("startup list");
        let entries: serde_json::Value = serde_json::from_slice(&out).expect("json");
        assert_eq!(entries.as_array().map(Vec::len), Some(2));

        let cli_enable = Cli::try_parse_from(["broomie", "startup", "enable", "discord", "--json"])
            .expect("parse");
        let mut out_en = Vec::new();
        execute_cli(cli_enable, backend.clone(), &mut out_en)
            .await
            .expect("startup enable");
        let val_en: serde_json::Value = serde_json::from_slice(&out_en).expect("json");
        assert_eq!(val_en["id"], "discord");
        assert_eq!(val_en["enabled"], true);

        let cli_disable =
            Cli::try_parse_from(["broomie", "startup", "disable", "discord", "--json"])
                .expect("parse");
        let mut out_dis = Vec::new();
        execute_cli(cli_disable, backend.clone(), &mut out_dis)
            .await
            .expect("startup disable");
        let val_dis: serde_json::Value = serde_json::from_slice(&out_dis).expect("json");
        assert_eq!(val_dis["enabled"], false);

        let cli_uninst_list =
            Cli::try_parse_from(["broomie", "uninstall", "--json"]).expect("parse");
        let mut out_ul = Vec::new();
        execute_cli(cli_uninst_list, backend.clone(), &mut out_ul)
            .await
            .expect("uninstall list");
        let val_ul: serde_json::Value = serde_json::from_slice(&out_ul).expect("json");
        assert_eq!(val_ul["apps"].as_array().map(Vec::len), Some(2));
        assert_eq!(val_ul["remnants"].as_array().map(Vec::len), Some(2));

        let cli_uninst_dry = Cli::try_parse_from([
            "broomie",
            "uninstall",
            "old-editor",
            "--remnants-only",
            "--dry-run",
            "--json",
        ])
        .expect("parse");
        let mut out_ud = Vec::new();
        execute_cli(cli_uninst_dry, backend.clone(), &mut out_ud)
            .await
            .expect("uninstall dry");
        let val_ud: serde_json::Value = serde_json::from_slice(&out_ud).expect("json");
        assert_eq!(val_ud["mode"], "DryRun");
        assert_eq!(val_ud["succeeded_count"], 1);

        let cli_comp = Cli::try_parse_from(["broomie", "completions", "bash"]).expect("parse");
        let mut out_comp = Vec::new();
        execute_cli(cli_comp, backend, &mut out_comp)
            .await
            .expect("completions");
        let comp_text = String::from_utf8(out_comp).expect("utf8");
        assert!(comp_text.contains("broomie"));
        assert!(comp_text.contains("complete"));
    }

    #[test]
    fn try_open_log_file_creates_parent_dirs() {
        let dir = tempfile::tempdir().expect("tempdir");
        let log = dir.path().join("nested/state/broomie.log");
        let file = super::try_open_log_file(&log);
        assert!(file.is_some());
        assert!(log.exists());

        // Gracefully returns None if path points to a non-creatable file parent
        let bad_parent = dir.path().join("file_as_parent");
        std::fs::write(&bad_parent, b"not a dir").expect("write");
        let bad_log: PathBuf = bad_parent.join("broomie.log");
        assert!(super::try_open_log_file(&bad_log).is_none());
    }

    #[test]
    fn duration_cap_and_truncate_zero_and_utf8() {
        assert!(parse_duration_hours("10000000000h").is_err());
        assert_eq!(parse_duration_hours("876000h").expect("max"), 876_000);
        assert_eq!(crate::output::truncate("hello", 0), "");
        assert_eq!(crate::output::truncate("dọn dẹp rác", 5), "dọn …");
    }

    #[tokio::test]
    async fn non_interactive_dev_clean_uninstall_and_reap_require_yes() {
        let backend = mock_backend();

        let cli_dev = Cli::try_parse_from(["broomie", "dev", "--clean"]).expect("parse");
        let mut out = Vec::new();
        let err = execute_cli_with_confirm(
            cli_dev,
            backend.clone(),
            &ConfirmPolicy::RefuseNonInteractive,
            &mut out,
        )
        .await
        .expect_err("dev --clean must refuse non-interactive without -y");
        assert!(err.to_string().contains("refusing non-interactive"));

        let cli_uninst =
            Cli::try_parse_from(["broomie", "uninstall", "old-editor"]).expect("parse");
        let mut out_u = Vec::new();
        let err_u = execute_cli_with_confirm(
            cli_uninst,
            backend.clone(),
            &ConfirmPolicy::RefuseNonInteractive,
            &mut out_u,
        )
        .await
        .expect_err("uninstall must refuse non-interactive without -y");
        assert!(err_u.to_string().contains("refusing non-interactive"));

        let cli_reap = Cli::try_parse_from(["broomie", "agents", "reap"]).expect("parse");
        let mut out_r = Vec::new();
        let err_r = execute_cli_with_confirm(
            cli_reap,
            backend.clone(),
            &ConfirmPolicy::RefuseNonInteractive,
            &mut out_r,
        )
        .await
        .expect_err("agents reap must refuse non-interactive without -y");
        assert!(err_r.to_string().contains("refusing non-interactive"));

        // Non-agent PID must be rejected unless --allow-non-agent is passed
        let cli_bad_pid =
            Cli::try_parse_from(["broomie", "agents", "reap", "999999", "--dry-run", "--json"])
                .expect("parse");
        let mut out_bad = Vec::new();
        let err_bad = execute_cli(cli_bad_pid, backend.clone(), &mut out_bad)
            .await
            .expect_err("unknown non-agent PID must be rejected");
        assert!(err_bad.to_string().contains("--allow-non-agent"));

        let cli_override = Cli::try_parse_from([
            "broomie",
            "agents",
            "reap",
            "999999",
            "--allow-non-agent",
            "--dry-run",
            "--json",
        ])
        .expect("parse");
        let mut out_ok = Vec::new();
        execute_cli(cli_override, backend.clone(), &mut out_ok)
            .await
            .expect("allow-non-agent should proceed");

        // --only combined with explicit --profile quick respects Quick category scope
        let cli_scoped = Cli::try_parse_from([
            "broomie",
            "clean",
            "--profile",
            "quick",
            "--only",
            "dev.rust:cargo_cache",
            "-y",
            "--json",
        ])
        .expect("parse");
        let mut out_scoped = Vec::new();
        execute_cli(cli_scoped, backend, &mut out_scoped)
            .await
            .expect("scoped clean");
        let val_scoped: serde_json::Value = serde_json::from_slice(&out_scoped).expect("json");
        assert_eq!(val_scoped["succeeded_count"], 0);
    }
}
