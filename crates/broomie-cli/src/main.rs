mod cli;
mod commands;
mod output;

use std::fs::OpenOptions;
use std::path::Path;
use std::sync::{Arc, Mutex};

use broomie_core::platform::StandardPaths;
use broomie_core::{RealCoreBackend, TracingDiagnosticLayer};
use clap::{CommandFactory, Parser};
use miette::IntoDiagnostic;
use tracing_subscriber::EnvFilter;
use tracing_subscriber::prelude::*;

use crate::cli::{Cli, Commands};
use crate::commands::execute_cli;

fn init_tracing(paths: Option<&StandardPaths>, stderr_only: bool) {
    let diag_layer = TracingDiagnosticLayer::global();

    if !stderr_only
        && let Some(p) = paths
        && let Some(file) = try_open_log_file(&p.broomie_log_file())
    {
        let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
        let fmt_layer = tracing_subscriber::fmt::layer()
            .with_writer(Mutex::new(file))
            .with_ansi(false)
            .with_filter(filter);
        if tracing_subscriber::registry()
            .with(fmt_layer)
            .with(diag_layer)
            .try_init()
            .is_err()
        {
            // Subscriber already initialized; ignore.
        }
        return;
    }

    // Fallback to stderr only (never stdout, preserving --json, TUI, and MCP stdio).
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("warn"));
    let fmt_layer = tracing_subscriber::fmt::layer()
        .with_writer(std::io::stderr)
        .with_filter(filter);
    if tracing_subscriber::registry()
        .with(fmt_layer)
        .with(diag_layer)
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
    use std::sync::{Arc, Mutex};

    use broomie_core::platform::{
        ElevationCredential, ElevationTool, OsKind, PlatformProfile, PrivilegeLevel, StandardPaths,
    };
    use broomie_core::{
        BroomieConfig, BroomieError, CoreBackend, CoreCommand, CoreEvent, MockCoreBackend,
    };
    use clap::Parser;
    use tokio::sync::mpsc;
    use tokio_util::sync::CancellationToken;

    use crate::cli::{Cli, parse_duration_hours, parse_human_size};
    use crate::commands::{
        ConfirmPolicy, PasswordPolicy, execute_cli, execute_cli_with_confirm,
        execute_cli_with_policies, parse_confirmation_answer,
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
    fn init_tracing_stderr_only_never_creates_log_file() {
        let dir = tempfile::tempdir().expect("tempdir");
        let home = dir.path().join("isolated-home");
        let paths = StandardPaths::for_home(home.clone());
        super::init_tracing(Some(&paths), true);
        assert!(
            !paths.broomie_log_file().exists(),
            "stderr_only mode must never create broomie.log"
        );
        assert!(
            !home.exists(),
            "stderr_only mode must never create home/state directories"
        );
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

    struct NativePromptMockBackend {
        inner: MockCoreBackend,
        profile: PlatformProfile,
        dispatched: Mutex<Vec<CoreCommand>>,
    }

    impl NativePromptMockBackend {
        fn new(profile: PlatformProfile) -> Self {
            Self {
                inner: MockCoreBackend::new(),
                profile,
                dispatched: Mutex::new(Vec::new()),
            }
        }

        fn take_commands(&self) -> Vec<CoreCommand> {
            self.dispatched
                .lock()
                .map(|mut g| std::mem::take(&mut *g))
                .unwrap_or_default()
        }
    }

    impl CoreBackend for NativePromptMockBackend {
        fn execute<'life0, 'async_trait>(
            &'life0 self,
            cmd: CoreCommand,
            events: mpsc::Sender<CoreEvent>,
            cancel: CancellationToken,
        ) -> std::pin::Pin<
            Box<dyn std::future::Future<Output = Result<(), BroomieError>> + Send + 'async_trait>,
        >
        where
            'life0: 'async_trait,
            Self: 'async_trait,
        {
            if let Ok(mut guard) = self.dispatched.lock() {
                guard.push(cmd.clone());
            }
            self.inner.execute(cmd, events, cancel)
        }

        fn profile(&self) -> PlatformProfile {
            self.profile.clone()
        }

        fn config(&self) -> BroomieConfig {
            self.inner.config()
        }

        fn paths(&self) -> StandardPaths {
            self.inner.paths()
        }

        fn has_passwordless_elevation(&self) -> bool {
            false
        }
    }

    #[tokio::test]
    async fn clean_elevate_interactive_retry_and_json_output() {
        let backend: Arc<dyn CoreBackend> =
            Arc::new(MockCoreBackend::new().with_elevation_password("hunter2"));
        let cli =
            Cli::try_parse_from(["broomie", "clean", "--elevate", "-y", "--json"]).expect("parse");
        let password_policy = PasswordPolicy::scripted(["wrong-pass", "hunter2"]);
        let mut out = Vec::new();

        execute_cli_with_policies(
            cli,
            backend.clone(),
            &ConfirmPolicy::AlwaysYes,
            &password_policy,
            &mut out,
        )
        .await
        .expect("retry should succeed on second attempt");

        let val: serde_json::Value =
            serde_json::from_slice(&out).expect("stdout must stay pure valid JSON");
        assert_eq!(val["mode"], "Trash");
        assert_eq!(val["failed_count"], 0);
        assert_eq!(val["skipped_count"], 0);
        let outcomes = val["outcomes"].as_array().expect("outcomes array");
        assert!(
            outcomes
                .iter()
                .any(|o| o["item_id"] == "system.linux:journalctl" && o["outcome"] == "Deleted"),
            "elevated item should be cleaned: {outcomes:?}"
        );
        assert!(
            outcomes
                .iter()
                .any(|o| o["item_id"] == "system.common:thumbnails" && o["outcome"] == "Trashed"),
            "normal item should be cleaned alongside elevated item: {outcomes:?}"
        );
    }

    #[tokio::test]
    async fn clean_elevate_fails_after_three_wrong_passwords_with_zero_items_cleaned() {
        let mock = Arc::new(MockCoreBackend::new().with_elevation_password("hunter2"));
        let backend: Arc<dyn CoreBackend> = mock.clone();

        // Snapshot baseline audit log count
        let (tx0, mut rx0) = mpsc::channel(8);
        backend
            .execute(
                CoreCommand::ListAuditLogs { limit: 20 },
                tx0,
                CancellationToken::new(),
            )
            .await
            .expect("list logs before");
        let before_len = match rx0.recv().await {
            Some(CoreEvent::AuditLogsReady(logs)) => logs.len(),
            other => panic!("unexpected event: {other:?}"),
        };

        let cli = Cli::try_parse_from(["broomie", "clean", "--elevate", "-y"]).expect("parse");
        let password_policy = PasswordPolicy::scripted(["bad1", "bad2", "bad3"]);
        let mut out = Vec::new();

        let err = execute_cli_with_policies(
            cli,
            backend.clone(),
            &ConfirmPolicy::AlwaysYes,
            &password_policy,
            &mut out,
        )
        .await
        .expect_err("3 wrong passwords must fail");
        assert!(
            err.to_string().contains("3 attempts"),
            "unexpected error: {err}"
        );
        assert!(out.is_empty());

        let (tx1, mut rx1) = mpsc::channel(8);
        backend
            .execute(
                CoreCommand::ListAuditLogs { limit: 20 },
                tx1,
                CancellationToken::new(),
            )
            .await
            .expect("list logs after");
        let after_len = match rx1.recv().await {
            Some(CoreEvent::AuditLogsReady(logs)) => logs.len(),
            other => panic!("unexpected event: {other:?}"),
        };
        assert_eq!(
            after_len, before_len,
            "zero items may be cleaned when all auth attempts fail"
        );
    }

    #[tokio::test]
    async fn clean_password_stdin_requires_yes_and_runs_single_attempt() {
        let backend: Arc<dyn CoreBackend> =
            Arc::new(MockCoreBackend::new().with_elevation_password("s3cr3t"));

        // Rejects missing -y when not --dry-run
        let cli_no_yes = Cli::try_parse_from(["broomie", "clean", "--elevate", "--password-stdin"])
            .expect("parse");
        let mut out_err = Vec::new();
        let err = execute_cli_with_policies(
            cli_no_yes,
            backend.clone(),
            &ConfirmPolicy::AlwaysYes,
            &PasswordPolicy::from_stdin("s3cr3t\n"),
            &mut out_err,
        )
        .await
        .expect_err("must require -y");
        assert!(
            err.to_string()
                .contains("--password-stdin requires -y/--yes")
        );

        // Succeeds with -y and trims \r\n
        let cli_ok = Cli::try_parse_from([
            "broomie",
            "clean",
            "--elevate",
            "--password-stdin",
            "-y",
            "--json",
        ])
        .expect("parse");
        let mut out_ok = Vec::new();
        execute_cli_with_policies(
            cli_ok,
            backend.clone(),
            &ConfirmPolicy::RefuseNonInteractive,
            &PasswordPolicy::from_stdin("s3cr3t\r\n"),
            &mut out_ok,
        )
        .await
        .expect("password-stdin -y succeeds");
        let val: serde_json::Value = serde_json::from_slice(&out_ok).expect("valid json");
        let outcomes = val["outcomes"].as_array().expect("outcomes");
        assert!(
            outcomes
                .iter()
                .any(|o| o["item_id"] == "system.linux:journalctl" && o["outcome"] == "Deleted")
        );

        // Wrong password with --password-stdin fails on first attempt without retrying
        let cli_bad =
            Cli::try_parse_from(["broomie", "clean", "--elevate", "--password-stdin", "-y"])
                .expect("parse");
        let mut out_bad = Vec::new();
        let bad_err = execute_cli_with_policies(
            cli_bad,
            backend,
            &ConfirmPolicy::AlwaysYes,
            &PasswordPolicy::from_stdin("wrong\n"),
            &mut out_bad,
        )
        .await
        .expect_err("wrong stdin password fails");
        assert!(
            bad_err
                .to_string()
                .contains("elevation authentication failed"),
            "unexpected error: {bad_err}"
        );
    }

    #[tokio::test]
    async fn clean_elevate_prompt_cancellation_stops_without_retrying() {
        let backend: Arc<dyn CoreBackend> =
            Arc::new(MockCoreBackend::new().with_elevation_password("hunter2"));
        let cli = Cli::try_parse_from(["broomie", "clean", "--elevate", "-y"]).expect("parse");
        let policy = PasswordPolicy::scripted_results([
            Err("elevation authentication cancelled".to_string()),
            Ok("hunter2".to_string()),
        ]);
        let mut out = Vec::new();
        let err =
            execute_cli_with_policies(cli, backend, &ConfirmPolicy::AlwaysYes, &policy, &mut out)
                .await
                .expect_err("prompt cancellation must abort without retrying");
        assert!(err.to_string().contains("cancelled"));
    }

    #[tokio::test]
    async fn clean_elevate_dry_run_skips_password_and_confirmation_prompts() {
        let backend: Arc<dyn CoreBackend> =
            Arc::new(MockCoreBackend::new().with_elevation_password("hunter2"));
        let cli = Cli::try_parse_from(["broomie", "clean", "--elevate", "--dry-run", "--json"])
            .expect("parse");
        // Empty scripted responses would fail if any password prompt were triggered
        let password_policy = PasswordPolicy::scripted(Vec::<String>::new());
        let mut out = Vec::new();

        execute_cli_with_policies(
            cli,
            backend,
            &ConfirmPolicy::RefuseNonInteractive,
            &password_policy,
            &mut out,
        )
        .await
        .expect("dry-run must skip both confirmation and password prompt");

        let val: serde_json::Value = serde_json::from_slice(&out).expect("valid json");
        assert_eq!(val["mode"], "DryRun");
        assert_eq!(val["skipped_count"], 0);
        let outcomes = val["outcomes"].as_array().expect("outcomes");
        assert!(
            outcomes
                .iter()
                .any(|o| o["item_id"] == "system.linux:journalctl" && o["outcome"] == "DryRun")
        );
    }

    #[tokio::test]
    async fn clean_non_interactive_elevate_errors_and_only_falls_back() {
        let backend: Arc<dyn CoreBackend> =
            Arc::new(MockCoreBackend::new().with_elevation_password("hunter2"));

        let cli_elev = Cli::try_parse_from(["broomie", "clean", "--elevate", "-y"]).expect("parse");
        let mut out = Vec::new();
        let err = execute_cli_with_policies(
            cli_elev,
            backend.clone(),
            &ConfirmPolicy::AlwaysYes,
            &PasswordPolicy::NonInteractive,
            &mut out,
        )
        .await
        .expect_err("non-interactive --elevate without --password-stdin must fail");
        assert!(
            err.to_string()
                .contains("--elevate requires an interactive terminal or --password-stdin")
        );

        // Plain --only <elevated-id> in non-interactive mode without --elevate falls back cleanly
        let cli_only = Cli::try_parse_from([
            "broomie",
            "clean",
            "--only",
            "system.linux:journalctl",
            "-y",
            "--json",
        ])
        .expect("parse");
        let mut out_only = Vec::new();
        execute_cli_with_policies(
            cli_only,
            backend,
            &ConfirmPolicy::AlwaysYes,
            &PasswordPolicy::NonInteractive,
            &mut out_only,
        )
        .await
        .expect("plain --only falls back to CleanItems");
        let val: serde_json::Value = serde_json::from_slice(&out_only).expect("valid json");
        assert_eq!(val["skipped_count"], 1);
        assert_eq!(val["outcomes"][0]["outcome"], "Skipped");
    }

    #[tokio::test]
    async fn clean_elevate_native_prompt_profile_uses_native_credential_without_password() {
        let win_profile = PlatformProfile {
            os: OsKind::Windows {
                build: "26100".to_string(),
            },
            arch: "x86_64".to_string(),
            hostname: "win-mock".to_string(),
            is_wsl: false,
            is_container: false,
            desktop_env: None,
            privilege: PrivilegeLevel::User,
            package_managers: Vec::new(),
            toolchains: Vec::new(),
            elevation_tools: vec![ElevationTool::WindowsUac],
        };
        assert!(!win_profile.supports_password_elevation());

        let mock = Arc::new(NativePromptMockBackend::new(win_profile));
        let backend: Arc<dyn CoreBackend> = mock.clone();
        let cli =
            Cli::try_parse_from(["broomie", "clean", "--elevate", "-y", "--json"]).expect("parse");
        let password_policy = PasswordPolicy::scripted(Vec::<String>::new());
        let mut out = Vec::new();

        execute_cli_with_policies(
            cli,
            backend,
            &ConfirmPolicy::AlwaysYes,
            &password_policy,
            &mut out,
        )
        .await
        .expect("native prompt profile should dispatch NativePrompt");

        let val: serde_json::Value = serde_json::from_slice(&out).expect("valid json");
        let outcomes = val["outcomes"].as_array().expect("outcomes");
        assert!(
            outcomes
                .iter()
                .any(|o| o["item_id"] == "system.linux:journalctl" && o["outcome"] == "Deleted")
        );

        let commands = mock.take_commands();
        assert!(commands.iter().any(|cmd| matches!(
            cmd,
            CoreCommand::CleanItemsElevated {
                credential: ElevationCredential::NativePrompt,
                ..
            }
        )));
    }

    #[tokio::test]
    async fn clean_elevate_confirmation_mentions_admin_items_and_passwordless_fallback() {
        // 1. Confirmation prompt mentions admin-required items
        let captured = Arc::new(Mutex::new(Vec::new()));
        let backend_pwless: Arc<dyn CoreBackend> =
            Arc::new(MockCoreBackend::new().with_passwordless_elevation(true));
        let cli_confirm =
            Cli::try_parse_from(["broomie", "clean", "--elevate", "--json"]).expect("parse");
        let mut out_confirm = Vec::new();
        execute_cli_with_policies(
            cli_confirm,
            backend_pwless,
            &ConfirmPolicy::CaptureYes(captured.clone()),
            &PasswordPolicy::scripted(Vec::<String>::new()),
            &mut out_confirm,
        )
        .await
        .expect("passwordless elevation should succeed without prompting");
        let prompts = captured.lock().expect("lock").clone();
        assert_eq!(prompts.len(), 1);
        assert!(
            prompts[0].contains("(includes 1 admin-required item(s))"),
            "confirmation prompt missing admin item note: {}",
            prompts[0]
        );

        // 2. Passwordless probe fails -> falls back to interactive prompt
        let backend_fallback: Arc<dyn CoreBackend> = Arc::new(
            MockCoreBackend::new()
                .with_passwordless_elevation(true)
                .with_elevation_password("fallback-pw"),
        );
        let cli_fb =
            Cli::try_parse_from(["broomie", "clean", "--elevate", "-y", "--json"]).expect("parse");
        let mut out_fb = Vec::new();
        execute_cli_with_policies(
            cli_fb,
            backend_fallback,
            &ConfirmPolicy::AlwaysYes,
            &PasswordPolicy::scripted(["fallback-pw"]),
            &mut out_fb,
        )
        .await
        .expect("should fall back from failed passwordless probe to interactive prompt");
        let val_fb: serde_json::Value = serde_json::from_slice(&out_fb).expect("valid json");
        assert_eq!(val_fb["failed_count"], 0);
    }

    #[tokio::test]
    async fn optimize_scan_human_and_json() {
        let backend = mock_backend();

        let cli_human = Cli::try_parse_from(["broomie", "optimize"]).expect("parse");
        let mut out_human = Vec::new();
        execute_cli(cli_human, backend.clone(), &mut out_human)
            .await
            .expect("optimize scan human");
        let text = String::from_utf8(out_human).expect("utf8");
        assert!(text.contains("System Optimizations"));
        assert!(text.contains("opt.storage.fstrim_now"));
        assert!(text.contains("opt.system.user_cache_tune"));
        assert!(text.contains("opt.storage.vm_discard_advisory"));
        assert!(text.contains("Root Cause:"));
        assert!(text.contains("Evidence:"));
        assert!(text.contains("Why It Matters:"));
        assert!(text.contains("Expected Outcome:"));
        assert!(text.contains("Rollback Note:"));
        assert!(text.contains("[Admin Required]"));
        assert!(text.contains("Advisory — Manual Steps:"));
        assert!(text.contains("Run: broomie optimize apply opt.storage.fstrim_now"));

        let cli_json = Cli::try_parse_from(["broomie", "optimize", "--json"]).expect("parse");
        let mut out_json = Vec::new();
        execute_cli(cli_json, backend, &mut out_json)
            .await
            .expect("optimize scan json");
        let val: serde_json::Value = serde_json::from_slice(&out_json).expect("valid json");
        let recs = val["recommendations"].as_array().expect("recommendations");
        assert_eq!(recs.len(), 3);
        assert!(val["scanned_rules"].as_u64().unwrap_or(0) > 0);
    }

    #[tokio::test]
    async fn optimize_apply_non_elevated_confirm_and_abort_and_not_found() {
        let backend = mock_backend();

        // Unknown ID lists available IDs
        let cli_missing = Cli::try_parse_from(["broomie", "optimize", "apply", "opt.unknown.rule"])
            .expect("parse");
        let mut out_missing = Vec::new();
        let err_missing = execute_cli_with_confirm(
            cli_missing,
            backend.clone(),
            &ConfirmPolicy::AlwaysYes,
            &mut out_missing,
        )
        .await
        .expect_err("unknown rule must fail");
        let missing_msg = err_missing.to_string();
        assert!(missing_msg.contains("not found"));
        assert!(missing_msg.contains("opt.storage.fstrim_now"));

        // Non-interactive without -y refuses
        let cli_refuse =
            Cli::try_parse_from(["broomie", "optimize", "apply", "opt.system.user_cache_tune"])
                .expect("parse");
        let mut out_refuse = Vec::new();
        let err_refuse = execute_cli_with_confirm(
            cli_refuse,
            backend.clone(),
            &ConfirmPolicy::RefuseNonInteractive,
            &mut out_refuse,
        )
        .await
        .expect_err("must refuse non-interactive without -y");
        assert!(err_refuse.to_string().contains("refusing non-interactive"));

        // Declining confirmation aborts cleanly
        let cli_abort =
            Cli::try_parse_from(["broomie", "optimize", "apply", "opt.system.user_cache_tune"])
                .expect("parse");
        let mut out_abort = Vec::new();
        let err_abort = execute_cli_with_confirm(
            cli_abort,
            backend.clone(),
            &ConfirmPolicy::AlwaysNo,
            &mut out_abort,
        )
        .await
        .expect_err("AlwaysNo must abort");
        assert!(err_abort.to_string().contains("aborted"));

        // Confirming succeeds in human and JSON modes
        let captured = Arc::new(Mutex::new(Vec::new()));
        let cli_yes = Cli::try_parse_from([
            "broomie",
            "optimize",
            "apply",
            "opt.system.user_cache_tune",
            "--json",
        ])
        .expect("parse");
        let mut out_yes = Vec::new();
        execute_cli_with_confirm(
            cli_yes,
            backend,
            &ConfirmPolicy::CaptureYes(captured.clone()),
            &mut out_yes,
        )
        .await
        .expect("AlwaysYes/CaptureYes succeeds");
        let val: serde_json::Value = serde_json::from_slice(&out_yes).expect("pure json");
        assert_eq!(val["id"], "opt.system.user_cache_tune");
        assert_eq!(val["outcome"], "Applied");
        assert_eq!(val["dry_run"], false);

        let prompts = captured.lock().expect("lock");
        assert_eq!(prompts.len(), 1);
        assert!(prompts[0].contains("opt.system.user_cache_tune"));
        assert!(prompts[0].contains("fc-cache -f"));
    }

    #[tokio::test]
    async fn optimize_apply_elevated_retry_password_stdin_dry_run_and_native_prompt() {
        // 1. Wrong -> right password retry + pure JSON stdout + confirmation note
        let backend: Arc<dyn CoreBackend> =
            Arc::new(MockCoreBackend::new().with_elevation_password("hunter2"));
        let captured = Arc::new(Mutex::new(Vec::new()));
        let cli_retry = Cli::try_parse_from([
            "broomie",
            "optimize",
            "apply",
            "opt.storage.fstrim_now",
            "--elevate",
            "--json",
        ])
        .expect("parse");
        let mut out_retry = Vec::new();
        execute_cli_with_policies(
            cli_retry,
            backend.clone(),
            &ConfirmPolicy::CaptureYes(captured.clone()),
            &PasswordPolicy::scripted(["wrong-pass", "hunter2"]),
            &mut out_retry,
        )
        .await
        .expect("retry should succeed on second attempt");
        let val_retry: serde_json::Value =
            serde_json::from_slice(&out_retry).expect("stdout must stay pure JSON");
        assert_eq!(val_retry["id"], "opt.storage.fstrim_now");
        assert_eq!(val_retry["outcome"], "Applied");
        assert_eq!(val_retry["dry_run"], false);
        let prompts = captured.lock().expect("lock").clone();
        assert_eq!(prompts.len(), 1);
        assert!(prompts[0].contains("[Admin Required]"));

        // 2. Three wrong passwords fails cleanly
        let cli_fail3 = Cli::try_parse_from([
            "broomie",
            "optimize",
            "apply",
            "opt.storage.fstrim_now",
            "-y",
        ])
        .expect("parse");
        let mut out_fail3 = Vec::new();
        let err_fail3 = execute_cli_with_policies(
            cli_fail3,
            backend.clone(),
            &ConfirmPolicy::AlwaysYes,
            &PasswordPolicy::scripted(["bad1", "bad2", "bad3"]),
            &mut out_fail3,
        )
        .await
        .expect_err("3 wrong passwords must fail");
        assert!(err_fail3.to_string().contains("3 attempts"));
        assert!(out_fail3.is_empty());

        // 3. --password-stdin requires -y unless --dry-run
        let cli_stdin_no_y = Cli::try_parse_from([
            "broomie",
            "optimize",
            "apply",
            "opt.storage.fstrim_now",
            "--password-stdin",
        ])
        .expect("parse");
        let mut out_stdin_no_y = Vec::new();
        let err_stdin_no_y = execute_cli_with_policies(
            cli_stdin_no_y,
            backend.clone(),
            &ConfirmPolicy::AlwaysYes,
            &PasswordPolicy::from_stdin("hunter2\n"),
            &mut out_stdin_no_y,
        )
        .await
        .expect_err("must require -y");
        assert!(
            err_stdin_no_y
                .to_string()
                .contains("--password-stdin requires -y/--yes")
        );

        // 4. --password-stdin -y succeeds in single attempt
        let cli_stdin_ok = Cli::try_parse_from([
            "broomie",
            "optimize",
            "apply",
            "opt.storage.fstrim_now",
            "--password-stdin",
            "-y",
            "--json",
        ])
        .expect("parse");
        let mut out_stdin_ok = Vec::new();
        execute_cli_with_policies(
            cli_stdin_ok,
            backend.clone(),
            &ConfirmPolicy::RefuseNonInteractive,
            &PasswordPolicy::from_stdin("hunter2\r\n"),
            &mut out_stdin_ok,
        )
        .await
        .expect("password-stdin -y succeeds");
        let val_stdin: serde_json::Value = serde_json::from_slice(&out_stdin_ok).expect("json");
        assert_eq!(val_stdin["outcome"], "Applied");

        // 5. --dry-run skips both confirmation and password prompt
        let cli_dry = Cli::try_parse_from([
            "broomie",
            "optimize",
            "apply",
            "opt.storage.fstrim_now",
            "--dry-run",
            "--json",
        ])
        .expect("parse");
        let mut out_dry = Vec::new();
        execute_cli_with_policies(
            cli_dry,
            backend.clone(),
            &ConfirmPolicy::RefuseNonInteractive,
            &PasswordPolicy::scripted(Vec::<String>::new()),
            &mut out_dry,
        )
        .await
        .expect("dry-run must skip both confirmation and password prompt");
        let val_dry: serde_json::Value = serde_json::from_slice(&out_dry).expect("json");
        assert_eq!(val_dry["outcome"], "DryRun");
        assert_eq!(val_dry["dry_run"], true);

        // 6. Non-interactive without --password-stdin rejects elevated rule
        let cli_nonint = Cli::try_parse_from([
            "broomie",
            "optimize",
            "apply",
            "opt.storage.fstrim_now",
            "--elevate",
            "-y",
        ])
        .expect("parse");
        let mut out_nonint = Vec::new();
        let err_nonint = execute_cli_with_policies(
            cli_nonint,
            backend,
            &ConfirmPolicy::AlwaysYes,
            &PasswordPolicy::NonInteractive,
            &mut out_nonint,
        )
        .await
        .expect_err("non-interactive elevated apply without --password-stdin must fail");
        assert!(
            err_nonint
                .to_string()
                .contains("--elevate requires an interactive terminal or --password-stdin")
        );

        // 7. NativePrompt profile dispatches NativePrompt without password prompt
        let win_profile = PlatformProfile {
            os: OsKind::Windows {
                build: "26100".to_string(),
            },
            arch: "x86_64".to_string(),
            hostname: "win-mock".to_string(),
            is_wsl: false,
            is_container: false,
            desktop_env: None,
            privilege: PrivilegeLevel::User,
            package_managers: Vec::new(),
            toolchains: Vec::new(),
            elevation_tools: vec![ElevationTool::WindowsUac],
        };
        let native_mock = Arc::new(NativePromptMockBackend::new(win_profile));
        let native_backend: Arc<dyn CoreBackend> = native_mock.clone();
        let cli_native = Cli::try_parse_from([
            "broomie",
            "optimize",
            "apply",
            "opt.storage.fstrim_now",
            "-y",
            "--json",
        ])
        .expect("parse");
        let mut out_native = Vec::new();
        execute_cli_with_policies(
            cli_native,
            native_backend,
            &ConfirmPolicy::AlwaysYes,
            &PasswordPolicy::scripted(Vec::<String>::new()),
            &mut out_native,
        )
        .await
        .expect("native prompt profile dispatches NativePrompt");
        let cmds = native_mock.take_commands();
        assert!(cmds.iter().any(|c| matches!(
            c,
            CoreCommand::ApplyOptimization {
                credential: ElevationCredential::NativePrompt,
                ..
            }
        )));
    }

    #[tokio::test]
    async fn optimize_apply_advisory_returns_attention_without_executing() {
        let backend = mock_backend();

        let cli_json = Cli::try_parse_from([
            "broomie",
            "optimize",
            "apply",
            "opt.storage.vm_discard_advisory",
            "--json",
        ])
        .expect("parse");
        let mut out_json = Vec::new();
        execute_cli_with_policies(
            cli_json,
            backend.clone(),
            &ConfirmPolicy::RefuseNonInteractive,
            &PasswordPolicy::NonInteractive,
            &mut out_json,
        )
        .await
        .expect("advisory should not prompt or execute");
        let val: serde_json::Value = serde_json::from_slice(&out_json).expect("pure json");
        assert_eq!(val["id"], "opt.storage.vm_discard_advisory");
        assert_eq!(val["outcome"], "Attention");

        let cli_human = Cli::try_parse_from([
            "broomie",
            "optimize",
            "apply",
            "opt.storage.vm_discard_advisory",
        ])
        .expect("parse");
        let mut out_human = Vec::new();
        execute_cli_with_policies(
            cli_human,
            backend,
            &ConfirmPolicy::RefuseNonInteractive,
            &PasswordPolicy::NonInteractive,
            &mut out_human,
        )
        .await
        .expect("advisory human output");
        let text = String::from_utf8(out_human).expect("utf8");
        assert!(text.contains("Root Cause:"));
        assert!(text.contains("Why It Matters:"));
        assert!(text.contains("Expected Outcome:"));
        assert!(text.contains("Manual Steps:"));
        assert!(text.contains("1."));
        assert!(text.contains("Attention"));
    }

    #[tokio::test]
    async fn history_human_and_json_and_records_optimization_audit() {
        let backend: Arc<dyn CoreBackend> =
            Arc::new(MockCoreBackend::new().with_elevation_password("hunter2"));

        // Apply an optimization first so we also see Optimize audit entries in history
        let cli_apply = Cli::try_parse_from([
            "broomie",
            "optimize",
            "apply",
            "opt.storage.fstrim_now",
            "--password-stdin",
            "-y",
            "--json",
        ])
        .expect("parse");
        let mut out_apply = Vec::new();
        execute_cli_with_policies(
            cli_apply,
            backend.clone(),
            &ConfirmPolicy::AlwaysYes,
            &PasswordPolicy::from_stdin("hunter2\n"),
            &mut out_apply,
        )
        .await
        .expect("apply optimization");

        let cli_human =
            Cli::try_parse_from(["broomie", "history", "--limit", "10"]).expect("parse");
        let mut out_human = Vec::new();
        execute_cli(cli_human, backend.clone(), &mut out_human)
            .await
            .expect("history human");
        let text = String::from_utf8(out_human).expect("utf8");
        assert!(text.contains("Audit History"));
        assert!(text.contains("TIMESTAMP"));
        assert!(text.contains("MODE"));
        assert!(text.contains("OUTCOME"));
        assert!(text.contains("SIZE"));
        assert!(text.contains("CLEANER/RULE"));
        assert!(text.contains("PATH"));
        assert!(text.contains("opt.storage.fstrim_now"));
        assert!(text.contains("Optimize"));

        let cli_json =
            Cli::try_parse_from(["broomie", "history", "--limit", "5", "--json"]).expect("parse");
        let mut out_json = Vec::new();
        execute_cli(cli_json, backend, &mut out_json)
            .await
            .expect("history json");
        let arr: serde_json::Value = serde_json::from_slice(&out_json).expect("valid json");
        let records = arr.as_array().expect("json array");
        assert!(!records.is_empty());
        assert!(records.len() <= 5);
        assert_eq!(records[0]["cleaner_id"], "opt.storage.fstrim_now");
        assert_eq!(records[0]["deletion_mode"], "Optimize");
        assert_eq!(records[0]["outcome"], "Applied");
    }
}
