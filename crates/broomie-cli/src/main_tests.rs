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

use crate::cli::{Cli, Commands, parse_duration_hours, parse_human_size};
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

    let cli_human = Cli::try_parse_from(["broomie", "scan", "--profile", "dev"]).expect("parse");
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
    let cli_dry = Cli::try_parse_from(["broomie", "clean", "--dry-run", "--json"]).expect("parse");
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
    let cli_perm_no_y = Cli::try_parse_from(["broomie", "clean", "--permanent"]).expect("parse");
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
    let val_confirmed: serde_json::Value = serde_json::from_slice(&out_confirmed).expect("json");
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

    let cli_scan = Cli::try_parse_from(["broomie", "dev", "--idle-days", "10", "--all", "--json"])
        .expect("parse");
    let mut out = Vec::new();
    execute_cli(cli_scan, backend.clone(), &mut out)
        .await
        .expect("dev scan");
    let val: serde_json::Value = serde_json::from_slice(&out).expect("json");
    let items = val["items"].as_array().expect("items array");
    assert!(items.iter().any(|i| i["id"] == "dev.project:recent_node"));

    let cli_clean =
        Cli::try_parse_from(["broomie", "dev", "--clean", "--dry-run", "--json"]).expect("parse");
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
    let expected_root =
        crate::commands::resolve_cwd_path(PathBuf::from("/tmp/mock-root")).expect("resolve root");
    assert_eq!(val["root"], expected_root.to_string_lossy().as_ref());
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

    let cli_list = Cli::try_parse_from(["broomie", "agents", "list", "--anomalies-only", "--json"])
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

    let cli_snap = Cli::try_parse_from(["broomie", "radar", "snapshot", "--json"]).expect("parse");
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

    let cli_startup = Cli::try_parse_from(["broomie", "startup", "list", "--json"]).expect("parse");
    let mut out = Vec::new();
    execute_cli(cli_startup, backend.clone(), &mut out)
        .await
        .expect("startup list");
    let entries: serde_json::Value = serde_json::from_slice(&out).expect("json");
    assert_eq!(entries.as_array().map(Vec::len), Some(2));

    let cli_enable =
        Cli::try_parse_from(["broomie", "startup", "enable", "discord", "--json"]).expect("parse");
    let mut out_en = Vec::new();
    execute_cli(cli_enable, backend.clone(), &mut out_en)
        .await
        .expect("startup enable");
    let val_en: serde_json::Value = serde_json::from_slice(&out_en).expect("json");
    assert_eq!(val_en["id"], "discord");
    assert_eq!(val_en["enabled"], true);

    let cli_disable =
        Cli::try_parse_from(["broomie", "startup", "disable", "discord", "--json"]).expect("parse");
    let mut out_dis = Vec::new();
    execute_cli(cli_disable, backend.clone(), &mut out_dis)
        .await
        .expect("startup disable");
    let val_dis: serde_json::Value = serde_json::from_slice(&out_dis).expect("json");
    assert_eq!(val_dis["enabled"], false);

    let cli_uninst_list = Cli::try_parse_from(["broomie", "uninstall", "--json"]).expect("parse");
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
    super::init_tracing(
        Some(&paths),
        true,
        crate::output::CliRuntimeOptions::default(),
    );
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

    let cli_uninst = Cli::try_parse_from(["broomie", "uninstall", "old-editor"]).expect("parse");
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
    let cli = Cli::try_parse_from(["broomie", "clean", "--elevate", "--json"]).expect("parse");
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

    let cli =
        Cli::try_parse_from(["broomie", "clean", "--elevate", "--permanent", "-y"]).expect("parse");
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
    let cli_no_yes =
        Cli::try_parse_from(["broomie", "clean", "--elevate", "--password-stdin"]).expect("parse");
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
        "--permanent",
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
    let cli_bad = Cli::try_parse_from([
        "broomie",
        "clean",
        "--elevate",
        "--permanent",
        "--password-stdin",
        "-y",
    ])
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
    let cli =
        Cli::try_parse_from(["broomie", "clean", "--elevate", "--permanent", "-y"]).expect("parse");
    let policy = PasswordPolicy::scripted_results([
        Err("elevation authentication cancelled".to_string()),
        Ok("hunter2".to_string()),
    ]);
    let mut out = Vec::new();
    let err = execute_cli_with_policies(cli, backend, &ConfirmPolicy::AlwaysYes, &policy, &mut out)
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
    let cli = Cli::try_parse_from([
        "broomie",
        "clean",
        "--elevate",
        "--permanent",
        "-y",
        "--json",
    ])
    .expect("parse");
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
        prompts[0].contains("(includes 1 admin-required item)"),
        "confirmation prompt missing admin item note: {}",
        prompts[0]
    );

    // 2. Passwordless probe fails -> falls back to interactive prompt
    let backend_fallback: Arc<dyn CoreBackend> = Arc::new(
        MockCoreBackend::new()
            .with_passwordless_elevation(true)
            .with_elevation_password("fallback-pw"),
    );
    let cli_fb = Cli::try_parse_from([
        "broomie",
        "clean",
        "--elevate",
        "--permanent",
        "-y",
        "--json",
    ])
    .expect("parse");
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
async fn clean_elevate_yes_fails_closed_in_trash_mode_and_interactive_confirm_allows_permanent() {
    let linux_profile = MockCoreBackend::new().profile();
    let spy = Arc::new(NativePromptMockBackend {
        inner: MockCoreBackend::new().with_elevation_password("hunter2"),
        profile: linux_profile,
        dispatched: Mutex::new(Vec::new()),
    });
    let backend: Arc<dyn CoreBackend> = spy.clone();

    // (a1) Non-interactive `broomie clean --elevate -y --json` in default Trash mode must fail closed
    // on elevated items (allow_permanent_for_elevated = false) while trashing normal user items.
    let cli_yes =
        Cli::try_parse_from(["broomie", "clean", "--elevate", "-y", "--json"]).expect("parse");
    let mut out_yes = Vec::new();
    execute_cli_with_policies(
        cli_yes,
        backend.clone(),
        &ConfirmPolicy::RefuseNonInteractive,
        &PasswordPolicy::scripted(["hunter2"]),
        &mut out_yes,
    )
    .await
    .expect("mixed batch finishes with refused elevated item outcome");

    let val_yes: serde_json::Value = serde_json::from_slice(&out_yes).expect("valid json");
    assert_eq!(val_yes["mode"], "Trash");
    assert_eq!(val_yes["failed_count"], 1);
    let outcomes_yes = val_yes["outcomes"].as_array().expect("outcomes");
    let elev_outcome = outcomes_yes
        .iter()
        .find(|o| o["item_id"] == "system.linux:journalctl")
        .expect("elevated outcome present");
    assert_eq!(elev_outcome["outcome"], "Failed");
    let refusal_err = elev_outcome["error"].as_str().expect("refusal error msg");
    assert_eq!(
        broomie_core::classify_clean_outcome_error(refusal_err),
        (
            broomie_core::DiagnosticCategory::Elevation,
            broomie_core::ELEVATED_TRASH_UNSUPPORTED_ERROR_CODE
        )
    );
    assert!(
        outcomes_yes
            .iter()
            .any(|o| o["item_id"] == "system.common:thumbnails" && o["outcome"] == "Trashed"),
        "user item should still move to Trash: {outcomes_yes:?}"
    );
    assert!(spy.take_commands().iter().any(|cmd| matches!(
        cmd,
        CoreCommand::CleanItemsElevated {
            mode: broomie_core::DeletionMode::Trash,
            allow_permanent_for_elevated: false,
            ..
        }
    )));

    // (a2) Elevated-only `broomie clean --only system.linux:journalctl --elevate --password-stdin -y`
    // fails closed with non-zero error because all selected items were refused.
    let cli_elev_only = Cli::try_parse_from([
        "broomie",
        "clean",
        "--only",
        "system.linux:journalctl",
        "--elevate",
        "--password-stdin",
        "-y",
        "--json",
    ])
    .expect("parse");
    let mut out_elev_only = Vec::new();
    let err_elev_only = execute_cli_with_policies(
        cli_elev_only,
        backend.clone(),
        &ConfirmPolicy::RefuseNonInteractive,
        &PasswordPolicy::from_stdin("hunter2\n"),
        &mut out_elev_only,
    )
    .await
    .expect_err("elevated-only Trash clean with -y must fail closed");
    assert!(
        err_elev_only
            .to_string()
            .contains("clean failed for all 1 attempted item"),
        "unexpected error: {err_elev_only}"
    );
    let elev_only_val: serde_json::Value =
        serde_json::from_slice(&out_elev_only).expect("valid json");
    assert_eq!(elev_only_val["failed_count"], 1);
    assert_eq!(elev_only_val["outcomes"][0]["outcome"], "Failed");
    assert_eq!(
        broomie_core::classify_clean_outcome_error(
            elev_only_val["outcomes"][0]["error"]
                .as_str()
                .expect("refusal err")
        ),
        (
            broomie_core::DiagnosticCategory::Elevation,
            broomie_core::ELEVATED_TRASH_UNSUPPORTED_ERROR_CODE
        )
    );
    assert!(spy.take_commands().iter().any(|cmd| matches!(
        cmd,
        CoreCommand::CleanItemsElevated {
            mode: broomie_core::DeletionMode::Trash,
            allow_permanent_for_elevated: false,
            ..
        }
    )));

    // (a3) `--apply-plan <trash-plan> --elevate --password-stdin -y` also fails closed on elevated items.
    let dir = tempfile::tempdir().expect("tempdir");
    let plan_path = dir.path().join("trash-plan.json");
    let cli_plan = Cli::try_parse_from([
        "broomie",
        "plan",
        "--profile",
        "quick",
        "--mode",
        "trash",
        "--out",
        &plan_path.to_string_lossy(),
    ])
    .expect("parse plan");
    let mut out_plan = Vec::new();
    execute_cli(cli_plan, backend.clone(), &mut out_plan)
        .await
        .expect("plan succeeds");
    let _ = spy.take_commands();

    let cli_apply_yes = Cli::try_parse_from([
        "broomie",
        "clean",
        "--apply-plan",
        &plan_path.to_string_lossy(),
        "--elevate",
        "--password-stdin",
        "-y",
        "--json",
    ])
    .expect("parse apply-plan");
    let mut out_apply_yes = Vec::new();
    execute_cli_with_policies(
        cli_apply_yes,
        backend.clone(),
        &ConfirmPolicy::RefuseNonInteractive,
        &PasswordPolicy::from_stdin("hunter2\n"),
        &mut out_apply_yes,
    )
    .await
    .expect("apply-plan Trash with -y executes user items and refuses elevated items");
    let val_apply: serde_json::Value = serde_json::from_slice(&out_apply_yes).expect("valid json");
    assert_eq!(val_apply["mode"], "Trash");
    assert_eq!(val_apply["failed_count"], 1);
    assert!(spy.take_commands().iter().any(|cmd| matches!(
        cmd,
        CoreCommand::CleanItemsElevated {
            mode: broomie_core::DeletionMode::Trash,
            allow_permanent_for_elevated: false,
            ..
        }
    )));

    // (b) Interactive `broomie clean --elevate --json` shows the permanent-removal warning
    // and, after confirmation, runs with `allow_permanent_for_elevated = true`.
    let captured = Arc::new(Mutex::new(Vec::new()));
    let cli_interactive =
        Cli::try_parse_from(["broomie", "clean", "--elevate", "--json"]).expect("parse");
    let mut out_interactive = Vec::new();
    execute_cli_with_policies(
        cli_interactive,
        backend,
        &ConfirmPolicy::CaptureYes(captured.clone()),
        &PasswordPolicy::scripted(["hunter2"]),
        &mut out_interactive,
    )
    .await
    .expect("confirmed interactive Trash clean should succeed");

    let prompts = captured.lock().expect("lock").clone();
    assert_eq!(prompts.len(), 1);
    assert!(
        prompts[0].contains(
            "Elevated system items cannot move to Trash and will be permanently removed."
        ),
        "missing Trash permanent warning in prompt: {}",
        prompts[0]
    );

    let val_int: serde_json::Value = serde_json::from_slice(&out_interactive).expect("valid json");
    assert_eq!(val_int["mode"], "Trash");
    assert_eq!(val_int["failed_count"], 0);
    let outcomes_int = val_int["outcomes"].as_array().expect("outcomes");
    assert!(
        outcomes_int
            .iter()
            .any(|o| o["item_id"] == "system.linux:journalctl" && o["outcome"] == "Deleted"),
        "confirmed interactive run should execute elevated item: {outcomes_int:?}"
    );
    assert!(
        outcomes_int
            .iter()
            .any(|o| o["item_id"] == "system.common:thumbnails" && o["outcome"] == "Trashed"),
        "user item should move to Trash: {outcomes_int:?}"
    );
    assert!(spy.take_commands().iter().any(|cmd| matches!(
        cmd,
        CoreCommand::CleanItemsElevated {
            mode: broomie_core::DeletionMode::Trash,
            allow_permanent_for_elevated: true,
            ..
        }
    )));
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
    let cli_missing =
        Cli::try_parse_from(["broomie", "optimize", "apply", "opt.unknown.rule"]).expect("parse");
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

    let cli_human = Cli::try_parse_from(["broomie", "history", "--limit", "10"]).expect("parse");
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

#[tokio::test]
async fn clean_external_volume_dry_run_report_file_and_rejects_root() {
    let backend = mock_backend();
    let ext_dir = tempfile::tempdir().expect("tempdir");
    let sub = ext_dir.path().join("Photos");
    std::fs::create_dir_all(&sub).expect("mkdir Photos");
    std::fs::write(ext_dir.path().join(".DS_Store"), b"ds").expect("write .DS_Store");
    std::fs::write(sub.join("._foo"), b"appledouble").expect("write ._foo");
    std::fs::write(sub.join("Thumbs.db"), b"thumbs").expect("write Thumbs.db");
    std::fs::write(sub.join("keep.txt"), b"important").expect("write keep.txt");

    let ledger_dir = tempfile::tempdir().expect("ledger dir");
    let ledger_path = ledger_dir.path().join("nested/clean-ledger.txt");

    let cli_ext = Cli::try_parse_from([
        "broomie",
        "clean",
        "--external",
        &ext_dir.path().to_string_lossy(),
        "--dry-run",
        "--report-file",
        &ledger_path.to_string_lossy(),
        "--json",
    ])
    .expect("parse");
    let mut out = Vec::new();
    execute_cli_with_confirm(
        cli_ext,
        backend.clone(),
        &ConfirmPolicy::RefuseNonInteractive,
        &mut out,
    )
    .await
    .expect("external dry run");

    let val: serde_json::Value = serde_json::from_slice(&out).expect("valid json");
    assert_eq!(val["mode"], "DryRun");
    let outcomes = val["outcomes"].as_array().expect("outcomes");
    assert_eq!(outcomes.len(), 3);
    assert!(
        outcomes
            .iter()
            .any(|o| o["path"].as_str().is_some_and(|p| p.ends_with(".DS_Store")))
    );
    assert!(
        outcomes
            .iter()
            .any(|o| o["path"].as_str().is_some_and(|p| p.ends_with("._foo")))
    );
    assert!(
        outcomes
            .iter()
            .any(|o| o["path"].as_str().is_some_and(|p| p.ends_with("Thumbs.db")))
    );
    assert!(
        !outcomes
            .iter()
            .any(|o| o["path"].as_str().is_some_and(|p| p.ends_with("keep.txt")))
    );

    let ledger = std::fs::read_to_string(&ledger_path).expect("read ledger");
    assert!(ledger.contains("Broomie Clean Ledger"));
    assert!(ledger.contains("Session:"));
    assert!(ledger.contains("Mode: DryRun"));
    assert!(ledger.contains("Safe"));
    assert!(ledger.contains(".DS_Store"));
    assert!(ledger.contains("._foo"));
    assert_eq!(
        ledger.lines().filter(|l| l.contains(".DS_Store")).count(),
        1
    );

    // Non-interactive without -y refuses
    let cli_no_y = Cli::try_parse_from([
        "broomie",
        "clean",
        "--external",
        &ext_dir.path().to_string_lossy(),
    ])
    .expect("parse");
    let mut out_no_y = Vec::new();
    let err_no_y = execute_cli_with_confirm(
        cli_no_y,
        backend.clone(),
        &ConfirmPolicy::RefuseNonInteractive,
        &mut out_no_y,
    )
    .await
    .expect_err("non-interactive --external without -y must refuse");
    assert!(err_no_y.to_string().contains("refusing non-interactive"));

    // Rejects the filesystem root. On Windows `/` is not an absolute root the CLI can parse, so
    // the assertion is meaningful only where `/` is the real root.
    #[cfg(unix)]
    {
        let cli_root = Cli::try_parse_from(["broomie", "clean", "--external", "/", "--dry-run"])
            .expect("parse");
        let mut out_root = Vec::new();
        let err_root = execute_cli(cli_root, backend, &mut out_root)
            .await
            .expect_err("must reject /");
        assert!(err_root.to_string().contains("root"));
    }
}

#[tokio::test]
async fn installers_scan_and_clean_dry_run_json() {
    let mock = mock_backend();
    let cli_mock = Cli::try_parse_from(["broomie", "installers", "--json"]).expect("parse");
    let mut out_mock = Vec::new();
    execute_cli(cli_mock, mock.clone(), &mut out_mock)
        .await
        .expect("installers mock scan");
    let mock_val: serde_json::Value = serde_json::from_slice(&out_mock).expect("valid json");
    assert!(mock_val["items"].is_array());

    let cli_mock_clean =
        Cli::try_parse_from(["broomie", "installers", "--clean", "--dry-run", "--json"])
            .expect("parse");
    let mut out_mock_clean = Vec::new();
    execute_cli(cli_mock_clean, mock, &mut out_mock_clean)
        .await
        .expect("installers mock clean dry run");
    let mock_clean_val: serde_json::Value =
        serde_json::from_slice(&out_mock_clean).expect("valid json");
    assert_eq!(mock_clean_val["mode"], "DryRun");

    // Also verify against RealCoreBackend with isolated HOME containing real installer files
    let home = tempfile::tempdir().expect("tempdir");
    let downloads = home.path().join("Downloads");
    std::fs::create_dir_all(&downloads).expect("mkdir Downloads");
    let deb = downloads.join("demo-app.deb");
    let dmg = downloads.join("demo-app.dmg");
    std::fs::write(&deb, vec![0x41_u8; 2048]).expect("write deb");
    std::fs::write(&dmg, vec![0x42_u8; 4096]).expect("write dmg");

    let paths = StandardPaths::for_home(home.path().to_path_buf());
    let profile = PlatformProfile::detect();
    let real: Arc<dyn CoreBackend> = Arc::new(
        broomie_core::RealCoreBackend::with_context(profile, paths, BroomieConfig::default(), None)
            .expect("real core backend"),
    );

    let cli_scan = Cli::try_parse_from(["broomie", "installers", "--json"]).expect("parse");
    let mut out_scan = Vec::new();
    execute_cli(cli_scan, real.clone(), &mut out_scan)
        .await
        .expect("real installers scan");
    let scan_val: serde_json::Value = serde_json::from_slice(&out_scan).expect("valid json");
    let items = scan_val["items"].as_array().expect("items");
    assert_eq!(items.len(), 2);
    assert!(items.iter().all(|i| i["cleaner_id"] == "system.installers"));

    let cli_clean =
        Cli::try_parse_from(["broomie", "installers", "--clean", "--dry-run", "--json"])
            .expect("parse");
    let mut out_clean = Vec::new();
    execute_cli_with_confirm(
        cli_clean,
        real.clone(),
        &ConfirmPolicy::RefuseNonInteractive,
        &mut out_clean,
    )
    .await
    .expect("installers clean dry run");
    let clean_val: serde_json::Value = serde_json::from_slice(&out_clean).expect("valid json");
    assert_eq!(clean_val["mode"], "DryRun");
    assert_eq!(clean_val["succeeded_count"], 2);
    assert!(deb.exists());
    assert!(dmg.exists());

    // Non-interactive clean without -y refuses
    let cli_refuse = Cli::try_parse_from(["broomie", "installers", "--clean"]).expect("parse");
    let mut out_refuse = Vec::new();
    let err_refuse = execute_cli_with_confirm(
        cli_refuse,
        real,
        &ConfirmPolicy::RefuseNonInteractive,
        &mut out_refuse,
    )
    .await
    .expect_err("installers --clean without -y must refuse");
    assert!(err_refuse.to_string().contains("refusing non-interactive"));
}

#[tokio::test]
async fn touchid_status_and_enable_dry_run_and_macos_flow() {
    // 1. Default Linux mock backend: cleanly reports macOS-only without crashing
    let linux_backend = mock_backend();
    let cli_status = Cli::try_parse_from(["broomie", "touchid", "--json"]).expect("parse");
    let mut out_status = Vec::new();
    execute_cli(cli_status, linux_backend.clone(), &mut out_status)
        .await
        .expect("touchid status");
    let val_status: serde_json::Value = serde_json::from_slice(&out_status).expect("json");
    assert_eq!(val_status["supported"], false);
    assert_eq!(val_status["supported_os"], false);
    assert!(
        val_status["note"]
            .as_str()
            .is_some_and(|n| n.contains("macOS-only"))
    );

    let cli_en_linux = Cli::try_parse_from(["broomie", "touchid", "enable", "--dry-run", "--json"])
        .expect("parse");
    let mut out_en_linux = Vec::new();
    execute_cli(cli_en_linux, linux_backend, &mut out_en_linux)
        .await
        .expect("touchid enable dry run on linux");
    let val_en_linux: serde_json::Value = serde_json::from_slice(&out_en_linux).expect("json");
    assert_eq!(val_en_linux["supported"], false);
    assert_eq!(val_en_linux["dry_run"], true);
    assert_eq!(val_en_linux["applied"], false);

    // 2. macOS profile + isolated PAM paths + MockElevationRunner
    let mac_profile = PlatformProfile {
        os: OsKind::MacOs {
            version: "15.2".to_string(),
        },
        arch: "aarch64".to_string(),
        hostname: "mac-arm64".to_string(),
        is_wsl: false,
        is_container: false,
        desktop_env: Some("Aqua".to_string()),
        privilege: PrivilegeLevel::User,
        package_managers: Vec::new(),
        toolchains: Vec::new(),
        elevation_tools: vec![ElevationTool::Sudo],
    };
    let mac_backend: Arc<dyn CoreBackend> = Arc::new(NativePromptMockBackend::new(mac_profile));
    let pam_dir = tempfile::tempdir().expect("pam dir");
    let sudo_local = pam_dir.path().join("sudo_local");
    let legacy_sudo = pam_dir.path().join("sudo");
    std::fs::write(&sudo_local, "# sudo_local\n").expect("write sudo_local");

    let runner: Arc<dyn broomie_core::platform::ElevationRunner> = Arc::new(
        broomie_core::platform::MockElevationRunner::new().with_expected_password("hunter2"),
    );

    let cli_mac_dry = Cli::try_parse_from(["broomie", "touchid", "enable", "--dry-run", "--json"])
        .expect("parse");
    let crate::cli::Commands::Touchid(dry_args) = cli_mac_dry.command.expect("cmd") else {
        panic!("expected touchid");
    };
    let mut out_mac_dry = Vec::new();
    crate::commands::touchid::run_touchid_at(
        dry_args,
        true,
        &mac_backend,
        &ConfirmPolicy::RefuseNonInteractive,
        &PasswordPolicy::NonInteractive,
        &runner,
        &sudo_local,
        &legacy_sudo,
        &mut out_mac_dry,
    )
    .await
    .expect("macos touchid enable dry run");
    let val_mac_dry: serde_json::Value = serde_json::from_slice(&out_mac_dry).expect("json");
    assert_eq!(val_mac_dry["supported"], true);
    assert_eq!(val_mac_dry["dry_run"], true);
    assert_eq!(val_mac_dry["applied"], false);
    assert!(
        val_mac_dry["rendered_content"]
            .as_str()
            .is_some_and(|s| s.contains("pam_tid.so"))
    );
    assert!(
        val_mac_dry["diff"]
            .as_str()
            .is_some_and(|s| s.contains("+auth       sufficient     pam_tid.so"))
    );
    assert!(
        val_mac_dry["command"]
            .as_str()
            .is_some_and(|s| s.contains("/etc/pam.d/sudo_local"))
    );

    // Apply with --password-stdin -y
    let cli_mac_apply = Cli::try_parse_from([
        "broomie",
        "touchid",
        "enable",
        "--password-stdin",
        "-y",
        "--json",
    ])
    .expect("parse");
    let crate::cli::Commands::Touchid(apply_args) = cli_mac_apply.command.expect("cmd") else {
        panic!("expected touchid");
    };
    let mut out_mac_apply = Vec::new();
    crate::commands::touchid::run_touchid_at(
        apply_args,
        true,
        &mac_backend,
        &ConfirmPolicy::RefuseNonInteractive,
        &PasswordPolicy::from_stdin("hunter2\n"),
        &runner,
        &sudo_local,
        &legacy_sudo,
        &mut out_mac_apply,
    )
    .await
    .expect("macos touchid enable apply");
    let val_mac_apply: serde_json::Value = serde_json::from_slice(&out_mac_apply).expect("json");
    assert_eq!(val_mac_apply["supported"], true);
    assert_eq!(val_mac_apply["applied"], true);
}

#[tokio::test]
async fn slim_synthetic_app_bundle_dry_run_and_non_macos_omitted_path() {
    // 1. Omitted path on non-macOS reports supported: false without erroring
    let linux_backend = mock_backend();
    let cli_omitted = Cli::try_parse_from(["broomie", "slim", "--json"]).expect("parse");
    let mut out_omitted = Vec::new();
    execute_cli(cli_omitted, linux_backend.clone(), &mut out_omitted)
        .await
        .expect("slim omitted path on linux");
    let val_omitted: serde_json::Value = serde_json::from_slice(&out_omitted).expect("json");
    assert_eq!(val_omitted["supported"], false);
    assert_eq!(val_omitted["candidates"].as_array().map(Vec::len), Some(0));

    // 2. Synthetic Mach-O Fat .app bundle directory
    let tmp = tempfile::tempdir().expect("tempdir");
    let apps_dir = tmp.path().join("Applications");
    let fast_app = apps_dir.join("FastTool.app");
    std::fs::create_dir_all(fast_app.join("Contents/MacOS")).expect("mkdir macos");
    std::fs::write(
        fast_app.join("Contents/Info.plist"),
        "<dict><key>CFBundleDisplayName</key><string>FastTool</string></dict>",
    )
    .expect("write plist");

    let mut fat_bytes = Vec::new();
    fat_bytes.extend_from_slice(&broomie_core::FAT_MAGIC.to_be_bytes());
    fat_bytes.extend_from_slice(&2u32.to_be_bytes());
    for (cputype, offset, size) in [
        (broomie_core::CPU_TYPE_X86_64, 16_384u32, 2_500_000u32),
        (broomie_core::CPU_TYPE_ARM64, 2_523_136u32, 2_000_000u32),
    ] {
        fat_bytes.extend_from_slice(&cputype.to_be_bytes());
        fat_bytes.extend_from_slice(&0u32.to_be_bytes());
        fat_bytes.extend_from_slice(&offset.to_be_bytes());
        fat_bytes.extend_from_slice(&size.to_be_bytes());
        fat_bytes.extend_from_slice(&14u32.to_be_bytes());
    }
    std::fs::write(fast_app.join("Contents/MacOS/FastTool"), &fat_bytes).expect("write fat binary");

    // App Store app should be flagged as skipped
    let store_app = apps_dir.join("StoreApp.app");
    std::fs::create_dir_all(store_app.join("Contents/MacOS")).expect("mkdir store");
    std::fs::create_dir_all(store_app.join("Contents/_MASReceipt")).expect("mkdir receipt");
    std::fs::write(store_app.join("Contents/MacOS/StoreApp"), &fat_bytes)
        .expect("write store binary");

    let cli_dry = Cli::try_parse_from([
        "broomie",
        "slim",
        &apps_dir.to_string_lossy(),
        "--dry-run",
        "--json",
    ])
    .expect("parse");
    let mut out_dry = Vec::new();
    execute_cli(cli_dry, linux_backend, &mut out_dry)
        .await
        .expect("slim dry run");
    let val_dry: serde_json::Value = serde_json::from_slice(&out_dry).expect("json");
    assert_eq!(val_dry["dry_run"], true);
    let candidates = val_dry["candidates"].as_array().expect("candidates");
    assert_eq!(candidates.len(), 2);
    let fast = candidates
        .iter()
        .find(|c| c["app_name"] == "FastTool")
        .expect("FastTool detected");
    assert_eq!(fast["reclaimable_bytes"], 2_500_000);
    assert!(fast["skipped_reason"].is_null());

    let store = candidates
        .iter()
        .find(|c| c["app_name"] == "StoreApp")
        .expect("StoreApp detected");
    assert!(
        store["skipped_reason"]
            .as_str()
            .is_some_and(|r| r.contains("_MASReceipt"))
    );

    let plans = val_dry["plans"].as_array().expect("plans");
    assert_eq!(plans.len(), 1);
    assert_eq!(plans[0]["requires_elevation"], false);
    assert!(
        plans[0]["backup_path"]
            .as_str()
            .is_some_and(|p| p.ends_with("FastTool.app.broomie-backup"))
    );
    assert!(
        plans[0]["clone_backup_command"]
            .as_str()
            .is_some_and(|c| c.contains("ditto --clone"))
    );
    assert!(
        plans[0]["strip_xattr_command"]
            .as_str()
            .is_some_and(|c| c.contains("xattr -cr"))
    );
    assert!(
        plans[0]["lipo_commands"][0]["command"]
            .as_str()
            .is_some_and(|c| c.contains("lipo -thin arm64"))
    );
    assert!(
        plans[0]["codesign_command"]
            .as_str()
            .is_some_and(|c| c.contains("codesign --verify --deep --strict"))
    );
    assert_eq!(plans[0]["execution_plan"]["clone_backup_cmd"][0], "ditto");
    assert_eq!(plans[0]["execution_plan"]["strip_xattr_cmd"][0], "xattr");
    assert!(plans[0]["execution_plan"]["elevation_plan"].is_null());

    // 3. Root-owned bundle plan surfaces ElevationPlan (`sudo sh -c ...`)
    let mac_profile = PlatformProfile {
        os: OsKind::MacOs {
            version: "15.2".to_string(),
        },
        arch: "aarch64".to_string(),
        hostname: "mac-arm64".to_string(),
        is_wsl: false,
        is_container: false,
        desktop_env: Some("Aqua".to_string()),
        privilege: PrivilegeLevel::User,
        package_managers: Vec::new(),
        toolchains: Vec::new(),
        elevation_tools: vec![ElevationTool::Sudo],
    };
    let root_cand = broomie_core::SlimCandidate {
        app_name: "RootApp".to_string(),
        bundle_path: PathBuf::from("/Applications/RootApp.app"),
        binary_paths: vec![PathBuf::from(
            "/Applications/RootApp.app/Contents/MacOS/RootApp",
        )],
        reclaimable_bytes: 2_500_000,
        skipped_reason: None,
    };
    let root_plan = crate::commands::slim::build_bundle_plan(&root_cand, &mac_profile, false);
    assert!(root_plan.requires_elevation);
    assert!(root_plan.clone_backup_command.contains("ditto --clone"));
    assert!(root_plan.strip_xattr_command.contains("xattr -cr"));
    assert!(
        root_plan
            .codesign_command
            .contains("codesign --verify --deep --strict")
    );
    let elev_plan = root_plan
        .execution_plan
        .elevation_plan
        .as_ref()
        .expect("root-owned bundle should produce ElevationPlan");
    assert_eq!(elev_plan.target_program, "sh");
    let elev_script = elev_plan.target_args.join(" ");
    assert!(elev_script.contains("ditto --clone"));
    assert!(elev_script.contains("xattr -cr"));
    assert!(elev_script.contains("lipo -thin arm64"));
    assert!(elev_script.contains("codesign --verify --deep --strict"));
}

#[tokio::test]
async fn care_scan_apply_dry_run_yes_and_refusal() {
    let backend = mock_backend();

    // 1. `broomie care --json` (read-only scan)
    let cli_scan = Cli::try_parse_from(["broomie", "care", "--json"]).expect("parse care");
    let mut out_scan = Vec::new();
    execute_cli(cli_scan, backend.clone(), &mut out_scan)
        .await
        .expect("care --json");
    let val_scan: serde_json::Value = serde_json::from_slice(&out_scan).expect("valid json");
    assert!(val_scan["pre_health"]["score"].as_u64().is_some());
    assert!(
        val_scan["safe_clean_items"]
            .as_array()
            .is_some_and(|items| !items.is_empty())
    );
    assert!(val_scan["safe_reclaimable_bytes"].as_u64().unwrap_or(0) > 0);
    assert!(val_scan["skipped_non_safe_count"].as_u64().is_some());
    assert!(val_scan["optimizations"]["recommendations"].is_array());
    assert!(val_scan["agent_anomalies"].as_u64().is_some());
    assert!(val_scan["hygiene_count"].as_u64().is_some());

    // Human scan output
    let cli_human = Cli::try_parse_from(["broomie", "care"]).expect("parse care human");
    let mut out_human = Vec::new();
    execute_cli(cli_human, backend.clone(), &mut out_human)
        .await
        .expect("care human");
    let text_human = String::from_utf8(out_human).expect("utf8");
    assert!(text_human.contains("Pre-Health Score:"));
    assert!(text_human.contains("Safe Reclaimable:"));

    // 2. `broomie care --apply` without -y or --dry-run must refuse non-interactively
    let cli_refuse = Cli::try_parse_from(["broomie", "care", "--apply"]).expect("parse care apply");
    let mut out_refuse = Vec::new();
    let err = execute_cli_with_confirm(
        cli_refuse,
        backend.clone(),
        &ConfirmPolicy::RefuseNonInteractive,
        &mut out_refuse,
    )
    .await
    .expect_err("care --apply without -y must refuse non-interactively");
    assert!(err.to_string().contains("refusing non-interactive"));

    // 3. `broomie care --apply --dry-run --json` succeeds without -y
    let cli_dry = Cli::try_parse_from(["broomie", "care", "--apply", "--dry-run", "--json"])
        .expect("parse care apply dry-run");
    let mut out_dry = Vec::new();
    execute_cli_with_confirm(
        cli_dry,
        backend.clone(),
        &ConfirmPolicy::RefuseNonInteractive,
        &mut out_dry,
    )
    .await
    .expect("care --apply --dry-run --json");
    let val_dry: serde_json::Value = serde_json::from_slice(&out_dry).expect("valid json");
    assert_eq!(val_dry["dry_run"], true);
    assert_eq!(val_dry["clean_summary"]["mode"], "DryRun");
    assert!(val_dry["pre_health"]["score"].as_u64().is_some());
    assert!(val_dry["post_health"]["score"].as_u64().is_some());
    assert!(
        val_dry["clean_summary"]["succeeded_count"]
            .as_u64()
            .unwrap_or(0)
            > 0
    );

    // 4. `broomie care --apply -y --json` succeeds with Trash mode
    let cli_yes = Cli::try_parse_from(["broomie", "care", "--apply", "-y", "--json"])
        .expect("parse care apply -y");
    let mut out_yes = Vec::new();
    execute_cli_with_confirm(
        cli_yes,
        backend.clone(),
        &ConfirmPolicy::RefuseNonInteractive,
        &mut out_yes,
    )
    .await
    .expect("care --apply -y --json");
    let val_yes: serde_json::Value = serde_json::from_slice(&out_yes).expect("valid json");
    assert_eq!(val_yes["dry_run"], false);
    assert_eq!(val_yes["clean_summary"]["mode"], "Trash");
    assert!(
        val_yes["clean_summary"]["freed_bytes"]
            .as_u64()
            .unwrap_or(0)
            > 0
    );
    assert!(val_yes["post_health"]["score"].as_u64().is_some());

    // Human apply output
    let cli_apply_human =
        Cli::try_parse_from(["broomie", "care", "--apply", "--dry-run"]).expect("parse");
    let mut out_apply_human = Vec::new();
    execute_cli_with_confirm(
        cli_apply_human,
        backend,
        &ConfirmPolicy::RefuseNonInteractive,
        &mut out_apply_human,
    )
    .await
    .expect("care --apply --dry-run human");
    let text_apply = String::from_utf8(out_apply_human).expect("utf8");
    assert!(text_apply.contains("Health Score:"));
    assert!(text_apply.contains("Freed Bytes:"));
    assert!(text_apply.contains("Skipped Count:"));
}

#[tokio::test]
async fn hygiene_list_and_run_json_and_human() {
    let backend = mock_backend();

    // 1. `broomie hygiene list --json`
    let cli_list =
        Cli::try_parse_from(["broomie", "hygiene", "list", "--json"]).expect("parse list");
    let mut out_list = Vec::new();
    execute_cli(cli_list, backend.clone(), &mut out_list)
        .await
        .expect("hygiene list --json");
    let profiles: serde_json::Value =
        serde_json::from_slice(&out_list).expect("valid hygiene list json");
    let arr = profiles.as_array().expect("profiles array");
    assert!(arr.len() >= 3);
    let daily = arr
        .iter()
        .find(|p| p["name"] == "daily-safe")
        .expect("daily-safe profile present");
    assert_eq!(daily["interval_hours"], 24);
    assert_eq!(daily["enabled"], false);
    assert_eq!(daily["dry_run_only"], false);
    assert!(daily["categories"].is_array());

    // Human list output
    let cli_list_human =
        Cli::try_parse_from(["broomie", "hygiene", "list"]).expect("parse list human");
    let mut out_list_human = Vec::new();
    execute_cli(cli_list_human, backend.clone(), &mut out_list_human)
        .await
        .expect("hygiene list human");
    let text_list = String::from_utf8(out_list_human).expect("utf8");
    assert!(text_list.contains("daily-safe"));
    assert!(text_list.contains("weekly-dev"));

    // 2. `broomie hygiene run --profile daily-safe --dry-run --json`
    let cli_run = Cli::try_parse_from([
        "broomie",
        "hygiene",
        "run",
        "--profile",
        "daily-safe",
        "--dry-run",
        "--json",
    ])
    .expect("parse hygiene run");
    let mut out_run = Vec::new();
    execute_cli(cli_run, backend.clone(), &mut out_run)
        .await
        .expect("hygiene run --json");
    let val_run: serde_json::Value = serde_json::from_slice(&out_run).expect("valid json");
    assert_eq!(val_run["profile_name"], "daily-safe");
    assert_eq!(val_run["mode"], "DryRun");
    assert!(val_run["succeeded_count"].as_u64().unwrap_or(0) > 0);

    // 3. Positional invocation (matching systemd/launchd/schtasks unit ExecStart)
    let cli_pos = Cli::try_parse_from([
        "broomie",
        "hygiene",
        "run",
        "weekly-dev",
        "--dry-run",
        "--json",
    ])
    .expect("parse positional hygiene run");
    let mut out_pos = Vec::new();
    execute_cli(cli_pos, backend.clone(), &mut out_pos)
        .await
        .expect("hygiene run positional");
    let val_pos: serde_json::Value = serde_json::from_slice(&out_pos).expect("valid json");
    assert_eq!(val_pos["profile_name"], "weekly-dev");
    assert_eq!(val_pos["mode"], "DryRun");

    // 4. `dev-cache-sweep` appears in list, installs/enables schedule, reports status, runs Permanent, and uninstalls cleanly
    let sweep_item = arr
        .iter()
        .find(|p| p["name"] == "dev-cache-sweep")
        .expect("dev-cache-sweep present");
    assert_eq!(sweep_item["interval_hours"], 72);
    assert_eq!(sweep_item["permanent_delete"], true);
    assert_eq!(sweep_item["stale_days"], 7);

    let cli_install = Cli::try_parse_from([
        "broomie",
        "hygiene",
        "install-timer",
        "--profile",
        "dev-cache-sweep",
        "--interval-hours",
        "24",
        "--stale-days",
        "3",
        "--json",
    ])
    .expect("parse install-timer");
    let mut out_install = Vec::new();
    execute_cli(cli_install, backend.clone(), &mut out_install)
        .await
        .expect("install-timer");
    let val_install: serde_json::Value = serde_json::from_slice(&out_install).expect("json");
    assert_eq!(val_install["installed"], true);
    assert_eq!(val_install["active"], true);
    assert_eq!(val_install["interval_minutes"], 24 * 60);

    let cli_status = Cli::try_parse_from([
        "broomie",
        "hygiene",
        "status",
        "--profile",
        "dev-cache-sweep",
        "--json",
    ])
    .expect("parse hygiene status");
    let mut out_status = Vec::new();
    execute_cli(cli_status, backend.clone(), &mut out_status)
        .await
        .expect("hygiene status");
    let val_status: serde_json::Value = serde_json::from_slice(&out_status).expect("json");
    assert_eq!(val_status["profile"]["name"], "dev-cache-sweep");
    assert_eq!(val_status["profile"]["enabled"], true);
    assert_eq!(val_status["profile"]["interval_hours"], 24);
    assert_eq!(val_status["profile"]["stale_days"], 3);
    assert_eq!(val_status["deletion_mode"], "Permanent");
    assert_eq!(val_status["timer"]["installed"], true);
    assert_eq!(val_status["steps"].as_array().map(Vec::len), Some(4));

    let cli_live_sweep =
        Cli::try_parse_from(["broomie", "hygiene", "run", "dev-cache-sweep", "--json"])
            .expect("parse live dev-cache-sweep");
    let mut out_sweep = Vec::new();
    execute_cli(cli_live_sweep, backend.clone(), &mut out_sweep)
        .await
        .expect("live dev-cache-sweep");
    let val_sweep: serde_json::Value = serde_json::from_slice(&out_sweep).expect("json");
    assert_eq!(val_sweep["profile_name"], "dev-cache-sweep");
    assert_eq!(val_sweep["mode"], "Permanent");
    assert!(val_sweep["succeeded_count"].as_u64().unwrap_or(0) >= 2);

    let cli_uninstall = Cli::try_parse_from([
        "broomie",
        "hygiene",
        "uninstall-timer",
        "--profile",
        "dev-cache-sweep",
        "--json",
    ])
    .expect("parse uninstall-timer");
    let mut out_uninstall = Vec::new();
    execute_cli(cli_uninstall, backend, &mut out_uninstall)
        .await
        .expect("uninstall-timer");
    let val_uninstall: serde_json::Value = serde_json::from_slice(&out_uninstall).expect("json");
    assert_eq!(val_uninstall["installed"], false);
}

#[tokio::test]
async fn dev_sweep_days_inspects_rust_target_roots() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let home = tmp.path().to_path_buf();
    let proj = home.join("Projects/my-rust-crate");
    let old_deps = proj.join("target/debug/deps");
    std::fs::create_dir_all(&old_deps).expect("mkdir deps");
    std::fs::write(
        proj.join("Cargo.toml"),
        "[package]\nname = \"my-rust-crate\"\n",
    )
    .expect("write Cargo.toml");

    let stale_rlib = old_deps.join("libold_dep-1234.rlib");
    {
        let mut file = std::fs::File::create(&stale_rlib).expect("create rlib");
        std::io::Write::write_all(&mut file, &[0xAB; 4096]).expect("write rlib");
        let forty_days_ago =
            std::time::SystemTime::now() - std::time::Duration::from_secs(40 * 86_400);
        file.set_modified(forty_days_ago).expect("backdate rlib");
    }

    struct RustSweepMockBackend {
        paths: StandardPaths,
        profile: PlatformProfile,
        items: Vec<broomie_core::cleaners::CleanItem>,
        seen_sweep_days: std::sync::Arc<std::sync::Mutex<Option<Option<u64>>>>,
    }

    impl CoreBackend for RustSweepMockBackend {
        fn execute<'life0, 'async_trait>(
            &'life0 self,
            cmd: CoreCommand,
            events: mpsc::Sender<CoreEvent>,
            _cancel: CancellationToken,
        ) -> std::pin::Pin<
            Box<dyn std::future::Future<Output = Result<(), BroomieError>> + Send + 'async_trait>,
        >
        where
            'life0: 'async_trait,
            Self: 'async_trait,
        {
            let mut items = self.items.clone();
            let seen_sweep_days = self.seen_sweep_days.clone();
            Box::pin(async move {
                if let CoreCommand::ScanCleaners {
                    profile,
                    sweep_days,
                    ..
                } = cmd
                {
                    if let Ok(mut guard) = seen_sweep_days.lock() {
                        *guard = Some(sweep_days);
                    }
                    if let Some(max_age_days) = sweep_days {
                        for item in self.items.iter() {
                            if let Some(root) = &item.allowed_root {
                                items.extend(broomie_core::cleaners::cargo_sweep_items_for_target(
                                    root,
                                    max_age_days,
                                ));
                            }
                        }
                    }
                    let total_bytes = items.iter().fold(0u64, |acc, i| acc + i.size_bytes);
                    let selected_bytes = items
                        .iter()
                        .filter(|i| i.selected_by_default)
                        .fold(0u64, |acc, i| acc + i.size_bytes);
                    events
                        .send(CoreEvent::ScanCompleted(broomie_core::ScanSummary {
                            profile,
                            items,
                            total_bytes,
                            selected_bytes,
                            duration_ms: 1,
                        }))
                        .await
                        .map_err(|e| BroomieError::Other(e.to_string()))?;
                }
                Ok(())
            })
        }

        fn profile(&self) -> PlatformProfile {
            self.profile.clone()
        }

        fn config(&self) -> BroomieConfig {
            BroomieConfig::default()
        }

        fn paths(&self) -> StandardPaths {
            self.paths.clone()
        }
    }

    let target_dir = proj.join("target");
    let recent_item = broomie_core::cleaners::CleanItem {
        id: "dev.projects:my-rust-crate".to_string(),
        cleaner_id: "dev.projects".to_string(),
        label: "Rust target (my-rust-crate)".to_string(),
        path: target_dir,
        allowed_root: Some(proj.clone()),
        size_bytes: 4096,
        file_count: 1,
        category: broomie_core::cleaners::CleanerCategory::DevProject,
        risk: broomie_core::cleaners::RiskLevel::Moderate,
        method: broomie_core::cleaners::CleanMethod::FileDelete,
        selected_by_default: false,
        requires_elevation: None,
        active_pids: Vec::new(),
        activity: Some(broomie_core::cleaners::ProjectActivityStatus::Recent { idle_days: 1 }),
        guard_process_names: Vec::new(),
        guard_app_label: None,
        notes: None,
    };

    let seen_sweep_days = std::sync::Arc::new(std::sync::Mutex::new(None));
    let sweep_backend: Arc<dyn CoreBackend> = Arc::new(RustSweepMockBackend {
        paths: StandardPaths::for_home(home.clone()),
        profile: PlatformProfile {
            os: OsKind::Linux(broomie_core::platform::LinuxDistro::Arch),
            arch: "x86_64".to_string(),
            hostname: "test".to_string(),
            is_wsl: false,
            is_container: false,
            desktop_env: None,
            privilege: PrivilegeLevel::User,
            package_managers: Vec::new(),
            toolchains: Vec::new(),
            elevation_tools: Vec::new(),
        },
        items: vec![recent_item],
        seen_sweep_days: seen_sweep_days.clone(),
    });

    let days_str = broomie_core::cleaners::DEFAULT_CARGO_SWEEP_MAX_AGE_DAYS.to_string();
    let cli_dev = Cli::try_parse_from(["broomie", "dev", "--sweep-days", &days_str, "--json"])
        .expect("parse dev --sweep-days");
    let mut out_dev = Vec::new();
    execute_cli(cli_dev, sweep_backend, &mut out_dev)
        .await
        .expect("dev --sweep-days --json");
    assert_eq!(
        *seen_sweep_days.lock().expect("lock sweep_days"),
        Some(Some(
            broomie_core::cleaners::DEFAULT_CARGO_SWEEP_MAX_AGE_DAYS
        )),
        "run_dev must forward sweep_days directly to CoreCommand::ScanCleaners"
    );
    let val_dev: serde_json::Value = serde_json::from_slice(&out_dev).expect("valid json");
    let items = val_dev["items"].as_array().expect("items array");
    assert!(
        items
            .iter()
            .any(|i| i["cleaner_id"] == "dev.rust.sweep" && i["size_bytes"] == 4096),
        "expected dev.rust.sweep item in dev --sweep-days output: {items:?}"
    );
    assert!(
        !items
            .iter()
            .any(|i| i["id"] == "dev.projects:my-rust-crate"),
        "recent whole target/ item should not be included when --all is omitted"
    );

    // Verify RealCoreBackend enforces config.excludes on --sweep-days (no CLI bypass)
    let mut excluded_cfg = BroomieConfig::default();
    excluded_cfg
        .excludes
        .push(proj.to_string_lossy().into_owned());
    let real_backend: Arc<dyn CoreBackend> = Arc::new(
        broomie_core::RealCoreBackend::with_context(
            PlatformProfile::detect(),
            StandardPaths::for_home(home),
            excluded_cfg,
            None,
        )
        .expect("RealCoreBackend"),
    );
    let cli_real = Cli::try_parse_from(["broomie", "dev", "--sweep-days", &days_str, "--json"])
        .expect("parse real dev --sweep-days");
    let mut out_real = Vec::new();
    execute_cli(cli_real, real_backend, &mut out_real)
        .await
        .expect("real dev --sweep-days --json");
    let val_real: serde_json::Value = serde_json::from_slice(&out_real).expect("real json");
    let real_items = val_real["items"].as_array().expect("real items array");
    assert!(
        !real_items.iter().any(|i| {
            i["path"]
                .as_str()
                .is_some_and(|p| p.starts_with(proj.to_string_lossy().as_ref()))
        }),
        "excluded project must not emit dev.rust.sweep items: {real_items:?}"
    );
}

#[tokio::test]
async fn analyze_hidden_space_insights_and_uninstall_warnings_and_refs() {
    let backend = mock_backend();

    let cli_analyze =
        Cli::try_parse_from(["broomie", "analyze", "/tmp/mock-root", "--json"]).expect("parse");
    let mut out_analyze = Vec::new();
    execute_cli(cli_analyze, backend.clone(), &mut out_analyze)
        .await
        .expect("analyze json");
    let val_analyze: serde_json::Value = serde_json::from_slice(&out_analyze).expect("json");
    let insights = val_analyze["hidden_space_insights"]
        .as_array()
        .expect("hidden_space_insights array");
    assert_eq!(insights.len(), 2);
    assert!(insights.iter().any(|i| i["id"] == "old_downloads_90d"));

    let cli_analyze_human =
        Cli::try_parse_from(["broomie", "analyze", "/tmp/mock-root"]).expect("parse");
    let mut out_analyze_human = Vec::new();
    execute_cli(cli_analyze_human, backend.clone(), &mut out_analyze_human)
        .await
        .expect("analyze human");
    let human_analyze = String::from_utf8(out_analyze_human).expect("utf8");
    assert!(human_analyze.contains("== Hidden Space Insights =="));
    assert!(human_analyze.contains("Old Downloads"));

    // Uninstall surfaces post-uninstall config_refs (JSON + human)
    let cli_uninst = Cli::try_parse_from([
        "broomie",
        "uninstall",
        "old-editor",
        "--remnants-only",
        "--dry-run",
        "--json",
    ])
    .expect("parse");
    let mut out_uninst = Vec::new();
    execute_cli(cli_uninst, backend.clone(), &mut out_uninst)
        .await
        .expect("uninstall json");
    let val_uninst: serde_json::Value = serde_json::from_slice(&out_uninst).expect("json");
    assert_eq!(val_uninst["mode"], "DryRun");
    assert!(val_uninst["official_warning"].is_null());
    let refs = val_uninst["config_refs"]
        .as_array()
        .expect("config_refs array");
    assert_eq!(refs.len(), 1);
    assert_eq!(refs[0]["line"], 14);
    assert_eq!(refs[0]["matched_token"], "old-editor");

    let cli_uninst_human = Cli::try_parse_from([
        "broomie",
        "uninstall",
        "old-editor",
        "--remnants-only",
        "--dry-run",
    ])
    .expect("parse");
    let mut out_uninst_human = Vec::new();
    execute_cli(cli_uninst_human, backend.clone(), &mut out_uninst_human)
        .await
        .expect("uninstall human");
    let human_uninst = String::from_utf8(out_uninst_human).expect("utf8");
    assert!(human_uninst.contains("Post-Uninstall Config References"));
    assert!(human_uninst.contains(".zshrc:14 (matched: old-editor)"));

    // Official uninstaller warning surfaced prominently in JSON + human
    let cli_edr = Cli::try_parse_from([
        "broomie",
        "uninstall",
        "com.crowdstrike.falcon",
        "-y",
        "--json",
    ])
    .expect("parse");
    let mut out_edr = Vec::new();
    execute_cli(cli_edr, backend.clone(), &mut out_edr)
        .await
        .expect("edr uninstall json");
    let val_edr: serde_json::Value = serde_json::from_slice(&out_edr).expect("json");
    assert_eq!(val_edr["skipped_count"], 1);
    assert_eq!(val_edr["succeeded_count"], 0);
    assert!(
        val_edr["official_warning"]
            .as_str()
            .is_some_and(|w| w.contains("CrowdStrike"))
    );

    let cli_edr_human =
        Cli::try_parse_from(["broomie", "uninstall", "com.crowdstrike.falcon", "-y"])
            .expect("parse");
    let mut out_edr_human = Vec::new();
    execute_cli(cli_edr_human, backend, &mut out_edr_human)
        .await
        .expect("edr uninstall human");
    let human_edr = String::from_utf8(out_edr_human).expect("utf8");
    assert!(human_edr.contains("WARNING:"));
    assert!(human_edr.contains("CrowdStrike"));
}

#[tokio::test]
async fn m2_status_single_and_watch_ndjson_and_human() {
    let backend = mock_backend();

    // 1. Single status --json
    let cli_json = Cli::try_parse_from(["broomie", "status", "--json"]).expect("parse");
    let mut out_json = Vec::new();
    execute_cli(cli_json, backend.clone(), &mut out_json)
        .await
        .expect("status --json");
    let val: serde_json::Value = serde_json::from_slice(&out_json).expect("valid status JSON");
    assert!(val["health"]["score"].as_u64().is_some());
    assert!(val["health"]["grade"].as_str().is_some());
    assert!(val["resources"]["cpu_total_percent"].as_f64().is_some());
    assert_eq!(val["hardware"]["battery"]["present"], true);
    assert_eq!(
        val["hardware"]["smart_disks"].as_array().map(Vec::len),
        Some(1)
    );
    let net = val["network"].as_array().expect("network array");
    assert_eq!(net.len(), 2);
    assert_eq!(net[0]["process_name"], "firefox");

    // 2. Human status output
    let cli_human = Cli::try_parse_from(["broomie", "status"]).expect("parse");
    let mut out_human = Vec::new();
    execute_cli(cli_human, backend.clone(), &mut out_human)
        .await
        .expect("status human");
    let human = String::from_utf8(out_human).expect("utf8");
    assert!(human.contains("broomie status"));
    assert!(human.contains("Health Score:"));
    assert!(human.contains("CPU:"));
    assert!(human.contains("RAM:"));
    assert!(human.contains("Swap:"));
    assert!(human.contains("Battery:"));
    assert!(human.contains("SMART Disks"));
    assert!(human.contains("Top Networked Processes"));
    assert!(human.contains("firefox"));

    // 3. Watch mode with --count 2 --interval 1 --json emits 2 valid NDJSON lines
    let cli_watch = Cli::try_parse_from([
        "broomie",
        "status",
        "--watch",
        "--count",
        "2",
        "--interval",
        "1",
        "--json",
    ])
    .expect("parse");
    let mut out_watch = Vec::new();
    execute_cli(cli_watch, backend.clone(), &mut out_watch)
        .await
        .expect("status watch ndjson");
    let ndjson_text = String::from_utf8(out_watch).expect("utf8");
    let lines: Vec<&str> = ndjson_text.lines().collect();
    assert_eq!(
        lines.len(),
        2,
        "expected 2 NDJSON lines, got: {ndjson_text}"
    );
    for line in lines {
        let tick_val: serde_json::Value =
            serde_json::from_str(line).expect("each NDJSON line must be valid JSON");
        assert!(tick_val["health"]["score"].as_u64().is_some());
        assert!(tick_val["network"].is_array());
    }

    // 4. Watch mode human with --count 2 --interval 0 (clamped to 1s)
    let cli_watch_human = Cli::try_parse_from([
        "broomie",
        "status",
        "--watch",
        "--count",
        "2",
        "--interval",
        "0",
    ])
    .expect("parse");
    let mut out_watch_human = Vec::new();
    execute_cli(cli_watch_human, backend, &mut out_watch_human)
        .await
        .expect("status watch human");
    let watch_human = String::from_utf8(out_watch_human).expect("utf8");
    assert!(watch_human.contains("[tick #1]"));
    assert!(watch_human.contains("[tick #2]"));
}

#[tokio::test]
async fn m2_outdated_json_and_human() {
    let backend = mock_backend();

    let cli_json = Cli::try_parse_from(["broomie", "outdated", "--json"]).expect("parse");
    let mut out_json = Vec::new();
    execute_cli(cli_json, backend.clone(), &mut out_json)
        .await
        .expect("outdated --json");
    let val: serde_json::Value = serde_json::from_slice(&out_json).expect("valid outdated JSON");
    let pkgs = val["packages"].as_array().expect("packages array");
    assert_eq!(pkgs.len(), 2);
    assert_eq!(pkgs[0]["manager"], "brew");
    assert_eq!(pkgs[0]["name"], "ripgrep");
    assert_eq!(pkgs[1]["manager"], "pacman");
    assert_eq!(pkgs[1]["name"], "neovim");

    let cli_human = Cli::try_parse_from(["broomie", "outdated"]).expect("parse");
    let mut out_human = Vec::new();
    execute_cli(cli_human, backend, &mut out_human)
        .await
        .expect("outdated human");
    let human = String::from_utf8(out_human).expect("utf8");
    assert!(human.contains("MANAGER"));
    assert!(human.contains("PACKAGE"));
    assert!(human.contains("CURRENT"));
    assert!(human.contains("LATEST"));
    assert!(human.contains("UPDATE CMD"));
    assert!(human.contains("ripgrep"));
    assert!(human.contains("brew upgrade ripgrep"));
    assert!(human.contains("neovim"));
    assert!(human.contains("pacman -Syu neovim"));
}

#[tokio::test]
async fn m2_uninstall_orphans_and_keep_data() {
    let backend = mock_backend();

    // 1. broomie uninstall --orphans --json
    let cli_orphans_json =
        Cli::try_parse_from(["broomie", "uninstall", "--orphans", "--json"]).expect("parse");
    let mut out_orphans_json = Vec::new();
    execute_cli(cli_orphans_json, backend.clone(), &mut out_orphans_json)
        .await
        .expect("uninstall --orphans --json");
    let orphans: serde_json::Value =
        serde_json::from_slice(&out_orphans_json).expect("valid orphans JSON");
    let arr = orphans.as_array().expect("orphans array");
    assert_eq!(arr.len(), 2);
    assert_eq!(arr[0]["confidence"], "High");
    assert_eq!(arr[0]["app_guess"], "RetiredApp");
    assert_eq!(arr[1]["confidence"], "Medium");
    assert_eq!(arr[1]["app_guess"], "LegacyNotes");

    // 2. broomie uninstall --orphans (human table with [High]/[Medium] tags)
    let cli_orphans_human =
        Cli::try_parse_from(["broomie", "uninstall", "--orphans"]).expect("parse");
    let mut out_orphans_human = Vec::new();
    execute_cli(cli_orphans_human, backend.clone(), &mut out_orphans_human)
        .await
        .expect("uninstall --orphans human");
    let orphans_human = String::from_utf8(out_orphans_human).expect("utf8");
    assert!(orphans_human.contains("Orphaned App Data"));
    assert!(orphans_human.contains("[High]"));
    assert!(orphans_human.contains("[Medium]"));
    assert!(orphans_human.contains("RetiredApp"));
    assert!(orphans_human.contains("LegacyNotes"));

    // 3. broomie uninstall old-editor --keep-data --dry-run --json
    let spy_backend = Arc::new(NativePromptMockBackend::new(backend.profile()));
    let spy_dyn: Arc<dyn CoreBackend> = spy_backend.clone();
    let cli_keep_data = Cli::try_parse_from([
        "broomie",
        "uninstall",
        "old-editor",
        "--keep-data",
        "--dry-run",
        "--json",
    ])
    .expect("parse");
    let mut out_keep = Vec::new();
    execute_cli(cli_keep_data, spy_dyn, &mut out_keep)
        .await
        .expect("uninstall --keep-data --dry-run --json");
    let keep_val: serde_json::Value =
        serde_json::from_slice(&out_keep).expect("valid uninstall keep-data JSON");
    assert_eq!(keep_val["mode"], "DryRun");
    // old-editor's mock remnant is RemnantKind::Config (.config/old-editor), which is
    // non-personal config and remains eligible even when keep_data=true.
    assert_eq!(keep_val["succeeded_count"], 1);

    let cmds = spy_backend.take_commands();
    assert!(
        cmds.iter().any(|c| matches!(
            c,
            CoreCommand::UninstallApp {
                app_identifier,
                remnants_only: false,
                keep_data: true,
                ..
            } if app_identifier == "old-editor"
        )),
        "expected UninstallApp with keep_data=true, got {cmds:?}"
    );
}

#[tokio::test]
async fn m2_update_cli_parsing_formatting_and_validation() {
    let backend = mock_backend();

    // Parse check with defaults and explicit flags
    let parsed = Cli::try_parse_from([
        "broomie",
        "update",
        "--check",
        "--repo",
        "era-oss/broomie",
        "--json",
    ])
    .expect("parse update");
    assert!(matches!(
        parsed.command,
        Some(crate::cli::Commands::Update(_))
    ));

    // Invalid repo slug fails before network call
    let bad_cli =
        Cli::try_parse_from(["broomie", "update", "--repo", "invalid-slug"]).expect("parse");
    let mut out_err = Vec::new();
    let err = execute_cli(bad_cli, backend, &mut out_err)
        .await
        .expect_err("invalid slug must fail");
    assert!(err.to_string().contains("invalid GitHub repo slug"));

    // Verify human and JSON rendering of UpdateCheckResult
    let sample = broomie_core::UpdateCheckResult {
        current_version: "0.2.0".to_string(),
        latest_version: "0.3.0".to_string(),
        update_available: true,
        release_url: "https://github.com/era-oss/broomie/releases/tag/v0.3.0".to_string(),
        asset_name: Some("broomie-x86_64-unknown-linux-gnu.tar.xz".to_string()),
        asset_url: Some(
            "https://example.invalid/broomie-x86_64-unknown-linux-gnu.tar.xz".to_string(),
        ),
        sha256_url: Some(
            "https://example.invalid/broomie-x86_64-unknown-linux-gnu.tar.xz.sha256".to_string(),
        ),
        notes_excerpt: Some("Hardware health & self-update check".to_string()),
        ..Default::default()
    };

    let mut out_human = Vec::new();
    crate::commands::status::write_update_result(&mut out_human, &sample, false)
        .expect("write update human");
    let human = String::from_utf8(out_human).expect("utf8");
    assert!(human.contains("0.2.0"));
    assert!(human.contains("0.3.0"));
    assert!(human.contains("Update available"));
    assert!(human.contains("broomie-x86_64-unknown-linux-gnu.tar.xz"));
    assert!(human.contains(".sha256"));

    let mut out_json = Vec::new();
    crate::commands::status::write_update_result(&mut out_json, &sample, true)
        .expect("write update json");
    let json_val: serde_json::Value = serde_json::from_slice(&out_json).expect("valid update json");
    assert_eq!(json_val["update_available"], true);
    assert_eq!(json_val["latest_version"], "0.3.0");
}

#[tokio::test]
async fn m3_dupes_media_json_and_human_with_keep_badge() {
    let profile = broomie_core::platform::PlatformProfile::detect();
    let mock = Arc::new(NativePromptMockBackend::new(profile));
    let backend: Arc<dyn CoreBackend> = mock.clone();

    let cli_json = Cli::try_parse_from([
        "broomie",
        "dupes",
        "/tmp/mock-media",
        "--media",
        "--max-distance",
        "4",
        "--include-video",
        "--json",
    ])
    .expect("parse dupes --media --json");
    let mut out_json = Vec::new();
    execute_cli(cli_json, backend.clone(), &mut out_json)
        .await
        .expect("run dupes --media --json");

    let cmds = mock.take_commands();
    let expected_media =
        crate::commands::resolve_cwd_path(PathBuf::from("/tmp/mock-media")).expect("resolve media");
    assert!(
        cmds.iter().any(|c| matches!(
            c,
            CoreCommand::FindMediaDuplicates {
                root,
                max_hamming_distance: 4,
                include_video: true,
            } if root == &expected_media
        )),
        "expected FindMediaDuplicates command, got {cmds:?}"
    );

    let val: serde_json::Value = serde_json::from_slice(&out_json).expect("valid json");
    assert!(val.get("duplicates").is_none());
    assert_eq!(val["media_duplicates"]["scanned_images"], 12);
    assert_eq!(val["media_duplicates"]["scanned_video"], 2);
    assert_eq!(val["media_duplicates"]["cache_hits"], 3);
    assert_eq!(
        val["media_duplicates"]["groups"][0]["items"][0]["is_recommended_keep"],
        true
    );

    let cli_human = Cli::try_parse_from([
        "broomie",
        "dupes",
        "/tmp/mock-media",
        "--media",
        "--max-distance",
        "4",
        "--include-video",
    ])
    .expect("parse dupes --media human");
    let mut out_human = Vec::new();
    execute_cli(cli_human, backend, &mut out_human)
        .await
        .expect("run dupes --media human");
    let human = String::from_utf8(out_human).expect("utf8");
    assert!(human.contains("images: 12, audio: 4, video: 2, cache_hits: 3"));
    assert!(human.contains("[Keep]"));
    assert!(human.contains("3840x2160"));
    assert!(human.contains("lossless"));
    assert!(human.contains("1920x1080"));
    assert!(human.contains("distance=2"));

    // Verify video_skipped_no_ffmpeg hint and audio kbps metadata rendering
    let synthetic = broomie_core::analyzer::MediaDuplicateReport {
        scanned_images: 0,
        scanned_audio: 2,
        scanned_video: 0,
        cache_hits: 1,
        video_skipped_no_ffmpeg: true,
        groups: vec![broomie_core::analyzer::MediaDuplicateGroup {
            kind: broomie_core::analyzer::MediaKind::Audio,
            group_key: "artist|track".to_string(),
            max_hamming_distance: 0,
            items: vec![
                broomie_core::analyzer::MediaItem {
                    path: PathBuf::from("/tmp/track.flac"),
                    kind: broomie_core::analyzer::MediaKind::Audio,
                    size_bytes: 30_000_000,
                    width: None,
                    height: None,
                    bitrate: Some(1024),
                    duration_ms: Some(180_000),
                    is_lossless: true,
                    dhash: None,
                    audio_key: Some("artist|track".to_string()),
                    is_recommended_keep: true,
                    exif_taken_at: None,
                    acoustic_fp: None,
                },
                broomie_core::analyzer::MediaItem {
                    path: PathBuf::from("/tmp/track.mp3"),
                    kind: broomie_core::analyzer::MediaKind::Audio,
                    size_bytes: 4_500_000,
                    width: None,
                    height: None,
                    bitrate: Some(320),
                    duration_ms: Some(180_000),
                    is_lossless: false,
                    dhash: None,
                    audio_key: Some("artist|track".to_string()),
                    is_recommended_keep: false,
                    exif_taken_at: None,
                    acoustic_fp: None,
                },
            ],
            wasted_bytes: 4_500_000,
        }],
        total_wasted_bytes: 4_500_000,
    };
    let mut synth_out = Vec::new();
    crate::commands::analyze::write_media_dupes_human(
        &mut synth_out,
        std::path::Path::new("/tmp"),
        &synthetic,
    )
    .expect("write synthetic media report");
    let synth_text = String::from_utf8(synth_out).expect("utf8");
    assert!(synth_text.contains("ffmpeg"));
    assert!(synth_text.contains("[Keep] /tmp/track.flac"));
    assert!(synth_text.contains("1024 kbps"));
    assert!(synth_text.contains("320 kbps"));
    assert!(synth_text.contains("lossless"));
}

#[tokio::test]
async fn m3_dupes_broken_files_and_bad_extensions_json_human_and_compat() {
    let profile = broomie_core::platform::PlatformProfile::detect();
    let mock = Arc::new(NativePromptMockBackend::new(profile));
    let backend: Arc<dyn CoreBackend> = mock.clone();

    // Combined --broken-files --bad-extensions --json
    let cli_json = Cli::try_parse_from([
        "broomie",
        "dupes",
        "/tmp/mock-hygiene",
        "--broken-files",
        "--bad-extensions",
        "--json",
    ])
    .expect("parse broken/bad-extensions json");
    let mut out_json = Vec::new();
    execute_cli(cli_json, backend.clone(), &mut out_json)
        .await
        .expect("run dupes broken/bad-extensions json");

    let cmds = mock.take_commands();
    let expected_hygiene = crate::commands::resolve_cwd_path(PathBuf::from("/tmp/mock-hygiene"))
        .expect("resolve hygiene");
    assert!(
        cmds.iter().any(|c| matches!(
            c,
            CoreCommand::ScanBrokenFiles {
                root,
                check_bad_extensions: true,
            } if root == &expected_hygiene
        )),
        "expected ScanBrokenFiles command, got {cmds:?}"
    );

    let val: serde_json::Value = serde_json::from_slice(&out_json).expect("valid json");
    assert_eq!(val["broken_files"]["scanned_files"], 64);
    assert_eq!(val["broken_files"]["broken_files"][0]["format"], "pdf");
    assert_eq!(
        val["broken_files"]["bad_extensions"][0]["detected_mime"],
        "image/png"
    );

    // Human output
    let cli_human = Cli::try_parse_from([
        "broomie",
        "dupes",
        "/tmp/mock-hygiene",
        "--broken-files",
        "--bad-extensions",
    ])
    .expect("parse broken/bad-extensions human");
    let mut out_human = Vec::new();
    execute_cli(cli_human, backend.clone(), &mut out_human)
        .await
        .expect("run dupes broken/bad-extensions human");
    let human = String::from_utf8(out_human).expect("utf8");
    assert!(human.contains("[pdf]"));
    assert!(human.contains("missing PDF %%EOF trailer"));
    assert!(human.contains("truncated.pdf"));
    assert!(human.contains("jpg -> png (image/png)"));
    assert!(human.contains("actually_png.jpg"));

    // Backward compatibility when no new flags are passed
    let cli_compat =
        Cli::try_parse_from(["broomie", "dupes", "/tmp/mock-compat", "--json"]).expect("parse");
    let mut out_compat = Vec::new();
    execute_cli(cli_compat, backend, &mut out_compat)
        .await
        .expect("run compat dupes");
    let compat_val: serde_json::Value =
        serde_json::from_slice(&out_compat).expect("valid compat json");
    assert!(compat_val.get("duplicates").is_some());
    assert!(compat_val.get("hygiene").is_some());
    assert!(compat_val.get("min_size_bytes").is_some());
    assert!(compat_val.get("media_duplicates").is_none());
    assert!(compat_val.get("broken_files").is_none());
}

#[tokio::test]
async fn m3_sentinel_status_events_install_uninstall_json_and_human() {
    let profile = broomie_core::platform::PlatformProfile::detect();
    let mock = Arc::new(NativePromptMockBackend::new(profile));
    let backend: Arc<dyn CoreBackend> = mock.clone();

    // 1. status (--json and human)
    let cli_status_json =
        Cli::try_parse_from(["broomie", "sentinel", "status", "--json"]).expect("parse");
    let mut out_status_json = Vec::new();
    execute_cli(cli_status_json, backend.clone(), &mut out_status_json)
        .await
        .expect("sentinel status json");
    let status_val: serde_json::Value =
        serde_json::from_slice(&out_status_json).expect("valid status json");
    assert_eq!(status_val["backend"], "systemd-user");
    assert_eq!(status_val["service_installed"], false);
    assert!(status_val["watch_paths"].is_array());

    let cli_status_human = Cli::try_parse_from(["broomie", "sentinel", "status"]).expect("parse");
    let mut out_status_human = Vec::new();
    execute_cli(cli_status_human, backend.clone(), &mut out_status_human)
        .await
        .expect("sentinel status human");
    let status_human = String::from_utf8(out_status_human).expect("utf8");
    assert!(status_human.contains("Sentinel Service Status"));
    assert!(status_human.contains("systemd-user"));
    assert!(status_human.contains("never auto-deletes"));

    // 2. events (--limit 5 --json and human)
    let cli_events_json =
        Cli::try_parse_from(["broomie", "sentinel", "events", "--limit", "5", "--json"])
            .expect("parse");
    let mut out_events_json = Vec::new();
    execute_cli(cli_events_json, backend.clone(), &mut out_events_json)
        .await
        .expect("sentinel events json");
    let cmds = mock.take_commands();
    assert!(
        cmds.iter()
            .any(|c| matches!(c, CoreCommand::ListSentinelEvents { limit: 5 })),
        "expected ListSentinelEvents {{ limit: 5 }}, got {cmds:?}"
    );
    let events_val: serde_json::Value =
        serde_json::from_slice(&out_events_json).expect("valid events json");
    let events_arr = events_val.as_array().expect("events array");
    assert_eq!(events_arr.len(), 1);
    assert_eq!(events_arr[0]["app_name"], "Slack");
    assert_eq!(events_arr[0]["event_kind"], "app_trashed");
    assert_eq!(events_arr[0]["remnant_count"], 2);

    let cli_events_human =
        Cli::try_parse_from(["broomie", "sentinel", "events", "--limit", "5"]).expect("parse");
    let mut out_events_human = Vec::new();
    execute_cli(cli_events_human, backend.clone(), &mut out_events_human)
        .await
        .expect("sentinel events human");
    let events_human = String::from_utf8(out_events_human).expect("utf8");
    assert!(events_human.contains("Sentinel Events"));
    assert!(events_human.contains("Slack"));
    assert!(events_human.contains("app_trashed"));
    assert!(events_human.contains("Slack.desktop"));

    // 3. install (--json and human)
    let cli_install_json =
        Cli::try_parse_from(["broomie", "sentinel", "install", "--json"]).expect("parse");
    let mut out_install_json = Vec::new();
    execute_cli(cli_install_json, backend.clone(), &mut out_install_json)
        .await
        .expect("sentinel install json");
    let install_val: serde_json::Value =
        serde_json::from_slice(&out_install_json).expect("valid install json");
    assert_eq!(install_val["service_installed"], true);

    let cli_install_human = Cli::try_parse_from(["broomie", "sentinel", "install"]).expect("parse");
    let mut out_install_human = Vec::new();
    execute_cli(cli_install_human, backend.clone(), &mut out_install_human)
        .await
        .expect("sentinel install human");
    let install_human = String::from_utf8(out_install_human).expect("utf8");
    assert!(install_human.contains("Installed: true"));

    // 4. uninstall (--json and human)
    let cli_uninstall_json =
        Cli::try_parse_from(["broomie", "sentinel", "uninstall", "--json"]).expect("parse");
    let mut out_uninstall_json = Vec::new();
    execute_cli(cli_uninstall_json, backend.clone(), &mut out_uninstall_json)
        .await
        .expect("sentinel uninstall json");
    let uninstall_val: serde_json::Value =
        serde_json::from_slice(&out_uninstall_json).expect("valid uninstall json");
    assert_eq!(uninstall_val["service_installed"], false);

    let cli_uninstall_human =
        Cli::try_parse_from(["broomie", "sentinel", "uninstall"]).expect("parse");
    let mut out_uninstall_human = Vec::new();
    execute_cli(cli_uninstall_human, backend, &mut out_uninstall_human)
        .await
        .expect("sentinel uninstall human");
    let uninstall_human = String::from_utf8(out_uninstall_human).expect("utf8");
    assert!(uninstall_human.contains("Installed: false"));
}

#[tokio::test]
async fn m3_sentinel_run_parses_prints_banner_and_stops_on_cancel() {
    let temp_home = tempfile::tempdir().expect("tempdir");
    let paths = StandardPaths {
        home: temp_home.path().to_path_buf(),
        config_dir: temp_home.path().join(".config/broomie"),
        data_dir: temp_home.path().join(".local/share/broomie"),
        cache_dir: temp_home.path().join(".cache/broomie"),
        state_dir: temp_home.path().join(".local/state/broomie"),
        temp_dir: temp_home.path().join("tmp"),
        trash_dirs: vec![temp_home.path().join(".local/share/Trash")],
    };

    struct TempPathsMockBackend {
        paths: StandardPaths,
        inner: MockCoreBackend,
    }

    impl CoreBackend for TempPathsMockBackend {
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
            self.inner.execute(cmd, events, cancel)
        }

        fn profile(&self) -> PlatformProfile {
            self.inner.profile()
        }

        fn config(&self) -> BroomieConfig {
            self.inner.config()
        }

        fn paths(&self) -> StandardPaths {
            self.paths.clone()
        }
    }

    let backend: Arc<dyn CoreBackend> = Arc::new(TempPathsMockBackend {
        paths,
        inner: MockCoreBackend::new(),
    });

    let parsed = Cli::try_parse_from(["broomie", "sentinel", "run", "--no-notify"])
        .expect("parse sentinel run");
    let Some(crate::cli::Commands::Sentinel(s_args)) = parsed.command else {
        panic!("expected Sentinel command");
    };

    let cancel = CancellationToken::new();
    cancel.cancel();
    let mut out = Vec::new();
    crate::commands::sentinel::run_sentinel_with_cancel(
        s_args, false, &backend, cancel, false, &mut out,
    )
    .await
    .expect("sentinel run exits cleanly on cancel");

    let banner = String::from_utf8(out).expect("utf8");
    assert!(banner.contains("strictly read-only"));
    assert!(banner.contains("never auto-deletes"));
    assert!(banner.contains("disabled (--no-notify)"));
}

#[tokio::test]
async fn cli_update_check_apply_conflict_and_confirmation_cancellation() {
    use std::sync::atomic::{AtomicBool, Ordering};

    // 1. Flag parsing: --check vs --apply, and conflict detection
    let parsed_check = Cli::try_parse_from(["broomie", "update", "--check"]).expect("parse");
    let Some(Commands::Update(u_check)) = parsed_check.command else {
        panic!("expected Update");
    };
    assert!(u_check.check);
    assert!(!u_check.apply);

    let parsed_apply = Cli::try_parse_from(["broomie", "update", "--apply", "-y"]).expect("parse");
    let Some(Commands::Update(u_apply)) = parsed_apply.command else {
        panic!("expected Update");
    };
    assert!(!u_apply.check);
    assert!(u_apply.apply);
    assert!(u_apply.yes);

    let conflict = Cli::try_parse_from(["broomie", "update", "--check", "--apply"]);
    assert!(
        conflict.is_err(),
        "clap must reject --check and --apply together"
    );

    let backend = mock_backend();
    let sample_info = broomie_core::UpdateCheckInfo {
        current_version: "0.2.0".to_string(),
        latest_version: "0.3.0".to_string(),
        update_available: true,
        release_url: "https://github.com/era-oss/broomie/releases/tag/v0.3.0".to_string(),
        asset_name: Some("broomie-x86_64-unknown-linux-gnu.tar.xz".to_string()),
        asset_url: Some(
            "https://github.com/era-oss/broomie/releases/download/v0.3.0/broomie-x86_64-unknown-linux-gnu.tar.xz"
                .to_string(),
        ),
        sha256_url: Some(
            "https://github.com/era-oss/broomie/releases/download/v0.3.0/broomie-x86_64-unknown-linux-gnu.tar.xz.sha256"
                .to_string(),
        ),
        notes_excerpt: None,
        ..Default::default()
    };

    // 2. Confirmation cancellation (AlwaysNo) aborts before apply_fn runs
    let apply_called = Arc::new(AtomicBool::new(false));
    let apply_called_flag = Arc::clone(&apply_called);
    let info_cancel = sample_info.clone();
    let mut out_cancel = Vec::new();
    let cli_apply_prompt = Cli::try_parse_from(["broomie", "update", "--apply"]).expect("parse");
    let Some(Commands::Update(args_cancel)) = cli_apply_prompt.command else {
        panic!("expected Update");
    };
    let err_cancel = crate::commands::status::run_update_with_handlers(
        args_cancel,
        false,
        &backend,
        &ConfirmPolicy::AlwaysNo,
        Some(PathBuf::from("/tmp/broomie-bin")),
        move |_, _, _| Ok(info_cancel),
        move |_, _| {
            apply_called_flag.store(true, Ordering::SeqCst);
            unreachable!("apply must not run when confirmation is declined")
        },
        &mut out_cancel,
    )
    .await
    .expect_err("declining confirmation must abort update --apply");
    assert!(err_cancel.to_string().contains("aborted"));
    assert!(!apply_called.load(Ordering::SeqCst));
    let plan_text = String::from_utf8(out_cancel).expect("utf8");
    assert!(plan_text.contains("0.2.0 -> 0.3.0"));
    assert!(plan_text.contains("SHA-256 plan"));

    // 3. Non-interactive without -y refuses cleanly
    let info_non_int = sample_info.clone();
    let mut out_non_int = Vec::new();
    let cli_apply_non_int = Cli::try_parse_from(["broomie", "update", "--apply"]).expect("parse");
    let Some(Commands::Update(args_non_int)) = cli_apply_non_int.command else {
        panic!("expected Update");
    };
    let err_non_int = crate::commands::status::run_update_with_handlers(
        args_non_int,
        false,
        &backend,
        &ConfirmPolicy::RefuseNonInteractive,
        Some(PathBuf::from("/tmp/broomie-bin")),
        move |_, _, _| Ok(info_non_int),
        move |_, _| unreachable!("apply must not run in non-interactive without -y"),
        &mut out_non_int,
    )
    .await
    .expect_err("non-interactive without -y must refuse");
    assert!(err_non_int.to_string().contains("refusing non-interactive"));

    // 4. --apply -y executes apply_fn and formats UpdateApplyResult in human & JSON modes
    let info_yes_human = sample_info.clone();
    let mut out_yes_human = Vec::new();
    let cli_yes_human = Cli::try_parse_from(["broomie", "update", "--apply", "-y"]).expect("parse");
    let Some(Commands::Update(args_yes_human)) = cli_yes_human.command else {
        panic!("expected Update");
    };
    crate::commands::status::run_update_with_handlers(
        args_yes_human,
        false,
        &backend,
        &ConfirmPolicy::RefuseNonInteractive,
        Some(PathBuf::from("/tmp/broomie-bin")),
        move |_, _, _| Ok(info_yes_human),
        move |info, exe| {
            Ok(broomie_core::UpdateApplyResult {
                previous_version: info.current_version.clone(),
                new_version: info.latest_version.clone(),
                binary_path: exe.to_path_buf(),
                sha256_verified: "abcd1234".to_string(),
                backup_path: Some(PathBuf::from("/tmp/broomie-bin.bak")),
                method: broomie_core::UpdateMethod::BinarySwap,
                restart_required: true,
                relaunch_path: None,
                pending_installer: None,
                ..Default::default()
            })
        },
        &mut out_yes_human,
    )
    .await
    .expect("update --apply -y human");
    let applied_human = String::from_utf8(out_yes_human).expect("utf8");
    assert!(applied_human.contains("broomie update applied"));
    assert!(applied_human.contains("abcd1234"));
    assert!(applied_human.contains("/tmp/broomie-bin.bak"));

    let info_yes_json = sample_info;
    let mut out_yes_json = Vec::new();
    let cli_yes_json =
        Cli::try_parse_from(["broomie", "update", "--apply", "-y", "--json"]).expect("parse");
    let Some(Commands::Update(args_yes_json)) = cli_yes_json.command else {
        panic!("expected Update");
    };
    crate::commands::status::run_update_with_handlers(
        args_yes_json,
        true,
        &backend,
        &ConfirmPolicy::RefuseNonInteractive,
        Some(PathBuf::from("/tmp/broomie-bin")),
        move |_, _, _| Ok(info_yes_json),
        move |info, exe| {
            Ok(broomie_core::UpdateApplyResult {
                previous_version: info.current_version.clone(),
                new_version: info.latest_version.clone(),
                binary_path: exe.to_path_buf(),
                sha256_verified: "efgh5678".to_string(),
                backup_path: None,
                method: broomie_core::UpdateMethod::BinarySwap,
                restart_required: true,
                relaunch_path: None,
                pending_installer: None,
                ..Default::default()
            })
        },
        &mut out_yes_json,
    )
    .await
    .expect("update --apply -y --json");
    let applied_val: serde_json::Value =
        serde_json::from_slice(&out_yes_json).expect("valid apply json");
    assert_eq!(applied_val["previous_version"], "0.2.0");
    assert_eq!(applied_val["new_version"], "0.3.0");
    assert_eq!(applied_val["sha256_verified"], "efgh5678");
}

#[tokio::test]
async fn cli_update_apply_refuses_busy_daemon_and_force_overrides() {
    use broomie_core::platform::{PlatformProfile, StandardPaths};
    use broomie_core::{
        BackgroundJobInfo, BroomieConfig, CoreBackend, CoreCommand, CoreEvent, DaemonControl,
        DaemonStatusInfo,
    };
    use std::future::Future;
    use std::pin::Pin;
    use std::sync::atomic::{AtomicBool, Ordering};
    use tokio::sync::mpsc;
    use tokio_util::sync::CancellationToken;

    type BoxFut<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

    struct BusyCtrl {
        forced: AtomicBool,
    }

    impl DaemonControl for BusyCtrl {
        fn daemon_status<'life0, 'async_trait>(
            &'life0 self,
        ) -> BoxFut<'async_trait, Result<DaemonStatusInfo, BroomieError>>
        where
            'life0: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async { Err(BroomieError::Other("unused".to_string())) })
        }

        fn list_background_jobs<'life0, 'async_trait>(
            &'life0 self,
        ) -> BoxFut<'async_trait, Result<Vec<BackgroundJobInfo>, BroomieError>>
        where
            'life0: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async { Ok(Vec::new()) })
        }

        fn submit_background_job<'life0, 'async_trait>(
            &'life0 self,
            _label: String,
            _cmd: CoreCommand,
        ) -> BoxFut<'async_trait, Result<BackgroundJobInfo, BroomieError>>
        where
            'life0: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async { Err(BroomieError::Other("unused".to_string())) })
        }

        fn attach_background_job<'life0, 'async_trait>(
            &'life0 self,
            _job_id: String,
            _events: mpsc::Sender<CoreEvent>,
            _cancel: CancellationToken,
        ) -> BoxFut<'async_trait, Result<BackgroundJobInfo, BroomieError>>
        where
            'life0: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async { Err(BroomieError::Other("unused".to_string())) })
        }

        fn cancel_background_job<'life0, 'async_trait>(
            &'life0 self,
            _job_id: String,
        ) -> BoxFut<'async_trait, Result<bool, BroomieError>>
        where
            'life0: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async { Ok(false) })
        }

        fn request_shutdown<'life0, 'async_trait>(
            &'life0 self,
            _graceful: bool,
            force: bool,
        ) -> BoxFut<'async_trait, Result<(bool, String), BroomieError>>
        where
            'life0: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async move {
                if !force {
                    Ok((
                        false,
                        "refusing graceful shutdown while 1 background job(s) are active"
                            .to_string(),
                    ))
                } else {
                    self.forced.store(true, Ordering::SeqCst);
                    Ok((true, "daemon shutting down".to_string()))
                }
            })
        }
    }

    struct DaemonMockBackend {
        inner: Arc<dyn CoreBackend>,
        ctrl: Arc<BusyCtrl>,
    }

    impl CoreBackend for DaemonMockBackend {
        fn execute<'life0, 'async_trait>(
            &'life0 self,
            cmd: CoreCommand,
            events: mpsc::Sender<CoreEvent>,
            cancel: CancellationToken,
        ) -> BoxFut<'async_trait, Result<(), BroomieError>>
        where
            'life0: 'async_trait,
            Self: 'async_trait,
        {
            self.inner.execute(cmd, events, cancel)
        }
        fn profile(&self) -> PlatformProfile {
            self.inner.profile()
        }
        fn config(&self) -> BroomieConfig {
            self.inner.config()
        }
        fn paths(&self) -> StandardPaths {
            self.inner.paths()
        }
        fn daemon_control(&self) -> Option<Arc<dyn DaemonControl>> {
            Some(self.ctrl.clone())
        }
    }

    let ctrl = Arc::new(BusyCtrl {
        forced: AtomicBool::new(false),
    });
    let backend: Arc<dyn CoreBackend> = Arc::new(DaemonMockBackend {
        inner: mock_backend(),
        ctrl: Arc::clone(&ctrl),
    });
    let sample_info = broomie_core::UpdateCheckInfo {
        current_version: "0.8.0".to_string(),
        latest_version: "0.9.0".to_string(),
        update_available: true,
        release_url: "https://github.com/era-oss/broomie/releases/tag/v0.9.0".to_string(),
        ..Default::default()
    };

    // 1. Without --force, --apply fails cleanly when daemon reports active background jobs.
    let cli_no_force = Cli::try_parse_from(["broomie", "update", "--apply", "-y"]).expect("parse");
    let Commands::Update(args_no_force) = cli_no_force.command.expect("cmd") else {
        panic!("expected Update");
    };
    let info1 = sample_info.clone();
    let mut out1 = Vec::new();
    let err = crate::commands::status::run_update_with_handlers(
        args_no_force,
        false,
        &backend,
        &ConfirmPolicy::RefuseNonInteractive,
        Some(PathBuf::from("/tmp/broomie-bin")),
        move |_, _, _| Ok(info1),
        move |_, _| unreachable!("apply must not run when busy daemon refuses"),
        &mut out1,
    )
    .await
    .expect_err("busy daemon must refuse non-forced update");
    assert!(
        err.to_string().contains("--force"),
        "unexpected error: {err}"
    );
    assert!(!ctrl.forced.load(Ordering::SeqCst));

    // 2. With --force, --apply force-stops the busy daemon and proceeds.
    let cli_force =
        Cli::try_parse_from(["broomie", "update", "--apply", "--force", "-y"]).expect("parse");
    let Commands::Update(args_force) = cli_force.command.expect("cmd") else {
        panic!("expected Update");
    };
    let info2 = sample_info;
    let mut out2 = Vec::new();
    crate::commands::status::run_update_with_handlers(
        args_force,
        false,
        &backend,
        &ConfirmPolicy::RefuseNonInteractive,
        Some(PathBuf::from("/tmp/broomie-bin")),
        move |_, _, _| Ok(info2),
        move |info, exe| {
            Ok(broomie_core::UpdateApplyResult {
                previous_version: info.current_version.clone(),
                new_version: info.latest_version.clone(),
                binary_path: exe.to_path_buf(),
                sha256_verified: "abcd".repeat(16),
                backup_path: None,
                method: broomie_core::UpdateMethod::BinarySwap,
                restart_required: true,
                relaunch_path: None,
                pending_installer: None,
                ..Default::default()
            })
        },
        &mut out2,
    )
    .await
    .expect("--apply --force must succeed");
    assert!(ctrl.forced.load(Ordering::SeqCst));
}

#[cfg(unix)]
#[tokio::test]
async fn cli_connected_daemon_update_waits_for_exit_and_terminates_stubborn_daemon_pid() {
    use broomie_core::daemon::protocol::{read_frame, write_frame};
    use broomie_core::daemon::transport::DaemonListener;
    use broomie_core::platform::{
        PlatformProfile, ProcessInspector, StandardPaths, SysProcessBackend,
    };
    use broomie_core::storage::LATEST_SCHEMA_VERSION;
    use broomie_core::{
        BroomieConfig, ClientFrame, ClientKind, CoreBackend, DAEMON_PROTOCOL_VERSION,
        DaemonEndpoint, DaemonStatusInfo, ServerFrame, build_id, connect_existing,
    };
    use tokio::io::BufReader;

    let tmp = tempfile::tempdir().expect("tempdir");
    let home = tmp.path().join("home");
    std::fs::create_dir_all(&home).expect("mkdir home");
    let sock_dir = tmp.path().join("sock");
    broomie_core::ensure_secure_socket_dir(&sock_dir).expect("mkdir secure sock");
    let ep = DaemonEndpoint {
        socket_path: sock_dir.join("daemon.sock"),
        lock_path: sock_dir.join("daemon.lock"),
    };

    // Spawn a real stubborn child process to play the lingering daemon PID whose socket
    // closes on DaemonShutdown while the OS process itself stays alive until signaled.
    let mut stubborn_child = std::process::Command::new("sleep")
        .arg("30")
        .spawn()
        .expect("spawn sleep");
    let child_pid = stubborn_child.id();

    let mut listener = DaemonListener::bind(&ep).await.expect("bind");
    let ep_srv = ep.clone();
    let home_srv = home.clone();
    let srv_shutdown = CancellationToken::new();
    let srv_shutdown_loop = srv_shutdown.clone();
    let srv_task = tokio::spawn(async move {
        let mut conn_handles = Vec::new();
        loop {
            let stream = tokio::select! {
                _ = srv_shutdown_loop.cancelled() => break,
                accept_res = listener.accept() => match accept_res {
                    Ok(s) => s,
                    Err(_) => break,
                },
            };
            let ep_conn = ep_srv.clone();
            let home_conn = home_srv.clone();
            let sd_conn = srv_shutdown_loop.clone();
            conn_handles.push(tokio::spawn(async move {
                let (read_half, mut write_half) = tokio::io::split(stream);
                let mut reader = BufReader::new(read_half);
                let Ok(Some(_hello)) = read_frame::<_, ClientFrame>(&mut reader).await else {
                    return;
                };
                if write_frame(
                    &mut write_half,
                    &ServerFrame::Welcome {
                        protocol_version: DAEMON_PROTOCOL_VERSION,
                        binary_version: env!("CARGO_PKG_VERSION").to_string(),
                        build_id: build_id().to_string(),
                        storage_schema_version: Some(LATEST_SCHEMA_VERSION),
                        pid: child_pid,
                        uptime_secs: 10,
                        persistent: true,
                        idle_timeout_secs: None,
                        active_jobs: 1,
                        active_mutating_tasks: 0,
                        socket_path: ep_conn.socket_path.display().to_string(),
                        profile: Box::new(PlatformProfile::detect()),
                        config: Box::new(BroomieConfig::default()),
                        paths: Box::new(StandardPaths::for_home(home_conn)),
                        passwordless_elevation: false,
                    },
                )
                .await
                .is_err()
                {
                    return;
                }

                loop {
                    let frame = tokio::select! {
                        _ = sd_conn.cancelled() => break,
                        res = read_frame::<_, ClientFrame>(&mut reader) => match res {
                            Ok(Some(f)) => f,
                            _ => break,
                        },
                    };
                    match frame {
                        ClientFrame::DaemonStatus { req_id } => {
                            drop(
                                write_frame(
                                    &mut write_half,
                                    &ServerFrame::Status {
                                        req_id,
                                        status: DaemonStatusInfo {
                                            pid: child_pid,
                                            binary_version: env!("CARGO_PKG_VERSION").to_string(),
                                            build_id: build_id().to_string(),
                                            protocol_version: DAEMON_PROTOCOL_VERSION,
                                            uptime_secs: 10,
                                            persistent: true,
                                            idle_timeout_secs: None,
                                            connected_clients: 1,
                                            active_commands: 0,
                                            active_jobs: 1,
                                            total_jobs: 1,
                                            sentinel_embedded: false,
                                            socket_path: ep_conn.socket_path.display().to_string(),
                                            warm_telemetry_ready: true,
                                        },
                                    },
                                )
                                .await,
                            );
                        }
                        ClientFrame::DaemonShutdown {
                            req_id,
                            graceful: _,
                            force,
                        } => {
                            assert!(force);
                            drop(
                                write_frame(
                                    &mut write_half,
                                    &ServerFrame::ShutdownAck {
                                        req_id,
                                        accepted: true,
                                        reason: "force stopping".to_string(),
                                    },
                                )
                                .await,
                            );
                            sd_conn.cancel();
                            break;
                        }
                        _ => {}
                    }
                }
            }));
        }
        listener.cleanup();
        drop(listener);
        for h in conn_handles {
            drop(h.await);
        }
    });

    let backend_conn = connect_existing(&ep, ClientKind::Cli)
        .await
        .expect("connect")
        .expect("running");
    let backend: Arc<dyn CoreBackend> = Arc::new(backend_conn);

    let sample_info = broomie_core::UpdateCheckInfo {
        current_version: "0.8.0".to_string(),
        latest_version: "0.9.0".to_string(),
        update_available: true,
        release_url: "https://github.com/era-oss/broomie/releases/tag/v0.9.0".to_string(),
        ..Default::default()
    };

    let cli_force =
        Cli::try_parse_from(["broomie", "update", "--apply", "--force", "-y"]).expect("parse");
    let Commands::Update(args_force) = cli_force.command.expect("cmd") else {
        panic!("expected Update");
    };

    let ep_check = ep.clone();
    let mut out = Vec::new();
    let res = crate::commands::status::run_update_with_handlers(
        args_force,
        false,
        &backend,
        &ConfirmPolicy::RefuseNonInteractive,
        Some(PathBuf::from("/tmp/broomie-bin")),
        move |_, _, _| Ok(sample_info),
        move |info, exe| {
            assert!(
                !ep_check.socket_path.exists(),
                "daemon socket must be closed before binary swap"
            );
            Ok(broomie_core::UpdateApplyResult {
                previous_version: info.current_version.clone(),
                new_version: info.latest_version.clone(),
                binary_path: exe.to_path_buf(),
                sha256_verified: "abcd".repeat(16),
                backup_path: None,
                method: broomie_core::UpdateMethod::BinarySwap,
                restart_required: true,
                relaunch_path: None,
                pending_installer: None,
                ..Default::default()
            })
        },
        &mut out,
    )
    .await;
    res.expect("connected daemon --force update must succeed");
    srv_task.await.expect("server task finished");

    let wait_status = stubborn_child.wait().expect("reap stubborn child");
    assert!(
        !wait_status.success(),
        "stubborn daemon child must have been terminated by signal, got: {wait_status:?}"
    );
    let sys = SysProcessBackend::new();
    assert!(!sys.is_process_alive(child_pid));
}

#[tokio::test]
async fn cli_hygiene_install_timer_rejects_unknown_profile() {
    let backend = mock_backend();
    let cli = Cli::try_parse_from([
        "broomie",
        "hygiene",
        "install-timer",
        "--profile",
        "nonexistent",
    ])
    .expect("parse hygiene install-timer");
    let mut out = Vec::new();
    let err = execute_cli(cli, backend, &mut out)
        .await
        .expect_err("unknown hygiene profile must fail");
    let msg = err.to_string();
    assert!(msg.contains("nonexistent"), "unexpected error: {msg}");
    assert!(msg.contains("daily-safe"), "unexpected error: {msg}");
    assert!(msg.contains("weekly-dev"), "unexpected error: {msg}");
    assert!(msg.contains("privacy-safe"), "unexpected error: {msg}");
}

#[tokio::test]
async fn cli_slim_password_stdin_retry_and_outcome_status() {
    // 1. --apply --password-stdin without -y fails immediately
    let backend = mock_backend();
    let cli_no_yes =
        Cli::try_parse_from(["broomie", "slim", "--apply", "--password-stdin"]).expect("parse");
    let mut out_no_yes = Vec::new();
    let err_no_yes = execute_cli_with_policies(
        cli_no_yes,
        backend,
        &ConfirmPolicy::AlwaysYes,
        &PasswordPolicy::from_stdin("hunter2\n"),
        &mut out_no_yes,
    )
    .await
    .expect_err("--password-stdin without -y must fail");
    assert!(
        err_no_yes
            .to_string()
            .contains("--password-stdin requires -y/--yes")
    );

    // Build synthetic macOS arm64 bundle for elevation retry + --password-stdin tests
    let tmp = tempfile::tempdir().expect("tempdir");
    let apps_dir = tmp.path().join("Applications");
    let root_app = apps_dir.join("RootTool.app");
    std::fs::create_dir_all(root_app.join("Contents/MacOS")).expect("mkdir macos");
    std::fs::write(
        root_app.join("Contents/Info.plist"),
        "<dict><key>CFBundleDisplayName</key><string>RootTool</string></dict>",
    )
    .expect("write plist");

    let mut fat_bytes = Vec::new();
    fat_bytes.extend_from_slice(&broomie_core::FAT_MAGIC.to_be_bytes());
    fat_bytes.extend_from_slice(&2u32.to_be_bytes());
    for (cputype, offset, size) in [
        (broomie_core::CPU_TYPE_X86_64, 16_384u32, 2_500_000u32),
        (broomie_core::CPU_TYPE_ARM64, 2_523_136u32, 2_000_000u32),
    ] {
        fat_bytes.extend_from_slice(&cputype.to_be_bytes());
        fat_bytes.extend_from_slice(&0u32.to_be_bytes());
        fat_bytes.extend_from_slice(&offset.to_be_bytes());
        fat_bytes.extend_from_slice(&size.to_be_bytes());
        fat_bytes.extend_from_slice(&14u32.to_be_bytes());
    }
    std::fs::write(root_app.join("Contents/MacOS/RootTool"), &fat_bytes).expect("write fat binary");

    let mac_profile = PlatformProfile {
        os: OsKind::MacOs {
            version: "15.2".to_string(),
        },
        arch: "aarch64".to_string(),
        hostname: "mac-arm64".to_string(),
        is_wsl: false,
        is_container: false,
        desktop_env: Some("Aqua".to_string()),
        privilege: PrivilegeLevel::User,
        package_managers: Vec::new(),
        toolchains: Vec::new(),
        elevation_tools: vec![ElevationTool::Sudo],
    };
    let mac_backend: Arc<dyn CoreBackend> = Arc::new(NativePromptMockBackend::new(mac_profile));

    // 2. Interactive 3-attempt retry succeeds on second attempt
    let runner: Arc<dyn broomie_core::platform::ElevationRunner> = Arc::new(
        broomie_core::platform::MockElevationRunner::new().with_expected_password("hunter2"),
    );
    let cli_retry = Cli::try_parse_from([
        "broomie",
        "slim",
        &root_app.to_string_lossy(),
        "--apply",
        "-y",
        "--json",
    ])
    .expect("parse");
    let Some(Commands::Slim(args_retry)) = cli_retry.command else {
        panic!("expected Slim");
    };
    let mut out_retry = Vec::new();
    crate::commands::slim::run_slim_with_owner_override(
        args_retry,
        true,
        &mac_backend,
        &ConfirmPolicy::AlwaysYes,
        &PasswordPolicy::scripted(["wrong-pass", "hunter2"]),
        &runner,
        Some(false),
        &mut out_retry,
    )
    .await
    .expect("slim retry should succeed on second attempt");
    let val_retry: serde_json::Value = serde_json::from_slice(&out_retry).expect("valid json");
    assert_eq!(val_retry["applied"], true);
    assert_eq!(val_retry["results"][0]["status"], "Slimmed");
    assert_eq!(val_retry["results"][0]["requires_elevation"], true);

    // 3. 3 wrong passwords fails cleanly
    let cli_fail3 = Cli::try_parse_from([
        "broomie",
        "slim",
        &root_app.to_string_lossy(),
        "--apply",
        "-y",
    ])
    .expect("parse");
    let Some(Commands::Slim(args_fail3)) = cli_fail3.command else {
        panic!("expected Slim");
    };
    let mut out_fail3 = Vec::new();
    let err_fail3 = crate::commands::slim::run_slim_with_owner_override(
        args_fail3,
        false,
        &mac_backend,
        &ConfirmPolicy::AlwaysYes,
        &PasswordPolicy::scripted(["bad1", "bad2", "bad3"]),
        &runner,
        Some(false),
        &mut out_fail3,
    )
    .await
    .expect_err("3 wrong passwords must fail");
    assert!(
        err_fail3.to_string().contains("3 attempts"),
        "unexpected error: {err_fail3}"
    );

    // 4. --password-stdin -y succeeds with single attempt
    let cli_stdin = Cli::try_parse_from([
        "broomie",
        "slim",
        &root_app.to_string_lossy(),
        "--apply",
        "--password-stdin",
        "-y",
        "--json",
    ])
    .expect("parse");
    let Some(Commands::Slim(args_stdin)) = cli_stdin.command else {
        panic!("expected Slim");
    };
    let mut out_stdin = Vec::new();
    crate::commands::slim::run_slim_with_owner_override(
        args_stdin,
        true,
        &mac_backend,
        &ConfirmPolicy::RefuseNonInteractive,
        &PasswordPolicy::from_stdin("hunter2\n"),
        &runner,
        Some(false),
        &mut out_stdin,
    )
    .await
    .expect("slim --password-stdin -y succeeds");
    let val_stdin: serde_json::Value = serde_json::from_slice(&out_stdin).expect("valid json");
    assert_eq!(val_stdin["results"][0]["status"], "Slimmed");

    // 5. Verify rolled_back & backup_trashed mapping from SlimExecutionOutcome
    let cand = broomie_core::SlimCandidate {
        app_name: "Demo".to_string(),
        bundle_path: PathBuf::from("/Applications/Demo.app"),
        binary_paths: vec![PathBuf::from("/Applications/Demo.app/Contents/MacOS/Demo")],
        reclaimable_bytes: 1_000_000,
        skipped_reason: None,
    };
    let plan = crate::commands::slim::build_bundle_plan(&cand, &mac_backend.profile(), true);
    let res_ok = crate::commands::slim::slim_bundle_result_from_outcome(
        &plan,
        broomie_core::SlimExecutionOutcome {
            bundle_path: cand.bundle_path.clone(),
            backup_path: plan.backup_path.clone(),
            binaries_slimmed: 1,
            rolled_back: false,
            backup_trashed: true,
            error: None,
        },
    );
    assert_eq!(res_ok.status, "Slimmed");
    assert!(res_ok.backup_trashed);
    assert!(!res_ok.rolled_back);

    let res_rb = crate::commands::slim::slim_bundle_result_from_outcome(
        &plan,
        broomie_core::SlimExecutionOutcome {
            bundle_path: cand.bundle_path.clone(),
            backup_path: plan.backup_path.clone(),
            binaries_slimmed: 1,
            rolled_back: true,
            backup_trashed: false,
            error: Some("codesign verification failed".to_string()),
        },
    );
    assert_eq!(res_rb.status, "RolledBack");
    assert!(res_rb.rolled_back);
    assert!(!res_rb.backup_trashed);

    let mut human_out = Vec::new();
    crate::commands::slim::write_slim_human(
        &mut human_out,
        &crate::commands::slim::SlimOutput {
            supported: true,
            dry_run: false,
            applied: true,
            search_roots: vec![PathBuf::from("/Applications")],
            candidates: vec![cand],
            total_reclaimable_bytes: 1_000_000,
            plans: Vec::new(),
            results: vec![res_ok, res_rb],
            message: None,
        },
    )
    .expect("render slim human");
    let human_text = String::from_utf8(human_out).expect("utf8");
    assert!(human_text.contains("backup_trashed=true"));
    assert!(human_text.contains("rolled_back=true"));
    assert!(human_text.contains("[RolledBack]"));
}

#[tokio::test]
async fn cli_dupes_media_requirements_and_help_text() {
    use clap::CommandFactory;

    // Help text accurately mentions --media, --broken-files, and --bad-extensions
    let cmd = Cli::command();
    let dupes_sub = cmd
        .get_subcommands()
        .find(|s| s.get_name() == "dupes")
        .expect("dupes subcommand");
    let about = dupes_sub
        .get_about()
        .map(ToString::to_string)
        .unwrap_or_default();
    assert!(about.contains("--media"), "about missing --media: {about}");
    assert!(
        about.contains("--broken-files"),
        "about missing --broken-files: {about}"
    );
    assert!(
        about.contains("--bad-extensions"),
        "about missing --bad-extensions: {about}"
    );

    // Plain `broomie dupes` still parses cleanly
    assert!(Cli::try_parse_from(["broomie", "dupes"]).is_ok());

    // `--max-distance` and `--include-video` require `--media`
    assert!(
        Cli::try_parse_from(["broomie", "dupes", "--max-distance", "4"]).is_err(),
        "--max-distance without --media must be rejected"
    );
    assert!(
        Cli::try_parse_from(["broomie", "dupes", "--include-video"]).is_err(),
        "--include-video without --media must be rejected"
    );

    // `broomie dupes --media` uses default max_hamming_distance = 6
    let profile = broomie_core::platform::PlatformProfile::detect();
    let mock = Arc::new(NativePromptMockBackend::new(profile));
    let backend: Arc<dyn CoreBackend> = mock.clone();
    let cli_media = Cli::try_parse_from([
        "broomie",
        "dupes",
        "/tmp/media-default",
        "--media",
        "--json",
    ])
    .expect("parse dupes --media");
    let mut out = Vec::new();
    execute_cli(cli_media, backend, &mut out)
        .await
        .expect("run dupes --media");
    let cmds = mock.take_commands();
    assert!(
        cmds.iter().any(|c| matches!(
            c,
            CoreCommand::FindMediaDuplicates {
                max_hamming_distance: 6,
                include_video: false,
                ..
            }
        )),
        "expected default max_hamming_distance=6, got {cmds:?}"
    );
}

#[tokio::test]
async fn cli_status_degrades_secondary_probes_gracefully() {
    struct FailingSecondaryProbesBackend {
        inner: MockCoreBackend,
    }

    impl CoreBackend for FailingSecondaryProbesBackend {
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
            if matches!(
                cmd,
                CoreCommand::SampleHardwareHealth | CoreCommand::SampleProcessNetwork { .. }
            ) {
                return Box::pin(async move {
                    Err(BroomieError::Other(
                        "secondary probe unavailable".to_string(),
                    ))
                });
            }
            self.inner.execute(cmd, events, cancel)
        }

        fn profile(&self) -> PlatformProfile {
            self.inner.profile()
        }

        fn config(&self) -> BroomieConfig {
            self.inner.config()
        }

        fn paths(&self) -> StandardPaths {
            self.inner.paths()
        }
    }

    let backend: Arc<dyn CoreBackend> = Arc::new(FailingSecondaryProbesBackend {
        inner: MockCoreBackend::new(),
    });

    let cli_json = Cli::try_parse_from(["broomie", "status", "--json"]).expect("parse");
    let mut out_json = Vec::new();
    execute_cli(cli_json, backend.clone(), &mut out_json)
        .await
        .expect("status --json must degrade secondary probes gracefully");
    let val: serde_json::Value = serde_json::from_slice(&out_json).expect("valid status json");
    assert!(val["health"]["score"].as_u64().is_some());
    assert!(val["hardware"]["battery"].is_null());
    assert_eq!(
        val["hardware"]["smart_disks"].as_array().map(Vec::len),
        Some(0)
    );
    assert_eq!(val["network"].as_array().map(Vec::len), Some(0));

    let cli_human = Cli::try_parse_from(["broomie", "status"]).expect("parse");
    let mut out_human = Vec::new();
    execute_cli(cli_human, backend, &mut out_human)
        .await
        .expect("status human must degrade secondary probes gracefully");
    let human = String::from_utf8(out_human).expect("utf8");
    assert!(human.contains("broomie status"));
    assert!(human.contains("Top Networked Processes (0):"));
}

#[tokio::test]
async fn cli_uninstall_nonexistent_exits_cleanly_without_prompt() {
    let backend = mock_backend();

    let cli_human =
        Cli::try_parse_from(["broomie", "uninstall", "nonexistent-app"]).expect("parse");
    let mut out_human = Vec::new();
    execute_cli_with_confirm(
        cli_human,
        backend.clone(),
        &ConfirmPolicy::RefuseNonInteractive,
        &mut out_human,
    )
    .await
    .expect("uninstall nonexistent-app must exit cleanly without prompting");
    let human = String::from_utf8(out_human).expect("utf8");
    assert!(human.contains("No matching app or remnants found"));

    let cli_json =
        Cli::try_parse_from(["broomie", "uninstall", "nonexistent-app", "--json"]).expect("parse");
    let mut out_json = Vec::new();
    execute_cli_with_confirm(
        cli_json,
        backend,
        &ConfirmPolicy::RefuseNonInteractive,
        &mut out_json,
    )
    .await
    .expect("uninstall nonexistent-app --json must exit cleanly");
    let val: serde_json::Value = serde_json::from_slice(&out_json).expect("valid json");
    assert_eq!(val["succeeded_count"], 0);
    assert_eq!(val["outcomes"].as_array().map(Vec::len), Some(0));
}

#[tokio::test]
async fn cli_sentinel_run_zero_watch_dirs_surfaces_clear_error() {
    let backend = mock_backend();
    let cancel = CancellationToken::new();
    let mut out = Vec::new();
    let err = crate::commands::sentinel::run_sentinel_daemon_with_paths(
        &backend,
        Vec::new(),
        cancel,
        false,
        true,
        false,
        &mut out,
    )
    .await
    .expect_err("zero watchable directories must surface clear error");
    let msg = err.to_string();
    assert!(
        msg.contains("no watchable sentinel directories found"),
        "unexpected error: {msg}"
    );
    let output = String::from_utf8(out).expect("utf8");
    assert!(
        !output.contains("Press Ctrl+C to stop"),
        "must not print started banner when watcher cannot start: {output}"
    );
}

#[tokio::test]
async fn autostart_status_enable_disable_json_roundtrip() {
    let backend = mock_backend();

    // 1. Initial status is disabled.
    let cli_status =
        Cli::try_parse_from(["broomie", "autostart", "status", "--json"]).expect("parse");
    let mut out_status = Vec::new();
    execute_cli(cli_status, backend.clone(), &mut out_status)
        .await
        .expect("autostart status --json");
    let status_val: serde_json::Value =
        serde_json::from_slice(&out_status).expect("valid status json");
    assert_eq!(status_val["enabled"], false);
    assert_eq!(status_val["mode"], "Gui");
    assert_eq!(status_val["backend"], "LinuxXdgAutostart");
    assert!(status_val["command"].is_null());
    assert!(
        status_val["location"]
            .as_str()
            .is_some_and(|s| s.contains("broomie.desktop"))
    );
    assert!(!backend.config().start_with_system);

    // 2. Enable in sentinel mode.
    let cli_enable = Cli::try_parse_from([
        "broomie",
        "autostart",
        "enable",
        "--mode",
        "sentinel",
        "--json",
    ])
    .expect("parse");
    let mut out_enable = Vec::new();
    execute_cli(cli_enable, backend.clone(), &mut out_enable)
        .await
        .expect("autostart enable --mode sentinel --json");
    let enable_val: serde_json::Value =
        serde_json::from_slice(&out_enable).expect("valid enable json");
    assert_eq!(enable_val["enabled"], true);
    assert_eq!(enable_val["mode"], "Sentinel");
    assert!(
        enable_val["command"]
            .as_str()
            .is_some_and(|c| c.contains("sentinel run"))
    );
    assert!(backend.config().start_with_system);

    // 3. Disable resets to disabled.
    let cli_disable =
        Cli::try_parse_from(["broomie", "autostart", "disable", "--json"]).expect("parse");
    let mut out_disable = Vec::new();
    execute_cli(cli_disable, backend.clone(), &mut out_disable)
        .await
        .expect("autostart disable --json");
    let disable_val: serde_json::Value =
        serde_json::from_slice(&out_disable).expect("valid disable json");
    assert_eq!(disable_val["enabled"], false);
    assert_eq!(disable_val["mode"], "Gui");
    assert!(disable_val["command"].is_null());
    assert!(!backend.config().start_with_system);
}

#[tokio::test]
async fn autostart_enable_defaults_to_daemon_mode() {
    let backend = mock_backend();

    let cli_enable =
        Cli::try_parse_from(["broomie", "autostart", "enable", "--json"]).expect("parse");
    let mut out = Vec::new();
    execute_cli(cli_enable, backend.clone(), &mut out)
        .await
        .expect("autostart enable --json");

    let val: serde_json::Value = serde_json::from_slice(&out).expect("valid json");
    assert_eq!(val["enabled"], true);
    assert_eq!(val["mode"], "Daemon");
    assert_eq!(val["command"], "/usr/bin/broomie daemon run --no-idle-exit");
    assert!(backend.config().start_with_system);

    let cli_human = Cli::try_parse_from(["broomie", "autostart", "enable"]).expect("parse");
    let mut out_human = Vec::new();
    execute_cli(cli_human, backend, &mut out_human)
        .await
        .expect("autostart enable human");
    let text = String::from_utf8(out_human).expect("utf8");
    assert!(text.contains("Mode:     Daemon (Background)"));
}

#[tokio::test]
async fn autostart_human_output_formatting_for_status_enable_disable() {
    let backend = mock_backend();

    // 1. Status (disabled)
    let cli_status = Cli::try_parse_from(["broomie", "autostart", "status"]).expect("parse");
    let mut out_status = Vec::new();
    execute_cli(cli_status, backend.clone(), &mut out_status)
        .await
        .expect("autostart status");
    let status_text = String::from_utf8(out_status).expect("utf8");
    assert!(status_text.contains("Broomie Auto-Start Status"));
    assert!(status_text.contains("Status:   Disabled"));
    assert!(status_text.contains("Backend:  Linux XDG Autostart"));
    assert!(status_text.contains("Mode:     GUI"));
    assert!(status_text.contains("Location:"));
    assert!(status_text.contains("Command:  (none)"));
    assert!(status_text.contains("Detail:   Mock autostart disabled"));

    // 2. Enable (sentinel)
    let cli_enable = Cli::try_parse_from(["broomie", "autostart", "enable", "--mode", "sentinel"])
        .expect("parse");
    let mut out_enable = Vec::new();
    execute_cli(cli_enable, backend.clone(), &mut out_enable)
        .await
        .expect("autostart enable");
    let enable_text = String::from_utf8(out_enable).expect("utf8");
    assert!(enable_text.contains("Status:   Enabled"));
    assert!(enable_text.contains("Backend:  Linux XDG Autostart"));
    assert!(enable_text.contains("Mode:     Sentinel"));
    assert!(enable_text.contains("sentinel run"));
    assert!(enable_text.contains("Detail:"));

    // 3. Disable
    let cli_disable = Cli::try_parse_from(["broomie", "autostart", "disable"]).expect("parse");
    let mut out_disable = Vec::new();
    execute_cli(cli_disable, backend, &mut out_disable)
        .await
        .expect("autostart disable");
    let disable_text = String::from_utf8(out_disable).expect("utf8");
    assert!(disable_text.contains("Status:   Disabled"));
    assert!(disable_text.contains("Mode:     GUI"));
    assert!(disable_text.contains("Command:  (none)"));

    // 4. Verify macOS and Windows backend human labels
    let mac_status = broomie_core::AutoStartStatus {
        enabled: true,
        mode: broomie_core::AutoStartMode::Gui,
        backend: broomie_core::AutoStartBackend::MacOsLaunchAgent,
        command: Some("/Applications/Broomie.app/Contents/MacOS/broomie".to_string()),
        location: "/Users/test/Library/LaunchAgents/com.broomie.autostart.plist".to_string(),
        detail: "Configured".to_string(),
    };
    let mut out_mac = Vec::new();
    crate::commands::autostart::write_autostart_status(&mut out_mac, &mac_status, false)
        .expect("mac output");
    let mac_text = String::from_utf8(out_mac).expect("utf8");
    assert!(mac_text.contains("Backend:  macOS LaunchAgent"));
    assert!(mac_text.contains("Mode:     GUI"));

    let win_status = broomie_core::AutoStartStatus {
        enabled: false,
        mode: broomie_core::AutoStartMode::Sentinel,
        backend: broomie_core::AutoStartBackend::WindowsRegistryRun,
        command: None,
        location: r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run\Broomie".to_string(),
        detail: "Not configured".to_string(),
    };
    let mut out_win = Vec::new();
    crate::commands::autostart::write_autostart_status(&mut out_win, &win_status, false)
        .expect("win output");
    let win_text = String::from_utf8(out_win).expect("utf8");
    assert!(win_text.contains("Backend:  Windows Registry Run"));
    assert!(win_text.contains("Mode:     Sentinel"));
}

#[tokio::test]
async fn daemon_schema_and_detach_standalone_rejection_unit() {
    let backend = mock_backend();

    let cli_schema =
        Cli::try_parse_from(["broomie", "daemon", "schema", "--json"]).expect("parse schema");
    let mut out_schema = Vec::new();
    execute_cli(cli_schema, backend.clone(), &mut out_schema)
        .await
        .expect("daemon schema --json");
    let schema_val: serde_json::Value =
        serde_json::from_slice(&out_schema).expect("valid schema json");
    assert_eq!(schema_val["protocol_version"], 1);
    assert_eq!(schema_val["framing"], "ndjson");
    assert!(schema_val["$defs"]["DaemonStatusInfo"].is_object());

    for argv in [
        vec!["broomie", "--standalone", "dupes", "--detach"],
        vec!["broomie", "--standalone", "analyze", "--detach"],
        vec!["broomie", "--standalone", "scan", "--detach"],
    ] {
        let cli_detach = Cli::try_parse_from(&argv).expect("parse detach");
        assert!(cli_detach.standalone);
        let mut out = Vec::new();
        let err = execute_cli(cli_detach, backend.clone(), &mut out)
            .await
            .expect_err("--detach with --standalone must error");
        assert!(
            err.to_string()
                .contains("--detach requires the background daemon"),
            "unexpected error for {argv:?}: {err}"
        );
    }

    // Verify all daemon subcommands parse cleanly.
    assert!(matches!(
        Cli::try_parse_from([
            "broomie",
            "daemon",
            "run",
            "--idle-timeout",
            "60",
            "--embed-sentinel"
        ])
        .expect("parse daemon run")
        .command,
        Some(Commands::Daemon(_))
    ));
    assert!(matches!(
        Cli::try_parse_from(["broomie", "daemon", "start", "--no-idle-exit", "--json"])
            .expect("parse daemon start")
            .command,
        Some(Commands::Daemon(_))
    ));
    assert!(matches!(
        Cli::try_parse_from(["broomie", "daemon", "stop", "--force", "--json"])
            .expect("parse daemon stop")
            .command,
        Some(Commands::Daemon(_))
    ));
    assert!(matches!(
        Cli::try_parse_from(["broomie", "daemon", "status", "--json"])
            .expect("parse daemon status")
            .command,
        Some(Commands::Daemon(_))
    ));
    assert!(matches!(
        Cli::try_parse_from(["broomie", "daemon", "jobs", "--json"])
            .expect("parse daemon jobs")
            .command,
        Some(Commands::Daemon(_))
    ));
    assert!(matches!(
        Cli::try_parse_from(["broomie", "daemon", "attach", "job-1", "--json"])
            .expect("parse daemon attach")
            .command,
        Some(Commands::Daemon(_))
    ));
    assert!(matches!(
        Cli::try_parse_from(["broomie", "daemon", "cancel", "job-1", "--json"])
            .expect("parse daemon cancel")
            .command,
        Some(Commands::Daemon(_))
    ));
}

#[tokio::test]
async fn cli_update_force_flag_and_stderr_notice_guards() {
    use broomie_core::{
        DEFAULT_UPDATE_REPO, UpdateCheckResult, UpdatePackage, check_github_release_cached,
        save_cached_update_check,
    };
    use std::time::Duration;

    // 1. --force CLI arg parsing on `broomie update`
    let parsed_force = Cli::try_parse_from(["broomie", "update", "--check", "--force"])
        .expect("parse update --check --force");
    let Some(Commands::Update(u_force)) = parsed_force.command else {
        panic!("expected Update");
    };
    assert!(u_force.check);
    assert!(u_force.force);

    let parsed_default =
        Cli::try_parse_from(["broomie", "update", "--check"]).expect("parse update --check");
    let Some(Commands::Update(u_default)) = parsed_default.command else {
        panic!("expected Update");
    };
    assert!(!u_default.force);

    // Obtain valid DateTime<Utc> timestamps via MockCoreBackend without direct chrono dependency
    let backend = mock_backend();
    let mock_events = crate::commands::run_command(
        &backend,
        CoreCommand::CheckUpdate {
            repo: DEFAULT_UPDATE_REPO.to_string(),
            target_package: UpdatePackage::Cli,
            force: false,
            current_version: None,
        },
    )
    .await
    .expect("mock check update");
    let mock_res = mock_events
        .into_iter()
        .find_map(|ev| match ev {
            CoreEvent::UpdateCheckReady(r) => Some(r),
            _ => None,
        })
        .expect("UpdateCheckReady");

    // 2. write_update_result renders Last checked, Cached (12h limit), and Next auto-check
    let cached_sample = UpdateCheckResult {
        current_version: "0.1.1".to_string(),
        latest_version: "0.9.0".to_string(),
        update_available: true,
        release_url: "https://github.com/era-oss/broomie/releases/tag/v0.9.0".to_string(),
        asset_name: Some("broomie-cli-x86_64-unknown-linux-gnu.tar.xz".to_string()),
        asset_url: None,
        sha256_url: None,
        notes_excerpt: None,
        checked_at: mock_res.checked_at,
        from_cache: true,
        next_check_at: mock_res.next_check_at,
        assets: Vec::new(),
        etag: None,
    };
    let mut human_out = Vec::new();
    crate::commands::status::write_update_result(&mut human_out, &cached_sample, false)
        .expect("write_update_result");
    let human_str = String::from_utf8(human_out).expect("utf8");
    assert!(human_str.contains("Last checked:"));
    assert!(human_str.contains("Cached (12h limit)"));
    assert!(human_str.contains("Next auto-check:"));

    // 3. command_supports_update_notice excludes TUI, MCP, Completions, Update, Monitor, Daemon(Run|Schema), and --json
    for argv in [
        vec!["broomie"],
        vec!["broomie", "monitor"],
        vec!["broomie", "mcp"],
        vec!["broomie", "completions", "bash"],
        vec!["broomie", "update", "--check"],
        vec!["broomie", "daemon", "run"],
        vec!["broomie", "daemon", "schema"],
        vec!["broomie", "doctor", "--json"],
        vec!["broomie", "scan", "--json"],
        vec!["broomie", "status", "--json"],
        vec!["broomie", "report", "--format", "json"],
    ] {
        let parsed = Cli::try_parse_from(&argv).expect("parse excluded argv");
        assert!(
            !crate::commands::command_supports_update_notice(&parsed),
            "must NOT emit update notice for {argv:?}"
        );
    }
    for argv in [
        vec!["broomie", "doctor"],
        vec!["broomie", "scan"],
        vec!["broomie", "status"],
        vec!["broomie", "daemon", "status"],
    ] {
        let parsed = Cli::try_parse_from(&argv).expect("parse eligible argv");
        assert!(
            crate::commands::command_supports_update_notice(&parsed),
            "expected eligible CLI notice for {argv:?}"
        );
    }

    // 4. Cached update available + eligible + TTY + enabled -> prints exact single stderr line from disk cache
    let tmp = tempfile::tempdir().expect("tempdir");
    let paths = StandardPaths {
        home: tmp.path().to_path_buf(),
        config_dir: tmp.path().join("config"),
        data_dir: tmp.path().join("data"),
        cache_dir: tmp.path().join("cache"),
        state_dir: tmp.path().join("state"),
        temp_dir: tmp.path().join("tmp"),
        trash_dirs: vec![tmp.path().join("trash")],
    };
    save_cached_update_check(
        &paths,
        DEFAULT_UPDATE_REPO,
        UpdatePackage::Cli,
        &cached_sample,
    )
    .expect("save cached update");

    let profile = backend.profile();
    let mut stderr_buf = Vec::new();
    crate::commands::status::maybe_emit_cli_update_notice_with(
        true,
        true,
        false,
        Duration::from_secs(2),
        || async {
            // Uses real check_github_release_cached which hits the 12h disk cache without network
            check_github_release_cached(
                &paths,
                DEFAULT_UPDATE_REPO,
                "0.1.1",
                &profile,
                UpdatePackage::Cli,
                false,
            )
        },
        &mut stderr_buf,
    )
    .await;
    let emitted = String::from_utf8(stderr_buf).expect("utf8");
    assert_eq!(
        emitted.trim_end(),
        "Update available: broomie v0.9.0 (current v0.1.1) — run `broomie update --apply` or open Settings -> Updates."
    );

    // 5. Complete silence when --json (eligible=false), non-TTY, env disabled, timeout, or up-to-date
    for (eligible, tty, disabled) in [
        (false, true, false),
        (true, false, false),
        (true, true, true),
    ] {
        let mut silent_buf = Vec::new();
        crate::commands::status::maybe_emit_cli_update_notice_with(
            eligible,
            tty,
            disabled,
            Duration::from_secs(2),
            || async { unreachable!("must short-circuit before fetch") },
            &mut silent_buf,
        )
        .await;
        assert!(
            silent_buf.is_empty(),
            "expected silence for eligible={eligible}, tty={tty}, disabled={disabled}"
        );
    }

    // Timeout never stalls or emits
    let mut timeout_buf = Vec::new();
    crate::commands::status::maybe_emit_cli_update_notice_with(
        true,
        true,
        false,
        Duration::from_millis(15),
        || async { std::future::pending::<Result<UpdateCheckResult, BroomieError>>().await },
        &mut timeout_buf,
    )
    .await;
    assert!(timeout_buf.is_empty());

    let up_to_date_sample = UpdateCheckResult {
        current_version: "0.1.1".to_string(),
        latest_version: "0.1.1".to_string(),
        update_available: false,
        checked_at: mock_res.checked_at,
        from_cache: true,
        next_check_at: mock_res.next_check_at,
        ..Default::default()
    };
    save_cached_update_check(
        &paths,
        DEFAULT_UPDATE_REPO,
        UpdatePackage::Cli,
        &up_to_date_sample,
    )
    .expect("save up-to-date cache");
    let mut up_to_date_buf = Vec::new();
    crate::commands::status::maybe_emit_cli_update_notice_with(
        true,
        true,
        false,
        Duration::from_secs(2),
        || async {
            check_github_release_cached(
                &paths,
                DEFAULT_UPDATE_REPO,
                "0.1.1",
                &profile,
                UpdatePackage::Cli,
                false,
            )
        },
        &mut up_to_date_buf,
    )
    .await;
    assert!(up_to_date_buf.is_empty());
}

#[test]
fn recover_clap_parsing_and_update_notice_eligibility() {
    let cases: Vec<(&[&str], bool)> = vec![
        (&["broomie", "recover", "undo"], true),
        (
            &[
                "broomie",
                "recover",
                "undo",
                "--session",
                "s1",
                "--dry-run",
                "--yes",
                "--json",
            ],
            false,
        ),
        (&["broomie", "recover", "trash", "--search", "report"], true),
        (
            &[
                "broomie",
                "recover",
                "trash",
                "--restore",
                "id1",
                "id2",
                "--dest",
                "/tmp/out",
                "--conflict",
                "skip",
                "--dry-run",
                "--json",
            ],
            false,
        ),
        (&["broomie", "recover", "snapshots", "list"], true),
        (
            &["broomie", "recover", "snapshots", "list", "--json"],
            false,
        ),
        (
            &[
                "broomie",
                "recover",
                "snapshots",
                "browse",
                "snapper:42",
                "Documents",
            ],
            true,
        ),
        (
            &[
                "broomie",
                "recover",
                "snapshots",
                "restore",
                "snapper:42",
                "notes.txt",
                "--dest",
                "/tmp/out",
                "--conflict",
                "rename",
                "--dry-run",
                "--json",
            ],
            false,
        ),
        (
            &["broomie", "recover", "drives", "--inspect", "/tmp/disk.img"],
            true,
        ),
        (&["broomie", "recover", "drives", "--json"], false),
        (
            &[
                "broomie",
                "recover",
                "scan",
                "/tmp/disk.img",
                "--mode",
                "full",
                "--types",
                "image,doc,archive,audio,video,db,other",
                "--resume",
                "s1",
                "--detach",
            ],
            true,
        ),
        (
            &["broomie", "recover", "scan", "/tmp/disk.img", "--json"],
            false,
        ),
        (
            &[
                "broomie",
                "recover",
                "export",
                "s1",
                "--dest",
                "/tmp/out",
                "--ids",
                "1",
                "2",
                "--conflict",
                "skip",
                "--allow-unknown-dest",
                "--dry-run",
                "--json",
            ],
            false,
        ),
        (
            &[
                "broomie",
                "recover",
                "image",
                "/dev/sdb",
                "--out",
                "/tmp/sdb.img",
                "--map",
                "/tmp/sdb.map",
                "--allow-unknown-dest",
                "--detach",
            ],
            true,
        ),
        (
            &[
                "broomie",
                "recover",
                "image",
                "/dev/sdb",
                "--out",
                "/tmp/sdb.img",
                "--json",
            ],
            false,
        ),
        (
            &["broomie", "recover", "sessions", "list", "--limit", "10"],
            true,
        ),
        (
            &[
                "broomie",
                "recover",
                "sessions",
                "show",
                "s1",
                "--category",
                "image",
                "--limit",
                "20",
                "--json",
            ],
            false,
        ),
        (
            &["broomie", "recover", "sessions", "delete", "s1", "--json"],
            false,
        ),
    ];

    for (argv, expected_notice) in cases {
        let parsed = match Cli::try_parse_from(argv) {
            Ok(cli) => cli,
            Err(err) => panic!("failed to parse `{}`: {err}", argv.join(" ")),
        };
        assert!(matches!(parsed.command, Some(Commands::Recover(_))));
        assert_eq!(
            crate::commands::command_supports_update_notice(&parsed),
            expected_notice,
            "unexpected update notice eligibility for `{}`",
            argv.join(" ")
        );
    }
}

#[tokio::test]
async fn recover_mock_execution_all_subcommands_json_and_human() {
    let backend = mock_backend();

    // 1. undo (--dry-run and --yes)
    let cli_undo_dry = Cli::try_parse_from(["broomie", "recover", "undo", "--dry-run", "--json"])
        .unwrap_or_else(|e| panic!("parse undo dry: {e}"));
    let mut out = Vec::new();
    execute_cli_with_confirm(
        cli_undo_dry,
        backend.clone(),
        &ConfirmPolicy::RefuseNonInteractive,
        &mut out,
    )
    .await
    .unwrap_or_else(|e| panic!("undo dry: {e}"));
    let val: serde_json::Value =
        serde_json::from_slice(&out).unwrap_or_else(|e| panic!("undo dry json: {e}"));
    assert_eq!(val["dry_run"], true);
    assert_eq!(val["succeeded"], 1);

    let cli_undo_yes = Cli::try_parse_from(["broomie", "recover", "undo", "--yes"])
        .unwrap_or_else(|e| panic!("parse undo yes: {e}"));
    let mut out_undo_human = Vec::new();
    execute_cli_with_confirm(
        cli_undo_yes,
        backend.clone(),
        &ConfirmPolicy::RefuseNonInteractive,
        &mut out_undo_human,
    )
    .await
    .unwrap_or_else(|e| panic!("undo yes: {e}"));
    let undo_txt = String::from_utf8(out_undo_human).unwrap_or_else(|e| panic!("utf8: {e}"));
    assert!(undo_txt.contains("1-Click Undo"));

    // 2. trash list & restore
    let cli_trash = Cli::try_parse_from([
        "broomie", "recover", "trash", "--search", "report", "--json",
    ])
    .unwrap_or_else(|e| panic!("parse trash: {e}"));
    let mut out_trash = Vec::new();
    execute_cli(cli_trash, backend.clone(), &mut out_trash)
        .await
        .unwrap_or_else(|e| panic!("trash: {e}"));
    let trash_val: serde_json::Value =
        serde_json::from_slice(&out_trash).unwrap_or_else(|e| panic!("trash json: {e}"));
    assert_eq!(trash_val["items"].as_array().map(Vec::len), Some(1));

    let cli_trash_restore = Cli::try_parse_from([
        "broomie",
        "recover",
        "trash",
        "--restore",
        "mock-trash-1",
        "--dest",
        "/tmp/broomie-cli-test-dest",
        "--conflict",
        "skip",
        "--dry-run",
        "--json",
    ])
    .unwrap_or_else(|e| panic!("parse trash restore: {e}"));
    let mut out_tr = Vec::new();
    execute_cli(cli_trash_restore, backend.clone(), &mut out_tr)
        .await
        .unwrap_or_else(|e| panic!("trash restore: {e}"));
    let tr_val: serde_json::Value =
        serde_json::from_slice(&out_tr).unwrap_or_else(|e| panic!("tr json: {e}"));
    assert_eq!(tr_val["succeeded"], 1);

    // 2b. trash --empty requires confirmation in non-interactive mode, works with --dry-run / --yes
    let cli_trash_empty_no_yes = Cli::try_parse_from(["broomie", "recover", "trash", "--empty"])
        .unwrap_or_else(|e| panic!("parse trash empty: {e}"));
    let mut out_te_refused = Vec::new();
    let refused = execute_cli_with_confirm(
        cli_trash_empty_no_yes,
        backend.clone(),
        &ConfirmPolicy::RefuseNonInteractive,
        &mut out_te_refused,
    )
    .await;
    assert!(refused.is_err());

    let cli_trash_empty_dry = Cli::try_parse_from([
        "broomie",
        "recover",
        "trash",
        "--empty",
        "--dry-run",
        "--json",
    ])
    .unwrap_or_else(|e| panic!("parse trash empty dry: {e}"));
    let mut out_te_dry = Vec::new();
    execute_cli_with_confirm(
        cli_trash_empty_dry,
        backend.clone(),
        &ConfirmPolicy::RefuseNonInteractive,
        &mut out_te_dry,
    )
    .await
    .unwrap_or_else(|e| panic!("trash empty dry: {e}"));
    let te_dry_val: serde_json::Value =
        serde_json::from_slice(&out_te_dry).unwrap_or_else(|e| panic!("te dry json: {e}"));
    assert_eq!(te_dry_val["dry_run"], true);
    assert_eq!(te_dry_val["items_removed"], 1);
    assert_eq!(te_dry_val["bytes_freed"], 48_120);

    let cli_trash_empty_yes =
        Cli::try_parse_from(["broomie", "recover", "trash", "--empty", "--yes"])
            .unwrap_or_else(|e| panic!("parse trash empty yes: {e}"));
    let mut out_te_human = Vec::new();
    execute_cli_with_confirm(
        cli_trash_empty_yes,
        backend.clone(),
        &ConfirmPolicy::RefuseNonInteractive,
        &mut out_te_human,
    )
    .await
    .unwrap_or_else(|e| panic!("trash empty yes: {e}"));
    let te_human_txt = String::from_utf8(out_te_human).unwrap_or_else(|e| panic!("utf8: {e}"));
    assert!(te_human_txt.contains("Emptied OS Trash: 1 item permanently deleted"));

    // 3. snapshots list / browse / restore
    let cli_snaps = Cli::try_parse_from(["broomie", "recover", "snapshots", "list", "--json"])
        .unwrap_or_else(|e| panic!("parse snaps: {e}"));
    let mut out_snaps = Vec::new();
    execute_cli(cli_snaps, backend.clone(), &mut out_snaps)
        .await
        .unwrap_or_else(|e| panic!("snaps: {e}"));
    let snaps_val: serde_json::Value =
        serde_json::from_slice(&out_snaps).unwrap_or_else(|e| panic!("snaps json: {e}"));
    assert_eq!(snaps_val[0]["id"], "snapper:42");

    let cli_browse = Cli::try_parse_from([
        "broomie",
        "recover",
        "snapshots",
        "browse",
        "snapper:42",
        "Documents",
        "--json",
    ])
    .unwrap_or_else(|e| panic!("parse browse: {e}"));
    let mut out_browse = Vec::new();
    execute_cli(cli_browse, backend.clone(), &mut out_browse)
        .await
        .unwrap_or_else(|e| panic!("browse: {e}"));
    let browse_val: serde_json::Value =
        serde_json::from_slice(&out_browse).unwrap_or_else(|e| panic!("browse json: {e}"));
    assert_eq!(browse_val["snapshot_id"], "snapper:42");

    let cli_snap_restore = Cli::try_parse_from([
        "broomie",
        "recover",
        "snapshots",
        "restore",
        "snapper:42",
        "notes.txt",
        "--dest",
        "/tmp/broomie-cli-test-dest",
        "--dry-run",
        "--json",
    ])
    .unwrap_or_else(|e| panic!("parse snap restore: {e}"));
    let mut out_sr = Vec::new();
    execute_cli(cli_snap_restore, backend.clone(), &mut out_sr)
        .await
        .unwrap_or_else(|e| panic!("snap restore: {e}"));
    let sr_val: serde_json::Value =
        serde_json::from_slice(&out_sr).unwrap_or_else(|e| panic!("sr json: {e}"));
    assert_eq!(sr_val["succeeded"], 1);

    // 4. drives list & inspect
    let cli_drives = Cli::try_parse_from(["broomie", "recover", "drives", "--json"])
        .unwrap_or_else(|e| panic!("parse drives: {e}"));
    let mut out_drives = Vec::new();
    execute_cli(cli_drives, backend.clone(), &mut out_drives)
        .await
        .unwrap_or_else(|e| panic!("drives: {e}"));
    let drives_val: serde_json::Value =
        serde_json::from_slice(&out_drives).unwrap_or_else(|e| panic!("drives json: {e}"));
    assert!(drives_val.as_array().is_some_and(|a| !a.is_empty()));

    let cli_inspect =
        Cli::try_parse_from(["broomie", "recover", "drives", "--inspect", "/tmp/disk.img"])
            .unwrap_or_else(|e| panic!("parse inspect: {e}"));
    let mut out_inspect = Vec::new();
    execute_cli(cli_inspect, backend.clone(), &mut out_inspect)
        .await
        .unwrap_or_else(|e| panic!("inspect: {e}"));
    let inspect_txt = String::from_utf8(out_inspect).unwrap_or_else(|e| panic!("utf8: {e}"));
    assert!(inspect_txt.contains("Partitions:"));

    // 5. scan, export, image
    let cli_scan = Cli::try_parse_from([
        "broomie",
        "recover",
        "scan",
        "/tmp/disk.img",
        "--mode",
        "unused",
        "--types",
        "image,doc",
        "--json",
    ])
    .unwrap_or_else(|e| panic!("parse scan: {e}"));
    let mut out_scan = Vec::new();
    execute_cli(cli_scan, backend.clone(), &mut out_scan)
        .await
        .unwrap_or_else(|e| panic!("scan: {e}"));
    let scan_val: serde_json::Value =
        serde_json::from_slice(&out_scan).unwrap_or_else(|e| panic!("scan json: {e}"));
    assert_eq!(scan_val["session_id"], "mock-recovery-session-1");

    let cli_export = Cli::try_parse_from([
        "broomie",
        "recover",
        "export",
        "mock-recovery-session-1",
        "--dest",
        "/tmp/broomie-cli-test-dest",
        "--ids",
        "1",
        "--dry-run",
        "--json",
    ])
    .unwrap_or_else(|e| panic!("parse export: {e}"));
    let mut out_export = Vec::new();
    execute_cli(cli_export, backend.clone(), &mut out_export)
        .await
        .unwrap_or_else(|e| panic!("export: {e}"));
    let export_val: serde_json::Value =
        serde_json::from_slice(&out_export).unwrap_or_else(|e| panic!("export json: {e}"));
    assert_eq!(export_val["succeeded"], 1);

    let cli_image = Cli::try_parse_from([
        "broomie",
        "recover",
        "image",
        "/dev/sdb",
        "--out",
        "/tmp/sdb.img",
        "--yes",
        "--json",
    ])
    .unwrap_or_else(|e| panic!("parse image: {e}"));
    let mut out_image = Vec::new();
    execute_cli(cli_image, backend.clone(), &mut out_image)
        .await
        .unwrap_or_else(|e| panic!("image: {e}"));
    let img_val: serde_json::Value =
        serde_json::from_slice(&out_image).unwrap_or_else(|e| panic!("image json: {e}"));
    assert_eq!(img_val["completed"], true);

    // 6. sessions list / show / delete
    let cli_slist = Cli::try_parse_from(["broomie", "recover", "sessions", "list", "--json"])
        .unwrap_or_else(|e| panic!("parse slist: {e}"));
    let mut out_slist = Vec::new();
    execute_cli(cli_slist, backend.clone(), &mut out_slist)
        .await
        .unwrap_or_else(|e| panic!("slist: {e}"));
    let slist_val: serde_json::Value =
        serde_json::from_slice(&out_slist).unwrap_or_else(|e| panic!("slist json: {e}"));
    assert!(slist_val.as_array().is_some_and(|a| !a.is_empty()));

    let cli_sshow = Cli::try_parse_from([
        "broomie",
        "recover",
        "sessions",
        "show",
        "mock-recovery-session-1",
        "--json",
    ])
    .unwrap_or_else(|e| panic!("parse sshow: {e}"));
    let mut out_sshow = Vec::new();
    execute_cli(cli_sshow, backend.clone(), &mut out_sshow)
        .await
        .unwrap_or_else(|e| panic!("sshow: {e}"));
    let sshow_val: serde_json::Value =
        serde_json::from_slice(&out_sshow).unwrap_or_else(|e| panic!("sshow json: {e}"));
    assert_eq!(sshow_val["session"]["id"], "mock-recovery-session-1");

    let cli_sdel = Cli::try_parse_from([
        "broomie",
        "recover",
        "sessions",
        "delete",
        "mock-recovery-session-1",
        "--yes",
        "--json",
    ])
    .unwrap_or_else(|e| panic!("parse sdel: {e}"));
    let mut out_sdel = Vec::new();
    execute_cli(cli_sdel, backend.clone(), &mut out_sdel)
        .await
        .unwrap_or_else(|e| panic!("sdel: {e}"));
    let sdel_val: serde_json::Value =
        serde_json::from_slice(&out_sdel).unwrap_or_else(|e| panic!("sdel json: {e}"));
    assert_eq!(sdel_val["deleted"], true);

    // 7. --detach with --standalone fails cleanly
    let cli_detach = Cli::try_parse_from([
        "broomie",
        "--standalone",
        "recover",
        "scan",
        "/tmp/disk.img",
        "--detach",
    ])
    .unwrap_or_else(|e| panic!("parse detach: {e}"));
    let mut out_detach = Vec::new();
    let err = crate::execute_detached_scan(cli_detach, &mut out_detach)
        .await
        .err()
        .unwrap_or_else(|| panic!("expected --detach --standalone error"));
    assert!(
        err.to_string()
            .contains("--detach requires the background daemon")
    );
}

struct ContractProbeBackend {
    inner: MockCoreBackend,
    fail_all_clean: bool,
    partial_fail_clean: bool,
    fail_all_reap: bool,
    fail_optimize: bool,
    emit_progress_burst: bool,
}

impl ContractProbeBackend {
    fn new() -> Self {
        Self {
            inner: MockCoreBackend::new(),
            fail_all_clean: false,
            partial_fail_clean: false,
            fail_all_reap: false,
            fail_optimize: false,
            emit_progress_burst: false,
        }
    }
}

impl CoreBackend for ContractProbeBackend {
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
        Box::pin(async move {
            if cancel.is_cancelled() {
                return Err(BroomieError::Cancelled);
            }
            match &cmd {
                CoreCommand::ScanCleaners { profile, .. } if self.emit_progress_burst => {
                    for idx in 0..256u64 {
                        if cancel.is_cancelled() {
                            return Err(BroomieError::Cancelled);
                        }
                        if events
                            .send(CoreEvent::ScanProgress {
                                module_id: format!("mod.{idx}"),
                                scanned_files: idx,
                                found_bytes: idx * 1024,
                            })
                            .await
                            .is_err()
                        {
                            return Ok(());
                        }
                    }
                    if events
                        .send(CoreEvent::CleanProgress {
                            completed: 1,
                            total: 1,
                            freed_bytes: 0,
                        })
                        .await
                        .is_err()
                    {
                        return Ok(());
                    }
                    if events
                        .send(CoreEvent::ScanCompleted(broomie_core::ScanSummary {
                            profile: *profile,
                            items: Vec::new(),
                            total_bytes: 0,
                            selected_bytes: 0,
                            duration_ms: 1,
                        }))
                        .await
                        .is_err()
                    {
                        return Ok(());
                    }
                    Ok(())
                }
                CoreCommand::CleanItems { items, mode, .. }
                    if self.fail_all_clean || self.partial_fail_clean =>
                {
                    let mut outcomes = Vec::new();
                    let mut succeeded = 0usize;
                    let mut failed = 0usize;
                    let mut freed = 0u64;
                    for (idx, item) in items.iter().enumerate() {
                        if self.partial_fail_clean && idx == 0 {
                            succeeded += 1;
                            freed = freed.saturating_add(item.size_bytes);
                            outcomes.push(broomie_core::CleanItemOutcome {
                                item_id: item.id.clone(),
                                path: item.path.clone(),
                                size_bytes: item.size_bytes,
                                outcome: "Trashed".to_string(),
                                error: None,
                            });
                        } else {
                            failed += 1;
                            outcomes.push(broomie_core::CleanItemOutcome {
                                item_id: item.id.clone(),
                                path: item.path.clone(),
                                size_bytes: item.size_bytes,
                                outcome: "Failed".to_string(),
                                error: Some("mock permission denied".to_string()),
                            });
                        }
                    }
                    if outcomes.is_empty() {
                        failed = 1;
                        outcomes.push(broomie_core::CleanItemOutcome {
                            item_id: "mock.item".to_string(),
                            path: PathBuf::from("/tmp/mock-item"),
                            size_bytes: 128,
                            outcome: "Failed".to_string(),
                            error: Some("mock permission denied".to_string()),
                        });
                    }
                    if events
                        .send(CoreEvent::CleanCompleted(broomie_core::CleanSummary {
                            session_id: "mock-fail-session".to_string(),
                            mode: *mode,
                            freed_bytes: freed,
                            succeeded_count: succeeded,
                            failed_count: failed,
                            skipped_count: 0,
                            outcomes,
                        }))
                        .await
                        .is_err()
                    {
                        return Ok(());
                    }
                    Ok(())
                }
                CoreCommand::ReapAgents { dry_run, .. } if self.fail_all_reap => {
                    if events
                        .send(CoreEvent::AgentsReaped(broomie_core::monitor::ReapReport {
                            dry_run: *dry_run,
                            attempted_pids: vec![4242],
                            reaped_pids: Vec::new(),
                            skipped_protected_pids: Vec::new(),
                            failed: vec![(4242, "EPERM".to_string())],
                        }))
                        .await
                        .is_err()
                    {
                        return Ok(());
                    }
                    Ok(())
                }
                CoreCommand::ApplyOptimization {
                    recommendation,
                    dry_run,
                    ..
                } if self.fail_optimize => {
                    if events
                        .send(CoreEvent::OptimizationApplied(
                            broomie_core::OptimizationApplyResult {
                                id: recommendation.id.clone(),
                                title: recommendation.title.clone(),
                                outcome: broomie_core::OptimizationOutcome::Failed,
                                detail: "mock optimization command failed".to_string(),
                                dry_run: *dry_run,
                            },
                        ))
                        .await
                        .is_err()
                    {
                        return Ok(());
                    }
                    Ok(())
                }
                _ => self.inner.execute(cmd, events, cancel).await,
            }
        })
    }

    fn profile(&self) -> PlatformProfile {
        self.inner.profile()
    }

    fn config(&self) -> BroomieConfig {
        self.inner.config()
    }

    fn paths(&self) -> StandardPaths {
        self.inner.paths()
    }
}

#[tokio::test]
async fn run_command_core_drops_transient_progress_events_and_honors_cancel() {
    let mut probe = ContractProbeBackend::new();
    probe.emit_progress_burst = true;
    let backend: Arc<dyn CoreBackend> = Arc::new(probe);

    let events = crate::commands::run_command_core_with_cancel(
        &backend,
        CoreCommand::ScanCleaners {
            profile: broomie_core::ScanProfile::Quick,
            filter: None,
            idle_days_override: None,
            include_recent_projects: false,
            sweep_days: None,
        },
        CancellationToken::new(),
        false,
    )
    .await
    .expect("scan succeeds");
    assert_eq!(events.len(), 1);
    assert!(matches!(events[0], CoreEvent::ScanCompleted(_)));

    let cancelled = CancellationToken::new();
    cancelled.cancel();
    let err = crate::commands::run_command_core_with_cancel(
        &backend,
        CoreCommand::ScanCleaners {
            profile: broomie_core::ScanProfile::Quick,
            filter: None,
            idle_days_override: None,
            include_recent_projects: false,
            sweep_days: None,
        },
        cancelled,
        false,
    )
    .await
    .expect_err("cancelled token must fail with Cancelled");
    assert!(matches!(err, BroomieError::Cancelled));
}

#[tokio::test]
async fn optimize_json_before_apply_emits_pure_json() {
    let backend = mock_backend();

    // 1. `broomie optimize --json apply <ID> -y` (command recommendation)
    let cli_cmd = Cli::try_parse_from([
        "broomie",
        "optimize",
        "--json",
        "apply",
        "opt.system.user_cache_tune",
        "-y",
    ])
    .expect("parse optimize --json apply");
    let mut out_cmd = Vec::new();
    execute_cli_with_confirm(
        cli_cmd,
        backend.clone(),
        &ConfirmPolicy::AlwaysYes,
        &mut out_cmd,
    )
    .await
    .expect("optimize --json apply succeeds");
    let val_cmd: serde_json::Value = serde_json::from_slice(&out_cmd)
        .expect("stdout must be pure JSON when --json precedes `apply`");
    assert_eq!(val_cmd["id"], "opt.system.user_cache_tune");
    assert_eq!(val_cmd["outcome"], "Applied");
    assert_eq!(val_cmd["dry_run"], false);

    // 2. `broomie optimize --json apply <ID> --dry-run`
    let cli_dry = Cli::try_parse_from([
        "broomie",
        "optimize",
        "--json",
        "apply",
        "opt.storage.fstrim_now",
        "--dry-run",
    ])
    .expect("parse optimize --json apply --dry-run");
    let mut out_dry = Vec::new();
    execute_cli_with_policies(
        cli_dry,
        backend.clone(),
        &ConfirmPolicy::RefuseNonInteractive,
        &PasswordPolicy::NonInteractive,
        &mut out_dry,
    )
    .await
    .expect("optimize --json apply --dry-run succeeds");
    let val_dry: serde_json::Value =
        serde_json::from_slice(&out_dry).expect("stdout must be pure JSON for dry-run");
    assert_eq!(val_dry["id"], "opt.storage.fstrim_now");
    assert_eq!(val_dry["outcome"], "DryRun");
    assert_eq!(val_dry["dry_run"], true);

    // 3. `broomie optimize --json apply <ADVISORY_ID>`
    let cli_adv = Cli::try_parse_from([
        "broomie",
        "optimize",
        "--json",
        "apply",
        "opt.storage.vm_discard_advisory",
    ])
    .expect("parse optimize --json apply advisory");
    let mut out_adv = Vec::new();
    execute_cli(cli_adv, backend, &mut out_adv)
        .await
        .expect("optimize --json apply advisory succeeds");
    let val_adv: serde_json::Value =
        serde_json::from_slice(&out_adv).expect("stdout must be pure JSON for advisory");
    assert_eq!(val_adv["id"], "opt.storage.vm_discard_advisory");
    assert_eq!(val_adv["outcome"], "Attention");
}

#[tokio::test]
async fn touchid_pam_read_error_fails_closed_without_executing_elevation() {
    let mac_profile = PlatformProfile {
        os: OsKind::MacOs {
            version: "15.2".to_string(),
        },
        arch: "aarch64".to_string(),
        hostname: "mac-arm64".to_string(),
        is_wsl: false,
        is_container: false,
        desktop_env: Some("Aqua".to_string()),
        privilege: PrivilegeLevel::User,
        package_managers: Vec::new(),
        toolchains: Vec::new(),
        elevation_tools: vec![ElevationTool::Sudo],
    };
    let mac_backend: Arc<dyn CoreBackend> = Arc::new(NativePromptMockBackend::new(mac_profile));
    let pam_dir = tempfile::tempdir().expect("pam dir");
    let legacy_sudo = pam_dir.path().join("sudo");

    // Case 1: Path is a directory (always fails read_to_string even under root)
    let dir_pam = pam_dir.path().join("sudo_local_dir");
    std::fs::create_dir_all(&dir_pam).expect("mkdir");
    let runner = Arc::new(
        broomie_core::platform::MockElevationRunner::new().with_expected_password("hunter2"),
    );
    let runner_dyn: Arc<dyn broomie_core::platform::ElevationRunner> = runner.clone();

    for argv in [
        vec!["broomie", "touchid", "enable", "--dry-run", "--json"],
        vec![
            "broomie",
            "touchid",
            "enable",
            "--password-stdin",
            "-y",
            "--json",
        ],
    ] {
        let cli = Cli::try_parse_from(argv).expect("parse");
        let crate::cli::Commands::Touchid(args) = cli.command.expect("cmd") else {
            panic!("expected touchid");
        };
        let mut out = Vec::new();
        let err = crate::commands::touchid::run_touchid_at(
            args,
            true,
            &mac_backend,
            &ConfirmPolicy::AlwaysYes,
            &PasswordPolicy::from_stdin("hunter2\n"),
            &runner_dyn,
            &dir_pam,
            &legacy_sudo,
            &mut out,
        )
        .await
        .expect_err("unreadable PAM path must fail closed");
        assert!(
            err.to_string().contains("refusing to modify"),
            "unexpected error: {err}"
        );
        assert!(out.is_empty());
        assert!(runner.executed_commands().is_empty());
    }

    // Case 2: Unix chmod 000 EACCES when non-root
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let eacces_pam = pam_dir.path().join("sudo_local_eacces");
        let original_pam = "# custom pam rules\nauth required pam_deny.so\n";
        std::fs::write(&eacces_pam, original_pam).expect("write pam");
        std::fs::set_permissions(&eacces_pam, std::fs::Permissions::from_mode(0o000))
            .expect("chmod 000");

        // Only run EACCES assertion if OS actually enforces 0o000 (skip if running as root).
        if std::fs::read_to_string(&eacces_pam).is_err() {
            let cli = Cli::try_parse_from([
                "broomie",
                "touchid",
                "enable",
                "--password-stdin",
                "-y",
                "--json",
            ])
            .expect("parse");
            let crate::cli::Commands::Touchid(args) = cli.command.expect("cmd") else {
                panic!("expected touchid");
            };
            let mut out = Vec::new();
            let err = crate::commands::touchid::run_touchid_at(
                args,
                true,
                &mac_backend,
                &ConfirmPolicy::AlwaysYes,
                &PasswordPolicy::from_stdin("hunter2\n"),
                &runner_dyn,
                &eacces_pam,
                &legacy_sudo,
                &mut out,
            )
            .await
            .expect_err("EACCES PAM read must fail closed");
            assert!(err.to_string().contains("refusing to modify"));
            assert!(runner.executed_commands().is_empty());
        }

        std::fs::set_permissions(&eacces_pam, std::fs::Permissions::from_mode(0o644))
            .expect("restore chmod 644");
        assert_eq!(
            std::fs::read_to_string(&eacces_pam).expect("read restored pam"),
            original_pam
        );
    }
}

#[tokio::test]
async fn fail_closed_exit_codes_when_all_mutating_items_fail() {
    // 1. clean / dev --clean / installers --clean fail closed when 0 succeed and >0 fail
    let mut fail_probe = ContractProbeBackend::new();
    fail_probe.fail_all_clean = true;
    let fail_backend: Arc<dyn CoreBackend> = Arc::new(fail_probe);

    for argv in [
        vec!["broomie", "clean", "-y", "--json"],
        vec!["broomie", "dev", "--clean", "-y", "--json"],
        vec!["broomie", "installers", "--clean", "-y", "--json"],
    ] {
        let cli = Cli::try_parse_from(&argv).expect("parse");
        let mut out = Vec::new();
        let err = execute_cli_with_confirm(
            cli,
            fail_backend.clone(),
            &ConfirmPolicy::AlwaysYes,
            &mut out,
        )
        .await
        .expect_err("all-failed clean must return error exit");
        assert!(err.to_string().contains("failed for all"));
        let val: serde_json::Value =
            serde_json::from_slice(&out).expect("json summary still emitted");
        assert_eq!(val["succeeded_count"], 0);
        assert!(val["failed_count"].as_u64().unwrap_or(0) > 0);
    }

    // Partial success still exits Ok(())
    let mut partial_probe = ContractProbeBackend::new();
    partial_probe.partial_fail_clean = true;
    let partial_backend: Arc<dyn CoreBackend> = Arc::new(partial_probe);
    let cli_partial = Cli::try_parse_from(["broomie", "clean", "-y", "--json"]).expect("parse");
    let mut out_partial = Vec::new();
    execute_cli_with_confirm(
        cli_partial,
        partial_backend,
        &ConfirmPolicy::AlwaysYes,
        &mut out_partial,
    )
    .await
    .expect("partial clean success should not fail closed");

    // 2. agents reap fails closed when all attempted PIDs fail
    let mut reap_probe = ContractProbeBackend::new();
    reap_probe.fail_all_reap = true;
    let reap_backend: Arc<dyn CoreBackend> = Arc::new(reap_probe);
    let cli_reap = Cli::try_parse_from([
        "broomie",
        "agents",
        "reap",
        "4242",
        "--allow-non-agent",
        "-y",
        "--json",
    ])
    .expect("parse");
    let mut out_reap = Vec::new();
    let err_reap = execute_cli_with_confirm(
        cli_reap,
        reap_backend,
        &ConfirmPolicy::AlwaysYes,
        &mut out_reap,
    )
    .await
    .expect_err("all-failed agent reap must return error");
    assert!(err_reap.to_string().contains("agent reap failed for all"));
    let val_reap: serde_json::Value = serde_json::from_slice(&out_reap).expect("reap json");
    assert_eq!(val_reap["failed"].as_array().map(Vec::len), Some(1));

    // 3. optimize apply fails closed when outcome == Failed
    let mut opt_probe = ContractProbeBackend::new();
    opt_probe.fail_optimize = true;
    let opt_backend: Arc<dyn CoreBackend> = Arc::new(opt_probe);
    let cli_opt = Cli::try_parse_from([
        "broomie",
        "optimize",
        "apply",
        "opt.system.user_cache_tune",
        "-y",
        "--json",
    ])
    .expect("parse");
    let mut out_opt = Vec::new();
    let err_opt = execute_cli_with_confirm(
        cli_opt,
        opt_backend,
        &ConfirmPolicy::AlwaysYes,
        &mut out_opt,
    )
    .await
    .expect_err("failed optimization must return error");
    assert!(err_opt.to_string().contains("failed"));
    let val_opt: serde_json::Value = serde_json::from_slice(&out_opt).expect("opt json");
    assert_eq!(val_opt["outcome"], "Failed");

    // 4. slim --apply fails closed when all attempted bundles fail
    let tmp = tempfile::tempdir().expect("tempdir");
    let apps_dir = tmp.path().join("Applications");
    let fast_app = apps_dir.join("FailTool.app");
    std::fs::create_dir_all(fast_app.join("Contents/MacOS")).expect("mkdir");
    std::fs::write(
        fast_app.join("Contents/Info.plist"),
        "<dict><key>CFBundleDisplayName</key><string>FailTool</string></dict>",
    )
    .expect("plist");
    let mut fat_bytes = Vec::new();
    fat_bytes.extend_from_slice(&broomie_core::FAT_MAGIC.to_be_bytes());
    fat_bytes.extend_from_slice(&2u32.to_be_bytes());
    for (cputype, offset, size) in [
        (broomie_core::CPU_TYPE_X86_64, 16_384u32, 2_500_000u32),
        (broomie_core::CPU_TYPE_ARM64, 2_523_136u32, 2_000_000u32),
    ] {
        fat_bytes.extend_from_slice(&cputype.to_be_bytes());
        fat_bytes.extend_from_slice(&0u32.to_be_bytes());
        fat_bytes.extend_from_slice(&offset.to_be_bytes());
        fat_bytes.extend_from_slice(&size.to_be_bytes());
        fat_bytes.extend_from_slice(&14u32.to_be_bytes());
    }
    std::fs::write(fast_app.join("Contents/MacOS/FailTool"), &fat_bytes).expect("fat bin");

    let mac_arm64 = PlatformProfile {
        os: OsKind::MacOs {
            version: "15.2".to_string(),
        },
        arch: "aarch64".to_string(),
        hostname: "mac-arm64".to_string(),
        is_wsl: false,
        is_container: false,
        desktop_env: Some("Aqua".to_string()),
        privilege: PrivilegeLevel::User,
        package_managers: Vec::new(),
        toolchains: Vec::new(),
        elevation_tools: vec![ElevationTool::Sudo],
    };
    let mac_backend: Arc<dyn CoreBackend> = Arc::new(NativePromptMockBackend::new(mac_arm64));
    let failing_runner: Arc<dyn broomie_core::platform::ElevationRunner> = Arc::new(
        broomie_core::platform::MockElevationRunner::new()
            .with_expected_password("hunter2")
            .with_fail_predicate(|_| true),
    );
    let cli_slim = Cli::try_parse_from([
        "broomie",
        "slim",
        &apps_dir.to_string_lossy(),
        "--apply",
        "--password-stdin",
        "-y",
        "--json",
    ])
    .expect("parse slim");
    let Commands::Slim(slim_args) = cli_slim.command.expect("cmd") else {
        panic!("expected slim");
    };
    let mut out_slim = Vec::new();
    let err_slim = crate::commands::slim::run_slim_with_owner_override(
        slim_args,
        true,
        &mac_backend,
        &ConfirmPolicy::AlwaysYes,
        &PasswordPolicy::from_stdin("hunter2\n"),
        &failing_runner,
        Some(false),
        &mut out_slim,
    )
    .await
    .expect_err("all-failed slim must return error");
    assert!(err_slim.to_string().contains("slim failed for all"));
    let val_slim: serde_json::Value = serde_json::from_slice(&out_slim).expect("slim json");
    assert_eq!(val_slim["results"][0]["status"], "Failed");
}

#[tokio::test]
async fn dry_run_never_mutates_sqlite_audit_logs() {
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

    let paths = StandardPaths::for_home(home.path().to_path_buf());
    let db_path = paths.broomie_telemetry_db();
    let storage = broomie_core::storage::StorageDb::open(&db_path).expect("open telemetry.db");
    assert!(storage.list_audit_logs(100).expect("list").is_empty());

    let real: Arc<dyn CoreBackend> = Arc::new(
        broomie_core::RealCoreBackend::with_context(
            PlatformProfile::detect(),
            paths,
            BroomieConfig::default(),
            Some(storage),
        )
        .expect("real backend"),
    );

    for argv in [
        vec!["broomie", "clean", "--dry-run", "--json"],
        vec![
            "broomie",
            "dev",
            "--idle-days",
            "0",
            "--all",
            "--clean",
            "--dry-run",
            "--json",
        ],
        vec!["broomie", "installers", "--clean", "--dry-run", "--json"],
        vec!["broomie", "agents", "reap", "--dry-run", "--json"],
    ] {
        let cli = Cli::try_parse_from(&argv).expect("parse");
        let mut out = Vec::new();
        execute_cli_with_confirm(
            cli,
            real.clone(),
            &ConfirmPolicy::RefuseNonInteractive,
            &mut out,
        )
        .await
        .unwrap_or_else(|e| panic!("dry-run {argv:?} failed: {e}"));
        let _: serde_json::Value = serde_json::from_slice(&out).expect("valid dry-run json");
    }

    let verify_db = broomie_core::storage::StorageDb::open(&db_path).expect("reopen db");
    let logs = verify_db.list_audit_logs(100).expect("list audit logs");
    assert!(
        logs.is_empty(),
        "dry-run commands must NEVER write audit logs to SQLite, found: {logs:?}"
    );
}

struct V030ProbeBackend {
    inner: MockCoreBackend,
    commands: Mutex<Vec<CoreCommand>>,
    cloud_items: Vec<broomie_core::cleaners::CleanItem>,
    fail_all_dedupe: bool,
    failing_smart_report: bool,
}

impl V030ProbeBackend {
    fn new() -> Self {
        Self {
            inner: MockCoreBackend::new(),
            commands: Mutex::new(Vec::new()),
            cloud_items: Vec::new(),
            fail_all_dedupe: false,
            failing_smart_report: false,
        }
    }

    fn take_commands(&self) -> Vec<CoreCommand> {
        std::mem::take(&mut self.commands.lock().expect("lock"))
    }
}

impl CoreBackend for V030ProbeBackend {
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
        Box::pin(async move {
            self.commands.lock().expect("lock").push(cmd.clone());
            match cmd {
                CoreCommand::ScanCleaners {
                    profile,
                    filter:
                        Some(broomie_core::cleaners::ScanFilter {
                            only_ids: Some(ref ids),
                            ..
                        }),
                    ..
                } if ids.iter().any(|id| id == "system.cloud_dehydrate")
                    && !self.cloud_items.is_empty() =>
                {
                    let total_bytes = self
                        .cloud_items
                        .iter()
                        .fold(0u64, |acc, item| acc.saturating_add(item.size_bytes));
                    events
                        .send(CoreEvent::ScanCompleted(broomie_core::ScanSummary {
                            profile,
                            items: self.cloud_items.clone(),
                            total_bytes,
                            selected_bytes: 0,
                            duration_ms: 4,
                        }))
                        .await
                        .expect("send scan completed");
                    Ok(())
                }
                CoreCommand::DeduplicateGroupZeroLoss {
                    keep,
                    targets,
                    action,
                    dry_run,
                } if self.fail_all_dedupe => {
                    let results = targets
                        .into_iter()
                        .map(|target| broomie_core::analyzer::ZeroLossDedupeItemResult {
                            target,
                            action,
                            succeeded: false,
                            skipped_unsupported: action
                                == broomie_core::analyzer::DedupeAction::Reflink,
                            dry_run,
                            reclaimed_bytes: 0,
                            error: Some("simulated failure".to_string()),
                        })
                        .collect::<Vec<_>>();
                    let skipped_unsupported_count =
                        results.iter().filter(|r| r.skipped_unsupported).count();
                    let failed_count = results.len() - skipped_unsupported_count;
                    events
                        .send(CoreEvent::ZeroLossDedupeCompleted(Box::new(
                            broomie_core::analyzer::ZeroLossDedupeReport {
                                keep,
                                action,
                                dry_run,
                                results,
                                total_reclaimed_bytes: 0,
                                succeeded_count: 0,
                                skipped_unsupported_count,
                                failed_count,
                            },
                        )))
                        .await
                        .expect("send dedupe completed");
                    Ok(())
                }
                CoreCommand::SamplePredictiveSmart if self.failing_smart_report => {
                    let report = broomie_core::monitor::SmartPredictiveReport {
                        device_id: "/dev/sdb".to_string(),
                        model: "ST4000VN008".to_string(),
                        protocol: broomie_core::monitor::SmartProtocol::Sata,
                        grade: broomie_core::monitor::SmartHealthGrade::Failing,
                        temperature_c: Some(46),
                        wear_percent: None,
                        power_on_hours: None,
                        data_units_written_tb: None,
                        reallocated_sectors: Some(24),
                        reported_uncorrect: Some(4),
                        command_timeouts: Some(1),
                        pending_sectors: Some(8),
                        uncorrectable_sectors: Some(3),
                        nvme_critical_warning: None,
                        nvme_available_spare: None,
                        nvme_media_errors: None,
                        reasons: vec!["ATA ID 197 Current_Pending_Sector = 8".to_string()],
                        recommend_image_first: true,
                    };
                    let trend = broomie_core::monitor::SmartTrendDelta {
                        reallocated_delta: 4,
                        pending_delta: 3,
                        uncorrectable_delta: 1,
                        nvme_media_errors_delta: 0,
                        worsening: true,
                        summary: "Critical worsening trend: pending +3".to_string(),
                    };
                    events
                        .send(CoreEvent::PredictiveSmartReady {
                            reports: vec![report],
                            trends: vec![trend],
                        })
                        .await
                        .expect("send smart ready");
                    Ok(())
                }
                other => self.inner.execute(other, events, cancel).await,
            }
        })
    }

    fn profile(&self) -> PlatformProfile {
        self.inner.profile()
    }

    fn config(&self) -> BroomieConfig {
        self.inner.config()
    }

    fn paths(&self) -> StandardPaths {
        self.inner.paths()
    }
}

#[tokio::test]
async fn v0_3_0_recover_scan_allow_failing_drive_and_smart_command() {
    let backend = mock_backend();

    // Default allow_failing_drive=false blocks failing drive
    let blocked_cli = Cli::try_parse_from([
        "broomie",
        "recover",
        "scan",
        "/dev/failing-nvme0n1",
        "--json",
    ])
    .expect("parse");
    let mut blocked_out = Vec::new();
    let err = execute_cli(blocked_cli, backend.clone(), &mut blocked_out)
        .await
        .expect_err("failing drive must fail closed by default");
    assert!(err.to_string().contains("CreateDiskImage"));

    // Explicit --allow-failing-drive forwards allow_failing_drive=true and succeeds
    let allowed_cli = Cli::try_parse_from([
        "broomie",
        "recover",
        "scan",
        "/dev/failing-nvme0n1",
        "--allow-failing-drive",
        "--json",
    ])
    .expect("parse");
    let mut allowed_out = Vec::new();
    execute_cli(allowed_cli, backend.clone(), &mut allowed_out)
        .await
        .expect("override succeeds");
    let val: serde_json::Value = serde_json::from_slice(&allowed_out).expect("json");
    assert!(val["session_id"].as_str().is_some());

    // `broomie smart --json` and human output with failing recommend_image_first warning
    let cli_smart_json = Cli::try_parse_from(["broomie", "smart", "--json"]).expect("parse");
    let mut out_smart_json = Vec::new();
    execute_cli(cli_smart_json, backend, &mut out_smart_json)
        .await
        .expect("smart json");
    let smart_val: serde_json::Value = serde_json::from_slice(&out_smart_json).expect("json");
    assert_eq!(smart_val["reports"].as_array().map(Vec::len), Some(2));
    assert_eq!(smart_val["trends"].as_array().map(Vec::len), Some(2));

    let mut failing_probe = V030ProbeBackend::new();
    failing_probe.failing_smart_report = true;
    let failing_backend: Arc<dyn CoreBackend> = Arc::new(failing_probe);
    let cli_smart_human = Cli::try_parse_from(["broomie", "smart"]).expect("parse");
    let mut out_smart_human = Vec::new();
    execute_cli(cli_smart_human, failing_backend, &mut out_smart_human)
        .await
        .expect("smart human");
    let smart_text = String::from_utf8(out_smart_human).expect("utf8");
    assert!(smart_text.contains("/dev/sdb"));
    assert!(smart_text.contains("ST4000VN008"));
    assert!(smart_text.contains("FAILING"));
    assert!(smart_text.contains("IMAGE FIRST"));
    assert!(smart_text.contains("broomie recover image"));
}

#[tokio::test]
async fn v0_3_0_dupes_zero_loss_reflink_hardlink_and_fail_closed() {
    let backend = mock_backend();

    // 1. --action reflink --dry-run --json skips prompt and succeeds
    let cli_reflink_dry = Cli::try_parse_from([
        "broomie",
        "dupes",
        "/tmp/mock-root",
        "--action",
        "reflink",
        "--dry-run",
        "--json",
    ])
    .expect("parse");
    let mut out_dry = Vec::new();
    execute_cli_with_confirm(
        cli_reflink_dry,
        backend.clone(),
        &ConfirmPolicy::RefuseNonInteractive,
        &mut out_dry,
    )
    .await
    .expect("reflink dry-run");
    let val_dry: serde_json::Value = serde_json::from_slice(&out_dry).expect("json");
    assert_eq!(val_dry["dedupe_execution"]["action"], "Reflink");
    assert_eq!(val_dry["dedupe_execution"]["dry_run"], true);
    assert_eq!(val_dry["dedupe_execution"]["succeeded_count"], 1);

    // 2. --action hardlink without -y refuses non-interactive, and interactive prompt warns on shared inode
    let cli_hardlink_no_y =
        Cli::try_parse_from(["broomie", "dupes", "/tmp/mock-root", "--action", "hardlink"])
            .expect("parse");
    let mut out_refuse = Vec::new();
    let err = execute_cli_with_confirm(
        cli_hardlink_no_y,
        backend.clone(),
        &ConfirmPolicy::RefuseNonInteractive,
        &mut out_refuse,
    )
    .await
    .expect_err("must refuse non-interactive hardlink without -y");
    assert!(err.to_string().contains("refusing non-interactive"));

    let prompts = Arc::new(Mutex::new(Vec::new()));
    let cli_hardlink_prompt =
        Cli::try_parse_from(["broomie", "dupes", "/tmp/mock-root", "--action", "hardlink"])
            .expect("parse");
    let mut out_hl = Vec::new();
    execute_cli_with_confirm(
        cli_hardlink_prompt,
        backend.clone(),
        &ConfirmPolicy::CaptureYes(prompts.clone()),
        &mut out_hl,
    )
    .await
    .expect("hardlink capture");
    {
        let captured = prompts.lock().expect("lock");
        assert_eq!(captured.len(), 1);
        assert!(
            captured[0].contains("shared inode"),
            "expected shared inode warning in prompt, got: {}",
            captured[0]
        );
    }
    let hl_text = String::from_utf8(out_hl).expect("utf8");
    assert!(hl_text.contains("Deduplication Summary"));
    assert!(hl_text.contains("Hardlink"));

    // 3. --clean defaults to Trash
    let cli_clean = Cli::try_parse_from([
        "broomie",
        "dupes",
        "/tmp/mock-root",
        "--clean",
        "--dry-run",
        "--json",
    ])
    .expect("parse");
    let mut out_clean = Vec::new();
    execute_cli(cli_clean, backend, &mut out_clean)
        .await
        .expect("clean dry-run");
    let val_clean: serde_json::Value = serde_json::from_slice(&out_clean).expect("json");
    assert_eq!(val_clean["dedupe_execution"]["action"], "Trash");

    // 4. Fail closed if all attempted targets fail
    let mut fail_probe = V030ProbeBackend::new();
    fail_probe.fail_all_dedupe = true;
    let fail_backend: Arc<dyn CoreBackend> = Arc::new(fail_probe);
    let cli_fail = Cli::try_parse_from([
        "broomie",
        "dupes",
        "/tmp/mock-root",
        "--action",
        "reflink",
        "-y",
        "--json",
    ])
    .expect("parse");
    let mut out_fail = Vec::new();
    let err_fail = execute_cli_with_confirm(
        cli_fail,
        fail_backend,
        &ConfirmPolicy::AlwaysYes,
        &mut out_fail,
    )
    .await
    .expect_err("all-failed dedupe must fail closed");
    assert!(err_fail.to_string().contains("deduplication"));
}

#[tokio::test]
async fn v0_3_0_cloud_summary_and_dehydrate() {
    let backend = mock_backend();

    // 1. cloud summary (--json + human)
    let cli_sum_json =
        Cli::try_parse_from(["broomie", "cloud", "summary", "--json"]).expect("parse");
    let mut out_sum_json = Vec::new();
    execute_cli(cli_sum_json, backend.clone(), &mut out_sum_json)
        .await
        .expect("cloud summary json");
    let sum_val: serde_json::Value = serde_json::from_slice(&out_sum_json).expect("json");
    assert_eq!(sum_val["providers"].as_array().map(Vec::len), Some(2));
    assert_eq!(sum_val["total_dataless_placeholders"], 820);

    let cli_sum_human = Cli::try_parse_from(["broomie", "cloud", "summary"]).expect("parse");
    let mut out_sum_human = Vec::new();
    execute_cli(cli_sum_human, backend, &mut out_sum_human)
        .await
        .expect("cloud summary human");
    let sum_text = String::from_utf8(out_sum_human).expect("utf8");
    assert!(sum_text.contains("Cloud Storage Summary"));
    assert!(sum_text.contains("iCloud"));
    assert!(sum_text.contains("Dropbox"));

    // 2. cloud dehydrate with CloudDehydrate CleanItem fixture
    let mut probe = V030ProbeBackend::new();
    probe.cloud_items = vec![broomie_core::cleaners::CleanItem {
        id: "system.cloud_dehydrate:video".to_string(),
        cleaner_id: "system.cloud_dehydrate".to_string(),
        label: "iCloud Drive: big.mov".to_string(),
        path: PathBuf::from("/tmp/icloud/big.mov"),
        allowed_root: Some(PathBuf::from("/tmp/icloud")),
        size_bytes: 128 * 1024 * 1024,
        file_count: 1,
        category: broomie_core::cleaners::CleanerCategory::System,
        risk: broomie_core::cleaners::RiskLevel::Moderate,
        method: broomie_core::cleaners::CleanMethod::CloudDehydrate,
        selected_by_default: false,
        requires_elevation: None,
        active_pids: Vec::new(),
        activity: None,
        guard_process_names: Vec::new(),
        guard_app_label: None,
        notes: None,
    }];
    let cloud_backend = Arc::new(probe);
    let dyn_backend: Arc<dyn CoreBackend> = cloud_backend.clone();

    // Non-interactive without -y refuses
    let cli_no_y = Cli::try_parse_from(["broomie", "cloud", "dehydrate"]).expect("parse");
    let mut out_no_y = Vec::new();
    let err = execute_cli_with_confirm(
        cli_no_y,
        dyn_backend.clone(),
        &ConfirmPolicy::RefuseNonInteractive,
        &mut out_no_y,
    )
    .await
    .expect_err("must refuse non-interactive cloud dehydrate without -y");
    assert!(err.to_string().contains("refusing non-interactive"));

    // Dry-run works without -y
    let cli_dry = Cli::try_parse_from(["broomie", "cloud", "dehydrate", "--dry-run", "--json"])
        .expect("parse");
    let mut out_dry = Vec::new();
    execute_cli_with_confirm(
        cli_dry,
        dyn_backend.clone(),
        &ConfirmPolicy::RefuseNonInteractive,
        &mut out_dry,
    )
    .await
    .expect("cloud dehydrate dry-run");
    let dry_val: serde_json::Value = serde_json::from_slice(&out_dry).expect("json");
    assert_eq!(dry_val["mode"], "DryRun");
    assert_eq!(dry_val["succeeded_count"], 1);

    // Live with -y dispatches CleanItems containing CloudDehydrate item
    let _ = cloud_backend.take_commands();
    let cli_live = Cli::try_parse_from(["broomie", "cloud", "dehydrate", "-y"]).expect("parse");
    let mut out_live = Vec::new();
    execute_cli(cli_live, dyn_backend, &mut out_live)
        .await
        .expect("cloud dehydrate live");
    let live_text = String::from_utf8(out_live).expect("utf8");
    assert!(live_text.contains("Clean Summary"));
    let cmds = cloud_backend.take_commands();
    assert!(cmds.iter().any(|c| matches!(
        c,
        CoreCommand::CleanItems { items, .. }
            if items.len() == 1
                && items[0].method == broomie_core::cleaners::CleanMethod::CloudDehydrate
    )));
}

#[tokio::test]
async fn v0_3_0_analyze_snapshots_and_ncdu_export() {
    let backend = mock_backend();

    // 1. Save snapshot with label (--json)
    let cli_save = Cli::try_parse_from([
        "broomie",
        "analyze",
        "/tmp/snap-root",
        "--save-snapshot",
        "pre-clean",
        "--json",
    ])
    .expect("parse");
    let mut out_save = Vec::new();
    execute_cli(cli_save, backend.clone(), &mut out_save)
        .await
        .expect("save snapshot");
    let save_val: serde_json::Value = serde_json::from_slice(&out_save).expect("json");
    let snap_id = save_val["id"].as_str().expect("id").to_string();
    assert_eq!(save_val["label"], "pre-clean");

    // 2. Save snapshot without label (human)
    let cli_save_nolabel =
        Cli::try_parse_from(["broomie", "analyze", "/tmp/snap-root", "--save-snapshot"])
            .expect("parse");
    let mut out_save_human = Vec::new();
    execute_cli(cli_save_nolabel, backend.clone(), &mut out_save_human)
        .await
        .expect("save snapshot human");
    let save_text = String::from_utf8(out_save_human).expect("utf8");
    assert!(save_text.contains("Saved Disk Snapshot:"));

    // 3. List snapshots (human + json)
    let cli_list =
        Cli::try_parse_from(["broomie", "analyze", "--list-snapshots", "--json"]).expect("parse");
    let mut out_list = Vec::new();
    execute_cli(cli_list, backend.clone(), &mut out_list)
        .await
        .expect("list snapshots");
    let list_val: serde_json::Value = serde_json::from_slice(&out_list).expect("json");
    assert!(list_val.as_array().map(Vec::len).unwrap_or(0) >= 2);

    // 4. Diff snapshot against live (human + json)
    let cli_diff =
        Cli::try_parse_from(["broomie", "analyze", "--diff", &snap_id, "--json"]).expect("parse");
    let mut out_diff = Vec::new();
    execute_cli(cli_diff, backend.clone(), &mut out_diff)
        .await
        .expect("diff json");
    let diff_val: serde_json::Value = serde_json::from_slice(&out_diff).expect("json");
    assert!(diff_val["net_delta_bytes"].as_i64().unwrap_or(0) > 0);

    let cli_diff_human =
        Cli::try_parse_from(["broomie", "analyze", "--diff", &snap_id]).expect("parse");
    let mut out_diff_human = Vec::new();
    execute_cli(cli_diff_human, backend.clone(), &mut out_diff_human)
        .await
        .expect("diff human");
    let diff_text = String::from_utf8(out_diff_human).expect("utf8");
    assert!(diff_text.contains("Disk Snapshot Diff"));

    // 5. Export ncdu resolves relative path against CWD
    let cli_export = Cli::try_parse_from([
        "broomie",
        "analyze",
        "/tmp/snap-root",
        "--export-ncdu",
        "./rel-out.ncdu.json",
        "--json",
    ])
    .expect("parse");
    let mut out_export = Vec::new();
    execute_cli(cli_export, backend.clone(), &mut out_export)
        .await
        .expect("export ncdu");
    let export_val: serde_json::Value = serde_json::from_slice(&out_export).expect("json");
    let expected_abs = std::env::current_dir()
        .expect("cwd")
        .join("rel-out.ncdu.json");
    assert_eq!(export_val["out_path"].as_str(), expected_abs.to_str());
    assert!(export_val["bytes_written"].as_u64().unwrap_or(0) > 0);

    // 6. Delete snapshot
    let cli_del = Cli::try_parse_from([
        "broomie",
        "analyze",
        "--delete-snapshot",
        &snap_id,
        "--json",
    ])
    .expect("parse");
    let mut out_del = Vec::new();
    execute_cli(cli_del, backend, &mut out_del)
        .await
        .expect("delete snapshot");
    let del_val: serde_json::Value = serde_json::from_slice(&out_del).expect("json");
    assert_eq!(del_val["deleted"], true);
}

#[tokio::test]
async fn v0_3_0_uninstall_reset_force_and_sentinel_clean() {
    let backend = mock_backend();

    // 1. uninstall <APP> --reset (--dry-run --json + confirmation refusal + human)
    let cli_reset_no_y =
        Cli::try_parse_from(["broomie", "uninstall", "Slack", "--reset"]).expect("parse");
    let mut out_refuse = Vec::new();
    let err = execute_cli_with_confirm(
        cli_reset_no_y,
        backend.clone(),
        &ConfirmPolicy::RefuseNonInteractive,
        &mut out_refuse,
    )
    .await
    .expect_err("must refuse non-interactive reset without -y");
    assert!(err.to_string().contains("refusing non-interactive"));

    let cli_reset_dry = Cli::try_parse_from([
        "broomie",
        "uninstall",
        "Slack",
        "--reset",
        "--dry-run",
        "--json",
    ])
    .expect("parse");
    let mut out_reset_dry = Vec::new();
    execute_cli(cli_reset_dry, backend.clone(), &mut out_reset_dry)
        .await
        .expect("reset dry-run");
    let reset_val: serde_json::Value = serde_json::from_slice(&out_reset_dry).expect("json");
    assert_eq!(reset_val["app"]["name"], "Slack");
    assert_eq!(reset_val["mode"], "DryRun");
    assert_eq!(reset_val["succeeded_count"], 2);

    // 2. uninstall --force <PATH> (-y human + dry-run json)
    let cli_force =
        Cli::try_parse_from(["broomie", "uninstall", "--force", "/tmp/WidgetApp", "-y"])
            .expect("parse");
    let mut out_force = Vec::new();
    execute_cli(cli_force, backend.clone(), &mut out_force)
        .await
        .expect("force uninstall human");
    let force_text = String::from_utf8(out_force).expect("utf8");
    assert!(force_text.contains("Forced Uninstall:"));
    assert!(force_text.contains("Clean Summary"));

    // 3. sentinel clean <EVENT_ID> (--dry-run --json, refusal without -y, and live -y human)
    let cli_sent_no_y = Cli::try_parse_from(["broomie", "sentinel", "clean", "1"]).expect("parse");
    let mut out_sent_refuse = Vec::new();
    let err_sent = execute_cli_with_confirm(
        cli_sent_no_y,
        backend.clone(),
        &ConfirmPolicy::RefuseNonInteractive,
        &mut out_sent_refuse,
    )
    .await
    .expect_err("must refuse non-interactive sentinel clean without -y");
    assert!(err_sent.to_string().contains("refusing non-interactive"));

    let cli_sent_dry =
        Cli::try_parse_from(["broomie", "sentinel", "clean", "1", "--dry-run", "--json"])
            .expect("parse");
    let mut out_sent_dry = Vec::new();
    execute_cli(cli_sent_dry, backend.clone(), &mut out_sent_dry)
        .await
        .expect("sentinel clean dry-run");
    let sent_val: serde_json::Value = serde_json::from_slice(&out_sent_dry).expect("json");
    assert_eq!(sent_val["event_id"], 1);
    assert_eq!(sent_val["item_count"], 2);
    assert_eq!(sent_val["mode"], "DryRun");

    let cli_sent_live =
        Cli::try_parse_from(["broomie", "sentinel", "clean", "1", "-y"]).expect("parse");
    let mut out_sent_live = Vec::new();
    execute_cli(cli_sent_live, backend, &mut out_sent_live)
        .await
        .expect("sentinel clean live human");
    let sent_text = String::from_utf8(out_sent_live).expect("utf8");
    assert!(sent_text.contains("Sentinel Leftover Clean (event #1)"));
    assert!(sent_text.contains("Trashed"));
}

#[tokio::test]
async fn v0_3_0_privacy_domains_and_extensions_list() {
    let backend = mock_backend();

    // 1. privacy domains (--json + human)
    let cli_dom_json =
        Cli::try_parse_from(["broomie", "privacy", "domains", "--json"]).expect("parse");
    let mut out_dom_json = Vec::new();
    execute_cli(cli_dom_json, backend.clone(), &mut out_dom_json)
        .await
        .expect("privacy domains json");
    let dom_val: serde_json::Value = serde_json::from_slice(&out_dom_json).expect("json");
    assert_eq!(dom_val.as_array().map(Vec::len), Some(2));
    assert_eq!(dom_val[0]["domain"], "github.com");
    assert_eq!(dom_val[0]["is_allowlisted"], true);
    assert_eq!(dom_val[0]["is_suggested_login"], true);

    let cli_dom_human = Cli::try_parse_from(["broomie", "privacy", "domains"]).expect("parse");
    let mut out_dom_human = Vec::new();
    execute_cli(cli_dom_human, backend.clone(), &mut out_dom_human)
        .await
        .expect("privacy domains human");
    let dom_text = String::from_utf8(out_dom_human).expect("utf8");
    assert!(dom_text.contains("Browser Domain Storage"));
    assert!(dom_text.contains("github.com"));
    assert!(dom_text.contains("tracker.example.com"));

    // 2. extensions list (--json + human)
    let cli_ext_json =
        Cli::try_parse_from(["broomie", "extensions", "list", "--json"]).expect("parse");
    let mut out_ext_json = Vec::new();
    execute_cli(cli_ext_json, backend.clone(), &mut out_ext_json)
        .await
        .expect("extensions list json");
    let ext_val: serde_json::Value = serde_json::from_slice(&out_ext_json).expect("json");
    assert_eq!(ext_val.as_array().map(Vec::len), Some(2));
    assert_eq!(ext_val[0]["name"], "uBlock Origin");

    let cli_ext_human = Cli::try_parse_from(["broomie", "extensions", "list"]).expect("parse");
    let mut out_ext_human = Vec::new();
    execute_cli(cli_ext_human, backend, &mut out_ext_human)
        .await
        .expect("extensions list human");
    let ext_text = String::from_utf8(out_ext_human).expect("utf8");
    assert!(ext_text.contains("Browser Extensions"));
    assert!(ext_text.contains("uBlock Origin"));
    assert!(ext_text.contains("<all_urls>"));
    assert!(ext_text.contains("Bitwarden Password Manager"));
}

struct V040ProbeBackend {
    inner: MockCoreBackend,
    commands: Mutex<Vec<CoreCommand>>,
    vt_enabled: bool,
    os_traces: Vec<broomie_core::cleaners::privacy::OsTraceEntry>,
}

impl V040ProbeBackend {
    fn new(
        vt_enabled: bool,
        os_traces: Vec<broomie_core::cleaners::privacy::OsTraceEntry>,
    ) -> Self {
        Self {
            inner: MockCoreBackend::new(),
            commands: Mutex::new(Vec::new()),
            vt_enabled,
            os_traces,
        }
    }

    fn take_commands(&self) -> Vec<CoreCommand> {
        std::mem::take(&mut self.commands.lock().expect("lock"))
    }
}

impl CoreBackend for V040ProbeBackend {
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
        Box::pin(async move {
            self.commands.lock().expect("lock").push(cmd.clone());
            match cmd {
                CoreCommand::LookupVirusTotalHash { sha256 } if self.vt_enabled => {
                    let verdict = broomie_core::VirusTotalHashVerdict {
                        sha256: sha256.clone(),
                        malicious: 2,
                        suspicious: 1,
                        harmless: 10,
                        undetected: 50,
                        permalink: format!("https://www.virustotal.com/gui/file/{sha256}"),
                        detail: "probe: malicious=2, suspicious=1".to_string(),
                    };
                    events
                        .send(CoreEvent::VirusTotalHashReady(verdict))
                        .await
                        .expect("send vt verdict");
                    Ok(())
                }
                CoreCommand::ScanOsTraces if !self.os_traces.is_empty() => {
                    events
                        .send(CoreEvent::OsTracesReady(self.os_traces.clone()))
                        .await
                        .expect("send os traces");
                    Ok(())
                }
                other => self.inner.execute(other, events, cancel).await,
            }
        })
    }

    fn profile(&self) -> PlatformProfile {
        self.inner.profile()
    }

    fn config(&self) -> BroomieConfig {
        self.inner.config()
    }

    fn paths(&self) -> StandardPaths {
        self.inner.paths()
    }

    fn has_passwordless_elevation(&self) -> bool {
        self.inner.has_passwordless_elevation()
    }
}

#[tokio::test]
async fn v0_4_0_dev_subcommands_models_agent_storage_git_infra() {
    let backend = mock_backend();

    // Backward-compatible legacy `broomie dev --sweep-days 7 --json` still works
    let cli_legacy =
        Cli::try_parse_from(["broomie", "dev", "--sweep-days", "7", "--json"]).expect("parse");
    let mut out_legacy = Vec::new();
    execute_cli(cli_legacy, backend.clone(), &mut out_legacy)
        .await
        .expect("legacy dev");
    let legacy_val: serde_json::Value = serde_json::from_slice(&out_legacy).expect("json");
    assert!(legacy_val["items"].is_array());

    // Conflicting parent flag + subcommand is rejected
    assert!(Cli::try_parse_from(["broomie", "dev", "--clean", "models"]).is_err());

    // 1. dev models (--json + human)
    let cli_models_json =
        Cli::try_parse_from(["broomie", "dev", "models", "--json"]).expect("parse");
    let mut out_models_json = Vec::new();
    execute_cli(cli_models_json, backend.clone(), &mut out_models_json)
        .await
        .expect("dev models json");
    let models_val: serde_json::Value = serde_json::from_slice(&out_models_json).expect("json");
    assert_eq!(models_val["models"].as_array().map(Vec::len), Some(3));
    assert_eq!(models_val["orphan_blobs"].as_array().map(Vec::len), Some(1));
    assert_eq!(
        models_val["duplicate_clusters"].as_array().map(Vec::len),
        Some(1)
    );

    let cli_models_human = Cli::try_parse_from(["broomie", "dev", "models"]).expect("parse");
    let mut out_models_human = Vec::new();
    execute_cli(cli_models_human, backend.clone(), &mut out_models_human)
        .await
        .expect("dev models human");
    let models_text = String::from_utf8(out_models_human).expect("utf8");
    assert!(models_text.contains("Local AI/LLM Models"));
    assert!(models_text.contains("llama3.2:3b"));
    assert!(models_text.contains("Orphaned Model Blobs"));
    assert!(models_text.contains("Cross-Runtime Duplicate Clusters"));

    // 2. dev agent-storage (scan, --clean --dry-run, refusal without -y, --clean -y)
    let cli_agent_json =
        Cli::try_parse_from(["broomie", "dev", "agent-storage", "--json"]).expect("parse");
    let mut out_agent_json = Vec::new();
    execute_cli(cli_agent_json, backend.clone(), &mut out_agent_json)
        .await
        .expect("dev agent-storage json");
    let agent_val: serde_json::Value = serde_json::from_slice(&out_agent_json).expect("json");
    assert_eq!(agent_val["entries"].as_array().map(Vec::len), Some(2));
    assert!(
        !agent_val["advisories"]
            .as_array()
            .expect("advisories")
            .is_empty()
    );

    let cli_agent_human = Cli::try_parse_from(["broomie", "dev", "agent-storage"]).expect("parse");
    let mut out_agent_human = Vec::new();
    execute_cli(cli_agent_human, backend.clone(), &mut out_agent_human)
        .await
        .expect("dev agent-storage human");
    let agent_text = String::from_utf8(out_agent_human).expect("utf8");
    assert!(agent_text.contains("AI Coding Agent Storage"));
    assert!(agent_text.contains("Cursor"));
    assert!(agent_text.contains("Claude Code"));

    let cli_agent_dry = Cli::try_parse_from([
        "broomie",
        "dev",
        "agent-storage",
        "--clean",
        "--dry-run",
        "--json",
    ])
    .expect("parse");
    let mut out_agent_dry = Vec::new();
    execute_cli_with_confirm(
        cli_agent_dry,
        backend.clone(),
        &ConfirmPolicy::RefuseNonInteractive,
        &mut out_agent_dry,
    )
    .await
    .expect("agent-storage dry-run");
    let agent_dry_val: serde_json::Value = serde_json::from_slice(&out_agent_dry).expect("json");
    assert_eq!(agent_dry_val["mode"], "DryRun");
    assert_eq!(agent_dry_val["succeeded_count"], 1);

    let cli_agent_no_y =
        Cli::try_parse_from(["broomie", "dev", "agent-storage", "--clean"]).expect("parse");
    let mut out_agent_refuse = Vec::new();
    let err_agent = execute_cli_with_confirm(
        cli_agent_no_y,
        backend.clone(),
        &ConfirmPolicy::RefuseNonInteractive,
        &mut out_agent_refuse,
    )
    .await
    .expect_err("must refuse non-interactive agent-storage clean without -y");
    assert!(err_agent.to_string().contains("refusing non-interactive"));

    let probe = Arc::new(V040ProbeBackend::new(false, Vec::new()));
    let probe_dyn: Arc<dyn CoreBackend> = probe.clone();
    let cli_agent_yes =
        Cli::try_parse_from(["broomie", "dev", "agent-storage", "--clean", "-y", "--json"])
            .expect("parse");
    let mut out_agent_yes = Vec::new();
    execute_cli_with_confirm(
        cli_agent_yes,
        probe_dyn,
        &ConfirmPolicy::RefuseNonInteractive,
        &mut out_agent_yes,
    )
    .await
    .expect("agent-storage clean -y");
    let agent_yes_val: serde_json::Value = serde_json::from_slice(&out_agent_yes).expect("json");
    assert_eq!(agent_yes_val["mode"], "Permanent");
    let cmds = probe.take_commands();
    assert!(
        cmds.iter()
            .any(|c| matches!(c, CoreCommand::CleanItems { items, .. } if items.len() == 1))
    );

    // 3. dev git (--root + --json + human)
    let cli_git_json =
        Cli::try_parse_from(["broomie", "dev", "git", "--root", ".", "--json"]).expect("parse");
    let mut out_git_json = Vec::new();
    execute_cli(cli_git_json, backend.clone(), &mut out_git_json)
        .await
        .expect("dev git json");
    let git_val: serde_json::Value = serde_json::from_slice(&out_git_json).expect("json");
    assert_eq!(git_val["repos"].as_array().map(Vec::len), Some(1));
    assert_eq!(git_val["worktrees"].as_array().map(Vec::len), Some(1));

    let cli_git_human = Cli::try_parse_from(["broomie", "dev", "git"]).expect("parse");
    let mut out_git_human = Vec::new();
    execute_cli(cli_git_human, backend.clone(), &mut out_git_human)
        .await
        .expect("dev git human");
    let git_text = String::from_utf8(out_git_human).expect("utf8");
    assert!(git_text.contains("Git Repository & Worktree Hygiene"));
    assert!(git_text.contains("ORPHANED"));
    assert!(git_text.contains("agent-wt-1"));

    // 4. dev infra (--json + human)
    let cli_infra_json = Cli::try_parse_from(["broomie", "dev", "infra", "--json"]).expect("parse");
    let mut out_infra_json = Vec::new();
    execute_cli(cli_infra_json, backend.clone(), &mut out_infra_json)
        .await
        .expect("dev infra json");
    let infra_val: serde_json::Value = serde_json::from_slice(&out_infra_json).expect("json");
    assert!(infra_val["xcode"]["entries"].is_array());
    assert!(infra_val["android_gradle"]["entries"].is_array());
    assert!(infra_val["toolchains"]["entries"].is_array());
    assert!(infra_val["containers"]["total_reclaimable_bytes"].is_u64());
    assert!(infra_val["vm_disks"]["disks"].is_array());

    let cli_infra_human = Cli::try_parse_from(["broomie", "dev", "infra"]).expect("parse");
    let mut out_infra_human = Vec::new();
    execute_cli(cli_infra_human, backend, &mut out_infra_human)
        .await
        .expect("dev infra human");
    let infra_text = String::from_utf8(out_infra_human).expect("utf8");
    assert!(infra_text.contains("Developer Infrastructure Inventory"));
    assert!(infra_text.contains("Xcode DerivedData"));
    assert!(infra_text.contains("pnpm Content-Addressable Store"));
    assert!(infra_text.contains("Docker Desktop VM Disk"));
    assert!(infra_text.contains("docker system df"));
}

#[tokio::test]
async fn v0_4_0_audit_persistence_secrets_permissions() {
    let backend = mock_backend();

    // 1. audit persistence (default hides VerifiedOs, --all shows all)
    let cli_pers =
        Cli::try_parse_from(["broomie", "audit", "persistence", "--json"]).expect("parse");
    let mut out_pers = Vec::new();
    execute_cli(cli_pers, backend.clone(), &mut out_pers)
        .await
        .expect("audit persistence");
    let pers_val: serde_json::Value = serde_json::from_slice(&out_pers).expect("json");
    assert_eq!(pers_val["total_count"], 2);
    assert_eq!(pers_val["entries"].as_array().map(Vec::len), Some(1));
    assert!(pers_val.get("virustotal").is_none());

    let cli_pers_all =
        Cli::try_parse_from(["broomie", "audit", "persistence", "--all", "--json"]).expect("parse");
    let mut out_pers_all = Vec::new();
    execute_cli(cli_pers_all, backend.clone(), &mut out_pers_all)
        .await
        .expect("audit persistence --all");
    let pers_all_val: serde_json::Value = serde_json::from_slice(&out_pers_all).expect("json");
    assert_eq!(pers_all_val["entries"].as_array().map(Vec::len), Some(2));

    // --vt-lookup fails closed when virustotal_api_key is unset
    let sha = "a".repeat(64);
    let cli_vt_fail = Cli::try_parse_from([
        "broomie",
        "audit",
        "persistence",
        "--vt-lookup",
        &sha,
        "--json",
    ])
    .expect("parse");
    let mut out_vt_fail = Vec::new();
    assert!(
        execute_cli(cli_vt_fail, backend.clone(), &mut out_vt_fail)
            .await
            .is_err()
    );

    // --vt-lookup succeeds when enabled on backend, emitting both persistence + virustotal
    let vt_probe: Arc<dyn CoreBackend> = Arc::new(V040ProbeBackend::new(true, Vec::new()));
    let cli_vt_ok = Cli::try_parse_from([
        "broomie",
        "audit",
        "persistence",
        "--vt-lookup",
        &sha,
        "--json",
    ])
    .expect("parse");
    let mut out_vt_ok = Vec::new();
    execute_cli(cli_vt_ok, vt_probe.clone(), &mut out_vt_ok)
        .await
        .expect("audit persistence vt ok");
    let vt_val: serde_json::Value = serde_json::from_slice(&out_vt_ok).expect("json");
    assert_eq!(vt_val["virustotal"]["malicious"], 2);
    assert_eq!(vt_val["virustotal"]["sha256"], sha);

    let cli_vt_human =
        Cli::try_parse_from(["broomie", "audit", "persistence", "--vt-lookup", &sha])
            .expect("parse");
    let mut out_vt_human = Vec::new();
    execute_cli(cli_vt_human, vt_probe, &mut out_vt_human)
        .await
        .expect("audit persistence vt human");
    let vt_text = String::from_utf8(out_vt_human).expect("utf8");
    assert!(vt_text.contains("Persistence & Signature Audit"));
    assert!(vt_text.contains("VirusTotal SHA-256 Lookup"));
    assert!(vt_text.contains("custom-helper"));

    // 2. audit secrets (read-only redacted audit + --fix-ssh confirm/dry-run/yes)
    let cli_sec_json = Cli::try_parse_from([
        "broomie",
        "audit",
        "secrets",
        "--max-files",
        "100",
        "--json",
    ])
    .expect("parse");
    let mut out_sec_json = Vec::new();
    execute_cli(cli_sec_json, backend.clone(), &mut out_sec_json)
        .await
        .expect("audit secrets json");
    let sec_val: serde_json::Value = serde_json::from_slice(&out_sec_json).expect("json");
    assert_eq!(sec_val["findings"].as_array().map(Vec::len), Some(2));
    assert_eq!(sec_val["findings"][0]["redacted_preview"], "ghp_****9z");

    let cli_sec_human = Cli::try_parse_from(["broomie", "audit", "secrets"]).expect("parse");
    let mut out_sec_human = Vec::new();
    execute_cli(cli_sec_human, backend.clone(), &mut out_sec_human)
        .await
        .expect("audit secrets human");
    let sec_text = String::from_utf8(out_sec_human).expect("utf8");
    assert!(sec_text.contains("Secret & Credential Hygiene Audit"));
    assert!(sec_text.contains("ghp_****9z"));

    let ssh_key = "/home/mock-user/.ssh/id_ed25519";
    let cli_ssh_no_y =
        Cli::try_parse_from(["broomie", "audit", "secrets", "--fix-ssh", ssh_key]).expect("parse");
    let mut out_ssh_refuse = Vec::new();
    let err_ssh = execute_cli_with_confirm(
        cli_ssh_no_y,
        backend.clone(),
        &ConfirmPolicy::RefuseNonInteractive,
        &mut out_ssh_refuse,
    )
    .await
    .expect_err("must refuse non-interactive --fix-ssh without -y");
    assert!(err_ssh.to_string().contains("refusing non-interactive"));

    let cli_ssh_dry = Cli::try_parse_from([
        "broomie",
        "audit",
        "secrets",
        "--fix-ssh",
        ssh_key,
        "--dry-run",
        "--json",
    ])
    .expect("parse");
    let mut out_ssh_dry = Vec::new();
    execute_cli_with_confirm(
        cli_ssh_dry,
        backend.clone(),
        &ConfirmPolicy::RefuseNonInteractive,
        &mut out_ssh_dry,
    )
    .await
    .expect("fix-ssh dry-run");
    let ssh_dry_val: serde_json::Value = serde_json::from_slice(&out_ssh_dry).expect("json");
    assert_eq!(ssh_dry_val["dry_run"], true);
    assert_eq!(ssh_dry_val["new_mode"], 0o600);

    let cli_ssh_yes = Cli::try_parse_from([
        "broomie",
        "audit",
        "secrets",
        "--fix-ssh",
        ssh_key,
        "-y",
        "--json",
    ])
    .expect("parse");
    let mut out_ssh_yes = Vec::new();
    execute_cli_with_confirm(
        cli_ssh_yes,
        backend.clone(),
        &ConfirmPolicy::RefuseNonInteractive,
        &mut out_ssh_yes,
    )
    .await
    .expect("fix-ssh -y");
    let ssh_yes_val: serde_json::Value = serde_json::from_slice(&out_ssh_yes).expect("json");
    assert_eq!(ssh_yes_val["dry_run"], false);
    assert_eq!(ssh_yes_val["new_mode"], 0o600);

    // 3. audit permissions (--json + human)
    let cli_perm_json =
        Cli::try_parse_from(["broomie", "audit", "permissions", "--json"]).expect("parse");
    let mut out_perm_json = Vec::new();
    execute_cli(cli_perm_json, backend.clone(), &mut out_perm_json)
        .await
        .expect("audit permissions json");
    let perm_val: serde_json::Value = serde_json::from_slice(&out_perm_json).expect("json");
    assert_eq!(perm_val["entries"].as_array().map(Vec::len), Some(1));
    assert_eq!(perm_val["entries"][0]["app_name"], "OBS Studio");

    let cli_perm_human = Cli::try_parse_from(["broomie", "audit", "permissions"]).expect("parse");
    let mut out_perm_human = Vec::new();
    execute_cli(cli_perm_human, backend, &mut out_perm_human)
        .await
        .expect("audit permissions human");
    let perm_text = String::from_utf8(out_perm_human).expect("utf8");
    assert!(perm_text.contains("Application Privacy Permissions"));
    assert!(perm_text.contains("OBS Studio"));
}

#[tokio::test]
async fn v0_4_0_scrub_privacy_traces_and_sanitize_probe() {
    let backend = mock_backend();

    // 1. scrub --inspect / --dry-run / refusal / -y
    let cli_inspect =
        Cli::try_parse_from(["broomie", "scrub", "./photo.jpg", "--inspect", "--json"])
            .expect("parse");
    let mut out_inspect = Vec::new();
    execute_cli(cli_inspect, backend.clone(), &mut out_inspect)
        .await
        .expect("scrub inspect");
    let inspect_val: serde_json::Value = serde_json::from_slice(&out_inspect).expect("json");
    assert_eq!(inspect_val.as_array().map(Vec::len), Some(1));
    assert_eq!(inspect_val[0]["has_gps"], true);
    assert!(
        std::path::Path::new(inspect_val[0]["path"].as_str().expect("path")).is_absolute(),
        "relative path must be resolved against CWD"
    );

    let cli_scrub_no_y = Cli::try_parse_from(["broomie", "scrub", "photo.jpg"]).expect("parse");
    let mut out_scrub_refuse = Vec::new();
    let err_scrub = execute_cli_with_confirm(
        cli_scrub_no_y,
        backend.clone(),
        &ConfirmPolicy::RefuseNonInteractive,
        &mut out_scrub_refuse,
    )
    .await
    .expect_err("must refuse non-interactive scrub without -y");
    assert!(err_scrub.to_string().contains("refusing non-interactive"));

    let cli_scrub_dry =
        Cli::try_parse_from(["broomie", "scrub", "photo.jpg", "--dry-run", "--json"])
            .expect("parse");
    let mut out_scrub_dry = Vec::new();
    execute_cli_with_confirm(
        cli_scrub_dry,
        backend.clone(),
        &ConfirmPolicy::RefuseNonInteractive,
        &mut out_scrub_dry,
    )
    .await
    .expect("scrub dry-run");
    let scrub_dry_val: serde_json::Value = serde_json::from_slice(&out_scrub_dry).expect("json");
    assert_eq!(scrub_dry_val[0]["dry_run"], true);
    assert_eq!(scrub_dry_val[0]["scrubbed"], false);

    let cli_scrub_yes =
        Cli::try_parse_from(["broomie", "scrub", "photo.jpg", "-y"]).expect("parse");
    let mut out_scrub_yes = Vec::new();
    execute_cli_with_confirm(
        cli_scrub_yes,
        backend.clone(),
        &ConfirmPolicy::RefuseNonInteractive,
        &mut out_scrub_yes,
    )
    .await
    .expect("scrub -y human");
    let scrub_text = String::from_utf8(out_scrub_yes).expect("utf8");
    assert!(scrub_text.contains("File Metadata Scrub"));
    assert!(scrub_text.contains("Scrubbed"));

    // 2. privacy traces (scan + --clean confirm/dry-run/symlink exclusion)
    let cli_traces =
        Cli::try_parse_from(["broomie", "privacy", "traces", "--json"]).expect("parse");
    let mut out_traces = Vec::new();
    execute_cli(cli_traces, backend.clone(), &mut out_traces)
        .await
        .expect("privacy traces");
    let traces_val: serde_json::Value = serde_json::from_slice(&out_traces).expect("json");
    assert_eq!(traces_val.as_array().map(Vec::len), Some(2));

    let tmp = tempfile::tempdir().expect("tempdir");
    let real_trace = tmp.path().join("recently-used.xbel");
    std::fs::write(&real_trace, b"<xbel/>").expect("write trace");
    let audit_note_file = tmp.path().join(".zsh_history");
    std::fs::write(&audit_note_file, b"echo hi\n").expect("write zsh_history");

    let custom_traces = vec![
        broomie_core::cleaners::privacy::OsTraceEntry {
            id: "os-trace:xbel".to_string(),
            kind: broomie_core::cleaners::privacy::OsTraceKind::RecentFilesXbel,
            name: "GTK Recently Used".to_string(),
            path: real_trace.clone(),
            size_bytes: 7,
            safe_to_clean: true,
            note: "safe".to_string(),
        },
        broomie_core::cleaners::privacy::OsTraceEntry {
            id: "os-trace:zsh".to_string(),
            kind: broomie_core::cleaners::privacy::OsTraceKind::ShellHistoryAuditNote,
            name: "Zsh History".to_string(),
            path: audit_note_file.clone(),
            size_bytes: 8,
            safe_to_clean: false,
            note: "never auto-deleted".to_string(),
        },
    ];
    let trace_probe = Arc::new(V040ProbeBackend::new(false, custom_traces));
    let trace_dyn: Arc<dyn CoreBackend> = trace_probe.clone();

    let cli_traces_no_y =
        Cli::try_parse_from(["broomie", "privacy", "traces", "--clean"]).expect("parse");
    let mut out_traces_refuse = Vec::new();
    let err_traces = execute_cli_with_confirm(
        cli_traces_no_y,
        trace_dyn.clone(),
        &ConfirmPolicy::RefuseNonInteractive,
        &mut out_traces_refuse,
    )
    .await
    .expect_err("must refuse non-interactive traces --clean without -y");
    assert!(err_traces.to_string().contains("refusing non-interactive"));

    let cli_traces_dry = Cli::try_parse_from([
        "broomie",
        "privacy",
        "traces",
        "--clean",
        "--dry-run",
        "--json",
    ])
    .expect("parse");
    let mut out_traces_dry = Vec::new();
    execute_cli_with_confirm(
        cli_traces_dry,
        trace_dyn.clone(),
        &ConfirmPolicy::RefuseNonInteractive,
        &mut out_traces_dry,
    )
    .await
    .expect("traces dry-run");
    let traces_dry_val: serde_json::Value = serde_json::from_slice(&out_traces_dry).expect("json");
    assert_eq!(traces_dry_val["mode"], "DryRun");
    assert_eq!(traces_dry_val["succeeded_count"], 1);

    let cli_traces_yes =
        Cli::try_parse_from(["broomie", "privacy", "traces", "--clean", "-y", "--json"])
            .expect("parse");
    let mut out_traces_yes = Vec::new();
    execute_cli_with_confirm(
        cli_traces_yes,
        trace_dyn,
        &ConfirmPolicy::RefuseNonInteractive,
        &mut out_traces_yes,
    )
    .await
    .expect("traces -y");
    let cmds = trace_probe.take_commands();
    assert!(cmds.iter().any(|c| matches!(
        c,
        CoreCommand::CleanItems { items, mode: broomie_core::DeletionMode::Trash, .. }
            if items.len() == 1 && items[0].path == real_trace
    )));

    // 3. sanitize probe (--json + human)
    let cli_san_json =
        Cli::try_parse_from(["broomie", "sanitize", "probe", ".", "--json"]).expect("parse");
    let mut out_san_json = Vec::new();
    execute_cli(cli_san_json, backend.clone(), &mut out_san_json)
        .await
        .expect("sanitize probe json");
    let san_val: serde_json::Value = serde_json::from_slice(&out_san_json).expect("json");
    assert_eq!(san_val["is_ssd"], true);
    assert_eq!(san_val["is_cow_fs"], true);
    assert!(
        san_val["nist_guidance"]
            .as_str()
            .expect("nist_guidance")
            .contains("NIST SP 800-88 Rev. 2")
    );

    let cli_san_human = Cli::try_parse_from(["broomie", "sanitize", "probe", "."]).expect("parse");
    let mut out_san_human = Vec::new();
    execute_cli(cli_san_human, backend, &mut out_san_human)
        .await
        .expect("sanitize probe human");
    let san_text = String::from_utf8(out_san_human).expect("utf8");
    assert!(san_text.contains("Volume Sanitization Probe"));
    assert!(san_text.contains("NIST SP 800-88 Rev. 2"));
}

#[tokio::test]
async fn v0_4_0_plan_and_clean_apply_plan_fail_closed() {
    let probe = Arc::new(V040ProbeBackend::new(false, Vec::new()));
    let backend: Arc<dyn CoreBackend> = probe.clone();
    let dir = tempfile::tempdir().expect("tempdir");
    let plan_path = dir.path().join("verified-plan.json");

    // 1. broomie plan --out <FILE> writes verified plan + prints sha256 & apply command
    let cli_plan_human = Cli::try_parse_from([
        "broomie",
        "plan",
        "--profile",
        "quick",
        "--mode",
        "trash",
        "--out",
        &plan_path.to_string_lossy(),
    ])
    .expect("parse plan");
    let mut out_plan_human = Vec::new();
    execute_cli(cli_plan_human, backend.clone(), &mut out_plan_human)
        .await
        .expect("plan human");
    let plan_text = String::from_utf8(out_plan_human).expect("utf8");
    assert!(plan_text.contains("Verified Cleanup Plan"));
    assert!(plan_text.contains("plan_sha256:"));
    assert!(plan_text.contains("broomie clean --apply-plan"));
    assert!(plan_text.contains("--verify-sha256"));
    assert!(plan_path.exists());

    let raw_plan = std::fs::read(&plan_path).expect("read plan");
    let plan: broomie_core::CleanupPlan =
        serde_json::from_slice(&raw_plan).expect("deserialize plan");
    let expected_sha = plan.plan_sha256.clone();
    assert_eq!(expected_sha.len(), 64);

    // 2. broomie clean --apply-plan --verify-sha256 --dry-run works without -y
    let cli_apply_dry = Cli::try_parse_from([
        "broomie",
        "clean",
        "--apply-plan",
        &plan_path.to_string_lossy(),
        "--verify-sha256",
        &expected_sha,
        "--dry-run",
        "--json",
    ])
    .expect("parse apply dry");
    let mut out_apply_dry = Vec::new();
    execute_cli_with_confirm(
        cli_apply_dry,
        backend.clone(),
        &ConfirmPolicy::RefuseNonInteractive,
        &mut out_apply_dry,
    )
    .await
    .expect("apply plan dry-run");
    let dry_val: serde_json::Value = serde_json::from_slice(&out_apply_dry).expect("json");
    assert_eq!(dry_val["mode"], "DryRun");

    // 3. broomie clean --apply-plan without -y refuses non-interactive
    let cli_apply_no_y = Cli::try_parse_from([
        "broomie",
        "clean",
        "--apply-plan",
        &plan_path.to_string_lossy(),
        "--verify-sha256",
        &expected_sha,
    ])
    .expect("parse apply no-y");
    let mut out_apply_refuse = Vec::new();
    let err_refuse = execute_cli_with_confirm(
        cli_apply_no_y,
        backend.clone(),
        &ConfirmPolicy::RefuseNonInteractive,
        &mut out_apply_refuse,
    )
    .await
    .expect_err("must refuse non-interactive apply-plan without -y");
    assert!(err_refuse.to_string().contains("refusing non-interactive"));

    // 4. broomie clean --apply-plan --verify-sha256 -y executes CleanItems
    let _ = probe.take_commands();
    let cli_apply_yes = Cli::try_parse_from([
        "broomie",
        "clean",
        "--apply-plan",
        &plan_path.to_string_lossy(),
        "--verify-sha256",
        &expected_sha,
        "-y",
        "--json",
    ])
    .expect("parse apply yes");
    let mut out_apply_yes = Vec::new();
    execute_cli_with_confirm(
        cli_apply_yes,
        backend.clone(),
        &ConfirmPolicy::RefuseNonInteractive,
        &mut out_apply_yes,
    )
    .await
    .expect("apply plan -y");
    let yes_val: serde_json::Value = serde_json::from_slice(&out_apply_yes).expect("json");
    assert_eq!(yes_val["mode"], "Trash");
    assert!(
        probe
            .take_commands()
            .iter()
            .any(|c| matches!(c, CoreCommand::CleanItems { .. }))
    );

    // 5. Fail-closed on mismatched --verify-sha256
    let wrong_sha = "f".repeat(64);
    let cli_wrong_sha = Cli::try_parse_from([
        "broomie",
        "clean",
        "--apply-plan",
        &plan_path.to_string_lossy(),
        "--verify-sha256",
        &wrong_sha,
        "-y",
    ])
    .expect("parse wrong sha");
    let mut out_wrong = Vec::new();
    let err_wrong = execute_cli_with_confirm(
        cli_wrong_sha,
        backend.clone(),
        &ConfirmPolicy::AlwaysYes,
        &mut out_wrong,
    )
    .await
    .expect_err("wrong sha must fail closed");
    assert!(err_wrong.to_string().contains("SHA-256 mismatch"));
    assert!(
        probe.take_commands().is_empty(),
        "must not dispatch CleanItems on SHA-256 mismatch"
    );

    // 6. Fail-closed on tampered CleanupPlan JSON (even without --verify-sha256)
    let mut tampered = plan.clone();
    if let Some(first) = tampered.items.first_mut() {
        first.size_bytes = first.size_bytes.saturating_add(1234);
    }
    let tampered_path = dir.path().join("tampered-plan.json");
    std::fs::write(
        &tampered_path,
        serde_json::to_vec_pretty(&tampered).expect("serialize tampered"),
    )
    .expect("write tampered");

    let cli_tampered = Cli::try_parse_from([
        "broomie",
        "clean",
        "--apply-plan",
        &tampered_path.to_string_lossy(),
        "-y",
    ])
    .expect("parse tampered");
    let mut out_tampered = Vec::new();
    let err_tampered = execute_cli_with_confirm(
        cli_tampered,
        backend,
        &ConfirmPolicy::AlwaysYes,
        &mut out_tampered,
    )
    .await
    .expect_err("tampered plan must fail closed");
    assert!(err_tampered.to_string().contains("integrity check failed"));
    assert!(
        probe.take_commands().is_empty(),
        "must not dispatch CleanItems on tampered plan"
    );
}

#[test]
fn command_supports_update_notice_handles_v0_4_0_json_flags() {
    for args in [
        vec!["broomie", "dev", "models", "--json"],
        vec!["broomie", "dev", "agent-storage", "--json"],
        vec!["broomie", "dev", "git", "--json"],
        vec!["broomie", "dev", "infra", "--json"],
        vec!["broomie", "audit", "persistence", "--json"],
        vec!["broomie", "audit", "secrets", "--json"],
        vec!["broomie", "audit", "permissions", "--json"],
        vec!["broomie", "scrub", "photo.jpg", "--json"],
        vec!["broomie", "privacy", "traces", "--json"],
        vec!["broomie", "sanitize", "probe", ".", "--json"],
        vec!["broomie", "plan", "--json"],
    ] {
        let cli = Cli::try_parse_from(&args).expect("parse");
        assert!(
            !crate::commands::command_supports_update_notice(&cli),
            "expected update notice disabled for {args:?}"
        );
    }

    for args in [
        vec!["broomie", "dev", "models"],
        vec!["broomie", "dev", "agent-storage"],
        vec!["broomie", "dev", "git"],
        vec!["broomie", "dev", "infra"],
        vec!["broomie", "audit", "persistence"],
        vec!["broomie", "audit", "secrets"],
        vec!["broomie", "audit", "permissions"],
        vec!["broomie", "scrub", "photo.jpg"],
        vec!["broomie", "privacy", "traces"],
        vec!["broomie", "sanitize", "probe", "."],
        vec!["broomie", "plan"],
    ] {
        let cli = Cli::try_parse_from(&args).expect("parse");
        assert!(
            crate::commands::command_supports_update_notice(&cli),
            "expected update notice enabled for {args:?}"
        );
    }
}

struct V050ProbeBackend {
    inner: MockCoreBackend,
    commands: Mutex<Vec<CoreCommand>>,
}

impl V050ProbeBackend {
    fn new() -> Self {
        Self {
            inner: MockCoreBackend::new(),
            commands: Mutex::new(Vec::new()),
        }
    }

    fn take_commands(&self) -> Vec<CoreCommand> {
        std::mem::take(&mut self.commands.lock().expect("lock"))
    }
}

impl CoreBackend for V050ProbeBackend {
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
        Box::pin(async move {
            self.commands.lock().expect("lock").push(cmd.clone());
            self.inner.execute(cmd, events, cancel).await
        })
    }

    fn profile(&self) -> PlatformProfile {
        self.inner.profile()
    }

    fn config(&self) -> BroomieConfig {
        self.inner.config()
    }

    fn paths(&self) -> StandardPaths {
        self.inner.paths()
    }
}

#[tokio::test]
async fn v050_analyze_breakdown_and_color_by_human_and_json() {
    let probe = Arc::new(V050ProbeBackend::new());
    let backend: Arc<dyn CoreBackend> = probe.clone();
    let dir = tempfile::tempdir().expect("tempdir");

    // 1. Human output with --breakdown and --color-by type
    let cli = Cli::try_parse_from([
        "broomie",
        "analyze",
        &dir.path().to_string_lossy(),
        "--breakdown",
        "--color-by",
        "type",
    ])
    .expect("parse analyze --breakdown --color-by type");
    let mut out = Vec::new();
    execute_cli(cli, backend.clone(), &mut out)
        .await
        .expect("analyze human");
    let text = String::from_utf8(out).expect("utf8");
    assert!(
        text.contains("== Volume Space Breakdown =="),
        "text: {text}"
    );
    assert!(text.contains("apfs-local-snapshots="));
    assert!(text.contains("unreadable-or-hidden="));
    assert!(text.contains("color-by: type"));
    assert!(text.contains("TAG"));

    let cmds = probe.take_commands();
    assert!(
        cmds.iter()
            .any(|c| matches!(c, CoreCommand::InspectVolumeSpaceBreakdown { .. }))
    );

    // 2. JSON output with --breakdown and --color-by age
    let cli_json = Cli::try_parse_from([
        "broomie",
        "analyze",
        &dir.path().to_string_lossy(),
        "--breakdown",
        "--color-by",
        "age",
        "--json",
    ])
    .expect("parse analyze json");
    let mut json_out = Vec::new();
    execute_cli(cli_json, backend.clone(), &mut json_out)
        .await
        .expect("analyze json");
    let val: serde_json::Value = serde_json::from_slice(&json_out).expect("valid json");
    assert!(val["volume_breakdown"].is_object());
    assert_eq!(val["volume_breakdown"]["filesystem"], "/dev/nvme0n1p2");
    assert_eq!(val["color_by"], "ByAge");
    assert!(val["colored_entries"].is_array());

    // 3. --color-by size JSON
    let cli_size = Cli::try_parse_from([
        "broomie",
        "analyze",
        &dir.path().to_string_lossy(),
        "--color-by",
        "size",
        "--json",
    ])
    .expect("parse analyze size");
    let mut size_out = Vec::new();
    execute_cli(cli_size, backend, &mut size_out)
        .await
        .expect("analyze size");
    let size_val: serde_json::Value = serde_json::from_slice(&size_out).expect("valid json");
    assert!(size_val.get("volume_breakdown").is_none());
    assert_eq!(size_val["color_by"], "BySize");
}

#[tokio::test]
async fn v050_upgrade_preview_confirmation_refusal_and_apply_dry_run() {
    let probe = Arc::new(V050ProbeBackend::new());
    let backend: Arc<dyn CoreBackend> = probe.clone();

    // 1. Default preview-only (human + policy flags) never dispatches ApplyUniversalUpgrade
    let cli_preview = Cli::try_parse_from([
        "broomie",
        "upgrade",
        "--manager",
        "brew",
        "--manager",
        "cargo",
        "--pin",
        "bat",
        "--min-age-days",
        "3",
        "--snapshot",
    ])
    .expect("parse upgrade preview");
    let mut preview_out = Vec::new();
    execute_cli_with_confirm(
        cli_preview,
        backend.clone(),
        &ConfirmPolicy::RefuseNonInteractive,
        &mut preview_out,
    )
    .await
    .expect("preview upgrade");
    let preview_text = String::from_utf8(preview_out).expect("utf8");
    assert!(preview_text.contains("Universal Upgrade Preview (read-only)"));
    assert!(preview_text.contains("ripgrep"));

    let cmds = probe.take_commands();
    assert_eq!(cmds.len(), 1);
    match &cmds[0] {
        CoreCommand::PlanUniversalUpgrade {
            policy_override: Some(pol),
        } => {
            assert_eq!(pol.included_managers, vec!["brew", "cargo"]);
            assert_eq!(pol.pinned_packages, vec!["bat"]);
            assert_eq!(pol.min_release_age_days, 3);
            assert!(pol.pre_upgrade_snapshot);
        }
        other => panic!("unexpected command: {other:?}"),
    }

    // 2. Preview JSON
    let cli_preview_json =
        Cli::try_parse_from(["broomie", "upgrade", "--json"]).expect("parse upgrade json");
    let mut preview_json_out = Vec::new();
    execute_cli_with_confirm(
        cli_preview_json,
        backend.clone(),
        &ConfirmPolicy::RefuseNonInteractive,
        &mut preview_json_out,
    )
    .await
    .expect("preview json");
    let preview_val: serde_json::Value =
        serde_json::from_slice(&preview_json_out).expect("valid json");
    assert!(preview_val["plan"]["items"].is_array());
    assert!(preview_val.get("apply_result").is_none());
    let _ = probe.take_commands();

    // 3. --apply without -y or --dry-run refuses non-interactive and does NOT dispatch ApplyUniversalUpgrade
    let cli_refuse = Cli::try_parse_from(["broomie", "upgrade", "--apply"]).expect("parse apply");
    let mut refuse_out = Vec::new();
    let err = execute_cli_with_confirm(
        cli_refuse,
        backend.clone(),
        &ConfirmPolicy::RefuseNonInteractive,
        &mut refuse_out,
    )
    .await
    .expect_err("non-interactive --apply without -y must refuse");
    assert!(err.to_string().contains("refusing non-interactive"));
    assert!(
        !probe
            .take_commands()
            .iter()
            .any(|c| matches!(c, CoreCommand::ApplyUniversalUpgrade { .. }))
    );

    // 4. --apply --dry-run succeeds without -y
    let cli_dry = Cli::try_parse_from([
        "broomie",
        "upgrade",
        "--apply",
        "--dry-run",
        "--snapshot",
        "--json",
    ])
    .expect("parse apply dry-run");
    let mut dry_out = Vec::new();
    execute_cli_with_confirm(
        cli_dry,
        backend.clone(),
        &ConfirmPolicy::RefuseNonInteractive,
        &mut dry_out,
    )
    .await
    .expect("apply dry-run");
    let dry_val: serde_json::Value = serde_json::from_slice(&dry_out).expect("valid json");
    assert_eq!(dry_val["apply_result"]["dry_run"], true);
    assert_eq!(dry_val["apply_result"]["snapshot"]["provider"], "mock");
    assert!(
        probe
            .take_commands()
            .iter()
            .any(|c| matches!(c, CoreCommand::ApplyUniversalUpgrade { dry_run: true, .. }))
    );

    // 5. --apply -y human output
    let cli_yes = Cli::try_parse_from([
        "broomie",
        "upgrade",
        "--apply",
        "-y",
        "--exclude-manager",
        "cargo",
    ])
    .expect("parse apply -y");
    let mut yes_out = Vec::new();
    execute_cli_with_confirm(
        cli_yes,
        backend,
        &ConfirmPolicy::RefuseNonInteractive,
        &mut yes_out,
    )
    .await
    .expect("apply -y");
    let yes_text = String::from_utf8(yes_out).expect("utf8");
    assert!(yes_text.contains("Upgrade Execution:"));
    assert!(yes_text.contains("[brew:ripgrep]"));
    assert!(
        probe
            .take_commands()
            .iter()
            .any(|c| matches!(c, CoreCommand::ApplyUniversalUpgrade { dry_run: false, .. }))
    );
}

#[tokio::test]
async fn v050_bundle_export_and_diff_human_and_json() {
    let probe = Arc::new(V050ProbeBackend::new());
    let backend: Arc<dyn CoreBackend> = probe.clone();

    // 1. Export with relative --out path (human)
    let cli_export_human =
        Cli::try_parse_from(["broomie", "bundle", "export", "--out", "./my-bundle.json"])
            .expect("parse bundle export");
    let mut export_human_out = Vec::new();
    execute_cli(cli_export_human, backend.clone(), &mut export_human_out)
        .await
        .expect("bundle export human");
    let export_text = String::from_utf8(export_human_out).expect("utf8");
    assert!(export_text.contains("Machine Bundle (schema v1"));
    assert!(export_text.contains("ripgrep"));
    let cmds = probe.take_commands();
    match &cmds[0] {
        CoreCommand::ExportMachineBundle {
            out_path: Some(path),
        } => {
            assert!(path.is_absolute(), "expected CWD-resolved path: {path:?}");
            assert!(path.ends_with("my-bundle.json"));
        }
        other => panic!("unexpected command: {other:?}"),
    }

    // 2. Export JSON without --out
    let cli_export_json =
        Cli::try_parse_from(["broomie", "bundle", "export", "--json"]).expect("parse export json");
    let mut export_json_out = Vec::new();
    execute_cli(cli_export_json, backend.clone(), &mut export_json_out)
        .await
        .expect("bundle export json");
    let export_val: serde_json::Value =
        serde_json::from_slice(&export_json_out).expect("valid json");
    assert_eq!(export_val["schema_version"], 1);
    assert!(export_val["packages"].is_array());
    let _ = probe.take_commands();

    // 3. Diff human & JSON with relative baseline path
    let cli_diff_human = Cli::try_parse_from(["broomie", "bundle", "diff", "./baseline.json"])
        .expect("parse bundle diff");
    let mut diff_human_out = Vec::new();
    execute_cli(cli_diff_human, backend.clone(), &mut diff_human_out)
        .await
        .expect("bundle diff human");
    let diff_text = String::from_utf8(diff_human_out).expect("utf8");
    assert!(diff_text.contains("Machine Bundle Diff:"));
    assert!(diff_text.contains("== Added (1) =="));
    assert!(diff_text.contains("fd-find"));
    assert!(diff_text.contains("== Removed (1) =="));
    assert!(diff_text.contains("old-cli"));
    assert!(diff_text.contains("== Version Changed (1) =="));
    assert!(diff_text.contains("14.1.0-1 -> 14.1.1-1"));
    match &probe.take_commands()[0] {
        CoreCommand::DiffMachineBundles { baseline_path } => {
            assert!(baseline_path.is_absolute());
            assert!(baseline_path.ends_with("baseline.json"));
        }
        other => panic!("unexpected command: {other:?}"),
    }

    let cli_diff_json =
        Cli::try_parse_from(["broomie", "bundle", "diff", "./baseline.json", "--json"])
            .expect("parse bundle diff json");
    let mut diff_json_out = Vec::new();
    execute_cli(cli_diff_json, backend, &mut diff_json_out)
        .await
        .expect("bundle diff json");
    let diff_val: serde_json::Value = serde_json::from_slice(&diff_json_out).expect("valid json");
    assert_eq!(diff_val["unchanged_count"], 42);
    assert_eq!(diff_val["added"].as_array().map(Vec::len), Some(1));
}

#[tokio::test]
async fn v050_recover_ddrescue_and_partitions_human_and_json() {
    let probe = Arc::new(V050ProbeBackend::new());
    let backend: Arc<dyn CoreBackend> = probe.clone();
    let dir = tempfile::tempdir().expect("tempdir");
    let src_img = dir.path().join("src.img");
    let out_img = dir.path().join("rescued.img");
    std::fs::write(&src_img, vec![0u8; 4096]).expect("write src");

    // 1. --ddrescue --dry-run defaults to .mapfile
    let cli_dry = Cli::try_parse_from([
        "broomie",
        "recover",
        "image",
        &src_img.to_string_lossy(),
        "--out",
        &out_img.to_string_lossy(),
        "--ddrescue",
        "--retries",
        "3",
        "--skip-size",
        "4096",
        "--block-size",
        "8K",
        "--dry-run",
        "--json",
    ])
    .expect("parse ddrescue dry-run");
    let mut dry_out = Vec::new();
    execute_cli_with_confirm(
        cli_dry,
        backend.clone(),
        &ConfirmPolicy::RefuseNonInteractive,
        &mut dry_out,
    )
    .await
    .expect("ddrescue dry-run");
    let dry_val: serde_json::Value = serde_json::from_slice(&dry_out).expect("valid json");
    assert_eq!(dry_val["ddrescue"], true);
    assert_eq!(dry_val["options"]["max_retries"], 3);
    assert_eq!(dry_val["options"]["skip_size"], 4096);
    assert_eq!(dry_val["options"]["block_size"], 8192);
    assert!(
        dry_val["map_path"]
            .as_str()
            .expect("map_path")
            .ends_with("rescued.img.mapfile")
    );
    assert!(probe.take_commands().is_empty());

    // 2. --ddrescue -y human output (4-phase progress + .mapfile + rescued vs bad + heatmap)
    let cli_dd = Cli::try_parse_from([
        "broomie",
        "recover",
        "image",
        &src_img.to_string_lossy(),
        "--out",
        &out_img.to_string_lossy(),
        "--ddrescue",
        "-y",
    ])
    .expect("parse ddrescue human");
    let mut dd_out = Vec::new();
    execute_cli_with_confirm(
        cli_dd,
        backend.clone(),
        &ConfirmPolicy::RefuseNonInteractive,
        &mut dd_out,
    )
    .await
    .expect("ddrescue human");
    let dd_text = String::from_utf8(dd_out).expect("utf8");
    assert!(dd_text.contains("Copy -> "));
    assert!(dd_text.contains("Trim -> "));
    assert!(dd_text.contains("Scrape -> "));
    assert!(dd_text.contains("Retry"));
    assert!(dd_text.contains("Mapfile (GNU):"));
    assert!(dd_text.contains("rescued.img.mapfile"));
    assert!(dd_text.contains("Rescued:"));
    assert!(dd_text.contains("Bad:"));
    assert!(dd_text.contains("Bad-Sector Heatmap"));
    assert!(dd_text.contains("[+"));
    assert!(
        probe
            .take_commands()
            .iter()
            .any(|c| matches!(c, CoreCommand::CreateDdrescueImage { .. }))
    );

    // 3. --ddrescue --json
    let cli_dd_json = Cli::try_parse_from([
        "broomie",
        "recover",
        "image",
        &src_img.to_string_lossy(),
        "--out",
        &out_img.to_string_lossy(),
        "--ddrescue",
        "-y",
        "--json",
    ])
    .expect("parse ddrescue json");
    let mut dd_json_out = Vec::new();
    execute_cli_with_confirm(
        cli_dd_json,
        backend.clone(),
        &ConfirmPolicy::RefuseNonInteractive,
        &mut dd_json_out,
    )
    .await
    .expect("ddrescue json");
    let dd_val: serde_json::Value = serde_json::from_slice(&dd_json_out).expect("valid json");
    assert!(dd_val["heatmap"]["bins"].is_array());
    assert_eq!(dd_val["completed"], true);
    let _ = probe.take_commands();

    // 4. recover partitions (read-only table)
    let cli_parts = Cli::try_parse_from([
        "broomie",
        "recover",
        "partitions",
        &src_img.to_string_lossy(),
    ])
    .expect("parse recover partitions");
    let mut parts_out = Vec::new();
    execute_cli(cli_parts, backend.clone(), &mut parts_out)
        .await
        .expect("recover partitions");
    let parts_text = String::from_utf8(parts_out).expect("utf8");
    assert!(parts_text.contains("[READ-ONLY]"));
    assert!(parts_text.contains("PrimaryData"));
    assert!(parts_text.contains("LOST_USB"));
    assert!(parts_text.contains("DeletedOrLost"));
    assert!(
        probe
            .take_commands()
            .iter()
            .any(|c| matches!(c, CoreCommand::SearchLostPartitions { .. }))
    );

    // 5. recover partitions --scan-partition 2 --mode full --json
    let cli_part_scan = Cli::try_parse_from([
        "broomie",
        "recover",
        "partitions",
        &src_img.to_string_lossy(),
        "--scan-partition",
        "2",
        "--mode",
        "full",
        "--json",
    ])
    .expect("parse recover partitions --scan-partition");
    let mut part_scan_out = Vec::new();
    execute_cli(cli_part_scan, backend.clone(), &mut part_scan_out)
        .await
        .expect("recover partitions scan");
    let ps_val: serde_json::Value = serde_json::from_slice(&part_scan_out).expect("valid json");
    assert_eq!(ps_val["scanned_partition_index"], 2);
    assert!(ps_val["scan_result"]["summary"]["candidates"].is_array());
    let cmds = probe.take_commands();
    assert!(
        cmds.iter()
            .any(|c| matches!(c, CoreCommand::SearchLostPartitions { .. }))
    );
    assert!(
        cmds.iter()
            .any(|c| matches!(c, CoreCommand::ScanLostPartition { .. }))
    );

    // 6. Invalid --scan-partition index errors clearly
    let cli_bad_idx = Cli::try_parse_from([
        "broomie",
        "recover",
        "partitions",
        &src_img.to_string_lossy(),
        "--scan-partition",
        "99",
    ])
    .expect("parse bad index");
    let mut bad_out = Vec::new();
    let err = execute_cli(cli_bad_idx, backend, &mut bad_out)
        .await
        .expect_err("invalid partition index must fail");
    assert!(err.to_string().contains("partition index 99 not found"));
}

#[tokio::test]
async fn v050_telemetry_and_status_extensions_human_and_json() {
    let probe = Arc::new(V050ProbeBackend::new());
    let backend: Arc<dyn CoreBackend> = probe.clone();

    // 1. telemetry bandwidth [--packet-probe] human & json
    let cli_bw = Cli::try_parse_from(["broomie", "telemetry", "bandwidth", "--packet-probe"])
        .expect("parse telemetry bandwidth");
    let mut bw_out = Vec::new();
    execute_cli(cli_bw, backend.clone(), &mut bw_out)
        .await
        .expect("telemetry bandwidth");
    let bw_text = String::from_utf8(bw_out).expect("utf8");
    assert!(bw_text.contains("Live Process Bandwidth"));
    assert!(bw_text.contains("firefox"));
    assert!(bw_text.contains("151.101.1.69"));
    assert!(matches!(
        &probe.take_commands()[0],
        CoreCommand::SampleProcessBandwidth {
            enable_packet_probe: Some(true)
        }
    ));

    let cli_bw_json = Cli::try_parse_from(["broomie", "telemetry", "bandwidth", "--json"])
        .expect("parse telemetry bandwidth json");
    let mut bw_json = Vec::new();
    execute_cli(cli_bw_json, backend.clone(), &mut bw_json)
        .await
        .expect("telemetry bandwidth json");
    let bw_val: serde_json::Value = serde_json::from_slice(&bw_json).expect("valid json");
    assert_eq!(bw_val["capture_mode"], "KernelZeroDriver");
    assert_eq!(bw_val["total_rx_bytes_per_sec"], 128_000);
    let _ = probe.take_commands();

    // 2. telemetry sensors human & json
    let cli_sensors =
        Cli::try_parse_from(["broomie", "telemetry", "sensors"]).expect("parse telemetry sensors");
    let mut sensors_out = Vec::new();
    execute_cli(cli_sensors, backend.clone(), &mut sensors_out)
        .await
        .expect("telemetry sensors");
    let sensors_text = String::from_utf8(sensors_out).expect("utf8");
    assert!(sensors_text.contains("Deep Platform Sensors"));
    assert!(sensors_text.contains("Linux PSI"));
    assert!(sensors_text.contains("AMD"));

    let cli_sensors_json = Cli::try_parse_from(["broomie", "telemetry", "sensors", "--json"])
        .expect("parse telemetry sensors json");
    let mut sensors_json = Vec::new();
    execute_cli(cli_sensors_json, backend.clone(), &mut sensors_json)
        .await
        .expect("telemetry sensors json");
    let sensors_val: serde_json::Value = serde_json::from_slice(&sensors_json).expect("valid json");
    assert!(sensors_val["gpus"].is_array());

    // 3. telemetry boot human & json
    let cli_boot =
        Cli::try_parse_from(["broomie", "telemetry", "boot"]).expect("parse telemetry boot");
    let mut boot_out = Vec::new();
    execute_cli(cli_boot, backend.clone(), &mut boot_out)
        .await
        .expect("telemetry boot");
    let boot_text = String::from_utf8(boot_out).expect("utf8");
    assert!(boot_text.contains("Boot-Time Gantt Profiler"));
    assert!(boot_text.contains("Boot Phases Gantt"));
    assert!(boot_text.contains("NetworkManager-wait-online.service"));

    let cli_boot_json = Cli::try_parse_from(["broomie", "telemetry", "boot", "--json"])
        .expect("parse telemetry boot json");
    let mut boot_json = Vec::new();
    execute_cli(cli_boot_json, backend.clone(), &mut boot_json)
        .await
        .expect("telemetry boot json");
    let boot_val: serde_json::Value = serde_json::from_slice(&boot_json).expect("valid json");
    assert_eq!(boot_val["total_boot_ms"], 8_420);
    let _ = probe.take_commands();

    // 4. status --bandwidth --sensors --boot human & json
    let cli_status_ext =
        Cli::try_parse_from(["broomie", "status", "--bandwidth", "--sensors", "--boot"])
            .expect("parse status extended");
    let mut status_ext_out = Vec::new();
    execute_cli(cli_status_ext, backend.clone(), &mut status_ext_out)
        .await
        .expect("status extended");
    let status_text = String::from_utf8(status_ext_out).expect("utf8");
    assert!(status_text.contains("Health Score:"));
    assert!(status_text.contains("Live Process Bandwidth"));
    assert!(status_text.contains("Deep Platform Sensors"));
    assert!(status_text.contains("Boot-Time Gantt Profiler"));
    let _ = probe.take_commands();

    let cli_status_ext_json = Cli::try_parse_from([
        "broomie",
        "status",
        "--bandwidth",
        "--packet-probe",
        "--sensors",
        "--boot",
        "--json",
    ])
    .expect("parse status extended json");
    let mut status_ext_json = Vec::new();
    execute_cli(cli_status_ext_json, backend.clone(), &mut status_ext_json)
        .await
        .expect("status extended json");
    let status_val: serde_json::Value =
        serde_json::from_slice(&status_ext_json).expect("valid json");
    assert!(status_val["bandwidth"].is_object());
    assert!(status_val["deep_sensors"].is_object());
    assert!(status_val["boot_profile"].is_object());

    // 5. Plain `status --json` omits v0.5.0 optional probe fields for backward compatibility
    let cli_status_plain =
        Cli::try_parse_from(["broomie", "status", "--json"]).expect("parse plain status");
    let mut plain_out = Vec::new();
    execute_cli(cli_status_plain, backend, &mut plain_out)
        .await
        .expect("plain status");
    let plain_val: serde_json::Value = serde_json::from_slice(&plain_out).expect("valid json");
    assert!(plain_val.get("bandwidth").is_none());
    assert!(plain_val.get("deep_sensors").is_none());
    assert!(plain_val.get("boot_profile").is_none());
}

#[test]
fn command_supports_update_notice_handles_v0_5_0_json_flags() {
    for args in [
        vec!["broomie", "upgrade", "--json"],
        vec!["broomie", "bundle", "export", "--json"],
        vec!["broomie", "bundle", "diff", "base.json", "--json"],
        vec!["broomie", "recover", "partitions", "disk.img", "--json"],
        vec!["broomie", "telemetry", "bandwidth", "--json"],
        vec!["broomie", "telemetry", "sensors", "--json"],
        vec!["broomie", "telemetry", "boot", "--json"],
    ] {
        let cli = Cli::try_parse_from(&args).expect("parse");
        assert!(
            !crate::commands::command_supports_update_notice(&cli),
            "expected update notice disabled for {args:?}"
        );
    }

    for args in [
        vec!["broomie", "upgrade"],
        vec!["broomie", "bundle", "export"],
        vec!["broomie", "bundle", "diff", "base.json"],
        vec!["broomie", "recover", "partitions", "disk.img"],
        vec!["broomie", "telemetry", "bandwidth"],
        vec!["broomie", "telemetry", "sensors"],
        vec!["broomie", "telemetry", "boot"],
    ] {
        let cli = Cli::try_parse_from(&args).expect("parse");
        assert!(
            crate::commands::command_supports_update_notice(&cli),
            "expected update notice enabled for {args:?}"
        );
    }
}

#[test]
fn command_supports_update_notice_handles_v0_6_0_json_flags() {
    for args in [
        vec!["broomie", "analytics", "--json"],
        vec!["broomie", "care", "--check-context", "--json"],
        vec!["broomie", "vault", "protect", "a.txt", "--json"],
        vec!["broomie", "vault", "list", "--json"],
        vec!["broomie", "vault", "restore", "v1", "--json"],
        vec!["broomie", "vault", "prune", "--json"],
        vec!["broomie", "uninstall", "trace", "start", "lbl", "--json"],
        vec![
            "broomie",
            "uninstall",
            "trace",
            "diff",
            "app",
            "--baseline",
            "b.json",
            "--json",
        ],
        vec!["broomie", "uninstall", "trace", "list", "--json"],
        vec!["broomie", "uninstall", "trace", "delete", "id1", "--json"],
        vec![
            "broomie",
            "recover",
            "repair-mp4",
            "--broken",
            "b.mp4",
            "--reference",
            "r.mp4",
            "--out",
            "o.mp4",
            "--json",
        ],
        vec!["broomie", "rules", "import-cleanerml", "r.xml", "--json"],
        vec!["broomie", "rules", "install", "r.toml", "--json"],
        vec!["broomie", "analyze", "--packages", "--json"],
        vec!["broomie", "agents", "list", "--duplicates", "--json"],
    ] {
        let cli = Cli::try_parse_from(&args).expect("parse");
        assert!(
            !crate::commands::command_supports_update_notice(&cli),
            "expected update notice disabled for {args:?}"
        );
    }

    for args in [
        vec!["broomie", "analytics"],
        vec!["broomie", "care", "--check-context"],
        vec!["broomie", "vault", "protect", "a.txt"],
        vec!["broomie", "vault", "list"],
        vec!["broomie", "vault", "restore", "v1"],
        vec!["broomie", "vault", "prune"],
        vec!["broomie", "uninstall", "trace", "start", "lbl"],
        vec![
            "broomie",
            "uninstall",
            "trace",
            "diff",
            "app",
            "--baseline",
            "b.json",
        ],
        vec!["broomie", "uninstall", "trace", "list"],
        vec!["broomie", "uninstall", "trace", "delete", "id1"],
        vec![
            "broomie",
            "recover",
            "repair-mp4",
            "--broken",
            "b.mp4",
            "--reference",
            "r.mp4",
            "--out",
            "o.mp4",
        ],
        vec!["broomie", "rules", "import-cleanerml", "r.xml"],
        vec!["broomie", "rules", "install", "r.toml"],
        vec!["broomie", "analyze", "--packages"],
        vec!["broomie", "agents", "list", "--duplicates"],
    ] {
        let cli = Cli::try_parse_from(&args).expect("parse");
        assert!(
            crate::commands::command_supports_update_notice(&cli),
            "expected update notice enabled for {args:?}"
        );
    }
}

#[tokio::test]
async fn v0_6_0_uninstall_trace_start_diff_list_delete() {
    let temp = tempfile::tempdir().expect("tempdir");
    let baseline_file = temp.path().join("baseline.json");
    let backend = mock_backend();

    // 1. start --out --json
    let cli_start = Cli::try_parse_from([
        "broomie",
        "uninstall",
        "trace",
        "start",
        "before-app",
        "--root",
        &temp.path().to_string_lossy(),
        "--out",
        &baseline_file.to_string_lossy(),
        "--json",
    ])
    .expect("parse trace start");
    let mut start_out = Vec::new();
    execute_cli(cli_start, backend.clone(), &mut start_out)
        .await
        .expect("trace start");
    let start_val: serde_json::Value = serde_json::from_slice(&start_out).expect("json");
    let trace_id = start_val["id"].as_str().expect("trace id").to_string();
    assert_eq!(start_val["label"], "before-app");
    assert!(baseline_file.exists());

    // 2. diff --baseline (human)
    let cli_diff = Cli::try_parse_from([
        "broomie",
        "uninstall",
        "trace",
        "diff",
        "MyApp",
        "--baseline",
        &baseline_file.to_string_lossy(),
    ])
    .expect("parse trace diff");
    let mut diff_out = Vec::new();
    execute_cli(cli_diff, backend.clone(), &mut diff_out)
        .await
        .expect("trace diff");
    let diff_text = String::from_utf8(diff_out).expect("utf8");
    assert!(diff_text.contains("Install Trace Diff: MyApp"));
    assert!(diff_text.contains("added: 1"));

    // 3. list --json & human
    let cli_list = Cli::try_parse_from(["broomie", "uninstall", "trace", "list", "--json"])
        .expect("parse trace list");
    let mut list_out = Vec::new();
    execute_cli(cli_list, backend.clone(), &mut list_out)
        .await
        .expect("trace list");
    let list_val: serde_json::Value = serde_json::from_slice(&list_out).expect("json");
    assert!(
        list_val
            .as_array()
            .expect("array")
            .iter()
            .any(|t| t["id"] == trace_id),
        "expected trace_id {trace_id} in {list_val}"
    );

    let cli_list_human =
        Cli::try_parse_from(["broomie", "uninstall", "trace", "list"]).expect("parse list human");
    let mut list_human = Vec::new();
    execute_cli(cli_list_human, backend.clone(), &mut list_human)
        .await
        .expect("list human");
    let list_text = String::from_utf8(list_human).expect("utf8");
    assert!(list_text.contains("Saved Install Traces"));
    assert!(list_text.contains("MyApp"));

    // 4. delete --json
    let cli_del = Cli::try_parse_from([
        "broomie",
        "uninstall",
        "trace",
        "delete",
        &trace_id,
        "--json",
    ])
    .expect("parse trace delete");
    let mut del_out = Vec::new();
    execute_cli(cli_del, backend.clone(), &mut del_out)
        .await
        .expect("trace delete");
    let del_val: serde_json::Value = serde_json::from_slice(&del_out).expect("json");
    assert_eq!(del_val["deleted"], true);

    // 5. Regular `broomie uninstall --json` remains unaffected
    let cli_uninst = Cli::try_parse_from(["broomie", "uninstall", "--json"]).expect("parse");
    let mut uninst_out = Vec::new();
    execute_cli(cli_uninst, backend, &mut uninst_out)
        .await
        .expect("uninstall list");
    let uninst_val: serde_json::Value = serde_json::from_slice(&uninst_out).expect("json");
    assert!(uninst_val["apps"].is_array());
}

#[tokio::test]
async fn v0_6_0_vault_protect_list_restore_prune() {
    let temp = tempfile::tempdir().expect("tempdir");
    let sample = temp.path().join("important.txt");
    std::fs::write(&sample, b"hello vault").expect("write sample");
    let backend = mock_backend();

    // 1. protect (human + json)
    let cli_prot = Cli::try_parse_from([
        "broomie",
        "vault",
        "protect",
        &sample.to_string_lossy(),
        "--watched-root",
        &temp.path().to_string_lossy(),
    ])
    .expect("parse vault protect");
    let mut prot_out = Vec::new();
    execute_cli(cli_prot, backend.clone(), &mut prot_out)
        .await
        .expect("vault protect");
    let prot_text = String::from_utf8(prot_out).expect("utf8");
    assert!(prot_text.contains("Vault Protected"));
    assert!(prot_text.contains("[CoW Reflink]") || prot_text.contains("[Copy Fallback]"));

    // 2. list --json & human
    let cli_list = Cli::try_parse_from(["broomie", "vault", "list", "--limit", "10", "--json"])
        .expect("parse vault list");
    let mut list_out = Vec::new();
    execute_cli(cli_list, backend.clone(), &mut list_out)
        .await
        .expect("vault list");
    let list_val: serde_json::Value = serde_json::from_slice(&list_out).expect("json");
    let entry_id = list_val[0]["id"].as_str().expect("vault id").to_string();

    let cli_list_human = Cli::try_parse_from(["broomie", "vault", "list"]).expect("parse");
    let mut list_human = Vec::new();
    execute_cli(cli_list_human, backend.clone(), &mut list_human)
        .await
        .expect("vault list human");
    let list_text = String::from_utf8(list_human).expect("utf8");
    assert!(list_text.contains("Recovery Vault Entries"));
    assert!(list_text.contains(&entry_id));

    // 3. restore non-interactive without -y refuses
    let cli_restore_no_y = Cli::try_parse_from(["broomie", "vault", "restore", &entry_id])
        .expect("parse restore no y");
    let mut ref_out = Vec::new();
    let err = execute_cli_with_confirm(
        cli_restore_no_y,
        backend.clone(),
        &ConfirmPolicy::RefuseNonInteractive,
        &mut ref_out,
    )
    .await
    .expect_err("must refuse non-interactive restore without -y");
    assert!(err.to_string().contains("refusing non-interactive"));

    // 4. restore --dry-run succeeds without -y
    let cli_restore_dry = Cli::try_parse_from([
        "broomie",
        "vault",
        "restore",
        &entry_id,
        "--conflict",
        "skip",
        "--dry-run",
        "--json",
    ])
    .expect("parse restore dry");
    let mut dry_out = Vec::new();
    execute_cli_with_confirm(
        cli_restore_dry,
        backend.clone(),
        &ConfirmPolicy::RefuseNonInteractive,
        &mut dry_out,
    )
    .await
    .expect("vault restore dry-run");
    let dry_val: serde_json::Value = serde_json::from_slice(&dry_out).expect("json");
    assert_eq!(dry_val["dry_run"], true);

    // 5. restore -y with --dest
    let dest = temp.path().join("restored.txt");
    let cli_restore_yes = Cli::try_parse_from([
        "broomie",
        "vault",
        "restore",
        &entry_id,
        "--dest",
        &dest.to_string_lossy(),
        "-y",
    ])
    .expect("parse restore yes");
    let mut yes_out = Vec::new();
    execute_cli_with_confirm(
        cli_restore_yes,
        backend.clone(),
        &ConfirmPolicy::RefuseNonInteractive,
        &mut yes_out,
    )
    .await
    .expect("vault restore -y");
    let yes_text = String::from_utf8(yes_out).expect("utf8");
    assert!(yes_text.contains("Vault Restore:"));

    // 6. prune non-interactive refusal + -y
    let cli_prune_no_y = Cli::try_parse_from(["broomie", "vault", "prune"]).expect("parse prune");
    let mut prune_ref_out = Vec::new();
    let err_prune = execute_cli_with_confirm(
        cli_prune_no_y,
        backend.clone(),
        &ConfirmPolicy::RefuseNonInteractive,
        &mut prune_ref_out,
    )
    .await
    .expect_err("must refuse non-interactive prune without -y");
    assert!(err_prune.to_string().contains("refusing non-interactive"));

    let cli_prune_yes =
        Cli::try_parse_from(["broomie", "vault", "prune", "-y", "--json"]).expect("parse");
    let mut prune_out = Vec::new();
    execute_cli_with_confirm(
        cli_prune_yes,
        backend,
        &ConfirmPolicy::RefuseNonInteractive,
        &mut prune_out,
    )
    .await
    .expect("vault prune -y");
    let prune_val: serde_json::Value = serde_json::from_slice(&prune_out).expect("json");
    assert!(prune_val["removed_count"].is_u64());
}

#[tokio::test]
async fn v0_6_0_recover_repair_mp4_and_carver_count() {
    let backend = mock_backend();

    // 1. repair-mp4 refuses non-interactive without -y
    let cli_no_y = Cli::try_parse_from([
        "broomie",
        "recover",
        "repair-mp4",
        "--broken",
        "broken.mp4",
        "--reference",
        "ref.mp4",
        "--out",
        "fixed.mp4",
    ])
    .expect("parse repair-mp4");
    let mut ref_out = Vec::new();
    let err = execute_cli_with_confirm(
        cli_no_y,
        backend.clone(),
        &ConfirmPolicy::RefuseNonInteractive,
        &mut ref_out,
    )
    .await
    .expect_err("must refuse repair-mp4 without -y");
    assert!(err.to_string().contains("refusing non-interactive"));

    // 2. repair-mp4 --dry-run --json succeeds without -y
    let cli_dry = Cli::try_parse_from([
        "broomie",
        "recover",
        "repair-mp4",
        "--broken",
        "broken.mp4",
        "--reference",
        "ref.mp4",
        "--out",
        "fixed.mp4",
        "--dry-run",
        "--json",
    ])
    .expect("parse repair-mp4 dry");
    let mut dry_out = Vec::new();
    execute_cli_with_confirm(
        cli_dry,
        backend.clone(),
        &ConfirmPolicy::RefuseNonInteractive,
        &mut dry_out,
    )
    .await
    .expect("repair-mp4 dry-run");
    let dry_val: serde_json::Value = serde_json::from_slice(&dry_out).expect("json");
    assert_eq!(dry_val["dry_run"], true);
    assert_eq!(dry_val["reconstructed_video_samples"], 180);

    // 3. repair-mp4 -y human output
    let cli_yes = Cli::try_parse_from([
        "broomie",
        "recover",
        "repair-mp4",
        "--broken",
        "broken.mp4",
        "--reference",
        "ref.mp4",
        "--out",
        "fixed.mp4",
        "-y",
    ])
    .expect("parse repair-mp4 yes");
    let mut yes_out = Vec::new();
    execute_cli_with_confirm(
        cli_yes,
        backend.clone(),
        &ConfirmPolicy::RefuseNonInteractive,
        &mut yes_out,
    )
    .await
    .expect("repair-mp4 -y");
    let yes_text = String::from_utf8(yes_out).expect("utf8");
    assert!(yes_text.contains("MP4 Repair:"));
    assert!(yes_text.contains("video=180 | audio=240"));

    // 4. recover scan human output prints supported carving format count (79)
    let cli_scan = Cli::try_parse_from(["broomie", "recover", "scan", "./disk.img"])
        .expect("parse recover scan");
    let mut scan_out = Vec::new();
    execute_cli(cli_scan, backend, &mut scan_out)
        .await
        .expect("recover scan");
    let scan_text = String::from_utf8(scan_out).expect("utf8");
    let expected_formats = format!(
        "{} supported carving formats",
        broomie_core::recovery::supported_carving_format_count()
    );
    assert!(
        scan_text.contains(&expected_formats),
        "expected `{expected_formats}` in: {scan_text}"
    );
}

#[tokio::test]
async fn v0_6_0_analytics_and_care_check_context() {
    let backend = mock_backend();

    // 1. analytics --days 30 --json & human
    let cli_ana_json =
        Cli::try_parse_from(["broomie", "analytics", "--days", "30", "--json"]).expect("parse");
    let mut ana_json = Vec::new();
    execute_cli(cli_ana_json, backend.clone(), &mut ana_json)
        .await
        .expect("analytics json");
    let ana_val: serde_json::Value = serde_json::from_slice(&ana_json).expect("json");
    assert_eq!(ana_val["days"], 30);
    assert!(ana_val["daily"].is_array());
    assert!(ana_val["by_cleaner"].is_array());

    let cli_ana_human = Cli::try_parse_from(["broomie", "analytics"]).expect("parse");
    let mut ana_human = Vec::new();
    execute_cli(cli_ana_human, backend.clone(), &mut ana_human)
        .await
        .expect("analytics human");
    let ana_text = String::from_utf8(ana_human).expect("utf8");
    assert!(ana_text.contains("Space Reclaimed Analytics (window: 30 days"));
    assert!(ana_text.contains("Daily Reclaimed Breakdown"));
    assert!(ana_text.contains("Per-Cleaner Breakdown"));

    // 2. care --check-context --json & human
    assert!(Cli::try_parse_from(["broomie", "care", "--apply", "--check-context"]).is_err());

    let cli_ctx_json =
        Cli::try_parse_from(["broomie", "care", "--check-context", "--json"]).expect("parse");
    let mut ctx_json = Vec::new();
    execute_cli(cli_ctx_json, backend.clone(), &mut ctx_json)
        .await
        .expect("care check-context json");
    let ctx_val: serde_json::Value = serde_json::from_slice(&ctx_json).expect("json");
    assert_eq!(ctx_val["should_run"], false);
    assert!(ctx_val["defer_reasons"].is_array());

    let cli_ctx_human = Cli::try_parse_from(["broomie", "care", "--check-context"]).expect("parse");
    let mut ctx_human = Vec::new();
    execute_cli(cli_ctx_human, backend, &mut ctx_human)
        .await
        .expect("care check-context human");
    let ctx_text = String::from_utf8(ctx_human).expect("utf8");
    assert!(ctx_text.contains("Smart Care Context Evaluation"));
    assert!(ctx_text.contains("Active Agents Guard:"));
    assert!(ctx_text.contains("claude"));

    // Also test write_care_context_human directly with all 3 defer reasons + low disk alerts
    let eval = broomie_core::monitor::SmartCareContextEvaluation {
        should_run: false,
        defer_reasons: vec![
            broomie_core::monitor::SmartCareDeferReason::OnBattery {
                percent: Some(38.5),
            },
            broomie_core::monitor::SmartCareDeferReason::QuietHours {
                current_hour: 23,
                start_hour: 22,
                end_hour: 7,
            },
            broomie_core::monitor::SmartCareDeferReason::ActiveCodingAgents {
                count: 2,
                harnesses: vec!["claude".to_string(), "codex".to_string()],
            },
        ],
        low_disk_alerts: vec![broomie_core::monitor::LowDiskAlert {
            mount_point: "/".to_string(),
            total_bytes: 500 * 1024 * 1024 * 1024,
            available_bytes: 20 * 1024 * 1024 * 1024,
            free_percent: 4.0,
            threshold_percent: 10,
        }],
        evaluated_at: std::time::SystemTime::now().into(),
    };
    let mut full_ctx = Vec::new();
    crate::commands::care::write_care_context_human(&mut full_ctx, &eval)
        .expect("write_care_context_human");
    let full_text = String::from_utf8(full_ctx).expect("utf8");
    assert!(full_text.contains("38.5%"));
    assert!(full_text.contains("23:00"));
    assert!(full_text.contains("claude, codex"));
    assert!(full_text.contains("Low-Disk Alerts (1)"));
}

#[tokio::test]
async fn v0_6_0_rules_and_analyze_packages() {
    let temp = tempfile::tempdir().expect("tempdir");
    let xml_path = temp.path().join("sample.xml");
    std::fs::write(
        &xml_path,
        r#"<cleaner id="sample-app"><label>Sample App</label><option id="cache"><label>Cache</label><action command="delete" search="walk.files" path="~/.cache/sample-app"/></option><option id="bad"><label>Bad</label><action command="delete" search="walk.all" path="/*"/></option></cleaner>"#,
    )
    .expect("write xml");

    let toml_path = temp.path().join("my_pack.toml");
    std::fs::write(
        &toml_path,
        r#"
id = "community.sample_cache"
name = "Sample Cache"
description = "Sample community cache rule"
category = "App"
risk = "Safe"

[[targets]]
label = "Sample cache"
paths = ["~/.cache/sample-tool"]
"#,
    )
    .expect("write toml");

    let backend = mock_backend();

    // 1. rules import-cleanerml --json & human
    let cli_xml_json = Cli::try_parse_from([
        "broomie",
        "rules",
        "import-cleanerml",
        &xml_path.to_string_lossy(),
        "--json",
    ])
    .expect("parse import-cleanerml");
    let mut xml_json = Vec::new();
    execute_cli(cli_xml_json, backend.clone(), &mut xml_json)
        .await
        .expect("import-cleanerml json");
    let xml_val: serde_json::Value = serde_json::from_slice(&xml_json).expect("json");
    assert_eq!(xml_val["imported_rules"].as_array().map(Vec::len), Some(1));
    assert!(
        !xml_val["rejected_entries"]
            .as_array()
            .expect("arr")
            .is_empty()
    );

    let cli_xml_human = Cli::try_parse_from([
        "broomie",
        "rules",
        "import-cleanerml",
        &xml_path.to_string_lossy(),
    ])
    .expect("parse import-cleanerml human");
    let mut xml_human = Vec::new();
    execute_cli(cli_xml_human, backend.clone(), &mut xml_human)
        .await
        .expect("import-cleanerml human");
    let xml_text = String::from_utf8(xml_human).expect("utf8");
    assert!(xml_text.contains("CleanerML Import"));
    assert!(xml_text.contains("Rejected Patterns"));

    // 2. rules install non-interactive refusal without -y, dry-run, and -y
    let cli_inst_no_y =
        Cli::try_parse_from(["broomie", "rules", "install", &toml_path.to_string_lossy()])
            .expect("parse rules install");
    let mut inst_ref = Vec::new();
    let err = execute_cli_with_confirm(
        cli_inst_no_y,
        backend.clone(),
        &ConfirmPolicy::RefuseNonInteractive,
        &mut inst_ref,
    )
    .await
    .expect_err("must refuse rules install without -y");
    assert!(err.to_string().contains("refusing non-interactive"));

    let cli_inst_dry = Cli::try_parse_from([
        "broomie",
        "rules",
        "install",
        &toml_path.to_string_lossy(),
        "--dry-run",
        "--json",
    ])
    .expect("parse rules install dry");
    let mut inst_dry = Vec::new();
    execute_cli_with_confirm(
        cli_inst_dry,
        backend.clone(),
        &ConfirmPolicy::RefuseNonInteractive,
        &mut inst_dry,
    )
    .await
    .expect("rules install dry-run");
    let inst_val: serde_json::Value = serde_json::from_slice(&inst_dry).expect("json");
    assert_eq!(inst_val["dry_run"], true);
    assert_eq!(inst_val["rule_id"], "community.sample_cache");

    let cli_inst_yes = Cli::try_parse_from([
        "broomie",
        "rules",
        "install",
        &toml_path.to_string_lossy(),
        "-y",
    ])
    .expect("parse rules install yes");
    let mut inst_yes = Vec::new();
    execute_cli_with_confirm(
        cli_inst_yes,
        backend.clone(),
        &ConfirmPolicy::RefuseNonInteractive,
        &mut inst_yes,
    )
    .await
    .expect("rules install -y");
    let inst_text = String::from_utf8(inst_yes).expect("utf8");
    assert!(inst_text.contains("Community Rule Pack: community.sample_cache"));

    // 3. analyze --packages --max-files 1000
    let cli_pkg_json = Cli::try_parse_from([
        "broomie",
        "analyze",
        "--packages",
        &temp.path().to_string_lossy(),
        "--max-files",
        "1000",
        "--json",
    ])
    .expect("parse analyze --packages");
    let mut pkg_json = Vec::new();
    execute_cli(cli_pkg_json, backend.clone(), &mut pkg_json)
        .await
        .expect("analyze --packages json");
    let pkg_val: serde_json::Value = serde_json::from_slice(&pkg_json).expect("json");
    assert_eq!(pkg_val["package_manager"], "pacman");
    assert_eq!(pkg_val["top_packages"][0]["package_name"], "llvm-libs");

    let cli_pkg_human = Cli::try_parse_from([
        "broomie",
        "analyze",
        "--packages",
        &temp.path().to_string_lossy(),
    ])
    .expect("parse analyze --packages human");
    let mut pkg_human = Vec::new();
    execute_cli(cli_pkg_human, backend.clone(), &mut pkg_human)
        .await
        .expect("analyze --packages human");
    let pkg_text = String::from_utf8(pkg_human).expect("utf8");
    assert!(pkg_text.contains("Package Disk Ownership Lens:"));
    assert!(pkg_text.contains("llvm-libs"));
    assert!(pkg_text.contains("local-cache.bin"));

    // Combining --packages with --detach or snapshot flags must fail cleanly
    let cli_pkg_detach =
        Cli::try_parse_from(["broomie", "analyze", "--packages", "--detach"]).expect("parse");
    let mut dummy = Vec::new();
    assert!(
        execute_cli(cli_pkg_detach, backend, &mut dummy)
            .await
            .is_err()
    );
}

#[test]
fn v0_6_0_coding_agents_security_and_dev_parity_formatters() {
    use broomie_core::DevInfraInventory;
    use broomie_core::analyzer::{
        PersistenceAuditReport, PersistenceCategory, PersistenceEntry, PersistenceScope,
        SecretFindingKind, SecretHygieneFinding, SecretHygieneReport, SecretSeverity,
    };
    use broomie_core::cleaners::{
        AiModelEntry, AiModelInventory, AiModelRuntime, ContainerInventory, ContainerRuntimeKind,
        DockerDfBreakdown, GitHygieneReport, GitWorktreeInfo,
    };
    use broomie_core::monitor::{
        AgentNode, AgentRole, AgentState, AgentTreeSnapshot, DuplicateMcpAlert,
    };
    use broomie_core::platform::{BinaryTrustInfo, TrustStatus};

    // 1. Agents: new roles + DuplicateMcpAlert + --duplicates prominence
    let snap = AgentTreeSnapshot {
        captured_at: std::time::SystemTime::now().into(),
        roots: vec![
            AgentNode {
                pid: 101,
                ppid: Some(1),
                pgid: Some(101),
                name: "claude-code-acp".to_string(),
                harness_id: "claude".to_string(),
                role: AgentRole::AcpAdapter,
                state: AgentState::Active,
                cpu_percent: 1.5,
                memory_bytes: 32 * 1024 * 1024,
                age_secs: 60,
                start_time_secs: 0,
                cwd: None,
                git_branch: None,
                is_git_worktree: false,
                listening_ports: Vec::new(),
                reason: "active".to_string(),
                children: Vec::new(),
            },
            AgentNode {
                pid: 102,
                ppid: Some(1),
                pgid: Some(102),
                name: "srt".to_string(),
                harness_id: "codex".to_string(),
                role: AgentRole::SandboxRuntime,
                state: AgentState::Active,
                cpu_percent: 0.5,
                memory_bytes: 16 * 1024 * 1024,
                age_secs: 30,
                start_time_secs: 0,
                cwd: None,
                git_branch: None,
                is_git_worktree: false,
                listening_ports: Vec::new(),
                reason: "active".to_string(),
                children: Vec::new(),
            },
            AgentNode {
                pid: 103,
                ppid: Some(1),
                pgid: Some(103),
                name: "openclaw-gateway".to_string(),
                harness_id: "openclaw".to_string(),
                role: AgentRole::AgentDaemon,
                state: AgentState::Active,
                cpu_percent: 0.2,
                memory_bytes: 24 * 1024 * 1024,
                age_secs: 120,
                start_time_secs: 0,
                cwd: None,
                git_branch: None,
                is_git_worktree: false,
                listening_ports: Vec::new(),
                reason: "active".to_string(),
                children: Vec::new(),
            },
        ],
        total_agents: 3,
        active_count: 3,
        zombie_count: 0,
        orphan_count: 0,
        runaway_count: 0,
        duplicate_mcp_alerts: vec![DuplicateMcpAlert {
            server_signature: "playwright-mcp".to_string(),
            pids: vec![201, 202, 203],
            total_rss_bytes: 900 * 1024 * 1024,
            harnesses: vec!["claude".to_string(), "cursor".to_string()],
        }],
    };
    let mut agents_out = Vec::new();
    crate::commands::agents::write_agents_human(&mut agents_out, &snap, false, true)
        .expect("write_agents_human");
    let agents_text = String::from_utf8(agents_out).expect("utf8");
    assert!(agents_text.contains("ACP Adapter"));
    assert!(agents_text.contains("Sandbox Runtime"));
    assert!(agents_text.contains("Agent Daemon"));
    assert!(agents_text.contains("Duplicate MCP Server Storm Alerts (1)"));
    assert!(agents_text.contains("playwright-mcp"));

    // 2. Audit secrets + persistence new variants
    let sec_report = SecretHygieneReport {
        findings: vec![
            SecretHygieneFinding {
                id: "f1".to_string(),
                kind: SecretFindingKind::AgentMcpPlaintextSecret,
                severity: SecretSeverity::High,
                rule_id: "mcp_secret".to_string(),
                path: PathBuf::from("/tmp/.claude.json"),
                line_number: Some(4),
                redacted_preview: "sk-o****ab".to_string(),
                remediation: "use env ref".to_string(),
                can_fix_permissions: false,
            },
            SecretHygieneFinding {
                id: "f2".to_string(),
                kind: SecretFindingKind::WeakAgentAuthPermissions,
                severity: SecretSeverity::High,
                rule_id: "agent_auth_mode".to_string(),
                path: PathBuf::from("/tmp/auth.json"),
                line_number: None,
                redacted_preview: "mode 0644".to_string(),
                remediation: "chmod 0600".to_string(),
                can_fix_permissions: true,
            },
            SecretHygieneFinding {
                id: "f3".to_string(),
                kind: SecretFindingKind::AgentDangerousAutoApprove,
                severity: SecretSeverity::Medium,
                rule_id: "yolo_mode".to_string(),
                path: PathBuf::from("/tmp/settings.json"),
                line_number: Some(8),
                redacted_preview: "yolo=true".to_string(),
                remediation: "disable yolo".to_string(),
                can_fix_permissions: false,
            },
            SecretHygieneFinding {
                id: "f4".to_string(),
                kind: SecretFindingKind::UntrustedAgentMcpOrHook,
                severity: SecretSeverity::Medium,
                rule_id: "unpinned_npx".to_string(),
                path: PathBuf::from("/tmp/mcp.json"),
                line_number: Some(12),
                redacted_preview: "npx -y foo".to_string(),
                remediation: "pin version".to_string(),
                can_fix_permissions: false,
            },
        ],
        scanned_files: 10,
        high_count: 2,
        medium_count: 2,
        low_count: 0,
    };
    let mut sec_out = Vec::new();
    crate::commands::audit::write_secret_hygiene_human(&mut sec_out, &sec_report)
        .expect("write_secret_hygiene_human");
    let sec_text = String::from_utf8(sec_out).expect("utf8");
    assert!(sec_text.contains("AgentMcpSecret"));
    assert!(sec_text.contains("WeakAgentAuthPerms"));
    assert!(sec_text.contains("AgentAutoApprove"));
    assert!(sec_text.contains("UntrustedAgentMcpHook"));

    let pers_report = PersistenceAuditReport {
        entries: vec![PersistenceEntry {
            id: "hook1".to_string(),
            name: "PreToolUse".to_string(),
            category: PersistenceCategory::AgentHook,
            scope: PersistenceScope::User,
            enabled: true,
            definition_path: Some(PathBuf::from("/tmp/.claude/settings.json")),
            executable_path: Some(PathBuf::from("/bin/sh")),
            command_line: Some("echo hi".to_string()),
            trust: BinaryTrustInfo {
                status: TrustStatus::Unsigned,
                publisher: None,
                authority: None,
                sha256: None,
                detail: "hook".to_string(),
            },
            risk_notes: vec!["shell hook".to_string()],
        }],
        total_count: 1,
        verified_os_count: 0,
        verified_third_party_count: 0,
        unsigned_count: 1,
        invalid_sig_count: 0,
        missing_binary_count: 0,
    };
    let mut pers_out = Vec::new();
    crate::commands::audit::write_persistence_human(&mut pers_out, &pers_report, None, true)
        .expect("write_persistence_human");
    let pers_text = String::from_utf8(pers_out).expect("utf8");
    assert!(pers_text.contains("AgentHook"));

    // 3. Dev: stale agent worktree badge, new AiModelRuntime labels, ContainerInventory::notes
    let git_report = GitHygieneReport {
        repos: Vec::new(),
        worktrees: vec![GitWorktreeInfo {
            repo_root: PathBuf::from("/repo"),
            worktree_name: "wt-agent".to_string(),
            worktree_path: PathBuf::from("/repo/.worktrees/wt-agent"),
            gitdir_admin_path: PathBuf::from("/repo/.git/worktrees/wt-agent"),
            is_orphaned: true,
            is_prunable: false,
            is_stale_agent_worktree: true,
            size_bytes: 4096,
            branch: Some("agent/feat".to_string()),
            ..Default::default()
        }],
        total_bloated_git_bytes: 0,
        total_orphaned_worktree_bytes: 4096,
    };
    let mut git_out = Vec::new();
    crate::commands::dev_v04::write_git_hygiene_human(&mut git_out, &git_report)
        .expect("write_git_hygiene_human");
    let git_text = String::from_utf8(git_out).expect("utf8");
    assert!(git_text.contains("ORPHANED"));
    assert!(git_text.contains("[stale-agent]"));

    let models_inv = AiModelInventory {
        models: vec![
            AiModelEntry {
                id: "fe-1".to_string(),
                runtime: AiModelRuntime::FastEmbed,
                model_name: "bge-small".to_string(),
                quant: None,
                size_bytes: 1024,
                last_used: None,
                path: PathBuf::from("/tmp/fe"),
                blob_paths: Vec::new(),
                sha256: None,
                is_orphan: false,
            },
            AiModelEntry {
                id: "ch-1".to_string(),
                runtime: AiModelRuntime::Chroma,
                model_name: "chroma-onnx".to_string(),
                quant: None,
                size_bytes: 1024,
                last_used: None,
                path: PathBuf::from("/tmp/ch"),
                blob_paths: Vec::new(),
                sha256: None,
                is_orphan: false,
            },
            AiModelEntry {
                id: "tn-1".to_string(),
                runtime: AiModelRuntime::Tabnine,
                model_name: "tabnine-local".to_string(),
                quant: None,
                size_bytes: 1024,
                last_used: None,
                path: PathBuf::from("/tmp/tn"),
                blob_paths: Vec::new(),
                sha256: None,
                is_orphan: false,
            },
            AiModelEntry {
                id: "g4a-1".to_string(),
                runtime: AiModelRuntime::Gpt4All,
                model_name: "mistral.gguf".to_string(),
                quant: Some("Q4_0".to_string()),
                size_bytes: 1024,
                last_used: None,
                path: PathBuf::from("/tmp/g4a"),
                blob_paths: Vec::new(),
                sha256: None,
                is_orphan: false,
            },
        ],
        orphan_blobs: Vec::new(),
        duplicate_clusters: Vec::new(),
        total_bytes: 4096,
        orphan_bytes: 0,
        duplicate_reclaimable_bytes: 0,
    };
    let mut models_out = Vec::new();
    crate::commands::dev_v04::write_ai_models_human(&mut models_out, &models_inv)
        .expect("write_ai_models_human");
    let models_text = String::from_utf8(models_out).expect("utf8");
    assert!(models_text.contains("FastEmbed"));
    assert!(models_text.contains("Chroma"));
    assert!(models_text.contains("Tabnine"));
    assert!(models_text.contains("GPT4All"));

    let infra = DevInfraInventory {
        containers: ContainerInventory {
            runtime: Some(ContainerRuntimeKind::Docker),
            runtime_label: None,
            breakdown: DockerDfBreakdown::default(),
            images_reclaimable_bytes: 0,
            containers_reclaimable_bytes: 0,
            volumes_reclaimable_bytes: 0,
            buildx_reclaimable_bytes: 0,
            total_reclaimable_bytes: 0,
            inactive_buildx_builders: Vec::new(),
            buildx_builders: Vec::new(),
            images: Vec::new(),
            volumes: Vec::new(),
            notes: vec!["Detected 2 agent sandbox container(s)".to_string()],
        },
        ..Default::default()
    };
    let mut infra_out = Vec::new();
    crate::commands::dev_v04::write_dev_infra_human(&mut infra_out, &infra)
        .expect("write_dev_infra_human");
    let infra_text = String::from_utf8(infra_out).expect("utf8");
    assert!(infra_text.contains("Detected 2 agent sandbox container(s)"));
}

#[test]
fn cli_analyze_btrfs_audit_and_optimize_paccache_dry_run_helpers() {
    use broomie_core::PaccacheDryRunSummary;
    use broomie_core::analyzer::btrfs::{
        BtrfsMetadataAllocation, BtrfsMountEntry, BtrfsVolumeAudit, SnapperConfigSummary,
    };
    use broomie_core::analyzer::{VolumeSpaceBreakdown, scan_disk_tree};

    let tmp = tempfile::tempdir().expect("tempdir");
    std::fs::write(tmp.path().join("sample.bin"), vec![1u8; 512]).unwrap();
    let cancel = CancellationToken::new();
    let tree = scan_disk_tree(tmp.path(), None, &cancel).expect("scan tree");

    let gib = 1024_u64 * 1024 * 1024;
    let btrfs_audit = BtrfsVolumeAudit {
        mounts: vec![BtrfsMountEntry {
            device: "/dev/mapper/root".to_string(),
            mount_point: PathBuf::from("/"),
            subvol: Some("/@".to_string()),
            options: "rw,compress=zstd:3".to_string(),
        }],
        metadata: Some(BtrfsMetadataAllocation {
            uuid: "aaaa-bbbb".to_string(),
            mount_point: PathBuf::from("/"),
            profile_label: "DUP".to_string(),
            is_dup: true,
            dup_multiplier: 2,
            bytes_used: 18 * gib,
            total_bytes: 28 * gib,
            disk_used: 36 * gib,
            disk_total: 56 * gib,
            sparse_bytes: 10 * gib,
            physical_sparse_bytes: 20 * gib,
            data_bytes_used: None,
            data_total_bytes: None,
            exclusive_operation: Some("none".to_string()),
        }),
        snapper_configs: vec![SnapperConfigSummary {
            name: "root".to_string(),
            subvolume: PathBuf::from("/"),
            fstype: "btrfs".to_string(),
            number_limit: Some("5".to_string()),
            timeline_create: true,
        }],
        snapper_snapshots: Vec::new(),
        btrfs_subvolumes: Vec::new(),
        accessible_snapshot_count: None,
        root_required_for_snapshots: true,
        cli_hints: vec!["sudo snapper -c root list".to_string()],
        qgroups: Vec::new(),
    };

    let analyze_out = crate::commands::analyze::AnalyzeOutput {
        root: tmp.path().to_path_buf(),
        basis: broomie_core::analyzer::DiskSizeBasis::Allocated,
        disk_tree: tree,
        large_files: Vec::new(),
        hidden_space_insights: Vec::new(),
        volume_breakdown: Some(VolumeSpaceBreakdown {
            mount_point: PathBuf::from("/"),
            filesystem: "btrfs".to_string(),
            total_bytes: 500 * gib,
            used_bytes: 200 * gib,
            available_bytes: 300 * gib,
            scanned_bytes: 150 * gib,
            purgeable_bytes: 0,
            apfs_local_snapshots_bytes: 0,
            apfs_snapshots: Vec::new(),
            container_other_volumes_bytes: 0,
            unreadable_or_hidden_bytes: 0,
            cloud_placeholder_apparent_bytes: 0,
            btrfs_audit: Some(btrfs_audit),
            reconciliation: None,
            notes: Vec::new(),
            ..Default::default()
        }),
        color_by: None,
        colored_entries: Vec::new(),
        flat_files: Vec::new(),
        extensions: Vec::new(),
        age_matrix: Vec::new(),
        mime_histogram: Vec::new(),
        btrfs_compsize: None,
        btrfs_qgroups: Vec::new(),
    };

    let mut out = Vec::new();
    crate::commands::analyze::write_analyze_human(&mut out, &analyze_out, 5, 1024 * 1024)
        .expect("write_analyze_human");
    let rendered = String::from_utf8(out).expect("utf8");
    assert!(rendered.contains("Btrfs & Snapper Audit:"));
    assert!(rendered.contains("Metadata (DUP):"));
    assert!(rendered.contains("Physical Impact (DUP 2x):"));
    assert!(rendered.contains("Snapper Configs: root (/)"));
    assert!(rendered.contains("sudo snapper -c root list"));

    let dry_preview = PaccacheDryRunSummary {
        candidate_count: 124,
        reclaimable_bytes: 2_308_544_921,
        size_display: "2.15 GiB".to_string(),
    };
    let keep1_detail = crate::commands::optimize::format_optimize_dry_run_detail(
        "opt.system.paccache_keep1",
        &[],
        "paccache -rk1",
        Some(&dry_preview),
    );
    assert!(keep1_detail.contains("paccache -dk1"));
    assert!(keep1_detail.contains("no sudo"));
    assert!(keep1_detail.contains("124 candidates, 2.15 GiB reclaimable"));

    let fallback_detail = crate::commands::optimize::format_optimize_dry_run_detail(
        "opt.system.paccache_uninstalled",
        &[
            "Read-only preview (`paccache -duk0`): 7 candidate(s), 42.0 MiB reclaimable"
                .to_string(),
        ],
        "paccache -ruk0",
        None,
    );
    assert!(fallback_detail.contains("-duk0"));
    assert!(fallback_detail.contains("7 candidate(s)"));

    let btrfs_detail = crate::commands::optimize::format_optimize_dry_run_detail(
        "opt.storage.btrfs_metadata_balance",
        &[],
        "btrfs balance start -musage=50 /",
        None,
    );
    assert!(btrfs_detail.contains("manual-only"));
    assert!(btrfs_detail.contains("btrfs balance start -musage=50 /"));
    assert!(btrfs_detail.contains("btrfs balance status /"));

    let btrfs_home_detail = crate::commands::optimize::format_optimize_dry_run_detail(
        "opt.storage.btrfs_metadata_balance:/home",
        &[],
        "btrfs balance start -musage=50 /home",
        None,
    );
    assert!(btrfs_home_detail.contains("btrfs balance status /home"));

    let btrfs_health_detail = crate::commands::optimize::format_optimize_dry_run_detail(
        "opt.storage.btrfs_health:/mnt/pool",
        &[],
        "btrfs balance start -dusage=50 -musage=50 /mnt/pool",
        None,
    );
    assert!(btrfs_health_detail.contains("heavy-I/O"));
    assert!(btrfs_health_detail.contains("btrfs balance status /mnt/pool"));

    let btrfs_resize_detail = crate::commands::optimize::format_optimize_dry_run_detail(
        "opt.storage.btrfs_resize_max",
        &[],
        "btrfs filesystem resize max /",
        None,
    );
    assert!(btrfs_resize_detail.contains("btrfs balance status /"));
    assert!(btrfs_resize_detail.contains("fstrim -v /"));
}

#[test]
fn cli_v11_analyze_dupes_and_wsl_compact_flags_parse_cleanly() {
    use crate::cli::{Cli, Commands, DedupeActionArg, DiskSizeBasisArg, OptimizeSubcommand};
    use clap::Parser;

    let analyze_cli = Cli::try_parse_from([
        "broomie",
        "analyze",
        "/tmp",
        "--basis",
        "apparent",
        "--flat",
        "--extensions",
        "--age-matrix",
        "--btrfs-compsize",
        "--btrfs-qgroups",
        "--json",
    ])
    .expect("parse analyze v11 flags");
    assert!(analyze_cli.json);
    match analyze_cli.command.expect("command") {
        Commands::Analyze(args) => {
            assert_eq!(args.basis, DiskSizeBasisArg::Apparent);
            assert!(args.flat);
            assert!(args.extensions);
            assert!(args.age_matrix);
            assert!(args.btrfs_compsize);
            assert!(args.btrfs_qgroups);
        }
        other => panic!("unexpected command: {other:?}"),
    }

    let ncdu2_export_cli = Cli::try_parse_from([
        "broomie",
        "analyze",
        "/tmp",
        "--export-ncdu2",
        "/tmp/snap.ncdu2",
    ])
    .expect("parse --export-ncdu2");
    match ncdu2_export_cli.command.expect("command") {
        Commands::Analyze(args) => {
            assert_eq!(
                args.export_ncdu2.as_deref(),
                Some(std::path::Path::new("/tmp/snap.ncdu2"))
            );
        }
        other => panic!("unexpected command: {other:?}"),
    }

    let ncdu2_import_cli = Cli::try_parse_from([
        "broomie",
        "analyze",
        "--import-ncdu2",
        "/tmp/snap.ncdu2",
        "--flat",
        "--basis",
        "apparent",
    ])
    .expect("parse --import-ncdu2");
    match ncdu2_import_cli.command.expect("command") {
        Commands::Analyze(args) => {
            assert_eq!(
                args.import_ncdu2.as_deref(),
                Some(std::path::Path::new("/tmp/snap.ncdu2"))
            );
            assert!(args.flat);
            assert_eq!(args.basis, DiskSizeBasisArg::Apparent);
        }
        other => panic!("unexpected command: {other:?}"),
    }

    let dupes_mode_cli = Cli::try_parse_from([
        "broomie",
        "dupes",
        "/tmp",
        "--mode",
        "extent-dedupe",
        "--dry-run",
        "-y",
    ])
    .expect("parse dupes --mode extent-dedupe");
    match dupes_mode_cli.command.expect("command") {
        Commands::Dupes(args) => {
            assert_eq!(args.action, Some(DedupeActionArg::ExtentDedupe));
            assert!(args.dry_run);
            assert!(args.yes);
        }
        other => panic!("unexpected command: {other:?}"),
    }

    let dupes_action_cli =
        Cli::try_parse_from(["broomie", "dupes", "/tmp", "--action", "extent-dedupe"])
            .expect("parse dupes --action extent-dedupe");
    match dupes_action_cli.command.expect("command") {
        Commands::Dupes(args) => {
            assert_eq!(args.action, Some(DedupeActionArg::ExtentDedupe));
        }
        other => panic!("unexpected command: {other:?}"),
    }

    let wsl_cli = Cli::try_parse_from([
        "broomie",
        "optimize",
        "wsl-compact",
        "--prune-docker",
        "--distro",
        "Ubuntu",
        "-y",
        "--json",
    ])
    .expect("parse optimize wsl-compact");
    assert!(wsl_cli.json);
    match wsl_cli.command.expect("command") {
        Commands::Optimize(args) => match args.command.expect("subcommand") {
            OptimizeSubcommand::WslCompact(sub) => {
                assert!(sub.prune_docker);
                assert_eq!(sub.distros, vec!["Ubuntu".to_string()]);
                assert!(sub.yes);
            }
            other => panic!("unexpected subcommand: {other:?}"),
        },
        other => panic!("unexpected command: {other:?}"),
    }
}

#[tokio::test]
async fn cli_v11_analyze_import_ncdu2_and_wsl_compact_execution() {
    use broomie_core::analyzer::{DiskTreeNode, export_ncdu_binary};

    let tmp = tempfile::tempdir().expect("tempdir");
    let snap_path = tmp.path().join("tree.ncdu2");
    let tree = DiskTreeNode {
        name: "root".to_string(),
        path: tmp.path().to_path_buf(),
        size_bytes: 4096,
        apparent_bytes: 8192,
        is_dir: true,
        file_count: 1,
        dir_count: 1,
        modified_at: None,
        children: vec![DiskTreeNode {
            name: "sparse.vhdx".to_string(),
            path: tmp.path().join("sparse.vhdx"),
            size_bytes: 4096,
            apparent_bytes: 8192,
            is_dir: false,
            file_count: 1,
            dir_count: 0,
            modified_at: None,
            children: Vec::new(),
        }],
    };
    {
        let mut f = std::fs::File::create(&snap_path).expect("create ncdu2");
        export_ncdu_binary(&tree, &mut f).expect("export ncdu2");
    }

    let backend: Arc<dyn broomie_core::CoreBackend> = Arc::new(MockCoreBackend::new());
    let mut out = Vec::new();
    let cli = crate::cli::Cli::try_parse_from([
        "broomie",
        "analyze",
        "--import-ncdu2",
        snap_path.to_str().expect("utf8 path"),
        "--basis",
        "apparent",
        "--flat",
        "--extensions",
        "--age-matrix",
        "--json",
    ])
    .expect("parse import-ncdu2");
    if let Some(crate::cli::Commands::Analyze(args)) = cli.command {
        crate::commands::analyze::run_analyze(args, cli.json, &backend, true, &mut out)
            .await
            .expect("run analyze import-ncdu2");
    }
    let json_val: serde_json::Value =
        serde_json::from_slice(&out).expect("valid analyze import-ncdu2 json");
    assert_eq!(json_val["basis"], "Apparent");
    assert_eq!(json_val["flat_files"][0]["name"], "sparse.vhdx");
    assert_eq!(json_val["flat_files"][0]["apparent_bytes"], 8192);
    assert_eq!(json_val["extensions"][0]["extension"], "vhdx");

    let mut wsl_out = Vec::new();
    let wsl_cli = crate::cli::Cli::try_parse_from([
        "broomie",
        "optimize",
        "wsl-compact",
        "--prune-docker",
        "-y",
        "--json",
    ])
    .expect("parse wsl-compact");
    if let Some(crate::cli::Commands::Optimize(args)) = wsl_cli.command {
        crate::commands::optimize::run(
            args,
            wsl_cli.json,
            &backend,
            &crate::commands::ConfirmPolicy::AlwaysYes,
            &crate::commands::PasswordPolicy::NonInteractive,
            &mut wsl_out,
        )
        .await
        .expect("run wsl-compact");
    }
    let wsl_json: serde_json::Value =
        serde_json::from_slice(&wsl_out).expect("valid wsl-compact json");
    assert_eq!(wsl_json["pruned_docker"], true);
}

#[test]
fn cli_v12_secret_run_validation_zero_leak_and_stdio_passthrough() {
    use broomie_core::platform::{KeychainBackend, MockKeychainBackend};

    use crate::cli::SecretRunArgs;
    use crate::commands::command_supports_update_notice;
    use crate::commands::secret_run::{run_secret_run_with_backend, validate_env_var_name};

    // 1. CLI parsing with --env and without --env (defaults to --key)
    let cli_with_env = Cli::try_parse_from([
        "broomie",
        "secret-run",
        "--service",
        "broomie.mcp.github",
        "--key",
        "GITHUB_TOKEN",
        "--env",
        "GH_TOKEN",
        "--",
        "mcp-server",
        "--stdio",
    ])
    .expect("parse secret-run with --env");
    assert!(!command_supports_update_notice(&cli_with_env));
    match cli_with_env.command {
        Some(Commands::SecretRun(ref a)) => {
            assert_eq!(a.service, "broomie.mcp.github");
            assert_eq!(a.key, "GITHUB_TOKEN");
            assert_eq!(a.env_var.as_deref(), Some("GH_TOKEN"));
            assert_eq!(a.command, vec!["mcp-server", "--stdio"]);
        }
        other => panic!("unexpected command: {other:?}"),
    }

    // 2. Reject invalid env_var names
    for bad in [
        "",
        "1BAD",
        "FOO-BAR",
        "FOO=BAR",
        "HAS SPACE",
        "A\nB",
        "A\0B",
    ] {
        assert!(
            validate_env_var_name(bad).is_err(),
            "must reject invalid env_var `{bad}`"
        );
    }
    for good in ["A", "_PRIVATE", "GITHUB_TOKEN", "API_KEY_2"] {
        validate_env_var_name(good).expect("valid env_var");
    }

    let keychain = MockKeychainBackend::new();
    let secret_val = "tok_v12_super_secret_987654321";
    keychain
        .set_secret("broomie.mcp.test", "API_TOKEN", secret_val)
        .expect("seed mock keychain");

    // Reject invalid service/key/env_var without leaking secret
    let bad_env_args = SecretRunArgs {
        service: "broomie.mcp.test".to_string(),
        key: "API_TOKEN".to_string(),
        env_var: Some("1INVALID_ENV".to_string()),
        sandbox: false,
        flight: false,
        allow_read: Vec::new(),
        allow_write: Vec::new(),
        redact_output: false,
        command: vec!["true".to_string()],
    };
    let err_bad_env = run_secret_run_with_backend(bad_env_args, &keychain)
        .expect_err("invalid env var must fail");
    assert!(!err_bad_env.to_string().contains(secret_val));

    let bad_service_args = SecretRunArgs {
        service: "bad service with spaces".to_string(),
        key: "API_TOKEN".to_string(),
        env_var: None,
        sandbox: false,
        flight: false,
        allow_read: Vec::new(),
        allow_write: Vec::new(),
        redact_output: false,
        command: vec!["true".to_string()],
    };
    assert!(run_secret_run_with_backend(bad_service_args, &keychain).is_err());

    let missing_args = SecretRunArgs {
        service: "broomie.mcp.test".to_string(),
        key: "MISSING_KEY".to_string(),
        env_var: None,
        sandbox: false,
        flight: false,
        allow_read: Vec::new(),
        allow_write: Vec::new(),
        redact_output: false,
        command: vec!["true".to_string()],
    };
    let err_missing =
        run_secret_run_with_backend(missing_args, &keychain).expect_err("missing secret must fail");
    assert!(!err_missing.to_string().contains(secret_val));

    // 3. Verify child receives secret via env ONLY and raw JSON-RPC/binary stdio passes cleanly
    #[cfg(unix)]
    {
        use std::io::{Read, Write};
        use std::process::Stdio;

        use crate::commands::secret_run::spawn_secret_run_with_stdio;

        let tmp = tempfile::tempdir().expect("tempdir");
        let env_dump = tmp.path().join("child_env.txt");
        let cmdline_dump = tmp.path().join("child_cmdline.txt");

        let env_args = SecretRunArgs {
            service: "broomie.mcp.test".to_string(),
            key: "API_TOKEN".to_string(),
            env_var: Some("INJECTED_MCP_TOKEN".to_string()),
            sandbox: false,
            flight: false,
            allow_read: Vec::new(),
            allow_write: Vec::new(),
            redact_output: false,
            command: vec![
                "/bin/sh".to_string(),
                "-c".to_string(),
                format!(
                    "printf '%s' \"$INJECTED_MCP_TOKEN\" > '{}' && tr '\\0' ' ' < /proc/$$/cmdline > '{}' 2>/dev/null || true",
                    env_dump.display(),
                    cmdline_dump.display()
                ),
            ],
        };
        let status = run_secret_run_with_backend(env_args, &keychain).expect("spawn sh");
        assert!(status.success());
        let captured = std::fs::read_to_string(&env_dump).expect("read env dump");
        assert_eq!(captured, secret_val);
        if let Ok(cmdline) = std::fs::read_to_string(&cmdline_dump) {
            assert!(
                !cmdline.contains(secret_val),
                "secret leaked into child /proc/pid/cmdline"
            );
        }

        // Raw binary + JSON-RPC stdio pass-through via `cat`
        let cat_args = SecretRunArgs {
            service: "broomie.mcp.test".to_string(),
            key: "API_TOKEN".to_string(),
            env_var: None,
            sandbox: false,
            flight: false,
            allow_read: Vec::new(),
            allow_write: Vec::new(),
            redact_output: false,
            command: vec!["/bin/cat".to_string()],
        };
        let mut child = spawn_secret_run_with_stdio(
            cat_args,
            &keychain,
            Stdio::piped(),
            Stdio::piped(),
            Stdio::piped(),
        )
        .expect("spawn cat");
        let payload: &[u8] =
            b"\x00\x01\xff\xfe{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\"}\r\n";
        {
            let mut stdin = child.stdin.take().expect("stdin");
            stdin.write_all(payload).expect("write stdin");
        }
        let mut out_bytes = Vec::new();
        {
            let mut stdout = child.stdout.take().expect("stdout");
            stdout.read_to_end(&mut out_bytes).expect("read stdout");
        }
        let cat_status = child.wait().expect("wait cat");
        assert!(cat_status.success());
        assert_eq!(
            out_bytes, payload,
            "raw binary + JSON-RPC stdio bytes must pass through unaltered"
        );
    }
}

#[test]
fn cli_m3_sandbox_run_and_secret_run_sandbox_flight_parsing_and_dry_run() {
    use broomie_core::monitor::{McpCapabilityTag, McpDeclaredCapabilityProfile};
    use broomie_core::platform::{SandboxOs, SandboxPolicy, SandboxPolicyRequest, StandardPaths};
    use broomie_core::{
        capture_pre_session_flight_checkpoint, sandbox_capability_from_mcp_profile,
    };

    use crate::commands::command_supports_update_notice;
    use crate::commands::sandbox_run::run_sandbox_run;

    // 1. Parse `broomie sandbox-run` with all flags.
    let parsed = Cli::try_parse_from([
        "broomie",
        "--json",
        "sandbox-run",
        "--allow-read",
        "/tmp/readonly-data",
        "--allow-write",
        "/tmp/writable-out",
        "--flight",
        "--dry-run",
        "--",
        "echo",
        "hello",
    ])
    .expect("parse sandbox-run");
    assert!(parsed.json);
    assert!(!command_supports_update_notice(&parsed));
    match parsed.command {
        Some(Commands::SandboxRun(ref args)) => {
            assert_eq!(args.allow_read, vec![PathBuf::from("/tmp/readonly-data")]);
            assert_eq!(args.allow_write, vec![PathBuf::from("/tmp/writable-out")]);
            assert!(args.flight);
            assert!(args.dry_run);
            assert_eq!(args.command, vec!["echo", "hello"]);
        }
        other => panic!("unexpected command: {other:?}"),
    }

    // 2. Parse `broomie secret-run --sandbox --flight --redact-output`.
    let parsed_secret = Cli::try_parse_from([
        "broomie",
        "secret-run",
        "--service",
        "broomie.mcp.github",
        "--key",
        "GITHUB_TOKEN",
        "--sandbox",
        "--flight",
        "--redact-output",
        "--allow-read",
        "/tmp/ro",
        "--",
        "npx",
        "-y",
        "@modelcontextprotocol/server-github",
    ])
    .expect("parse secret-run --sandbox --flight --redact-output");
    match parsed_secret.command {
        Some(Commands::SecretRun(ref args)) => {
            assert!(args.sandbox);
            assert!(args.flight);
            assert!(args.redact_output);
            assert_eq!(args.allow_read, vec![PathBuf::from("/tmp/ro")]);
            assert_eq!(
                args.command,
                vec!["npx", "-y", "@modelcontextprotocol/server-github"]
            );
        }
        other => panic!("unexpected command: {other:?}"),
    }

    // 3. Dry-run JSON output deserializes cleanly.
    let dry_cli = Cli::try_parse_from([
        "broomie",
        "sandbox-run",
        "--dry-run",
        "--flight",
        "--json",
        "--",
        "echo",
        "sandbox-dry-run",
    ])
    .expect("parse dry-run");
    let Some(Commands::SandboxRun(dry_args)) = dry_cli.command else {
        panic!("expected SandboxRun");
    };
    let mut buf = Vec::new();
    let status = run_sandbox_run(dry_args, true, &mut buf).expect("sandbox-run --dry-run");
    assert!(status.success());
    let parsed_json: serde_json::Value =
        serde_json::from_slice(&buf).expect("valid dry-run JSON output");
    assert_eq!(parsed_json["dry_run"], serde_json::Value::Bool(true));
    assert_eq!(
        parsed_json["flight_checkpoint_enabled"],
        serde_json::Value::Bool(true)
    );
    assert!(parsed_json["plan"]["policy"]["denied_paths"].is_array());

    // 4. `McpDeclaredCapabilityProfile` bridges cleanly into `SandboxPolicy`.
    let mcp_profile = McpDeclaredCapabilityProfile {
        server_id: "srv-docs".to_string(),
        server_name: "docs".to_string(),
        entrypoint_patterns: vec!["mcp-docs".to_string()],
        capabilities: vec![McpCapabilityTag::ReadOnly, McpCapabilityTag::FilesystemRead],
        allowed_paths: vec![PathBuf::from("/home/alice/knowledge")],
        allow_public_network: false,
        allow_shell_spawn: false,
        is_read_only: true,
    };
    let cap_in = sandbox_capability_from_mcp_profile(&mcp_profile);
    assert!(cap_in.is_read_only);
    let policy = SandboxPolicy::from_request(
        &SandboxPolicyRequest {
            cwd: PathBuf::from("/home/alice/repo"),
            home_dir: PathBuf::from("/home/alice"),
            temp_dir: PathBuf::from("/tmp"),
            allow_read: Vec::new(),
            allow_write: Vec::new(),
            capability_profiles: vec![cap_in],
            include_git_worktree_root: false,
            deny_network: true,
        },
        SandboxOs::Linux,
    )
    .expect("build policy with MCP capability profile");
    assert!(policy.permits_read(std::path::Path::new("/home/alice/knowledge/readme.md")));
    assert!(!policy.permits_write(std::path::Path::new("/home/alice/knowledge/readme.md")));
    assert!(!policy.permits_read(std::path::Path::new("/home/alice/.ssh/id_rsa")));

    // 5. Pre-session CoW Agent Flight Recorder checkpoint captures workspace files cleanly.
    let tmp = tempfile::tempdir().expect("flight tempdir");
    let fake_home = tmp.path().join("home");
    let ws = fake_home.join("project");
    std::fs::create_dir_all(&ws).expect("mkdir ws");
    std::fs::write(ws.join("app.rs"), "fn main() {}\n").expect("write app.rs");
    let std_paths = StandardPaths::for_home(fake_home);
    let summary = capture_pre_session_flight_checkpoint(
        &std_paths,
        &ws,
        "sandbox-run",
        &["claude".to_string(), "--full-auto".to_string()],
    )
    .expect("capture pre-session flight checkpoint");
    assert!(summary.session_id.starts_with("flight-sandbox-run-"));
    assert_eq!(summary.checkpoint_file_count, 1);
}

#[test]
fn cli_m3_secret_run_redact_output_and_mcp_guard_flag_parsing() {
    use crate::cli::{Cli, Commands, SecretRunArgs};
    use crate::commands::secret_run::run_secret_run_with_backend;
    use broomie_core::platform::KeychainBackend;

    let parsed = Cli::try_parse_from([
        "broomie",
        "secret-run",
        "--service",
        "broomie.mcp.test",
        "--key",
        "API_TOKEN",
        "--redact-output",
        "--",
        "true",
    ])
    .expect("parse secret-run --redact-output");
    match parsed.command {
        Some(Commands::SecretRun(a)) => assert!(a.redact_output),
        other => panic!("unexpected command: {other:?}"),
    }

    let parsed_guard = Cli::try_parse_from([
        "broomie",
        "mcp-guard",
        "--pin",
        "github",
        "--pin-file",
        "/tmp/pins.json",
        "--block-toxic-flow",
        "--audit",
        "--dry-run",
        "--",
        "node",
        "srv.js",
    ])
    .expect("parse mcp-guard");
    match parsed_guard.command {
        Some(Commands::McpGuard(g)) => {
            assert_eq!(g.pin, "github");
            assert!(g.pin_file.is_some());
            assert!(g.block_toxic_flow);
            assert!(g.audit);
            assert!(g.dry_run);
            assert_eq!(g.command, vec!["node", "srv.js"]);
        }
        other => panic!("unexpected command: {other:?}"),
    }

    let keychain = broomie_core::platform::MockKeychainBackend::new();
    keychain
        .set_secret("broomie.mcp.test", "API_TOKEN", "tok_m3_redact_987654")
        .expect("seed mock keychain");
    let redact_args = SecretRunArgs {
        service: "broomie.mcp.test".to_string(),
        key: "API_TOKEN".to_string(),
        env_var: None,
        sandbox: false,
        flight: false,
        allow_read: Vec::new(),
        allow_write: Vec::new(),
        redact_output: true,
        command: vec!["true".to_string()],
    };
    let status = run_secret_run_with_backend(redact_args, &keychain).expect("run redacted");
    assert!(status.success());
}

#[tokio::test]
async fn cli_v12_plan_backward_compat_and_verify_apply() {
    use broomie_core::storage::StorageDb;
    use broomie_core::{
        DeletionMode, PROPOSAL_DEFAULT_TTL_SECS, RealCoreBackend, ScanProfile, build_cleanup_plan,
        build_signed_cleanup_proposal, clean_item_from_hygiene_path, ensure_proposal_device_key,
        proposal_to_storage_record,
    };

    let mock = mock_backend();

    // 1. Existing `broomie plan` flags remain 100% backward-compatible when subcommand is None
    let cli_legacy = Cli::try_parse_from([
        "broomie",
        "plan",
        "--profile",
        "dev",
        "--mode",
        "dry-run",
        "--json",
    ])
    .expect("parse legacy plan");
    assert!(!crate::commands::command_supports_update_notice(
        &cli_legacy
    ));
    let mut out_legacy = Vec::new();
    execute_cli(cli_legacy, mock.clone(), &mut out_legacy)
        .await
        .expect("run legacy plan");
    let legacy_json: serde_json::Value = serde_json::from_slice(&out_legacy).expect("valid json");
    assert_eq!(legacy_json["profile"], "Dev");
    assert_eq!(legacy_json["deletion_mode"], "DryRun");

    // 2. RealCoreBackend Signed Proposal Verify & Apply (including tamper detection & confirmation)
    let tmp = tempfile::tempdir().expect("tempdir");
    let home = tmp.path().join("home");
    let target_file = home.join(".cache/thumbnails/test_item.bin");
    std::fs::create_dir_all(target_file.parent().expect("parent")).expect("mkdir");
    std::fs::write(&target_file, b"cache-bytes").expect("write cache");

    let paths = StandardPaths::for_home(home);
    ensure_proposal_device_key(&paths).expect("proposal device key");
    let mut item = clean_item_from_hygiene_path(&target_file, false);
    item.selected_by_default = true;
    item.size_bytes = 11;
    let plan = build_cleanup_plan(ScanProfile::Quick, DeletionMode::Trash, vec![item])
        .expect("build cleanup plan");
    let proposal = build_signed_cleanup_proposal(
        &paths,
        plan,
        DeletionMode::Trash,
        "broomie_core",
        "Test signed proposal",
        PROPOSAL_DEFAULT_TTL_SECS,
    )
    .expect("build signed proposal");
    {
        let db = StorageDb::open(&paths.broomie_telemetry_db()).expect("open telemetry db");
        let rec = proposal_to_storage_record(&proposal, "pending").expect("record");
        db.upsert_signed_cleanup_proposal(&rec)
            .expect("persist proposal");
    }

    let real_backend: Arc<dyn CoreBackend> =
        Arc::new(RealCoreBackend::new_with_paths(paths.clone()).expect("real backend"));

    let proposal_path = tmp.path().join("proposal.json");
    std::fs::write(
        &proposal_path,
        serde_json::to_vec_pretty(&proposal).expect("serialize proposal"),
    )
    .expect("write proposal file");

    // Verify via URI from DB
    let cli_verify_uri =
        Cli::try_parse_from(["broomie", "plan", "verify", &proposal.uri, "--json"])
            .expect("parse plan verify uri");
    let mut out_verify_uri = Vec::new();
    execute_cli(cli_verify_uri, real_backend.clone(), &mut out_verify_uri)
        .await
        .expect("verify uri");
    let v_uri: serde_json::Value = serde_json::from_slice(&out_verify_uri).expect("json");
    assert_eq!(v_uri["status"], "verified");
    assert_eq!(v_uri["mac_verified"], true);
    assert_eq!(v_uri["can_apply"], true);

    // Tampered proposal file must fail verification and fail closed on apply
    let mut tampered = proposal.clone();
    tampered.summary = "TAMPERED SUMMARY".to_string();
    let tampered_path = tmp.path().join("tampered.json");
    std::fs::write(
        &tampered_path,
        serde_json::to_vec_pretty(&tampered).expect("serialize tampered"),
    )
    .expect("write tampered");

    let cli_verify_bad = Cli::try_parse_from([
        "broomie",
        "plan",
        "verify",
        tampered_path.to_str().expect("utf8"),
        "--json",
    ])
    .expect("parse plan verify tampered");
    let mut out_bad = Vec::new();
    execute_cli(cli_verify_bad, real_backend.clone(), &mut out_bad)
        .await
        .expect("verify tampered outputs status");
    let v_bad: serde_json::Value = serde_json::from_slice(&out_bad).expect("json");
    assert_eq!(v_bad["status"], "hash_mismatch");
    assert_eq!(v_bad["can_apply"], false);

    let cli_apply_bad = Cli::try_parse_from([
        "broomie",
        "plan",
        "apply",
        tampered_path.to_str().expect("utf8"),
        "-y",
    ])
    .expect("parse apply tampered");
    let mut out_apply_bad = Vec::new();
    let err = execute_cli_with_confirm(
        cli_apply_bad,
        real_backend.clone(),
        &ConfirmPolicy::AlwaysYes,
        &mut out_apply_bad,
    )
    .await
    .expect_err("tampered proposal apply must fail closed");
    assert!(err.to_string().contains("refusing to apply"));
    assert!(target_file.exists());

    // Non-interactive apply without -y must refuse
    let cli_apply_no_y = Cli::try_parse_from([
        "broomie",
        "plan",
        "apply",
        proposal_path.to_str().expect("utf8"),
    ])
    .expect("parse apply no-y");
    let mut out_no_y = Vec::new();
    let err_no_y = execute_cli_with_confirm(
        cli_apply_no_y,
        real_backend.clone(),
        &ConfirmPolicy::RefuseNonInteractive,
        &mut out_no_y,
    )
    .await
    .expect_err("apply without -y must refuse non-interactive");
    assert!(err_no_y.to_string().contains("refusing non-interactive"));

    // Dry-run apply succeeds without -y and leaves target file intact
    let cli_apply_dry = Cli::try_parse_from([
        "broomie",
        "plan",
        "apply",
        &proposal.uri,
        "--dry-run",
        "--json",
    ])
    .expect("parse apply dry");
    let mut out_dry = Vec::new();
    execute_cli_with_confirm(
        cli_apply_dry,
        real_backend,
        &ConfirmPolicy::RefuseNonInteractive,
        &mut out_dry,
    )
    .await
    .expect("apply dry-run");
    let dry_val: serde_json::Value = serde_json::from_slice(&out_dry).expect("json");
    assert_eq!(dry_val["mode"], "DryRun");
    assert!(target_file.exists());
}

#[tokio::test]
async fn cli_v12_agents_usage_flight_audit_helper_and_worktree_commands() {
    let backend = mock_backend();

    // 1. agents usage --statusline + --harness filter
    let cli_statusline =
        Cli::try_parse_from(["broomie", "agents", "usage", "--statusline"]).expect("parse");
    assert!(!crate::commands::command_supports_update_notice(
        &cli_statusline
    ));
    let mut out_sl = Vec::new();
    execute_cli(cli_statusline, backend.clone(), &mut out_sl)
        .await
        .expect("agents usage statusline");
    let sl_text = String::from_utf8(out_sl).expect("utf8");
    assert!(sl_text.contains("$4.15"));
    assert!(sl_text.contains("cache"));

    let cli_usage_harness = Cli::try_parse_from([
        "broomie",
        "agents",
        "usage",
        "--harness",
        "nonexistent",
        "--json",
    ])
    .expect("parse");
    assert!(!crate::commands::command_supports_update_notice(
        &cli_usage_harness
    ));
    let mut out_uh = Vec::new();
    execute_cli(cli_usage_harness, backend.clone(), &mut out_uh)
        .await
        .expect("usage filtered");
    let uh_val: serde_json::Value = serde_json::from_slice(&out_uh).expect("json");
    assert_eq!(uh_val["totals"]["total_tokens"], 0);
    assert_eq!(uh_val["by_harness"].as_array().map(Vec::len), Some(0));

    // 2. agents flight (default list + rewind --dry-run + non-interactive refusal)
    let cli_flight_default =
        Cli::try_parse_from(["broomie", "agents", "flight", "--json"]).expect("parse");
    assert!(!crate::commands::command_supports_update_notice(
        &cli_flight_default
    ));
    let mut out_fl = Vec::new();
    execute_cli(cli_flight_default, backend.clone(), &mut out_fl)
        .await
        .expect("flight list");
    let fl_val: serde_json::Value = serde_json::from_slice(&out_fl).expect("json");
    assert_eq!(fl_val[0]["session_id"], "flight-claude-41002-1700000000");

    let cli_rewind_dry = Cli::try_parse_from([
        "broomie",
        "agents",
        "flight",
        "rewind",
        "flight-claude-41002-1700000000",
        "--terminate",
        "--dry-run",
        "--json",
    ])
    .expect("parse rewind dry");
    let mut out_rw_dry = Vec::new();
    execute_cli_with_confirm(
        cli_rewind_dry,
        backend.clone(),
        &ConfirmPolicy::RefuseNonInteractive,
        &mut out_rw_dry,
    )
    .await
    .expect("rewind dry-run");
    let rw_val: serde_json::Value = serde_json::from_slice(&out_rw_dry).expect("json");
    assert_eq!(rw_val["dry_run"], true);
    assert_eq!(rw_val["restored_count"], 8);

    let cli_rewind_no_y = Cli::try_parse_from([
        "broomie",
        "agents",
        "flight",
        "rewind",
        "flight-claude-41002-1700000000",
    ])
    .expect("parse rewind no-y");
    let mut out_rw_no_y = Vec::new();
    let err_rw = execute_cli_with_confirm(
        cli_rewind_no_y,
        backend.clone(),
        &ConfirmPolicy::RefuseNonInteractive,
        &mut out_rw_no_y,
    )
    .await
    .expect_err("rewind without -y must refuse non-interactive");
    assert!(err_rw.to_string().contains("refusing non-interactive"));

    // 3. audit mcp & audit secrets --filter (default verify_live == false)
    let cli_audit_mcp = Cli::try_parse_from(["broomie", "audit", "mcp", "--json"]).expect("parse");
    let mut out_mcp = Vec::new();
    execute_cli(cli_audit_mcp, backend.clone(), &mut out_mcp)
        .await
        .expect("audit mcp");
    let mcp_val: serde_json::Value = serde_json::from_slice(&out_mcp).expect("json");
    assert_eq!(mcp_val["servers"][0]["server_id"], "mock:filesystem");

    let cli_pin = Cli::try_parse_from([
        "broomie",
        "audit",
        "mcp",
        "--probe-live",
        "--pin",
        "mock:filesystem",
        "--json",
    ])
    .expect("parse pin");
    let mut out_pin = Vec::new();
    execute_cli(cli_pin, backend.clone(), &mut out_pin)
        .await
        .expect("audit mcp pin");
    let pin_val: serde_json::Value = serde_json::from_slice(&out_pin).expect("json");
    assert_eq!(pin_val["pinned"], true);
    assert_eq!(pin_val["server_id"], "mock:filesystem");

    let cli_secrets_filter = Cli::try_parse_from([
        "broomie",
        "audit",
        "secrets",
        "--filter",
        "severity == 'High' && path.contains('cursor')",
        "--json",
    ])
    .expect("parse secrets filter");
    match &cli_secrets_filter.command {
        Some(Commands::Audit(a)) => match &a.command {
            crate::cli::AuditSubcommand::Secrets {
                filter,
                verify_live,
                ..
            } => {
                assert_eq!(
                    filter.as_deref(),
                    Some("severity == 'High' && path.contains('cursor')")
                );
                assert!(!*verify_live, "--verify-live must default to false");
            }
            other => panic!("unexpected audit subcommand: {other:?}"),
        },
        other => panic!("unexpected command: {other:?}"),
    }
    let mut out_sec = Vec::new();
    execute_cli(cli_secrets_filter, backend.clone(), &mut out_sec)
        .await
        .expect("audit secrets filter");
    let sec_val: serde_json::Value = serde_json::from_slice(&out_sec).expect("json");
    assert_eq!(sec_val["high_count"], 1);

    // 4. helper {status, install, uninstall}
    let cli_helper_status =
        Cli::try_parse_from(["broomie", "helper", "status", "--json"]).expect("parse");
    let mut out_hs = Vec::new();
    execute_cli(cli_helper_status, backend.clone(), &mut out_hs)
        .await
        .expect("helper status");
    let hs_val: serde_json::Value = serde_json::from_slice(&out_hs).expect("json");
    assert_eq!(hs_val["opt_in_enabled"], false);
    assert_eq!(hs_val["service_name"], "broomie-helper.service");

    let cli_helper_inst_dry =
        Cli::try_parse_from(["broomie", "helper", "install", "--dry-run", "--json"])
            .expect("parse");
    let mut out_hi = Vec::new();
    execute_cli_with_confirm(
        cli_helper_inst_dry,
        backend.clone(),
        &ConfirmPolicy::RefuseNonInteractive,
        &mut out_hi,
    )
    .await
    .expect("helper install dry");
    let hi_val: serde_json::Value = serde_json::from_slice(&out_hi).expect("json");
    assert_eq!(hi_val["installed"], false);
    assert!(hi_val["rendered_service_template"].is_string());

    let cli_helper_inst_no_y =
        Cli::try_parse_from(["broomie", "helper", "install"]).expect("parse");
    let mut out_hi_refuse = Vec::new();
    let err_hi = execute_cli_with_confirm(
        cli_helper_inst_no_y,
        backend.clone(),
        &ConfirmPolicy::RefuseNonInteractive,
        &mut out_hi_refuse,
    )
    .await
    .expect_err("helper install without -y must refuse non-interactive");
    assert!(err_hi.to_string().contains("refusing non-interactive"));

    // 5. dev worktree-dedupe, worktree-create, worktree-prune parsing & mock dedupe execution
    let cli_wt_dedupe = Cli::try_parse_from([
        "broomie",
        "dev",
        "worktree-dedupe",
        "--repo",
        "/tmp/repo",
        "--dry-run",
        "--json",
    ])
    .expect("parse worktree-dedupe");
    let mut out_wtd = Vec::new();
    execute_cli_with_confirm(
        cli_wt_dedupe,
        backend,
        &ConfirmPolicy::RefuseNonInteractive,
        &mut out_wtd,
    )
    .await
    .expect("worktree-dedupe dry");
    let wtd_val: serde_json::Value = serde_json::from_slice(&out_wtd).expect("json");
    assert_eq!(wtd_val["dry_run"], true);
    assert_eq!(wtd_val["files_deduplicated"], 180);

    let cli_wt_create = Cli::try_parse_from([
        "broomie",
        "dev",
        "worktree-create",
        "/tmp/repo",
        "feat/agent",
        "--path",
        "/tmp/wt-agent",
    ])
    .expect("parse worktree-create");
    assert!(crate::commands::command_supports_update_notice(
        &cli_wt_create
    ));

    let cli_wt_prune = Cli::try_parse_from([
        "broomie",
        "dev",
        "worktree-prune",
        "/tmp/repo",
        "--dry-run",
        "-y",
    ])
    .expect("parse worktree-prune");
    assert!(crate::commands::command_supports_update_notice(
        &cli_wt_prune
    ));
}

#[test]
fn v13_format_confidence_tag_and_ordering() {
    use broomie_core::analyzer::RemnantConfidence;

    assert!(RemnantConfidence::Low < RemnantConfidence::Medium);
    assert!(RemnantConfidence::Medium < RemnantConfidence::High);
    assert!(RemnantConfidence::High < RemnantConfidence::Definite);

    assert_eq!(
        crate::commands::tools::format_confidence_tag(RemnantConfidence::Definite),
        "[Definite]"
    );
    assert_eq!(
        crate::commands::tools::format_confidence_tag(RemnantConfidence::High),
        "[High]"
    );
    assert_eq!(
        crate::commands::tools::format_confidence_tag(RemnantConfidence::Medium),
        "[Medium]"
    );
    assert_eq!(
        crate::commands::tools::format_confidence_tag(RemnantConfidence::Low),
        "[Low]"
    );
}

#[tokio::test]
async fn v13_monitor_locks_and_update_notice_gating() {
    let backend = mock_backend();

    let cli_tui = Cli::try_parse_from(["broomie", "monitor"]).expect("parse monitor tui");
    assert!(!crate::commands::command_supports_update_notice(&cli_tui));

    let cli_locks_human =
        Cli::try_parse_from(["broomie", "monitor", "--locks", "/tmp/sample.lock"])
            .expect("parse monitor locks");
    assert!(crate::commands::command_supports_update_notice(
        &cli_locks_human
    ));
    let mut out_human = Vec::new();
    execute_cli(cli_locks_human, backend.clone(), &mut out_human)
        .await
        .expect("monitor locks human");
    let text = String::from_utf8(out_human).expect("utf8");
    assert!(text.contains("File Locksmith Report"));
    assert!(text.contains("mock-holder"));
    assert!(text.contains("4242"));

    let cli_locks_json = Cli::try_parse_from([
        "broomie",
        "monitor",
        "--locks",
        "/tmp/sample.lock",
        "--json",
    ])
    .expect("parse monitor locks json");
    assert!(!crate::commands::command_supports_update_notice(
        &cli_locks_json
    ));
    let mut out_json = Vec::new();
    execute_cli(cli_locks_json, backend, &mut out_json)
        .await
        .expect("monitor locks json");
    let val: serde_json::Value = serde_json::from_slice(&out_json).expect("json");
    assert_eq!(val["holders"][0]["pid"], 4242);
    assert_eq!(val["holders"][0]["process_name"], "mock-holder");
}

#[tokio::test]
async fn v13_clean_and_dupes_emit_script_sh_and_ps1() {
    let backend = mock_backend();
    let tmp = tempfile::tempdir().expect("tempdir");

    let sh_path = tmp.path().join("clean_preview.sh");
    let cli_clean_sh = Cli::try_parse_from([
        "broomie",
        "clean",
        "--emit-script",
        sh_path.to_str().expect("utf8"),
        "--json",
    ])
    .expect("parse clean emit-script sh");
    assert!(!crate::commands::command_supports_update_notice(
        &cli_clean_sh
    ));
    let mut out_sh = Vec::new();
    execute_cli_with_confirm(
        cli_clean_sh,
        backend.clone(),
        &ConfirmPolicy::RefuseNonInteractive,
        &mut out_sh,
    )
    .await
    .expect("clean emit-script sh must not delete or prompt");
    let sh_json: serde_json::Value = serde_json::from_slice(&out_sh).expect("json");
    assert_eq!(sh_json["mode"], "DryRun");
    assert_eq!(sh_json["format"], "sh");
    assert!(sh_json["action_count"].as_u64().unwrap_or(0) > 0);
    let sh_body = std::fs::read_to_string(&sh_path).expect("read sh script");
    assert!(sh_body.starts_with("#!/usr/bin/env bash"));
    assert!(sh_body.contains("DRY_RUN=\"${DRY_RUN:-1}\""));

    let ps1_path = tmp.path().join("clean_perm.ps1");
    let cli_clean_ps1 = Cli::try_parse_from([
        "broomie",
        "clean",
        "--permanent",
        "--only",
        "dev.rust:cargo_cache",
        "--emit-script",
        ps1_path.to_str().expect("utf8"),
    ])
    .expect("parse clean emit-script ps1");
    let mut out_ps1 = Vec::new();
    execute_cli_with_confirm(
        cli_clean_ps1,
        backend.clone(),
        &ConfirmPolicy::RefuseNonInteractive,
        &mut out_ps1,
    )
    .await
    .expect("clean emit-script ps1");
    let ps1_human = String::from_utf8(out_ps1).expect("utf8");
    assert!(ps1_human.contains("no deletions executed"));
    let ps1_body = std::fs::read_to_string(&ps1_path).expect("read ps1 script");
    assert!(ps1_body.contains("param([switch]$Execute)"));
    assert!(ps1_body.contains("Remove-Item"));

    let dupes_sh = tmp.path().join("dupes_preview.sh");
    let cli_dupes_sh = Cli::try_parse_from([
        "broomie",
        "dupes",
        tmp.path().to_str().expect("utf8"),
        "--emit-script",
        dupes_sh.to_str().expect("utf8"),
        "--json",
    ])
    .expect("parse dupes emit-script");
    let mut out_dupes = Vec::new();
    execute_cli_with_confirm(
        cli_dupes_sh,
        backend,
        &ConfirmPolicy::RefuseNonInteractive,
        &mut out_dupes,
    )
    .await
    .expect("dupes emit-script");
    let dupes_json: serde_json::Value = serde_json::from_slice(&out_dupes).expect("json");
    assert!(dupes_json["dedupe_execution"].is_null());
    assert_eq!(
        dupes_json["emitted_script"].as_str(),
        Some(dupes_sh.to_str().expect("utf8"))
    );
    assert!(dupes_sh.exists());
}

#[tokio::test]
async fn v13_rules_import_winapp2_and_bundle_verify() {
    let backend = mock_backend();
    let tmp = tempfile::tempdir().expect("tempdir");
    let ini_path = tmp.path().join("Winapp2.ini");
    std::fs::write(
        &ini_path,
        "[BadRule *]\nDetectFile=%UserProfile%\nFileKey1=%UserProfile%\\Documents|*.*|RECURSE\nRegKey1=HKCU\\Software\\Demo\n\n[DemoApp *]\nDetectFile=%LocalAppData%\\DemoApp\nFileKey1=%LocalAppData%\\DemoApp\\Cache|*.tmp\n",
    )
    .expect("write ini");

    let cli_dry = Cli::try_parse_from([
        "broomie",
        "rules",
        "import-winapp2",
        ini_path.to_str().expect("utf8"),
        "--dry-run",
        "--json",
    ])
    .expect("parse winapp2 dry");
    assert!(!crate::commands::command_supports_update_notice(&cli_dry));
    let mut out_dry = Vec::new();
    execute_cli_with_confirm(
        cli_dry,
        backend.clone(),
        &ConfirmPolicy::RefuseNonInteractive,
        &mut out_dry,
    )
    .await
    .expect("winapp2 dry-run");
    let val_dry: serde_json::Value = serde_json::from_slice(&out_dry).expect("json");
    assert_eq!(val_dry["skipped_regkeys_count"], 1);
    assert_eq!(val_dry["imported_rules"].as_array().map(Vec::len), Some(1));
    assert!(
        !val_dry["rejected_entries"]
            .as_array()
            .expect("rejected")
            .is_empty()
    );

    let cli_no_y = Cli::try_parse_from([
        "broomie",
        "rules",
        "import-winapp2",
        ini_path.to_str().expect("utf8"),
    ])
    .expect("parse winapp2 no-y");
    assert!(crate::commands::command_supports_update_notice(&cli_no_y));
    let mut out_refuse = Vec::new();
    let err = execute_cli_with_confirm(
        cli_no_y,
        backend.clone(),
        &ConfirmPolicy::RefuseNonInteractive,
        &mut out_refuse,
    )
    .await
    .expect_err("winapp2 without -y or --dry-run must refuse");
    assert!(err.to_string().contains("refusing non-interactive"));

    let cli_yes = Cli::try_parse_from([
        "broomie",
        "rules",
        "import-winapp2",
        ini_path.to_str().expect("utf8"),
        "-y",
    ])
    .expect("parse winapp2 -y");
    let mut out_yes = Vec::new();
    execute_cli(cli_yes, backend.clone(), &mut out_yes)
        .await
        .expect("winapp2 human");
    let human_winapp = String::from_utf8(out_yes).expect("utf8");
    assert!(human_winapp.contains("Winapp2.ini Import"));

    let baseline = tmp.path().join("baseline.json");
    std::fs::write(&baseline, "{}").expect("write placeholder");
    let cli_verify_json = Cli::try_parse_from([
        "broomie",
        "bundle",
        "verify",
        baseline.to_str().expect("utf8"),
        "--json",
    ])
    .expect("parse bundle verify json");
    assert!(!crate::commands::command_supports_update_notice(
        &cli_verify_json
    ));
    let mut out_ver = Vec::new();
    execute_cli(cli_verify_json, backend.clone(), &mut out_ver)
        .await
        .expect("bundle verify json");
    let ver_json: serde_json::Value = serde_json::from_slice(&out_ver).expect("json");
    assert_eq!(ver_json["unchanged_count"], 0);

    let cli_verify_human = Cli::try_parse_from([
        "broomie",
        "bundle",
        "verify",
        baseline.to_str().expect("utf8"),
    ])
    .expect("parse bundle verify human");
    assert!(crate::commands::command_supports_update_notice(
        &cli_verify_human
    ));
    let mut out_ver_h = Vec::new();
    execute_cli(cli_verify_human, backend, &mut out_ver_h)
        .await
        .expect("bundle verify human");
    let ver_text = String::from_utf8(out_ver_h).expect("utf8");
    assert!(ver_text.contains("Machine Bundle Verify: CLEAN"));
}

#[tokio::test]
async fn v13_network_quarantine_sleep_triggers_and_hygiene_deep() {
    let backend = mock_backend();
    let tmp = tempfile::tempdir().expect("tempdir");

    // 1. Network subcommands
    for argv in [
        vec![
            "broomie",
            "network",
            "timeline",
            "--since",
            "7d",
            "--country",
            "US",
            "--json",
        ],
        vec!["broomie", "network", "anomalies", "--json"],
        vec![
            "broomie",
            "network",
            "pcap-export",
            tmp.path().join("cap.pcap").to_str().expect("utf8"),
            "--max-packets",
            "25",
            "--json",
        ],
        vec![
            "broomie",
            "network",
            "pcap-inspect",
            tmp.path().join("cap.pcap").to_str().expect("utf8"),
            "--limit",
            "10",
            "--json",
        ],
    ] {
        let cli = Cli::try_parse_from(&argv).expect("parse network");
        assert!(!crate::commands::command_supports_update_notice(&cli));
        let mut out = Vec::new();
        execute_cli(cli, backend.clone(), &mut out)
            .await
            .expect("execute network");
        let _: serde_json::Value = serde_json::from_slice(&out).expect("valid json");
    }

    // 2. Quarantine subcommands & safety gates
    for argv in [
        vec!["broomie", "quarantine", "list", "--json"],
        vec![
            "broomie",
            "quarantine",
            "scan",
            tmp.path().to_str().expect("utf8"),
            "--json",
        ],
        vec![
            "broomie",
            "quarantine",
            "restore",
            "mock-q-1",
            "--dry-run",
            "--json",
        ],
    ] {
        let cli = Cli::try_parse_from(&argv).expect("parse quarantine");
        let mut out = Vec::new();
        execute_cli_with_confirm(
            cli,
            backend.clone(),
            &ConfirmPolicy::RefuseNonInteractive,
            &mut out,
        )
        .await
        .expect("quarantine read/dry-run");
        let _: serde_json::Value = serde_json::from_slice(&out).expect("json");
    }

    let cli_q_restore_no_y =
        Cli::try_parse_from(["broomie", "quarantine", "restore", "mock-q-1"]).expect("parse");
    let mut out_q_ref = Vec::new();
    let err_qr = execute_cli_with_confirm(
        cli_q_restore_no_y,
        backend.clone(),
        &ConfirmPolicy::RefuseNonInteractive,
        &mut out_q_ref,
    )
    .await
    .expect_err("quarantine restore without -y must refuse");
    assert!(err_qr.to_string().contains("refusing non-interactive"));

    let cli_q_purge_no_y =
        Cli::try_parse_from(["broomie", "quarantine", "purge", "mock-q-1"]).expect("parse");
    let mut out_qp_ref = Vec::new();
    let err_qp = execute_cli_with_confirm(
        cli_q_purge_no_y,
        backend.clone(),
        &ConfirmPolicy::RefuseNonInteractive,
        &mut out_qp_ref,
    )
    .await
    .expect_err("quarantine purge without -y must refuse");
    assert!(err_qp.to_string().contains("refusing non-interactive"));

    let cli_q_purge_y =
        Cli::try_parse_from(["broomie", "quarantine", "purge", "mock-q-1", "-y", "--json"])
            .expect("parse");
    let mut out_qp = Vec::new();
    execute_cli(cli_q_purge_y, backend.clone(), &mut out_qp)
        .await
        .expect("quarantine purge -y");
    let qp_json: serde_json::Value = serde_json::from_slice(&out_qp).expect("json");
    assert_eq!(qp_json["entry_id"], "mock-q-1");
    assert_eq!(qp_json["purged"], true);

    // 3. Sleep subcommands & safety gates (including auto-resolving PIDs for desktop:firefox)
    let cli_sleep_list =
        Cli::try_parse_from(["broomie", "sleep", "list", "--json"]).expect("parse");
    let mut out_sl = Vec::new();
    execute_cli(cli_sleep_list, backend.clone(), &mut out_sl)
        .await
        .expect("sleep list");

    let cli_sleep_dry = Cli::try_parse_from([
        "broomie",
        "sleep",
        "sleep",
        "desktop:firefox",
        "--dry-run",
        "--json",
    ])
    .expect("parse sleep dry");
    let mut out_sd = Vec::new();
    execute_cli_with_confirm(
        cli_sleep_dry,
        backend.clone(),
        &ConfirmPolicy::RefuseNonInteractive,
        &mut out_sd,
    )
    .await
    .expect("sleep dry-run");
    let sd_json: serde_json::Value = serde_json::from_slice(&out_sd).expect("json");
    assert_eq!(sd_json["state"], "dry_run_sleep");
    assert_eq!(sd_json["suspended_pids_json"], "[1204,1205]");

    let cli_sleep_no_y = Cli::try_parse_from([
        "broomie",
        "sleep",
        "sleep",
        "desktop:firefox",
        "--pid",
        "1204",
    ])
    .expect("parse sleep no-y");
    let mut out_sn = Vec::new();
    let err_sn = execute_cli_with_confirm(
        cli_sleep_no_y,
        backend.clone(),
        &ConfirmPolicy::RefuseNonInteractive,
        &mut out_sn,
    )
    .await
    .expect_err("sleep without -y must refuse");
    assert!(err_sn.to_string().contains("refusing non-interactive"));

    let cli_wake = Cli::try_parse_from([
        "broomie",
        "sleep",
        "wake",
        "desktop:firefox",
        "-y",
        "--json",
    ])
    .expect("parse wake");
    let mut out_wk = Vec::new();
    execute_cli(cli_wake, backend.clone(), &mut out_wk)
        .await
        .expect("wake");
    let wk_json: serde_json::Value = serde_json::from_slice(&out_wk).expect("json");
    assert_eq!(wk_json["state"], "woken");

    // 4. Triggers subcommands & validation
    for argv in [
        vec!["broomie", "triggers", "list", "--json"],
        vec!["broomie", "triggers", "evaluate", "--json"],
        vec![
            "broomie",
            "triggers",
            "add",
            "--id",
            "trig-cpu-90",
            "--name",
            "High CPU",
            "--metric",
            "cpu_percent",
            "--comparator",
            "gt",
            "--threshold",
            "90",
            "--sustained-secs",
            "30",
            "--action",
            "os_notification",
            "--json",
        ],
        vec!["broomie", "triggers", "remove", "trig-cpu-90", "--json"],
    ] {
        let cli = Cli::try_parse_from(&argv).expect("parse triggers");
        let mut out = Vec::new();
        execute_cli(cli, backend.clone(), &mut out)
            .await
            .expect("execute triggers");
        let _: serde_json::Value = serde_json::from_slice(&out).expect("json");
    }

    let cli_bad_metric = Cli::try_parse_from([
        "broomie",
        "triggers",
        "add",
        "--name",
        "Bad",
        "--metric",
        "not_a_metric",
        "--threshold",
        "50",
    ])
    .expect("parse bad metric");
    let mut out_bm = Vec::new();
    assert!(
        execute_cli(cli_bad_metric, backend.clone(), &mut out_bm)
            .await
            .is_err()
    );

    // 5. Hygiene-deep subcommands & safety gates
    let dir_str = tmp.path().to_str().expect("utf8");
    for argv in [
        vec![
            "broomie",
            "hygiene-deep",
            "sanitize-names",
            dir_str,
            "--json",
        ],
        vec![
            "broomie",
            "hygiene-deep",
            "sanitize-names",
            dir_str,
            "--apply",
            "--dry-run",
            "--json",
        ],
        vec![
            "broomie",
            "hygiene-deep",
            "scan-media-elf",
            dir_str,
            "--json",
        ],
        vec![
            "broomie",
            "hygiene-deep",
            "wipe-free",
            dir_str,
            "--max-mb",
            "1",
            "--zero-fill",
            "--dry-run",
            "--json",
        ],
    ] {
        let cli = Cli::try_parse_from(&argv).expect("parse hygiene-deep");
        let mut out = Vec::new();
        execute_cli_with_confirm(
            cli,
            backend.clone(),
            &ConfirmPolicy::RefuseNonInteractive,
            &mut out,
        )
        .await
        .expect("hygiene-deep read/dry-run");
        let _: serde_json::Value = serde_json::from_slice(&out).expect("json");
    }

    let cli_wipe_no_y = Cli::try_parse_from([
        "broomie",
        "hygiene-deep",
        "wipe-free",
        dir_str,
        "--max-mb",
        "1",
    ])
    .expect("parse wipe no-y");
    let mut out_wn = Vec::new();
    let err_wn = execute_cli_with_confirm(
        cli_wipe_no_y,
        backend.clone(),
        &ConfirmPolicy::RefuseNonInteractive,
        &mut out_wn,
    )
    .await
    .expect_err("wipe-free without -y must refuse");
    assert!(err_wn.to_string().contains("refusing non-interactive"));

    let cli_wipe_y = Cli::try_parse_from([
        "broomie",
        "hygiene-deep",
        "wipe-free",
        dir_str,
        "--max-mb",
        "1",
        "-y",
    ])
    .expect("parse wipe -y");
    let mut out_wy = Vec::new();
    execute_cli(cli_wipe_y, backend, &mut out_wy)
        .await
        .expect("wipe-free -y");
    let wipe_human = String::from_utf8(out_wy).expect("utf8");
    assert!(wipe_human.contains("Wipe Free Space:"));
    assert!(wipe_human.contains("WARNING:"));
}

#[tokio::test]
async fn v14_analyze_ssh_remote_upgrade_and_ecmp_dispatch_and_validation() {
    let backend = mock_backend();

    // 1. `broomie analyze ssh://[user@]host:/path` and `ssh://[user@]host[:port]/path`
    for uri in [
        "ssh://ops@homelab.local:/var/log",
        "ssh://root@[::1]:2222/srv/data",
    ] {
        let cli = Cli::try_parse_from(["broomie", "analyze", uri, "--json"]).expect("parse ssh");
        let mut out = Vec::new();
        execute_cli(cli, backend.clone(), &mut out)
            .await
            .expect("analyze ssh");
        let val: serde_json::Value = serde_json::from_slice(&out).expect("ssh json");
        assert_eq!(val["entry_count"], 1);
    }

    // Reject option/shell injection and traversal in `ssh://`
    for bad_uri in [
        "ssh://-oProxyCommand=id:/tmp",
        "ssh://user@host;id:/tmp",
        "ssh://user@host/var/../etc",
        "ssh://user@host:0/var/log",
    ] {
        let cli = Cli::try_parse_from(["broomie", "analyze", bad_uri]).expect("parse bad ssh");
        let mut out = Vec::new();
        execute_cli(cli, backend.clone(), &mut out)
            .await
            .expect_err("bad ssh URI must fail");
    }

    // 2. `broomie upgrade --remote ...` plan, dry-run, confirmation gate, and injection rejection
    let plan_cli = Cli::try_parse_from([
        "broomie",
        "upgrade",
        "--remote",
        "ops@nas1",
        "ops@nas2:2222",
        "--pre-hook",
        "uptime",
        "--post-hook",
        "echo ok",
        "--json",
    ])
    .expect("parse remote plan");
    let mut plan_out = Vec::new();
    execute_cli_with_confirm(
        plan_cli,
        backend.clone(),
        &ConfirmPolicy::RefuseNonInteractive,
        &mut plan_out,
    )
    .await
    .expect("remote plan");
    let plan_json: serde_json::Value = serde_json::from_slice(&plan_out).expect("plan json");
    assert_eq!(plan_json["plan"]["hosts"].as_array().map(Vec::len), Some(2));
    assert!(plan_json["report"].is_null());

    // Apply without -y refuses in non-interactive mode
    let apply_no_y = Cli::try_parse_from(["broomie", "upgrade", "--remote", "ops@nas1", "--apply"])
        .expect("parse remote apply no-y");
    let mut no_y_out = Vec::new();
    let err = execute_cli_with_confirm(
        apply_no_y,
        backend.clone(),
        &ConfirmPolicy::RefuseNonInteractive,
        &mut no_y_out,
    )
    .await
    .expect_err("apply without -y must refuse");
    assert!(err.to_string().contains("refusing non-interactive"));

    // Apply with --dry-run succeeds without -y
    let apply_dry = Cli::try_parse_from([
        "broomie",
        "upgrade",
        "--remote",
        "ops@nas1",
        "--apply",
        "--dry-run",
        "--json",
    ])
    .expect("parse remote apply dry");
    let mut dry_out = Vec::new();
    execute_cli_with_confirm(
        apply_dry,
        backend.clone(),
        &ConfirmPolicy::RefuseNonInteractive,
        &mut dry_out,
    )
    .await
    .expect("remote apply dry-run");
    let dry_json: serde_json::Value = serde_json::from_slice(&dry_out).expect("dry json");
    assert_eq!(dry_json["report"]["dry_run"], true);
    assert_eq!(dry_json["report"]["succeeded_hosts"], 1);

    // Apply with -y succeeds
    let apply_yes = Cli::try_parse_from([
        "broomie", "upgrade", "--remote", "ops@nas1", "--apply", "-y", "--json",
    ])
    .expect("parse remote apply yes");
    let mut yes_out = Vec::new();
    execute_cli(apply_yes, backend.clone(), &mut yes_out)
        .await
        .expect("remote apply -y");
    let yes_json: serde_json::Value = serde_json::from_slice(&yes_out).expect("yes json");
    assert_eq!(yes_json["report"]["confirmed"], true);

    // Reject shell hook injection
    let bad_hook = Cli::try_parse_from([
        "broomie",
        "upgrade",
        "--remote",
        "ops@nas1",
        "--pre-hook",
        "sh -c id",
    ])
    .expect("parse bad hook");
    let mut bad_hook_out = Vec::new();
    execute_cli(bad_hook, backend.clone(), &mut bad_hook_out)
        .await
        .expect_err("shell interpreter hook must be rejected");

    // 3. `broomie network ecmp <TARGET>`
    let ecmp_cli = Cli::try_parse_from([
        "broomie",
        "network",
        "ecmp",
        "1.1.1.1",
        "--max-hops",
        "16",
        "--flows",
        "4",
        "--json",
    ])
    .expect("parse network ecmp");
    let mut ecmp_out = Vec::new();
    execute_cli(ecmp_cli, backend.clone(), &mut ecmp_out)
        .await
        .expect("network ecmp");
    let ecmp_json: serde_json::Value = serde_json::from_slice(&ecmp_out).expect("ecmp json");
    assert_eq!(ecmp_json["target"], "1.1.1.1");
    assert_eq!(ecmp_json["ecmp_detected"], true);
    assert_eq!(ecmp_json["distinct_path_count"], 2);

    // Reject option injection on ecmp target
    let bad_ecmp = Cli::try_parse_from(["broomie", "network", "ecmp", "--", "-oProxyCommand=id"])
        .expect("parse bad ecmp");
    let mut bad_ecmp_out = Vec::new();
    execute_cli(bad_ecmp, backend, &mut bad_ecmp_out)
        .await
        .expect_err("option injection on ecmp target must be rejected");
}

#[tokio::test]
async fn v14_status_prometheus_listener_serves_openmetrics_and_shuts_down_cleanly() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let backend = mock_backend();

    // Preserve legacy `broomie status --json`
    let status_cli = Cli::try_parse_from(["broomie", "status", "--json"]).expect("parse status");
    let mut status_out = Vec::new();
    execute_cli(status_cli, backend.clone(), &mut status_out)
        .await
        .expect("legacy status");
    let status_val: serde_json::Value = serde_json::from_slice(&status_out).expect("status json");
    assert!(status_val["health"]["score"].is_number());

    // Bind normalization check (`:9100` -> `127.0.0.1:9100`)
    assert_eq!(
        broomie_core::monitor::normalize_prometheus_bind(":9100")
            .expect("normalize :9100")
            .to_string(),
        "127.0.0.1:9100"
    );
    let parsed_prom =
        Cli::try_parse_from(["broomie", "status", "--prometheus", ":9100"]).expect("parse prom");
    assert!(matches!(
        parsed_prom.command,
        Some(Commands::Status(ref s)) if s.prometheus.as_ref().and_then(|o| o.as_deref()) == Some(":9100")
    ));
    let parsed_prom_bare =
        Cli::try_parse_from(["broomie", "status", "--prometheus"]).expect("parse bare prom");
    assert!(matches!(
        parsed_prom_bare.command,
        Some(Commands::Status(ref s)) if s.prometheus == Some(None)
    ));
    let parsed_prom_omitted = Cli::try_parse_from(["broomie", "status"]).expect("parse status");
    assert!(matches!(
        parsed_prom_omitted.command,
        Some(Commands::Status(ref s)) if s.prometheus.is_none()
    ));

    // Config fallback resolution order: CLI value > config.prometheus_bind > "127.0.0.1:9100"
    assert_eq!(
        crate::commands::status::resolve_prometheus_bind_spec(
            Some(":9200".to_string()),
            Some(":9101".to_string()),
        ),
        ":9200"
    );
    assert_eq!(
        crate::commands::status::resolve_prometheus_bind_spec(None, Some(":9101".to_string())),
        ":9101"
    );
    assert_eq!(
        crate::commands::status::resolve_prometheus_bind_spec(None, None),
        "127.0.0.1:9100"
    );

    // End-to-end `run_status` with bare `--prometheus` consumes `backend.config().prometheus_bind`.
    struct PromConfigBackend {
        inner: MockCoreBackend,
        bind: Option<String>,
    }
    impl CoreBackend for PromConfigBackend {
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
            self.inner.execute(cmd, events, cancel)
        }
        fn profile(&self) -> PlatformProfile {
            self.inner.profile()
        }
        fn config(&self) -> BroomieConfig {
            BroomieConfig {
                prometheus_bind: self.bind.clone(),
                ..self.inner.config()
            }
        }
        fn paths(&self) -> StandardPaths {
            self.inner.paths()
        }
    }

    let prom_cfg_backend: Arc<dyn CoreBackend> = Arc::new(PromConfigBackend {
        inner: MockCoreBackend::new(),
        bind: Some("invalid_config_prom_bind".to_string()),
    });
    let mut cfg_prom_out = Vec::new();
    let cfg_prom_err = execute_cli(parsed_prom_bare, prom_cfg_backend, &mut cfg_prom_out)
        .await
        .expect_err("invalid config prometheus_bind must be consumed and rejected");
    assert!(
        cfg_prom_err
            .to_string()
            .contains("invalid_config_prom_bind")
            || format!("{cfg_prom_err:?}").contains("invalid_config_prom_bind"),
        "unexpected error: {cfg_prom_err:?}"
    );

    // Serve on ephemeral localhost listener, scrape GET /metrics, cancel cleanly
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind ephemeral");
    let addr = listener.local_addr().expect("local addr");
    let cancel = CancellationToken::new();
    let cancel_srv = cancel.clone();
    let backend_srv = backend.clone();
    let srv_handle = tokio::spawn(async move {
        crate::commands::status::run_status_prometheus_on_listener(
            listener,
            60,
            &backend_srv,
            cancel_srv,
        )
        .await
    });

    let mut stream = tokio::net::TcpStream::connect(addr)
        .await
        .expect("connect metrics");
    stream
        .write_all(b"GET /metrics HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .await
        .expect("write http");
    let mut resp = String::new();
    stream.read_to_string(&mut resp).await.expect("read http");
    assert!(resp.starts_with("HTTP/1.1 200 OK"));
    assert!(resp.contains("broomie_cpu_usage_percent"));
    assert!(resp.contains("broomie_health_score"));
    assert!(resp.contains("# EOF"));

    cancel.cancel();
    let srv_res = tokio::time::timeout(std::time::Duration::from_secs(3), srv_handle)
        .await
        .expect("server shuts down within 3s")
        .expect("join ok");
    srv_res.expect("prometheus server exited cleanly");
}

#[tokio::test]
async fn v14_smart_story_trim_bench_rma_bundle_and_evacuate() {
    let backend = mock_backend();
    let tmp = tempfile::tempdir().expect("tempdir");

    // Legacy `broomie smart --json` still works
    let legacy_cli = Cli::try_parse_from(["broomie", "smart", "--json"]).expect("parse smart");
    let mut legacy_out = Vec::new();
    execute_cli(legacy_cli, backend.clone(), &mut legacy_out)
        .await
        .expect("smart");
    let legacy_val: serde_json::Value = serde_json::from_slice(&legacy_out).expect("smart json");
    assert!(legacy_val["reports"].is_array());

    // `broomie smart story --json`
    let story_cli =
        Cli::try_parse_from(["broomie", "smart", "story", "--json"]).expect("parse smart story");
    let mut story_out = Vec::new();
    execute_cli(story_cli, backend.clone(), &mut story_out)
        .await
        .expect("smart story");
    let story_val: serde_json::Value = serde_json::from_slice(&story_out).expect("story json");
    assert_eq!(story_val.as_array().map(Vec::len), Some(1));

    // `broomie smart trim-bench --json`
    let trim_cli = Cli::try_parse_from(["broomie", "smart", "trim-bench", "--json"])
        .expect("parse trim-bench");
    let mut trim_out = Vec::new();
    execute_cli(trim_cli, backend.clone(), &mut trim_out)
        .await
        .expect("trim-bench");
    let trim_val: serde_json::Value = serde_json::from_slice(&trim_out).expect("trim json");
    assert_eq!(trim_val["trim_supported"], true);

    // `broomie smart rma-bundle <OUT> --json`
    let rma_out_path = tmp.path().join("rma.zip");
    let rma_cli = Cli::try_parse_from([
        "broomie",
        "smart",
        "rma-bundle",
        rma_out_path.to_str().expect("utf8"),
        "--json",
    ])
    .expect("parse rma-bundle");
    let mut rma_out = Vec::new();
    execute_cli(rma_cli, backend.clone(), &mut rma_out)
        .await
        .expect("rma-bundle");
    let rma_val: serde_json::Value = serde_json::from_slice(&rma_out).expect("rma json");
    assert_eq!(rma_val["device_count"], 1);

    // `broomie smart evacuate`: refuses without -y, succeeds with --dry-run and -y
    let src_dir = tmp.path().join("src_mount");
    let dst_dir = tmp.path().join("dst_mount");
    std::fs::create_dir_all(&src_dir).expect("mkdir src");
    std::fs::create_dir_all(&dst_dir).expect("mkdir dst");

    let evac_no_y = Cli::try_parse_from([
        "broomie",
        "smart",
        "evacuate",
        "--source",
        src_dir.to_str().expect("utf8"),
        "--dest",
        dst_dir.to_str().expect("utf8"),
    ])
    .expect("parse evacuate no-y");
    let mut evac_no_y_out = Vec::new();
    let err = execute_cli_with_confirm(
        evac_no_y,
        backend.clone(),
        &ConfirmPolicy::RefuseNonInteractive,
        &mut evac_no_y_out,
    )
    .await
    .expect_err("evacuate without -y must refuse");
    assert!(err.to_string().contains("refusing non-interactive"));

    let evac_dry = Cli::try_parse_from([
        "broomie",
        "smart",
        "evacuate",
        "--source",
        src_dir.to_str().expect("utf8"),
        "--dest",
        dst_dir.to_str().expect("utf8"),
        "--dry-run",
        "--json",
    ])
    .expect("parse evacuate dry");
    let mut evac_dry_out = Vec::new();
    execute_cli_with_confirm(
        evac_dry,
        backend.clone(),
        &ConfirmPolicy::RefuseNonInteractive,
        &mut evac_dry_out,
    )
    .await
    .expect("evacuate dry-run");
    let evac_val: serde_json::Value = serde_json::from_slice(&evac_dry_out).expect("evac json");
    assert_eq!(evac_val["dry_run"], true);
    assert_eq!(evac_val["files_copied"], 1);
}

#[tokio::test]
async fn v14_recover_stage_a_b_c_subcommands_and_unlock_secret_hygiene() {
    let backend = mock_backend();
    let tmp = tempfile::tempdir().expect("tempdir");

    // 1. `recover ddrescue` with --domain-map, --allocated-only, --fill-mode, --thermal-pause
    let img_out = tmp.path().join("rescue.img");
    let dom_map = tmp.path().join("domain.map");
    let dd_cli = Cli::try_parse_from([
        "broomie",
        "recover",
        "ddrescue",
        "./failing.img",
        "--out",
        img_out.to_str().expect("utf8"),
        "--domain-map",
        dom_map.to_str().expect("utf8"),
        "--allocated-only",
        "--fill-mode",
        "BROOMIE_BAD",
        "--thermal-pause",
        "54",
        "--dry-run",
        "--json",
    ])
    .expect("parse recover ddrescue");
    let mut dd_out = Vec::new();
    execute_cli_with_confirm(
        dd_cli,
        backend.clone(),
        &ConfirmPolicy::RefuseNonInteractive,
        &mut dd_out,
    )
    .await
    .expect("recover ddrescue dry-run");
    let dd_val: serde_json::Value = serde_json::from_slice(&dd_out).expect("dd json");
    assert_eq!(dd_val["ddrescue"], true);
    assert_eq!(dd_val["options"]["use_allocated_domain_from_fs"], true);
    assert_eq!(dd_val["options"]["fill_mode_marker"], "BROOMIE_BAD");
    assert_eq!(dd_val["options"]["thermal_pause_celsius"], 54);

    // 2. `recover repair-mp4` / `untrunc` --strategy
    for (cmd_name, strategy_arg, expected_variant) in [
        ("repair-mp4", "strict", "StrictSequential"),
        ("untrunc", "interleaved", "InterleavedAvScan"),
        ("repair-mp4", "headerless", "MdatHeaderlessRecovery"),
    ] {
        let mp4_cli = Cli::try_parse_from([
            "broomie",
            "recover",
            cmd_name,
            "--broken",
            "b.mp4",
            "--reference",
            "r.mp4",
            "--out",
            "o.mp4",
            "--strategy",
            strategy_arg,
            "--dry-run",
            "--json",
        ])
        .expect("parse repair-mp4 strategy");
        let mut mp4_out = Vec::new();
        execute_cli(mp4_cli, backend.clone(), &mut mp4_out)
            .await
            .expect("repair-mp4 strategy");
        let mp4_val: serde_json::Value = serde_json::from_slice(&mp4_out).expect("mp4 json");
        assert_eq!(mp4_val["strategy_used"], expected_variant);
    }

    // 3. `recover macb <SOURCE>`
    let macb_cli = Cli::try_parse_from(["broomie", "recover", "macb", "mock-session-1", "--json"])
        .expect("parse macb");
    let mut macb_out = Vec::new();
    execute_cli(macb_cli, backend.clone(), &mut macb_out)
        .await
        .expect("macb");
    let macb_val: serde_json::Value = serde_json::from_slice(&macb_out).expect("macb json");
    assert_eq!(macb_val["report"]["total_events"], 1);
    assert!(
        macb_val["mactime_csv"]
            .as_str()
            .is_some_and(|s| !s.is_empty())
    );

    // 4. `recover search <SOURCE> --pattern ...`
    let search_cli = Cli::try_parse_from([
        "broomie",
        "recover",
        "search",
        "./disk.img",
        "--pattern",
        "SECRET_TOKEN",
        "--regex",
        "-i",
        "--json",
    ])
    .expect("parse recover search");
    let mut search_out = Vec::new();
    execute_cli(search_cli, backend.clone(), &mut search_out)
        .await
        .expect("recover search");
    let search_val: serde_json::Value = serde_json::from_slice(&search_out).expect("search json");
    assert_eq!(search_val["hits"][0]["pattern"], "SECRET_TOKEN");

    // 5. `recover snapper diff/rollback`
    let diff_cli = Cli::try_parse_from([
        "broomie", "recover", "snapper", "diff", "--config", "root", "10", "11", "--json",
    ])
    .expect("parse snapper diff");
    let mut diff_out = Vec::new();
    execute_cli(diff_cli, backend.clone(), &mut diff_out)
        .await
        .expect("snapper diff");
    let diff_val: serde_json::Value = serde_json::from_slice(&diff_out).expect("diff json");
    assert_eq!(diff_val["modified_count"], 1);

    let rb_no_y = Cli::try_parse_from([
        "broomie", "recover", "snapper", "rollback", "--config", "root", "10",
    ])
    .expect("parse snapper rollback no-y");
    let mut rb_no_y_out = Vec::new();
    execute_cli_with_confirm(
        rb_no_y,
        backend.clone(),
        &ConfirmPolicy::RefuseNonInteractive,
        &mut rb_no_y_out,
    )
    .await
    .expect_err("snapper rollback without -y must refuse");

    let rb_dry = Cli::try_parse_from([
        "broomie",
        "recover",
        "snapper",
        "rollback",
        "--config",
        "root",
        "10",
        "--dry-run",
        "--json",
    ])
    .expect("parse snapper rollback dry");
    let mut rb_dry_out = Vec::new();
    execute_cli_with_confirm(
        rb_dry,
        backend.clone(),
        &ConfirmPolicy::RefuseNonInteractive,
        &mut rb_dry_out,
    )
    .await
    .expect("snapper rollback dry");
    let rb_val: serde_json::Value = serde_json::from_slice(&rb_dry_out).expect("rb json");
    assert_eq!(rb_val["dry_run"], true);

    // 6. `recover unlock` rejects CLI secret flags and never echoes stdin secret
    assert!(
        Cli::try_parse_from([
            "broomie",
            "recover",
            "unlock",
            "luks.img",
            "--passphrase",
            "leak"
        ])
        .is_err(),
        "CLI must never accept secrets as CLI args"
    );
    let secret = "super-secret-unlock-passphrase-99";
    let unlock_cli = Cli::try_parse_from([
        "broomie",
        "recover",
        "unlock",
        "./luks.img",
        "--kind",
        "luks2",
        "--passphrase-stdin",
        "--json",
    ])
    .expect("parse recover unlock");
    let mut unlock_out = Vec::new();
    execute_cli_with_policies(
        unlock_cli,
        backend.clone(),
        &ConfirmPolicy::RefuseNonInteractive,
        &PasswordPolicy::from_stdin(secret),
        &mut unlock_out,
    )
    .await
    .expect("recover unlock");
    let unlock_text = String::from_utf8(unlock_out.clone()).expect("utf8");
    assert!(!unlock_text.contains(secret), "secret leaked in CLI output");
    let unlock_val: serde_json::Value = serde_json::from_slice(&unlock_out).expect("unlock json");
    assert_eq!(unlock_val["info"]["read_only"], true);

    // 6b. `recover unlock` with mismatched `--kind` closes the unlocked session immediately and errors
    let recorded_unlock = Arc::new(NativePromptMockBackend::new(backend.profile()));
    let mismatch_cli = Cli::try_parse_from([
        "broomie",
        "recover",
        "unlock",
        "./luks.img",
        "--kind",
        "bitlocker",
        "--passphrase-stdin",
        "--scan",
    ])
    .expect("parse recover unlock mismatch");
    let mut mismatch_out = Vec::new();
    let mismatch_err = execute_cli_with_policies(
        mismatch_cli,
        recorded_unlock.clone(),
        &ConfirmPolicy::RefuseNonInteractive,
        &PasswordPolicy::from_stdin(secret),
        &mut mismatch_out,
    )
    .await
    .expect_err("mismatched --kind must error");
    assert!(
        mismatch_err.to_string().contains("mismatch"),
        "expected mismatch error, got: {mismatch_err}"
    );
    assert!(
        !String::from_utf8_lossy(&mismatch_out).contains(secret),
        "secret must never leak on mismatch error"
    );
    let dispatched = recorded_unlock.take_commands();
    assert!(
        dispatched
            .iter()
            .any(|c| matches!(c, CoreCommand::UnlockEncryptedVolume { .. })),
        "expected UnlockEncryptedVolume dispatch"
    );
    assert!(
        dispatched
            .iter()
            .any(|c| matches!(c, CoreCommand::CloseUnlockedVolume { .. })),
        "expected immediate CloseUnlockedVolume on kind mismatch"
    );
    assert!(
        !dispatched
            .iter()
            .any(|c| matches!(c, CoreCommand::StartRecoveryScan { .. })),
        "must not start recovery scan after kind mismatch"
    );

    // 7. `recover acr-stitch`
    let acr_dir = tmp.path().join("acr_out");
    let acr_cli = Cli::try_parse_from([
        "broomie",
        "recover",
        "acr-stitch",
        "./gopro.img",
        "--out",
        acr_dir.to_str().expect("utf8"),
        "--include-lrv",
        "--dry-run",
        "--json",
    ])
    .expect("parse acr-stitch");
    let mut acr_out = Vec::new();
    execute_cli_with_confirm(
        acr_cli,
        backend.clone(),
        &ConfirmPolicy::RefuseNonInteractive,
        &mut acr_out,
    )
    .await
    .expect("acr-stitch dry-run");
    let acr_val: serde_json::Value = serde_json::from_slice(&acr_out).expect("acr json");
    assert_eq!(acr_val["dry_run"], true);
    assert_eq!(acr_val["video_frames_stitched"], 120);

    // 8. `recover raid-scan`
    let raid_cli = Cli::try_parse_from([
        "broomie",
        "recover",
        "raid-scan",
        "--level",
        "raid5",
        "--disk",
        "disk0.img",
        "--disk",
        "missing",
        "--disk",
        "disk2.img",
        "--json",
    ])
    .expect("parse raid-scan");
    let mut raid_out = Vec::new();
    execute_cli(raid_cli, backend, &mut raid_out)
        .await
        .expect("raid-scan");
    let raid_val: serde_json::Value = serde_json::from_slice(&raid_out).expect("raid json");
    assert_eq!(raid_val["inspection"]["level"], "Raid5");
    assert_eq!(raid_val["inspection"]["degraded"], true);
    assert_eq!(raid_val["inspection"]["reconstructable"], true);
    assert_eq!(
        raid_val["inspection"]["missing_member_slots"],
        serde_json::json!([1])
    );
    assert!(raid_val["scan_result"].is_object());
}

#[tokio::test]
async fn manpage_command_is_deterministic_and_documents_all_sections_and_subcommands() {
    use clap::CommandFactory;

    let backend = mock_backend();
    let cli_a = Cli::try_parse_from(["broomie", "manpage"]).expect("parse manpage");
    assert!(
        !crate::commands::command_supports_update_notice(&cli_a),
        "broomie manpage must never emit update notices"
    );
    let mut out_a = Vec::new();
    execute_cli(cli_a, backend.clone(), &mut out_a)
        .await
        .expect("execute manpage a");

    let cli_b = Cli::try_parse_from(["broomie", "manpage"]).expect("parse manpage b");
    let mut out_b = Vec::new();
    execute_cli(cli_b, backend, &mut out_b)
        .await
        .expect("execute manpage b");

    assert_eq!(out_a, out_b, "manpage output must be byte-identical");

    let text = String::from_utf8(out_a).expect("valid utf8 manpage");
    let expected_th = format!(
        ".TH BROOMIE 1 \"\" \"broomie {}\" \"User Commands\"",
        env!("CARGO_PKG_VERSION")
    );
    assert!(
        text.contains(&expected_th),
        "missing expected .TH header {expected_th}"
    );
    let expected_ver = format!("broomie {}", env!("CARGO_PKG_VERSION"));
    assert!(
        text.contains(&expected_ver),
        "manpage should report version {expected_ver}"
    );

    for section in [
        ".SH NAME",
        ".SH SYNOPSIS",
        ".SH DESCRIPTION",
        ".SH OPTIONS",
        ".SH COMMANDS",
        ".SH ENVIRONMENT",
        ".SH FILES",
        ".SH \"SEE ALSO\"",
        ".SH LICENSE",
    ] {
        assert!(text.contains(section), "missing roff section {section}");
    }

    for sub in Cli::command().get_subcommands() {
        if sub.is_hide_set() {
            continue;
        }
        let needle = format!("broomie {}", sub.get_name().replace('-', "\\-"));
        assert!(
            text.contains(&needle),
            "manpage missing top-level subcommand {needle}"
        );
        for child in sub.get_subcommands() {
            if child.is_hide_set() {
                continue;
            }
            let child_needle = format!(
                "broomie {} {}",
                sub.get_name().replace('-', "\\-"),
                child.get_name().replace('-', "\\-")
            );
            assert!(
                text.contains(&child_needle),
                "manpage missing 2nd-level subcommand {child_needle}"
            );
        }
    }
    for key_opt in [
        r"\-\-json",
        r"\-\-dry\-run",
        r"\-\-emit\-script",
        r"\-\-prometheus",
        r"\-\-remote",
    ] {
        assert!(
            text.contains(key_opt),
            "manpage missing subcommand option {key_opt}"
        );
    }
}

#[tokio::test]
async fn cli01_dry_run_and_emit_script_enforce_safety_guard_and_active_pid_without_db_writes() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let paths = StandardPaths::for_home(tmp.path().to_path_buf());
    std::fs::create_dir_all(&paths.config_dir).expect("mkdir config");
    let cache_dir = paths.home.join(".cache/cli01-test");
    std::fs::create_dir_all(&cache_dir).expect("mkdir cache");
    let safe_file = cache_dir.join("safe.tmp");
    let wl_file = cache_dir.join("whitelisted.tmp");
    let active_file = cache_dir.join("active.tmp");
    std::fs::write(&safe_file, vec![1u8; 512]).expect("write safe");
    std::fs::write(&wl_file, vec![2u8; 512]).expect("write whitelisted");
    std::fs::write(&active_file, vec![3u8; 512]).expect("write active");
    std::fs::write(
        paths.config_dir.join("whitelist"),
        format!("{}\n", wl_file.display()),
    )
    .expect("write whitelist");

    let db_path = paths.broomie_telemetry_db();
    let storage = broomie_core::storage::StorageDb::open(&db_path).expect("open telemetry.db");
    let real: Arc<dyn CoreBackend> = Arc::new(
        broomie_core::RealCoreBackend::with_context(
            PlatformProfile::detect(),
            paths,
            BroomieConfig::default(),
            Some(storage),
        )
        .expect("real backend"),
    );

    let make_item =
        |id: &str, path: PathBuf, active_pids: Vec<u32>| broomie_core::cleaners::CleanItem {
            id: id.to_string(),
            cleaner_id: "test.cli01".to_string(),
            label: id.to_string(),
            path,
            allowed_root: None,
            size_bytes: 512,
            file_count: 1,
            category: broomie_core::cleaners::CleanerCategory::System,
            risk: broomie_core::cleaners::RiskLevel::Safe,
            method: broomie_core::cleaners::CleanMethod::FileDelete,
            selected_by_default: false,
            requires_elevation: None,
            active_pids,
            activity: None,
            guard_process_names: Vec::new(),
            guard_app_label: None,
            notes: None,
        };

    // 1. Protected path (/etc/passwd) must fail closed in SafetyGuard dry-run / emit-script path
    let protected_err = crate::commands::scan_clean::evaluate_dry_run_with_safety(
        &real,
        vec![make_item("bad", PathBuf::from("/etc/passwd"), Vec::new())],
        false,
    )
    .err()
    .expect("protected path must fail closed");
    assert!(
        protected_err
            .to_string()
            .to_ascii_lowercase()
            .contains("safety"),
        "expected safety error, got: {protected_err}"
    );

    // 2. Whitelisted and active-PID items must be skipped (never emitted into scriptable_items)
    let eval = crate::commands::scan_clean::evaluate_dry_run_with_safety(
        &real,
        vec![
            make_item("wl", wl_file, Vec::new()),
            make_item("active", active_file, vec![std::process::id()]),
            make_item("safe", safe_file.clone(), Vec::new()),
        ],
        false,
    )
    .expect("evaluate dry-run with safety");
    assert_eq!(eval.scriptable_items.len(), 1);
    assert_eq!(eval.scriptable_items[0].id, "safe");
    assert_eq!(eval.summary.succeeded_count, 1);
    assert_eq!(eval.summary.skipped_count, 1);
    assert_eq!(eval.summary.failed_count, 1);

    let verify_storage =
        broomie_core::storage::StorageDb::open(&db_path).expect("reopen telemetry.db");
    assert!(
        verify_storage
            .list_audit_logs(50)
            .expect("list logs")
            .is_empty(),
        "CLI dry-run / emit-script evaluation must not write SQLite audit_logs"
    );

    // 3. Emitted .ps1 TrashMove uses RecycleBin (not Remove-Item) and .sh never falls back to raw ~/.local/share/Trash/files
    let actions = broomie_core::clean_items_to_script_actions(
        &eval.scriptable_items,
        broomie_core::DeletionMode::Trash,
    );
    let ps1 = broomie_core::emit_script(broomie_core::ScriptFormat::Ps1, "CLI-01", &actions)
        .expect("emit ps1");
    assert!(ps1.contains("SendToRecycleBin"));
    assert!(!ps1.contains("Remove-Item -LiteralPath"));
    let sh = broomie_core::emit_script(broomie_core::ScriptFormat::Sh, "CLI-01", &actions)
        .expect("emit sh");
    assert!(!sh.contains("Trash/files/"));
}

#[tokio::test]
async fn cli04_agents_usage_harness_filter_clears_global_fields_and_suppresses_statusline_notice() {
    let backend = mock_backend();
    let cli = Cli::try_parse_from([
        "broomie",
        "agents",
        "usage",
        "--harness",
        "claude",
        "--statusline",
        "--json",
    ])
    .expect("parse agents usage harness statusline json");
    assert!(!crate::commands::command_supports_update_notice(&cli));

    let cli_sl_human = Cli::try_parse_from(["broomie", "agents", "usage", "--statusline"])
        .expect("parse agents usage statusline");
    assert!(
        !crate::commands::command_supports_update_notice(&cli_sl_human),
        "--statusline must suppress stderr update notices even without --json"
    );

    let mut out = Vec::new();
    execute_cli(cli, backend, &mut out)
        .await
        .expect("execute filtered statusline json");
    let val: serde_json::Value = serde_json::from_slice(&out).expect("json");
    assert!(val["rolling_window"].is_null());
    assert!(val["by_day"].is_null());
    assert_eq!(
        val["unavailable_with_harness_filter"],
        serde_json::json!(["rolling_window"])
    );
    assert!(
        val["harness_filter_note"]
            .as_str()
            .is_some_and(|s| !s.is_empty())
    );
}

#[tokio::test]
async fn cli05_recover_partitions_preserves_uris_and_standalone_unlock_closes_session() {
    let mock = NativePromptMockBackend::new(PlatformProfile::detect());
    let backend: Arc<dyn CoreBackend> = Arc::new(mock);

    let part_cli = Cli::try_parse_from([
        "broomie",
        "recover",
        "partitions",
        "unlocked://sess-42",
        "--unlocked-session",
        "sess-42",
        "--json",
    ])
    .expect("parse recover partitions unlocked uri");
    let mut part_out = Vec::new();
    execute_cli(part_cli, backend.clone(), &mut part_out)
        .await
        .expect("recover partitions");
    let part_val: serde_json::Value = serde_json::from_slice(&part_out).expect("json");
    assert_eq!(part_val["source_path"], "unlocked://sess-42");

    let unlock_cli = Cli::try_parse_from([
        "broomie",
        "recover",
        "unlock",
        "./luks.img",
        "--kind",
        "luks2",
        "--passphrase-stdin",
        "--json",
    ])
    .expect("parse standalone unlock without --scan");
    let mut unlock_out = Vec::new();
    execute_cli_with_policies(
        unlock_cli,
        backend,
        &ConfirmPolicy::RefuseNonInteractive,
        &PasswordPolicy::from_stdin("pass-cli05"),
        &mut unlock_out,
    )
    .await
    .expect("standalone unlock");
    let unlock_val: serde_json::Value = serde_json::from_slice(&unlock_out).expect("unlock json");
    assert_eq!(
        unlock_val["session_closed"], true,
        "standalone unlock without --scan must close its in-RAM session explicitly"
    );
}

#[tokio::test]
async fn cli06_cli07_cli08_dupes_script_ssh_views_and_upgrade_exit_codes() {
    let backend = mock_backend();
    let tmp = tempfile::tempdir().expect("tempdir");

    let reflink_sh = tmp.path().join("dupes_reflink.sh");
    let cli_reflink = Cli::try_parse_from([
        "broomie",
        "dupes",
        tmp.path().to_str().expect("utf8"),
        "--action",
        "reflink",
        "--emit-script",
        reflink_sh.to_str().expect("utf8"),
    ])
    .expect("parse reflink script");
    let mut out_ref = Vec::new();
    execute_cli(cli_reflink, backend.clone(), &mut out_ref)
        .await
        .expect("emit reflink script");
    let ref_body = std::fs::read_to_string(&reflink_sh).expect("read reflink script");
    assert!(ref_body.contains("cp --reflink=always"));
    assert!(ref_body.contains("broomie_reflink_dedupe"));
    assert!(ref_body.contains("DRY_RUN=\"${DRY_RUN:-1}\""));

    let hardlink_ps1 = tmp.path().join("dupes_hardlink.ps1");
    let cli_hardlink = Cli::try_parse_from([
        "broomie",
        "dupes",
        tmp.path().to_str().expect("utf8"),
        "--action",
        "hardlink",
        "--emit-script",
        hardlink_ps1.to_str().expect("utf8"),
    ])
    .expect("parse hardlink ps1");
    let mut out_hl = Vec::new();
    execute_cli(cli_hardlink, backend.clone(), &mut out_hl)
        .await
        .expect("emit hardlink ps1");
    let hl_body = std::fs::read_to_string(&hardlink_ps1).expect("read hardlink ps1");
    assert!(hl_body.contains("New-Item -ItemType HardLink"));

    let extent_sh = tmp.path().join("dupes_extent.sh");
    let cli_extent = Cli::try_parse_from([
        "broomie",
        "dupes",
        tmp.path().to_str().expect("utf8"),
        "--action",
        "extent-dedupe",
        "--emit-script",
        extent_sh.to_str().expect("utf8"),
    ])
    .expect("parse extent-dedupe script");
    let mut out_ext = Vec::new();
    execute_cli(cli_extent, backend.clone(), &mut out_ext)
        .await
        .expect_err("extent-dedupe --emit-script must fail explicitly");
    assert!(!extent_sh.exists());

    // CLI-07: analyze ssh:// respects --flat, --extensions, and --color-by
    let ssh_cli = Cli::try_parse_from([
        "broomie",
        "analyze",
        "ssh://ops@homelab.local/var/log",
        "--flat",
        "--extensions",
        "--color-by",
        "size",
        "--json",
    ])
    .expect("parse ssh flat/extensions");
    let mut out_ssh = Vec::new();
    execute_cli(ssh_cli, backend, &mut out_ssh)
        .await
        .expect("analyze ssh flat/extensions");
    let ssh_val: serde_json::Value = serde_json::from_slice(&out_ssh).expect("ssh json");
    assert_eq!(ssh_val["color_by"], "BySize");
    assert_eq!(ssh_val["entry_count"], 1);
    assert_eq!(ssh_val["target"]["host"], "homelab.local");
}

#[tokio::test]
async fn permissions_status_and_stabilize_signing_cli_and_formatting() {
    use crate::cli::PermissionsSubcommand;
    use crate::commands::command_supports_update_notice;
    use crate::commands::doctor::{DoctorReport, doctor_macos_signing_from_info, write_human};
    use crate::commands::permissions::{signing_output_from_info, write_signing_status_human};
    use broomie_core::{MacosSignatureInfo, MacosSigningKind};

    let status_cli = Cli::try_parse_from(["broomie", "permissions", "status", "--json"])
        .expect("parse permissions status --json");
    assert!(!command_supports_update_notice(&status_cli));
    let status_human_cli = Cli::try_parse_from(["broomie", "permissions", "status"])
        .expect("parse permissions status");
    assert!(command_supports_update_notice(&status_human_cli));

    let stabilize_cli = Cli::try_parse_from([
        "broomie",
        "permissions",
        "stabilize-signing",
        "--path",
        "/Applications/Broomie.app",
        "--trust-codesign",
        "--reset-tcc",
        "-y",
        "--json",
    ])
    .expect("parse permissions stabilize-signing");
    match &stabilize_cli.command {
        Some(Commands::Permissions(args)) => match &args.command {
            PermissionsSubcommand::StabilizeSigning {
                path,
                trust_codesign,
                reset_tcc,
                yes,
            } => {
                assert_eq!(
                    path.as_deref(),
                    Some(std::path::Path::new("/Applications/Broomie.app"))
                );
                assert!(*trust_codesign);
                assert!(*reset_tcc);
                assert!(*yes);
                assert!(stabilize_cli.json);
            }
            PermissionsSubcommand::Status { .. } => {
                panic!("unexpected permissions subcommand: Status")
            }
        },
        other => panic!("unexpected command: {other:?}"),
    }

    // On Linux (MockCoreBackend defaults to Linux), `permissions status --json` reports unsupported cleanly.
    let backend = mock_backend();
    if !matches!(backend.profile().os, OsKind::MacOs { .. }) {
        let mut out = Vec::new();
        execute_cli(status_cli, backend.clone(), &mut out)
            .await
            .expect("permissions status --json succeeds on non-macOS");
        let parsed: serde_json::Value =
            serde_json::from_slice(&out).expect("parse permissions status json");
        assert_eq!(parsed["supported"], false);
        assert_eq!(parsed["signing_mode"], "unsupported");
        assert_eq!(parsed["tcc_persists_across_updates"], false);

        let mut err_out = Vec::new();
        let err = execute_cli(stabilize_cli, backend.clone(), &mut err_out)
            .await
            .expect_err("stabilize-signing must reject non-macOS");
        assert!(err.to_string().contains("only supported on macOS"));
    }

    // Verify rendering across Developer ID, LocalCertificate, and AdHoc signature fixtures.
    let dev_id = MacosSignatureInfo {
        kind: MacosSigningKind::AppleDeveloperId {
            authority: "Developer ID Application: Broomie Team (ABCDE12345)".to_string(),
            team_id: Some("ABCDE12345".to_string()),
        },
        identifier: Some("dev.broomie.app".to_string()),
        designated_requirement: Some("identifier \"dev.broomie.app\" and teamid".to_string()),
        preserves_tcc_across_updates: true,
    };
    let local_cert = MacosSignatureInfo {
        kind: MacosSigningKind::LocalCertificate {
            authority: "Broomie Local Code Signing".to_string(),
            cert_sha1: Some("0123456789ABCDEF0123456789ABCDEF01234567".to_string()),
        },
        identifier: Some("dev.broomie.app".to_string()),
        designated_requirement: Some(
            "identifier \"dev.broomie.app\" and certificate leaf = H\"012345\"".to_string(),
        ),
        preserves_tcc_across_updates: true,
    };
    let adhoc = MacosSignatureInfo {
        kind: MacosSigningKind::AdHoc {
            cdhash: Some("deadbeef".to_string()),
        },
        identifier: Some("dev.broomie.app".to_string()),
        designated_requirement: Some("cdhash H\"deadbeef\"".to_string()),
        preserves_tcc_across_updates: false,
    };

    for (info, expected_mode, expected_persist) in [
        (&dev_id, "developer-id", true),
        (&local_cert, "local-certificate", true),
        (&adhoc, "adhoc", false),
    ] {
        let perm_out = signing_output_from_info(
            true,
            Some(PathBuf::from("/Applications/Broomie.app")),
            Some(info),
            None,
        );
        assert_eq!(perm_out.signing_mode, expected_mode);
        assert_eq!(perm_out.tcc_persists_across_updates, expected_persist);
        let mut buf = Vec::new();
        write_signing_status_human(&mut buf, &perm_out).expect("render permissions human");
        let text = String::from_utf8(buf).expect("utf8");
        assert!(text.contains(expected_mode));
        assert!(text.contains(&expected_persist.to_string()));

        let doc_sig = doctor_macos_signing_from_info(info);
        assert_eq!(doc_sig.signing_mode, expected_mode);
        assert_eq!(doc_sig.tcc_persists_across_updates, expected_persist);
        let report = DoctorReport {
            platform: backend.profile(),
            paths: backend.paths(),
            config_path: backend.paths().broomie_config_path(),
            config_exists: false,
            user_rules_dir: backend.paths().broomie_user_rules_dir(),
            telemetry_db: backend.paths().broomie_telemetry_db(),
            log_file: backend.paths().broomie_log_file(),
            macos_code_signing: Some(doc_sig),
            runtime_mode: None,
            config_valid: None,
            config_error: None,
            tools: None,
        };
        let mut doc_buf = Vec::new();
        write_human(&mut doc_buf, &report).expect("render doctor human");
        let doc_text = String::from_utf8(doc_buf).expect("utf8");
        assert!(doc_text.contains("macOS Code Signing"));
        assert!(doc_text.contains(expected_mode));
        assert!(doc_text.contains("tcc_persists_across_updates:"));
    }
}

#[tokio::test]
async fn history_supports_cleaner_outcome_mode_and_session_filters() {
    let backend = mock_backend();
    let cli_opt = Cli::try_parse_from([
        "broomie",
        "optimize",
        "apply",
        "opt.linux.journal_vacuum",
        "--dry-run",
    ])
    .expect("parse optimize");
    let mut dummy = Vec::new();
    if let Err(err) = execute_cli(cli_opt, backend.clone(), &mut dummy).await {
        let _ = err;
    }

    let cli_all = Cli::try_parse_from(["broomie", "history", "--limit", "20", "--json"])
        .expect("parse history all");
    let mut out_all = Vec::new();
    execute_cli(cli_all, backend.clone(), &mut out_all)
        .await
        .expect("history all");
    let all_rows: Vec<serde_json::Value> = serde_json::from_slice(&out_all).expect("json");
    assert!(!all_rows.is_empty());

    let sample = &all_rows[0];
    let cleaner = sample["cleaner_id"].as_str().expect("cleaner_id");
    let outcome = sample["outcome"].as_str().expect("outcome");
    let mode = sample["deletion_mode"].as_str().expect("deletion_mode");
    let session = sample["session_id"].as_str().expect("session_id");

    let cli_filtered = Cli::try_parse_from([
        "broomie",
        "history",
        "--cleaner",
        cleaner,
        "--outcome",
        outcome,
        "--mode",
        mode,
        "--session",
        session,
        "--json",
    ])
    .expect("parse history filtered");
    let mut out_filtered = Vec::new();
    execute_cli(cli_filtered, backend.clone(), &mut out_filtered)
        .await
        .expect("history filtered");
    let filtered_rows: Vec<serde_json::Value> =
        serde_json::from_slice(&out_filtered).expect("json");
    assert!(!filtered_rows.is_empty());
    assert!(filtered_rows.iter().all(|r| {
        r["cleaner_id"] == cleaner
            && r["outcome"] == outcome
            && r["deletion_mode"] == mode
            && r["session_id"] == session
    }));

    let cli_empty = Cli::try_parse_from([
        "broomie",
        "history",
        "--cleaner",
        "nonexistent.cleaner.xyz",
        "--json",
    ])
    .expect("parse history empty");
    let mut out_empty = Vec::new();
    execute_cli(cli_empty, backend, &mut out_empty)
        .await
        .expect("history empty");
    let empty_rows: Vec<serde_json::Value> = serde_json::from_slice(&out_empty).expect("json");
    assert!(empty_rows.is_empty());
}

#[tokio::test]
async fn cli_clean_only_elevated_dry_run_previews_instead_of_skipping() {
    let backend = mock_backend();

    let cli_json = Cli::try_parse_from([
        "broomie",
        "clean",
        "--only",
        "system.linux:journalctl",
        "--dry-run",
        "--json",
    ])
    .expect("parse clean --only --dry-run --json");
    let mut out_json = Vec::new();
    execute_cli(cli_json, backend.clone(), &mut out_json)
        .await
        .expect("clean --only elevated --dry-run --json should succeed");
    let val: serde_json::Value = serde_json::from_slice(&out_json).expect("valid json");
    let outcomes = val["outcomes"].as_array().expect("outcomes array");
    let journal = outcomes
        .iter()
        .find(|o| o["item_id"] == "system.linux:journalctl")
        .expect("journalctl outcome present");
    assert_eq!(journal["outcome"], "DryRun");
    assert_eq!(val["skipped_count"], 0);

    let cli_human = Cli::try_parse_from([
        "broomie",
        "clean",
        "--only",
        "system.linux:journalctl",
        "--dry-run",
    ])
    .expect("parse clean --only --dry-run human");
    let mut out_human = Vec::new();
    execute_cli(cli_human, backend, &mut out_human)
        .await
        .expect("clean --only elevated --dry-run human should succeed");
    let human = String::from_utf8(out_human).expect("utf8");
    assert!(human.contains("system.linux:journalctl"));
    assert!(human.contains("DryRun"));
    assert!(human.contains("succeeded: 1, skipped: 0, failed: 0"));
}

#[tokio::test]
async fn cli_uninstall_total_failure_exits_nonzero_human_and_json() {
    use broomie_core::{CleanItemOutcome, CleanSummary, DeletionMode};
    use std::future::Future;
    use std::pin::Pin;

    struct FailUninstallBackend {
        inner: Arc<dyn CoreBackend>,
    }

    impl CoreBackend for FailUninstallBackend {
        fn execute<'life0, 'async_trait>(
            &'life0 self,
            cmd: CoreCommand,
            events: mpsc::Sender<CoreEvent>,
            cancel: CancellationToken,
        ) -> Pin<Box<dyn Future<Output = Result<(), BroomieError>> + Send + 'async_trait>>
        where
            'life0: 'async_trait,
            Self: 'async_trait,
        {
            match cmd {
                CoreCommand::UninstallApp { .. } => Box::pin(async move {
                    events
                        .send(CoreEvent::CleanCompleted(CleanSummary {
                            session_id: "fail-uninstall-session".to_string(),
                            mode: DeletionMode::Trash,
                            freed_bytes: 0,
                            succeeded_count: 0,
                            failed_count: 1,
                            skipped_count: 0,
                            outcomes: vec![CleanItemOutcome {
                                item_id: "uninstall.old-editor".to_string(),
                                path: PathBuf::from("/opt/old-editor"),
                                size_bytes: 4096,
                                outcome: "Failed".to_string(),
                                error: Some("simulated uninstall permission denied".to_string()),
                            }],
                        }))
                        .await
                        .expect("send CleanCompleted");
                    Ok(())
                }),
                other => self.inner.execute(other, events, cancel),
            }
        }

        fn profile(&self) -> PlatformProfile {
            self.inner.profile()
        }

        fn config(&self) -> BroomieConfig {
            self.inner.config()
        }

        fn paths(&self) -> StandardPaths {
            self.inner.paths()
        }
    }

    let backend: Arc<dyn CoreBackend> = Arc::new(FailUninstallBackend {
        inner: mock_backend(),
    });

    let cli_json =
        Cli::try_parse_from(["broomie", "uninstall", "old-editor", "-y", "--json"]).expect("parse");
    let mut out_json = Vec::new();
    let err_json = execute_cli_with_confirm(
        cli_json,
        backend.clone(),
        &ConfirmPolicy::RefuseNonInteractive,
        &mut out_json,
    )
    .await
    .expect_err("uninstall total failure --json must return error");
    assert!(
        err_json
            .to_string()
            .contains("clean failed for all 1 attempted item")
    );
    let val: serde_json::Value = serde_json::from_slice(&out_json).expect("valid json output");
    assert_eq!(val["failed_count"], 1);
    assert_eq!(val["succeeded_count"], 0);

    let cli_human =
        Cli::try_parse_from(["broomie", "uninstall", "old-editor", "-y"]).expect("parse");
    let mut out_human = Vec::new();
    let err_human = execute_cli_with_confirm(
        cli_human,
        backend,
        &ConfirmPolicy::RefuseNonInteractive,
        &mut out_human,
    )
    .await
    .expect_err("uninstall total failure human must return error");
    assert!(
        err_human
            .to_string()
            .contains("clean failed for all 1 attempted item")
    );
    let human = String::from_utf8(out_human).expect("utf8");
    assert!(human.contains("Uninstall Summary"));
}

#[tokio::test]
async fn cli_conflicting_flags_rejected_on_analyze_status_and_audit() {
    assert!(Cli::try_parse_from(["broomie", "analyze", "--detach"]).is_ok());
    for bad in [
        vec!["broomie", "analyze", "--detach", "--top", "5"],
        vec!["broomie", "analyze", "--detach", "--large"],
        vec!["broomie", "analyze", "--detach", "--age-days", "7"],
        vec!["broomie", "analyze", "--detach", "--basis", "logical"],
        vec!["broomie", "analyze", "--detach", "--flat"],
        vec!["broomie", "analyze", "--detach", "--extensions"],
        vec!["broomie", "analyze", "--detach", "--age-matrix"],
        vec!["broomie", "analyze", "--detach", "--breakdown"],
        vec!["broomie", "analyze", "--detach", "--color-by", "mime"],
    ] {
        assert!(
            Cli::try_parse_from(&bad).is_err(),
            "expected clap conflict for {bad:?}"
        );
    }

    let backend = mock_backend();
    for bad_runtime in [
        vec!["broomie", "analyze", "--packages", "--detach"],
        vec!["broomie", "analyze", "--save-snapshot", "s1", "--detach"],
        vec![
            "broomie",
            "analyze",
            "--export-ncdu",
            "/tmp/s.json",
            "--detach",
        ],
    ] {
        let cli = Cli::try_parse_from(&bad_runtime).expect("parse runtime conflict case");
        let mut out = Vec::new();
        assert!(
            execute_cli(cli, backend.clone(), &mut out).await.is_err(),
            "expected runtime conflict rejection for {bad_runtime:?}"
        );
    }

    assert!(Cli::try_parse_from(["broomie", "status", "--prometheus"]).is_ok());
    assert!(Cli::try_parse_from(["broomie", "status", "--prometheus", "--interval", "2"]).is_ok());
    for bad in [
        vec!["broomie", "status", "--prometheus", "--json"],
        vec!["broomie", "status", "--prometheus", "--watch"],
        vec!["broomie", "status", "--prometheus", "--count", "3"],
        vec!["broomie", "status", "--prometheus", "--bandwidth"],
        vec!["broomie", "status", "--prometheus", "--packet-probe"],
        vec!["broomie", "status", "--prometheus", "--sensors"],
        vec!["broomie", "status", "--prometheus", "--boot"],
    ] {
        assert!(
            Cli::try_parse_from(&bad).is_err(),
            "expected clap conflict for {bad:?}"
        );
    }

    assert!(
        Cli::try_parse_from([
            "broomie",
            "audit",
            "secrets",
            "--fix-ssh",
            "/tmp/id_ed25519"
        ])
        .is_ok()
    );
    for bad in [
        vec![
            "broomie",
            "audit",
            "secrets",
            "--fix-ssh",
            "/tmp/id_ed25519",
            "--max-files",
            "10",
        ],
        vec![
            "broomie",
            "audit",
            "secrets",
            "--fix-ssh",
            "/tmp/id_ed25519",
            "--filter",
            "aws",
        ],
        vec![
            "broomie",
            "audit",
            "secrets",
            "--fix-ssh",
            "/tmp/id_ed25519",
            "--verify-live",
        ],
    ] {
        assert!(
            Cli::try_parse_from(&bad).is_err(),
            "expected clap conflict for {bad:?}"
        );
    }
}

#[test]
fn cli_manpage_renders_value_placeholders_and_subcommand_globals() {
    let man = crate::commands::manpage::render_manpage_roff();
    assert!(
        man.contains(r"\fB\-\-days\fR \fIDAYS\fR"),
        "value-taking option must include placeholder"
    );
    assert!(
        man.contains(r"\fBbroomie touchid\fR"),
        "touchid section missing"
    );
    assert!(
        man.contains(r"\fB\-\-dry\-run\fR"),
        "subcommand-scoped global flag missing"
    );
    assert!(
        !man.contains(r"\fBbroomie touchid help"),
        "synthetic clap help subcommand should not pollute manpage"
    );
    assert!(
        !man.contains(r"\fBbroomie help\fR"),
        "synthetic clap help subcommand should not pollute manpage"
    );
    assert!(
        man.contains(".SH \"EXIT STATUS\"") && man.contains("NO_COLOR"),
        "manpage must document EXIT STATUS codes and NO_COLOR"
    );
}

#[derive(Default)]
struct M1cBackendOverrides {
    cfg: Option<BroomieConfig>,
    outdated_nonempty: bool,
    audit_findings: bool,
    bundle_drift: bool,
    media_clean_dupe_paths: Option<(PathBuf, PathBuf)>,
}

struct M1cCaptureBackend {
    paths: StandardPaths,
    inner: MockCoreBackend,
    recorded: Arc<Mutex<Vec<CoreCommand>>>,
    overrides: M1cBackendOverrides,
}

impl M1cCaptureBackend {
    fn new(temp_home: &std::path::Path, overrides: M1cBackendOverrides) -> Self {
        let paths = StandardPaths::for_home(temp_home.to_path_buf());
        Self {
            paths,
            inner: MockCoreBackend::new(),
            recorded: Arc::new(Mutex::new(Vec::new())),
            overrides,
        }
    }

    fn take_commands(&self) -> Vec<CoreCommand> {
        let mut guard = self.recorded.lock().expect("lock recorded commands");
        std::mem::take(&mut *guard)
    }
}

impl CoreBackend for M1cCaptureBackend {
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
        self.recorded.lock().expect("record cmd").push(cmd.clone());
        match cmd {
            CoreCommand::ScanOutdatedPackages if self.overrides.outdated_nonempty => {
                Box::pin(async move {
                    let report = broomie_core::analyzer::OutdatedReport {
                        packages: vec![broomie_core::analyzer::OutdatedPackage {
                            manager: "cargo".to_string(),
                            name: "demo-tool".to_string(),
                            current_version: "1.0.0".to_string(),
                            latest_version: "1.1.0".to_string(),
                            update_command: "cargo install demo-tool".to_string(),
                        }],
                        checked_managers: vec!["cargo".to_string()],
                        duration_ms: 5,
                    };
                    drop(events.send(CoreEvent::OutdatedPackagesReady(report)).await);
                    Ok(())
                })
            }
            CoreCommand::AuditSecretHygiene { .. } if self.overrides.audit_findings => {
                Box::pin(async move {
                    let report = broomie_core::analyzer::SecretHygieneReport {
                        findings: vec![broomie_core::analyzer::SecretHygieneFinding {
                            id: "sec-1".to_string(),
                            kind: broomie_core::analyzer::SecretFindingKind::ShellHistoryToken,
                            severity: broomie_core::analyzer::SecretSeverity::High,
                            rule_id: "generic.api_key".to_string(),
                            path: PathBuf::from("/tmp/example.env"),
                            line_number: Some(1),
                            redacted_preview: "API_KEY=demo****".to_string(),
                            remediation: "Rotate credential".to_string(),
                            can_fix_permissions: false,
                        }],
                        scanned_files: 1,
                        high_count: 1,
                        medium_count: 0,
                        low_count: 0,
                    };
                    drop(
                        events
                            .send(CoreEvent::SecretHygieneReady(Box::new(report)))
                            .await,
                    );
                    Ok(())
                })
            }
            CoreCommand::VerifyMachineBundle { .. } if self.overrides.bundle_drift => {
                Box::pin(async move {
                    let report = broomie_core::analyzer::MachineBundleDiff {
                        added: vec![broomie_core::analyzer::BundlePackageEntry {
                            manager: "cargo".to_string(),
                            name: "extra-cli".to_string(),
                            version: "0.1.0".to_string(),
                        }],
                        removed: Vec::new(),
                        changed: Vec::new(),
                        unchanged_count: 2,
                    };
                    drop(
                        events
                            .send(CoreEvent::MachineBundleVerified(Box::new(report)))
                            .await,
                    );
                    Ok(())
                })
            }
            CoreCommand::FindMediaDuplicates { .. }
                if self.overrides.media_clean_dupe_paths.is_some() =>
            {
                let (keeper, dup) = self
                    .overrides
                    .media_clean_dupe_paths
                    .clone()
                    .expect("media paths");
                Box::pin(async move {
                    let report = broomie_core::analyzer::MediaDuplicateReport {
                        scanned_images: 2,
                        scanned_audio: 0,
                        scanned_video: 0,
                        cache_hits: 0,
                        video_skipped_no_ffmpeg: false,
                        groups: vec![broomie_core::analyzer::MediaDuplicateGroup {
                            kind: broomie_core::analyzer::MediaKind::Image,
                            group_key: "dhash:1010".to_string(),
                            max_hamming_distance: 2,
                            items: vec![
                                broomie_core::analyzer::MediaItem {
                                    path: keeper,
                                    kind: broomie_core::analyzer::MediaKind::Image,
                                    size_bytes: 4096,
                                    width: Some(1920),
                                    height: Some(1080),
                                    bitrate: None,
                                    duration_ms: None,
                                    is_lossless: false,
                                    dhash: Some(0x1010),
                                    audio_key: None,
                                    is_recommended_keep: true,
                                    exif_taken_at: None,
                                    acoustic_fp: None,
                                },
                                broomie_core::analyzer::MediaItem {
                                    path: dup,
                                    kind: broomie_core::analyzer::MediaKind::Image,
                                    size_bytes: 1024,
                                    width: Some(800),
                                    height: Some(600),
                                    bitrate: None,
                                    duration_ms: None,
                                    is_lossless: false,
                                    dhash: Some(0x1011),
                                    audio_key: None,
                                    is_recommended_keep: false,
                                    exif_taken_at: None,
                                    acoustic_fp: None,
                                },
                            ],
                            wasted_bytes: 1024,
                        }],
                        total_wasted_bytes: 1024,
                    };
                    drop(events.send(CoreEvent::MediaDuplicatesReady(report)).await);
                    Ok(())
                })
            }
            CoreCommand::AcknowledgeSentinelEvent { id: 42 } => Box::pin(async move {
                drop(
                    events
                        .send(CoreEvent::SentinelEventAcknowledged { id: 42 })
                        .await,
                );
                Ok(())
            }),
            other => self.inner.execute(other, events, cancel),
        }
    }

    fn profile(&self) -> PlatformProfile {
        self.inner.profile()
    }

    fn config(&self) -> BroomieConfig {
        self.overrides
            .cfg
            .clone()
            .unwrap_or_else(|| self.inner.config())
    }

    fn paths(&self) -> StandardPaths {
        self.paths.clone()
    }
}

#[test]
fn cli_m1c_global_flags_before_and_after_subcommands_and_headless_daemon() {
    let before = Cli::try_parse_from([
        "broomie",
        "--standalone",
        "--json",
        "-q",
        "--no-color",
        "doctor",
    ])
    .expect("parse global flags before subcommand");
    assert!(before.standalone);
    assert!(before.json);
    assert!(before.quiet);
    assert!(before.no_color);
    assert!(matches!(before.command, Some(Commands::Doctor(_))));

    let after = Cli::try_parse_from([
        "broomie",
        "doctor",
        "--standalone",
        "--json",
        "-vv",
        "--no-color",
    ])
    .expect("parse global flags after subcommand");
    assert!(after.standalone);
    assert!(after.json);
    assert_eq!(after.verbose, 2);
    assert!(after.no_color);

    assert!(
        Cli::try_parse_from(["broomie", "-q", "-v", "doctor"]).is_err(),
        "global --quiet must conflict with --verbose"
    );

    assert!(
        Cli::try_parse_from(["broomie", "status", "--prometheus", "--json"]).is_err(),
        "status --prometheus must conflict with --json at parse time when passed to status"
    );

    let daemon_run = Cli::try_parse_from(["broomie", "daemon", "run", "--headless"])
        .expect("parse daemon run --headless");
    assert!(matches!(
        daemon_run.command,
        Some(Commands::Daemon(crate::cli::DaemonArgs {
            command: crate::cli::DaemonSubcommand::Run { headless: true, .. }
        }))
    ));

    let daemon_start = Cli::try_parse_from(["broomie", "daemon", "start", "--headless", "--json"])
        .expect("parse daemon start --headless --json");
    assert!(daemon_start.json);
    assert!(matches!(
        daemon_start.command,
        Some(Commands::Daemon(crate::cli::DaemonArgs {
            command: crate::cli::DaemonSubcommand::Start { headless: true, .. }
        }))
    ));
}

#[tokio::test]
async fn cli_m1c_config_commands_redact_secrets_and_validate_semantics() {
    let dir = tempfile::tempdir().expect("tempdir");
    let cfg = BroomieConfig {
        virustotal_api_key: Some("vt-secret-raw-token".to_string()),
        explainer_byok_api_key: Some("sk-byok-raw-secret".to_string()),
        alert_sinks: vec![
            broomie_core::monitor::AlertSinkConfig::Telegram {
                bot_token: "123:telegram-raw-bot-token".to_string(),
                chat_id: "99".to_string(),
                api_base_url: None,
                disable_notification: false,
            },
            broomie_core::monitor::AlertSinkConfig::GenericWebhook {
                url: "https://example.invalid/hook".to_string(),
                headers: vec![(
                    "Authorization".to_string(),
                    "Bearer raw-hdr-secret".to_string(),
                )],
            },
        ],
        ..Default::default()
    };
    let backend_impl = Arc::new(M1cCaptureBackend::new(
        dir.path(),
        M1cBackendOverrides {
            cfg: Some(cfg),
            ..Default::default()
        },
    ));
    let backend: Arc<dyn CoreBackend> = backend_impl.clone();

    let mut show_out = Vec::new();
    let show_cli =
        Cli::try_parse_from(["broomie", "--json", "config", "show"]).expect("parse show");
    execute_cli(show_cli, backend.clone(), &mut show_out)
        .await
        .expect("config show");
    let show_s = String::from_utf8(show_out).expect("utf8");
    assert!(!show_s.contains("vt-secret-raw-token"));
    assert!(!show_s.contains("sk-byok-raw-secret"));
    assert!(!show_s.contains("telegram-raw-bot-token"));
    assert!(!show_s.contains("raw-hdr-secret"));
    assert!(show_s.contains("[REDACTED]"));

    let mut get_out = Vec::new();
    let get_cli = Cli::try_parse_from(["broomie", "--json", "config", "get", "virustotal_api_key"])
        .expect("parse get secret");
    execute_cli(get_cli, backend.clone(), &mut get_out)
        .await
        .expect("config get");
    let get_val: serde_json::Value = serde_json::from_slice(&get_out).expect("get json");
    assert_eq!(get_val["redacted"], true);
    assert_eq!(get_val["value"], "[REDACTED]");

    let mut dry_set_out = Vec::new();
    let dry_set = Cli::try_parse_from([
        "broomie",
        "--json",
        "config",
        "set",
        "idle_days",
        "21",
        "--dry-run",
    ])
    .expect("parse set --dry-run");
    execute_cli(dry_set, backend.clone(), &mut dry_set_out)
        .await
        .expect("config set --dry-run");
    assert!(
        !backend_impl
            .take_commands()
            .iter()
            .any(|c| matches!(c, CoreCommand::SaveConfig(_))),
        "config set --dry-run must not dispatch SaveConfig"
    );

    let mut set_out = Vec::new();
    let live_set = Cli::try_parse_from(["broomie", "--json", "config", "set", "idle_days", "21"])
        .expect("parse set");
    execute_cli(live_set, backend.clone(), &mut set_out)
        .await
        .expect("config set");
    let cmds = backend_impl.take_commands();
    assert!(
        cmds.iter()
            .any(|c| matches!(c, CoreCommand::SaveConfig(saved) if saved.idle_days == 21)),
        "config set must dispatch SaveConfig with updated idle_days=21"
    );

    for wl_args in [
        vec![
            "broomie",
            "config",
            "whitelist",
            "add",
            "/tmp/broomie-safe/*",
            "--json",
        ],
        vec!["broomie", "config", "whitelist", "list", "--json"],
        vec![
            "broomie",
            "config",
            "whitelist",
            "remove",
            "/tmp/broomie-safe/*",
            "--json",
        ],
        vec!["broomie", "config", "whitelist", "clear", "-y", "--json"],
    ] {
        let cli = Cli::try_parse_from(&wl_args).expect("parse whitelist");
        let mut out = Vec::new();
        execute_cli(cli, backend.clone(), &mut out)
            .await
            .expect("whitelist op");
        let _: serde_json::Value = serde_json::from_slice(&out).expect("valid json");
    }

    // Write invalid config.toml (`radar_interval_minutes = 0`) and verify exit code 3 (`Findings`).
    let cfg_path = backend_impl.paths.broomie_config_path();
    std::fs::create_dir_all(cfg_path.parent().expect("parent")).expect("mkdir");
    std::fs::write(
        &cfg_path,
        "radar_interval_minutes = 0\nrunaway_rss_mb = 0\n",
    )
    .expect("write invalid config");
    let val_cli =
        Cli::try_parse_from(["broomie", "--json", "config", "validate"]).expect("parse validate");
    let mut val_out = Vec::new();
    let val_err = execute_cli(val_cli, backend, &mut val_out)
        .await
        .expect_err("invalid config must return Findings exit error");
    let (code, err_code, _) = crate::output::classify_error_report(&val_err);
    assert_eq!(code, crate::output::CliExitCode::Findings);
    assert_eq!(err_code, "config_invalid");
}

#[tokio::test]
async fn cli_m1c_diagnostics_datasets_probalance_forensics_explain_disk_and_hooks() {
    let dir = tempfile::tempdir().expect("tempdir");
    let target_file = dir.path().join("sample.dat");
    std::fs::write(&target_file, b"hello").expect("write sample");

    let mut cfg = BroomieConfig::default();
    cfg.custom_disk_hooks
        .push(broomie_core::CustomDiskActionHook {
            id: "open-echo".to_string(),
            label: "Echo Target".to_string(),
            command_template: "echo %p".to_string(),
            dry_run_supported: true,
        });

    let backend_impl = Arc::new(M1cCaptureBackend::new(
        dir.path(),
        M1cBackendOverrides {
            cfg: Some(cfg),
            ..Default::default()
        },
    ));
    let backend: Arc<dyn CoreBackend> = backend_impl.clone();

    let bundle_path = dir.path().join("diag-bundle.md");
    for argv in [
        vec!["broomie", "diagnostics", "list", "--limit", "10", "--json"],
        vec!["broomie", "diagnostics", "clear", "--dry-run", "--json"],
        vec![
            "broomie",
            "diagnostics",
            "bundle",
            "--out",
            bundle_path.to_str().expect("utf8"),
            "--json",
        ],
        vec!["broomie", "datasets", "list", "--json"],
        vec!["broomie", "probalance", "--dry-run", "--json"],
        vec!["broomie", "forensics", "--since", "48h", "--json"],
        vec![
            "broomie", "explain", "process", "systemd", "--detail", "init", "--json",
        ],
        vec![
            "broomie",
            "disk",
            "hook",
            "open-echo",
            target_file.to_str().expect("utf8"),
            "--dry-run",
            "--json",
        ],
        vec!["broomie", "radar", "status", "--json"],
        vec!["broomie", "sentinel", "ack", "42", "--json"],
        vec![
            "broomie",
            "quarantine",
            "add",
            target_file.to_str().expect("utf8"),
            "-y",
            "--json",
        ],
        vec![
            "broomie",
            "dev",
            "git",
            "--root",
            dir.path().to_str().expect("utf8"),
            "--optimize",
            "--preset",
            "lfs-prune",
            "--dry-run",
            "--json",
        ],
    ] {
        let cli = Cli::try_parse_from(&argv).unwrap_or_else(|e| panic!("parse {argv:?}: {e}"));
        let mut out = Vec::new();
        execute_cli_with_policies(
            cli,
            backend.clone(),
            &ConfirmPolicy::AlwaysYes,
            &PasswordPolicy::NonInteractive,
            &mut out,
        )
        .await
        .unwrap_or_else(|e| panic!("exec {argv:?}: {e}"));
        let _: serde_json::Value =
            serde_json::from_slice(&out).unwrap_or_else(|e| panic!("json {argv:?}: {e}"));
    }
    assert!(
        bundle_path.exists(),
        "diagnostics bundle file must be written"
    );

    let missing_hook =
        Cli::try_parse_from(["broomie", "disk", "hook", "no-such-hook", "--dry-run"])
            .expect("parse missing hook");
    let mut err_out = Vec::new();
    let err = execute_cli(missing_hook, backend.clone(), &mut err_out)
        .await
        .expect_err("missing disk hook must error");
    let (code, err_code, _) = crate::output::classify_error_report(&err);
    assert_eq!(code, crate::output::CliExitCode::NotFound);
    assert_eq!(err_code, "disk_hook_not_found");

    // Verify datasets install --url without --sha256 fails with Usage (exit 2).
    let ds_bad = Cli::try_parse_from([
        "broomie",
        "datasets",
        "install",
        "nsrl-bloom-filter",
        "--url",
        "https://example.invalid/nsrl.bin",
        "-y",
    ])
    .expect("parse datasets missing sha256");
    let mut ds_out = Vec::new();
    let ds_err = execute_cli(ds_bad, backend, &mut ds_out)
        .await
        .expect_err("datasets install --url requires --sha256");
    let (code, _, _) = crate::output::classify_error_report(&ds_err);
    assert_eq!(code, crate::output::CliExitCode::Usage);
}

#[tokio::test]
async fn cli_m1c_analyze_depth_dupes_media_clean_and_semantic_exit_codes() {
    let dir = tempfile::tempdir().expect("tempdir");
    let scan_dir = dir.path().join("tree");
    std::fs::create_dir_all(&scan_dir).expect("mkdir tree");
    let keeper = scan_dir.join("keeper.jpg");
    let dup = scan_dir.join("dup.jpg");
    std::fs::write(&keeper, vec![1u8; 2048]).expect("write keeper");
    std::fs::write(&dup, vec![2u8; 512]).expect("write dup");

    let backend_impl = Arc::new(M1cCaptureBackend::new(
        dir.path(),
        M1cBackendOverrides {
            outdated_nonempty: true,
            audit_findings: true,
            bundle_drift: true,
            media_clean_dupe_paths: Some((keeper.clone(), dup.clone())),
            ..Default::default()
        },
    ));
    let backend: Arc<dyn CoreBackend> = backend_impl.clone();

    // 1. analyze --depth 0 (unlimited -> None) and --depth 7 (-> Some(7))
    for (flag, expected) in [("0", None), ("7", Some(7))] {
        let cli = Cli::try_parse_from([
            "broomie",
            "analyze",
            scan_dir.to_str().expect("utf8"),
            "--depth",
            flag,
            "--json",
        ])
        .expect("parse analyze --depth");
        let mut out = Vec::new();
        execute_cli(cli, backend.clone(), &mut out)
            .await
            .expect("analyze --depth");
        let cmds = backend_impl.take_commands();
        assert!(
            cmds.iter().any(|c| matches!(
                c,
                CoreCommand::ScanDisk { max_depth, .. } if *max_depth == expected
            )),
            "expected max_depth={expected:?} in commands: {cmds:?}"
        );
    }

    // 2. dupes --media without --clean must keep 0 auto-selections (never emits CleanItems)
    let media_preview = Cli::try_parse_from([
        "broomie",
        "dupes",
        scan_dir.to_str().expect("utf8"),
        "--media",
        "--json",
    ])
    .expect("parse dupes --media preview");
    let mut preview_out = Vec::new();
    execute_cli(media_preview, backend.clone(), &mut preview_out)
        .await
        .expect("dupes --media preview");
    assert!(
        !backend_impl
            .take_commands()
            .iter()
            .any(|c| matches!(c, CoreCommand::CleanItems { .. })),
        "dupes --media without --clean must never clean"
    );

    // 3. dupes --media --clean --strategy smallest-size --dry-run -y executes opt-in safe selection
    let media_clean = Cli::try_parse_from([
        "broomie",
        "dupes",
        scan_dir.to_str().expect("utf8"),
        "--media",
        "--clean",
        "--strategy",
        "smallest-size",
        "--dry-run",
        "-y",
        "--json",
    ])
    .expect("parse dupes --media --clean");
    let mut clean_out = Vec::new();
    execute_cli(media_clean, backend.clone(), &mut clean_out)
        .await
        .expect("dupes --media --clean --dry-run");
    let clean_json: serde_json::Value =
        serde_json::from_slice(&clean_out).expect("media clean json");
    assert_eq!(
        clean_json["media_clean"]["succeeded_count"], 1,
        "explicit --media --clean must apply safe non-keeper preview: {clean_json:?}"
    );
    assert!(
        clean_json["media_clean"]["outcomes"]
            .as_array()
            .is_some_and(|items| items.iter().any(|o| o["item_id"]
                .as_str()
                .is_some_and(|id| id.contains("dup.jpg")))),
        "expected non-keeper dup.jpg in media_clean outcomes: {clean_json:?}"
    );

    // 4. Exit code 3 checks: outdated --exit-code, audit --fail-on-findings, bundle verify drift
    let outdated_cli =
        Cli::try_parse_from(["broomie", "outdated", "--exit-code", "--json"]).expect("parse");
    let mut out = Vec::new();
    let outdated_err = execute_cli(outdated_cli, backend.clone(), &mut out)
        .await
        .expect_err("outdated --exit-code must error with Findings");
    assert_eq!(
        crate::output::classify_error_report(&outdated_err).0,
        crate::output::CliExitCode::Findings
    );

    let audit_cli = Cli::try_parse_from([
        "broomie",
        "audit",
        "--fail-on-findings",
        "secrets",
        "--json",
    ])
    .expect("parse audit");
    out.clear();
    let audit_err = execute_cli(audit_cli, backend.clone(), &mut out)
        .await
        .expect_err("audit --fail-on-findings must error with Findings");
    assert_eq!(
        crate::output::classify_error_report(&audit_err).0,
        crate::output::CliExitCode::Findings
    );

    let bundle_file = dir.path().join("baseline.json");
    let dummy_bundle = serde_json::json!({
        "schema_version": 1,
        "exported_at": "2026-01-01T00:00:00Z",
        "os": "linux",
        "arch": "x86_64",
        "hostname": "test",
        "managers": [],
        "packages": [],
        "apps": []
    });
    std::fs::write(
        &bundle_file,
        serde_json::to_string(&dummy_bundle).expect("json"),
    )
    .expect("write baseline");
    let bundle_cli = Cli::try_parse_from([
        "broomie",
        "bundle",
        "verify",
        bundle_file.to_str().expect("utf8"),
        "--json",
    ])
    .expect("parse bundle verify");
    out.clear();
    let bundle_err = execute_cli(bundle_cli, backend, &mut out)
        .await
        .expect_err("bundle verify drift must error with Findings");
    assert_eq!(
        crate::output::classify_error_report(&bundle_err).0,
        crate::output::CliExitCode::Findings
    );
}

#[tokio::test]
async fn cli_m1c_recover_additions_inline_unlock_and_paths_from_support() {
    let dir = tempfile::tempdir().expect("tempdir");
    let img_path = dir.path().join("disk.img");
    std::fs::write(&img_path, vec![0xAAu8; 4096]).expect("write img");
    let dest_dir = dir.path().join("dest");
    std::fs::create_dir_all(&dest_dir).expect("mkdir dest");
    let key_file = dir.path().join("unlock.key");
    std::fs::write(&key_file, "secret-recovery-key\n").expect("write key file");

    let backend_impl = Arc::new(M1cCaptureBackend::new(
        dir.path(),
        M1cBackendOverrides::default(),
    ));
    let backend: Arc<dyn CoreBackend> = backend_impl.clone();

    // Test uses_unlock_credential + key-file unlock + --exec-* + lock/hex/check-dest/reload-rules/--nsrl-bloom
    let unlock_cli = Cli::try_parse_from([
        "broomie",
        "recover",
        "unlock",
        img_path.to_str().expect("utf8"),
        "--key-file",
        key_file.to_str().expect("utf8"),
        "--scan",
        "--nsrl-bloom",
        "--exec-partitions",
        "--exec-search",
        "NEEDLE",
        "--exec-macb",
        "--exec-hex",
        "--hex-offset",
        "16",
        "--hex-length",
        "64",
        "--json",
    ])
    .expect("parse unlock with --key-file and --exec-*");
    assert!(matches!(
        &unlock_cli.command,
        Some(Commands::Recover(r)) if r.command.uses_unlock_credential()
    ));
    let mut out = Vec::new();
    execute_cli_with_policies(
        unlock_cli,
        backend.clone(),
        &ConfirmPolicy::AlwaysYes,
        &PasswordPolicy::NonInteractive,
        &mut out,
    )
    .await
    .expect("run recover unlock --key-file --exec-*");
    let unlock_val: serde_json::Value = serde_json::from_slice(&out).expect("unlock json");
    assert_eq!(unlock_val["session_closed"], true);
    let cmds = backend_impl.take_commands();
    assert!(
        cmds.iter().any(|c| matches!(
            c,
            CoreCommand::StartRecoveryScan {
                nsrl_skip_known_good: Some(true),
                ..
            }
        )),
        "recover unlock --scan --nsrl-bloom must set nsrl_skip_known_good=Some(true)"
    );
    assert!(
        cmds.iter()
            .any(|c| matches!(c, CoreCommand::CloseUnlockedVolume { .. })),
        "recover unlock must close unlocked volume on exit"
    );

    // Symlink key-file must be refused cleanly
    #[cfg(unix)]
    {
        let link_key = dir.path().join("link.key");
        std::os::unix::fs::symlink(&key_file, &link_key).expect("symlink");
        let link_cli = Cli::try_parse_from([
            "broomie",
            "recover",
            "hex",
            img_path.to_str().expect("utf8"),
            "--unlock-key-file",
            link_key.to_str().expect("utf8"),
        ])
        .expect("parse hex inline unlock symlink");
        let mut link_out = Vec::new();
        assert!(
            execute_cli_with_policies(
                link_cli,
                backend.clone(),
                &ConfirmPolicy::AlwaysYes,
                &PasswordPolicy::NonInteractive,
                &mut link_out,
            )
            .await
            .is_err(),
            "symlinked --unlock-key-file must be rejected"
        );
    }

    for argv in [
        vec!["broomie", "recover", "lock", "unlock-1", "--json"],
        vec![
            "broomie",
            "recover",
            "hex",
            img_path.to_str().expect("utf8"),
            "--offset",
            "0",
            "--length",
            "32",
            "--json",
        ],
        vec![
            "broomie",
            "recover",
            "check-dest",
            img_path.to_str().expect("utf8"),
            dest_dir.to_str().expect("utf8"),
            "--json",
        ],
        vec!["broomie", "recover", "reload-rules", "--json"],
    ] {
        let cli = Cli::try_parse_from(&argv).expect("parse recover addition");
        out.clear();
        execute_cli(cli, backend.clone(), &mut out)
            .await
            .unwrap_or_else(|e| panic!("exec {argv:?}: {e}"));
        let _: serde_json::Value = serde_json::from_slice(&out).expect("json");
    }

    // parse_paths_from_bytes tests (line-delimited & NUL-delimited)
    let lines = crate::commands::parse_paths_from_bytes(b" /tmp/a \n\n/tmp/b\r\n", false)
        .expect("parse newline paths");
    assert_eq!(
        lines,
        vec![PathBuf::from("/tmp/a"), PathBuf::from("/tmp/b")]
    );
    let nulled = crate::commands::parse_paths_from_bytes(b"/tmp/a b\0/tmp/c\0\0", true)
        .expect("parse nul paths");
    assert_eq!(
        nulled,
        vec![PathBuf::from("/tmp/a b"), PathBuf::from("/tmp/c")]
    );

    // Missing startup ID fails fast with NotFound (exit 5), while non-TTY mutating gates fail with Usage (exit 2)
    let startup_missing = Cli::try_parse_from(["broomie", "startup", "enable", "foo.service"])
        .expect("parse startup enable");
    out.clear();
    let startup_err = execute_cli_with_policies(
        startup_missing,
        backend.clone(),
        &ConfirmPolicy::RefuseNonInteractive,
        &PasswordPolicy::NonInteractive,
        &mut out,
    )
    .await
    .expect_err("missing startup entry must fail with NotFound");
    assert_eq!(
        crate::output::classify_error_report(&startup_err).0,
        crate::output::CliExitCode::NotFound
    );

    for argv in [
        vec!["broomie", "autostart", "enable"],
        vec!["broomie", "hygiene", "install-timer"],
        vec!["broomie", "triggers", "remove", "rule-1"],
    ] {
        let cli = Cli::try_parse_from(&argv).expect("parse confirm gate");
        out.clear();
        let err = execute_cli_with_policies(
            cli,
            backend.clone(),
            &ConfirmPolicy::RefuseNonInteractive,
            &PasswordPolicy::NonInteractive,
            &mut out,
        )
        .await
        .expect_err("non-TTY mutating command without -y/--dry-run must error");
        assert_eq!(
            crate::output::classify_error_report(&err).0,
            crate::output::CliExitCode::Usage
        );
    }
}

#[test]
fn m3c_parse_staged_update_args_and_tty_progress_bar() {
    use std::ffi::OsString;

    assert_eq!(
        crate::parse_staged_update_args([
            OsString::from("broomie"),
            OsString::from("status"),
            OsString::from("--json"),
        ])
        .expect("normal args"),
        None
    );
    assert_eq!(
        crate::parse_staged_update_args([
            OsString::from("broomie"),
            OsString::from("--apply-staged-update"),
            OsString::from("--manifest"),
            OsString::from("/tmp/handoff.json"),
        ])
        .expect("space manifest"),
        Some(PathBuf::from("/tmp/handoff.json"))
    );
    assert_eq!(
        crate::parse_staged_update_args([
            OsString::from("broomie"),
            OsString::from("--apply-staged-update"),
            OsString::from("--manifest=/tmp/handoff-eq.json"),
        ])
        .expect("equals manifest"),
        Some(PathBuf::from("/tmp/handoff-eq.json"))
    );
    assert!(
        crate::parse_staged_update_args([
            OsString::from("broomie"),
            OsString::from("--apply-staged-update"),
        ])
        .is_err(),
        "--apply-staged-update without --manifest must fail"
    );

    let mut tty_renderer = crate::commands::status::CliProgressRenderer {
        is_tty: true,
        ..Default::default()
    };
    let mut tty_buf = Vec::new();
    crate::commands::status::render_update_progress(
        &mut tty_renderer,
        &broomie_core::UpdateProgress {
            stage: broomie_core::UpdateStage::Downloading,
            downloaded_bytes: 512,
            total_bytes: Some(1024),
            detail: "broomie.tar.xz".to_string(),
        },
        &mut tty_buf,
    );
    let tty_out = String::from_utf8(tty_buf).expect("utf8");
    assert!(tty_out.contains("50%"), "expected 50% bar: {tty_out}");
    assert!(tty_out.contains('\r'), "expected TTY carriage return");

    let mut pipe_renderer = crate::commands::status::CliProgressRenderer {
        is_tty: false,
        ..Default::default()
    };
    let mut pipe_buf = Vec::new();
    crate::commands::status::render_update_progress(
        &mut pipe_renderer,
        &broomie_core::UpdateProgress {
            stage: broomie_core::UpdateStage::Downloading,
            downloaded_bytes: 512,
            total_bytes: Some(1024),
            detail: "broomie.tar.xz".to_string(),
        },
        &mut pipe_buf,
    );
    assert!(
        pipe_buf.is_empty(),
        "non-TTY stderr must not emit ANSI progress bar escapes"
    );
}

#[tokio::test]
async fn m3c_update_stage_only_channel_and_windows_msi_trampoline() {
    let backend: Arc<dyn CoreBackend> = Arc::new(MockCoreBackend::default());
    let sample_info = broomie_core::UpdateCheckInfo {
        current_version: "1.1.0".to_string(),
        latest_version: "1.2.0-beta.1".to_string(),
        update_available: true,
        release_url: "https://github.com/era-oss/broomie/releases/tag/v1.2.0-beta.1".to_string(),
        asset_name: Some("broomie-cli-x86_64-unknown-linux-gnu.tar.xz".to_string()),
        asset_url: Some(
            "https://github.com/era-oss/broomie/releases/download/v1.2.0-beta.1/broomie.tar.xz"
                .to_string(),
        ),
        sha256_url: Some(
            "https://github.com/era-oss/broomie/releases/download/v1.2.0-beta.1/SHA256SUMS"
                .to_string(),
        ),
        ..Default::default()
    };

    // 1. --channel beta --stage-only -y --json
    let cli_stage = Cli::try_parse_from([
        "broomie",
        "update",
        "--channel",
        "beta",
        "--stage-only",
        "-y",
        "--json",
    ])
    .expect("parse stage-only");
    let Some(Commands::Update(args_stage)) = cli_stage.command else {
        panic!("expected Update");
    };
    assert_eq!(args_stage.channel, Some(crate::cli::UpdateChannelArg::Beta));
    assert!(args_stage.stage_only);

    let mut stage_out = Vec::new();
    let info_stage = sample_info.clone();
    crate::commands::status::run_update_with_full_handlers(
        args_stage,
        true,
        &backend,
        &ConfirmPolicy::RefuseNonInteractive,
        Some(PathBuf::from("/tmp/broomie")),
        false,
        move |_, _, _| Ok(info_stage),
        move |_, _, _| unreachable!("apply_fn must not run for --stage-only"),
        move |info, exe| {
            Ok((
                broomie_core::UpdateApplyResult {
                    previous_version: info.current_version.clone(),
                    new_version: info.latest_version.clone(),
                    binary_path: exe.to_path_buf(),
                    sha256_verified: "aa".repeat(32),
                    method: broomie_core::UpdateMethod::BinarySwap,
                    restart_required: true,
                    relaunch_path: Some(PathBuf::from("/tmp/staged/broomie")),
                    ..Default::default()
                },
                PathBuf::from("/tmp/state/update_handoff.json"),
            ))
        },
        move |_| unreachable!("MSI trampoline must not run during --stage-only"),
        &mut stage_out,
    )
    .await
    .expect("stage-only succeeds");
    let stage_json: serde_json::Value =
        serde_json::from_slice(&stage_out).expect("stage-only json");
    assert_eq!(stage_json["signature_verified"], true);
    assert_eq!(stage_json["handoff_status"], "staged_pending_swap");
    assert_eq!(
        stage_json["staged_manifest"],
        "/tmp/state/update_handoff.json"
    );

    // 2. --apply -y --json with pending_installer executes MSI trampoline hook
    let cli_msi = Cli::try_parse_from(["broomie", "update", "--apply", "-y", "--json"])
        .expect("parse msi apply");
    let Some(Commands::Update(args_msi)) = cli_msi.command else {
        panic!("expected Update");
    };
    let trampoline_called = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let trampoline_flag = Arc::clone(&trampoline_called);
    let mut msi_out = Vec::new();
    crate::commands::status::run_update_with_full_handlers(
        args_msi,
        true,
        &backend,
        &ConfirmPolicy::RefuseNonInteractive,
        Some(PathBuf::from("C:/Program Files/Broomie/broomie.exe")),
        false,
        move |_, _, _| Ok(sample_info),
        move |info, exe, mut pre_swap| {
            pre_swap()?;
            Ok(broomie_core::UpdateApplyResult {
                previous_version: info.current_version.clone(),
                new_version: info.latest_version.clone(),
                binary_path: exe.to_path_buf(),
                sha256_verified: "bb".repeat(32),
                method: broomie_core::UpdateMethod::WindowsInstaller,
                restart_required: true,
                pending_installer: Some(PathBuf::from("C:/temp/broomie.msi")),
                ..Default::default()
            })
        },
        move |_, _| unreachable!("stage_fn must not run for --apply"),
        move |applied| {
            assert_eq!(
                applied.pending_installer.as_deref(),
                Some(std::path::Path::new("C:/temp/broomie.msi"))
            );
            trampoline_flag.store(true, std::sync::atomic::Ordering::SeqCst);
            Ok(())
        },
        &mut msi_out,
    )
    .await
    .expect("msi apply succeeds");
    assert!(
        trampoline_called.load(std::sync::atomic::Ordering::SeqCst),
        "pending_installer must trigger MSI trampoline execution"
    );
    let msi_json: serde_json::Value = serde_json::from_slice(&msi_out).expect("msi json");
    assert_eq!(msi_json["signature_verified"], true);
    assert_eq!(msi_json["handoff_status"], "trampoline_spawned_msi");
}

#[tokio::test]
async fn m3c_config_llm_lifecycle_and_no_api_key_flag_invariant() {
    use broomie_core::platform::KeychainBackend;

    // Security invariant: --api-key CLI argument MUST NEVER exist
    assert!(
        Cli::try_parse_from([
            "broomie",
            "config",
            "llm",
            "add",
            "p1",
            "--preset",
            "openai-chat",
            "--api-key",
            "sk-leak"
        ])
        .is_err(),
        "config llm add must reject --api-key flag"
    );
    assert!(
        Cli::try_parse_from([
            "broomie",
            "config",
            "llm",
            "set-key",
            "p1",
            "--api-key",
            "sk-leak"
        ])
        .is_err(),
        "config llm set-key must reject --api-key flag"
    );

    let mock_backend = Arc::new(MockCoreBackend::default());
    let backend: Arc<dyn CoreBackend> = mock_backend.clone();
    let keychain = broomie_core::platform::MockKeychainBackend::new();

    let run_llm = |argv: Vec<&str>, pwd: PasswordPolicy| {
        let backend = backend.clone();
        let kc = &keychain;
        let cli = Cli::try_parse_from(&argv).expect("parse llm cmd");
        let Some(Commands::Config(cfg_args)) = cli.command else {
            panic!("expected Config");
        };
        let crate::cli::ConfigSubcommand::Llm(llm_args) = cfg_args.command else {
            panic!("expected ConfigSubcommand::Llm");
        };
        let json = cli.json;
        async move {
            let mut out = Vec::new();
            crate::commands::config_llm::run_config_llm_with_keychain(
                llm_args,
                json,
                &backend,
                &pwd,
                kc,
                |var| {
                    if var == "MOCK_BYOK_ENV_KEY" {
                        Some("sk-from-env-secret-123".to_string())
                    } else {
                        None
                    }
                },
                &mut out,
            )
            .await
            .map(|()| out)
        }
    };

    // 1. Add profile from preset with overrides + --set-default
    let add_out = run_llm(
        vec![
            "broomie",
            "--json",
            "config",
            "llm",
            "add",
            "work-openai",
            "--preset",
            "openai-chat",
            "--model",
            "gpt-4.1-mini",
            "--api-key-env",
            "OPENAI_API_KEY",
            "--network-policy",
            "trusted-cloud-https",
            "--set-default",
        ],
        PasswordPolicy::NonInteractive,
    )
    .await
    .expect("llm add");
    let add_val: serde_json::Value = serde_json::from_slice(&add_out).expect("add json");
    assert_eq!(add_val["action"], "added");
    assert_eq!(add_val["profile_id"], "work-openai");
    assert_eq!(add_val["active_profile_id"], "work-openai");

    // 2. Store key via --from-env
    let env_out = run_llm(
        vec![
            "broomie",
            "--json",
            "config",
            "llm",
            "set-key",
            "work-openai",
            "--from-env",
            "MOCK_BYOK_ENV_KEY",
        ],
        PasswordPolicy::NonInteractive,
    )
    .await
    .expect("set-key --from-env");
    let env_text = String::from_utf8(env_out).expect("utf8");
    assert!(!env_text.contains("sk-from-env-secret-123"));
    assert_eq!(
        keychain
            .get_secret(
                broomie_core::config::BROOMIE_KEYCHAIN_SERVICE,
                "llm_profile:work-openai"
            )
            .expect("get_secret")
            .as_deref()
            .map(String::as_str),
        Some("sk-from-env-secret-123")
    );

    // 3. Store key via --stdin and masked TTY prompt
    run_llm(
        vec![
            "broomie",
            "--json",
            "config",
            "llm",
            "set-key",
            "work-openai",
            "--stdin",
        ],
        PasswordPolicy::from_stdin("sk-stdin-secret-456\n"),
    )
    .await
    .expect("set-key --stdin");
    assert_eq!(
        keychain
            .get_secret(
                broomie_core::config::BROOMIE_KEYCHAIN_SERVICE,
                "llm_profile:work-openai"
            )
            .expect("get_secret")
            .as_deref()
            .map(String::as_str),
        Some("sk-stdin-secret-456")
    );

    run_llm(
        vec![
            "broomie",
            "--json",
            "config",
            "llm",
            "set-key",
            "work-openai",
        ],
        PasswordPolicy::scripted(["sk-tty-secret-789"]),
    )
    .await
    .expect("set-key interactive tty");
    assert_eq!(
        keychain
            .get_secret(
                broomie_core::config::BROOMIE_KEYCHAIN_SERVICE,
                "llm_profile:work-openai"
            )
            .expect("get_secret")
            .as_deref()
            .map(String::as_str),
        Some("sk-tty-secret-789")
    );

    // Non-TTY without flags must fail
    assert!(
        run_llm(
            vec![
                "broomie",
                "--json",
                "config",
                "llm",
                "set-key",
                "work-openai"
            ],
            PasswordPolicy::NonInteractive,
        )
        .await
        .is_err()
    );

    // 4. List, use --enable, enable, disable, models, test
    let list_out = run_llm(
        vec!["broomie", "--json", "config", "llm", "list"],
        PasswordPolicy::NonInteractive,
    )
    .await
    .expect("llm list");
    let list_str = String::from_utf8(list_out.clone()).expect("utf8");
    assert!(!list_str.contains("sk-tty-secret-789"));
    let list_val: serde_json::Value = serde_json::from_slice(&list_out).expect("list json");
    assert_eq!(list_val["profiles"][0]["key_status"], "keychain");
    assert_eq!(list_val["profiles"][0]["active"], true);

    let use_out = run_llm(
        vec![
            "broomie",
            "--json",
            "config",
            "llm",
            "use",
            "work-openai",
            "--enable",
        ],
        PasswordPolicy::NonInteractive,
    )
    .await
    .expect("llm use --enable");
    let use_val: serde_json::Value = serde_json::from_slice(&use_out).expect("use json");
    assert_eq!(use_val["enabled"], true);

    let models_out = run_llm(
        vec![
            "broomie",
            "--json",
            "config",
            "llm",
            "models",
            "work-openai",
        ],
        PasswordPolicy::NonInteractive,
    )
    .await
    .expect("llm models");
    let models_val: serde_json::Value = serde_json::from_slice(&models_out).expect("models json");
    assert_eq!(models_val["profile_id"], "work-openai");
    assert!(models_val["models"].is_array());

    let test_out = run_llm(
        vec!["broomie", "--json", "config", "llm", "test", "work-openai"],
        PasswordPolicy::NonInteractive,
    )
    .await
    .expect("llm test");
    let test_val: serde_json::Value = serde_json::from_slice(&test_out).expect("test json");
    assert_eq!(test_val["ok"], true);

    let dis_out = run_llm(
        vec!["broomie", "--json", "config", "llm", "disable"],
        PasswordPolicy::NonInteractive,
    )
    .await
    .expect("llm disable");
    let dis_val: serde_json::Value = serde_json::from_slice(&dis_out).expect("disable json");
    assert_eq!(dis_val["enabled"], false);

    // 5. Remove clears keychain unless --keep-key
    run_llm(
        vec![
            "broomie",
            "--json",
            "config",
            "llm",
            "remove",
            "work-openai",
        ],
        PasswordPolicy::NonInteractive,
    )
    .await
    .expect("llm remove");
    assert_eq!(
        keychain
            .get_secret(
                broomie_core::config::BROOMIE_KEYCHAIN_SERVICE,
                "llm_profile:work-openai"
            )
            .expect("get_secret"),
        None
    );
}

#[tokio::test]
async fn m3c_track_ab_commands_and_pre_mutation_snapshot_flags() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let capture_backend = Arc::new(M1cCaptureBackend::new(
        tmp.path(),
        M1cBackendOverrides::default(),
    ));
    let backend: Arc<dyn CoreBackend> = capture_backend.clone();
    let mut out = Vec::new();

    // 1. backups status, dev models --vram-fit, dev models --dedupe, agents quotas, history --verify-chain
    for argv in [
        vec!["broomie", "--json", "backups", "status"],
        vec!["broomie", "--json", "dev", "models", "--vram-fit"],
        vec!["broomie", "--json", "dev", "llm-status"],
        vec![
            "broomie",
            "--json",
            "dev",
            "llm-unload",
            "ollama",
            "llama3.1:8b",
            "--dry-run",
        ],
        vec![
            "broomie",
            "--json",
            "dev",
            "vram-advisor",
            "/tmp/qwen2.5-7b-mlx",
            "--ctx",
            "32768",
            "--kv-quant",
            "q8_0",
            "--parallel",
            "2",
        ],
        vec![
            "broomie",
            "--json",
            "dev",
            "models",
            "--dedupe",
            "--action",
            "reflink",
            "--dry-run",
        ],
        vec![
            "broomie", "--json", "dev", "models", "--dedupe", "--action", "reflink", "-y",
        ],
        vec!["broomie", "--json", "agents", "quotas"],
        vec!["broomie", "--json", "history", "--verify-chain"],
    ] {
        let cli = Cli::try_parse_from(&argv).expect("parse m3c cmd");
        out.clear();
        execute_cli_with_confirm(cli, backend.clone(), &ConfirmPolicy::AlwaysYes, &mut out)
            .await
            .unwrap_or_else(|e| panic!("exec {argv:?}: {e}"));
        let _: serde_json::Value = serde_json::from_slice(&out).expect("valid json");
    }

    // 2. --snapshot and --no-snapshot mutual exclusion
    for bad in [
        vec!["broomie", "clean", "--snapshot", "--no-snapshot"],
        vec!["broomie", "uninstall", "foo", "--snapshot", "--no-snapshot"],
        vec!["broomie", "dupes", "--clean", "--snapshot", "--no-snapshot"],
        vec![
            "broomie",
            "optimize",
            "apply",
            "opt.id",
            "--snapshot",
            "--no-snapshot",
        ],
    ] {
        assert!(
            Cli::try_parse_from(&bad).is_err(),
            "conflicting snapshot flags must fail: {bad:?}"
        );
    }

    // 3. --snapshot / --no-snapshot temporarily apply PreMutationMode via SaveConfig and restore
    let clean_target = tmp.path().join("clean_target.tmp");
    std::fs::write(&clean_target, b"hello").expect("write target");
    drop(capture_backend.take_commands());
    let list_file = tmp.path().join("paths.txt");
    std::fs::write(&list_file, format!("{}\n", clean_target.display())).expect("write list");
    let cli_snap = Cli::try_parse_from([
        "broomie",
        "--json",
        "clean",
        "--paths-from",
        list_file.to_str().expect("utf8"),
        "--snapshot",
        "-y",
    ])
    .expect("parse clean --snapshot");
    out.clear();
    execute_cli_with_confirm(
        cli_snap,
        backend.clone(),
        &ConfirmPolicy::AlwaysYes,
        &mut out,
    )
    .await
    .expect("clean --snapshot");
    let new_cmds = capture_backend.take_commands();
    assert!(
        new_cmds.iter().any(|c| matches!(
            c,
            CoreCommand::SaveConfig(cfg)
                if cfg.pre_mutation_policy.mode == broomie_core::PreMutationMode::ForceSnapshot
        )),
        "expected temporary SaveConfig(Box::new(ForceSnapshot))"
    );
    assert_eq!(
        backend.config().pre_mutation_policy.mode,
        broomie_core::PreMutationMode::SmartDefault,
        "original PreMutationMode must be restored after operation"
    );

    // 4. recover rollback-snapshot <REF> -y --json
    let snap_ref = broomie_core::SnapshotRef {
        provider: broomie_core::PreMutationSnapshotProvider::CowVault,
        id: "snap-m3c-test".to_string(),
        created_at_ms: 1_700_000_000_000,
        label: "test".to_string(),
        target_root: tmp.path().to_path_buf(),
        rollback_supported: true,
    };
    let snap_json = snap_ref.to_json().expect("serialize snap_ref");
    let cli_rb = Cli::try_parse_from([
        "broomie",
        "--json",
        "recover",
        "rollback-snapshot",
        &snap_json,
        "-y",
    ])
    .expect("parse rollback-snapshot");
    out.clear();
    execute_cli_with_confirm(cli_rb, backend.clone(), &ConfirmPolicy::AlwaysYes, &mut out)
        .await
        .expect("rollback-snapshot");
    let rb_val: serde_json::Value = serde_json::from_slice(&out).expect("rb json");
    assert_eq!(rb_val["succeeded"], true);
}

#[tokio::test]
async fn cli_m4_track_c_and_d_commands_json_human_and_vi_locale() {
    use broomie_core::analyzer::{
        LvmThinVolumeAudit, VolumeSpaceBreakdown, WindowsVolumeAccounting, ZfsArcStats,
        ZfsDatasetAccounting, ZfsPoolAccounting, ZfsVolumeAudit,
    };

    let tmp = tempfile::tempdir().expect("tempdir");
    let backend = mock_backend();

    // 1. `broomie forecast --mount / --lookback-days 14` (JSON + EN + VI)
    let cli_fc_json = Cli::try_parse_from([
        "broomie",
        "--json",
        "forecast",
        "--mount",
        "/",
        "--lookback-days",
        "14",
    ])
    .expect("parse forecast json");
    let mut out = Vec::new();
    execute_cli(cli_fc_json, backend.clone(), &mut out)
        .await
        .expect("forecast json");
    let fc_val: serde_json::Value = serde_json::from_slice(&out).expect("valid forecast json");
    assert_eq!(fc_val["soonest_exhaustion_mount"], "/");
    assert!(fc_val["volumes"].is_array());
    assert!(fc_val["volumes"][0]["buy_days_reclaim_estimate"].is_object());

    for (lang_flag, expected) in [
        ("en", "Disk Exhaustion Forecast"),
        ("vi", "Dự báo cạn dung lượng ổ đĩa"),
    ] {
        let cli_fc = Cli::try_parse_from(["broomie", "--lang", lang_flag, "forecast"])
            .expect("parse forecast human");
        out.clear();
        execute_cli(cli_fc, backend.clone(), &mut out)
            .await
            .expect("forecast human");
        let text = String::from_utf8(out.clone()).expect("utf8");
        assert!(text.contains(expected), "lang={lang_flag}: {text}");
    }

    // 2. `broomie pools` & `broomie pools status` (JSON + EN + VI)
    for args in [
        vec!["broomie", "--json", "pools"],
        vec!["broomie", "--json", "pools", "status"],
    ] {
        let cli_pools = Cli::try_parse_from(args).expect("parse pools json");
        out.clear();
        execute_cli(cli_pools, backend.clone(), &mut out)
            .await
            .expect("pools json");
        let val: serde_json::Value = serde_json::from_slice(&out).expect("pools json");
        assert!(val["pools"].is_array());
        assert!(val["retention_advisories"].is_array());
    }
    for (lang_flag, expected) in [("en", "Storage Pools"), ("vi", "Nhóm lưu trữ")] {
        let cli_pools = Cli::try_parse_from(["broomie", "--lang", lang_flag, "pools", "status"])
            .expect("parse pools human");
        out.clear();
        execute_cli(cli_pools, backend.clone(), &mut out)
            .await
            .expect("pools human");
        let text = String::from_utf8(out.clone()).expect("utf8");
        assert!(text.contains(expected), "lang={lang_flag}: {text}");
    }

    // 3. `broomie rules repo sync <source> [--pubkey <hex>] [--dry-run]`
    let cli_sync = Cli::try_parse_from([
        "broomie",
        "--json",
        "rules",
        "repo",
        "sync",
        "https://example.invalid/pack",
        "--pubkey",
        "deadbeef",
        "--dry-run",
    ])
    .expect("parse rules repo sync");
    out.clear();
    execute_cli(cli_sync, backend.clone(), &mut out)
        .await
        .expect("rules repo sync");
    let sync_val: serde_json::Value = serde_json::from_slice(&out).expect("sync json");
    assert_eq!(sync_val["dry_run"], true);

    let cli_sync_vi = Cli::try_parse_from([
        "broomie",
        "--lang",
        "vi",
        "rules",
        "repo",
        "sync",
        "https://example.invalid/pack",
        "--dry-run",
    ])
    .expect("parse rules repo sync vi");
    out.clear();
    execute_cli(cli_sync_vi, backend.clone(), &mut out)
        .await
        .expect("rules repo sync vi");
    let sync_text = String::from_utf8(out.clone()).expect("utf8");
    assert!(sync_text.contains("Đồng bộ gói quy tắc cộng đồng"));
    assert!(sync_text.contains("Cẩn trọng"));

    // 4. `broomie policy validate` & `broomie policy diff`
    let valid_policy = tmp.path().join("policy.toml");
    std::fs::write(
        &valid_policy,
        "version = 1\nrisk_ceiling = \"Moderate\"\nmin_age_days = 14\n",
    )
    .expect("write valid policy");
    let invalid_policy = tmp.path().join("bad_policy.toml");
    std::fs::write(&invalid_policy, "version = 99\napi_key = \"secret\"\n")
        .expect("write invalid policy");

    let cli_pv_ok = Cli::try_parse_from([
        "broomie",
        "--json",
        "policy",
        "validate",
        valid_policy.to_str().expect("utf8"),
    ])
    .expect("parse policy validate ok");
    out.clear();
    execute_cli(cli_pv_ok, backend.clone(), &mut out)
        .await
        .expect("policy validate ok");
    let pv_ok_val: serde_json::Value = serde_json::from_slice(&out).expect("pv ok json");
    assert_eq!(pv_ok_val["valid"], true);

    let cli_pv_bad = Cli::try_parse_from([
        "broomie",
        "--json",
        "policy",
        "validate",
        invalid_policy.to_str().expect("utf8"),
    ])
    .expect("parse policy validate bad");
    out.clear();
    let err = execute_cli(cli_pv_bad, backend.clone(), &mut out)
        .await
        .expect_err("invalid policy must return findings error");
    let (exit_code, code, _) = crate::output::classify_error_report(&err);
    assert_eq!(exit_code, crate::output::CliExitCode::Findings);
    assert_eq!(code, "policy_invalid");

    let cli_pd = Cli::try_parse_from([
        "broomie",
        "--json",
        "policy",
        "diff",
        valid_policy.to_str().expect("utf8"),
    ])
    .expect("parse policy diff");
    out.clear();
    execute_cli(cli_pd, backend.clone(), &mut out)
        .await
        .expect("policy diff");
    let pd_val: serde_json::Value = serde_json::from_slice(&out).expect("pd json");
    assert_eq!(pd_val["has_changes"], true);

    // 5. `broomie ci-clean`
    let cli_ci = Cli::try_parse_from([
        "broomie",
        "ci-clean",
        "--target-free-gb",
        "10",
        "--dry-run",
        "--github-summary",
        "--category",
        "DevGlobal",
    ])
    .expect("parse ci-clean");
    out.clear();
    execute_cli(cli_ci, backend.clone(), &mut out)
        .await
        .expect("ci-clean");
    let ci_text = String::from_utf8(out.clone()).expect("utf8");
    assert!(ci_text.contains("CI Runner Reclaim"));

    // 6. `broomie fleet status|proposals|import-ssh|import-tailscale`
    for sub in ["status", "proposals", "import-ssh", "import-tailscale"] {
        let cli_fl = Cli::try_parse_from(["broomie", "--json", "fleet", sub])
            .expect("parse fleet subcommand");
        out.clear();
        execute_cli(cli_fl, backend.clone(), &mut out)
            .await
            .expect("fleet subcommand");
        let fl_val: serde_json::Value = serde_json::from_slice(&out).expect("fleet json");
        assert!(fl_val.is_object());
    }

    // 7. `broomie dev nix-pins`
    for (lang_flag, expected) in [("en", "Nix GC-Root Pins"), ("vi", "Chân giữ Nix GC-Root")] {
        let cli_nix = Cli::try_parse_from(["broomie", "--lang", lang_flag, "dev", "nix-pins"])
            .expect("parse dev nix-pins");
        out.clear();
        execute_cli(cli_nix, backend.clone(), &mut out)
            .await
            .expect("dev nix-pins");
        let text = String::from_utf8(out.clone()).expect("utf8");
        assert!(text.contains(expected), "lang={lang_flag}: {text}");
    }

    // 8. 3-OS Space Lens fields (`zfs_audit`, `lvm_thin_audit`, `windows_accounting`) in human + JSON
    let sample_output = crate::commands::analyze::AnalyzeOutput {
        root: PathBuf::from("/"),
        basis: broomie_core::analyzer::DiskSizeBasis::Allocated,
        disk_tree: broomie_core::analyzer::DiskTreeNode {
            name: "/".to_string(),
            path: PathBuf::from("/"),
            size_bytes: 1024,
            apparent_bytes: 1024,
            is_dir: true,
            file_count: 1,
            dir_count: 1,
            modified_at: None,
            children: Vec::new(),
        },
        large_files: Vec::new(),
        hidden_space_insights: Vec::new(),
        volume_breakdown: Some(VolumeSpaceBreakdown {
            mount_point: PathBuf::from("/"),
            filesystem: "tank/root".to_string(),
            total_bytes: 100_000,
            used_bytes: 50_000,
            available_bytes: 50_000,
            scanned_bytes: 40_000,
            zfs_audit: Some(ZfsVolumeAudit {
                dataset: ZfsDatasetAccounting {
                    name: "tank/root".to_string(),
                    pool: "tank".to_string(),
                    mountpoint: Some(PathBuf::from("/")),
                    used_bytes: 45_000,
                    referenced_bytes: 40_000,
                    used_by_snapshots_bytes: 5_000,
                    used_by_dataset_bytes: 38_000,
                    used_by_children_bytes: 2_000,
                    used_by_refreservation_bytes: 0,
                    available_bytes: 50_000,
                    compressratio: Some(1.4),
                    origin: Some("tank/root@base".to_string()),
                    is_clone: true,
                },
                pool: Some(ZfsPoolAccounting {
                    name: "tank".to_string(),
                    size_bytes: 100_000,
                    alloc_bytes: 50_000,
                    free_bytes: 50_000,
                    fragmentation_percent: Some(12),
                    dedup_ratio: Some(1.0),
                    health: "ONLINE".to_string(),
                }),
                arc: Some(ZfsArcStats {
                    size_bytes: 4_096,
                    c_min_bytes: 1_024,
                    c_max_bytes: 8_192,
                    hits: 90,
                    misses: 10,
                    hit_ratio_percent: 90.0,
                }),
                sibling_datasets_used_bytes: 5_000,
                clone_shared_bytes: 2_000,
                snapshot_names: vec!["tank/root@base".to_string()],
            }),
            lvm_thin_audit: Some(LvmThinVolumeAudit {
                vg_name: "vg0".to_string(),
                lv_name: "root".to_string(),
                pool_name: "thinpool".to_string(),
                lv_virtual_bytes: 80_000,
                lv_data_percent: Some(50.0),
                lv_physical_allocated_bytes: 40_000,
                pool_physical_bytes: 60_000,
                pool_data_percent: Some(66.7),
                pool_data_allocated_bytes: 40_000,
                pool_metadata_bytes: None,
                pool_metadata_percent: None,
                pool_metadata_allocated_bytes: None,
                pool_total_virtual_bytes: 80_000,
                overcommit_ratio: 1.33,
                is_overcommitted: true,
                sibling_thin_volumes_count: 1,
                unmapped_or_snapshot_delta_bytes: 1_024,
            }),
            windows_accounting: Some(WindowsVolumeAccounting {
                filesystem: "NTFS".to_string(),
                vss_used_bytes: 2_048,
                vss_allocated_bytes: 4_096,
                vss_max_bytes: Some(16_384),
                pagefile_bytes: 4_096,
                hiberfil_bytes: 2_048,
                swapfile_bytes: 512,
                system_paging_total_bytes: 6_656,
                system_paging_unaccounted_bytes: 6_656,
            }),
            ..VolumeSpaceBreakdown::default()
        }),
        color_by: None,
        colored_entries: Vec::new(),
        flat_files: Vec::new(),
        extensions: Vec::new(),
        age_matrix: Vec::new(),
        mime_histogram: Vec::new(),
        btrfs_compsize: None,
        btrfs_qgroups: Vec::new(),
    };
    let json_val = serde_json::to_value(&sample_output).expect("serialize AnalyzeOutput");
    assert_eq!(
        json_val["volume_breakdown"]["zfs_audit"]["dataset"]["name"],
        "tank/root"
    );
    assert_eq!(
        json_val["volume_breakdown"]["lvm_thin_audit"]["is_overcommitted"],
        true
    );
    assert_eq!(
        json_val["volume_breakdown"]["windows_accounting"]["filesystem"],
        "NTFS"
    );

    let mut human_buf = Vec::new();
    crate::commands::analyze::write_analyze_human(&mut human_buf, &sample_output, 10, 1024)
        .expect("write_analyze_human");
    let human_str = String::from_utf8(human_buf).expect("utf8");
    assert!(human_str.contains("ZFS Audit (dataset=tank/root, pool=tank)"));
    assert!(human_str.contains("LVM Thin Audit (vg=vg0, lv=root, pool=thinpool)"));
    assert!(human_str.contains("[OVERCOMMITTED]"));
    assert!(human_str.contains("Windows Volume Accounting (NTFS)"));
}

#[tokio::test]
async fn wave2_dev_and_clean_profile_dev_default_permanent_with_trash_opt_in() {
    let backend = mock_backend();

    let run_json = |args: &[&str]| {
        let backend_c = backend.clone();
        let cli = Cli::try_parse_from(args).expect("parse cli");
        async move {
            let mut out = Vec::new();
            execute_cli_with_confirm(
                cli,
                backend_c,
                &ConfirmPolicy::RefuseNonInteractive,
                &mut out,
            )
            .await
            .expect("execute cli");
            serde_json::from_slice::<serde_json::Value>(&out).expect("parse json")
        }
    };

    // broomie dev --clean defaults to Permanent, --trash opts into Trash.
    let dev_perm = run_json(&["broomie", "dev", "--clean", "-y", "--json"]).await;
    assert_eq!(dev_perm["mode"], "Permanent");
    let dev_trash = run_json(&["broomie", "dev", "--clean", "--trash", "-y", "--json"]).await;
    assert_eq!(dev_trash["mode"], "Trash");

    // broomie dev agent-storage --clean defaults Permanent (tested above) and accepts --trash.
    let agent_trash = run_json(&[
        "broomie",
        "dev",
        "agent-storage",
        "--clean",
        "--trash",
        "-y",
        "--json",
    ])
    .await;
    assert_eq!(agent_trash["mode"], "Trash");

    // broomie clean --profile dev defaults Permanent while --profile dev --trash opts into Trash,
    // and --profile quick retains Trash default.
    let clean_dev_perm = run_json(&["broomie", "clean", "--profile", "dev", "-y", "--json"]).await;
    assert_eq!(clean_dev_perm["mode"], "Permanent");
    let clean_dev_trash = run_json(&[
        "broomie",
        "clean",
        "--profile",
        "dev",
        "--trash",
        "-y",
        "--json",
    ])
    .await;
    assert_eq!(clean_dev_trash["mode"], "Trash");
    let clean_quick = run_json(&["broomie", "clean", "--profile", "quick", "-y", "--json"]).await;
    assert_eq!(clean_quick["mode"], "Trash");
}

#[tokio::test]
async fn agents_firewall_dispatches_sample_mcp_firewall_json_and_human() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let capture_backend = Arc::new(M1cCaptureBackend::new(
        tmp.path(),
        M1cBackendOverrides::default(),
    ));
    let backend: Arc<dyn CoreBackend> = capture_backend.clone();

    let cli_json =
        Cli::try_parse_from(["broomie", "--json", "agents", "firewall"]).expect("parse firewall");
    let mut json_out = Vec::new();
    execute_cli_with_confirm(
        cli_json,
        backend.clone(),
        &ConfirmPolicy::AlwaysYes,
        &mut json_out,
    )
    .await
    .expect("execute agents firewall --json");

    let dispatched = capture_backend.take_commands();
    assert!(
        dispatched
            .iter()
            .any(|cmd| matches!(cmd, CoreCommand::SampleMcpFirewall)),
        "expected CoreCommand::SampleMcpFirewall, got: {dispatched:?}"
    );
    let parsed: serde_json::Value = serde_json::from_slice(&json_out).expect("valid firewall json");
    assert_eq!(parsed["inspected_mcp_count"], 2);
    assert_eq!(parsed["telemetry_mode"], "mock_os_proc_socket_fallback");
    assert_eq!(parsed["alerts"][0]["server_name"], "fetch");
    assert_eq!(parsed["alerts"][0]["severity"], "critical");
    assert_eq!(
        parsed["alerts"][0]["violation_kind"],
        "sensitive_credential_read"
    );

    let cli_human =
        Cli::try_parse_from(["broomie", "agents", "firewall"]).expect("parse firewall human");
    let mut human_out = Vec::new();
    execute_cli_with_confirm(
        cli_human,
        backend,
        &ConfirmPolicy::AlwaysYes,
        &mut human_out,
    )
    .await
    .expect("execute agents firewall human");
    let text = String::from_utf8(human_out).expect("utf8");
    assert!(
        text.contains("MCP Runtime Firewall"),
        "header missing: {text}"
    );
    assert!(text.contains("fetch"), "server name missing: {text}");
    assert!(text.contains("proc_fd"), "source missing: {text}");
}

#[tokio::test]
async fn cli_agents_ingest_rejects_non_loopback_and_sessions_lists_report() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let capture_backend = Arc::new(M1cCaptureBackend::new(
        tmp.path(),
        M1cBackendOverrides::default(),
    ));
    let backend: Arc<dyn CoreBackend> = capture_backend.clone();

    // 1. Non-loopback bind MUST fail closed.
    let cancel = tokio_util::sync::CancellationToken::new();
    let mut err_out = Vec::new();
    let bad = crate::commands::agents::run_ingest(
        "0.0.0.0",
        43180,
        true,
        &backend,
        cancel.clone(),
        &mut err_out,
    )
    .await;
    assert!(bad.is_err(), "non-loopback 0.0.0.0 must be rejected");

    // 2. CLI parser accepts `agents ingest --port 43180 --bind 127.0.0.1 --json`.
    let parsed_ingest = Cli::try_parse_from([
        "broomie",
        "--json",
        "agents",
        "ingest",
        "--port",
        "43180",
        "--bind",
        "127.0.0.1",
    ])
    .expect("parse agents ingest");
    assert!(matches!(
        parsed_ingest.command,
        Some(Commands::Agents(crate::cli::AgentsArgs {
            command: crate::cli::AgentsSubcommand::Ingest { port: 43180, .. }
        }))
    ));

    // 3. `agents sessions --json` dispatches ListAgentIngestSessions & outputs report.
    let cli_sessions =
        Cli::try_parse_from(["broomie", "--json", "agents", "sessions"]).expect("parse sessions");
    let mut json_out = Vec::new();
    execute_cli_with_confirm(
        cli_sessions,
        backend,
        &ConfirmPolicy::AlwaysYes,
        &mut json_out,
    )
    .await
    .expect("execute agents sessions --json");

    let dispatched = capture_backend.take_commands();
    assert!(
        dispatched
            .iter()
            .any(|cmd| matches!(cmd, CoreCommand::ListAgentIngestSessions { .. })),
        "expected ListAgentIngestSessions, got: {dispatched:?}"
    );
    let val: serde_json::Value = serde_json::from_slice(&json_out).expect("valid sessions json");
    assert_eq!(val["sessions"][0]["harness_id"], "claude");
    assert_eq!(val["stuck_loop_alerts"][0]["tool_name"], "cargo test");
}

#[tokio::test]
async fn m4_resilience_smart_cli_commands_parse_and_execute() {
    let backend = mock_backend();

    // 1. `broomie backup drill --tool restic --repo /mnt/repo --dry-run --json` (using `backup` alias)
    let cli_drill = Cli::try_parse_from([
        "broomie",
        "--json",
        "backup",
        "drill",
        "--tool",
        "restic",
        "--repo",
        "/mnt/repo",
        "--dry-run",
    ])
    .expect("parse backup drill");
    let mut drill_out = Vec::new();
    execute_cli_with_confirm(
        cli_drill,
        Arc::clone(&backend),
        &ConfirmPolicy::RefuseNonInteractive,
        &mut drill_out,
    )
    .await
    .expect("execute backup drill");
    let drill_val: serde_json::Value = serde_json::from_slice(&drill_out).expect("drill json");
    assert_eq!(drill_val["tool"], "restic");
    assert_eq!(drill_val["dry_run"], true);
    assert_eq!(drill_val["sandbox_cleaned"], true);

    // 2. `broomie backups audit --json`
    let cli_audit = Cli::try_parse_from(["broomie", "--json", "backups", "audit"])
        .expect("parse backups audit");
    let mut audit_out = Vec::new();
    execute_cli_with_confirm(
        cli_audit,
        Arc::clone(&backend),
        &ConfirmPolicy::AlwaysYes,
        &mut audit_out,
    )
    .await
    .expect("execute backups audit");
    let audit_val: serde_json::Value = serde_json::from_slice(&audit_out).expect("audit json");
    assert!(audit_val["three_two_one"]["total_copies"].is_u64());

    // 3. `broomie smart history --json` & `broomie smart surface-scan`
    let cli_hist = Cli::try_parse_from(["broomie", "--json", "smart", "history"])
        .expect("parse smart history");
    let mut hist_out = Vec::new();
    execute_cli_with_confirm(
        cli_hist,
        Arc::clone(&backend),
        &ConfirmPolicy::AlwaysYes,
        &mut hist_out,
    )
    .await
    .expect("execute smart history");
    let hist_val: serde_json::Value = serde_json::from_slice(&hist_out).expect("history json");
    assert!(!hist_val["samples"].as_array().unwrap().is_empty());

    let cli_surf = Cli::try_parse_from([
        "broomie",
        "--json",
        "smart",
        "surface-scan",
        "/tmp/mock.img",
    ])
    .expect("parse smart surface-scan");
    let mut surf_out = Vec::new();
    execute_cli_with_confirm(
        cli_surf,
        Arc::clone(&backend),
        &ConfirmPolicy::AlwaysYes,
        &mut surf_out,
    )
    .await
    .expect("execute smart surface-scan");
    let surf_val: serde_json::Value = serde_json::from_slice(&surf_out).expect("surface json");
    assert_eq!(surf_val["read_only_attested"], true);

    // 4. `broomie recover snapshot-history "*.txt" --diff-base snapper:41 --diff-target snapper:42 --json`
    let cli_snap_hist = Cli::try_parse_from([
        "broomie",
        "--json",
        "recover",
        "snapshot-history",
        "*.txt",
        "--diff-base",
        "snapper:41",
        "--diff-target",
        "snapper:42",
    ])
    .expect("parse snapshot-history");
    let mut snap_out = Vec::new();
    execute_cli_with_confirm(
        cli_snap_hist,
        Arc::clone(&backend),
        &ConfirmPolicy::AlwaysYes,
        &mut snap_out,
    )
    .await
    .expect("execute snapshot-history");
    let snap_val: serde_json::Value = serde_json::from_slice(&snap_out).expect("snap history json");
    assert!(snap_val["history"]["versions"].is_array());
    assert!(snap_val["diff"]["modified_count"].is_u64());
}

#[tokio::test]
async fn cli_m4_wave4b_rclone_analyze_and_upgrade_skip_version() {
    let backend = mock_backend();

    // 1. `broomie analyze rclone:mybucket/backups --json`
    let cli_rc = Cli::try_parse_from(["broomie", "--json", "analyze", "rclone:mybucket/backups"])
        .expect("parse rclone analyze json");
    let mut rc_out = Vec::new();
    execute_cli(cli_rc, Arc::clone(&backend), &mut rc_out)
        .await
        .expect("execute rclone analyze json");
    let rc_val: serde_json::Value = serde_json::from_slice(&rc_out).expect("rclone json");
    assert_eq!(rc_val["read_only"], true);
    assert_eq!(rc_val["target_uri"], "rclone:mybucket/backups");
    assert!(rc_val["tree"]["size_bytes"].is_u64());

    for (lang_flag, expected) in [
        ("en", "Remote rclone Analysis (read-only)"),
        ("vi", "Phân tích rclone từ xa (chỉ đọc)"),
    ] {
        let cli_rc_human = Cli::try_parse_from([
            "broomie",
            "--lang",
            lang_flag,
            "analyze",
            "rclone:mybucket/backups",
        ])
        .expect("parse rclone analyze human");
        rc_out.clear();
        execute_cli(cli_rc_human, Arc::clone(&backend), &mut rc_out)
            .await
            .expect("execute rclone analyze human");
        let text = String::from_utf8(rc_out.clone()).expect("utf8");
        assert!(text.contains(expected), "lang={lang_flag}: {text}");
    }

    // 2. `broomie upgrade --skip-version brew:ripgrep@14.1.1 --json` persists in config
    let cli_skip = Cli::try_parse_from([
        "broomie",
        "--json",
        "upgrade",
        "--skip-version",
        "brew:ripgrep@14.1.1",
    ])
    .expect("parse upgrade --skip-version");
    let mut up_out = Vec::new();
    execute_cli_with_confirm(
        cli_skip,
        Arc::clone(&backend),
        &ConfirmPolicy::AlwaysYes,
        &mut up_out,
    )
    .await
    .expect("execute upgrade --skip-version");
    assert_eq!(
        backend
            .config()
            .skipped_package_versions
            .get("brew:ripgrep")
            .map(String::as_str),
        Some("14.1.1"),
        "expected persisted skipped_package_versions entry"
    );
    let up_val: serde_json::Value = serde_json::from_slice(&up_out).expect("upgrade json");
    assert_eq!(
        up_val["plan"]["policy"]["skipped_versions"]["brew:ripgrep"],
        "14.1.1"
    );

    // 3. `broomie upgrade --include-skipped --json` flips include_skipped in policy
    let cli_inc = Cli::try_parse_from(["broomie", "--json", "upgrade", "--include-skipped"])
        .expect("parse upgrade --include-skipped");
    up_out.clear();
    execute_cli_with_confirm(
        cli_inc,
        Arc::clone(&backend),
        &ConfirmPolicy::AlwaysYes,
        &mut up_out,
    )
    .await
    .expect("execute upgrade --include-skipped");
    let inc_val: serde_json::Value = serde_json::from_slice(&up_out).expect("upgrade inc json");
    assert_eq!(inc_val["plan"]["policy"]["include_skipped"], true);
}
