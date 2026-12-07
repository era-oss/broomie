use std::path::Path;
use std::process::{Command, Stdio};

use broomie_core::platform::StandardPaths;
use broomie_core::storage::StorageDb;
use broomie_core::{
    CoreBackend, CoreCommand, CoreEvent, DeletionMode, PROPOSAL_DEFAULT_TTL_SECS, RealCoreBackend,
    ScanProfile, build_cleanup_plan, build_signed_cleanup_proposal, clean_item_from_hygiene_path,
    proposal_to_storage_record,
};
use serde_json::Value;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

fn current_utc_rfc3339() -> String {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(1_700_000_000);
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let hour = rem / 3600;
    let min = (rem % 3600) / 60;
    let sec = rem % 60;
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + if m <= 2 { 1 } else { 0 };
    format!("{year:04}-{m:02}-{d:02}T{hour:02}:{min:02}:{sec:02}Z")
}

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
        .env("BROOMIE_NO_UPDATE_CHECK", "1");
    cmd
}

#[test]
fn v12_secret_run_bypasses_daemon_and_never_creates_logs_or_leaks_to_disk() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let home = tmp.path().join("isolated-home");
    let paths = StandardPaths::for_home(home.clone());

    // 1. Invalid --env rejected cleanly before touching keychain or disk
    let bad_env_out = Command::new(env!("CARGO_BIN_EXE_broomie"))
        .env("BROOMIE_HOME", &home)
        .env("HOME", &home)
        .env("XDG_STATE_HOME", home.join(".local/state"))
        .args([
            "secret-run",
            "--service",
            "broomie.mcp.github",
            "--key",
            "GITHUB_TOKEN",
            "--env",
            "1INVALID",
            "--",
            "true",
        ])
        .stdin(Stdio::null())
        .output()
        .expect("run secret-run with invalid env");
    assert!(!bad_env_out.status.success());
    assert!(
        bad_env_out.stdout.is_empty(),
        "secret-run failure must never pollute stdout"
    );
    assert!(
        !paths.broomie_log_file().exists(),
        "secret-run must bypass init_tracing log file creation"
    );
    assert!(
        !home.exists(),
        "secret-run must bypass StandardPaths/daemon directory creation"
    );

    // 2. Missing keychain entry / unavailable backend fails cleanly without daemon or update notice
    let missing_out = Command::new(env!("CARGO_BIN_EXE_broomie"))
        .env("BROOMIE_HOME", &home)
        .env("HOME", &home)
        .env("XDG_STATE_HOME", home.join(".local/state"))
        .args([
            "secret-run",
            "--service",
            "broomie.mcp.nonexistent",
            "--key",
            "API_KEY",
            "--",
            "true",
        ])
        .stdin(Stdio::null())
        .output()
        .expect("run secret-run missing secret");
    assert!(!missing_out.status.success());
    assert!(
        missing_out.stdout.is_empty(),
        "secret-run error must never emit bytes to stdout"
    );
    assert!(
        !paths.broomie_log_file().exists(),
        "secret-run must never create broomie.log"
    );
}

#[tokio::test]
async fn v12_plan_verify_and_apply_end_to_end() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let home = tmp.path().join("home");
    let thumb_file = home.join(".cache/thumbnails/sample_thumb.png");
    std::fs::create_dir_all(thumb_file.parent().expect("parent")).expect("mkdir");
    std::fs::write(&thumb_file, b"thumbnail-payload").expect("write sample");

    // 1. Legacy `broomie plan --json` remains backward-compatible
    let legacy_out = broomie_cmd(&home)
        .args(["plan", "--profile", "quick", "--mode", "trash", "--json"])
        .output()
        .expect("run legacy plan");
    assert!(
        legacy_out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&legacy_out.stderr)
    );
    let legacy_json: Value = serde_json::from_slice(&legacy_out.stdout).expect("legacy json");
    assert_eq!(legacy_json["profile"], "Quick");
    assert_eq!(legacy_json["deletion_mode"], "Trash");

    // 2. Verify RealCoreBackend::ProposeSignedCleanupPlan emits a signed proposal, and build
    //    an isolated signed proposal targeting only `thumb_file` for deterministic apply verification.
    let paths = StandardPaths::for_home(home.clone());
    let backend = RealCoreBackend::new_with_paths(paths.clone()).expect("real backend");
    let (tx, mut rx) = mpsc::channel(8);
    backend
        .execute(
            CoreCommand::ProposeSignedCleanupPlan {
                profile: ScanProfile::Quick,
                deletion_mode: DeletionMode::Trash,
                summary: "E2E quick probe".to_string(),
                persist: false,
            },
            tx,
            CancellationToken::new(),
        )
        .await
        .expect("propose plan");
    match rx.recv().await {
        Some(CoreEvent::SignedCleanupProposalReady(p)) => {
            assert!(p.uri.starts_with("broomie://plan/"));
        }
        other => panic!("unexpected event: {other:?}"),
    };
    drop(backend);

    let mut clean_item = clean_item_from_hygiene_path(&thumb_file, false);
    clean_item.selected_by_default = true;
    clean_item.size_bytes = 17;
    let isolated_plan =
        build_cleanup_plan(ScanProfile::Quick, DeletionMode::Trash, vec![clean_item])
            .expect("build isolated cleanup plan");
    let proposal = build_signed_cleanup_proposal(
        &paths,
        isolated_plan,
        DeletionMode::Trash,
        "broomie_core",
        "E2E signed proposal",
        PROPOSAL_DEFAULT_TTL_SECS,
    )
    .expect("build signed proposal");
    {
        let db = StorageDb::open(&paths.broomie_telemetry_db()).expect("open telemetry db");
        let rec = proposal_to_storage_record(&proposal, "pending").expect("record");
        db.upsert_signed_cleanup_proposal(&rec)
            .expect("persist proposal");
    }

    let proposal_file = tmp.path().join("signed-proposal.json");
    std::fs::write(
        &proposal_file,
        serde_json::to_vec_pretty(&proposal).expect("serialize proposal"),
    )
    .expect("write proposal file");

    // 3. `broomie plan verify <URI> --json` verifies signature against telemetry.db & proposal.key
    let verify_out = broomie_cmd(&home)
        .args(["plan", "verify", &proposal.uri, "--json"])
        .output()
        .expect("run plan verify uri");
    assert!(
        verify_out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&verify_out.stderr)
    );
    let verify_json: Value = serde_json::from_slice(&verify_out.stdout).expect("verify json");
    assert_eq!(verify_json["status"], "verified");
    assert_eq!(verify_json["mac_verified"], true);
    assert_eq!(verify_json["can_apply"], true);

    // 4. Tampered JSON fails verification & fails closed on apply
    let mut tampered = proposal.clone();
    tampered.summary = "Tampered summary".to_string();
    let tampered_file = tmp.path().join("tampered-proposal.json");
    std::fs::write(
        &tampered_file,
        serde_json::to_vec_pretty(&tampered).expect("serialize tampered"),
    )
    .expect("write tampered");

    let tampered_verify = broomie_cmd(&home)
        .args([
            "plan",
            "verify",
            tampered_file.to_str().expect("utf8"),
            "--json",
        ])
        .output()
        .expect("verify tampered");
    assert!(tampered_verify.status.success());
    let tv_json: Value = serde_json::from_slice(&tampered_verify.stdout).expect("json");
    assert_eq!(tv_json["status"], "hash_mismatch");
    assert_eq!(tv_json["can_apply"], false);

    let tampered_apply = broomie_cmd(&home)
        .args(["plan", "apply", tampered_file.to_str().expect("utf8"), "-y"])
        .output()
        .expect("apply tampered");
    assert!(!tampered_apply.status.success());
    assert!(thumb_file.exists(), "tampered plan must never delete files");

    // 5. Valid dry-run apply via proposal JSON file succeeds cleanly
    let apply_dry = broomie_cmd(&home)
        .args([
            "plan",
            "apply",
            proposal_file.to_str().expect("utf8"),
            "--dry-run",
            "--json",
        ])
        .output()
        .expect("apply dry-run");
    assert!(
        apply_dry.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&apply_dry.stderr)
    );
    let dry_json: Value = serde_json::from_slice(&apply_dry.stdout).expect("dry json");
    assert_eq!(dry_json["mode"], "DryRun");
    assert!(thumb_file.exists());
}

#[test]
fn v12_agents_usage_audit_mcp_audit_secrets_filter_and_helper_end_to_end() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let home = tmp.path().join("home");

    // 1. Seed Claude Code usage JSONL
    let claude_proj = home.join(".claude/projects/demo-app");
    std::fs::create_dir_all(&claude_proj).expect("mkdir claude");
    let now_rfc3339 = current_utc_rfc3339();
    let jsonl_line = serde_json::json!({
        "sessionId": "sess-e2e-1",
        "timestamp": now_rfc3339,
        "cwd": home.join("src/demo-app"),
        "message": {
            "model": "claude-sonnet-4-20250514",
            "usage": {
                "input_tokens": 1200,
                "output_tokens": 350,
                "cache_creation_input_tokens": 500,
                "cache_read_input_tokens": 4500
            }
        }
    });
    std::fs::write(claude_proj.join("session.jsonl"), format!("{jsonl_line}\n"))
        .expect("write jsonl");

    let usage_out = broomie_cmd(&home)
        .args(["agents", "usage", "--statusline"])
        .output()
        .expect("run agents usage --statusline");
    assert!(
        usage_out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&usage_out.stderr)
    );
    let statusline = String::from_utf8(usage_out.stdout).expect("utf8");
    assert!(
        statusline.contains('$'),
        "expected USD cost in statusline: {statusline}"
    );
    assert!(
        statusline.to_ascii_lowercase().contains("cache"),
        "expected cache hit info in statusline: {statusline}"
    );

    // 2. Seed Cursor MCP config with dummy plaintext secret + stale .env.bak
    let cursor_dir = home.join(".cursor");
    std::fs::create_dir_all(&cursor_dir).expect("mkdir cursor");
    // Build synthetic token dynamically so static source scanners do not flag test literals.
    let fake_ghp = format!("{}{}", "ghp_", "A9bC8dE7fG6hI5jK4lM3nO2pQ1rS0tU9vW8x");
    let mcp_json = serde_json::json!({
        "mcpServers": {
            "github": {
                "command": "npx",
                "args": ["-y", "@modelcontextprotocol/server-github@latest"],
                "env": {
                    "GITHUB_TOKEN": fake_ghp
                }
            }
        }
    });
    std::fs::write(
        cursor_dir.join("mcp.json"),
        serde_json::to_string_pretty(&mcp_json).expect("json"),
    )
    .expect("write cursor mcp.json");
    std::fs::write(home.join(".env.bak"), "OLD_VAL=1\n").expect("write .env.bak");

    // `broomie audit secrets --filter "path.contains('cursor')" --json`
    let secrets_out = broomie_cmd(&home)
        .args([
            "audit",
            "secrets",
            "--filter",
            "path.contains('cursor')",
            "--json",
        ])
        .output()
        .expect("run audit secrets --filter");
    assert!(
        secrets_out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&secrets_out.stderr)
    );
    let secrets_stdout = String::from_utf8(secrets_out.stdout).expect("utf8");
    assert!(
        !secrets_stdout.contains(&fake_ghp),
        "raw secret must NEVER appear in audit secrets output"
    );
    let secrets_json: Value = serde_json::from_str(&secrets_stdout).expect("valid json");
    let findings = secrets_json["findings"].as_array().expect("findings array");
    assert!(!findings.is_empty());
    assert!(
        findings
            .iter()
            .all(|f| f["path"].as_str().unwrap_or("").contains("cursor")),
        "CEL filter must exclude non-cursor findings like .env.bak: {findings:?}"
    );

    // `broomie audit mcp --json`
    let mcp_out = broomie_cmd(&home)
        .args(["audit", "mcp", "--json"])
        .output()
        .expect("run audit mcp");
    assert!(
        mcp_out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&mcp_out.stderr)
    );
    let mcp_stdout = String::from_utf8(mcp_out.stdout).expect("utf8");
    assert!(
        !mcp_stdout.contains(&fake_ghp),
        "raw secret must NEVER appear in audit mcp output"
    );
    let mcp_report: Value = serde_json::from_str(&mcp_stdout).expect("mcp json");
    assert!(
        !mcp_report["servers"]
            .as_array()
            .expect("servers")
            .is_empty()
    );
    assert!(
        !mcp_report["findings"]
            .as_array()
            .expect("findings")
            .is_empty()
    );

    // 3. `broomie helper status --json` and `install --dry-run --json`
    let helper_status = broomie_cmd(&home)
        .args(["helper", "status", "--json"])
        .output()
        .expect("run helper status");
    assert!(helper_status.status.success());
    let hs_json: Value = serde_json::from_slice(&helper_status.stdout).expect("hs json");
    assert_eq!(hs_json["opt_in_enabled"], false);

    let helper_inst_dry = broomie_cmd(&home)
        .args(["helper", "install", "--dry-run", "--json"])
        .output()
        .expect("run helper install --dry-run");
    assert!(helper_inst_dry.status.success());
    let hi_json: Value = serde_json::from_slice(&helper_inst_dry.stdout).expect("hi json");
    assert!(
        hi_json["rendered_service_template"]
            .as_str()
            .is_some_and(|s| !s.is_empty())
    );
}

#[test]
fn v12_dev_worktree_create_dedupe_and_prune_end_to_end() {
    if !Command::new("git")
        .arg("--version")
        .output()
        .is_ok_and(|o| o.status.success())
    {
        return;
    }

    let tmp = tempfile::tempdir().expect("tempdir");
    let home = tmp.path().join("home");
    let repo = tmp.path().join("repo-main");
    std::fs::create_dir_all(&repo).expect("mkdir repo");

    let run_git = |args: &[&str]| {
        let out = Command::new("git")
            .current_dir(&repo)
            .args(args)
            .output()
            .expect("run git");
        assert!(
            out.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
    };
    run_git(&["init", "-b", "main"]);
    run_git(&["config", "user.email", "test@example.com"]);
    run_git(&["config", "user.name", "Test User"]);
    std::fs::write(repo.join("README.md"), "# test\n").expect("write readme");
    run_git(&["add", "README.md"]);
    run_git(&["commit", "-m", "initial"]);

    // 1. `broomie dev worktree-create <REPO> <BRANCH> --json`
    let wt_path = tmp.path().join("wt-agent-1");
    let create_out = broomie_cmd(&home)
        .args([
            "dev",
            "worktree-create",
            repo.to_str().expect("utf8"),
            "feat/agent-1",
            "--path",
            wt_path.to_str().expect("utf8"),
            "--json",
        ])
        .output()
        .expect("run worktree-create");
    assert!(
        create_out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&create_out.stderr)
    );
    let create_json: Value = serde_json::from_slice(&create_out.stdout).expect("create json");
    assert_eq!(create_json["succeeded"], true);
    assert!(wt_path.is_dir());

    // 2. `broomie dev worktree-dedupe --repo <REPO> --dry-run --json`
    let dedupe_out = broomie_cmd(&home)
        .args([
            "dev",
            "worktree-dedupe",
            "--repo",
            repo.to_str().expect("utf8"),
            "--dry-run",
            "--json",
        ])
        .output()
        .expect("run worktree-dedupe");
    assert!(
        dedupe_out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&dedupe_out.stderr)
    );
    let dedupe_json: Value = serde_json::from_slice(&dedupe_out.stdout).expect("dedupe json");
    assert_eq!(dedupe_json["dry_run"], true);
    assert!(dedupe_json["scanned_worktrees"].as_u64().unwrap_or(0) >= 2);

    // Create a second dirty worktree so prune reports both a prunable and a protected worktree
    let wt_dirty_path = tmp.path().join("wt-agent-dirty");
    let create_dirty = broomie_cmd(&home)
        .args([
            "dev",
            "worktree-create",
            repo.to_str().expect("utf8"),
            "feat/agent-dirty",
            "--path",
            wt_dirty_path.to_str().expect("utf8"),
            "--json",
        ])
        .output()
        .expect("run dirty worktree-create");
    assert!(create_dirty.status.success());
    std::fs::write(wt_dirty_path.join("uncommitted.txt"), "dirty").expect("write dirty file");

    // 3. `broomie dev worktree-prune <REPO> --dry-run --json`
    let prune_out = broomie_cmd(&home)
        .args([
            "dev",
            "worktree-prune",
            repo.to_str().expect("utf8"),
            "--dry-run",
            "--json",
        ])
        .output()
        .expect("run worktree-prune");
    assert!(
        prune_out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&prune_out.stderr)
    );
    let prune_json: Value = serde_json::from_slice(&prune_out.stdout).expect("prune json");
    assert_eq!(prune_json["dry_run"], true);
    assert_eq!(prune_json["prunable_count"], 1);
    assert_eq!(prune_json["protected_count"], 1);
}
