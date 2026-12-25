#![allow(clippy::expect_used)]

use std::fs;
use std::path::Path;
use std::process::Command;

use broomie_core::{
    BroomieConfig, BroomieError, CoreBackend, CoreCommand, CoreEvent, DeletionMode,
    MockCoreBackend, RealCoreBackend, ScanProfile, daemon::server::is_mutating_command,
    is_idempotent_retryable_command,
};
use broomie_monitor::{
    FlightBlastRadiusInput, HighAutonomyAgentMatch, build_flight_session_record,
    compute_flight_blast_radius,
};
use broomie_platform::StandardPaths;
use broomie_recovery::VaultSnapshotItem;
use broomie_storage::StorageDb;
use chrono::Utc;
use tempfile::TempDir;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

fn make_isolated_paths(root: &Path) -> StandardPaths {
    let home = root.join("home");
    fs::create_dir_all(&home).expect("create home");
    let paths = StandardPaths::for_home(home);
    fs::create_dir_all(&paths.config_dir).expect("create config_dir");
    fs::create_dir_all(&paths.data_dir).expect("create data_dir");
    fs::create_dir_all(&paths.cache_dir).expect("create cache_dir");
    fs::create_dir_all(&paths.temp_dir).expect("create temp_dir");
    paths
}

#[tokio::test]
async fn read_only_backend_rejects_helper_rpcs_and_mutations_with_isolation_error() {
    let tmp = TempDir::new().expect("tempdir");
    let paths = make_isolated_paths(tmp.path());
    let ro = RealCoreBackend::new_read_only_with_paths(paths.clone()).expect("ro backend");

    let mut blocked_cmds = vec![
        CoreCommand::GetHelperStatus,
        CoreCommand::InstallHelperService { dry_run: true },
        CoreCommand::InstallHelperService { dry_run: false },
        CoreCommand::UninstallHelperService { dry_run: true },
        CoreCommand::UninstallHelperService { dry_run: false },
        CoreCommand::ScanAgentUsage {
            persist_offsets: true,
        },
        CoreCommand::AuditSecretHygieneAdvanced {
            max_files: 32,
            cel_filter: None,
            verify_live: true,
        },
        CoreCommand::PinMcpBaseline {
            server_id: "srv".to_string(),
            approve: true,
        },
        CoreCommand::MigrateMcpSecretToKeychain {
            config_path: paths.home.join(".claude.json"),
            server_name: "github".to_string(),
            env_var: "GITHUB_TOKEN".to_string(),
            dry_run: false,
        },
        CoreCommand::CaptureAgentFlightCheckpoint { pid: 999999 },
        CoreCommand::RewindAgentFlightSession {
            session_id: "s1".to_string(),
            terminate_agent: false,
            dry_run: false,
        },
        CoreCommand::DeduplicateWorktreeReflinks {
            repo_root: None,
            dry_run: false,
        },
        CoreCommand::ProposeSignedCleanupPlan {
            profile: ScanProfile::Quick,
            deletion_mode: DeletionMode::Trash,
            summary: "test".to_string(),
            persist: true,
        },
        CoreCommand::ApplySignedCleanupProposal {
            proposal_hash: "0".repeat(64),
            dry_run: false,
        },
    ];

    for cmd in blocked_cmds.drain(..) {
        let (tx, _rx) = mpsc::channel(8);
        let err = ro
            .execute(cmd, tx, CancellationToken::new())
            .await
            .expect_err("read-only backend must reject helper RPC / mutation");
        assert!(
            matches!(err, BroomieError::ReadOnly(_)),
            "expected ReadOnly, got {err:?}"
        );
    }

    // Read-only commands without persistence or helper still succeed cleanly.
    let (tx, mut rx) = mpsc::channel(8);
    ro.execute(CoreCommand::SampleMcpFirewall, tx, CancellationToken::new())
        .await
        .expect("read-only SampleMcpFirewall succeeds without touching helper");
    assert!(matches!(
        rx.recv().await,
        Some(CoreEvent::McpFirewallReady(_))
    ));
}

#[tokio::test]
async fn install_helper_service_dry_run_renders_os_template_without_mutation() {
    let tmp = TempDir::new().expect("tempdir");
    let paths = make_isolated_paths(tmp.path());
    let backend = RealCoreBackend::new_with_paths(paths).expect("rw backend");

    let (tx, mut rx) = mpsc::channel(8);
    backend
        .execute(
            CoreCommand::InstallHelperService { dry_run: true },
            tx,
            CancellationToken::new(),
        )
        .await
        .expect("dry-run helper install");

    let Some(CoreEvent::HelperStatusReady(status)) = rx.recv().await else {
        panic!("expected HelperStatusReady event");
    };
    assert!(!status.opt_in_enabled);
    assert!(status.rendered_service_template.is_some());
    assert!(
        status
            .notes
            .iter()
            .any(|n| n.to_ascii_lowercase().contains("dry-run"))
    );
}

#[tokio::test]
async fn flight_recorder_captures_isolated_vault_and_rewinds_with_cwd_containment() {
    let tmp = TempDir::new().expect("tempdir");
    let paths = make_isolated_paths(tmp.path());
    let workspace = paths.home.join("project");
    let outside_secret = paths.home.join("outside_secret.txt");
    fs::create_dir_all(&workspace).expect("create workspace");
    let canonical_ws = fs::canonicalize(&workspace).expect("canon ws");
    let tracked_file = canonical_ws.join("src_main.rs");
    fs::write(&tracked_file, b"fn main() { println!(\"original\"); }\n").expect("write original");
    fs::write(&outside_secret, b"DO_NOT_OVERWRITE").expect("write outside secret");

    let backend = RealCoreBackend::new_with_paths(paths.clone()).expect("rw backend");

    // Seed a synthetic high-autonomy flight session checkpointing `workspace` via flight_vault.
    let flight_vault_root = paths.data_dir.join("flight_vault");
    fs::create_dir_all(&flight_vault_root).expect("create flight_vault");

    let matched = HighAutonomyAgentMatch {
        pid: 999_991,
        start_time_secs: 1_700_000_000,
        harness_id: "claude".to_string(),
        process_name: "claude".to_string(),
        cwd: Some(canonical_ws.clone()),
        autonomy_flags: vec!["--dangerously-skip-permissions".to_string()],
        subtree_pids: vec![999_991],
    };
    let spec = broomie_monitor::build_flight_checkpoint_spec(&matched, "flight-test-1")
        .expect("checkpoint spec");
    assert_eq!(spec.candidates.files.len(), 1);

    let vault_cfg = broomie_recovery::VaultConfig {
        enabled: true,
        watched_dirs: vec![canonical_ws.clone()],
        max_total_bytes: broomie_monitor::FLIGHT_VAULT_MAX_BYTES,
        retention_days: 7,
        vault_root: flight_vault_root.clone(),
        allow_hardlink_mode: false,
    };
    let protected = broomie_recovery::vault_protect_file_with_total(
        &tracked_file,
        &canonical_ws,
        &vault_cfg,
        0,
        &[],
    )
    .expect("protect tracked file into flight_vault");

    // Add a rogue entry pointing outside `cwd` to verify containment blocks restoration!
    let rogue_entry = VaultSnapshotItem {
        id: "rogue-escape".to_string(),
        original_path: outside_secret.clone(),
        vault_path: protected.outcome.entry.vault_path.clone(),
        size_bytes: protected.outcome.entry.size_bytes,
        content_hash: protected.outcome.entry.content_hash.clone(),
        created_at: Utc::now(),
        expires_at: Utc::now() + chrono::Duration::days(7),
        watched_root: canonical_ws.clone(),
        used_cow_clone: protected.outcome.entry.used_cow_clone,
        used_hardlink: false,
    };
    let checkpoint_json =
        serde_json::to_string(&vec![protected.outcome.entry, rogue_entry]).expect("serialize");

    let blast = compute_flight_blast_radius(&FlightBlastRadiusInput {
        session_id: "flight-test-1".to_string(),
        pid: 999_991,
        harness_id: "claude".to_string(),
        autonomy_flags: vec!["--dangerously-skip-permissions".to_string()],
        cwd: Some(canonical_ws.clone()),
        total_tokens: 12_000,
        estimated_usd: 0.25,
        disk_written_bytes: 40,
        outbound_sockets: 0,
        files_mutated: 1,
        existing_timeline: Vec::new(),
        now: Utc::now(),
    });
    let rec =
        build_flight_session_record(&blast, Utc::now(), None, "checkpointed", checkpoint_json)
            .expect("build record");

    let db = StorageDb::open(&paths.broomie_telemetry_db()).expect("open db");
    db.upsert_agent_flight_session(&rec)
        .expect("persist flight session");
    // User Recovery Vault remains untouched (isolated flight_vault!).
    assert!(db.list_vault_entries(10).expect("list vault").is_empty());

    // Simulate runaway agent overwriting tracked_file
    fs::write(&tracked_file, b"CORRUPTED_BY_AGENT\n").expect("mutate file");

    // Rewind via RealCoreBackend
    let (tx, mut rx) = mpsc::channel(8);
    backend
        .execute(
            CoreCommand::RewindAgentFlightSession {
                session_id: "flight-test-1".to_string(),
                terminate_agent: false,
                dry_run: false,
            },
            tx,
            CancellationToken::new(),
        )
        .await
        .expect("rewind session");

    let Some(CoreEvent::AgentFlightRewound(report)) = rx.recv().await else {
        panic!("expected AgentFlightRewound event");
    };
    assert_eq!(report.restored_count, 1);
    assert_eq!(report.skipped_count, 1);
    assert_eq!(report.blocked_paths.len(), 1);
    assert_eq!(
        fs::read_to_string(&tracked_file).expect("read restored file"),
        "fn main() { println!(\"original\"); }\n"
    );
    assert_eq!(
        fs::read_to_string(&outside_secret).expect("outside secret untouched"),
        "DO_NOT_OVERWRITE"
    );

    let updated = db
        .get_agent_flight_session("flight-test-1")
        .expect("get session")
        .expect("exists");
    assert_eq!(updated.status, "rewound");
}

#[tokio::test]
async fn config_defaults_and_mcp_audit_and_baseline_pin_and_causal_forensics_work() {
    let tmp = TempDir::new().expect("tempdir");
    let paths = make_isolated_paths(tmp.path());

    // Check default config fields
    let cfg = BroomieConfig::default();
    assert!(!cfg.helper_opt_in_enabled);
    assert!(!cfg.agent_flight_recorder_enabled);
    assert!(cfg.mcp_firewall_enabled);
    assert_eq!(cfg.keep_latest_sdk_count, 2);

    // Create an MCP config with plaintext token
    let claude_json = paths.home.join(".claude.json");
    fs::write(
        &claude_json,
        r#"{"mcpServers":{"localfs":{"command":"node","args":["server.js"],"env":{"API_KEY":"ghp_1234567890abcdef1234567890abcdef1234"}}}}"#,
    )
    .expect("write .claude.json");

    let backend = RealCoreBackend::new_with_paths(paths.clone()).expect("rw backend");

    // 1. Audit MCP Security
    let (tx, mut rx) = mpsc::channel(8);
    backend
        .execute(
            CoreCommand::AuditMcpSecurity {
                probe_live_schemas: false,
                project_roots: Vec::new(),
            },
            tx,
            CancellationToken::new(),
        )
        .await
        .expect("audit mcp security");
    let Some(CoreEvent::McpSecurityAuditReady(audit)) = rx.recv().await else {
        panic!("expected McpSecurityAuditReady");
    };
    assert_eq!(audit.servers.len(), 1);
    let server_id = audit.servers[0].server_id.clone();

    // 2. Pin baseline fails closed when the server cannot produce a live schema hash
    //    (must never substitute entrypoint_blake3 as a fake schema hash).
    let (tx, _rx) = mpsc::channel(8);
    let pin_err = backend
        .execute(
            CoreCommand::PinMcpBaseline {
                server_id: server_id.clone(),
                approve: true,
            },
            tx,
            CancellationToken::new(),
        )
        .await
        .expect_err("unprobed mcp server must refuse baseline pinning");
    assert!(
        pin_err.to_string().contains("no probed schema hash"),
        "unexpected pin error: {pin_err}"
    );

    // 3. MigrateMcpSecretToKeychain dry-run preserves file & builds command
    let (tx, mut rx) = mpsc::channel(8);
    backend
        .execute(
            CoreCommand::MigrateMcpSecretToKeychain {
                config_path: claude_json.clone(),
                server_name: "localfs".to_string(),
                env_var: "API_KEY".to_string(),
                dry_run: true,
            },
            tx,
            CancellationToken::new(),
        )
        .await
        .expect("dry-run migrate mcp secret");
    let Some(CoreEvent::McpSecretMigrated(mig)) = rx.recv().await else {
        panic!("expected McpSecretMigrated");
    };
    assert!(mig.dry_run);
    assert_eq!(mig.rewritten_command, "broomie");

    // 4. Causal Forensics Graph
    let (tx, mut rx) = mpsc::channel(8);
    backend
        .execute(
            CoreCommand::BuildCausalForensicsGraph { since_hours: 24 },
            tx,
            CancellationToken::new(),
        )
        .await
        .expect("build causal forensics");
    assert!(matches!(
        rx.recv().await,
        Some(CoreEvent::CausalForensicsReady(_))
    ));

    // 5. ScanAgentUsage read-only
    let (tx, mut rx) = mpsc::channel(8);
    backend
        .execute(
            CoreCommand::ScanAgentUsage {
                persist_offsets: false,
            },
            tx,
            CancellationToken::new(),
        )
        .await
        .expect("scan agent usage");
    assert!(matches!(
        rx.recv().await,
        Some(CoreEvent::AgentUsageReady(_))
    ));

    // 6. AuditSecretHygieneAdvanced with CEL filter
    let (tx, mut rx) = mpsc::channel(8);
    backend
        .execute(
            CoreCommand::AuditSecretHygieneAdvanced {
                max_files: 64,
                cel_filter: Some("severity == 'High'".to_string()),
                verify_live: false,
            },
            tx,
            CancellationToken::new(),
        )
        .await
        .expect("audit secret hygiene advanced");
    assert!(matches!(
        rx.recv().await,
        Some(CoreEvent::SecretHygieneReady(_))
    ));
}

#[tokio::test]
async fn worktree_reflink_dedupe_command_and_daemon_classifications_and_mock_work() {
    let tmp = TempDir::new().expect("tempdir");
    let paths = make_isolated_paths(tmp.path());
    let repo = tmp.path().join("repo");
    fs::create_dir_all(&repo).expect("create repo");
    let git_ok = Command::new("git")
        .args(["init", "-b", "main"])
        .current_dir(&repo)
        .status()
        .is_ok_and(|s| s.success());
    if git_ok {
        let backend = RealCoreBackend::new_with_paths(paths).expect("rw backend");
        let (tx, mut rx) = mpsc::channel(8);
        backend
            .execute(
                CoreCommand::DeduplicateWorktreeReflinks {
                    repo_root: Some(repo.clone()),
                    dry_run: true,
                },
                tx,
                CancellationToken::new(),
            )
            .await
            .expect("worktree reflink dedupe dry-run");
        assert!(matches!(
            rx.recv().await,
            Some(CoreEvent::WorktreeReflinkDedupeCompleted(_))
        ));
    }

    // Check daemon classification invariants
    assert!(is_idempotent_retryable_command(
        &CoreCommand::ScanAgentUsage {
            persist_offsets: false
        }
    ));
    assert!(!is_idempotent_retryable_command(
        &CoreCommand::ScanAgentUsage {
            persist_offsets: true
        }
    ));
    assert!(!is_mutating_command(&CoreCommand::SampleMcpFirewall));
    assert!(is_mutating_command(&CoreCommand::InstallHelperService {
        dry_run: false
    }));
    assert!(!is_mutating_command(&CoreCommand::InstallHelperService {
        dry_run: true
    }));

    // Check MockCoreBackend exercises all 17 commands cleanly
    let mock = MockCoreBackend::new();
    let cmds = vec![
        CoreCommand::ScanAgentUsage {
            persist_offsets: false,
        },
        CoreCommand::AuditMcpSecurity {
            probe_live_schemas: false,
            project_roots: Vec::new(),
        },
        CoreCommand::AuditSecretHygieneAdvanced {
            max_files: 10,
            cel_filter: None,
            verify_live: false,
        },
        CoreCommand::PinMcpBaseline {
            server_id: "mock:filesystem".to_string(),
            approve: true,
        },
        CoreCommand::MigrateMcpSecretToKeychain {
            config_path: PathBuf::from("/tmp/claude.json"),
            server_name: "fs".to_string(),
            env_var: "TOKEN".to_string(),
            dry_run: true,
        },
        CoreCommand::SampleMcpFirewall,
        CoreCommand::ListAgentFlightSessions { limit: 10 },
        CoreCommand::CaptureAgentFlightCheckpoint { pid: 1234 },
        CoreCommand::RewindAgentFlightSession {
            session_id: "s1".to_string(),
            terminate_agent: false,
            dry_run: true,
        },
        CoreCommand::DeduplicateWorktreeReflinks {
            repo_root: None,
            dry_run: true,
        },
        CoreCommand::ProposeSignedCleanupPlan {
            profile: ScanProfile::Quick,
            deletion_mode: DeletionMode::Trash,
            summary: "mock".to_string(),
            persist: false,
        },
        CoreCommand::VerifySignedCleanupProposal {
            uri_or_hash: String::new(),
            raw_json: None,
        },
        CoreCommand::ApplySignedCleanupProposal {
            proposal_hash: "0".repeat(64),
            dry_run: true,
        },
        CoreCommand::BuildCausalForensicsGraph { since_hours: 24 },
        CoreCommand::GetHelperStatus,
        CoreCommand::InstallHelperService { dry_run: true },
        CoreCommand::UninstallHelperService { dry_run: true },
    ];
    for cmd in cmds {
        let (tx, _rx) = mpsc::channel(8);
        mock.execute(cmd, tx, CancellationToken::new())
            .await
            .expect("mock handles all v0.12.0 commands");
    }
}

use std::path::PathBuf;
