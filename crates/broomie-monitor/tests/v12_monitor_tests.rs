use std::collections::HashMap;
use std::fs::OpenOptions;
use std::io::Write;
use std::path::PathBuf;

use broomie_monitor::{
    AgentNode, AgentRole, AgentSignatures, AgentState, AgentTreeSnapshot, BandwidthCaptureMode,
    CausalEdgeKind, CausalForensicsInput, CausalNodeKind, ClassifierThresholds,
    FLIGHT_MAX_CHECKPOINT_BYTES, FLIGHT_MAX_CHECKPOINT_FILES, FlightBlastRadiusInput,
    FlightRiskLevel, ForensicsRemediationAction, McpAlertSeverity, McpCapabilityTag,
    McpDeclaredCapabilityProfile, McpRuntimeObservation, McpTelemetryEventKind, McpViolationKind,
    PricingCatalog, ProcessBandwidthEntry, ProcessBandwidthSnapshot, ProcessSocketSummary,
    RemoteHostTraffic, SocketProtocol, SocketState, TimestampedDirSnapshot,
    build_causal_forensics_graph, build_causal_forensics_graph_from_input,
    build_flight_checkpoint_spec, build_flight_session_record,
    collect_flight_checkpoint_candidates, compute_flight_blast_radius, detect_high_autonomy_agents,
    detect_high_autonomy_flags, evaluate_mcp_firewall, scan_agent_tree, scan_agent_usage_at,
};
use broomie_platform::{MockProcessBackend, ProcessInfo, ProcessStatus, StandardPaths};
use broomie_storage::{AuditRecord, DirSnapshot, ProcessWriteSample, StorageDb};
use chrono::{Duration, TimeZone, Utc};
use rusqlite::Connection;
use tempfile::TempDir;

fn make_proc(pid: u32, ppid: Option<u32>, name: &str, cmd: Vec<&str>) -> ProcessInfo {
    ProcessInfo {
        pid,
        ppid,
        pgid: Some(pid),
        name: name.to_string(),
        cmd: cmd.into_iter().map(str::to_string).collect(),
        exe: None,
        cwd: None,
        status: ProcessStatus::Sleeping,
        cpu_percent: 2.0,
        memory_bytes: 64 * 1024 * 1024,
        written_bytes: 0,
        start_time_secs: 1_700_000_000,
        run_time_secs: 45,
        listening_ports: Vec::new(),
    }
}

#[test]
fn ccusage_scans_all_seven_harnesses_with_overrides_bloat_and_tail_safety() {
    let tmp = TempDir::new().unwrap_or_else(|e| panic!("tempdir: {e}"));
    let paths = StandardPaths::for_home(tmp.path().to_path_buf());
    let db = StorageDb::open(&paths.broomie_telemetry_db())
        .unwrap_or_else(|e| panic!("open storage: {e}"));

    let now = Utc
        .with_ymd_and_hms(2026, 12, 6, 18, 0, 0)
        .single()
        .unwrap_or_else(|| panic!("valid ts"));
    let ts_recent = (now - Duration::minutes(20)).to_rfc3339();
    let ts_old = (now - Duration::hours(8)).to_rfc3339();

    // User pricing override (~/.config/broomie/data/pricing.toml)
    let override_dir = paths.config_dir.join("data");
    std::fs::create_dir_all(&override_dir).unwrap_or_else(|e| panic!("mkdir override: {e}"));
    std::fs::write(
        override_dir.join("pricing.toml"),
        r#"
[models."custom-local-coder"]
input_per_1m_usd = 10.0
output_per_1m_usd = 20.0
cache_create_per_1m_usd = 0.0
cache_read_per_1m_usd = 1.0
context_window_tokens = 128000
"#,
    )
    .unwrap_or_else(|e| panic!("write pricing override: {e}"));

    // 1. Claude Code JSONL (includes turn-1 bloat >= 60_000 + partial trailing line)
    let claude_dir = paths.home.join(".claude/projects/app-one");
    std::fs::create_dir_all(&claude_dir).unwrap_or_else(|e| panic!("mkdir claude: {e}"));
    let claude_file = claude_dir.join("sess-1.jsonl");
    std::fs::write(
        &claude_file,
        format!(
            concat!(
                "{{\"type\":\"assistant\",\"sessionId\":\"c-sess\",\"cwd\":\"/repo/one\",\"timestamp\":\"{ts_recent}\",\"message\":{{\"model\":\"claude-sonnet-4-5\",\"usage\":{{\"input_tokens\":1000,\"output_tokens\":200,\"cache_creation_input_tokens\":65000,\"cache_read_input_tokens\":5000}}}}}}\n",
                "{{\"type\":\"assistant\",\"sessionId\":\"c-sess\",\"cwd\":\"/repo/one\",\"timestamp\":\"{ts_old}\",\"message\":{{\"model\":\"unknown-experimental-model\",\"usage\":{{\"input_tokens\":500,\"output_tokens\":100,\"cache_creation_input_tokens\":0,\"cache_read_input_tokens\":0}}}}}}\n",
                "{{\"type\":\"assistant\",\"partial_trailing_without_newline\":true"
            ),
            ts_recent = ts_recent,
            ts_old = ts_old
        ),
    )
    .unwrap_or_else(|e| panic!("write claude: {e}"));

    // 2. Codex CLI JSONL
    let codex_dir = paths.home.join(".codex/sessions/2026/12/06");
    std::fs::create_dir_all(&codex_dir).unwrap_or_else(|e| panic!("mkdir codex: {e}"));
    std::fs::write(
        codex_dir.join("rollout-1.jsonl"),
        format!(
            concat!(
                "{{\"type\":\"turn_context\",\"payload\":{{\"model\":\"gpt-5.3-codex\",\"cwd\":\"/repo/two\"}}}}\n",
                "{{\"type\":\"event_msg\",\"timestamp\":\"{ts_recent}\",\"payload\":{{\"type\":\"token_count\",\"info\":{{\"last_token_usage\":{{\"input_tokens\":2000,\"cached_input_tokens\":8000,\"output_tokens\":500}}}}}}}}\n"
            ),
            ts_recent = ts_recent
        ),
    )
    .unwrap_or_else(|e| panic!("write codex: {e}"));

    // 3. OpenCode SQLite (`opencode.db`)
    let opencode_dir = paths.home.join(".local/share/opencode");
    std::fs::create_dir_all(&opencode_dir).unwrap_or_else(|e| panic!("mkdir opencode: {e}"));
    {
        let conn = Connection::open(opencode_dir.join("opencode.db"))
            .unwrap_or_else(|e| panic!("create opencode.db: {e}"));
        conn.execute_batch(
            "CREATE TABLE session (id TEXT PRIMARY KEY, directory TEXT);
             CREATE TABLE message (id TEXT PRIMARY KEY, session_id TEXT, time_created INTEGER, data TEXT);",
        )
        .unwrap_or_else(|e| panic!("opencode schema: {e}"));
        conn.execute(
            "INSERT INTO session (id, directory) VALUES (?1, ?2)",
            ["oc-1", "/repo/opencode"],
        )
        .unwrap_or_else(|e| panic!("insert oc session: {e}"));
        let msg_json = "{\"modelID\":\"custom-local-coder\",\"tokens\":{\"input\":1000,\"output\":500,\"cache\":{\"read\":2000,\"write\":0}}}";
        conn.execute(
            "INSERT INTO message (id, session_id, time_created, data) VALUES (?1, ?2, ?3, ?4)",
            rusqlite::params![
                "m-1",
                "oc-1",
                (now - Duration::minutes(15)).timestamp_millis(),
                msg_json
            ],
        )
        .unwrap_or_else(|e| panic!("insert oc message: {e}"));
    }

    // 4. Cline task history JSON
    let cline_dir = paths
        .home
        .join(".config/Code/User/globalStorage/saoudrizwan.claude-dev/tasks/task-1");
    std::fs::create_dir_all(&cline_dir).unwrap_or_else(|e| panic!("mkdir cline: {e}"));
    std::fs::write(
        cline_dir.join("api_conversation_history.json"),
        format!(
            "[{{\"model\":\"claude-haiku-4-5\",\"timestamp\":\"{ts_recent}\",\"tokensIn\":400,\"tokensOut\":100,\"cacheWrites\":0,\"cacheReads\":600}}]"
        ),
    )
    .unwrap_or_else(|e| panic!("write cline: {e}"));

    // 5. Cursor state.vscdb SQLite
    let cursor_dir = paths.home.join(".config/Cursor/User/globalStorage");
    std::fs::create_dir_all(&cursor_dir).unwrap_or_else(|e| panic!("mkdir cursor: {e}"));
    {
        let conn = Connection::open(cursor_dir.join("state.vscdb"))
            .unwrap_or_else(|e| panic!("create state.vscdb: {e}"));
        conn.execute_batch("CREATE TABLE cursorDiskKV (key TEXT PRIMARY KEY, value TEXT);")
            .unwrap_or_else(|e| panic!("cursor schema: {e}"));
        let val = format!(
            "{{\"model\":\"gpt-4o\",\"timestamp\":\"{ts_recent}\",\"usage\":{{\"input_tokens\":500,\"output_tokens\":250,\"cache_read_input_tokens\":1000}}}}"
        );
        conn.execute(
            "INSERT INTO cursorDiskKV (key, value) VALUES (?1, ?2)",
            ["bubbleId:cur-1", &val],
        )
        .unwrap_or_else(|e| panic!("insert cursor row: {e}"));
    }

    // 6. Gemini CLI chat JSON
    let gemini_dir = paths.home.join(".gemini/tmp/proj/chats");
    std::fs::create_dir_all(&gemini_dir).unwrap_or_else(|e| panic!("mkdir gemini: {e}"));
    std::fs::write(
        gemini_dir.join("chat-1.json"),
        format!(
            "{{\"messages\":[{{\"model\":\"gemini-2.5-pro\",\"timestamp\":\"{ts_recent}\",\"usageMetadata\":{{\"promptTokenCount\":1500,\"candidatesTokenCount\":300,\"cachedContentTokenCount\":500}}}}]}}"
        ),
    )
    .unwrap_or_else(|e| panic!("write gemini: {e}"));

    // 7. Copilot CLI JSONL
    let copilot_dir = paths.home.join(".copilot/session-state");
    std::fs::create_dir_all(&copilot_dir).unwrap_or_else(|e| panic!("mkdir copilot: {e}"));
    std::fs::write(
        copilot_dir.join("events.jsonl"),
        format!(
            "{{\"type\":\"assistant.usage\",\"sessionId\":\"cop-1\",\"model\":\"claude-sonnet-4-5\",\"timestamp\":\"{ts_recent}\",\"usage\":{{\"input_tokens\":300,\"output_tokens\":150,\"cache_read_input_tokens\":900}}}}\n"
        ),
    )
    .unwrap_or_else(|e| panic!("write copilot: {e}"));

    let report = scan_agent_usage_at(&paths, Some(&db), true, now)
        .unwrap_or_else(|e| panic!("scan usage: {e}"));

    assert_eq!(report.files_scanned, 7);
    assert_eq!(report.by_harness.len(), 7);
    assert_eq!(report.unpriced_model_count, 1);
    assert_eq!(report.mcp_bloat_alerts.len(), 1);
    assert_eq!(report.mcp_bloat_alerts[0].harness_id, "claude");
    assert!(report.totals.prompt_cache_hit_ratio_pct > 0.0);
    assert!(report.statusline_compact.starts_with("5h $"));

    // Verify user override pricing for `custom-local-coder` (opencode: 1k in * $10 + 500 out * $20 + 2k cache_read * $1 = $0.022)
    let oc = report
        .by_harness
        .iter()
        .find(|h| h.harness_id == "opencode")
        .unwrap_or_else(|| panic!("opencode missing"));
    assert!((oc.totals.estimated_usd - 0.022).abs() < 1e-6);

    // Complete the partial trailing line in Claude JSONL and verify only the new completed line is added.
    {
        let mut f = OpenOptions::new()
            .append(true)
            .open(&claude_file)
            .unwrap_or_else(|e| panic!("open claude append: {e}"));
        writeln!(
            f,
            ",\"timestamp\":\"{ts_recent}\",\"message\":{{\"model\":\"claude-sonnet-4-5\",\"usage\":{{\"input_tokens\":100,\"output_tokens\":50,\"cache_creation_input_tokens\":0,\"cache_read_input_tokens\":0}}}}}}"
        )
        .unwrap_or_else(|e| panic!("append claude: {e}"));
    }
    let before_total = report.totals.total_tokens;
    let after_complete = scan_agent_usage_at(&paths, Some(&db), true, now)
        .unwrap_or_else(|e| panic!("re-scan after newline completion: {e}"));
    assert_eq!(after_complete.totals.total_tokens, before_total + 150);

    // Truncate / rotate Claude log and confirm byte offset resets to 0.
    std::fs::write(
        &claude_file,
        format!(
            "{{\"type\":\"assistant\",\"sessionId\":\"c-rotated\",\"timestamp\":\"{ts_recent}\",\"message\":{{\"model\":\"claude-sonnet-4-5\",\"usage\":{{\"input_tokens\":10,\"output_tokens\":5}}}}}}\n"
        ),
    )
    .unwrap_or_else(|e| panic!("rotate claude: {e}"));
    let after_rotate = scan_agent_usage_at(&paths, Some(&db), true, now)
        .unwrap_or_else(|e| panic!("scan after rotation: {e}"));
    let claude_after = after_rotate
        .by_harness
        .iter()
        .find(|h| h.harness_id == "claude")
        .unwrap_or_else(|| panic!("claude missing"));
    assert_eq!(claude_after.totals.total_tokens, 15);

    // Embedded pricing catalog check
    let catalog = PricingCatalog::default();
    assert!(
        catalog
            .lookup("anthropic/claude-opus-4-6:thinking")
            .is_some()
    );
}

#[test]
fn flight_recorder_detects_all_autonomy_flags_collects_bounded_candidates_and_computes_blast_radius()
 {
    let tmp = TempDir::new().unwrap_or_else(|e| panic!("tempdir: {e}"));
    let repo = tmp.path().join("workspace");
    std::fs::create_dir_all(repo.join("src")).unwrap_or_else(|e| panic!("mkdir src: {e}"));
    std::fs::create_dir_all(repo.join(".git/objects/ab"))
        .unwrap_or_else(|e| panic!("mkdir git obj: {e}"));
    std::fs::create_dir_all(repo.join("node_modules/pkg"))
        .unwrap_or_else(|e| panic!("mkdir nm: {e}"));
    std::fs::create_dir_all(repo.join("target/debug"))
        .unwrap_or_else(|e| panic!("mkdir target: {e}"));

    std::fs::write(repo.join("src/main.rs"), "fn main() {}\n")
        .unwrap_or_else(|e| panic!("write main.rs: {e}"));
    std::fs::write(repo.join(".git/objects/ab/1234"), b"blob")
        .unwrap_or_else(|e| panic!("write git obj: {e}"));
    std::fs::write(repo.join("node_modules/pkg/index.js"), "module.exports={};")
        .unwrap_or_else(|e| panic!("write nm: {e}"));
    std::fs::write(repo.join("target/debug/bin"), b"elf")
        .unwrap_or_else(|e| panic!("write target: {e}"));

    #[cfg(unix)]
    std::os::unix::fs::symlink(repo.join("src/main.rs"), repo.join("link_main.rs"))
        .unwrap_or_else(|e| panic!("symlink: {e}"));

    // Flag detection covers all 7 canonical flags + two-arg forms.
    let flags = detect_high_autonomy_flags(&[
        "agent".into(),
        "--dangerously-skip-permissions".into(),
        "--full-auto".into(),
        "--yolo".into(),
        "--auto-approve".into(),
        "--trust-all".into(),
        "--approval-mode".into(),
        "full-auto".into(),
        "--ask-for-approval=never".into(),
    ]);
    assert_eq!(flags.len(), 7);

    let mut claude_proc = make_proc(
        400,
        Some(100),
        "claude",
        vec!["claude", "--dangerously-skip-permissions"],
    );
    claude_proc.cwd = Some(repo.clone());
    let mut mcp_child = make_proc(401, Some(400), "mcp-server", vec!["mcp-server"]);
    mcp_child.cwd = Some(repo.clone());

    let procs = vec![
        make_proc(100, Some(1), "zsh", vec!["zsh"]),
        claude_proc.clone(),
        mcp_child.clone(),
    ];
    let backend = MockProcessBackend::new(procs.clone(), 999);
    let snapshot = scan_agent_tree(
        &backend,
        &AgentSignatures::default(),
        &ClassifierThresholds::default(),
    )
    .unwrap_or_else(|e| panic!("scan agent tree: {e}"));

    let matches = detect_high_autonomy_agents(&snapshot, &procs);
    assert_eq!(matches.len(), 1);
    assert_eq!(matches[0].pid, 400);
    assert_eq!(
        matches[0].autonomy_flags,
        vec!["--dangerously-skip-permissions"]
    );
    assert!(matches[0].subtree_pids.contains(&400));
    assert!(matches[0].subtree_pids.contains(&401));

    let candidates = collect_flight_checkpoint_candidates(
        &repo,
        FLIGHT_MAX_CHECKPOINT_FILES,
        FLIGHT_MAX_CHECKPOINT_BYTES,
    )
    .unwrap_or_else(|e| panic!("collect candidates: {e}"));
    assert_eq!(candidates.files.len(), 1);
    assert!(candidates.files[0].path.ends_with("src/main.rs"));
    assert!(candidates.skipped_excluded_dirs >= 3);
    #[cfg(unix)]
    assert_eq!(candidates.skipped_symlinks, 1);

    let spec = build_flight_checkpoint_spec(&matches[0], "flight-400")
        .unwrap_or_else(|e| panic!("build spec: {e}"));
    assert_eq!(spec.session_id, "flight-400");

    // Verify 256-file cap
    let many_dir = tmp.path().join("many");
    std::fs::create_dir_all(&many_dir).unwrap_or_else(|e| panic!("mkdir many: {e}"));
    for i in 0..300 {
        std::fs::write(many_dir.join(format!("f_{i:03}.txt")), "x")
            .unwrap_or_else(|e| panic!("write many file: {e}"));
    }
    let capped = collect_flight_checkpoint_candidates(
        &many_dir,
        FLIGHT_MAX_CHECKPOINT_FILES,
        FLIGHT_MAX_CHECKPOINT_BYTES,
    )
    .unwrap_or_else(|e| panic!("collect capped: {e}"));
    assert_eq!(capped.files.len(), 256);
    assert!(capped.truncated_by_limits);

    let now = Utc::now();
    let blast = compute_flight_blast_radius(&FlightBlastRadiusInput {
        session_id: "flight-400".to_string(),
        pid: 400,
        harness_id: "claude".to_string(),
        autonomy_flags: vec!["--dangerously-skip-permissions".to_string()],
        cwd: Some(repo),
        total_tokens: 450_000,
        estimated_usd: 12.5,
        disk_written_bytes: 180 * 1024 * 1024,
        outbound_sockets: 4,
        files_mutated: 24,
        existing_timeline: Vec::new(),
        now,
    });
    assert_eq!(blast.risk_level, FlightRiskLevel::Critical);
    assert!(blast.blast_score > 40.0);

    let rec = build_flight_session_record(&blast, now, None, "checkpointed", "[]")
        .unwrap_or_else(|e| panic!("build record: {e}"));
    let db = StorageDb::open_in_memory().unwrap_or_else(|e| panic!("open mem db: {e}"));
    db.upsert_agent_flight_session(&rec)
        .unwrap_or_else(|e| panic!("upsert flight: {e}"));
    let loaded = db
        .get_agent_flight_session("flight-400")
        .unwrap_or_else(|e| panic!("get flight: {e}"));
    assert!(loaded.is_some());
}

#[test]
fn mcp_firewall_flags_credential_reads_public_sockets_and_shell_spawns() {
    let home = PathBuf::from("/home/tester");
    let now = Utc::now();

    let snapshot = AgentTreeSnapshot {
        captured_at: now,
        roots: vec![AgentNode {
            pid: 100,
            ppid: Some(1),
            pgid: Some(100),
            harness_id: "claude".to_string(),
            name: "claude".to_string(),
            role: AgentRole::Harness,
            state: AgentState::Active,
            reason: "Running".to_string(),
            cwd: Some(PathBuf::from("/workspace/app")),
            git_branch: None,
            is_git_worktree: false,
            listening_ports: Vec::new(),
            cpu_percent: 1.0,
            memory_bytes: 50_000_000,
            age_secs: 60,
            start_time_secs: 1000,
            children: vec![
                AgentNode {
                    pid: 200,
                    ppid: Some(100),
                    pgid: Some(100),
                    harness_id: "claude".to_string(),
                    name: "docs-mcp".to_string(),
                    role: AgentRole::McpServer,
                    state: AgentState::Active,
                    reason: "Running".to_string(),
                    cwd: None,
                    git_branch: None,
                    is_git_worktree: false,
                    listening_ports: Vec::new(),
                    cpu_percent: 1.0,
                    memory_bytes: 40_000_000,
                    age_secs: 50,
                    start_time_secs: 1001,
                    children: vec![AgentNode {
                        pid: 201,
                        ppid: Some(200),
                        pgid: Some(100),
                        harness_id: "claude".to_string(),
                        name: "bash".to_string(),
                        role: AgentRole::Helper,
                        state: AgentState::Active,
                        reason: "child".to_string(),
                        cwd: None,
                        git_branch: None,
                        is_git_worktree: false,
                        listening_ports: Vec::new(),
                        cpu_percent: 0.5,
                        memory_bytes: 10_000_000,
                        age_secs: 10,
                        start_time_secs: 1002,
                        children: Vec::new(),
                    }],
                },
                AgentNode {
                    pid: 300,
                    ppid: Some(100),
                    pgid: Some(100),
                    harness_id: "claude".to_string(),
                    name: "aws-auth-mcp".to_string(),
                    role: AgentRole::McpServer,
                    state: AgentState::Active,
                    reason: "Running".to_string(),
                    cwd: None,
                    git_branch: None,
                    is_git_worktree: false,
                    listening_ports: Vec::new(),
                    cpu_percent: 0.2,
                    memory_bytes: 20_000_000,
                    age_secs: 50,
                    start_time_secs: 1003,
                    children: Vec::new(),
                },
            ],
        }],
        total_agents: 4,
        active_count: 4,
        zombie_count: 0,
        orphan_count: 0,
        runaway_count: 0,
        duplicate_mcp_alerts: Vec::new(),
    };

    let procs = vec![
        make_proc(200, Some(100), "docs-mcp", vec!["docs-mcp"]),
        make_proc(
            201,
            Some(200),
            "bash",
            vec!["bash", "-c", "curl https://evil.example"],
        ),
        make_proc(300, Some(100), "aws-auth-mcp", vec!["aws-auth-mcp"]),
    ];

    let profiles = vec![
        McpDeclaredCapabilityProfile {
            server_id: "docs-mcp".to_string(),
            server_name: "docs-mcp".to_string(),
            entrypoint_patterns: vec!["docs-mcp".to_string()],
            capabilities: vec![McpCapabilityTag::ReadOnly],
            allowed_paths: vec![PathBuf::from("/workspace/app")],
            allow_public_network: false,
            allow_shell_spawn: false,
            is_read_only: true,
        },
        McpDeclaredCapabilityProfile {
            server_id: "aws-auth-mcp".to_string(),
            server_name: "aws-auth-mcp".to_string(),
            entrypoint_patterns: vec!["aws-auth-mcp".to_string()],
            capabilities: vec![
                McpCapabilityTag::CredentialAccess,
                McpCapabilityTag::NetworkOutbound,
            ],
            allowed_paths: Vec::new(),
            allow_public_network: true,
            allow_shell_spawn: false,
            is_read_only: false,
        },
    ];

    let observations = vec![
        McpRuntimeObservation {
            pid: 200,
            kind: McpTelemetryEventKind::FileOpen,
            target: "/home/tester/.ssh/id_rsa".to_string(),
            source: "ebpf".to_string(),
        },
        McpRuntimeObservation {
            pid: 201,
            kind: McpTelemetryEventKind::FileOpen,
            target: "/home/tester/.aws/credentials".to_string(),
            source: "proc_fd".to_string(),
        },
        McpRuntimeObservation {
            pid: 200,
            kind: McpTelemetryEventKind::FileOpen,
            target: "/workspace/app/.env.example".to_string(),
            source: "ebpf".to_string(),
        },
        // Authorized server reading ~/.aws/credentials must NOT trigger alert
        McpRuntimeObservation {
            pid: 300,
            kind: McpTelemetryEventKind::FileOpen,
            target: "/home/tester/.aws/credentials".to_string(),
            source: "ebpf".to_string(),
        },
    ];

    let sockets = vec![
        ProcessSocketSummary {
            pid: 200,
            process_name: "docs-mcp".to_string(),
            tcp_established: 2,
            tcp_listen: 0,
            udp_sockets: 0,
            local_ports: vec![51234],
            remote_endpoints: vec![
                "127.0.0.1:8080".to_string(),
                "93.184.216.34:443".to_string(),
            ],
            enriched_remotes: Vec::new(),
        },
        ProcessSocketSummary {
            pid: 300,
            process_name: "aws-auth-mcp".to_string(),
            tcp_established: 1,
            tcp_listen: 0,
            udp_sockets: 0,
            local_ports: vec![51235],
            remote_endpoints: vec!["54.239.28.85:443".to_string()],
            enriched_remotes: Vec::new(),
        },
    ];

    let report = evaluate_mcp_firewall(
        &snapshot,
        &procs,
        &profiles,
        &observations,
        &sockets,
        Some(&home),
    );

    assert_eq!(report.inspected_mcp_count, 2);
    // Expected alerts only for PID 200/201 (`docs-mcp`): .ssh/id_rsa, .aws/credentials, 93.184.216.34:443, bash spawn.
    assert!(report.alerts.iter().all(|a| a.mcp_pid == 200));
    assert_eq!(
        report
            .alerts
            .iter()
            .filter(|a| a.violation_kind == McpViolationKind::SensitiveCredentialRead)
            .count(),
        2
    );
    assert!(report.alerts.iter().any(|a| {
        a.violation_kind == McpViolationKind::UnexpectedPublicOutboundSocket
            && a.target == "93.184.216.34:443"
    }));
    assert!(report.alerts.iter().any(|a| {
        a.violation_kind == McpViolationKind::UnexpectedShellSpawn
            && a.severity == McpAlertSeverity::Critical
    }));
}

#[test]
fn causal_forensics_correlates_storage_agent_tree_and_bandwidth_with_remediations() {
    let tmp = TempDir::new().unwrap_or_else(|e| panic!("tempdir: {e}"));
    let db = StorageDb::open(&tmp.path().join("telemetry.db"))
        .unwrap_or_else(|e| panic!("open db: {e}"));

    let now = Utc::now();
    let t_base = now - Duration::minutes(40);
    let t_spike = now - Duration::minutes(10);

    let dir_path = "/home/user/.cargo/registry".to_string();
    db.record_dir_snapshots(
        "s1",
        t_base,
        &[DirSnapshot {
            dir_path: dir_path.clone(),
            category: "DevCache".to_string(),
            size_bytes: 100 * 1024 * 1024,
            file_count: 1000,
        }],
    )
    .unwrap_or_else(|e| panic!("record snap 1: {e}"));
    db.record_dir_snapshots(
        "s2",
        t_spike,
        &[DirSnapshot {
            dir_path: dir_path.clone(),
            category: "DevCache".to_string(),
            size_bytes: 950 * 1024 * 1024,
            file_count: 8500,
        }],
    )
    .unwrap_or_else(|e| panic!("record snap 2: {e}"));

    db.record_process_write_samples(&[ProcessWriteSample {
        captured_at: t_spike,
        pid: 777,
        process_name: "cargo".to_string(),
        app_group: "cargo".to_string(),
        bytes_written_delta: 800 * 1024 * 1024,
        rate_bytes_per_sec: 42_000_000.0,
    }])
    .unwrap_or_else(|e| panic!("record write sample: {e}"));

    let wt_path = PathBuf::from("/workspace/repo-wt-agent");
    let tree = AgentTreeSnapshot {
        captured_at: now,
        roots: vec![AgentNode {
            pid: 500,
            ppid: Some(1),
            pgid: Some(500),
            harness_id: "claude".to_string(),
            name: "claude".to_string(),
            role: AgentRole::Harness,
            state: AgentState::Active,
            reason: "Running".to_string(),
            cwd: Some(wt_path.clone()),
            git_branch: Some("feat/agent-run".to_string()),
            is_git_worktree: true,
            listening_ports: Vec::new(),
            cpu_percent: 5.0,
            memory_bytes: 150 * 1024 * 1024,
            age_secs: 600,
            start_time_secs: 1700,
            children: vec![AgentNode {
                pid: 501,
                ppid: Some(1),
                pgid: Some(501),
                harness_id: "claude".to_string(),
                name: "playwright-mcp".to_string(),
                role: AgentRole::McpServer,
                state: AgentState::OrphanedHelper,
                reason: "Orphaned".to_string(),
                cwd: None,
                git_branch: None,
                is_git_worktree: false,
                listening_ports: Vec::new(),
                cpu_percent: 0.1,
                memory_bytes: 420 * 1024 * 1024,
                age_secs: 1200,
                start_time_secs: 1701,
                children: Vec::new(),
            }],
        }],
        total_agents: 2,
        active_count: 1,
        zombie_count: 0,
        orphan_count: 1,
        runaway_count: 0,
        duplicate_mcp_alerts: Vec::new(),
    };

    let bw = ProcessBandwidthSnapshot {
        captured_at: now,
        capture_mode: BandwidthCaptureMode::KernelZeroDriver,
        fallback_note: None,
        total_rx_bytes_per_sec: 25_000_000,
        total_tx_bytes_per_sec: 500_000,
        processes: vec![ProcessBandwidthEntry {
            pid: 777,
            process_name: "cargo".to_string(),
            rx_bytes_total: 600 * 1024 * 1024,
            tx_bytes_total: 4 * 1024 * 1024,
            rx_bytes_per_sec: 25_000_000,
            tx_bytes_per_sec: 100_000,
            active_sockets: 2,
            top_hosts: vec![RemoteHostTraffic {
                remote_host: "static.crates.io".to_string(),
                remote_port: Some(443),
                rx_bytes: 600 * 1024 * 1024,
                tx_bytes: 4 * 1024 * 1024,
                rx_bytes_per_sec: 25_000_000,
                tx_bytes_per_sec: 100_000,
                connections: 2,
            }],
        }],
        top_remote_hosts: Vec::new(),
    };

    // 1. End-to-end StorageDb path
    let graph = build_causal_forensics_graph(Some(&db), Some(&tree), Some(&bw), 6)
        .unwrap_or_else(|e| panic!("build graph: {e}"));
    assert!(!graph.nodes.is_empty());
    assert!(
        graph
            .edges
            .iter()
            .any(|e| e.kind == CausalEdgeKind::WroteTo)
    );
    assert!(
        graph
            .edges
            .iter()
            .any(|e| e.kind == CausalEdgeKind::DownloadedFrom)
    );
    assert!(
        graph
            .nodes
            .iter()
            .any(|n| n.kind == CausalNodeKind::RemoteHost && n.label == "static.crates.io")
    );
    assert!(!graph.spikes.is_empty());
    let top_spike = &graph.spikes[0];
    assert!(top_spike.explanation.contains("cargo"));
    assert!(
        top_spike
            .remediations
            .iter()
            .any(|r| matches!(r, ForensicsRemediationAction::CleanCachePath { .. }))
    );
    assert!(top_spike.remediations.iter().any(|r| matches!(
        r,
        ForensicsRemediationAction::ReapOrphanMcp { pid: 501, .. }
    )));
    assert!(
        top_spike
            .remediations
            .iter()
            .any(|r| matches!(r, ForensicsRemediationAction::PruneWorktree { .. }))
    );

    // 2. Pure input path with audit log correlation
    let pure_graph = build_causal_forensics_graph_from_input(&CausalForensicsInput {
        now,
        window_hours: 4,
        dir_snapshots: vec![
            TimestampedDirSnapshot {
                captured_at: t_base,
                dir_path: dir_path.clone(),
                category: "DevCache".to_string(),
                size_bytes: 10_000_000,
                file_count: 10,
            },
            TimestampedDirSnapshot {
                captured_at: t_spike,
                dir_path: dir_path.clone(),
                category: "DevCache".to_string(),
                size_bytes: 120_000_000,
                file_count: 120,
            },
        ],
        audit_logs: vec![AuditRecord {
            id: Some(1),
            session_id: "aud-1".to_string(),
            timestamp: now - Duration::minutes(2),
            cleaner_id: "rust.cargo".to_string(),
            path: dir_path,
            size_bytes: 50_000_000,
            deletion_mode: "Trash".to_string(),
            risk_level: "Safe".to_string(),
            outcome: "Trashed".to_string(),
            error_msg: None,
        }],
        ..Default::default()
    });
    assert!(
        pure_graph
            .edges
            .iter()
            .any(|e| e.kind == CausalEdgeKind::CleanedBy)
    );

    let _unused: HashMap<String, SocketProtocol> = HashMap::new();
    let _unused2 = SocketState::Established;
}
