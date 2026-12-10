#![allow(clippy::expect_used)]

use std::collections::BTreeSet;
use std::future::Future;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::{Arc, Mutex};

use broomie_core::platform::{PlatformProfile, StandardPaths};
use broomie_core::storage::StorageDb;
use broomie_core::{
    BroomieConfig, BroomieError, CoreBackend, CoreCommand, CoreEvent, RealCoreBackend,
    SignedCleanupProposal, verify_cleanup_plan,
};
use broomie_mcp::{
    MCP_PROTOCOL_VERSION, TOOL_AGENT_USAGE_SUMMARY, TOOL_AUDIT_PERMISSIONS,
    TOOL_AUDIT_SECRET_HYGIENE, TOOL_FILE_LOCKS, TOOL_LIST_AGENTS, TOOL_MCP_SECURITY_AUDIT,
    TOOL_NETWORK_TIMELINE_SUMMARY, TOOL_PLAN_CLEANUP, TOOL_PROPOSE_CLEANUP_PLAN,
    TOOL_QUARANTINE_LIST, TOOL_SCAN_JUNK, TOOL_SMART_CARE_CONTEXT, TOOL_SYSTEM_HEALTH, error_codes,
    handle_json_rpc_line, list_tools,
};
use serde_json::{Map, Value, json};
use tempfile::TempDir;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

async fn rpc(backend: &Arc<dyn CoreBackend>, payload: Value) -> Value {
    let line = serde_json::to_string(&payload).expect("serialize JSON-RPC request");
    let resp = handle_json_rpc_line(&line, backend)
        .await
        .expect("expected JSON-RPC response");
    serde_json::from_str(&resp).expect("valid JSON-RPC response")
}

fn snapshot_tree_no_shm_wal(root: &Path) -> Vec<(PathBuf, bool, Vec<u8>)> {
    fn walk(dir: &Path, out: &mut Vec<(PathBuf, bool, Vec<u8>)>) {
        let mut entries: Vec<_> = std::fs::read_dir(dir)
            .expect("read_dir")
            .collect::<Result<Vec<_>, _>>()
            .expect("dir entries");
        entries.sort_by_key(|e| e.path());
        for entry in entries {
            let path = entry.path();
            if path
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.ends_with("-shm") || n.ends_with("-wal"))
            {
                continue;
            }
            let meta = std::fs::symlink_metadata(&path).expect("metadata");
            if meta.is_dir() {
                out.push((path.clone(), true, Vec::new()));
                walk(&path, out);
            } else {
                let bytes = std::fs::read(&path).expect("read file");
                out.push((path, false, bytes));
            }
        }
    }
    let mut out = Vec::new();
    walk(root, &mut out);
    out
}

struct RecordingReadOnlyBackend {
    inner: RealCoreBackend,
    recorded_persist_flags: Mutex<Vec<bool>>,
}

impl RecordingReadOnlyBackend {
    fn new(inner: RealCoreBackend) -> Self {
        Self {
            inner,
            recorded_persist_flags: Mutex::new(Vec::new()),
        }
    }

    fn persist_flags(&self) -> Vec<bool> {
        self.recorded_persist_flags
            .lock()
            .expect("lock persist flags")
            .clone()
    }
}

impl CoreBackend for RecordingReadOnlyBackend {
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
        if let CoreCommand::ProposeSignedCleanupPlan { persist, .. } = &cmd {
            self.recorded_persist_flags
                .lock()
                .expect("lock persist flags")
                .push(*persist);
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

    fn is_read_only(&self) -> bool {
        self.inner.is_read_only()
    }
}

#[tokio::test]
async fn v100_mcp_all_41_tools_have_strict_read_only_annotations_and_schemas() {
    let tools = list_tools();
    assert_eq!(tools.len(), 60, "expected strictly 60 canonical MCP tools");

    let mut unique_names = BTreeSet::new();
    for tool in &tools {
        assert!(
            unique_names.insert(tool.name.clone()),
            "duplicate MCP tool name: {}",
            tool.name
        );
        assert!(
            tool.annotations.read_only_hint,
            "tool {} must set read_only_hint = true",
            tool.name
        );
        assert!(
            !tool.annotations.destructive_hint,
            "tool {} must set destructive_hint = false",
            tool.name
        );
        assert!(
            tool.annotations.idempotent_hint,
            "tool {} must set idempotent_hint = true",
            tool.name
        );
        assert!(
            !tool.annotations.open_world_hint,
            "tool {} must set open_world_hint = false",
            tool.name
        );
        assert_eq!(
            tool.input_schema["additionalProperties"].as_bool(),
            Some(false),
            "tool {} must enforce additionalProperties: false",
            tool.name
        );
    }

    let backend: Arc<dyn CoreBackend> = Arc::new(broomie_core::MockCoreBackend::new());
    let resp = rpc(
        &backend,
        json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/list"
        }),
    )
    .await;

    let rpc_tools = resp["result"]["tools"]
        .as_array()
        .expect("tools array in tools/list response");
    assert_eq!(rpc_tools.len(), 60);

    for tool in rpc_tools {
        let name = tool["name"].as_str().expect("tool name");
        assert_eq!(
            tool["annotations"]["readOnlyHint"].as_bool(),
            Some(true),
            "tool {name} readOnlyHint must be Some(true)"
        );
        assert_eq!(
            tool["annotations"]["destructiveHint"].as_bool(),
            Some(false),
            "tool {name} destructiveHint must be Some(false)"
        );
        assert_eq!(
            tool["annotations"]["idempotentHint"].as_bool(),
            Some(true),
            "tool {name} idempotentHint must be Some(true)"
        );
        assert_eq!(
            tool["annotations"]["openWorldHint"].as_bool(),
            Some(false),
            "tool {name} openWorldHint must be Some(false)"
        );
        assert_eq!(
            tool["inputSchema"]["additionalProperties"].as_bool(),
            Some(false),
            "tool {name} inputSchema.additionalProperties must be false"
        );
    }
}

#[tokio::test]
async fn v100_mcp_initialize_returns_version_1_0_0() {
    let backend: Arc<dyn CoreBackend> = Arc::new(broomie_core::MockCoreBackend::new());
    let resp = rpc(
        &backend,
        json!({
            "jsonrpc": "2.0",
            "id": "init-1",
            "method": "initialize",
            "params": {
                "protocolVersion": MCP_PROTOCOL_VERSION,
                "capabilities": {},
                "clientInfo": { "name": "v100-audit", "version": "1.0.0" }
            }
        }),
    )
    .await;

    assert!(
        resp["error"].is_null(),
        "initialize must succeed cleanly: {resp}"
    );
    assert_eq!(resp["result"]["protocolVersion"], MCP_PROTOCOL_VERSION);
    assert_eq!(resp["result"]["serverInfo"]["name"], "broomie");
    assert_eq!(
        resp["result"]["serverInfo"]["version"],
        env!("CARGO_PKG_VERSION")
    );
}

#[tokio::test]
async fn v100_mcp_static_isolation_zero_helper_and_zero_live_probing_refs() {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let cargo_toml =
        std::fs::read_to_string(manifest_dir.join("Cargo.toml")).expect("read Cargo.toml");

    let forbidden_tokens = [
        "broomie-helper",
        "broomie_helper",
        "HelperClient",
        "verify_live",
        "probe_live_schemas: true",
        "probe_live_schemas",
    ];
    for token in forbidden_tokens {
        assert!(
            !cargo_toml.contains(token),
            "crates/broomie-mcp/Cargo.toml must contain 0 references to `{token}`"
        );
    }

    let mut src_files = Vec::new();
    for entry in std::fs::read_dir(manifest_dir.join("src")).expect("read src dir") {
        let path = entry.expect("dir entry").path();
        if path.extension().and_then(|e| e.to_str()) == Some("rs") {
            src_files.push(path);
        }
    }
    src_files.sort();
    assert!(!src_files.is_empty(), "expected broomie-mcp src/*.rs files");

    for path in src_files {
        let src = std::fs::read_to_string(&path).expect("read src file");
        let scrubbed = src.replace("broomie_helper_status", "");
        assert!(
            !src.contains("broomie_helper::") && !src.contains("use broomie_helper"),
            "{} must contain 0 imports/usages of `broomie_helper`",
            path.display()
        );
        for token in [
            "broomie_helper",
            "HelperClient",
            "HelperRequest",
            "BROOMIE_HELPER_SOCKET",
        ] {
            assert!(
                !scrubbed.contains(token),
                "{} must contain 0 references to `{token}`",
                path.display()
            );
        }

        for (line_no, line) in src.lines().enumerate() {
            let trimmed = line.trim_start();
            let is_comment = trimmed.starts_with("//");
            if !is_comment {
                if line.contains("broomie-helper") {
                    assert!(
                        line.contains("never connects to broomie-helper")
                            || trimmed
                                == "broomie_core::platform::OsKind::Linux(_) => \"broomie-helper.service\",",
                        "{}:{}: unexpected reference to `broomie-helper`: {line}",
                        path.display(),
                        line_no + 1
                    );
                }
                assert!(
                    !line.contains("verify_live"),
                    "{}:{}: non-comment reference to `verify_live`: {line}",
                    path.display(),
                    line_no + 1
                );
                if line.contains("probe_live_schemas") {
                    assert_eq!(
                        trimmed,
                        "probe_live_schemas: false,",
                        "{}:{}: `probe_live_schemas` must only appear as `probe_live_schemas: false,`: {line}",
                        path.display(),
                        line_no + 1
                    );
                }
            }
        }
    }

    // Runtime check: every tool rejects `verify_live` and `probe_live_schemas` with -32602.
    let backend: Arc<dyn CoreBackend> = Arc::new(broomie_core::MockCoreBackend::new());
    for (idx, tool) in list_tools().iter().enumerate() {
        let schema_text = serde_json::to_string(&tool.input_schema).expect("serialize schema");
        assert!(
            !schema_text.contains("verify_live") && !schema_text.contains("probe_live_schemas"),
            "tool {} schema leaked forbidden live-probe property",
            tool.name
        );
        for key in ["verify_live", "probe_live_schemas"] {
            let mut args = Map::new();
            args.insert(key.to_string(), Value::Bool(true));
            if tool.name == "broomie_search_lost_partitions" {
                args.insert(
                    "source_path".to_string(),
                    Value::String("/tmp/nonexistent.img".to_string()),
                );
            } else if tool.name == "broomie_lint_cleanerml" {
                args.insert("xml".to_string(), Value::String("<cleaner/>".to_string()));
            } else if tool.name == TOOL_FILE_LOCKS {
                args.insert("target_paths".to_string(), json!(["/tmp/lock-probe"]));
            }
            let resp = rpc(
                &backend,
                json!({
                    "jsonrpc": "2.0",
                    "id": format!("probe-{idx}-{key}"),
                    "method": "tools/call",
                    "params": {
                        "name": tool.name,
                        "arguments": Value::Object(args)
                    }
                }),
            )
            .await;
            assert_eq!(
                resp["error"]["code"],
                error_codes::INVALID_PARAMS,
                "tool {} must reject {key}=true with -32602: {resp}",
                tool.name
            );
        }
    }
}

#[tokio::test]
async fn v100_mcp_read_only_tools_propose_cleanup_plan_and_mutator_denials_write_zero_bytes() {
    // Part A: Fresh isolated test home without telemetry.db, operations.log, quarantine/, or proposal.key.
    let tmp = TempDir::new().expect("tempdir");
    let home = tmp.path().join("home");
    let thumb_dir = home.join(".cache/thumbnails/normal");
    std::fs::create_dir_all(&thumb_dir).expect("mkdir thumbnails");
    let sample_file = thumb_dir.join("sample.png");
    std::fs::write(&sample_file, vec![0xAB_u8; 2048]).expect("write sample");

    let paths = StandardPaths::for_home(home.clone());
    assert!(!paths.broomie_telemetry_db().exists());
    assert!(!paths.state_dir.join("operations.log").exists());
    assert!(!paths.data_dir.join("quarantine").exists());
    assert!(!paths.data_dir.join("proposal.key").exists());

    let before_fresh = snapshot_tree_no_shm_wal(tmp.path());

    let ro_inner =
        RealCoreBackend::new_read_only_with_paths(paths.clone()).expect("construct ro backend");
    assert!(ro_inner.is_read_only());
    let recorded = Arc::new(RecordingReadOnlyBackend::new(ro_inner));
    let backend: Arc<dyn CoreBackend> = recorded.clone();

    // 1. broomie_propose_cleanup_plan: permanent/shred/persist/apply fail closed with -32602
    for (idx, bad_args) in [
        json!({ "deletion_mode": "permanent" }),
        json!({ "deletion_mode": "shred" }),
        json!({ "deletion_mode": "Permanent" }),
        json!({ "deletion_mode": "Shred" }),
        json!({ "persist": true }),
        json!({ "apply": true }),
    ]
    .iter()
    .enumerate()
    {
        let resp = rpc(
            &backend,
            json!({
                "jsonrpc": "2.0",
                "id": format!("bad-propose-{idx}"),
                "method": "tools/call",
                "params": {
                    "name": TOOL_PROPOSE_CLEANUP_PLAN,
                    "arguments": bad_args
                }
            }),
        )
        .await;
        assert_eq!(
            resp["error"]["code"],
            error_codes::INVALID_PARAMS,
            "expected -32602 for bad propose args {bad_args}: {resp}"
        );
    }

    // 2. broomie_propose_cleanup_plan: trash & dry_run pass with persist: false and zero proposal.key
    for (idx, mode) in ["trash", "dry_run"].iter().enumerate() {
        let resp = rpc(
            &backend,
            json!({
                "jsonrpc": "2.0",
                "id": format!("good-propose-{idx}"),
                "method": "tools/call",
                "params": {
                    "name": TOOL_PROPOSE_CLEANUP_PLAN,
                    "arguments": {
                        "profile": "quick",
                        "deletion_mode": mode,
                        "summary": "v1.0.0 audit read-only plan"
                    }
                }
            }),
        )
        .await;
        assert_eq!(
            resp["result"]["isError"], false,
            "propose_cleanup_plan ({mode}) must succeed: {resp}"
        );
        let text = resp["result"]["content"][0]["text"]
            .as_str()
            .expect("proposal JSON text");
        let proposal: SignedCleanupProposal =
            serde_json::from_str(text).expect("parse SignedCleanupProposal");
        assert!(proposal.uri.starts_with("broomie://plan/"));
        assert_eq!(proposal.proposal_hash.len(), 64);
        assert_eq!(proposal.signature_kind, "unsigned_no_device_key");
        assert!(proposal.signature_mac_hex.is_empty());
        verify_cleanup_plan(&proposal.plan, Some(&proposal.plan.plan_sha256))
            .expect("CleanupPlan SHA-256 must verify");
    }

    let persist_flags = recorded.persist_flags();
    assert_eq!(
        persist_flags,
        vec![false, false],
        "MCP broomie_propose_cleanup_plan must strictly pass persist: false"
    );
    assert!(!paths.data_dir.join("proposal.key").exists());

    // 3. Representative read-only tools execute cleanly against RealCoreBackend::new_read_only_with_paths
    for (idx, (tool_name, args)) in [
        (TOOL_SYSTEM_HEALTH, json!({})),
        (TOOL_SCAN_JUNK, json!({ "profile": "quick" })),
        (TOOL_LIST_AGENTS, json!({})),
        (
            TOOL_PLAN_CLEANUP,
            json!({ "profile": "quick", "deletion_mode": "trash" }),
        ),
        (TOOL_AUDIT_SECRET_HYGIENE, json!({ "max_files": 20 })),
        (TOOL_AUDIT_PERMISSIONS, json!({})),
        (TOOL_SMART_CARE_CONTEXT, json!({})),
        (TOOL_AGENT_USAGE_SUMMARY, json!({})),
        (
            TOOL_MCP_SECURITY_AUDIT,
            json!({ "project_roots": [home.to_string_lossy()] }),
        ),
        (
            TOOL_FILE_LOCKS,
            json!({ "target_paths": [sample_file.to_string_lossy()] }),
        ),
        (TOOL_NETWORK_TIMELINE_SUMMARY, json!({ "since_hours": 1 })),
        (TOOL_QUARANTINE_LIST, json!({ "limit": 10 })),
    ]
    .iter()
    .enumerate()
    {
        let resp = rpc(
            &backend,
            json!({
                "jsonrpc": "2.0",
                "id": format!("ro-{idx}"),
                "method": "tools/call",
                "params": { "name": tool_name, "arguments": args }
            }),
        )
        .await;
        assert_eq!(
            resp["result"]["isError"], false,
            "read-only tool {tool_name} failed: {resp}"
        );
    }

    // 4. Disallowed mutator tool names fail closed
    for (idx, mutator) in [
        "broomie_clean_junk",
        "broomie_delete_files",
        "broomie_shred_file",
        "broomie_apply_cleanup_plan",
        "broomie_quarantine_purge",
        "broomie_unlock_encrypted_volume",
        "broomie_execute_evacuation",
        "broomie_run_shell",
    ]
    .iter()
    .enumerate()
    {
        let resp = rpc(
            &backend,
            json!({
                "jsonrpc": "2.0",
                "id": format!("mutator-{idx}"),
                "method": "tools/call",
                "params": { "name": mutator, "arguments": {} }
            }),
        )
        .await;
        assert!(
            resp["error"].is_object() || resp["result"]["isError"] == true,
            "disallowed mutator tool '{mutator}' must fail closed: {resp}"
        );
    }

    drop(backend);
    drop(recorded);

    assert!(!paths.broomie_telemetry_db().exists());
    assert!(!paths.state_dir.join("operations.log").exists());
    assert!(!paths.data_dir.join("quarantine").exists());
    assert!(!paths.data_dir.join("proposal.key").exists());

    let after_fresh = snapshot_tree_no_shm_wal(tmp.path());
    assert_eq!(
        before_fresh, after_fresh,
        "fresh read-only MCP session must create/modify/delete 0 bytes in test home"
    );

    // Part B: Existing telemetry.db, operations.log, and quarantine/ must remain byte-for-byte untouched.
    {
        let _db = StorageDb::open(&paths.broomie_telemetry_db()).expect("seed telemetry.db");
    }
    let ops_log = paths.state_dir.join("operations.log");
    std::fs::create_dir_all(paths.state_dir.clone()).expect("mkdir state_dir");
    std::fs::write(&ops_log, b"2026-01-01T00:00:00Z dry_run seed\n").expect("seed ops log");
    let quarantine_dir = paths.data_dir.join("quarantine");
    std::fs::create_dir_all(&quarantine_dir).expect("mkdir quarantine");
    std::fs::write(quarantine_dir.join("vault.bqv"), b"BQV1seed").expect("seed quarantine");

    let before_seeded = snapshot_tree_no_shm_wal(tmp.path());
    let ro_seeded: Arc<dyn CoreBackend> = Arc::new(
        RealCoreBackend::new_read_only_with_paths(paths.clone()).expect("ro seeded backend"),
    );

    for (idx, (tool_name, args)) in [
        (
            TOOL_PROPOSE_CLEANUP_PLAN,
            json!({ "profile": "quick", "deletion_mode": "trash" }),
        ),
        (TOOL_SYSTEM_HEALTH, json!({})),
        (TOOL_QUARANTINE_LIST, json!({ "limit": 10 })),
        (TOOL_NETWORK_TIMELINE_SUMMARY, json!({ "since_hours": 1 })),
    ]
    .iter()
    .enumerate()
    {
        let resp = rpc(
            &ro_seeded,
            json!({
                "jsonrpc": "2.0",
                "id": format!("seeded-{idx}"),
                "method": "tools/call",
                "params": { "name": tool_name, "arguments": args }
            }),
        )
        .await;
        assert_eq!(
            resp["result"]["isError"], false,
            "seeded read-only tool {tool_name} failed: {resp}"
        );
    }
    drop(ro_seeded);

    let after_seeded = snapshot_tree_no_shm_wal(tmp.path());
    assert_eq!(
        before_seeded, after_seeded,
        "seeded telemetry.db, operations.log, quarantine/, and proposal.key must remain untouched"
    );
    assert!(!paths.data_dir.join("proposal.key").exists());
}

#[test]
fn v100_mcp_dependency_tree_excludes_mutating_and_http_crates() {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let output = std::process::Command::new("cargo")
        // `-e normal` so the check covers what actually ships: dev-dependencies are not normal
        // edges, and `broomie-core` legitimately carries a test-only `broomie-i18n` dev-dependency.
        .args(["tree", "-p", "broomie-mcp", "--offline", "-e", "normal"])
        .current_dir(manifest_dir)
        .output()
        .expect("execute cargo tree -p broomie-mcp");
    assert!(
        output.status.success(),
        "cargo tree failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let tree = String::from_utf8_lossy(&output.stdout);
    for forbidden in ["broomie-helper", "trash ", "broomie-i18n", "ureq "] {
        assert!(
            !tree.contains(forbidden),
            "broomie-mcp dependency tree must not include `{forbidden}`:\n{tree}"
        );
    }
}
