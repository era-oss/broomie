use std::path::{Path, PathBuf};
use std::sync::Arc;

use broomie_core::platform::StandardPaths;
use broomie_core::storage::StorageDb;
use broomie_core::{CoreBackend, RealCoreBackend, SignedCleanupProposal, verify_cleanup_plan};
use broomie_mcp::{
    TOOL_AGENT_USAGE_SUMMARY, TOOL_AUDIT_SECRET_HYGIENE, TOOL_FILE_LOCKS, TOOL_MCP_SECURITY_AUDIT,
    TOOL_PROPOSE_CLEANUP_PLAN, error_codes, handle_json_rpc_line, list_tools,
};
use serde_json::{Value, json};
use tempfile::TempDir;

async fn rpc(backend: &Arc<dyn CoreBackend>, payload: Value) -> Value {
    let line = match serde_json::to_string(&payload) {
        Ok(s) => s,
        Err(err) => panic!("serialize JSON-RPC request: {err}"),
    };
    let Some(resp) = handle_json_rpc_line(&line, backend).await else {
        panic!("expected JSON-RPC response for {line}");
    };
    match serde_json::from_str(&resp) {
        Ok(val) => val,
        Err(err) => panic!("valid JSON-RPC response '{resp}': {err}"),
    }
}

fn snapshot_tree(root: &Path) -> Vec<(PathBuf, bool, Vec<u8>)> {
    fn walk(dir: &Path, out: &mut Vec<(PathBuf, bool, Vec<u8>)>) {
        let read_dir = match std::fs::read_dir(dir) {
            Ok(rd) => rd,
            Err(err) => panic!("read_dir {}: {err}", dir.display()),
        };
        let mut entries = match read_dir.collect::<Result<Vec<_>, _>>() {
            Ok(entries) => entries,
            Err(err) => panic!("dir entries {}: {err}", dir.display()),
        };
        entries.sort_by_key(|e| e.path());
        for entry in entries {
            let path = entry.path();
            let meta = match std::fs::symlink_metadata(&path) {
                Ok(m) => m,
                Err(err) => panic!("metadata {}: {err}", path.display()),
            };
            if meta.is_dir() {
                out.push((path.clone(), true, Vec::new()));
                walk(&path, out);
            } else {
                let bytes = match std::fs::read(&path) {
                    Ok(b) => b,
                    Err(err) => panic!("read file {}: {err}", path.display()),
                };
                out.push((path, false, bytes));
            }
        }
    }
    let mut out = Vec::new();
    walk(root, &mut out);
    out
}

fn snapshot_tree_no_shm(root: &Path) -> Vec<(PathBuf, bool, Vec<u8>)> {
    snapshot_tree(root)
        .into_iter()
        .filter(|(p, _, bytes)| {
            // SQLite WAL read-only opens on a writable dir may materialize `-shm` and an empty
            // 0-byte `-wal` sidecar after the writer checkpoints and unlinks `-wal` on close;
            // any non-empty `-wal` must still fail closed.
            let name = p.file_name().and_then(|n| n.to_str());
            !name.is_some_and(|n| n.ends_with("-shm") || (n.ends_with("-wal") && bytes.is_empty()))
        })
        .collect()
}

#[tokio::test]
async fn all_41_mcp_tools_are_strictly_read_only_and_non_destructive() {
    let tools = list_tools();
    assert_eq!(tools.len(), 66, "expected exactly 66 canonical MCP tools");

    for tool in &tools {
        assert!(
            tool.annotations.read_only_hint,
            "tool {} must have read_only_hint = true",
            tool.name
        );
        assert!(
            !tool.annotations.destructive_hint,
            "tool {} must have destructive_hint = false",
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
        .expect("tools array in tools/list");
    assert_eq!(rpc_tools.len(), 66);

    for tool in rpc_tools {
        let name = tool["name"].as_str().expect("tool name");
        assert_eq!(
            tool["annotations"]["readOnlyHint"].as_bool(),
            Some(true),
            "tool {name} must report readOnlyHint == Some(true)"
        );
        assert_eq!(
            tool["annotations"]["destructiveHint"].as_bool(),
            Some(false),
            "tool {name} must report destructiveHint == Some(false)"
        );
        assert_eq!(
            tool["inputSchema"]["additionalProperties"].as_bool(),
            Some(false),
            "tool {name} must reject unknown properties"
        );
    }
}

#[tokio::test]
async fn propose_cleanup_plan_rejects_destructive_modes_and_writes_zero_bytes_to_disk_and_db() {
    let backend: Arc<dyn CoreBackend> = Arc::new(broomie_core::MockCoreBackend::new());

    // 1. Reject permanent / shred / mutating flags with JSON-RPC -32602
    for (id, bad_args) in [
        (10, json!({ "deletion_mode": "permanent" })),
        (11, json!({ "deletion_mode": "shred" })),
        (12, json!({ "deletion_mode": "Permanent" })),
        (13, json!({ "deletion_mode": "Shred" })),
        (14, json!({ "persist": true })),
        (15, json!({ "apply": true })),
        (16, json!({ "profile": "invalid" })),
    ] {
        let resp = rpc(
            &backend,
            json!({
                "jsonrpc": "2.0",
                "id": id,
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
            "expected -32602 for id {id}: {resp}"
        );
    }

    // 2. Real read-only backend without existing data_dir writes 0 bytes (never creates proposal.key or telemetry.db)
    let tmp = TempDir::new().expect("tempdir");
    let home = tmp.path().join("home");
    let thumb_dir = home.join(".cache/thumbnails/normal");
    std::fs::create_dir_all(&thumb_dir).expect("mkdir thumbnails");
    std::fs::write(thumb_dir.join("sample.png"), vec![0xAA_u8; 2048]).expect("write thumb");
    let paths = StandardPaths::for_home(home.clone());

    let before_fresh = snapshot_tree(tmp.path());
    assert!(!paths.broomie_telemetry_db().exists());
    assert!(!paths.data_dir.join("proposal.key").exists());

    let ro_backend: Arc<dyn CoreBackend> = Arc::new(
        RealCoreBackend::new_read_only_with_paths(paths.clone())
            .expect("construct read-only RealCoreBackend"),
    );

    for (id, tool_name, args) in [
        (
            20,
            TOOL_PROPOSE_CLEANUP_PLAN,
            json!({ "profile": "quick", "deletion_mode": "trash", "summary": "Read-only handoff" }),
        ),
        (
            21,
            TOOL_PROPOSE_CLEANUP_PLAN,
            json!({ "profile": "quick", "deletion_mode": "dry_run" }),
        ),
        (22, TOOL_AGENT_USAGE_SUMMARY, json!({})),
        (
            23,
            TOOL_MCP_SECURITY_AUDIT,
            json!({ "project_roots": [home.to_string_lossy()] }),
        ),
    ] {
        let resp = rpc(
            &ro_backend,
            json!({
                "jsonrpc": "2.0",
                "id": id,
                "method": "tools/call",
                "params": { "name": tool_name, "arguments": args }
            }),
        )
        .await;
        assert_eq!(
            resp["result"]["isError"], false,
            "tool {tool_name} failed: {resp}"
        );
        if tool_name == TOOL_PROPOSE_CLEANUP_PLAN {
            let text = resp["result"]["content"][0]["text"]
                .as_str()
                .expect("proposal text");
            let proposal: SignedCleanupProposal =
                serde_json::from_str(text).expect("valid SignedCleanupProposal JSON");
            assert!(proposal.uri.starts_with("broomie://plan/"));
            assert_eq!(proposal.proposal_hash.len(), 64);
            assert_eq!(proposal.signature_kind, "unsigned_no_device_key");
            assert!(proposal.signature_mac_hex.is_empty());
            verify_cleanup_plan(&proposal.plan, Some(&proposal.plan.plan_sha256))
                .expect("CleanupPlan SHA-256 verifies");
        }
    }

    assert!(!paths.broomie_telemetry_db().exists());
    assert!(!paths.data_dir.join("proposal.key").exists());
    let after_fresh = snapshot_tree(tmp.path());
    assert_eq!(
        before_fresh, after_fresh,
        "read-only MCP calls must write 0 bytes to disk"
    );

    // 3. Even when telemetry.db already exists on disk, read-only MCP writes 0 bytes/rows to it
    let db_path = paths.broomie_telemetry_db();
    {
        let db = StorageDb::open(&db_path).expect("seed telemetry.db");
        assert!(
            db.list_signed_cleanup_proposals(50)
                .expect("list proposals")
                .is_empty()
        );
        assert!(
            db.list_agent_usage_offsets()
                .expect("list offsets")
                .is_empty()
        );
    }
    let db_bytes_before = std::fs::read(&db_path).expect("read seeded db");
    let before_with_db = snapshot_tree_no_shm(tmp.path());

    let ro_with_db: Arc<dyn CoreBackend> = Arc::new(
        RealCoreBackend::new_read_only_with_paths(paths.clone())
            .expect("construct read-only RealCoreBackend with db"),
    );
    let resp_with_db = rpc(
        &ro_with_db,
        json!({
            "jsonrpc": "2.0",
            "id": 30,
            "method": "tools/call",
            "params": {
                "name": TOOL_PROPOSE_CLEANUP_PLAN,
                "arguments": { "profile": "quick", "deletion_mode": "trash" }
            }
        }),
    )
    .await;
    assert_eq!(resp_with_db["result"]["isError"], false);
    drop(ro_with_db);

    let db_bytes_after = std::fs::read(&db_path).expect("read db after");
    assert_eq!(
        db_bytes_before, db_bytes_after,
        "telemetry.db bytes must remain completely unchanged"
    );
    assert!(
        !paths.data_dir.join("proposal.key").exists(),
        "proposal.key must never be created in read-only mode"
    );
    {
        let db = StorageDb::open_read_only(&db_path)
            .expect("reopen ro")
            .expect("db exists");
        assert!(
            db.list_signed_cleanup_proposals(50)
                .expect("list proposals")
                .is_empty(),
            "signed_cleanup_proposals must remain empty in read-only MCP"
        );
        assert!(
            db.list_agent_usage_offsets()
                .expect("list offsets")
                .is_empty(),
            "agent_usage_offsets must remain empty in read-only MCP"
        );
        assert!(
            db.list_audit_logs(50).expect("list audit logs").is_empty(),
            "audit_logs must remain empty in read-only MCP"
        );
    }
    let after_with_db = snapshot_tree_no_shm(tmp.path());
    assert_eq!(
        before_with_db, after_with_db,
        "existing telemetry.db and filesystem must remain untouched"
    );
}

#[test]
fn broomie_mcp_cargo_toml_and_sources_have_zero_broomie_helper_dependency() {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let cargo_toml = std::fs::read_to_string(manifest_dir.join("Cargo.toml"))
        .expect("read broomie-mcp Cargo.toml");

    assert!(
        !cargo_toml.contains("broomie-helper") && !cargo_toml.contains("broomie_helper"),
        "crates/broomie-mcp/Cargo.toml must have zero dependency on broomie-helper"
    );

    for rel in [
        "src/lib.rs",
        "src/tools.rs",
        "src/server.rs",
        "src/protocol.rs",
        "src/error.rs",
        "src/resources.rs",
        "src/prompts.rs",
    ] {
        let content =
            std::fs::read_to_string(manifest_dir.join(rel)).expect("read broomie-mcp source");
        let scrubbed = content.replace("broomie_helper_status", "");
        assert!(
            !scrubbed.contains("broomie_helper")
                && !content.contains("broomie_helper::")
                && !content.contains("HelperClient")
                && !content.contains("HelperRequest"),
            "{rel} must never import or invoke broomie-helper"
        );
    }
}

#[tokio::test]
async fn verify_live_and_probe_live_schemas_are_never_exposed_or_permitted_in_mcp() {
    let tools = list_tools();
    for tool in &tools {
        let schema_str = serde_json::to_string(&tool.input_schema).expect("serialize schema");
        assert!(
            !schema_str.contains("verify_live") && !schema_str.contains("probe_live_schemas"),
            "tool {} schema must never expose verify_live or probe_live_schemas: {schema_str}",
            tool.name
        );
        if let Some(props) = tool
            .input_schema
            .get("properties")
            .and_then(Value::as_object)
        {
            assert!(!props.contains_key("verify_live"));
            assert!(!props.contains_key("probe_live_schemas"));
        }
    }

    let backend: Arc<dyn CoreBackend> = Arc::new(broomie_core::MockCoreBackend::new());
    for (idx, tool) in tools.iter().enumerate() {
        for forbidden_key in ["verify_live", "probe_live_schemas"] {
            for flag_val in [true, false] {
                let mut args = serde_json::Map::new();
                args.insert(forbidden_key.to_string(), Value::Bool(flag_val));
                // Include required fields for tools that have required parameters so we prove
                // `deny_unknown_fields` rejects the forbidden key itself.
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
                        "id": format!("vl-{idx}-{forbidden_key}-{flag_val}"),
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
                    "tool {} must reject {forbidden_key}={flag_val} with -32602: {resp}",
                    tool.name
                );
            }
        }
    }

    // Also explicitly verify broomie_audit_secret_hygiene & broomie_mcp_security_audit reject verify_live alongside valid params
    for (id, name, args) in [
        (
            100,
            TOOL_AUDIT_SECRET_HYGIENE,
            json!({ "max_files": 50, "verify_live": true }),
        ),
        (
            101,
            TOOL_MCP_SECURITY_AUDIT,
            json!({ "project_roots": ["/tmp"], "verify_live": true }),
        ),
        (
            102,
            TOOL_MCP_SECURITY_AUDIT,
            json!({ "project_roots": ["/tmp"], "probe_live_schemas": true }),
        ),
    ] {
        let resp = rpc(
            &backend,
            json!({
                "jsonrpc": "2.0",
                "id": id,
                "method": "tools/call",
                "params": { "name": name, "arguments": args }
            }),
        )
        .await;
        assert_eq!(resp["error"]["code"], error_codes::INVALID_PARAMS);
    }
}
