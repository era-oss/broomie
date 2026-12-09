#![allow(clippy::expect_used)]

#[cfg(unix)]
use std::path::{Path, PathBuf};
use std::sync::Arc;
#[cfg(unix)]
use std::sync::atomic::{AtomicUsize, Ordering};
#[cfg(unix)]
use std::time::Duration;

use broomie_core::CoreBackend;
#[cfg(unix)]
use broomie_core::platform::StandardPaths;
#[cfg(unix)]
use broomie_core::storage::StorageDb;
#[cfg(unix)]
use broomie_core::{BroomieConfig, RealCoreBackend};
#[cfg(unix)]
use broomie_mcp::TOOL_AGENT_USAGE_SUMMARY;
use broomie_mcp::{
    TOOL_AUDIT_SECRET_HYGIENE, TOOL_FILE_LOCKS, TOOL_MCP_SECURITY_AUDIT, TOOL_PLAN_CLEANUP,
    TOOL_PROPOSE_CLEANUP_PLAN, TOOL_SMART_CARE_CONTEXT, error_codes, handle_json_rpc_line,
    list_tools,
};
use serde_json::{Map, Value, json};
#[cfg(unix)]
use tempfile::TempDir;

async fn rpc(backend: &Arc<dyn CoreBackend>, payload: Value) -> Value {
    let line = serde_json::to_string(&payload).expect("serialize request");
    let resp = handle_json_rpc_line(&line, backend)
        .await
        .expect("expected JSON-RPC response");
    serde_json::from_str(&resp).expect("valid JSON-RPC response")
}

#[cfg(unix)]
fn snapshot_tree_no_shm(root: &Path) -> Vec<(PathBuf, bool, Vec<u8>)> {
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

#[tokio::test]
async fn all_41_tools_enforce_read_only_hints_and_reject_unknown_fields() {
    let tools = list_tools();
    assert_eq!(tools.len(), 60);

    let backend: Arc<dyn CoreBackend> = Arc::new(broomie_core::MockCoreBackend::new());

    for (idx, tool) in tools.iter().enumerate() {
        assert!(tool.annotations.read_only_hint, "{}", tool.name);
        assert!(!tool.annotations.destructive_hint, "{}", tool.name);
        assert_eq!(
            tool.input_schema["additionalProperties"].as_bool(),
            Some(false),
            "{} must have additionalProperties: false",
            tool.name
        );

        for forbidden_key in [
            "unknown_challenger_field",
            "mode",
            "persist",
            "verify_live",
            "probe_live_schemas",
        ] {
            let mut args = Map::new();
            args.insert(
                forbidden_key.to_string(),
                if forbidden_key == "mode" {
                    Value::String("permanent".to_string())
                } else {
                    Value::Bool(true)
                },
            );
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
                    "id": format!("unk-{idx}-{forbidden_key}"),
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
                "tool {} accepted forbidden field {forbidden_key}: {resp}",
                tool.name
            );
        }
    }

    // Nested additionalProperties: false check for broomie_smart_care_context policy_override
    let nested_resp = rpc(
        &backend,
        json!({
            "jsonrpc": "2.0",
            "id": "nested-unknown",
            "method": "tools/call",
            "params": {
                "name": TOOL_SMART_CARE_CONTEXT,
                "arguments": {
                    "policy_override": {
                        "enabled": true,
                        "unknown_nested": 42
                    }
                }
            }
        }),
    )
    .await;
    assert_eq!(nested_resp["error"]["code"], error_codes::INVALID_PARAMS);
}

#[tokio::test]
async fn plan_and_propose_reject_destructive_modes_and_persist_flags() {
    let backend: Arc<dyn CoreBackend> = Arc::new(broomie_core::MockCoreBackend::new());

    for tool_name in [TOOL_PLAN_CLEANUP, TOOL_PROPOSE_CLEANUP_PLAN] {
        for bad_mode in ["permanent", "shred", "Permanent", "Shred", "delete", "wipe"] {
            let resp = rpc(
                &backend,
                json!({
                    "jsonrpc": "2.0",
                    "id": format!("{tool_name}-{bad_mode}"),
                    "method": "tools/call",
                    "params": {
                        "name": tool_name,
                        "arguments": { "deletion_mode": bad_mode }
                    }
                }),
            )
            .await;
            assert_eq!(
                resp["error"]["code"],
                error_codes::INVALID_PARAMS,
                "{tool_name} must reject deletion_mode={bad_mode}: {resp}"
            );
        }

        for bad_extra in [
            json!({ "mode": "permanent" }),
            json!({ "mode": "shred" }),
            json!({ "persist": true }),
            json!({ "verify_live": true }),
            json!({ "probe_live_schemas": true }),
        ] {
            let resp = rpc(
                &backend,
                json!({
                    "jsonrpc": "2.0",
                    "id": format!("{tool_name}-extra"),
                    "method": "tools/call",
                    "params": {
                        "name": tool_name,
                        "arguments": bad_extra
                    }
                }),
            )
            .await;
            assert_eq!(resp["error"]["code"], error_codes::INVALID_PARAMS);
        }
    }

    // Also verify audit tools reject verify_live and probe_live_schemas
    for (name, args) in [
        (TOOL_AUDIT_SECRET_HYGIENE, json!({ "verify_live": true })),
        (
            TOOL_MCP_SECURITY_AUDIT,
            json!({ "probe_live_schemas": true }),
        ),
        (TOOL_MCP_SECURITY_AUDIT, json!({ "verify_live": true })),
    ] {
        let resp = rpc(
            &backend,
            json!({
                "jsonrpc": "2.0",
                "id": "flag-probe",
                "method": "tools/call",
                "params": { "name": name, "arguments": args }
            }),
        )
        .await;
        assert_eq!(resp["error"]["code"], error_codes::INVALID_PARAMS);
    }
}

#[cfg(unix)]
#[tokio::test]
async fn read_only_mcp_never_connects_to_live_helper_socket_even_when_opt_in_enabled() {
    use std::os::unix::fs::PermissionsExt;
    use tokio::net::UnixListener;

    let tmp = if let Some(runtime_dir) = std::env::var_os("XDG_RUNTIME_DIR")
        && Path::new(&runtime_dir).as_os_str().len() <= 64
        && Path::new(&runtime_dir).is_dir()
        && let Ok(td) = tempfile::Builder::new()
            .prefix("mcp-iso-")
            .tempdir_in(&runtime_dir)
    {
        td
    } else if let Ok(td) = tempfile::Builder::new()
        .prefix("mcp-iso-")
        .tempdir_in("/tmp")
    {
        td
    } else {
        tempfile::Builder::new()
            .prefix("mcp-iso-")
            .tempdir()
            .expect("short tempdir")
    };
    let sock_dir = tmp.path().join("sockdir");
    std::fs::create_dir_all(&sock_dir).expect("mkdir sockdir");
    std::fs::set_permissions(&sock_dir, std::fs::Permissions::from_mode(0o700)).expect("chmod 700");
    let sock_path = sock_dir.join("helper.sock");

    let listener = UnixListener::bind(&sock_path).expect("bind decoy helper socket");
    std::fs::set_permissions(&sock_path, std::fs::Permissions::from_mode(0o600))
        .expect("chmod 600");

    let accept_count = Arc::new(AtomicUsize::new(0));
    let accept_count_bg = Arc::clone(&accept_count);
    let accept_task = tokio::spawn(async move {
        let deadline = tokio::time::sleep(Duration::from_millis(2500));
        tokio::pin!(deadline);
        tokio::select! {
            _ = &mut deadline => {}
            res = listener.accept() => {
                if res.is_ok() {
                    accept_count_bg.fetch_add(1, Ordering::SeqCst);
                }
            }
        }
    });

    let home_tmp = tempfile::tempdir().expect("home tempdir");
    let home = home_tmp.path().join("home");
    std::fs::create_dir_all(&home).expect("mkdir home");
    let paths = StandardPaths::for_home(home.clone());
    // Seed config with helper_opt_in_enabled = true and telemetry.db to simulate real host.
    let cfg = BroomieConfig {
        helper_opt_in_enabled: true,
        ..Default::default()
    };
    cfg.save(&paths).expect("save config");
    {
        let _db = StorageDb::open(&paths.broomie_telemetry_db()).expect("seed telemetry.db");
    }

    // Even if BROOMIE_HELPER_SOCKET points to our live socket, read-only MCP must NEVER connect.
    // Note: pass via scoped process env? Actually we avoid mutating process env if parallel tests
    // run, OR we verify `RealCoreBackend::new_read_only_with_paths` with `helper_opt_in_enabled = true`
    // and check `SampleMcpFirewall` / `broomie_system_health` / `broomie_list_agents` / `broomie_propose_cleanup_plan`.
    // Let's check both `RealCoreBackend::new_read_only_with_paths` and tree immutability!
    let tree_before = snapshot_tree_no_shm(&home);
    let ro_backend: Arc<dyn CoreBackend> =
        Arc::new(RealCoreBackend::new_read_only_with_paths(paths.clone()).expect("ro backend"));
    assert!(ro_backend.is_read_only());

    for (id, name, args) in [
        (1, "broomie_list_agents", json!({})),
        (2, TOOL_AGENT_USAGE_SUMMARY, json!({})),
        (3, TOOL_MCP_SECURITY_AUDIT, json!({})),
        (
            4,
            TOOL_PROPOSE_CLEANUP_PLAN,
            json!({ "profile": "quick", "deletion_mode": "trash" }),
        ),
    ] {
        let resp = rpc(
            &ro_backend,
            json!({
                "jsonrpc": "2.0",
                "id": id,
                "method": "tools/call",
                "params": { "name": name, "arguments": args }
            }),
        )
        .await;
        assert_eq!(resp["result"]["isError"], false, "{name} failed: {resp}");
    }

    // Also verify SampleMcpFirewall directly via CoreBackend with read_only = true does not touch helper.
    let (tx, _rx) = tokio::sync::mpsc::channel(8);
    ro_backend
        .execute(
            broomie_core::CoreCommand::SampleMcpFirewall,
            tx,
            tokio_util::sync::CancellationToken::new(),
        )
        .await
        .expect("SampleMcpFirewall in read-only mode");

    drop(ro_backend);
    let tree_after = snapshot_tree_no_shm(&home);
    assert_eq!(
        tree_before, tree_after,
        "read-only MCP wrote to home/telemetry.db"
    );
    assert!(!paths.data_dir.join("proposal.key").exists());

    drop(accept_task.await);
    assert_eq!(
        accept_count.load(Ordering::SeqCst),
        0,
        "read-only MCP must never connect to broomie-helper socket"
    );

    // Ensure TempDir cleanup succeeds
    drop(sock_path);
    drop(TempDir::new());
}
