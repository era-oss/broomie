#![allow(clippy::expect_used)]

#[cfg(unix)]
use std::path::{Path, PathBuf};
use std::sync::Arc;
#[cfg(unix)]
use std::sync::atomic::{AtomicUsize, Ordering};
#[cfg(unix)]
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use broomie_core::CoreBackend;
#[cfg(unix)]
use broomie_core::platform::StandardPaths;
#[cfg(unix)]
use broomie_core::storage::{NetworkFlowRollupRecord, QuarantineEntryRecord, StorageDb};
#[cfg(unix)]
use broomie_core::{BroomieConfig, RealCoreBackend};
use broomie_mcp::{TOOL_FILE_LOCKS, error_codes, handle_json_rpc_line, list_tools};
#[cfg(unix)]
use broomie_mcp::{TOOL_NETWORK_TIMELINE_SUMMARY, TOOL_QUARANTINE_LIST};
use serde_json::{Map, Value, json};

async fn rpc(backend: &Arc<dyn CoreBackend>, payload: Value) -> Value {
    let line = serde_json::to_string(&payload).expect("serialize JSON-RPC request");
    let resp = handle_json_rpc_line(&line, backend)
        .await
        .expect("expected JSON-RPC response");
    serde_json::from_str(&resp).expect("valid JSON-RPC response")
}

#[cfg(unix)]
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

#[tokio::test]
async fn mcp_41_tools_reject_unknown_fields_oversized_empty_paths_and_mutating_invocations() {
    let tools = list_tools();
    assert_eq!(tools.len(), 59, "expected exactly 59 canonical MCP tools");

    let backend: Arc<dyn CoreBackend> = Arc::new(broomie_core::MockCoreBackend::new());

    // 1. Unknown fields rejected on every one of the 41 tools.
    for (idx, tool) in tools.iter().enumerate() {
        assert!(tool.annotations.read_only_hint, "{}", tool.name);
        assert!(!tool.annotations.destructive_hint, "{}", tool.name);
        assert_eq!(
            tool.input_schema["additionalProperties"].as_bool(),
            Some(false),
            "{} must set additionalProperties: false",
            tool.name
        );

        let mut args = Map::new();
        args.insert("unexpected_probe_field".to_string(), json!(true));
        if tool.name == "broomie_search_lost_partitions" {
            args.insert("source_path".to_string(), json!("/tmp/nonexistent.img"));
        } else if tool.name == "broomie_lint_cleanerml" {
            args.insert("xml".to_string(), json!("<cleaner/>"));
        } else if tool.name == TOOL_FILE_LOCKS {
            args.insert("target_paths".to_string(), json!(["/tmp/a"]));
        }

        let resp = rpc(
            &backend,
            json!({
                "jsonrpc": "2.0",
                "id": format!("unk-{idx}"),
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
            "tool {} accepted unknown field: {resp}",
            tool.name
        );
    }

    // 2. Oversized target_paths (> 256) and empty paths rejected; exact 256 boundary accepted.
    let paths_257: Vec<String> = (0..257).map(|i| format!("/tmp/lock_{i}")).collect();
    let paths_256: Vec<String> = (0..256).map(|i| format!("/tmp/lock_{i}")).collect();
    for (id, args) in [
        (1, json!({ "target_paths": [] })),
        (2, json!({ "target_paths": [""] })),
        (3, json!({ "target_paths": ["   \t  "] })),
        (4, json!({ "target_paths": ["/tmp/ok", ""] })),
        (5, json!({ "target_paths": paths_257 })),
    ] {
        let resp = rpc(
            &backend,
            json!({
                "jsonrpc": "2.0",
                "id": id,
                "method": "tools/call",
                "params": { "name": TOOL_FILE_LOCKS, "arguments": args }
            }),
        )
        .await;
        assert_eq!(
            resp["error"]["code"],
            error_codes::INVALID_PARAMS,
            "expected -32602 for broomie_file_locks case {id}: {resp}"
        );
    }

    let ok_256 = rpc(
        &backend,
        json!({
            "jsonrpc": "2.0",
            "id": 256,
            "method": "tools/call",
            "params": { "name": TOOL_FILE_LOCKS, "arguments": { "target_paths": paths_256 } }
        }),
    )
    .await;
    assert_eq!(ok_256["result"]["isError"], false, "{ok_256}");

    // 3. Disallowed mutating command invocations (sleep, wipe, quarantine, restore, purge, etc.)
    let mutating_names = [
        "sleep",
        "wake",
        "wipe",
        "wipe_free_space",
        "quarantine",
        "quarantine_file",
        "restore",
        "restore_quarantined_file",
        "purge",
        "purge_quarantined_file",
        "broomie_sleep",
        "broomie_sleep_app",
        "broomie_wake_app",
        "broomie_wipe_free_space",
        "broomie_quarantine_file",
        "broomie_restore_quarantined_file",
        "broomie_purge_quarantined_file",
        "broomie_probalance",
        "broomie_import_winapp2",
        "broomie_export_pcap",
        "broomie_batch_uninstall",
        "broomie_delete_files",
    ];
    for (idx, name) in mutating_names.iter().enumerate() {
        assert!(
            !tools.iter().any(|t| t.name == *name),
            "mutating tool '{name}' must not be listed in tools/list"
        );
        let resp = rpc(
            &backend,
            json!({
                "jsonrpc": "2.0",
                "id": 1000 + idx,
                "method": "tools/call",
                "params": { "name": name, "arguments": {} }
            }),
        )
        .await;
        assert!(
            resp["error"].is_object() || resp["result"]["isError"] == true,
            "mutating invocation '{name}' must fail closed, got: {resp}"
        );
    }
}

#[cfg(unix)]
#[tokio::test]
async fn mcp_zero_disk_quarantine_db_writes_and_zero_helper_linkage() {
    use std::os::unix::fs::PermissionsExt;
    use tokio::net::UnixListener;

    // 1. Static zero broomie-helper linkage check
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let cargo_toml =
        std::fs::read_to_string(manifest_dir.join("Cargo.toml")).expect("read Cargo.toml");
    assert!(
        !cargo_toml.contains("broomie-helper") && !cargo_toml.contains("broomie_helper"),
        "broomie-mcp/Cargo.toml must have zero broomie-helper dependency"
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
        let src = std::fs::read_to_string(manifest_dir.join(rel)).expect("read src");
        let scrubbed = src.replace("broomie_helper_status", "");
        assert!(
            !scrubbed.contains("broomie_helper")
                && !src.contains("broomie_helper::")
                && !src.contains("HelperClient"),
            "{rel} must not reference broomie-helper"
        );
    }

    // 2. Live runtime isolation check: decoy helper socket + real quarantine vault + real DB
    let tmp = if let Some(runtime_dir) = std::env::var_os("XDG_RUNTIME_DIR")
        && Path::new(&runtime_dir).as_os_str().len() <= 64
        && Path::new(&runtime_dir).is_dir()
        && let Ok(td) = tempfile::Builder::new()
            .prefix("chal-mcp-")
            .tempdir_in(&runtime_dir)
    {
        td
    } else if let Ok(td) = tempfile::Builder::new()
        .prefix("chal-mcp-")
        .tempdir_in("/tmp")
    {
        td
    } else {
        tempfile::Builder::new()
            .prefix("chal-mcp-")
            .tempdir()
            .expect("short tempdir")
    };
    let sock_dir = tmp.path().join("sock");
    std::fs::create_dir_all(&sock_dir).unwrap();
    std::fs::set_permissions(&sock_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    let sock_path = sock_dir.join("helper.sock");
    let listener = UnixListener::bind(&sock_path).unwrap();
    std::fs::set_permissions(&sock_path, std::fs::Permissions::from_mode(0o600)).unwrap();

    let helper_hits = Arc::new(AtomicUsize::new(0));
    let helper_hits_bg = Arc::clone(&helper_hits);
    let accept_task = tokio::spawn(async move {
        let deadline = tokio::time::sleep(Duration::from_millis(2000));
        tokio::pin!(deadline);
        tokio::select! {
            _ = &mut deadline => {}
            res = listener.accept() => {
                if res.is_ok() {
                    helper_hits_bg.fetch_add(1, Ordering::SeqCst);
                }
            }
        }
    });

    let home_tmp = tempfile::tempdir().expect("home tempdir");
    let home = home_tmp.path().join("home");
    std::fs::create_dir_all(&home).unwrap();
    let paths = StandardPaths::for_home(home.clone());
    let cfg = BroomieConfig {
        helper_opt_in_enabled: true,
        ..Default::default()
    };
    cfg.save(&paths).unwrap();

    let probe_file = home.join("held_probe.txt");
    std::fs::write(&probe_file, b"untouched").unwrap();
    let _held = std::fs::File::open(&probe_file).unwrap();

    let blobs_dir = paths.data_dir.join("quarantine/blobs");
    std::fs::create_dir_all(&blobs_dir).unwrap();
    let blob_path = blobs_dir.join("chal-q-1.bqv");
    std::fs::write(&blob_path, b"BQV1-dummy-encrypted-payload").unwrap();

    {
        let db = StorageDb::open(&paths.broomie_telemetry_db()).unwrap();
        let now_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis() as i64;
        db.insert_network_flow_rollups_batch(&[NetworkFlowRollupRecord {
            id: 0,
            bucket_start_ms: now_ms - 60_000,
            bucket_secs: 60,
            pid: 4242,
            process_name: "node".to_string(),
            app_group: "node".to_string(),
            remote_ip: "1.1.1.1".to_string(),
            remote_port: 443,
            protocol: "tcp".to_string(),
            asn: Some(13335),
            asn_org: Some("Cloudflare".to_string()),
            country_code: Some("US".to_string()),
            service_name: Some("https".to_string()),
            rx_bytes: 2048,
            tx_bytes: 512,
        }])
        .unwrap();
        db.upsert_quarantine_entry(&QuarantineEntryRecord {
            id: "chal-q-1".to_string(),
            original_path: home.join("Downloads/pup.sh").display().to_string(),
            quarantine_path: blob_path.display().to_string(),
            blake3_hex: "b".repeat(64),
            size_bytes: 128,
            unix_mode: 0o600,
            reason: "test".to_string(),
            rule_id: "pup.1".to_string(),
            severity: "high".to_string(),
            cipher_suite: "chacha20-poly1305".to_string(),
            nonce_hex: "11".repeat(12),
            quarantined_at_ms: now_ms,
            restored_at_ms: None,
            status: "quarantined".to_string(),
        })
        .unwrap();
    }

    let before = snapshot_tree_no_shm_wal(&home);
    let ro_backend: Arc<dyn CoreBackend> =
        Arc::new(RealCoreBackend::new_read_only_with_paths(paths.clone()).unwrap());

    for (id, name, args) in [
        (
            1,
            TOOL_FILE_LOCKS,
            json!({ "target_paths": [probe_file.to_string_lossy()] }),
        ),
        (
            2,
            TOOL_NETWORK_TIMELINE_SUMMARY,
            json!({ "since_hours": 24 }),
        ),
        (3, TOOL_QUARANTINE_LIST, json!({ "limit": 10 })),
        (4, "broomie_system_health", json!({})),
        (
            5,
            "broomie_propose_cleanup_plan",
            json!({ "profile": "quick" }),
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
        assert_eq!(resp["result"]["isError"], false, "{name}: {resp}");
    }

    drop(ro_backend);
    let after = snapshot_tree_no_shm_wal(&home);
    assert_eq!(
        before, after,
        "read-only MCP tools modified disk, DB, or quarantine vault"
    );
    assert!(!paths.data_dir.join("quarantine/master.key").exists());
    assert!(!paths.data_dir.join("proposal.key").exists());

    drop(accept_task.await);
    assert_eq!(helper_hits.load(Ordering::SeqCst), 0);
}
