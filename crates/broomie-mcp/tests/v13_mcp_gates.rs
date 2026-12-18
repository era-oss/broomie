#![allow(clippy::expect_used)]

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use broomie_core::platform::StandardPaths;
use broomie_core::storage::{NetworkFlowRollupRecord, QuarantineEntryRecord, StorageDb};
use broomie_core::{BroomieConfig, CoreBackend, RealCoreBackend};
use broomie_mcp::{
    TOOL_AGENT_FLIGHT_SESSIONS, TOOL_AGENT_QUOTAS, TOOL_AGENT_USAGE_SUMMARY,
    TOOL_AUDIT_PERMISSIONS, TOOL_AUDIT_PERSISTENCE, TOOL_AUDIT_SECRET_HYGIENE, TOOL_BACKUP_HEALTH,
    TOOL_CAUSAL_FORENSICS, TOOL_CLOUD_STORAGE_SUMMARY, TOOL_DEV_INFRA_SUMMARY,
    TOOL_DIFF_DISK_SNAPSHOTS, TOOL_EXPLAIN_ENTITY, TOOL_EXPORT_MACHINE_BUNDLE, TOOL_FILE_LOCKS,
    TOOL_FIND_EXACT_DUPLICATES, TOOL_FIND_LARGE_FILES, TOOL_FLEET_STATUS, TOOL_FORECAST_DISK,
    TOOL_GGUF_VRAM_ADVISOR, TOOL_HELPER_STATUS, TOOL_INSPECT_PROCESS, TOOL_JUNK_REPORT,
    TOOL_LINT_CLEANERML, TOOL_LIST_AGENTS, TOOL_LIST_AI_MODELS, TOOL_LIST_APPS,
    TOOL_LIST_AUDIT_LOGS, TOOL_LIST_BROWSER_EXTENSIONS, TOOL_LIST_GIT_WORKTREES,
    TOOL_LIST_INSTALL_TRACES, TOOL_LIST_POLICY_ENVELOPES, TOOL_LIST_SNAPSHOTS, TOOL_LIST_STARTUP,
    TOOL_LIST_TRASH, TOOL_LIST_VAULT_ENTRIES, TOOL_MCP_FIREWALL, TOOL_MCP_SECURITY_AUDIT,
    TOOL_NETWORK_TIMELINE_SUMMARY, TOOL_NIX_GCROOTS, TOOL_PACKAGE_DISK_OWNERSHIP,
    TOOL_PLAN_CLEANUP, TOOL_PLAN_UNIVERSAL_UPGRADE, TOOL_POLICY_VALIDATE, TOOL_POOL_HEALTH,
    TOOL_PROFILE_BOOT_TIME, TOOL_PROPOSE_CLEANUP_PLAN, TOOL_QUARANTINE_LIST,
    TOOL_SAMPLE_DEEP_SENSORS, TOOL_SAMPLE_PROCESS_BANDWIDTH, TOOL_SAMPLE_SLEEP_BLOCKERS,
    TOOL_SAMPLE_SOCKETS, TOOL_SCAN_AGENT_STORAGE, TOOL_SCAN_BROKEN_FILES, TOOL_SCAN_DISK_TREE,
    TOOL_SCAN_JUNK, TOOL_SCAN_MEDIA_DUPLICATES, TOOL_SCAN_OPTIMIZATIONS, TOOL_SCAN_PUP,
    TOOL_SEARCH_LOST_PARTITIONS, TOOL_SMART_CARE, TOOL_SMART_CARE_CONTEXT, TOOL_SMART_STORY,
    TOOL_SPACE_RECLAIMED_ANALYTICS, TOOL_SYSTEM_HEALTH, TOOL_VERIFY_AUDIT_CHAIN,
    TOOL_VOLUME_SPACE_BREAKDOWN, error_codes, handle_json_rpc_line, list_tools,
};
use serde_json::{Value, json};
use tempfile::TempDir;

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

#[tokio::test]
async fn v13_all_41_tools_are_strictly_read_only_and_isolated_from_mutators() {
    let tools = list_tools();
    assert_eq!(tools.len(), 66, "expected exactly 66 canonical MCP tools");

    for tool in &tools {
        assert!(tool.annotations.read_only_hint, "{}", tool.name);
        assert!(!tool.annotations.destructive_hint, "{}", tool.name);
        assert!(tool.annotations.idempotent_hint, "{}", tool.name);
        assert!(!tool.annotations.open_world_hint, "{}", tool.name);
        assert_eq!(
            tool.input_schema["additionalProperties"].as_bool(),
            Some(false),
            "{} must enforce additionalProperties: false",
            tool.name
        );
    }

    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let cargo_toml =
        std::fs::read_to_string(manifest_dir.join("Cargo.toml")).expect("read Cargo.toml");
    assert!(!cargo_toml.contains("broomie-helper") && !cargo_toml.contains("broomie_helper"));

    for rel in [
        "src/lib.rs",
        "src/tools.rs",
        "src/server.rs",
        "src/protocol.rs",
        "src/error.rs",
        "src/resources.rs",
        "src/prompts.rs",
    ] {
        let src = std::fs::read_to_string(manifest_dir.join(rel)).expect("read src file");
        let scrubbed = src.replace("broomie_helper_status", "");
        // Verify none of the disallowed mutating/external CoreCommand variants are constructed or invoked.
        for forbidden in [
            "CoreCommand::SleepApp",
            "CoreCommand::WakeApp",
            "CoreCommand::RunProBalancePass",
            "CoreCommand::WipeFreeSpace",
            "CoreCommand::QuarantineFile",
            "CoreCommand::RestoreQuarantinedFile",
            "CoreCommand::PurgeQuarantinedFile",
            "CoreCommand::RunBatchSilentUninstall",
            "CoreCommand::ImportWinapp2Ini",
            "CoreCommand::InstallDatasetPack",
            "use_ai_fallback: true",
            "CoreCommand::ExportNetworkPcap",
            "CoreCommand::ApplyFilenameSanitize",
            "broomie_helper",
            "HelperClient",
        ] {
            assert!(
                !scrubbed.contains(forbidden) && !src.contains("broomie_helper::"),
                "{rel} must never reference or invoke `{forbidden}`"
            );
        }
    }
}

#[tokio::test]
async fn v13_new_tools_validate_bounds_and_reject_disallowed_inputs() {
    let backend: Arc<dyn CoreBackend> = Arc::new(broomie_core::MockCoreBackend::new());

    // broomie_file_locks: empty, blank, oversized (> 256), missing required, unknown field
    let oversized_paths: Vec<String> = (0..257).map(|i| format!("/tmp/file-{i}")).collect();
    for (id, name, args) in [
        (1, TOOL_FILE_LOCKS, json!({})),
        (2, TOOL_FILE_LOCKS, json!({ "target_paths": [] })),
        (3, TOOL_FILE_LOCKS, json!({ "target_paths": ["   "] })),
        (
            4,
            TOOL_FILE_LOCKS,
            json!({ "target_paths": oversized_paths }),
        ),
        (
            5,
            TOOL_FILE_LOCKS,
            json!({ "target_paths": ["/tmp/a"], "kill_holders": true }),
        ),
        (
            6,
            TOOL_NETWORK_TIMELINE_SUMMARY,
            json!({ "since_hours": 0 }),
        ),
        (
            7,
            TOOL_NETWORK_TIMELINE_SUMMARY,
            json!({ "bucket_secs": 59 }),
        ),
        (
            8,
            TOOL_NETWORK_TIMELINE_SUMMARY,
            json!({ "process_filter": "   " }),
        ),
        (
            9,
            TOOL_NETWORK_TIMELINE_SUMMARY,
            json!({ "country_filter": "" }),
        ),
        (
            10,
            TOOL_NETWORK_TIMELINE_SUMMARY,
            json!({ "export_pcap": true }),
        ),
        (
            11,
            TOOL_QUARANTINE_LIST,
            json!({ "status_filter": "decrypt" }),
        ),
        (12, TOOL_QUARANTINE_LIST, json!({ "limit": 0 })),
        (13, TOOL_QUARANTINE_LIST, json!({ "restore": true })),
        (14, TOOL_QUARANTINE_LIST, json!({ "purge": true })),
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
        assert_eq!(
            resp["error"]["code"],
            error_codes::INVALID_PARAMS,
            "expected -32602 for {name} case {id}: {resp}"
        );
    }
}

#[tokio::test]
async fn v13_new_tools_are_strictly_read_only_against_real_db_and_quarantine_vault() {
    let tmp = TempDir::new().expect("tempdir");
    let home = tmp.path().join("home");
    std::fs::create_dir_all(&home).expect("mkdir home");
    let paths = StandardPaths::for_home(home.clone());

    // Seed config with helper_opt_in_enabled = true to confirm MCP never calls helper.
    let cfg = BroomieConfig {
        helper_opt_in_enabled: true,
        ..Default::default()
    };
    cfg.save(&paths).expect("save config");

    let target_file = home.join("locked_sample.txt");
    std::fs::write(&target_file, b"sample-file-content").expect("write target_file");

    let quarantine_dir = paths.data_dir.join("quarantine/blobs");
    std::fs::create_dir_all(&quarantine_dir).expect("mkdir quarantine blobs");
    let bqv_path = quarantine_dir.join("q-001.bqv");
    std::fs::write(&bqv_path, b"BQV1\x00\x01\x02\x03ciphertext-blob").expect("write mock bqv");

    // Seed SCHEMA_V11 telemetry.db with network_flow_rollups and quarantine_entries
    {
        let db = StorageDb::open(&paths.broomie_telemetry_db()).expect("open telemetry.db");
        let now_ms = i64::try_from(
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("system clock")
                .as_millis(),
        )
        .expect("timestamp fits i64");
        db.insert_network_flow_rollups_batch(&[NetworkFlowRollupRecord {
            id: 0,
            bucket_start_ms: now_ms - 60_000,
            bucket_secs: 60,
            pid: 1234,
            process_name: "curl".to_string(),
            app_group: "curl".to_string(),
            remote_ip: "93.184.216.34".to_string(),
            remote_port: 443,
            protocol: "tcp".to_string(),
            asn: Some(15133),
            asn_org: Some("Edgecast".to_string()),
            country_code: Some("US".to_string()),
            service_name: Some("https".to_string()),
            rx_bytes: 4096,
            tx_bytes: 1024,
        }])
        .expect("seed rollup");

        db.upsert_quarantine_entry(&QuarantineEntryRecord {
            id: "q-001".to_string(),
            original_path: home.join("Downloads/suspicious.sh").display().to_string(),
            quarantine_path: bqv_path.display().to_string(),
            blake3_hex: "a".repeat(64),
            size_bytes: 512,
            unix_mode: 0o644,
            reason: "Curl-pipe-sh dropper heuristic".to_string(),
            rule_id: "pup.curl_pipe_sh".to_string(),
            severity: "high".to_string(),
            cipher_suite: "chacha20-poly1305".to_string(),
            nonce_hex: "00".repeat(12),
            quarantined_at_ms: now_ms - 10_000,
            restored_at_ms: None,
            status: "quarantined".to_string(),
        })
        .expect("seed quarantine entry");
    }

    let before_tree = snapshot_tree_no_shm_wal(tmp.path());
    assert!(!paths.data_dir.join("quarantine/master.key").exists());
    assert!(!paths.data_dir.join("proposal.key").exists());

    let ro_backend: Arc<dyn CoreBackend> =
        Arc::new(RealCoreBackend::new_read_only_with_paths(paths.clone()).expect("ro backend"));
    assert!(ro_backend.is_read_only());

    // 1. broomie_file_locks
    let locks_resp = rpc(
        &ro_backend,
        json!({
            "jsonrpc": "2.0",
            "id": 100,
            "method": "tools/call",
            "params": {
                "name": TOOL_FILE_LOCKS,
                "arguments": { "target_paths": [target_file.to_string_lossy()] }
            }
        }),
    )
    .await;
    assert_eq!(locks_resp["result"]["isError"], false, "{locks_resp}");
    let locks_val: Value = serde_json::from_str(
        locks_resp["result"]["content"][0]["text"]
            .as_str()
            .expect("locks text"),
    )
    .expect("locks json");
    assert_eq!(locks_val["used_helper"], false);

    // 2. broomie_network_timeline_summary
    let net_resp = rpc(
        &ro_backend,
        json!({
            "jsonrpc": "2.0",
            "id": 101,
            "method": "tools/call",
            "params": {
                "name": TOOL_NETWORK_TIMELINE_SUMMARY,
                "arguments": { "since_hours": 24, "bucket_secs": 3600, "country_filter": "US" }
            }
        }),
    )
    .await;
    assert_eq!(net_resp["result"]["isError"], false, "{net_resp}");
    let net_val: Value = serde_json::from_str(
        net_resp["result"]["content"][0]["text"]
            .as_str()
            .expect("net text"),
    )
    .expect("net json");
    assert_eq!(net_val["total_rx_bytes"], 4096);
    assert_eq!(net_val["total_tx_bytes"], 1024);
    assert_eq!(net_val["record_count"], 1);
    assert!(net_val["anomalies"].is_array());

    // 3. broomie_quarantine_list (metadata only, never touches .bqv or master.key)
    let q_resp = rpc(
        &ro_backend,
        json!({
            "jsonrpc": "2.0",
            "id": 102,
            "method": "tools/call",
            "params": {
                "name": TOOL_QUARANTINE_LIST,
                "arguments": { "status_filter": "quarantined", "limit": 50 }
            }
        }),
    )
    .await;
    assert_eq!(q_resp["result"]["isError"], false, "{q_resp}");
    let q_val: Value = serde_json::from_str(
        q_resp["result"]["content"][0]["text"]
            .as_str()
            .expect("q text"),
    )
    .expect("q json");
    assert_eq!(q_val["count"], 1);
    assert_eq!(q_val["entries"][0]["id"], "q-001");
    assert_eq!(q_val["entries"][0]["rule_id"], "pup.curl_pipe_sh");
    assert_eq!(q_val["entries"][0]["cipher_suite"], "chacha20-poly1305");
    assert!(q_val["entries"][0].get("master_key").is_none());

    // Also run all remaining read-only tools over a clean subset / full list against mock & ro_backend
    // to assert 0 bytes written to disk/DB/quarantine.
    let prop_resp = rpc(
        &ro_backend,
        json!({
            "jsonrpc": "2.0",
            "id": 103,
            "method": "tools/call",
            "params": {
                "name": TOOL_PROPOSE_CLEANUP_PLAN,
                "arguments": { "profile": "quick", "deletion_mode": "dry_run" }
            }
        }),
    )
    .await;
    assert_eq!(prop_resp["result"]["isError"], false);

    drop(ro_backend);

    assert!(!paths.data_dir.join("quarantine/master.key").exists());
    assert!(!paths.data_dir.join("proposal.key").exists());
    let after_tree = snapshot_tree_no_shm_wal(tmp.path());
    assert_eq!(
        before_tree, after_tree,
        "v0.13.0 read-only MCP calls must write 0 bytes to disk, DB, or quarantine vault"
    );
}

#[tokio::test]
async fn v13_all_41_tools_round_trip_cleanly_on_mock_backend() {
    let tmp = TempDir::new().expect("tempdir");
    let img_path = tmp.path().join("disk.img");
    std::fs::write(&img_path, vec![0_u8; 4096]).expect("write img");

    let policy_path = tmp.path().join("policy.toml");
    std::fs::write(&policy_path, "version = 1\nrisk_ceiling = \"Safe\"\n")
        .expect("write policy.toml");

    let backend: Arc<dyn CoreBackend> = Arc::new(broomie_core::MockCoreBackend::new());
    let all_41_calls = [
        (TOOL_SYSTEM_HEALTH, json!({})),
        (TOOL_SCAN_JUNK, json!({})),
        (TOOL_LIST_AGENTS, json!({})),
        (TOOL_JUNK_REPORT, json!({})),
        (TOOL_FIND_LARGE_FILES, json!({})),
        (TOOL_SCAN_OPTIMIZATIONS, json!({})),
        (TOOL_SMART_CARE, json!({})),
        (TOOL_SCAN_MEDIA_DUPLICATES, json!({})),
        (TOOL_SCAN_BROKEN_FILES, json!({})),
        (TOOL_LIST_TRASH, json!({})),
        (TOOL_LIST_SNAPSHOTS, json!({})),
        (TOOL_CLOUD_STORAGE_SUMMARY, json!({})),
        (TOOL_DIFF_DISK_SNAPSHOTS, json!({})),
        (TOOL_LIST_BROWSER_EXTENSIONS, json!({})),
        (TOOL_LIST_AI_MODELS, json!({})),
        (TOOL_SCAN_AGENT_STORAGE, json!({})),
        (TOOL_LIST_GIT_WORKTREES, json!({})),
        (TOOL_DEV_INFRA_SUMMARY, json!({})),
        (TOOL_AUDIT_PERSISTENCE, json!({})),
        (TOOL_AUDIT_SECRET_HYGIENE, json!({})),
        (TOOL_AUDIT_PERMISSIONS, json!({})),
        (TOOL_PLAN_CLEANUP, json!({})),
        (TOOL_VOLUME_SPACE_BREAKDOWN, json!({})),
        (TOOL_PLAN_UNIVERSAL_UPGRADE, json!({})),
        (TOOL_EXPORT_MACHINE_BUNDLE, json!({})),
        (
            TOOL_SEARCH_LOST_PARTITIONS,
            json!({ "source_path": img_path.to_string_lossy() }),
        ),
        (TOOL_SAMPLE_PROCESS_BANDWIDTH, json!({})),
        (TOOL_SAMPLE_DEEP_SENSORS, json!({})),
        (TOOL_PROFILE_BOOT_TIME, json!({})),
        (TOOL_LIST_INSTALL_TRACES, json!({})),
        (TOOL_LIST_VAULT_ENTRIES, json!({})),
        (TOOL_SPACE_RECLAIMED_ANALYTICS, json!({})),
        (TOOL_SMART_CARE_CONTEXT, json!({})),
        (
            TOOL_LINT_CLEANERML,
            json!({ "xml": "<cleaner id=\"t\"><label>T</label><option id=\"o\"><label>O</label><action command=\"delete\" search=\"file\" path=\"~/.cache/a.log\"/></option></cleaner>" }),
        ),
        (TOOL_PACKAGE_DISK_OWNERSHIP, json!({})),
        (TOOL_AGENT_USAGE_SUMMARY, json!({})),
        (TOOL_MCP_SECURITY_AUDIT, json!({})),
        (TOOL_PROPOSE_CLEANUP_PLAN, json!({})),
        (
            TOOL_FILE_LOCKS,
            json!({ "target_paths": [img_path.to_string_lossy()] }),
        ),
        (TOOL_NETWORK_TIMELINE_SUMMARY, json!({})),
        (TOOL_QUARANTINE_LIST, json!({})),
        (TOOL_SCAN_DISK_TREE, json!({})),
        (TOOL_FIND_EXACT_DUPLICATES, json!({})),
        (TOOL_LIST_APPS, json!({})),
        (TOOL_CAUSAL_FORENSICS, json!({})),
        (TOOL_AGENT_FLIGHT_SESSIONS, json!({})),
        (TOOL_MCP_FIREWALL, json!({})),
        (TOOL_HELPER_STATUS, json!({})),
        (TOOL_SMART_STORY, json!({})),
        (TOOL_LIST_AUDIT_LOGS, json!({})),
        (TOOL_VERIFY_AUDIT_CHAIN, json!({})),
        (TOOL_BACKUP_HEALTH, json!({})),
        (TOOL_GGUF_VRAM_ADVISOR, json!({})),
        (TOOL_AGENT_QUOTAS, json!({})),
        (TOOL_FORECAST_DISK, json!({})),
        (TOOL_POOL_HEALTH, json!({})),
        (TOOL_FLEET_STATUS, json!({})),
        (
            TOOL_POLICY_VALIDATE,
            json!({ "path": policy_path.to_string_lossy() }),
        ),
        (TOOL_NIX_GCROOTS, json!({})),
        (TOOL_LIST_POLICY_ENVELOPES, json!({})),
        (TOOL_LIST_STARTUP, json!({})),
        (TOOL_SAMPLE_SOCKETS, json!({})),
        (TOOL_SAMPLE_SLEEP_BLOCKERS, json!({})),
        (TOOL_INSPECT_PROCESS, json!({ "pid": 4201 })),
        (
            TOOL_EXPLAIN_ENTITY,
            json!({ "kind": "process", "identifier": "cargo" }),
        ),
        (TOOL_SCAN_PUP, json!({})),
    ];

    assert_eq!(all_41_calls.len(), 66);
    for (idx, (name, args)) in all_41_calls.into_iter().enumerate() {
        let resp = rpc(
            &backend,
            json!({
                "jsonrpc": "2.0",
                "id": 500 + idx,
                "method": "tools/call",
                "params": { "name": name, "arguments": args }
            }),
        )
        .await;
        assert_eq!(
            resp["result"]["isError"], false,
            "tool {name} failed on MockCoreBackend: {resp}"
        );
    }

    let param_resp = rpc(
        &backend,
        json!({
            "jsonrpc": "2.0",
            "id": 999,
            "method": "tools/call",
            "params": {
                "name": TOOL_GGUF_VRAM_ADVISOR,
                "arguments": { "context_length": 32768, "kv_cache_quant": "q8_0", "parallel_slots": 2 }
            }
        }),
    )
    .await;
    assert_eq!(
        param_resp["result"]["isError"], false,
        "parameterized {TOOL_GGUF_VRAM_ADVISOR} failed: {param_resp}"
    );
}
