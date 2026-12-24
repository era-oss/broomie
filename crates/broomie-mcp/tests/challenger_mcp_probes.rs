use std::future::Future;
use std::io::Cursor;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use broomie_core::platform::{PlatformProfile, StandardPaths};
use broomie_core::{
    BroomieConfig, BroomieError, CoreBackend, CoreCommand, CoreEvent, DeletionMode, MockCoreBackend,
};
use broomie_mcp::{
    MAX_JSON_RPC_LINE_BYTES, MCP_PROTOCOL_VERSION, TOOL_AGENT_USAGE_SUMMARY,
    TOOL_AUDIT_PERMISSIONS, TOOL_AUDIT_PERSISTENCE, TOOL_AUDIT_SECRET_HYGIENE,
    TOOL_CLOUD_STORAGE_SUMMARY, TOOL_DEV_INFRA_SUMMARY, TOOL_DIFF_DISK_SNAPSHOTS,
    TOOL_EXPORT_MACHINE_BUNDLE, TOOL_FILE_LOCKS, TOOL_FIND_LARGE_FILES, TOOL_JUNK_REPORT,
    TOOL_LINT_CLEANERML, TOOL_LIST_AGENTS, TOOL_LIST_AI_MODELS, TOOL_LIST_BROWSER_EXTENSIONS,
    TOOL_LIST_GIT_WORKTREES, TOOL_LIST_INSTALL_TRACES, TOOL_LIST_SNAPSHOTS, TOOL_LIST_TRASH,
    TOOL_LIST_VAULT_ENTRIES, TOOL_MCP_SECURITY_AUDIT, TOOL_NETWORK_TIMELINE_SUMMARY,
    TOOL_PACKAGE_DISK_OWNERSHIP, TOOL_PLAN_CLEANUP, TOOL_PLAN_UNIVERSAL_UPGRADE,
    TOOL_PROFILE_BOOT_TIME, TOOL_PROPOSE_CLEANUP_PLAN, TOOL_QUARANTINE_LIST,
    TOOL_SAMPLE_DEEP_SENSORS, TOOL_SAMPLE_PROCESS_BANDWIDTH, TOOL_SCAN_AGENT_STORAGE,
    TOOL_SCAN_BROKEN_FILES, TOOL_SCAN_JUNK, TOOL_SCAN_MEDIA_DUPLICATES, TOOL_SCAN_OPTIMIZATIONS,
    TOOL_SEARCH_LOST_PARTITIONS, TOOL_SMART_CARE, TOOL_SMART_CARE_CONTEXT,
    TOOL_SPACE_RECLAIMED_ANALYTICS, TOOL_SYSTEM_HEALTH, TOOL_VOLUME_SPACE_BREAKDOWN, error_codes,
    handle_json_rpc_line, run_reader_writer,
};
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

fn mock_backend() -> Arc<dyn CoreBackend> {
    Arc::new(MockCoreBackend::new())
}

#[tokio::test]
async fn malformed_json_empty_whitespace_and_non_object_requests() {
    let backend = mock_backend();

    // 1. Malformed JSON -> -32700 Parse error
    for raw in ["{broken", r#"{"jsonrpc":"2.0""#, "[,]"] {
        let resp = handle_json_rpc_line(raw, &backend)
            .await
            .expect("malformed JSON must return parse error");
        let v: Value = serde_json::from_str(&resp).expect("response is valid JSON");
        assert_eq!(v["error"]["code"], error_codes::PARSE_ERROR);
        assert_eq!(v["id"], Value::Null);
    }

    // 2. Empty / whitespace line via handle_json_rpc_line vs run_reader_writer
    // Direct handle_json_rpc_line receives non-JSON empty string -> Parse error
    for blank in ["", "   ", "\t\r"] {
        let resp = handle_json_rpc_line(blank, &backend)
            .await
            .expect("empty line to handle_json_rpc_line returns parse error");
        let v: Value = serde_json::from_str(&resp).expect("valid JSON error");
        assert_eq!(v["error"]["code"], error_codes::PARSE_ERROR);
    }

    // Stream server skips empty/whitespace lines without emitting anything
    let stream_input = "\n   \n\t\n{\"jsonrpc\":\"2.0\",\"id\":99,\"method\":\"ping\"}\n   \n";
    let mut output = Vec::new();
    run_reader_writer(
        Cursor::new(stream_input.as_bytes()),
        &mut output,
        backend.clone(),
    )
    .await
    .expect("stream should skip blank lines");
    let text = String::from_utf8(output).expect("utf8");
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(lines.len(), 1);
    let pong: Value = serde_json::from_str(lines[0]).expect("pong JSON");
    assert_eq!(pong["id"], 99);
    assert_eq!(pong["result"], json!({}));

    // 3. Non-object JSON values & invalid `id` types -> -32600 Invalid Request
    for non_obj in ["[]", "42", "\"hello\"", "true", "null"] {
        let resp = handle_json_rpc_line(non_obj, &backend)
            .await
            .expect("non-object returns Invalid Request");
        let v: Value = serde_json::from_str(&resp).expect("valid JSON");
        assert_eq!(v["error"]["code"], error_codes::INVALID_REQUEST);
    }

    for bad_id in [
        r#"{"jsonrpc":"2.0","id":true,"method":"ping"}"#,
        r#"{"jsonrpc":"2.0","id":null,"method":"ping"}"#,
        r#"{"jsonrpc":"2.0","id":1.5,"method":"ping"}"#,
        r#"{"jsonrpc":"2.0","id":[1],"method":"ping"}"#,
        r#"{"jsonrpc":"2.0","id":{},"method":"ping"}"#,
        r#"{"jsonrpc":"2.0","id":1,"method":"notifications/initialized"}"#,
    ] {
        let resp = handle_json_rpc_line(bad_id, &backend)
            .await
            .expect("bad id type returns Invalid Request");
        let v: Value = serde_json::from_str(&resp).expect("valid JSON");
        assert_eq!(v["error"]["code"], error_codes::INVALID_REQUEST);
    }
}

#[tokio::test]
async fn notifications_without_id_produce_no_response() {
    let backend = mock_backend();

    for notif in [
        r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
        r#"{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":1}}"#,
        r#"{"jsonrpc":"2.0","method":"ping"}"#,
        r#"{"jsonrpc":"2.0","method":"tools/list"}"#,
        r#"{"jsonrpc":"2.0","method":"tools/call","params":{"name":"broomie_system_health","arguments":{}}}"#,
    ] {
        let resp = handle_json_rpc_line(notif, &backend).await;
        assert!(
            resp.is_none(),
            "notification without id `{notif}` must not produce a response, got {resp:?}"
        );
    }
}

#[tokio::test]
async fn destructive_tools_and_invalid_arguments_are_rejected() {
    let backend = mock_backend();

    // Unknown/destructive tool names must be blocked with isError: true
    for forbidden in [
        "broomie_clean",
        "broomie_clean_items",
        "broomie_reap",
        "broomie_uninstall",
        "broomie_shred",
        "apply_optimization",
        "broomie_apply_optimization",
        "apply_smart_care_safe",
        "broomie_apply_smart_care_safe",
        "broomie_restore_trash",
        "broomie_restore_snapshot",
        "broomie_recover_undo",
        "broomie_export_recovery",
        "broomie_create_disk_image",
        "broomie_scan_raw_device",
        "broomie_read_block_device",
        "broomie_dehydrate_cloud",
        "broomie_dedupe_zero_loss",
        "broomie_save_disk_snapshot",
        "broomie_delete_disk_snapshot",
        "broomie_export_disk_snapshot",
        "broomie_forced_uninstall",
        "broomie_factory_reset_app",
        "broomie_scrub_metadata",
        "broomie_fix_ssh_permissions",
        "broomie_virustotal_lookup",
        "broomie_apply_cleanup_plan",
        "broomie_clean_agent_storage",
        "broomie_prune_git_worktrees",
        "broomie_compact_vm_disk",
        "broomie_sanitize_volume",
        "broomie_diff_and_save_install_trace",
        "broomie_delete_install_trace",
        "broomie_protect_file_in_vault",
        "broomie_restore_vault_entry",
        "broomie_prune_vault_expired",
        "broomie_repair_mp4_with_reference",
        "broomie_install_community_rule_pack",
        "broomie_sleep_app",
        "broomie_wipe_free_space",
        "broomie_quarantine_file",
        "broomie_restore_quarantined_file",
        "broomie_purge_quarantined_file",
        "broomie_run_batch_silent_uninstall",
        "broomie_import_winapp2_ini",
        "broomie_install_dataset_pack",
        "",
    ] {
        let req = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": forbidden,
                "arguments": {}
            }
        });
        let resp_str = handle_json_rpc_line(&req.to_string(), &backend)
            .await
            .expect("response");
        let resp: Value = serde_json::from_str(&resp_str).expect("valid JSON");
        assert_eq!(
            resp["result"]["isError"], true,
            "tool `{forbidden}` must fail"
        );
    }

    // Invalid `profile` enum value -> JSON-RPC -32602 InvalidParams
    let bad_profile = json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/call",
        "params": {
            "name": TOOL_SCAN_JUNK,
            "arguments": { "profile": "permanent_wipe" }
        }
    });
    let resp: Value = serde_json::from_str(
        &handle_json_rpc_line(&bad_profile.to_string(), &backend)
            .await
            .expect("response"),
    )
    .expect("json");
    assert_eq!(resp["error"]["code"], error_codes::INVALID_PARAMS);
    assert!(
        resp["error"]["message"]
            .as_str()
            .is_some_and(|s| s.contains("invalid profile"))
    );

    // Unknown fields rejected (`deny_unknown_fields` / strict argument validation) -> -32602 InvalidParams
    let extra_arg_scan = json!({
        "jsonrpc": "2.0",
        "id": 3,
        "method": "tools/call",
        "params": {
            "name": TOOL_SCAN_JUNK,
            "arguments": { "profile": "quick", "delete": true }
        }
    });
    let resp_extra: Value = serde_json::from_str(
        &handle_json_rpc_line(&extra_arg_scan.to_string(), &backend)
            .await
            .expect("response"),
    )
    .expect("json");
    assert_eq!(resp_extra["error"]["code"], error_codes::INVALID_PARAMS);

    let extra_arg_health = json!({
        "jsonrpc": "2.0",
        "id": 4,
        "method": "tools/call",
        "params": {
            "name": TOOL_SYSTEM_HEALTH,
            "arguments": { "unexpected": 1 }
        }
    });
    let resp_health: Value = serde_json::from_str(
        &handle_json_rpc_line(&extra_arg_health.to_string(), &backend)
            .await
            .expect("response"),
    )
    .expect("json");
    assert_eq!(resp_health["error"]["code"], error_codes::INVALID_PARAMS);

    let extra_arg_opt = json!({
        "jsonrpc": "2.0",
        "id": 40,
        "method": "tools/call",
        "params": {
            "name": TOOL_SCAN_OPTIMIZATIONS,
            "arguments": { "apply": true }
        }
    });
    let resp_opt: Value = serde_json::from_str(
        &handle_json_rpc_line(&extra_arg_opt.to_string(), &backend)
            .await
            .expect("response"),
    )
    .expect("json");
    assert_eq!(resp_opt["error"]["code"], error_codes::INVALID_PARAMS);

    let extra_arg_smart_care = json!({
        "jsonrpc": "2.0",
        "id": 41,
        "method": "tools/call",
        "params": {
            "name": TOOL_SMART_CARE,
            "arguments": { "apply": true }
        }
    });
    let resp_smart_care: Value = serde_json::from_str(
        &handle_json_rpc_line(&extra_arg_smart_care.to_string(), &backend)
            .await
            .expect("response"),
    )
    .expect("json");
    assert_eq!(
        resp_smart_care["error"]["code"],
        error_codes::INVALID_PARAMS
    );

    for (id, tool_name) in [
        (42, TOOL_LIST_TRASH),
        (43, TOOL_LIST_SNAPSHOTS),
        (44, TOOL_CLOUD_STORAGE_SUMMARY),
    ] {
        let extra_arg_rec = json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": "tools/call",
            "params": {
                "name": tool_name,
                "arguments": { "restore": true }
            }
        });
        let resp_rec: Value = serde_json::from_str(
            &handle_json_rpc_line(&extra_arg_rec.to_string(), &backend)
                .await
                .unwrap_or_else(|| panic!("response for {tool_name}")),
        )
        .unwrap_or_else(|e| panic!("json for {tool_name}: {e}"));
        assert_eq!(resp_rec["error"]["code"], error_codes::INVALID_PARAMS);
    }

    for (id, tool_name, bad_args) in [
        (45, TOOL_DIFF_DISK_SNAPSHOTS, json!({ "save": true })),
        (46, TOOL_DIFF_DISK_SNAPSHOTS, json!({ "delete": "id" })),
        (
            47,
            TOOL_LIST_BROWSER_EXTENSIONS,
            json!({ "uninstall": true }),
        ),
        (48, TOOL_LIST_AI_MODELS, json!({ "dedupe": true })),
        (49, TOOL_SCAN_AGENT_STORAGE, json!({ "clean": true })),
        (50, TOOL_LIST_GIT_WORKTREES, json!({ "prune": true })),
        (51, TOOL_DEV_INFRA_SUMMARY, json!({ "compact": true })),
        (52, TOOL_AUDIT_PERSISTENCE, json!({ "vt_lookup": true })),
        (53, TOOL_AUDIT_SECRET_HYGIENE, json!({ "fix_ssh": true })),
        (54, TOOL_AUDIT_PERMISSIONS, json!({ "revoke": true })),
        (55, TOOL_PLAN_CLEANUP, json!({ "deletion_mode": "shred" })),
        (
            56,
            TOOL_PLAN_CLEANUP,
            json!({ "deletion_mode": "permanent" }),
        ),
        (57, TOOL_PLAN_CLEANUP, json!({ "apply": true })),
        (
            58,
            TOOL_AGENT_USAGE_SUMMARY,
            json!({ "persist_offsets": true }),
        ),
        (
            59,
            TOOL_MCP_SECURITY_AUDIT,
            json!({ "probe_live_schemas": true }),
        ),
        (60, TOOL_MCP_SECURITY_AUDIT, json!({ "verify_live": true })),
        (
            61,
            TOOL_AUDIT_SECRET_HYGIENE,
            json!({ "verify_live": true }),
        ),
        (
            62,
            TOOL_PROPOSE_CLEANUP_PLAN,
            json!({ "deletion_mode": "shred" }),
        ),
        (
            63,
            TOOL_PROPOSE_CLEANUP_PLAN,
            json!({ "deletion_mode": "permanent" }),
        ),
        (64, TOOL_PROPOSE_CLEANUP_PLAN, json!({ "persist": true })),
        (65, TOOL_PROPOSE_CLEANUP_PLAN, json!({ "apply": true })),
    ] {
        let extra_arg_v3 = json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": "tools/call",
            "params": {
                "name": tool_name,
                "arguments": bad_args
            }
        });
        let resp_v3: Value = serde_json::from_str(
            &handle_json_rpc_line(&extra_arg_v3.to_string(), &backend)
                .await
                .unwrap_or_else(|| panic!("response for {tool_name}")),
        )
        .unwrap_or_else(|e| panic!("json for {tool_name}: {e}"));
        assert_eq!(resp_v3["error"]["code"], error_codes::INVALID_PARAMS);
    }

    // Invalid `since` window and wrong argument type on `anomalies_only` -> -32602 InvalidParams
    let bad_since = json!({
        "jsonrpc": "2.0",
        "id": 5,
        "method": "tools/call",
        "params": {
            "name": TOOL_JUNK_REPORT,
            "arguments": { "since": "99y" }
        }
    });
    let resp_since: Value = serde_json::from_str(
        &handle_json_rpc_line(&bad_since.to_string(), &backend)
            .await
            .expect("response"),
    )
    .expect("json");
    assert_eq!(resp_since["error"]["code"], error_codes::INVALID_PARAMS);

    let bad_bool = json!({
        "jsonrpc": "2.0",
        "id": 6,
        "method": "tools/call",
        "params": {
            "name": TOOL_LIST_AGENTS,
            "arguments": { "anomalies_only": "yes" }
        }
    });
    let resp_bool: Value = serde_json::from_str(
        &handle_json_rpc_line(&bad_bool.to_string(), &backend)
            .await
            .expect("response"),
    )
    .expect("json");
    assert_eq!(resp_bool["error"]["code"], error_codes::INVALID_PARAMS);
}

#[tokio::test]
async fn sequential_multi_message_session_full_handshake_and_all_twenty_two_tools() {
    let backend = mock_backend();

    let session = [
        json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": MCP_PROTOCOL_VERSION,
                "capabilities": {},
                "clientInfo": { "name": "challenger", "version": "1.0" }
            }
        })
        .to_string(),
        json!({
            "jsonrpc": "2.0",
            "method": "notifications/initialized"
        })
        .to_string(),
        json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/list"
        })
        .to_string(),
        json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": { "name": TOOL_SYSTEM_HEALTH, "arguments": {} }
        })
        .to_string(),
        json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": { "name": TOOL_SCAN_JUNK, "arguments": { "profile": "dev" } }
        })
        .to_string(),
        json!({
            "jsonrpc": "2.0",
            "id": 5,
            "method": "tools/call",
            "params": { "name": TOOL_LIST_AGENTS, "arguments": { "anomalies_only": false } }
        })
        .to_string(),
        json!({
            "jsonrpc": "2.0",
            "id": 6,
            "method": "tools/call",
            "params": { "name": TOOL_JUNK_REPORT, "arguments": { "since": "24h" } }
        })
        .to_string(),
        json!({
            "jsonrpc": "2.0",
            "id": 7,
            "method": "tools/call",
            "params": { "name": TOOL_FIND_LARGE_FILES, "arguments": { "min_size_mb": 100, "top": 5 } }
        })
        .to_string(),
        json!({
            "jsonrpc": "2.0",
            "id": 8,
            "method": "tools/call",
            "params": { "name": TOOL_SCAN_OPTIMIZATIONS, "arguments": {} }
        })
        .to_string(),
        json!({
            "jsonrpc": "2.0",
            "id": 9,
            "method": "tools/call",
            "params": { "name": TOOL_SMART_CARE, "arguments": {} }
        })
        .to_string(),
        json!({
            "jsonrpc": "2.0",
            "id": 10,
            "method": "tools/call",
            "params": { "name": TOOL_SCAN_MEDIA_DUPLICATES, "arguments": { "max_hamming_distance": 6, "include_video": false } }
        })
        .to_string(),
        json!({
            "jsonrpc": "2.0",
            "id": 11,
            "method": "tools/call",
            "params": { "name": TOOL_SCAN_BROKEN_FILES, "arguments": { "check_bad_extensions": true } }
        })
        .to_string(),
        json!({
            "jsonrpc": "2.0",
            "id": 12,
            "method": "tools/call",
            "params": { "name": TOOL_LIST_TRASH, "arguments": {} }
        })
        .to_string(),
        json!({
            "jsonrpc": "2.0",
            "id": 13,
            "method": "tools/call",
            "params": { "name": TOOL_LIST_SNAPSHOTS, "arguments": {} }
        })
        .to_string(),
        json!({
            "jsonrpc": "2.0",
            "id": 14,
            "method": "tools/call",
            "params": { "name": TOOL_CLOUD_STORAGE_SUMMARY, "arguments": {} }
        })
        .to_string(),
        json!({
            "jsonrpc": "2.0",
            "id": 15,
            "method": "tools/call",
            "params": { "name": TOOL_DIFF_DISK_SNAPSHOTS, "arguments": { "before_id": "mock-disksnap-1", "max_entries": 5 } }
        })
        .to_string(),
        json!({
            "jsonrpc": "2.0",
            "id": 16,
            "method": "tools/call",
            "params": { "name": TOOL_LIST_BROWSER_EXTENSIONS, "arguments": { "include_domains": true } }
        })
        .to_string(),
        json!({
            "jsonrpc": "2.0",
            "id": 17,
            "method": "tools/call",
            "params": { "name": TOOL_LIST_AI_MODELS, "arguments": {} }
        })
        .to_string(),
        json!({
            "jsonrpc": "2.0",
            "id": 18,
            "method": "tools/call",
            "params": { "name": TOOL_SCAN_AGENT_STORAGE, "arguments": {} }
        })
        .to_string(),
        json!({
            "jsonrpc": "2.0",
            "id": 19,
            "method": "tools/call",
            "params": { "name": TOOL_LIST_GIT_WORKTREES, "arguments": {} }
        })
        .to_string(),
        json!({
            "jsonrpc": "2.0",
            "id": 20,
            "method": "tools/call",
            "params": { "name": TOOL_DEV_INFRA_SUMMARY, "arguments": {} }
        })
        .to_string(),
        json!({
            "jsonrpc": "2.0",
            "id": 21,
            "method": "tools/call",
            "params": { "name": TOOL_AUDIT_PERSISTENCE, "arguments": { "hide_verified_os": true } }
        })
        .to_string(),
        json!({
            "jsonrpc": "2.0",
            "id": 22,
            "method": "tools/call",
            "params": { "name": TOOL_AUDIT_SECRET_HYGIENE, "arguments": { "max_files": 200 } }
        })
        .to_string(),
        json!({
            "jsonrpc": "2.0",
            "id": 23,
            "method": "tools/call",
            "params": { "name": TOOL_AUDIT_PERMISSIONS, "arguments": {} }
        })
        .to_string(),
        json!({
            "jsonrpc": "2.0",
            "id": 24,
            "method": "tools/call",
            "params": { "name": TOOL_PLAN_CLEANUP, "arguments": { "profile": "quick", "deletion_mode": "trash" } }
        })
        .to_string(),
    ];

    let input = format!("{}\n", session.join("\n"));
    let mut output = Vec::new();
    run_reader_writer(Cursor::new(input.as_bytes()), &mut output, backend)
        .await
        .expect("sequential session should succeed");

    let text = String::from_utf8(output).expect("utf8");
    let responses: Vec<Value> = text
        .lines()
        .map(|l| serde_json::from_str(l).expect("valid response JSON line"))
        .collect();

    // 25 messages sent, 1 notification -> 24 responses expected
    assert_eq!(responses.len(), 24);
    let by_id: std::collections::HashMap<i64, &Value> = responses
        .iter()
        .filter_map(|resp| resp["id"].as_i64().map(|id| (id, resp)))
        .collect();
    assert_eq!(by_id.len(), 24, "expected 24 unique response IDs");

    let init_resp = by_id[&1];
    assert_eq!(init_resp["result"]["protocolVersion"], MCP_PROTOCOL_VERSION);

    let list_resp = by_id[&2];
    assert_eq!(
        list_resp["result"]["tools"].as_array().map(Vec::len),
        Some(66)
    );

    // Concurrent JoinSet execution may complete out of submission order; verify each ID strictly.
    for expected_id in 3_i64..=24 {
        let resp = by_id
            .get(&expected_id)
            .copied()
            .unwrap_or_else(|| panic!("missing response for id {expected_id}"));
        assert_eq!(resp["result"]["isError"], false);
        let payload_text = resp["result"]["content"][0]["text"]
            .as_str()
            .expect("tool content text");
        let parsed: Value = serde_json::from_str(payload_text).expect("valid JSON tool payload");
        assert!(parsed.is_object());
        if expected_id == 3 {
            assert!(
                parsed["hardware_health"].is_object(),
                "broomie_system_health must include hardware_health: {parsed}"
            );
            assert!(
                parsed["predictive_smart"].is_object(),
                "broomie_system_health must include predictive_smart: {parsed}"
            );
            assert!(
                parsed["predictive_smart"]["reports"].is_array(),
                "broomie_system_health must include predictive_smart.reports: {parsed}"
            );
            assert!(
                parsed["predictive_smart"]["trends"].is_array(),
                "broomie_system_health must include predictive_smart.trends: {parsed}"
            );
            assert!(
                parsed["process_network"].is_array(),
                "broomie_system_health must include process_network: {parsed}"
            );
            assert!(
                parsed["sentinel_status"].is_object(),
                "broomie_system_health must include sentinel_status: {parsed}"
            );
            assert!(
                parsed["recent_sentinel_events"].is_array(),
                "broomie_system_health must include recent_sentinel_events: {parsed}"
            );
        }
    }
}

#[tokio::test]
async fn oversized_frame_and_invalid_utf8_return_parse_error_and_recover() {
    let backend = mock_backend();

    let oversized = "x".repeat(MAX_JSON_RPC_LINE_BYTES + 128);
    let mut input = Vec::new();
    input.extend_from_slice(oversized.as_bytes());
    input.push(b'\n');
    input.extend_from_slice(&[0xff, 0xfe, b'\n']);
    input.extend_from_slice(br#"{"jsonrpc":"2.0","id":7,"method":"ping"}"#);
    input.push(b'\n');

    let mut output = Vec::new();
    run_reader_writer(Cursor::new(input), &mut output, backend)
        .await
        .expect("stream should recover from oversized and invalid UTF-8 frames");

    let text = String::from_utf8(output).expect("utf8");
    let lines: Vec<Value> = text
        .lines()
        .map(|l| serde_json::from_str(l).expect("valid JSON"))
        .collect();
    assert_eq!(lines.len(), 3);
    assert_eq!(lines[0]["error"]["code"], error_codes::PARSE_ERROR);
    assert_eq!(lines[1]["error"]["code"], error_codes::PARSE_ERROR);
    assert_eq!(lines[2]["id"], 7);
    assert_eq!(lines[2]["result"], json!({}));
}

struct SlowCancellableBackend {
    inner: MockCoreBackend,
}

impl CoreBackend for SlowCancellableBackend {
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
        Box::pin(async move {
            if matches!(
                cmd,
                CoreCommand::ScanCleaners { .. }
                    | CoreCommand::FindLargeOld { .. }
                    | CoreCommand::ScanOptimizations
                    | CoreCommand::ListHiddenSpaceInsights
                    | CoreCommand::SampleHardwareHealth
                    | CoreCommand::SampleProcessNetwork { .. }
                    | CoreCommand::RunSmartCareScan
                    | CoreCommand::FindMediaDuplicates { .. }
                    | CoreCommand::ScanBrokenFiles { .. }
                    | CoreCommand::ScanCloudStorage
                    | CoreCommand::ListDiskSnapshots { .. }
                    | CoreCommand::DiffDiskSnapshots { .. }
                    | CoreCommand::ListBrowserExtensions
                    | CoreCommand::InspectBrowserDomainStorage
                    | CoreCommand::SamplePredictiveSmart
                    | CoreCommand::ScanAgentUsage { .. }
                    | CoreCommand::AuditMcpSecurity { .. }
                    | CoreCommand::ProposeSignedCleanupPlan { .. }
                    | CoreCommand::InspectFileLocks { .. }
                    | CoreCommand::SampleNetworkTimeline { .. }
                    | CoreCommand::SampleNetworkAnomalies
                    | CoreCommand::ListQuarantineEntries { .. }
            ) {
                tokio::select! {
                    () = cancel.cancelled() => return Err(BroomieError::Cancelled),
                    () = tokio::time::sleep(Duration::from_secs(5)) => {}
                }
            }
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
async fn ping_and_notifications_cancelled_do_not_block_behind_slow_tool_call() {
    let backend: Arc<dyn CoreBackend> = Arc::new(SlowCancellableBackend {
        inner: MockCoreBackend::new(),
    });

    let (client_in, server_in) = tokio::io::duplex(4096);
    let (server_out, client_out) = tokio::io::duplex(4096);

    let server_handle =
        tokio::spawn(async move { run_reader_writer(server_in, server_out, backend).await });

    let mut writer = client_in;
    let mut reader = BufReader::new(client_out);

    // 1. Start slow scan (id: 10)
    writer
        .write_all(
            br#"{"jsonrpc":"2.0","id":10,"method":"tools/call","params":{"name":"broomie_scan_junk","arguments":{"profile":"deep"}}}"#,
        )
        .await
        .expect("write scan");
    writer.write_all(b"\n").await.expect("nl");

    // 2. Send ping (id: 11) while scan is blocked
    writer
        .write_all(br#"{"jsonrpc":"2.0","id":11,"method":"ping"}"#)
        .await
        .expect("write ping");
    writer.write_all(b"\n").await.expect("nl");
    writer.flush().await.expect("flush");

    let mut line = String::new();
    tokio::time::timeout(Duration::from_secs(1), reader.read_line(&mut line))
        .await
        .expect("ping must respond immediately without waiting for slow scan")
        .expect("read ping");
    let ping_resp: Value = serde_json::from_str(&line).expect("ping json");
    assert_eq!(ping_resp["id"], 11);
    assert_eq!(ping_resp["result"], json!({}));

    // 3. Cancel in-flight scan (id: 10)
    writer
        .write_all(
            br#"{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":10}}"#,
        )
        .await
        .expect("write cancel");
    writer.write_all(b"\n").await.expect("nl");
    writer.flush().await.expect("flush");

    line.clear();
    tokio::time::timeout(Duration::from_secs(1), reader.read_line(&mut line))
        .await
        .expect("cancelled scan must finish promptly")
        .expect("read cancelled scan");
    let cancel_resp: Value = serde_json::from_str(&line).expect("cancel json");
    assert_eq!(cancel_resp["id"], 10);
    assert_eq!(cancel_resp["result"]["isError"], true);

    drop(writer);
    server_handle
        .await
        .expect("join server")
        .expect("server ok");
}

#[tokio::test]
async fn find_large_files_supports_cancellation_notification() {
    let backend: Arc<dyn CoreBackend> = Arc::new(SlowCancellableBackend {
        inner: MockCoreBackend::new(),
    });

    let (client_in, server_in) = tokio::io::duplex(4096);
    let (server_out, client_out) = tokio::io::duplex(4096);

    let server_handle =
        tokio::spawn(async move { run_reader_writer(server_in, server_out, backend).await });

    let mut writer = client_in;
    let mut reader = BufReader::new(client_out);

    writer
        .write_all(
            br#"{"jsonrpc":"2.0","id":20,"method":"tools/call","params":{"name":"find_large_files","arguments":{"min_size_mb":100}}}"#,
        )
        .await
        .expect("write find_large_files");
    writer.write_all(b"\n").await.expect("nl");
    writer
        .write_all(
            br#"{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":20}}"#,
        )
        .await
        .expect("write cancel");
    writer.write_all(b"\n").await.expect("nl");
    writer.flush().await.expect("flush");

    let mut line = String::new();
    tokio::time::timeout(Duration::from_secs(1), reader.read_line(&mut line))
        .await
        .expect("cancelled find_large_files must finish promptly")
        .expect("read cancelled find_large_files");
    let cancel_resp: Value = serde_json::from_str(&line).expect("cancel json");
    assert_eq!(cancel_resp["id"], 20);
    assert_eq!(cancel_resp["result"]["isError"], true);

    drop(writer);
    server_handle
        .await
        .expect("join server")
        .expect("server ok");
}

#[tokio::test]
async fn scan_optimizations_supports_cancellation_notification() {
    let backend: Arc<dyn CoreBackend> = Arc::new(SlowCancellableBackend {
        inner: MockCoreBackend::new(),
    });

    let (client_in, server_in) = tokio::io::duplex(4096);
    let (server_out, client_out) = tokio::io::duplex(4096);

    let server_handle =
        tokio::spawn(async move { run_reader_writer(server_in, server_out, backend).await });

    let mut writer = client_in;
    let mut reader = BufReader::new(client_out);

    writer
        .write_all(
            br#"{"jsonrpc":"2.0","id":21,"method":"tools/call","params":{"name":"scan_optimizations","arguments":{}}}"#,
        )
        .await
        .expect("write scan_optimizations");
    writer.write_all(b"\n").await.expect("nl");
    writer
        .write_all(
            br#"{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":21}}"#,
        )
        .await
        .expect("write cancel");
    writer.write_all(b"\n").await.expect("nl");
    writer.flush().await.expect("flush");

    let mut line = String::new();
    tokio::time::timeout(Duration::from_secs(1), reader.read_line(&mut line))
        .await
        .expect("cancelled scan_optimizations must finish promptly")
        .expect("read cancelled scan_optimizations");
    let cancel_resp: Value = serde_json::from_str(&line).expect("cancel json");
    assert_eq!(cancel_resp["id"], 21);
    assert_eq!(cancel_resp["result"]["isError"], true);

    drop(writer);
    server_handle
        .await
        .expect("join server")
        .expect("server ok");
}

#[tokio::test]
async fn system_health_supports_cancellation_notification() {
    let backend: Arc<dyn CoreBackend> = Arc::new(SlowCancellableBackend {
        inner: MockCoreBackend::new(),
    });

    let (client_in, server_in) = tokio::io::duplex(4096);
    let (server_out, client_out) = tokio::io::duplex(4096);

    let server_handle =
        tokio::spawn(async move { run_reader_writer(server_in, server_out, backend).await });

    let mut writer = client_in;
    let mut reader = BufReader::new(client_out);

    writer
        .write_all(
            br#"{"jsonrpc":"2.0","id":22,"method":"tools/call","params":{"name":"broomie_system_health","arguments":{}}}"#,
        )
        .await
        .expect("write broomie_system_health");
    writer.write_all(b"\n").await.expect("nl");
    writer
        .write_all(
            br#"{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":22}}"#,
        )
        .await
        .expect("write cancel");
    writer.write_all(b"\n").await.expect("nl");
    writer.flush().await.expect("flush");

    let mut line = String::new();
    tokio::time::timeout(Duration::from_secs(1), reader.read_line(&mut line))
        .await
        .expect("cancelled broomie_system_health must finish promptly")
        .expect("read cancelled broomie_system_health");
    let cancel_resp: Value = serde_json::from_str(&line).expect("cancel json");
    assert_eq!(cancel_resp["id"], 22);
    assert_eq!(cancel_resp["result"]["isError"], true);

    drop(writer);
    server_handle
        .await
        .expect("join server")
        .expect("server ok");
}

#[tokio::test]
async fn smart_care_supports_cancellation_notification() {
    let backend: Arc<dyn CoreBackend> = Arc::new(SlowCancellableBackend {
        inner: MockCoreBackend::new(),
    });

    let (client_in, server_in) = tokio::io::duplex(4096);
    let (server_out, client_out) = tokio::io::duplex(4096);

    let server_handle =
        tokio::spawn(async move { run_reader_writer(server_in, server_out, backend).await });

    let mut writer = client_in;
    let mut reader = BufReader::new(client_out);

    writer
        .write_all(
            br#"{"jsonrpc":"2.0","id":23,"method":"tools/call","params":{"name":"broomie_smart_care","arguments":{}}}"#,
        )
        .await
        .expect("write broomie_smart_care");
    writer.write_all(b"\n").await.expect("nl");
    writer
        .write_all(
            br#"{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":23}}"#,
        )
        .await
        .expect("write cancel");
    writer.write_all(b"\n").await.expect("nl");
    writer.flush().await.expect("flush");

    let mut line = String::new();
    tokio::time::timeout(Duration::from_secs(1), reader.read_line(&mut line))
        .await
        .expect("cancelled broomie_smart_care must finish promptly")
        .expect("read cancelled broomie_smart_care");
    let cancel_resp: Value = serde_json::from_str(&line).expect("cancel json");
    assert_eq!(cancel_resp["id"], 23);
    assert_eq!(cancel_resp["result"]["isError"], true);

    drop(writer);
    server_handle
        .await
        .expect("join server")
        .expect("server ok");
}

struct SelectiveSlowBackend {
    inner: MockCoreBackend,
    slow_hw: bool,
    slow_net: bool,
    slow_predictive_smart: bool,
}

impl CoreBackend for SelectiveSlowBackend {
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
        Box::pin(async move {
            let should_delay = (self.slow_hw && matches!(cmd, CoreCommand::SampleHardwareHealth))
                || (self.slow_net && matches!(cmd, CoreCommand::SampleProcessNetwork { .. }))
                || (self.slow_predictive_smart
                    && matches!(cmd, CoreCommand::SamplePredictiveSmart));
            if should_delay {
                tokio::select! {
                    () = cancel.cancelled() => return Err(BroomieError::Cancelled),
                    () = tokio::time::sleep(Duration::from_secs(5)) => {}
                }
            }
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
async fn system_health_honors_cancellation_during_hardware_and_network_sampling() {
    for (case_id, slow_hw, slow_net, slow_predictive_smart) in [
        (24_u64, true, false, false),
        (25_u64, false, true, false),
        (26_u64, false, false, true),
    ] {
        let backend: Arc<dyn CoreBackend> = Arc::new(SelectiveSlowBackend {
            inner: MockCoreBackend::new(),
            slow_hw,
            slow_net,
            slow_predictive_smart,
        });

        let (client_in, server_in) = tokio::io::duplex(4096);
        let (server_out, client_out) = tokio::io::duplex(4096);

        let server_handle =
            tokio::spawn(async move { run_reader_writer(server_in, server_out, backend).await });

        let mut writer = client_in;
        let mut reader = BufReader::new(client_out);

        let call_line = json!({
            "jsonrpc": "2.0",
            "id": case_id,
            "method": "tools/call",
            "params": { "name": TOOL_SYSTEM_HEALTH, "arguments": {} }
        })
        .to_string();
        writer.write_all(call_line.as_bytes()).await.expect("write");
        writer.write_all(b"\n").await.expect("nl");

        let cancel_line = json!({
            "jsonrpc": "2.0",
            "method": "notifications/cancelled",
            "params": { "requestId": case_id }
        })
        .to_string();
        writer
            .write_all(cancel_line.as_bytes())
            .await
            .expect("write cancel");
        writer.write_all(b"\n").await.expect("nl");
        writer.flush().await.expect("flush");

        let mut line = String::new();
        tokio::time::timeout(Duration::from_secs(1), reader.read_line(&mut line))
            .await
            .expect("cancelled broomie_system_health must finish promptly")
            .expect("read cancelled response");
        let resp: Value = serde_json::from_str(&line).expect("cancel json");
        assert_eq!(resp["id"], case_id);
        assert_eq!(resp["result"]["isError"], true);

        drop(writer);
        server_handle
            .await
            .expect("join server")
            .expect("server ok");
    }
}

#[tokio::test]
async fn m3_media_and_broken_tools_support_cancellation_notification() {
    for (case_id, tool_name) in [
        (30_u64, TOOL_SCAN_MEDIA_DUPLICATES),
        (31_u64, TOOL_SCAN_BROKEN_FILES),
    ] {
        let backend: Arc<dyn CoreBackend> = Arc::new(SlowCancellableBackend {
            inner: MockCoreBackend::new(),
        });

        let (client_in, server_in) = tokio::io::duplex(4096);
        let (server_out, client_out) = tokio::io::duplex(4096);

        let server_handle =
            tokio::spawn(async move { run_reader_writer(server_in, server_out, backend).await });

        let mut writer = client_in;
        let mut reader = BufReader::new(client_out);

        let call_line = json!({
            "jsonrpc": "2.0",
            "id": case_id,
            "method": "tools/call",
            "params": { "name": tool_name, "arguments": {} }
        })
        .to_string();
        writer.write_all(call_line.as_bytes()).await.expect("write");
        writer.write_all(b"\n").await.expect("nl");

        let cancel_line = json!({
            "jsonrpc": "2.0",
            "method": "notifications/cancelled",
            "params": { "requestId": case_id }
        })
        .to_string();
        writer
            .write_all(cancel_line.as_bytes())
            .await
            .expect("write cancel");
        writer.write_all(b"\n").await.expect("nl");
        writer.flush().await.expect("flush");

        let mut line = String::new();
        tokio::time::timeout(Duration::from_secs(1), reader.read_line(&mut line))
            .await
            .expect("cancelled M3 tool must finish promptly")
            .expect("read cancelled response");
        let resp: Value = serde_json::from_str(&line).expect("cancel json");
        assert_eq!(resp["id"], case_id);
        assert_eq!(resp["result"]["isError"], true);

        drop(writer);
        server_handle
            .await
            .expect("join server")
            .expect("server ok");
    }
}

struct GatedTrashBackend {
    inner: MockCoreBackend,
    permits: Arc<tokio::sync::Semaphore>,
}

impl CoreBackend for GatedTrashBackend {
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
        Box::pin(async move {
            if matches!(cmd, CoreCommand::ScanTrashAndAuditUndo) {
                let _permit = tokio::select! {
                    () = cancel.cancelled() => return Err(BroomieError::Cancelled),
                    res = self.permits.acquire() => res.map_err(|_| BroomieError::Cancelled)?,
                };
            }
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
async fn cancel_safe_line_reading_mid_line_in_run_reader_writer() {
    let permits = Arc::new(tokio::sync::Semaphore::new(0));
    let backend: Arc<dyn CoreBackend> = Arc::new(GatedTrashBackend {
        inner: MockCoreBackend::new(),
        permits: Arc::clone(&permits),
    });

    let (client_in, server_in) = tokio::io::duplex(65536);
    let (server_out, client_out) = tokio::io::duplex(65536);

    let server_handle =
        tokio::spawn(async move { run_reader_writer(server_in, server_out, backend).await });

    let mut writer = client_in;
    let mut reader = BufReader::new(client_out);

    // Fill 8 concurrent workers + bounded worker channel (64) + pending_tasks (1) = 73 calls.
    for id in 1..=73 {
        let req = json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": "tools/call",
            "params": { "name": TOOL_LIST_TRASH, "arguments": {} }
        })
        .to_string();
        writer.write_all(req.as_bytes()).await.expect("write req");
        writer.write_all(b"\n").await.expect("write nl");
    }
    // Send partial line #74 so BoundedLineReader holds buffered bytes while select! waits on tools_tx.reserve().
    writer
        .write_all(br#"{"jsonrpc":"2.0","id":74,"#)
        .await
        .expect("write partial line");
    writer.flush().await.expect("flush");

    // Yield briefly so the server reads through #73 and parks mid-line on #74,
    // then unblock 1 worker so tools_tx.reserve() cancels read_line() mid-line.
    tokio::time::sleep(Duration::from_millis(25)).await;
    permits.add_permits(1);

    let mut first_line = String::new();
    tokio::time::timeout(Duration::from_secs(2), reader.read_line(&mut first_line))
        .await
        .expect("first response timeout")
        .expect("read first response");
    let first_resp: Value = serde_json::from_str(&first_line).expect("first json");
    let first_id = first_resp["id"].as_i64().expect("first integer id");
    assert!(
        (1..=8).contains(&first_id),
        "expected one of the 8 active workers to finish first, got id={first_id}"
    );

    // Finish line #74 and unblock remaining queued calls.
    writer
        .write_all(br#""method":"ping"}"#)
        .await
        .expect("write line remainder");
    writer.write_all(b"\n").await.expect("write nl");
    writer.flush().await.expect("flush remainder");
    permits.add_permits(100);
    drop(writer);

    let mut seen_ids = std::collections::HashSet::from([first_id]);
    let mut ping_seen = false;
    loop {
        let mut line = String::new();
        let n = tokio::time::timeout(Duration::from_secs(3), reader.read_line(&mut line))
            .await
            .expect("response read timeout")
            .expect("read line");
        if n == 0 {
            break;
        }
        let resp: Value = serde_json::from_str(&line).expect("valid response json");
        let id = resp["id"].as_i64().expect("integer id");
        assert!(
            resp.get("error").is_none(),
            "unexpected error for id {id}: {resp}"
        );
        if id == 74 {
            assert_eq!(resp["result"], json!({}));
            ping_seen = true;
        }
        seen_ids.insert(id);
    }

    assert!(
        ping_seen,
        "partial line #74 must survive select! cancellation"
    );
    assert_eq!(seen_ids.len(), 74);

    server_handle
        .await
        .expect("join server")
        .expect("server ok");
}

#[tokio::test]
async fn pipelined_requests_exceeding_channel_capacity_do_not_deadlock() {
    let backend = mock_backend();
    // Small duplex buffers force backpressure on both reader and writer simultaneously.
    let (client_in, server_in) = tokio::io::duplex(1024);
    let (server_out, client_out) = tokio::io::duplex(1024);

    let server_handle =
        tokio::spawn(async move { run_reader_writer(server_in, server_out, backend).await });

    let mut writer = client_in;
    let mut reader = BufReader::new(client_out);

    let total_requests: usize = 160;
    // Write all 160 pipelined requests BEFORE reading a single byte from client_out.
    for idx in 1..=total_requests {
        let line = if idx % 2 == 0 {
            json!({
                "jsonrpc": "2.0",
                "id": idx,
                "method": "ping"
            })
            .to_string()
        } else {
            json!({
                "jsonrpc": "2.0",
                "id": idx,
                "method": "tools/call",
                "params": { "name": TOOL_LIST_TRASH, "arguments": {} }
            })
            .to_string()
        };
        tokio::time::timeout(Duration::from_secs(3), writer.write_all(line.as_bytes()))
            .await
            .expect("pipelined write must not deadlock")
            .expect("write line");
        writer.write_all(b"\n").await.expect("write nl");
    }
    writer.flush().await.expect("flush");
    drop(writer);

    let mut seen_ids = std::collections::HashSet::new();
    loop {
        let mut line = String::new();
        let n = tokio::time::timeout(Duration::from_secs(3), reader.read_line(&mut line))
            .await
            .expect("pipelined read must not deadlock")
            .expect("read line");
        if n == 0 {
            break;
        }
        let resp: Value = serde_json::from_str(&line).expect("valid response json");
        assert!(resp.get("error").is_none(), "unexpected error: {resp}");
        let id = resp["id"].as_u64().expect("u64 id") as usize;
        seen_ids.insert(id);
    }

    assert_eq!(seen_ids.len(), total_requests);
    for idx in 1..=total_requests {
        assert!(seen_ids.contains(&idx), "missing response id {idx}");
    }

    server_handle
        .await
        .expect("join server")
        .expect("server ok");
}

struct FastTrashSlowSnapshotsBackend {
    inner: MockCoreBackend,
}

impl CoreBackend for FastTrashSlowSnapshotsBackend {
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
        Box::pin(async move {
            if matches!(cmd, CoreCommand::ListSnapshots) {
                tokio::select! {
                    () = cancel.cancelled() => return Err(BroomieError::Cancelled),
                    () = tokio::time::sleep(Duration::from_secs(5)) => {}
                }
            }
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
async fn duplicate_json_rpc_id_cancellation_tracks_each_invocation() {
    let backend: Arc<dyn CoreBackend> = Arc::new(FastTrashSlowSnapshotsBackend {
        inner: MockCoreBackend::new(),
    });

    let (client_in, server_in) = tokio::io::duplex(4096);
    let (server_out, client_out) = tokio::io::duplex(4096);

    let server_handle =
        tokio::spawn(async move { run_reader_writer(server_in, server_out, backend).await });

    let mut writer = client_in;
    let mut reader = BufReader::new(client_out);

    // Case A: fast request (id=77) followed immediately by slow duplicate request (id=77).
    // Fast request finishing must NOT remove the newer duplicate ID's cancellation entry.
    let fast_req = json!({
        "jsonrpc": "2.0",
        "id": 77,
        "method": "tools/call",
        "params": { "name": TOOL_LIST_TRASH, "arguments": {} }
    })
    .to_string();
    let slow_req = json!({
        "jsonrpc": "2.0",
        "id": 77,
        "method": "tools/call",
        "params": { "name": TOOL_LIST_SNAPSHOTS, "arguments": {} }
    })
    .to_string();
    writer
        .write_all(fast_req.as_bytes())
        .await
        .expect("write fast");
    writer.write_all(b"\n").await.expect("nl");
    writer
        .write_all(slow_req.as_bytes())
        .await
        .expect("write slow");
    writer.write_all(b"\n").await.expect("nl");
    writer.flush().await.expect("flush");

    let mut line = String::new();
    tokio::time::timeout(Duration::from_secs(1), reader.read_line(&mut line))
        .await
        .expect("fast request timeout")
        .expect("read fast");
    let fast_resp: Value = serde_json::from_str(&line).expect("fast json");
    assert_eq!(fast_resp["id"], 77);
    assert_eq!(fast_resp["result"]["isError"], false);

    // Now cancel the newer invocation that reused id=77.
    let cancel_77 = json!({
        "jsonrpc": "2.0",
        "method": "notifications/cancelled",
        "params": { "requestId": 77 }
    })
    .to_string();
    writer
        .write_all(cancel_77.as_bytes())
        .await
        .expect("write cancel 77");
    writer.write_all(b"\n").await.expect("nl");
    writer.flush().await.expect("flush cancel 77");

    line.clear();
    tokio::time::timeout(Duration::from_secs(1), reader.read_line(&mut line))
        .await
        .expect("duplicate id=77 must still cancel promptly")
        .expect("read slow");
    let slow_resp: Value = serde_json::from_str(&line).expect("slow json");
    assert_eq!(slow_resp["id"], 77);
    assert_eq!(slow_resp["result"]["isError"], true);

    // Case B: two concurrent slow requests sharing string id="dup-id" both cancel on one notification.
    for _ in 0..2 {
        let dup_req = json!({
            "jsonrpc": "2.0",
            "id": "dup-id",
            "method": "tools/call",
            "params": { "name": TOOL_LIST_SNAPSHOTS, "arguments": {} }
        })
        .to_string();
        writer
            .write_all(dup_req.as_bytes())
            .await
            .expect("write dup");
        writer.write_all(b"\n").await.expect("nl");
    }
    let cancel_dup = json!({
        "jsonrpc": "2.0",
        "method": "notifications/cancelled",
        "params": { "requestId": "dup-id" }
    })
    .to_string();
    writer
        .write_all(cancel_dup.as_bytes())
        .await
        .expect("write cancel dup");
    writer.write_all(b"\n").await.expect("nl");
    writer.flush().await.expect("flush dup");

    for _ in 0..2 {
        line.clear();
        tokio::time::timeout(Duration::from_secs(1), reader.read_line(&mut line))
            .await
            .expect("both duplicate string-id requests must cancel promptly")
            .expect("read dup");
        let resp: Value = serde_json::from_str(&line).expect("dup json");
        assert_eq!(resp["id"], "dup-id");
        assert_eq!(resp["result"]["isError"], true);
    }

    drop(writer);
    server_handle
        .await
        .expect("join server")
        .expect("server ok");
}

struct ParallelProbeBarrierBackend {
    inner: MockCoreBackend,
    barrier: Arc<tokio::sync::Barrier>,
}

impl CoreBackend for ParallelProbeBarrierBackend {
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
        Box::pin(async move {
            if matches!(
                cmd,
                CoreCommand::DetectPlatform
                    | CoreCommand::SampleResources
                    | CoreCommand::ScanAgents
                    | CoreCommand::ListHiddenSpaceInsights
                    | CoreCommand::SampleHardwareHealth
                    | CoreCommand::SamplePredictiveSmart
                    | CoreCommand::SampleProcessNetwork { .. }
                    | CoreCommand::SentinelStatus
                    | CoreCommand::ListSentinelEvents { .. }
                    | CoreCommand::GetAutoStartStatus
            ) {
                tokio::time::timeout(Duration::from_secs(1), self.barrier.wait())
                    .await
                    .map_err(|_| {
                        BroomieError::Other(
                            "system_health probes did not execute concurrently".to_string(),
                        )
                    })?;
            }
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
async fn system_health_runs_probes_in_parallel() {
    let backend: Arc<dyn CoreBackend> = Arc::new(ParallelProbeBarrierBackend {
        inner: MockCoreBackend::new(),
        barrier: Arc::new(tokio::sync::Barrier::new(10)),
    });

    let req = json!({
        "jsonrpc": "2.0",
        "id": 901,
        "method": "tools/call",
        "params": { "name": TOOL_SYSTEM_HEALTH, "arguments": {} }
    })
    .to_string();

    let resp_str =
        tokio::time::timeout(Duration::from_secs(2), handle_json_rpc_line(&req, &backend))
            .await
            .expect("parallel system_health must complete before barrier timeout")
            .expect("system_health response");
    let resp: Value = serde_json::from_str(&resp_str).expect("valid response json");
    assert_eq!(resp["id"], 901);
    assert_eq!(resp["result"]["isError"], false);

    let payload_text = resp["result"]["content"][0]["text"]
        .as_str()
        .expect("payload text");
    let payload: Value = serde_json::from_str(payload_text).expect("payload json");
    assert!(payload["platform"].is_object());
    assert!(payload["resources"].is_object());
    assert!(payload["health_score"].is_object());
    assert!(payload["hardware_health"].is_object());
    assert!(payload["predictive_smart"].is_object());
    assert!(payload["process_network"].is_array());
    assert!(payload["sentinel_status"].is_object());
    assert!(payload["recent_sentinel_events"].is_array());
}

struct RecordingReadOnlyAuditBackend {
    inner: MockCoreBackend,
    recorded_commands: Arc<std::sync::Mutex<Vec<String>>>,
}

impl CoreBackend for RecordingReadOnlyAuditBackend {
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
        let tag = match &cmd {
            CoreCommand::DetectPlatform => "DetectPlatform",
            CoreCommand::SampleResources => "SampleResources",
            CoreCommand::ScanAgents => "ScanAgents",
            CoreCommand::ListHiddenSpaceInsights => "ListHiddenSpaceInsights",
            CoreCommand::SampleHardwareHealth => "SampleHardwareHealth",
            CoreCommand::SamplePredictiveSmart => "SamplePredictiveSmart",
            CoreCommand::SampleProcessNetwork { .. } => "SampleProcessNetwork",
            CoreCommand::SentinelStatus => "SentinelStatus",
            CoreCommand::ListSentinelEvents { .. } => "ListSentinelEvents",
            CoreCommand::GetAutoStartStatus => "GetAutoStartStatus",
            CoreCommand::ScanCleaners { .. } => "ScanCleaners",
            CoreCommand::GenerateJunkReport { .. } => "GenerateJunkReport",
            CoreCommand::FindLargeOld { .. } => "FindLargeOld",
            CoreCommand::ScanOptimizations => "ScanOptimizations",
            CoreCommand::RunSmartCareScan => "RunSmartCareScan",
            CoreCommand::FindMediaDuplicates { .. } => "FindMediaDuplicates",
            CoreCommand::ScanBrokenFiles { .. } => "ScanBrokenFiles",
            CoreCommand::ScanTrashAndAuditUndo => "ScanTrashAndAuditUndo",
            CoreCommand::ListSnapshots => "ListSnapshots",
            CoreCommand::ScanCloudStorage => "ScanCloudStorage",
            CoreCommand::ListDiskSnapshots { .. } => "ListDiskSnapshots",
            CoreCommand::DiffDiskSnapshots { .. } => "DiffDiskSnapshots",
            CoreCommand::ListBrowserExtensions => "ListBrowserExtensions",
            CoreCommand::InspectBrowserDomainStorage => "InspectBrowserDomainStorage",
            CoreCommand::ScanAiModels => "ScanAiModels",
            CoreCommand::ScanAgentStorage => "ScanAgentStorage",
            CoreCommand::ScanGitHygiene { .. } => "ScanGitHygiene",
            CoreCommand::ScanDevInfra => "ScanDevInfra",
            CoreCommand::AuditPersistence { .. } => "AuditPersistence",
            CoreCommand::AuditSecretHygiene { .. } => "AuditSecretHygiene",
            CoreCommand::AuditPrivacyPermissions => "AuditPrivacyPermissions",
            CoreCommand::GenerateCleanupPlan {
                deletion_mode: DeletionMode::Trash | DeletionMode::DryRun,
                ..
            } => "GenerateCleanupPlan",
            CoreCommand::InspectVolumeSpaceBreakdown { .. } => "InspectVolumeSpaceBreakdown",
            CoreCommand::InspectCollectorBasketRisks { .. } => "InspectCollectorBasketRisks",
            CoreCommand::PlanUniversalUpgrade { .. } => "PlanUniversalUpgrade",
            CoreCommand::ExportMachineBundle { out_path: None } => "ExportMachineBundle",
            CoreCommand::SearchLostPartitions { .. } => "SearchLostPartitions",
            CoreCommand::SampleProcessBandwidth {
                enable_packet_probe: Some(false),
            } => "SampleProcessBandwidth",
            CoreCommand::SampleDeepSensors => "SampleDeepSensors",
            CoreCommand::ProfileBootTime => "ProfileBootTime",
            CoreCommand::ListInstallTraces { .. } => "ListInstallTraces",
            CoreCommand::ListVaultEntries { .. } => "ListVaultEntries",
            CoreCommand::GetSpaceReclaimedAnalytics { .. } => "GetSpaceReclaimedAnalytics",
            CoreCommand::EvaluateSmartCareContext { .. } => "EvaluateSmartCareContext",
            CoreCommand::ImportCleanerMlXml { .. } => "ImportCleanerMlXml",
            CoreCommand::InspectPackageDiskOwnership { .. } => "InspectPackageDiskOwnership",
            CoreCommand::InspectActiveCleanBlockers { .. } => "InspectActiveCleanBlockers",
            CoreCommand::ScanAgentUsage {
                persist_offsets: false,
            } => "ScanAgentUsage",
            CoreCommand::AuditMcpSecurity {
                probe_live_schemas: false,
                ..
            } => "AuditMcpSecurity",
            CoreCommand::ProposeSignedCleanupPlan {
                deletion_mode: DeletionMode::Trash | DeletionMode::DryRun,
                persist: false,
                ..
            } => "ProposeSignedCleanupPlan",
            CoreCommand::InspectFileLocks { .. } => "InspectFileLocks",
            CoreCommand::SampleNetworkTimeline { .. } => "SampleNetworkTimeline",
            CoreCommand::SampleNetworkAnomalies => "SampleNetworkAnomalies",
            CoreCommand::ListQuarantineEntries { .. } => "ListQuarantineEntries",
            other => {
                let msg = format!("mutating or disallowed CoreCommand in MCP: {other:?}");
                if let Ok(mut guard) = self.recorded_commands.lock() {
                    guard.push(format!("DISALLOWED:{msg}"));
                }
                return Box::pin(async move { Err(BroomieError::Other(msg)) });
            }
        };
        if let Ok(mut guard) = self.recorded_commands.lock() {
            guard.push(tag.to_string());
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

#[tokio::test]
async fn all_forty_one_mcp_tools_dispatch_only_strictly_read_only_core_commands() {
    let tmp = tempfile::TempDir::new().expect("tempdir");
    let img_path = tmp.path().join("probe.img");
    std::fs::write(&img_path, vec![0u8; 4096]).expect("write probe.img");

    let recorded = Arc::new(std::sync::Mutex::new(Vec::new()));
    let backend: Arc<dyn CoreBackend> = Arc::new(RecordingReadOnlyAuditBackend {
        inner: MockCoreBackend::new(),
        recorded_commands: Arc::clone(&recorded),
    });

    let calls = [
        (TOOL_SYSTEM_HEALTH, json!({})),
        (TOOL_SCAN_JUNK, json!({ "profile": "quick" })),
        (TOOL_LIST_AGENTS, json!({})),
        (TOOL_JUNK_REPORT, json!({ "since": "7d" })),
        (TOOL_FIND_LARGE_FILES, json!({})),
        (TOOL_SCAN_OPTIMIZATIONS, json!({})),
        (TOOL_SMART_CARE, json!({})),
        (TOOL_SCAN_MEDIA_DUPLICATES, json!({})),
        (TOOL_SCAN_BROKEN_FILES, json!({})),
        (TOOL_LIST_TRASH, json!({})),
        (TOOL_LIST_SNAPSHOTS, json!({})),
        (TOOL_CLOUD_STORAGE_SUMMARY, json!({})),
        (TOOL_DIFF_DISK_SNAPSHOTS, json!({})),
        (
            TOOL_DIFF_DISK_SNAPSHOTS,
            json!({ "before_id": "mock-disksnap-1", "max_entries": 5 }),
        ),
        (
            TOOL_LIST_BROWSER_EXTENSIONS,
            json!({ "include_domains": true }),
        ),
        (TOOL_LIST_AI_MODELS, json!({})),
        (TOOL_SCAN_AGENT_STORAGE, json!({})),
        (TOOL_LIST_GIT_WORKTREES, json!({})),
        (TOOL_DEV_INFRA_SUMMARY, json!({})),
        (TOOL_AUDIT_PERSISTENCE, json!({ "hide_verified_os": true })),
        (TOOL_AUDIT_SECRET_HYGIENE, json!({ "max_files": 200 })),
        (TOOL_AUDIT_PERMISSIONS, json!({})),
        (
            TOOL_PLAN_CLEANUP,
            json!({ "profile": "quick", "deletion_mode": "trash" }),
        ),
        (
            TOOL_PLAN_CLEANUP,
            json!({ "profile": "privacy", "deletion_mode": "dry_run" }),
        ),
        (TOOL_VOLUME_SPACE_BREAKDOWN, json!({})),
        (TOOL_PLAN_UNIVERSAL_UPGRADE, json!({})),
        (TOOL_EXPORT_MACHINE_BUNDLE, json!({})),
        (
            TOOL_SEARCH_LOST_PARTITIONS,
            json!({ "source_path": img_path.to_string_lossy() }),
        ),
        (TOOL_SAMPLE_PROCESS_BANDWIDTH, json!({ "top": 10 })),
        (TOOL_SAMPLE_DEEP_SENSORS, json!({})),
        (TOOL_PROFILE_BOOT_TIME, json!({})),
        (TOOL_LIST_INSTALL_TRACES, json!({ "limit": 10 })),
        (TOOL_LIST_VAULT_ENTRIES, json!({ "limit": 10 })),
        (TOOL_SPACE_RECLAIMED_ANALYTICS, json!({ "days": 30 })),
        (TOOL_SMART_CARE_CONTEXT, json!({})),
        (
            TOOL_LINT_CLEANERML,
            json!({ "xml": "<cleaner id=\"test\"><label>T</label><option id=\"o\"><label>O</label><action command=\"delete\" search=\"file\" path=\"~/.cache/test.log\"/></option></cleaner>" }),
        ),
        (
            TOOL_PACKAGE_DISK_OWNERSHIP,
            json!({ "root": tmp.path().to_string_lossy(), "max_files": 100 }),
        ),
        (TOOL_AGENT_USAGE_SUMMARY, json!({})),
        (TOOL_AGENT_USAGE_SUMMARY, json!({ "harness": "claude" })),
        (
            TOOL_MCP_SECURITY_AUDIT,
            json!({ "project_roots": [tmp.path().to_string_lossy()] }),
        ),
        (
            TOOL_PROPOSE_CLEANUP_PLAN,
            json!({ "profile": "quick", "deletion_mode": "trash" }),
        ),
        (
            TOOL_PROPOSE_CLEANUP_PLAN,
            json!({ "profile": "dev", "deletion_mode": "dry_run", "summary": "Dev cache proposal" }),
        ),
        (
            TOOL_FILE_LOCKS,
            json!({ "target_paths": [img_path.to_string_lossy()] }),
        ),
        (
            TOOL_NETWORK_TIMELINE_SUMMARY,
            json!({ "since_hours": 24, "bucket_secs": 3600 }),
        ),
        (
            TOOL_QUARANTINE_LIST,
            json!({ "status_filter": "quarantined", "limit": 20 }),
        ),
    ];

    for (idx, (name, args)) in calls.into_iter().enumerate() {
        let req = json!({
            "jsonrpc": "2.0",
            "id": 1000 + idx,
            "method": "tools/call",
            "params": { "name": name, "arguments": args }
        })
        .to_string();
        let resp_str = handle_json_rpc_line(&req, &backend)
            .await
            .expect("tool response");
        let resp: Value = serde_json::from_str(&resp_str).expect("valid JSON");
        assert_eq!(
            resp["result"]["isError"], false,
            "tool {name} failed: {resp}"
        );
    }

    // Disallowed destructive modes on broomie_plan_cleanup & broomie_propose_cleanup_plan must reject before reaching backend
    for (idx, tool_name, mode) in [
        (2000, TOOL_PLAN_CLEANUP, "shred"),
        (2001, TOOL_PLAN_CLEANUP, "permanent"),
        (2002, TOOL_PROPOSE_CLEANUP_PLAN, "shred"),
        (2003, TOOL_PROPOSE_CLEANUP_PLAN, "permanent"),
    ] {
        let req = json!({
            "jsonrpc": "2.0",
            "id": idx,
            "method": "tools/call",
            "params": {
                "name": tool_name,
                "arguments": { "deletion_mode": mode }
            }
        })
        .to_string();
        let resp_str = handle_json_rpc_line(&req, &backend)
            .await
            .expect("rejected plan response");
        let resp: Value = serde_json::from_str(&resp_str).expect("valid JSON");
        assert_eq!(resp["error"]["code"], error_codes::INVALID_PARAMS);
    }

    let commands = recorded.lock().expect("lock recorded").clone();
    assert!(
        !commands.is_empty(),
        "expected recorded CoreCommands across 60 tools"
    );
    for cmd in &commands {
        assert!(
            !cmd.starts_with("DISALLOWED:"),
            "MCP dispatched non-read-only command: {cmd}"
        );
    }
    for expected in [
        "SamplePredictiveSmart",
        "ScanCloudStorage",
        "ListDiskSnapshots",
        "DiffDiskSnapshots",
        "ListBrowserExtensions",
        "InspectBrowserDomainStorage",
        "ScanAiModels",
        "ScanAgentStorage",
        "ScanGitHygiene",
        "ScanDevInfra",
        "AuditPersistence",
        "AuditSecretHygiene",
        "AuditPrivacyPermissions",
        "GenerateCleanupPlan",
        "InspectVolumeSpaceBreakdown",
        "PlanUniversalUpgrade",
        "ExportMachineBundle",
        "SearchLostPartitions",
        "SampleProcessBandwidth",
        "SampleDeepSensors",
        "ProfileBootTime",
        "ListInstallTraces",
        "ListVaultEntries",
        "GetSpaceReclaimedAnalytics",
        "EvaluateSmartCareContext",
        "ImportCleanerMlXml",
        "InspectPackageDiskOwnership",
        "ScanAgentUsage",
        "AuditMcpSecurity",
        "ProposeSignedCleanupPlan",
        "InspectFileLocks",
        "SampleNetworkTimeline",
        "SampleNetworkAnomalies",
        "ListQuarantineEntries",
    ] {
        assert!(
            commands.iter().any(|c| c == expected),
            "expected {expected} to be dispatched; saw {commands:?}"
        );
    }
}

#[tokio::test]
async fn v0_4_0_tools_support_cancellation_notification() {
    for (case_id, tool_name, args) in [
        (40_u64, TOOL_LIST_AI_MODELS, json!({})),
        (41_u64, TOOL_SCAN_AGENT_STORAGE, json!({})),
        (42_u64, TOOL_LIST_GIT_WORKTREES, json!({})),
        (43_u64, TOOL_DEV_INFRA_SUMMARY, json!({})),
        (
            44_u64,
            TOOL_AUDIT_PERSISTENCE,
            json!({ "hide_verified_os": true }),
        ),
        (
            45_u64,
            TOOL_AUDIT_SECRET_HYGIENE,
            json!({ "max_files": 200 }),
        ),
        (46_u64, TOOL_AUDIT_PERMISSIONS, json!({})),
        (
            47_u64,
            TOOL_PLAN_CLEANUP,
            json!({ "profile": "quick", "deletion_mode": "trash" }),
        ),
    ] {
        let backend: Arc<dyn CoreBackend> = Arc::new(SlowCancellableBackend {
            inner: MockCoreBackend::new(),
        });

        let (client_in, server_in) = tokio::io::duplex(4096);
        let (server_out, client_out) = tokio::io::duplex(4096);

        let server_handle =
            tokio::spawn(async move { run_reader_writer(server_in, server_out, backend).await });

        let mut writer = client_in;
        let mut reader = BufReader::new(client_out);

        let call_line = json!({
            "jsonrpc": "2.0",
            "id": case_id,
            "method": "tools/call",
            "params": { "name": tool_name, "arguments": args }
        })
        .to_string();
        writer.write_all(call_line.as_bytes()).await.expect("write");
        writer.write_all(b"\n").await.expect("nl");

        let cancel_line = json!({
            "jsonrpc": "2.0",
            "method": "notifications/cancelled",
            "params": { "requestId": case_id }
        })
        .to_string();
        writer
            .write_all(cancel_line.as_bytes())
            .await
            .expect("write cancel");
        writer.write_all(b"\n").await.expect("nl");
        writer.flush().await.expect("flush");

        let mut line = String::new();
        tokio::time::timeout(Duration::from_secs(1), reader.read_line(&mut line))
            .await
            .expect("cancelled v0.4.0 tool must finish promptly")
            .expect("read cancelled response");
        let resp: Value = serde_json::from_str(&line).expect("cancel json");
        assert_eq!(resp["id"], case_id);
        assert_eq!(resp["result"]["isError"], true);

        drop(writer);
        server_handle
            .await
            .expect("join server")
            .expect("server ok");
    }
}

#[tokio::test]
async fn v0_3_0_tools_support_cancellation_notification() {
    for (case_id, tool_name, args) in [
        (32_u64, TOOL_CLOUD_STORAGE_SUMMARY, json!({})),
        (33_u64, TOOL_DIFF_DISK_SNAPSHOTS, json!({})),
        (
            34_u64,
            TOOL_DIFF_DISK_SNAPSHOTS,
            json!({ "before_id": "mock-disksnap-1" }),
        ),
        (
            35_u64,
            TOOL_LIST_BROWSER_EXTENSIONS,
            json!({ "include_domains": true }),
        ),
    ] {
        let backend: Arc<dyn CoreBackend> = Arc::new(SlowCancellableBackend {
            inner: MockCoreBackend::new(),
        });

        let (client_in, server_in) = tokio::io::duplex(4096);
        let (server_out, client_out) = tokio::io::duplex(4096);

        let server_handle =
            tokio::spawn(async move { run_reader_writer(server_in, server_out, backend).await });

        let mut writer = client_in;
        let mut reader = BufReader::new(client_out);

        let call_line = json!({
            "jsonrpc": "2.0",
            "id": case_id,
            "method": "tools/call",
            "params": { "name": tool_name, "arguments": args }
        })
        .to_string();
        writer.write_all(call_line.as_bytes()).await.expect("write");
        writer.write_all(b"\n").await.expect("nl");

        let cancel_line = json!({
            "jsonrpc": "2.0",
            "method": "notifications/cancelled",
            "params": { "requestId": case_id }
        })
        .to_string();
        writer
            .write_all(cancel_line.as_bytes())
            .await
            .expect("write cancel");
        writer.write_all(b"\n").await.expect("nl");
        writer.flush().await.expect("flush");

        let mut line = String::new();
        tokio::time::timeout(Duration::from_secs(1), reader.read_line(&mut line))
            .await
            .expect("cancelled v0.3.0 tool must finish promptly")
            .expect("read cancelled response");
        let resp: Value = serde_json::from_str(&line).expect("cancel json");
        assert_eq!(resp["id"], case_id);
        assert_eq!(resp["result"]["isError"], true);

        drop(writer);
        server_handle
            .await
            .expect("join server")
            .expect("server ok");
    }
}

#[tokio::test]
async fn v0_12_0_tools_support_cancellation_notification() {
    for (case_id, tool_name, args) in [
        (50_u64, TOOL_AGENT_USAGE_SUMMARY, json!({})),
        (51_u64, TOOL_MCP_SECURITY_AUDIT, json!({})),
        (
            52_u64,
            TOOL_PROPOSE_CLEANUP_PLAN,
            json!({ "profile": "quick", "deletion_mode": "trash" }),
        ),
    ] {
        let backend: Arc<dyn CoreBackend> = Arc::new(SlowCancellableBackend {
            inner: MockCoreBackend::new(),
        });

        let (client_in, server_in) = tokio::io::duplex(4096);
        let (server_out, client_out) = tokio::io::duplex(4096);

        let server_handle =
            tokio::spawn(async move { run_reader_writer(server_in, server_out, backend).await });

        let mut writer = client_in;
        let mut reader = BufReader::new(client_out);

        let call_line = json!({
            "jsonrpc": "2.0",
            "id": case_id,
            "method": "tools/call",
            "params": { "name": tool_name, "arguments": args }
        })
        .to_string();
        writer.write_all(call_line.as_bytes()).await.expect("write");
        writer.write_all(b"\n").await.expect("nl");

        let cancel_line = json!({
            "jsonrpc": "2.0",
            "method": "notifications/cancelled",
            "params": { "requestId": case_id }
        })
        .to_string();
        writer
            .write_all(cancel_line.as_bytes())
            .await
            .expect("write cancel");
        writer.write_all(b"\n").await.expect("nl");
        writer.flush().await.expect("flush");

        let mut line = String::new();
        tokio::time::timeout(Duration::from_secs(1), reader.read_line(&mut line))
            .await
            .expect("cancelled v0.12.0 tool must finish promptly")
            .expect("read cancelled response");
        let resp: Value = serde_json::from_str(&line).expect("cancel json");
        assert_eq!(resp["id"], case_id);
        assert_eq!(resp["result"]["isError"], true);

        drop(writer);
        server_handle
            .await
            .expect("join server")
            .expect("server ok");
    }
}

#[tokio::test]
async fn v0_13_0_tools_support_cancellation_notification() {
    for (case_id, tool_name, args) in [
        (
            60_u64,
            TOOL_FILE_LOCKS,
            json!({ "target_paths": ["/tmp/lock-probe"] }),
        ),
        (61_u64, TOOL_NETWORK_TIMELINE_SUMMARY, json!({})),
        (62_u64, TOOL_QUARANTINE_LIST, json!({})),
    ] {
        let backend: Arc<dyn CoreBackend> = Arc::new(SlowCancellableBackend {
            inner: MockCoreBackend::new(),
        });

        let (client_in, server_in) = tokio::io::duplex(4096);
        let (server_out, client_out) = tokio::io::duplex(4096);

        let server_handle =
            tokio::spawn(async move { run_reader_writer(server_in, server_out, backend).await });

        let mut writer = client_in;
        let mut reader = BufReader::new(client_out);

        let call_line = json!({
            "jsonrpc": "2.0",
            "id": case_id,
            "method": "tools/call",
            "params": { "name": tool_name, "arguments": args }
        })
        .to_string();
        writer.write_all(call_line.as_bytes()).await.expect("write");
        writer.write_all(b"\n").await.expect("nl");

        let cancel_line = json!({
            "jsonrpc": "2.0",
            "method": "notifications/cancelled",
            "params": { "requestId": case_id }
        })
        .to_string();
        writer
            .write_all(cancel_line.as_bytes())
            .await
            .expect("write cancel");
        writer.write_all(b"\n").await.expect("nl");
        writer.flush().await.expect("flush");

        let mut line = String::new();
        tokio::time::timeout(Duration::from_secs(1), reader.read_line(&mut line))
            .await
            .expect("cancelled v0.13.0 tool must finish promptly")
            .expect("read cancelled response");
        let resp: Value = serde_json::from_str(&line).expect("cancel json");
        assert_eq!(resp["id"], case_id);
        assert_eq!(resp["result"]["isError"], true);

        drop(writer);
        server_handle
            .await
            .expect("join server")
            .expect("server ok");
    }
}
