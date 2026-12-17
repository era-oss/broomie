use std::collections::HashSet;
use std::future::Future;
use std::io::Cursor;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use broomie_core::cleaners::CleanerCategory;
use broomie_core::monitor::{DiskSmartHealth, HardwareHealthSnapshot};
use broomie_core::platform::{LinuxDistro, OsKind, PlatformProfile, PrivilegeLevel, StandardPaths};
use broomie_core::{
    BroomieConfig, BroomieError, CleanupPlan, CoreBackend, CoreCommand, CoreEvent, DeletionMode,
    MockCoreBackend, RealCoreBackend, ScanProfile, verify_cleanup_plan,
};
use broomie_mcp::{
    MCP_PROTOCOL_VERSION, MCP_PROTOCOL_VERSION_LEGACY, McpError, McpExecutionOptions,
    McpPathJailConfig, TOOL_AGENT_FLIGHT_SESSIONS, TOOL_AGENT_QUOTAS, TOOL_AGENT_USAGE_SUMMARY,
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
    TOOL_VOLUME_SPACE_BREAKDOWN, call_tool_rpc_cancellable_with_options, error_codes,
    handle_json_rpc_line, run_reader_writer,
};
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

fn mock_backend() -> Arc<dyn CoreBackend> {
    Arc::new(MockCoreBackend::new())
}

async fn rpc(backend: &Arc<dyn CoreBackend>, payload: Value) -> Value {
    let line = match serde_json::to_string(&payload) {
        Ok(s) => s,
        Err(err) => panic!("failed to serialize request: {err}"),
    };
    let Some(resp) = handle_json_rpc_line(&line, backend).await else {
        panic!("expected JSON-RPC response for {line}");
    };
    match serde_json::from_str(&resp) {
        Ok(val) => val,
        Err(err) => panic!("invalid JSON-RPC response '{resp}': {err}"),
    }
}

#[tokio::test]
async fn initialize_ping_and_notifications() {
    let backend = mock_backend();

    let init = rpc(
        &backend,
        json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2024-11-05",
                "capabilities": {},
                "clientInfo": { "name": "test-client", "version": "0.1.0" }
            }
        }),
    )
    .await;

    assert_eq!(init["jsonrpc"], "2.0");
    assert_eq!(init["id"], 1);
    assert_eq!(
        init["result"]["protocolVersion"],
        MCP_PROTOCOL_VERSION_LEGACY
    );
    assert!(init["result"]["capabilities"]["tools"].is_object());
    assert_eq!(
        init["result"]["capabilities"]["resources"]["subscribe"],
        false
    );
    assert_eq!(
        init["result"]["capabilities"]["resources"]["listChanged"],
        false
    );
    assert_eq!(
        init["result"]["capabilities"]["prompts"]["listChanged"],
        false
    );
    assert_eq!(init["result"]["serverInfo"]["name"], "broomie");
    assert_eq!(
        init["result"]["serverInfo"]["version"],
        env!("CARGO_PKG_VERSION")
    );

    let init_2025 = rpc(
        &backend,
        json!({
            "jsonrpc": "2.0",
            "id": 1001,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-06-18",
                "capabilities": {},
                "clientInfo": { "name": "test-client", "version": "0.2.0" }
            }
        }),
    )
    .await;
    assert_eq!(init_2025["result"]["protocolVersion"], MCP_PROTOCOL_VERSION);

    // notifications/initialized must return None
    let notif = handle_json_rpc_line(
        r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
        &backend,
    )
    .await;
    assert!(notif.is_none());

    // Any notification without id must return None
    let other_notif = handle_json_rpc_line(
        r#"{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":1}}"#,
        &backend,
    )
    .await;
    assert!(other_notif.is_none());

    // ping must return {}
    let ping = rpc(
        &backend,
        json!({
            "jsonrpc": "2.0",
            "id": "ping-1",
            "method": "ping"
        }),
    )
    .await;
    assert_eq!(ping["id"], "ping-1");
    assert_eq!(ping["result"], json!({}));
}

#[tokio::test]
async fn tools_list_exposes_only_forty_one_read_only_tools() {
    let backend = mock_backend();

    let resp = rpc(
        &backend,
        json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/list"
        }),
    )
    .await;

    let tools = resp["result"]["tools"]
        .as_array()
        .expect("tools should be an array");
    assert_eq!(tools.len(), 66);

    let names: HashSet<&str> = tools
        .iter()
        .map(|t| t["name"].as_str().expect("tool name string"))
        .collect();
    assert_eq!(
        names,
        HashSet::from([
            TOOL_SYSTEM_HEALTH,
            TOOL_SCAN_JUNK,
            TOOL_LIST_AGENTS,
            TOOL_JUNK_REPORT,
            TOOL_FIND_LARGE_FILES,
            TOOL_SCAN_OPTIMIZATIONS,
            TOOL_SMART_CARE,
            TOOL_SCAN_MEDIA_DUPLICATES,
            TOOL_SCAN_BROKEN_FILES,
            TOOL_LIST_TRASH,
            TOOL_LIST_SNAPSHOTS,
            TOOL_CLOUD_STORAGE_SUMMARY,
            TOOL_DIFF_DISK_SNAPSHOTS,
            TOOL_LIST_BROWSER_EXTENSIONS,
            TOOL_LIST_AI_MODELS,
            TOOL_SCAN_AGENT_STORAGE,
            TOOL_LIST_GIT_WORKTREES,
            TOOL_DEV_INFRA_SUMMARY,
            TOOL_AUDIT_PERSISTENCE,
            TOOL_AUDIT_SECRET_HYGIENE,
            TOOL_AUDIT_PERMISSIONS,
            TOOL_PLAN_CLEANUP,
            TOOL_VOLUME_SPACE_BREAKDOWN,
            TOOL_PLAN_UNIVERSAL_UPGRADE,
            TOOL_EXPORT_MACHINE_BUNDLE,
            TOOL_SEARCH_LOST_PARTITIONS,
            TOOL_SAMPLE_PROCESS_BANDWIDTH,
            TOOL_SAMPLE_DEEP_SENSORS,
            TOOL_PROFILE_BOOT_TIME,
            TOOL_LIST_INSTALL_TRACES,
            TOOL_LIST_VAULT_ENTRIES,
            TOOL_SPACE_RECLAIMED_ANALYTICS,
            TOOL_SMART_CARE_CONTEXT,
            TOOL_LINT_CLEANERML,
            TOOL_PACKAGE_DISK_OWNERSHIP,
            TOOL_AGENT_USAGE_SUMMARY,
            TOOL_MCP_SECURITY_AUDIT,
            TOOL_PROPOSE_CLEANUP_PLAN,
            TOOL_FILE_LOCKS,
            TOOL_NETWORK_TIMELINE_SUMMARY,
            TOOL_QUARANTINE_LIST,
            TOOL_SCAN_DISK_TREE,
            TOOL_FIND_EXACT_DUPLICATES,
            TOOL_LIST_APPS,
            TOOL_CAUSAL_FORENSICS,
            TOOL_AGENT_FLIGHT_SESSIONS,
            TOOL_MCP_FIREWALL,
            TOOL_HELPER_STATUS,
            TOOL_SMART_STORY,
            TOOL_LIST_AUDIT_LOGS,
            TOOL_VERIFY_AUDIT_CHAIN,
            TOOL_BACKUP_HEALTH,
            TOOL_GGUF_VRAM_ADVISOR,
            TOOL_AGENT_QUOTAS,
            TOOL_FORECAST_DISK,
            TOOL_POOL_HEALTH,
            TOOL_FLEET_STATUS,
            TOOL_POLICY_VALIDATE,
            TOOL_NIX_GCROOTS,
            TOOL_LIST_POLICY_ENVELOPES,
            TOOL_LIST_STARTUP,
            TOOL_SAMPLE_SOCKETS,
            TOOL_SAMPLE_SLEEP_BLOCKERS,
            TOOL_INSPECT_PROCESS,
            TOOL_EXPLAIN_ENTITY,
            TOOL_SCAN_PUP,
        ])
    );

    for name in &names {
        let lower = name.to_ascii_lowercase();
        assert!(
            !lower.contains("apply")
                && (!lower.contains("clean")
                    || *name == TOOL_PLAN_CLEANUP
                    || *name == TOOL_LINT_CLEANERML
                    || *name == TOOL_PROPOSE_CLEANUP_PLAN)
                && !lower.contains("reap")
                && !lower.contains("delete")
                && !lower.contains("shred")
                && !lower.contains("uninstall")
                && !lower.contains("restore")
                && (!lower.contains("export") || *name == TOOL_EXPORT_MACHINE_BUNDLE)
                && (!lower.contains("upgrade") || *name == TOOL_PLAN_UNIVERSAL_UPGRADE)
                && (!lower.contains("install") || *name == TOOL_LIST_INSTALL_TRACES)
                && !lower.contains("protect")
                && !lower.contains("prune")
                && !lower.contains("repair")
                && !lower.contains("ddrescue")
                && !lower.contains("basket")
                && !lower.contains("write")
                && !lower.contains("image")
                && !lower.contains("carve")
                && !lower.contains("undo")
                && !lower.contains("raw")
                && (!lower.contains("block") || *name == TOOL_SAMPLE_SLEEP_BLOCKERS)
                && !lower.contains("scrub")
                && !lower.contains("fix")
                && !lower.contains("virustotal")
                && !lower.contains("sanitize")
                && (!lower.contains("sleep") || *name == TOOL_SAMPLE_SLEEP_BLOCKERS)
                && !lower.contains("wipe")
                && !lower.contains("purge")
                && !lower.contains("import")
                && (!lower.contains("explain") || *name == TOOL_EXPLAIN_ENTITY),
            "read-only tools/list must never expose destructive/restore/raw-device tool `{name}`"
        );
    }

    for tool in tools {
        assert!(tool["description"].as_str().is_some_and(|d| !d.is_empty()));
        assert_eq!(tool["inputSchema"]["type"], "object");
        assert_eq!(tool["inputSchema"]["additionalProperties"], false);
        assert_eq!(tool["annotations"]["readOnlyHint"], true);
        assert_eq!(tool["annotations"]["destructiveHint"], false);
        assert_eq!(tool["annotations"]["idempotentHint"], true);
        assert_eq!(tool["annotations"]["openWorldHint"], false);
    }

    let scan_opt = tools
        .iter()
        .find(|t| t["name"] == TOOL_SCAN_OPTIMIZATIONS)
        .expect("scan_optimizations descriptor");
    assert_eq!(
        scan_opt["description"],
        "Inspect the host for system/storage optimization recommendations with root cause, evidence, impact, and expected outcome (read-only; never applies changes)."
    );
    assert_eq!(scan_opt["inputSchema"]["properties"], json!({}));

    let smart_care = tools
        .iter()
        .find(|t| t["name"] == TOOL_SMART_CARE)
        .expect("broomie_smart_care descriptor");
    assert_eq!(
        smart_care["description"],
        "Run a unified read-only Smart Care assessment combining Safe reclaimable items, optimization findings, coding-agent anomalies, and SystemHealthScore (read-only; never modifies files)."
    );
    assert_eq!(smart_care["inputSchema"]["properties"], json!({}));

    let find_large = tools
        .iter()
        .find(|t| t["name"] == TOOL_FIND_LARGE_FILES)
        .expect("find_large_files descriptor");
    assert_eq!(
        find_large["description"],
        "Find large and optionally old files under a target directory (read-only)."
    );
    let props = &find_large["inputSchema"]["properties"];
    assert_eq!(props["path"]["type"], "string");
    assert_eq!(props["min_size_mb"]["type"], "integer");
    assert_eq!(props["min_size_mb"]["minimum"], 1);
    assert_eq!(props["min_age_days"]["type"], "integer");
    assert_eq!(props["min_age_days"]["minimum"], 0);
    assert_eq!(props["top"]["type"], "integer");
    assert_eq!(props["top"]["minimum"], 1);
    assert_eq!(props["top"]["maximum"], 200);

    let media_dedupe = tools
        .iter()
        .find(|t| t["name"] == TOOL_SCAN_MEDIA_DUPLICATES)
        .expect("scan_media_duplicates descriptor");
    let media_props = &media_dedupe["inputSchema"]["properties"];
    assert_eq!(media_props["path"]["type"], "string");
    assert_eq!(media_props["max_hamming_distance"]["type"], "integer");
    assert_eq!(media_props["max_hamming_distance"]["minimum"], 0);
    assert_eq!(media_props["max_hamming_distance"]["maximum"], 16);
    assert_eq!(media_props["include_video"]["type"], "boolean");

    let broken_files = tools
        .iter()
        .find(|t| t["name"] == TOOL_SCAN_BROKEN_FILES)
        .expect("scan_broken_files descriptor");
    let broken_props = &broken_files["inputSchema"]["properties"];
    assert_eq!(broken_props["path"]["type"], "string");
    assert_eq!(broken_props["check_bad_extensions"]["type"], "boolean");

    let cloud_summary = tools
        .iter()
        .find(|t| t["name"] == TOOL_CLOUD_STORAGE_SUMMARY)
        .expect("broomie_cloud_storage_summary descriptor");
    assert_eq!(cloud_summary["inputSchema"]["properties"], json!({}));

    let vsb = tools
        .iter()
        .find(|t| t["name"] == TOOL_VOLUME_SPACE_BREAKDOWN)
        .expect("broomie_volume_space_breakdown descriptor");
    assert_eq!(vsb["inputSchema"]["properties"]["path"]["type"], "string");

    let upgrade_plan = tools
        .iter()
        .find(|t| t["name"] == TOOL_PLAN_UNIVERSAL_UPGRADE)
        .expect("broomie_plan_universal_upgrade descriptor");
    let up_props = &upgrade_plan["inputSchema"]["properties"];
    assert_eq!(up_props["managers"]["type"], "array");
    assert_eq!(up_props["pinned_packages"]["type"], "array");
    assert_eq!(up_props["min_release_age_days"]["type"], "integer");
    assert_eq!(up_props["min_release_age_days"]["minimum"], 0);

    let bundle_tool = tools
        .iter()
        .find(|t| t["name"] == TOOL_EXPORT_MACHINE_BUNDLE)
        .expect("broomie_export_machine_bundle descriptor");
    assert_eq!(bundle_tool["inputSchema"]["properties"], json!({}));

    let lost_part = tools
        .iter()
        .find(|t| t["name"] == TOOL_SEARCH_LOST_PARTITIONS)
        .expect("broomie_search_lost_partitions descriptor");
    assert_eq!(
        lost_part["inputSchema"]["properties"]["source_path"]["type"],
        "string"
    );
    assert_eq!(lost_part["inputSchema"]["required"], json!(["source_path"]));

    let bw_tool = tools
        .iter()
        .find(|t| t["name"] == TOOL_SAMPLE_PROCESS_BANDWIDTH)
        .expect("broomie_sample_process_bandwidth descriptor");
    let bw_props = &bw_tool["inputSchema"]["properties"];
    assert_eq!(bw_props["top"]["type"], "integer");
    assert_eq!(bw_props["top"]["minimum"], 1);
    assert_eq!(bw_props["top"]["maximum"], 100);

    let sensors_tool = tools
        .iter()
        .find(|t| t["name"] == TOOL_SAMPLE_DEEP_SENSORS)
        .expect("broomie_sample_deep_sensors descriptor");
    assert_eq!(sensors_tool["inputSchema"]["properties"], json!({}));

    let boot_tool = tools
        .iter()
        .find(|t| t["name"] == TOOL_PROFILE_BOOT_TIME)
        .expect("broomie_profile_boot_time descriptor");
    assert_eq!(boot_tool["inputSchema"]["properties"], json!({}));

    let diff_snapshots = tools
        .iter()
        .find(|t| t["name"] == TOOL_DIFF_DISK_SNAPSHOTS)
        .expect("broomie_diff_disk_snapshots descriptor");
    let diff_props = &diff_snapshots["inputSchema"]["properties"];
    assert_eq!(diff_props["before_id"]["type"], "string");
    assert_eq!(diff_props["after_id"]["type"], "string");
    assert_eq!(diff_props["root"]["type"], "string");
    assert_eq!(diff_props["limit"]["type"], "integer");
    assert_eq!(diff_props["limit"]["minimum"], 1);
    assert_eq!(diff_props["limit"]["maximum"], 200);
    assert_eq!(diff_props["max_entries"]["type"], "integer");
    assert_eq!(diff_props["max_entries"]["minimum"], 1);
    assert_eq!(diff_props["max_entries"]["maximum"], 200);

    let browser_exts = tools
        .iter()
        .find(|t| t["name"] == TOOL_LIST_BROWSER_EXTENSIONS)
        .expect("broomie_list_browser_extensions descriptor");
    let ext_props = &browser_exts["inputSchema"]["properties"];
    assert_eq!(ext_props["include_domains"]["type"], "boolean");
    assert_eq!(ext_props["limit"]["type"], "integer");
    assert_eq!(ext_props["limit"]["minimum"], 1);
    assert_eq!(ext_props["limit"]["maximum"], 1000);
    assert_eq!(ext_props["offset"]["type"], "integer");
    assert_eq!(ext_props["offset"]["minimum"], 0);

    for paginated_tool in [TOOL_SCAN_JUNK, TOOL_LIST_TRASH, TOOL_LIST_AI_MODELS] {
        let desc = tools
            .iter()
            .find(|t| t["name"] == paginated_tool)
            .unwrap_or_else(|| panic!("{paginated_tool} descriptor"));
        let p = &desc["inputSchema"]["properties"];
        assert_eq!(p["limit"]["type"], "integer");
        assert_eq!(p["limit"]["minimum"], 1);
        assert_eq!(p["limit"]["maximum"], 1000);
        assert_eq!(p["offset"]["type"], "integer");
        assert_eq!(p["offset"]["minimum"], 0);
    }

    for no_arg_tool in [TOOL_SCAN_AGENT_STORAGE, TOOL_DEV_INFRA_SUMMARY] {
        let desc = tools
            .iter()
            .find(|t| t["name"] == no_arg_tool)
            .unwrap_or_else(|| panic!("{no_arg_tool} descriptor"));
        assert_eq!(desc["inputSchema"]["properties"], json!({}));
    }

    let git_worktrees = tools
        .iter()
        .find(|t| t["name"] == TOOL_LIST_GIT_WORKTREES)
        .expect("broomie_list_git_worktrees descriptor");
    assert_eq!(
        git_worktrees["inputSchema"]["properties"]["roots"]["type"],
        "array"
    );
    assert_eq!(
        git_worktrees["inputSchema"]["properties"]["roots"]["items"]["type"],
        "string"
    );

    let audit_pers = tools
        .iter()
        .find(|t| t["name"] == TOOL_AUDIT_PERSISTENCE)
        .expect("broomie_audit_persistence descriptor");
    assert_eq!(
        audit_pers["inputSchema"]["properties"]["hide_verified_os"]["type"],
        "boolean"
    );

    let audit_sec = tools
        .iter()
        .find(|t| t["name"] == TOOL_AUDIT_SECRET_HYGIENE)
        .expect("broomie_audit_secret_hygiene descriptor");
    assert_eq!(
        audit_sec["inputSchema"]["properties"]["max_files"]["type"],
        "integer"
    );
    assert_eq!(
        audit_sec["inputSchema"]["properties"]["max_files"]["minimum"],
        1
    );

    let plan_cleanup = tools
        .iter()
        .find(|t| t["name"] == TOOL_PLAN_CLEANUP)
        .expect("broomie_plan_cleanup descriptor");
    let plan_props = &plan_cleanup["inputSchema"]["properties"];
    assert_eq!(
        plan_props["profile"]["enum"],
        json!(["quick", "deep", "dev", "privacy"])
    );
    assert_eq!(
        plan_props["deletion_mode"]["enum"],
        json!(["trash", "dry_run"])
    );

    let list_traces = tools
        .iter()
        .find(|t| t["name"] == TOOL_LIST_INSTALL_TRACES)
        .expect("broomie_list_install_traces descriptor");
    assert_eq!(
        list_traces["inputSchema"]["properties"]["limit"]["maximum"],
        200
    );

    let list_vault = tools
        .iter()
        .find(|t| t["name"] == TOOL_LIST_VAULT_ENTRIES)
        .expect("broomie_list_vault_entries descriptor");
    assert_eq!(
        list_vault["inputSchema"]["properties"]["limit"]["maximum"],
        500
    );

    let reclaimed = tools
        .iter()
        .find(|t| t["name"] == TOOL_SPACE_RECLAIMED_ANALYTICS)
        .expect("broomie_space_reclaimed_analytics descriptor");
    assert_eq!(
        reclaimed["inputSchema"]["properties"]["days"]["maximum"],
        365
    );

    let smart_ctx = tools
        .iter()
        .find(|t| t["name"] == TOOL_SMART_CARE_CONTEXT)
        .expect("broomie_smart_care_context descriptor");
    assert_eq!(
        smart_ctx["inputSchema"]["properties"]["policy_override"]["type"],
        "object"
    );

    let lint_ml = tools
        .iter()
        .find(|t| t["name"] == TOOL_LINT_CLEANERML)
        .expect("broomie_lint_cleanerml descriptor");
    assert_eq!(lint_ml["inputSchema"]["required"], json!(["xml"]));
    assert_eq!(
        lint_ml["inputSchema"]["properties"]["xml"]["maxLength"],
        262_144
    );

    let pkg_own = tools
        .iter()
        .find(|t| t["name"] == TOOL_PACKAGE_DISK_OWNERSHIP)
        .expect("broomie_package_disk_ownership descriptor");
    assert_eq!(
        pkg_own["inputSchema"]["properties"]["max_files"]["maximum"],
        50_000
    );

    let agent_usage = tools
        .iter()
        .find(|t| t["name"] == TOOL_AGENT_USAGE_SUMMARY)
        .expect("broomie_agent_usage_summary descriptor");
    assert_eq!(
        agent_usage["inputSchema"]["properties"]["harness"]["type"],
        "string"
    );

    let mcp_audit = tools
        .iter()
        .find(|t| t["name"] == TOOL_MCP_SECURITY_AUDIT)
        .expect("broomie_mcp_security_audit descriptor");
    assert_eq!(
        mcp_audit["inputSchema"]["properties"]["project_roots"]["type"],
        "array"
    );
    assert!(
        mcp_audit["inputSchema"]["properties"]
            .get("verify_live")
            .is_none()
    );
    assert!(
        mcp_audit["inputSchema"]["properties"]
            .get("probe_live_schemas")
            .is_none()
    );

    let scan_junk = tools
        .iter()
        .find(|t| t["name"] == TOOL_SCAN_JUNK)
        .expect("broomie_scan_junk descriptor");
    assert_eq!(
        scan_junk["inputSchema"]["properties"]["profile"]["enum"],
        json!(["quick", "dev", "deep", "privacy"])
    );

    let propose_plan = tools
        .iter()
        .find(|t| t["name"] == TOOL_PROPOSE_CLEANUP_PLAN)
        .expect("broomie_propose_cleanup_plan descriptor");
    assert_eq!(
        propose_plan["inputSchema"]["properties"]["profile"]["enum"],
        json!(["quick", "dev", "deep", "privacy"])
    );
    assert_eq!(
        propose_plan["inputSchema"]["properties"]["deletion_mode"]["enum"],
        json!(["trash", "dry_run"])
    );
    assert_eq!(
        propose_plan["inputSchema"]["properties"]["summary"]["type"],
        "string"
    );

    let file_locks = tools
        .iter()
        .find(|t| t["name"] == TOOL_FILE_LOCKS)
        .expect("broomie_file_locks descriptor");
    assert_eq!(
        file_locks["inputSchema"]["required"],
        json!(["target_paths"])
    );
    assert_eq!(
        file_locks["inputSchema"]["properties"]["target_paths"]["type"],
        "array"
    );
    assert_eq!(
        file_locks["inputSchema"]["properties"]["target_paths"]["minItems"],
        1
    );
    assert_eq!(
        file_locks["inputSchema"]["properties"]["target_paths"]["maxItems"],
        256
    );

    let net_tl = tools
        .iter()
        .find(|t| t["name"] == TOOL_NETWORK_TIMELINE_SUMMARY)
        .expect("broomie_network_timeline_summary descriptor");
    let net_props = &net_tl["inputSchema"]["properties"];
    assert_eq!(net_props["since_hours"]["minimum"], 1);
    assert_eq!(net_props["since_hours"]["maximum"], 720);
    assert_eq!(net_props["bucket_secs"]["minimum"], 60);
    assert_eq!(net_props["bucket_secs"]["maximum"], 86_400);
    assert_eq!(net_props["process_filter"]["type"], "string");
    assert_eq!(net_props["country_filter"]["type"], "string");

    let q_list = tools
        .iter()
        .find(|t| t["name"] == TOOL_QUARANTINE_LIST)
        .expect("broomie_quarantine_list descriptor");
    let q_props = &q_list["inputSchema"]["properties"];
    assert_eq!(
        q_props["status_filter"]["enum"],
        json!(["quarantined", "restored", "purged"])
    );
    assert_eq!(q_props["limit"]["minimum"], 1);
    assert_eq!(q_props["limit"]["maximum"], 500);
}

#[tokio::test]
async fn tool_system_health_returns_platform_resources_and_alerts() {
    let backend = mock_backend();

    let resp = rpc(
        &backend,
        json!({
            "jsonrpc": "2.0",
            "id": 10,
            "method": "tools/call",
            "params": {
                "name": "broomie_system_health",
                "arguments": {}
            }
        }),
    )
    .await;

    assert_eq!(resp["result"]["isError"], false);
    let text = resp["result"]["content"][0]["text"]
        .as_str()
        .expect("text content");
    let payload: Value = serde_json::from_str(text).expect("valid JSON tool payload");

    assert_eq!(payload["platform"]["hostname"], "broomie-mock");
    assert!(payload["resources"]["cpu_total_percent"].as_f64().is_some());
    assert!(payload["resources"]["mem_total_bytes"].as_u64().is_some());
    assert!(payload["alerts"].is_array());

    let health_score = &payload["health_score"];
    assert!(health_score.is_object(), "expected health_score object");
    let score = health_score["score"]
        .as_u64()
        .expect("health_score.score should be integer");
    assert!(score <= 100, "score must be 0..=100, got {score}");
    assert!(
        matches!(
            health_score["grade"].as_str(),
            Some("Healthy" | "Fair" | "Warning" | "Critical")
        ),
        "unexpected health_score.grade: {:?}",
        health_score["grade"]
    );
    let factors = health_score["factors"]
        .as_array()
        .expect("health_score.factors should be an array");
    assert_eq!(factors.len(), 5);
    for factor in factors {
        assert!(factor["name"].as_str().is_some_and(|s| !s.is_empty()));
        assert!(factor["score"].as_u64().is_some());
        assert!(factor["max_score"].as_u64().is_some());
        assert!(factor["status"].as_str().is_some());
        assert!(factor["detail"].as_str().is_some());
    }
    assert!(health_score["warnings"].is_array());

    let insights = payload["hidden_space_insights"]
        .as_array()
        .expect("hidden_space_insights should be an array");
    assert_eq!(insights.len(), 2);
    assert_eq!(insights[0]["id"], "old_downloads_90d");
    assert_eq!(insights[1]["id"], "docker_data");
    for insight in insights {
        assert!(insight["label"].as_str().is_some_and(|s| !s.is_empty()));
        assert!(insight["path"].as_str().is_some_and(|s| !s.is_empty()));
        assert!(insight["size_bytes"].as_u64().unwrap_or(0) > 0);
        assert!(insight["hint"].as_str().is_some_and(|s| !s.is_empty()));
    }

    let hw = &payload["hardware_health"];
    assert!(hw.is_object(), "expected hardware_health object");
    assert_eq!(hw["battery"]["present"], true);
    assert!(hw["battery"]["max_capacity_percent"].as_f64().is_some());
    let smart_disks = hw["smart_disks"]
        .as_array()
        .expect("hardware_health.smart_disks should be an array");
    assert_eq!(smart_disks.len(), 1);
    assert_eq!(smart_disks[0]["device"], "/dev/nvme0n1");
    assert_eq!(smart_disks[0]["healthy"], true);

    let predictive = &payload["predictive_smart"];
    assert!(
        predictive.is_object(),
        "expected predictive_smart object in {payload}"
    );
    let pred_reports = predictive["reports"]
        .as_array()
        .expect("predictive_smart.reports should be an array");
    assert_eq!(pred_reports.len(), 2);
    assert_eq!(pred_reports[0]["device_id"], "/dev/nvme0n1");
    assert_eq!(pred_reports[0]["grade"], "Healthy");
    assert_eq!(pred_reports[1]["device_id"], "/dev/sda");
    assert_eq!(pred_reports[1]["grade"], "Warning");
    let pred_trends = predictive["trends"]
        .as_array()
        .expect("predictive_smart.trends should be an array");
    assert_eq!(pred_trends.len(), 2);
    assert_eq!(pred_trends[0]["worsening"], false);
    assert_eq!(pred_trends[1]["worsening"], true);

    let net = payload["process_network"]
        .as_array()
        .expect("process_network should be an array");
    assert_eq!(net.len(), 2);
    assert_eq!(net[0]["process_name"], "firefox");
    assert_eq!(net[1]["process_name"], "node");
    for proc_net in net {
        assert!(proc_net["pid"].as_u64().is_some());
        assert!(proc_net["tcp_established"].as_u64().is_some());
        assert!(proc_net["tcp_listen"].as_u64().is_some());
        assert!(proc_net["udp_sockets"].as_u64().is_some());
        assert!(proc_net["local_ports"].is_array());
        assert!(proc_net["remote_endpoints"].is_array());
    }

    let sentinel_status = &payload["sentinel_status"];
    assert!(
        sentinel_status.is_object(),
        "expected sentinel_status object in {payload}"
    );
    assert_eq!(sentinel_status["service_installed"], false);
    assert!(sentinel_status["watch_paths"].is_array());
    assert!(
        sentinel_status["backend"]
            .as_str()
            .is_some_and(|s| !s.is_empty())
    );

    let sentinel_events = payload["recent_sentinel_events"]
        .as_array()
        .expect("recent_sentinel_events should be an array");
    assert_eq!(sentinel_events.len(), 1);
    assert_eq!(sentinel_events[0]["app_name"], "Slack");
    assert_eq!(sentinel_events[0]["event_kind"], "app_trashed");

    let auto_start = &payload["auto_start"];
    assert!(
        auto_start.is_object(),
        "expected auto_start object in {payload}"
    );
    assert_eq!(auto_start["enabled"], false);
    assert_eq!(auto_start["mode"], "Gui");
    assert!(
        auto_start["backend"]
            .as_str()
            .is_some_and(|s| !s.is_empty())
    );
    assert!(auto_start["command"].is_null());
    assert!(
        auto_start["location"]
            .as_str()
            .is_some_and(|s| !s.is_empty())
    );
    assert!(auto_start["detail"].as_str().is_some_and(|s| !s.is_empty()));
}

#[tokio::test]
async fn tool_scan_junk_supports_profiles_and_performs_no_mutations() {
    let backend = mock_backend();

    for (arg_profile, expected_profile) in [
        (None, "Quick"),
        (Some("quick"), "Quick"),
        (Some("dev"), "Dev"),
        (Some("deep"), "Deep"),
    ] {
        let arguments = match arg_profile {
            Some(p) => json!({ "profile": p }),
            None => json!({}),
        };
        let resp = rpc(
            &backend,
            json!({
                "jsonrpc": "2.0",
                "id": 11,
                "method": "tools/call",
                "params": {
                    "name": "broomie_scan_junk",
                    "arguments": arguments
                }
            }),
        )
        .await;

        assert_eq!(resp["result"]["isError"], false);
        let text = resp["result"]["content"][0]["text"]
            .as_str()
            .expect("text content");
        let payload: Value = serde_json::from_str(text).expect("valid JSON scan payload");
        assert_eq!(payload["profile"], expected_profile);
        let items = payload["items"].as_array().expect("items array");
        assert!(!items.is_empty());
        assert_eq!(payload["item_count"].as_u64(), Some(items.len() as u64));
        assert!(payload["total_bytes"].as_u64().unwrap_or(0) > 0);
    }

    // Verify zero file mutations against a real filesystem tree using RealCoreBackend
    let tmp = TempDir::new().expect("tempdir");
    let home = tmp.path().to_path_buf();
    let thumb_dir = home.join(".cache/thumbnails");
    std::fs::create_dir_all(&thumb_dir).expect("create thumbnails dir");
    let thumb_file = thumb_dir.join("sample.png");
    std::fs::write(&thumb_file, b"fake-thumbnail-bytes").expect("write thumbnail");

    let paths = StandardPaths::for_home(home);
    let profile = PlatformProfile {
        os: OsKind::Linux(LinuxDistro::Arch),
        arch: "x86_64".to_string(),
        hostname: "test-host".to_string(),
        is_wsl: false,
        is_container: false,
        desktop_env: None,
        privilege: PrivilegeLevel::User,
        package_managers: Vec::new(),
        toolchains: Vec::new(),
        elevation_tools: Vec::new(),
    };
    let real_backend: Arc<dyn CoreBackend> = Arc::new(
        RealCoreBackend::with_context(profile, paths, BroomieConfig::default(), None)
            .expect("construct RealCoreBackend"),
    );

    let real_resp = rpc(
        &real_backend,
        json!({
            "jsonrpc": "2.0",
            "id": 12,
            "method": "tools/call",
            "params": {
                "name": "broomie_scan_junk",
                "arguments": { "profile": "quick" }
            }
        }),
    )
    .await;
    assert_eq!(real_resp["result"]["isError"], false);
    assert!(
        thumb_file.exists(),
        "read-only MCP scan must never delete or mutate files"
    );
    assert_eq!(
        std::fs::read(&thumb_file).expect("read thumbnail"),
        b"fake-thumbnail-bytes"
    );
}

#[tokio::test]
async fn tool_list_agents_filters_anomalies() {
    let backend = mock_backend();

    let all_resp = rpc(
        &backend,
        json!({
            "jsonrpc": "2.0",
            "id": 20,
            "method": "tools/call",
            "params": {
                "name": "broomie_list_agents",
                "arguments": {}
            }
        }),
    )
    .await;
    assert_eq!(all_resp["result"]["isError"], false);
    let all_payload: Value = serde_json::from_str(
        all_resp["result"]["content"][0]["text"]
            .as_str()
            .expect("text"),
    )
    .expect("json");
    assert_eq!(all_payload["anomalies_only"], false);
    assert_eq!(all_payload["total_agents"], 4);
    assert_eq!(all_payload["returned_count"], 4);

    let anom_resp = rpc(
        &backend,
        json!({
            "jsonrpc": "2.0",
            "id": 21,
            "method": "tools/call",
            "params": {
                "name": "broomie_list_agents",
                "arguments": { "anomalies_only": true }
            }
        }),
    )
    .await;
    assert_eq!(anom_resp["result"]["isError"], false);
    let anom_payload: Value = serde_json::from_str(
        anom_resp["result"]["content"][0]["text"]
            .as_str()
            .expect("text"),
    )
    .expect("json");
    assert_eq!(anom_payload["anomalies_only"], true);
    assert_eq!(anom_payload["returned_count"], 2);
    let roots = anom_payload["roots"].as_array().expect("roots array");
    assert_eq!(roots.len(), 2);
    for node in roots {
        assert_ne!(node["state"], "Active");
    }
}

#[tokio::test]
async fn tool_junk_report_supports_windows() {
    let backend = mock_backend();

    for (since_arg, expected_window, expected_hours) in [
        (None, "7d", 168),
        (Some("24h"), "24h", 24),
        (Some("7d"), "7d", 168),
        (Some("30d"), "30d", 720),
    ] {
        let arguments = match since_arg {
            Some(s) => json!({ "since": s }),
            None => json!({}),
        };
        let resp = rpc(
            &backend,
            json!({
                "jsonrpc": "2.0",
                "id": 30,
                "method": "tools/call",
                "params": {
                    "name": "broomie_junk_report",
                    "arguments": arguments
                }
            }),
        )
        .await;

        assert_eq!(resp["result"]["isError"], false);
        let payload: Value =
            serde_json::from_str(resp["result"]["content"][0]["text"].as_str().expect("text"))
                .expect("json");
        assert_eq!(payload["window"], expected_window);
        assert_eq!(payload["since_hours"], expected_hours);
        assert!(payload["top_writers"].is_array());
        assert!(payload["dir_growth"].is_array());
        assert!(payload["total_growth_bytes"].as_i64().is_some());
    }
}

#[tokio::test]
async fn error_handling_for_malformed_json_unknown_method_bad_params_and_unknown_tool() {
    let backend = mock_backend();

    // Parse error (-32700)
    let bad_json = handle_json_rpc_line("{not valid json", &backend)
        .await
        .expect("parse error response");
    let bad_json_val: Value = serde_json::from_str(&bad_json).expect("valid error JSON");
    assert_eq!(bad_json_val["error"]["code"], error_codes::PARSE_ERROR);
    assert_eq!(bad_json_val["id"], Value::Null);

    // Invalid Request (-32600)
    let wrong_ver = rpc(
        &backend,
        json!({
            "jsonrpc": "1.0",
            "id": 40,
            "method": "ping"
        }),
    )
    .await;
    assert_eq!(wrong_ver["error"]["code"], error_codes::INVALID_REQUEST);
    assert_eq!(wrong_ver["id"], 40);

    // Method not found (-32601)
    let unknown_method = rpc(
        &backend,
        json!({
            "jsonrpc": "2.0",
            "id": 41,
            "method": "nonexistent/method"
        }),
    )
    .await;
    assert_eq!(
        unknown_method["error"]["code"],
        error_codes::METHOD_NOT_FOUND
    );

    // Invalid params (-32602) on tools/call
    let bad_params = rpc(
        &backend,
        json!({
            "jsonrpc": "2.0",
            "id": 42,
            "method": "tools/call",
            "params": { "arguments": {} }
        }),
    )
    .await;
    assert_eq!(bad_params["error"]["code"], error_codes::INVALID_PARAMS);

    let bad_args_type = rpc(
        &backend,
        json!({
            "jsonrpc": "2.0",
            "id": 43,
            "method": "tools/call",
            "params": { "name": "broomie_scan_junk", "arguments": "quick" }
        }),
    )
    .await;
    assert_eq!(bad_args_type["error"]["code"], error_codes::INVALID_PARAMS);

    // Unknown or destructive tool -> isError: true
    let unknown_tool = rpc(
        &backend,
        json!({
            "jsonrpc": "2.0",
            "id": 44,
            "method": "tools/call",
            "params": { "name": "broomie_clean_items", "arguments": {} }
        }),
    )
    .await;
    assert_eq!(unknown_tool["result"]["isError"], true);

    // Invalid enum argument -> JSON-RPC -32602 InvalidParams
    let bad_profile = rpc(
        &backend,
        json!({
            "jsonrpc": "2.0",
            "id": 45,
            "method": "tools/call",
            "params": { "name": "broomie_scan_junk", "arguments": { "profile": "nuke" } }
        }),
    )
    .await;
    assert_eq!(bad_profile["error"]["code"], error_codes::INVALID_PARAMS);
}

#[tokio::test]
async fn run_reader_writer_streams_newline_delimited_json_rpc() {
    let backend = mock_backend();
    let input = concat!(
        r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#,
        "\n",
        r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
        "\n\n",
        r#"{"jsonrpc":"2.0","id":2,"method":"ping"}"#,
        "\n",
        r#"{"jsonrpc":"2.0","id":3,"method":"tools/list"}"#,
        "\n",
    );

    let reader = Cursor::new(input.as_bytes());
    let mut output = Vec::new();
    run_reader_writer(reader, &mut output, backend)
        .await
        .expect("stream server should succeed");

    let text = String::from_utf8(output).expect("utf8 stdout");
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(
        lines.len(),
        3,
        "notification and blank lines must produce no responses"
    );

    let r1: Value = serde_json::from_str(lines[0]).expect("line 1 JSON");
    let r2: Value = serde_json::from_str(lines[1]).expect("line 2 JSON");
    let r3: Value = serde_json::from_str(lines[2]).expect("line 3 JSON");

    assert_eq!(r1["id"], 1);
    assert_eq!(r1["result"]["protocolVersion"], MCP_PROTOCOL_VERSION);
    assert_eq!(r2["id"], 2);
    assert_eq!(r2["result"], json!({}));
    assert_eq!(r3["id"], 3);
    assert_eq!(r3["result"]["tools"].as_array().map(Vec::len), Some(66));
}

fn collect_tree_snapshot(
    root: &std::path::Path,
) -> std::io::Result<Vec<(std::path::PathBuf, bool, u64)>> {
    fn walk(
        dir: &std::path::Path,
        out: &mut Vec<(std::path::PathBuf, bool, u64)>,
    ) -> std::io::Result<()> {
        let mut entries: Vec<_> = std::fs::read_dir(dir)?.collect::<Result<Vec<_>, _>>()?;
        entries.sort_by_key(|e| e.path());
        for entry in entries {
            let path = entry.path();
            let meta = std::fs::symlink_metadata(&path)?;
            let is_dir = meta.is_dir();
            let size = if is_dir { 0 } else { meta.len() };
            out.push((path.clone(), is_dir, size));
            if is_dir {
                walk(&path, out)?;
            }
        }
        Ok(())
    }
    let mut out = Vec::new();
    walk(root, &mut out)?;
    Ok(out)
}

#[tokio::test]
async fn tool_find_large_files_defaults_explicit_args_and_clamping() {
    let backend = mock_backend();

    // Default arguments use backend.paths().home, 100 MiB, min_age_days=None, top=25
    let default_resp = rpc(
        &backend,
        json!({
            "jsonrpc": "2.0",
            "id": 50,
            "method": "tools/call",
            "params": {
                "name": TOOL_FIND_LARGE_FILES,
                "arguments": {}
            }
        }),
    )
    .await;
    assert_eq!(default_resp["result"]["isError"], false);
    let default_payload: Value = serde_json::from_str(
        default_resp["result"]["content"][0]["text"]
            .as_str()
            .expect("text"),
    )
    .expect("json");
    assert_eq!(
        default_payload["root"],
        backend.paths().home.to_string_lossy().as_ref()
    );
    assert_eq!(default_payload["min_size_bytes"], 100 * 1024 * 1024);
    assert!(default_payload["min_age_days"].is_null());
    assert_eq!(default_payload["top"], 25);
    assert_eq!(default_payload["count"], 1);
    assert_eq!(default_payload["files"].as_array().map(Vec::len), Some(1));

    // Explicit path, min_size_mb, min_age_days, and top at schema maximum (200);
    // out-of-range top > 200 fails with -32602 instead of silently clamping.
    let explicit_resp = rpc(
        &backend,
        json!({
            "jsonrpc": "2.0",
            "id": 51,
            "method": "tools/call",
            "params": {
                "name": TOOL_FIND_LARGE_FILES,
                "arguments": {
                    "path": "/tmp/custom-scan",
                    "min_size_mb": 500,
                    "min_age_days": 30,
                    "top": 200
                }
            }
        }),
    )
    .await;
    assert_eq!(explicit_resp["result"]["isError"], false);
    let explicit_payload: Value = serde_json::from_str(
        explicit_resp["result"]["content"][0]["text"]
            .as_str()
            .expect("text"),
    )
    .expect("json");
    assert_eq!(explicit_payload["root"], "/tmp/custom-scan");
    assert_eq!(explicit_payload["min_size_bytes"], 500_u64 * 1024 * 1024);
    assert_eq!(explicit_payload["min_age_days"], 30);
    assert_eq!(explicit_payload["top"], 200);
    assert_eq!(explicit_payload["count"], 1);
    assert_eq!(
        explicit_payload["files"][0]["path"]
            .as_str()
            .map(|p| p.replace('\\', "/")),
        Some("/tmp/custom-scan/iso/archlinux.iso".to_string())
    );

    // Filter out fixture via min_age_days > 92
    let filtered_resp = rpc(
        &backend,
        json!({
            "jsonrpc": "2.0",
            "id": 52,
            "method": "tools/call",
            "params": {
                "name": TOOL_FIND_LARGE_FILES,
                "arguments": {
                    "min_size_mb": 100,
                    "min_age_days": 365,
                    "top": 5
                }
            }
        }),
    )
    .await;
    assert_eq!(filtered_resp["result"]["isError"], false);
    let filtered_payload: Value = serde_json::from_str(
        filtered_resp["result"]["content"][0]["text"]
            .as_str()
            .expect("text"),
    )
    .expect("json");
    assert_eq!(filtered_payload["count"], 0);
    assert_eq!(filtered_payload["files"].as_array().map(Vec::len), Some(0));
}

#[tokio::test]
async fn tool_find_large_files_invalid_args_return_json_rpc_invalid_params() {
    let backend = mock_backend();

    for (case_id, args) in [
        (60, json!({ "min_size_mb": 0 })),
        (61, json!({ "min_size_mb": -5 })),
        (62, json!({ "min_size_mb": "100" })),
        (63, json!({ "min_size_mb": 17_592_186_044_416_u64 })),
        (64, json!({ "min_age_days": -1 })),
        (65, json!({ "min_age_days": "7" })),
        (66, json!({ "top": 0 })),
        (67, json!({ "top": -2 })),
        (68, json!({ "top": "25" })),
        (69, json!({ "path": 123 })),
        (70, json!({ "path": "   " })),
        (71, json!({ "delete": true })),
    ] {
        let resp = rpc(
            &backend,
            json!({
                "jsonrpc": "2.0",
                "id": case_id,
                "method": "tools/call",
                "params": {
                    "name": TOOL_FIND_LARGE_FILES,
                    "arguments": args
                }
            }),
        )
        .await;
        assert_eq!(resp["id"], case_id);
        assert_eq!(
            resp["error"]["code"],
            error_codes::INVALID_PARAMS,
            "expected INVALID_PARAMS for id {case_id}, got {resp}"
        );
    }
}

#[tokio::test]
async fn tool_find_large_files_real_read_only_backend_creates_zero_files() {
    let tmp = TempDir::new().expect("tempdir");
    let nested = tmp.path().join("downloads");
    std::fs::create_dir_all(&nested).expect("create nested dir");

    let large_path = nested.join("large-archive.bin");
    let small_path = nested.join("small-note.txt");
    let large_bytes = vec![0xAB_u8; 2 * 1024 * 1024];
    std::fs::write(&large_path, &large_bytes).expect("write large file");
    std::fs::write(&small_path, b"tiny note").expect("write small file");

    let before_snapshot = collect_tree_snapshot(tmp.path()).expect("snapshot before");

    let home_tmp = TempDir::new().expect("isolated home");
    let real_backend: Arc<dyn CoreBackend> = Arc::new(
        RealCoreBackend::new_read_only_with_paths(StandardPaths::for_home(
            home_tmp.path().to_path_buf(),
        ))
        .expect("construct read-only RealCoreBackend"),
    );

    let resp = rpc(
        &real_backend,
        json!({
            "jsonrpc": "2.0",
            "id": 80,
            "method": "tools/call",
            "params": {
                "name": TOOL_FIND_LARGE_FILES,
                "arguments": {
                    "path": tmp.path().to_string_lossy(),
                    "min_size_mb": 1,
                    "min_age_days": 0,
                    "top": 10
                }
            }
        }),
    )
    .await;

    assert_eq!(resp["result"]["isError"], false);
    let payload: Value = serde_json::from_str(
        resp["result"]["content"][0]["text"]
            .as_str()
            .expect("text content"),
    )
    .expect("valid JSON tool payload");
    assert_eq!(payload["min_size_bytes"], 1024 * 1024);
    assert_eq!(payload["min_age_days"], 0);
    assert_eq!(payload["top"], 10);
    assert_eq!(payload["count"], 1);

    let files = payload["files"].as_array().expect("files array");
    assert_eq!(files.len(), 1);
    assert_eq!(files[0]["size_bytes"], 2 * 1024 * 1024);
    assert!(
        files[0]["path"]
            .as_str()
            .is_some_and(|p| p.ends_with("large-archive.bin")),
        "unexpected matched file: {:?}",
        files[0]
    );

    let after_snapshot = collect_tree_snapshot(tmp.path()).expect("snapshot after");
    assert_eq!(
        before_snapshot, after_snapshot,
        "read-only find_large_files must create, modify, or delete 0 files/dirs"
    );
}

#[tokio::test]
async fn tool_scan_optimizations_returns_structured_recommendations_with_four_summary_fields() {
    let backend = mock_backend();

    let resp = rpc(
        &backend,
        json!({
            "jsonrpc": "2.0",
            "id": 90,
            "method": "tools/call",
            "params": {
                "name": TOOL_SCAN_OPTIMIZATIONS,
                "arguments": {}
            }
        }),
    )
    .await;

    assert_eq!(resp["result"]["isError"], false);
    let payload: Value = serde_json::from_str(
        resp["result"]["content"][0]["text"]
            .as_str()
            .expect("text content"),
    )
    .expect("valid JSON optimization report");

    assert!(payload["scanned_rules"].as_u64().unwrap_or(0) > 0);
    assert!(payload["duration_ms"].as_u64().is_some());
    let recs = payload["recommendations"]
        .as_array()
        .expect("recommendations array");
    assert!(
        !recs.is_empty(),
        "mock backend should return optimization recommendations"
    );

    for rec in recs {
        assert!(rec["id"].as_str().is_some_and(|s| !s.is_empty()));
        assert!(rec["title"].as_str().is_some_and(|s| !s.is_empty()));
        let summary = &rec["summary"];
        assert!(
            summary["root_cause"]
                .as_str()
                .is_some_and(|s| !s.trim().is_empty()),
            "missing root_cause in {rec}"
        );
        assert!(
            summary["evidence"]
                .as_array()
                .is_some_and(|arr| !arr.is_empty()),
            "missing evidence in {rec}"
        );
        assert!(
            summary["why_it_matters"]
                .as_str()
                .is_some_and(|s| !s.trim().is_empty()),
            "missing why_it_matters in {rec}"
        );
        assert!(
            summary["expected_outcome"]
                .as_str()
                .is_some_and(|s| !s.trim().is_empty()),
            "missing expected_outcome in {rec}"
        );
    }
}

#[tokio::test]
async fn tool_scan_optimizations_real_read_only_backend_creates_zero_files() {
    // 1. RealCoreBackend::new_read_only_with_paths() works cleanly and returns a valid OptimizationReport.
    let home_tmp = TempDir::new().expect("isolated home");
    let read_only_backend: Arc<dyn CoreBackend> = Arc::new(
        RealCoreBackend::new_read_only_with_paths(StandardPaths::for_home(
            home_tmp.path().to_path_buf(),
        ))
        .expect("construct read-only RealCoreBackend"),
    );

    let ro_resp = rpc(
        &read_only_backend,
        json!({
            "jsonrpc": "2.0",
            "id": 91,
            "method": "tools/call",
            "params": {
                "name": TOOL_SCAN_OPTIMIZATIONS,
                "arguments": {}
            }
        }),
    )
    .await;
    assert_eq!(ro_resp["result"]["isError"], false);
    let ro_payload: Value = serde_json::from_str(
        ro_resp["result"]["content"][0]["text"]
            .as_str()
            .expect("text content"),
    )
    .expect("valid JSON report from RealCoreBackend::new_read_only");
    assert!(ro_payload["recommendations"].is_array());
    assert!(ro_payload["scanned_rules"].as_u64().is_some());
    assert!(ro_payload["duration_ms"].as_u64().is_some());

    // 2. Isolated temp home with read-only RealCoreBackend creates 0 files or directories.
    let tmp = TempDir::new().expect("tempdir");
    let before_snapshot = collect_tree_snapshot(tmp.path()).expect("snapshot before");
    assert!(before_snapshot.is_empty());

    let isolated_backend: Arc<dyn CoreBackend> = Arc::new(
        RealCoreBackend::with_context(
            broomie_core::platform::PlatformProfile::detect(),
            StandardPaths::for_home(tmp.path().to_path_buf()),
            BroomieConfig::default(),
            None,
        )
        .expect("construct isolated RealCoreBackend")
        .with_read_only(true),
    );

    let iso_opt_resp = rpc(
        &isolated_backend,
        json!({
            "jsonrpc": "2.0",
            "id": 92,
            "method": "tools/call",
            "params": {
                "name": TOOL_SCAN_OPTIMIZATIONS,
                "arguments": {}
            }
        }),
    )
    .await;
    assert_eq!(iso_opt_resp["result"]["isError"], false);

    let iso_health_resp = rpc(
        &isolated_backend,
        json!({
            "jsonrpc": "2.0",
            "id": 93,
            "method": "tools/call",
            "params": {
                "name": TOOL_SYSTEM_HEALTH,
                "arguments": {}
            }
        }),
    )
    .await;
    assert_eq!(iso_health_resp["result"]["isError"], false);
    let iso_health_payload: Value = serde_json::from_str(
        iso_health_resp["result"]["content"][0]["text"]
            .as_str()
            .expect("text content"),
    )
    .expect("valid JSON system health payload");
    assert!(iso_health_payload["hidden_space_insights"].is_array());
    assert!(iso_health_payload["hardware_health"].is_object());
    assert!(iso_health_payload["process_network"].is_array());

    let after_snapshot = collect_tree_snapshot(tmp.path()).expect("snapshot after");
    assert!(
        after_snapshot.is_empty(),
        "read-only scan_optimizations and broomie_system_health must create 0 files/dirs in temp home, found: {after_snapshot:?}"
    );
}

#[tokio::test]
async fn tool_system_health_real_read_only_backend_reports_hidden_space_insights_with_zero_mutations()
 {
    let tmp = TempDir::new().expect("tempdir");
    let docker_dir = tmp.path().join(".local/share/docker");
    std::fs::create_dir_all(&docker_dir).expect("create docker data dir");
    std::fs::write(docker_dir.join("overlay.img"), vec![0xCD_u8; 4096])
        .expect("write synthetic docker file");

    let before_snapshot = collect_tree_snapshot(tmp.path()).expect("snapshot before");

    let isolated_backend: Arc<dyn CoreBackend> = Arc::new(
        RealCoreBackend::with_context(
            broomie_core::platform::PlatformProfile::detect(),
            StandardPaths::for_home(tmp.path().to_path_buf()),
            BroomieConfig::default(),
            None,
        )
        .expect("construct isolated RealCoreBackend")
        .with_read_only(true),
    );

    let resp = rpc(
        &isolated_backend,
        json!({
            "jsonrpc": "2.0",
            "id": 94,
            "method": "tools/call",
            "params": {
                "name": TOOL_SYSTEM_HEALTH,
                "arguments": {}
            }
        }),
    )
    .await;
    assert_eq!(resp["result"]["isError"], false);
    let payload: Value = serde_json::from_str(
        resp["result"]["content"][0]["text"]
            .as_str()
            .expect("text content"),
    )
    .expect("valid JSON system health payload");

    let insights = payload["hidden_space_insights"]
        .as_array()
        .expect("hidden_space_insights should be an array");
    assert!(
        insights.iter().any(|i| i["id"] == "docker_data"),
        "expected docker_data hidden space insight in {insights:?}"
    );

    assert!(
        payload["hardware_health"].is_object(),
        "expected hardware_health object in {payload}"
    );
    assert!(payload["hardware_health"]["smart_disks"].is_array());
    assert!(
        payload["predictive_smart"].is_object(),
        "expected predictive_smart object in {payload}"
    );
    assert!(payload["predictive_smart"]["reports"].is_array());
    assert!(payload["predictive_smart"]["trends"].is_array());
    let proc_net = payload["process_network"]
        .as_array()
        .expect("process_network should be an array");
    assert!(
        proc_net.len() <= 10,
        "process_network should respect top=10 limit, got {}",
        proc_net.len()
    );
    assert!(
        payload["auto_start"].is_object(),
        "expected auto_start object in {payload}"
    );
    assert!(payload["auto_start"]["enabled"].is_boolean());
    assert!(
        payload["auto_start"]["location"]
            .as_str()
            .is_some_and(|s| !s.is_empty())
    );

    let after_snapshot = collect_tree_snapshot(tmp.path()).expect("snapshot after");
    assert_eq!(
        before_snapshot, after_snapshot,
        "read-only broomie_system_health must create, modify, or delete 0 files/dirs"
    );
}

enum HardwareOverride {
    FailingSmart,
    ErrorOut,
}

struct SystemHealthOverrideBackend {
    inner: MockCoreBackend,
    hw_mode: HardwareOverride,
    fail_predictive_smart: bool,
    fail_network: bool,
    fail_sentinel: bool,
    fail_auto_start: bool,
}

impl CoreBackend for SystemHealthOverrideBackend {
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
            match cmd {
                CoreCommand::SampleHardwareHealth => match self.hw_mode {
                    HardwareOverride::FailingSmart => {
                        let snap = HardwareHealthSnapshot {
                            battery: None,
                            smart_disks: vec![DiskSmartHealth {
                                device: "/dev/nvme0n1".to_string(),
                                model: Some("Test NVMe".to_string()),
                                wear_percent_used: Some(96),
                                temperature_celsius: Some(45.0),
                                power_on_hours: Some(5000),
                                data_units_written_tb: Some(900.0),
                                healthy: Some(false),
                                detail: "Failing S.M.A.R.T.".to_string(),
                            }],
                            bluetooth_batteries: Vec::new(),
                        };
                        events
                            .send(CoreEvent::HardwareHealthReady(snap))
                            .await
                            .map_err(|e| BroomieError::Other(format!("send hardware event: {e}")))
                    }
                    HardwareOverride::ErrorOut => Err(BroomieError::Other(
                        "hardware probe unavailable".to_string(),
                    )),
                },
                CoreCommand::SampleProcessNetwork { .. } if self.fail_network => {
                    Err(BroomieError::Other("network probe unavailable".to_string()))
                }
                CoreCommand::SamplePredictiveSmart if self.fail_predictive_smart => Err(
                    BroomieError::Other("predictive SMART probe unavailable".to_string()),
                ),
                CoreCommand::SentinelStatus if self.fail_sentinel => Err(BroomieError::Other(
                    "sentinel status unavailable".to_string(),
                )),
                CoreCommand::ListSentinelEvents { .. } if self.fail_sentinel => Err(
                    BroomieError::Other("sentinel events unavailable".to_string()),
                ),
                CoreCommand::GetAutoStartStatus if self.fail_auto_start => Err(
                    BroomieError::Other("auto-start status unavailable".to_string()),
                ),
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
async fn tool_system_health_applies_hardware_health_score_and_degrades_gracefully() {
    let failing_hw_backend: Arc<dyn CoreBackend> = Arc::new(SystemHealthOverrideBackend {
        inner: MockCoreBackend::new(),
        hw_mode: HardwareOverride::FailingSmart,
        fail_predictive_smart: false,
        fail_network: false,
        fail_sentinel: false,
        fail_auto_start: false,
    });

    let resp = rpc(
        &failing_hw_backend,
        json!({
            "jsonrpc": "2.0",
            "id": 97,
            "method": "tools/call",
            "params": {
                "name": TOOL_SYSTEM_HEALTH,
                "arguments": {}
            }
        }),
    )
    .await;
    assert_eq!(resp["result"]["isError"], false);
    let payload: Value = serde_json::from_str(
        resp["result"]["content"][0]["text"]
            .as_str()
            .expect("text content"),
    )
    .expect("valid JSON");
    assert!(
        payload["health_score"]["score"]
            .as_u64()
            .is_some_and(|s| s <= 44),
        "failing SMART must cap health_score <= 44, got {}",
        payload["health_score"]
    );
    assert_eq!(payload["health_score"]["grade"], "Critical");
    assert!(
        payload["health_score"]["warnings"]
            .as_array()
            .is_some_and(|w| !w.is_empty())
    );

    let degraded_backend: Arc<dyn CoreBackend> = Arc::new(SystemHealthOverrideBackend {
        inner: MockCoreBackend::new(),
        hw_mode: HardwareOverride::ErrorOut,
        fail_predictive_smart: true,
        fail_network: true,
        fail_sentinel: true,
        fail_auto_start: true,
    });

    let degraded_resp = rpc(
        &degraded_backend,
        json!({
            "jsonrpc": "2.0",
            "id": 98,
            "method": "tools/call",
            "params": {
                "name": TOOL_SYSTEM_HEALTH,
                "arguments": {}
            }
        }),
    )
    .await;
    assert_eq!(degraded_resp["result"]["isError"], false);
    let degraded_payload: Value = serde_json::from_str(
        degraded_resp["result"]["content"][0]["text"]
            .as_str()
            .expect("text content"),
    )
    .expect("valid JSON");
    assert!(degraded_payload.get("hardware_health").is_some());
    assert!(degraded_payload["hardware_health"].is_null());
    assert!(degraded_payload.get("predictive_smart").is_some());
    assert!(degraded_payload["predictive_smart"].is_null());
    assert_eq!(degraded_payload["process_network"], json!([]));
    assert!(degraded_payload.get("sentinel_status").is_some());
    assert!(degraded_payload["sentinel_status"].is_null());
    assert_eq!(degraded_payload["recent_sentinel_events"], json!([]));
    assert!(degraded_payload.get("auto_start").is_some());
    assert!(degraded_payload["auto_start"].is_null());
    assert!(degraded_payload["health_score"]["score"].as_u64().is_some());
}

#[tokio::test]
async fn tool_smart_care_returns_unified_read_only_report() {
    let backend = mock_backend();

    let resp = rpc(
        &backend,
        json!({
            "jsonrpc": "2.0",
            "id": 95,
            "method": "tools/call",
            "params": {
                "name": TOOL_SMART_CARE,
                "arguments": {}
            }
        }),
    )
    .await;

    assert_eq!(resp["result"]["isError"], false);
    let payload: Value = serde_json::from_str(
        resp["result"]["content"][0]["text"]
            .as_str()
            .expect("text content"),
    )
    .expect("valid JSON smart care report");

    let pre_health = &payload["pre_health"];
    assert!(pre_health.is_object(), "expected pre_health object");
    assert!(
        pre_health["score"].as_u64().is_some_and(|s| s <= 100),
        "expected pre_health.score in 0..=100"
    );

    let safe_items = payload["safe_clean_items"]
        .as_array()
        .expect("safe_clean_items array");
    assert!(!safe_items.is_empty());
    let mut expected_bytes = 0_u64;
    for item in safe_items {
        assert_eq!(item["risk"], "Safe");
        assert!(item["requires_elevation"].is_null());
        assert!(
            item["active_pids"]
                .as_array()
                .is_none_or(|pids| pids.is_empty())
        );
        expected_bytes += item["size_bytes"].as_u64().unwrap_or(0);
    }
    assert_eq!(
        payload["safe_reclaimable_bytes"].as_u64(),
        Some(expected_bytes)
    );
    assert!(payload["skipped_non_safe_count"].as_u64().is_some());
    assert!(payload["optimizations"]["recommendations"].is_array());
    assert!(payload["agent_anomalies"].as_u64().is_some());
    assert!(payload["hygiene_count"].as_u64().is_some());
    assert!(payload["duration_ms"].as_u64().is_some());
}

#[tokio::test]
async fn tool_smart_care_real_read_only_backend_creates_zero_files() {
    let tmp = TempDir::new().expect("tempdir");
    let thumb_dir = tmp.path().join(".cache/thumbnails");
    std::fs::create_dir_all(&thumb_dir).expect("create thumbnails dir");
    let thumb_file = thumb_dir.join("sample.png");
    std::fs::write(&thumb_file, b"fake-thumbnail-bytes").expect("write thumbnail");

    let before_snapshot = collect_tree_snapshot(tmp.path()).expect("snapshot before");

    let isolated_backend: Arc<dyn CoreBackend> = Arc::new(
        RealCoreBackend::with_context(
            broomie_core::platform::PlatformProfile::detect(),
            StandardPaths::for_home(tmp.path().to_path_buf()),
            BroomieConfig::default(),
            None,
        )
        .expect("construct isolated RealCoreBackend")
        .with_read_only(true),
    );

    let resp = rpc(
        &isolated_backend,
        json!({
            "jsonrpc": "2.0",
            "id": 96,
            "method": "tools/call",
            "params": {
                "name": TOOL_SMART_CARE,
                "arguments": {}
            }
        }),
    )
    .await;

    assert_eq!(resp["result"]["isError"], false);
    let payload: Value = serde_json::from_str(
        resp["result"]["content"][0]["text"]
            .as_str()
            .expect("text content"),
    )
    .expect("valid JSON smart care payload from read-only RealCoreBackend");
    assert!(payload["safe_clean_items"].is_array());
    assert!(payload["safe_reclaimable_bytes"].as_u64().is_some());
    assert!(payload["skipped_non_safe_count"].as_u64().is_some());
    assert!(payload["optimizations"]["recommendations"].is_array());
    assert!(payload["agent_anomalies"].as_u64().is_some());
    assert!(payload["hygiene_count"].as_u64().is_some());
    assert!(payload["duration_ms"].as_u64().is_some());

    let after_snapshot = collect_tree_snapshot(tmp.path()).expect("snapshot after");
    assert_eq!(
        before_snapshot, after_snapshot,
        "read-only broomie_smart_care must create, modify, or delete 0 files/dirs"
    );
}

#[tokio::test]
async fn tool_scan_media_duplicates_mock_defaults_custom_args_and_clamping() {
    let backend = mock_backend();

    // Default arguments: path -> home, max_hamming_distance -> 6, include_video -> false
    let default_resp = rpc(
        &backend,
        json!({
            "jsonrpc": "2.0",
            "id": 100,
            "method": "tools/call",
            "params": {
                "name": TOOL_SCAN_MEDIA_DUPLICATES,
                "arguments": {}
            }
        }),
    )
    .await;
    assert_eq!(default_resp["result"]["isError"], false);
    let default_payload: Value = serde_json::from_str(
        default_resp["result"]["content"][0]["text"]
            .as_str()
            .expect("text content"),
    )
    .expect("valid JSON MediaDuplicateReport");
    assert_eq!(default_payload["scanned_images"], 12);
    assert_eq!(default_payload["scanned_audio"], 4);
    assert_eq!(default_payload["scanned_video"], 0);
    let groups = default_payload["groups"].as_array().expect("groups array");
    assert_eq!(groups.len(), 1);
    assert_eq!(groups[0]["items"][0]["is_recommended_keep"], true);
    assert_eq!(groups[0]["items"][1]["is_recommended_keep"], false);
    assert!(
        groups[0]["items"][0]["path"]
            .as_str()
            .is_some_and(|p| p.starts_with(backend.paths().home.to_string_lossy().as_ref()))
    );

    // Custom path, boundary max_hamming_distance (16 and 0), include_video: true;
    // out-of-range values (< 0 or > 16) reject with -32602 instead of clamping.
    let custom_resp = rpc(
        &backend,
        json!({
            "jsonrpc": "2.0",
            "id": 101,
            "method": "tools/call",
            "params": {
                "name": TOOL_SCAN_MEDIA_DUPLICATES,
                "arguments": {
                    "path": "/tmp/custom-media",
                    "max_hamming_distance": 16,
                    "include_video": true
                }
            }
        }),
    )
    .await;
    assert_eq!(custom_resp["result"]["isError"], false);
    let custom_payload: Value = serde_json::from_str(
        custom_resp["result"]["content"][0]["text"]
            .as_str()
            .expect("text content"),
    )
    .expect("valid JSON MediaDuplicateReport");
    assert_eq!(custom_payload["scanned_video"], 2);
    assert_eq!(
        custom_payload["groups"][0]["items"][0]["path"]
            .as_str()
            .map(|p| p.replace('\\', "/")),
        Some("/tmp/custom-media/photo_master.png".to_string())
    );

    let zero_hamming_resp = rpc(
        &backend,
        json!({
            "jsonrpc": "2.0",
            "id": 102,
            "method": "tools/call",
            "params": {
                "name": TOOL_SCAN_MEDIA_DUPLICATES,
                "arguments": {
                    "path": "/tmp/custom-media",
                    "max_hamming_distance": 0,
                    "include_video": false
                }
            }
        }),
    )
    .await;
    assert_eq!(zero_hamming_resp["result"]["isError"], false);
    let zero_hamming_payload: Value = serde_json::from_str(
        zero_hamming_resp["result"]["content"][0]["text"]
            .as_str()
            .expect("text content"),
    )
    .expect("valid JSON");
    assert_eq!(zero_hamming_payload["groups"][0]["max_hamming_distance"], 0);

    for (bad_id, bad_dist) in [(103, 99), (104, -5)] {
        let out_of_range = rpc(
            &backend,
            json!({
                "jsonrpc": "2.0",
                "id": bad_id,
                "method": "tools/call",
                "params": {
                    "name": TOOL_SCAN_MEDIA_DUPLICATES,
                    "arguments": {
                        "path": "/tmp/custom-media",
                        "max_hamming_distance": bad_dist
                    }
                }
            }),
        )
        .await;
        assert_eq!(out_of_range["error"]["code"], error_codes::INVALID_PARAMS);
    }
}

#[tokio::test]
async fn tool_scan_broken_files_mock_defaults_and_custom_args() {
    let backend = mock_backend();

    // Default arguments: path -> home, check_bad_extensions -> true
    let default_resp = rpc(
        &backend,
        json!({
            "jsonrpc": "2.0",
            "id": 110,
            "method": "tools/call",
            "params": {
                "name": TOOL_SCAN_BROKEN_FILES,
                "arguments": {}
            }
        }),
    )
    .await;
    assert_eq!(default_resp["result"]["isError"], false);
    let default_payload: Value = serde_json::from_str(
        default_resp["result"]["content"][0]["text"]
            .as_str()
            .expect("text content"),
    )
    .expect("valid JSON BrokenFilesReport");
    assert_eq!(default_payload["scanned_files"], 64);
    assert_eq!(
        default_payload["broken_files"].as_array().map(Vec::len),
        Some(1)
    );
    assert_eq!(
        default_payload["bad_extensions"].as_array().map(Vec::len),
        Some(1)
    );
    assert!(
        default_payload["broken_files"][0]["path"]
            .as_str()
            .is_some_and(|p| p.starts_with(backend.paths().home.to_string_lossy().as_ref()))
    );

    // Custom path and check_bad_extensions: false
    let custom_resp = rpc(
        &backend,
        json!({
            "jsonrpc": "2.0",
            "id": 111,
            "method": "tools/call",
            "params": {
                "name": TOOL_SCAN_BROKEN_FILES,
                "arguments": {
                    "path": "/tmp/custom-broken",
                    "check_bad_extensions": false
                }
            }
        }),
    )
    .await;
    assert_eq!(custom_resp["result"]["isError"], false);
    let custom_payload: Value = serde_json::from_str(
        custom_resp["result"]["content"][0]["text"]
            .as_str()
            .expect("text content"),
    )
    .expect("valid JSON BrokenFilesReport");
    assert_eq!(
        custom_payload["broken_files"][0]["path"]
            .as_str()
            .map(|p| p.replace('\\', "/")),
        Some("/tmp/custom-broken/truncated.pdf".to_string())
    );
    assert_eq!(custom_payload["bad_extensions"], json!([]));
}

#[tokio::test]
async fn tool_media_duplicates_and_broken_files_invalid_args_return_invalid_params() {
    let backend = mock_backend();

    for (case_id, tool_name, args) in [
        (120, TOOL_SCAN_MEDIA_DUPLICATES, json!({ "path": "   " })),
        (121, TOOL_SCAN_MEDIA_DUPLICATES, json!({ "path": 42 })),
        (
            122,
            TOOL_SCAN_MEDIA_DUPLICATES,
            json!({ "max_hamming_distance": "6" }),
        ),
        (
            123,
            TOOL_SCAN_MEDIA_DUPLICATES,
            json!({ "include_video": "yes" }),
        ),
        (
            124,
            TOOL_SCAN_MEDIA_DUPLICATES,
            json!({ "delete_duplicates": true }),
        ),
        (125, TOOL_SCAN_BROKEN_FILES, json!({ "path": "" })),
        (126, TOOL_SCAN_BROKEN_FILES, json!({ "path": 99 })),
        (
            127,
            TOOL_SCAN_BROKEN_FILES,
            json!({ "check_bad_extensions": "true" }),
        ),
        (128, TOOL_SCAN_BROKEN_FILES, json!({ "fix": true })),
    ] {
        let resp = rpc(
            &backend,
            json!({
                "jsonrpc": "2.0",
                "id": case_id,
                "method": "tools/call",
                "params": {
                    "name": tool_name,
                    "arguments": args
                }
            }),
        )
        .await;
        assert_eq!(resp["id"], case_id);
        assert_eq!(
            resp["error"]["code"],
            error_codes::INVALID_PARAMS,
            "expected INVALID_PARAMS for {tool_name} id {case_id}, got {resp}"
        );
    }
}

#[tokio::test]
async fn m3_read_only_tools_and_system_health_isolated_disk_zero_touch() {
    // 2x2 valid RGB PNG (79 bytes)
    const SAMPLE_PNG_2X2: &[u8] = &[
        0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0x00, 0x00, 0x0d, 0x49, 0x48, 0x44,
        0x52, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x02, 0x08, 0x02, 0x00, 0x00, 0x00, 0xfd,
        0xd4, 0x9a, 0x73, 0x00, 0x00, 0x00, 0x16, 0x49, 0x44, 0x41, 0x54, 0x78, 0x9c, 0x63, 0x60,
        0x60, 0x60, 0x10, 0x94, 0x65, 0x65, 0x90, 0x67, 0x17, 0x36, 0x50, 0x91, 0x00, 0x00, 0x03,
        0xfe, 0x00, 0xd9, 0xe7, 0xb5, 0x4e, 0x53, 0x00, 0x00, 0x00, 0x00, 0x49, 0x45, 0x4e, 0x44,
        0xae, 0x42, 0x60, 0x82,
    ];

    let tmp = TempDir::new().expect("tempdir");
    let paths = StandardPaths::for_home(tmp.path().to_path_buf());
    let sample_dir = tmp.path().join("samples");
    std::fs::create_dir_all(&sample_dir).expect("create sample dir");

    // Duplicate pair (valid PNG + valid PNG misnamed .jpg, which also triggers bad_extensions)
    std::fs::write(sample_dir.join("master.png"), SAMPLE_PNG_2X2).expect("write master png");
    std::fs::write(sample_dir.join("misnamed_copy.jpg"), SAMPLE_PNG_2X2)
        .expect("write misnamed copy");
    // Structurally broken PDF (missing %%EOF)
    std::fs::write(
        sample_dir.join("broken.pdf"),
        b"%PDF-1.7\n1 0 obj\n<<>>\nendobj\n",
    )
    .expect("write broken pdf");

    let before_snapshot = collect_tree_snapshot(tmp.path()).expect("snapshot before");
    assert!(!paths.config_dir.exists());
    assert!(!paths.data_dir.exists());
    assert!(!paths.cache_dir.exists());
    assert!(!paths.state_dir.exists());

    let isolated_backend: Arc<dyn CoreBackend> = Arc::new(
        RealCoreBackend::new_read_only_with_paths(paths.clone())
            .expect("construct isolated read-only RealCoreBackend"),
    );

    // 1. scan_media_duplicates
    let media_resp = rpc(
        &isolated_backend,
        json!({
            "jsonrpc": "2.0",
            "id": 130,
            "method": "tools/call",
            "params": {
                "name": TOOL_SCAN_MEDIA_DUPLICATES,
                "arguments": {
                    "path": sample_dir.to_string_lossy(),
                    "max_hamming_distance": 6,
                    "include_video": false
                }
            }
        }),
    )
    .await;
    assert_eq!(media_resp["result"]["isError"], false);
    let media_payload: Value = serde_json::from_str(
        media_resp["result"]["content"][0]["text"]
            .as_str()
            .expect("text content"),
    )
    .expect("valid MediaDuplicateReport JSON");
    assert_eq!(media_payload["scanned_images"], 2);
    assert_eq!(media_payload["groups"].as_array().map(Vec::len), Some(1));

    // 2. scan_broken_files
    let broken_resp = rpc(
        &isolated_backend,
        json!({
            "jsonrpc": "2.0",
            "id": 131,
            "method": "tools/call",
            "params": {
                "name": TOOL_SCAN_BROKEN_FILES,
                "arguments": {
                    "path": sample_dir.to_string_lossy(),
                    "check_bad_extensions": true
                }
            }
        }),
    )
    .await;
    assert_eq!(broken_resp["result"]["isError"], false);
    let broken_payload: Value = serde_json::from_str(
        broken_resp["result"]["content"][0]["text"]
            .as_str()
            .expect("text content"),
    )
    .expect("valid BrokenFilesReport JSON");
    assert_eq!(broken_payload["scanned_files"], 3);
    assert_eq!(
        broken_payload["broken_files"].as_array().map(Vec::len),
        Some(1)
    );
    assert_eq!(
        broken_payload["bad_extensions"].as_array().map(Vec::len),
        Some(1)
    );

    // 3. broomie_system_health (includes SentinelStatus + ListSentinelEvents)
    let health_resp = rpc(
        &isolated_backend,
        json!({
            "jsonrpc": "2.0",
            "id": 132,
            "method": "tools/call",
            "params": {
                "name": TOOL_SYSTEM_HEALTH,
                "arguments": {}
            }
        }),
    )
    .await;
    assert_eq!(health_resp["result"]["isError"], false);
    let health_payload: Value = serde_json::from_str(
        health_resp["result"]["content"][0]["text"]
            .as_str()
            .expect("text content"),
    )
    .expect("valid system health JSON");
    assert!(health_payload["hardware_health"].is_object());
    assert!(health_payload["predictive_smart"].is_object());
    assert!(health_payload["predictive_smart"]["reports"].is_array());
    assert!(health_payload["predictive_smart"]["trends"].is_array());
    assert!(health_payload["process_network"].is_array());
    assert!(health_payload["sentinel_status"].is_object());
    assert_eq!(health_payload["recent_sentinel_events"], json!([]));
    assert!(health_payload["auto_start"].is_object());
    assert_eq!(health_payload["auto_start"]["enabled"], false);

    // 4. broomie_list_trash & broomie_list_snapshots (strictly read-only inspection)
    let mock = mock_backend();
    let trash_resp = rpc(
        &mock,
        json!({
            "jsonrpc": "2.0",
            "id": 133,
            "method": "tools/call",
            "params": {
                "name": TOOL_LIST_TRASH,
                "arguments": {}
            }
        }),
    )
    .await;
    assert_eq!(trash_resp["result"]["isError"], false);
    let trash_payload: Value = serde_json::from_str(
        trash_resp["result"]["content"][0]["text"]
            .as_str()
            .unwrap_or_else(|| panic!("text content")),
    )
    .unwrap_or_else(|e| panic!("valid trash JSON: {e}"));
    assert!(trash_payload["sessions"].is_array());
    assert!(trash_payload["items"].is_array());

    let snaps_resp = rpc(
        &mock,
        json!({
            "jsonrpc": "2.0",
            "id": 134,
            "method": "tools/call",
            "params": {
                "name": TOOL_LIST_SNAPSHOTS,
                "arguments": {}
            }
        }),
    )
    .await;
    assert_eq!(snaps_resp["result"]["isError"], false);
    let snaps_payload: Value = serde_json::from_str(
        snaps_resp["result"]["content"][0]["text"]
            .as_str()
            .unwrap_or_else(|| panic!("text content")),
    )
    .unwrap_or_else(|e| panic!("valid snapshots JSON: {e}"));
    assert!(snaps_payload["snapshots"].is_array());

    // Isolated read-only RealCoreBackend must also run broomie_list_snapshots,
    // broomie_cloud_storage_summary, broomie_diff_disk_snapshots (list mode), and
    // broomie_list_browser_extensions without touching disk
    let iso_snaps = rpc(
        &isolated_backend,
        json!({
            "jsonrpc": "2.0",
            "id": 135,
            "method": "tools/call",
            "params": {
                "name": TOOL_LIST_SNAPSHOTS,
                "arguments": {}
            }
        }),
    )
    .await;
    assert_eq!(iso_snaps["result"]["isError"], false);

    let iso_cloud = rpc(
        &isolated_backend,
        json!({
            "jsonrpc": "2.0",
            "id": 136,
            "method": "tools/call",
            "params": {
                "name": TOOL_CLOUD_STORAGE_SUMMARY,
                "arguments": {}
            }
        }),
    )
    .await;
    assert_eq!(iso_cloud["result"]["isError"], false);

    let iso_disk_snaps = rpc(
        &isolated_backend,
        json!({
            "jsonrpc": "2.0",
            "id": 137,
            "method": "tools/call",
            "params": {
                "name": TOOL_DIFF_DISK_SNAPSHOTS,
                "arguments": {}
            }
        }),
    )
    .await;
    assert_eq!(iso_disk_snaps["result"]["isError"], false);
    let iso_disk_payload: Value = serde_json::from_str(
        iso_disk_snaps["result"]["content"][0]["text"]
            .as_str()
            .expect("text content"),
    )
    .expect("valid disk snapshots JSON");
    assert_eq!(iso_disk_payload["mode"], "list");
    assert_eq!(iso_disk_payload["snapshots"], json!([]));

    let iso_ext = rpc(
        &isolated_backend,
        json!({
            "jsonrpc": "2.0",
            "id": 138,
            "method": "tools/call",
            "params": {
                "name": TOOL_LIST_BROWSER_EXTENSIONS,
                "arguments": { "include_domains": true }
            }
        }),
    )
    .await;
    assert_eq!(iso_ext["result"]["isError"], false);

    // Verify ZERO files/dirs created in config_dir / data_dir / cache_dir / state_dir or anywhere in tmp
    assert!(!paths.config_dir.exists());
    assert!(!paths.data_dir.exists());
    assert!(!paths.cache_dir.exists());
    assert!(!paths.state_dir.exists());
    let after_snapshot = collect_tree_snapshot(tmp.path()).expect("snapshot after");
    assert_eq!(
        before_snapshot, after_snapshot,
        "read-only MCP tools must create, modify, or delete 0 files/dirs"
    );
}

#[tokio::test]
async fn tool_cloud_storage_summary_returns_providers_and_rejects_extra_args() {
    let backend = mock_backend();

    let resp = rpc(
        &backend,
        json!({
            "jsonrpc": "2.0",
            "id": 200,
            "method": "tools/call",
            "params": {
                "name": TOOL_CLOUD_STORAGE_SUMMARY,
                "arguments": {}
            }
        }),
    )
    .await;
    assert_eq!(resp["result"]["isError"], false);
    let payload: Value = serde_json::from_str(
        resp["result"]["content"][0]["text"]
            .as_str()
            .expect("text content"),
    )
    .expect("valid CloudStorageSummary JSON");

    let providers = payload["providers"].as_array().expect("providers array");
    assert_eq!(providers.len(), 2);
    assert_eq!(providers[0]["provider"], "ICloud");
    assert_eq!(providers[0]["hydrated_files"], 148);
    assert_eq!(providers[0]["dataless_placeholders"], 820);
    assert_eq!(providers[1]["provider"], "Dropbox");
    assert!(payload["total_hydrated_bytes"].as_u64().unwrap_or(0) > 0);
    assert_eq!(payload["total_hydrated_files"], 190);
    assert_eq!(payload["total_dataless_placeholders"], 820);
    assert!(payload["total_cache_bytes"].as_u64().unwrap_or(0) > 0);

    let bad_resp = rpc(
        &backend,
        json!({
            "jsonrpc": "2.0",
            "id": 201,
            "method": "tools/call",
            "params": {
                "name": TOOL_CLOUD_STORAGE_SUMMARY,
                "arguments": { "dehydrate": true }
            }
        }),
    )
    .await;
    assert_eq!(bad_resp["error"]["code"], error_codes::INVALID_PARAMS);
}

#[tokio::test]
async fn tool_diff_disk_snapshots_lists_diffs_and_validates_args() {
    let backend = mock_backend();

    // 1. Omitted before_id -> lists saved snapshots
    let list_resp = rpc(
        &backend,
        json!({
            "jsonrpc": "2.0",
            "id": 210,
            "method": "tools/call",
            "params": {
                "name": TOOL_DIFF_DISK_SNAPSHOTS,
                "arguments": {}
            }
        }),
    )
    .await;
    assert_eq!(list_resp["result"]["isError"], false);
    let list_payload: Value = serde_json::from_str(
        list_resp["result"]["content"][0]["text"]
            .as_str()
            .expect("text content"),
    )
    .expect("valid list disk snapshots JSON");
    assert_eq!(list_payload["mode"], "list");
    assert_eq!(list_payload["limit"], 25);
    assert_eq!(list_payload["count"], 1);
    let snapshots = list_payload["snapshots"]
        .as_array()
        .expect("snapshots array");
    assert_eq!(snapshots.len(), 1);
    assert_eq!(snapshots[0]["id"], "mock-disksnap-1");
    assert_eq!(snapshots[0]["label"], "Baseline");

    // 2. Provided before_id (against live root) -> returns temporal growth/shrink deltas
    let diff_live_resp = rpc(
        &backend,
        json!({
            "jsonrpc": "2.0",
            "id": 211,
            "method": "tools/call",
            "params": {
                "name": TOOL_DIFF_DISK_SNAPSHOTS,
                "arguments": {
                    "before_id": "mock-disksnap-1",
                    "max_entries": 10
                }
            }
        }),
    )
    .await;
    assert_eq!(diff_live_resp["result"]["isError"], false);
    let diff_live_payload: Value = serde_json::from_str(
        diff_live_resp["result"]["content"][0]["text"]
            .as_str()
            .expect("text content"),
    )
    .expect("valid disk snapshot diff JSON");
    assert_eq!(diff_live_payload["mode"], "diff");
    assert_eq!(diff_live_payload["before_id"], "mock-disksnap-1");
    assert!(diff_live_payload["after_id"].is_null());
    assert_eq!(diff_live_payload["max_entries"], 10);
    assert!(
        diff_live_payload["net_delta_bytes"]
            .as_i64()
            .is_some_and(|d| d > 0),
        "expected positive net_delta_bytes in {diff_live_payload}"
    );
    assert!(diff_live_payload["top_grew"].is_array());
    assert!(diff_live_payload["top_shrunk"].is_array());
    assert!(diff_live_payload["added_paths"].is_array());
    assert!(diff_live_payload["removed_paths"].is_array());

    // 3. Diff between two saved snapshots (baseline mock-disksnap-1 vs itself)
    let after_id = "mock-disksnap-1".to_string();

    let diff_two_resp = rpc(
        &backend,
        json!({
            "jsonrpc": "2.0",
            "id": 212,
            "method": "tools/call",
            "params": {
                "name": TOOL_DIFF_DISK_SNAPSHOTS,
                "arguments": {
                    "before_id": "mock-disksnap-1",
                    "after_id": after_id,
                    "limit": 200
                }
            }
        }),
    )
    .await;
    assert_eq!(diff_two_resp["result"]["isError"], false);
    let diff_two_payload: Value = serde_json::from_str(
        diff_two_resp["result"]["content"][0]["text"]
            .as_str()
            .expect("text content"),
    )
    .expect("valid two-snapshot diff JSON");
    assert_eq!(diff_two_payload["mode"], "diff");
    assert_eq!(diff_two_payload["max_entries"], 200);
    assert_eq!(diff_two_payload["net_delta_bytes"], 0);

    // 4. Invalid arguments return JSON-RPC INVALID_PARAMS (-32602)
    for (case_id, args) in [
        (213, json!({ "after_id": "mock-disksnap-1" })),
        (214, json!({ "before_id": "   " })),
        (
            215,
            json!({ "before_id": "mock-disksnap-1", "after_id": "" }),
        ),
        (216, json!({ "root": "   " })),
        (217, json!({ "limit": 0 })),
        (218, json!({ "max_entries": -1 })),
        (219, json!({ "delete": true })),
    ] {
        let bad = rpc(
            &backend,
            json!({
                "jsonrpc": "2.0",
                "id": case_id,
                "method": "tools/call",
                "params": {
                    "name": TOOL_DIFF_DISK_SNAPSHOTS,
                    "arguments": args
                }
            }),
        )
        .await;
        assert_eq!(bad["id"], case_id);
        assert_eq!(
            bad["error"]["code"],
            error_codes::INVALID_PARAMS,
            "expected INVALID_PARAMS for id {case_id}, got {bad}"
        );
    }
}

#[tokio::test]
async fn tool_list_browser_extensions_returns_risk_flags_and_optional_domains() {
    let backend = mock_backend();

    // 1. Default: extensions only, include_domains = false
    let resp = rpc(
        &backend,
        json!({
            "jsonrpc": "2.0",
            "id": 220,
            "method": "tools/call",
            "params": {
                "name": TOOL_LIST_BROWSER_EXTENSIONS,
                "arguments": {}
            }
        }),
    )
    .await;
    assert_eq!(resp["result"]["isError"], false);
    let payload: Value = serde_json::from_str(
        resp["result"]["content"][0]["text"]
            .as_str()
            .expect("text content"),
    )
    .expect("valid browser extensions JSON");
    assert_eq!(payload["extension_count"], 2);
    assert_eq!(payload["flagged_extension_count"], 1);
    assert_eq!(payload["include_domains"], false);
    assert!(payload["domain_storage"].is_null());

    let exts = payload["extensions"].as_array().expect("extensions array");
    assert_eq!(exts.len(), 2);
    assert_eq!(exts[0]["name"], "uBlock Origin");
    assert_eq!(exts[0]["risk_flags"], json!(["webRequest", "<all_urls>"]));
    assert_eq!(exts[1]["name"], "Bitwarden Password Manager");
    assert_eq!(exts[1]["risk_flags"], json!([]));

    // 2. With include_domains: true -> includes domain_storage summary
    let with_domains_resp = rpc(
        &backend,
        json!({
            "jsonrpc": "2.0",
            "id": 221,
            "method": "tools/call",
            "params": {
                "name": TOOL_LIST_BROWSER_EXTENSIONS,
                "arguments": { "include_domains": true }
            }
        }),
    )
    .await;
    assert_eq!(with_domains_resp["result"]["isError"], false);
    let with_domains_payload: Value = serde_json::from_str(
        with_domains_resp["result"]["content"][0]["text"]
            .as_str()
            .expect("text content"),
    )
    .expect("valid browser extensions + domains JSON");
    assert_eq!(with_domains_payload["include_domains"], true);
    let domain_storage = &with_domains_payload["domain_storage"];
    assert!(domain_storage.is_object());
    assert_eq!(domain_storage["domain_count"], 2);
    assert_eq!(domain_storage["allowlisted_count"], 1);
    assert_eq!(domain_storage["suggested_login_count"], 1);
    assert!(domain_storage["total_bytes"].as_u64().unwrap_or(0) > 0);
    let domains = domain_storage["domains"].as_array().expect("domains array");
    assert_eq!(domains[0]["domain"], "github.com");
    assert_eq!(domains[0]["is_allowlisted"], true);
    assert_eq!(domains[1]["domain"], "tracker.example.com");
    assert_eq!(domains[1]["is_allowlisted"], false);

    // 3. Invalid arguments return INVALID_PARAMS
    for (case_id, args) in [
        (222, json!({ "include_domains": "yes" })),
        (223, json!({ "uninstall": true })),
    ] {
        let bad = rpc(
            &backend,
            json!({
                "jsonrpc": "2.0",
                "id": case_id,
                "method": "tools/call",
                "params": {
                    "name": TOOL_LIST_BROWSER_EXTENSIONS,
                    "arguments": args
                }
            }),
        )
        .await;
        assert_eq!(bad["error"]["code"], error_codes::INVALID_PARAMS);
    }
}

#[tokio::test]
async fn tool_v0_4_0_ai_models_agent_storage_git_worktrees_and_dev_infra() {
    let backend = mock_backend();

    // 1. broomie_list_ai_models (F05)
    let ai_resp = rpc(
        &backend,
        json!({
            "jsonrpc": "2.0",
            "id": 300,
            "method": "tools/call",
            "params": { "name": TOOL_LIST_AI_MODELS, "arguments": {} }
        }),
    )
    .await;
    assert_eq!(ai_resp["result"]["isError"], false);
    let ai_payload: Value = serde_json::from_str(
        ai_resp["result"]["content"][0]["text"]
            .as_str()
            .expect("ai models text"),
    )
    .expect("ai models json");
    assert_eq!(ai_payload["models"].as_array().map(Vec::len), Some(3));
    assert_eq!(ai_payload["orphan_blobs"].as_array().map(Vec::len), Some(1));
    assert_eq!(
        ai_payload["duplicate_clusters"].as_array().map(Vec::len),
        Some(1)
    );
    assert!(ai_payload["total_bytes"].as_u64().unwrap_or(0) > 0);
    assert!(ai_payload["orphan_bytes"].as_u64().unwrap_or(0) > 0);
    assert!(
        ai_payload["duplicate_reclaimable_bytes"]
            .as_u64()
            .unwrap_or(0)
            > 0
    );

    // 2. broomie_scan_agent_storage (F06)
    let agent_resp = rpc(
        &backend,
        json!({
            "jsonrpc": "2.0",
            "id": 301,
            "method": "tools/call",
            "params": { "name": TOOL_SCAN_AGENT_STORAGE, "arguments": {} }
        }),
    )
    .await;
    assert_eq!(agent_resp["result"]["isError"], false);
    let agent_payload: Value = serde_json::from_str(
        agent_resp["result"]["content"][0]["text"]
            .as_str()
            .expect("agent storage text"),
    )
    .expect("agent storage json");
    assert_eq!(agent_payload["entries"].as_array().map(Vec::len), Some(2));
    assert_eq!(
        agent_payload["advisories"].as_array().map(Vec::len),
        Some(1)
    );
    assert!(agent_payload["total_bytes"].as_u64().unwrap_or(0) > 0);

    // 3. broomie_list_git_worktrees (F07) - default and explicit roots
    let git_default = rpc(
        &backend,
        json!({
            "jsonrpc": "2.0",
            "id": 302,
            "method": "tools/call",
            "params": { "name": TOOL_LIST_GIT_WORKTREES, "arguments": {} }
        }),
    )
    .await;
    assert_eq!(git_default["result"]["isError"], false);
    let git_payload: Value = serde_json::from_str(
        git_default["result"]["content"][0]["text"]
            .as_str()
            .expect("git text"),
    )
    .expect("git json");
    assert_eq!(git_payload["repos"].as_array().map(Vec::len), Some(1));
    assert_eq!(git_payload["worktrees"].as_array().map(Vec::len), Some(1));
    assert_eq!(git_payload["worktrees"][0]["is_orphaned"], true);
    assert!(
        git_payload["total_orphaned_worktree_bytes"]
            .as_u64()
            .unwrap_or(0)
            > 0
    );
    assert!(git_payload["total_bloated_git_bytes"].as_u64().unwrap_or(0) > 0);

    let git_custom = rpc(
        &backend,
        json!({
            "jsonrpc": "2.0",
            "id": 303,
            "method": "tools/call",
            "params": {
                "name": TOOL_LIST_GIT_WORKTREES,
                "arguments": { "roots": ["/tmp/custom-workspace"] }
            }
        }),
    )
    .await;
    assert_eq!(git_custom["result"]["isError"], false);
    let git_custom_payload: Value = serde_json::from_str(
        git_custom["result"]["content"][0]["text"]
            .as_str()
            .expect("git custom text"),
    )
    .expect("git custom json");
    assert!(
        git_custom_payload["repos"][0]["repo_root"]
            .as_str()
            .is_some_and(|p| p.starts_with("/tmp/custom-workspace"))
    );

    // 4. broomie_dev_infra_summary (F08)
    let infra_resp = rpc(
        &backend,
        json!({
            "jsonrpc": "2.0",
            "id": 304,
            "method": "tools/call",
            "params": { "name": TOOL_DEV_INFRA_SUMMARY, "arguments": {} }
        }),
    )
    .await;
    assert_eq!(infra_resp["result"]["isError"], false);
    let infra_payload: Value = serde_json::from_str(
        infra_resp["result"]["content"][0]["text"]
            .as_str()
            .expect("dev infra text"),
    )
    .expect("dev infra json");
    assert!(infra_payload["xcode"]["entries"].is_array());
    assert!(infra_payload["android_gradle"]["entries"].is_array());
    assert!(infra_payload["toolchains"]["entries"].is_array());
    assert!(infra_payload["containers"]["images"].is_array());
    assert!(infra_payload["vm_disks"]["disks"].is_array());

    // 5. Invalid argument rejections
    for (case_id, tool_name, bad_args) in [
        (305, TOOL_LIST_AI_MODELS, json!({ "delete_orphans": true })),
        (306, TOOL_SCAN_AGENT_STORAGE, json!({ "vacuum": true })),
        (307, TOOL_LIST_GIT_WORKTREES, json!({ "roots": ["  "] })),
        (308, TOOL_LIST_GIT_WORKTREES, json!({ "prune": true })),
        (309, TOOL_DEV_INFRA_SUMMARY, json!({ "compact": true })),
    ] {
        let bad = rpc(
            &backend,
            json!({
                "jsonrpc": "2.0",
                "id": case_id,
                "method": "tools/call",
                "params": { "name": tool_name, "arguments": bad_args }
            }),
        )
        .await;
        assert_eq!(bad["error"]["code"], error_codes::INVALID_PARAMS);
    }
}

#[tokio::test]
async fn tool_v0_4_0_persistence_secret_hygiene_and_permissions_audits() {
    let backend = mock_backend();

    // 1. broomie_audit_persistence (F13) - default hide_verified_os=true vs false
    let pers_default = rpc(
        &backend,
        json!({
            "jsonrpc": "2.0",
            "id": 320,
            "method": "tools/call",
            "params": { "name": TOOL_AUDIT_PERSISTENCE, "arguments": {} }
        }),
    )
    .await;
    assert_eq!(pers_default["result"]["isError"], false);
    let pers_default_payload: Value = serde_json::from_str(
        pers_default["result"]["content"][0]["text"]
            .as_str()
            .expect("persistence text"),
    )
    .expect("persistence json");
    assert_eq!(pers_default_payload["total_count"], 2);
    assert_eq!(pers_default_payload["verified_os_count"], 1);
    assert_eq!(pers_default_payload["unsigned_count"], 1);
    assert_eq!(
        pers_default_payload["entries"].as_array().map(Vec::len),
        Some(1)
    );
    assert_eq!(
        pers_default_payload["entries"][0]["trust"]["status"],
        "Unsigned"
    );

    let pers_all = rpc(
        &backend,
        json!({
            "jsonrpc": "2.0",
            "id": 321,
            "method": "tools/call",
            "params": {
                "name": TOOL_AUDIT_PERSISTENCE,
                "arguments": { "hide_verified_os": false }
            }
        }),
    )
    .await;
    assert_eq!(pers_all["result"]["isError"], false);
    let pers_all_payload: Value = serde_json::from_str(
        pers_all["result"]["content"][0]["text"]
            .as_str()
            .expect("persistence all text"),
    )
    .expect("persistence all json");
    assert_eq!(
        pers_all_payload["entries"].as_array().map(Vec::len),
        Some(2)
    );

    // 2. broomie_audit_secret_hygiene (F15)
    let sec_resp = rpc(
        &backend,
        json!({
            "jsonrpc": "2.0",
            "id": 322,
            "method": "tools/call",
            "params": {
                "name": TOOL_AUDIT_SECRET_HYGIENE,
                "arguments": { "max_files": 50 }
            }
        }),
    )
    .await;
    assert_eq!(sec_resp["result"]["isError"], false);
    let sec_payload: Value = serde_json::from_str(
        sec_resp["result"]["content"][0]["text"]
            .as_str()
            .expect("secret hygiene text"),
    )
    .expect("secret hygiene json");
    assert_eq!(sec_payload["high_count"], 2);
    assert_eq!(sec_payload["findings"].as_array().map(Vec::len), Some(2));
    assert_eq!(sec_payload["findings"][0]["redacted_preview"], "ghp_****9z");

    // 3. broomie_audit_permissions (F15)
    let perm_resp = rpc(
        &backend,
        json!({
            "jsonrpc": "2.0",
            "id": 323,
            "method": "tools/call",
            "params": { "name": TOOL_AUDIT_PERMISSIONS, "arguments": {} }
        }),
    )
    .await;
    assert_eq!(perm_resp["result"]["isError"], false);
    let perm_payload: Value = serde_json::from_str(
        perm_resp["result"]["content"][0]["text"]
            .as_str()
            .expect("permissions text"),
    )
    .expect("permissions json");
    assert_eq!(perm_payload["entries"].as_array().map(Vec::len), Some(1));
    assert_eq!(
        perm_payload["entries"][0]["app_id"],
        "com.obsproject.Studio"
    );

    // 4. Invalid argument rejections
    for (case_id, tool_name, bad_args) in [
        (324, TOOL_AUDIT_PERSISTENCE, json!({ "vt_lookup": true })),
        (325, TOOL_AUDIT_SECRET_HYGIENE, json!({ "max_files": 0 })),
        (326, TOOL_AUDIT_SECRET_HYGIENE, json!({ "max_files": -5 })),
        (327, TOOL_AUDIT_SECRET_HYGIENE, json!({ "fix_ssh": true })),
        (328, TOOL_AUDIT_PERMISSIONS, json!({ "revoke": true })),
    ] {
        let bad = rpc(
            &backend,
            json!({
                "jsonrpc": "2.0",
                "id": case_id,
                "method": "tools/call",
                "params": { "name": tool_name, "arguments": bad_args }
            }),
        )
        .await;
        assert_eq!(bad["error"]["code"], error_codes::INVALID_PARAMS);
    }
}

#[tokio::test]
async fn tool_v0_4_0_secret_hygiene_real_backend_emits_zero_raw_secrets_and_zero_mutations() {
    let tmp = TempDir::new().expect("tempdir");
    let home = tmp.path().join("home");
    std::fs::create_dir_all(home.join(".ssh")).expect("mkdir .ssh");
    std::fs::create_dir_all(home.join("Projects/demo")).expect("mkdir project");

    let raw_gh = concat!("ghp", "_1234567890abcdefghijklmnopqrstuvwxyzABCD");
    let raw_openai = concat!("sk-proj", "-abcdefghijklmnopqrstuvwxyz1234567890ABCD");
    let zsh_history = home.join(".zsh_history");
    std::fs::write(&zsh_history, format!("export GH_TOKEN={raw_gh}\n")).expect("write zsh history");
    let env_bak = home.join("Projects/demo/.env.bak");
    std::fs::write(&env_bak, format!("OPENAI_API_KEY={raw_openai}\n")).expect("write .env.bak");
    let ssh_key = home.join(".ssh/id_ed25519");
    std::fs::write(&ssh_key, "-----BEGIN OPENSSH PRIVATE KEY-----\nfake\n").expect("write ssh key");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&ssh_key, std::fs::Permissions::from_mode(0o644))
            .expect("chmod 0644");
    }

    let before = collect_tree_snapshot(tmp.path()).expect("before snapshot");

    let profile = PlatformProfile {
        os: OsKind::Linux(LinuxDistro::Arch),
        arch: "x86_64".to_string(),
        hostname: "broomie-mcp-secret-test".to_string(),
        is_wsl: false,
        is_container: false,
        desktop_env: None,
        privilege: PrivilegeLevel::User,
        package_managers: Vec::new(),
        toolchains: Vec::new(),
        elevation_tools: Vec::new(),
    };
    let paths = StandardPaths::for_home(home);
    let backend: Arc<dyn CoreBackend> = Arc::new(
        RealCoreBackend::with_context(profile, paths, BroomieConfig::default(), None)
            .expect("real backend")
            .with_read_only(true),
    );

    let resp = rpc(
        &backend,
        json!({
            "jsonrpc": "2.0",
            "id": 340,
            "method": "tools/call",
            "params": {
                "name": TOOL_AUDIT_SECRET_HYGIENE,
                "arguments": { "max_files": 200 }
            }
        }),
    )
    .await;
    assert_eq!(resp["result"]["isError"], false);

    let text = resp["result"]["content"][0]["text"]
        .as_str()
        .expect("secret hygiene text");
    assert!(
        !text.contains(raw_gh),
        "raw GitHub PAT leaked into MCP response: {text}"
    );
    assert!(
        !text.contains(raw_openai),
        "raw OpenAI key leaked into MCP response: {text}"
    );

    let payload: Value = serde_json::from_str(text).expect("valid JSON");
    assert!(
        payload["findings"]
            .as_array()
            .is_some_and(|f| !f.is_empty()),
        "expected redacted secret findings in {payload}"
    );

    let after = collect_tree_snapshot(tmp.path()).expect("after snapshot");
    assert_eq!(
        before, after,
        "secret hygiene MCP call must not mutate disk"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&ssh_key)
            .expect("ssh key meta")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o644, "MCP audit must never chmod ~/.ssh keys");
    }
}

#[tokio::test]
async fn tool_v0_4_0_plan_cleanup_deterministic_and_rejects_destructive_modes() {
    let backend = mock_backend();

    // 1. Default (profile=quick, deletion_mode=trash) + determinism across repeated runs
    let resp1 = rpc(
        &backend,
        json!({
            "jsonrpc": "2.0",
            "id": 360,
            "method": "tools/call",
            "params": { "name": TOOL_PLAN_CLEANUP, "arguments": {} }
        }),
    )
    .await;
    assert_eq!(resp1["result"]["isError"], false);
    let text1 = resp1["result"]["content"][0]["text"]
        .as_str()
        .expect("plan text 1");
    let plan1: CleanupPlan = serde_json::from_str(text1).expect("CleanupPlan 1");
    verify_cleanup_plan(&plan1, Some(&plan1.plan_sha256)).expect("plan1 verifies");
    assert_eq!(plan1.profile, ScanProfile::Quick);
    assert_eq!(plan1.deletion_mode, DeletionMode::Trash);
    assert!(!plan1.items.is_empty());

    let val1: Value = serde_json::from_str(text1).expect("val1");
    assert_eq!(
        val1["apply_command_hint"],
        format!(
            "broomie clean --apply-plan <plan.json> --verify-sha256 {}",
            plan1.plan_sha256
        )
    );

    let resp2 = rpc(
        &backend,
        json!({
            "jsonrpc": "2.0",
            "id": 361,
            "method": "tools/call",
            "params": {
                "name": TOOL_PLAN_CLEANUP,
                "arguments": { "profile": "quick", "deletion_mode": "trash" }
            }
        }),
    )
    .await;
    let text2 = resp2["result"]["content"][0]["text"]
        .as_str()
        .expect("plan text 2");
    let plan2: CleanupPlan = serde_json::from_str(text2).expect("CleanupPlan 2");
    assert_eq!(plan1.plan_sha256, plan2.plan_sha256);
    assert_eq!(plan1.total_bytes, plan2.total_bytes);
    assert_eq!(plan1.items.len(), plan2.items.len());

    // 2. Supports dev, deep, and privacy profiles + dry_run mode
    let privacy_resp = rpc(
        &backend,
        json!({
            "jsonrpc": "2.0",
            "id": 362,
            "method": "tools/call",
            "params": {
                "name": TOOL_PLAN_CLEANUP,
                "arguments": { "profile": "privacy", "deletion_mode": "dry_run" }
            }
        }),
    )
    .await;
    assert_eq!(privacy_resp["result"]["isError"], false);
    let privacy_plan: CleanupPlan = serde_json::from_str(
        privacy_resp["result"]["content"][0]["text"]
            .as_str()
            .expect("privacy plan text"),
    )
    .expect("privacy CleanupPlan");
    verify_cleanup_plan(&privacy_plan, Some(&privacy_plan.plan_sha256))
        .expect("privacy plan verifies");
    assert_eq!(privacy_plan.deletion_mode, DeletionMode::DryRun);
    assert!(!privacy_plan.items.is_empty());
    assert!(
        privacy_plan
            .items
            .iter()
            .all(|i| i.category == CleanerCategory::Privacy),
        "privacy profile must only include Privacy items"
    );

    for prof in ["dev", "deep"] {
        let p_resp = rpc(
            &backend,
            json!({
                "jsonrpc": "2.0",
                "id": 363,
                "method": "tools/call",
                "params": {
                    "name": TOOL_PLAN_CLEANUP,
                    "arguments": { "profile": prof, "deletion_mode": "dry_run" }
                }
            }),
        )
        .await;
        assert_eq!(p_resp["result"]["isError"], false);
        let p_plan: CleanupPlan = serde_json::from_str(
            p_resp["result"]["content"][0]["text"]
                .as_str()
                .expect("plan text"),
        )
        .expect("CleanupPlan");
        verify_cleanup_plan(&p_plan, Some(&p_plan.plan_sha256)).expect("plan verifies");
    }

    // 3. Rejects destructive deletion modes and invalid profiles/fields
    for (case_id, args) in [
        (370, json!({ "deletion_mode": "shred" })),
        (371, json!({ "deletion_mode": "permanent" })),
        (372, json!({ "deletion_mode": "Shred" })),
        (373, json!({ "deletion_mode": "Permanent" })),
        (374, json!({ "deletion_mode": "unlink" })),
        (375, json!({ "profile": "nuclear" })),
        (376, json!({ "apply": true })),
    ] {
        let bad = rpc(
            &backend,
            json!({
                "jsonrpc": "2.0",
                "id": case_id,
                "method": "tools/call",
                "params": { "name": TOOL_PLAN_CLEANUP, "arguments": args }
            }),
        )
        .await;
        assert_eq!(
            bad["error"]["code"],
            error_codes::INVALID_PARAMS,
            "expected INVALID_PARAMS for id {case_id}, got {bad}"
        );
    }

    // 4. Real read-only backend leaves isolated disk untouched
    let tmp = TempDir::new().expect("tempdir");
    let home = tmp.path().join("home");
    let thumb_file = home.join(".cache/thumbnails/normal/plan_target.png");
    std::fs::create_dir_all(thumb_file.parent().expect("parent")).expect("mkdir");
    std::fs::write(&thumb_file, vec![7u8; 4096]).expect("write thumb");
    let before = collect_tree_snapshot(tmp.path()).expect("before snapshot");

    let profile = PlatformProfile {
        os: OsKind::Linux(LinuxDistro::Arch),
        arch: "x86_64".to_string(),
        hostname: "broomie-mcp-plan-test".to_string(),
        is_wsl: false,
        is_container: false,
        desktop_env: None,
        privilege: PrivilegeLevel::User,
        package_managers: Vec::new(),
        toolchains: Vec::new(),
        elevation_tools: Vec::new(),
    };
    let paths = StandardPaths::for_home(home);
    let ro_backend: Arc<dyn CoreBackend> = Arc::new(
        RealCoreBackend::with_context(profile, paths, BroomieConfig::default(), None)
            .expect("real backend")
            .with_read_only(true),
    );
    let real_resp = rpc(
        &ro_backend,
        json!({
            "jsonrpc": "2.0",
            "id": 380,
            "method": "tools/call",
            "params": {
                "name": TOOL_PLAN_CLEANUP,
                "arguments": { "profile": "quick", "deletion_mode": "trash" }
            }
        }),
    )
    .await;
    assert_eq!(real_resp["result"]["isError"], false);
    let real_plan: CleanupPlan = serde_json::from_str(
        real_resp["result"]["content"][0]["text"]
            .as_str()
            .expect("real plan text"),
    )
    .expect("real CleanupPlan");
    verify_cleanup_plan(&real_plan, Some(&real_plan.plan_sha256)).expect("real plan verifies");
    let after = collect_tree_snapshot(tmp.path()).expect("after snapshot");
    assert_eq!(before, after, "broomie_plan_cleanup must never mutate disk");
}

struct MultiProcessBandwidthMockBackend {
    inner: MockCoreBackend,
}

impl CoreBackend for MultiProcessBandwidthMockBackend {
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
        if let CoreCommand::SampleProcessBandwidth {
            enable_packet_probe,
        } = &cmd
        {
            assert_eq!(
                *enable_packet_probe,
                Some(false),
                "MCP must always disable packet probe drivers"
            );
            return Box::pin(async move {
                use broomie_core::monitor::{
                    BandwidthCaptureMode, ProcessBandwidthEntry, ProcessBandwidthSnapshot,
                };
                let processes = (1_u32..=6)
                    .map(|idx| ProcessBandwidthEntry {
                        pid: 1000 + idx,
                        process_name: format!("proc-{idx}"),
                        rx_bytes_total: u64::from(idx) * 1024,
                        tx_bytes_total: u64::from(idx) * 512,
                        rx_bytes_per_sec: u64::from(idx) * 100,
                        tx_bytes_per_sec: u64::from(idx) * 50,
                        active_sockets: idx as usize,
                        top_hosts: Vec::new(),
                    })
                    .collect();
                let captured_at = serde_json::from_str("\"2026-01-01T00:00:00Z\"")
                    .map_err(|e| BroomieError::Other(e.to_string()))?;
                let snapshot = ProcessBandwidthSnapshot {
                    captured_at,
                    capture_mode: BandwidthCaptureMode::KernelZeroDriver,
                    fallback_note: None,
                    total_rx_bytes_per_sec: 2100,
                    total_tx_bytes_per_sec: 1050,
                    processes,
                    top_remote_hosts: Vec::new(),
                };
                events
                    .send(CoreEvent::ProcessBandwidthReady(Box::new(snapshot)))
                    .await
                    .map_err(|e| BroomieError::Other(e.to_string()))?;
                Ok(())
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

#[tokio::test]
async fn tool_v0_5_0_volume_space_breakdown_and_lost_partitions() {
    let backend = mock_backend();
    let tmp = TempDir::new().expect("tempdir");
    let custom_dir = tmp.path().join("volume-root");
    std::fs::create_dir_all(&custom_dir).expect("create custom volume dir");

    // 1. broomie_volume_space_breakdown with default (home) and explicit path
    let default_vsb = rpc(
        &backend,
        json!({
            "jsonrpc": "2.0",
            "id": 400,
            "method": "tools/call",
            "params": { "name": TOOL_VOLUME_SPACE_BREAKDOWN, "arguments": {} }
        }),
    )
    .await;
    assert_eq!(default_vsb["result"]["isError"], false);
    let vsb_payload: Value = serde_json::from_str(
        default_vsb["result"]["content"][0]["text"]
            .as_str()
            .expect("vsb text"),
    )
    .expect("vsb json");
    assert!(vsb_payload["total_bytes"].as_u64().unwrap_or(0) > 0);
    assert!(vsb_payload["used_bytes"].as_u64().is_some());
    assert!(vsb_payload["available_bytes"].as_u64().is_some());
    assert!(vsb_payload["purgeable_bytes"].as_u64().is_some());
    assert!(vsb_payload["apfs_local_snapshots_bytes"].as_u64().is_some());
    assert!(
        vsb_payload["container_other_volumes_bytes"]
            .as_u64()
            .is_some()
    );
    assert!(vsb_payload["unreadable_or_hidden_bytes"].as_u64().is_some());
    assert!(
        vsb_payload["reconciliation"].is_object(),
        "expected reconciliation object in broomie_volume_space_breakdown: {vsb_payload}"
    );
    assert!(
        vsb_payload["reconciliation"]["reconciled_percent"]
            .as_f64()
            .is_some()
    );
    assert!(
        vsb_payload["qgroups"].is_array(),
        "expected qgroups array in broomie_volume_space_breakdown: {vsb_payload}"
    );

    let custom_vsb = rpc(
        &backend,
        json!({
            "jsonrpc": "2.0",
            "id": 401,
            "method": "tools/call",
            "params": {
                "name": TOOL_VOLUME_SPACE_BREAKDOWN,
                "arguments": { "path": custom_dir.to_string_lossy() }
            }
        }),
    )
    .await;
    assert_eq!(custom_vsb["result"]["isError"], false);
    let custom_vsb_payload: Value = serde_json::from_str(
        custom_vsb["result"]["content"][0]["text"]
            .as_str()
            .expect("custom vsb text"),
    )
    .expect("custom vsb json");
    assert_eq!(
        custom_vsb_payload["mount_point"],
        custom_dir.to_string_lossy().as_ref()
    );

    // 2. broomie_search_lost_partitions against an existing temp image file
    let img_path = tmp.path().join("recovery-test.img");
    std::fs::write(&img_path, vec![0u8; 4096]).expect("write test disk image");
    let lost_resp = rpc(
        &backend,
        json!({
            "jsonrpc": "2.0",
            "id": 402,
            "method": "tools/call",
            "params": {
                "name": TOOL_SEARCH_LOST_PARTITIONS,
                "arguments": { "source_path": img_path.to_string_lossy() }
            }
        }),
    )
    .await;
    assert_eq!(lost_resp["result"]["isError"], false);
    let lost_payload: Value = serde_json::from_str(
        lost_resp["result"]["content"][0]["text"]
            .as_str()
            .expect("lost partitions text"),
    )
    .expect("lost partitions json");
    assert_eq!(
        lost_payload["source_path"],
        img_path.to_string_lossy().as_ref()
    );
    assert!(
        lost_payload["read_only_notice"]
            .as_str()
            .is_some_and(|n| n.to_ascii_lowercase().contains("read-only")),
        "lost partition report must include read_only_notice: {lost_payload}"
    );
    assert!(
        lost_payload["partitions"]
            .as_array()
            .is_some_and(|p| !p.is_empty())
    );

    // 3. Invalid arguments & nonexistent source_path rejections
    let missing_path = tmp.path().join("does-not-exist.img");
    for (case_id, tool_name, bad_args) in [
        (403, TOOL_VOLUME_SPACE_BREAKDOWN, json!({ "path": "   " })),
        (
            404,
            TOOL_VOLUME_SPACE_BREAKDOWN,
            json!({ "purge_snapshots": true }),
        ),
        (405, TOOL_SEARCH_LOST_PARTITIONS, json!({})),
        (
            406,
            TOOL_SEARCH_LOST_PARTITIONS,
            json!({ "source_path": "   " }),
        ),
        (
            407,
            TOOL_SEARCH_LOST_PARTITIONS,
            json!({ "source_path": missing_path.to_string_lossy() }),
        ),
        (
            408,
            TOOL_SEARCH_LOST_PARTITIONS,
            json!({ "source_path": img_path.to_string_lossy(), "write_gpt": true }),
        ),
    ] {
        let bad = rpc(
            &backend,
            json!({
                "jsonrpc": "2.0",
                "id": case_id,
                "method": "tools/call",
                "params": { "name": tool_name, "arguments": bad_args }
            }),
        )
        .await;
        assert_eq!(
            bad["error"]["code"],
            error_codes::INVALID_PARAMS,
            "expected INVALID_PARAMS for id {case_id}, got {bad}"
        );
    }

    // 4. Real read-only backend verifies zero disk mutations for F03 & F17
    let before = collect_tree_snapshot(tmp.path()).expect("before snapshot");
    let profile = PlatformProfile {
        os: OsKind::Linux(LinuxDistro::Arch),
        arch: "x86_64".to_string(),
        hostname: "broomie-mcp-v050-test".to_string(),
        is_wsl: false,
        is_container: false,
        desktop_env: None,
        privilege: PrivilegeLevel::User,
        package_managers: Vec::new(),
        toolchains: Vec::new(),
        elevation_tools: Vec::new(),
    };
    let paths = StandardPaths::for_home(custom_dir.clone());
    let ro_backend: Arc<dyn CoreBackend> = Arc::new(
        RealCoreBackend::with_context(profile, paths, BroomieConfig::default(), None)
            .expect("real backend")
            .with_read_only(true),
    );
    let real_vsb = rpc(
        &ro_backend,
        json!({
            "jsonrpc": "2.0",
            "id": 409,
            "method": "tools/call",
            "params": {
                "name": TOOL_VOLUME_SPACE_BREAKDOWN,
                "arguments": { "path": custom_dir.to_string_lossy() }
            }
        }),
    )
    .await;
    assert_eq!(real_vsb["result"]["isError"], false);

    let real_lost = rpc(
        &ro_backend,
        json!({
            "jsonrpc": "2.0",
            "id": 410,
            "method": "tools/call",
            "params": {
                "name": TOOL_SEARCH_LOST_PARTITIONS,
                "arguments": { "source_path": img_path.to_string_lossy() }
            }
        }),
    )
    .await;
    assert_eq!(real_lost["result"]["isError"], false);
    let real_lost_payload: Value = serde_json::from_str(
        real_lost["result"]["content"][0]["text"]
            .as_str()
            .expect("real lost text"),
    )
    .expect("real lost json");
    assert!(
        real_lost_payload["read_only_notice"]
            .as_str()
            .is_some_and(|n| !n.is_empty())
    );
    let after = collect_tree_snapshot(tmp.path()).expect("after snapshot");
    assert_eq!(
        before, after,
        "F03 and F17 MCP calls must never mutate disk"
    );
}

#[tokio::test]
async fn tool_v0_5_0_plan_universal_upgrade_and_export_machine_bundle() {
    let backend = mock_backend();

    // 1. broomie_plan_universal_upgrade (F11) with default and policy overrides
    let default_plan_resp = rpc(
        &backend,
        json!({
            "jsonrpc": "2.0",
            "id": 420,
            "method": "tools/call",
            "params": { "name": TOOL_PLAN_UNIVERSAL_UPGRADE, "arguments": {} }
        }),
    )
    .await;
    assert_eq!(default_plan_resp["result"]["isError"], false);
    let default_plan: Value = serde_json::from_str(
        default_plan_resp["result"]["content"][0]["text"]
            .as_str()
            .expect("upgrade plan text"),
    )
    .expect("upgrade plan json");
    assert!(
        default_plan["items"]
            .as_array()
            .is_some_and(|items| items.len() == 3)
    );
    assert_eq!(default_plan["ready_count"], 2);
    assert_eq!(default_plan["manual_only_count"], 1);

    let override_plan_resp = rpc(
        &backend,
        json!({
            "jsonrpc": "2.0",
            "id": 421,
            "method": "tools/call",
            "params": {
                "name": TOOL_PLAN_UNIVERSAL_UPGRADE,
                "arguments": {
                    "managers": ["brew", "cargo"],
                    "pinned_packages": ["ripgrep"],
                    "min_release_age_days": 5
                }
            }
        }),
    )
    .await;
    assert_eq!(override_plan_resp["result"]["isError"], false);
    let override_plan: Value = serde_json::from_str(
        override_plan_resp["result"]["content"][0]["text"]
            .as_str()
            .expect("override upgrade plan text"),
    )
    .expect("override upgrade plan json");
    assert_eq!(override_plan["skipped_pinned_count"], 1);
    assert_eq!(override_plan["skipped_cooldown_count"], 1);
    assert_eq!(override_plan["ready_count"], 0);
    assert_eq!(
        override_plan["policy"]["included_managers"],
        json!(["brew", "cargo"])
    );

    // 2. broomie_export_machine_bundle (F11) returns bundle JSON directly without writing disk
    let bundle_resp = rpc(
        &backend,
        json!({
            "jsonrpc": "2.0",
            "id": 422,
            "method": "tools/call",
            "params": { "name": TOOL_EXPORT_MACHINE_BUNDLE, "arguments": {} }
        }),
    )
    .await;
    assert_eq!(bundle_resp["result"]["isError"], false);
    let bundle: Value = serde_json::from_str(
        bundle_resp["result"]["content"][0]["text"]
            .as_str()
            .expect("machine bundle text"),
    )
    .expect("machine bundle json");
    assert_eq!(bundle["schema_version"], 1);
    assert!(bundle["managers"].as_array().is_some_and(|m| !m.is_empty()));
    assert!(bundle["packages"].as_array().is_some_and(|p| !p.is_empty()));
    assert!(bundle.get("saved_path").is_none());

    // 3. Invalid arguments & file-write/apply rejections
    for (case_id, tool_name, bad_args) in [
        (
            423,
            TOOL_PLAN_UNIVERSAL_UPGRADE,
            json!({ "min_release_age_days": -1 }),
        ),
        (
            424,
            TOOL_PLAN_UNIVERSAL_UPGRADE,
            json!({ "managers": ["   "] }),
        ),
        (
            425,
            TOOL_PLAN_UNIVERSAL_UPGRADE,
            json!({ "pinned_packages": [""] }),
        ),
        (426, TOOL_PLAN_UNIVERSAL_UPGRADE, json!({ "apply": true })),
        (
            427,
            TOOL_EXPORT_MACHINE_BUNDLE,
            json!({ "out_path": "bundle.json" }),
        ),
        (
            428,
            TOOL_EXPORT_MACHINE_BUNDLE,
            json!({ "path": "bundle.json" }),
        ),
    ] {
        let bad = rpc(
            &backend,
            json!({
                "jsonrpc": "2.0",
                "id": case_id,
                "method": "tools/call",
                "params": { "name": tool_name, "arguments": bad_args }
            }),
        )
        .await;
        assert_eq!(
            bad["error"]["code"],
            error_codes::INVALID_PARAMS,
            "expected INVALID_PARAMS for id {case_id}, got {bad}"
        );
    }
}

#[tokio::test]
async fn tool_v0_5_0_process_bandwidth_deep_sensors_and_boot_profile() {
    let backend = mock_backend();

    // 1. broomie_sample_process_bandwidth (F20) against MockCoreBackend
    let bw_resp = rpc(
        &backend,
        json!({
            "jsonrpc": "2.0",
            "id": 440,
            "method": "tools/call",
            "params": { "name": TOOL_SAMPLE_PROCESS_BANDWIDTH, "arguments": {} }
        }),
    )
    .await;
    assert_eq!(bw_resp["result"]["isError"], false);
    let bw_payload: Value = serde_json::from_str(
        bw_resp["result"]["content"][0]["text"]
            .as_str()
            .expect("bandwidth text"),
    )
    .expect("bandwidth json");
    assert_eq!(bw_payload["capture_mode"], "KernelZeroDriver");
    assert!(bw_payload["fallback_note"].is_null());
    assert_eq!(bw_payload["processes"][0]["process_name"], "firefox");

    // Verify top truncation and clamping (1..=100) + always enable_packet_probe=Some(false)
    let multi_backend: Arc<dyn CoreBackend> = Arc::new(MultiProcessBandwidthMockBackend {
        inner: MockCoreBackend::new(),
    });
    let bw_top2 = rpc(
        &multi_backend,
        json!({
            "jsonrpc": "2.0",
            "id": 441,
            "method": "tools/call",
            "params": {
                "name": TOOL_SAMPLE_PROCESS_BANDWIDTH,
                "arguments": { "top": 2 }
            }
        }),
    )
    .await;
    assert_eq!(bw_top2["result"]["isError"], false);
    let bw_top2_payload: Value = serde_json::from_str(
        bw_top2["result"]["content"][0]["text"]
            .as_str()
            .expect("bw top 2 text"),
    )
    .expect("bw top 2 json");
    assert_eq!(
        bw_top2_payload["processes"].as_array().map(Vec::len),
        Some(2)
    );

    let bw_max = rpc(
        &multi_backend,
        json!({
            "jsonrpc": "2.0",
            "id": 442,
            "method": "tools/call",
            "params": {
                "name": TOOL_SAMPLE_PROCESS_BANDWIDTH,
                "arguments": { "top": 100 }
            }
        }),
    )
    .await;
    assert_eq!(bw_max["result"]["isError"], false);
    let bw_max_payload: Value = serde_json::from_str(
        bw_max["result"]["content"][0]["text"]
            .as_str()
            .expect("bw max text"),
    )
    .expect("bw max json");
    assert_eq!(
        bw_max_payload["processes"].as_array().map(Vec::len),
        Some(6)
    );

    // 2. broomie_sample_deep_sensors (F20)
    let sensors_resp = rpc(
        &backend,
        json!({
            "jsonrpc": "2.0",
            "id": 443,
            "method": "tools/call",
            "params": { "name": TOOL_SAMPLE_DEEP_SENSORS, "arguments": {} }
        }),
    )
    .await;
    assert_eq!(sensors_resp["result"]["isError"], false);
    let sensors_payload: Value = serde_json::from_str(
        sensors_resp["result"]["content"][0]["text"]
            .as_str()
            .expect("sensors text"),
    )
    .expect("sensors json");
    assert_eq!(sensors_payload["platform"], "linux");
    assert!(sensors_payload["linux_psi"]["cpu"]["some"].is_object());
    assert!(
        sensors_payload["gpus"]
            .as_array()
            .is_some_and(|g| !g.is_empty())
    );
    assert!(
        sensors_payload["process_gpu_usage"]
            .as_array()
            .is_some_and(|p| !p.is_empty())
    );

    // 3. broomie_profile_boot_time (F20)
    let boot_resp = rpc(
        &backend,
        json!({
            "jsonrpc": "2.0",
            "id": 444,
            "method": "tools/call",
            "params": { "name": TOOL_PROFILE_BOOT_TIME, "arguments": {} }
        }),
    )
    .await;
    assert_eq!(boot_resp["result"]["isError"], false);
    let boot_payload: Value = serde_json::from_str(
        boot_resp["result"]["content"][0]["text"]
            .as_str()
            .expect("boot text"),
    )
    .expect("boot json");
    assert_eq!(boot_payload["total_boot_ms"], 8420);
    assert_eq!(boot_payload["phases"].as_array().map(Vec::len), Some(4));
    assert_eq!(
        boot_payload["slowest_services"][0]["name"],
        "NetworkManager-wait-online.service"
    );

    // 4. Invalid argument rejections
    for (case_id, tool_name, bad_args) in [
        (445, TOOL_SAMPLE_PROCESS_BANDWIDTH, json!({ "top": 0 })),
        (446, TOOL_SAMPLE_PROCESS_BANDWIDTH, json!({ "top": -3 })),
        (
            447,
            TOOL_SAMPLE_PROCESS_BANDWIDTH,
            json!({ "enable_packet_probe": true }),
        ),
        (448, TOOL_SAMPLE_DEEP_SENSORS, json!({ "raw": true })),
        (
            449,
            TOOL_PROFILE_BOOT_TIME,
            json!({ "disable_service": "foo" }),
        ),
    ] {
        let bad = rpc(
            &backend,
            json!({
                "jsonrpc": "2.0",
                "id": case_id,
                "method": "tools/call",
                "params": { "name": tool_name, "arguments": bad_args }
            }),
        )
        .await;
        assert_eq!(
            bad["error"]["code"],
            error_codes::INVALID_PARAMS,
            "expected INVALID_PARAMS for id {case_id}, got {bad}"
        );
    }
}

#[tokio::test]
async fn tool_v0_6_0_read_only_tools_and_zero_disk_mutations() {
    let backend = mock_backend();

    // 1. broomie_list_install_traces (F12)
    let traces_resp = rpc(
        &backend,
        json!({
            "jsonrpc": "2.0",
            "id": 500,
            "method": "tools/call",
            "params": { "name": TOOL_LIST_INSTALL_TRACES, "arguments": { "limit": 200 } }
        }),
    )
    .await;
    assert_eq!(traces_resp["result"]["isError"], false);
    let traces_payload: Value = serde_json::from_str(
        traces_resp["result"]["content"][0]["text"]
            .as_str()
            .expect("traces text"),
    )
    .expect("traces json");
    assert_eq!(traces_payload["limit"], 200);
    assert_eq!(traces_payload["count"], 1);
    assert_eq!(traces_payload["traces"][0]["id"], "mock-trace-1");
    assert_eq!(traces_payload["traces"][0]["app_name"], "SampleTool");

    // 2. broomie_list_vault_entries (F18)
    let vault_resp = rpc(
        &backend,
        json!({
            "jsonrpc": "2.0",
            "id": 501,
            "method": "tools/call",
            "params": { "name": TOOL_LIST_VAULT_ENTRIES, "arguments": { "limit": 500 } }
        }),
    )
    .await;
    assert_eq!(vault_resp["result"]["isError"], false);
    let vault_payload: Value = serde_json::from_str(
        vault_resp["result"]["content"][0]["text"]
            .as_str()
            .expect("vault text"),
    )
    .expect("vault json");
    assert_eq!(vault_payload["limit"], 500);
    assert_eq!(vault_payload["count"], 2);
    assert_eq!(vault_payload["entries"][0]["id"], "mock-vault-1");

    // 3. broomie_space_reclaimed_analytics (F21)
    let analytics_resp = rpc(
        &backend,
        json!({
            "jsonrpc": "2.0",
            "id": 502,
            "method": "tools/call",
            "params": { "name": TOOL_SPACE_RECLAIMED_ANALYTICS, "arguments": { "days": 365 } }
        }),
    )
    .await;
    assert_eq!(analytics_resp["result"]["isError"], false);
    let analytics_payload: Value = serde_json::from_str(
        analytics_resp["result"]["content"][0]["text"]
            .as_str()
            .expect("analytics text"),
    )
    .expect("analytics json");
    assert_eq!(analytics_payload["days"], 365);
    assert!(analytics_payload["total_bytes"].as_u64().is_some());
    assert!(analytics_payload["daily"].is_array());
    assert!(analytics_payload["by_cleaner"].is_array());

    // 4. broomie_smart_care_context (F21) with default and policy_override
    let ctx_default_resp = rpc(
        &backend,
        json!({
            "jsonrpc": "2.0",
            "id": 503,
            "method": "tools/call",
            "params": { "name": TOOL_SMART_CARE_CONTEXT, "arguments": {} }
        }),
    )
    .await;
    assert_eq!(ctx_default_resp["result"]["isError"], false);
    let ctx_default: Value = serde_json::from_str(
        ctx_default_resp["result"]["content"][0]["text"]
            .as_str()
            .expect("ctx default text"),
    )
    .expect("ctx default json");
    assert_eq!(ctx_default["should_run"], false);
    assert!(
        ctx_default["defer_reasons"]
            .as_array()
            .is_some_and(|r| !r.is_empty())
    );

    let ctx_override_resp = rpc(
        &backend,
        json!({
            "jsonrpc": "2.0",
            "id": 504,
            "method": "tools/call",
            "params": {
                "name": TOOL_SMART_CARE_CONTEXT,
                "arguments": {
                    "policy_override": {
                        "defer_when_agents_active": false,
                        "low_disk_alert_free_percent": 60
                    }
                }
            }
        }),
    )
    .await;
    assert_eq!(ctx_override_resp["result"]["isError"], false);
    let ctx_override: Value = serde_json::from_str(
        ctx_override_resp["result"]["content"][0]["text"]
            .as_str()
            .expect("ctx override text"),
    )
    .expect("ctx override json");
    assert_eq!(ctx_override["should_run"], true);
    assert_eq!(
        ctx_override["low_disk_alerts"].as_array().map(Vec::len),
        Some(1)
    );

    // 5. broomie_lint_cleanerml (F22b): valid XML + rejected unsafe XML
    let safe_xml = r#"
        <cleaner id="custom_app_cache" os="linux">
          <label>Custom App Cache</label>
          <description>Safe cache preview</description>
          <option id="cache">
            <label>Cache</label>
            <action command="delete" search="glob" path="~/.cache/custom-app/*.tmp"/>
          </option>
        </cleaner>
    "#;
    let lint_ok_resp = rpc(
        &backend,
        json!({
            "jsonrpc": "2.0",
            "id": 505,
            "method": "tools/call",
            "params": {
                "name": TOOL_LINT_CLEANERML,
                "arguments": { "xml": safe_xml, "source_label": "ci-preview" }
            }
        }),
    )
    .await;
    assert_eq!(lint_ok_resp["result"]["isError"], false);
    let lint_ok: Value = serde_json::from_str(
        lint_ok_resp["result"]["content"][0]["text"]
            .as_str()
            .expect("lint ok text"),
    )
    .expect("lint ok json");
    assert_eq!(lint_ok["source_label"], "ci-preview");
    assert_eq!(lint_ok["imported_rules"].as_array().map(Vec::len), Some(1));
    assert!(
        lint_ok["rejected_entries"]
            .as_array()
            .is_some_and(Vec::is_empty)
    );

    let unsafe_xml = r#"
        <cleaner id="unsafe_exec">
          <label>Unsafe</label>
          <option id="bad">
            <label>Bad</label>
            <action command="exec" path="/bin/sh"/>
          </option>
        </cleaner>
    "#;
    let lint_unsafe_resp = rpc(
        &backend,
        json!({
            "jsonrpc": "2.0",
            "id": 506,
            "method": "tools/call",
            "params": {
                "name": TOOL_LINT_CLEANERML,
                "arguments": { "xml": unsafe_xml }
            }
        }),
    )
    .await;
    assert_eq!(lint_unsafe_resp["result"]["isError"], false);
    let lint_unsafe: Value = serde_json::from_str(
        lint_unsafe_resp["result"]["content"][0]["text"]
            .as_str()
            .expect("lint unsafe text"),
    )
    .expect("lint unsafe json");
    assert_eq!(lint_unsafe["source_label"], "mcp-lint");
    assert!(
        lint_unsafe["rejected_entries"]
            .as_array()
            .is_some_and(|r| !r.is_empty())
    );

    // 6. broomie_package_disk_ownership (F22b)
    let pkg_resp = rpc(
        &backend,
        json!({
            "jsonrpc": "2.0",
            "id": 507,
            "method": "tools/call",
            "params": {
                "name": TOOL_PACKAGE_DISK_OWNERSHIP,
                "arguments": { "root": "/usr/lib", "max_files": 50_000 }
            }
        }),
    )
    .await;
    assert_eq!(pkg_resp["result"]["isError"], false);
    let pkg_payload: Value = serde_json::from_str(
        pkg_resp["result"]["content"][0]["text"]
            .as_str()
            .expect("pkg text"),
    )
    .expect("pkg json");
    assert_eq!(pkg_payload["root"], "/usr/lib");
    assert_eq!(pkg_payload["total_files"], 120);

    // 7. Invalid parameter rejections
    let oversized_xml = "x".repeat(256 * 1024 + 1);
    for (case_id, tool_name, bad_args) in [
        (510, TOOL_LIST_INSTALL_TRACES, json!({ "limit": 0 })),
        (511, TOOL_LIST_INSTALL_TRACES, json!({ "delete": true })),
        (512, TOOL_LIST_VAULT_ENTRIES, json!({ "limit": -5 })),
        (513, TOOL_LIST_VAULT_ENTRIES, json!({ "restore": "id" })),
        (514, TOOL_SPACE_RECLAIMED_ANALYTICS, json!({ "days": 0 })),
        (515, TOOL_SPACE_RECLAIMED_ANALYTICS, json!({ "days": -1 })),
        (
            516,
            TOOL_SMART_CARE_CONTEXT,
            json!({ "policy_override": { "quiet_hours_start": 25 } }),
        ),
        (
            517,
            TOOL_SMART_CARE_CONTEXT,
            json!({ "policy_override": { "low_disk_alert_free_percent": 101 } }),
        ),
        (518, TOOL_SMART_CARE_CONTEXT, json!({ "run_now": true })),
        (519, TOOL_LINT_CLEANERML, json!({})),
        (520, TOOL_LINT_CLEANERML, json!({ "xml": "   " })),
        (521, TOOL_LINT_CLEANERML, json!({ "xml": oversized_xml })),
        (
            522,
            TOOL_LINT_CLEANERML,
            json!({ "xml": safe_xml, "source_label": "" }),
        ),
        (
            523,
            TOOL_LINT_CLEANERML,
            json!({ "xml": safe_xml, "install": true }),
        ),
        (524, TOOL_PACKAGE_DISK_OWNERSHIP, json!({ "root": "  " })),
        (525, TOOL_PACKAGE_DISK_OWNERSHIP, json!({ "max_files": 0 })),
    ] {
        let bad = rpc(
            &backend,
            json!({
                "jsonrpc": "2.0",
                "id": case_id,
                "method": "tools/call",
                "params": { "name": tool_name, "arguments": bad_args }
            }),
        )
        .await;
        assert_eq!(
            bad["error"]["code"],
            error_codes::INVALID_PARAMS,
            "expected INVALID_PARAMS for id {case_id}, got {bad}"
        );
    }

    // 8. Isolated read-only RealCoreBackend exercises all 6 tools and creates ZERO files on disk.
    let home_tmp = TempDir::new().expect("isolated home");
    let sample_dir = home_tmp.path().join("workspace");
    std::fs::create_dir_all(&sample_dir).expect("create sample_dir");
    std::fs::write(sample_dir.join("artifact.bin"), b"test-payload").expect("write artifact");
    let before = collect_tree_snapshot(home_tmp.path()).expect("before snapshot");

    let ro_backend: Arc<dyn CoreBackend> = Arc::new(
        RealCoreBackend::new_read_only_with_paths(StandardPaths::for_home(
            home_tmp.path().to_path_buf(),
        ))
        .expect("construct read-only RealCoreBackend"),
    );

    for (req_id, tool_name, args) in [
        (530, TOOL_LIST_INSTALL_TRACES, json!({})),
        (531, TOOL_LIST_VAULT_ENTRIES, json!({})),
        (532, TOOL_SPACE_RECLAIMED_ANALYTICS, json!({ "days": 30 })),
        (533, TOOL_SMART_CARE_CONTEXT, json!({})),
        (534, TOOL_LINT_CLEANERML, json!({ "xml": safe_xml })),
        (
            535,
            TOOL_PACKAGE_DISK_OWNERSHIP,
            json!({ "root": sample_dir.to_string_lossy(), "max_files": 100 }),
        ),
    ] {
        let resp = rpc(
            &ro_backend,
            json!({
                "jsonrpc": "2.0",
                "id": req_id,
                "method": "tools/call",
                "params": { "name": tool_name, "arguments": args }
            }),
        )
        .await;
        assert_eq!(
            resp["result"]["isError"], false,
            "real read-only {tool_name} failed: {resp}"
        );
    }

    let after = collect_tree_snapshot(home_tmp.path()).expect("after snapshot");
    assert_eq!(
        before, after,
        "all 6 v0.6.0 MCP tools must create zero files on disk"
    );
}

#[tokio::test]
async fn invalid_params_returned_for_all_forty_one_tools() {
    let backend = mock_backend();

    let invalid_cases = [
        (TOOL_SYSTEM_HEALTH, json!({ "unexpected": 1 })),
        (TOOL_SCAN_JUNK, json!({ "profile": "invalid" })),
        (TOOL_SCAN_JUNK, json!({ "unknown": true })),
        (TOOL_LIST_AGENTS, json!({ "anomalies_only": "yes" })),
        (TOOL_LIST_AGENTS, json!({ "kill": true })),
        (TOOL_JUNK_REPORT, json!({ "since": "99d" })),
        (TOOL_JUNK_REPORT, json!({ "unknown": 1 })),
        (TOOL_FIND_LARGE_FILES, json!({ "top": 0 })),
        (TOOL_SCAN_OPTIMIZATIONS, json!({ "apply": true })),
        (TOOL_SMART_CARE, json!({ "apply": true })),
        (TOOL_SCAN_MEDIA_DUPLICATES, json!({ "delete": true })),
        (TOOL_SCAN_BROKEN_FILES, json!({ "fix": true })),
        (TOOL_LIST_TRASH, json!({ "restore": true })),
        (TOOL_LIST_SNAPSHOTS, json!({ "restore": true })),
        (TOOL_CLOUD_STORAGE_SUMMARY, json!({ "dehydrate": true })),
        (TOOL_DIFF_DISK_SNAPSHOTS, json!({ "delete": "id" })),
        (TOOL_LIST_BROWSER_EXTENSIONS, json!({ "uninstall": true })),
        (TOOL_LIST_AI_MODELS, json!({ "dedupe": true })),
        (TOOL_SCAN_AGENT_STORAGE, json!({ "clean": true })),
        (TOOL_LIST_GIT_WORKTREES, json!({ "prune": true })),
        (TOOL_DEV_INFRA_SUMMARY, json!({ "compact": true })),
        (TOOL_AUDIT_PERSISTENCE, json!({ "vt_lookup": true })),
        (TOOL_AUDIT_SECRET_HYGIENE, json!({ "max_files": 0 })),
        (TOOL_AUDIT_PERMISSIONS, json!({ "revoke": true })),
        (TOOL_PLAN_CLEANUP, json!({ "deletion_mode": "permanent" })),
        (TOOL_VOLUME_SPACE_BREAKDOWN, json!({ "path": "   " })),
        (TOOL_PLAN_UNIVERSAL_UPGRADE, json!({ "apply": true })),
        (TOOL_EXPORT_MACHINE_BUNDLE, json!({ "out_path": "/tmp/x" })),
        (TOOL_SEARCH_LOST_PARTITIONS, json!({})),
        (TOOL_SAMPLE_PROCESS_BANDWIDTH, json!({ "top": 0 })),
        (TOOL_SAMPLE_DEEP_SENSORS, json!({ "raw": true })),
        (TOOL_PROFILE_BOOT_TIME, json!({ "disable": true })),
        (TOOL_LIST_INSTALL_TRACES, json!({ "limit": 0 })),
        (TOOL_LIST_VAULT_ENTRIES, json!({ "limit": 0 })),
        (TOOL_SPACE_RECLAIMED_ANALYTICS, json!({ "days": 0 })),
        (TOOL_SMART_CARE_CONTEXT, json!({ "run_now": true })),
        (TOOL_LINT_CLEANERML, json!({ "xml": "" })),
        (TOOL_PACKAGE_DISK_OWNERSHIP, json!({ "max_files": 0 })),
        (TOOL_AGENT_USAGE_SUMMARY, json!({ "harness": "   " })),
        (TOOL_MCP_SECURITY_AUDIT, json!({ "verify_live": true })),
        (
            TOOL_PROPOSE_CLEANUP_PLAN,
            json!({ "deletion_mode": "shred" }),
        ),
        (
            TOOL_PROPOSE_CLEANUP_PLAN,
            json!({ "deletion_mode": "permanent" }),
        ),
        (TOOL_FILE_LOCKS, json!({ "target_paths": [] })),
        (TOOL_FILE_LOCKS, json!({ "target_paths": ["   "] })),
        (TOOL_NETWORK_TIMELINE_SUMMARY, json!({ "since_hours": 0 })),
        (TOOL_NETWORK_TIMELINE_SUMMARY, json!({ "bucket_secs": 30 })),
        (TOOL_QUARANTINE_LIST, json!({ "status_filter": "decrypt" })),
        (TOOL_QUARANTINE_LIST, json!({ "limit": 0 })),
    ];

    for (idx, (tool_name, args)) in invalid_cases.into_iter().enumerate() {
        let resp = rpc(
            &backend,
            json!({
                "jsonrpc": "2.0",
                "id": 600 + idx,
                "method": "tools/call",
                "params": {
                    "name": tool_name,
                    "arguments": args
                }
            }),
        )
        .await;
        assert_eq!(
            resp["error"]["code"],
            error_codes::INVALID_PARAMS,
            "expected -32602 InvalidParams for {tool_name}, got {resp}"
        );
        assert!(
            resp.get("result").is_none(),
            "InvalidParams response must not include result for {tool_name}: {resp}"
        );
    }
}

#[tokio::test]
async fn pagination_metadata_and_bounds_for_list_tools() {
    let backend = mock_backend();

    // 1. broomie_scan_junk pagination (mock quick scan returns multiple items)
    let junk_all = rpc(
        &backend,
        json!({
            "jsonrpc": "2.0",
            "id": 700,
            "method": "tools/call",
            "params": { "name": TOOL_SCAN_JUNK, "arguments": {} }
        }),
    )
    .await;
    let junk_all_payload: Value = serde_json::from_str(
        junk_all["result"]["content"][0]["text"]
            .as_str()
            .expect("text"),
    )
    .expect("json");
    let junk_total = junk_all_payload["total_count"]
        .as_u64()
        .expect("total_count") as usize;
    assert!(
        junk_total >= 2,
        "expected >=2 mock junk items, got {junk_total}"
    );
    assert_eq!(junk_all_payload["limit"], 200);
    assert_eq!(junk_all_payload["offset"], 0);
    assert_eq!(junk_all_payload["truncated"], false);
    assert_eq!(junk_all_payload["item_count"], junk_total);

    let junk_page = rpc(
        &backend,
        json!({
            "jsonrpc": "2.0",
            "id": 701,
            "method": "tools/call",
            "params": {
                "name": TOOL_SCAN_JUNK,
                "arguments": { "limit": 1, "offset": 1 }
            }
        }),
    )
    .await;
    let junk_page_payload: Value = serde_json::from_str(
        junk_page["result"]["content"][0]["text"]
            .as_str()
            .expect("text"),
    )
    .expect("json");
    assert_eq!(junk_page_payload["item_count"], 1);
    assert_eq!(junk_page_payload["total_count"], junk_total);
    assert_eq!(junk_page_payload["offset"], 1);
    assert_eq!(junk_page_payload["limit"], 1);
    assert_eq!(junk_page_payload["truncated"], junk_total > 2);
    assert_eq!(junk_page_payload["items"][0], junk_all_payload["items"][1]);

    // 2. broomie_list_trash pagination
    let trash_all = rpc(
        &backend,
        json!({
            "jsonrpc": "2.0",
            "id": 702,
            "method": "tools/call",
            "params": { "name": TOOL_LIST_TRASH, "arguments": { "limit": 1000 } }
        }),
    )
    .await;
    let trash_all_payload: Value = serde_json::from_str(
        trash_all["result"]["content"][0]["text"]
            .as_str()
            .expect("text"),
    )
    .expect("json");
    let trash_total = trash_all_payload["total_count"]
        .as_u64()
        .expect("total_count") as usize;
    assert_eq!(trash_all_payload["limit"], 1000);
    assert_eq!(trash_all_payload["offset"], 0);
    assert_eq!(trash_all_payload["truncated"], false);

    if trash_total >= 2 {
        let trash_page = rpc(
            &backend,
            json!({
                "jsonrpc": "2.0",
                "id": 703,
                "method": "tools/call",
                "params": { "name": TOOL_LIST_TRASH, "arguments": { "limit": 1, "offset": 0 } }
            }),
        )
        .await;
        let trash_page_payload: Value = serde_json::from_str(
            trash_page["result"]["content"][0]["text"]
                .as_str()
                .expect("text"),
        )
        .expect("json");
        assert_eq!(
            trash_page_payload["items"].as_array().map(Vec::len),
            Some(1)
        );
        assert_eq!(trash_page_payload["total_count"], trash_total);
        assert_eq!(trash_page_payload["truncated"], true);
    }

    // 3. broomie_list_ai_models pagination (mock returns 3 models)
    let ai_page = rpc(
        &backend,
        json!({
            "jsonrpc": "2.0",
            "id": 704,
            "method": "tools/call",
            "params": { "name": TOOL_LIST_AI_MODELS, "arguments": { "limit": 2, "offset": 0 } }
        }),
    )
    .await;
    let ai_page_payload: Value = serde_json::from_str(
        ai_page["result"]["content"][0]["text"]
            .as_str()
            .expect("text"),
    )
    .expect("json");
    assert_eq!(ai_page_payload["models"].as_array().map(Vec::len), Some(2));
    assert_eq!(ai_page_payload["total_count"], 3);
    assert_eq!(ai_page_payload["offset"], 0);
    assert_eq!(ai_page_payload["limit"], 2);
    assert_eq!(ai_page_payload["truncated"], true);

    let ai_past_end = rpc(
        &backend,
        json!({
            "jsonrpc": "2.0",
            "id": 705,
            "method": "tools/call",
            "params": { "name": TOOL_LIST_AI_MODELS, "arguments": { "limit": 2, "offset": 10 } }
        }),
    )
    .await;
    let ai_past_payload: Value = serde_json::from_str(
        ai_past_end["result"]["content"][0]["text"]
            .as_str()
            .expect("text"),
    )
    .expect("json");
    assert_eq!(ai_past_payload["models"].as_array().map(Vec::len), Some(0));
    assert_eq!(ai_past_payload["total_count"], 3);
    assert_eq!(ai_past_payload["truncated"], false);

    // 4. broomie_list_browser_extensions pagination (mock returns 2 extensions)
    let ext_page = rpc(
        &backend,
        json!({
            "jsonrpc": "2.0",
            "id": 706,
            "method": "tools/call",
            "params": {
                "name": TOOL_LIST_BROWSER_EXTENSIONS,
                "arguments": { "limit": 1, "offset": 0 }
            }
        }),
    )
    .await;
    let ext_page_payload: Value = serde_json::from_str(
        ext_page["result"]["content"][0]["text"]
            .as_str()
            .expect("text"),
    )
    .expect("json");
    assert_eq!(ext_page_payload["extension_count"], 1);
    assert_eq!(ext_page_payload["total_count"], 2);
    assert_eq!(ext_page_payload["flagged_extension_count"], 1);
    assert_eq!(ext_page_payload["offset"], 0);
    assert_eq!(ext_page_payload["limit"], 1);
    assert_eq!(ext_page_payload["truncated"], true);
    assert_eq!(ext_page_payload["extensions"][0]["name"], "uBlock Origin");

    // 5. Invalid pagination bounds -> -32602 InvalidParams
    for (idx, tool_name, bad_args) in [
        (710, TOOL_SCAN_JUNK, json!({ "limit": 0 })),
        (711, TOOL_SCAN_JUNK, json!({ "offset": -1 })),
        (712, TOOL_LIST_TRASH, json!({ "limit": -5 })),
        (713, TOOL_LIST_TRASH, json!({ "offset": -2 })),
        (714, TOOL_LIST_AI_MODELS, json!({ "limit": 0 })),
        (715, TOOL_LIST_AI_MODELS, json!({ "offset": -1 })),
        (716, TOOL_LIST_BROWSER_EXTENSIONS, json!({ "limit": 0 })),
        (717, TOOL_LIST_BROWSER_EXTENSIONS, json!({ "offset": -1 })),
    ] {
        let bad = rpc(
            &backend,
            json!({
                "jsonrpc": "2.0",
                "id": idx,
                "method": "tools/call",
                "params": { "name": tool_name, "arguments": bad_args }
            }),
        )
        .await;
        assert_eq!(
            bad["error"]["code"],
            error_codes::INVALID_PARAMS,
            "expected INVALID_PARAMS for {tool_name} id {idx}: {bad}"
        );
    }
}

struct ConcurrencyTrackingBackend {
    inner: MockCoreBackend,
    barrier: Arc<tokio::sync::Barrier>,
    active: Arc<std::sync::atomic::AtomicUsize>,
    max_observed: Arc<std::sync::atomic::AtomicUsize>,
}

impl CoreBackend for ConcurrencyTrackingBackend {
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
            let cur = self
                .active
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst)
                + 1;
            self.max_observed
                .fetch_max(cur, std::sync::atomic::Ordering::SeqCst);

            let res = if matches!(cmd, CoreCommand::ListSnapshots) {
                tokio::select! {
                    () = cancel.cancelled() => Err(BroomieError::Cancelled),
                    wait_res = tokio::time::timeout(
                        std::time::Duration::from_secs(2),
                        self.barrier.wait(),
                    ) => {
                        match wait_res {
                            Ok(_) => self.inner.execute(cmd, events, cancel).await,
                            Err(_) => Err(BroomieError::Other(
                                "concurrent barrier timed out".to_string(),
                            )),
                        }
                    }
                }
            } else {
                tokio::time::sleep(std::time::Duration::from_millis(20)).await;
                self.inner.execute(cmd, events, cancel).await
            };

            self.active
                .fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
            res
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
async fn concurrent_pipelined_tool_calls_execute_in_bounded_pool_of_eight() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    let active = Arc::new(AtomicUsize::new(0));
    let max_observed = Arc::new(AtomicUsize::new(0));
    let backend: Arc<dyn CoreBackend> = Arc::new(ConcurrencyTrackingBackend {
        inner: MockCoreBackend::new(),
        barrier: Arc::new(tokio::sync::Barrier::new(8)),
        active: Arc::clone(&active),
        max_observed: Arc::clone(&max_observed),
    });

    // Send 8 barrier-synchronized ListSnapshots calls plus 4 additional calls (total 12).
    // All 8 barrier calls MUST run simultaneously for the barrier to release, and the 9th+
    // must wait behind the Semaphore(8) cap so max_observed never exceeds 8.
    let mut lines = Vec::new();
    for id in 1..=8 {
        lines.push(
            json!({
                "jsonrpc": "2.0",
                "id": format!("bar-{id}"),
                "method": "tools/call",
                "params": { "name": TOOL_LIST_SNAPSHOTS, "arguments": {} }
            })
            .to_string(),
        );
    }
    for id in 9..=12 {
        lines.push(
            json!({
                "jsonrpc": "2.0",
                "id": id,
                "method": "tools/call",
                "params": { "name": TOOL_LIST_TRASH, "arguments": {} }
            })
            .to_string(),
        );
    }
    let input = format!("{}\n", lines.join("\n"));
    let mut output = Vec::new();

    tokio::time::timeout(
        std::time::Duration::from_secs(4),
        run_reader_writer(Cursor::new(input.as_bytes()), &mut output, backend),
    )
    .await
    .expect("pipelined concurrent execution must not deadlock or exceed timeout")
    .expect("server ok");

    let peak = max_observed.load(Ordering::SeqCst);
    assert_eq!(
        peak, 8,
        "expected bounded concurrency peak of 8, got {peak}"
    );

    let text = String::from_utf8(output).expect("utf8");
    let mut seen_ids = HashSet::new();
    for line in text.lines() {
        let resp: Value = serde_json::from_str(line).expect("valid JSON response");
        assert_eq!(
            resp["result"]["isError"], false,
            "concurrent call failed: {resp}"
        );
        seen_ids.insert(resp["id"].clone());
    }
    assert_eq!(seen_ids.len(), 12);
    for id in 1..=8 {
        assert!(seen_ids.contains(&json!(format!("bar-{id}"))));
    }
    for id in 9..=12 {
        assert!(seen_ids.contains(&json!(id)));
    }
}

#[tokio::test]
async fn tool_v0_12_0_agent_usage_mcp_security_and_propose_cleanup_plan() {
    let backend = mock_backend();

    // 1. broomie_agent_usage_summary (unfiltered and filtered by harness)
    let usage_all = rpc(
        &backend,
        json!({
            "jsonrpc": "2.0",
            "id": 800,
            "method": "tools/call",
            "params": { "name": TOOL_AGENT_USAGE_SUMMARY, "arguments": {} }
        }),
    )
    .await;
    assert_eq!(usage_all["result"]["isError"], false);
    let usage_payload: Value = serde_json::from_str(
        usage_all["result"]["content"][0]["text"]
            .as_str()
            .expect("usage text"),
    )
    .expect("usage json");
    assert!(usage_payload.get("harness_filter").is_none());
    assert_eq!(
        usage_payload["by_harness"].as_array().map(Vec::len),
        Some(1)
    );
    assert_eq!(usage_payload["by_harness"][0]["harness_id"], "claude");
    assert!(
        usage_payload["totals"]["total_tokens"]
            .as_u64()
            .unwrap_or(0)
            > 0
    );

    let usage_filtered_none = rpc(
        &backend,
        json!({
            "jsonrpc": "2.0",
            "id": 801,
            "method": "tools/call",
            "params": { "name": TOOL_AGENT_USAGE_SUMMARY, "arguments": { "harness": "codex" } }
        }),
    )
    .await;
    assert_eq!(usage_filtered_none["result"]["isError"], false);
    let filtered_payload: Value = serde_json::from_str(
        usage_filtered_none["result"]["content"][0]["text"]
            .as_str()
            .expect("filtered usage text"),
    )
    .expect("filtered usage json");
    assert_eq!(filtered_payload["harness_filter"], "codex");
    assert_eq!(
        filtered_payload["by_harness"].as_array().map(Vec::len),
        Some(0)
    );
    assert_eq!(filtered_payload["totals"]["total_tokens"], 0);

    // 2. broomie_mcp_security_audit
    let audit_resp = rpc(
        &backend,
        json!({
            "jsonrpc": "2.0",
            "id": 802,
            "method": "tools/call",
            "params": {
                "name": TOOL_MCP_SECURITY_AUDIT,
                "arguments": { "project_roots": ["/tmp/mock-proj"] }
            }
        }),
    )
    .await;
    assert_eq!(audit_resp["result"]["isError"], false);
    let audit_payload: Value = serde_json::from_str(
        audit_resp["result"]["content"][0]["text"]
            .as_str()
            .expect("mcp audit text"),
    )
    .expect("mcp audit json");
    assert_eq!(audit_payload["servers"].as_array().map(Vec::len), Some(1));
    assert_eq!(audit_payload["findings"].as_array().map(Vec::len), Some(1));

    // 3. broomie_propose_cleanup_plan returns SignedCleanupProposal + broomie://plan/<hash>
    let prop_resp = rpc(
        &backend,
        json!({
            "jsonrpc": "2.0",
            "id": 803,
            "method": "tools/call",
            "params": {
                "name": TOOL_PROPOSE_CLEANUP_PLAN,
                "arguments": {
                    "profile": "quick",
                    "deletion_mode": "trash",
                    "summary": "Safe user cache review"
                }
            }
        }),
    )
    .await;
    assert_eq!(prop_resp["result"]["isError"], false);
    let prop_text = prop_resp["result"]["content"][0]["text"]
        .as_str()
        .expect("proposal text");
    let proposal: broomie_core::SignedCleanupProposal =
        serde_json::from_str(prop_text).expect("SignedCleanupProposal json");
    assert!(proposal.uri.starts_with("broomie://plan/"));
    assert_eq!(proposal.deletion_mode, DeletionMode::Trash);
    assert_eq!(proposal.summary, "Safe user cache review");
    let prop_val: Value = serde_json::from_str(prop_text).expect("proposal value");
    assert_eq!(
        prop_val["apply_command_hint"],
        "broomie plan apply <proposal.json>"
    );
    assert_eq!(
        prop_val["verify_command_hint"],
        "broomie plan verify <proposal.json>"
    );
    assert_eq!(prop_val["persisted"], false);
    assert_eq!(prop_val["uri_resolvable"], false);
    assert_eq!(prop_val["handoff_mode"], "file");
    verify_cleanup_plan(&proposal.plan, Some(&proposal.plan.plan_sha256))
        .expect("inner CleanupPlan verifies");
}

#[tokio::test]
async fn tool_v0_13_0_file_locks_network_timeline_and_quarantine_list() {
    let backend = mock_backend();

    let locks_resp = rpc(
        &backend,
        json!({
            "jsonrpc": "2.0",
            "id": 900,
            "method": "tools/call",
            "params": {
                "name": TOOL_FILE_LOCKS,
                "arguments": { "target_paths": ["/tmp/sample.lock"] }
            }
        }),
    )
    .await;
    assert_eq!(locks_resp["result"]["isError"], false);
    let locks_payload: Value = serde_json::from_str(
        locks_resp["result"]["content"][0]["text"]
            .as_str()
            .expect("locks text"),
    )
    .expect("locks json");
    assert_eq!(locks_payload["used_helper"], false);
    assert_eq!(locks_payload["holders"].as_array().map(Vec::len), Some(1));

    let net_resp = rpc(
        &backend,
        json!({
            "jsonrpc": "2.0",
            "id": 901,
            "method": "tools/call",
            "params": {
                "name": TOOL_NETWORK_TIMELINE_SUMMARY,
                "arguments": { "since_hours": 48, "bucket_secs": 3600 }
            }
        }),
    )
    .await;
    assert_eq!(net_resp["result"]["isError"], false);
    let net_payload: Value = serde_json::from_str(
        net_resp["result"]["content"][0]["text"]
            .as_str()
            .expect("net text"),
    )
    .expect("net json");
    assert_eq!(net_payload["since_hours"], 48);
    assert_eq!(net_payload["bucket_secs"], 3600);
    assert!(net_payload["anomalies"].is_array());
    assert!(net_payload["anomaly_count"].is_u64());

    let q_resp = rpc(
        &backend,
        json!({
            "jsonrpc": "2.0",
            "id": 902,
            "method": "tools/call",
            "params": {
                "name": TOOL_QUARANTINE_LIST,
                "arguments": { "status_filter": "quarantined", "limit": 25 }
            }
        }),
    )
    .await;
    assert_eq!(q_resp["result"]["isError"], false);
    let q_payload: Value = serde_json::from_str(
        q_resp["result"]["content"][0]["text"]
            .as_str()
            .expect("quarantine text"),
    )
    .expect("quarantine json");
    assert_eq!(q_payload["status_filter"], "quarantined");
    assert_eq!(q_payload["limit"], 25);
    assert!(q_payload["entries"].is_array());
}

#[tokio::test]
async fn m0_mcp_out_of_range_numeric_bounds_return_invalid_params() {
    let backend = mock_backend();
    let cases = [
        (TOOL_FIND_LARGE_FILES, json!({ "top": 201 })),
        (TOOL_FIND_LARGE_FILES, json!({ "top": 0 })),
        (
            TOOL_SCAN_MEDIA_DUPLICATES,
            json!({ "max_hamming_distance": 17 }),
        ),
        (
            TOOL_SCAN_MEDIA_DUPLICATES,
            json!({ "max_hamming_distance": -1 }),
        ),
        (TOOL_SCAN_JUNK, json!({ "limit": 1001 })),
        (TOOL_LIST_TRASH, json!({ "limit": 1001 })),
        (TOOL_DIFF_DISK_SNAPSHOTS, json!({ "limit": 201 })),
        (TOOL_DIFF_DISK_SNAPSHOTS, json!({ "max_entries": 201 })),
        (TOOL_AUDIT_SECRET_HYGIENE, json!({ "max_files": 2001 })),
        (TOOL_SAMPLE_PROCESS_BANDWIDTH, json!({ "top": 101 })),
        (TOOL_LIST_INSTALL_TRACES, json!({ "limit": 201 })),
        (TOOL_LIST_VAULT_ENTRIES, json!({ "limit": 501 })),
        (TOOL_SPACE_RECLAIMED_ANALYTICS, json!({ "days": 366 })),
        (TOOL_PACKAGE_DISK_OWNERSHIP, json!({ "max_files": 50_001 })),
        (TOOL_NETWORK_TIMELINE_SUMMARY, json!({ "since_hours": 721 })),
        (
            TOOL_NETWORK_TIMELINE_SUMMARY,
            json!({ "bucket_secs": 86_401 }),
        ),
        (TOOL_QUARANTINE_LIST, json!({ "limit": 501 })),
    ];

    for (idx, (tool_name, args)) in cases.into_iter().enumerate() {
        let resp = rpc(
            &backend,
            json!({
                "jsonrpc": "2.0",
                "id": 1000 + idx,
                "method": "tools/call",
                "params": {
                    "name": tool_name,
                    "arguments": args
                }
            }),
        )
        .await;
        assert_eq!(
            resp["error"]["code"],
            error_codes::INVALID_PARAMS,
            "out-of-range numeric bound for {tool_name} must fail with -32602, got {resp}"
        );
    }
}

#[tokio::test]
async fn m0_mcp_scan_junk_and_propose_cleanup_plan_support_privacy_profile() {
    let tmp = TempDir::new().expect("tempdir");
    let paths = StandardPaths::for_home(tmp.path().to_path_buf());
    let data_dir = paths.data_dir.clone();
    let backend: Arc<dyn CoreBackend> = Arc::new(
        RealCoreBackend::new_read_only_with_paths(paths)
            .expect("construct read-only RealCoreBackend"),
    );

    let scan_resp = rpc(
        &backend,
        json!({
            "jsonrpc": "2.0",
            "id": 1100,
            "method": "tools/call",
            "params": {
                "name": TOOL_SCAN_JUNK,
                "arguments": { "profile": "privacy", "limit": 50 }
            }
        }),
    )
    .await;
    assert_eq!(scan_resp["result"]["isError"], false, "{scan_resp}");
    let scan_payload: Value = serde_json::from_str(
        scan_resp["result"]["content"][0]["text"]
            .as_str()
            .expect("scan_junk privacy text"),
    )
    .expect("scan_junk privacy json");
    for item in scan_payload["items"].as_array().expect("items array") {
        assert_eq!(
            item["category"], "privacy",
            "privacy profile scan must return only privacy items, saw {item}"
        );
    }

    let prop_resp = rpc(
        &backend,
        json!({
            "jsonrpc": "2.0",
            "id": 1101,
            "method": "tools/call",
            "params": {
                "name": TOOL_PROPOSE_CLEANUP_PLAN,
                "arguments": {
                    "profile": "privacy",
                    "deletion_mode": "dry_run",
                    "summary": "Privacy trace handoff"
                }
            }
        }),
    )
    .await;
    assert_eq!(prop_resp["result"]["isError"], false, "{prop_resp}");
    let prop_text = prop_resp["result"]["content"][0]["text"]
        .as_str()
        .expect("proposal text");
    let proposal: broomie_core::SignedCleanupProposal =
        serde_json::from_str(prop_text).expect("SignedCleanupProposal");
    for item in &proposal.plan.items {
        assert_eq!(
            item.category,
            CleanerCategory::Privacy,
            "privacy proposal must filter items to Privacy category"
        );
    }
    verify_cleanup_plan(&proposal.plan, Some(&proposal.plan.plan_sha256))
        .expect("privacy proposal inner plan must verify");
    let val: Value = serde_json::from_str(prop_text).expect("proposal json value");
    assert_eq!(val["persisted"], false);
    assert_eq!(val["uri_resolvable"], false);
    assert_eq!(val["handoff_mode"], "file");
    assert!(!data_dir.join("proposal.key").exists());
}

#[cfg(unix)]
#[tokio::test]
async fn m0_mcp_path_jail_blocks_sensitive_roots_traversal_and_symlinks_and_allows_opt_in() {
    let tmp = TempDir::new().expect("tempdir");
    let safe_root = tmp.path().join("sandbox");
    std::fs::create_dir_all(&safe_root).expect("sandbox dir");

    let symlink_etc = safe_root.join("link_to_etc");
    std::os::unix::fs::symlink("/etc", &symlink_etc).expect("symlink to /etc");
    let dangling_etc = safe_root.join("dangling_etc");
    std::os::unix::fs::symlink("/etc/broomie_nonexistent_target", &dangling_etc)
        .expect("dangling symlink");

    let backend = mock_backend();

    let blocked_cases = [
        (TOOL_FIND_LARGE_FILES, json!({ "path": "/" })),
        (TOOL_SCAN_MEDIA_DUPLICATES, json!({ "path": "/etc" })),
        (TOOL_SCAN_BROKEN_FILES, json!({ "path": "/proc/self" })),
        (
            TOOL_VOLUME_SPACE_BREAKDOWN,
            json!({ "path": "/tmp/../etc/passwd" }),
        ),
        (TOOL_DIFF_DISK_SNAPSHOTS, json!({ "root": "/var/run" })),
        (
            TOOL_LIST_GIT_WORKTREES,
            json!({ "roots": [symlink_etc.to_string_lossy().as_ref()] }),
        ),
        (
            TOOL_MCP_SECURITY_AUDIT,
            json!({ "project_roots": [dangling_etc.to_string_lossy().as_ref()] }),
        ),
        (
            TOOL_SEARCH_LOST_PARTITIONS,
            json!({ "source_path": "/dev/null" }),
        ),
        (TOOL_PACKAGE_DISK_OWNERSHIP, json!({ "root": "/sys" })),
        (TOOL_FILE_LOCKS, json!({ "target_paths": ["/etc/hosts"] })),
    ];

    for (idx, (tool_name, args)) in blocked_cases.into_iter().enumerate() {
        let resp = rpc(
            &backend,
            json!({
                "jsonrpc": "2.0",
                "id": 1200 + idx,
                "method": "tools/call",
                "params": { "name": tool_name, "arguments": args }
            }),
        )
        .await;
        assert_eq!(
            resp["error"]["code"],
            error_codes::INVALID_PARAMS,
            "path jail must reject sensitive/traversal/symlink path on {tool_name}: {resp}"
        );
    }

    // Opt-in allow_sensitive_paths permits sensitive targets cleanly via McpExecutionOptions.
    let allow_opts = McpExecutionOptions {
        tool_timeout: Some(Duration::from_secs(10)),
        path_jail: McpPathJailConfig {
            allow_sensitive_paths: true,
            allowed_roots: Vec::new(),
        },
        ..Default::default()
    };
    let args_map = json!({ "target_paths": ["/etc/hosts"] })
        .as_object()
        .expect("object")
        .clone();
    let allowed_res = call_tool_rpc_cancellable_with_options(
        TOOL_FILE_LOCKS,
        args_map,
        &backend,
        CancellationToken::new(),
        &allow_opts,
    )
    .await;
    assert!(
        allowed_res.is_ok(),
        "opt-in must allow /etc/hosts: {allowed_res:?}"
    );

    // Strict allowed_roots jail rejects paths outside the configured root and permits paths inside it.
    let jail_opts = McpExecutionOptions {
        tool_timeout: Some(Duration::from_secs(10)),
        path_jail: McpPathJailConfig {
            allow_sensitive_paths: false,
            allowed_roots: vec![safe_root.clone()],
        },
        ..Default::default()
    };
    let outside_args = json!({ "path": "/tmp/outside-sandbox" })
        .as_object()
        .expect("object")
        .clone();
    let outside_err = call_tool_rpc_cancellable_with_options(
        TOOL_VOLUME_SPACE_BREAKDOWN,
        outside_args,
        &backend,
        CancellationToken::new(),
        &jail_opts,
    )
    .await
    .expect_err("path outside allowed_roots must fail closed");
    assert!(matches!(outside_err, McpError::InvalidParams(_)));

    let inside_args = json!({ "path": safe_root.to_string_lossy().as_ref() })
        .as_object()
        .expect("object")
        .clone();
    let inside_ok = call_tool_rpc_cancellable_with_options(
        TOOL_VOLUME_SPACE_BREAKDOWN,
        inside_args,
        &backend,
        CancellationToken::new(),
        &jail_opts,
    )
    .await;
    assert!(
        inside_ok.is_ok(),
        "path inside allowed_roots must succeed: {inside_ok:?}"
    );
}

struct SlowBackend {
    inner: MockCoreBackend,
    delay: Duration,
}

impl CoreBackend for SlowBackend {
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
        let delay = self.delay;
        let inner = &self.inner;
        Box::pin(async move {
            tokio::select! {
                _ = cancel.cancelled() => Err(BroomieError::Cancelled),
                _ = tokio::time::sleep(delay) => inner.execute(cmd, events, cancel).await,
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

    fn is_read_only(&self) -> bool {
        self.inner.is_read_only()
    }
}

#[tokio::test]
async fn m0_mcp_per_tool_timeout_cancels_slow_backend_and_returns_timeout_error() {
    let slow_backend: Arc<dyn CoreBackend> = Arc::new(SlowBackend {
        inner: MockCoreBackend::new(),
        delay: Duration::from_secs(5),
    });
    let fast_backend = mock_backend();

    let timeout_opts = McpExecutionOptions {
        tool_timeout: Some(Duration::from_millis(30)),
        path_jail: McpPathJailConfig::default(),
        ..Default::default()
    };
    let timeout_err = call_tool_rpc_cancellable_with_options(
        TOOL_SYSTEM_HEALTH,
        serde_json::Map::new(),
        &slow_backend,
        CancellationToken::new(),
        &timeout_opts,
    )
    .await
    .expect_err("slow backend should time out");
    assert!(
        matches!(timeout_err, McpError::Timeout { ref tool, timeout_secs: 1 } if tool == TOOL_SYSTEM_HEALTH),
        "unexpected error: {timeout_err:?}"
    );

    let ok_opts = McpExecutionOptions {
        tool_timeout: Some(Duration::from_secs(5)),
        path_jail: McpPathJailConfig::default(),
        ..Default::default()
    };
    let ok_res = call_tool_rpc_cancellable_with_options(
        TOOL_LIST_SNAPSHOTS,
        serde_json::Map::new(),
        &fast_backend,
        CancellationToken::new(),
        &ok_opts,
    )
    .await
    .expect("fast backend succeeds");
    assert!(!ok_res.is_error);
}

struct PaginatedAuditAndFlightBackend {
    inner: MockCoreBackend,
    audit_count: usize,
    flight_count: usize,
}

impl CoreBackend for PaginatedAuditAndFlightBackend {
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
        let audit_count = self.audit_count;
        let flight_count = self.flight_count;
        let inner = &self.inner;
        Box::pin(async move {
            match cmd {
                CoreCommand::ListAuditLogs { limit } => {
                    let (tx, mut rx) = mpsc::channel(4);
                    inner
                        .execute(CoreCommand::ListAuditLogs { limit: 1 }, tx, cancel)
                        .await?;
                    let template_ts = match rx.recv().await {
                        Some(CoreEvent::AuditLogsReady(mut v)) if !v.is_empty() => {
                            v.swap_remove(0).timestamp
                        }
                        _ => serde_json::from_str("\"2026-01-01T00:00:00Z\"").map_err(|e| {
                            BroomieError::Other(format!("fallback timestamp parse error: {e}"))
                        })?,
                    };
                    let count = audit_count.min(limit);
                    let records = (0..count)
                        .map(|idx| broomie_core::storage::AuditRecord {
                            id: Some(idx as i64 + 1),
                            session_id: format!("sess-{idx}"),
                            timestamp: template_ts,
                            cleaner_id: format!("clean-{idx}"),
                            path: format!("/tmp/item-{idx}"),
                            size_bytes: 1024,
                            deletion_mode: "DryRun".to_string(),
                            risk_level: "Safe".to_string(),
                            outcome: "DryRun".to_string(),
                            error_msg: None,
                        })
                        .collect();
                    drop(events.send(CoreEvent::AuditLogsReady(records)).await);
                    Ok(())
                }
                CoreCommand::ListAgentFlightSessions { limit } => {
                    let (tx, mut rx) = mpsc::channel(4);
                    inner
                        .execute(
                            CoreCommand::ListAgentFlightSessions { limit: 1 },
                            tx,
                            cancel,
                        )
                        .await?;
                    let template = rx
                        .recv()
                        .await
                        .and_then(|ev| match ev {
                            CoreEvent::AgentFlightSessionsReady(mut v) => v.pop(),
                            _ => None,
                        })
                        .ok_or_else(|| {
                            BroomieError::Other("missing mock flight template".to_string())
                        })?;
                    let bounded = limit.clamp(1, 500);
                    let count = flight_count.min(bounded);
                    let sessions = (0..count)
                        .map(|idx| {
                            let mut s = template.clone();
                            s.session_id = format!("flight-{idx}");
                            s.pid = 10_000 + idx as u32;
                            s
                        })
                        .collect();
                    drop(
                        events
                            .send(CoreEvent::AgentFlightSessionsReady(sessions))
                            .await,
                    );
                    Ok(())
                }
                other => inner.execute(other, events, cancel).await,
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

    fn is_read_only(&self) -> bool {
        self.inner.is_read_only()
    }
}

#[tokio::test]
async fn mcp3_pagination_audit_logs_and_flight_sessions_handle_large_offsets_and_has_more() {
    let backend: Arc<dyn CoreBackend> = Arc::new(PaginatedAuditAndFlightBackend {
        inner: MockCoreBackend::new(),
        audit_count: 1_200,
        flight_count: 60,
    });

    // Audit logs beyond MAX_PAGINATION_LIMIT (1000) still paginate accurately.
    let audit_page = rpc(
        &backend,
        json!({
            "jsonrpc": "2.0",
            "id": 9100,
            "method": "tools/call",
            "params": {
                "name": TOOL_LIST_AUDIT_LOGS,
                "arguments": { "offset": 1000, "limit": 50 }
            }
        }),
    )
    .await;
    let audit_payload: Value = serde_json::from_str(
        audit_page["result"]["content"][0]["text"]
            .as_str()
            .expect("text"),
    )
    .expect("json");
    assert_eq!(audit_payload["count"], 50);
    assert_eq!(audit_payload["has_more"], true);
    assert_eq!(audit_payload["entries"][0]["cleaner_id"], "clean-1000");

    // Flight sessions report has_more accurately when offset + limit < total.
    let flight_page = rpc(
        &backend,
        json!({
            "jsonrpc": "2.0",
            "id": 9101,
            "method": "tools/call",
            "params": {
                "name": TOOL_AGENT_FLIGHT_SESSIONS,
                "arguments": { "offset": 0, "limit": 50 }
            }
        }),
    )
    .await;
    let flight_payload: Value = serde_json::from_str(
        flight_page["result"]["content"][0]["text"]
            .as_str()
            .expect("text"),
    )
    .expect("json");
    assert_eq!(flight_payload["count"], 50);
    assert_eq!(flight_payload["has_more"], true);

    // Flight sessions reject offset >= 500 rather than falsely returning empty + has_more:false.
    let flight_oob = rpc(
        &backend,
        json!({
            "jsonrpc": "2.0",
            "id": 9102,
            "method": "tools/call",
            "params": {
                "name": TOOL_AGENT_FLIGHT_SESSIONS,
                "arguments": { "offset": 500, "limit": 10 }
            }
        }),
    )
    .await;
    assert_eq!(flight_oob["error"]["code"], error_codes::INVALID_PARAMS);
}
