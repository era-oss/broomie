use std::collections::HashSet;
use std::io::Cursor;
use std::sync::Arc;

use broomie_core::platform::{LinuxDistro, OsKind, PlatformProfile, PrivilegeLevel, StandardPaths};
use broomie_core::{BroomieConfig, CoreBackend, MockCoreBackend, RealCoreBackend};
use broomie_mcp::{
    MCP_PROTOCOL_VERSION, TOOL_JUNK_REPORT, TOOL_LIST_AGENTS, TOOL_SCAN_JUNK, TOOL_SYSTEM_HEALTH,
    error_codes, handle_json_rpc_line, run_reader_writer,
};
use serde_json::{Value, json};
use tempfile::TempDir;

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
    assert_eq!(init["result"]["protocolVersion"], MCP_PROTOCOL_VERSION);
    assert!(init["result"]["capabilities"]["tools"].is_object());
    assert_eq!(init["result"]["serverInfo"]["name"], "broomie");
    assert_eq!(
        init["result"]["serverInfo"]["version"],
        env!("CARGO_PKG_VERSION")
    );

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
async fn tools_list_exposes_only_four_read_only_tools() {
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
    assert_eq!(tools.len(), 4);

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
        ])
    );

    for tool in tools {
        assert!(tool["description"].as_str().is_some_and(|d| !d.is_empty()));
        assert_eq!(tool["inputSchema"]["type"], "object");
        assert_eq!(tool["inputSchema"]["additionalProperties"], false);
    }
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
            "method": "resources/list"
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

    // Invalid enum argument -> isError: true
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
    assert_eq!(bad_profile["result"]["isError"], true);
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
    assert_eq!(r3["result"]["tools"].as_array().map(Vec::len), Some(4));
}
