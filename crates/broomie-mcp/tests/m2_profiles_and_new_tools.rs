#![allow(clippy::expect_used)]

use std::collections::BTreeSet;
use std::io::Cursor;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use broomie_core::platform::StandardPaths;
use broomie_core::{CoreBackend, MockCoreBackend, RealCoreBackend};
use broomie_mcp::{
    MCP_PROTOCOL_VERSION, McpExecutionOptions, McpProfile, McpRateLimitConfig, McpServerOptions,
    StreamableHttpConfig, TOOL_ALIAS_FIND_LARGE_FILES, TOOL_ALIAS_SCAN_BROKEN_FILES,
    TOOL_ALIAS_SCAN_OPTIMIZATIONS, TOOL_AUDIT_PERSISTENCE, TOOL_EXPLAIN_ENTITY,
    TOOL_FIND_LARGE_FILES, TOOL_INSPECT_PROCESS, TOOL_LIST_AGENTS, TOOL_LIST_STARTUP,
    TOOL_LIST_TRASH, TOOL_SAMPLE_SLEEP_BLOCKERS, TOOL_SAMPLE_SOCKETS, TOOL_SCAN_BROKEN_FILES,
    TOOL_SCAN_OPTIMIZATIONS, TOOL_SCAN_PUP, TOOL_SYSTEM_HEALTH, error_codes,
    handle_json_rpc_line_with_options, list_tools_for_profile, run_reader_writer_with_options,
    serve_streamable_http_on_listener,
};
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_util::sync::CancellationToken;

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
async fn stdio_profile_filtering_and_alias_normalization_across_all_profiles() {
    let backend: Arc<dyn CoreBackend> = Arc::new(MockCoreBackend::new());

    for (profile, expected_count, allowed_sample, blocked_sample) in [
        (McpProfile::Core, 12, TOOL_SYSTEM_HEALTH, TOOL_LIST_AGENTS),
        (McpProfile::Dev, 15, TOOL_SAMPLE_SOCKETS, TOOL_LIST_TRASH),
        (McpProfile::Security, 14, TOOL_SCAN_PUP, TOOL_SYSTEM_HEALTH),
        (
            McpProfile::Recovery,
            12,
            TOOL_SCAN_BROKEN_FILES,
            TOOL_SAMPLE_SOCKETS,
        ),
        (McpProfile::Full, 66, TOOL_EXPLAIN_ENTITY, "nonexistent"),
    ] {
        let mut opts = McpServerOptions::default();
        opts.execution.profile = profile;
        opts.rate_limit = McpRateLimitConfig {
            burst: 64,
            requests_per_sec: 1000.0,
        };

        let input = format!(
            "{}\n{}\n{}\n",
            json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list" }),
            json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": { "name": allowed_sample, "arguments": {} } }),
            json!({ "jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": { "name": blocked_sample, "arguments": {} } }),
        );
        let mut out = Vec::new();
        run_reader_writer_with_options(
            Cursor::new(input.into_bytes()),
            &mut out,
            Arc::clone(&backend),
            opts,
        )
        .await
        .expect("stdio server");

        let out_str = String::from_utf8(out).expect("utf8");
        let lines: Vec<Value> = out_str
            .lines()
            .map(|l| serde_json::from_str(l).expect("valid json line"))
            .collect();
        assert_eq!(lines.len(), 3);

        // Concurrent JoinSet execution may deliver fast rejections before spawn_blocking path checks.
        let by_id: std::collections::HashMap<i64, &Value> = lines
            .iter()
            .filter_map(|line| line["id"].as_i64().map(|id| (id, line)))
            .collect();
        assert_eq!(by_id.len(), 3, "expected responses for IDs 1, 2, and 3");

        let list_tools_arr = by_id[&1]["result"]["tools"]
            .as_array()
            .expect("tools array");
        assert_eq!(list_tools_arr.len(), expected_count);

        let expected_names: BTreeSet<String> = list_tools_for_profile(profile)
            .into_iter()
            .map(|t| t.name)
            .collect();
        let actual_names: BTreeSet<String> = list_tools_arr
            .iter()
            .map(|t| t["name"].as_str().expect("name").to_string())
            .collect();
        assert_eq!(actual_names, expected_names);

        if allowed_sample == TOOL_EXPLAIN_ENTITY {
            // Required params missing -> -32602 (means it passed profile filter!)
            assert_eq!(by_id[&2]["error"]["code"], error_codes::INVALID_PARAMS);
        } else {
            assert_eq!(by_id[&2]["result"]["isError"], false);
        }

        // Blocked / out-of-profile tool returns clean isError: true rejection.
        assert_eq!(by_id[&3]["result"]["isError"], true);
    }

    // Legacy unprefixed names and canonical `broomie_*` aliases work identically under `core` & `recovery`.
    let core_opts = McpExecutionOptions {
        profile: McpProfile::Core,
        ..Default::default()
    };
    for (idx, name) in [
        TOOL_FIND_LARGE_FILES,
        TOOL_ALIAS_FIND_LARGE_FILES,
        TOOL_SCAN_OPTIMIZATIONS,
        TOOL_ALIAS_SCAN_OPTIMIZATIONS,
    ]
    .iter()
    .enumerate()
    {
        let req = json!({
            "jsonrpc": "2.0",
            "id": 10 + idx,
            "method": "tools/call",
            "params": { "name": name, "arguments": {} }
        })
        .to_string();
        let resp: Value = serde_json::from_str(
            &handle_json_rpc_line_with_options(&req, &backend, &core_opts)
                .await
                .expect("resp"),
        )
        .expect("json");
        assert_eq!(resp["result"]["isError"], false, "{name} failed: {resp}");
    }

    // Calling recovery-only `scan_broken_files` or `broomie_scan_broken_files` in `core` is rejected.
    for name in [TOOL_SCAN_BROKEN_FILES, TOOL_ALIAS_SCAN_BROKEN_FILES] {
        let req = json!({
            "jsonrpc": "2.0",
            "id": 99,
            "method": "tools/call",
            "params": { "name": name, "arguments": {} }
        })
        .to_string();
        let resp: Value = serde_json::from_str(
            &handle_json_rpc_line_with_options(&req, &backend, &core_opts)
                .await
                .expect("resp"),
        )
        .expect("json");
        assert_eq!(resp["result"]["isError"], true);
    }
}

#[tokio::test]
async fn streamable_http_enforces_active_profile_filtering() {
    let backend: Arc<dyn CoreBackend> = Arc::new(MockCoreBackend::new());
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local addr");

    let mut cfg = StreamableHttpConfig::with_token(addr, "profile-test-token", Vec::new())
        .expect("http config");
    cfg.server_options.execution.profile = McpProfile::Security;

    let shutdown = CancellationToken::new();
    let srv_shutdown = shutdown.clone();
    let server_task = tokio::spawn(async move {
        serve_streamable_http_on_listener(listener, backend, cfg, srv_shutdown)
            .await
            .expect("serve http");
    });

    async fn http_post(
        addr: std::net::SocketAddr,
        session: Option<&str>,
        body: &str,
    ) -> (Option<String>, Value) {
        let mut stream = TcpStream::connect(addr).await.expect("connect");
        let sess_hdr = session
            .map(|s| format!("Mcp-Session-Id: {s}\r\n"))
            .unwrap_or_default();
        let req = format!(
            "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer profile-test-token\r\nAccept: application/json\r\nContent-Type: application/json\r\n{sess_hdr}Content-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            body
        );
        stream.write_all(req.as_bytes()).await.expect("write");
        let mut raw = Vec::new();
        stream.read_to_end(&mut raw).await.expect("read");
        let text = String::from_utf8(raw).expect("utf8");
        let (head, body_part) = text.split_once("\r\n\r\n").expect("http split");
        let sid = head.lines().find_map(|l| {
            let (k, v) = l.split_once(':')?;
            if k.eq_ignore_ascii_case("Mcp-Session-Id") {
                Some(v.trim().to_string())
            } else {
                None
            }
        });
        let val: Value = serde_json::from_str(body_part).expect("json body");
        (sid, val)
    }

    let init_body = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": MCP_PROTOCOL_VERSION,
            "capabilities": {},
            "clientInfo": { "name": "test", "version": "1.0" }
        }
    })
    .to_string();
    let (sid_opt, _) = http_post(addr, None, &init_body).await;
    let sid = sid_opt.expect("session id");

    let list_body = json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/list" }).to_string();
    let (_, list_val) = http_post(addr, Some(&sid), &list_body).await;
    let tools = list_val["result"]["tools"].as_array().expect("tools array");
    assert_eq!(tools.len(), 14);
    assert!(tools.iter().any(|t| t["name"] == TOOL_SCAN_PUP));
    assert!(tools.iter().any(|t| t["name"] == TOOL_LIST_STARTUP));
    assert!(tools.iter().any(|t| t["name"] == TOOL_AUDIT_PERSISTENCE));
    assert!(!tools.iter().any(|t| t["name"] == TOOL_SYSTEM_HEALTH));

    // Calling out-of-profile tool returns clean error over Streamable HTTP.
    let blocked_body = json!({
        "jsonrpc": "2.0",
        "id": 3,
        "method": "tools/call",
        "params": { "name": TOOL_SYSTEM_HEALTH, "arguments": {} }
    })
    .to_string();
    let (_, blocked_val) = http_post(addr, Some(&sid), &blocked_body).await;
    assert_eq!(blocked_val["result"]["isError"], true);

    // Calling in-profile tool succeeds.
    let allowed_body = json!({
        "jsonrpc": "2.0",
        "id": 4,
        "method": "tools/call",
        "params": { "name": TOOL_SCAN_PUP, "arguments": {} }
    })
    .to_string();
    let (_, allowed_val) = http_post(addr, Some(&sid), &allowed_body).await;
    assert_eq!(allowed_val["result"]["isError"], false);

    shutdown.cancel();
    server_task.await.expect("server join");
}

#[tokio::test]
async fn six_new_read_only_tools_write_zero_bytes_and_explain_entity_is_strictly_offline() {
    let tmp = TempDir::new().expect("tempdir");
    let home = tmp.path().join("home");
    std::fs::create_dir_all(home.join("Downloads")).expect("mkdir downloads");
    std::fs::write(home.join("Downloads/sample.txt"), b"hello").expect("write sample");

    let paths = StandardPaths::for_home(home.clone());
    let before = snapshot_tree_no_shm_wal(tmp.path());

    let backend: Arc<dyn CoreBackend> =
        Arc::new(RealCoreBackend::new_read_only_with_paths(paths).expect("ro backend"));
    let opts = McpExecutionOptions::default();

    let pid = std::process::id();
    for (idx, (tool, args)) in [
        (TOOL_LIST_STARTUP, json!({ "limit": 20, "offset": 0 })),
        (
            TOOL_SAMPLE_SOCKETS,
            json!({ "include_network_context": true, "limit": 20 }),
        ),
        (
            TOOL_SAMPLE_SLEEP_BLOCKERS,
            json!({ "limit": 20, "offset": 0 }),
        ),
        (TOOL_INSPECT_PROCESS, json!({ "pid": pid })),
        (
            TOOL_EXPLAIN_ENTITY,
            json!({ "kind": "process", "identifier": "cargo" }),
        ),
        (
            TOOL_SCAN_PUP,
            json!({ "custom_roots": [home.join("Downloads").to_string_lossy()], "limit": 20 }),
        ),
    ]
    .into_iter()
    .enumerate()
    {
        let req = json!({
            "jsonrpc": "2.0",
            "id": 100 + idx,
            "method": "tools/call",
            "params": { "name": tool, "arguments": args }
        })
        .to_string();
        let resp: Value = serde_json::from_str(
            &handle_json_rpc_line_with_options(&req, &backend, &opts)
                .await
                .expect("resp"),
        )
        .expect("json");
        assert_eq!(resp["result"]["isError"], false, "{tool} failed: {resp}");
        if tool == TOOL_EXPLAIN_ENTITY {
            assert_eq!(resp["result"]["structuredContent"]["used_network"], false);
        }
    }

    // broomie_explain_entity MUST reject `use_ai_fallback` with -32602 (`additionalProperties: false`).
    let bad_explain = json!({
        "jsonrpc": "2.0",
        "id": 200,
        "method": "tools/call",
        "params": {
            "name": TOOL_EXPLAIN_ENTITY,
            "arguments": {
                "kind": "process",
                "identifier": "cargo",
                "use_ai_fallback": true
            }
        }
    })
    .to_string();
    let bad_resp: Value = serde_json::from_str(
        &handle_json_rpc_line_with_options(&bad_explain, &backend, &opts)
            .await
            .expect("resp"),
    )
    .expect("json");
    assert_eq!(bad_resp["error"]["code"], error_codes::INVALID_PARAMS);

    drop(backend);
    let after = snapshot_tree_no_shm_wal(tmp.path());
    assert_eq!(
        before, after,
        "6 new read-only MCP tools must write 0 bytes to disk"
    );
}
