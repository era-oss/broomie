use std::io::Cursor;
use std::sync::{Arc, OnceLock};

use broomie_core::{CoreBackend, MockCoreBackend};
use broomie_mcp::{
    CallToolResult, JsonRpcResponse, error_codes, handle_json_rpc_line, run_reader_writer,
};
use proptest::prelude::*;
use proptest::test_runner::Config as ProptestConfig;
use serde_json::{Value, json};
use tokio::runtime::Runtime;

fn fast_config() -> ProptestConfig {
    ProptestConfig {
        cases: 64,
        failure_persistence: None,
        ..ProptestConfig::default()
    }
}

struct McpTestHarness {
    rt: Runtime,
    backend: Arc<dyn CoreBackend>,
}

fn harness() -> &'static McpTestHarness {
    static HARNESS: OnceLock<McpTestHarness> = OnceLock::new();
    HARNESS.get_or_init(|| {
        let Ok(rt) = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
        else {
            panic!("failed to build tokio current_thread runtime for MCP proptest");
        };
        let backend: Arc<dyn CoreBackend> = Arc::new(MockCoreBackend::new());
        McpTestHarness { rt, backend }
    })
}

proptest! {
    #![proptest_config(fast_config())]

    #[test]
    fn arbitrary_bytes_never_panic_mcp_framing_or_line_router(
        data in prop::collection::vec(any::<u8>(), 0..512),
    ) {
        let h = harness();
        h.rt.block_on(async {
            let mut out = Vec::new();
            let res = run_reader_writer(Cursor::new(&data), &mut out, Arc::clone(&h.backend)).await;
            prop_assert!(res.is_ok(), "run_reader_writer must handle arbitrary bytes without Err: {res:?}");

            // Every emitted response line must be valid single-line JSON-RPC 2.0.
            let out_str = String::from_utf8_lossy(&out);
            for line in out_str.lines() {
                if line.trim().is_empty() {
                    continue;
                }
                let parsed: Result<JsonRpcResponse, _> = serde_json::from_str(line);
                prop_assert!(parsed.is_ok(), "emitted non-JSON-RPC line: {line}");
                if let Ok(resp) = parsed {
                    prop_assert_eq!(resp.jsonrpc, "2.0");
                }
            }

            if let Ok(text) = std::str::from_utf8(&data) {
                let maybe_line = handle_json_rpc_line(text, &h.backend).await;
                if let Some(resp_line) = maybe_line {
                    prop_assert!(!resp_line.contains('\n'));
                    let parsed: Result<JsonRpcResponse, _> = serde_json::from_str(&resp_line);
                    prop_assert!(parsed.is_ok());
                }
            }
            Ok(())
        })?;
    }

    #[test]
    fn jsonrpc_ping_and_unknown_methods_preserve_id_and_protocol_codes(
        str_id in "[A-Za-z0-9_.:-]{1,24}",
        int_id in -1_000_000i64..1_000_000i64,
        use_str_id in any::<bool>(),
        unknown_method in "[a-z]{3,10}/[a-z]{3,10}",
    ) {
        let h = harness();
        let id = if use_str_id {
            Value::String(str_id)
        } else {
            json!(int_id)
        };

        h.rt.block_on(async {
            // Ping round-trip preserves id.
            let ping_req = json!({
                "jsonrpc": "2.0",
                "id": id,
                "method": "ping",
            })
            .to_string();
            let Some(ping_line) = handle_json_rpc_line(&ping_req, &h.backend).await else {
                prop_assert!(false, "ping with id must return a response");
                unreachable!();
            };
            let ping_resp: JsonRpcResponse = serde_json::from_str(&ping_line)
                .map_err(|e| TestCaseError::fail(format!("bad ping JSON: {e}")))?;
            prop_assert_eq!(ping_resp.id, id.clone());
            prop_assert!(ping_resp.error.is_none());
            prop_assert!(ping_resp.result.is_some());

            // Unknown method returns METHOD_NOT_FOUND (-32601) with matching id.
            let unknown_req = json!({
                "jsonrpc": "2.0",
                "id": id,
                "method": unknown_method,
            })
            .to_string();
            let Some(unk_line) = handle_json_rpc_line(&unknown_req, &h.backend).await else {
                prop_assert!(false, "unknown method with id must return an error response");
                unreachable!();
            };
            let unk_resp: JsonRpcResponse = serde_json::from_str(&unk_line)
                .map_err(|e| TestCaseError::fail(format!("bad unknown JSON: {e}")))?;
            prop_assert_eq!(unk_resp.id, id.clone());
            let Some(err) = unk_resp.error else {
                prop_assert!(false, "expected JsonRpcError for unknown method");
                unreachable!();
            };
            prop_assert_eq!(err.code, error_codes::METHOD_NOT_FOUND);

            // Notification without id produces None; notification with id produces INVALID_REQUEST (-32600).
            let notif = json!({
                "jsonrpc": "2.0",
                "method": "notifications/initialized",
            })
            .to_string();
            prop_assert!(handle_json_rpc_line(&notif, &h.backend).await.is_none());

            let bad_notif = json!({
                "jsonrpc": "2.0",
                "id": id,
                "method": "notifications/initialized",
            })
            .to_string();
            let Some(bad_notif_line) = handle_json_rpc_line(&bad_notif, &h.backend).await else {
                prop_assert!(false, "notification with id must return INVALID_REQUEST");
                unreachable!();
            };
            let bad_notif_resp: JsonRpcResponse = serde_json::from_str(&bad_notif_line)
                .map_err(|e| TestCaseError::fail(format!("bad notif JSON: {e}")))?;
            prop_assert_eq!(
                bad_notif_resp.error.map(|e| e.code),
                Some(error_codes::INVALID_REQUEST)
            );
            Ok(())
        })?;
    }

    #[test]
    fn call_tool_result_serializes_single_line_json_for_arbitrary_strings(msg in ".*") {
        let err = CallToolResult::err_message(msg.clone());
        prop_assert!(err.is_error);
        let resp = JsonRpcResponse::success(json!(1), serde_json::to_value(err).unwrap_or(Value::Null));
        let Some(line) = resp.to_json_line() else {
            prop_assert!(false, "JsonRpcResponse::to_json_line must succeed");
            unreachable!();
        };
        prop_assert!(!line.contains('\n'));
        prop_assert!(!line.contains('\r'));

        let ok = CallToolResult::ok_json(&json!({ "msg": msg }));
        prop_assert!(ok.is_ok());
    }
}
