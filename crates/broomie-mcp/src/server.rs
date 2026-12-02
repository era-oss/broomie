use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use broomie_core::CoreBackend;
use serde_json::{Map, Value, json};
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use crate::error::McpError;
use crate::protocol::{CallToolResult, JsonRpcResponse, MCP_PROTOCOL_VERSION, error_codes};
use crate::tools::{call_tool_rpc_cancellable, list_tools};

/// Maximum byte length accepted for a single incoming JSON-RPC line (2 MiB).
pub const MAX_JSON_RPC_LINE_BYTES: usize = 2 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum RequestIdKey {
    Str(String),
    Int(i64),
    Uint(u64),
}

impl RequestIdKey {
    fn from_value(val: &Value) -> Option<Self> {
        match val {
            Value::String(s) => Some(Self::Str(s.clone())),
            Value::Number(n) => {
                if let Some(i) = n.as_i64() {
                    Some(Self::Int(i))
                } else {
                    n.as_u64().map(Self::Uint)
                }
            }
            _ => None,
        }
    }
}

struct ToolCallTask {
    id: Value,
    id_key: RequestIdKey,
    name: String,
    arguments: Map<String, Value>,
    cancel: CancellationToken,
}

enum BoundedLine {
    Bytes(Vec<u8>),
    TooLarge,
}

enum ParsedRequest {
    ImmediateResponse(String),
    CancelNotification(Option<RequestIdKey>),
    NoopNotification,
    ToolCall {
        id: Value,
        id_key: RequestIdKey,
        name: String,
        arguments: Map<String, Value>,
    },
}

/// Runs the safe, read-only MCP server over process stdin/stdout using newline-delimited JSON-RPC 2.0.
///
/// Logs never go to stdout; only valid JSON-RPC 2.0 responses are written to stdout and flushed.
pub async fn run_stdio_server(backend: Arc<dyn CoreBackend>) -> Result<(), McpError> {
    let stdin = tokio::io::stdin();
    let stdout = tokio::io::stdout();
    run_reader_writer(stdin, stdout, backend).await
}

/// Runs the newline-delimited JSON-RPC 2.0 loop over arbitrary async `reader` and `writer` streams.
pub async fn run_reader_writer<R, W>(
    reader: R,
    mut writer: W,
    backend: Arc<dyn CoreBackend>,
) -> Result<(), McpError>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut buf_reader = BufReader::new(reader);
    let in_flight: Arc<Mutex<HashMap<RequestIdKey, CancellationToken>>> =
        Arc::new(Mutex::new(HashMap::new()));
    let (tools_tx, mut tools_rx) = mpsc::channel::<ToolCallTask>(64);
    let (resp_tx, mut resp_rx) = mpsc::channel::<String>(64);

    let worker_backend = Arc::clone(&backend);
    let worker_in_flight = Arc::clone(&in_flight);
    tokio::spawn(async move {
        while let Some(task) = tools_rx.recv().await {
            let outcome = call_tool_rpc_cancellable(
                &task.name,
                task.arguments,
                &worker_backend,
                task.cancel.clone(),
            )
            .await;
            if let Ok(mut guard) = worker_in_flight.lock() {
                guard.remove(&task.id_key);
            }
            let rpc_resp = tool_outcome_to_rpc_response(task.id, outcome);
            if let Some(line) = rpc_resp.to_json_line()
                && resp_tx.send(line).await.is_err()
            {
                break;
            }
        }
    });

    let mut tools_tx_opt = Some(tools_tx);
    let mut eof_reached = false;

    loop {
        tokio::select! {
            maybe_resp = resp_rx.recv() => {
                match maybe_resp {
                    Some(resp_line) => {
                        write_response_line(&mut writer, &resp_line).await?;
                    }
                    None => break,
                }
            }
            read_res = read_bounded_line(&mut buf_reader, MAX_JSON_RPC_LINE_BYTES), if !eof_reached => {
                match read_res? {
                    None => {
                        eof_reached = true;
                        tools_tx_opt.take();
                    }
                    Some(BoundedLine::TooLarge) => {
                        if let Some(err_line) = JsonRpcResponse::error(
                            Value::Null,
                            error_codes::PARSE_ERROR,
                            "Parse error: frame exceeds maximum line size",
                            None,
                        )
                        .to_json_line()
                        {
                            write_response_line(&mut writer, &err_line).await?;
                        }
                    }
                    Some(BoundedLine::Bytes(bytes)) => {
                        let Ok(line) = String::from_utf8(bytes) else {
                            if let Some(err_line) = JsonRpcResponse::error(
                                Value::Null,
                                error_codes::PARSE_ERROR,
                                "Parse error: invalid UTF-8",
                                None,
                            )
                            .to_json_line()
                            {
                                write_response_line(&mut writer, &err_line).await?;
                            }
                            continue;
                        };
                        if line.trim().is_empty() {
                            continue;
                        }
                        tracing::debug!(bytes = line.len(), "received MCP JSON-RPC line");
                        match parse_and_route(&line) {
                            ParsedRequest::ImmediateResponse(resp_line) => {
                                write_response_line(&mut writer, &resp_line).await?;
                            }
                            ParsedRequest::NoopNotification => {}
                            ParsedRequest::CancelNotification(maybe_key) => {
                                if let Some(key) = maybe_key
                                    && let Ok(guard) = in_flight.lock()
                                    && let Some(token) = guard.get(&key)
                                {
                                    token.cancel();
                                }
                            }
                            ParsedRequest::ToolCall {
                                id,
                                id_key,
                                name,
                                arguments,
                            } => {
                                let cancel = CancellationToken::new();
                                if let Ok(mut guard) = in_flight.lock() {
                                    guard.insert(id_key.clone(), cancel.clone());
                                }
                                if let Some(tx) = &tools_tx_opt {
                                    let task = ToolCallTask {
                                        id,
                                        id_key,
                                        name,
                                        arguments,
                                        cancel,
                                    };
                                    if tx.send(task).await.is_err() {
                                        break;
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    Ok(())
}

async fn write_response_line<W: AsyncWrite + Unpin>(
    writer: &mut W,
    response: &str,
) -> Result<(), McpError> {
    writer.write_all(response.as_bytes()).await?;
    writer.write_all(b"\n").await?;
    writer.flush().await?;
    Ok(())
}

async fn read_bounded_line<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    max_bytes: usize,
) -> Result<Option<BoundedLine>, std::io::Error> {
    let mut buf = Vec::new();
    let mut oversized = false;

    loop {
        let chunk = reader.fill_buf().await?;
        if chunk.is_empty() {
            if oversized {
                return Ok(Some(BoundedLine::TooLarge));
            }
            if buf.is_empty() {
                return Ok(None);
            }
            if buf.ends_with(b"\r") {
                buf.pop();
            }
            return Ok(Some(BoundedLine::Bytes(buf)));
        }

        if let Some(nl_idx) = chunk.iter().position(|&b| b == b'\n') {
            if !oversized && buf.len() + nl_idx <= max_bytes {
                buf.extend_from_slice(&chunk[..nl_idx]);
                if buf.ends_with(b"\r") {
                    buf.pop();
                }
                reader.consume(nl_idx + 1);
                return Ok(Some(BoundedLine::Bytes(buf)));
            }
            reader.consume(nl_idx + 1);
            return Ok(Some(BoundedLine::TooLarge));
        }

        if !oversized {
            if buf.len() + chunk.len() > max_bytes {
                oversized = true;
                buf.clear();
                buf.shrink_to_fit();
            } else {
                buf.extend_from_slice(chunk);
            }
        }
        let consumed = chunk.len();
        reader.consume(consumed);
    }
}

/// Processes a single JSON-RPC 2.0 request or notification line and returns an optional JSON response.
///
/// Returns `None` for notifications (such as `notifications/initialized` or any valid request omitting `id`).
pub async fn handle_json_rpc_line(line: &str, backend: &Arc<dyn CoreBackend>) -> Option<String> {
    match parse_and_route(line) {
        ParsedRequest::ImmediateResponse(resp) => Some(resp),
        ParsedRequest::CancelNotification(_) | ParsedRequest::NoopNotification => None,
        ParsedRequest::ToolCall {
            id,
            name,
            arguments,
            ..
        } => {
            let outcome =
                call_tool_rpc_cancellable(&name, arguments, backend, CancellationToken::new())
                    .await;
            tool_outcome_to_rpc_response(id, outcome).to_json_line()
        }
    }
}

fn tool_outcome_to_rpc_response(
    id: Value,
    outcome: Result<CallToolResult, McpError>,
) -> JsonRpcResponse {
    let call_result = match outcome {
        Ok(res) => res,
        Err(McpError::InvalidParams(msg)) => {
            return JsonRpcResponse::error(id, error_codes::INVALID_PARAMS, msg, None);
        }
        Err(err) => CallToolResult::err_message(err.to_string()),
    };
    match serde_json::to_value(call_result) {
        Ok(val) => JsonRpcResponse::success(id, val),
        Err(err) => JsonRpcResponse::error(
            id,
            error_codes::INTERNAL_ERROR,
            "Failed to serialize tool result",
            Some(Value::String(err.to_string())),
        ),
    }
}

fn parse_and_route(line: &str) -> ParsedRequest {
    let parsed: Value = match serde_json::from_str(line) {
        Ok(val) => val,
        Err(err) => {
            return response_or_noop(JsonRpcResponse::error(
                Value::Null,
                error_codes::PARSE_ERROR,
                "Parse error",
                Some(Value::String(err.to_string())),
            ));
        }
    };

    let Some(obj) = parsed.as_object() else {
        return response_or_noop(JsonRpcResponse::error(
            Value::Null,
            error_codes::INVALID_REQUEST,
            "Invalid Request: expected JSON object",
            None,
        ));
    };

    let raw_id = obj.get("id");
    let has_id = raw_id.is_some();
    let id_for_error = raw_id
        .filter(|v| is_valid_id(v))
        .cloned()
        .unwrap_or(Value::Null);

    if let Some(id_val) = raw_id
        && !is_valid_id(id_val)
    {
        return response_or_noop(JsonRpcResponse::error(
            Value::Null,
            error_codes::INVALID_REQUEST,
            "Invalid Request: id must be a string or integer",
            None,
        ));
    }

    let valid_version = obj
        .get("jsonrpc")
        .and_then(Value::as_str)
        .is_some_and(|v| v == "2.0");
    if !valid_version {
        return response_or_noop(JsonRpcResponse::error(
            id_for_error,
            error_codes::INVALID_REQUEST,
            "Invalid Request: jsonrpc must be \"2.0\"",
            None,
        ));
    }

    let Some(method) = obj.get("method").and_then(Value::as_str) else {
        return response_or_noop(JsonRpcResponse::error(
            id_for_error,
            error_codes::INVALID_REQUEST,
            "Invalid Request: missing or non-string method",
            None,
        ));
    };

    if !has_id {
        if method == "notifications/cancelled" {
            let cancel_key = obj
                .get("params")
                .and_then(Value::as_object)
                .and_then(|p| p.get("requestId"))
                .and_then(RequestIdKey::from_value);
            return ParsedRequest::CancelNotification(cancel_key);
        }
        return ParsedRequest::NoopNotification;
    }

    if method.starts_with("notifications/") {
        return response_or_noop(JsonRpcResponse::error(
            id_for_error,
            error_codes::INVALID_REQUEST,
            "Invalid Request: notifications must not include id",
            None,
        ));
    }

    let id = raw_id.cloned().unwrap_or(Value::Null);
    let Some(id_key) = RequestIdKey::from_value(&id) else {
        return response_or_noop(JsonRpcResponse::error(
            Value::Null,
            error_codes::INVALID_REQUEST,
            "Invalid Request: id must be a string or integer",
            None,
        ));
    };
    let params = obj.get("params");

    match method {
        "initialize" => response_or_noop(JsonRpcResponse::success(
            id,
            json!({
                "protocolVersion": MCP_PROTOCOL_VERSION,
                "capabilities": {
                    "tools": {}
                },
                "serverInfo": {
                    "name": "broomie",
                    "version": env!("CARGO_PKG_VERSION")
                }
            }),
        )),
        "ping" => response_or_noop(JsonRpcResponse::success(id, json!({}))),
        "tools/list" => response_or_noop(JsonRpcResponse::success(
            id,
            json!({
                "tools": list_tools()
            }),
        )),
        "tools/call" => {
            let Some(params_obj) = params.and_then(Value::as_object) else {
                return response_or_noop(JsonRpcResponse::error(
                    id,
                    error_codes::INVALID_PARAMS,
                    "Invalid params: expected object with 'name'",
                    None,
                ));
            };

            let Some(tool_name) = params_obj.get("name").and_then(Value::as_str) else {
                return response_or_noop(JsonRpcResponse::error(
                    id,
                    error_codes::INVALID_PARAMS,
                    "Invalid params: missing or non-string 'name'",
                    None,
                ));
            };

            let arguments: Map<String, Value> = match params_obj.get("arguments") {
                None | Some(Value::Null) => Map::new(),
                Some(Value::Object(map)) => map.clone(),
                Some(_) => {
                    return response_or_noop(JsonRpcResponse::error(
                        id,
                        error_codes::INVALID_PARAMS,
                        "Invalid params: 'arguments' must be an object",
                        None,
                    ));
                }
            };

            ParsedRequest::ToolCall {
                id,
                id_key,
                name: tool_name.to_string(),
                arguments,
            }
        }
        other => response_or_noop(JsonRpcResponse::error(
            id,
            error_codes::METHOD_NOT_FOUND,
            format!("Method not found: {other}"),
            None,
        )),
    }
}

fn response_or_noop(resp: JsonRpcResponse) -> ParsedRequest {
    match resp.to_json_line() {
        Some(line) => ParsedRequest::ImmediateResponse(line),
        None => ParsedRequest::NoopNotification,
    }
}

fn is_valid_id(val: &Value) -> bool {
    match val {
        Value::String(_) => true,
        Value::Number(n) => n.is_i64() || n.is_u64(),
        _ => false,
    }
}
