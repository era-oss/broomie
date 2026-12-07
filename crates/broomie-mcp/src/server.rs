use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex};

use broomie_core::CoreBackend;
use serde_json::{Map, Value, json};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::sync::mpsc;
use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;

use crate::error::McpError;
use crate::protocol::{CallToolResult, JsonRpcResponse, MCP_PROTOCOL_VERSION, error_codes};
use crate::tools::{call_tool_rpc_cancellable, list_tools};

/// Maximum byte length accepted for a single incoming JSON-RPC line (2 MiB).
pub const MAX_JSON_RPC_LINE_BYTES: usize = 2 * 1024 * 1024;
const WORKER_QUEUE_CAPACITY: usize = 64;
const RESPONSE_QUEUE_CAPACITY: usize = 64;
const MAX_PENDING_PIPELINED: usize = 4096;
const MAX_CONCURRENT_TOOL_CALLS: usize = 8;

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

struct InFlightEntry {
    invocation_id: u64,
    token: CancellationToken,
}

struct ToolCallTask {
    id: Value,
    id_key: RequestIdKey,
    invocation_id: u64,
    name: String,
    arguments: Map<String, Value>,
    cancel: CancellationToken,
}

#[derive(Debug)]
enum BoundedLine {
    Bytes(Vec<u8>),
    TooLarge,
}

/// Cancel-safe bounded line reader that retains partial-line state across `tokio::select!` drops.
struct BoundedLineReader<R> {
    reader: BufReader<R>,
    max_bytes: usize,
    line_buf: Vec<u8>,
    oversized: bool,
}

impl<R: AsyncRead + Unpin> BoundedLineReader<R> {
    fn new(reader: R, max_bytes: usize) -> Self {
        Self {
            reader: BufReader::new(reader),
            max_bytes,
            line_buf: Vec::new(),
            oversized: false,
        }
    }

    async fn read_line(&mut self) -> Result<Option<BoundedLine>, std::io::Error> {
        loop {
            let chunk = self.reader.fill_buf().await?;
            if chunk.is_empty() {
                let was_oversized = std::mem::take(&mut self.oversized);
                let mut buf = std::mem::take(&mut self.line_buf);
                if was_oversized {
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
                let was_oversized = std::mem::take(&mut self.oversized);
                let mut buf = std::mem::take(&mut self.line_buf);
                if !was_oversized && buf.len() + nl_idx <= self.max_bytes {
                    buf.extend_from_slice(&chunk[..nl_idx]);
                    if buf.ends_with(b"\r") {
                        buf.pop();
                    }
                    self.reader.consume(nl_idx + 1);
                    return Ok(Some(BoundedLine::Bytes(buf)));
                }
                self.reader.consume(nl_idx + 1);
                return Ok(Some(BoundedLine::TooLarge));
            }

            if !self.oversized {
                if self.line_buf.len() + chunk.len() > self.max_bytes {
                    self.oversized = true;
                    self.line_buf.clear();
                    self.line_buf.shrink_to_fit();
                } else {
                    self.line_buf.extend_from_slice(chunk);
                }
            }
            let consumed = chunk.len();
            self.reader.consume(consumed);
        }
    }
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
    let in_flight: Arc<Mutex<HashMap<RequestIdKey, Vec<InFlightEntry>>>> =
        Arc::new(Mutex::new(HashMap::new()));
    let (tools_tx, mut tools_rx) = mpsc::channel::<ToolCallTask>(WORKER_QUEUE_CAPACITY);
    let (resp_tx, mut resp_rx) = mpsc::channel::<String>(RESPONSE_QUEUE_CAPACITY);

    let worker_backend = Arc::clone(&backend);
    let worker_in_flight = Arc::clone(&in_flight);
    let worker_resp_tx = resp_tx.clone();
    let worker_handle = tokio::spawn(async move {
        let semaphore = Arc::new(tokio::sync::Semaphore::new(MAX_CONCURRENT_TOOL_CALLS));
        let mut join_set = JoinSet::new();
        let mut rx_closed = false;

        loop {
            if rx_closed && join_set.is_empty() {
                break;
            }

            tokio::select! {
                maybe_task = tools_rx.recv(), if !rx_closed => {
                    match maybe_task {
                        Some(task) => {
                            let Ok(permit) = Arc::clone(&semaphore).acquire_owned().await else {
                                remove_in_flight(&worker_in_flight, &task.id_key, task.invocation_id);
                                break;
                            };
                            let backend = Arc::clone(&worker_backend);
                            let in_flight = Arc::clone(&worker_in_flight);
                            let resp_tx = worker_resp_tx.clone();
                            join_set.spawn(async move {
                                let _permit = permit;
                                let outcome = call_tool_rpc_cancellable(
                                    &task.name,
                                    task.arguments,
                                    &backend,
                                    task.cancel.clone(),
                                )
                                .await;
                                remove_in_flight(&in_flight, &task.id_key, task.invocation_id);
                                let rpc_resp = tool_outcome_to_rpc_response(task.id, outcome);
                                if let Some(line) = rpc_resp.to_json_line()
                                    && let Err(err) = resp_tx.send(line).await
                                {
                                    tracing::debug!(%err, "MCP response channel closed before sending tool result");
                                }
                            });
                        }
                        None => {
                            rx_closed = true;
                        }
                    }
                }
                Some(join_res) = join_set.join_next(), if !join_set.is_empty() => {
                    if let Err(err) = join_res {
                        tracing::warn!(%err, "MCP tool worker task terminated unexpectedly");
                    }
                }
            }
        }
    });

    let mut line_reader = BoundedLineReader::new(reader, MAX_JSON_RPC_LINE_BYTES);
    let mut tools_tx_opt = Some(tools_tx);
    let mut resp_tx_opt = Some(resp_tx);
    let mut pending_tasks: VecDeque<ToolCallTask> = VecDeque::new();
    let mut pending_responses: VecDeque<String> = VecDeque::new();
    let mut next_invocation_id: u64 = 0;
    let mut eof_reached = false;

    let read_fut = async {
        loop {
            if eof_reached && pending_tasks.is_empty() && pending_responses.is_empty() {
                tools_tx_opt.take();
                resp_tx_opt.take();
                break;
            }

            tokio::select! {
                biased;
                maybe_permit = reserve_opt(resp_tx_opt.as_ref()), if !pending_responses.is_empty() => {
                    let Some(permit) = maybe_permit else {
                        break;
                    };
                    if let Some(resp_line) = pending_responses.pop_front() {
                        permit.send(resp_line);
                    }
                }
                maybe_permit = reserve_opt(tools_tx_opt.as_ref()), if !pending_tasks.is_empty() => {
                    let Some(permit) = maybe_permit else {
                        break;
                    };
                    if let Some(task) = pending_tasks.pop_front() {
                        permit.send(task);
                    }
                }
                read_res = line_reader.read_line(), if !eof_reached && (pending_tasks.len() + pending_responses.len() < MAX_PENDING_PIPELINED) => {
                    match read_res? {
                        None => {
                            eof_reached = true;
                        }
                        Some(BoundedLine::TooLarge) => {
                            if let Some(err_line) = parse_error_line("Parse error: frame exceeds maximum line size", None)
                                && !enqueue_bounded(err_line, &mut pending_responses, &resp_tx_opt)
                            {
                                break;
                            }
                        }
                        Some(BoundedLine::Bytes(bytes)) => {
                            let Ok(line) = String::from_utf8(bytes) else {
                                if let Some(err_line) = parse_error_line("Parse error: invalid UTF-8", None)
                                    && !enqueue_bounded(err_line, &mut pending_responses, &resp_tx_opt)
                                {
                                    break;
                                }
                                continue;
                            };
                            if line.trim().is_empty() {
                                continue;
                            }
                            tracing::debug!(bytes = line.len(), "received MCP JSON-RPC line");
                            match parse_and_route(&line) {
                                ParsedRequest::ImmediateResponse(resp_line) => {
                                    if !enqueue_bounded(resp_line, &mut pending_responses, &resp_tx_opt) {
                                        break;
                                    }
                                }
                                ParsedRequest::NoopNotification => {}
                                ParsedRequest::CancelNotification(maybe_key) => {
                                    if let Some(key) = maybe_key
                                        && let Ok(guard) = in_flight.lock()
                                        && let Some(entries) = guard.get(&key)
                                    {
                                        for entry in entries {
                                            entry.token.cancel();
                                        }
                                    }
                                }
                                ParsedRequest::ToolCall {
                                    id,
                                    id_key,
                                    name,
                                    arguments,
                                } => {
                                    next_invocation_id = next_invocation_id.wrapping_add(1);
                                    let invocation_id = next_invocation_id;
                                    let cancel = CancellationToken::new();
                                    if let Ok(mut guard) = in_flight.lock() {
                                        guard.entry(id_key.clone()).or_default().push(InFlightEntry {
                                            invocation_id,
                                            token: cancel.clone(),
                                        });
                                    }
                                    let task = ToolCallTask {
                                        id,
                                        id_key: id_key.clone(),
                                        invocation_id,
                                        name,
                                        arguments,
                                        cancel,
                                    };
                                    if !enqueue_bounded(task, &mut pending_tasks, &tools_tx_opt) {
                                        remove_in_flight(&in_flight, &id_key, invocation_id);
                                        break;
                                    }
                                }
                            }
                        }
                    }
                }
            }

            if eof_reached && pending_tasks.is_empty() {
                tools_tx_opt.take();
            }
            if eof_reached && pending_responses.is_empty() {
                resp_tx_opt.take();
            }
        }
        Ok::<(), McpError>(())
    };

    let write_fut = async {
        while let Some(resp_line) = resp_rx.recv().await {
            write_response_line(&mut writer, &resp_line).await?;
        }
        Ok::<(), McpError>(())
    };

    let io_res = tokio::try_join!(read_fut, write_fut);
    if io_res.is_err()
        && let Ok(guard) = in_flight.lock()
    {
        for entries in guard.values() {
            for entry in entries {
                entry.token.cancel();
            }
        }
    }
    io_res?;
    if let Err(err) = worker_handle.await {
        tracing::warn!(%err, "MCP tool worker task terminated unexpectedly");
    }

    Ok(())
}

async fn reserve_opt<T>(tx: Option<&mpsc::Sender<T>>) -> Option<mpsc::Permit<'_, T>> {
    match tx {
        Some(sender) => sender.reserve().await.ok(),
        None => std::future::pending().await,
    }
}

fn enqueue_bounded<T>(
    item: T,
    pending: &mut VecDeque<T>,
    tx_opt: &Option<mpsc::Sender<T>>,
) -> bool {
    let Some(tx) = tx_opt.as_ref() else {
        return false;
    };
    if pending.is_empty() {
        match tx.try_send(item) {
            Ok(()) => true,
            Err(mpsc::error::TrySendError::Full(item)) => {
                pending.push_back(item);
                true
            }
            Err(mpsc::error::TrySendError::Closed(_)) => false,
        }
    } else {
        pending.push_back(item);
        true
    }
}

fn remove_in_flight(
    in_flight: &Arc<Mutex<HashMap<RequestIdKey, Vec<InFlightEntry>>>>,
    id_key: &RequestIdKey,
    invocation_id: u64,
) {
    if let Ok(mut guard) = in_flight.lock()
        && let Some(entries) = guard.get_mut(id_key)
    {
        entries.retain(|entry| entry.invocation_id != invocation_id);
        if entries.is_empty() {
            guard.remove(id_key);
        }
    }
}

fn parse_error_line(message: &str, data: Option<Value>) -> Option<String> {
    JsonRpcResponse::error(Value::Null, error_codes::PARSE_ERROR, message, data).to_json_line()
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

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use tokio::io::AsyncWriteExt;

    use super::{BoundedLine, BoundedLineReader};

    #[tokio::test]
    async fn bounded_line_reader_is_cancel_safe_across_select_wakeups() {
        let (mut writer, reader) = tokio::io::duplex(256);
        let mut bounded = BoundedLineReader::new(reader, 128);

        if let Err(err) = writer.write_all(br#"{"jsonrpc":"2.0","#).await {
            panic!("write partial line: {err}");
        }
        if let Err(err) = writer.flush().await {
            panic!("flush partial line: {err}");
        }

        let cancelled = tokio::select! {
            () = tokio::time::sleep(Duration::from_millis(15)) => true,
            res = bounded.read_line() => {
                panic!("partial line should not resolve before newline: {res:?}");
            }
        };
        assert!(cancelled);

        if let Err(err) = writer.write_all(br#""id":1,"method":"ping"}"#).await {
            panic!("write remainder: {err}");
        }
        if let Err(err) = writer.write_all(b"\n").await {
            panic!("write newline: {err}");
        }
        if let Err(err) = writer.flush().await {
            panic!("flush remainder: {err}");
        }

        match bounded.read_line().await {
            Ok(Some(BoundedLine::Bytes(bytes))) => {
                assert_eq!(bytes, br#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#);
            }
            other => panic!("expected complete line after resume, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn bounded_line_reader_preserves_oversized_state_across_select_wakeups() {
        let (mut writer, reader) = tokio::io::duplex(256);
        let mut bounded = BoundedLineReader::new(reader, 16);

        if let Err(err) = writer.write_all(&[b'a'; 24]).await {
            panic!("write oversized prefix: {err}");
        }
        if let Err(err) = writer.flush().await {
            panic!("flush oversized prefix: {err}");
        }

        let cancelled = tokio::select! {
            () = tokio::time::sleep(Duration::from_millis(15)) => true,
            res = bounded.read_line() => {
                panic!("oversized prefix should wait for newline: {res:?}");
            }
        };
        assert!(cancelled);

        if let Err(err) = writer.write_all(b"bbbb\nok\n").await {
            panic!("write trailing bytes and next line: {err}");
        }
        if let Err(err) = writer.flush().await {
            panic!("flush trailing bytes: {err}");
        }

        match bounded.read_line().await {
            Ok(Some(BoundedLine::TooLarge)) => {}
            other => panic!("expected BoundedLine::TooLarge, got {other:?}"),
        }
        match bounded.read_line().await {
            Ok(Some(BoundedLine::Bytes(bytes))) => {
                assert_eq!(bytes, b"ok");
            }
            other => panic!("expected recovery on next line, got {other:?}"),
        }
    }
}
