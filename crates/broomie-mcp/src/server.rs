use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Instant;

use broomie_core::CoreBackend;
use serde::Serialize;
use serde_json::{Map, Value, json};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::sync::mpsc;
use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;

use crate::error::McpError;
use crate::prompts::{get_prompt, list_prompts};
use crate::protocol::{
    CallToolResult, JsonRpcResponse, ProgressToken, ReadResourceResult, error_codes,
    negotiate_protocol_version,
};
use crate::resources::{list_resource_templates, list_resources, read_resource};
use crate::tools::{
    McpExecutionOptions, McpProfile, McpProgressSink, cached_tools_for_profile,
    call_tool_rpc_cancellable_with_options_and_progress,
};

/// Maximum byte length accepted for a single incoming JSON-RPC line (2 MiB).
pub const MAX_JSON_RPC_LINE_BYTES: usize = 2 * 1024 * 1024;
/// Default per-client burst capacity for the MCP token-bucket rate limiter.
pub const DEFAULT_RATE_LIMIT_BURST: usize = 256;
/// Default sustained per-client request refill rate (requests per second).
pub const DEFAULT_RATE_LIMIT_PER_SEC: f64 = 120.0;
/// Environment variable overriding per-client rate-limiter burst capacity (`1..=10000`).
pub const ENV_MCP_RATE_LIMIT_BURST: &str = "BROOMIE_MCP_RATE_LIMIT_BURST";
/// Environment variable overriding per-client rate-limiter refill rate in requests/sec (`1..=10000`).
pub const ENV_MCP_RATE_LIMIT_RPS: &str = "BROOMIE_MCP_RATE_LIMIT_RPS";

const WORKER_QUEUE_CAPACITY: usize = 64;
const RESPONSE_QUEUE_CAPACITY: usize = 64;
const MAX_PENDING_PIPELINED: usize = 256;
const MAX_PENDING_QUEUE_BYTES: usize = 16 * 1024 * 1024;
pub(crate) const MAX_CONCURRENT_TOOL_CALLS: usize = 8;
const MAX_RATE_LIMIT_CONFIG: usize = 10_000;

/// Bounded per-client token-bucket rate-limit configuration.
#[derive(Debug, Clone, Copy)]
pub struct McpRateLimitConfig {
    /// Maximum immediate request burst allowed per client session.
    pub burst: usize,
    /// Sustained token refill rate in requests per second.
    pub requests_per_sec: f64,
}

impl Default for McpRateLimitConfig {
    fn default() -> Self {
        Self {
            burst: DEFAULT_RATE_LIMIT_BURST,
            requests_per_sec: DEFAULT_RATE_LIMIT_PER_SEC,
        }
    }
}

impl McpRateLimitConfig {
    /// Loads bounded rate-limit settings from environment variables.
    pub fn from_env() -> Self {
        let burst = std::env::var(ENV_MCP_RATE_LIMIT_BURST)
            .ok()
            .and_then(|raw| raw.trim().parse::<usize>().ok())
            .map_or(DEFAULT_RATE_LIMIT_BURST, |v| {
                v.clamp(1, MAX_RATE_LIMIT_CONFIG)
            });
        let requests_per_sec = std::env::var(ENV_MCP_RATE_LIMIT_RPS)
            .ok()
            .and_then(|raw| raw.trim().parse::<f64>().ok())
            .filter(|v| v.is_finite() && *v > 0.0)
            .map_or(DEFAULT_RATE_LIMIT_PER_SEC, |v| {
                v.clamp(1.0, MAX_RATE_LIMIT_CONFIG as f64)
            });
        Self {
            burst,
            requests_per_sec,
        }
    }
}

/// Execution and rate-limit configuration for the MCP stdio server loop.
#[derive(Debug, Clone, Default)]
pub struct McpServerOptions {
    /// Per-tool timeouts and path-jail settings.
    pub execution: McpExecutionOptions,
    /// Bounded per-client request rate limiter.
    pub rate_limit: McpRateLimitConfig,
}

impl McpServerOptions {
    /// Loads server options from process environment variables.
    pub fn from_env() -> Self {
        Self {
            execution: McpExecutionOptions::from_env(),
            rate_limit: McpRateLimitConfig::from_env(),
        }
    }
}

#[derive(Debug)]
pub(crate) struct TokenBucketRateLimiter {
    tokens: f64,
    capacity: f64,
    refill_per_sec: f64,
    last_refill: Instant,
}

impl TokenBucketRateLimiter {
    pub(crate) fn new(config: McpRateLimitConfig) -> Self {
        let capacity = config.burst.clamp(1, MAX_RATE_LIMIT_CONFIG) as f64;
        let refill_per_sec = config
            .requests_per_sec
            .clamp(0.1, MAX_RATE_LIMIT_CONFIG as f64);
        Self {
            tokens: capacity,
            capacity,
            refill_per_sec,
            last_refill: Instant::now(),
        }
    }

    pub(crate) fn try_acquire(&mut self) -> Result<(), u64> {
        let now = Instant::now();
        let elapsed = now
            .saturating_duration_since(self.last_refill)
            .as_secs_f64();
        if elapsed > 0.0 {
            self.tokens = (self.tokens + elapsed * self.refill_per_sec).min(self.capacity);
            self.last_refill = now;
        }
        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            Ok(())
        } else {
            let deficit = 1.0 - self.tokens;
            let retry_secs = deficit / self.refill_per_sec;
            let retry_ms = (retry_secs * 1000.0).ceil().max(1.0) as u64;
            Err(retry_ms)
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) enum RequestIdKey {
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

enum WorkerKind {
    ToolCall {
        name: String,
        arguments: Map<String, Value>,
        progress_token: Option<ProgressToken>,
    },
    ResourceRead {
        uri: String,
    },
}

struct WorkerTask {
    id: Value,
    id_key: RequestIdKey,
    invocation_id: u64,
    kind: WorkerKind,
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

pub(crate) enum ParsedRequest {
    ImmediateResponse(String),
    CancelNotification(Option<RequestIdKey>),
    NoopNotification,
    ToolCall {
        id: Value,
        id_key: RequestIdKey,
        name: String,
        arguments: Map<String, Value>,
        progress_token: Option<ProgressToken>,
    },
    ResourceRead {
        id: Value,
        id_key: RequestIdKey,
        uri: String,
    },
}

/// Runs the safe, read-only MCP server over process stdin/stdout using newline-delimited JSON-RPC 2.0.
///
/// Logs never go to stdout; only valid JSON-RPC 2.0 responses and `notifications/progress`
/// notifications are written to stdout and flushed.
pub async fn run_stdio_server(backend: Arc<dyn CoreBackend>) -> Result<(), McpError> {
    run_stdio_server_with_options(backend, McpServerOptions::from_env()).await
}

/// Runs the safe, read-only MCP server over process stdin/stdout with explicit server options.
pub async fn run_stdio_server_with_options(
    backend: Arc<dyn CoreBackend>,
    options: McpServerOptions,
) -> Result<(), McpError> {
    let stdin = tokio::io::stdin();
    let stdout = tokio::io::stdout();
    run_reader_writer_with_options(stdin, stdout, backend, options).await
}

/// Runs the newline-delimited JSON-RPC 2.0 loop over arbitrary async `reader` and `writer` streams.
pub async fn run_reader_writer<R, W>(
    reader: R,
    writer: W,
    backend: Arc<dyn CoreBackend>,
) -> Result<(), McpError>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    run_reader_writer_with_options(reader, writer, backend, McpServerOptions::from_env()).await
}

/// Runs the newline-delimited JSON-RPC 2.0 loop with explicit execution and rate-limit options.
pub async fn run_reader_writer_with_options<R, W>(
    reader: R,
    mut writer: W,
    backend: Arc<dyn CoreBackend>,
    options: McpServerOptions,
) -> Result<(), McpError>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let in_flight: Arc<Mutex<HashMap<RequestIdKey, Vec<InFlightEntry>>>> =
        Arc::new(Mutex::new(HashMap::new()));
    let (tools_tx, mut tools_rx) = mpsc::channel::<WorkerTask>(WORKER_QUEUE_CAPACITY);
    let (resp_tx, mut resp_rx) = mpsc::channel::<String>(RESPONSE_QUEUE_CAPACITY);

    let worker_backend = Arc::clone(&backend);
    let worker_in_flight = Arc::clone(&in_flight);
    let worker_resp_tx = resp_tx.clone();
    let exec_options = Arc::new(options.execution.clone());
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
                            let task_options = Arc::clone(&exec_options);
                            join_set.spawn(async move {
                                let _permit = permit;
                                let resp_line = match task.kind {
                                    WorkerKind::ToolCall {
                                        name,
                                        arguments,
                                        progress_token,
                                    } => {
                                        let progress = progress_token
                                            .map(|tok| McpProgressSink::new(resp_tx.clone(), tok));
                                        let outcome = Box::pin(
                                            call_tool_rpc_cancellable_with_options_and_progress(
                                                &name,
                                                arguments,
                                                &backend,
                                                task.cancel.clone(),
                                                &task_options,
                                                progress,
                                            ),
                                        )
                                        .await;
                                        tool_outcome_to_json_line(task.id, outcome)
                                    }
                                    WorkerKind::ResourceRead { uri } => {
                                        let outcome = Box::pin(read_resource(
                                            &uri,
                                            &backend,
                                            task.cancel.clone(),
                                            &task_options,
                                        ))
                                        .await;
                                        resource_outcome_to_json_line(task.id, outcome)
                                    }
                                };
                                remove_in_flight(&in_flight, &task.id_key, task.invocation_id);
                                if let Some(line) = resp_line
                                    && let Err(err) = resp_tx.send(line).await
                                {
                                    tracing::debug!(%err, "MCP response channel closed before sending result");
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
                        tracing::warn!(%err, "MCP worker task terminated unexpectedly");
                    }
                }
            }
        }
    });

    let mut line_reader = BoundedLineReader::new(reader, MAX_JSON_RPC_LINE_BYTES);
    let mut rate_limiter = TokenBucketRateLimiter::new(options.rate_limit);
    let mut tools_tx_opt = Some(tools_tx);
    let mut resp_tx_opt = Some(resp_tx);
    let mut pending_tasks: VecDeque<(WorkerTask, usize)> = VecDeque::new();
    let mut pending_responses: VecDeque<String> = VecDeque::new();
    let mut pending_bytes: usize = 0;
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
                        pending_bytes = pending_bytes.saturating_sub(resp_line.len());
                        permit.send(resp_line);
                    }
                }
                maybe_permit = reserve_opt(tools_tx_opt.as_ref()), if !pending_tasks.is_empty() => {
                    let Some(permit) = maybe_permit else {
                        break;
                    };
                    if let Some((task, task_bytes)) = pending_tasks.pop_front() {
                        pending_bytes = pending_bytes.saturating_sub(task_bytes);
                        permit.send(task);
                    }
                }
                read_res = line_reader.read_line(), if !eof_reached && (pending_tasks.len() + pending_responses.len() < MAX_PENDING_PIPELINED) && (pending_bytes < MAX_PENDING_QUEUE_BYTES) => {
                    match read_res? {
                        None => {
                            eof_reached = true;
                        }
                        Some(BoundedLine::TooLarge) => {
                            if let Some(err_line) = parse_error_line("Parse error: frame exceeds maximum line size", None)
                                && !enqueue_response(err_line, &mut pending_responses, &mut pending_bytes, &resp_tx_opt)
                            {
                                break;
                            }
                        }
                        Some(BoundedLine::Bytes(bytes)) => {
                            let Ok(line) = String::from_utf8(bytes) else {
                                if let Some(err_line) = parse_error_line("Parse error: invalid UTF-8", None)
                                    && !enqueue_response(err_line, &mut pending_responses, &mut pending_bytes, &resp_tx_opt)
                                {
                                    break;
                                }
                                continue;
                            };
                            if line.trim().is_empty() {
                                continue;
                            }
                            let line_bytes = line.len();
                            tracing::debug!(bytes = line_bytes, "received MCP JSON-RPC line");
                            match parse_and_route_with_profile(&line, options.execution.profile) {
                                ParsedRequest::ImmediateResponse(resp_line) => {
                                    if !enqueue_response(resp_line, &mut pending_responses, &mut pending_bytes, &resp_tx_opt) {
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
                                    progress_token,
                                } => {
                                    if let Err(retry_after_ms) = rate_limiter.try_acquire() {
                                        if let Some(err_line) = rate_limit_error_line(id, retry_after_ms)
                                            && !enqueue_response(err_line, &mut pending_responses, &mut pending_bytes, &resp_tx_opt)
                                        {
                                            break;
                                        }
                                        continue;
                                    }
                                    next_invocation_id = next_invocation_id.wrapping_add(1);
                                    let invocation_id = next_invocation_id;
                                    let cancel = CancellationToken::new();
                                    if let Ok(mut guard) = in_flight.lock() {
                                        guard.entry(id_key.clone()).or_default().push(InFlightEntry {
                                            invocation_id,
                                            token: cancel.clone(),
                                        });
                                    }
                                    let task = WorkerTask {
                                        id,
                                        id_key: id_key.clone(),
                                        invocation_id,
                                        kind: WorkerKind::ToolCall {
                                            name,
                                            arguments,
                                            progress_token,
                                        },
                                        cancel,
                                    };
                                    if !enqueue_task(task, line_bytes, &mut pending_tasks, &mut pending_bytes, &tools_tx_opt) {
                                        remove_in_flight(&in_flight, &id_key, invocation_id);
                                        break;
                                    }
                                }
                                ParsedRequest::ResourceRead { id, id_key, uri } => {
                                    if let Err(retry_after_ms) = rate_limiter.try_acquire() {
                                        if let Some(err_line) = rate_limit_error_line(id, retry_after_ms)
                                            && !enqueue_response(err_line, &mut pending_responses, &mut pending_bytes, &resp_tx_opt)
                                        {
                                            break;
                                        }
                                        continue;
                                    }
                                    next_invocation_id = next_invocation_id.wrapping_add(1);
                                    let invocation_id = next_invocation_id;
                                    let cancel = CancellationToken::new();
                                    if let Ok(mut guard) = in_flight.lock() {
                                        guard.entry(id_key.clone()).or_default().push(InFlightEntry {
                                            invocation_id,
                                            token: cancel.clone(),
                                        });
                                    }
                                    let task = WorkerTask {
                                        id,
                                        id_key: id_key.clone(),
                                        invocation_id,
                                        kind: WorkerKind::ResourceRead { uri },
                                        cancel,
                                    };
                                    if !enqueue_task(task, line_bytes, &mut pending_tasks, &mut pending_bytes, &tools_tx_opt) {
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

    let mut worker_handle = worker_handle;
    let io_res = tokio::try_join!(read_fut, write_fut);
    if io_res.is_err() {
        if let Ok(guard) = in_flight.lock() {
            for entries in guard.values() {
                for entry in entries {
                    entry.token.cancel();
                }
            }
        }
        if tokio::time::timeout(std::time::Duration::from_millis(200), &mut worker_handle)
            .await
            .is_err()
        {
            worker_handle.abort();
            drop(worker_handle.await);
        }
        return io_res.map(|_| ());
    }
    if let Err(err) = worker_handle.await {
        tracing::warn!(%err, "MCP worker task terminated unexpectedly");
    }

    Ok(())
}

async fn reserve_opt<T>(tx: Option<&mpsc::Sender<T>>) -> Option<mpsc::Permit<'_, T>> {
    match tx {
        Some(sender) => sender.reserve().await.ok(),
        None => std::future::pending().await,
    }
}

fn enqueue_response(
    item: String,
    pending: &mut VecDeque<String>,
    pending_bytes: &mut usize,
    tx_opt: &Option<mpsc::Sender<String>>,
) -> bool {
    let Some(tx) = tx_opt.as_ref() else {
        return false;
    };
    if pending.is_empty() {
        match tx.try_send(item) {
            Ok(()) => true,
            Err(mpsc::error::TrySendError::Full(item)) => {
                *pending_bytes = pending_bytes.saturating_add(item.len());
                pending.push_back(item);
                true
            }
            Err(mpsc::error::TrySendError::Closed(_)) => false,
        }
    } else {
        *pending_bytes = pending_bytes.saturating_add(item.len());
        pending.push_back(item);
        true
    }
}

fn enqueue_task(
    item: WorkerTask,
    item_bytes: usize,
    pending: &mut VecDeque<(WorkerTask, usize)>,
    pending_bytes: &mut usize,
    tx_opt: &Option<mpsc::Sender<WorkerTask>>,
) -> bool {
    let Some(tx) = tx_opt.as_ref() else {
        return false;
    };
    if pending.is_empty() {
        match tx.try_send(item) {
            Ok(()) => true,
            Err(mpsc::error::TrySendError::Full(item)) => {
                *pending_bytes = pending_bytes.saturating_add(item_bytes);
                pending.push_back((item, item_bytes));
                true
            }
            Err(mpsc::error::TrySendError::Closed(_)) => false,
        }
    } else {
        *pending_bytes = pending_bytes.saturating_add(item_bytes);
        pending.push_back((item, item_bytes));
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

pub(crate) fn rate_limit_error_line(id: Value, retry_after_ms: u64) -> Option<String> {
    JsonRpcResponse::error(
        id,
        error_codes::RATE_LIMITED,
        format!("Rate limit exceeded; retry after {retry_after_ms}ms"),
        Some(json!({ "retry_after_ms": retry_after_ms })),
    )
    .to_json_line()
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
    handle_json_rpc_line_inner(line, backend, None).await
}

/// Processes a single JSON-RPC 2.0 request or notification line using pre-loaded execution options.
///
/// Returns `None` for notifications (such as `notifications/initialized` or any valid request omitting `id`).
pub async fn handle_json_rpc_line_with_options(
    line: &str,
    backend: &Arc<dyn CoreBackend>,
    options: &McpExecutionOptions,
) -> Option<String> {
    handle_json_rpc_line_inner(line, backend, Some(options)).await
}

async fn handle_json_rpc_line_inner(
    line: &str,
    backend: &Arc<dyn CoreBackend>,
    options: Option<&McpExecutionOptions>,
) -> Option<String> {
    let owned_opts;
    let exec_opts = match options {
        Some(opts) => opts,
        None => {
            owned_opts = McpExecutionOptions::from_env();
            &owned_opts
        }
    };
    match parse_and_route_with_profile(line, exec_opts.profile) {
        ParsedRequest::ImmediateResponse(resp) => Some(resp),
        ParsedRequest::CancelNotification(_) | ParsedRequest::NoopNotification => None,
        ParsedRequest::ToolCall {
            id,
            name,
            arguments,
            ..
        } => {
            let outcome = Box::pin(call_tool_rpc_cancellable_with_options_and_progress(
                &name,
                arguments,
                backend,
                CancellationToken::new(),
                exec_opts,
                None,
            ))
            .await;
            tool_outcome_to_json_line(id, outcome)
        }
        ParsedRequest::ResourceRead { id, uri, .. } => {
            let outcome = Box::pin(read_resource(
                &uri,
                backend,
                CancellationToken::new(),
                exec_opts,
            ))
            .await;
            resource_outcome_to_json_line(id, outcome)
        }
    }
}

#[derive(Serialize)]
struct JsonRpcSuccessBorrowed<'a, T: Serialize> {
    jsonrpc: &'static str,
    id: &'a Value,
    result: &'a T,
}

fn serialize_success_borrowed<T: Serialize>(
    id: Value,
    result: &T,
    err_ctx: &'static str,
) -> Option<String> {
    let envelope = JsonRpcSuccessBorrowed {
        jsonrpc: "2.0",
        id: &id,
        result,
    };
    match serde_json::to_string(&envelope) {
        Ok(line) => Some(line),
        Err(err) => JsonRpcResponse::error(
            id,
            error_codes::INTERNAL_ERROR,
            err_ctx,
            Some(Value::String(err.to_string())),
        )
        .to_json_line(),
    }
}

pub(crate) fn tool_outcome_to_json_line(
    id: Value,
    outcome: Result<CallToolResult, McpError>,
) -> Option<String> {
    let call_result = match outcome {
        Ok(res) => res,
        Err(McpError::InvalidParams(msg)) => {
            return JsonRpcResponse::error(id, error_codes::INVALID_PARAMS, msg, None)
                .to_json_line();
        }
        Err(McpError::RateLimited { retry_after_ms }) => {
            return rate_limit_error_line(id, retry_after_ms);
        }
        Err(err) => CallToolResult::err_message(err.to_string()),
    };
    serialize_success_borrowed(id, &call_result, "Failed to serialize tool result")
}

pub(crate) fn resource_outcome_to_json_line(
    id: Value,
    outcome: Result<ReadResourceResult, McpError>,
) -> Option<String> {
    let res = match outcome {
        Ok(res) => res,
        Err(McpError::InvalidParams(msg)) => {
            return JsonRpcResponse::error(id, error_codes::INVALID_PARAMS, msg, None)
                .to_json_line();
        }
        Err(McpError::ResourceNotFound(uri)) => {
            return JsonRpcResponse::error(
                id,
                error_codes::RESOURCE_NOT_FOUND,
                format!("Resource not found: {uri}"),
                Some(json!({ "uri": uri })),
            )
            .to_json_line();
        }
        Err(McpError::RateLimited { retry_after_ms }) => {
            return rate_limit_error_line(id, retry_after_ms);
        }
        Err(err) => {
            return JsonRpcResponse::error(id, error_codes::INTERNAL_ERROR, err.to_string(), None)
                .to_json_line();
        }
    };
    serialize_success_borrowed(id, &res, "Failed to serialize resource result")
}

pub(crate) fn parse_error_parsed_request(err: &serde_json::Error) -> ParsedRequest {
    response_or_noop(JsonRpcResponse::error(
        Value::Null,
        error_codes::PARSE_ERROR,
        "Parse error",
        Some(Value::String(err.to_string())),
    ))
}

pub(crate) fn parse_and_route_with_profile(line: &str, profile: McpProfile) -> ParsedRequest {
    let parsed: Value = match serde_json::from_str(line) {
        Ok(val) => val,
        Err(err) => return parse_error_parsed_request(&err),
    };
    route_parsed_value_with_profile(parsed, profile)
}

pub(crate) fn route_parsed_value_with_profile(parsed: Value, profile: McpProfile) -> ParsedRequest {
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
        "initialize" => {
            let requested = params
                .and_then(Value::as_object)
                .and_then(|p| p.get("protocolVersion"))
                .and_then(Value::as_str);
            let negotiated = negotiate_protocol_version(requested);
            response_or_noop(JsonRpcResponse::success(
                id,
                json!({
                    "protocolVersion": negotiated,
                    "capabilities": {
                        "tools": {},
                        "resources": {
                            "subscribe": false,
                            "listChanged": false
                        },
                        "prompts": {
                            "listChanged": false
                        }
                    },
                    "serverInfo": {
                        "name": "broomie",
                        "version": env!("CARGO_PKG_VERSION")
                    }
                }),
            ))
        }
        "ping" => response_or_noop(JsonRpcResponse::success(id, json!({}))),
        "tools/list" => cached_success_response(id, cached_tools_list_result_json(profile)),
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

            let progress_token = match params_obj.get("_meta") {
                None | Some(Value::Null) => None,
                Some(Value::Object(meta)) => match meta.get("progressToken") {
                    None | Some(Value::Null) => None,
                    Some(tok_val) => match ProgressToken::from_value(tok_val) {
                        Some(tok) => Some(tok),
                        None => {
                            return response_or_noop(JsonRpcResponse::error(
                                id,
                                error_codes::INVALID_PARAMS,
                                "Invalid params: '_meta.progressToken' must be a non-empty string or integer",
                                None,
                            ));
                        }
                    },
                },
                Some(_) => {
                    return response_or_noop(JsonRpcResponse::error(
                        id,
                        error_codes::INVALID_PARAMS,
                        "Invalid params: '_meta' must be an object",
                        None,
                    ));
                }
            };

            ParsedRequest::ToolCall {
                id,
                id_key,
                name: tool_name.to_string(),
                arguments,
                progress_token,
            }
        }
        "resources/list" => cached_success_response(id, cached_resources_list_result_json()),
        "resources/templates/list" => {
            cached_success_response(id, cached_resource_templates_list_result_json())
        }
        "resources/read" => {
            let Some(params_obj) = params.and_then(Value::as_object) else {
                return response_or_noop(JsonRpcResponse::error(
                    id,
                    error_codes::INVALID_PARAMS,
                    "Invalid params: expected object with 'uri'",
                    None,
                ));
            };
            let Some(uri) = params_obj.get("uri").and_then(Value::as_str) else {
                return response_or_noop(JsonRpcResponse::error(
                    id,
                    error_codes::INVALID_PARAMS,
                    "Invalid params: missing or non-string 'uri'",
                    None,
                ));
            };
            if uri.trim().is_empty() {
                return response_or_noop(JsonRpcResponse::error(
                    id,
                    error_codes::INVALID_PARAMS,
                    "Invalid params: 'uri' must not be empty",
                    None,
                ));
            }
            ParsedRequest::ResourceRead {
                id,
                id_key,
                uri: uri.to_string(),
            }
        }
        "prompts/list" => cached_success_response(id, cached_prompts_list_result_json()),
        "prompts/get" => {
            let Some(params_obj) = params.and_then(Value::as_object) else {
                return response_or_noop(JsonRpcResponse::error(
                    id,
                    error_codes::INVALID_PARAMS,
                    "Invalid params: expected object with 'name'",
                    None,
                ));
            };
            let Some(prompt_name) = params_obj.get("name").and_then(Value::as_str) else {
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
            match get_prompt(prompt_name, arguments) {
                Ok(res) => match serde_json::to_value(res) {
                    Ok(val) => response_or_noop(JsonRpcResponse::success(id, val)),
                    Err(err) => response_or_noop(JsonRpcResponse::error(
                        id,
                        error_codes::INTERNAL_ERROR,
                        "Failed to serialize prompt result",
                        Some(Value::String(err.to_string())),
                    )),
                },
                Err(McpError::InvalidParams(msg)) => response_or_noop(JsonRpcResponse::error(
                    id,
                    error_codes::INVALID_PARAMS,
                    msg,
                    None,
                )),
                Err(err) => response_or_noop(JsonRpcResponse::error(
                    id,
                    error_codes::INTERNAL_ERROR,
                    err.to_string(),
                    None,
                )),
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

fn cached_success_response(id: Value, cached_result: &str) -> ParsedRequest {
    let id_json = serde_json::to_string(&id).unwrap_or_else(|_| "null".to_string());
    let mut line = String::with_capacity(32 + id_json.len() + cached_result.len());
    line.push_str("{\"jsonrpc\":\"2.0\",\"id\":");
    line.push_str(&id_json);
    line.push_str(",\"result\":");
    line.push_str(cached_result);
    line.push('}');
    ParsedRequest::ImmediateResponse(line)
}

fn cached_resources_list_result_json() -> &'static str {
    static JSON: OnceLock<String> = OnceLock::new();
    JSON.get_or_init(|| {
        serde_json::to_string(&json!({ "resources": list_resources() }))
            .unwrap_or_else(|_| "{\"resources\":[]}".to_string())
    })
}

fn cached_resource_templates_list_result_json() -> &'static str {
    static JSON: OnceLock<String> = OnceLock::new();
    JSON.get_or_init(|| {
        serde_json::to_string(&json!({ "resourceTemplates": list_resource_templates() }))
            .unwrap_or_else(|_| "{\"resourceTemplates\":[]}".to_string())
    })
}

fn cached_prompts_list_result_json() -> &'static str {
    static JSON: OnceLock<String> = OnceLock::new();
    JSON.get_or_init(|| {
        serde_json::to_string(&json!({ "prompts": list_prompts() }))
            .unwrap_or_else(|_| "{\"prompts\":[]}".to_string())
    })
}

fn cached_tools_list_result_json(profile: McpProfile) -> &'static str {
    static FULL_JSON: OnceLock<String> = OnceLock::new();
    static CORE_JSON: OnceLock<String> = OnceLock::new();
    static DEV_JSON: OnceLock<String> = OnceLock::new();
    static SECURITY_JSON: OnceLock<String> = OnceLock::new();
    static RECOVERY_JSON: OnceLock<String> = OnceLock::new();

    let lock = match profile {
        McpProfile::Full => &FULL_JSON,
        McpProfile::Core => &CORE_JSON,
        McpProfile::Dev => &DEV_JSON,
        McpProfile::Security => &SECURITY_JSON,
        McpProfile::Recovery => &RECOVERY_JSON,
    };
    lock.get_or_init(|| {
        #[derive(Serialize)]
        struct ToolsResult<'a> {
            tools: &'a [crate::protocol::ToolDefinition],
        }
        serde_json::to_string(&ToolsResult {
            tools: cached_tools_for_profile(profile),
        })
        .unwrap_or_else(|_| "{\"tools\":[]}".to_string())
    })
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

    use super::{BoundedLine, BoundedLineReader, McpRateLimitConfig, TokenBucketRateLimiter};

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

    #[test]
    fn token_bucket_rate_limiter_enforces_burst_and_returns_retry_ms() {
        let mut limiter = TokenBucketRateLimiter::new(McpRateLimitConfig {
            burst: 2,
            requests_per_sec: 10.0,
        });
        assert!(limiter.try_acquire().is_ok());
        assert!(limiter.try_acquire().is_ok());
        let retry_ms = limiter
            .try_acquire()
            .expect_err("3rd call should rate-limit");
        assert!(retry_ms >= 1);
    }
}
