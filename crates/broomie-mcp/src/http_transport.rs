//! Opt-in MCP Spec `2025-06-18` **Streamable HTTP** transport built solely on
//! `tokio::net::TcpListener` with pure-Rust HTTP/1.1 and SSE framing (zero web-framework crates).
//!
//! Mandatory fail-closed security controls:
//! - Refuses startup if `--bearer-token-env` is unset or resolves to an empty token.
//! - Constant-time Bearer token verification (`401 Unauthorized` on missing/wrong token).
//! - Strict `Origin` header validation (DNS-rebinding protection; rejects disallowed origins with `403 Forbidden`).
//! - Strict `Host` header validation (`403 Forbidden` on DNS-rebinding mismatch).
//! - Bounded header/body size caps (`431`/`413`) and connection concurrency semaphore.

use std::collections::HashMap;
use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use broomie_core::platform::crypto_sign::{encode_hex, generate_keypair};
use broomie_core::{CoreBackend, constant_time_eq_bytes};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Semaphore, broadcast, mpsc};
use tokio_util::sync::CancellationToken;
use zeroize::Zeroizing;

use crate::error::McpError;
use crate::protocol::{JsonRpcResponse, MCP_PROTOCOL_VERSION, error_codes};
use crate::resources::read_resource;
use crate::server::{
    MAX_CONCURRENT_TOOL_CALLS, McpServerOptions, ParsedRequest, RequestIdKey,
    TokenBucketRateLimiter, parse_error_parsed_request, rate_limit_error_line,
    resource_outcome_to_json_line, route_parsed_value_with_profile, tool_outcome_to_json_line,
};
use crate::tools::{McpProgressSink, call_tool_rpc_cancellable_with_options_and_progress};

/// Default loopback bind address for opt-in Streamable HTTP MCP.
pub const DEFAULT_STREAMABLE_HTTP_BIND: &str = "127.0.0.1:8787";
/// Default environment variable holding the required Bearer token.
pub const DEFAULT_BEARER_TOKEN_ENV: &str = "BROOMIE_MCP_TOKEN";
/// Maximum incoming HTTP request body size (1 MiB).
pub const DEFAULT_MAX_HTTP_BODY_BYTES: usize = 1024 * 1024;
/// Maximum HTTP request header block size (16 KiB).
pub const MAX_HTTP_HEADER_BYTES: usize = 16 * 1024;
/// Default concurrent TCP connection limit.
pub const DEFAULT_MAX_HTTP_CONNECTIONS: usize = 64;
/// Maximum retained concurrent MCP HTTP sessions.
pub const MAX_ACTIVE_MCP_SESSIONS: usize = 256;
/// HTTP header carrying the MCP session identifier (`2025-06-18`).
pub const MCP_SESSION_ID_HEADER: &str = "Mcp-Session-Id";
/// HTTP header carrying the negotiated MCP protocol version (`2025-06-18`).
pub const MCP_PROTOCOL_VERSION_HEADER: &str = "MCP-Protocol-Version";

const CONNECTION_READ_TIMEOUT: Duration = Duration::from_secs(10);
const BODY_READ_TIMEOUT: Duration = Duration::from_secs(30);
const POST_CANCEL_AWAIT_TIMEOUT: Duration = Duration::from_secs(2);
const PROGRESS_FORWARDER_DRAIN_TIMEOUT: Duration = Duration::from_millis(100);
const CONNECTION_WRITE_TIMEOUT: Duration = Duration::from_secs(10);
const EARLY_REJECT_DRAIN_TIMEOUT: Duration = Duration::from_millis(300);
const EARLY_REJECT_DRAIN_MAX_BYTES: usize = 64 * 1024;
const TOOL_QUEUE_WAIT_TIMEOUT: Duration = Duration::from_secs(10);
const SSE_KEEPALIVE_INTERVAL: Duration = Duration::from_secs(15);
const SSE_CHANNEL_CAPACITY: usize = 128;

/// Configuration for the opt-in Streamable HTTP MCP server.
#[derive(Clone)]
pub struct StreamableHttpConfig {
    pub bind_addr: SocketAddr,
    bearer_token: Zeroizing<String>,
    pub allowed_origins: Vec<String>,
    pub max_body_bytes: usize,
    pub max_connections: usize,
    pub server_options: McpServerOptions,
}

impl fmt::Debug for StreamableHttpConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StreamableHttpConfig")
            .field("bind_addr", &self.bind_addr)
            .field("bearer_token", &"[REDACTED]")
            .field("allowed_origins", &self.allowed_origins)
            .field("max_body_bytes", &self.max_body_bytes)
            .field("max_connections", &self.max_connections)
            .field("server_options", &self.server_options)
            .finish()
    }
}

impl StreamableHttpConfig {
    /// Resolves the required Bearer token from `bearer_token_env`, failing closed if unset/empty.
    pub fn from_env(
        bind_addr: SocketAddr,
        bearer_token_env: &str,
        allowed_origins: Vec<String>,
    ) -> Result<Self, McpError> {
        let env_name = bearer_token_env.trim();
        if env_name.is_empty() {
            return Err(McpError::InvalidParams(
                "Streamable HTTP MCP refuses startup: --bearer-token-env must be a non-empty environment variable name".to_string(),
            ));
        }
        let raw_token = std::env::var(env_name).map_err(|_| {
            McpError::InvalidParams(format!(
                "Streamable HTTP MCP refuses startup: required bearer token environment variable '{env_name}' is not set"
            ))
        })?;
        let token = Zeroizing::new(raw_token);
        if token.trim().is_empty() {
            return Err(McpError::InvalidParams(format!(
                "Streamable HTTP MCP refuses startup: bearer token environment variable '{env_name}' is empty"
            )));
        }
        Self::with_token(bind_addr, token.trim().to_string(), allowed_origins)
    }

    /// Constructs a [`StreamableHttpConfig`] with an explicit Bearer token (fails closed if empty).
    pub fn with_token(
        bind_addr: SocketAddr,
        bearer_token: impl Into<String>,
        allowed_origins: Vec<String>,
    ) -> Result<Self, McpError> {
        let token = Zeroizing::new(bearer_token.into());
        let trimmed = token.trim();
        if trimmed.is_empty() {
            return Err(McpError::InvalidParams(
                "Streamable HTTP MCP refuses startup: bearer token must not be empty".to_string(),
            ));
        }
        let normalized_token = Zeroizing::new(trimmed.to_string());
        let mut normalized_origins = Vec::with_capacity(allowed_origins.len());
        for raw in allowed_origins {
            let norm = normalize_origin_value(&raw).ok_or_else(|| {
                McpError::InvalidParams(format!(
                    "invalid --allowed-origin value '{raw}': expected scheme://host[:port]"
                ))
            })?;
            if !normalized_origins.contains(&norm) {
                normalized_origins.push(norm);
            }
        }
        Ok(Self {
            bind_addr,
            bearer_token: normalized_token,
            allowed_origins: normalized_origins,
            max_body_bytes: DEFAULT_MAX_HTTP_BODY_BYTES,
            max_connections: DEFAULT_MAX_HTTP_CONNECTIONS,
            server_options: McpServerOptions::from_env(),
        })
    }

    fn bearer_token_bytes(&self) -> &[u8] {
        self.bearer_token.as_bytes()
    }
}

struct SessionState {
    rate_limiter: Mutex<TokenBucketRateLimiter>,
    in_flight: Mutex<HashMap<RequestIdKey, Vec<(u64, CancellationToken)>>>,
    sse_tx: broadcast::Sender<String>,
    cancel: CancellationToken,
    last_seen_seq: AtomicU64,
}

fn generate_session_id() -> Result<String, McpError> {
    #[cfg(unix)]
    {
        use std::io::Read;
        let mut bytes = Zeroizing::new([0u8; 32]);
        if let Ok(mut urandom) = std::fs::File::open("/dev/urandom")
            && urandom.read_exact(&mut *bytes).is_ok()
        {
            return Ok(encode_hex(&*bytes));
        }
        // Fallback when `/dev/urandom` is unavailable (e.g. minimal chroot).
    }
    let keypair = generate_keypair().map_err(|err| {
        McpError::Core(broomie_core::BroomieError::Other(format!(
            "failed to generate CSPRNG session ID: {err}"
        )))
    })?;
    Ok(encode_hex(&**keypair.seed_bytes()))
}

struct SessionStore {
    sessions: Mutex<HashMap<String, Arc<SessionState>>>,
    max_active_sessions: usize,
    next_inv_id: AtomicU64,
    access_seq: AtomicU64,
    init_rate_limiter: Mutex<TokenBucketRateLimiter>,
}

impl SessionStore {
    fn with_rate_limit(rate_limit: crate::server::McpRateLimitConfig) -> Self {
        Self::with_max_active_sessions(MAX_ACTIVE_MCP_SESSIONS, rate_limit)
    }

    fn with_max_active_sessions(
        max_active_sessions: usize,
        rate_limit: crate::server::McpRateLimitConfig,
    ) -> Self {
        Self {
            sessions: Mutex::new(HashMap::new()),
            max_active_sessions,
            next_inv_id: AtomicU64::new(1),
            access_seq: AtomicU64::new(1),
            init_rate_limiter: Mutex::new(TokenBucketRateLimiter::new(rate_limit)),
        }
    }

    fn try_acquire_initialize(&self) -> Result<(), u64> {
        let mut rl = self
            .init_rate_limiter
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        rl.try_acquire()
    }

    fn create_session(
        &self,
        options: &McpServerOptions,
    ) -> Result<(String, Arc<SessionState>), McpError> {
        let session_id = generate_session_id()?;
        let (sse_tx, _) = broadcast::channel(SSE_CHANNEL_CAPACITY);
        let seq = self.access_seq.fetch_add(1, Ordering::Relaxed);
        let state = Arc::new(SessionState {
            rate_limiter: Mutex::new(TokenBucketRateLimiter::new(options.rate_limit)),
            in_flight: Mutex::new(HashMap::new()),
            sse_tx,
            cancel: CancellationToken::new(),
            last_seen_seq: AtomicU64::new(seq),
        });

        if let Ok(mut map) = self.sessions.lock() {
            while map.len() >= self.max_active_sessions {
                let Some(evict_id) = least_recently_seen_session_id(&map) else {
                    break;
                };
                if let Some(evicted) = map.remove(&evict_id) {
                    evicted.cancel.cancel();
                }
            }
            map.insert(session_id.clone(), Arc::clone(&state));
        }
        Ok((session_id, state))
    }

    fn get(&self, session_id: &str) -> Option<Arc<SessionState>> {
        let guard = self.sessions.lock().ok()?;
        let sess = guard.get(session_id).cloned();
        if let Some(ref s) = sess {
            let seq = self.access_seq.fetch_add(1, Ordering::Relaxed);
            s.last_seen_seq.store(seq, Ordering::Relaxed);
        }
        sess
    }

    fn remove(&self, session_id: &str) -> bool {
        let removed = self
            .sessions
            .lock()
            .ok()
            .and_then(|mut map| map.remove(session_id));
        if let Some(sess) = removed {
            sess.cancel.cancel();
            true
        } else {
            false
        }
    }

    fn next_invocation_id(&self) -> u64 {
        self.next_inv_id.fetch_add(1, Ordering::Relaxed)
    }
}

/// Picks the session with the oldest monotonic `last_seen_seq` without per-session locks.
fn least_recently_seen_session_id(sessions: &HashMap<String, Arc<SessionState>>) -> Option<String> {
    sessions
        .iter()
        .min_by_key(|(_, state)| state.last_seen_seq.load(Ordering::Relaxed))
        .map(|(session_id, _)| session_id.clone())
}

/// Binds the TCP listener for the Streamable HTTP MCP server after verifying configuration.
pub async fn bind_streamable_http_listener(
    config: &StreamableHttpConfig,
) -> Result<TcpListener, McpError> {
    if config.bearer_token.trim().is_empty() {
        return Err(McpError::InvalidParams(
            "Streamable HTTP MCP refuses startup: bearer token is empty".to_string(),
        ));
    }
    TcpListener::bind(config.bind_addr)
        .await
        .map_err(McpError::Io)
}

/// Runs the Streamable HTTP MCP server on `config.bind_addr` until process shutdown signal.
pub async fn run_streamable_http_server(
    backend: Arc<dyn CoreBackend>,
    config: StreamableHttpConfig,
) -> Result<(), McpError> {
    let listener = bind_streamable_http_listener(&config).await?;
    let shutdown = CancellationToken::new();
    let ctrl_c_token = shutdown.clone();
    tokio::spawn(async move {
        drop(tokio::signal::ctrl_c().await);
        ctrl_c_token.cancel();
    });
    serve_streamable_http_on_listener(listener, backend, config, shutdown).await
}

/// Serves MCP Spec `2025-06-18` Streamable HTTP requests on a pre-bound `listener`.
pub async fn serve_streamable_http_on_listener(
    listener: TcpListener,
    backend: Arc<dyn CoreBackend>,
    config: StreamableHttpConfig,
    shutdown: CancellationToken,
) -> Result<(), McpError> {
    let sessions = Arc::new(SessionStore::with_rate_limit(
        config.server_options.rate_limit,
    ));
    let conn_sem = Arc::new(Semaphore::new(config.max_connections.max(1)));
    let tool_sem = Arc::new(Semaphore::new(MAX_CONCURRENT_TOOL_CALLS));
    let config = Arc::new(config);
    let mut active = tokio::task::JoinSet::new();

    loop {
        while active.try_join_next().is_some() {}
        tokio::select! {
            biased;
            _ = shutdown.cancelled() => {
                break;
            }
            accept_res = listener.accept() => {
                match accept_res {
                    Ok((mut stream, _peer)) => {
                        let Ok(permit) = Arc::clone(&conn_sem).try_acquire_owned() else {
                            drop(
                                tokio::time::timeout(
                                    Duration::from_millis(200),
                                    write_simple_response(
                                        &mut stream,
                                        "503 Service Unavailable",
                                        "application/json",
                                        "",
                                        br#"{"error":"connection limit exceeded"}"#,
                                    ),
                                ).await,
                            );
                            continue;
                        };
                        let backend = Arc::clone(&backend);
                        let config = Arc::clone(&config);
                        let sessions = Arc::clone(&sessions);
                        let tool_sem = Arc::clone(&tool_sem);
                        let conn_shutdown = shutdown.child_token();
                        active.spawn(async move {
                            let _permit = permit;
                            handle_http_connection(
                                stream,
                                backend,
                                config,
                                sessions,
                                tool_sem,
                                conn_shutdown,
                            ).await;
                        });
                    }
                    Err(err) => {
                        tracing::debug!(%err, "streamable HTTP MCP accept error");
                        tokio::time::sleep(Duration::from_millis(20)).await;
                    }
                }
            }
        }
    }

    shutdown.cancel();
    if tokio::time::timeout(Duration::from_secs(2), async {
        while active.join_next().await.is_some() {}
    })
    .await
    .is_err()
    {
        active.abort_all();
        while active.join_next().await.is_some() {}
    }
    Ok(())
}

struct ParsedHttpHead {
    method: String,
    path: String,
    headers: Vec<(String, String)>,
    leftover: Vec<u8>,
}

enum HeadReadOutcome {
    Ready(ParsedHttpHead),
    HeadersTooLarge,
    Malformed(&'static str),
    IoClosed,
}

async fn read_http_head(stream: &mut TcpStream) -> HeadReadOutcome {
    read_http_head_with_timeout(stream, CONNECTION_READ_TIMEOUT).await
}

async fn read_http_head_with_timeout(
    stream: &mut TcpStream,
    total_timeout: Duration,
) -> HeadReadOutcome {
    let deadline = tokio::time::Instant::now() + total_timeout;
    let mut buf = Vec::with_capacity(2048);
    let mut chunk = [0u8; 2048];
    let header_end = loop {
        if let Some(pos) = find_double_crlf(&buf) {
            break pos;
        }
        if buf.len() >= MAX_HTTP_HEADER_BYTES {
            return HeadReadOutcome::HeadersTooLarge;
        }
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            return HeadReadOutcome::IoClosed;
        }
        match tokio::time::timeout(remaining, stream.read(&mut chunk)).await {
            Ok(Ok(0)) => return HeadReadOutcome::IoClosed,
            Ok(Ok(n)) => {
                if buf.len().saturating_add(n) > MAX_HTTP_HEADER_BYTES {
                    return HeadReadOutcome::HeadersTooLarge;
                }
                buf.extend_from_slice(&chunk[..n]);
            }
            Ok(Err(_)) | Err(_) => return HeadReadOutcome::IoClosed,
        }
    };

    let head_bytes = &buf[..header_end];
    let leftover = buf[header_end + 4..].to_vec();
    let Ok(head_str) = std::str::from_utf8(head_bytes) else {
        return HeadReadOutcome::Malformed("invalid UTF-8 in HTTP headers");
    };

    let mut lines = head_str.split("\r\n");
    let Some(req_line) = lines.next() else {
        return HeadReadOutcome::Malformed("empty HTTP request line");
    };
    let mut parts = req_line.split_whitespace();
    let (Some(method), Some(target), Some(version)) = (parts.next(), parts.next(), parts.next())
    else {
        return HeadReadOutcome::Malformed("malformed HTTP request line");
    };
    if parts.next().is_some() || !matches!(version, "HTTP/1.1" | "HTTP/1.0") {
        return HeadReadOutcome::Malformed("unsupported HTTP version or extra tokens");
    }

    let path = target.split('?').next().unwrap_or(target).to_string();
    let mut headers = Vec::new();
    for line in lines {
        if line.is_empty() {
            continue;
        }
        let Some((name, val)) = line.split_once(':') else {
            return HeadReadOutcome::Malformed("malformed HTTP header line");
        };
        let trimmed_name = name.trim();
        if trimmed_name.is_empty() || trimmed_name.bytes().any(|b| b.is_ascii_whitespace()) {
            return HeadReadOutcome::Malformed("invalid HTTP header name");
        }
        headers.push((trimmed_name.to_ascii_lowercase(), val.trim().to_string()));
    }

    HeadReadOutcome::Ready(ParsedHttpHead {
        method: method.to_ascii_uppercase(),
        path,
        headers,
        leftover,
    })
}

fn find_double_crlf(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

fn header_values<'a>(headers: &'a [(String, String)], name_lower: &str) -> Vec<&'a str> {
    headers
        .iter()
        .filter(|(k, _)| k == name_lower)
        .map(|(_, v)| v.as_str())
        .collect()
}

fn single_header<'a>(headers: &'a [(String, String)], name_lower: &str) -> Option<&'a str> {
    let vals = header_values(headers, name_lower);
    if vals.len() == 1 { Some(vals[0]) } else { None }
}

fn normalize_origin_value(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed == "*" || trimmed.eq_ignore_ascii_case("null") {
        return None;
    }
    let (scheme, rest) = trimmed.split_once("://")?;
    let scheme_lower = scheme.to_ascii_lowercase();
    if scheme_lower != "http" && scheme_lower != "https" {
        return None;
    }
    if rest.is_empty()
        || rest.contains('/')
        || rest.contains('?')
        || rest.contains('#')
        || rest.contains('@')
        || rest
            .bytes()
            .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
    {
        return None;
    }
    let (host_lower, port_opt) = parse_host_and_optional_port(rest)?;
    if let Some(port) = port_opt {
        Some(format!("{scheme_lower}://{host_lower}:{port}"))
    } else {
        Some(format!("{scheme_lower}://{host_lower}"))
    }
}

fn parse_host_and_optional_port(authority: &str) -> Option<(String, Option<u16>)> {
    let trimmed = authority.trim();
    if trimmed.is_empty()
        || trimmed.contains('/')
        || trimmed.contains('@')
        || trimmed
            .bytes()
            .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
    {
        return None;
    }
    if let Some(after_open) = trimmed.strip_prefix('[') {
        let (inside, after_close) = after_open.split_once(']')?;
        let ip: IpAddr = inside.parse().ok()?;
        let port = if let Some(port_str) = after_close.strip_prefix(':') {
            let p: u16 = port_str.parse().ok()?;
            if p == 0 {
                return None;
            }
            Some(p)
        } else if after_close.is_empty() {
            None
        } else {
            return None;
        };
        return Some((format!("[{ip}]"), port));
    }

    if let Some((host, port_str)) = trimmed.rsplit_once(':') {
        if host.contains(':') || host.is_empty() {
            return None;
        }
        let p: u16 = port_str.parse().ok()?;
        if p == 0 {
            return None;
        }
        Some((host.to_ascii_lowercase(), Some(p)))
    } else {
        Some((trimmed.to_ascii_lowercase(), None))
    }
}

fn is_loopback_host(host_lower: &str) -> bool {
    matches!(host_lower, "localhost" | "127.0.0.1" | "[::1]")
}

fn validate_host_header(headers: &[(String, String)], config: &StreamableHttpConfig) -> bool {
    let hosts = header_values(headers, "host");
    if hosts.len() != 1 {
        return false;
    }
    let Some((host_lower, _port)) = parse_host_and_optional_port(hosts[0]) else {
        return false;
    };
    if config.bind_addr.ip().is_loopback() {
        return is_loopback_host(&host_lower);
    }
    let bound_host = match config.bind_addr.ip() {
        IpAddr::V4(v4) => v4.to_string(),
        IpAddr::V6(v6) => format!("[{v6}]"),
    };
    is_loopback_host(&host_lower) || host_lower == bound_host
}

fn validate_origin_header(headers: &[(String, String)], config: &StreamableHttpConfig) -> bool {
    let origins = header_values(headers, "origin");
    if origins.is_empty() {
        return true;
    }
    if origins.len() > 1 {
        return false;
    }
    let Some(norm) = normalize_origin_value(origins[0]) else {
        return false;
    };
    if !config.allowed_origins.is_empty() {
        return config
            .allowed_origins
            .iter()
            .any(|allowed| allowed == &norm);
    }
    let Some((_scheme, authority)) = norm.split_once("://") else {
        return false;
    };
    let Some((host_lower, _port)) = parse_host_and_optional_port(authority) else {
        return false;
    };
    is_loopback_host(&host_lower)
}

fn verify_bearer_auth(headers: &[(String, String)], config: &StreamableHttpConfig) -> bool {
    let auths = header_values(headers, "authorization");
    if auths.len() != 1 {
        return false;
    }
    let raw = auths[0].trim();
    let Some((scheme, token)) = raw.split_once(' ') else {
        return false;
    };
    if !scheme.eq_ignore_ascii_case("bearer") {
        return false;
    }
    let provided = token.trim();
    !provided.is_empty() && constant_time_eq_bytes(provided.as_bytes(), config.bearer_token_bytes())
}

enum BodyReadOutcome {
    Bytes(Vec<u8>),
    TooLarge,
    BadRequest(&'static str),
    IoError,
}

async fn read_request_body(
    stream: &mut TcpStream,
    headers: &[(String, String)],
    leftover: Vec<u8>,
    max_body_bytes: usize,
) -> BodyReadOutcome {
    read_request_body_with_timeout(stream, headers, leftover, max_body_bytes, BODY_READ_TIMEOUT)
        .await
}

async fn read_request_body_with_timeout(
    stream: &mut TcpStream,
    headers: &[(String, String)],
    leftover: Vec<u8>,
    max_body_bytes: usize,
    total_timeout: Duration,
) -> BodyReadOutcome {
    let deadline = tokio::time::Instant::now() + total_timeout;
    let content_lengths = header_values(headers, "content-length");
    let transfer_encodings = header_values(headers, "transfer-encoding");

    if !content_lengths.is_empty() && !transfer_encodings.is_empty() {
        return BodyReadOutcome::BadRequest(
            "conflicting Content-Length and Transfer-Encoding headers",
        );
    }

    if !transfer_encodings.is_empty() {
        let is_chunked = transfer_encodings.len() == 1
            && transfer_encodings[0].trim().eq_ignore_ascii_case("chunked");
        if !is_chunked {
            return BodyReadOutcome::BadRequest("unsupported Transfer-Encoding");
        }
        return read_chunked_body_until(stream, leftover, max_body_bytes, deadline).await;
    }

    if content_lengths.is_empty() {
        return if leftover.is_empty() {
            BodyReadOutcome::Bytes(Vec::new())
        } else {
            BodyReadOutcome::BadRequest("unexpected body without Content-Length")
        };
    }

    let mut expected_len: Option<usize> = None;
    for raw_len in content_lengths {
        let Ok(parsed) = raw_len.trim().parse::<usize>() else {
            return BodyReadOutcome::BadRequest("invalid Content-Length");
        };
        if let Some(prev) = expected_len {
            if prev != parsed {
                return BodyReadOutcome::BadRequest("conflicting Content-Length headers");
            }
        } else {
            expected_len = Some(parsed);
        }
    }
    let len = expected_len.unwrap_or(0);
    if len > max_body_bytes {
        return BodyReadOutcome::TooLarge;
    }
    if leftover.len() >= len {
        return BodyReadOutcome::Bytes(leftover[..len].to_vec());
    }

    let mut body = Vec::with_capacity(len);
    body.extend_from_slice(&leftover);
    let mut chunk = [0u8; 4096];
    while body.len() < len {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            return BodyReadOutcome::IoError;
        }
        let to_read = (len - body.len()).min(chunk.len());
        match tokio::time::timeout(remaining, stream.read(&mut chunk[..to_read])).await {
            Ok(Ok(0)) => return BodyReadOutcome::BadRequest("truncated HTTP request body"),
            Ok(Ok(n)) => body.extend_from_slice(&chunk[..n]),
            Ok(Err(_)) | Err(_) => return BodyReadOutcome::IoError,
        }
    }
    BodyReadOutcome::Bytes(body)
}

#[cfg(test)]
async fn read_chunked_body(
    stream: &mut TcpStream,
    buf: Vec<u8>,
    max_body_bytes: usize,
) -> BodyReadOutcome {
    read_chunked_body_until(
        stream,
        buf,
        max_body_bytes,
        tokio::time::Instant::now() + BODY_READ_TIMEOUT,
    )
    .await
}

async fn read_chunked_body_until(
    stream: &mut TcpStream,
    mut buf: Vec<u8>,
    max_body_bytes: usize,
    deadline: tokio::time::Instant,
) -> BodyReadOutcome {
    let mut decoded = Vec::new();
    let mut tmp = [0u8; 4096];
    let mut cursor = 0usize;
    loop {
        let mut scan_from = 0usize;
        let crlf_pos = loop {
            let avail = &buf[cursor..];
            if let Some(rel) = avail[scan_from..].windows(2).position(|w| w == b"\r\n") {
                break scan_from + rel;
            }
            if avail.len() > MAX_HTTP_HEADER_BYTES {
                return BodyReadOutcome::BadRequest("chunk header too large");
            }
            scan_from = avail.len().saturating_sub(1);
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                return BodyReadOutcome::IoError;
            }
            match tokio::time::timeout(remaining, stream.read(&mut tmp)).await {
                Ok(Ok(0)) => return BodyReadOutcome::BadRequest("truncated chunked body"),
                Ok(Ok(n)) => buf.extend_from_slice(&tmp[..n]),
                Ok(Err(_)) | Err(_) => return BodyReadOutcome::IoError,
            }
        };
        let Ok(size_line) = std::str::from_utf8(&buf[cursor..cursor + crlf_pos]) else {
            return BodyReadOutcome::BadRequest("invalid UTF-8 in chunk size");
        };
        let size_hex = size_line.split(';').next().unwrap_or("").trim();
        let Ok(chunk_len) = usize::from_str_radix(size_hex, 16) else {
            return BodyReadOutcome::BadRequest("invalid hex chunk size");
        };
        cursor += crlf_pos + 2;
        if chunk_len == 0 {
            return BodyReadOutcome::Bytes(decoded);
        }
        if decoded.len().saturating_add(chunk_len) > max_body_bytes {
            return BodyReadOutcome::TooLarge;
        }
        let needed = chunk_len + 2;
        while buf.len() - cursor < needed {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                return BodyReadOutcome::IoError;
            }
            match tokio::time::timeout(remaining, stream.read(&mut tmp)).await {
                Ok(Ok(0)) => return BodyReadOutcome::BadRequest("truncated chunk payload"),
                Ok(Ok(n)) => buf.extend_from_slice(&tmp[..n]),
                Ok(Err(_)) | Err(_) => return BodyReadOutcome::IoError,
            }
        }
        if &buf[cursor + chunk_len..cursor + needed] != b"\r\n" {
            return BodyReadOutcome::BadRequest("missing CRLF after chunk payload");
        }
        decoded.extend_from_slice(&buf[cursor..cursor + chunk_len]);
        cursor += needed;
        if cursor == buf.len() {
            buf.clear();
            cursor = 0;
        } else if cursor >= 4096 {
            buf.copy_within(cursor.., 0);
            buf.truncate(buf.len() - cursor);
            cursor = 0;
        }
    }
}

async fn write_sse_frame_with_timeout(
    stream: &mut TcpStream,
    bytes: &[u8],
    flush: bool,
    timeout: Duration,
) -> bool {
    tokio::time::timeout(timeout, async {
        stream.write_all(bytes).await?;
        if flush {
            stream.flush().await?;
        }
        Ok::<(), std::io::Error>(())
    })
    .await
    .is_ok_and(|res| res.is_ok())
}

async fn write_simple_response(
    stream: &mut TcpStream,
    status: &str,
    content_type: &str,
    extra_headers: &str,
    body: &[u8],
) -> Result<(), std::io::Error> {
    write_simple_response_inner(stream, status, content_type, extra_headers, body, false).await
}

async fn write_early_reject_response(
    stream: &mut TcpStream,
    status: &str,
    content_type: &str,
    extra_headers: &str,
    body: &[u8],
) -> Result<(), std::io::Error> {
    write_simple_response_inner(stream, status, content_type, extra_headers, body, true).await
}

async fn write_simple_response_inner(
    stream: &mut TcpStream,
    status: &str,
    content_type: &str,
    extra_headers: &str,
    body: &[u8],
    drain_after_close: bool,
) -> Result<(), std::io::Error> {
    let header = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n{extra_headers}\r\n",
        body.len()
    );
    tokio::time::timeout(CONNECTION_WRITE_TIMEOUT, async {
        stream.write_all(header.as_bytes()).await?;
        if !body.is_empty() {
            stream.write_all(body).await?;
        }
        stream.flush().await
    })
    .await
    .map_err(|_| {
        std::io::Error::new(std::io::ErrorKind::TimedOut, "HTTP response write timeout")
    })??;

    if drain_after_close {
        // Half-close and briefly drain unread payload on early-rejection paths (such as `413`
        // before reading an oversized body) so stacks like Windows deliver the response before RST.
        drop(
            tokio::time::timeout(EARLY_REJECT_DRAIN_TIMEOUT, async {
                if stream.shutdown().await.is_err() {
                    return;
                }
                let mut sink = [0u8; 4096];
                let mut drained = 0usize;
                while drained < EARLY_REJECT_DRAIN_MAX_BYTES {
                    match stream.read(&mut sink).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => drained = drained.saturating_add(n),
                    }
                }
            })
            .await,
        );
    }
    Ok(())
}

fn accepts_media_type(headers: &[(String, String)], media: &str) -> bool {
    let vals = header_values(headers, "accept");
    if vals.is_empty() {
        return false;
    }
    vals.iter().any(|v| v.to_ascii_lowercase().contains(media))
}

fn accepts_json_or_default(headers: &[(String, String)]) -> bool {
    let vals = header_values(headers, "accept");
    if vals.is_empty() {
        return true;
    }
    vals.iter().any(|v| {
        let lower = v.to_ascii_lowercase();
        lower.contains("application/json") || lower.contains("*/*")
    })
}

fn accepts_sse(headers: &[(String, String)]) -> bool {
    let vals = header_values(headers, "accept");
    if vals.is_empty() {
        return true;
    }
    vals.iter().any(|v| {
        let lower = v.to_ascii_lowercase();
        lower.contains("text/event-stream") || lower.contains("*/*")
    })
}

async fn handle_http_connection(
    mut stream: TcpStream,
    backend: Arc<dyn CoreBackend>,
    config: Arc<StreamableHttpConfig>,
    sessions: Arc<SessionStore>,
    tool_sem: Arc<Semaphore>,
    shutdown: CancellationToken,
) {
    let head = match read_http_head(&mut stream).await {
        HeadReadOutcome::Ready(head) => head,
        HeadReadOutcome::HeadersTooLarge => {
            drop(
                write_simple_response(
                    &mut stream,
                    "431 Request Header Fields Too Large",
                    "application/json",
                    "",
                    br#"{"error":"request headers exceeded 16 KiB limit"}"#,
                )
                .await,
            );
            return;
        }
        HeadReadOutcome::Malformed(msg) => {
            let body = json!({ "error": msg }).to_string();
            drop(
                write_simple_response(
                    &mut stream,
                    "400 Bad Request",
                    "application/json",
                    "",
                    body.as_bytes(),
                )
                .await,
            );
            return;
        }
        HeadReadOutcome::IoClosed => return,
    };

    if !validate_host_header(&head.headers, &config) {
        drop(
            write_simple_response(
                &mut stream,
                "403 Forbidden",
                "application/json",
                "",
                br#"{"error":"invalid or disallowed Host header"}"#,
            )
            .await,
        );
        return;
    }

    if !validate_origin_header(&head.headers, &config) {
        drop(
            write_simple_response(
                &mut stream,
                "403 Forbidden",
                "application/json",
                "",
                br#"{"error":"Origin header rejected by DNS-rebinding policy"}"#,
            )
            .await,
        );
        return;
    }

    if head.path == "/healthz" {
        if head.method != "GET" && head.method != "HEAD" {
            drop(
                write_simple_response(
                    &mut stream,
                    "405 Method Not Allowed",
                    "application/json",
                    "Allow: GET, HEAD\r\n",
                    br#"{"error":"method not allowed"}"#,
                )
                .await,
            );
            return;
        }
        let body = br#"{"status":"ok","transport":"streamable-http"}"#;
        let payload = if head.method == "HEAD" {
            &[][..]
        } else {
            &body[..]
        };
        let header = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n",
            body.len()
        );
        drop(
            tokio::time::timeout(CONNECTION_WRITE_TIMEOUT, async {
                stream.write_all(header.as_bytes()).await?;
                if !payload.is_empty() {
                    stream.write_all(payload).await?;
                }
                stream.flush().await
            })
            .await,
        );
        return;
    }

    if head.path != "/mcp" {
        drop(
            write_simple_response(
                &mut stream,
                "404 Not Found",
                "application/json",
                "",
                br#"{"error":"not found"}"#,
            )
            .await,
        );
        return;
    }

    // Fail-closed constant-time Bearer token authentication on /mcp.
    if !verify_bearer_auth(&head.headers, &config) {
        drop(
            write_simple_response(
                &mut stream,
                "401 Unauthorized",
                "application/json",
                "WWW-Authenticate: Bearer realm=\"broomie-mcp\"\r\n",
                br#"{"error":"unauthorized"}"#,
            )
            .await,
        );
        return;
    }

    match head.method.as_str() {
        "POST" => {
            handle_post_mcp(stream, head, backend, config, sessions, tool_sem, shutdown).await;
        }
        "GET" => {
            handle_get_mcp(stream, head, sessions, shutdown).await;
        }
        "DELETE" => {
            handle_delete_mcp(stream, head, sessions).await;
        }
        _ => {
            drop(
                write_simple_response(
                    &mut stream,
                    "405 Method Not Allowed",
                    "application/json",
                    "Allow: GET, POST, DELETE\r\n",
                    br#"{"error":"method not allowed"}"#,
                )
                .await,
            );
        }
    }
}

async fn handle_delete_mcp(
    mut stream: TcpStream,
    head: ParsedHttpHead,
    sessions: Arc<SessionStore>,
) {
    let Some(session_id) = single_header(&head.headers, "mcp-session-id")
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        drop(
            write_simple_response(
                &mut stream,
                "400 Bad Request",
                "application/json",
                "",
                br#"{"error":"missing Mcp-Session-Id header"}"#,
            )
            .await,
        );
        return;
    };

    if !sessions.remove(session_id) {
        drop(
            write_simple_response(
                &mut stream,
                "404 Not Found",
                "application/json",
                "",
                br#"{"error":"session not found or already closed"}"#,
            )
            .await,
        );
        return;
    }

    let body = json!({ "closed": true, "session_id": session_id }).to_string();
    drop(
        write_simple_response(
            &mut stream,
            "200 OK",
            "application/json",
            "",
            body.as_bytes(),
        )
        .await,
    );
}

async fn handle_get_mcp(
    mut stream: TcpStream,
    head: ParsedHttpHead,
    sessions: Arc<SessionStore>,
    shutdown: CancellationToken,
) {
    if !accepts_sse(&head.headers) {
        drop(
            write_simple_response(
                &mut stream,
                "406 Not Acceptable",
                "application/json",
                "",
                br#"{"error":"Accept header must include text/event-stream"}"#,
            )
            .await,
        );
        return;
    }

    let Some(session_id) = single_header(&head.headers, "mcp-session-id")
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        drop(
            write_simple_response(
                &mut stream,
                "400 Bad Request",
                "application/json",
                "",
                br#"{"error":"missing Mcp-Session-Id header"}"#,
            )
            .await,
        );
        return;
    };

    let Some(session) = sessions.get(session_id) else {
        drop(
            write_simple_response(
                &mut stream,
                "404 Not Found",
                "application/json",
                "",
                br#"{"error":"unknown or expired Mcp-Session-Id"}"#,
            )
            .await,
        );
        return;
    };

    let header = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-cache\r\nConnection: keep-alive\r\n{MCP_SESSION_ID_HEADER}: {session_id}\r\n{MCP_PROTOCOL_VERSION_HEADER}: {MCP_PROTOCOL_VERSION}\r\n\r\n: connected\n\n"
    );
    if tokio::time::timeout(CONNECTION_WRITE_TIMEOUT, async {
        stream.write_all(header.as_bytes()).await?;
        stream.flush().await
    })
    .await
    .is_err()
    {
        return;
    }

    let mut rx = session.sse_tx.subscribe();
    let mut keepalive = tokio::time::interval(SSE_KEEPALIVE_INTERVAL);
    keepalive.tick().await;

    loop {
        tokio::select! {
            biased;
            _ = shutdown.cancelled() => break,
            _ = session.cancel.cancelled() => break,
            _ = keepalive.tick() => {
                if !write_sse_frame_with_timeout(
                    &mut stream,
                    b": keepalive\n\n",
                    true,
                    CONNECTION_WRITE_TIMEOUT,
                )
                .await
                {
                    break;
                }
            }
            msg = rx.recv() => {
                match msg {
                    Ok(payload) => {
                        let frame = format!("event: message\ndata: {payload}\n\n");
                        if !write_sse_frame_with_timeout(
                            &mut stream,
                            frame.as_bytes(),
                            true,
                            CONNECTION_WRITE_TIMEOUT,
                        )
                        .await
                        {
                            break;
                        }
                    }
                    Err(broadcast::error::RecvError::Lagged(_)) => continue,
                    Err(broadcast::error::RecvError::Closed) => break,
                }
            }
        }
    }
}

async fn handle_post_mcp(
    mut stream: TcpStream,
    head: ParsedHttpHead,
    backend: Arc<dyn CoreBackend>,
    config: Arc<StreamableHttpConfig>,
    sessions: Arc<SessionStore>,
    tool_sem: Arc<Semaphore>,
    shutdown: CancellationToken,
) {
    let body_bytes = match read_request_body(
        &mut stream,
        &head.headers,
        head.leftover,
        config.max_body_bytes,
    )
    .await
    {
        BodyReadOutcome::Bytes(b) => b,
        BodyReadOutcome::TooLarge => {
            drop(
                write_early_reject_response(
                    &mut stream,
                    "413 Payload Too Large",
                    "application/json",
                    "",
                    br#"{"error":"request body exceeded maximum size limit"}"#,
                )
                .await,
            );
            return;
        }
        BodyReadOutcome::BadRequest(msg) => {
            let body = json!({ "error": msg }).to_string();
            drop(
                write_simple_response(
                    &mut stream,
                    "400 Bad Request",
                    "application/json",
                    "",
                    body.as_bytes(),
                )
                .await,
            );
            return;
        }
        BodyReadOutcome::IoError => return,
    };

    let Ok(body_str) = String::from_utf8(body_bytes) else {
        let err_line = JsonRpcResponse::error(
            Value::Null,
            error_codes::PARSE_ERROR,
            "Parse error: invalid UTF-8",
            None,
        )
        .to_json_line()
        .unwrap_or_default();
        drop(
            write_simple_response(
                &mut stream,
                "400 Bad Request",
                "application/json",
                "",
                err_line.as_bytes(),
            )
            .await,
        );
        return;
    };

    if body_str.trim().is_empty() {
        drop(
            write_simple_response(
                &mut stream,
                "400 Bad Request",
                "application/json",
                "",
                br#"{"error":"empty JSON-RPC request body"}"#,
            )
            .await,
        );
        return;
    }

    let parsed_result = serde_json::from_str::<Value>(&body_str);
    let is_initialize = parsed_result
        .as_ref()
        .ok()
        .and_then(Value::as_object)
        .and_then(|obj| obj.get("method"))
        .and_then(Value::as_str)
        == Some("initialize");

    let provided_session_id = single_header(&head.headers, "mcp-session-id")
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    let (session_id, session) = if is_initialize && provided_session_id.is_none() {
        if let Err(retry_after_ms) = sessions.try_acquire_initialize() {
            let req_id = parsed_result
                .as_ref()
                .ok()
                .and_then(Value::as_object)
                .and_then(|obj| obj.get("id"))
                .cloned()
                .unwrap_or(Value::Null);
            let resp_line = rate_limit_error_line(req_id, retry_after_ms).unwrap_or_default();
            drop(
                write_simple_response(
                    &mut stream,
                    "429 Too Many Requests",
                    "application/json",
                    "",
                    resp_line.as_bytes(),
                )
                .await,
            );
            return;
        }
        match sessions.create_session(&config.server_options) {
            Ok(pair) => pair,
            Err(err) => {
                let err_body = json!({ "error": err.to_string() }).to_string();
                drop(
                    write_simple_response(
                        &mut stream,
                        "500 Internal Server Error",
                        "application/json",
                        "",
                        err_body.as_bytes(),
                    )
                    .await,
                );
                return;
            }
        }
    } else {
        let Some(sid) = provided_session_id else {
            drop(
                write_simple_response(
                    &mut stream,
                    "400 Bad Request",
                    "application/json",
                    "",
                    br#"{"error":"missing Mcp-Session-Id header"}"#,
                )
                .await,
            );
            return;
        };
        let Some(sess) = sessions.get(&sid) else {
            drop(
                write_simple_response(
                    &mut stream,
                    "404 Not Found",
                    "application/json",
                    "",
                    br#"{"error":"unknown or expired Mcp-Session-Id"}"#,
                )
                .await,
            );
            return;
        };
        (sid, sess)
    };

    let sse_requested = accepts_media_type(&head.headers, "text/event-stream");
    let json_accepted = accepts_json_or_default(&head.headers);
    let session_headers = format!(
        "{MCP_SESSION_ID_HEADER}: {session_id}\r\n{MCP_PROTOCOL_VERSION_HEADER}: {MCP_PROTOCOL_VERSION}\r\n"
    );

    let parsed_request = match parsed_result {
        Ok(val) => route_parsed_value_with_profile(val, config.server_options.execution.profile),
        Err(err) => parse_error_parsed_request(&err),
    };

    match parsed_request {
        ParsedRequest::ImmediateResponse(resp_line) => {
            if sse_requested && !json_accepted {
                let sse_body = format!("event: message\ndata: {resp_line}\n\n");
                drop(
                    write_simple_response(
                        &mut stream,
                        "200 OK",
                        "text/event-stream",
                        &session_headers,
                        sse_body.as_bytes(),
                    )
                    .await,
                );
            } else {
                drop(
                    write_simple_response(
                        &mut stream,
                        "200 OK",
                        "application/json",
                        &session_headers,
                        resp_line.as_bytes(),
                    )
                    .await,
                );
            }
        }
        ParsedRequest::NoopNotification => {
            drop(
                write_simple_response(
                    &mut stream,
                    "202 Accepted",
                    "application/json",
                    &session_headers,
                    b"",
                )
                .await,
            );
        }
        ParsedRequest::CancelNotification(maybe_key) => {
            if let Some(key) = maybe_key
                && let Ok(guard) = session.in_flight.lock()
                && let Some(entries) = guard.get(&key)
            {
                for (_, tok) in entries {
                    tok.cancel();
                }
            }
            drop(
                write_simple_response(
                    &mut stream,
                    "202 Accepted",
                    "application/json",
                    &session_headers,
                    b"",
                )
                .await,
            );
        }
        ParsedRequest::ToolCall {
            id,
            id_key,
            name,
            arguments,
            progress_token,
        } => {
            let rate_res = session
                .rate_limiter
                .lock()
                .map(|mut rl| rl.try_acquire())
                .unwrap_or(Ok(()));
            if let Err(retry_after_ms) = rate_res {
                let resp_line = rate_limit_error_line(id, retry_after_ms).unwrap_or_default();
                drop(
                    write_simple_response(
                        &mut stream,
                        "429 Too Many Requests",
                        "application/json",
                        &session_headers,
                        resp_line.as_bytes(),
                    )
                    .await,
                );
                return;
            }

            let tool_permit = match tokio::time::timeout(
                TOOL_QUEUE_WAIT_TIMEOUT,
                Arc::clone(&tool_sem).acquire_owned(),
            )
            .await
            {
                Ok(Ok(permit)) => permit,
                Ok(Err(_)) | Err(_) => {
                    let resp_line = rate_limit_error_line(id, 500).unwrap_or_default();
                    drop(
                        write_simple_response(
                            &mut stream,
                            "429 Too Many Requests",
                            "application/json",
                            &session_headers,
                            resp_line.as_bytes(),
                        )
                        .await,
                    );
                    return;
                }
            };
            let _tool_permit = tool_permit;

            let inv_id = sessions.next_invocation_id();
            let combined_cancel = CancellationToken::new();

            if let Ok(mut guard) = session.in_flight.lock() {
                guard
                    .entry(id_key.clone())
                    .or_default()
                    .push((inv_id, combined_cancel.clone()));
            }

            let use_sse_stream = sse_requested && (!json_accepted || progress_token.is_some());
            let (progress, prog_rx) = if let Some(tok) = progress_token {
                let (tx, rx) = mpsc::channel::<String>(32);
                (Some(McpProgressSink::new(tx, tok)), Some(rx))
            } else {
                (None, None)
            };
            let exec_opts = config.server_options.execution.clone();

            if use_sse_stream {
                let header = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-cache\r\nConnection: close\r\n{session_headers}\r\n"
                );
                if !write_sse_frame_with_timeout(
                    &mut stream,
                    header.as_bytes(),
                    false,
                    CONNECTION_WRITE_TIMEOUT,
                )
                .await
                {
                    combined_cancel.cancel();
                    remove_session_in_flight(&session, &id_key, inv_id);
                    return;
                }

                let task_cancel = combined_cancel.clone();
                let tool_fut = Box::pin(call_tool_rpc_cancellable_with_options_and_progress(
                    &name,
                    arguments,
                    &backend,
                    task_cancel,
                    &exec_opts,
                    progress,
                ));
                drive_sse_tool_call(
                    &mut stream,
                    id,
                    tool_fut,
                    prog_rx,
                    &combined_cancel,
                    &shutdown,
                    &session.cancel,
                    POST_CANCEL_AWAIT_TIMEOUT,
                )
                .await;
                combined_cancel.cancel();
                remove_session_in_flight(&session, &id_key, inv_id);
                return;
            } else {
                let fwd = prog_rx.map(|mut rx| {
                    let sse_tx = session.sse_tx.clone();
                    tokio::spawn(async move {
                        while let Some(prog_line) = rx.recv().await {
                            drop(sse_tx.send(prog_line));
                        }
                    })
                });
                let mut tool_fut = Box::pin(call_tool_rpc_cancellable_with_options_and_progress(
                    &name,
                    arguments,
                    &backend,
                    combined_cancel.clone(),
                    &exec_opts,
                    progress,
                ));
                let outcome = tokio::select! {
                    outcome = &mut tool_fut => outcome,
                    _ = shutdown.cancelled() => {
                        combined_cancel.cancel();
                        tokio::time::timeout(POST_CANCEL_AWAIT_TIMEOUT, &mut tool_fut)
                            .await
                            .unwrap_or_else(|_| Err(McpError::Core(broomie_core::BroomieError::Cancelled)))
                    }
                    _ = session.cancel.cancelled() => {
                        combined_cancel.cancel();
                        tokio::time::timeout(POST_CANCEL_AWAIT_TIMEOUT, &mut tool_fut)
                            .await
                            .unwrap_or_else(|_| Err(McpError::Core(broomie_core::BroomieError::Cancelled)))
                    }
                };
                // Drop `tool_fut` so any owned `McpProgressSink` sender closes before draining `fwd`.
                drop(tool_fut);
                if let Some(mut handle) = fwd
                    && tokio::time::timeout(PROGRESS_FORWARDER_DRAIN_TIMEOUT, &mut handle)
                        .await
                        .is_err()
                {
                    handle.abort();
                }
                let resp_line = tool_outcome_to_json_line(id, outcome).unwrap_or_default();
                drop(
                    write_simple_response(
                        &mut stream,
                        "200 OK",
                        "application/json",
                        &session_headers,
                        resp_line.as_bytes(),
                    )
                    .await,
                );
            }

            combined_cancel.cancel();
            remove_session_in_flight(&session, &id_key, inv_id);
        }
        ParsedRequest::ResourceRead { id, id_key, uri } => {
            let rate_res = session
                .rate_limiter
                .lock()
                .map(|mut rl| rl.try_acquire())
                .unwrap_or(Ok(()));
            if let Err(retry_after_ms) = rate_res {
                let resp_line = rate_limit_error_line(id, retry_after_ms).unwrap_or_default();
                drop(
                    write_simple_response(
                        &mut stream,
                        "429 Too Many Requests",
                        "application/json",
                        &session_headers,
                        resp_line.as_bytes(),
                    )
                    .await,
                );
                return;
            }

            let tool_permit = match tokio::time::timeout(
                TOOL_QUEUE_WAIT_TIMEOUT,
                Arc::clone(&tool_sem).acquire_owned(),
            )
            .await
            {
                Ok(Ok(permit)) => permit,
                Ok(Err(_)) | Err(_) => {
                    let resp_line = rate_limit_error_line(id, 500).unwrap_or_default();
                    drop(
                        write_simple_response(
                            &mut stream,
                            "429 Too Many Requests",
                            "application/json",
                            &session_headers,
                            resp_line.as_bytes(),
                        )
                        .await,
                    );
                    return;
                }
            };
            let _tool_permit = tool_permit;

            let inv_id = sessions.next_invocation_id();
            let combined_cancel = CancellationToken::new();

            if let Ok(mut guard) = session.in_flight.lock() {
                guard
                    .entry(id_key.clone())
                    .or_default()
                    .push((inv_id, combined_cancel.clone()));
            }

            let mut res_fut = Box::pin(read_resource(
                &uri,
                &backend,
                combined_cancel.clone(),
                &config.server_options.execution,
            ));
            let outcome = tokio::select! {
                outcome = &mut res_fut => outcome,
                _ = shutdown.cancelled() => {
                    combined_cancel.cancel();
                    tokio::time::timeout(POST_CANCEL_AWAIT_TIMEOUT, &mut res_fut)
                        .await
                        .unwrap_or_else(|_| Err(McpError::Core(broomie_core::BroomieError::Cancelled)))
                }
                _ = session.cancel.cancelled() => {
                    combined_cancel.cancel();
                    tokio::time::timeout(POST_CANCEL_AWAIT_TIMEOUT, &mut res_fut)
                        .await
                        .unwrap_or_else(|_| Err(McpError::Core(broomie_core::BroomieError::Cancelled)))
                }
            };
            combined_cancel.cancel();
            remove_session_in_flight(&session, &id_key, inv_id);

            let resp_line = resource_outcome_to_json_line(id, outcome).unwrap_or_default();
            if sse_requested && !json_accepted {
                let sse_body = format!("event: message\ndata: {resp_line}\n\n");
                drop(
                    write_simple_response(
                        &mut stream,
                        "200 OK",
                        "text/event-stream",
                        &session_headers,
                        sse_body.as_bytes(),
                    )
                    .await,
                );
            } else {
                drop(
                    write_simple_response(
                        &mut stream,
                        "200 OK",
                        "application/json",
                        &session_headers,
                        resp_line.as_bytes(),
                    )
                    .await,
                );
            }
        }
    }
}

async fn recv_opt_prog(rx: Option<&mut mpsc::Receiver<String>>) -> Option<String> {
    match rx {
        Some(rx) => rx.recv().await,
        None => std::future::pending().await,
    }
}

async fn wait_opt_sleep(sleep: Option<&mut std::pin::Pin<Box<tokio::time::Sleep>>>) {
    match sleep {
        Some(s) => s.as_mut().await,
        None => std::future::pending().await,
    }
}

#[allow(clippy::too_many_arguments)]
async fn drive_sse_tool_call<F>(
    stream: &mut TcpStream,
    id: Value,
    mut tool_fut: std::pin::Pin<Box<F>>,
    mut prog_rx: Option<mpsc::Receiver<String>>,
    combined_cancel: &CancellationToken,
    shutdown: &CancellationToken,
    session_cancel: &CancellationToken,
    post_cancel_timeout: Duration,
) where
    F: std::future::Future<Output = Result<crate::protocol::CallToolResult, McpError>>,
{
    let mut cancel_deadline: Option<std::pin::Pin<Box<tokio::time::Sleep>>> = combined_cancel
        .is_cancelled()
        .then(|| Box::pin(tokio::time::sleep(post_cancel_timeout)));
    let mut tool_done = false;
    let mut final_line = String::new();
    while !tool_done {
        if combined_cancel.is_cancelled() && cancel_deadline.is_none() {
            cancel_deadline = Some(Box::pin(tokio::time::sleep(post_cancel_timeout)));
        }
        tokio::select! {
            _ = shutdown.cancelled(), if !combined_cancel.is_cancelled() => {
                combined_cancel.cancel();
                cancel_deadline = Some(Box::pin(tokio::time::sleep(post_cancel_timeout)));
            }
            _ = session_cancel.cancelled(), if !combined_cancel.is_cancelled() => {
                combined_cancel.cancel();
                cancel_deadline = Some(Box::pin(tokio::time::sleep(post_cancel_timeout)));
            }
            _ = combined_cancel.cancelled(), if cancel_deadline.is_none() => {
                cancel_deadline = Some(Box::pin(tokio::time::sleep(post_cancel_timeout)));
            }
            () = wait_opt_sleep(cancel_deadline.as_mut()), if cancel_deadline.is_some() => {
                drop(tool_fut);
                let cancelled_line = tool_outcome_to_json_line(
                    id,
                    Err(McpError::Core(broomie_core::BroomieError::Cancelled)),
                )
                .unwrap_or_default();
                let final_evt = format!("event: message\ndata: {cancelled_line}\n\n");
                let _ = write_sse_frame_with_timeout(
                    stream,
                    final_evt.as_bytes(),
                    true,
                    CONNECTION_WRITE_TIMEOUT,
                )
                .await;
                return;
            }
            maybe_prog = recv_opt_prog(prog_rx.as_mut()), if prog_rx.is_some() => {
                if let Some(prog_line) = maybe_prog {
                    let sse_evt = format!("event: message\ndata: {prog_line}\n\n");
                    if !write_sse_frame_with_timeout(
                        stream,
                        sse_evt.as_bytes(),
                        true,
                        CONNECTION_WRITE_TIMEOUT,
                    )
                    .await
                    {
                        return;
                    }
                } else {
                    prog_rx = None;
                }
            }
            outcome = &mut tool_fut => {
                final_line = tool_outcome_to_json_line(id.clone(), outcome)
                    .unwrap_or_default();
                tool_done = true;
            }
        }
    }
    if let Some(mut rx) = prog_rx {
        while let Ok(prog_line) = rx.try_recv() {
            let sse_evt = format!("event: message\ndata: {prog_line}\n\n");
            if !write_sse_frame_with_timeout(
                stream,
                sse_evt.as_bytes(),
                false,
                CONNECTION_WRITE_TIMEOUT,
            )
            .await
            {
                return;
            }
        }
    }
    let final_evt = format!("event: message\ndata: {final_line}\n\n");
    let _ =
        write_sse_frame_with_timeout(stream, final_evt.as_bytes(), true, CONNECTION_WRITE_TIMEOUT)
            .await;
}

fn remove_session_in_flight(session: &SessionState, id_key: &RequestIdKey, inv_id: u64) {
    if let Ok(mut guard) = session.in_flight.lock()
        && let Some(entries) = guard.get_mut(id_key)
    {
        entries.retain(|(id, _)| *id != inv_id);
        if entries.is_empty() {
            guard.remove(id_key);
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::Ordering;
    use std::time::Duration;

    use super::{McpServerOptions, SessionStore};

    fn set_session_seq(store: &SessionStore, session_id: &str, seq: u64) {
        let state = {
            let guard = store.sessions.lock().expect("sessions mutex");
            guard.get(session_id).cloned().expect("session present")
        };
        state.last_seen_seq.store(seq, Ordering::Relaxed);
    }

    #[test]
    fn evicts_least_recently_seen_session_not_oldest_created() {
        let store =
            SessionStore::with_max_active_sessions(3, crate::server::McpRateLimitConfig::default());
        let options = McpServerOptions::default();

        let (oldest_id, oldest_state) = store.create_session(&options).expect("create session");
        let (second_oldest_id, second_oldest_state) =
            store.create_session(&options).expect("create session");
        let (newest_id, newest_state) = store.create_session(&options).expect("create session");

        set_session_seq(&store, &oldest_id, 1);
        set_session_seq(&store, &second_oldest_id, 2);
        set_session_seq(&store, &newest_id, 3);
        store.access_seq.store(10, Ordering::Relaxed);

        // Touching the oldest-created session makes it the most recently seen.
        assert!(store.get(&oldest_id).is_some());

        let (fresh_id, fresh_state) = store.create_session(&options).expect("create session");

        assert!(
            store.get(&second_oldest_id).is_none(),
            "least-recently-seen session must be evicted"
        );
        assert!(
            store.get(&oldest_id).is_some(),
            "recently touched session must survive eviction"
        );
        assert!(store.get(&newest_id).is_some());
        assert!(store.get(&fresh_id).is_some());

        assert!(second_oldest_state.cancel.is_cancelled());
        assert!(!oldest_state.cancel.is_cancelled());
        assert!(!newest_state.cancel.is_cancelled());
        assert!(!fresh_state.cancel.is_cancelled());
        assert_eq!(store.sessions.lock().expect("sessions mutex").len(), 3);
    }

    #[tokio::test]
    async fn early_reject_413_drains_bounded_and_normal_response_skips_drain() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::{TcpListener, TcpStream};

        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("local addr");
        let (client_res, accept_res) = tokio::join!(TcpStream::connect(addr), listener.accept());
        let mut client = client_res.expect("connect");
        let (mut server, _) = accept_res.expect("accept");

        // Keep client write half open (no unread payload); normal response must return immediately
        // without blocking on peer EOF or draining.
        super::write_simple_response(
            &mut server,
            "401 Unauthorized",
            "application/json",
            "",
            b"{}",
        )
        .await
        .expect("401 write");
        drop(server);
        let mut buf = Vec::new();
        tokio::time::timeout(Duration::from_secs(2), client.read_to_end(&mut buf))
            .await
            .expect("401 read must not time out")
            .expect("read 401");
        assert!(String::from_utf8_lossy(&buf).starts_with("HTTP/1.1 401"));

        // Early reject (`413`) performs bounded half-close + drain and still delivers full response.
        let (client2_res, accept2_res) = tokio::join!(TcpStream::connect(addr), listener.accept());
        let client2 = client2_res.expect("connect2");
        let (mut server2, _) = accept2_res.expect("accept2");
        let (mut c2_read, mut c2_write) = client2.into_split();
        let writer_task = tokio::spawn(async move {
            // Write oversized body concurrently so send-buffer pressure never blocks server drain.
            let payload = vec![b'x'; 128 * 1024];
            drop(c2_write.write_all(&payload).await);
            drop(c2_write.shutdown().await);
        });
        super::write_early_reject_response(
            &mut server2,
            "413 Payload Too Large",
            "application/json",
            "",
            br#"{"error":"too large"}"#,
        )
        .await
        .expect("413 write");
        drop(server2);
        let mut buf2 = Vec::new();
        tokio::time::timeout(Duration::from_secs(2), c2_read.read_to_end(&mut buf2))
            .await
            .expect("413 read must not time out")
            .expect("read 413");
        assert!(String::from_utf8_lossy(&buf2).starts_with("HTTP/1.1 413"));
        drop(writer_task.await);
    }

    #[tokio::test]
    async fn sse_write_times_out_when_peer_stalls() {
        use tokio::io::AsyncWriteExt;
        use tokio::net::{TcpListener, TcpStream};

        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("local addr");
        let peer_fut = TcpStream::connect(addr);
        let accept_fut = listener.accept();
        let (peer_res, accept_res) = tokio::join!(peer_fut, accept_fut);
        let _peer = peer_res.expect("peer connect");
        let (mut server_stream, _) = accept_res.expect("accept");

        // Fill kernel send buffer until a write would block, then verify timeout trips cleanly.
        let chunk = vec![b'x'; 64 * 1024];
        let mut timed_out = false;
        for _ in 0..256 {
            if !super::write_sse_frame_with_timeout(
                &mut server_stream,
                &chunk,
                true,
                Duration::from_millis(25),
            )
            .await
            {
                timed_out = true;
                break;
            }
        }
        assert!(timed_out, "stalled peer should trigger SSE write timeout");
        drop(server_stream.shutdown().await);
    }

    #[tokio::test]
    async fn read_chunked_body_decodes_many_small_chunks() {
        use tokio::io::AsyncWriteExt;
        use tokio::net::{TcpListener, TcpStream};

        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("local addr");
        let (client_res, accept_res) = tokio::join!(TcpStream::connect(addr), listener.accept());
        let mut client = client_res.expect("connect");
        let (mut server, _) = accept_res.expect("accept");

        let mut expected = Vec::new();
        let mut encoded = Vec::new();
        for i in 0..600u32 {
            let piece = format!("chunk-{i:04}-payload;");
            encoded.extend_from_slice(format!("{:x}\r\n", piece.len()).as_bytes());
            encoded.extend_from_slice(piece.as_bytes());
            encoded.extend_from_slice(b"\r\n");
            expected.extend_from_slice(piece.as_bytes());
        }
        encoded.extend_from_slice(b"0\r\n\r\n");

        let writer = tokio::spawn(async move {
            client.write_all(&encoded).await.expect("write chunks");
            client.shutdown().await.expect("shutdown");
        });

        match super::read_chunked_body(&mut server, Vec::new(), 1024 * 1024).await {
            super::BodyReadOutcome::Bytes(bytes) => assert_eq!(bytes, expected),
            other => panic!(
                "expected decoded bytes, got {}",
                match other {
                    super::BodyReadOutcome::TooLarge => "TooLarge",
                    super::BodyReadOutcome::BadRequest(msg) => msg,
                    super::BodyReadOutcome::IoError => "IoError",
                    super::BodyReadOutcome::Bytes(_) => unreachable!(),
                }
            ),
        }
        writer.await.expect("writer join");
    }

    #[tokio::test]
    async fn slow_loris_head_and_body_respect_total_deadline() {
        use tokio::io::AsyncWriteExt;
        use tokio::net::{TcpListener, TcpStream};

        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("local addr");
        let (client_res, accept_res) = tokio::join!(TcpStream::connect(addr), listener.accept());
        let mut client = client_res.expect("connect");
        let (mut server, _) = accept_res.expect("accept");

        let writer = tokio::spawn(async move {
            for byte in b"POST /mcp HTTP/1.1\r\nHost: localhost\r\n" {
                if client.write_all(&[*byte]).await.is_err() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(30)).await;
            }
        });

        let head =
            super::read_http_head_with_timeout(&mut server, Duration::from_millis(120)).await;
        assert!(
            matches!(head, super::HeadReadOutcome::IoClosed),
            "slow-loris header trickle should hit the single total deadline"
        );
        writer.abort();

        let (client_res, accept_res) = tokio::join!(TcpStream::connect(addr), listener.accept());
        let mut client = client_res.expect("connect body");
        let (mut server, _) = accept_res.expect("accept body");

        let body_writer = tokio::spawn(async move {
            for _ in 0..20 {
                if client.write_all(b"a").await.is_err() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(30)).await;
            }
        });
        let headers = vec![("content-length".to_string(), "100".to_string())];
        let body = super::read_request_body_with_timeout(
            &mut server,
            &headers,
            Vec::new(),
            1024,
            Duration::from_millis(120),
        )
        .await;
        assert!(
            matches!(body, super::BodyReadOutcome::IoError),
            "slow-loris body trickle should hit the single total deadline"
        );
        body_writer.abort();
    }

    #[tokio::test]
    async fn sse_tools_call_emits_cancelled_error_after_post_cancel_timeout() {
        use serde_json::{Value, json};
        use tokio::io::AsyncReadExt;
        use tokio::net::{TcpListener, TcpStream};
        use tokio_util::sync::CancellationToken;

        use crate::error::McpError;

        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("local addr");
        let (client_res, accept_res) = tokio::join!(TcpStream::connect(addr), listener.accept());
        let mut client = client_res.expect("connect");
        let (mut server, _) = accept_res.expect("accept");

        let combined_cancel = CancellationToken::new();
        let shutdown = CancellationToken::new();
        let session_cancel = CancellationToken::new();
        let trigger_cancel = combined_cancel.clone();

        let cancel_task = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(20)).await;
            trigger_cancel.cancel();
        });

        let pending_tool = Box::pin(std::future::pending::<
            Result<crate::protocol::CallToolResult, McpError>,
        >());
        super::drive_sse_tool_call(
            &mut server,
            json!(42),
            pending_tool,
            None,
            &combined_cancel,
            &shutdown,
            &session_cancel,
            Duration::from_millis(60),
        )
        .await;
        drop(server);
        cancel_task.await.expect("cancel task");

        let mut raw = String::new();
        tokio::time::timeout(Duration::from_secs(2), client.read_to_string(&mut raw))
            .await
            .expect("read timeout")
            .expect("read sse frame");
        let data_line = raw
            .lines()
            .find_map(|line| line.strip_prefix("data: "))
            .expect("SSE frame must contain data line");
        let parsed: Value = serde_json::from_str(data_line).expect("valid JSON-RPC frame");
        assert_eq!(parsed["id"], json!(42));
        assert_eq!(
            parsed["result"]["isError"],
            json!(true),
            "expected cancelled MCP tool error result, got {parsed}"
        );
        assert!(
            parsed["result"]["content"][0]["text"]
                .as_str()
                .is_some_and(|t| t.to_ascii_lowercase().contains("cancel")),
            "expected cancellation message, got {parsed}"
        );
    }
}
