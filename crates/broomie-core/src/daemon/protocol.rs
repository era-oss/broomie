use broomie_platform::{PlatformProfile, StandardPaths};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncWrite, AsyncWriteExt};

use crate::config::BroomieConfig;
use crate::error::BroomieError;
use crate::events::{CoreCommand, CoreEvent};

/// Current wire protocol version for the Broomie daemon NDJSON IPC channel.
pub const DAEMON_PROTOCOL_VERSION: u32 = 1;

/// Maximum permitted size of a single NDJSON IPC frame (64 MiB).
pub const MAX_DAEMON_FRAME_BYTES: usize = 64 * 1024 * 1024;

/// Typed write error separating pre-wire rejection (stream still healthy) from transport failure.
#[derive(Debug)]
pub(crate) enum FrameWriteError {
    RejectedBeforeWrite(String),
    Transport(std::io::Error),
}

impl From<FrameWriteError> for BroomieError {
    fn from(err: FrameWriteError) -> Self {
        match err {
            FrameWriteError::RejectedBeforeWrite(msg) => Self::Other(msg),
            FrameWriteError::Transport(io) => Self::Io(io),
        }
    }
}

/// Frontend kind reported during the daemon `Hello` handshake.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClientKind {
    Cli,
    Tui,
    Gui,
}

/// Lifecycle state of a detached background job managed by the daemon.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BackgroundJobState {
    Running,
    Completed,
    Failed,
    Cancelled,
}

/// Metadata describing a detached background job.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackgroundJobInfo {
    pub job_id: String,
    pub label: String,
    pub state: BackgroundJobState,
    pub started_at: DateTime<Utc>,
    pub finished_at: Option<DateTime<Utc>>,
    pub event_count: usize,
    pub error: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dedup_key: Option<String>,
}

impl Default for BackgroundJobInfo {
    fn default() -> Self {
        Self {
            job_id: String::new(),
            label: String::new(),
            state: BackgroundJobState::Running,
            started_at: Utc::now(),
            finished_at: None,
            event_count: 0,
            error: None,
            dedup_key: None,
        }
    }
}

/// Live runtime diagnostics returned by `DaemonStatus`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DaemonStatusInfo {
    pub pid: u32,
    pub binary_version: String,
    pub build_id: String,
    pub protocol_version: u32,
    pub uptime_secs: u64,
    pub persistent: bool,
    pub idle_timeout_secs: Option<u64>,
    pub connected_clients: usize,
    pub active_commands: usize,
    pub active_jobs: usize,
    pub total_jobs: usize,
    pub sentinel_embedded: bool,
    pub socket_path: String,
    pub warm_telemetry_ready: bool,
}

/// Client-to-daemon NDJSON frame.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ClientFrame {
    Hello {
        protocol_version: u32,
        binary_version: String,
        build_id: String,
        client_kind: ClientKind,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        storage_schema_version: Option<i64>,
    },
    Execute {
        req_id: u64,
        cmd: Box<CoreCommand>,
    },
    Cancel {
        req_id: u64,
    },
    SubmitJob {
        req_id: u64,
        label: String,
        cmd: Box<CoreCommand>,
    },
    ListJobs {
        req_id: u64,
    },
    AttachJob {
        req_id: u64,
        job_id: String,
    },
    CancelJob {
        req_id: u64,
        job_id: String,
    },
    DaemonStatus {
        req_id: u64,
    },
    DaemonShutdown {
        req_id: u64,
        graceful: bool,
        force: bool,
    },
}

impl ClientFrame {
    /// Returns the request ID associated with this client frame, if any.
    #[must_use]
    pub const fn req_id(&self) -> Option<u64> {
        match self {
            Self::Hello { .. } => None,
            Self::Execute { req_id, .. }
            | Self::Cancel { req_id }
            | Self::SubmitJob { req_id, .. }
            | Self::ListJobs { req_id }
            | Self::AttachJob { req_id, .. }
            | Self::CancelJob { req_id, .. }
            | Self::DaemonStatus { req_id }
            | Self::DaemonShutdown { req_id, .. } => Some(*req_id),
        }
    }
}

/// Daemon-to-client NDJSON frame.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ServerFrame {
    Welcome {
        protocol_version: u32,
        binary_version: String,
        build_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        storage_schema_version: Option<i64>,
        pid: u32,
        uptime_secs: u64,
        persistent: bool,
        idle_timeout_secs: Option<u64>,
        active_jobs: usize,
        active_mutating_tasks: usize,
        socket_path: String,
        profile: Box<PlatformProfile>,
        config: Box<BroomieConfig>,
        paths: Box<StandardPaths>,
        passwordless_elevation: bool,
    },
    Event {
        req_id: u64,
        event: Box<CoreEvent>,
    },
    CommandDone {
        req_id: u64,
        ok: bool,
        error: Option<String>,
    },
    JobSubmitted {
        req_id: u64,
        job: BackgroundJobInfo,
    },
    JobsList {
        req_id: u64,
        jobs: Vec<BackgroundJobInfo>,
    },
    JobEvent {
        req_id: u64,
        job_id: String,
        event: Box<CoreEvent>,
    },
    JobDone {
        req_id: u64,
        job: BackgroundJobInfo,
    },
    JobCancelled {
        req_id: u64,
        job_id: String,
        cancelled: bool,
    },
    Status {
        req_id: u64,
        status: DaemonStatusInfo,
    },
    ShutdownAck {
        req_id: u64,
        accepted: bool,
        reason: String,
    },
    Error {
        req_id: Option<u64>,
        message: String,
    },
}

impl ServerFrame {
    /// Returns the request ID associated with this server frame, if any.
    #[must_use]
    pub const fn req_id(&self) -> Option<u64> {
        match self {
            Self::Welcome { .. } => None,
            Self::Error { req_id, .. } => *req_id,
            Self::Event { req_id, .. }
            | Self::CommandDone { req_id, .. }
            | Self::JobSubmitted { req_id, .. }
            | Self::JobsList { req_id, .. }
            | Self::JobEvent { req_id, .. }
            | Self::JobDone { req_id, .. }
            | Self::JobCancelled { req_id, .. }
            | Self::Status { req_id, .. }
            | Self::ShutdownAck { req_id, .. } => Some(*req_id),
        }
    }
}

/// Writes a single serialized NDJSON frame (newline-terminated), distinguishing pre-write framing
/// rejection from transport I/O failures so callers can isolate oversized frames per request.
pub(crate) async fn write_frame_typed<W, T>(
    writer: &mut W,
    frame: &T,
) -> Result<(), FrameWriteError>
where
    W: AsyncWrite + Unpin,
    T: Serialize,
{
    let mut line = serde_json::to_vec(frame).map_err(|e| {
        FrameWriteError::RejectedBeforeWrite(format!("failed to serialize daemon frame: {e}"))
    })?;
    if line.len() >= MAX_DAEMON_FRAME_BYTES {
        return Err(FrameWriteError::RejectedBeforeWrite(format!(
            "daemon frame exceeds {} byte limit ({} bytes)",
            MAX_DAEMON_FRAME_BYTES,
            line.len()
        )));
    }
    line.push(b'\n');
    writer
        .write_all(&line)
        .await
        .map_err(FrameWriteError::Transport)?;
    writer.flush().await.map_err(FrameWriteError::Transport)?;
    Ok(())
}

/// Writes a single serialized NDJSON frame (newline-terminated) bounded by [`MAX_DAEMON_FRAME_BYTES`].
pub async fn write_frame<W, T>(writer: &mut W, frame: &T) -> Result<(), BroomieError>
where
    W: AsyncWrite + Unpin,
    T: Serialize,
{
    write_frame_typed(writer, frame)
        .await
        .map_err(BroomieError::from)
}

/// Safe structural metadata extracted from a raw NDJSON daemon frame without copying payload values.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SafeNdjsonEnvelope {
    pub frame_bytes: usize,
    pub frame_type: Option<String>,
    pub variant: Option<String>,
    pub req_id: Option<u64>,
    pub top_level_keys: Vec<String>,
}

fn sanitize_envelope_tag(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 64 {
        return None;
    }
    if trimmed
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-'))
    {
        Some(trimmed.to_string())
    } else {
        None
    }
}

fn extract_variant_from_value(val: &serde_json::Value) -> Option<String> {
    match val {
        serde_json::Value::Object(map) => map.keys().next().and_then(|k| sanitize_envelope_tag(k)),
        serde_json::Value::String(s) => sanitize_envelope_tag(s),
        _ => None,
    }
}

fn find_json_object_field_value_start<'a>(line: &'a str, key: &str) -> Option<&'a str> {
    let needle = format!("\"{key}\"");
    let mut search_from = 0usize;
    while let Some(rel) = line[search_from..].find(&needle) {
        let idx = search_from + rel;
        search_from = idx + needle.len();
        let rest = line[search_from..].trim_start();
        if let Some(after_colon) = rest.strip_prefix(':') {
            return Some(after_colon.trim_start());
        }
    }
    None
}

fn scan_json_string_field_tag(line: &str, key: &str) -> Option<String> {
    let rest = find_json_object_field_value_start(line, key)?;
    if let Some(after_quote) = rest.strip_prefix('"') {
        let end = after_quote.find('"')?;
        return sanitize_envelope_tag(&after_quote[..end]);
    }
    if let Some(after_brace) = rest.strip_prefix('{') {
        let inner = after_brace.trim_start();
        let after_q = inner.strip_prefix('"')?;
        let end = after_q.find('"')?;
        return sanitize_envelope_tag(&after_q[..end]);
    }
    None
}

fn scan_json_u64_field(line: &str, key: &str) -> Option<u64> {
    let rest = find_json_object_field_value_start(line, key)?;
    let digits_len = rest.bytes().take_while(u8::is_ascii_digit).count();
    if digits_len == 0 {
        return None;
    }
    rest[..digits_len].parse::<u64>().ok()
}

/// Extracts ONLY safe structural envelope metadata (`bytes`, `"type"`, nested `"event"`/`"cmd"`
/// variant tag, `"req_id"`, and top-level key names) from a raw NDJSON frame string — never
/// retaining field payload values.
#[must_use]
pub fn extract_safe_ndjson_envelope(line: &str) -> SafeNdjsonEnvelope {
    let frame_bytes = line.len();
    if let Ok(serde_json::Value::Object(map)) = serde_json::from_str::<serde_json::Value>(line) {
        let frame_type = map
            .get("type")
            .and_then(|v| v.as_str())
            .and_then(sanitize_envelope_tag);
        let req_id = map.get("req_id").and_then(|v| v.as_u64());
        let variant = map
            .get("event")
            .or_else(|| map.get("cmd"))
            .or_else(|| map.get("command"))
            .and_then(extract_variant_from_value);
        let top_level_keys = map
            .keys()
            .take(12)
            .filter_map(|k| sanitize_envelope_tag(k))
            .collect();
        return SafeNdjsonEnvelope {
            frame_bytes,
            frame_type,
            variant,
            req_id,
            top_level_keys,
        };
    }

    let frame_type = scan_json_string_field_tag(line, "type");
    let req_id = scan_json_u64_field(line, "req_id");
    let variant = scan_json_string_field_tag(line, "event")
        .or_else(|| scan_json_string_field_tag(line, "cmd"))
        .or_else(|| scan_json_string_field_tag(line, "command"));
    SafeNdjsonEnvelope {
        frame_bytes,
        frame_type,
        variant,
        req_id,
        top_level_keys: Vec::new(),
    }
}

fn sanitize_serde_json_error(err: &serde_json::Error) -> String {
    let raw = err.to_string();
    let mut out = String::with_capacity(raw.len());
    let mut chars = raw.char_indices();
    while let Some((_, ch)) = chars.next() {
        if ch == '"' {
            out.push_str("\"[REDACTED]\"");
            let mut escaped = false;
            for (_, inner) in chars.by_ref() {
                if escaped {
                    escaped = false;
                } else if inner == '\\' {
                    escaped = true;
                } else if inner == '"' {
                    break;
                }
            }
        } else {
            out.push(ch);
        }
    }
    crate::diagnostics::scrub_secret_value(&out)
}

/// Reads and deserializes one NDJSON frame, enforcing [`MAX_DAEMON_FRAME_BYTES`] before buffering.
///
/// Returns `Ok(None)` on clean EOF.
pub async fn read_frame<R, T>(reader: &mut R) -> Result<Option<T>, BroomieError>
where
    R: AsyncBufRead + Unpin,
    T: for<'de> Deserialize<'de>,
{
    let Some(line) = read_bounded_line(reader, MAX_DAEMON_FRAME_BYTES).await? else {
        return Ok(None);
    };
    let parsed = serde_json::from_str::<T>(&line).map_err(|e| {
        let env = extract_safe_ndjson_envelope(&line);
        let err_msg = sanitize_serde_json_error(&e);
        BroomieError::Other(format!(
            "invalid daemon NDJSON frame (bytes={}, type={}, variant={}, req_id={}, line={}, col={}): {err_msg}",
            env.frame_bytes,
            env.frame_type.as_deref().unwrap_or("unknown"),
            env.variant.as_deref().unwrap_or("none"),
            env.req_id
                .map_or_else(|| "none".to_string(), |id| id.to_string()),
            e.line(),
            e.column(),
        ))
    })?;
    Ok(Some(parsed))
}

async fn read_bounded_line<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    max_bytes: usize,
) -> Result<Option<String>, BroomieError> {
    let mut buf = Vec::new();
    loop {
        let available = reader.fill_buf().await?;
        if available.is_empty() {
            if buf.is_empty() {
                return Ok(None);
            }
            break;
        }
        if let Some(nl_pos) = available.iter().position(|&b| b == b'\n') {
            let chunk_len = nl_pos + 1;
            if buf.len().saturating_add(chunk_len) > max_bytes {
                return Err(BroomieError::Other(format!(
                    "daemon frame exceeded {max_bytes} byte limit"
                )));
            }
            buf.extend_from_slice(&available[..nl_pos]);
            reader.consume(chunk_len);
            break;
        }
        let avail_len = available.len();
        if buf.len().saturating_add(avail_len) > max_bytes {
            return Err(BroomieError::Other(format!(
                "daemon frame exceeded {max_bytes} byte limit"
            )));
        }
        buf.extend_from_slice(available);
        reader.consume(avail_len);
    }

    while buf.last() == Some(&b'\r') {
        buf.pop();
    }
    if buf.is_empty() {
        return Err(BroomieError::Other(
            "empty NDJSON frame received".to_string(),
        ));
    }
    String::from_utf8(buf)
        .map(Some)
        .map_err(|e| BroomieError::Other(format!("daemon frame is not valid UTF-8: {e}")))
}

/// Returns a self-describing JSON Schema for the Broomie daemon IPC protocol.
pub fn daemon_protocol_schema() -> serde_json::Value {
    serde_json::json!({
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "title": "Broomie Daemon IPC Protocol",
        "protocol_version": DAEMON_PROTOCOL_VERSION,
        "framing": "ndjson",
        "max_frame_bytes": MAX_DAEMON_FRAME_BYTES,
        "endpoints": endpoints_schema(),
        "$defs": {
            "ClientKind": {
                "type": "string",
                "enum": ["cli", "tui", "gui"]
            },
            "BackgroundJobState": {
                "type": "string",
                "enum": ["running", "completed", "failed", "cancelled"]
            },
            "BackgroundJobInfo": background_job_info_schema(),
            "DaemonStatusInfo": daemon_status_info_schema(),
            "ClientFrame": client_frame_schema(),
            "ServerFrame": server_frame_schema()
        }
    })
}

fn endpoints_schema() -> serde_json::Value {
    serde_json::json!({
        "unix": {
            "transport": "AF_UNIX stream socket",
            "default_path": "$XDG_RUNTIME_DIR/broomie/daemon.sock",
            "lock_path": "$XDG_RUNTIME_DIR/broomie/daemon.lock",
            "max_sun_path_bytes": 100,
            "permissions": {
                "directory": "0700",
                "socket": "0600",
                "peer_auth": "SO_PEERCRED / getpeereid uid == geteuid"
            }
        },
        "windows": {
            "transport": "Named Pipe",
            "default_path": r"\\.\pipe\broomie-daemon-<sid_or_user>",
            "lock_path": r"<state_dir>\daemon.lock",
            "security": "SDDL D:P(A;;GA;;;SY)(A;;GA;;;{USER_SID})S:(ML;;NRNW;;;{ME|HI}) + PIPE_REJECT_REMOTE_CLIENTS"
        }
    })
}

fn background_job_info_schema() -> serde_json::Value {
    serde_json::json!({
        "type": "object",
        "required": ["job_id", "label", "state", "started_at", "event_count"],
        "properties": {
            "job_id": { "type": "string" },
            "label": { "type": "string" },
            "state": { "$ref": "#/$defs/BackgroundJobState" },
            "started_at": { "type": "string", "format": "date-time" },
            "finished_at": { "type": ["string", "null"], "format": "date-time" },
            "event_count": { "type": "integer", "minimum": 0 },
            "error": { "type": ["string", "null"] },
            "dedup_key": { "type": ["string", "null"] }
        }
    })
}

fn daemon_status_info_schema() -> serde_json::Value {
    serde_json::json!({
        "type": "object",
        "required": [
            "pid", "binary_version", "build_id", "protocol_version",
            "uptime_secs", "persistent", "connected_clients",
            "active_commands", "active_jobs", "total_jobs",
            "sentinel_embedded", "socket_path", "warm_telemetry_ready"
        ],
        "properties": {
            "pid": { "type": "integer", "minimum": 0 },
            "binary_version": { "type": "string" },
            "build_id": { "type": "string" },
            "protocol_version": { "type": "integer", "minimum": 1 },
            "uptime_secs": { "type": "integer", "minimum": 0 },
            "persistent": { "type": "boolean" },
            "idle_timeout_secs": { "type": ["integer", "null"], "minimum": 0 },
            "connected_clients": { "type": "integer", "minimum": 0 },
            "active_commands": { "type": "integer", "minimum": 0 },
            "active_jobs": { "type": "integer", "minimum": 0 },
            "total_jobs": { "type": "integer", "minimum": 0 },
            "sentinel_embedded": { "type": "boolean" },
            "socket_path": { "type": "string" },
            "warm_telemetry_ready": { "type": "boolean" }
        }
    })
}

fn client_frame_schema() -> serde_json::Value {
    serde_json::json!({
        "type": "object",
        "discriminator": { "propertyName": "type" },
        "oneOf": [
            {
                "type": "object",
                "required": ["type", "protocol_version", "binary_version", "build_id", "client_kind"],
                "properties": {
                    "type": { "const": "hello" },
                    "protocol_version": { "type": "integer" },
                    "binary_version": { "type": "string" },
                    "build_id": { "type": "string" },
                    "client_kind": { "$ref": "#/$defs/ClientKind" },
                    "storage_schema_version": { "type": ["integer", "null"] }
                }
            },
            {
                "type": "object",
                "required": ["type", "req_id", "cmd"],
                "properties": {
                    "type": { "const": "execute" },
                    "req_id": { "type": "integer", "minimum": 0 },
                    "cmd": { "type": "object", "description": "CoreCommand" }
                }
            },
            {
                "type": "object",
                "required": ["type", "req_id"],
                "properties": {
                    "type": { "const": "cancel" },
                    "req_id": { "type": "integer", "minimum": 0 }
                }
            },
            {
                "type": "object",
                "required": ["type", "req_id", "label", "cmd"],
                "properties": {
                    "type": { "const": "submit_job" },
                    "req_id": { "type": "integer", "minimum": 0 },
                    "label": { "type": "string" },
                    "cmd": { "type": "object", "description": "Read-only/scan CoreCommand" }
                }
            },
            {
                "type": "object",
                "required": ["type", "req_id"],
                "properties": {
                    "type": { "const": "list_jobs" },
                    "req_id": { "type": "integer", "minimum": 0 }
                }
            },
            {
                "type": "object",
                "required": ["type", "req_id", "job_id"],
                "properties": {
                    "type": { "const": "attach_job" },
                    "req_id": { "type": "integer", "minimum": 0 },
                    "job_id": { "type": "string" }
                }
            },
            {
                "type": "object",
                "required": ["type", "req_id", "job_id"],
                "properties": {
                    "type": { "const": "cancel_job" },
                    "req_id": { "type": "integer", "minimum": 0 },
                    "job_id": { "type": "string" }
                }
            },
            {
                "type": "object",
                "required": ["type", "req_id"],
                "properties": {
                    "type": { "const": "daemon_status" },
                    "req_id": { "type": "integer", "minimum": 0 }
                }
            },
            {
                "type": "object",
                "required": ["type", "req_id", "graceful", "force"],
                "properties": {
                    "type": { "const": "daemon_shutdown" },
                    "req_id": { "type": "integer", "minimum": 0 },
                    "graceful": { "type": "boolean" },
                    "force": { "type": "boolean" }
                }
            }
        ]
    })
}

fn server_frame_schema() -> serde_json::Value {
    serde_json::json!({
        "type": "object",
        "discriminator": { "propertyName": "type" },
        "oneOf": [
            {
                "type": "object",
                "required": [
                    "type", "protocol_version", "binary_version", "build_id",
                    "pid", "uptime_secs", "persistent", "active_jobs",
                    "active_mutating_tasks", "socket_path", "profile",
                    "config", "paths", "passwordless_elevation"
                ],
                "properties": {
                    "type": { "const": "welcome" },
                    "protocol_version": { "type": "integer" },
                    "binary_version": { "type": "string" },
                    "build_id": { "type": "string" },
                    "storage_schema_version": { "type": ["integer", "null"] },
                    "pid": { "type": "integer" },
                    "uptime_secs": { "type": "integer" },
                    "persistent": { "type": "boolean" },
                    "idle_timeout_secs": { "type": ["integer", "null"] },
                    "active_jobs": { "type": "integer" },
                    "active_mutating_tasks": { "type": "integer" },
                    "socket_path": { "type": "string" },
                    "profile": { "type": "object" },
                    "config": { "type": "object" },
                    "paths": { "type": "object" },
                    "passwordless_elevation": { "type": "boolean" }
                }
            },
            {
                "type": "object",
                "required": ["type", "req_id", "event"],
                "properties": {
                    "type": { "const": "event" },
                    "req_id": { "type": "integer" },
                    "event": { "type": "object", "description": "CoreEvent" }
                }
            },
            {
                "type": "object",
                "required": ["type", "req_id", "ok"],
                "properties": {
                    "type": { "const": "command_done" },
                    "req_id": { "type": "integer" },
                    "ok": { "type": "boolean" },
                    "error": { "type": ["string", "null"] }
                }
            },
            {
                "type": "object",
                "required": ["type", "req_id", "job"],
                "properties": {
                    "type": { "const": "job_submitted" },
                    "req_id": { "type": "integer" },
                    "job": { "$ref": "#/$defs/BackgroundJobInfo" }
                }
            },
            {
                "type": "object",
                "required": ["type", "req_id", "jobs"],
                "properties": {
                    "type": { "const": "jobs_list" },
                    "req_id": { "type": "integer" },
                    "jobs": {
                        "type": "array",
                        "items": { "$ref": "#/$defs/BackgroundJobInfo" }
                    }
                }
            },
            {
                "type": "object",
                "required": ["type", "req_id", "job_id", "event"],
                "properties": {
                    "type": { "const": "job_event" },
                    "req_id": { "type": "integer" },
                    "job_id": { "type": "string" },
                    "event": { "type": "object", "description": "CoreEvent" }
                }
            },
            {
                "type": "object",
                "required": ["type", "req_id", "job"],
                "properties": {
                    "type": { "const": "job_done" },
                    "req_id": { "type": "integer" },
                    "job": { "$ref": "#/$defs/BackgroundJobInfo" }
                }
            },
            {
                "type": "object",
                "required": ["type", "req_id", "job_id", "cancelled"],
                "properties": {
                    "type": { "const": "job_cancelled" },
                    "req_id": { "type": "integer" },
                    "job_id": { "type": "string" },
                    "cancelled": { "type": "boolean" }
                }
            },
            {
                "type": "object",
                "required": ["type", "req_id", "status"],
                "properties": {
                    "type": { "const": "status" },
                    "req_id": { "type": "integer" },
                    "status": { "$ref": "#/$defs/DaemonStatusInfo" }
                }
            },
            {
                "type": "object",
                "required": ["type", "req_id", "accepted", "reason"],
                "properties": {
                    "type": { "const": "shutdown_ack" },
                    "req_id": { "type": "integer" },
                    "accepted": { "type": "boolean" },
                    "reason": { "type": "string" }
                }
            },
            {
                "type": "object",
                "required": ["type", "message"],
                "properties": {
                    "type": { "const": "error" },
                    "req_id": { "type": ["integer", "null"] },
                    "message": { "type": "string" }
                }
            }
        ]
    })
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use tokio::io::BufReader;

    use super::*;

    #[tokio::test]
    async fn read_frame_error_includes_safe_envelope_without_leaking_field_values() {
        let secret = "super_secret_payload_value_xyz";
        let malformed_json = format!(
            "{{\"type\":\"event\",\"req_id\":42,\"event\":{{\"ScanProgress\":{{\"module_id\":\"{secret}\",\"scanned_files\":\"not_a_number\",\"found_bytes\":0}}}}}}\n"
        );
        let mut reader = BufReader::new(malformed_json.as_bytes());
        let err = read_frame::<_, ServerFrame>(&mut reader)
            .await
            .expect_err("malformed frame must fail");
        let msg = err.to_string();
        assert!(msg.contains("bytes="), "expected bytes= in {msg}");
        assert!(msg.contains("type=event"), "expected type=event in {msg}");
        assert!(
            msg.contains("variant=ScanProgress"),
            "expected variant=ScanProgress in {msg}"
        );
        assert!(msg.contains("req_id=42"), "expected req_id=42 in {msg}");
        assert!(msg.contains("line="), "expected line= in {msg}");
        assert!(msg.contains("col="), "expected col= in {msg}");
        assert!(
            !msg.contains(secret),
            "field value secret must NEVER leak into read_frame error: {msg}"
        );

        let truncated = "{\"type\":\"event\",\"req_id\":99,\"event\":{\"VolumeSpaceBreakdownReady\":{\"token\":\"ghp_truncated_secret_12345\"\n";
        let env = extract_safe_ndjson_envelope(truncated);
        assert_eq!(env.frame_type.as_deref(), Some("event"));
        assert_eq!(env.variant.as_deref(), Some("VolumeSpaceBreakdownReady"));
        assert_eq!(env.req_id, Some(99));
        let mut reader2 = BufReader::new(truncated.as_bytes());
        let err2 = read_frame::<_, ServerFrame>(&mut reader2)
            .await
            .expect_err("truncated frame must fail");
        let msg2 = err2.to_string();
        assert!(msg2.contains("variant=VolumeSpaceBreakdownReady"));
        assert!(msg2.contains("line=1"), "expected line=1 in {msg2}");
        assert!(!msg2.contains("ghp_truncated_secret_12345"));

        // Arbitrary non-prefixed secret inside the type-mismatched field itself (including escaped
        // quotes) must NEVER be echoed by `serde_json::Error::to_string()`.
        let type_mismatch_secret = "arbitrary_unprefixed_secret_xyz\\\"tail_leak";
        let mismatch_json = format!(
            "{{\"type\":\"event\",\"req_id\":77,\"event\":{{\"ScanProgress\":{{\"module_id\":\"safe_mod\",\"scanned_files\":\"{type_mismatch_secret}\",\"found_bytes\":0}}}}}}\n"
        );
        let mut reader3 = BufReader::new(mismatch_json.as_bytes());
        let err3 = read_frame::<_, ServerFrame>(&mut reader3)
            .await
            .expect_err("type-mismatch frame must fail");
        let msg3 = err3.to_string();
        assert!(msg3.contains("type=event"), "expected type=event in {msg3}");
        assert!(
            msg3.contains("variant=ScanProgress"),
            "expected variant=ScanProgress in {msg3}"
        );
        assert!(msg3.contains("req_id=77"), "expected req_id=77 in {msg3}");
        assert!(msg3.contains("line="), "expected line= in {msg3}");
        assert!(msg3.contains("col="), "expected col= in {msg3}");
        assert!(
            msg3.contains("expected u64"),
            "expected target type name preserved in {msg3}"
        );
        assert!(
            msg3.contains("\"[REDACTED]\""),
            "expected redacted string literal in {msg3}"
        );
        assert!(
            !msg3.contains("arbitrary_unprefixed_secret_xyz") && !msg3.contains("tail_leak"),
            "arbitrary secret in type-mismatched field leaked into error: {msg3}"
        );
    }
}
