//! Opt-in localhost (`127.0.0.1` / `::1`) OTLP JSON & lifecycle hook ingest server,
//! per-repo/branch USD & context-window saturation attribution, and deterministic
//! Stuck-Agent Loop Detector.
//!
//! Security & anti-scope invariants:
//! - Strictly binds ONLY to loopback addresses (`127.0.0.1`, `::1`, or loopback-only `localhost`).
//! - ZERO startup network calls, ZERO cloud SaaS sync, ZERO Web UI (JSON API endpoints only:
//!   `POST /v1/traces`, `POST /v1/hooks`, `GET /healthz`).
//! - Strict request body cap (`<= 2 MiB`), per-client IP rate limiting, and bounded concurrency
//!   using pure Tokio TCP/HTTP/1.1 framing with zero new external crates.

use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, ToSocketAddrs};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use broomie_monitor::PricingCatalog;
use broomie_storage::{
    AgentFlightSessionRecord, AgentIngestSessionRecord, AgentIngestSpanRecord, StorageDb,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Notify, Semaphore, oneshot};
use tokio_util::sync::CancellationToken;

use crate::daemon::{DaemonEndpoint, DaemonEventBus, forward_stuck_loop_alerts_to_daemon};
use crate::error::BroomieError;

/// Default localhost bind host for the opt-in OTLP/Hook ingest server.
pub const DEFAULT_AGENT_INGEST_HOST: &str = "127.0.0.1";
/// Default localhost port for the opt-in OTLP/Hook ingest server.
pub const DEFAULT_AGENT_INGEST_PORT: u16 = 43180;
/// Hard upper bound on HTTP request bodies accepted by `/v1/traces` and `/v1/hooks` (2 MiB).
pub const MAX_AGENT_INGEST_BODY_BYTES: usize = 2 * 1024 * 1024;
/// Maximum HTTP header block size before rejecting a request (32 KiB).
const MAX_HTTP_HEADER_BYTES: usize = 32 * 1024;
/// Maximum concurrent accepted TCP connections.
pub const MAX_AGENT_INGEST_CONCURRENT_CONNECTIONS: usize = 32;
/// Default per-client rate limit (requests per window).
pub const DEFAULT_AGENT_INGEST_RATE_LIMIT_MAX: usize = 120;
/// Default per-client rate-limit window duration.
pub const DEFAULT_AGENT_INGEST_RATE_LIMIT_WINDOW: Duration = Duration::from_secs(10);
const CONNECTION_IO_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_RATE_LIMIT_CLIENTS: usize = 256;
const DEFAULT_CONTEXT_WINDOW_TOKENS: u64 = 200_000;
const CONTEXT_WARN_PCT: f64 = 75.0;
const CONTEXT_CRITICAL_PCT: f64 = 90.0;
const DEFAULT_MIN_REPEATED_FAILURES: usize = 3;
const DEFAULT_MIN_LOOP_TOKENS: u64 = 5_000;
const DEFAULT_MIN_LOOP_DURATION_MS: u64 = 30_000;
const DEFAULT_LOOP_WINDOW_MS: i64 = 10 * 60 * 1_000;

/// Threshold configuration for the deterministic Stuck-Agent Loop Detector.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StuckLoopDetectorConfig {
    /// Minimum repeated failing tool/test/bash cycles in the same session before alerting.
    pub min_repeated_failures: usize,
    /// Minimum cumulative tokens burned across a failing cycle to qualify as a token-burning loop.
    pub min_loop_tokens: u64,
    /// Minimum elapsed milliseconds across a failing cycle to qualify as a time-burning loop.
    pub min_loop_duration_ms: u64,
    /// Lookback window in milliseconds for grouping repeated failures.
    pub window_ms: i64,
}

impl Default for StuckLoopDetectorConfig {
    fn default() -> Self {
        Self {
            min_repeated_failures: DEFAULT_MIN_REPEATED_FAILURES,
            min_loop_tokens: DEFAULT_MIN_LOOP_TOKENS,
            min_loop_duration_ms: DEFAULT_MIN_LOOP_DURATION_MS,
            window_ms: DEFAULT_LOOP_WINDOW_MS,
        }
    }
}

/// Configuration for the opt-in localhost OTLP/Hook ingest HTTP server.
#[derive(Debug, Clone)]
pub struct AgentIngestServerConfig {
    /// Loopback bind socket address (`127.0.0.1:<port>` or `[::1]:<port>`).
    pub bind_addr: SocketAddr,
    /// Request body cap in bytes (clamped to `1..=MAX_AGENT_INGEST_BODY_BYTES`).
    pub max_body_bytes: usize,
    /// Maximum concurrent TCP connections.
    pub max_concurrent_connections: usize,
    /// Per-client IP request cap within `rate_limit_window`.
    pub rate_limit_max_requests: usize,
    /// Per-client IP rate-limit window.
    pub rate_limit_window: Duration,
    /// Loop detector thresholds.
    pub loop_detector: StuckLoopDetectorConfig,
    /// Optional reachable daemon IPC endpoint used to forward detected stuck-loop alerts when
    /// running standalone (`bus == None`). Strictly opt-in and never auto-spawns a daemon.
    pub daemon_endpoint: Option<DaemonEndpoint>,
}

impl Default for AgentIngestServerConfig {
    fn default() -> Self {
        Self {
            bind_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), DEFAULT_AGENT_INGEST_PORT),
            max_body_bytes: MAX_AGENT_INGEST_BODY_BYTES,
            max_concurrent_connections: MAX_AGENT_INGEST_CONCURRENT_CONNECTIONS,
            rate_limit_max_requests: DEFAULT_AGENT_INGEST_RATE_LIMIT_MAX,
            rate_limit_window: DEFAULT_AGENT_INGEST_RATE_LIMIT_WINDOW,
            loop_detector: StuckLoopDetectorConfig::default(),
            daemon_endpoint: None,
        }
    }
}

/// Context-window saturation severity level for an ingested agent session.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ContextSaturationLevel {
    #[default]
    Normal,
    Warning,
    Critical,
}

/// Safe action metadata attached to a [`StuckLoopAlert`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum StuckLoopSafeAction {
    /// Pause the live agent PID via Broomie's OS app-sleep control (`SIGSTOP` / suspend).
    PauseProcess { pid: u32 },
    /// Rewind workspace files using a linked Agent Flight Recorder CoW checkpoint.
    RewindFlightRecorder { flight_session_id: String },
    /// Open the Agent Flight Recorder subview to inspect checkpoints and processes.
    InspectFlightRecorder,
}

/// Deterministic alert emitted when an agent repeats failing tool/test/bash cycles.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StuckLoopAlert {
    pub alert_id: String,
    pub session_id: String,
    pub harness_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repo: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub branch: Option<String>,
    pub tool_name: String,
    pub repeated_failures: usize,
    pub tokens_burned: u64,
    pub usd_burned: f64,
    pub duration_ms: u64,
    pub detected_at_ms: i64,
    pub detail: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pid: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub flight_session_id: Option<String>,
    #[serde(default)]
    pub recommended_actions: Vec<StuckLoopSafeAction>,
}

/// Enriched ingest session summary aggregated from `SCHEMA_V14` `agent_ingest_sessions` + spans.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AgentIngestSessionSummary {
    pub session_id: String,
    pub harness_id: String,
    pub source: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repo: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub branch: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cwd: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pid: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub flight_session_id: Option<String>,
    pub started_at_ms: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ended_at_ms: Option<i64>,
    pub updated_at_ms: i64,
    pub status: String,
    pub total_tokens: u64,
    pub tokens_in: u64,
    pub tokens_out: u64,
    pub estimated_usd: f64,
    pub span_count: u64,
    pub error_span_count: u64,
    pub latest_context_tokens: u64,
    pub context_window_tokens: u64,
    pub context_saturation_pct: f64,
    pub compaction_count: u64,
    pub context_saturation_level: ContextSaturationLevel,
}

/// Aggregated token and USD spend attributed to a `(repo, branch)` pair.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RepoBranchAttribution {
    pub repo: String,
    pub branch: String,
    pub session_count: usize,
    pub total_tokens: u64,
    pub estimated_usd: f64,
    pub harnesses: Vec<String>,
}

/// Aggregated ingest report exposed to CLI, GUI, and daemon consumers.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct AgentIngestReport {
    pub sessions: Vec<AgentIngestSessionSummary>,
    pub repo_attribution: Vec<RepoBranchAttribution>,
    pub stuck_loop_alerts: Vec<StuckLoopAlert>,
    pub total_tokens: u64,
    pub total_estimated_usd: f64,
    pub active_sessions: usize,
    pub compacted_sessions: usize,
}

/// Result returned from ingesting a single `/v1/traces` or `/v1/hooks` HTTP request.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct IngestBatchOutcome {
    pub accepted_sessions: usize,
    pub accepted_spans: usize,
    pub loop_alerts_detected: Vec<StuckLoopAlert>,
}

/// Validates that `addr` is strictly a loopback address (`127.0.0.0/8` or `::1`), failing closed
/// on any wildcard (`0.0.0.0`, `::`) or non-loopback address.
pub fn validate_loopback_bind(addr: SocketAddr) -> Result<SocketAddr, BroomieError> {
    if !addr.ip().is_loopback() {
        return Err(BroomieError::Other(format!(
            "refusing non-loopback agent ingest bind address `{addr}` (only loopback 127.0.0.1 / ::1 is permitted)"
        )));
    }
    Ok(addr)
}

/// Parses a bind host or `host:port` specification and enforces loopback-only binding.
pub fn parse_loopback_bind_spec(
    host_or_addr: &str,
    default_port: u16,
) -> Result<SocketAddr, BroomieError> {
    let trimmed = host_or_addr.trim();
    if trimmed.is_empty() {
        return Ok(SocketAddr::new(
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            default_port,
        ));
    }

    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        return validate_loopback_bind(SocketAddr::new(ip, default_port));
    }
    if let Ok(addr) = trimmed.parse::<SocketAddr>() {
        return validate_loopback_bind(addr);
    }

    let candidate = if trimmed.starts_with('[') || trimmed.contains(':') {
        trimmed.to_string()
    } else {
        format!("{trimmed}:{default_port}")
    };

    let resolved: Vec<SocketAddr> = candidate
        .to_socket_addrs()
        .map_err(|err| {
            BroomieError::Other(format!(
                "invalid agent ingest bind specification `{trimmed}`: {err}"
            ))
        })?
        .collect();

    let loopback = resolved
        .into_iter()
        .find(|addr| addr.ip().is_loopback())
        .ok_or_else(|| {
            BroomieError::Other(format!(
                "refusing non-loopback agent ingest bind specification `{trimmed}`"
            ))
        })?;
    validate_loopback_bind(loopback)
}

/// Normalizes coding-agent harness names across Claude Desktop, Claude Code, Codex, Copilot,
/// OpenCode, Cursor, Windsurf, Antigravity, Gemini, Aider, Cline, Roo, Kilo, Goose, and other
/// supported harnesses without collapsing `claude-desktop` or `claude-squad` into `claude`.
#[must_use]
pub fn normalize_harness_id(raw: &str) -> String {
    let lower = raw.trim().to_ascii_lowercase();
    if lower.is_empty() {
        return "unknown".to_string();
    }
    let slug = lower.replace(['_', ' '], "-");

    // Match compound Claude variants before generic `claude` so they never collapse.
    if slug.contains("claude-desktop")
        || slug.contains("claudefordesktop")
        || slug.contains("claude-cowork")
        || slug == "cowork"
    {
        return "claude-desktop".to_string();
    }
    if slug.contains("claude-squad") {
        return "claude-squad".to_string();
    }
    if slug.contains("vibe-kanban") {
        return "vibe-kanban".to_string();
    }
    if slug.contains("claude") || slug.contains("anthropic") {
        "claude".to_string()
    } else if slug.contains("codex") {
        "codex".to_string()
    } else if slug.contains("copilot") {
        "copilot".to_string()
    } else if slug.contains("opencode") || slug.contains("open-code") {
        "opencode".to_string()
    } else if slug.contains("antigravity") || slug == "agy" {
        "antigravity".to_string()
    } else if slug.contains("cursor") {
        "cursor".to_string()
    } else if slug.contains("windsurf") || slug.contains("codeium") {
        "windsurf".to_string()
    } else if slug.contains("gemini") {
        "gemini".to_string()
    } else if slug.contains("aider") {
        "aider".to_string()
    } else if slug.contains("cline") && !slug.contains("roo") {
        "cline".to_string()
    } else if slug == "roo" || slug.contains("roo-code") || slug.contains("roo-cline") {
        "roo".to_string()
    } else if slug.contains("kilocode") || slug.contains("kilo-code") || slug == "kilo" {
        "kilo".to_string()
    } else if slug.contains("goose") {
        "goose".to_string()
    } else if slug == "continue" || slug.contains("continue-cli") || slug.contains("continuedev") {
        "continue".to_string()
    } else if slug == "amp" || slug.contains("sourcegraph-amp") || slug.contains("ampcode") {
        "amp".to_string()
    } else if slug.contains("devin") {
        "devin".to_string()
    } else if slug.contains("augment") || slug.contains("auggie") {
        "auggie".to_string()
    } else if slug == "zed" || slug.contains("zed-editor") || slug.contains("dev.zed.zed") {
        "zed".to_string()
    } else if slug.contains("qoder") {
        "qoder".to_string()
    } else if slug.contains("kimi") {
        "kimi".to_string()
    } else if slug.contains("iflow") {
        "iflow".to_string()
    } else if slug.contains("lingma") {
        "lingma".to_string()
    } else if slug.contains("tabby") {
        "tabby".to_string()
    } else if slug.contains("grok") {
        "grok".to_string()
    } else if slug.contains("hermes") {
        "hermes".to_string()
    } else if slug.contains("rovodev") || slug.contains("rovo-dev") {
        "rovodev".to_string()
    } else if slug.contains("codebuddy") {
        "codebuddy".to_string()
    } else if slug.contains("kiro") || slug.contains("amazonq") || slug.contains("amazon-q") {
        "kiro".to_string()
    } else if slug.contains("trae") {
        "trae".to_string()
    } else if slug.contains("void-editor") || slug == "void" || slug.contains("pearai") {
        "void".to_string()
    } else if slug.contains("junie") {
        "junie".to_string()
    } else if slug.contains("warp") {
        "warp".to_string()
    } else if slug.contains("droid") || slug.contains("factory-droid") {
        "droid".to_string()
    } else if slug.contains("crush") {
        "crush".to_string()
    } else if slug == "pi" || slug.contains("pi-coding-agent") {
        "pi".to_string()
    } else if slug == "vibe" || slug.contains("mistral-vibe") {
        "vibe".to_string()
    } else if slug.contains("qwen") {
        "qwen".to_string()
    } else if slug.contains("forgecode") {
        "forgecode".to_string()
    } else if slug.contains("letta") {
        "letta".to_string()
    } else if slug.contains("plandex") {
        "plandex".to_string()
    } else if slug.contains("conductor") {
        "conductor".to_string()
    } else if slug.contains("superset") {
        "superset".to_string()
    } else if slug.contains("gastown") {
        "gastown".to_string()
    } else if slug.contains("openhands") {
        "openhands".to_string()
    } else if slug.contains("openclaw") || slug.contains("nanoclaw") || slug.contains("zeroclaw") {
        "openclaw".to_string()
    } else if slug.contains("orca") {
        "orca".to_string()
    } else {
        lower
    }
}

fn current_epoch_ms() -> i64 {
    i64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis(),
    )
    .unwrap_or(i64::MAX)
}

/// Returns `(usd, context_window_tokens, pricing_unknown)`.
/// `pricing_unknown` is `true` when token usage is non-zero and the model is absent or not found
/// in `PricingCatalog` (so unknown models are flagged instead of silently counting as `$0.00`).
fn compute_usd(
    pricing: &PricingCatalog,
    model: Option<&str>,
    tokens_in: u64,
    tokens_out: u64,
    cache_create_tokens: u64,
    cache_read_tokens: u64,
) -> (f64, u64, bool) {
    let has_tokens =
        tokens_in > 0 || tokens_out > 0 || cache_create_tokens > 0 || cache_read_tokens > 0;
    let Some(model_name) = model.map(str::trim).filter(|m| !m.is_empty()) else {
        return (0.0, DEFAULT_CONTEXT_WINDOW_TOKENS, has_tokens);
    };
    let Some(entry) = pricing.lookup(model_name) else {
        return (0.0, DEFAULT_CONTEXT_WINDOW_TOKENS, has_tokens);
    };
    let usd = (tokens_in as f64 * entry.input_per_1m_usd
        + tokens_out as f64 * entry.output_per_1m_usd
        + cache_create_tokens as f64 * entry.cache_create_per_1m_usd
        + cache_read_tokens as f64 * entry.cache_read_per_1m_usd)
        / 1_000_000.0;
    let ctx = if entry.context_window_tokens > 0 {
        entry.context_window_tokens
    } else {
        DEFAULT_CONTEXT_WINDOW_TOKENS
    };
    (usd, ctx, false)
}

/// Counts spans in `spans` whose token cost could not be priced from `PricingCatalog` and had
/// no explicit USD cost reported. Returns `(unpriced_span_count, pricing_unknown)`.
#[must_use]
pub fn count_unpriced_spans(spans: &[AgentIngestSpanRecord]) -> (u64, bool) {
    let mut unpriced = 0u64;
    for sp in spans {
        let attrs: SpanAttrs = serde_json::from_str(&sp.attrs_json).unwrap_or_default();
        if attrs.pricing_unknown {
            unpriced = unpriced.saturating_add(1);
        }
    }
    (unpriced, unpriced > 0)
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct SpanAttrs {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    repo: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    branch: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    cwd: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    model: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pid: Option<u32>,
    #[serde(default)]
    is_error: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    error: Option<String>,
    #[serde(default)]
    cache_read_tokens: u64,
    #[serde(default)]
    cache_create_tokens: u64,
    #[serde(default)]
    context_tokens: u64,
    #[serde(default)]
    context_window: u64,
    #[serde(default)]
    compacted: bool,
    #[serde(default)]
    pricing_unknown: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    event_name: Option<String>,
}

#[derive(Debug, Clone)]
struct NormalizedSpanInput {
    session_id: String,
    harness_id: String,
    source: String,
    span_kind: String,
    name: String,
    started_at_ms: i64,
    duration_ms: u64,
    tokens_in: u64,
    tokens_out: u64,
    usd: f64,
    session_status: Option<String>,
    ended_at_ms: Option<i64>,
    attrs: SpanAttrs,
}

fn otlp_any_value_as_str(val: &Value) -> Option<String> {
    if let Some(s) = val.get("stringValue").and_then(Value::as_str) {
        return Some(s.to_string());
    }
    if let Some(s) = val.as_str() {
        return Some(s.to_string());
    }
    None
}

fn otlp_any_value_as_u64(val: &Value) -> Option<u64> {
    if let Some(n) = val.get("intValue") {
        if let Some(u) = n.as_u64() {
            return Some(u);
        }
        if let Some(i) = n.as_i64() {
            return u64::try_from(i).ok();
        }
        if let Some(s) = n.as_str() {
            return s.trim().parse::<u64>().ok();
        }
    }
    if let Some(u) = val.as_u64() {
        return Some(u);
    }
    if let Some(s) = val.as_str() {
        return s.trim().parse::<u64>().ok();
    }
    None
}

fn otlp_any_value_as_f64(val: &Value) -> Option<f64> {
    if let Some(d) = val.get("doubleValue").and_then(Value::as_f64) {
        return Some(d);
    }
    if let Some(d) = val.as_f64() {
        return Some(d);
    }
    otlp_any_value_as_u64(val).map(|u| u as f64)
}

fn otlp_any_value_as_bool(val: &Value) -> Option<bool> {
    val.get("boolValue")
        .and_then(Value::as_bool)
        .or_else(|| val.as_bool())
}

fn collect_otlp_attrs(attrs_val: Option<&Value>) -> HashMap<String, Value> {
    let mut map = HashMap::new();
    let Some(arr) = attrs_val.and_then(Value::as_array) else {
        return map;
    };
    for entry in arr {
        let Some(key) = entry.get("key").and_then(Value::as_str) else {
            continue;
        };
        if let Some(val) = entry.get("value") {
            map.insert(key.to_string(), val.clone());
        }
    }
    map
}

fn attr_str(map: &HashMap<String, Value>, keys: &[&str]) -> Option<String> {
    keys.iter()
        .find_map(|k| map.get(*k).and_then(otlp_any_value_as_str))
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

fn attr_u64(map: &HashMap<String, Value>, keys: &[&str]) -> Option<u64> {
    keys.iter()
        .find_map(|k| map.get(*k).and_then(otlp_any_value_as_u64))
}

fn attr_f64(map: &HashMap<String, Value>, keys: &[&str]) -> Option<f64> {
    keys.iter()
        .find_map(|k| map.get(*k).and_then(otlp_any_value_as_f64))
}

fn attr_bool(map: &HashMap<String, Value>, keys: &[&str]) -> Option<bool> {
    keys.iter()
        .find_map(|k| map.get(*k).and_then(otlp_any_value_as_bool))
}

fn parse_nano_timestamp_ms(val: Option<&Value>) -> Option<i64> {
    let raw = val?;
    let nanos = if let Some(u) = raw.as_u64() {
        u
    } else {
        raw.as_str()?.trim().parse::<u64>().ok()?
    };
    i64::try_from(nanos / 1_000_000).ok()
}

fn infer_repo_from_cwd(cwd: Option<&str>) -> Option<String> {
    let path_str = cwd?.trim();
    if path_str.is_empty() {
        return None;
    }
    Path::new(path_str)
        .file_name()
        .and_then(|n| n.to_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
}

fn classify_span_kind(
    raw_kind: Option<&str>,
    name: &str,
    attrs: &HashMap<String, Value>,
) -> String {
    if let Some(kind) = raw_kind.map(str::trim).filter(|s| !s.is_empty()) {
        return kind.to_ascii_lowercase();
    }
    if attrs.contains_key("gen_ai.tool.name") || attrs.contains_key("tool.name") {
        return "tool_use".to_string();
    }
    let lower = name.to_ascii_lowercase();
    if lower.contains("bash") || lower.contains("shell") || lower.contains("exec") {
        "bash".to_string()
    } else if lower.contains("test") || lower.contains("cargo") || lower.contains("pytest") {
        "test".to_string()
    } else if lower.contains("tool") {
        "tool_use".to_string()
    } else {
        "llm_call".to_string()
    }
}

fn is_otlp_span_error(span: &Value, attrs: &HashMap<String, Value>) -> (bool, Option<String>) {
    if let Some(err) = attr_str(attrs, &["error.message", "error", "exception.message"]) {
        return (true, Some(err));
    }
    if attr_bool(attrs, &["error", "is_error"]) == Some(true) {
        return (true, Some("error".to_string()));
    }
    if let Some(code) = attr_u64(attrs, &["exit_code", "process.exit_code"])
        && code != 0
    {
        return (true, Some(format!("exit_code={code}")));
    }
    if let Some(status) = span.get("status")
        && let Some(code) = status.get("code")
    {
        let is_err = code.as_u64() == Some(2)
            || code.as_i64() == Some(2)
            || code.as_str().is_some_and(|s| {
                s.eq_ignore_ascii_case("STATUS_CODE_ERROR") || s.eq_ignore_ascii_case("ERROR")
            });
        if is_err {
            let msg = status
                .get("message")
                .and_then(Value::as_str)
                .map(ToString::to_string);
            return (true, msg.or_else(|| Some("STATUS_CODE_ERROR".to_string())));
        }
    }
    (false, None)
}

/// Parses and persists an OTLP/HTTP JSON `ExportTraceServiceRequest` (`/v1/traces`).
pub fn ingest_otlp_traces_json(
    storage: &StorageDb,
    pricing: &PricingCatalog,
    body: &[u8],
    now_ms: i64,
    detector_cfg: &StuckLoopDetectorConfig,
) -> Result<IngestBatchOutcome, BroomieError> {
    let root: Value = serde_json::from_slice(body)
        .map_err(|err| BroomieError::Other(format!("malformed OTLP JSON payload: {err}")))?;

    let resource_spans = root
        .get("resourceSpans")
        .or_else(|| root.get("resource_spans"))
        .and_then(Value::as_array)
        .ok_or_else(|| {
            BroomieError::Other("OTLP trace payload missing `resourceSpans` array".to_string())
        })?;

    let mut normalized = Vec::new();
    for rs in resource_spans {
        let res_attrs = collect_otlp_attrs(rs.get("resource").and_then(|r| r.get("attributes")));
        let res_harness = attr_str(
            &res_attrs,
            &["agent.harness", "gen_ai.system", "service.name"],
        )
        .map(|s| normalize_harness_id(&s))
        .unwrap_or_else(|| "unknown".to_string());
        let res_session = attr_str(
            &res_attrs,
            &["session.id", "gen_ai.conversation.id", "conversation.id"],
        );
        let res_cwd = attr_str(&res_attrs, &["working_directory", "cwd", "process.cwd"]);
        let res_repo = attr_str(
            &res_attrs,
            &["vcs.repository.name", "repo.name", "repo.root", "git.repo"],
        );
        let res_branch = attr_str(&res_attrs, &["vcs.ref.head.name", "git.branch", "branch"]);
        let res_pid =
            attr_u64(&res_attrs, &["process.pid", "pid"]).and_then(|v| u32::try_from(v).ok());

        let scope_spans = rs
            .get("scopeSpans")
            .or_else(|| rs.get("scope_spans"))
            .and_then(Value::as_array);
        let Some(scope_spans) = scope_spans else {
            continue;
        };

        for ss in scope_spans {
            let Some(spans) = ss.get("spans").and_then(Value::as_array) else {
                continue;
            };
            for span in spans {
                let s_attrs = collect_otlp_attrs(span.get("attributes"));
                let trace_id = span
                    .get("traceId")
                    .or_else(|| span.get("trace_id"))
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty());

                let harness_id = attr_str(&s_attrs, &["agent.harness", "gen_ai.system"])
                    .map(|s| normalize_harness_id(&s))
                    .unwrap_or_else(|| res_harness.clone());
                let session_id = attr_str(
                    &s_attrs,
                    &["session.id", "gen_ai.conversation.id", "conversation.id"],
                )
                .or_else(|| res_session.clone())
                .or_else(|| trace_id.map(|t| format!("{harness_id}-{t}")))
                .unwrap_or_else(|| format!("{harness_id}-otlp-{now_ms}"));

                let raw_name = span
                    .get("name")
                    .and_then(Value::as_str)
                    .unwrap_or("span")
                    .trim();
                let tool_name = attr_str(&s_attrs, &["gen_ai.tool.name", "tool.name"]);
                let span_name = tool_name.clone().unwrap_or_else(|| raw_name.to_string());
                let span_kind = classify_span_kind(
                    attr_str(&s_attrs, &["span.kind", "agent.span_kind"]).as_deref(),
                    &span_name,
                    &s_attrs,
                );

                let started_at_ms = parse_nano_timestamp_ms(
                    span.get("startTimeUnixNano")
                        .or_else(|| span.get("start_time_unix_nano")),
                )
                .unwrap_or(now_ms);
                let ended_at_ms = parse_nano_timestamp_ms(
                    span.get("endTimeUnixNano")
                        .or_else(|| span.get("end_time_unix_nano")),
                );
                let duration_ms = ended_at_ms
                    .and_then(|end| u64::try_from(end.saturating_sub(started_at_ms)).ok())
                    .or_else(|| attr_u64(&s_attrs, &["duration_ms"]))
                    .unwrap_or(0);

                let tokens_in = attr_u64(
                    &s_attrs,
                    &["gen_ai.usage.input_tokens", "input_tokens", "tokens_in"],
                )
                .unwrap_or(0);
                let tokens_out = attr_u64(
                    &s_attrs,
                    &["gen_ai.usage.output_tokens", "output_tokens", "tokens_out"],
                )
                .unwrap_or(0);
                let cache_read_tokens = attr_u64(
                    &s_attrs,
                    &["gen_ai.usage.cache_read.input_tokens", "cache_read_tokens"],
                )
                .unwrap_or(0);
                let cache_create_tokens = attr_u64(
                    &s_attrs,
                    &[
                        "gen_ai.usage.cache_creation.input_tokens",
                        "cache_create_tokens",
                    ],
                )
                .unwrap_or(0);

                let model = attr_str(&s_attrs, &["gen_ai.request.model", "model"]);
                let (computed_usd, default_ctx, unknown_model_pricing) = compute_usd(
                    pricing,
                    model.as_deref(),
                    tokens_in,
                    tokens_out,
                    cache_create_tokens,
                    cache_read_tokens,
                );
                let explicit_usd = attr_f64(&s_attrs, &["gen_ai.cost_usd", "cost_usd", "usd"])
                    .filter(|v| v.is_finite() && *v > 0.0);
                let pricing_unknown = explicit_usd.is_none() && unknown_model_pricing;
                let usd = explicit_usd.unwrap_or(computed_usd);

                let context_tokens =
                    attr_u64(&s_attrs, &["gen_ai.usage.context_tokens", "context_tokens"])
                        .unwrap_or_else(|| tokens_in.saturating_add(cache_read_tokens));
                let context_window =
                    attr_u64(&s_attrs, &["gen_ai.context_window", "context_window"])
                        .filter(|v| *v > 0)
                        .unwrap_or(default_ctx);
                let compacted = attr_bool(&s_attrs, &["compacted", "context.compacted"])
                    .unwrap_or(false)
                    || raw_name.to_ascii_lowercase().contains("compact");

                let cwd =
                    attr_str(&s_attrs, &["working_directory", "cwd"]).or_else(|| res_cwd.clone());
                let repo = attr_str(
                    &s_attrs,
                    &["vcs.repository.name", "repo.name", "repo.root", "git.repo"],
                )
                .or_else(|| res_repo.clone())
                .or_else(|| infer_repo_from_cwd(cwd.as_deref()));
                let branch = attr_str(&s_attrs, &["vcs.ref.head.name", "git.branch", "branch"])
                    .or_else(|| res_branch.clone());
                let pid = attr_u64(&s_attrs, &["process.pid", "pid"])
                    .and_then(|v| u32::try_from(v).ok())
                    .or(res_pid);
                let (is_error, error) = is_otlp_span_error(span, &s_attrs);

                normalized.push(NormalizedSpanInput {
                    session_id,
                    harness_id,
                    source: "otlp_http".to_string(),
                    span_kind,
                    name: span_name,
                    started_at_ms,
                    duration_ms,
                    tokens_in,
                    tokens_out,
                    usd,
                    session_status: None,
                    ended_at_ms: None,
                    attrs: SpanAttrs {
                        repo,
                        branch,
                        cwd,
                        model,
                        pid,
                        is_error,
                        error,
                        cache_read_tokens,
                        cache_create_tokens,
                        context_tokens,
                        context_window,
                        compacted,
                        pricing_unknown,
                        event_name: None,
                    },
                });
            }
        }
    }

    persist_normalized_spans(storage, normalized, now_ms, detector_cfg)
}

fn json_str_field<'a>(obj: &'a Value, keys: &[&str]) -> Option<&'a str> {
    keys.iter()
        .find_map(|k| obj.get(*k).and_then(Value::as_str))
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

fn json_u64_field(obj: &Value, keys: &[&str]) -> Option<u64> {
    keys.iter()
        .find_map(|k| obj.get(*k).and_then(Value::as_u64))
}

fn json_f64_field(obj: &Value, keys: &[&str]) -> Option<f64> {
    keys.iter()
        .find_map(|k| obj.get(*k).and_then(Value::as_f64))
}

fn json_bool_field(obj: &Value, keys: &[&str]) -> Option<bool> {
    keys.iter()
        .find_map(|k| obj.get(*k).and_then(Value::as_bool))
}

fn parse_hook_item(
    item: &Value,
    pricing: &PricingCatalog,
    now_ms: i64,
) -> Result<NormalizedSpanInput, BroomieError> {
    if !item.is_object() {
        return Err(BroomieError::Other(
            "hook event payload entry must be a JSON object".to_string(),
        ));
    }

    let raw_harness =
        json_str_field(item, &["harness", "harness_id", "agent", "source"]).unwrap_or("unknown");
    let harness_id = normalize_harness_id(raw_harness);
    let session_id = json_str_field(item, &["session_id", "sessionId", "conversation_id"])
        .map(ToString::to_string)
        .unwrap_or_else(|| format!("{harness_id}-hook-{now_ms}"));

    let event_name =
        json_str_field(item, &["event", "hook_event_name", "hook", "type"]).unwrap_or("hook");
    let tool_name = json_str_field(item, &["tool_name", "tool", "command", "cmd", "name"]);
    let span_name = tool_name.unwrap_or(event_name).to_string();
    let lower_event = event_name.to_ascii_lowercase();
    let lower_name = span_name.to_ascii_lowercase();
    let span_kind = if tool_name.is_some()
        || lower_event.contains("tool")
        || lower_name.contains("bash")
        || lower_name.contains("test")
    {
        if lower_name.contains("bash") || lower_name.contains("shell") {
            "bash".to_string()
        } else if lower_name.contains("test") || lower_name.contains("cargo") {
            "test".to_string()
        } else {
            "tool_use".to_string()
        }
    } else {
        "hook".to_string()
    };

    let started_at_ms = item
        .get("timestamp_ms")
        .and_then(Value::as_i64)
        .unwrap_or(now_ms);
    let duration_ms = json_u64_field(item, &["duration_ms"]).unwrap_or(0);
    let tokens_in = json_u64_field(item, &["tokens_in", "input_tokens"]).unwrap_or(0);
    let tokens_out = json_u64_field(item, &["tokens_out", "output_tokens"]).unwrap_or(0);
    let cache_read_tokens = json_u64_field(item, &["cache_read_tokens"]).unwrap_or(0);
    let cache_create_tokens = json_u64_field(item, &["cache_create_tokens"]).unwrap_or(0);
    let model = json_str_field(item, &["model"]).map(ToString::to_string);

    let (computed_usd, default_ctx, unknown_model_pricing) = compute_usd(
        pricing,
        model.as_deref(),
        tokens_in,
        tokens_out,
        cache_create_tokens,
        cache_read_tokens,
    );
    let explicit_usd =
        json_f64_field(item, &["usd", "cost_usd"]).filter(|v| v.is_finite() && *v > 0.0);
    let pricing_unknown = explicit_usd.is_none() && unknown_model_pricing;
    let usd = explicit_usd.unwrap_or(computed_usd);

    let context_tokens = json_u64_field(item, &["context_tokens"])
        .unwrap_or_else(|| tokens_in.saturating_add(cache_read_tokens));
    let context_window = json_u64_field(item, &["context_window"])
        .filter(|v| *v > 0)
        .unwrap_or(default_ctx);
    let compacted = json_bool_field(item, &["compacted", "context_compacted"]).unwrap_or(false)
        || lower_event.contains("compact");

    let cwd =
        json_str_field(item, &["cwd", "working_directory", "working_dir"]).map(ToString::to_string);
    let repo = json_str_field(item, &["repo", "repository", "git_repo"])
        .map(ToString::to_string)
        .or_else(|| infer_repo_from_cwd(cwd.as_deref()));
    let branch = json_str_field(item, &["branch", "git_branch"]).map(ToString::to_string);
    let pid = json_u64_field(item, &["pid"]).and_then(|v| u32::try_from(v).ok());

    let error_msg = json_str_field(item, &["error", "error_message"]).map(ToString::to_string);
    let status_field = json_str_field(item, &["status", "outcome"]);
    let exit_code = item.get("exit_code").and_then(Value::as_i64);
    let is_error = error_msg.is_some()
        || json_bool_field(item, &["is_error"]).unwrap_or(false)
        || exit_code.is_some_and(|c| c != 0)
        || status_field
            .is_some_and(|s| s.eq_ignore_ascii_case("error") || s.eq_ignore_ascii_case("failed"))
        || lower_event.contains("error")
        || lower_event.contains("fail");

    let session_status =
        if lower_event == "sessionend" || lower_event == "session_end" || lower_event == "stop" {
            Some("completed".to_string())
        } else {
            None
        };
    let ended_at_ms = session_status.as_ref().map(|_| started_at_ms);

    Ok(NormalizedSpanInput {
        session_id,
        harness_id,
        source: "hook".to_string(),
        span_kind,
        name: span_name,
        started_at_ms,
        duration_ms,
        tokens_in,
        tokens_out,
        usd,
        session_status,
        ended_at_ms,
        attrs: SpanAttrs {
            repo,
            branch,
            cwd,
            model,
            pid,
            is_error,
            error: error_msg,
            cache_read_tokens,
            cache_create_tokens,
            context_tokens,
            context_window,
            compacted,
            pricing_unknown,
            event_name: Some(event_name.to_string()),
        },
    })
}

/// Parses and persists lifecycle hook JSON payloads (`/v1/hooks`) for Claude Code, Codex,
/// Copilot, and OpenCode.
pub fn ingest_hook_event_json(
    storage: &StorageDb,
    pricing: &PricingCatalog,
    body: &[u8],
    now_ms: i64,
    detector_cfg: &StuckLoopDetectorConfig,
) -> Result<IngestBatchOutcome, BroomieError> {
    let root: Value = serde_json::from_slice(body)
        .map_err(|err| BroomieError::Other(format!("malformed hook JSON payload: {err}")))?;

    let mut normalized = Vec::new();
    if let Some(arr) = root.as_array() {
        for item in arr {
            normalized.push(parse_hook_item(item, pricing, now_ms)?);
        }
    } else if let Some(arr) = root.get("events").and_then(Value::as_array) {
        for item in arr {
            normalized.push(parse_hook_item(item, pricing, now_ms)?);
        }
    } else {
        normalized.push(parse_hook_item(&root, pricing, now_ms)?);
    }

    persist_normalized_spans(storage, normalized, now_ms, detector_cfg)
}

fn persist_normalized_spans(
    storage: &StorageDb,
    inputs: Vec<NormalizedSpanInput>,
    now_ms: i64,
    detector_cfg: &StuckLoopDetectorConfig,
) -> Result<IngestBatchOutcome, BroomieError> {
    if inputs.is_empty() {
        return Ok(IngestBatchOutcome {
            accepted_sessions: 0,
            accepted_spans: 0,
            loop_alerts_detected: Vec::new(),
        });
    }

    let mut by_session: BTreeMap<String, Vec<NormalizedSpanInput>> = BTreeMap::new();
    for item in inputs {
        by_session
            .entry(item.session_id.clone())
            .or_default()
            .push(item);
    }

    let flight_sessions = storage.list_agent_flight_sessions(50).unwrap_or_default();
    let mut accepted_spans = 0usize;
    let mut loop_alerts_detected = Vec::new();

    for (session_id, items) in &by_session {
        let existing = storage.get_agent_ingest_session(session_id)?;
        let mut session = existing.unwrap_or_else(|| AgentIngestSessionRecord {
            session_id: session_id.clone(),
            harness_id: items[0].harness_id.clone(),
            source: items[0].source.clone(),
            started_at_ms: items
                .iter()
                .map(|i| i.started_at_ms)
                .min()
                .unwrap_or(now_ms),
            ended_at_ms: None,
            total_tokens: 0,
            estimated_usd: 0.0,
            span_count: 0,
            status: "active".to_string(),
            updated_at_ms: now_ms,
        });

        let mut span_records = Vec::with_capacity(items.len());
        for item in items {
            if session.harness_id == "unknown" && item.harness_id != "unknown" {
                session.harness_id = item.harness_id.clone();
            }
            session.started_at_ms = session.started_at_ms.min(item.started_at_ms);
            session.total_tokens = session
                .total_tokens
                .saturating_add(item.tokens_in)
                .saturating_add(item.tokens_out);
            session.estimated_usd += item.usd;
            session.span_count = session.span_count.saturating_add(1);
            if let Some(ref st) = item.session_status {
                session.status = st.clone();
            }
            if let Some(ended) = item.ended_at_ms {
                session.ended_at_ms = Some(ended);
            }
            session.updated_at_ms = now_ms;

            let attrs_json =
                serde_json::to_string(&item.attrs).unwrap_or_else(|_| "{}".to_string());
            span_records.push(AgentIngestSpanRecord {
                id: 0,
                session_id: session_id.clone(),
                span_kind: item.span_kind.clone(),
                name: item.name.clone(),
                started_at_ms: item.started_at_ms,
                duration_ms: item.duration_ms,
                tokens_in: item.tokens_in,
                tokens_out: item.tokens_out,
                usd: item.usd,
                attrs_json,
            });
        }

        storage.upsert_agent_ingest_session(&session)?;
        storage.insert_agent_ingest_spans(&span_records)?;
        accepted_spans += span_records.len();

        let all_spans = storage.list_agent_ingest_spans(session_id, 500)?;
        let summary = summarize_session(&session, &all_spans, &flight_sessions);
        loop_alerts_detected.extend(detect_stuck_loops_for_session(
            &summary,
            &all_spans,
            detector_cfg,
        ));
    }

    Ok(IngestBatchOutcome {
        accepted_sessions: by_session.len(),
        accepted_spans,
        loop_alerts_detected,
    })
}

fn match_flight_session_id(
    session_id: &str,
    pid: Option<u32>,
    cwd: Option<&str>,
    flights: &[AgentFlightSessionRecord],
) -> Option<String> {
    if let Some(exact) = flights.iter().find(|f| f.session_id == session_id) {
        return Some(exact.session_id.clone());
    }
    if let Some(p) = pid
        && let Some(by_pid) = flights.iter().find(|f| f.pid == p)
    {
        return Some(by_pid.session_id.clone());
    }
    if let Some(dir) = cwd
        && let Some(by_cwd) = flights
            .iter()
            .find(|f| f.cwd.as_deref().is_some_and(|fc| fc == dir))
    {
        return Some(by_cwd.session_id.clone());
    }
    None
}

fn summarize_session(
    rec: &AgentIngestSessionRecord,
    spans: &[AgentIngestSpanRecord],
    flights: &[AgentFlightSessionRecord],
) -> AgentIngestSessionSummary {
    let mut repo: Option<String> = None;
    let mut branch: Option<String> = None;
    let mut cwd: Option<String> = None;
    let mut model: Option<String> = None;
    let mut pid: Option<u32> = None;
    let mut tokens_in = 0u64;
    let mut tokens_out = 0u64;
    let mut error_span_count = 0u64;
    let mut latest_context_tokens = 0u64;
    let mut context_window_tokens = DEFAULT_CONTEXT_WINDOW_TOKENS;
    let mut compaction_count = 0u64;

    for sp in spans {
        tokens_in = tokens_in.saturating_add(sp.tokens_in);
        tokens_out = tokens_out.saturating_add(sp.tokens_out);
        let attrs: SpanAttrs = serde_json::from_str(&sp.attrs_json).unwrap_or_default();
        if attrs.repo.is_some() {
            repo = attrs.repo;
        }
        if attrs.branch.is_some() {
            branch = attrs.branch;
        }
        if attrs.cwd.is_some() {
            cwd = attrs.cwd;
        }
        if attrs.model.is_some() {
            model = attrs.model;
        }
        if attrs.pid.is_some() {
            pid = attrs.pid;
        }
        if attrs.is_error {
            error_span_count = error_span_count.saturating_add(1);
        }
        if attrs.context_tokens > 0 {
            latest_context_tokens = attrs.context_tokens;
        }
        if attrs.context_window > 0 {
            context_window_tokens = attrs.context_window;
        }
        if attrs.compacted {
            compaction_count = compaction_count.saturating_add(1);
        }
    }

    if repo.is_none() {
        repo = infer_repo_from_cwd(cwd.as_deref());
    }

    let context_saturation_pct = if context_window_tokens > 0 {
        ((latest_context_tokens as f64 / context_window_tokens as f64) * 100.0).clamp(0.0, 999.0)
    } else {
        0.0
    };
    let context_saturation_level =
        if compaction_count > 0 || context_saturation_pct >= CONTEXT_CRITICAL_PCT {
            ContextSaturationLevel::Critical
        } else if context_saturation_pct >= CONTEXT_WARN_PCT {
            ContextSaturationLevel::Warning
        } else {
            ContextSaturationLevel::Normal
        };

    let flight_session_id = match_flight_session_id(&rec.session_id, pid, cwd.as_deref(), flights);

    AgentIngestSessionSummary {
        session_id: rec.session_id.clone(),
        harness_id: rec.harness_id.clone(),
        source: rec.source.clone(),
        repo,
        branch,
        cwd,
        model,
        pid,
        flight_session_id,
        started_at_ms: rec.started_at_ms,
        ended_at_ms: rec.ended_at_ms,
        updated_at_ms: rec.updated_at_ms,
        status: rec.status.clone(),
        total_tokens: rec.total_tokens,
        tokens_in,
        tokens_out,
        estimated_usd: rec.estimated_usd,
        span_count: rec.span_count,
        error_span_count,
        latest_context_tokens,
        context_window_tokens,
        context_saturation_pct,
        compaction_count,
        context_saturation_level,
    }
}

fn is_loop_candidate_span(span: &AgentIngestSpanRecord, attrs: &SpanAttrs) -> bool {
    if !attrs.is_error {
        return false;
    }
    matches!(
        span.span_kind.as_str(),
        "tool_use" | "bash" | "test" | "hook"
    ) || span.name.to_ascii_lowercase().contains("bash")
        || span.name.to_ascii_lowercase().contains("test")
        || span.name.to_ascii_lowercase().contains("tool")
}

/// Deterministic Stuck-Agent Loop Detector for a single session's span timeline.
pub fn detect_stuck_loops_for_session(
    summary: &AgentIngestSessionSummary,
    spans: &[AgentIngestSpanRecord],
    cfg: &StuckLoopDetectorConfig,
) -> Vec<StuckLoopAlert> {
    if spans.is_empty() || cfg.min_repeated_failures == 0 {
        return Vec::new();
    }

    let latest_ms = spans.iter().map(|s| s.started_at_ms).max().unwrap_or(0);
    let cutoff_ms = latest_ms.saturating_sub(cfg.window_ms.max(1));

    struct CycleBucket {
        count: usize,
        tokens: u64,
        usd: f64,
        first_ms: i64,
        last_ms: i64,
        sum_duration_ms: u64,
        tool_name: String,
    }

    let mut buckets: BTreeMap<String, CycleBucket> = BTreeMap::new();
    for sp in spans {
        if sp.started_at_ms < cutoff_ms {
            continue;
        }
        let attrs: SpanAttrs = serde_json::from_str(&sp.attrs_json).unwrap_or_default();
        if !is_loop_candidate_span(sp, &attrs) {
            continue;
        }
        let key = sp.name.trim().to_ascii_lowercase();
        let sp_tokens = sp.tokens_in.saturating_add(sp.tokens_out);
        let entry = buckets.entry(key).or_insert_with(|| CycleBucket {
            count: 0,
            tokens: 0,
            usd: 0.0,
            first_ms: sp.started_at_ms,
            last_ms: sp.started_at_ms,
            sum_duration_ms: 0,
            tool_name: sp.name.clone(),
        });
        entry.count += 1;
        entry.tokens = entry.tokens.saturating_add(sp_tokens);
        entry.usd += sp.usd;
        entry.first_ms = entry.first_ms.min(sp.started_at_ms);
        entry.last_ms = entry.last_ms.max(sp.started_at_ms);
        entry.sum_duration_ms = entry.sum_duration_ms.saturating_add(sp.duration_ms);
    }

    let mut alerts = Vec::new();
    for (tool_key, b) in buckets {
        let wall_span_ms = u64::try_from(b.last_ms.saturating_sub(b.first_ms)).unwrap_or(0);
        let effective_duration_ms = b.sum_duration_ms.max(wall_span_ms);
        let burns_budget =
            b.tokens >= cfg.min_loop_tokens || effective_duration_ms >= cfg.min_loop_duration_ms;
        if b.count < cfg.min_repeated_failures || !burns_budget {
            continue;
        }

        let mut recommended_actions = Vec::new();
        if let Some(pid) = summary.pid {
            recommended_actions.push(StuckLoopSafeAction::PauseProcess { pid });
        }
        if let Some(ref fsid) = summary.flight_session_id {
            recommended_actions.push(StuckLoopSafeAction::RewindFlightRecorder {
                flight_session_id: fsid.clone(),
            });
        } else {
            recommended_actions.push(StuckLoopSafeAction::InspectFlightRecorder);
        }

        let flight_note = summary
            .flight_session_id
            .as_deref()
            .map(|id| format!(" · Flight Recorder: {id}"))
            .unwrap_or_default();
        let detail = format!(
            "{} repeated `{}` failure {}x ({} tokens, ${:.4}, {}ms){}",
            summary.harness_id,
            b.tool_name,
            b.count,
            b.tokens,
            b.usd,
            effective_duration_ms,
            flight_note
        );

        alerts.push(StuckLoopAlert {
            alert_id: format!("stuck-loop:{}:{tool_key}:{}", summary.session_id, b.count),
            session_id: summary.session_id.clone(),
            harness_id: summary.harness_id.clone(),
            repo: summary.repo.clone(),
            branch: summary.branch.clone(),
            tool_name: b.tool_name,
            repeated_failures: b.count,
            tokens_burned: b.tokens,
            usd_burned: b.usd,
            duration_ms: effective_duration_ms,
            detected_at_ms: b.last_ms,
            detail,
            pid: summary.pid,
            flight_session_id: summary.flight_session_id.clone(),
            recommended_actions,
        });
    }

    alerts
}

/// Builds an [`AgentIngestReport`] from persisted `SCHEMA_V14` `agent_ingest_sessions` and spans.
pub fn build_agent_ingest_report(
    storage: &StorageDb,
    limit: usize,
    detector_cfg: &StuckLoopDetectorConfig,
) -> Result<AgentIngestReport, BroomieError> {
    let records = storage.list_agent_ingest_sessions(limit)?;
    if records.is_empty() {
        return Ok(AgentIngestReport::default());
    }
    let flights = storage.list_agent_flight_sessions(50).unwrap_or_default();

    let mut sessions = Vec::with_capacity(records.len());
    let mut stuck_loop_alerts = Vec::new();
    let mut total_tokens = 0u64;
    let mut total_estimated_usd = 0.0f64;
    let mut active_sessions = 0usize;
    let mut compacted_sessions = 0usize;

    struct RepoAgg {
        session_count: usize,
        total_tokens: u64,
        estimated_usd: f64,
        harnesses: BTreeSet<String>,
    }
    let mut repo_map: BTreeMap<(String, String), RepoAgg> = BTreeMap::new();

    for rec in records {
        let spans = storage.list_agent_ingest_spans(&rec.session_id, 500)?;
        let summary = summarize_session(&rec, &spans, &flights);
        stuck_loop_alerts.extend(detect_stuck_loops_for_session(
            &summary,
            &spans,
            detector_cfg,
        ));

        total_tokens = total_tokens.saturating_add(summary.total_tokens);
        total_estimated_usd += summary.estimated_usd;
        if summary.status == "active" || summary.status == "running" {
            active_sessions += 1;
        }
        if summary.compaction_count > 0 {
            compacted_sessions += 1;
        }

        let repo_key = summary
            .repo
            .clone()
            .unwrap_or_else(|| "(unknown)".to_string());
        let branch_key = summary
            .branch
            .clone()
            .unwrap_or_else(|| "(default)".to_string());
        let agg = repo_map
            .entry((repo_key, branch_key))
            .or_insert_with(|| RepoAgg {
                session_count: 0,
                total_tokens: 0,
                estimated_usd: 0.0,
                harnesses: BTreeSet::new(),
            });
        agg.session_count += 1;
        agg.total_tokens = agg.total_tokens.saturating_add(summary.total_tokens);
        agg.estimated_usd += summary.estimated_usd;
        agg.harnesses.insert(summary.harness_id.clone());

        sessions.push(summary);
    }

    let mut repo_attribution: Vec<RepoBranchAttribution> = repo_map
        .into_iter()
        .map(|((repo, branch), agg)| RepoBranchAttribution {
            repo,
            branch,
            session_count: agg.session_count,
            total_tokens: agg.total_tokens,
            estimated_usd: agg.estimated_usd,
            harnesses: agg.harnesses.into_iter().collect(),
        })
        .collect();
    repo_attribution.sort_by(|a, b| {
        b.estimated_usd
            .total_cmp(&a.estimated_usd)
            .then_with(|| b.total_tokens.cmp(&a.total_tokens))
            .then_with(|| a.repo.cmp(&b.repo))
    });

    Ok(AgentIngestReport {
        sessions,
        repo_attribution,
        stuck_loop_alerts,
        total_tokens,
        total_estimated_usd,
        active_sessions,
        compacted_sessions,
    })
}

#[derive(Debug, Default)]
struct RateLimiterState {
    clients: HashMap<IpAddr, VecDeque<Instant>>,
}

impl RateLimiterState {
    fn allow(&mut self, ip: IpAddr, max_requests: usize, window: Duration) -> bool {
        if max_requests == 0 {
            return false;
        }
        let now = Instant::now();
        if !self.clients.contains_key(&ip) && self.clients.len() >= MAX_RATE_LIMIT_CLIENTS {
            self.clients
                .retain(|_, q| q.back().is_some_and(|t| now.duration_since(*t) < window));
            if self.clients.len() >= MAX_RATE_LIMIT_CLIENTS
                && let Some(evict_ip) = self.clients.keys().next().copied()
            {
                self.clients.remove(&evict_ip);
            }
        }
        let queue = self.clients.entry(ip).or_default();
        while queue
            .front()
            .is_some_and(|t| now.duration_since(*t) >= window)
        {
            queue.pop_front();
        }
        if queue.len() >= max_requests {
            return false;
        }
        queue.push_back(now);
        true
    }
}

struct IngestRuntime {
    config: AgentIngestServerConfig,
    storage: Arc<StorageDb>,
    pricing: Arc<PricingCatalog>,
    bus: Option<Arc<DaemonEventBus>>,
    alert_notify: Option<Arc<Notify>>,
    rate_limiter: Mutex<RateLimiterState>,
}

/// Binds `config.bind_addr` (fail-closed if non-loopback) and runs the localhost ingest server
/// until `cancel` is triggered.
pub async fn serve_agent_ingest(
    config: AgentIngestServerConfig,
    storage: Arc<StorageDb>,
    pricing: Arc<PricingCatalog>,
    bus: Option<Arc<DaemonEventBus>>,
    alert_notify: Option<Arc<Notify>>,
    ready_tx: Option<oneshot::Sender<SocketAddr>>,
    cancel: CancellationToken,
) -> Result<(), BroomieError> {
    validate_loopback_bind(config.bind_addr)?;
    let listener = TcpListener::bind(config.bind_addr).await?;
    serve_agent_ingest_on_listener(
        listener,
        config,
        storage,
        pricing,
        bus,
        alert_notify,
        ready_tx,
        cancel,
    )
    .await
}

/// Runs the localhost ingest server on an already-bound [`TcpListener`] (fail-closed if
/// `listener.local_addr()` is non-loopback) until `cancel` is triggered.
#[allow(clippy::too_many_arguments)]
pub async fn serve_agent_ingest_on_listener(
    listener: TcpListener,
    mut config: AgentIngestServerConfig,
    storage: Arc<StorageDb>,
    pricing: Arc<PricingCatalog>,
    bus: Option<Arc<DaemonEventBus>>,
    alert_notify: Option<Arc<Notify>>,
    ready_tx: Option<oneshot::Sender<SocketAddr>>,
    cancel: CancellationToken,
) -> Result<(), BroomieError> {
    let local_addr = listener.local_addr()?;
    validate_loopback_bind(local_addr)?;
    config.max_body_bytes = config.max_body_bytes.clamp(1, MAX_AGENT_INGEST_BODY_BYTES);
    let max_conns = config.max_concurrent_connections.max(1);

    if let Some(tx) = ready_tx
        && tx.send(local_addr).is_err()
    {
        tracing::debug!("agent ingest ready receiver dropped before startup");
    }

    let runtime = Arc::new(IngestRuntime {
        config,
        storage,
        pricing,
        bus,
        alert_notify,
        rate_limiter: Mutex::new(RateLimiterState::default()),
    });
    let permits = Arc::new(Semaphore::new(max_conns));
    let mut conn_tasks = tokio::task::JoinSet::new();

    loop {
        tokio::select! {
            biased;
            _ = cancel.cancelled() => break,
            Some(join_res) = conn_tasks.join_next(), if !conn_tasks.is_empty() => {
                if let Err(err) = join_res && !err.is_cancelled() {
                    tracing::warn!(%err, "agent ingest connection task failed");
                }
            }
            accepted = listener.accept() => {
                match accepted {
                    Ok((stream, peer_addr)) => {
                        let Ok(permit) = Arc::clone(&permits).try_acquire_owned() else {
                            drop(stream);
                            continue;
                        };
                        let rt = Arc::clone(&runtime);
                        let conn_cancel = cancel.child_token();
                        conn_tasks.spawn(async move {
                            let _permit = permit;
                            handle_ingest_connection(stream, peer_addr, rt, conn_cancel).await;
                        });
                    }
                    Err(err) => {
                        if cancel.is_cancelled() {
                            break;
                        }
                        tracing::warn!(error = %err, "agent ingest listener accept error");
                    }
                }
            }
        }
    }

    if !conn_tasks.is_empty() {
        drop(
            tokio::time::timeout(Duration::from_millis(250), async {
                while conn_tasks.join_next().await.is_some() {}
            })
            .await,
        );
        conn_tasks.shutdown().await;
    }

    Ok(())
}

enum ReadHttpError {
    BadRequest(&'static str),
    PayloadTooLarge,
    Io,
}

async fn read_http_request(
    stream: &mut TcpStream,
    max_body_bytes: usize,
) -> Result<(String, String, Vec<u8>), ReadHttpError> {
    let mut buf = Vec::with_capacity(4096);
    let mut tmp = [0u8; 4096];
    let mut search_from = 0usize;
    let header_end = loop {
        let n = stream.read(&mut tmp).await.map_err(|_| ReadHttpError::Io)?;
        if n == 0 {
            return Err(ReadHttpError::BadRequest("empty HTTP request"));
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(rel) = buf[search_from..].windows(4).position(|w| w == b"\r\n\r\n") {
            break search_from + rel;
        }
        if buf.len() > MAX_HTTP_HEADER_BYTES {
            return Err(ReadHttpError::BadRequest("HTTP headers too large"));
        }
        search_from = buf.len().saturating_sub(3);
    };

    let header_str = std::str::from_utf8(&buf[..header_end])
        .map_err(|_| ReadHttpError::BadRequest("non-UTF8 HTTP headers"))?;
    let mut lines = header_str.split("\r\n");
    let request_line = lines
        .next()
        .ok_or(ReadHttpError::BadRequest("missing HTTP request line"))?;
    let mut parts = request_line.split_whitespace();
    let method = parts
        .next()
        .ok_or(ReadHttpError::BadRequest("missing HTTP method"))?
        .to_ascii_uppercase();
    let raw_target = parts
        .next()
        .ok_or(ReadHttpError::BadRequest("missing HTTP path"))?;
    let path = raw_target
        .split('?')
        .next()
        .unwrap_or(raw_target)
        .to_string();

    let mut content_length: usize = 0;
    let mut is_chunked = false;
    for line in lines {
        if let Some((name, value)) = line.split_once(':') {
            let lname = name.trim().to_ascii_lowercase();
            let val = value.trim();
            if lname == "content-length" {
                content_length = val
                    .parse::<usize>()
                    .map_err(|_| ReadHttpError::BadRequest("invalid Content-Length header"))?;
            } else if lname == "transfer-encoding" && val.to_ascii_lowercase().contains("chunked") {
                is_chunked = true;
            }
        }
    }

    if is_chunked {
        return Err(ReadHttpError::BadRequest(
            "chunked Transfer-Encoding is unsupported; send Content-Length",
        ));
    }
    if content_length > max_body_bytes {
        return Err(ReadHttpError::PayloadTooLarge);
    }

    let body_start = header_end + 4;
    let mut body = Vec::with_capacity(content_length.min(max_body_bytes));
    body.extend_from_slice(&buf[body_start..]);
    if body.len() > max_body_bytes {
        return Err(ReadHttpError::PayloadTooLarge);
    }

    while body.len() < content_length {
        let remaining = content_length - body.len();
        let to_read = remaining.min(tmp.len());
        let n = stream
            .read(&mut tmp[..to_read])
            .await
            .map_err(|_| ReadHttpError::Io)?;
        if n == 0 {
            return Err(ReadHttpError::BadRequest("truncated HTTP request body"));
        }
        body.extend_from_slice(&tmp[..n]);
        if body.len() > max_body_bytes {
            return Err(ReadHttpError::PayloadTooLarge);
        }
    }
    if body.len() > content_length && content_length > 0 {
        body.truncate(content_length);
    }

    Ok((method, path, body))
}

async fn write_json_response(stream: &mut TcpStream, status: &str, payload: &Value) {
    let body = serde_json::to_vec(payload).unwrap_or_else(|_| b"{}".to_vec());
    let head = format!(
        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\nCache-Control: no-store\r\n\r\n",
        body.len()
    );
    drop(
        tokio::time::timeout(CONNECTION_IO_TIMEOUT, async {
            stream.write_all(head.as_bytes()).await?;
            stream.write_all(&body).await?;
            stream.flush().await
        })
        .await,
    );
}

async fn handle_ingest_connection(
    mut stream: TcpStream,
    peer_addr: SocketAddr,
    runtime: Arc<IngestRuntime>,
    cancel: CancellationToken,
) {
    if !peer_addr.ip().is_loopback() {
        return;
    }

    let req_res = tokio::select! {
        _ = cancel.cancelled() => return,
        res = tokio::time::timeout(
            CONNECTION_IO_TIMEOUT,
            read_http_request(&mut stream, runtime.config.max_body_bytes),
        ) => res,
    };

    let (method, path, body) = match req_res {
        Ok(Ok(parsed)) => parsed,
        Ok(Err(ReadHttpError::PayloadTooLarge)) => {
            write_json_response(
                &mut stream,
                "413 Payload Too Large",
                &serde_json::json!({
                    "error": "payload exceeds max_body_bytes limit",
                    "max_body_bytes": runtime.config.max_body_bytes,
                }),
            )
            .await;
            return;
        }
        Ok(Err(ReadHttpError::BadRequest(msg))) => {
            write_json_response(
                &mut stream,
                "400 Bad Request",
                &serde_json::json!({ "error": msg }),
            )
            .await;
            return;
        }
        Ok(Err(ReadHttpError::Io)) | Err(_) => return,
    };

    let allowed = runtime.rate_limiter.lock().is_ok_and(|mut rl| {
        rl.allow(
            peer_addr.ip(),
            runtime.config.rate_limit_max_requests,
            runtime.config.rate_limit_window,
        )
    });
    if !allowed {
        write_json_response(
            &mut stream,
            "429 Too Many Requests",
            &serde_json::json!({ "error": "per-client ingest rate limit exceeded" }),
        )
        .await;
        return;
    }

    match (method.as_str(), path.as_str()) {
        ("GET", "/healthz") => {
            write_json_response(
                &mut stream,
                "200 OK",
                &serde_json::json!({ "status": "ok", "loopback_only": true }),
            )
            .await;
        }
        ("POST", "/v1/traces") | ("POST", "/v1/hooks") => {
            let is_traces = path == "/v1/traces";
            let storage = Arc::clone(&runtime.storage);
            let pricing = Arc::clone(&runtime.pricing);
            let detector_cfg = runtime.config.loop_detector.clone();
            let now_ms = current_epoch_ms();

            let outcome_res = tokio::task::spawn_blocking(move || {
                if is_traces {
                    ingest_otlp_traces_json(&storage, &pricing, &body, now_ms, &detector_cfg)
                } else {
                    ingest_hook_event_json(&storage, &pricing, &body, now_ms, &detector_cfg)
                }
            })
            .await;

            match outcome_res {
                Ok(Ok(outcome)) => {
                    if !outcome.loop_alerts_detected.is_empty() {
                        if let Some(ref bus) = runtime.bus {
                            bus.publish_stuck_loop_alerts(&outcome.loop_alerts_detected);
                        } else if let Some(ref endpoint) = runtime.config.daemon_endpoint
                            && let Err(err) = forward_stuck_loop_alerts_to_daemon(
                                endpoint,
                                &outcome.loop_alerts_detected,
                            )
                            .await
                        {
                            tracing::debug!(
                                %err,
                                "failed to forward stuck-loop alerts to daemon pub/sub"
                            );
                        }
                        if let Some(ref notify) = runtime.alert_notify {
                            notify.notify_waiters();
                        }
                    }
                    let json_val =
                        serde_json::to_value(&outcome).unwrap_or_else(|_| serde_json::json!({}));
                    write_json_response(&mut stream, "200 OK", &json_val).await;
                }
                Ok(Err(err)) => {
                    write_json_response(
                        &mut stream,
                        "400 Bad Request",
                        &serde_json::json!({ "error": err.to_string() }),
                    )
                    .await;
                }
                Err(err) => {
                    write_json_response(
                        &mut stream,
                        "500 Internal Server Error",
                        &serde_json::json!({ "error": err.to_string() }),
                    )
                    .await;
                }
            }
        }
        (_, "/v1/traces" | "/v1/hooks" | "/healthz") => {
            write_json_response(
                &mut stream,
                "405 Method Not Allowed",
                &serde_json::json!({ "error": "method not allowed" }),
            )
            .await;
        }
        _ => {
            write_json_response(
                &mut stream,
                "404 Not Found",
                &serde_json::json!({ "error": "unknown ingest endpoint" }),
            )
            .await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::daemon::{DaemonEvent, DaemonTopic};
    use tempfile::tempdir;

    async fn post_raw_http(addr: SocketAddr, request: &[u8]) -> (u16, Value) {
        let mut stream = TcpStream::connect(addr).await.expect("connect loopback");
        stream.write_all(request).await.expect("write request");
        stream.shutdown().await.ok();
        let mut raw = Vec::new();
        stream.read_to_end(&mut raw).await.expect("read response");
        let text = String::from_utf8_lossy(&raw);
        let (head, body) = text.split_once("\r\n\r\n").expect("HTTP headers");
        let status_line = head.lines().next().expect("status line");
        let code = status_line
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse::<u16>().ok())
            .expect("HTTP status code");
        let json: Value = serde_json::from_str(body).expect("JSON response body");
        (code, json)
    }

    async fn post_json(addr: SocketAddr, path: &str, payload: &Value) -> (u16, Value) {
        let body = serde_json::to_vec(payload).expect("serialize JSON");
        let req = format!(
            "POST {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        );
        let mut bytes = req.into_bytes();
        bytes.extend_from_slice(&body);
        post_raw_http(addr, &bytes).await
    }

    #[test]
    fn rejects_non_loopback_bind_addresses_fail_closed() {
        assert!(parse_loopback_bind_spec("0.0.0.0", 43180).is_err());
        assert!(parse_loopback_bind_spec("::", 43180).is_err());
        assert!(parse_loopback_bind_spec("192.168.1.10", 43180).is_err());
        assert!(parse_loopback_bind_spec("8.8.8.8:43180", 43180).is_err());
        assert!(validate_loopback_bind("0.0.0.0:43180".parse().unwrap()).is_err());

        let v4 = parse_loopback_bind_spec("127.0.0.1", 43180).expect("127.0.0.1 allowed");
        assert!(v4.ip().is_loopback());
        assert_eq!(v4.port(), 43180);

        let v6 = parse_loopback_bind_spec("::1", 43180).expect("::1 allowed");
        assert!(v6.ip().is_loopback());
        assert_eq!(v6.port(), 43180);
    }

    #[tokio::test]
    async fn e2e_localhost_ingest_rejects_oversized_malformed_and_detects_stuck_loop() {
        let dir = tempdir().expect("tempdir");
        let db = Arc::new(StorageDb::open(&dir.path().join("telemetry.db")).expect("open db"));
        let pricing = Arc::new(PricingCatalog::default());
        let bus = Arc::new(DaemonEventBus::new(32));
        let mut rx = bus.subscribe_raw();
        let alert_notify = Arc::new(Notify::new());
        let (ready_tx, ready_rx) = oneshot::channel();
        let cancel = CancellationToken::new();

        let cfg = AgentIngestServerConfig {
            bind_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            max_body_bytes: MAX_AGENT_INGEST_BODY_BYTES,
            max_concurrent_connections: 8,
            rate_limit_max_requests: 64,
            rate_limit_window: Duration::from_secs(10),
            loop_detector: StuckLoopDetectorConfig {
                min_repeated_failures: 3,
                min_loop_tokens: 1_500,
                min_loop_duration_ms: 10_000,
                window_ms: 300_000,
            },
            daemon_endpoint: None,
        };

        let server_cancel = cancel.clone();
        let server_db = Arc::clone(&db);
        let server_bus = Arc::clone(&bus);
        let server_notify = Arc::clone(&alert_notify);
        let handle = tokio::spawn(async move {
            serve_agent_ingest(
                cfg,
                server_db,
                pricing,
                Some(server_bus),
                Some(server_notify),
                Some(ready_tx),
                server_cancel,
            )
            .await
        });

        let addr = tokio::time::timeout(Duration::from_secs(2), ready_rx)
            .await
            .expect("server ready timeout")
            .expect("ready channel");

        // 1. Reject oversized (> 2 MiB) payload cleanly with 413.
        let oversized_len = MAX_AGENT_INGEST_BODY_BYTES + 64;
        let oversized_req = format!(
            "POST /v1/traces HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: {oversized_len}\r\nConnection: close\r\n\r\n{{}}"
        );
        let (code_big, _) = post_raw_http(addr, oversized_req.as_bytes()).await;
        assert_eq!(code_big, 413);

        // 2. Reject malformed JSON cleanly with 400.
        let bad_req = "POST /v1/hooks HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 5\r\nConnection: close\r\n\r\n{bad!";
        let (code_bad, _) = post_raw_http(addr, bad_req.as_bytes()).await;
        assert_eq!(code_bad, 400);

        // 3. Ingest OTLP JSON trace (Claude Code) with context saturation.
        let otlp_payload = serde_json::json!({
            "resourceSpans": [{
                "resource": {
                    "attributes": [
                        { "key": "service.name", "value": { "stringValue": "claude-code" } },
                        { "key": "session.id", "value": { "stringValue": "sess-otlp-1" } },
                        { "key": "vcs.repository.name", "value": { "stringValue": "broomie" } },
                        { "key": "vcs.ref.head.name", "value": { "stringValue": "main" } },
                        { "key": "process.pid", "value": { "intValue": "4242" } }
                    ]
                },
                "scopeSpans": [{
                    "spans": [{
                        "traceId": "trace-1",
                        "name": "llm.turn",
                        "startTimeUnixNano": "1730000000000000000",
                        "endTimeUnixNano": "1730000001500000000",
                        "attributes": [
                            { "key": "gen_ai.request.model", "value": { "stringValue": "claude-sonnet-4-5" } },
                            { "key": "gen_ai.usage.input_tokens", "value": { "intValue": 12000 } },
                            { "key": "gen_ai.usage.output_tokens", "value": { "intValue": 1500 } },
                            { "key": "gen_ai.usage.context_tokens", "value": { "intValue": 182000 } },
                            { "key": "gen_ai.context_window", "value": { "intValue": 200000 } },
                            { "key": "gen_ai.cost_usd", "value": { "doubleValue": 0.145 } }
                        ]
                    }]
                }]
            }]
        });
        let (code_otlp, res_otlp) = post_json(addr, "/v1/traces", &otlp_payload).await;
        assert_eq!(code_otlp, 200);
        assert_eq!(res_otlp["accepted_sessions"], 1);
        assert_eq!(res_otlp["accepted_spans"], 1);

        // 4. Ingest Codex/Copilot/OpenCode hook events triggering a Stuck-Agent Loop alert.
        let hook_payload = serde_json::json!([
            {
                "harness": "codex",
                "session_id": "sess-loop-1",
                "event": "PostToolUse",
                "tool_name": "cargo test",
                "status": "error",
                "exit_code": 101,
                "repo": "broomie",
                "branch": "feat/agent-ingest",
                "cwd": "/tmp/broomie",
                "model": "gpt-5",
                "tokens_in": 800,
                "tokens_out": 200,
                "usd": 0.04,
                "duration_ms": 4000,
                "timestamp_ms": 1730000010000i64,
                "pid": 7788
            },
            {
                "harness": "codex",
                "session_id": "sess-loop-1",
                "event": "PostToolUse",
                "tool_name": "cargo test",
                "status": "error",
                "exit_code": 101,
                "repo": "broomie",
                "branch": "feat/agent-ingest",
                "tokens_in": 900,
                "tokens_out": 250,
                "usd": 0.05,
                "duration_ms": 4500,
                "timestamp_ms": 1730000015000i64,
                "pid": 7788
            },
            {
                "harness": "codex",
                "session_id": "sess-loop-1",
                "event": "PostToolUse",
                "tool_name": "cargo test",
                "status": "error",
                "exit_code": 101,
                "repo": "broomie",
                "branch": "feat/agent-ingest",
                "tokens_in": 950,
                "tokens_out": 300,
                "usd": 0.06,
                "duration_ms": 5000,
                "timestamp_ms": 1730000022000i64,
                "pid": 7788
            }
        ]);
        let alerted = alert_notify.notified();
        let (code_hook, res_hook) = post_json(addr, "/v1/hooks", &hook_payload).await;
        assert_eq!(code_hook, 200);
        assert_eq!(res_hook["accepted_spans"], 3);
        tokio::time::timeout(Duration::from_secs(2), alerted)
            .await
            .expect("stuck-loop notification within 2s");

        let (_seq, ev) = tokio::time::timeout(Duration::from_secs(2), rx.recv())
            .await
            .expect("DaemonEvent timeout")
            .expect("DaemonEvent recv");
        assert_eq!(ev.topic(), DaemonTopic::TriggerAlert);
        match ev.as_ref() {
            DaemonEvent::TriggerAlert { rule_id, title, .. } => {
                assert!(rule_id.contains("sess-loop-1"));
                assert!(title.contains("codex"));
            }
            other => panic!("unexpected DaemonEvent: {other:?}"),
        }

        // 5. Verify persistence in SCHEMA_V14 + per-repo attribution + context saturation.
        let report = build_agent_ingest_report(
            &db,
            25,
            &StuckLoopDetectorConfig {
                min_repeated_failures: 3,
                min_loop_tokens: 1_500,
                min_loop_duration_ms: 10_000,
                window_ms: 300_000,
            },
        )
        .expect("build report");
        assert_eq!(report.sessions.len(), 2);
        assert_eq!(report.stuck_loop_alerts.len(), 1);
        assert_eq!(report.stuck_loop_alerts[0].repeated_failures, 3);
        assert_eq!(report.repo_attribution.len(), 2);
        assert!(report.total_estimated_usd > 0.25);

        let otlp_sess = report
            .sessions
            .iter()
            .find(|s| s.session_id == "sess-otlp-1")
            .expect("otlp session persisted");
        assert_eq!(otlp_sess.harness_id, "claude");
        assert_eq!(
            otlp_sess.context_saturation_level,
            ContextSaturationLevel::Critical
        );
        assert!((otlp_sess.context_saturation_pct - 91.0).abs() < 0.1);

        cancel.cancel();
        let res = tokio::time::timeout(Duration::from_secs(2), handle)
            .await
            .expect("shutdown join")
            .expect("task join");
        assert!(res.is_ok());
    }

    #[test]
    fn normalize_harness_id_recognizes_common_harnesses_without_collapsing_claude_desktop() {
        assert_eq!(normalize_harness_id("claude-desktop"), "claude-desktop");
        assert_eq!(normalize_harness_id("Claude Desktop"), "claude-desktop");
        assert_eq!(normalize_harness_id("claudefordesktop"), "claude-desktop");
        assert_eq!(normalize_harness_id("claude-squad"), "claude-squad");
        assert_eq!(normalize_harness_id("claude-code"), "claude");
        assert_eq!(normalize_harness_id("Cursor"), "cursor");
        assert_eq!(normalize_harness_id("Windsurf / Codeium"), "windsurf");
        assert_eq!(normalize_harness_id("antigravity-cli"), "antigravity");
        assert_eq!(normalize_harness_id("gemini-cli"), "gemini");
        assert_eq!(normalize_harness_id("aider"), "aider");
        assert_eq!(normalize_harness_id("cline"), "cline");
        assert_eq!(normalize_harness_id("roo-code"), "roo");
        assert_eq!(normalize_harness_id("kilo-code"), "kilo");
        assert_eq!(normalize_harness_id("goose"), "goose");
        assert_eq!(normalize_harness_id("continue"), "continue");
        assert_eq!(normalize_harness_id("amp"), "amp");
        assert_eq!(normalize_harness_id("devin-cli"), "devin");
        assert_eq!(normalize_harness_id("augment"), "auggie");
        assert_eq!(normalize_harness_id("zed"), "zed");
        assert_eq!(normalize_harness_id("qoder"), "qoder");
        assert_eq!(normalize_harness_id("kimi-cli"), "kimi");
        assert_eq!(normalize_harness_id("iflow"), "iflow");
        assert_eq!(normalize_harness_id("lingma"), "lingma");
        assert_eq!(normalize_harness_id("tabby"), "tabby");
        assert_eq!(normalize_harness_id("grok-cli"), "grok");
        assert_eq!(normalize_harness_id("hermes"), "hermes");
        assert_eq!(normalize_harness_id("rovodev"), "rovodev");
        assert_eq!(normalize_harness_id("codebuddy"), "codebuddy");
    }

    #[test]
    fn unknown_model_spans_are_flagged_as_pricing_unknown() {
        let dir = tempdir().expect("tempdir");
        let db = StorageDb::open(&dir.path().join("telemetry.db")).expect("open db");
        let pricing = PricingCatalog::default();
        let hook = serde_json::json!([
            {
                "harness": "cursor",
                "session_id": "sess-unpriced",
                "event": "llm_call",
                "model": "mystery-private-model-999",
                "tokens_in": 1000,
                "tokens_out": 500
            },
            {
                "harness": "cursor",
                "session_id": "sess-unpriced",
                "event": "llm_call",
                "model": "mystery-private-model-999",
                "tokens_in": 1000,
                "tokens_out": 500,
                "usd": 0.25
            }
        ]);
        let body = serde_json::to_vec(&hook).expect("json");
        ingest_hook_event_json(
            &db,
            &pricing,
            &body,
            1_000,
            &StuckLoopDetectorConfig::default(),
        )
        .expect("ingest ok");
        let spans = db
            .list_agent_ingest_spans("sess-unpriced", 20)
            .expect("list spans");
        assert_eq!(count_unpriced_spans(&spans), (1, true));
    }
}
