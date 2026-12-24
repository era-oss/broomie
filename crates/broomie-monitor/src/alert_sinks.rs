//! Pure-Rust homelab and ops push alert dispatcher built on [`broomie_platform::http`].
//!
//! Supports structured payload formatting and HTTP delivery for:
//! - **ntfy** (topic URL, title, priority, tags, optional Bearer/Basic auth)
//! - **Gotify** (`/message` JSON payload + `X-Gotify-Key`)
//! - **Discord** (rich embed webhook JSON)
//! - **Telegram** (Bot API `sendMessage` JSON)
//! - **Slack** (Block Kit Incoming Webhook JSON)
//! - **Generic JSON Webhook**
//!
//! Enforces [`SsrfPolicy`] (blocking loopback, RFC 1918, CGNAT, ULA, and cloud-metadata IPs by
//! default) with explicit opt-in [`AlertDeliveryPolicy::allowed_private_cidrs`] for homelab LAN
//! and Tailscale endpoints (`192.168.0.0/16`, `10.0.0.0/8`, `100.64.0.0/10`, etc.).

use std::collections::BTreeMap;
use std::fmt;
#[cfg(feature = "http-client")]
use std::time::Duration;

#[cfg(feature = "http-client")]
use broomie_platform::http::{
    HttpClientError, HttpRequestOptions, IpCidr, SsrfPolicy, execute as execute_http,
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::json;
use thiserror::Error;
#[cfg(feature = "http-client")]
use tokio_util::sync::CancellationToken;

use crate::network_anomalies::AlertSeverity;
use crate::triggers::{TriggerAlertEvent, TriggerMetric};

const DEFAULT_TIMEOUT_MS: u64 = 5_000;
const DEFAULT_CONNECT_TIMEOUT_MS: u64 = 3_000;
#[cfg(feature = "http-client")]
const MAX_ALERT_RESPONSE_BYTES: u64 = 64 * 1024;
#[cfg(feature = "http-client")]
const TELEGRAM_DEFAULT_API_BASE: &str = "https://api.telegram.org";

/// Errors produced while validating, formatting, or delivering push alerts.
#[derive(Debug, Error)]
pub enum AlertSinkError {
    /// Sink configuration or notification fields failed validation.
    #[error("invalid alert sink configuration: {0}")]
    InvalidConfig(String),
    /// An entry in `allowed_private_cidrs` could not be parsed as an IPv4/IPv6 CIDR.
    #[error("invalid private CIDR `{cidr}`: {reason}")]
    InvalidCidr { cidr: String, reason: String },
    /// Pure-Rust HTTP transport, SSRF, timeout, or cancellation failure.
    #[cfg(feature = "http-client")]
    #[error("alert HTTP transport error: {0}")]
    Http(#[from] HttpClientError),
    /// Remote alert endpoint returned a non-2xx HTTP status code.
    #[error("alert endpoint returned HTTP {status}: {body_preview}")]
    HttpStatus { status: u16, body_preview: String },
    /// Failed to serialize structured JSON payload.
    #[error("alert payload serialization error: {0}")]
    Serialization(#[from] serde_json::Error),
}

/// Optional authentication credentials for an `ntfy` sink.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum NtfyAuth {
    /// `Authorization: Bearer <token>`
    Bearer { token: String },
    /// `Authorization: Basic <base64(username:password)>`
    Basic { username: String, password: String },
}

impl fmt::Debug for NtfyAuth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Bearer { .. } => f
                .debug_struct("NtfyAuth::Bearer")
                .field("token", &"[REDACTED]")
                .finish(),
            Self::Basic { username, .. } => f
                .debug_struct("NtfyAuth::Basic")
                .field("username", username)
                .field("password", &"[REDACTED]")
                .finish(),
        }
    }
}

/// Supported push notification sink configuration.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum AlertSinkConfig {
    /// ntfy.sh or self-hosted ntfy topic URL.
    Ntfy {
        /// Full topic URL (for example `https://ntfy.sh/broomie-alerts`).
        topic_url: String,
        /// Optional ntfy priority (`1..=5`); defaults based on [`AlertSeverity`].
        #[serde(default, skip_serializing_if = "Option::is_none")]
        priority: Option<u8>,
        /// Additional ntfy tags merged with alert tags.
        #[serde(default)]
        tags: Vec<String>,
        /// Optional Bearer or Basic authentication credentials.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        auth: Option<NtfyAuth>,
    },
    /// Self-hosted Gotify server (`/message` endpoint + `X-Gotify-Key`).
    Gotify {
        /// Base server URL (e.g. `https://gotify.lan`) or full `/message` endpoint URL.
        server_url: String,
        /// Gotify application token sent in `X-Gotify-Key`.
        app_token: String,
        /// Optional Gotify integer priority (`0..=10`); defaults based on [`AlertSeverity`].
        #[serde(default, skip_serializing_if = "Option::is_none")]
        priority: Option<u8>,
    },
    /// Discord incoming webhook URL with rich embeds.
    Discord {
        /// Discord webhook URL.
        webhook_url: String,
        /// Optional override display name (defaults to `"Broomie"`).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        username: Option<String>,
        /// Optional avatar URL for the embed sender.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        avatar_url: Option<String>,
    },
    /// Telegram Bot API (`sendMessage`).
    Telegram {
        /// Bot token obtained from `@BotFather`.
        bot_token: String,
        /// Target chat, group, or channel ID.
        chat_id: String,
        /// Optional Bot API base URL override (defaults to `https://api.telegram.org`).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        api_base_url: Option<String>,
        /// Sends the message silently without notification sound when `true`.
        #[serde(default)]
        disable_notification: bool,
    },
    /// Slack Incoming Webhook with Block Kit blocks.
    Slack {
        /// Slack incoming webhook URL.
        webhook_url: String,
    },
    /// Generic JSON webhook endpoint with optional custom HTTP headers.
    GenericWebhook {
        /// Target webhook URL.
        url: String,
        /// Optional extra request headers.
        #[serde(default)]
        headers: Vec<(String, String)>,
    },
}

impl fmt::Debug for AlertSinkConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Ntfy {
                topic_url,
                priority,
                tags,
                auth,
            } => f
                .debug_struct("AlertSinkConfig::Ntfy")
                .field("topic_url", topic_url)
                .field("priority", priority)
                .field("tags", tags)
                .field("auth", auth)
                .finish(),
            Self::Gotify {
                server_url,
                priority,
                ..
            } => f
                .debug_struct("AlertSinkConfig::Gotify")
                .field("server_url", server_url)
                .field("app_token", &"[REDACTED]")
                .field("priority", priority)
                .finish(),
            Self::Discord {
                username,
                avatar_url,
                ..
            } => f
                .debug_struct("AlertSinkConfig::Discord")
                .field("webhook_url", &"[REDACTED]")
                .field("username", username)
                .field("avatar_url", avatar_url)
                .finish(),
            Self::Telegram {
                chat_id,
                api_base_url,
                disable_notification,
                ..
            } => f
                .debug_struct("AlertSinkConfig::Telegram")
                .field("bot_token", &"[REDACTED]")
                .field("chat_id", chat_id)
                .field("api_base_url", api_base_url)
                .field("disable_notification", disable_notification)
                .finish(),
            Self::Slack { .. } => f
                .debug_struct("AlertSinkConfig::Slack")
                .field("webhook_url", &"[REDACTED]")
                .finish(),
            Self::GenericWebhook { url, headers } => f
                .debug_struct("AlertSinkConfig::GenericWebhook")
                .field("url", url)
                .field("header_count", &headers.len())
                .finish(),
        }
    }
}

impl AlertSinkConfig {
    /// Short identifier for the sink backend (`"ntfy"`, `"gotify"`, `"discord"`, `"telegram"`,
    /// `"slack"`, `"generic_webhook"`).
    #[must_use]
    pub const fn kind_name(&self) -> &'static str {
        match self {
            Self::Ntfy { .. } => "ntfy",
            Self::Gotify { .. } => "gotify",
            Self::Discord { .. } => "discord",
            Self::Telegram { .. } => "telegram",
            Self::Slack { .. } => "slack",
            Self::GenericWebhook { .. } => "generic_webhook",
        }
    }

    /// Returns a secret-free target summary safe for UI, TUI, events, and logs.
    #[must_use]
    pub fn redacted_target(&self) -> String {
        match self {
            Self::Ntfy { topic_url, .. } => redact_url_for_display(topic_url),
            Self::Gotify { server_url, .. } => redact_url_for_display(server_url),
            Self::Discord { webhook_url, .. } | Self::Slack { webhook_url } => {
                redact_url_host_only(webhook_url)
            }
            Self::Telegram {
                chat_id,
                api_base_url,
                ..
            } => {
                let host = api_base_url
                    .as_deref()
                    .map(redact_url_host_only)
                    .unwrap_or_else(|| "https://api.telegram.org".to_string());
                format!("{host} (chat {chat_id})")
            }
            Self::GenericWebhook { url, .. } => redact_url_host_only(url),
        }
    }
}

/// Strips URL userinfo, query parameters, and fragments so endpoints can be displayed safely
/// without leaking embedded tokens or passwords.
#[must_use]
pub fn redact_url_for_display(raw: &str) -> String {
    let trimmed = raw.trim();
    let Some((scheme, rest)) = trimmed.split_once("://") else {
        return "[invalid URL]".to_string();
    };
    let no_frag = rest.split('#').next().unwrap_or("");
    let no_query = no_frag.split('?').next().unwrap_or("");
    let (authority_and_user, path) = match no_query.find('/') {
        Some(idx) => (&no_query[..idx], &no_query[idx..]),
        None => (no_query, ""),
    };
    let host_port = authority_and_user
        .rsplit_once('@')
        .map(|(_, h)| h)
        .unwrap_or(authority_and_user);
    if host_port.is_empty() {
        return "[invalid URL]".to_string();
    }
    format!("{scheme}://{host_port}{path}")
}

fn redact_url_host_only(raw: &str) -> String {
    let trimmed = raw.trim();
    let Some((scheme, rest)) = trimmed.split_once("://") else {
        return "[invalid URL]".to_string();
    };
    let authority_and_user = rest.split(['/', '?', '#']).next().unwrap_or("");
    let host_port = authority_and_user
        .rsplit_once('@')
        .map(|(_, h)| h)
        .unwrap_or(authority_and_user);
    if host_port.is_empty() {
        return "[invalid URL]".to_string();
    }
    format!("{scheme}://{host_port}/…")
}

/// SSRF and transport policy applied to outbound alert deliveries.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AlertDeliveryPolicy {
    /// Explicit private/loopback/Tailscale CIDRs opted in for homelab LAN alert sinks
    /// (for example `192.168.0.0/16`, `10.0.0.0/8`, `100.64.0.0/10`).
    ///
    /// Empty by default: loopback and all RFC 1918 / RFC 4193 / CGNAT IPs are blocked by
    /// [`SsrfPolicy::public_only()`]. Link-local cloud metadata (`169.254.0.0/16`, `fe80::/10`,
    /// `fd00:ec2::254`) remains blocked regardless of allowlist entries.
    #[serde(default)]
    pub allowed_private_cidrs: Vec<String>,
    /// Require `https://` URLs. Default: `true`.
    #[serde(default = "default_https_only")]
    pub https_only: bool,
    /// Global request timeout in milliseconds. Default: `5_000`.
    #[serde(default = "default_timeout_ms")]
    pub timeout_ms: u64,
    /// Connect/DNS resolve timeout in milliseconds. Default: `3_000`.
    #[serde(default = "default_connect_timeout_ms")]
    pub connect_timeout_ms: u64,
}

const fn default_https_only() -> bool {
    true
}

const fn default_timeout_ms() -> u64 {
    DEFAULT_TIMEOUT_MS
}

const fn default_connect_timeout_ms() -> u64 {
    DEFAULT_CONNECT_TIMEOUT_MS
}

impl Default for AlertDeliveryPolicy {
    fn default() -> Self {
        Self {
            allowed_private_cidrs: Vec::new(),
            https_only: true,
            timeout_ms: DEFAULT_TIMEOUT_MS,
            connect_timeout_ms: DEFAULT_CONNECT_TIMEOUT_MS,
        }
    }
}

impl AlertDeliveryPolicy {
    /// Strict default policy requiring HTTPS and public-routable destinations only.
    #[must_use]
    pub fn public_only() -> Self {
        Self::default()
    }

    /// Builds a [`SsrfPolicy`] from `allowed_private_cidrs`, rejecting invalid CIDR strings.
    #[cfg(feature = "http-client")]
    pub fn build_ssrf_policy(&self) -> Result<SsrfPolicy, AlertSinkError> {
        let mut parsed = Vec::with_capacity(self.allowed_private_cidrs.len());
        for raw in &self.allowed_private_cidrs {
            let cidr = IpCidr::parse(raw).map_err(|reason| AlertSinkError::InvalidCidr {
                cidr: raw.clone(),
                reason,
            })?;
            parsed.push(cidr);
        }
        Ok(SsrfPolicy::with_allowed_private_cidrs(parsed))
    }
}

/// Structured alert notification delivered across configured homelab/ops push sinks.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AlertNotification {
    /// Deterministic or caller-supplied alert identifier.
    pub id: String,
    /// Concise human-readable title.
    pub title: String,
    /// Detailed alert body.
    pub message: String,
    /// Severity level (`Info`, `Warning`, `Critical`).
    pub severity: AlertSeverity,
    /// Optional originating hostname.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
    /// Subsystem or rule source label (for example `"trigger_evaluator"` or `"sentinel"`).
    pub source: String,
    /// Optional tags (`["disk", "homelab"]`).
    #[serde(default)]
    pub tags: Vec<String>,
    /// UTC timestamp when the alert was emitted.
    pub timestamp: DateTime<Utc>,
    /// Optional structured key-value metadata.
    #[serde(default)]
    pub metadata: BTreeMap<String, serde_json::Value>,
}

impl AlertNotification {
    /// Creates a new [`AlertNotification`] with the current UTC timestamp.
    #[must_use]
    pub fn new(
        title: impl Into<String>,
        message: impl Into<String>,
        severity: AlertSeverity,
    ) -> Self {
        let now = Utc::now();
        Self {
            id: format!("alert-{}", now.timestamp_millis()),
            title: title.into(),
            message: message.into(),
            severity,
            host: None,
            source: "broomie".to_string(),
            tags: Vec::new(),
            timestamp: now,
            metadata: BTreeMap::new(),
        }
    }

    /// Converts a [`TriggerAlertEvent`] into a structured [`AlertNotification`].
    #[must_use]
    pub fn from_trigger_event(event: &TriggerAlertEvent, host: Option<String>) -> Self {
        let severity = match event.metric {
            TriggerMetric::SmartDegraded | TriggerMetric::DiskFreeGib => AlertSeverity::Critical,
            TriggerMetric::CpuPercent
            | TriggerMetric::RamPercent
            | TriggerMetric::SwapPercent
            | TriggerMetric::NvmeTempCelsius
            | TriggerMetric::CpuTempCelsius
            | TriggerMetric::BatteryPercent
            | TriggerMetric::BackupStaleHours
            | TriggerMetric::DiskDaysRemaining
            | TriggerMetric::IdleLlmVramPressurePercent => AlertSeverity::Warning,
            TriggerMetric::PublicIpChanged => AlertSeverity::Info,
        };
        let mut metadata = BTreeMap::new();
        metadata.insert("rule_id".to_string(), json!(event.rule_id));
        metadata.insert("rule_name".to_string(), json!(event.rule_name));
        metadata.insert("metric".to_string(), json!(event.metric.as_str()));
        metadata.insert("comparator".to_string(), json!(event.comparator.as_str()));
        metadata.insert("observed_value".to_string(), json!(event.observed_value));
        metadata.insert("threshold_value".to_string(), json!(event.threshold_value));

        Self {
            id: event.id.clone(),
            title: event.title.clone(),
            message: event.detail.clone(),
            severity,
            host,
            source: "trigger_evaluator".to_string(),
            tags: vec![event.metric.as_str().to_string()],
            timestamp: event.triggered_at,
            metadata,
        }
    }
}

/// Receipt returned on successful 2xx alert delivery.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AlertDeliveryReceipt {
    /// Sink backend name (`"ntfy"`, `"gotify"`, `"discord"`, `"telegram"`, `"slack"`, `"generic_webhook"`).
    pub sink_kind: String,
    /// HTTP status code returned by the remote endpoint (`200..300`).
    pub status: u16,
}

/// Per-sink outcome returned by [`dispatch_alert_to_sinks`].
#[derive(Debug)]
pub struct AlertSinkBatchOutcome {
    /// Index of the sink in the input slice.
    pub sink_index: usize,
    /// Sink backend kind name.
    pub sink_kind: &'static str,
    /// Delivery result for this sink.
    pub result: Result<AlertDeliveryReceipt, AlertSinkError>,
}

#[cfg(feature = "http-client")]
const fn severity_label(severity: AlertSeverity) -> &'static str {
    match severity {
        AlertSeverity::Info => "info",
        AlertSeverity::Warning => "warning",
        AlertSeverity::Critical => "critical",
    }
}

#[cfg(feature = "http-client")]
const fn severity_upper(severity: AlertSeverity) -> &'static str {
    match severity {
        AlertSeverity::Info => "INFO",
        AlertSeverity::Warning => "WARNING",
        AlertSeverity::Critical => "CRITICAL",
    }
}

#[cfg(feature = "http-client")]
const fn default_ntfy_priority(severity: AlertSeverity) -> u8 {
    match severity {
        AlertSeverity::Info => 3,
        AlertSeverity::Warning => 4,
        AlertSeverity::Critical => 5,
    }
}

#[cfg(feature = "http-client")]
const fn default_gotify_priority(severity: AlertSeverity) -> u8 {
    match severity {
        AlertSeverity::Info => 2,
        AlertSeverity::Warning => 5,
        AlertSeverity::Critical => 8,
    }
}

#[cfg(feature = "http-client")]
const fn discord_embed_color(severity: AlertSeverity) -> u32 {
    match severity {
        AlertSeverity::Info => 0x34_98_DB,
        AlertSeverity::Warning => 0xF3_9C_12,
        AlertSeverity::Critical => 0xE7_4C_3C,
    }
}

#[cfg(feature = "http-client")]
fn sanitize_header_value(raw: &str) -> String {
    raw.chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect::<String>()
        .trim()
        .to_string()
}

#[cfg(feature = "http-client")]
fn validate_non_empty_url(raw: &str, label: &str) -> Result<String, AlertSinkError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.chars().any(char::is_control) {
        return Err(AlertSinkError::InvalidConfig(format!(
            "{label} must be a non-empty URL without control characters"
        )));
    }
    Ok(trimmed.to_string())
}

#[cfg(feature = "http-client")]
fn validate_no_control(raw: &str, label: &str) -> Result<String, AlertSinkError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.chars().any(char::is_control) {
        return Err(AlertSinkError::InvalidConfig(format!(
            "{label} must be non-empty without control characters"
        )));
    }
    Ok(trimmed.to_string())
}

#[cfg(feature = "http-client")]
fn encode_base64(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = u32::from(*chunk.get(1).unwrap_or(&0));
        let b2 = u32::from(*chunk.get(2).unwrap_or(&0));
        let triple = (b0 << 16) | (b1 << 8) | b2;

        out.push(TABLE[((triple >> 18) & 0x3F) as usize] as char);
        out.push(TABLE[((triple >> 12) & 0x3F) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((triple >> 6) & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(triple & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

#[cfg(feature = "http-client")]
fn escape_html(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            _ => out.push(ch),
        }
    }
    out
}

#[cfg(feature = "http-client")]
fn normalize_gotify_endpoint(server_url: &str) -> Result<String, AlertSinkError> {
    let trimmed = validate_non_empty_url(server_url, "gotify.server_url")?;
    let no_trailing = trimmed.trim_end_matches('/');
    if no_trailing.ends_with("/message") {
        Ok(no_trailing.to_string())
    } else {
        Ok(format!("{no_trailing}/message"))
    }
}

#[cfg(feature = "http-client")]
fn build_telegram_endpoint(
    api_base_url: Option<&str>,
    bot_token: &str,
) -> Result<String, AlertSinkError> {
    let token = bot_token.trim();
    if token.is_empty()
        || token.chars().any(|c| {
            c.is_control() || c.is_whitespace() || matches!(c, '/' | '?' | '#' | '@' | '\\')
        })
    {
        return Err(AlertSinkError::InvalidConfig(
            "telegram.bot_token contains invalid characters".to_string(),
        ));
    }
    let base = match api_base_url {
        Some(raw) => validate_non_empty_url(raw, "telegram.api_base_url")?,
        None => TELEGRAM_DEFAULT_API_BASE.to_string(),
    };
    Ok(format!(
        "{}/bot{token}/sendMessage",
        base.trim_end_matches('/')
    ))
}

#[cfg(feature = "http-client")]
fn format_plain_summary(alert: &AlertNotification) -> String {
    let mut parts = vec![format!(
        "[{}] {}",
        severity_upper(alert.severity),
        alert.message.trim()
    )];
    let mut context = vec![format!("source={}", alert.source)];
    if let Some(ref host) = alert.host
        && !host.trim().is_empty()
    {
        context.push(format!("host={}", host.trim()));
    }
    context.push(format!("time={}", alert.timestamp.to_rfc3339()));
    parts.push(context.join(" · "));
    parts.join("\n")
}

/// Formats `alert` and `sink` into a hardened [`HttpRequestOptions`] honoring `policy`.
///
/// Exposed for deterministic unit verification of every sink's URL, headers, body payload,
/// `https_only`, and [`SsrfPolicy`] configuration.
#[cfg(feature = "http-client")]
pub fn build_sink_http_request(
    sink: &AlertSinkConfig,
    alert: &AlertNotification,
    policy: &AlertDeliveryPolicy,
) -> Result<HttpRequestOptions, AlertSinkError> {
    let title = alert.title.trim();
    if title.is_empty() {
        return Err(AlertSinkError::InvalidConfig(
            "alert title must not be empty".to_string(),
        ));
    }

    let ssrf_policy = policy.build_ssrf_policy()?;
    let timeout = Duration::from_millis(policy.timeout_ms.max(1));
    let connect_timeout = Duration::from_millis(policy.connect_timeout_ms.max(1)).min(timeout);

    let (url, headers, body) = match sink {
        AlertSinkConfig::Ntfy {
            topic_url,
            priority,
            tags,
            auth,
        } => {
            let url = validate_non_empty_url(topic_url, "ntfy.topic_url")?;
            let prio = priority
                .unwrap_or_else(|| default_ntfy_priority(alert.severity))
                .clamp(1, 5);
            let mut merged_tags: Vec<String> = Vec::new();
            for tag in tags.iter().chain(alert.tags.iter()) {
                let clean = sanitize_header_value(tag);
                if !clean.is_empty() && !merged_tags.contains(&clean) {
                    merged_tags.push(clean);
                }
            }
            let mut hdrs = vec![
                (
                    "Content-Type".to_string(),
                    "text/plain; charset=utf-8".to_string(),
                ),
                ("X-Title".to_string(), sanitize_header_value(title)),
                ("X-Priority".to_string(), prio.to_string()),
            ];
            if !merged_tags.is_empty() {
                hdrs.push(("X-Tags".to_string(), merged_tags.join(",")));
            }
            if let Some(credentials) = auth {
                let auth_val = match credentials {
                    NtfyAuth::Bearer { token } => {
                        let tok = validate_no_control(token, "ntfy.auth.token")?;
                        format!("Bearer {tok}")
                    }
                    NtfyAuth::Basic { username, password } => {
                        if username.contains(':')
                            || username.chars().any(char::is_control)
                            || password.chars().any(char::is_control)
                        {
                            return Err(AlertSinkError::InvalidConfig(
                                "ntfy basic auth username/password contains invalid characters"
                                    .to_string(),
                            ));
                        }
                        let encoded = encode_base64(format!("{username}:{password}").as_bytes());
                        format!("Basic {encoded}")
                    }
                };
                hdrs.push(("Authorization".to_string(), auth_val));
            }
            let body = format_plain_summary(alert).into_bytes();
            (url, hdrs, body)
        }

        AlertSinkConfig::Gotify {
            server_url,
            app_token,
            priority,
        } => {
            let url = normalize_gotify_endpoint(server_url)?;
            let token = validate_no_control(app_token, "gotify.app_token")?;
            let prio = priority.unwrap_or_else(|| default_gotify_priority(alert.severity));
            let payload = json!({
                "title": title,
                "message": format_plain_summary(alert),
                "priority": prio,
                "extras": {
                    "broomie": {
                        "id": alert.id,
                        "severity": severity_label(alert.severity),
                        "source": alert.source,
                        "host": alert.host,
                        "tags": alert.tags,
                        "timestamp": alert.timestamp.to_rfc3339(),
                        "metadata": alert.metadata,
                    }
                }
            });
            let hdrs = vec![
                ("Content-Type".to_string(), "application/json".to_string()),
                ("X-Gotify-Key".to_string(), token),
            ];
            (url, hdrs, serde_json::to_vec(&payload)?)
        }

        AlertSinkConfig::Discord {
            webhook_url,
            username,
            avatar_url,
        } => {
            let url = validate_non_empty_url(webhook_url, "discord.webhook_url")?;
            let mut fields = vec![
                json!({ "name": "Severity", "value": severity_upper(alert.severity), "inline": true }),
                json!({ "name": "Source", "value": alert.source, "inline": true }),
            ];
            if let Some(ref host) = alert.host
                && !host.trim().is_empty()
            {
                fields.push(json!({ "name": "Host", "value": host.trim(), "inline": true }));
            }
            if !alert.tags.is_empty() {
                fields.push(
                    json!({ "name": "Tags", "value": alert.tags.join(", "), "inline": false }),
                );
            }
            let display_user = username
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("Broomie");
            let mut payload = json!({
                "username": display_user,
                "embeds": [{
                    "title": title,
                    "description": alert.message.trim(),
                    "color": discord_embed_color(alert.severity),
                    "timestamp": alert.timestamp.to_rfc3339(),
                    "fields": fields,
                    "footer": { "text": "Broomie Monitor" }
                }]
            });
            if let Some(avatar) = avatar_url
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                && let Some(obj) = payload.as_object_mut()
            {
                obj.insert("avatar_url".to_string(), json!(avatar));
            }
            let hdrs = vec![("Content-Type".to_string(), "application/json".to_string())];
            (url, hdrs, serde_json::to_vec(&payload)?)
        }

        AlertSinkConfig::Telegram {
            bot_token,
            chat_id,
            api_base_url,
            disable_notification,
        } => {
            let url = build_telegram_endpoint(api_base_url.as_deref(), bot_token)?;
            let chat = validate_no_control(chat_id, "telegram.chat_id")?;
            let host_line = alert
                .host
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(|h| format!("\n<b>Host:</b> <code>{}</code>", escape_html(h)))
                .unwrap_or_default();
            let text = format!(
                "<b>[{}] {}</b>{}\n<b>Source:</b> {}\n{}\n<i>{}</i>",
                severity_upper(alert.severity),
                escape_html(title),
                host_line,
                escape_html(&alert.source),
                escape_html(alert.message.trim()),
                escape_html(&alert.timestamp.to_rfc3339()),
            );
            let payload = json!({
                "chat_id": chat,
                "text": text,
                "parse_mode": "HTML",
                "disable_notification": *disable_notification,
            });
            let hdrs = vec![("Content-Type".to_string(), "application/json".to_string())];
            (url, hdrs, serde_json::to_vec(&payload)?)
        }

        AlertSinkConfig::Slack { webhook_url } => {
            let url = validate_non_empty_url(webhook_url, "slack.webhook_url")?;
            let fallback_text = format!(
                "[{}] {} — {}",
                severity_upper(alert.severity),
                title,
                alert.message.trim()
            );
            let mut mrkdwn_fields = vec![
                json!({ "type": "mrkdwn", "text": format!("*Severity:*\n{}", severity_upper(alert.severity)) }),
                json!({ "type": "mrkdwn", "text": format!("*Source:*\n{}", alert.source) }),
            ];
            if let Some(ref host) = alert.host
                && !host.trim().is_empty()
            {
                mrkdwn_fields
                    .push(json!({ "type": "mrkdwn", "text": format!("*Host:*\n{}", host.trim()) }));
            }
            let payload = json!({
                "text": fallback_text,
                "blocks": [
                    {
                        "type": "header",
                        "text": {
                            "type": "plain_text",
                            "text": format!("[{}] {}", severity_upper(alert.severity), title),
                            "emoji": false
                        }
                    },
                    {
                        "type": "section",
                        "fields": mrkdwn_fields
                    },
                    {
                        "type": "section",
                        "text": {
                            "type": "mrkdwn",
                            "text": alert.message.trim()
                        }
                    },
                    {
                        "type": "context",
                        "elements": [{
                            "type": "mrkdwn",
                            "text": format!("Broomie · {}", alert.timestamp.to_rfc3339())
                        }]
                    }
                ]
            });
            let hdrs = vec![("Content-Type".to_string(), "application/json".to_string())];
            (url, hdrs, serde_json::to_vec(&payload)?)
        }

        AlertSinkConfig::GenericWebhook { url, headers } => {
            let target_url = validate_non_empty_url(url, "generic_webhook.url")?;
            let payload = json!({
                "event": "broomie_alert",
                "id": alert.id,
                "title": title,
                "message": alert.message.trim(),
                "severity": severity_label(alert.severity),
                "host": alert.host,
                "source": alert.source,
                "tags": alert.tags,
                "timestamp": alert.timestamp.to_rfc3339(),
                "metadata": alert.metadata,
            });
            let mut hdrs = vec![("Content-Type".to_string(), "application/json".to_string())];
            for (k, v) in headers {
                let key = validate_no_control(k, "generic_webhook.header_name")?;
                let val = validate_no_control(v, "generic_webhook.header_value")?;
                if !key.eq_ignore_ascii_case("content-type") {
                    hdrs.push((key, val));
                }
            }
            (target_url, hdrs, serde_json::to_vec(&payload)?)
        }
    };

    let mut opts = HttpRequestOptions::post(url, body);
    opts.headers = headers;
    opts.timeout = timeout;
    opts.connect_timeout = Some(connect_timeout);
    opts.max_response_bytes = MAX_ALERT_RESPONSE_BYTES;
    opts.max_redirects = 0;
    opts.https_only = policy.https_only;
    opts.ssrf_policy = ssrf_policy;
    Ok(opts)
}

/// Formats and delivers `alert` to a single configured `sink` over [`broomie_platform::http`].
#[cfg(feature = "http-client")]
pub fn dispatch_alert(
    sink: &AlertSinkConfig,
    alert: &AlertNotification,
    policy: &AlertDeliveryPolicy,
    cancel: &CancellationToken,
) -> Result<AlertDeliveryReceipt, AlertSinkError> {
    let opts = build_sink_http_request(sink, alert, policy)?;
    let response = execute_http(&opts, cancel)?;
    if !(200..300).contains(&response.status) {
        let preview = response.text_lossy();
        let trimmed = preview.chars().take(256).collect::<String>();
        return Err(AlertSinkError::HttpStatus {
            status: response.status,
            body_preview: trimmed.trim().to_string(),
        });
    }
    Ok(AlertDeliveryReceipt {
        sink_kind: sink.kind_name().to_string(),
        status: response.status,
    })
}

/// Delivers `alert` across every configured `sink` independently so a failure on one sink does
/// not block delivery to the remaining sinks.
#[cfg(feature = "http-client")]
pub fn dispatch_alert_to_sinks(
    sinks: &[AlertSinkConfig],
    alert: &AlertNotification,
    policy: &AlertDeliveryPolicy,
    cancel: &CancellationToken,
) -> Vec<AlertSinkBatchOutcome> {
    if sinks.len() <= 1 {
        return sinks
            .iter()
            .enumerate()
            .map(|(sink_index, sink)| AlertSinkBatchOutcome {
                sink_index,
                sink_kind: sink.kind_name(),
                result: dispatch_alert(sink, alert, policy, cancel),
            })
            .collect();
    }

    const MAX_CONCURRENT_SINKS: usize = 8;
    let slots: Vec<std::sync::Mutex<Option<AlertSinkBatchOutcome>>> = (0..sinks.len())
        .map(|_| std::sync::Mutex::new(None))
        .collect();
    let next_idx = std::sync::atomic::AtomicUsize::new(0);
    let workers = sinks.len().min(MAX_CONCURRENT_SINKS);

    std::thread::scope(|scope| {
        for _ in 0..workers {
            scope.spawn(|| {
                loop {
                    let sink_index = next_idx.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    let Some(sink) = sinks.get(sink_index) else {
                        break;
                    };
                    let outcome = AlertSinkBatchOutcome {
                        sink_index,
                        sink_kind: sink.kind_name(),
                        result: dispatch_alert(sink, alert, policy, cancel),
                    };
                    if let Ok(mut slot) = slots[sink_index].lock() {
                        *slot = Some(outcome);
                    }
                }
            });
        }
    });

    slots
        .into_iter()
        .filter_map(|slot| slot.into_inner().ok().flatten())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(feature = "http-client")]
    use std::collections::HashMap;
    #[cfg(feature = "http-client")]
    use std::io::{BufRead, BufReader, Read, Write};
    #[cfg(feature = "http-client")]
    use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener};
    #[cfg(feature = "http-client")]
    use std::thread;

    use crate::triggers::{TriggerComparator, TriggerMetric};

    #[cfg(feature = "http-client")]
    #[derive(Debug)]
    struct CapturedHttpRequest {
        method: String,
        target: String,
        headers: HashMap<String, String>,
        body: Vec<u8>,
    }

    #[cfg(feature = "http-client")]
    fn spawn_mock_http_server(
        expected_requests: usize,
        status_line: &'static str,
        response_delay: Duration,
    ) -> (SocketAddr, thread::JoinHandle<Vec<CapturedHttpRequest>>) {
        let Ok(listener) = TcpListener::bind("127.0.0.1:0") else {
            panic!("bind loopback mock server");
        };
        let Ok(addr) = listener.local_addr() else {
            panic!("local_addr");
        };

        let handle = thread::spawn(move || {
            let mut captured = Vec::with_capacity(expected_requests);
            for _ in 0..expected_requests {
                let Ok((mut stream, _)) = listener.accept() else {
                    break;
                };
                let Ok(cloned) = stream.try_clone() else {
                    break;
                };
                let mut reader = BufReader::new(cloned);
                let mut req_line = String::new();
                if reader.read_line(&mut req_line).unwrap_or(0) == 0 {
                    break;
                }
                let mut parts = req_line.split_whitespace();
                let method = parts.next().unwrap_or_default().to_string();
                let target = parts.next().unwrap_or_default().to_string();

                let mut headers = HashMap::new();
                let mut content_len = 0usize;
                loop {
                    let mut line = String::new();
                    if reader.read_line(&mut line).unwrap_or(0) == 0 {
                        break;
                    }
                    let trimmed = line.trim_end_matches(['\r', '\n']);
                    if trimmed.is_empty() {
                        break;
                    }
                    if let Some((k, v)) = trimmed.split_once(':') {
                        let key_lower = k.trim().to_ascii_lowercase();
                        let val_trimmed = v.trim().to_string();
                        if key_lower == "content-length" {
                            content_len = val_trimmed.parse().unwrap_or(0);
                        }
                        headers.insert(key_lower, val_trimmed);
                    }
                }

                let mut body = vec![0u8; content_len];
                if content_len > 0 && reader.read_exact(&mut body).is_err() {
                    break;
                }

                captured.push(CapturedHttpRequest {
                    method,
                    target,
                    headers,
                    body,
                });

                if !response_delay.is_zero() {
                    thread::sleep(response_delay);
                }
                let resp_body = if status_line.contains("200") {
                    b"{\"ok\":true}".as_slice()
                } else {
                    b"backend failure".as_slice()
                };
                let resp_head = format!(
                    "HTTP/1.1 {status_line}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    resp_body.len()
                );
                if stream.write_all(resp_head.as_bytes()).is_err() {
                    continue;
                }
                if stream.write_all(resp_body).is_err() {
                    continue;
                }
                drop(stream.flush());
            }
            captured
        });

        (addr, handle)
    }

    #[cfg(feature = "http-client")]
    fn loopback_allow_policy(addr: SocketAddr) -> AlertDeliveryPolicy {
        AlertDeliveryPolicy {
            allowed_private_cidrs: vec![format!("{}/32", addr.ip())],
            https_only: false,
            timeout_ms: 2_000,
            connect_timeout_ms: 1_000,
        }
    }

    #[cfg(feature = "http-client")]
    fn sample_alert() -> AlertNotification {
        let mut alert = AlertNotification::new(
            "Disk Space Low on NVMe0",
            "Root volume free space dropped below 8.0 GiB",
            AlertSeverity::Critical,
        );
        alert.host = Some("homelab-nas".to_string());
        alert.source = "trigger_evaluator".to_string();
        alert.tags = vec!["disk".to_string(), "nvme".to_string()];
        alert
            .metadata
            .insert("free_gib".to_string(), serde_json::json!(6.4));
        alert
    }

    #[cfg(feature = "http-client")]
    #[test]
    fn ssrf_blocks_loopback_and_private_ranges_by_default_and_allows_explicit_homelab_cidrs() {
        let strict = AlertDeliveryPolicy::default();
        assert!(strict.https_only);
        assert!(strict.allowed_private_cidrs.is_empty());

        let ssrf = match strict.build_ssrf_policy() {
            Ok(p) => p,
            Err(err) => panic!("default ssrf policy failed: {err}"),
        };
        for blocked in [
            "127.0.0.1",
            "192.168.1.50",
            "10.0.0.4",
            "100.64.0.12",
            "169.254.169.254",
        ] {
            let Ok(ip) = blocked.parse::<IpAddr>() else {
                panic!("valid IP: {blocked}");
            };
            assert!(
                ssrf.check_ip(ip).is_err(),
                "default policy must block `{blocked}`"
            );
        }

        // Explicit LAN + Tailscale CIDRs permit homelab endpoints while keeping metadata blocked.
        let homelab_policy = AlertDeliveryPolicy {
            allowed_private_cidrs: vec![
                "192.168.0.0/16".to_string(),
                "10.0.0.0/8".to_string(),
                "100.64.0.0/10".to_string(),
            ],
            https_only: true,
            timeout_ms: 5_000,
            connect_timeout_ms: 3_000,
        };
        let homelab_ssrf = match homelab_policy.build_ssrf_policy() {
            Ok(p) => p,
            Err(err) => panic!("homelab ssrf policy failed: {err}"),
        };
        assert!(
            homelab_ssrf
                .check_ip(IpAddr::V4(Ipv4Addr::new(192, 168, 50, 12)))
                .is_ok()
        );
        assert!(
            homelab_ssrf
                .check_ip(IpAddr::V4(Ipv4Addr::new(10, 42, 0, 8)))
                .is_ok()
        );
        assert!(
            homelab_ssrf
                .check_ip(IpAddr::V4(Ipv4Addr::new(100, 100, 1, 5)))
                .is_ok()
        );
        assert!(
            homelab_ssrf
                .check_ip(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)))
                .is_err()
        );
        assert!(
            homelab_ssrf
                .check_ip(IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254)))
                .is_err()
        );

        // Invalid CIDR is rejected explicitly.
        let bad_cidr_policy = AlertDeliveryPolicy {
            allowed_private_cidrs: vec!["not-a-cidr".to_string()],
            ..Default::default()
        };
        assert!(matches!(
            bad_cidr_policy.build_ssrf_policy(),
            Err(AlertSinkError::InvalidCidr { .. })
        ));

        // Real loopback HTTP listener must be rejected before connect unless explicitly allowlisted.
        let Ok(listener) = TcpListener::bind("127.0.0.1:0") else {
            panic!("bind loopback");
        };
        let Ok(addr) = listener.local_addr() else {
            panic!("local_addr");
        };
        let sink = AlertSinkConfig::GenericWebhook {
            url: format!("http://{addr}/hook"),
            headers: Vec::new(),
        };
        let no_allowlist_http = AlertDeliveryPolicy {
            https_only: false,
            ..AlertDeliveryPolicy::default()
        };
        let err = match dispatch_alert(
            &sink,
            &sample_alert(),
            &no_allowlist_http,
            &CancellationToken::new(),
        ) {
            Ok(_) => panic!("loopback without CIDR allowlist must be blocked"),
            Err(e) => e,
        };
        assert!(
            matches!(
                err,
                AlertSinkError::Http(HttpClientError::SsrfBlocked { .. })
            ),
            "expected SsrfBlocked, got {err:?}"
        );

        // With `https_only = true`, plain `http://` is rejected.
        let https_err = match dispatch_alert(
            &sink,
            &sample_alert(),
            &AlertDeliveryPolicy::default(),
            &CancellationToken::new(),
        ) {
            Ok(_) => panic!("plain http must fail when https_only=true"),
            Err(e) => e,
        };
        assert!(matches!(
            https_err,
            AlertSinkError::Http(HttpClientError::HttpsRequired(_))
        ));
    }

    #[cfg(feature = "http-client")]
    #[test]
    fn delivers_and_formats_all_six_homelab_push_sinks_over_mock_loopback() {
        let (addr, handle) = spawn_mock_http_server(7, "200 OK", Duration::ZERO);
        let base = format!("http://{addr}");
        let policy = loopback_allow_policy(addr);
        let alert = sample_alert();
        let cancel = CancellationToken::new();

        let sinks = vec![
            AlertSinkConfig::Ntfy {
                topic_url: format!("{base}/broomie-ops"),
                priority: None,
                tags: vec!["ops".to_string()],
                auth: Some(NtfyAuth::Bearer {
                    token: "tk_ntfy_secret".to_string(),
                }),
            },
            AlertSinkConfig::Ntfy {
                topic_url: format!("{base}/broomie-basic"),
                priority: Some(4),
                tags: Vec::new(),
                auth: Some(NtfyAuth::Basic {
                    username: "alice".to_string(),
                    password: "pw".to_string(),
                }),
            },
            AlertSinkConfig::Gotify {
                server_url: format!("{base}/gotify"),
                app_token: "AgotifyToken123".to_string(),
                priority: None,
            },
            AlertSinkConfig::Discord {
                webhook_url: format!("{base}/discord/webhook"),
                username: Some("Broomie Ops".to_string()),
                avatar_url: None,
            },
            AlertSinkConfig::Telegram {
                bot_token: "123456:ABC-DEF".to_string(),
                chat_id: "-100999".to_string(),
                api_base_url: Some(base.clone()),
                disable_notification: true,
            },
            AlertSinkConfig::Slack {
                webhook_url: format!("{base}/slack/hook"),
            },
            AlertSinkConfig::GenericWebhook {
                url: format!("{base}/custom/events"),
                headers: vec![("X-Broomie-Env".to_string(), "homelab".to_string())],
            },
        ];

        let outcomes = dispatch_alert_to_sinks(&sinks, &alert, &policy, &cancel);
        assert_eq!(outcomes.len(), 7);
        for (idx, outcome) in outcomes.iter().enumerate() {
            assert_eq!(outcome.sink_index, idx);
            let receipt = match &outcome.result {
                Ok(r) => r,
                Err(err) => panic!("sink {} failed: {err}", outcome.sink_kind),
            };
            assert_eq!(receipt.status, 200);
        }

        let captured = match handle.join() {
            Ok(reqs) => reqs,
            Err(_) => panic!("mock server thread panicked"),
        };
        assert_eq!(captured.len(), 7);

        let by_target: HashMap<&str, &CapturedHttpRequest> = captured
            .iter()
            .map(|req| (req.target.as_str(), req))
            .collect();
        let req_for = |path: &str| -> &CapturedHttpRequest {
            match by_target.get(path) {
                Some(r) => r,
                None => panic!("missing mock request for {path}"),
            }
        };

        // 1. ntfy Bearer
        let ntfy_bearer = req_for("/broomie-ops");
        assert_eq!(ntfy_bearer.method, "POST");
        assert_eq!(
            ntfy_bearer.headers.get("authorization").map(String::as_str),
            Some("Bearer tk_ntfy_secret")
        );
        assert_eq!(
            ntfy_bearer.headers.get("x-title").map(String::as_str),
            Some("Disk Space Low on NVMe0")
        );
        assert_eq!(
            ntfy_bearer.headers.get("x-priority").map(String::as_str),
            Some("5")
        );
        assert_eq!(
            ntfy_bearer.headers.get("x-tags").map(String::as_str),
            Some("ops,disk,nvme")
        );

        // 2. ntfy Basic (`alice:pw` -> `YWxpY2U6cHc=`)
        let ntfy_basic = req_for("/broomie-basic");
        assert_eq!(
            ntfy_basic.headers.get("authorization").map(String::as_str),
            Some("Basic YWxpY2U6cHc=")
        );
        assert_eq!(
            ntfy_basic.headers.get("x-priority").map(String::as_str),
            Some("4")
        );

        // 3. Gotify
        let gotify = req_for("/gotify/message");
        assert_eq!(
            gotify.headers.get("x-gotify-key").map(String::as_str),
            Some("AgotifyToken123")
        );
        let gotify_json: serde_json::Value = match serde_json::from_slice(&gotify.body) {
            Ok(v) => v,
            Err(err) => panic!("gotify json: {err}"),
        };
        assert_eq!(gotify_json["title"], "Disk Space Low on NVMe0");
        assert_eq!(gotify_json["priority"], 8);
        assert_eq!(gotify_json["extras"]["broomie"]["severity"], "critical");

        // 4. Discord
        let discord = req_for("/discord/webhook");
        let discord_json: serde_json::Value = match serde_json::from_slice(&discord.body) {
            Ok(v) => v,
            Err(err) => panic!("discord json: {err}"),
        };
        assert_eq!(discord_json["username"], "Broomie Ops");
        assert_eq!(
            discord_json["embeds"][0]["title"],
            "Disk Space Low on NVMe0"
        );
        assert_eq!(discord_json["embeds"][0]["color"], 0xE7_4C_3C);

        // 5. Telegram
        let telegram = req_for("/bot123456:ABC-DEF/sendMessage");
        let tg_json: serde_json::Value = match serde_json::from_slice(&telegram.body) {
            Ok(v) => v,
            Err(err) => panic!("telegram json: {err}"),
        };
        assert_eq!(tg_json["chat_id"], "-100999");
        assert_eq!(tg_json["parse_mode"], "HTML");
        assert_eq!(tg_json["disable_notification"], true);
        assert!(
            tg_json["text"]
                .as_str()
                .is_some_and(|t| t.contains("Disk Space Low on NVMe0") && t.contains("homelab-nas"))
        );

        // 6. Slack Block Kit
        let slack = req_for("/slack/hook");
        let slack_json: serde_json::Value = match serde_json::from_slice(&slack.body) {
            Ok(v) => v,
            Err(err) => panic!("slack json: {err}"),
        };
        assert!(
            slack_json["text"]
                .as_str()
                .is_some_and(|t| t.contains("[CRITICAL]"))
        );
        assert_eq!(slack_json["blocks"][0]["type"], "header");

        // 7. Generic JSON Webhook
        let webhook = req_for("/custom/events");
        assert_eq!(
            webhook.headers.get("x-broomie-env").map(String::as_str),
            Some("homelab")
        );
        let webhook_json: serde_json::Value = match serde_json::from_slice(&webhook.body) {
            Ok(v) => v,
            Err(err) => panic!("webhook json: {err}"),
        };
        assert_eq!(webhook_json["event"], "broomie_alert");
        assert_eq!(webhook_json["severity"], "critical");
        assert_eq!(webhook_json["metadata"]["free_gib"], 6.4);
    }

    #[cfg(feature = "http-client")]
    #[test]
    fn alert_sink_surfaces_http_errors_timeouts_and_cancellations() {
        let alert = sample_alert();

        // Non-2xx status -> AlertSinkError::HttpStatus
        let (err_addr, err_handle) = spawn_mock_http_server(1, "502 Bad Gateway", Duration::ZERO);
        let err_sink = AlertSinkConfig::Gotify {
            server_url: format!("http://{err_addr}"),
            app_token: "tok".to_string(),
            priority: None,
        };
        let err_res = dispatch_alert(
            &err_sink,
            &alert,
            &loopback_allow_policy(err_addr),
            &CancellationToken::new(),
        );
        assert!(
            matches!(err_res, Err(AlertSinkError::HttpStatus { status: 502, .. })),
            "expected HttpStatus 502, got {err_res:?}"
        );
        assert!(err_handle.join().is_ok());

        // Timeout -> AlertSinkError::Http(HttpClientError::Timeout(_))
        let (slow_addr, slow_handle) =
            spawn_mock_http_server(1, "200 OK", Duration::from_millis(300));
        let slow_sink = AlertSinkConfig::Slack {
            webhook_url: format!("http://{slow_addr}/slow"),
        };
        let mut short_timeout = loopback_allow_policy(slow_addr);
        short_timeout.timeout_ms = 50;
        short_timeout.connect_timeout_ms = 50;
        let timeout_res = dispatch_alert(
            &slow_sink,
            &alert,
            &short_timeout,
            &CancellationToken::new(),
        );
        assert!(
            matches!(
                timeout_res,
                Err(AlertSinkError::Http(HttpClientError::Timeout(_)))
            ),
            "expected Timeout, got {timeout_res:?}"
        );
        assert!(slow_handle.join().is_ok());

        // Cancellation -> AlertSinkError::Http(HttpClientError::Cancelled)
        let Ok(cancel_listener) = TcpListener::bind("127.0.0.1:0") else {
            panic!("bind loopback cancel mock server");
        };
        let Ok(cancel_addr) = cancel_listener.local_addr() else {
            panic!("local_addr");
        };
        let (accepted_tx, accepted_rx) = std::sync::mpsc::channel::<()>();
        let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
        let cancel_handle = thread::spawn(move || {
            let Ok((mut stream, _)) = cancel_listener.accept() else {
                return;
            };
            let Ok(cloned) = stream.try_clone() else {
                return;
            };
            let mut reader = BufReader::new(cloned);
            let mut line = String::new();
            while reader.read_line(&mut line).unwrap_or(0) > 0 {
                if line.trim_end_matches(['\r', '\n']).is_empty() {
                    break;
                }
                line.clear();
            }
            if accepted_tx.send(()).is_err() {
                return;
            }
            let _timed_out = release_rx.recv_timeout(Duration::from_secs(5)).is_err();
            drop(stream.write_all(
                b"HTTP/1.1 200 OK\r\nContent-Length: 11\r\nConnection: close\r\n\r\n{\"ok\":true}",
            ));
            drop(stream.flush());
        });
        let cancel_sink = AlertSinkConfig::Discord {
            webhook_url: format!("http://{cancel_addr}/cancel"),
            username: None,
            avatar_url: None,
        };
        let cancel = CancellationToken::new();
        let cancel_trigger = cancel.clone();
        let cancel_thread = thread::spawn(move || {
            if accepted_rx.recv_timeout(Duration::from_secs(5)).is_ok() {
                cancel_trigger.cancel();
            }
        });
        let cancel_res = dispatch_alert(
            &cancel_sink,
            &alert,
            &loopback_allow_policy(cancel_addr),
            &cancel,
        );
        drop(release_tx);
        assert!(
            matches!(
                cancel_res,
                Err(AlertSinkError::Http(HttpClientError::Cancelled))
            ),
            "expected Cancelled, got {cancel_res:?}"
        );
        assert!(cancel_thread.join().is_ok());
        assert!(cancel_handle.join().is_ok());
    }

    #[test]
    fn trigger_event_conversion_and_debug_redaction() {
        let ev = TriggerAlertEvent {
            id: "disk-low:100".to_string(),
            rule_id: "disk-low".to_string(),
            rule_name: "Root Disk Low".to_string(),
            metric: TriggerMetric::DiskFreeGib,
            comparator: TriggerComparator::Lt,
            observed_value: 4.5,
            threshold_value: 10.0,
            action_kind: crate::triggers::TriggerActionKind::Webhook,
            action_target: Some("https://ntfy.example/alerts".to_string()),
            triggered_at: Utc::now(),
            title: "Root Disk Low".to_string(),
            detail: "disk_free_gib (4.5) lt threshold (10.0)".to_string(),
        };
        let notif = AlertNotification::from_trigger_event(&ev, Some("box-1".to_string()));
        assert_eq!(notif.severity, AlertSeverity::Critical);
        assert_eq!(notif.host.as_deref(), Some("box-1"));
        assert_eq!(notif.tags, vec!["disk_free_gib"]);
        assert_eq!(notif.metadata["rule_id"], "disk-low");

        let gotify = AlertSinkConfig::Gotify {
            server_url: "https://gotify.lan".to_string(),
            app_token: "super-secret-token".to_string(),
            priority: None,
        };
        let dbg = format!("{gotify:?}");
        assert!(!dbg.contains("super-secret-token"));
        assert!(dbg.contains("[REDACTED]"));

        let tg = AlertSinkConfig::Telegram {
            bot_token: "999:secret-bot-token".to_string(),
            chat_id: "123".to_string(),
            api_base_url: None,
            disable_notification: false,
        };
        let tg_dbg = format!("{tg:?}");
        assert!(!tg_dbg.contains("secret-bot-token"));
        assert!(tg_dbg.contains("[REDACTED]"));
    }

    #[test]
    fn redacted_target_and_url_strip_secrets() {
        assert_eq!(
            redact_url_for_display(
                "https://user:pass@otel.example.com:4318/v1/metrics?token=secret#frag"
            ),
            "https://otel.example.com:4318/v1/metrics"
        );
        let slack = AlertSinkConfig::Slack {
            webhook_url: "https://hooks.slack.com/services/T000/B000/secret".to_string(),
        };
        assert_eq!(slack.redacted_target(), "https://hooks.slack.com/…");
        assert!(!slack.redacted_target().contains("secret"));

        let discord = AlertSinkConfig::Discord {
            webhook_url: "https://discord.com/api/webhooks/123456/secret-token".to_string(),
            username: None,
            avatar_url: None,
        };
        assert_eq!(discord.redacted_target(), "https://discord.com/…");
        assert!(!discord.redacted_target().contains("secret-token"));

        let tg = AlertSinkConfig::Telegram {
            bot_token: "999:secret-bot-token".to_string(),
            chat_id: "-10012345".to_string(),
            api_base_url: None,
            disable_notification: false,
        };
        assert_eq!(
            tg.redacted_target(),
            "https://api.telegram.org (chat -10012345)"
        );
        assert!(!tg.redacted_target().contains("secret-bot-token"));

        let gotify = AlertSinkConfig::Gotify {
            server_url: "https://user:pass@gotify.lan/sub?k=v".to_string(),
            app_token: "super-secret".to_string(),
            priority: None,
        };
        assert_eq!(gotify.redacted_target(), "https://gotify.lan/sub");
    }
}
