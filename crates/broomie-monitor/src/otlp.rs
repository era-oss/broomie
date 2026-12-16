//! Opt-in pure-Rust OpenTelemetry (OTLP/HTTP JSON) metrics exporter (`M4`).
//!
//! Strictly disabled by default (`OtlpConfig::default().enabled == false`), making zero network
//! calls at startup. When enabled by the user, serializes [`PrometheusMetricsSnapshot`] into an
//! OTLP/HTTP JSON `ExportMetricsServiceRequest` (`resourceMetrics`) and dispatches it via
//! [`broomie_platform::http::execute`] enforcing [`SsrfPolicy`], explicit
//! `allowed_private_cidrs`, `https_only`, and zeroized custom auth headers.

use std::fmt;
use std::time::Duration;

use broomie_platform::http::{
    HttpClientError, HttpRequestOptions, IpCidr, SsrfPolicy, execute as execute_http,
};
use chrono::Utc;
use serde_json::{Value, json};
use thiserror::Error;
use tokio_util::sync::CancellationToken;

use crate::prometheus::{PrometheusSnapshotRef, ZeroizingString};

const DEFAULT_OTLP_TIMEOUT_MS: u64 = 5_000;
const DEFAULT_OTLP_CONNECT_TIMEOUT_MS: u64 = 3_000;
const MAX_OTLP_RESPONSE_BYTES: u64 = 64 * 1024;

/// Errors returned while validating, building, or pushing OTLP/HTTP JSON metrics.
#[derive(Debug, Error)]
pub enum OtlpError {
    /// OTLP exporter is disabled (`enabled: false`).
    #[error("OTLP exporter is disabled (opt-in required)")]
    Disabled,
    /// Invalid endpoint URL, header, or configuration field.
    #[error("invalid OTLP configuration: {0}")]
    InvalidConfig(String),
    /// An entry in `allowed_private_cidrs` could not be parsed as an IPv4/IPv6 CIDR.
    #[error("invalid private CIDR `{cidr}`: {reason}")]
    InvalidCidr { cidr: String, reason: String },
    /// Pure-Rust HTTP transport, SSRF, timeout, or cancellation error.
    #[error("OTLP HTTP transport error: {0}")]
    Http(#[from] HttpClientError),
    /// Remote OTLP collector returned a non-2xx HTTP status code.
    #[error("OTLP collector returned HTTP {status}: {body_preview}")]
    HttpStatus { status: u16, body_preview: String },
    /// JSON serialization error.
    #[error("OTLP payload serialization error: {0}")]
    Serialization(#[from] serde_json::Error),
}

/// Custom HTTP header for OTLP/HTTP export with zeroized, redacted secret value.
#[derive(Clone, PartialEq, Eq)]
pub struct OtlpHeader {
    /// Header name (e.g. `"Authorization"`, `"X-API-Key"`).
    pub name: String,
    /// Zeroized header value.
    pub value: ZeroizingString,
}

impl OtlpHeader {
    /// Creates a new [`OtlpHeader`] wrapping `value` in [`ZeroizingString`].
    #[must_use]
    pub fn new(name: impl Into<String>, value: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            value: ZeroizingString::new(value),
        }
    }
}

impl fmt::Debug for OtlpHeader {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OtlpHeader")
            .field("name", &self.name)
            .field("value", &"[REDACTED]")
            .finish()
    }
}

/// Configuration for the opt-in OTLP/HTTP JSON metrics pusher.
#[derive(Debug, Clone)]
pub struct OtlpConfig {
    /// Master opt-in switch. Strictly `false` by default (zero background/startup requests).
    pub enabled: bool,
    /// Full OTLP/HTTP metrics endpoint URL (e.g. `"https://otel.example.com/v1/metrics"`).
    pub endpoint: String,
    /// `service.name` resource attribute (defaults to `"broomie-monitor"`).
    pub service_name: String,
    /// Optional `host.name` resource attribute.
    pub host_name: Option<String>,
    /// Custom authentication or routing headers (`Zeroizing`-backed).
    pub headers: Vec<OtlpHeader>,
    /// Explicit private/loopback/Tailscale CIDRs opted in for homelab OTLP collectors.
    pub allowed_private_cidrs: Vec<String>,
    /// Require `https://` URLs. Default: `true`.
    pub https_only: bool,
    /// Total request timeout in milliseconds. Default: `5_000`.
    pub timeout_ms: u64,
    /// Connect/DNS timeout in milliseconds. Default: `3_000`.
    pub connect_timeout_ms: u64,
}

impl Default for OtlpConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            endpoint: String::new(),
            service_name: "broomie-monitor".to_string(),
            host_name: None,
            headers: Vec::new(),
            allowed_private_cidrs: Vec::new(),
            https_only: true,
            timeout_ms: DEFAULT_OTLP_TIMEOUT_MS,
            connect_timeout_ms: DEFAULT_OTLP_CONNECT_TIMEOUT_MS,
        }
    }
}

impl OtlpConfig {
    /// Builds a [`SsrfPolicy`] from `allowed_private_cidrs`, rejecting invalid CIDR strings.
    pub fn build_ssrf_policy(&self) -> Result<SsrfPolicy, OtlpError> {
        let mut parsed = Vec::with_capacity(self.allowed_private_cidrs.len());
        for raw in &self.allowed_private_cidrs {
            let cidr = IpCidr::parse(raw).map_err(|reason| OtlpError::InvalidCidr {
                cidr: raw.clone(),
                reason,
            })?;
            parsed.push(cidr);
        }
        Ok(SsrfPolicy::with_allowed_private_cidrs(parsed))
    }
}

/// Receipt returned on successful 2xx OTLP/HTTP export.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OtlpPushReceipt {
    /// HTTP status code returned by the collector (`200..300`).
    pub status: u16,
    /// Number of OTLP metric families exported in the batch.
    pub metrics_sent: usize,
}

fn kv_str(key: &str, val: &str) -> Value {
    json!({
        "key": key,
        "value": { "stringValue": val }
    })
}

fn gauge_metric(
    name: &str,
    unit: &str,
    description: &str,
    time_unix_nano: &str,
    points: Vec<(Vec<Value>, f64)>,
) -> Option<Value> {
    let data_points: Vec<Value> = points
        .into_iter()
        .filter(|(_, v)| v.is_finite())
        .map(|(attrs, val)| {
            if attrs.is_empty() {
                json!({
                    "timeUnixNano": time_unix_nano,
                    "asDouble": val
                })
            } else {
                json!({
                    "attributes": attrs,
                    "timeUnixNano": time_unix_nano,
                    "asDouble": val
                })
            }
        })
        .collect();
    if data_points.is_empty() {
        return None;
    }
    Some(json!({
        "name": name,
        "unit": unit,
        "description": description,
        "gauge": {
            "dataPoints": data_points
        }
    }))
}

fn sum_int_metric(
    name: &str,
    unit: &str,
    description: &str,
    time_unix_nano: &str,
    points: Vec<(Vec<Value>, u64)>,
) -> Option<Value> {
    if points.is_empty() {
        return None;
    }
    let data_points: Vec<Value> = points
        .into_iter()
        .map(|(attrs, val)| {
            let mut obj = json!({
                "timeUnixNano": time_unix_nano,
                "asInt": val.to_string()
            });
            if !attrs.is_empty()
                && let Some(map) = obj.as_object_mut()
            {
                map.insert("attributes".to_string(), Value::Array(attrs));
            }
            obj
        })
        .collect();
    Some(json!({
        "name": name,
        "unit": unit,
        "description": description,
        "sum": {
            "dataPoints": data_points,
            "aggregationTemporality": 2,
            "isMonotonic": true
        }
    }))
}

/// Serializes a telemetry snapshot as an OTLP/HTTP JSON `ExportMetricsServiceRequest`
/// (`resourceMetrics`), returning `(payload, metric_count)`.
#[must_use]
pub fn build_otlp_export_payload<'a>(
    input: impl Into<PrometheusSnapshotRef<'a>>,
    config: &OtlpConfig,
    timestamp_unix_nanos: u64,
) -> (Value, usize) {
    let input = input.into();
    let snapshot = input.base;
    let ts = timestamp_unix_nanos.to_string();
    let mut metrics: Vec<Value> = Vec::new();

    if let Some(res) = &snapshot.resources {
        if let Some(m) = gauge_metric(
            "broomie.cpu.usage_percent",
            "%",
            "Global CPU utilization percentage.",
            &ts,
            vec![(Vec::new(), f64::from(res.cpu_total_percent))],
        ) {
            metrics.push(m);
        }

        if !res.cpu_per_core.is_empty() {
            let core_pts = res
                .cpu_per_core
                .iter()
                .enumerate()
                .map(|(idx, pct)| (vec![kv_str("core", &idx.to_string())], f64::from(*pct)))
                .collect();
            if let Some(m) = gauge_metric(
                "broomie.cpu.core.usage_percent",
                "%",
                "Per-logical-core CPU utilization percentage.",
                &ts,
                core_pts,
            ) {
                metrics.push(m);
            }
        }

        if let Some(m) = gauge_metric(
            "broomie.load_average",
            "1",
            "System load average across 1m, 5m, and 15m.",
            &ts,
            vec![
                (vec![kv_str("window", "1m")], res.load_avg[0]),
                (vec![kv_str("window", "5m")], res.load_avg[1]),
                (vec![kv_str("window", "15m")], res.load_avg[2]),
            ],
        ) {
            metrics.push(m);
        }

        if let Some(temp) = res.cpu_temp_celsius
            && let Some(m) = gauge_metric(
                "broomie.cpu.temperature_celsius",
                "Cel",
                "CPU temperature in degrees Celsius.",
                &ts,
                vec![(Vec::new(), f64::from(temp))],
            )
        {
            metrics.push(m);
        }

        if let Some(m) = gauge_metric(
            "broomie.memory.used_bytes",
            "By",
            "Used physical RAM in bytes.",
            &ts,
            vec![(Vec::new(), res.mem_used_bytes as f64)],
        ) {
            metrics.push(m);
        }
        if let Some(m) = gauge_metric(
            "broomie.memory.available_bytes",
            "By",
            "Available physical RAM in bytes.",
            &ts,
            vec![(Vec::new(), res.mem_available_bytes as f64)],
        ) {
            metrics.push(m);
        }
        if let Some(m) = gauge_metric(
            "broomie.swap.used_bytes",
            "By",
            "Used swap space in bytes.",
            &ts,
            vec![(Vec::new(), res.swap_used_bytes as f64)],
        ) {
            metrics.push(m);
        }

        if !res.disks.is_empty() {
            let mut avail_pts = Vec::new();
            let mut read_pts = Vec::new();
            let mut write_pts = Vec::new();
            for disk in &res.disks {
                let mount = disk.mount_point.to_string_lossy();
                let attrs = vec![kv_str("device", &disk.name), kv_str("mount", &mount)];
                avail_pts.push((attrs.clone(), disk.available_bytes as f64));
                read_pts.push((attrs.clone(), disk.read_bytes_per_sec));
                write_pts.push((attrs, disk.write_bytes_per_sec));
            }
            if let Some(m) = gauge_metric(
                "broomie.disk.available_bytes",
                "By",
                "Available filesystem space in bytes.",
                &ts,
                avail_pts,
            ) {
                metrics.push(m);
            }
            if let Some(m) = gauge_metric(
                "broomie.disk.read_bytes_per_sec",
                "By/s",
                "Per-disk read throughput.",
                &ts,
                read_pts,
            ) {
                metrics.push(m);
            }
            if let Some(m) = gauge_metric(
                "broomie.disk.write_bytes_per_sec",
                "By/s",
                "Per-disk write throughput.",
                &ts,
                write_pts,
            ) {
                metrics.push(m);
            }
        }

        if let Some(m) = sum_int_metric(
            "broomie.network.rx_bytes_total",
            "By",
            "Cumulative received network bytes.",
            &ts,
            vec![(Vec::new(), res.net_total_rx_bytes)],
        ) {
            metrics.push(m);
        }
        if let Some(m) = sum_int_metric(
            "broomie.network.tx_bytes_total",
            "By",
            "Cumulative transmitted network bytes.",
            &ts,
            vec![(Vec::new(), res.net_total_tx_bytes)],
        ) {
            metrics.push(m);
        }
    }

    if let Some(sensors) = &snapshot.sensors {
        if let Some(psi) = &sensors.linux_psi {
            let mut psi_pts = Vec::new();
            for (resource, res_psi_opt) in
                [("cpu", &psi.cpu), ("io", &psi.io), ("memory", &psi.memory)]
            {
                let Some(res_psi) = res_psi_opt else {
                    continue;
                };
                for (kind, line_opt) in [("some", &res_psi.some), ("full", &res_psi.full)] {
                    let Some(line) = line_opt else {
                        continue;
                    };
                    psi_pts.push((
                        vec![
                            kv_str("resource", resource),
                            kv_str("kind", kind),
                            kv_str("window", "avg10"),
                        ],
                        f64::from(line.avg10),
                    ));
                }
            }
            if let Some(m) = gauge_metric(
                "broomie.psi.stall_percent",
                "%",
                "Linux PSI 10s stall percentage.",
                &ts,
                psi_pts,
            ) {
                metrics.push(m);
            }
        }

        if !sensors.gpus.is_empty() {
            let mut temp_pts = Vec::new();
            let mut busy_pts = Vec::new();
            let mut vram_used_pts = Vec::new();
            let mut vram_total_pts = Vec::new();
            for gpu in &sensors.gpus {
                let attrs = vec![kv_str("card", &gpu.card), kv_str("vendor", &gpu.vendor)];
                if let Some(temp) = gpu.temp_celsius {
                    temp_pts.push((attrs.clone(), f64::from(temp)));
                }
                if let Some(busy) = gpu.busy_percent {
                    busy_pts.push((attrs.clone(), f64::from(busy)));
                }
                if let Some(used) = gpu.vram_used_bytes {
                    vram_used_pts.push((attrs.clone(), used as f64));
                }
                if let Some(total) = gpu.vram_total_bytes {
                    vram_total_pts.push((attrs, total as f64));
                }
            }
            if let Some(m) = gauge_metric(
                "broomie.gpu.temperature_celsius",
                "Cel",
                "GPU temperature in degrees Celsius.",
                &ts,
                temp_pts,
            ) {
                metrics.push(m);
            }
            if let Some(m) = gauge_metric(
                "broomie.gpu.utilization_percent",
                "%",
                "GPU utilization percentage.",
                &ts,
                busy_pts,
            ) {
                metrics.push(m);
            }
            if let Some(m) = gauge_metric(
                "broomie.gpu.vram_used_bytes",
                "By",
                "Dedicated GPU VRAM used in bytes.",
                &ts,
                vram_used_pts,
            ) {
                metrics.push(m);
            }
            if let Some(m) = gauge_metric(
                "broomie.gpu.vram_total_bytes",
                "By",
                "Total dedicated GPU VRAM in bytes.",
                &ts,
                vram_total_pts,
            ) {
                metrics.push(m);
            }
        }
    }

    if let Some(health) = &snapshot.health_score
        && let Some(m) = gauge_metric(
            "broomie.health.score",
            "1",
            "Composite Broomie system health score (0..100).",
            &ts,
            vec![(Vec::new(), f64::from(health.score))],
        )
    {
        metrics.push(m);
    }

    if let Some(forecast) = input.disk_forecast {
        let days_pts: Vec<_> = forecast
            .volumes
            .iter()
            .filter_map(|v| {
                v.days_remaining
                    .map(|d| (vec![kv_str("mount", &v.mount_point)], d))
            })
            .collect();
        if let Some(m) = gauge_metric(
            "broomie.disk.days_remaining",
            "d",
            "Predicted days remaining until volume disk exhaustion.",
            &ts,
            days_pts,
        ) {
            metrics.push(m);
        }
    }

    if let Some(backup) = input.backup_health
        && let Some(hrs) = backup.freshest_backup_age_hours
        && let Some(m) = gauge_metric(
            "broomie.backup.stale_hours",
            "h",
            "Age in hours of freshest detected local backup.",
            &ts,
            vec![(Vec::new(), hrs)],
        )
    {
        metrics.push(m);
    }

    if let Some(pool_report) = input.pool_health {
        let mut status_pts = Vec::new();
        let mut err_pts = Vec::new();
        for pool in &pool_report.pools {
            let attrs = vec![
                kv_str("pool", &pool.name),
                kv_str("kind", pool.kind.as_str()),
            ];
            status_pts.push((attrs.clone(), f64::from(pool.status.severity_code())));
            err_pts.push((attrs, pool.total_errors()));
        }
        if let Some(m) = gauge_metric(
            "broomie.pool.health_status",
            "1",
            "Storage pool health status code.",
            &ts,
            status_pts,
        ) {
            metrics.push(m);
        }
        if let Some(m) = sum_int_metric(
            "broomie.pool.errors_total",
            "1",
            "Cumulative storage pool errors.",
            &ts,
            err_pts,
        ) {
            metrics.push(m);
        }
        if let Some(arc) = &pool_report.zfs_arc
            && let Some(m) = gauge_metric(
                "broomie.zfs.arc_hit_ratio_percent",
                "%",
                "ZFS ARC cache hit ratio percentage.",
                &ts,
                vec![(Vec::new(), arc.hit_ratio_percent)],
            )
        {
            metrics.push(m);
        }
    }

    if let Some(usage) = &snapshot.agent_usage {
        if let Some(m) = gauge_metric(
            "broomie.agent.spend_usd",
            "USD",
            "Estimated AI coding agent spend in USD.",
            &ts,
            vec![(Vec::new(), usage.totals.estimated_usd)],
        ) {
            metrics.push(m);
        }
        if let Some(m) = sum_int_metric(
            "broomie.agent.tokens_total",
            "1",
            "Cumulative AI coding agent tokens.",
            &ts,
            vec![(vec![kv_str("kind", "all")], usage.totals.total_tokens)],
        ) {
            metrics.push(m);
        }
    }

    if let Some(m) = gauge_metric(
        "broomie.triggers.active_count",
        "1",
        "Count of currently firing telemetry triggers.",
        &ts,
        vec![(Vec::new(), input.active_triggers.len() as f64)],
    ) {
        metrics.push(m);
    }

    let metric_count = metrics.len();
    let mut resource_attrs = vec![kv_str(
        "service.name",
        if config.service_name.trim().is_empty() {
            "broomie-monitor"
        } else {
            config.service_name.trim()
        },
    )];
    if let Some(host) = config
        .host_name
        .as_deref()
        .map(str::trim)
        .filter(|h| !h.is_empty())
    {
        resource_attrs.push(kv_str("host.name", host));
    }

    let payload = json!({
        "resourceMetrics": [{
            "resource": {
                "attributes": resource_attrs
            },
            "scopeMetrics": [{
                "scope": {
                    "name": "broomie-monitor",
                    "version": env!("CARGO_PKG_VERSION")
                },
                "metrics": metrics
            }]
        }]
    });
    (payload, metric_count)
}

/// Validates `config` and constructs a hardened [`HttpRequestOptions`] for OTLP/HTTP JSON export.
pub fn build_otlp_http_request<'a>(
    snapshot: impl Into<PrometheusSnapshotRef<'a>>,
    config: &OtlpConfig,
    timestamp_unix_nanos: u64,
) -> Result<(HttpRequestOptions, usize), OtlpError> {
    if !config.enabled {
        return Err(OtlpError::Disabled);
    }

    let endpoint = config.endpoint.trim();
    if endpoint.is_empty() {
        return Err(OtlpError::InvalidConfig(
            "OTLP endpoint URL must not be empty".to_string(),
        ));
    }
    if endpoint.chars().any(char::is_control) {
        return Err(OtlpError::InvalidConfig(
            "OTLP endpoint URL contains control characters".to_string(),
        ));
    }

    let ssrf_policy = config.build_ssrf_policy()?;
    let (payload, metric_count) = build_otlp_export_payload(snapshot, config, timestamp_unix_nanos);
    let body = serde_json::to_vec(&payload)?;

    let mut headers = vec![("Content-Type".to_string(), "application/json".to_string())];
    for hdr in &config.headers {
        let name = hdr.name.trim();
        if name.is_empty()
            || name.chars().any(char::is_control)
            || hdr.value.chars().any(char::is_control)
        {
            return Err(OtlpError::InvalidConfig(format!(
                "invalid OTLP custom header `{name}`"
            )));
        }
        headers.push((name.to_string(), hdr.value.as_str().to_string()));
    }

    let timeout = Duration::from_millis(config.timeout_ms.max(1));
    let connect_timeout = Duration::from_millis(config.connect_timeout_ms.max(1)).min(timeout);

    let mut req = HttpRequestOptions::post(endpoint.to_string(), body);
    req.headers = headers;
    req.timeout = timeout;
    req.connect_timeout = Some(connect_timeout);
    req.max_response_bytes = MAX_OTLP_RESPONSE_BYTES;
    req.max_redirects = 0;
    req.https_only = config.https_only;
    req.ssrf_policy = ssrf_policy;
    req.user_agent = Some(format!("broomie-monitor/{}", env!("CARGO_PKG_VERSION")));

    Ok((req, metric_count))
}

/// Pushes a telemetry snapshot to the configured OTLP/HTTP JSON endpoint.
///
/// Immediately returns `Err(OtlpError::Disabled)` with zero network calls when `config.enabled`
/// is `false`.
pub fn push_otlp_metrics<'a>(
    snapshot: impl Into<PrometheusSnapshotRef<'a>>,
    config: &OtlpConfig,
    cancel: Option<&CancellationToken>,
) -> Result<OtlpPushReceipt, OtlpError> {
    let ts_nanos = u64::try_from(Utc::now().timestamp_nanos_opt().unwrap_or(0).max(0)).unwrap_or(0);
    let (req, metrics_sent) = build_otlp_http_request(snapshot, config, ts_nanos)?;
    let default_cancel = CancellationToken::new();
    let cancel_tok = cancel.unwrap_or(&default_cancel);
    let resp = execute_http(&req, cancel_tok)?;
    if !(200..300).contains(&resp.status) {
        let preview = resp.text_lossy().chars().take(256).collect::<String>();
        return Err(OtlpError::HttpStatus {
            status: resp.status,
            body_preview: preview,
        });
    }
    Ok(OtlpPushReceipt {
        status: resp.status,
        metrics_sent,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::agents::{AgentUsageReport, UsageTokenTotals};
    use crate::health::{HealthGrade, SystemHealthScore};
    use crate::prometheus::PrometheusMetricsSnapshot;
    use crate::resources::ResourceSnapshot;
    use std::io::{Read, Write};
    use std::net::TcpListener;

    fn sample_snapshot() -> PrometheusMetricsSnapshot {
        PrometheusMetricsSnapshot {
            resources: Some(ResourceSnapshot {
                captured_at: Utc::now(),
                cpu_total_percent: 33.5,
                cpu_per_core: vec![30.0, 37.0],
                load_avg: [1.1, 0.9, 0.8],
                mem_total_bytes: 16 * 1024 * 1024 * 1024,
                mem_used_bytes: 8 * 1024 * 1024 * 1024,
                mem_available_bytes: 8 * 1024 * 1024 * 1024,
                swap_total_bytes: 0,
                swap_used_bytes: 0,
                net_rx_bytes_per_sec: 100.0,
                net_tx_bytes_per_sec: 200.0,
                net_total_rx_bytes: 5000,
                net_total_tx_bytes: 7000,
                disks: Vec::new(),
                top_processes: Vec::new(),
                process_energy: Vec::new(),
                cpu_temp_celsius: Some(54.0),
                gpu_temp_celsius: None,
                gpu_usage_percent: None,
                memory_composition: None,
                cpu_core_clusters: Vec::new(),
                hardware_spec: None,
            }),
            agent_usage: Some(AgentUsageReport {
                totals: UsageTokenTotals {
                    total_tokens: 12_345,
                    estimated_usd: 1.25,
                    ..Default::default()
                },
                ..Default::default()
            }),
            health_score: Some(SystemHealthScore {
                score: 91,
                grade: HealthGrade::Healthy,
                factors: Vec::new(),
                warnings: Vec::new(),
                backup_readiness: None,
            }),
            ..Default::default()
        }
    }

    #[test]
    fn otlp_disabled_by_default_and_zero_network_calls() {
        let cfg = OtlpConfig::default();
        assert!(!cfg.enabled);
        let snap = sample_snapshot();
        let err = push_otlp_metrics(&snap, &cfg, None);
        assert!(matches!(err, Err(OtlpError::Disabled)));
    }

    #[test]
    fn otlp_ssrf_blocks_loopback_unless_explicitly_allowed_and_redacts_headers()
    -> Result<(), Box<dyn std::error::Error>> {
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let addr = listener.local_addr()?;

        let mut cfg = OtlpConfig {
            enabled: true,
            endpoint: format!("http://{addr}/v1/metrics"),
            https_only: false,
            headers: vec![OtlpHeader::new("Authorization", "Bearer secret-otel-token")],
            ..Default::default()
        };
        assert!(format!("{cfg:?}").contains("[REDACTED]"));
        assert!(!format!("{cfg:?}").contains("secret-otel-token"));

        let snap = sample_snapshot();
        // Default SsrfPolicy blocks loopback 127.0.0.1.
        let blocked = push_otlp_metrics(&snap, &cfg, None);
        assert!(matches!(blocked, Err(OtlpError::Http(_))));

        // Opting in 127.0.0.0/8 delivers OTLP/HTTP JSON payload with custom auth header.
        cfg.allowed_private_cidrs = vec!["127.0.0.0/8".to_string()];
        let handle = std::thread::spawn(move || -> std::io::Result<String> {
            let (mut stream, _) = listener.accept()?;
            let mut buf = [0u8; 16384];
            let mut raw = Vec::new();
            loop {
                let n = stream.read(&mut buf)?;
                if n == 0 {
                    break;
                }
                raw.extend_from_slice(&buf[..n]);
                let text = String::from_utf8_lossy(&raw);
                if let Some((hdrs, body)) = text.split_once("\r\n\r\n") {
                    let cl = hdrs
                        .lines()
                        .find_map(|l| {
                            let (k, v) = l.split_once(':')?;
                            k.trim()
                                .eq_ignore_ascii_case("content-length")
                                .then(|| v.trim().parse::<usize>().ok())
                                .flatten()
                        })
                        .unwrap_or(0);
                    if body.len() >= cl {
                        break;
                    }
                }
            }
            stream.write_all(
                b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
            )?;
            stream.flush()?;
            Ok(String::from_utf8_lossy(&raw).into_owned())
        });

        let receipt = push_otlp_metrics(&snap, &cfg, None)?;
        assert_eq!(receipt.status, 200);
        assert!(receipt.metrics_sent >= 5);

        let received = handle
            .join()
            .map_err(|_| std::io::Error::other("mock server thread panicked"))??;
        assert!(received.contains("POST /v1/metrics HTTP/1.1"));
        assert!(
            received
                .to_ascii_lowercase()
                .contains("authorization: bearer secret-otel-token")
        );

        let (_, body) = received
            .split_once("\r\n\r\n")
            .ok_or_else(|| std::io::Error::other("missing HTTP body separator"))?;
        let parsed: Value = serde_json::from_str(body)?;
        let rm = &parsed["resourceMetrics"][0];
        assert_eq!(
            rm["resource"]["attributes"][0]["value"]["stringValue"],
            "broomie-monitor"
        );
        let exported_metrics = rm["scopeMetrics"][0]["metrics"]
            .as_array()
            .ok_or_else(|| std::io::Error::other("missing metrics array"))?;
        assert!(
            exported_metrics
                .iter()
                .any(|m| m["name"] == "broomie.agent.spend_usd")
        );
        assert!(
            exported_metrics
                .iter()
                .any(|m| m["name"] == "broomie.health.score")
        );
        Ok(())
    }
}
