//! Opt-in OpenMetrics / Prometheus `/metrics` HTTP/1.1 read-only exporter (`v0.14.0`).
//!
//! Binds strictly on user opt-in and normalizes shorthand bind specs (`:9100`, `"9100"`)
//! to `127.0.0.1:9100` (never binding `0.0.0.0` implicitly).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Mutex, Semaphore};
use tokio_util::sync::CancellationToken;

use crate::agents::AgentUsageReport;
use crate::backups::BackupHealthReport;
use crate::error::MonitorError;
use crate::forecast::DiskForecastReport;
use crate::hardware::{HardwareHealthSnapshot, SmartHealthGrade, SmartPredictiveReport};
use crate::health::SystemHealthScore;
use crate::junk_radar::JunkReport;
use crate::pool_care::PoolHealthReport;
use crate::resources::ResourceSnapshot;
use crate::sensors::DeepSensorsSnapshot;
use crate::triggers::TriggerAlertEvent;

/// Hard cap on inbound HTTP/1.1 request bytes read on `/metrics` connections (`8 KiB`).
pub const MAX_PROMETHEUS_REQUEST_BYTES: usize = 8 * 1024;
const MAX_CONCURRENT_CONNECTIONS: usize = 32;
const CONNECTION_IO_TIMEOUT: Duration = Duration::from_secs(5);
const PROMETHEUS_CACHE_TTL: Duration = Duration::from_millis(500);

type RenderCache = Mutex<Option<(Instant, Arc<String>)>>;

/// Combined telemetry input rendered by [`render_prometheus_metrics`].
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PrometheusMetricsSnapshot {
    /// Host CPU, RAM, swap, disk, and network telemetry.
    #[serde(default)]
    pub resources: Option<ResourceSnapshot>,
    /// Hardware battery, SMART disk, and Bluetooth battery telemetry.
    #[serde(default)]
    pub hardware: Option<HardwareHealthSnapshot>,
    /// Deep predictive SMART reports (preferred when both `hardware.smart_disks` and
    /// `smart_reports` are present for the same device).
    #[serde(default)]
    pub smart_reports: Vec<SmartPredictiveReport>,
    /// Deep platform sensors including NPU utilization/power.
    #[serde(default)]
    pub sensors: Option<DeepSensorsSnapshot>,
    /// Coding agent token & USD spend summary.
    #[serde(default)]
    pub agent_usage: Option<AgentUsageReport>,
    /// Composite 0–100 system health score.
    #[serde(default)]
    pub health_score: Option<SystemHealthScore>,
}

/// Extended telemetry snapshot adding M4 predictive disk forecast, ZFS/Btrfs pool health,
/// backup freshness details, Junk Radar growth culprits, and active trigger states on top of
/// [`PrometheusMetricsSnapshot`].
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PrometheusExtendedSnapshot {
    /// Base host, hardware, sensor, agent, and health-score telemetry.
    #[serde(flatten)]
    pub base: PrometheusMetricsSnapshot,
    /// Predictive disk-exhaustion forecast report.
    #[serde(default)]
    pub disk_forecast: Option<DiskForecastReport>,
    /// ZFS and Btrfs storage pool health report.
    #[serde(default)]
    pub pool_health: Option<PoolHealthReport>,
    /// Read-only local backup freshness report.
    #[serde(default)]
    pub backup_health: Option<BackupHealthReport>,
    /// Junk Radar top directory growth report.
    #[serde(default)]
    pub junk_report: Option<JunkReport>,
    /// Currently firing trigger alert events.
    #[serde(default)]
    pub active_triggers: Vec<TriggerAlertEvent>,
}

impl From<PrometheusMetricsSnapshot> for PrometheusExtendedSnapshot {
    fn from(base: PrometheusMetricsSnapshot) -> Self {
        Self {
            base,
            ..Default::default()
        }
    }
}

/// Borrowed view over either [`PrometheusMetricsSnapshot`] or [`PrometheusExtendedSnapshot`].
#[derive(Debug, Clone, Copy)]
pub struct PrometheusSnapshotRef<'a> {
    /// Base telemetry snapshot.
    pub base: &'a PrometheusMetricsSnapshot,
    /// Optional predictive disk-exhaustion forecast report.
    pub disk_forecast: Option<&'a DiskForecastReport>,
    /// Optional ZFS and Btrfs storage pool health report.
    pub pool_health: Option<&'a PoolHealthReport>,
    /// Optional read-only local backup freshness report.
    pub backup_health: Option<&'a BackupHealthReport>,
    /// Optional Junk Radar top directory growth report.
    pub junk_report: Option<&'a JunkReport>,
    /// Currently firing trigger alert events.
    pub active_triggers: &'a [TriggerAlertEvent],
}

impl<'a> From<&'a PrometheusMetricsSnapshot> for PrometheusSnapshotRef<'a> {
    fn from(base: &'a PrometheusMetricsSnapshot) -> Self {
        Self {
            base,
            disk_forecast: None,
            pool_health: None,
            backup_health: None,
            junk_report: None,
            active_triggers: &[],
        }
    }
}

impl<'a> From<&'a PrometheusExtendedSnapshot> for PrometheusSnapshotRef<'a> {
    fn from(ext: &'a PrometheusExtendedSnapshot) -> Self {
        Self {
            base: &ext.base,
            disk_forecast: ext.disk_forecast.as_ref(),
            pool_health: ext.pool_health.as_ref(),
            backup_health: ext.backup_health.as_ref(),
            junk_report: ext.junk_report.as_ref(),
            active_triggers: &ext.active_triggers,
        }
    }
}

/// Snapshot types accepted by Prometheus HTTP server `state_fn` closures.
///
/// Supports owned snapshots as well as `Arc`-wrapped snapshots so `/metrics` scrapes
/// avoid deep-cloning large telemetry structures.
pub trait IntoPrometheusRender: Send + 'static {
    /// Renders this snapshot into OpenMetrics / Prometheus text format.
    fn render_prometheus_text(&self) -> String;
}

impl IntoPrometheusRender for PrometheusMetricsSnapshot {
    fn render_prometheus_text(&self) -> String {
        render_prometheus_metrics_ref(self.into())
    }
}

impl IntoPrometheusRender for PrometheusExtendedSnapshot {
    fn render_prometheus_text(&self) -> String {
        render_prometheus_metrics_ref(self.into())
    }
}

impl IntoPrometheusRender for Arc<PrometheusMetricsSnapshot> {
    fn render_prometheus_text(&self) -> String {
        render_prometheus_metrics_ref(self.as_ref().into())
    }
}

impl IntoPrometheusRender for Arc<PrometheusExtendedSnapshot> {
    fn render_prometheus_text(&self) -> String {
        render_prometheus_metrics_ref(self.as_ref().into())
    }
}

/// Heap string wrapper that scrubs its backing buffer on drop and redacts `Debug` output.
#[derive(Clone, PartialEq, Eq, Default)]
pub struct ZeroizingString(String);

impl ZeroizingString {
    /// Wraps `secret` in a drop-zeroized container.
    #[must_use]
    pub fn new(secret: impl Into<String>) -> Self {
        Self(secret.into())
    }

    /// Returns the underlying string slice.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl std::ops::Deref for ZeroizingString {
    type Target = str;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl std::fmt::Debug for ZeroizingString {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("[REDACTED]")
    }
}

impl Drop for ZeroizingString {
    fn drop(&mut self) {
        let mut bytes = std::mem::take(&mut self.0).into_bytes();
        bytes.fill(0);
        std::hint::black_box(bytes.as_slice());
        std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
    }
}

/// Configuration for the read-only Prometheus HTTP/1.1 exporter server.
#[derive(Clone)]
pub struct PrometheusServerConfig {
    /// Socket address to bind (defaults to `127.0.0.1:9100`).
    pub bind: SocketAddr,
    /// Optional Bearer token required in `Authorization: Bearer <token>` on `/metrics`.
    pub bearer_token: Option<ZeroizingString>,
    /// Rejects non-loopback binds unless a non-empty `bearer_token` is configured (default: `true`).
    pub require_auth_on_non_loopback: bool,
    /// Readiness state returned by `/readyz` (`200 OK` when `true`, `503 Service Unavailable` when `false`).
    pub ready: bool,
}

impl std::fmt::Debug for PrometheusServerConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PrometheusServerConfig")
            .field("bind", &self.bind)
            .field(
                "bearer_token",
                &self.bearer_token.as_ref().map(|_| "[REDACTED]"),
            )
            .field(
                "require_auth_on_non_loopback",
                &self.require_auth_on_non_loopback,
            )
            .field("ready", &self.ready)
            .finish()
    }
}

impl Default for PrometheusServerConfig {
    fn default() -> Self {
        Self {
            bind: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 9100),
            bearer_token: None,
            require_auth_on_non_loopback: true,
            ready: true,
        }
    }
}

impl PrometheusServerConfig {
    /// Attaches a Bearer authentication token (`Zeroizing`) for `/metrics` requests.
    #[must_use]
    pub fn with_bearer_token(mut self, token: impl Into<String>) -> Self {
        let tok = token.into();
        if tok.is_empty() {
            self.bearer_token = None;
        } else {
            self.bearer_token = Some(ZeroizingString::new(tok));
        }
        self
    }
}

/// Normalizes a Prometheus bind specification into a concrete [`SocketAddr`].
///
/// - `":9100"` and `"9100"` normalize to `127.0.0.1:9100`.
/// - `"localhost:9100"` normalizes to `127.0.0.1:9100`.
/// - Explicit `"<ip>:<port>"` (including `"[::1]:9100"` or `"0.0.0.0:9100"`) is parsed directly.
///
/// Never binds `0.0.0.0` implicitly.
pub fn normalize_prometheus_bind(raw: &str) -> Result<SocketAddr, MonitorError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(MonitorError::InvalidAction(
            "Prometheus bind address must not be empty".to_string(),
        ));
    }

    if let Some(port_str) = trimmed.strip_prefix(':') {
        let port = port_str.parse::<u16>().map_err(|_| {
            MonitorError::InvalidAction(format!("invalid Prometheus bind port ':{port_str}'"))
        })?;
        return Ok(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port));
    }

    if trimmed.chars().all(|c| c.is_ascii_digit()) {
        let port = trimmed.parse::<u16>().map_err(|_| {
            MonitorError::InvalidAction(format!("invalid Prometheus bind port '{trimmed}'"))
        })?;
        return Ok(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port));
    }

    if let Some((host, port_str)) = trimmed.split_once(':')
        && host.eq_ignore_ascii_case("localhost")
    {
        let port = port_str.parse::<u16>().map_err(|_| {
            MonitorError::InvalidAction(format!("invalid Prometheus bind port '{trimmed}'"))
        })?;
        return Ok(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port));
    }

    trimmed.parse::<SocketAddr>().map_err(|_| {
        MonitorError::InvalidAction(format!(
            "invalid Prometheus bind address '{trimmed}' (expected ':PORT', 'PORT', or 'IP:PORT')"
        ))
    })
}

fn escape_label_value(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            _ if ch.is_control() => out.push(' '),
            _ => out.push(ch),
        }
    }
    out
}

macro_rules! emit_line {
    ($out:expr, $($arg:tt)*) => {
        if writeln!($out, $($arg)*).is_err() {}
    };
}

fn push_header(out: &mut String, name: &str, help: &str) {
    emit_line!(out, "# HELP {name} {help}");
    emit_line!(out, "# TYPE {name} gauge");
}

fn push_counter_header(out: &mut String, base_name: &str, help: &str) {
    emit_line!(out, "# HELP {base_name} {help}");
    emit_line!(out, "# TYPE {base_name} counter");
}

#[derive(Debug, Clone)]
struct SmartMetricRow {
    device: String,
    model: String,
    temperature_c: Option<f64>,
    wear_percent: Option<u8>,
    healthy: Option<bool>,
}

fn collect_smart_rows(snapshot: &PrometheusMetricsSnapshot) -> Vec<SmartMetricRow> {
    let mut by_device: BTreeMap<String, SmartMetricRow> = BTreeMap::new();

    if let Some(hw) = &snapshot.hardware {
        for disk in &hw.smart_disks {
            by_device.insert(
                disk.device.clone(),
                SmartMetricRow {
                    device: disk.device.clone(),
                    model: disk.model.clone().unwrap_or_default(),
                    temperature_c: disk
                        .temperature_celsius
                        .filter(|t| t.is_finite())
                        .map(f64::from),
                    wear_percent: disk.wear_percent_used,
                    healthy: disk.healthy,
                },
            );
        }
    }

    for report in &snapshot.smart_reports {
        let healthy = match report.grade {
            SmartHealthGrade::Healthy => Some(true),
            SmartHealthGrade::Warning | SmartHealthGrade::Failing => Some(false),
            SmartHealthGrade::Unknown => None,
        };
        let entry = by_device
            .entry(report.device_id.clone())
            .or_insert_with(|| SmartMetricRow {
                device: report.device_id.clone(),
                model: report.model.clone(),
                temperature_c: None,
                wear_percent: None,
                healthy: None,
            });
        if !report.model.is_empty() {
            entry.model = report.model.clone();
        }
        if let Some(t) = report.temperature_c {
            entry.temperature_c = Some(f64::from(t));
        }
        if let Some(w) = report.wear_percent {
            entry.wear_percent = Some(w);
        }
        if healthy.is_some() {
            entry.healthy = healthy;
        }
    }

    by_device.into_values().collect()
}

/// Renders [`PrometheusMetricsSnapshot`] as OpenMetrics text format (`gauge` families).
#[must_use]
pub fn render_prometheus_metrics(snapshot: &PrometheusMetricsSnapshot) -> String {
    render_prometheus_metrics_ref(PrometheusSnapshotRef::from(snapshot))
}

/// Renders [`PrometheusExtendedSnapshot`] (including M4 forecast, ZFS/Btrfs pools, backups,
/// Junk Radar, and active triggers) as OpenMetrics text format.
#[must_use]
pub fn render_prometheus_metrics_extended(snapshot: &PrometheusExtendedSnapshot) -> String {
    render_prometheus_metrics_ref(PrometheusSnapshotRef::from(snapshot))
}

fn render_prometheus_metrics_ref(input: PrometheusSnapshotRef<'_>) -> String {
    let snapshot = input.base;
    let mut out = String::with_capacity(2048);

    if let Some(res) = &snapshot.resources {
        if res.cpu_total_percent.is_finite() {
            push_header(
                &mut out,
                "broomie_cpu_usage_percent",
                "Global CPU utilization percentage (0..100).",
            );
            emit_line!(
                out,
                "broomie_cpu_usage_percent {:.3}",
                res.cpu_total_percent
            );
        }

        if res.cpu_per_core.iter().any(|pct| pct.is_finite()) {
            push_header(
                &mut out,
                "broomie_cpu_core_usage_percent",
                "Per-logical-core CPU utilization percentage (0..100).",
            );
            for (idx, pct) in res.cpu_per_core.iter().enumerate() {
                if pct.is_finite() {
                    emit_line!(
                        out,
                        "broomie_cpu_core_usage_percent{{core=\"{idx}\"}} {pct:.3}"
                    );
                }
            }
        }

        if res.load_avg.iter().all(|v| v.is_finite()) {
            push_header(
                &mut out,
                "broomie_load_average",
                "System load average across 1m, 5m, and 15m windows.",
            );
            emit_line!(
                out,
                "broomie_load_average{{window=\"1m\"}} {:.4}",
                res.load_avg[0]
            );
            emit_line!(
                out,
                "broomie_load_average{{window=\"5m\"}} {:.4}",
                res.load_avg[1]
            );
            emit_line!(
                out,
                "broomie_load_average{{window=\"15m\"}} {:.4}",
                res.load_avg[2]
            );
        }

        if let Some(cpu_temp) = res.cpu_temp_celsius.filter(|v| v.is_finite()) {
            push_header(
                &mut out,
                "broomie_cpu_temperature_celsius",
                "CPU package or core temperature in degrees Celsius.",
            );
            emit_line!(out, "broomie_cpu_temperature_celsius {:.2}", cpu_temp);
        }

        push_header(
            &mut out,
            "broomie_memory_total_bytes",
            "Total physical RAM in bytes.",
        );
        emit_line!(out, "broomie_memory_total_bytes {}", res.mem_total_bytes);

        push_header(
            &mut out,
            "broomie_memory_used_bytes",
            "Used physical RAM in bytes.",
        );
        emit_line!(out, "broomie_memory_used_bytes {}", res.mem_used_bytes);

        push_header(
            &mut out,
            "broomie_memory_available_bytes",
            "Available physical RAM in bytes.",
        );
        emit_line!(
            out,
            "broomie_memory_available_bytes {}",
            res.mem_available_bytes
        );

        push_header(
            &mut out,
            "broomie_swap_total_bytes",
            "Total swap space in bytes.",
        );
        emit_line!(out, "broomie_swap_total_bytes {}", res.swap_total_bytes);

        push_header(
            &mut out,
            "broomie_swap_used_bytes",
            "Used swap space in bytes.",
        );
        emit_line!(out, "broomie_swap_used_bytes {}", res.swap_used_bytes);

        if !res.disks.is_empty() {
            let mut seen_mounts = BTreeSet::new();
            let mut total_lines = Vec::new();
            let mut avail_lines = Vec::new();
            let mut read_lines = Vec::new();
            let mut write_lines = Vec::new();
            for disk in &res.disks {
                let mount = disk.mount_point.to_string_lossy();
                let key = (disk.name.clone(), mount.to_string());
                if !seen_mounts.insert(key) {
                    continue;
                }
                let dev_esc = escape_label_value(&disk.name);
                let mount_esc = escape_label_value(&mount);
                total_lines.push(format!(
                    "broomie_disk_total_bytes{{device=\"{dev_esc}\",mount=\"{mount_esc}\"}} {}",
                    disk.total_bytes
                ));
                avail_lines.push(format!(
                    "broomie_disk_available_bytes{{device=\"{dev_esc}\",mount=\"{mount_esc}\"}} {}",
                    disk.available_bytes
                ));
                if disk.read_bytes_per_sec.is_finite() {
                    read_lines.push(format!(
                        "broomie_disk_read_bytes_per_sec{{device=\"{dev_esc}\",mount=\"{mount_esc}\"}} {:.2}",
                        disk.read_bytes_per_sec
                    ));
                }
                if disk.write_bytes_per_sec.is_finite() {
                    write_lines.push(format!(
                        "broomie_disk_write_bytes_per_sec{{device=\"{dev_esc}\",mount=\"{mount_esc}\"}} {:.2}",
                        disk.write_bytes_per_sec
                    ));
                }
            }
            if !total_lines.is_empty() {
                push_header(
                    &mut out,
                    "broomie_disk_total_bytes",
                    "Total filesystem capacity in bytes.",
                );
                for line in total_lines {
                    emit_line!(out, "{line}");
                }
                push_header(
                    &mut out,
                    "broomie_disk_available_bytes",
                    "Available filesystem space in bytes.",
                );
                for line in avail_lines {
                    emit_line!(out, "{line}");
                }
            }
            if !read_lines.is_empty() {
                push_header(
                    &mut out,
                    "broomie_disk_read_bytes_per_sec",
                    "Per-disk read throughput in bytes per second.",
                );
                for line in read_lines {
                    emit_line!(out, "{line}");
                }
            }
            if !write_lines.is_empty() {
                push_header(
                    &mut out,
                    "broomie_disk_write_bytes_per_sec",
                    "Per-disk write throughput in bytes per second.",
                );
                for line in write_lines {
                    emit_line!(out, "{line}");
                }
            }
        }

        if res.net_rx_bytes_per_sec.is_finite() {
            push_header(
                &mut out,
                "broomie_network_rx_bytes_per_sec",
                "Aggregate network receive throughput in bytes per second.",
            );
            emit_line!(
                out,
                "broomie_network_rx_bytes_per_sec {:.2}",
                res.net_rx_bytes_per_sec
            );
        }
        if res.net_tx_bytes_per_sec.is_finite() {
            push_header(
                &mut out,
                "broomie_network_tx_bytes_per_sec",
                "Aggregate network transmit throughput in bytes per second.",
            );
            emit_line!(
                out,
                "broomie_network_tx_bytes_per_sec {:.2}",
                res.net_tx_bytes_per_sec
            );
        }

        push_counter_header(
            &mut out,
            "broomie_network_rx_bytes",
            "Cumulative received network bytes across non-loopback interfaces.",
        );
        emit_line!(
            out,
            "broomie_network_rx_bytes_total {}",
            res.net_total_rx_bytes
        );

        push_counter_header(
            &mut out,
            "broomie_network_tx_bytes",
            "Cumulative transmitted network bytes across non-loopback interfaces.",
        );
        emit_line!(
            out,
            "broomie_network_tx_bytes_total {}",
            res.net_total_tx_bytes
        );
    }

    let smart_rows = collect_smart_rows(snapshot);
    if !smart_rows.is_empty() {
        let mut temp_lines = Vec::new();
        let mut wear_lines = Vec::new();
        let mut health_lines = Vec::new();

        for row in &smart_rows {
            let dev_esc = escape_label_value(&row.device);
            let model_esc = escape_label_value(&row.model);
            if let Some(temp) = row.temperature_c {
                temp_lines.push(format!(
                    "broomie_smart_temperature_celsius{{device=\"{dev_esc}\",model=\"{model_esc}\"}} {temp:.2}"
                ));
            }
            if let Some(wear) = row.wear_percent {
                wear_lines.push(format!(
                    "broomie_smart_wear_percent{{device=\"{dev_esc}\",model=\"{model_esc}\"}} {wear}"
                ));
            }
            if let Some(healthy) = row.healthy {
                let flag = u8::from(healthy);
                health_lines.push(format!(
                    "broomie_smart_healthy{{device=\"{dev_esc}\",model=\"{model_esc}\"}} {flag}"
                ));
            }
        }

        if !temp_lines.is_empty() {
            push_header(
                &mut out,
                "broomie_smart_temperature_celsius",
                "Drive S.M.A.R.T. temperature in degrees Celsius.",
            );
            for line in temp_lines {
                emit_line!(out, "{line}");
            }
        }
        if !wear_lines.is_empty() {
            push_header(
                &mut out,
                "broomie_smart_wear_percent",
                "SSD/NVMe S.M.A.R.T. rated endurance wear percentage consumed.",
            );
            for line in wear_lines {
                emit_line!(out, "{line}");
            }
        }
        if !health_lines.is_empty() {
            push_header(
                &mut out,
                "broomie_smart_healthy",
                "S.M.A.R.T. pass/fail indicator (1 = healthy, 0 = warning/failing).",
            );
            for line in health_lines {
                emit_line!(out, "{line}");
            }
        }
    }

    if let Some(sensors) = &snapshot.sensors {
        if let Some(psi) = &sensors.linux_psi {
            let mut psi_pct_lines = Vec::new();
            let mut psi_us_lines = Vec::new();
            for (resource, metrics) in [("cpu", &psi.cpu), ("io", &psi.io), ("memory", &psi.memory)]
            {
                let Some(res_psi) = metrics else {
                    continue;
                };
                for (kind, line_opt) in [("some", &res_psi.some), ("full", &res_psi.full)] {
                    let Some(line) = line_opt else {
                        continue;
                    };
                    for (window, val) in [
                        ("avg10", line.avg10),
                        ("avg60", line.avg60),
                        ("avg300", line.avg300),
                    ] {
                        if val.is_finite() {
                            psi_pct_lines.push(format!(
                                "broomie_psi_stall_percent{{resource=\"{resource}\",kind=\"{kind}\",window=\"{window}\"}} {val:.2}"
                            ));
                        }
                    }
                    psi_us_lines.push(format!(
                        "broomie_psi_stall_microseconds_total{{resource=\"{resource}\",kind=\"{kind}\"}} {}",
                        line.total_us
                    ));
                }
            }
            if !psi_pct_lines.is_empty() {
                push_header(
                    &mut out,
                    "broomie_psi_stall_percent",
                    "Linux Pressure Stall Information (PSI) stall percentage across avg10/avg60/avg300 windows.",
                );
                for line in psi_pct_lines {
                    emit_line!(out, "{line}");
                }
            }
            if !psi_us_lines.is_empty() {
                push_counter_header(
                    &mut out,
                    "broomie_psi_stall_microseconds",
                    "Cumulative Linux PSI stall duration in microseconds.",
                );
                for line in psi_us_lines {
                    emit_line!(out, "{line}");
                }
            }
        }

        if !sensors.gpus.is_empty() {
            let mut gpu_temp_lines = Vec::new();
            let mut gpu_busy_lines = Vec::new();
            let mut gpu_vram_used_lines = Vec::new();
            let mut gpu_vram_total_lines = Vec::new();
            for gpu in &sensors.gpus {
                let card_esc = escape_label_value(&gpu.card);
                let vendor_esc = escape_label_value(&gpu.vendor);
                if let Some(temp) = gpu.temp_celsius.filter(|v| v.is_finite()) {
                    gpu_temp_lines.push(format!(
                        "broomie_gpu_temperature_celsius{{card=\"{card_esc}\",vendor=\"{vendor_esc}\"}} {temp:.2}"
                    ));
                }
                if let Some(busy) = gpu.busy_percent.filter(|v| v.is_finite()) {
                    gpu_busy_lines.push(format!(
                        "broomie_gpu_utilization_percent{{card=\"{card_esc}\",vendor=\"{vendor_esc}\"}} {busy:.2}"
                    ));
                }
                if let Some(used) = gpu.vram_used_bytes {
                    gpu_vram_used_lines.push(format!(
                        "broomie_gpu_vram_used_bytes{{card=\"{card_esc}\",vendor=\"{vendor_esc}\"}} {used}"
                    ));
                }
                if let Some(total) = gpu.vram_total_bytes {
                    gpu_vram_total_lines.push(format!(
                        "broomie_gpu_vram_total_bytes{{card=\"{card_esc}\",vendor=\"{vendor_esc}\"}} {total}"
                    ));
                }
            }
            if !gpu_temp_lines.is_empty() {
                push_header(
                    &mut out,
                    "broomie_gpu_temperature_celsius",
                    "GPU temperature in degrees Celsius.",
                );
                for line in gpu_temp_lines {
                    emit_line!(out, "{line}");
                }
            }
            if !gpu_busy_lines.is_empty() {
                push_header(
                    &mut out,
                    "broomie_gpu_utilization_percent",
                    "GPU busy utilization percentage (0..100).",
                );
                for line in gpu_busy_lines {
                    emit_line!(out, "{line}");
                }
            }
            if !gpu_vram_used_lines.is_empty() {
                push_header(
                    &mut out,
                    "broomie_gpu_vram_used_bytes",
                    "Dedicated GPU VRAM used in bytes.",
                );
                for line in gpu_vram_used_lines {
                    emit_line!(out, "{line}");
                }
            }
            if !gpu_vram_total_lines.is_empty() {
                push_header(
                    &mut out,
                    "broomie_gpu_vram_total_bytes",
                    "Total dedicated GPU VRAM in bytes.",
                );
                for line in gpu_vram_total_lines {
                    emit_line!(out, "{line}");
                }
            }
        }

        if let Some(npu) = &sensors.npu {
            let vendor_esc = escape_label_value(npu.vendor.as_deref().unwrap_or("unknown"));
            let model_esc = escape_label_value(npu.model.as_deref().unwrap_or("unknown"));
            let driver_esc = escape_label_value(npu.driver.as_deref().unwrap_or("unknown"));

            push_header(
                &mut out,
                "broomie_npu_available",
                "Whether an NPU/ANE accelerator is detected (1 = available, 0 = absent).",
            );
            emit_line!(
                out,
                "broomie_npu_available{{vendor=\"{vendor_esc}\",model=\"{model_esc}\",driver=\"{driver_esc}\"}} {}",
                u8::from(npu.available)
            );

            if let Some(util) = npu.utilization_percent.filter(|v| v.is_finite()) {
                push_header(
                    &mut out,
                    "broomie_npu_utilization_percent",
                    "NPU / Apple Neural Engine utilization percentage (0..100).",
                );
                emit_line!(
                    out,
                    "broomie_npu_utilization_percent{{vendor=\"{vendor_esc}\",model=\"{model_esc}\",driver=\"{driver_esc}\"}} {:.2}",
                    util
                );
            }

            if let Some(watts) = npu.power_watts.filter(|v| v.is_finite()) {
                push_header(
                    &mut out,
                    "broomie_npu_power_watts",
                    "NPU / Apple Neural Engine power draw in Watts.",
                );
                emit_line!(
                    out,
                    "broomie_npu_power_watts{{vendor=\"{vendor_esc}\",model=\"{model_esc}\",driver=\"{driver_esc}\"}} {:.3}",
                    watts
                );
            }
        }
    } else if let Some(res) = &snapshot.resources {
        if let Some(gpu_temp) = res.gpu_temp_celsius.filter(|v| v.is_finite()) {
            push_header(
                &mut out,
                "broomie_gpu_temperature_celsius",
                "GPU temperature in degrees Celsius.",
            );
            emit_line!(
                out,
                "broomie_gpu_temperature_celsius{{card=\"primary\",vendor=\"unknown\"}} {:.2}",
                gpu_temp
            );
        }
        if let Some(gpu_busy) = res.gpu_usage_percent.filter(|v| v.is_finite()) {
            push_header(
                &mut out,
                "broomie_gpu_utilization_percent",
                "GPU busy utilization percentage (0..100).",
            );
            emit_line!(
                out,
                "broomie_gpu_utilization_percent{{card=\"primary\",vendor=\"unknown\"}} {:.2}",
                gpu_busy
            );
        }
    }

    if let Some(usage) = &snapshot.agent_usage {
        push_counter_header(
            &mut out,
            "broomie_agent_tokens",
            "Cumulative AI coding agent tokens grouped by token kind.",
        );
        emit_line!(
            out,
            "broomie_agent_tokens_total{{kind=\"input\"}} {}",
            usage.totals.input_tokens
        );
        emit_line!(
            out,
            "broomie_agent_tokens_total{{kind=\"output\"}} {}",
            usage.totals.output_tokens
        );
        emit_line!(
            out,
            "broomie_agent_tokens_total{{kind=\"cache_create\"}} {}",
            usage.totals.cache_create_tokens
        );
        emit_line!(
            out,
            "broomie_agent_tokens_total{{kind=\"cache_read\"}} {}",
            usage.totals.cache_read_tokens
        );
        emit_line!(
            out,
            "broomie_agent_tokens_total{{kind=\"all\"}} {}",
            usage.totals.total_tokens
        );

        if usage.totals.estimated_usd.is_finite() {
            push_counter_header(
                &mut out,
                "broomie_agent_estimated_usd",
                "Estimated cumulative AI coding agent spend in USD.",
            );
            emit_line!(
                out,
                "broomie_agent_estimated_usd_total {:.6}",
                usage.totals.estimated_usd
            );
            push_header(
                &mut out,
                "broomie_agent_spend_usd",
                "Estimated AI coding agent spend in USD.",
            );
            emit_line!(
                out,
                "broomie_agent_spend_usd {:.6}",
                usage.totals.estimated_usd
            );
        }

        if !usage.by_harness.is_empty() {
            let mut seen_harnesses = BTreeSet::new();
            let mut h_tok_lines = Vec::new();
            let mut h_usd_lines = Vec::new();
            for h in &usage.by_harness {
                if !seen_harnesses.insert(h.harness_id.clone()) {
                    continue;
                }
                let h_esc = escape_label_value(&h.harness_id);
                h_tok_lines.push(format!(
                    "broomie_agent_harness_tokens{{harness=\"{h_esc}\"}} {}",
                    h.totals.total_tokens
                ));
                if h.totals.estimated_usd.is_finite() {
                    h_usd_lines.push(format!(
                        "broomie_agent_harness_estimated_usd{{harness=\"{h_esc}\"}} {:.6}",
                        h.totals.estimated_usd
                    ));
                }
            }
            if !h_tok_lines.is_empty() {
                push_header(
                    &mut out,
                    "broomie_agent_harness_tokens",
                    "AI coding agent tokens per harness.",
                );
                for line in h_tok_lines {
                    emit_line!(out, "{line}");
                }
            }
            if !h_usd_lines.is_empty() {
                push_header(
                    &mut out,
                    "broomie_agent_harness_estimated_usd",
                    "Estimated AI coding agent spend in USD per harness.",
                );
                for line in h_usd_lines {
                    emit_line!(out, "{line}");
                }
            }
        }
    }

    if let Some(hw) = &snapshot.hardware
        && !hw.bluetooth_batteries.is_empty()
    {
        let mut seen_bt = BTreeSet::new();
        let mut bt_lines = Vec::new();
        for bt in &hw.bluetooth_batteries {
            let Some(pct) = bt.battery_percent else {
                continue;
            };
            let addr = bt.address.as_deref().unwrap_or("");
            let key = (
                bt.name.clone(),
                addr.to_string(),
                bt.kind.clone(),
                bt.source.clone(),
            );
            if !seen_bt.insert(key) {
                continue;
            }
            bt_lines.push(format!(
                "broomie_bluetooth_battery_percent{{name=\"{}\",address=\"{}\",kind=\"{}\",source=\"{}\"}} {}",
                escape_label_value(&bt.name),
                escape_label_value(addr),
                escape_label_value(&bt.kind),
                escape_label_value(&bt.source),
                pct
            ));
        }
        if !bt_lines.is_empty() {
            push_header(
                &mut out,
                "broomie_bluetooth_battery_percent",
                "Connected Bluetooth peripheral battery charge percentage (0..100).",
            );
            for line in bt_lines {
                emit_line!(out, "{line}");
            }
        }
    }

    if let Some(health) = &snapshot.health_score {
        push_header(
            &mut out,
            "broomie_health_score",
            "Composite Broomie system health score (0..100).",
        );
        emit_line!(out, "broomie_health_score {}", health.score);
    }

    if let Some(forecast) = input.disk_forecast {
        let mut days_lines = Vec::new();
        let mut growth_lines = Vec::new();
        for vol in &forecast.volumes {
            let mount_esc = escape_label_value(&vol.mount_point);
            if let Some(days) = vol.days_remaining.filter(|d| d.is_finite()) {
                days_lines.push(format!(
                    "broomie_disk_days_remaining{{mount=\"{mount_esc}\"}} {days:.2}"
                ));
            }
            if vol.daily_growth_bytes.is_finite() {
                growth_lines.push(format!(
                    "broomie_disk_daily_growth_bytes{{mount=\"{mount_esc}\"}} {:.2}",
                    vol.daily_growth_bytes
                ));
            }
        }
        if !days_lines.is_empty() {
            push_header(
                &mut out,
                "broomie_disk_days_remaining",
                "Predicted days remaining until volume disk exhaustion.",
            );
            for line in days_lines {
                emit_line!(out, "{line}");
            }
        }
        if !growth_lines.is_empty() {
            push_header(
                &mut out,
                "broomie_disk_daily_growth_bytes",
                "Estimated net disk growth rate in bytes per day.",
            );
            for line in growth_lines {
                emit_line!(out, "{line}");
            }
        }
    }

    let freshest_backup_hours = input
        .backup_health
        .and_then(|b| b.freshest_backup_age_hours)
        .or_else(|| {
            snapshot
                .health_score
                .as_ref()
                .and_then(|h| h.backup_readiness.as_ref())
                .and_then(|b| b.freshest_backup_age_hours.map(|hrs| hrs as f64))
        });
    if let Some(hours) = freshest_backup_hours.filter(|h| h.is_finite()) {
        push_header(
            &mut out,
            "broomie_backup_stale_hours",
            "Age in hours of the freshest detected local backup.",
        );
        emit_line!(out, "broomie_backup_stale_hours {:.2}", hours);
    }
    if let Some(backup) = input.backup_health {
        let mut provider_lines = Vec::new();
        for prov in &backup.providers {
            if let Some(age) = prov.latest_backup_age_hours.filter(|h| h.is_finite()) {
                provider_lines.push(format!(
                    "broomie_backup_provider_age_hours{{provider=\"{}\"}} {age:.2}",
                    escape_label_value(prov.provider.as_str())
                ));
            }
        }
        if !provider_lines.is_empty() {
            push_header(
                &mut out,
                "broomie_backup_provider_age_hours",
                "Age in hours of the latest backup per detected backup provider.",
            );
            for line in provider_lines {
                emit_line!(out, "{line}");
            }
        }
    }

    if let Some(pool_report) = input.pool_health {
        if !pool_report.pools.is_empty() {
            let mut status_lines = Vec::new();
            let mut err_lines = Vec::new();
            let mut scrub_lines = Vec::new();
            let mut unalloc_lines = Vec::new();
            for pool in &pool_report.pools {
                let pool_esc = escape_label_value(&pool.name);
                let kind_esc = pool.kind.as_str();
                status_lines.push(format!(
                    "broomie_pool_health_status{{pool=\"{pool_esc}\",kind=\"{kind_esc}\"}} {}",
                    pool.status.severity_code()
                ));
                err_lines.push(format!(
                    "broomie_pool_errors_total{{pool=\"{pool_esc}\",kind=\"{kind_esc}\"}} {}",
                    pool.total_errors()
                ));
                if let Some(age) = pool.scrub_age_days.filter(|d| d.is_finite()) {
                    scrub_lines.push(format!(
                        "broomie_pool_scrub_age_days{{pool=\"{pool_esc}\",kind=\"{kind_esc}\"}} {age:.2}"
                    ));
                }
                if let Some(unalloc) = pool.unallocated_bytes {
                    unalloc_lines.push(format!(
                        "broomie_pool_unallocated_bytes{{pool=\"{pool_esc}\",kind=\"{kind_esc}\"}} {unalloc}"
                    ));
                }
            }
            push_header(
                &mut out,
                "broomie_pool_health_status",
                "Storage pool health status code (0 = ONLINE, 1 = DEGRADED/UNKNOWN, 2 = FAULTED/OFFLINE).",
            );
            for line in status_lines {
                emit_line!(out, "{line}");
            }
            push_counter_header(
                &mut out,
                "broomie_pool_errors",
                "Cumulative storage pool read, write, checksum, flush, and generation errors.",
            );
            for line in err_lines {
                emit_line!(out, "{line}");
            }
            if !scrub_lines.is_empty() {
                push_header(
                    &mut out,
                    "broomie_pool_scrub_age_days",
                    "Age in days since the last recorded pool scrub.",
                );
                for line in scrub_lines {
                    emit_line!(out, "{line}");
                }
            }
            if !unalloc_lines.is_empty() {
                push_header(
                    &mut out,
                    "broomie_pool_unallocated_bytes",
                    "Unallocated space remaining on Btrfs storage pools in bytes.",
                );
                for line in unalloc_lines {
                    emit_line!(out, "{line}");
                }
            }
        }
        if let Some(arc) = &pool_report.zfs_arc {
            if arc.hit_ratio_percent.is_finite() {
                push_header(
                    &mut out,
                    "broomie_zfs_arc_hit_ratio_percent",
                    "ZFS Adaptive Replacement Cache (ARC) hit ratio percentage (0..100).",
                );
                emit_line!(
                    out,
                    "broomie_zfs_arc_hit_ratio_percent {:.2}",
                    arc.hit_ratio_percent
                );
            }
            push_header(
                &mut out,
                "broomie_zfs_arc_size_bytes",
                "Current ZFS ARC cache size in bytes.",
            );
            emit_line!(out, "broomie_zfs_arc_size_bytes {}", arc.size_bytes);
        }
    }

    if let Some(junk) = input.junk_report {
        push_header(
            &mut out,
            "broomie_junk_radar_total_growth_bytes",
            "Net Junk Radar directory growth in bytes over the lookback window.",
        );
        emit_line!(
            out,
            "broomie_junk_radar_total_growth_bytes {}",
            junk.total_growth_bytes
        );

        let mut dirs: Vec<_> = junk.dir_growth.iter().collect();
        dirs.sort_by(|a, b| {
            b.current_bytes
                .cmp(&a.current_bytes)
                .then_with(|| a.dir_path.cmp(&b.dir_path))
        });
        dirs.truncate(20);
        if !dirs.is_empty() {
            push_header(
                &mut out,
                "broomie_junk_radar_dir_bytes",
                "Current size in bytes of top Junk Radar monitored directories.",
            );
            for d in &dirs {
                emit_line!(
                    out,
                    "broomie_junk_radar_dir_bytes{{path=\"{}\",category=\"{}\"}} {}",
                    escape_label_value(&d.dir_path),
                    escape_label_value(&d.category),
                    d.current_bytes
                );
            }
            push_header(
                &mut out,
                "broomie_junk_radar_dir_delta_bytes",
                "Signed growth delta in bytes of top Junk Radar monitored directories.",
            );
            for d in &dirs {
                emit_line!(
                    out,
                    "broomie_junk_radar_dir_delta_bytes{{path=\"{}\",category=\"{}\"}} {}",
                    escape_label_value(&d.dir_path),
                    escape_label_value(&d.category),
                    d.delta_bytes
                );
            }
        }
    }

    push_header(
        &mut out,
        "broomie_active_triggers_count",
        "Number of currently firing telemetry trigger alerts.",
    );
    emit_line!(
        out,
        "broomie_active_triggers_count {}",
        input.active_triggers.len()
    );
    if !input.active_triggers.is_empty() {
        let mut seen_rules = BTreeSet::new();
        let mut trig_lines = Vec::new();
        for ev in input.active_triggers {
            if !seen_rules.insert(ev.rule_id.clone()) {
                continue;
            }
            trig_lines.push(format!(
                "broomie_trigger_firing{{rule_id=\"{}\",rule_name=\"{}\",metric=\"{}\"}} 1",
                escape_label_value(&ev.rule_id),
                escape_label_value(&ev.rule_name),
                ev.metric.as_str()
            ));
        }
        if !trig_lines.is_empty() {
            push_header(
                &mut out,
                "broomie_trigger_firing",
                "Active firing state per telemetry trigger rule (1 = firing).",
            );
            for line in trig_lines {
                emit_line!(out, "{line}");
            }
        }
    }

    out.push_str("# EOF\n");
    out
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
        return Some(pos + 4);
    }
    buf.windows(2).position(|w| w == b"\n\n").map(|pos| pos + 2)
}

async fn write_http_response(
    stream: &mut TcpStream,
    status_line: &str,
    content_type: &str,
    extra_headers: &str,
    body: &[u8],
) -> std::io::Result<()> {
    let header = format!(
        "HTTP/1.1 {status_line}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n{extra_headers}\r\n",
        body.len()
    );
    stream.write_all(header.as_bytes()).await?;
    if !body.is_empty() {
        stream.write_all(body).await?;
    }
    stream.flush().await
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    let max_len = a.len().max(b.len());
    let mut diff = a.len() ^ b.len();
    for i in 0..max_len {
        let byte_a = a.get(i).copied().unwrap_or(0);
        let byte_b = b.get(i).copied().unwrap_or(0);
        diff |= usize::from(byte_a ^ byte_b);
    }
    diff == 0
}

const PROMETHEUS_SNAPSHOT_TIMEOUT: Duration = Duration::from_secs(20);

fn extract_bearer_token(req_text: &str) -> Option<&str> {
    let mut token: Option<&str> = None;
    for line in req_text.lines().skip(1) {
        let line = line.trim_end_matches('\r');
        if line.is_empty() {
            break;
        }
        let Some((name, val)) = line.split_once(':') else {
            continue;
        };
        if !name.trim().eq_ignore_ascii_case("authorization") {
            continue;
        }
        if token.is_some() {
            // Reject duplicate Authorization headers to prevent header-smuggling ambiguity.
            return None;
        }
        let val = val.trim();
        let prefix = val.get(..7)?;
        if !prefix.eq_ignore_ascii_case("bearer ") {
            return None;
        }
        token = Some(val[7..].trim());
    }
    token
}

async fn handle_prometheus_connection<F, S>(
    mut stream: TcpStream,
    state_fn: Arc<F>,
    config: Arc<PrometheusServerConfig>,
    render_cache: Arc<RenderCache>,
    cancel: CancellationToken,
) where
    F: Fn() -> S + Send + Sync + 'static,
    S: IntoPrometheusRender,
{
    let mut buf = Vec::with_capacity(1024);
    let mut chunk = [0u8; 1024];

    let read_result = tokio::select! {
        biased;
        _ = cancel.cancelled() => return,
        res = tokio::time::timeout(CONNECTION_IO_TIMEOUT, async {
            loop {
                let n = stream.read(&mut chunk).await?;
                if n == 0 {
                    break;
                }
                if buf.len().saturating_add(n) > MAX_PROMETHEUS_REQUEST_BYTES {
                    return Ok::<bool, std::io::Error>(true);
                }
                buf.extend_from_slice(&chunk[..n]);
                if find_header_end(&buf).is_some() {
                    break;
                }
            }
            Ok::<bool, std::io::Error>(false)
        }) => res,
    };

    let too_large = match read_result {
        Ok(Ok(overflow)) => overflow,
        Ok(Err(_)) | Err(_) => return,
    };

    if too_large {
        drop(
            tokio::time::timeout(
                CONNECTION_IO_TIMEOUT,
                write_http_response(
                    &mut stream,
                    "431 Request Header Fields Too Large",
                    "text/plain; charset=utf-8",
                    "",
                    b"request exceeded 8 KiB limit\n",
                ),
            )
            .await,
        );
        return;
    }

    let req_text = String::from_utf8_lossy(&buf);
    let Some(first_line) = req_text.lines().next() else {
        drop(
            tokio::time::timeout(
                CONNECTION_IO_TIMEOUT,
                write_http_response(
                    &mut stream,
                    "400 Bad Request",
                    "text/plain; charset=utf-8",
                    "",
                    b"empty HTTP request\n",
                ),
            )
            .await,
        );
        return;
    };

    let mut parts = first_line.split_whitespace();
    let (Some(method), Some(target), Some(_version)) = (parts.next(), parts.next(), parts.next())
    else {
        drop(
            tokio::time::timeout(
                CONNECTION_IO_TIMEOUT,
                write_http_response(
                    &mut stream,
                    "400 Bad Request",
                    "text/plain; charset=utf-8",
                    "",
                    b"malformed HTTP request line\n",
                ),
            )
            .await,
        );
        return;
    };

    let path = target.split('?').next().unwrap_or(target);
    if path == "/healthz" || path == "/readyz" {
        if method != "GET" && method != "HEAD" {
            drop(
                tokio::time::timeout(
                    CONNECTION_IO_TIMEOUT,
                    write_http_response(
                        &mut stream,
                        "405 Method Not Allowed",
                        "text/plain; charset=utf-8",
                        "Allow: GET, HEAD\r\n",
                        b"method not allowed\n",
                    ),
                )
                .await,
            );
            return;
        }
        let (status, body): (&str, &[u8]) = if path == "/healthz" {
            ("200 OK", b"ok\n")
        } else if config.ready {
            ("200 OK", b"ready\n")
        } else {
            ("503 Service Unavailable", b"not ready\n")
        };
        let payload = if method == "HEAD" { &[][..] } else { body };
        let header = format!(
            "HTTP/1.1 {status}\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n",
            body.len()
        );
        drop(
            tokio::time::timeout(CONNECTION_IO_TIMEOUT, async {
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

    if path != "/metrics" {
        drop(
            tokio::time::timeout(
                CONNECTION_IO_TIMEOUT,
                write_http_response(
                    &mut stream,
                    "404 Not Found",
                    "text/plain; charset=utf-8",
                    "",
                    b"not found\n",
                ),
            )
            .await,
        );
        return;
    }

    if let Some(expected) = config.bearer_token.as_ref().filter(|tok| !tok.is_empty()) {
        let authorized = extract_bearer_token(&req_text)
            .is_some_and(|provided| constant_time_eq(provided.as_bytes(), expected.as_bytes()));
        if !authorized {
            drop(
                tokio::time::timeout(
                    CONNECTION_IO_TIMEOUT,
                    write_http_response(
                        &mut stream,
                        "401 Unauthorized",
                        "text/plain; charset=utf-8",
                        "WWW-Authenticate: Bearer realm=\"broomie-metrics\"\r\n",
                        b"unauthorized\n",
                    ),
                )
                .await,
            );
            return;
        }
    }

    if method != "GET" && method != "HEAD" {
        drop(
            tokio::time::timeout(
                CONNECTION_IO_TIMEOUT,
                write_http_response(
                    &mut stream,
                    "405 Method Not Allowed",
                    "text/plain; charset=utf-8",
                    "Allow: GET, HEAD\r\n",
                    b"method not allowed\n",
                ),
            )
            .await,
        );
        return;
    }

    let payload: Arc<String> = {
        let mut guard = tokio::select! {
            biased;
            _ = cancel.cancelled() => return,
            g = render_cache.lock() => g,
        };
        if let Some((cached_at, ref cached_payload)) = *guard
            && cached_at.elapsed() < PROMETHEUS_CACHE_TTL
        {
            Arc::clone(cached_payload)
        } else {
            let state_for_blocking = Arc::clone(&state_fn);
            let snapshot_res = tokio::select! {
                biased;
                _ = cancel.cancelled() => return,
                res = tokio::time::timeout(
                    PROMETHEUS_SNAPSHOT_TIMEOUT,
                    tokio::task::spawn_blocking(move || state_for_blocking()),
                ) => res,
            };
            match snapshot_res {
                Ok(Ok(snapshot)) => {
                    let rendered = Arc::new(snapshot.render_prometheus_text());
                    *guard = Some((Instant::now(), Arc::clone(&rendered)));
                    rendered
                }
                Err(_elapsed) => {
                    drop(guard);
                    drop(
                        tokio::time::timeout(
                            CONNECTION_IO_TIMEOUT,
                            write_http_response(
                                &mut stream,
                                "504 Gateway Timeout",
                                "text/plain; charset=utf-8",
                                "",
                                b"snapshot collection timed out\n",
                            ),
                        )
                        .await,
                    );
                    return;
                }
                Ok(Err(_join_err)) => {
                    drop(guard);
                    drop(
                        tokio::time::timeout(
                            CONNECTION_IO_TIMEOUT,
                            write_http_response(
                                &mut stream,
                                "500 Internal Server Error",
                                "text/plain; charset=utf-8",
                                "",
                                b"snapshot collection failed\n",
                            ),
                        )
                        .await,
                    );
                    return;
                }
            }
        }
    };
    let content_type = "application/openmetrics-text; version=1.0.0; charset=utf-8";
    if method == "HEAD" {
        let header = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n",
            payload.len()
        );
        drop(
            tokio::time::timeout(CONNECTION_IO_TIMEOUT, async {
                stream.write_all(header.as_bytes()).await?;
                stream.flush().await
            })
            .await,
        );
    } else {
        drop(
            tokio::time::timeout(
                CONNECTION_IO_TIMEOUT,
                write_http_response(&mut stream, "200 OK", content_type, "", payload.as_bytes()),
            )
            .await,
        );
    }
}

fn validate_bind_auth_policy(
    addr: SocketAddr,
    config: &PrometheusServerConfig,
) -> Result<(), MonitorError> {
    let has_token = config
        .bearer_token
        .as_ref()
        .is_some_and(|tok| !tok.is_empty());
    if !addr.ip().is_loopback() && !has_token {
        if config.require_auth_on_non_loopback {
            return Err(MonitorError::InvalidAction(format!(
                "refusing non-loopback Prometheus bind {addr} without bearer_token authentication"
            )));
        }
        tracing::warn!(
            %addr,
            "Prometheus metrics exporter bound to non-loopback address without bearer token auth"
        );
    }
    Ok(())
}

/// Runs the foreground read-only Prometheus `/metrics` HTTP/1.1 server on an already-bound
/// [`TcpListener`] with [`PrometheusServerConfig`] until `cancel` is triggered.
pub async fn serve_prometheus_metrics_on_listener_with_config<F, S>(
    listener: TcpListener,
    config: PrometheusServerConfig,
    state_fn: F,
    cancel: CancellationToken,
) -> Result<(), MonitorError>
where
    F: Fn() -> S + Send + Sync + 'static,
    S: IntoPrometheusRender,
{
    let local_addr = listener.local_addr()?;
    validate_bind_auth_policy(local_addr, &config)?;

    let state_fn = Arc::new(state_fn);
    let config = Arc::new(config);
    let render_cache = Arc::new(Mutex::new(None));
    let permits = Arc::new(Semaphore::new(MAX_CONCURRENT_CONNECTIONS));
    let mut conn_tasks = tokio::task::JoinSet::new();

    loop {
        tokio::select! {
            biased;
            _ = cancel.cancelled() => break,
            Some(join_res) = conn_tasks.join_next(), if !conn_tasks.is_empty() => {
                if let Err(err) = join_res && !err.is_cancelled() {
                    tracing::warn!(%err, "prometheus connection task failed");
                }
            }
            accepted = listener.accept() => {
                match accepted {
                    Ok((stream, _peer)) => {
                        let Ok(permit) = Arc::clone(&permits).try_acquire_owned() else {
                            drop(stream);
                            continue;
                        };
                        let state = Arc::clone(&state_fn);
                        let cfg = Arc::clone(&config);
                        let cache = Arc::clone(&render_cache);
                        let conn_cancel = cancel.child_token();
                        conn_tasks.spawn(async move {
                            let _permit = permit;
                            handle_prometheus_connection(stream, state, cfg, cache, conn_cancel)
                                .await;
                        });
                    }
                    Err(err) => {
                        if cancel.is_cancelled() {
                            break;
                        }
                        tracing::warn!(error = %err, "prometheus listener accept error");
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

/// Runs the foreground read-only Prometheus `/metrics` HTTP/1.1 server on an already-bound
/// [`TcpListener`] until `cancel` is triggered.
pub async fn serve_prometheus_metrics_on_listener<F, S>(
    listener: TcpListener,
    state_fn: F,
    cancel: CancellationToken,
) -> Result<(), MonitorError>
where
    F: Fn() -> S + Send + Sync + 'static,
    S: IntoPrometheusRender,
{
    let bind = listener
        .local_addr()
        .unwrap_or_else(|_| SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 9100));
    let config = PrometheusServerConfig {
        bind,
        bearer_token: None,
        require_auth_on_non_loopback: false,
        ready: true,
    };
    serve_prometheus_metrics_on_listener_with_config(listener, config, state_fn, cancel).await
}

/// Binds `config.bind` and runs the foreground read-only Prometheus `/metrics` HTTP/1.1 server
/// until `cancel` is triggered.
pub async fn serve_prometheus_metrics_with_config<F, S>(
    config: PrometheusServerConfig,
    state_fn: F,
    cancel: CancellationToken,
) -> Result<(), MonitorError>
where
    F: Fn() -> S + Send + Sync + 'static,
    S: IntoPrometheusRender,
{
    validate_bind_auth_policy(config.bind, &config)?;
    let listener = TcpListener::bind(config.bind).await?;
    serve_prometheus_metrics_on_listener_with_config(listener, config, state_fn, cancel).await
}

/// Binds `bind` and runs the foreground read-only Prometheus `/metrics` HTTP/1.1 server until
/// `cancel` is triggered.
pub async fn serve_prometheus_metrics<F, S>(
    bind: SocketAddr,
    state_fn: F,
    cancel: CancellationToken,
) -> Result<(), MonitorError>
where
    F: Fn() -> S + Send + Sync + 'static,
    S: IntoPrometheusRender,
{
    let config = PrometheusServerConfig {
        bind,
        bearer_token: None,
        require_auth_on_non_loopback: false,
        ready: true,
    };
    serve_prometheus_metrics_with_config(config, state_fn, cancel).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::agents::{AgentUsageReport, UsageTokenTotals};
    use crate::resources::ResourceSnapshot;

    #[test]
    fn mon03_openmetrics_counters_never_emit_total_suffix_with_gauge_type() {
        let snap = PrometheusMetricsSnapshot {
            resources: Some(ResourceSnapshot {
                captured_at: chrono::Utc::now(),
                cpu_total_percent: 0.0,
                cpu_per_core: Vec::new(),
                load_avg: [0.0; 3],
                mem_total_bytes: 0,
                mem_used_bytes: 0,
                mem_available_bytes: 0,
                swap_total_bytes: 0,
                swap_used_bytes: 0,
                net_rx_bytes_per_sec: 0.0,
                net_tx_bytes_per_sec: 0.0,
                net_total_rx_bytes: 1234,
                net_total_tx_bytes: 5678,
                disks: Vec::new(),
                top_processes: Vec::new(),
                process_energy: Vec::new(),
                cpu_temp_celsius: None,
                gpu_temp_celsius: None,
                gpu_usage_percent: None,
                memory_composition: None,
                cpu_core_clusters: Vec::new(),
                hardware_spec: None,
            }),
            agent_usage: Some(AgentUsageReport {
                totals: UsageTokenTotals {
                    input_tokens: 10,
                    output_tokens: 20,
                    cache_create_tokens: 0,
                    cache_read_tokens: 5,
                    total_tokens: 35,
                    prompt_cache_hit_ratio_pct: 33.3,
                    estimated_usd: 0.42,
                },
                ..Default::default()
            }),
            ..Default::default()
        };

        let rendered = render_prometheus_metrics(&snap);
        for line in rendered.lines() {
            if line.starts_with("# TYPE ") && line.ends_with(" gauge") {
                assert!(
                    !line.contains("_total gauge"),
                    "OpenMetrics forbids _total on gauge metrics: {line}"
                );
            }
        }
        assert!(rendered.contains("# TYPE broomie_network_rx_bytes counter\n"));
        assert!(rendered.contains("broomie_network_rx_bytes_total 1234\n"));
        assert!(rendered.contains("# TYPE broomie_network_tx_bytes counter\n"));
        assert!(rendered.contains("broomie_network_tx_bytes_total 5678\n"));
        assert!(rendered.contains("# TYPE broomie_agent_tokens counter\n"));
        assert!(rendered.contains("broomie_agent_tokens_total{kind=\"all\"} 35\n"));
        assert!(rendered.contains("# TYPE broomie_agent_estimated_usd counter\n"));
        assert!(rendered.contains("broomie_agent_estimated_usd_total 0.420000\n"));
    }

    #[test]
    fn mon03_prometheus_server_runs_state_fn_on_blocking_pool()
    -> Result<(), Box<dyn std::error::Error>> {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        rt.block_on(async {
            let reactor_tid = std::thread::current().id();
            let listener = TcpListener::bind("127.0.0.1:0").await?;
            let addr = listener.local_addr()?;
            let cancel = CancellationToken::new();
            let server_cancel = cancel.clone();

            let state_entered = std::sync::Arc::new(tokio::sync::Notify::new());
            let state_entered_cb = std::sync::Arc::clone(&state_entered);
            let (release_tx, release_rx) = std::sync::mpsc::sync_channel::<()>(1);
            let release_rx = std::sync::Mutex::new(release_rx);
            let state_ran_off_reactor =
                std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
            let state_ran_off_reactor_cb = std::sync::Arc::clone(&state_ran_off_reactor);

            let server = tokio::spawn(async move {
                serve_prometheus_metrics_on_listener(
                    listener,
                    move || {
                        state_ran_off_reactor_cb.store(
                            std::thread::current().id() != reactor_tid,
                            std::sync::atomic::Ordering::SeqCst,
                        );
                        state_entered_cb.notify_one();
                        // Block this worker thread until the single-threaded async reactor
                        // proves it can still make forward progress and releases us.
                        release_rx
                            .lock()
                            .expect("release_rx lock")
                            .recv_timeout(std::time::Duration::from_secs(5))
                            .expect("unblocker must release state_fn");
                        PrometheusMetricsSnapshot::default()
                    },
                    server_cancel,
                )
                .await
            });

            // Wait on the single-threaded async reactor for `state_fn` to enter and block;
            // if `state_fn` ran inline on the reactor thread instead of the blocking pool,
            // this task could never wake to release it.
            let unblocker = tokio::spawn(async move {
                tokio::time::timeout(std::time::Duration::from_secs(5), state_entered.notified())
                    .await
                    .expect("state_fn must enter while reactor remains responsive");
                tokio::task::yield_now().await;
                release_tx
                    .send(())
                    .expect("release blocked state_fn worker");
            });

            let mut stream = TcpStream::connect(addr).await?;
            stream
                .write_all(b"GET /metrics HTTP/1.1\r\nHost: localhost\r\n\r\n")
                .await?;
            let mut out = Vec::new();
            let mut tmp = [0u8; 4096];
            loop {
                let n = stream.read(&mut tmp).await?;
                if n == 0 {
                    break;
                }
                out.extend_from_slice(&tmp[..n]);
            }
            let resp = String::from_utf8_lossy(&out);
            assert!(resp.starts_with("HTTP/1.1 200 OK\r\n"));
            unblocker.await?;
            assert!(
                state_ran_off_reactor.load(std::sync::atomic::Ordering::SeqCst),
                "state_fn must execute on tokio's blocking pool, not the current_thread reactor"
            );
            cancel.cancel();
            drop(server.await);
            Ok::<(), Box<dyn std::error::Error>>(())
        })
    }

    #[test]
    fn m4_prometheus_bearer_auth_healthz_readyz_and_non_loopback_policy()
    -> Result<(), Box<dyn std::error::Error>> {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;

        rt.block_on(async {
            // Non-loopback bind without bearer token is rejected when require_auth_on_non_loopback is true.
            let non_loopback_cfg = PrometheusServerConfig {
                bind: SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
                bearer_token: None,
                require_auth_on_non_loopback: true,
                ready: true,
            };
            let err = serve_prometheus_metrics_with_config(
                non_loopback_cfg,
                PrometheusMetricsSnapshot::default,
                CancellationToken::new(),
            )
            .await;
            assert!(err.is_err());

            // Loopback server with Bearer token auth and ready=true.
            let listener = TcpListener::bind("127.0.0.1:0").await?;
            let addr = listener.local_addr()?;
            let cancel = CancellationToken::new();
            let server_cancel = cancel.clone();
            let cfg = PrometheusServerConfig::default().with_bearer_token("super-secret-token");
            assert!(format!("{cfg:?}").contains("[REDACTED]"));
            assert!(!format!("{cfg:?}").contains("super-secret-token"));

            let server = tokio::spawn(async move {
                serve_prometheus_metrics_on_listener_with_config(
                    listener,
                    cfg,
                    PrometheusMetricsSnapshot::default,
                    server_cancel,
                )
                .await
            });

            async fn send_req(
                addr: SocketAddr,
                req: &[u8],
            ) -> Result<String, Box<dyn std::error::Error>> {
                let mut stream = TcpStream::connect(addr).await?;
                stream.write_all(req).await?;
                stream.flush().await?;
                let mut out = Vec::new();
                stream.read_to_end(&mut out).await?;
                Ok(String::from_utf8_lossy(&out).into_owned())
            }

            // Missing token -> 401 Unauthorized.
            let unauth = send_req(addr, b"GET /metrics HTTP/1.1\r\nHost: localhost\r\n\r\n").await?;
            assert!(unauth.starts_with("HTTP/1.1 401 Unauthorized\r\n"), "{unauth}");
            assert!(unauth.contains("WWW-Authenticate: Bearer"), "{unauth}");

            // Wrong token -> 401 Unauthorized.
            let wrong = send_req(
                addr,
                b"GET /metrics HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer wrong-token\r\n\r\n",
            )
            .await?;
            assert!(wrong.starts_with("HTTP/1.1 401 Unauthorized\r\n"), "{wrong}");

            // Correct token -> 200 OK.
            let ok = send_req(
                addr,
                b"GET /metrics HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer super-secret-token\r\n\r\n",
            )
            .await?;
            assert!(ok.starts_with("HTTP/1.1 200 OK\r\n"), "{ok}");

            // /healthz and /readyz -> 200 OK.
            let healthz = send_req(addr, b"GET /healthz HTTP/1.1\r\nHost: localhost\r\n\r\n").await?;
            assert!(healthz.starts_with("HTTP/1.1 200 OK\r\n"), "{healthz}");
            assert!(healthz.ends_with("ok\n"), "{healthz}");

            let readyz = send_req(addr, b"GET /readyz HTTP/1.1\r\nHost: localhost\r\n\r\n").await?;
            assert!(readyz.starts_with("HTTP/1.1 200 OK\r\n"), "{readyz}");
            assert!(readyz.ends_with("ready\n"), "{readyz}");

            cancel.cancel();
            drop(server.await);
            Ok::<(), Box<dyn std::error::Error>>(())
        })
    }

    #[test]
    fn m4_prometheus_emits_psi_gpu_cores_disk_io_triggers_junk_forecast_backup_pools_and_grafana_valid()
    -> Result<(), Box<dyn std::error::Error>> {
        use crate::backups::{BackupHealthReport, BackupProviderKind, BackupProviderStatus};
        use crate::forecast::{DiskForecastPoint, compute_disk_forecast};
        use crate::health::{HealthGrade, SystemHealthScore};
        use crate::junk_radar::JunkReport;
        use crate::pool_care::{
            PoolHealthReport, PoolKind, PoolStatus, StoragePoolInfo, ZfsArcStats,
        };
        use crate::resources::DiskStats;
        use crate::sensors::{
            GpuDeviceTelemetry, LinuxPsiMetrics, PsiMetricLine, PsiResourceMetrics,
        };
        use crate::triggers::{TriggerActionKind, TriggerComparator, TriggerMetric};
        use broomie_storage::DirGrowthRecord;
        use std::path::PathBuf;

        let now = chrono::Utc::now();
        let gib = 1024_u64 * 1024 * 1024;
        let t0 = now.timestamp_millis() - 5 * 86_400_000;
        let forecast = compute_disk_forecast(
            &[
                DiskForecastPoint {
                    mount_point: "/".into(),
                    timestamp_ms: t0,
                    used_bytes: 50 * gib,
                    total_bytes: 100 * gib,
                },
                DiskForecastPoint {
                    mount_point: "/".into(),
                    timestamp_ms: t0 + 2 * 86_400_000,
                    used_bytes: 54 * gib,
                    total_bytes: 100 * gib,
                },
                DiskForecastPoint {
                    mount_point: "/".into(),
                    timestamp_ms: t0 + 4 * 86_400_000,
                    used_bytes: 58 * gib,
                    total_bytes: 100 * gib,
                },
            ],
            &[],
            None,
        );

        let snap = PrometheusExtendedSnapshot {
            base: PrometheusMetricsSnapshot {
                resources: Some(ResourceSnapshot {
                    captured_at: now,
                    cpu_total_percent: 42.0,
                    cpu_per_core: vec![30.0, 54.0],
                    load_avg: [1.2, 1.0, 0.9],
                    mem_total_bytes: 16 * gib,
                    mem_used_bytes: 8 * gib,
                    mem_available_bytes: 8 * gib,
                    swap_total_bytes: 2 * gib,
                    swap_used_bytes: 0,
                    net_rx_bytes_per_sec: 100.0,
                    net_tx_bytes_per_sec: 50.0,
                    net_total_rx_bytes: 1000,
                    net_total_tx_bytes: 2000,
                    disks: vec![DiskStats {
                        name: "/dev/nvme0n1p1".into(),
                        mount_point: PathBuf::from("/"),
                        total_bytes: 100 * gib,
                        available_bytes: 42 * gib,
                        read_bytes_per_sec: 12_345.0,
                        write_bytes_per_sec: 67_890.0,
                    }],
                    top_processes: Vec::new(),
                    process_energy: Vec::new(),
                    cpu_temp_celsius: Some(58.0),
                    gpu_temp_celsius: None,
                    gpu_usage_percent: None,
                    memory_composition: None,
                    cpu_core_clusters: Vec::new(),
                    hardware_spec: None,
                }),
                hardware: None,
                smart_reports: Vec::new(),
                sensors: Some(DeepSensorsSnapshot {
                    captured_at: now,
                    platform: "linux".into(),
                    apple_silicon: None,
                    linux_psi: Some(LinuxPsiMetrics {
                        cpu: Some(PsiResourceMetrics {
                            some: Some(PsiMetricLine {
                                avg10: 1.5,
                                avg60: 1.0,
                                avg300: 0.5,
                                total_us: 123_456,
                            }),
                            full: None,
                        }),
                        io: Some(PsiResourceMetrics {
                            some: Some(PsiMetricLine {
                                avg10: 2.0,
                                avg60: 1.5,
                                avg300: 1.0,
                                total_us: 234_567,
                            }),
                            full: Some(PsiMetricLine {
                                avg10: 0.5,
                                avg60: 0.3,
                                avg300: 0.1,
                                total_us: 12_000,
                            }),
                        }),
                        memory: None,
                    }),
                    gpus: vec![GpuDeviceTelemetry {
                        card: "card0".into(),
                        vendor: "amd".into(),
                        busy_percent: Some(64.0),
                        vram_used_bytes: Some(4 * gib),
                        vram_total_bytes: Some(16 * gib),
                        temp_celsius: Some(62.5),
                        ..Default::default()
                    }],
                    process_gpu_usage: Vec::new(),
                    npu: None,
                    notes: Vec::new(),
                    fans: Vec::new(),
                    thermal_throttle: crate::sensors::ThermalThrottleState::Unknown,
                    fanless_hint: false,
                }),
                agent_usage: Some(AgentUsageReport {
                    totals: UsageTokenTotals {
                        total_tokens: 500,
                        estimated_usd: 2.75,
                        ..Default::default()
                    },
                    ..Default::default()
                }),
                health_score: Some(SystemHealthScore {
                    score: 88,
                    grade: HealthGrade::Healthy,
                    factors: Vec::new(),
                    warnings: Vec::new(),
                    backup_readiness: None,
                }),
            },
            disk_forecast: Some(forecast),
            pool_health: Some(PoolHealthReport {
                generated_at: now,
                pools: vec![StoragePoolInfo {
                    name: "tank".into(),
                    kind: PoolKind::Zfs,
                    status: PoolStatus::Online,
                    raw_status: "ONLINE".into(),
                    mount_point: None,
                    total_bytes: 1000 * gib,
                    used_bytes: 400 * gib,
                    free_bytes: 600 * gib,
                    unallocated_bytes: None,
                    unallocated_percent: None,
                    unallocated_space_warning: false,
                    fragmentation_percent: Some(5.0),
                    dedup_ratio: Some(1.0),
                    data_ratio: None,
                    metadata_ratio: None,
                    metadata_data_ratio: None,
                    read_errors: 0,
                    write_errors: 0,
                    checksum_errors: 0,
                    flush_errors: 0,
                    generation_errors: 0,
                    scrub_age_days: Some(4.5),
                    scrub_in_progress: false,
                    scrub_errors: Some(0),
                    snapshot_count: Some(12),
                    warnings: Vec::new(),
                }],
                zfs_arc: Some(ZfsArcStats {
                    hits: 90,
                    misses: 10,
                    hit_ratio_percent: 90.0,
                    size_bytes: 4 * gib,
                    max_bytes: Some(8 * gib),
                }),
                retention_advisories: Vec::new(),
                notes: Vec::new(),
            }),
            backup_health: Some(BackupHealthReport {
                audited_at: now,
                providers: vec![BackupProviderStatus {
                    provider: BackupProviderKind::Restic,
                    detected: true,
                    config_or_repo_path: None,
                    cache_path: None,
                    cache_bytes: 0,
                    latest_backup_at: Some(now - chrono::Duration::hours(6)),
                    latest_backup_age_hours: Some(6.0),
                    is_stale: false,
                    stale_locks: Vec::new(),
                    notes: Vec::new(),
                }],
                freshest_backup_age_hours: Some(6.0),
                stale_providers: Vec::new(),
                stale_locks: Vec::new(),
                oversized_caches: Vec::new(),
                readiness_score: 95,
                pre_clean_warning: None,
                coverage_audit: None,
            }),
            junk_report: Some(JunkReport {
                generated_at: now,
                since: now - chrono::Duration::days(1),
                top_writers: Vec::new(),
                dir_growth: vec![DirGrowthRecord {
                    dir_path: "/var/log".into(),
                    category: "Logs".into(),
                    baseline_bytes: gib,
                    current_bytes: 3 * gib,
                    delta_bytes: (2 * gib) as i64,
                    baseline_at: now - chrono::Duration::days(1),
                    current_at: now,
                }],
                total_growth_bytes: (2 * gib) as i64,
            }),
            active_triggers: vec![TriggerAlertEvent {
                id: "disk-eta:1".into(),
                rule_id: "disk-eta".into(),
                rule_name: "Disk Exhaustion ETA".into(),
                metric: TriggerMetric::DiskDaysRemaining,
                comparator: TriggerComparator::Lt,
                observed_value: 21.0,
                threshold_value: 30.0,
                action_kind: TriggerActionKind::OsNotification,
                action_target: None,
                triggered_at: now,
                title: "Disk Exhaustion ETA".into(),
                detail: "21.0 days remaining".into(),
            }],
        };

        let rendered = render_prometheus_metrics_extended(&snap);
        for expected in [
            "broomie_cpu_core_usage_percent{core=\"0\"}",
            "broomie_disk_read_bytes_per_sec{device=\"/dev/nvme0n1p1\",mount=\"/\"}",
            "broomie_disk_write_bytes_per_sec{device=\"/dev/nvme0n1p1\",mount=\"/\"}",
            "broomie_psi_stall_percent{resource=\"io\",kind=\"full\",window=\"avg10\"} 0.50",
            "broomie_gpu_temperature_celsius{card=\"card0\",vendor=\"amd\"} 62.50",
            "broomie_gpu_vram_used_bytes{card=\"card0\",vendor=\"amd\"}",
            "broomie_gpu_vram_total_bytes{card=\"card0\",vendor=\"amd\"}",
            "broomie_disk_days_remaining{mount=\"/\"} 21.00",
            "broomie_backup_stale_hours 6.00",
            "broomie_agent_spend_usd 2.750000",
            "broomie_junk_radar_dir_bytes{path=\"/var/log\",category=\"Logs\"}",
            "broomie_trigger_firing{rule_id=\"disk-eta\"",
            "broomie_pool_health_status{pool=\"tank\",kind=\"zfs\"} 0",
            "broomie_zfs_arc_hit_ratio_percent 90.00",
        ] {
            assert!(
                rendered.contains(expected),
                "missing metric `{expected}` in:\n{rendered}"
            );
        }

        // Validate Grafana dashboard JSON parses and references valid emitted metrics.
        let grafana_raw = include_str!("../../../assets/grafana/broomie-homelab.json");
        let grafana: serde_json::Value = serde_json::from_str(grafana_raw)?;
        assert_eq!(grafana["uid"], "broomie-homelab");
        let panels = grafana["panels"]
            .as_array()
            .ok_or_else(|| std::io::Error::other("missing panels array"))?;
        assert!(panels.len() >= 10);
        for metric_name in [
            "broomie_health_score",
            "broomie_disk_days_remaining",
            "broomie_pool_health_status",
            "broomie_psi_stall_percent",
            "broomie_gpu_temperature_celsius",
            "broomie_backup_stale_hours",
            "broomie_junk_radar_dir_bytes",
            "broomie_agent_spend_usd",
        ] {
            assert!(
                grafana_raw.contains(metric_name),
                "Grafana dashboard missing {metric_name}"
            );
        }
        Ok(())
    }

    #[tokio::test]
    async fn mon7_arc_snapshot_and_idle_connection_shutdown_drains_cleanly()
    -> Result<(), Box<dyn std::error::Error>> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let cancel = CancellationToken::new();
        let snap = Arc::new(PrometheusMetricsSnapshot::default());
        let state = Arc::clone(&snap);
        let server_cancel = cancel.clone();
        let server_handle = tokio::spawn(async move {
            serve_prometheus_metrics_on_listener(
                listener,
                move || Arc::clone(&state),
                server_cancel,
            )
            .await
        });

        // Hold an idle TCP connection open without sending an HTTP request.
        let _idle_peer = TcpStream::connect(addr).await?;
        // Also perform a live /metrics scrape using Arc<PrometheusMetricsSnapshot>.
        let mut client = TcpStream::connect(addr).await?;
        client
            .write_all(b"GET /metrics HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
            .await?;
        client.flush().await?;
        let mut resp = Vec::new();
        client.read_to_end(&mut resp).await?;
        let resp_str = String::from_utf8_lossy(&resp);
        assert!(resp_str.starts_with("HTTP/1.1 200 OK"));

        cancel.cancel();
        let join_res = tokio::time::timeout(Duration::from_secs(2), server_handle)
            .await
            .expect("prometheus server must drain/abort idle connections promptly on cancel")?;
        join_res?;
        Ok(())
    }

    #[test]
    fn extract_bearer_token_rejects_duplicate_authorization_headers() {
        let valid =
            "GET /metrics HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer secret123\r\n\r\n";
        assert_eq!(extract_bearer_token(valid), Some("secret123"));

        let dup = "GET /metrics HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer first\r\nAuthorization: Bearer second\r\n\r\n";
        assert_eq!(extract_bearer_token(dup), None);

        let mixed = "GET /metrics HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Basic abc\r\nAuthorization: Bearer secret\r\n\r\n";
        assert_eq!(extract_bearer_token(mixed), None);
    }
}
