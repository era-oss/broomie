//! Opt-in OpenMetrics / Prometheus `/metrics` HTTP/1.1 read-only exporter (`v0.14.0`).
//!
//! Binds strictly on user opt-in and normalizes shorthand bind specs (`:9100`, `"9100"`)
//! to `127.0.0.1:9100` (never binding `0.0.0.0` implicitly).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::pin::pin;
use std::sync::Arc;
use std::task::Poll;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;
use tokio_util::sync::CancellationToken;

use crate::agents::AgentUsageReport;
use crate::error::MonitorError;
use crate::hardware::{HardwareHealthSnapshot, SmartHealthGrade, SmartPredictiveReport};
use crate::health::SystemHealthScore;
use crate::resources::ResourceSnapshot;
use crate::sensors::DeepSensorsSnapshot;

/// Hard cap on inbound HTTP/1.1 request bytes read on `/metrics` connections (`8 KiB`).
pub const MAX_PROMETHEUS_REQUEST_BYTES: usize = 8 * 1024;
const MAX_CONCURRENT_CONNECTIONS: usize = 32;
const CONNECTION_IO_TIMEOUT: Duration = Duration::from_secs(5);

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

    if let Some(sensors) = &snapshot.sensors
        && let Some(npu) = &sensors.npu
    {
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

async fn handle_prometheus_connection<F>(mut stream: TcpStream, state_fn: Arc<F>)
where
    F: Fn() -> PrometheusMetricsSnapshot + Send + Sync + 'static,
{
    let mut buf = Vec::with_capacity(1024);
    let mut chunk = [0u8; 1024];

    let read_result = tokio::time::timeout(CONNECTION_IO_TIMEOUT, async {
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
    })
    .await;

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

    let state_for_blocking = Arc::clone(&state_fn);
    let Ok(snapshot) = tokio::task::spawn_blocking(move || state_for_blocking()).await else {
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
    };
    let payload = render_prometheus_metrics(&snapshot);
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

/// Runs the foreground read-only Prometheus `/metrics` HTTP/1.1 server on an already-bound
/// [`TcpListener`] until `cancel` is triggered.
pub async fn serve_prometheus_metrics_on_listener<F>(
    listener: TcpListener,
    state_fn: F,
    cancel: CancellationToken,
) -> Result<(), MonitorError>
where
    F: Fn() -> PrometheusMetricsSnapshot + Send + Sync + 'static,
{
    let state_fn = Arc::new(state_fn);
    let permits = Arc::new(Semaphore::new(MAX_CONCURRENT_CONNECTIONS));

    loop {
        let accept_res = {
            let mut cancelled = pin!(cancel.cancelled());
            std::future::poll_fn(|cx| {
                if cancelled.as_mut().poll(cx).is_ready() {
                    return Poll::Ready(None);
                }
                match listener.poll_accept(cx) {
                    Poll::Ready(res) => Poll::Ready(Some(res)),
                    Poll::Pending => Poll::Pending,
                }
            })
            .await
        };

        let Some(accepted) = accept_res else {
            break;
        };

        match accepted {
            Ok((stream, _peer)) => {
                let Ok(permit) = Arc::clone(&permits).try_acquire_owned() else {
                    drop(stream);
                    continue;
                };
                let state = Arc::clone(&state_fn);
                tokio::spawn(async move {
                    let _permit = permit;
                    handle_prometheus_connection(stream, state).await;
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

    Ok(())
}

/// Binds `bind` and runs the foreground read-only Prometheus `/metrics` HTTP/1.1 server until
/// `cancel` is triggered.
pub async fn serve_prometheus_metrics<F>(
    bind: SocketAddr,
    state_fn: F,
    cancel: CancellationToken,
) -> Result<(), MonitorError>
where
    F: Fn() -> PrometheusMetricsSnapshot + Send + Sync + 'static,
{
    let listener = TcpListener::bind(bind).await?;
    serve_prometheus_metrics_on_listener(listener, state_fn, cancel).await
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
            let listener = TcpListener::bind("127.0.0.1:0").await?;
            let addr = listener.local_addr()?;
            let cancel = CancellationToken::new();
            let server_cancel = cancel.clone();

            let server = tokio::spawn(async move {
                serve_prometheus_metrics_on_listener(
                    listener,
                    || {
                        std::thread::sleep(std::time::Duration::from_millis(60));
                        PrometheusMetricsSnapshot::default()
                    },
                    server_cancel,
                )
                .await
            });

            let ticker = tokio::spawn(async {
                let start = std::time::Instant::now();
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
                start.elapsed()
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
            let elapsed = ticker.await?;
            assert!(elapsed < std::time::Duration::from_millis(55));
            cancel.cancel();
            drop(server.await);
            Ok::<(), Box<dyn std::error::Error>>(())
        })
    }
}
