//! Deterministic Monitor Snapshot Export formatters (`JSON` and `Markdown`).

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

fn write_line_args(out: &mut String, args: std::fmt::Arguments<'_>) {
    if std::fmt::Write::write_fmt(out, args).is_ok() {
        out.push('\n');
    }
}

macro_rules! push_line {
    ($out:expr, $($arg:tt)*) => {
        write_line_args($out, format_args!($($arg)*))
    };
}

use crate::error::MonitorError;
use crate::hardware::SmartPredictiveReport;
use crate::health::{HealthGrade, SystemHealthScore};
use crate::resources::{CoreClusterKind, MemoryComposition, ResourceSnapshot, TopProcessEntry};
use crate::sensors::{DeepSensorsSnapshot, ThermalThrottleState};

/// Maximum number of top processes serialized into an exported monitor snapshot.
pub const EXPORT_TOP_PROCESS_LIMIT: usize = 30;

/// Supported output formats for Monitor snapshot exports.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum MonitorExportFormat {
    /// Structured pretty-printed JSON payload.
    #[default]
    Json,
    /// Human-readable GitHub-flavored Markdown report.
    Markdown,
}

impl MonitorExportFormat {
    /// Preferred file extension without leading dot.
    #[must_use]
    pub const fn extension(self) -> &'static str {
        match self {
            Self::Json => "json",
            Self::Markdown => "md",
        }
    }

    /// Short display label.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Json => "JSON",
            Self::Markdown => "Markdown",
        }
    }
}

/// Complete host telemetry bundle formatted by [`format_monitor_snapshot_json`] and
/// [`format_monitor_snapshot_markdown`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MonitorSnapshotExport {
    /// UTC timestamp when the export was assembled.
    #[serde(default = "Utc::now")]
    pub exported_at: DateTime<Utc>,
    /// Composite 0–100 system health score and warnings.
    pub health: SystemHealthScore,
    /// CPU, memory, disk, network, and top process telemetry.
    pub resources: ResourceSnapshot,
    /// Deep platform sensor snapshot (fans, GPUs, Apple Silicon, PSI, thermal throttling).
    #[serde(default)]
    pub deep_sensors: Option<DeepSensorsSnapshot>,
    /// Predictive S.M.A.R.T. drive reports.
    #[serde(default)]
    pub smart_reports: Vec<SmartPredictiveReport>,
}

/// Formats a [`MonitorSnapshotExport`] as deterministic pretty-printed JSON,
/// capping `resources.top_processes` at [`EXPORT_TOP_PROCESS_LIMIT`] (`30`) entries.
pub fn format_monitor_snapshot_json(
    snapshot: &MonitorSnapshotExport,
) -> Result<String, MonitorError> {
    let mut normalized = snapshot.clone();
    normalized
        .resources
        .top_processes
        .truncate(EXPORT_TOP_PROCESS_LIMIT);
    normalized
        .resources
        .process_energy
        .truncate(EXPORT_TOP_PROCESS_LIMIT);
    Ok(serde_json::to_string_pretty(&normalized)?)
}

/// Formats a [`MonitorSnapshotExport`] into the requested [`MonitorExportFormat`].
pub fn format_monitor_snapshot(
    snapshot: &MonitorSnapshotExport,
    format: MonitorExportFormat,
) -> Result<String, MonitorError> {
    match format {
        MonitorExportFormat::Json => format_monitor_snapshot_json(snapshot),
        MonitorExportFormat::Markdown => Ok(format_monitor_snapshot_markdown(snapshot)),
    }
}

fn md_cell(raw: &str) -> String {
    raw.replace('|', "\\|")
        .replace(['\r', '\n'], " ")
        .trim()
        .to_string()
}

fn format_bytes(bytes: u64) -> String {
    const KIB: f64 = 1024.0;
    const MIB: f64 = KIB * 1024.0;
    const GIB: f64 = MIB * 1024.0;
    const TIB: f64 = GIB * 1024.0;

    let b = bytes as f64;
    if b >= TIB {
        format!("{:.2} TiB", b / TIB)
    } else if b >= GIB {
        format!("{:.2} GiB", b / GIB)
    } else if b >= MIB {
        format!("{:.1} MiB", b / MIB)
    } else if b >= KIB {
        format!("{:.1} KiB", b / KIB)
    } else {
        format!("{bytes} B")
    }
}

fn format_rate(bytes_per_sec: f64) -> String {
    if !bytes_per_sec.is_finite() || bytes_per_sec <= 0.0 {
        return "0 B/s".to_string();
    }
    const KIB: f64 = 1024.0;
    const MIB: f64 = KIB * 1024.0;
    const GIB: f64 = MIB * 1024.0;
    if bytes_per_sec >= GIB {
        format!("{:.2} GiB/s", bytes_per_sec / GIB)
    } else if bytes_per_sec >= MIB {
        format!("{:.2} MiB/s", bytes_per_sec / MIB)
    } else if bytes_per_sec >= KIB {
        format!("{:.1} KiB/s", bytes_per_sec / KIB)
    } else {
        format!("{bytes_per_sec:.0} B/s")
    }
}

fn grade_label(grade: HealthGrade) -> &'static str {
    match grade {
        HealthGrade::Healthy => "Healthy",
        HealthGrade::Fair => "Fair",
        HealthGrade::Warning => "Warning",
        HealthGrade::Critical => "Critical",
    }
}

fn throttle_label(state: ThermalThrottleState) -> &'static str {
    match state {
        ThermalThrottleState::Nominal => "Nominal",
        ThermalThrottleState::Fair => "Fair",
        ThermalThrottleState::Serious => "Serious",
        ThermalThrottleState::Critical => "Critical",
        ThermalThrottleState::Unknown => "Unknown",
    }
}

fn append_health_section(out: &mut String, health: &SystemHealthScore) {
    push_line!(out, "## Health Score\n");
    push_line!(
        out,
        "- **Score**: {}/100 ({})",
        health.score,
        grade_label(health.grade)
    );
    if let Some(backup) = &health.backup_readiness {
        let age = backup
            .freshest_backup_age_hours
            .map(|h| format!("{h}h ago"))
            .unwrap_or_else(|| "n/a".to_string());
        push_line!(
            out,
            "- **Backup Readiness**: {}/100 (detected: {}, freshest: {age})",
            backup.readiness_score,
            backup.backup_detected
        );
    }
    if !health.factors.is_empty() {
        out.push('\n');
        out.push_str("| Factor | Score | Status | Detail |\n");
        out.push_str("| :--- | :---: | :--- | :--- |\n");
        for factor in &health.factors {
            push_line!(
                out,
                "| {} | {}/{} | {} | {} |",
                md_cell(&factor.name),
                factor.score,
                factor.max_score,
                grade_label(factor.status),
                md_cell(&factor.detail),
            );
        }
    }
    if !health.warnings.is_empty() {
        out.push_str("\n### Health Warnings\n\n");
        for warning in &health.warnings {
            push_line!(out, "- {}", warning.replace('\n', " "));
        }
    }
    out.push('\n');
}

fn append_cpu_memory_section(out: &mut String, res: &ResourceSnapshot) {
    out.push_str("## CPU & Memory\n\n");
    push_line!(out, "- **CPU Total**: {:.1}%", res.cpu_total_percent);
    push_line!(
        out,
        "- **Load Average (1m / 5m / 15m)**: {:.2} / {:.2} / {:.2}",
        res.load_avg[0],
        res.load_avg[1],
        res.load_avg[2]
    );
    push_line!(
        out,
        "- **Logical Cores**: {}",
        res.cpu_per_core.len().max(res.cpu_core_clusters.len())
    );
    if !res.cpu_core_clusters.is_empty() {
        let p_count = res
            .cpu_core_clusters
            .iter()
            .filter(|c| **c == CoreClusterKind::Performance)
            .count();
        let e_count = res
            .cpu_core_clusters
            .iter()
            .filter(|c| **c == CoreClusterKind::Efficiency)
            .count();
        let s_count = res
            .cpu_core_clusters
            .iter()
            .filter(|c| **c == CoreClusterKind::Standard)
            .count();
        push_line!(
            out,
            "- **Core Clusters**: {}P / {}E / {} Standard",
            p_count,
            e_count,
            s_count
        );
    }
    if let Some(temp) = res.cpu_temp_celsius {
        push_line!(out, "- **CPU Temperature**: {:.1} C", temp);
    }
    if let Some(gpu_temp) = res.gpu_temp_celsius {
        push_line!(out, "- **GPU Temperature**: {:.1} C", gpu_temp);
    }
    if let Some(gpu_usage) = res.gpu_usage_percent {
        push_line!(out, "- **GPU Usage**: {:.1}%", gpu_usage);
    }

    push_line!(
        out,
        "- **RAM**: {} used / {} total ({} available)",
        format_bytes(res.mem_used_bytes),
        format_bytes(res.mem_total_bytes),
        format_bytes(res.mem_available_bytes),
    );
    push_line!(
        out,
        "- **Swap**: {} used / {} total",
        format_bytes(res.swap_used_bytes),
        format_bytes(res.swap_total_bytes),
    );

    if let Some(comp) = &res.memory_composition {
        append_memory_composition(out, comp);
    }
    out.push('\n');
}

fn append_memory_composition(out: &mut String, comp: &MemoryComposition) {
    out.push_str("\n### Memory Composition\n\n");
    out.push_str("| Segment | Bytes | Size |\n");
    out.push_str("| :--- | ---: | ---: |\n");
    let rows = [
        ("Active", comp.active_bytes),
        ("Wired", comp.wired_bytes),
        ("Compressed", comp.compressed_bytes),
        ("Cached (Reclaimable)", comp.cached_reclaimable_bytes),
        ("Free", comp.free_bytes),
        ("Swap Used", comp.swap_used_bytes),
        ("Swap Total", comp.swap_total_bytes),
    ];
    for (label, value) in rows {
        push_line!(out, "| {label} | {value} | {} |", format_bytes(value));
    }
}

fn append_disks_network_section(out: &mut String, res: &ResourceSnapshot) {
    out.push_str("## Disks & Network\n\n");
    push_line!(
        out,
        "- **Network Throughput**: RX {} / TX {}",
        format_rate(res.net_rx_bytes_per_sec),
        format_rate(res.net_tx_bytes_per_sec)
    );
    push_line!(
        out,
        "- **Network Totals**: RX {} / TX {}\n",
        format_bytes(res.net_total_rx_bytes),
        format_bytes(res.net_total_tx_bytes)
    );

    if res.disks.is_empty() {
        out.push_str("_No mounted disks reported._\n\n");
        return;
    }

    out.push_str("| Device | Mount | Used / Total | Available | Read | Write |\n");
    out.push_str("| :--- | :--- | ---: | ---: | ---: | ---: |\n");
    for disk in &res.disks {
        let used = disk.total_bytes.saturating_sub(disk.available_bytes);
        push_line!(
            out,
            "| {} | {} | {} / {} | {} | {} | {} |",
            md_cell(&disk.name),
            md_cell(&disk.mount_point.to_string_lossy()),
            format_bytes(used),
            format_bytes(disk.total_bytes),
            format_bytes(disk.available_bytes),
            format_rate(disk.read_bytes_per_sec),
            format_rate(disk.write_bytes_per_sec),
        );
    }
    out.push('\n');
}

fn append_processes_section(out: &mut String, procs: &[TopProcessEntry]) {
    let count = procs.len().min(EXPORT_TOP_PROCESS_LIMIT);
    push_line!(out, "## Top Processes (showing {count})\n");
    if count == 0 {
        out.push_str("_No processes captured in snapshot._\n\n");
        return;
    }
    out.push_str(
        "| PID | PPID | Name | CPU % | Memory | Disk Read | Disk Write | Net | Energy |\n",
    );
    out.push_str("| ---: | ---: | :--- | ---: | ---: | ---: | ---: | ---: | ---: |\n");
    for proc_entry in procs.iter().take(EXPORT_TOP_PROCESS_LIMIT) {
        let ppid = proc_entry
            .ppid
            .map(|v| v.to_string())
            .unwrap_or_else(|| "-".to_string());
        let net = proc_entry
            .network_bytes_per_sec
            .map(format_rate)
            .unwrap_or_else(|| "-".to_string());
        let energy = proc_entry
            .energy_impact_score
            .map(|e| format!("{e:.1}"))
            .unwrap_or_else(|| "-".to_string());
        push_line!(
            out,
            "| {} | {} | {} | {:.1}% | {} | {} | {} | {} | {} |",
            proc_entry.pid,
            ppid,
            md_cell(&proc_entry.name),
            proc_entry.cpu_percent,
            format_bytes(proc_entry.mem_bytes),
            format_rate(proc_entry.disk_read_bytes_per_sec),
            format_rate(proc_entry.disk_write_bytes_per_sec),
            net,
            energy,
        );
    }
    out.push('\n');
}

fn append_smart_section(out: &mut String, reports: &[SmartPredictiveReport]) {
    out.push_str("## Storage S.M.A.R.T. Health\n\n");
    if reports.is_empty() {
        out.push_str("_No S.M.A.R.T. reports available._\n\n");
        return;
    }
    out.push_str(
        "| Device | Model | Protocol | Grade | Temp | Wear | Power-On | Written | Image First |\n",
    );
    out.push_str("| :--- | :--- | :--- | :--- | ---: | ---: | ---: | ---: | :---: |\n");
    for report in reports {
        let temp = report
            .temperature_c
            .map(|t| format!("{t} C"))
            .unwrap_or_else(|| "-".to_string());
        let wear = report
            .wear_percent
            .map(|w| format!("{w}%"))
            .unwrap_or_else(|| "-".to_string());
        let poh = report
            .power_on_hours
            .map(|h| format!("{h}h"))
            .unwrap_or_else(|| "-".to_string());
        let written = report
            .data_units_written_tb
            .map(|tb| format!("{tb:.2} TB"))
            .unwrap_or_else(|| "-".to_string());
        push_line!(
            out,
            "| {} | {} | {:?} | {:?} | {} | {} | {} | {} | {} |",
            md_cell(&report.device_id),
            md_cell(&report.model),
            report.protocol,
            report.grade,
            temp,
            wear,
            poh,
            written,
            if report.recommend_image_first {
                "Yes"
            } else {
                "No"
            },
        );
    }
    for report in reports {
        if !report.reasons.is_empty() {
            push_line!(
                out,
                "- `{}` notes: {}",
                md_cell(&report.device_id),
                report.reasons.join("; ")
            );
        }
    }
    out.push('\n');
}

fn append_deep_sensors_section(out: &mut String, deep: Option<&DeepSensorsSnapshot>) {
    out.push_str("## Deep Sensors, GPUs & Fans\n\n");
    let Some(ds) = deep else {
        out.push_str("_Deep sensors not sampled._\n\n");
        return;
    };

    push_line!(out, "- **Platform**: {}", md_cell(&ds.platform));
    push_line!(
        out,
        "- **Thermal Throttling**: {}",
        throttle_label(ds.thermal_throttle)
    );
    push_line!(out, "- **Fanless Hint**: {}", ds.fanless_hint);

    if !ds.fans.is_empty() {
        out.push_str("\n### Fans\n\n");
        out.push_str("| Label | RPM | Min | Max | Target | Duty % |\n");
        out.push_str("| :--- | ---: | ---: | ---: | ---: | ---: |\n");
        for fan in &ds.fans {
            let min = fan
                .min_rpm
                .map(|v| v.to_string())
                .unwrap_or_else(|| "-".to_string());
            let max = fan
                .max_rpm
                .map(|v| v.to_string())
                .unwrap_or_else(|| "-".to_string());
            let target = fan
                .target_rpm
                .map(|v| v.to_string())
                .unwrap_or_else(|| "-".to_string());
            let pct = fan
                .percent
                .map(|p| format!("{p:.0}%"))
                .unwrap_or_else(|| "-".to_string());
            push_line!(
                out,
                "| {} | {} | {} | {} | {} | {} |",
                md_cell(&fan.label),
                fan.rpm,
                min,
                max,
                target,
                pct,
            );
        }
    } else if ds.fanless_hint {
        out.push_str("\n_Fanless device detected (0 cooling fans installed)._\n");
    }

    if !ds.gpus.is_empty() {
        out.push_str("\n### GPUs\n\n");
        out.push_str(
            "| Card | Vendor | Busy % | VRAM | Temp | Power | Fan | Clocks (Core / Mem) |\n",
        );
        out.push_str("| :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: |\n");
        for gpu in &ds.gpus {
            let busy = gpu
                .busy_percent
                .map(|b| format!("{b:.1}%"))
                .unwrap_or_else(|| "-".to_string());
            let vram = match (gpu.vram_used_bytes, gpu.vram_total_bytes) {
                (Some(used), Some(total)) => {
                    format!("{} / {}", format_bytes(used), format_bytes(total))
                }
                (Some(used), None) => format_bytes(used),
                (None, Some(total)) => format!("- / {}", format_bytes(total)),
                (None, None) => "-".to_string(),
            };
            let temp = gpu
                .temp_celsius
                .map(|t| format!("{t:.1} C"))
                .unwrap_or_else(|| "-".to_string());
            let power = gpu
                .power_watts
                .map(|w| format!("{w:.1} W"))
                .unwrap_or_else(|| "-".to_string());
            let fan = match (gpu.fan_rpm, gpu.fan_percent) {
                (Some(rpm), Some(pct)) => format!("{rpm} RPM ({pct}%)"),
                (Some(rpm), None) => format!("{rpm} RPM"),
                (None, Some(pct)) => format!("{pct}%"),
                (None, None) => "-".to_string(),
            };
            let clocks = match (gpu.core_clock_mhz, gpu.mem_clock_mhz) {
                (Some(c), Some(m)) => format!("{c} / {m} MHz"),
                (Some(c), None) => format!("{c} MHz / -"),
                (None, Some(m)) => format!("- / {m} MHz"),
                (None, None) => "-".to_string(),
            };
            push_line!(
                out,
                "| {} | {} | {} | {} | {} | {} | {} | {} |",
                md_cell(&gpu.card),
                md_cell(&gpu.vendor),
                busy,
                vram,
                temp,
                power,
                fan,
                clocks,
            );
        }
    }

    if let Some(apple) = &ds.apple_silicon {
        out.push_str("\n### Apple Silicon Sensors\n\n");
        if let Some(model) = &apple.soc_model {
            push_line!(out, "- **SoC**: {}", md_cell(model));
        }
        if let Some(p) = apple.package_power_watts {
            push_line!(out, "- **Package Power**: {p:.2} W");
        }
        if let Some(p) = apple.cpu_power_watts {
            push_line!(out, "- **CPU Power**: {p:.2} W");
        }
        if let Some(p) = apple.gpu_power_watts {
            push_line!(out, "- **GPU Power**: {p:.2} W");
        }
        if let Some(p) = apple.ane_power_watts {
            push_line!(out, "- **ANE Power**: {p:.2} W");
        }
        if let Some(lvl) = &apple.memory_pressure_level {
            push_line!(out, "- **Memory Pressure**: {}", md_cell(lvl));
        }
    }

    if let Some(psi) = &ds.linux_psi {
        out.push_str("\n### Linux Pressure Stall Information (PSI)\n\n");
        if let Some(cpu_some) = psi.cpu.as_ref().and_then(|c| c.some.as_ref()) {
            push_line!(
                out,
                "- **CPU some**: {:.2}% / {:.2}% / {:.2}% (10s/60s/300s)",
                cpu_some.avg10,
                cpu_some.avg60,
                cpu_some.avg300
            );
        }
        if let Some(io_some) = psi.io.as_ref().and_then(|c| c.some.as_ref()) {
            push_line!(
                out,
                "- **IO some**: {:.2}% / {:.2}% / {:.2}% (10s/60s/300s)",
                io_some.avg10,
                io_some.avg60,
                io_some.avg300
            );
        }
        if let Some(mem_some) = psi.memory.as_ref().and_then(|c| c.some.as_ref()) {
            push_line!(
                out,
                "- **Memory some**: {:.2}% / {:.2}% / {:.2}% (10s/60s/300s)",
                mem_some.avg10,
                mem_some.avg60,
                mem_some.avg300
            );
        }
    }

    if !ds.notes.is_empty() {
        out.push_str("\n### Sensor Notes\n\n");
        for note in &ds.notes {
            push_line!(out, "- {}", note.replace('\n', " "));
        }
    }
    out.push('\n');
}

/// Formats a [`MonitorSnapshotExport`] as deterministic GitHub-flavored Markdown.
#[must_use]
pub fn format_monitor_snapshot_markdown(snapshot: &MonitorSnapshotExport) -> String {
    let mut out = String::with_capacity(4096);
    out.push_str("# Broomie System Monitor Snapshot\n\n");
    push_line!(
        &mut out,
        "- **Exported At (UTC)**: {}",
        snapshot.exported_at.to_rfc3339()
    );
    push_line!(
        &mut out,
        "- **Captured At (UTC)**: {}\n",
        snapshot.resources.captured_at.to_rfc3339()
    );

    append_health_section(&mut out, &snapshot.health);
    append_cpu_memory_section(&mut out, &snapshot.resources);
    append_disks_network_section(&mut out, &snapshot.resources);
    append_processes_section(&mut out, &snapshot.resources.top_processes);
    append_smart_section(&mut out, &snapshot.smart_reports);
    append_deep_sensors_section(&mut out, snapshot.deep_sensors.as_ref());

    out
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use chrono::TimeZone;

    use super::*;
    use crate::hardware::{SmartHealthGrade, SmartProtocol};
    use crate::health::{HealthFactor, HealthGrade};
    use crate::resources::DiskStats;
    use crate::sensors::{FanSensorReading, GpuDeviceTelemetry};

    fn sample_export(proc_count: usize) -> MonitorSnapshotExport {
        let ts = Utc.with_ymd_and_hms(2026, 5, 1, 12, 0, 0).unwrap();
        let top_processes = (0..proc_count)
            .map(|i| TopProcessEntry {
                pid: 1000 + i as u32,
                name: format!("worker|{i}"),
                cpu_percent: 20.0 - (i as f32 * 0.25),
                mem_bytes: (512 + i as u64) * 1024 * 1024,
                disk_write_bytes_per_sec: (i as f64 + 1.0) * 1024.0,
                energy_impact_score: Some(12.5),
                ppid: Some(1),
                disk_read_bytes_per_sec: (i as f64 + 2.0) * 512.0,
                network_bytes_per_sec: Some(4096.0),
            })
            .collect();

        MonitorSnapshotExport {
            exported_at: ts,
            health: SystemHealthScore {
                score: 88,
                grade: HealthGrade::Healthy,
                factors: vec![HealthFactor {
                    name: "CPU".to_string(),
                    score: 23,
                    max_score: 25,
                    status: HealthGrade::Healthy,
                    detail: "18.5% used".to_string(),
                }],
                warnings: vec!["Fan RPM elevated under load".to_string()],
                backup_readiness: None,
            },
            resources: ResourceSnapshot {
                captured_at: ts,
                cpu_total_percent: 18.5,
                cpu_per_core: vec![20.0, 17.0],
                load_avg: [1.25, 1.10, 0.95],
                mem_total_bytes: 32 * 1024 * 1024 * 1024,
                mem_used_bytes: 16 * 1024 * 1024 * 1024,
                mem_available_bytes: 16 * 1024 * 1024 * 1024,
                swap_total_bytes: 4 * 1024 * 1024 * 1024,
                swap_used_bytes: 256 * 1024 * 1024,
                net_rx_bytes_per_sec: 150_000.0,
                net_tx_bytes_per_sec: 45_000.0,
                net_total_rx_bytes: 1024 * 1024 * 100,
                net_total_tx_bytes: 1024 * 1024 * 40,
                disks: vec![DiskStats {
                    name: "nvme0n1p1".to_string(),
                    mount_point: PathBuf::from("/"),
                    total_bytes: 1000 * 1024 * 1024 * 1024,
                    available_bytes: 450 * 1024 * 1024 * 1024,
                    read_bytes_per_sec: 12_000_000.0,
                    write_bytes_per_sec: 4_500_000.0,
                }],
                top_processes,
                process_energy: Vec::new(),
                cpu_temp_celsius: Some(58.2),
                gpu_temp_celsius: Some(52.0),
                gpu_usage_percent: Some(34.0),
                memory_composition: Some(MemoryComposition {
                    active_bytes: 10 * 1024 * 1024 * 1024,
                    wired_bytes: 3 * 1024 * 1024 * 1024,
                    compressed_bytes: 512 * 1024 * 1024,
                    cached_reclaimable_bytes: 8 * 1024 * 1024 * 1024,
                    free_bytes: 10_500_000_000,
                    swap_used_bytes: 256 * 1024 * 1024,
                    swap_total_bytes: 4 * 1024 * 1024 * 1024,
                    ..Default::default()
                }),
                cpu_core_clusters: vec![CoreClusterKind::Performance, CoreClusterKind::Efficiency],
                hardware_spec: None,
            },
            deep_sensors: Some(DeepSensorsSnapshot {
                captured_at: ts,
                platform: "linux".to_string(),
                apple_silicon: None,
                linux_psi: None,
                gpus: vec![GpuDeviceTelemetry {
                    card: "card0".to_string(),
                    vendor: "AMD".to_string(),
                    busy_percent: Some(34.0),
                    vram_used_bytes: Some(2 * 1024 * 1024 * 1024),
                    vram_total_bytes: Some(16 * 1024 * 1024 * 1024),
                    temp_celsius: Some(52.0),
                    fan_percent: Some(40),
                    fan_rpm: Some(1450),
                    core_clock_mhz: Some(2100),
                    mem_clock_mhz: Some(1000),
                    power_watts: Some(85.5),
                }],
                process_gpu_usage: Vec::new(),
                npu: None,
                notes: Vec::new(),
                fans: vec![FanSensorReading {
                    label: "Chassis Fan 1".to_string(),
                    rpm: 1200,
                    min_rpm: Some(400),
                    max_rpm: Some(3200),
                    target_rpm: Some(1250),
                    percent: Some(28.5),
                }],
                thermal_throttle: ThermalThrottleState::Nominal,
                fanless_hint: false,
            }),
            smart_reports: vec![SmartPredictiveReport {
                device_id: "/dev/nvme0".to_string(),
                model: "WD Black SN850X".to_string(),
                protocol: SmartProtocol::Nvme,
                grade: SmartHealthGrade::Healthy,
                temperature_c: Some(41),
                wear_percent: Some(4),
                power_on_hours: Some(1200),
                data_units_written_tb: Some(18.5),
                recommend_image_first: false,
                ..Default::default()
            }],
        }
    }

    #[test]
    fn json_export_is_deterministic_and_caps_top_30_processes() {
        let export = sample_export(45);
        let a = format_monitor_snapshot_json(&export).expect("json format");
        let b = format_monitor_snapshot_json(&export).expect("json format");
        assert_eq!(a, b);

        let decoded: MonitorSnapshotExport = serde_json::from_str(&a).expect("round-trip decode");
        assert_eq!(decoded.resources.top_processes.len(), 30);
        assert_eq!(decoded.health.score, 88);
        assert_eq!(decoded.deep_sensors.as_ref().unwrap().fans[0].rpm, 1200);
    }

    #[test]
    fn markdown_export_includes_all_sections_escapes_pipes_and_caps_top_30() {
        let export = sample_export(42);
        let md = format_monitor_snapshot_markdown(&export);
        assert!(md.contains("# Broomie System Monitor Snapshot"));
        assert!(md.contains("## Health Score"));
        assert!(md.contains("88/100 (Healthy)"));
        assert!(md.contains("## CPU & Memory"));
        assert!(md.contains("1P / 1E / 0 Standard"));
        assert!(md.contains("### Memory Composition"));
        assert!(md.contains("Cached (Reclaimable)"));
        assert!(md.contains("## Disks & Network"));
        assert!(md.contains("## Top Processes (showing 30)"));
        assert!(md.contains("worker\\|0"));
        assert!(!md.contains("worker\\|35"));
        assert!(md.contains("## Storage S.M.A.R.T. Health"));
        assert!(md.contains("WD Black SN850X"));
        assert!(md.contains("## Deep Sensors, GPUs & Fans"));
        assert!(md.contains("Thermal Throttling**: Nominal"));
        assert!(md.contains("Chassis Fan 1"));
        assert!(md.contains("1450 RPM (40%)"));
        assert!(md.contains("2100 / 1000 MHz"));
        assert_eq!(md, format_monitor_snapshot_markdown(&export));
    }
}
