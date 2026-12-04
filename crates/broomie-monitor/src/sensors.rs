//! Deep platform sensors: rootless Apple Silicon telemetry, Linux PSI pressure stalls,
//! and DRM/sysfs GPU VRAM + per-process fdinfo usage.

#[cfg(target_os = "linux")]
use std::collections::HashMap;
#[cfg(any(target_os = "macos", target_os = "windows"))]
use std::time::Duration;
#[cfg(target_os = "macos")]
use std::time::Instant;

use broomie_platform::ProcessInspector;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

#[cfg(any(target_os = "macos", target_os = "windows"))]
use crate::cmd::run_command_bounded;

#[cfg(any(target_os = "macos", target_os = "windows"))]
const SENSORS_TOTAL_BUDGET: Duration = Duration::from_millis(1200);
#[cfg(any(target_os = "macos", target_os = "windows"))]
const SENSORS_MAX_CMD_BYTES: u64 = 1024 * 1024;
#[cfg(target_os = "linux")]
const MAX_FDINFO_PIDS: usize = 64;
#[cfg(target_os = "linux")]
const MAX_FDINFO_FDS_PER_PID: usize = 64;

/// Named thermal zone or sensor reading in degrees Celsius.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ThermalSensorReading {
    /// Human-readable sensor or thermal zone label.
    pub label: String,
    /// Temperature reading in degrees Celsius.
    pub celsius: f32,
}

/// Rootless Apple Silicon power, thermal, memory-pressure, and NVMe telemetry.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct AppleSiliconSensors {
    /// SoC model string (e.g. `Apple M3 Pro`).
    pub soc_model: Option<String>,
    /// CPU package/cluster power draw in Watts, when exposed rootlessly.
    pub cpu_power_watts: Option<f32>,
    /// GPU power draw in Watts, when exposed rootlessly.
    pub gpu_power_watts: Option<f32>,
    /// Apple Neural Engine (ANE) power draw in Watts, when exposed rootlessly.
    pub ane_power_watts: Option<f32>,
    /// Combined SoC package power draw in Watts, when exposed rootlessly.
    pub package_power_watts: Option<f32>,
    /// CPU die/cluster temperature in degrees Celsius.
    pub cpu_temp_celsius: Option<f32>,
    /// GPU temperature in degrees Celsius.
    pub gpu_temp_celsius: Option<f32>,
    /// Normalized macOS memory pressure level (`normal`, `warn`, `critical`).
    pub memory_pressure_level: Option<String>,
    /// System-wide free memory percentage reported by `memory_pressure -Q`.
    pub memory_free_percent: Option<f32>,
    /// Internal NVMe controller/drive temperature in degrees Celsius.
    pub nvme_temp_celsius: Option<f32>,
    /// NVMe SMART percentage used (`0..=255`).
    pub nvme_percentage_used: Option<u8>,
    /// Additional rootlessly exposed thermal zone readings.
    pub thermal_zones: Vec<ThermalSensorReading>,
}

/// Single `some` or `full` line from a Linux `/proc/pressure/*` file.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PsiMetricLine {
    /// 10-second moving average stall percentage (`0.0..=100.0`).
    pub avg10: f32,
    /// 60-second moving average stall percentage (`0.0..=100.0`).
    pub avg60: f32,
    /// 300-second moving average stall percentage (`0.0..=100.0`).
    pub avg300: f32,
    /// Cumulative stall duration in microseconds.
    pub total_us: u64,
}

/// Linux Pressure Stall Information (`some` and `full`) for a single subsystem.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct PsiResourceMetrics {
    /// `some` stall metrics (at least one runnable task stalled).
    pub some: Option<PsiMetricLine>,
    /// `full` stall metrics (all non-idle tasks simultaneously stalled).
    pub full: Option<PsiMetricLine>,
}

/// Linux Pressure Stall Information across CPU, I/O, and memory subsystems.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct LinuxPsiMetrics {
    /// `/proc/pressure/cpu` metrics.
    pub cpu: Option<PsiResourceMetrics>,
    /// `/proc/pressure/io` metrics.
    pub io: Option<PsiResourceMetrics>,
    /// `/proc/pressure/memory` metrics.
    pub memory: Option<PsiResourceMetrics>,
}

/// Device-level GPU utilization, VRAM capacity/usage, and thermal telemetry.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GpuDeviceTelemetry {
    /// DRM card name or device identifier (e.g. `card0`).
    pub card: String,
    /// Normalized GPU vendor or PCI vendor ID.
    pub vendor: String,
    /// GPU busy percentage (`0.0..=100.0`), if exposed by driver.
    pub busy_percent: Option<f32>,
    /// Used dedicated VRAM in bytes, if exposed.
    pub vram_used_bytes: Option<u64>,
    /// Total dedicated VRAM in bytes, if exposed.
    pub vram_total_bytes: Option<u64>,
    /// GPU junction/edge temperature in degrees Celsius, if exposed.
    pub temp_celsius: Option<f32>,
}

/// Per-process GPU engine busyness and memory usage from DRM `fdinfo`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcessGpuUsage {
    /// Process identifier.
    pub pid: u32,
    /// Executable or process name.
    pub process_name: String,
    /// DRM kernel driver name (e.g. `amdgpu`, `i915`, `xe`).
    pub driver: String,
    /// Primary busy DRM engine (e.g. `gfx`, `render`, `compute`).
    pub engine: String,
    /// Cumulative GPU engine busy time in nanoseconds.
    pub busy_ns: u64,
    /// Attributed dedicated VRAM usage in bytes.
    pub vram_bytes: u64,
    /// Attributed GTT/shared GPU memory usage in bytes.
    pub gtt_bytes: u64,
}

/// Parsed fields from a single Linux `/proc/<pid>/fdinfo/<fd>` DRM file descriptor.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParsedDrmFdinfo {
    /// DRM driver name (`drm-driver:`).
    pub driver: String,
    /// Primary active engine name extracted from `drm-engine-*:`.
    pub engine: String,
    /// Total engine busy time across engines in nanoseconds.
    pub busy_ns: u64,
    /// Dedicated VRAM bytes (`drm-resident-vram*` or `drm-memory-vram*`).
    pub vram_bytes: u64,
    /// GTT/system GPU memory bytes (`drm-resident-gtt*` or `drm-memory-gtt*`).
    pub gtt_bytes: u64,
}

/// Combined platform deep-sensor telemetry snapshot.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DeepSensorsSnapshot {
    /// UTC capture timestamp.
    pub captured_at: DateTime<Utc>,
    /// Host operating system identifier (`linux`, `macos`, `windows`, etc.).
    pub platform: String,
    /// Apple Silicon rootless sensor summary (populated on macOS).
    pub apple_silicon: Option<AppleSiliconSensors>,
    /// Linux Pressure Stall Information (populated on Linux).
    pub linux_psi: Option<LinuxPsiMetrics>,
    /// Detected GPU device telemetry.
    pub gpus: Vec<GpuDeviceTelemetry>,
    /// Per-process GPU engine & VRAM usage (populated on Linux DRM `fdinfo`).
    pub process_gpu_usage: Vec<ProcessGpuUsage>,
    /// Diagnostic notes about unavailable or partial probes.
    pub notes: Vec<String>,
}

fn parse_psi_line(tokens: &[&str]) -> Option<PsiMetricLine> {
    let mut avg10: Option<f32> = None;
    let mut avg60: Option<f32> = None;
    let mut avg300: Option<f32> = None;
    let mut total_us: Option<u64> = None;

    for tok in tokens {
        if let Some(v) = tok
            .strip_prefix("avg10=")
            .and_then(|s| s.parse::<f32>().ok())
            && v.is_finite()
        {
            avg10 = Some(v);
        } else if let Some(v) = tok
            .strip_prefix("avg60=")
            .and_then(|s| s.parse::<f32>().ok())
            && v.is_finite()
        {
            avg60 = Some(v);
        } else if let Some(v) = tok
            .strip_prefix("avg300=")
            .and_then(|s| s.parse::<f32>().ok())
            && v.is_finite()
        {
            avg300 = Some(v);
        } else if let Some(v) = tok
            .strip_prefix("total=")
            .and_then(|s| s.parse::<u64>().ok())
        {
            total_us = Some(v);
        }
    }

    Some(PsiMetricLine {
        avg10: avg10?,
        avg60: avg60?,
        avg300: avg300?,
        total_us: total_us?,
    })
}

/// Parses a Linux `/proc/pressure/{cpu,io,memory}` file into [`PsiResourceMetrics`].
pub fn parse_linux_psi_file(raw: &str) -> PsiResourceMetrics {
    let mut metrics = PsiResourceMetrics::default();
    for line in raw.lines() {
        let cols: Vec<&str> = line.split_whitespace().collect();
        let Some((kind, rest)) = cols.split_first() else {
            continue;
        };
        match *kind {
            "some" => metrics.some = parse_psi_line(rest),
            "full" => metrics.full = parse_psi_line(rest),
            _ => {}
        }
    }
    metrics
}

fn parse_drm_size_bytes(raw_val: &str) -> Option<u64> {
    let mut parts = raw_val.split_whitespace();
    let num_str = parts.next()?;
    let unit = parts.next().unwrap_or("B");

    let multiplier: u64 = if unit.eq_ignore_ascii_case("B") {
        1
    } else if unit.eq_ignore_ascii_case("KiB") || unit.eq_ignore_ascii_case("KB") {
        1024
    } else if unit.eq_ignore_ascii_case("MiB") || unit.eq_ignore_ascii_case("MB") {
        1024 * 1024
    } else if unit.eq_ignore_ascii_case("GiB") || unit.eq_ignore_ascii_case("GB") {
        1024 * 1024 * 1024
    } else {
        return None;
    };

    if let Ok(int_val) = num_str.parse::<u64>() {
        return Some(int_val.saturating_mul(multiplier));
    }
    let float_val = num_str.parse::<f64>().ok()?;
    if !float_val.is_finite() || float_val < 0.0 {
        return None;
    }
    Some((float_val * (multiplier as f64)).round() as u64)
}

fn parse_drm_engine_ns(raw_val: &str) -> Option<u64> {
    let mut parts = raw_val.split_whitespace();
    let num = parts.next()?.parse::<u64>().ok()?;
    let unit = parts.next().unwrap_or("ns");
    let mult: u64 = if unit.eq_ignore_ascii_case("ns") {
        1
    } else if unit.eq_ignore_ascii_case("us") {
        1_000
    } else if unit.eq_ignore_ascii_case("ms") {
        1_000_000
    } else if unit.eq_ignore_ascii_case("s") {
        1_000_000_000
    } else {
        return None;
    };
    Some(num.saturating_mul(mult))
}

/// Parses Linux `/proc/<pid>/fdinfo/<fd>` text for DRM driver, engine busy time, VRAM, and GTT.
pub fn parse_linux_fdinfo_drm(raw: &str) -> Option<ParsedDrmFdinfo> {
    let mut driver: Option<String> = None;
    let mut best_engine: Option<(String, u64)> = None;
    let mut total_busy_ns = 0u64;
    let mut mem_vram_bytes = 0u64;
    let mut resident_vram_bytes = 0u64;
    let mut mem_gtt_bytes = 0u64;
    let mut resident_gtt_bytes = 0u64;

    for line in raw.lines() {
        let Some((raw_key, raw_val)) = line.split_once(':') else {
            continue;
        };
        let key = raw_key.trim();
        let val = raw_val.trim();

        if key == "drm-driver" {
            if !val.is_empty() {
                driver = Some(val.to_string());
            }
        } else if let Some(engine_name) = key.strip_prefix("drm-engine-") {
            if let Some(ns) = parse_drm_engine_ns(val) {
                total_busy_ns = total_busy_ns.saturating_add(ns);
                let replace = match &best_engine {
                    None => true,
                    Some((_, best_ns)) => ns > *best_ns,
                };
                if replace {
                    best_engine = Some((engine_name.to_string(), ns));
                }
            }
        } else if key.starts_with("drm-resident-vram") {
            if let Some(bytes) = parse_drm_size_bytes(val) {
                resident_vram_bytes = resident_vram_bytes.saturating_add(bytes);
            }
        } else if key.starts_with("drm-memory-vram") {
            if let Some(bytes) = parse_drm_size_bytes(val) {
                mem_vram_bytes = mem_vram_bytes.saturating_add(bytes);
            }
        } else if key.starts_with("drm-resident-gtt") {
            if let Some(bytes) = parse_drm_size_bytes(val) {
                resident_gtt_bytes = resident_gtt_bytes.saturating_add(bytes);
            }
        } else if key.starts_with("drm-memory-gtt")
            && let Some(bytes) = parse_drm_size_bytes(val)
        {
            mem_gtt_bytes = mem_gtt_bytes.saturating_add(bytes);
        }
    }

    let driver = driver?;
    let engine = best_engine
        .map(|(name, _)| name)
        .unwrap_or_else(|| "unknown".to_string());
    let vram_bytes = if resident_vram_bytes > 0 {
        resident_vram_bytes
    } else {
        mem_vram_bytes
    };
    let gtt_bytes = if resident_gtt_bytes > 0 {
        resident_gtt_bytes
    } else {
        mem_gtt_bytes
    };

    Some(ParsedDrmFdinfo {
        driver,
        engine,
        busy_ns: total_busy_ns,
        vram_bytes,
        gtt_bytes,
    })
}

/// Parses macOS `memory_pressure -Q` output into `(level, free_percent)`.
pub fn parse_macos_memory_pressure(raw: &str) -> (Option<String>, Option<f32>) {
    let mut free_percent: Option<f32> = None;
    let mut explicit_level: Option<String> = None;

    for line in raw.lines() {
        let lower = line.to_ascii_lowercase();
        if free_percent.is_none()
            && lower.contains("memory free percentage")
            && let Some((_, rhs)) = line.rsplit_once(':')
        {
            let num_str: String = rhs
                .trim()
                .chars()
                .take_while(|c| c.is_ascii_digit() || *c == '.')
                .collect();
            if let Ok(pct) = num_str.parse::<f32>()
                && pct.is_finite()
            {
                free_percent = Some(pct.clamp(0.0, 100.0));
            }
        }

        if explicit_level.is_none() {
            for word in lower.split(|c: char| !c.is_ascii_alphanumeric()) {
                match word {
                    "critical" => {
                        explicit_level = Some("critical".to_string());
                        break;
                    }
                    "warn" | "warning" => {
                        explicit_level = Some("warn".to_string());
                        break;
                    }
                    "normal" => {
                        explicit_level = Some("normal".to_string());
                        break;
                    }
                    _ => {}
                }
            }
        }
    }

    let level = explicit_level.or_else(|| {
        free_percent.map(|pct| {
            if pct < 15.0 {
                "critical".to_string()
            } else if pct < 40.0 {
                "warn".to_string()
            } else {
                "normal".to_string()
            }
        })
    });

    (level, free_percent)
}

fn parse_first_f32_token(raw: &str) -> Option<f32> {
    let trimmed = raw.trim().trim_matches('"');
    let num_str: String = trimmed
        .chars()
        .take_while(|c| c.is_ascii_digit() || *c == '.' || *c == '-')
        .collect();
    if num_str.is_empty() || num_str == "-" {
        return None;
    }
    num_str.parse::<f32>().ok().filter(|v| v.is_finite())
}

fn normalize_nvme_temp_celsius(raw_val: f32) -> Option<f32> {
    if !raw_val.is_finite() || raw_val <= 0.0 {
        return None;
    }
    // IONVMeSMART reports Temperature in Kelvin (e.g. 308 K) or Celsius (e.g. 35 C).
    let celsius = if (200.0..=450.0).contains(&raw_val) {
        raw_val - 273.15
    } else if raw_val > 2000.0 && raw_val <= 150_000.0 {
        raw_val / 1000.0
    } else {
        raw_val
    };
    if (-50.0..=150.0).contains(&celsius) {
        Some((celsius * 100.0).round() / 100.0)
    } else {
        None
    }
}

fn normalize_sensor_temp_celsius(raw_val: f32) -> Option<f32> {
    if !raw_val.is_finite() {
        return None;
    }
    let celsius = if raw_val > 1000.0 {
        raw_val / 1000.0
    } else if raw_val > 200.0 {
        raw_val - 273.15
    } else {
        raw_val
    };
    if (-50.0..=150.0).contains(&celsius) {
        Some((celsius * 100.0).round() / 100.0)
    } else {
        None
    }
}

fn normalize_power_watts(key_lower: &str, val_str: &str) -> Option<f32> {
    let val = parse_first_f32_token(val_str)?;
    if val < 0.0 {
        return None;
    }
    let val_lower = val_str.to_ascii_lowercase();
    let watts = if key_lower.contains("mw") || val_lower.contains("mw") {
        val / 1000.0
    } else {
        val
    };
    Some(watts)
}

/// Parses rootless macOS `ioreg`, `sysctl`, and `memory_pressure -Q` outputs into [`AppleSiliconSensors`].
pub fn parse_macos_ioreg_apple_silicon(
    ioreg_raw: &str,
    soc_brand: Option<&str>,
    mem_pressure_raw: Option<&str>,
) -> AppleSiliconSensors {
    let mut sensors = AppleSiliconSensors {
        soc_model: soc_brand
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string),
        ..Default::default()
    };

    if let Some(mp_raw) = mem_pressure_raw {
        let (level, free_pct) = parse_macos_memory_pressure(mp_raw);
        sensors.memory_pressure_level = level;
        sensors.memory_free_percent = free_pct;
    }

    let mut current_node = String::new();
    let mut in_nvme_block = false;

    for line in ioreg_raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }

        if let Some(after_node) = trimmed.strip_prefix("+-o ") {
            let node_name = after_node
                .split('<')
                .next()
                .unwrap_or(after_node)
                .trim()
                .to_string();
            let node_lower = after_node.to_ascii_lowercase();
            in_nvme_block = node_lower.contains("nvme") || node_lower.contains("smart");
            current_node = node_name;
            continue;
        }

        let kv = trimmed.split_once('=').or_else(|| trimmed.split_once(':'));
        let Some((raw_key, raw_val)) = kv else {
            continue;
        };

        let key = raw_key.trim().trim_matches('"');
        let key_lower = key.to_ascii_lowercase();
        let val = raw_val.trim();

        if sensors.soc_model.is_none()
            && matches!(
                key_lower.as_str(),
                "chip-name" | "product-name" | "soc-model" | "soc_model" | "model"
            )
        {
            let cleaned = val.trim_matches('"').trim_matches('<').trim_matches('>');
            if !cleaned.is_empty() {
                sensors.soc_model = Some(cleaned.to_string());
            }
            continue;
        }

        if in_nvme_block {
            if key_lower == "temperature" {
                if let Some(num) = parse_first_f32_token(val)
                    && let Some(c) = normalize_nvme_temp_celsius(num)
                {
                    sensors.nvme_temp_celsius = Some(c);
                }
                continue;
            }
            if key_lower == "percentage used" || key_lower == "percentageused" {
                if let Some(num) = parse_first_f32_token(val) {
                    let clamped = num.round().clamp(0.0, 255.0) as u8;
                    sensors.nvme_percentage_used = Some(clamped);
                }
                continue;
            }
        }

        if key_lower.contains("cpu") && key_lower.contains("power") {
            if let Some(w) = normalize_power_watts(&key_lower, val) {
                sensors.cpu_power_watts = Some(w);
            }
            continue;
        }
        if key_lower.contains("gpu") && key_lower.contains("power") {
            if let Some(w) = normalize_power_watts(&key_lower, val) {
                sensors.gpu_power_watts = Some(w);
            }
            continue;
        }
        if key_lower.contains("ane") && key_lower.contains("power") {
            if let Some(w) = normalize_power_watts(&key_lower, val) {
                sensors.ane_power_watts = Some(w);
            }
            continue;
        }
        if (key_lower.contains("package") || key_lower.contains("combined"))
            && key_lower.contains("power")
        {
            if let Some(w) = normalize_power_watts(&key_lower, val) {
                sensors.package_power_watts = Some(w);
            }
            continue;
        }

        let is_temp_key = key_lower.contains("temp")
            || key_lower == "currentvalue"
            || key_lower == "current_value";
        if is_temp_key
            && let Some(num) = parse_first_f32_token(val)
            && let Some(celsius) = normalize_sensor_temp_celsius(num)
        {
            let label = if current_node.is_empty() {
                key.to_string()
            } else if key_lower == "temperature" || key_lower == "currentvalue" {
                current_node.clone()
            } else {
                format!("{current_node}:{key}")
            };
            let label_lower = label.to_ascii_lowercase();

            if (key_lower.contains("cpu")
                || key_lower.contains("die")
                || key_lower.contains("soc")
                || label_lower.contains("cpu")
                || label_lower.contains("pmgr"))
                && sensors.cpu_temp_celsius.is_none()
            {
                sensors.cpu_temp_celsius = Some(celsius);
            } else if (key_lower.contains("gpu") || label_lower.contains("gpu"))
                && sensors.gpu_temp_celsius.is_none()
            {
                sensors.gpu_temp_celsius = Some(celsius);
            }

            sensors
                .thermal_zones
                .push(ThermalSensorReading { label, celsius });
        }
    }

    sensors
}

/// Captures a bounded deep-sensor snapshot for the current host platform.
///
/// - **Linux**: Reads `/proc/pressure/{cpu,io,memory}`, `/sys/class/drm/card*`, and bounded
///   `/proc/<pid>/fdinfo/*` (top 64 processes, max 64 FDs per PID).
/// - **macOS**: Strictly rootless `sysctl`, `memory_pressure -Q`, and `ioreg` queries within a
///   1200ms total budget.
/// - **Windows**: Bounded non-blocking GPU/thermal query with graceful notes.
pub fn sample_deep_sensors(inspector: &dyn ProcessInspector) -> DeepSensorsSnapshot {
    let captured_at = Utc::now();
    let platform = std::env::consts::OS.to_string();

    #[cfg(target_os = "linux")]
    {
        sample_linux_deep_sensors(inspector, captured_at, platform)
    }

    #[cfg(target_os = "macos")]
    {
        let _ = inspector;
        sample_macos_deep_sensors(captured_at, platform)
    }

    #[cfg(target_os = "windows")]
    {
        let _ = inspector;
        sample_windows_deep_sensors(captured_at, platform)
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        let _ = inspector;
        DeepSensorsSnapshot {
            captured_at,
            platform,
            apple_silicon: None,
            linux_psi: None,
            gpus: Vec::new(),
            process_gpu_usage: Vec::new(),
            notes: vec!["Deep platform sensors are not implemented for this OS.".to_string()],
        }
    }
}

#[cfg(target_os = "linux")]
fn format_pci_vendor(raw_vendor: &str) -> String {
    let trimmed = raw_vendor.trim();
    if trimmed.eq_ignore_ascii_case("0x1002") {
        "AMD".to_string()
    } else if trimmed.eq_ignore_ascii_case("0x10de") {
        "NVIDIA".to_string()
    } else if trimmed.eq_ignore_ascii_case("0x8086") {
        "Intel".to_string()
    } else {
        trimmed.to_string()
    }
}

#[cfg(target_os = "linux")]
fn read_sysfs_u64(path: &std::path::Path) -> Option<u64> {
    std::fs::read_to_string(path)
        .ok()?
        .trim()
        .parse::<u64>()
        .ok()
}

#[cfg(target_os = "linux")]
fn read_sysfs_f32(path: &std::path::Path) -> Option<f32> {
    std::fs::read_to_string(path)
        .ok()?
        .trim()
        .parse::<f32>()
        .ok()
        .filter(|v| v.is_finite())
}

#[cfg(target_os = "linux")]
fn read_drm_hwmon_temp_celsius(device_dir: &std::path::Path) -> Option<f32> {
    let hwmon_root = device_dir.join("hwmon");
    let entries = std::fs::read_dir(hwmon_root).ok()?;
    for entry in entries.flatten() {
        let temp_path = entry.path().join("temp1_input");
        if let Some(millic) = read_sysfs_f32(&temp_path) {
            let c = millic / 1000.0;
            if (-50.0..=200.0).contains(&c) {
                return Some(c);
            }
        }
    }
    None
}

#[cfg(target_os = "linux")]
fn sample_linux_deep_sensors(
    inspector: &dyn ProcessInspector,
    captured_at: DateTime<Utc>,
    platform: String,
) -> DeepSensorsSnapshot {
    use std::fs;
    use std::path::Path;

    let mut notes = Vec::new();

    let cpu_psi = fs::read_to_string("/proc/pressure/cpu")
        .ok()
        .map(|s| parse_linux_psi_file(&s));
    let io_psi = fs::read_to_string("/proc/pressure/io")
        .ok()
        .map(|s| parse_linux_psi_file(&s));
    let memory_psi = fs::read_to_string("/proc/pressure/memory")
        .ok()
        .map(|s| parse_linux_psi_file(&s));

    let linux_psi = if cpu_psi.is_some() || io_psi.is_some() || memory_psi.is_some() {
        Some(LinuxPsiMetrics {
            cpu: cpu_psi,
            io: io_psi,
            memory: memory_psi,
        })
    } else {
        notes.push("Linux PSI metrics unavailable (/proc/pressure/* not readable).".to_string());
        None
    };

    let mut gpus = Vec::new();
    if let Ok(entries) = fs::read_dir("/sys/class/drm") {
        let mut cards: Vec<_> = entries
            .flatten()
            .filter_map(|entry| {
                let name = entry.file_name().to_string_lossy().into_owned();
                if name.starts_with("card") && !name.contains('-') {
                    Some((name, entry.path()))
                } else {
                    None
                }
            })
            .collect();
        cards.sort_by(|a, b| a.0.cmp(&b.0));

        for (card, card_path) in cards {
            let dev_dir = card_path.join("device");
            if !dev_dir.exists() {
                continue;
            }
            let vendor = fs::read_to_string(dev_dir.join("vendor"))
                .map(|s| format_pci_vendor(&s))
                .unwrap_or_else(|_| "Unknown".to_string());
            let busy_percent = read_sysfs_f32(&dev_dir.join("gpu_busy_percent"));
            let vram_used_bytes = read_sysfs_u64(&dev_dir.join("mem_info_vram_used"));
            let vram_total_bytes = read_sysfs_u64(&dev_dir.join("mem_info_vram_total"));
            let temp_celsius = read_drm_hwmon_temp_celsius(&dev_dir);

            gpus.push(GpuDeviceTelemetry {
                card,
                vendor,
                busy_percent,
                vram_used_bytes,
                vram_total_bytes,
                temp_celsius,
            });
        }
    }

    let mut process_gpu_usage = Vec::new();
    if let Ok(mut procs) = inspector.list_processes_light() {
        procs.sort_by(|a, b| {
            let score_a = a
                .memory_bytes
                .saturating_add((a.cpu_percent.max(0.0) * 1024.0) as u64);
            let score_b = b
                .memory_bytes
                .saturating_add((b.cpu_percent.max(0.0) * 1024.0) as u64);
            score_b.cmp(&score_a).then_with(|| a.pid.cmp(&b.pid))
        });
        procs.truncate(MAX_FDINFO_PIDS);

        let mut agg: HashMap<(u32, String), ProcessGpuUsage> = HashMap::new();
        for proc_info in procs {
            let fdinfo_dir = format!("/proc/{}/fdinfo", proc_info.pid);
            let Ok(fd_entries) = fs::read_dir(Path::new(&fdinfo_dir)) else {
                continue;
            };
            for entry in fd_entries.take(MAX_FDINFO_FDS_PER_PID).flatten() {
                let Ok(raw_fdinfo) = fs::read_to_string(entry.path()) else {
                    continue;
                };
                let Some(parsed) = parse_linux_fdinfo_drm(&raw_fdinfo) else {
                    continue;
                };
                if parsed.busy_ns == 0 && parsed.vram_bytes == 0 && parsed.gtt_bytes == 0 {
                    continue;
                }
                let key = (proc_info.pid, parsed.driver.clone());
                let acc = agg.entry(key).or_insert_with(|| ProcessGpuUsage {
                    pid: proc_info.pid,
                    process_name: proc_info.name.clone(),
                    driver: parsed.driver,
                    engine: parsed.engine.clone(),
                    busy_ns: 0,
                    vram_bytes: 0,
                    gtt_bytes: 0,
                });
                acc.busy_ns = acc.busy_ns.saturating_add(parsed.busy_ns);
                acc.vram_bytes = acc.vram_bytes.saturating_add(parsed.vram_bytes);
                acc.gtt_bytes = acc.gtt_bytes.saturating_add(parsed.gtt_bytes);
                if parsed.busy_ns > 0 && acc.engine == "unknown" {
                    acc.engine = parsed.engine;
                }
            }
        }
        process_gpu_usage = agg.into_values().collect();
        process_gpu_usage.sort_by(|a, b| {
            b.vram_bytes
                .cmp(&a.vram_bytes)
                .then_with(|| b.busy_ns.cmp(&a.busy_ns))
                .then_with(|| a.pid.cmp(&b.pid))
        });
    } else {
        notes.push("Process list unavailable for DRM fdinfo GPU attribution.".to_string());
    }

    DeepSensorsSnapshot {
        captured_at,
        platform,
        apple_silicon: None,
        linux_psi,
        gpus,
        process_gpu_usage,
        notes,
    }
}

#[cfg(target_os = "macos")]
fn remaining_budget(deadline: Instant) -> Option<Duration> {
    let rem = deadline.saturating_duration_since(Instant::now());
    if rem.is_zero() { None } else { Some(rem) }
}

#[cfg(target_os = "macos")]
fn sample_macos_deep_sensors(captured_at: DateTime<Utc>, platform: String) -> DeepSensorsSnapshot {
    let deadline = Instant::now() + SENSORS_TOTAL_BUDGET;
    let mut notes = Vec::new();

    let soc_brand = remaining_budget(deadline).and_then(|budget| {
        run_command_bounded(
            "sysctl",
            &["-n", "machdep.cpu.brand_string"],
            budget.min(Duration::from_millis(350)),
            4096,
        )
    });
    if soc_brand.is_none() {
        notes.push("sysctl machdep.cpu.brand_string unavailable or timed out.".to_string());
    }

    let mem_pressure = remaining_budget(deadline).and_then(|budget| {
        run_command_bounded(
            "memory_pressure",
            &["-Q"],
            budget.min(Duration::from_millis(400)),
            64 * 1024,
        )
    });
    if mem_pressure.is_none() {
        notes.push("memory_pressure -Q unavailable or timed out.".to_string());
    }

    let ioreg_arm = remaining_budget(deadline).and_then(|budget| {
        run_command_bounded(
            "ioreg",
            &["-rn", "AppleARMIODevice"],
            budget.min(Duration::from_millis(450)),
            SENSORS_MAX_CMD_BYTES,
        )
    });
    let ioreg_nvme = remaining_budget(deadline).and_then(|budget| {
        run_command_bounded(
            "ioreg",
            &["-rn", "IONVMeBlockStorageDevice"],
            budget.min(Duration::from_millis(450)),
            SENSORS_MAX_CMD_BYTES,
        )
    });

    let mut combined_ioreg = String::new();
    if let Some(ref arm) = ioreg_arm {
        combined_ioreg.push_str(arm);
        combined_ioreg.push('\n');
    }
    if let Some(ref nvme) = ioreg_nvme {
        combined_ioreg.push_str(nvme);
    }
    if combined_ioreg.is_empty() {
        notes.push("Rootless ioreg AppleARMIODevice/NVMe probes returned no data.".to_string());
    }

    let apple_silicon = parse_macos_ioreg_apple_silicon(
        &combined_ioreg,
        soc_brand.as_deref(),
        mem_pressure.as_deref(),
    );

    DeepSensorsSnapshot {
        captured_at,
        platform,
        apple_silicon: Some(apple_silicon),
        linux_psi: None,
        gpus: Vec::new(),
        process_gpu_usage: Vec::new(),
        notes,
    }
}

#[cfg(target_os = "windows")]
fn sample_windows_deep_sensors(
    captured_at: DateTime<Utc>,
    platform: String,
) -> DeepSensorsSnapshot {
    let mut notes = Vec::new();
    let mut gpus = Vec::new();

    let ps_cmd = "Get-CimInstance -ClassName Win32_VideoController -ErrorAction SilentlyContinue | Select-Object Name,AdapterRAM | ConvertTo-Json -Compress";
    if let Some(raw) = run_command_bounded(
        "powershell",
        &["-NoProfile", "-NonInteractive", "-Command", ps_cmd],
        SENSORS_TOTAL_BUDGET,
        SENSORS_MAX_CMD_BYTES,
    ) {
        if let Ok(val) = serde_json::from_str::<serde_json::Value>(raw.trim()) {
            let items: Vec<&serde_json::Map<String, serde_json::Value>> = match &val {
                serde_json::Value::Array(arr) => arr.iter().filter_map(|v| v.as_object()).collect(),
                serde_json::Value::Object(obj) => vec![obj],
                _ => Vec::new(),
            };
            for (idx, obj) in items.into_iter().enumerate() {
                let name = obj
                    .get("Name")
                    .and_then(|v| v.as_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .unwrap_or("GPU");
                let vram_total = obj.get("AdapterRAM").and_then(|v| v.as_u64());
                gpus.push(GpuDeviceTelemetry {
                    card: format!("gpu{idx}"),
                    vendor: name.to_string(),
                    busy_percent: None,
                    vram_used_bytes: None,
                    vram_total_bytes: vram_total,
                    temp_celsius: None,
                });
            }
        }
    } else {
        notes.push(
            "Windows GPU/thermal CIM probe timed out or unavailable; returning partial snapshot."
                .to_string(),
        );
    }

    if gpus.is_empty() && notes.is_empty() {
        notes.push("No Windows GPU telemetry entries reported.".to_string());
    }

    DeepSensorsSnapshot {
        captured_at,
        platform,
        apple_silicon: None,
        linux_psi: None,
        gpus,
        process_gpu_usage: Vec::new(),
        notes,
    }
}
