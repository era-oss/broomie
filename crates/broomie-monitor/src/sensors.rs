//! Deep platform sensors: rootless Apple Silicon telemetry, Linux PSI pressure stalls,
//! and DRM/sysfs GPU VRAM + per-process fdinfo usage.

#[cfg(target_os = "linux")]
use std::collections::HashMap;
#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
use std::time::Duration;
#[cfg(target_os = "macos")]
use std::time::Instant;

use broomie_platform::ProcessInspector;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

pub use crate::resources::{
    EnergyImpactTier, ProcessEnergyImpact, ProcessEnergyInput, compute_process_energy_impacts,
};

#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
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

/// Cooling fan rotational speed and duty-cycle reading.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct FanSensorReading {
    /// Human-readable fan label (e.g. `CPU Fan`, `Chassis Fan 1`, `Left Fan`).
    pub label: String,
    /// Current measured rotational speed in RPM.
    pub rpm: u32,
    /// Minimum rated fan RPM, if exposed.
    #[serde(default)]
    pub min_rpm: Option<u32>,
    /// Maximum rated fan RPM, if exposed.
    #[serde(default)]
    pub max_rpm: Option<u32>,
    /// Target / desired fan RPM, if exposed.
    #[serde(default)]
    pub target_rpm: Option<u32>,
    /// Fan duty cycle or speed percentage (`0.0..=100.0`).
    #[serde(default)]
    pub percent: Option<f32>,
}

/// Platform thermal throttling pressure classification.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ThermalThrottleState {
    /// No thermal throttling active; operating within normal thermal headroom.
    Nominal,
    /// Light thermal mitigation / elevated fan target without hard frequency capping.
    Fair,
    /// Sustained thermal pressure; clock or power throttling active.
    Serious,
    /// Severe/critical thermal limit reached; emergency frequency reduction or shutdown risk.
    Critical,
    /// Platform did not report thermal pressure state.
    #[default]
    Unknown,
}

/// Device-level GPU utilization, VRAM capacity/usage, and thermal telemetry.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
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
    /// GPU fan duty cycle percentage (`0..=100`), if exposed.
    #[serde(default)]
    pub fan_percent: Option<u8>,
    /// GPU fan rotational speed in RPM, if exposed.
    #[serde(default)]
    pub fan_rpm: Option<u32>,
    /// Current GPU graphics/core clock frequency in MHz, if exposed.
    #[serde(default)]
    pub core_clock_mhz: Option<u32>,
    /// Current GPU memory clock frequency in MHz, if exposed.
    #[serde(default)]
    pub mem_clock_mhz: Option<u32>,
    /// Current GPU board/chip power draw in Watts, if exposed.
    #[serde(default)]
    pub power_watts: Option<f32>,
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

/// Neural Processing Unit (NPU / Apple ANE / Intel VPU / AMD XDNA) telemetry.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct NpuTelemetry {
    /// Whether an NPU / ANE accelerator device was detected on the host.
    pub available: bool,
    /// Hardware vendor (`Intel`, `AMD`, `Apple`, `Qualcomm`, etc.).
    pub vendor: Option<String>,
    /// Accelerator model or SoC ANE label.
    pub model: Option<String>,
    /// Kernel driver or telemetry backend (`amdxdna`, `intel_vpu`, `IOReport`, `PDH`, etc.).
    pub driver: Option<String>,
    /// Current NPU utilization percentage (`0.0..=100.0`), if exposed.
    pub utilization_percent: Option<f32>,
    /// NPU / ANE power draw in Watts, if exposed.
    pub power_watts: Option<f32>,
    /// NPU memory usage in bytes, if exposed.
    pub memory_used_bytes: Option<u64>,
    /// Diagnostic note explaining availability or partial telemetry.
    pub note: Option<String>,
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
    /// Per-process GPU engine & VRAM usage (populated on Linux DRM `fdinfo` / NVIDIA / Windows PDH).
    pub process_gpu_usage: Vec<ProcessGpuUsage>,
    /// Neural Processing Unit / Apple Neural Engine telemetry.
    #[serde(default)]
    pub npu: Option<NpuTelemetry>,
    /// Diagnostic notes about unavailable or partial probes.
    pub notes: Vec<String>,
    /// Cooling fan RPM and duty-cycle readings across chassis/CPU/GPU fans.
    #[serde(default)]
    pub fans: Vec<FanSensorReading>,
    /// Normalized thermal throttling / thermal pressure state.
    #[serde(default)]
    pub thermal_throttle: ThermalThrottleState,
    /// `true` when hardware is known fanless (e.g. MacBook Air / passive chassis with 0 fans).
    #[serde(default)]
    pub fanless_hint: bool,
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
            npu: Some(NpuTelemetry {
                available: false,
                note: Some("NPU telemetry is unsupported on this OS.".to_string()),
                ..Default::default()
            }),
            notes: vec!["Deep platform sensors are not implemented for this OS.".to_string()],
            fans: Vec::new(),
            thermal_throttle: ThermalThrottleState::Unknown,
            fanless_hint: false,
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
fn read_drm_hwmon_gpu_telemetry(device_dir: &std::path::Path) -> LinuxHwmonGpuTelemetry {
    let mut telemetry = LinuxHwmonGpuTelemetry::default();
    let hwmon_root = device_dir.join("hwmon");
    if let Ok(entries) = std::fs::read_dir(hwmon_root) {
        let mut dirs: Vec<_> = entries.flatten().map(|e| e.path()).collect();
        dirs.sort();
        for hw_dir in dirs {
            if telemetry.temp_celsius.is_none()
                && let Some(millic) = read_sysfs_f32(&hw_dir.join("temp1_input"))
            {
                let c = millic / 1000.0;
                if (-50.0..=200.0).contains(&c) {
                    telemetry.temp_celsius = Some(c);
                }
            }
            if telemetry.power_watts.is_none()
                && let Some(uw) = read_sysfs_f32(&hw_dir.join("power1_average"))
                    .or_else(|| read_sysfs_f32(&hw_dir.join("power1_input")))
            {
                let watts = uw / 1_000_000.0;
                if (0.0..=2000.0).contains(&watts) {
                    telemetry.power_watts = Some(watts);
                }
            }
            if telemetry.fan_rpm.is_none() {
                telemetry.fan_rpm =
                    read_sysfs_u64(&hw_dir.join("fan1_input")).and_then(|v| u32::try_from(v).ok());
            }
            if telemetry.fan_percent.is_none() {
                telemetry.fan_percent = read_sysfs_u64(&hw_dir.join("pwm1"))
                    .map(|pwm| (((pwm.min(255) as f32) / 255.0) * 100.0).round() as u8)
                    .or_else(|| {
                        let rpm = telemetry.fan_rpm?;
                        let max = read_sysfs_u64(&hw_dir.join("fan1_max"))
                            .and_then(|v| u32::try_from(v).ok())
                            .filter(|&m| m > 0)?;
                        Some(
                            ((f64::from(rpm) / f64::from(max)) * 100.0)
                                .clamp(0.0, 100.0)
                                .round() as u8,
                        )
                    });
            }
            if telemetry.core_clock_mhz.is_none() {
                telemetry.core_clock_mhz = read_sysfs_u64(&hw_dir.join("freq1_input"))
                    .and_then(|hz| u32::try_from(hz / 1_000_000).ok())
                    .filter(|&mhz| mhz > 0);
            }
            if telemetry.mem_clock_mhz.is_none() {
                telemetry.mem_clock_mhz = read_sysfs_u64(&hw_dir.join("freq2_input"))
                    .and_then(|hz| u32::try_from(hz / 1_000_000).ok())
                    .filter(|&mhz| mhz > 0);
            }
        }
    }

    if telemetry.core_clock_mhz.is_none()
        && let Ok(sclk_raw) = std::fs::read_to_string(device_dir.join("pp_dpm_sclk"))
    {
        telemetry.core_clock_mhz = parse_amd_pp_dpm_active_mhz(&sclk_raw);
    }
    if telemetry.mem_clock_mhz.is_none()
        && let Ok(mclk_raw) = std::fs::read_to_string(device_dir.join("pp_dpm_mclk"))
    {
        telemetry.mem_clock_mhz = parse_amd_pp_dpm_active_mhz(&mclk_raw);
    }

    telemetry
}

#[cfg(target_os = "linux")]
fn collect_linux_hwmon_fans() -> Vec<FanSensorReading> {
    let mut fans = Vec::new();
    let Ok(hwmons) = std::fs::read_dir("/sys/class/hwmon") else {
        return fans;
    };
    let mut hwmon_paths: Vec<_> = hwmons.flatten().map(|e| e.path()).collect();
    hwmon_paths.sort();

    for hw_dir in hwmon_paths {
        let chip_name = std::fs::read_to_string(hw_dir.join("name"))
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "hwmon".to_string());

        let Ok(entries) = std::fs::read_dir(&hw_dir) else {
            continue;
        };
        let mut indices: Vec<u32> = entries
            .flatten()
            .filter_map(|e| {
                let fname = e.file_name().to_string_lossy().into_owned();
                fname
                    .strip_prefix("fan")
                    .and_then(|rest| rest.strip_suffix("_input"))
                    .and_then(|num| num.parse::<u32>().ok())
            })
            .collect();
        indices.sort_unstable();
        indices.dedup();

        for idx in indices {
            let Ok(rpm_raw) = std::fs::read_to_string(hw_dir.join(format!("fan{idx}_input")))
            else {
                continue;
            };
            let label = std::fs::read_to_string(hw_dir.join(format!("fan{idx}_label"))).ok();
            let min_raw = std::fs::read_to_string(hw_dir.join(format!("fan{idx}_min"))).ok();
            let max_raw = std::fs::read_to_string(hw_dir.join(format!("fan{idx}_max"))).ok();
            let target_raw = std::fs::read_to_string(hw_dir.join(format!("fan{idx}_target"))).ok();
            let pwm_raw = std::fs::read_to_string(hw_dir.join(format!("pwm{idx}"))).ok();
            let fallback_name = format!("{chip_name} Fan {idx}");
            if let Some(reading) = parse_linux_hwmon_fan_reading(
                label.as_deref(),
                &fallback_name,
                &rpm_raw,
                min_raw.as_deref(),
                max_raw.as_deref(),
                target_raw.as_deref(),
                pwm_raw.as_deref(),
            ) {
                fans.push(reading);
            }
        }
    }
    fans
}

#[cfg(target_os = "linux")]
struct LinuxThrottleSysfsPaths {
    count_paths: Vec<std::path::PathBuf>,
    status_paths: Vec<std::path::PathBuf>,
    zones: Vec<(
        std::path::PathBuf,
        Vec<(std::path::PathBuf, std::path::PathBuf)>,
    )>,
}

#[cfg(target_os = "linux")]
fn discover_linux_throttle_sysfs_paths() -> LinuxThrottleSysfsPaths {
    let mut count_paths = Vec::new();
    let mut status_paths = Vec::new();
    if let Ok(cpus) = std::fs::read_dir("/sys/devices/system/cpu") {
        for entry in cpus.flatten().take(128) {
            let fname = entry.file_name().to_string_lossy().into_owned();
            if !fname.starts_with("cpu") || !fname[3..].bytes().all(|b| b.is_ascii_digit()) {
                continue;
            }
            let tt_dir = entry.path().join("thermal_throttle");
            for name in ["package_throttle_count", "core_throttle_count"] {
                let p = tt_dir.join(name);
                if p.exists() {
                    count_paths.push(p);
                }
            }
            for name in ["package_thermal_status", "core_thermal_status"] {
                let p = tt_dir.join(name);
                if p.exists() {
                    status_paths.push(p);
                }
            }
        }
    }

    let mut zones = Vec::new();
    if let Ok(zone_entries) = std::fs::read_dir("/sys/class/thermal") {
        for entry in zone_entries.flatten().take(64) {
            let fname = entry.file_name().to_string_lossy().into_owned();
            if !fname.starts_with("thermal_zone") {
                continue;
            }
            let zone_dir = entry.path();
            let temp_path = zone_dir.join("temp");
            if !temp_path.exists() {
                continue;
            }
            let mut trips = Vec::new();
            for trip_idx in 0..8 {
                let type_path = zone_dir.join(format!("trip_point_{trip_idx}_type"));
                let trip_temp_path = zone_dir.join(format!("trip_point_{trip_idx}_temp"));
                if type_path.exists() && trip_temp_path.exists() {
                    trips.push((type_path, trip_temp_path));
                }
            }
            zones.push((temp_path, trips));
        }
    }

    LinuxThrottleSysfsPaths {
        count_paths,
        status_paths,
        zones,
    }
}

#[cfg(target_os = "linux")]
fn collect_linux_thermal_throttle() -> ThermalThrottleState {
    use std::sync::OnceLock;

    static CACHED_PATHS: OnceLock<LinuxThrottleSysfsPaths> = OnceLock::new();
    let paths = CACHED_PATHS.get_or_init(discover_linux_throttle_sysfs_paths);

    let mut throttle_counts = Vec::with_capacity(paths.count_paths.len());
    let mut active_flags = Vec::with_capacity(paths.status_paths.len());
    let mut has_any_sensor = false;

    for p in &paths.count_paths {
        if let Some(cnt) = read_sysfs_u64(p) {
            has_any_sensor = true;
            throttle_counts.push(cnt);
        }
    }
    for p in &paths.status_paths {
        if let Some(st) = read_sysfs_u64(p) {
            has_any_sensor = true;
            active_flags.push(st > 0);
        }
    }
    for (temp_path, trips) in &paths.zones {
        if let Some(temp_mc) = read_sysfs_u64(temp_path) {
            has_any_sensor = true;
            for (type_path, trip_temp_path) in trips {
                if let (Ok(kind), Some(trip_mc)) = (
                    std::fs::read_to_string(type_path),
                    read_sysfs_u64(trip_temp_path),
                ) {
                    let k = kind.trim().to_ascii_lowercase();
                    if trip_mc > 0 && temp_mc >= trip_mc && (k == "critical" || k == "hot") {
                        active_flags.push(true);
                    }
                }
            }
        }
    }

    if !has_any_sensor {
        return ThermalThrottleState::Unknown;
    }
    parse_linux_thermal_throttle_counts(&throttle_counts, &active_flags)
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
            let hw_gpu = read_drm_hwmon_gpu_telemetry(&dev_dir);

            gpus.push(GpuDeviceTelemetry {
                card,
                vendor,
                busy_percent,
                vram_used_bytes,
                vram_total_bytes,
                temp_celsius: hw_gpu.temp_celsius,
                fan_percent: hw_gpu.fan_percent,
                fan_rpm: hw_gpu.fan_rpm,
                core_clock_mhz: hw_gpu.core_clock_mhz,
                mem_clock_mhz: hw_gpu.mem_clock_mhz,
                power_watts: hw_gpu.power_watts,
            });
        }
    }

    let has_nvidia_dev = Path::new("/dev/nvidiactl").exists()
        || Path::new("/proc/driver/nvidia/version").exists()
        || gpus.iter().any(|g| g.vendor == "NVIDIA");
    let mut nvidia_compute_apps = Vec::new();
    if has_nvidia_dev {
        // Fill utilization via cached NVML first so callers get fast, fork-free GPU busy updates.
        if let Some(nvml_busy) = crate::resources::linux_nvml_max_usage() {
            for gpu in gpus.iter_mut().filter(|g| g.vendor == "NVIDIA") {
                if gpu.busy_percent.is_none() {
                    gpu.busy_percent = Some(nvml_busy);
                }
            }
        }
        let need_gpu_query = gpus.iter().any(|g| {
            g.vendor == "NVIDIA"
                && (g.vram_used_bytes.is_none()
                    || g.temp_celsius.is_none()
                    || g.power_watts.is_none())
        }) || !gpus.iter().any(|g| g.vendor == "NVIDIA");
        let (raw_gpu_opt, raw_apps_opt) = std::thread::scope(|s| {
            let gpu_handle = need_gpu_query.then(|| {
                s.spawn(|| {
                    run_command_bounded(
                        "nvidia-smi",
                        &[
                            "--query-gpu=name,utilization.gpu,memory.used,memory.total,temperature.gpu,power.draw,fan.speed,clocks.gr,clocks.mem",
                            "--format=csv,noheader,nounits",
                        ],
                        Duration::from_millis(450),
                        64 * 1024,
                    )
                })
            });
            let apps_handle = s.spawn(|| {
                run_command_bounded(
                    "nvidia-smi",
                    &[
                        "--query-compute-apps=pid,process_name,used_memory",
                        "--format=csv,noheader,nounits",
                    ],
                    Duration::from_millis(450),
                    64 * 1024,
                )
            });
            (
                gpu_handle.and_then(|h| h.join().ok().flatten()),
                apps_handle.join().ok().flatten(),
            )
        });
        if let Some(raw_gpu) = raw_gpu_opt {
            let smi_gpus = parse_nvidia_smi_gpu_csv(&raw_gpu);
            merge_nvidia_smi_into_gpus(&mut gpus, smi_gpus);
        }
        if let Some(raw_apps) = raw_apps_opt {
            nvidia_compute_apps = parse_nvidia_smi_compute_apps_csv(&raw_apps);
        }
    }

    let mut process_gpu_usage = Vec::new();
    // Only scan `/proc/<pid>/fdinfo` when a non-NVIDIA DRM GPU (AMD/Intel/etc.) is present,
    // since NVIDIA per-process usage is sourced via NVML / `nvidia-smi --query-compute-apps`.
    let has_drm_fdinfo_gpu = gpus.iter().any(|g| g.vendor != "NVIDIA");
    if has_drm_fdinfo_gpu && let Ok(mut procs) = inspector.list_processes_light() {
        use std::fmt::Write as _;
        use std::io::Read as _;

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
        let mut fdinfo_dir = String::with_capacity(32);
        let mut fdinfo_scratch = String::with_capacity(1024);
        for proc_info in procs {
            fdinfo_dir.clear();
            if write!(&mut fdinfo_dir, "/proc/{}/fdinfo", proc_info.pid).is_err() {
                continue;
            }
            let Ok(fd_entries) = fs::read_dir(Path::new(&fdinfo_dir)) else {
                continue;
            };
            for entry in fd_entries.take(MAX_FDINFO_FDS_PER_PID).flatten() {
                let Ok(mut file) = fs::File::open(entry.path()) else {
                    continue;
                };
                fdinfo_scratch.clear();
                if file.read_to_string(&mut fdinfo_scratch).is_err() {
                    continue;
                }
                let Some(parsed) = parse_linux_fdinfo_drm(&fdinfo_scratch) else {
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
    } else if has_drm_fdinfo_gpu {
        notes.push("Process list unavailable for DRM fdinfo GPU attribution.".to_string());
    }

    for nv_proc in nvidia_compute_apps {
        if let Some(existing) = process_gpu_usage
            .iter_mut()
            .find(|p| p.pid == nv_proc.pid && p.driver == "nvidia")
        {
            existing.vram_bytes = existing.vram_bytes.max(nv_proc.vram_bytes);
        } else {
            process_gpu_usage.push(nv_proc);
        }
    }
    process_gpu_usage.sort_by(|a, b| {
        b.vram_bytes
            .cmp(&a.vram_bytes)
            .then_with(|| b.busy_ns.cmp(&a.busy_ns))
            .then_with(|| a.pid.cmp(&b.pid))
    });

    let npu = sample_linux_accel_npu();
    let fans = collect_linux_hwmon_fans();
    let thermal_throttle = collect_linux_thermal_throttle();

    DeepSensorsSnapshot {
        captured_at,
        platform,
        apple_silicon: None,
        linux_psi,
        gpus,
        process_gpu_usage,
        npu: Some(npu),
        notes,
        fans,
        thermal_throttle,
        fanless_hint: false,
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

    static SOC_BRAND: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    let soc_brand = match SOC_BRAND.get() {
        Some(cached) => Some(cached.clone()),
        None => {
            let fetched = remaining_budget(deadline).and_then(|budget| {
                run_command_bounded(
                    "sysctl",
                    &["-n", "machdep.cpu.brand_string"],
                    budget.min(Duration::from_millis(350)),
                    4096,
                )
            });
            if let Some(ref val) = fetched {
                drop(SOC_BRAND.set(val.clone()));
            }
            fetched
        }
    };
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

    let mut apple_silicon = parse_macos_ioreg_apple_silicon(
        &combined_ioreg,
        soc_brand.as_deref(),
        mem_pressure.as_deref(),
    );

    let mut gpus = query_macos_ioaccelerator_native();
    if gpus.is_empty()
        && let Some(accel_raw) = remaining_budget(deadline).and_then(|budget| {
            run_command_bounded(
                "ioreg",
                &["-rlc", "IOAccelerator"],
                budget.min(Duration::from_millis(350)),
                SENSORS_MAX_CMD_BYTES,
            )
        })
    {
        gpus = parse_macos_ioaccelerator_ioreg(&accel_raw);
    }

    let mut ane_busy_percent: Option<f32> = None;
    if let Some(ioreport) = query_macos_ioreport_native() {
        if apple_silicon.gpu_power_watts.is_none() {
            apple_silicon.gpu_power_watts = ioreport.gpu_power_watts;
        }
        if apple_silicon.ane_power_watts.is_none() {
            apple_silicon.ane_power_watts = ioreport.ane_power_watts;
        }
        if apple_silicon.cpu_power_watts.is_none() {
            apple_silicon.cpu_power_watts = ioreport.cpu_power_watts;
        }
        if let Some(gpu_busy) = ioreport.gpu_busy_percent {
            if let Some(first) = gpus.first_mut() {
                if first.busy_percent.is_none() {
                    first.busy_percent = Some(gpu_busy);
                }
            } else {
                gpus.push(GpuDeviceTelemetry {
                    card: "gpu0".to_string(),
                    vendor: apple_silicon
                        .soc_model
                        .clone()
                        .unwrap_or_else(|| "Apple GPU".to_string()),
                    busy_percent: Some(gpu_busy),
                    vram_used_bytes: None,
                    vram_total_bytes: None,
                    temp_celsius: apple_silicon.gpu_temp_celsius,
                    fan_percent: None,
                    fan_rpm: None,
                    core_clock_mhz: None,
                    mem_clock_mhz: None,
                    power_watts: apple_silicon.gpu_power_watts,
                });
            }
        }
        if let Some(ane_busy) = ioreport.ane_busy_percent {
            ane_busy_percent = Some(ane_busy);
            notes.push(format!("ANE utilization (IOReport): {ane_busy:.1}%"));
        }
    }

    static HW_MODEL: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    let hw_model = match HW_MODEL.get() {
        Some(cached) => Some(cached.clone()),
        None => {
            let fetched = remaining_budget(deadline).and_then(|budget| {
                run_command_bounded(
                    "sysctl",
                    &["-n", "hw.model"],
                    budget.min(Duration::from_millis(200)),
                    1024,
                )
            });
            if let Some(ref val) = fetched {
                drop(HW_MODEL.set(val.clone()));
            }
            fetched
        }
    };
    let sysctl_thermal = remaining_budget(deadline).and_then(|budget| {
        run_command_bounded(
            "sysctl",
            &["-n", "machdep.xcpm.cpu_thermal_level"],
            budget.min(Duration::from_millis(200)),
            1024,
        )
        .or_else(|| {
            run_command_bounded(
                "sysctl",
                &["-n", "kern.thermal_level"],
                budget.min(Duration::from_millis(200)),
                1024,
            )
        })
    });
    let pmset_therm = remaining_budget(deadline).and_then(|budget| {
        run_command_bounded(
            "pmset",
            &["-g", "therm"],
            budget.min(Duration::from_millis(250)),
            16 * 1024,
        )
    });
    let thermal_throttle =
        parse_macos_thermal_pressure(sysctl_thermal.as_deref(), pmset_therm.as_deref());

    let (smc_fan_count, mut fans) = query_macos_smc_fans_native();
    if fans.is_empty()
        && smc_fan_count != Some(0)
        && let Some(fan_ioreg) = remaining_budget(deadline).and_then(|budget| {
            run_command_bounded(
                "ioreg",
                &["-rn", "AppleSMC"],
                budget.min(Duration::from_millis(250)),
                SENSORS_MAX_CMD_BYTES,
            )
        })
    {
        fans = parse_macos_ioreg_fans(&fan_ioreg);
    }
    let fanless_hint = detect_macos_fanless_hint(hw_model.as_deref(), smc_fan_count, &fans);

    let npu = build_macos_ane_npu_telemetry(&apple_silicon, ane_busy_percent);

    DeepSensorsSnapshot {
        captured_at,
        platform,
        apple_silicon: Some(apple_silicon),
        linux_psi: None,
        gpus,
        process_gpu_usage: Vec::new(),
        npu: Some(npu),
        notes,
        fans,
        thermal_throttle,
        fanless_hint,
    }
}

#[cfg(target_os = "windows")]
fn sample_windows_deep_sensors(
    captured_at: DateTime<Utc>,
    platform: String,
) -> DeepSensorsSnapshot {
    let mut notes = Vec::new();
    let mut gpus = query_windows_dxgi_gpus();
    let pdh_gpu = query_windows_pdh_gpu_engine();

    if let Some(ref pdh) = pdh_gpu {
        if let Some(first) = gpus.first_mut()
            && first.busy_percent.is_none()
        {
            first.busy_percent = Some(pdh.total_busy_percent);
        }
        for gpu in &mut gpus {
            if let Some(&luid_busy) = pdh.by_luid_hex.get(&gpu.card) {
                gpu.busy_percent = Some(luid_busy);
            }
        }
    }

    if let Some(nvml_gpus) = query_windows_nvml_gpus() {
        for nv in nvml_gpus {
            if let Some(existing) = gpus
                .iter_mut()
                .find(|g| g.vendor.eq_ignore_ascii_case("NVIDIA") || g.vendor.contains("NVIDIA"))
            {
                if existing.temp_celsius.is_none() {
                    existing.temp_celsius = nv.temp_celsius;
                }
                if existing.busy_percent.is_none() {
                    existing.busy_percent = nv.busy_percent;
                }
                if existing.vram_used_bytes.is_none() {
                    existing.vram_used_bytes = nv.vram_used_bytes;
                }
                if existing.vram_total_bytes.is_none() {
                    existing.vram_total_bytes = nv.vram_total_bytes;
                }
            } else {
                gpus.push(nv);
            }
        }
    }

    if gpus.is_empty() {
        let ps_cmd = "Get-CimInstance -ClassName Win32_VideoController -ErrorAction SilentlyContinue | Select-Object Name,AdapterRAM | ConvertTo-Json -Compress";
        if let Some(raw) = run_command_bounded(
            "powershell",
            &["-NoProfile", "-NonInteractive", "-Command", ps_cmd],
            SENSORS_TOTAL_BUDGET,
            SENSORS_MAX_CMD_BYTES,
        ) {
            if let Ok(val) = serde_json::from_str::<serde_json::Value>(raw.trim()) {
                let items: Vec<&serde_json::Map<String, serde_json::Value>> = match &val {
                    serde_json::Value::Array(arr) => {
                        arr.iter().filter_map(|v| v.as_object()).collect()
                    }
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
                        busy_percent: pdh_gpu.as_ref().map(|p| p.total_busy_percent),
                        vram_used_bytes: None,
                        vram_total_bytes: vram_total,
                        temp_celsius: None,
                        ..Default::default()
                    });
                }
            }
        } else {
            notes.push(
                "Windows GPU/thermal DXGI+PDH+CIM probe unavailable; returning partial snapshot."
                    .to_string(),
            );
        }
    }

    static NVIDIA_SMI_AVAILABLE: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    let has_nvidia_smi = *NVIDIA_SMI_AVAILABLE.get_or_init(|| {
        if let Some(paths) = std::env::var_os("PATH")
            && std::env::split_paths(&paths)
                .any(|dir| dir.join("nvidia-smi.exe").is_file() || dir.join("nvidia-smi").is_file())
        {
            return true;
        }
        std::path::Path::new(r"C:\Program Files\NVIDIA Corporation\NVSMI\nvidia-smi.exe").is_file()
    });
    let should_try_nvidia_smi = has_nvidia_smi
        && (gpus.is_empty()
            || gpus
                .iter()
                .any(|g| g.vendor.to_ascii_uppercase().contains("NVIDIA")));
    let mut smi_process_gpu = Vec::new();
    if should_try_nvidia_smi {
        if let Some(raw_gpu) = run_command_bounded(
            "nvidia-smi",
            &[
                "--query-gpu=name,utilization.gpu,memory.used,memory.total,temperature.gpu,power.draw,fan.speed,clocks.gr,clocks.mem",
                "--format=csv,noheader,nounits",
            ],
            Duration::from_millis(450),
            64 * 1024,
        ) {
            merge_nvidia_smi_into_gpus(&mut gpus, parse_nvidia_smi_gpu_csv(&raw_gpu));
        }
        if let Some(raw_apps) = run_command_bounded(
            "nvidia-smi",
            &[
                "--query-compute-apps=pid,process_name,used_memory",
                "--format=csv,noheader,nounits",
            ],
            Duration::from_millis(450),
            64 * 1024,
        ) {
            smi_process_gpu = parse_nvidia_smi_compute_apps_csv(&raw_apps);
        }
    }

    let mut fans = Vec::new();
    let mut thermal_throttle = ThermalThrottleState::Unknown;
    let ps_therm_fan = "@{ fans = @(Get-CimInstance -ClassName Win32_Fan -ErrorAction SilentlyContinue | Select-Object Name,DesiredSpeed,VariableSpeed); zones = @(Get-CimInstance -Namespace root/wmi -ClassName MSAcpi_ThermalZoneTemperature -ErrorAction SilentlyContinue | Select-Object InstanceName,CurrentTemperature,CriticalTripPoint) } | ConvertTo-Json -Compress -Depth 4";
    if let Some(raw_tf) = run_command_bounded(
        "powershell",
        &["-NoProfile", "-NonInteractive", "-Command", ps_therm_fan],
        Duration::from_millis(600),
        64 * 1024,
    ) && let Ok(val) = serde_json::from_str::<serde_json::Value>(raw_tf.trim())
    {
        if let Some(fans_val) = val.get("fans") {
            fans = parse_windows_fan_cim_json(&fans_val.to_string());
        }
        if let Some(zones_val) = val.get("zones") {
            let (_readings, state) = parse_windows_thermal_zone_json(&zones_val.to_string());
            thermal_throttle = state;
        }
    }

    if gpus.is_empty() && notes.is_empty() {
        notes.push("No Windows GPU telemetry entries reported.".to_string());
    }

    let npu = build_windows_npu_from_pdh(pdh_gpu.as_ref());
    let mut process_gpu_usage = pdh_gpu.map(|p| p.per_pid_usage).unwrap_or_default();
    for nv_proc in smi_process_gpu {
        if let Some(existing) = process_gpu_usage.iter_mut().find(|p| p.pid == nv_proc.pid) {
            existing.vram_bytes = existing.vram_bytes.max(nv_proc.vram_bytes);
        } else {
            process_gpu_usage.push(nv_proc);
        }
    }

    DeepSensorsSnapshot {
        captured_at,
        platform,
        apple_silicon: None,
        linux_psi: None,
        gpus,
        process_gpu_usage,
        npu: Some(npu),
        notes,
        fans,
        thermal_throttle,
        fanless_hint: false,
    }
}

// ---------------------------------------------------------------------------
// Cross-OS Pure Parsers & Native GPU/ANE FFI (PDH + DXGI + NVML + IOKit/IOReport)
// ---------------------------------------------------------------------------

/// Parsed Windows PDH `\GPU Engine(*)\Utilization Percentage` instance identifier.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PdhGpuEngineInstance {
    /// Process identifier (`pid_<N>`).
    pub pid: u32,
    /// Formatted adapter LUID key (`luid_0x..._0x...`).
    pub luid_key: String,
    /// Physical adapter index (`phys_<N>`).
    pub phys_index: u32,
    /// Engine index (`eng_<N>`).
    pub eng_index: u32,
    /// Engine type string (e.g. `3D`, `Compute`, `Copy`, `VideoDecode`).
    pub eng_type: String,
}

/// Aggregated GPU utilization from PDH GPU Engine samples.
#[derive(Debug, Clone, Default)]
pub struct PdhGpuUtilizationSummary {
    /// Peak/total GPU utilization percentage (`0.0..=100.0`).
    pub total_busy_percent: f32,
    /// Peak utilization keyed by adapter LUID string.
    pub by_luid_hex: std::collections::HashMap<String, f32>,
    /// Per-process GPU utilization summaries.
    pub per_pid_usage: Vec<ProcessGpuUsage>,
    /// Peak NPU engine utilization percentage (`*NPU*`), if any NPU engine instances reported.
    pub npu_busy_percent: Option<f32>,
}

/// Parses a Windows PDH GPU Engine counter instance string such as
/// `pid_4242_luid_0x00000000_0x00010A42_phys_0_eng_0_engtype_3D`.
pub fn parse_pdh_gpu_engine_instance(instance: &str) -> Option<PdhGpuEngineInstance> {
    let trimmed = instance.trim();
    let rest = trimmed.strip_prefix("pid_")?;
    let (pid_str, after_pid) = rest.split_once("_luid_")?;
    let pid = pid_str.parse::<u32>().ok()?;

    let (luid_part, after_luid) = after_pid.split_once("_phys_")?;
    let (phys_str, after_phys) = after_luid.split_once("_eng_")?;
    let phys_index = phys_str.parse::<u32>().ok()?;

    let (eng_str, eng_type) = after_phys.split_once("_engtype_")?;
    let eng_index = eng_str.parse::<u32>().ok()?;
    if eng_type.is_empty() {
        return None;
    }

    Some(PdhGpuEngineInstance {
        pid,
        luid_key: format!("luid_{luid_part}"),
        phys_index,
        eng_index,
        eng_type: eng_type.to_string(),
    })
}

/// Aggregates Windows PDH GPU Engine counter samples into adapter-level and per-process telemetry.
pub fn aggregate_pdh_gpu_utilization(samples: &[(&str, f64)]) -> PdhGpuUtilizationSummary {
    use std::collections::HashMap;

    let mut luid_engine_totals: HashMap<(String, u32, String), f64> = HashMap::new();
    let mut pid_engine_totals: HashMap<(u32, String), f64> = HashMap::new();
    let mut npu_total: Option<f64> = None;

    for &(instance, value) in samples {
        if !value.is_finite() || value < 0.0 {
            continue;
        }
        let Some(parsed) = parse_pdh_gpu_engine_instance(instance) else {
            if instance.to_ascii_lowercase().contains("npu") {
                *npu_total.get_or_insert(0.0) += value;
            }
            continue;
        };
        if parsed.eng_type.to_ascii_lowercase().contains("npu") {
            *npu_total.get_or_insert(0.0) += value;
        }
        let luid_key = (
            parsed.luid_key.clone(),
            parsed.eng_index,
            parsed.eng_type.clone(),
        );
        *luid_engine_totals.entry(luid_key).or_insert(0.0) += value;

        let pid_key = (parsed.pid, parsed.eng_type);
        *pid_engine_totals.entry(pid_key).or_insert(0.0) += value;
    }

    let mut by_luid_hex: HashMap<String, f32> = HashMap::new();
    let mut total_busy = 0.0f32;
    for ((luid, _, _), pct) in luid_engine_totals {
        let clamped = (pct as f32).clamp(0.0, 100.0);
        let entry = by_luid_hex.entry(luid).or_insert(0.0);
        if clamped > *entry {
            *entry = clamped;
        }
        if clamped > total_busy {
            total_busy = clamped;
        }
    }

    let mut per_pid_map: HashMap<u32, (String, f64)> = HashMap::new();
    for ((pid, eng_type), pct) in pid_engine_totals {
        let clamped = pct.clamp(0.0, 100.0);
        if clamped <= 0.0 {
            continue;
        }
        let entry = per_pid_map
            .entry(pid)
            .or_insert_with(|| (eng_type.clone(), 0.0));
        if clamped > entry.1 {
            *entry = (eng_type, clamped);
        }
    }

    let mut per_pid_usage: Vec<ProcessGpuUsage> = per_pid_map
        .into_iter()
        .map(|(pid, (engine, pct))| ProcessGpuUsage {
            pid,
            process_name: String::new(),
            driver: "wddm".to_string(),
            engine,
            // Encode tenths of percent in `busy_ns`? Wait: keep `busy_ns` in nanoseconds
            // corresponding to a 1-second PDH sample (`pct% * 10_000_000 ns`).
            busy_ns: (pct * 10_000_000.0).round() as u64,
            vram_bytes: 0,
            gtt_bytes: 0,
        })
        .collect();
    per_pid_usage.sort_by(|a, b| b.busy_ns.cmp(&a.busy_ns).then_with(|| a.pid.cmp(&b.pid)));

    PdhGpuUtilizationSummary {
        total_busy_percent: total_busy,
        by_luid_hex,
        per_pid_usage,
        npu_busy_percent: npu_total.map(|v| (v as f32).clamp(0.0, 100.0)),
    }
}

/// Normalizes a PCI vendor ID to a human-readable GPU vendor string.
pub fn normalize_gpu_vendor_id(vendor_id: u32) -> &'static str {
    match vendor_id {
        0x10DE => "NVIDIA",
        0x1002 => "AMD",
        0x8086 => "Intel",
        0x1414 => "Microsoft",
        0x106B => "Apple",
        _ => "Unknown",
    }
}

/// Parses `ioreg -rlc IOAccelerator` output into macOS [`GpuDeviceTelemetry`] entries.
pub fn parse_macos_ioaccelerator_ioreg(raw: &str) -> Vec<GpuDeviceTelemetry> {
    let mut gpus = Vec::new();
    let mut cur_card: Option<String> = None;
    let mut cur_vendor = "Apple".to_string();
    let mut cur_busy: Option<f32> = None;
    let mut cur_vram_used: Option<u64> = None;
    let mut cur_vram_total: Option<u64> = None;

    let flush = |gpus: &mut Vec<GpuDeviceTelemetry>,
                 card: &mut Option<String>,
                 vendor: &mut String,
                 busy: &mut Option<f32>,
                 used: &mut Option<u64>,
                 total: &mut Option<u64>| {
        if let Some(c) = card.take()
            && (busy.is_some() || used.is_some() || total.is_some())
        {
            gpus.push(GpuDeviceTelemetry {
                card: c,
                vendor: vendor.clone(),
                busy_percent: *busy,
                vram_used_bytes: *used,
                vram_total_bytes: *total,
                temp_celsius: None,
                ..Default::default()
            });
        }
        *vendor = "Apple".to_string();
        *busy = None;
        *used = None;
        *total = None;
    };

    for line in raw.lines() {
        let trimmed = line.trim();
        if let Some(after) = trimmed.strip_prefix("+-o ") {
            flush(
                &mut gpus,
                &mut cur_card,
                &mut cur_vendor,
                &mut cur_busy,
                &mut cur_vram_used,
                &mut cur_vram_total,
            );
            let name = after.split('<').next().unwrap_or(after).trim().to_string();
            cur_card = Some(name);
            continue;
        }
        let Some((lhs, rhs)) = trimmed.split_once('=') else {
            continue;
        };
        let key = lhs.trim().trim_matches('"');
        let key_lower = key.to_ascii_lowercase();
        let val = rhs.trim();

        if key_lower == "model" {
            let cleaned = val.trim_matches('"').trim();
            if !cleaned.is_empty() {
                cur_vendor = cleaned.to_string();
            }
        } else if key_lower == "performance statistics" || key_lower == "performancestatistics" {
            // Inline dict `{ "Device Utilization %" = 12, "In use system memory" = 4096, ... }`
            for pair in val.trim_matches(|c| c == '{' || c == '}').split(',') {
                let Some((pk, pv)) = pair.split_once('=') else {
                    continue;
                };
                let pkl = pk.trim().trim_matches('"').to_ascii_lowercase();
                if let Some(num) = parse_first_f32_token(pv) {
                    if pkl.contains("device utilization") || pkl.contains("gpu activity") {
                        cur_busy = Some(num.clamp(0.0, 100.0));
                    } else if pkl == "vramusedbytes"
                        || pkl == "in use system memory"
                        || pkl == "in use system memory (driver)"
                    {
                        cur_vram_used = Some(num.max(0.0).round() as u64);
                    } else if pkl == "vramtotalbytes" || pkl == "alloc system memory" {
                        cur_vram_total = Some(num.max(0.0).round() as u64);
                    }
                }
            }
        } else if (key_lower.contains("device utilization") || key_lower.contains("gpu activity"))
            && let Some(num) = parse_first_f32_token(val)
        {
            cur_busy = Some(num.clamp(0.0, 100.0));
        } else if (key_lower == "vramusedbytes" || key_lower == "in use system memory")
            && let Some(v) = val.parse::<u64>().ok()
        {
            cur_vram_used = Some(v);
        } else if (key_lower == "vramtotalbytes" || key_lower == "alloc system memory")
            && let Some(v) = val.parse::<u64>().ok()
        {
            cur_vram_total = Some(v);
        }
    }

    flush(
        &mut gpus,
        &mut cur_card,
        &mut cur_vendor,
        &mut cur_busy,
        &mut cur_vram_used,
        &mut cur_vram_total,
    );
    gpus
}

/// Decoded per-device GPU hwmon / sysfs metrics (used for AMD/DRM Linux cards).
#[derive(Debug, Clone, Default, PartialEq)]
pub struct LinuxHwmonGpuTelemetry {
    pub temp_celsius: Option<f32>,
    pub power_watts: Option<f32>,
    pub fan_rpm: Option<u32>,
    pub fan_percent: Option<u8>,
    pub core_clock_mhz: Option<u32>,
    pub mem_clock_mhz: Option<u32>,
}

/// Parses an active frequency (in MHz) from Linux AMD `pp_dpm_sclk` / `pp_dpm_mclk` sysfs output
/// (e.g., `"1: 1200Mhz *"`).
#[must_use]
pub fn parse_amd_pp_dpm_active_mhz(raw: &str) -> Option<u32> {
    for line in raw.lines() {
        let trimmed = line.trim();
        if !trimmed.contains('*') {
            continue;
        }
        // Format: "2: 2150Mhz *"
        let after_colon = trimmed
            .split_once(':')
            .map(|(_, rhs)| rhs)
            .unwrap_or(trimmed);
        let digits: String = after_colon
            .chars()
            .skip_while(|c| !c.is_ascii_digit())
            .take_while(|c| c.is_ascii_digit())
            .collect();
        if let Ok(mhz) = digits.parse::<u32>()
            && mhz > 0
        {
            return Some(mhz);
        }
    }
    None
}

/// Parses Linux `/sys/class/hwmon/hwmon*/fan*_input` + optional label/min/max/target/pwm files.
#[must_use]
pub fn parse_linux_hwmon_fan_reading(
    label: Option<&str>,
    fallback_name: &str,
    rpm_raw: &str,
    min_raw: Option<&str>,
    max_raw: Option<&str>,
    target_raw: Option<&str>,
    pwm_raw: Option<&str>,
) -> Option<FanSensorReading> {
    let rpm = rpm_raw.trim().parse::<u32>().ok()?;
    let min_rpm = min_raw.and_then(|s| s.trim().parse::<u32>().ok());
    let max_rpm = max_raw
        .and_then(|s| s.trim().parse::<u32>().ok())
        .filter(|&v| v > 0);
    let target_rpm = target_raw.and_then(|s| s.trim().parse::<u32>().ok());
    let pwm = pwm_raw.and_then(|s| s.trim().parse::<u32>().ok());

    let percent = pwm
        .map(|p| ((p.min(255) as f32) / 255.0) * 100.0)
        .or_else(|| {
            let max = max_rpm?;
            let min = min_rpm.unwrap_or(0);
            if max > min && rpm >= min {
                Some(((rpm - min) as f32 / (max - min) as f32 * 100.0).clamp(0.0, 100.0))
            } else {
                Some(((rpm as f32 / max as f32) * 100.0).clamp(0.0, 100.0))
            }
        });

    let clean_label = label
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(fallback_name)
        .to_string();

    Some(FanSensorReading {
        label: clean_label,
        rpm,
        min_rpm,
        max_rpm,
        target_rpm,
        percent,
    })
}

/// Maps Linux CPU `thermal_throttle` counters and active thermal status flags to [`ThermalThrottleState`].
#[must_use]
pub fn parse_linux_thermal_throttle_counts(
    throttle_counts: &[u64],
    active_flags: &[bool],
) -> ThermalThrottleState {
    if active_flags.iter().any(|&flag| flag) {
        return ThermalThrottleState::Critical;
    }
    if throttle_counts.is_empty() && active_flags.is_empty() {
        return ThermalThrottleState::Unknown;
    }
    let total_events: u64 = throttle_counts.iter().copied().sum();
    match total_events {
        0 => ThermalThrottleState::Nominal,
        1..=10 => ThermalThrottleState::Fair,
        11..=100 => ThermalThrottleState::Serious,
        _ => ThermalThrottleState::Critical,
    }
}

fn parse_smi_opt_field(field: &str) -> Option<f32> {
    let trimmed = field.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("N/A") || trimmed.starts_with('[') {
        return None;
    }
    trimmed
        .split_whitespace()
        .next()
        .and_then(|num| num.parse::<f32>().ok())
        .filter(|v| v.is_finite())
}

/// Parses bounded CSV output from:
/// `nvidia-smi --query-gpu=name,utilization.gpu,memory.used,memory.total,temperature.gpu,power.draw,fan.speed,clocks.gr,clocks.mem --format=csv,noheader,nounits`.
#[must_use]
pub fn parse_nvidia_smi_gpu_csv(raw: &str) -> Vec<GpuDeviceTelemetry> {
    let mut gpus = Vec::new();
    for (idx, line) in raw.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let cols: Vec<&str> = trimmed.split(',').collect();
        if cols.len() < 5 {
            continue;
        }
        let name = cols[0].trim();
        let card = if name.is_empty() {
            format!("nvidia{idx}")
        } else {
            format!("nvidia{idx} ({name})")
        };
        let busy_percent = parse_smi_opt_field(cols[1]).map(|v| v.clamp(0.0, 100.0));
        let vram_used_bytes = parse_smi_opt_field(cols[2])
            .filter(|&v| v >= 0.0)
            .map(|mib| (f64::from(mib) * 1024.0 * 1024.0).round() as u64);
        let vram_total_bytes = parse_smi_opt_field(cols[3])
            .filter(|&v| v > 0.0)
            .map(|mib| (f64::from(mib) * 1024.0 * 1024.0).round() as u64);
        let temp_celsius = parse_smi_opt_field(cols[4]);
        let power_watts = cols.get(5).and_then(|s| parse_smi_opt_field(s));
        let fan_percent = cols
            .get(6)
            .and_then(|s| parse_smi_opt_field(s))
            .map(|pct| pct.clamp(0.0, 100.0).round() as u8);
        let core_clock_mhz = cols
            .get(7)
            .and_then(|s| parse_smi_opt_field(s))
            .filter(|&v| v >= 0.0)
            .map(|v| v.round() as u32);
        let mem_clock_mhz = cols
            .get(8)
            .and_then(|s| parse_smi_opt_field(s))
            .filter(|&v| v >= 0.0)
            .map(|v| v.round() as u32);

        gpus.push(GpuDeviceTelemetry {
            card,
            vendor: "NVIDIA".to_string(),
            busy_percent,
            vram_used_bytes,
            vram_total_bytes,
            temp_celsius,
            fan_percent,
            fan_rpm: None,
            core_clock_mhz,
            mem_clock_mhz,
            power_watts,
        });
    }
    gpus
}

/// Parses bounded CSV output from:
/// `nvidia-smi --query-compute-apps=pid,process_name,used_memory --format=csv,noheader,nounits`.
#[must_use]
pub fn parse_nvidia_smi_compute_apps_csv(raw: &str) -> Vec<ProcessGpuUsage> {
    let mut apps = Vec::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let cols: Vec<&str> = trimmed.split(',').collect();
        if cols.len() < 3 {
            continue;
        }
        let Ok(pid) = cols[0].trim().parse::<u32>() else {
            continue;
        };
        let process_name = cols[1].trim().to_string();
        let vram_bytes = parse_smi_opt_field(cols[2])
            .filter(|&v| v >= 0.0)
            .map(|mib| (f64::from(mib) * 1024.0 * 1024.0).round() as u64)
            .unwrap_or(0);
        if pid == 0 {
            continue;
        }
        apps.push(ProcessGpuUsage {
            pid,
            process_name,
            driver: "nvidia".to_string(),
            engine: "compute".to_string(),
            busy_ns: 0,
            vram_bytes,
            gtt_bytes: 0,
        });
    }
    apps.sort_by(|a, b| {
        b.vram_bytes
            .cmp(&a.vram_bytes)
            .then_with(|| a.pid.cmp(&b.pid))
    });
    apps
}

/// Merges `nvidia-smi` GPU telemetry into an existing list of DRM/DXGI/NVML GPUs.
pub fn merge_nvidia_smi_into_gpus(
    gpus: &mut Vec<GpuDeviceTelemetry>,
    smi_gpus: Vec<GpuDeviceTelemetry>,
) {
    let mut matched_indices: Vec<usize> = gpus
        .iter()
        .enumerate()
        .filter_map(|(i, g)| {
            g.vendor
                .to_ascii_uppercase()
                .contains("NVIDIA")
                .then_some(i)
        })
        .collect();

    for (smi_idx, smi) in smi_gpus.into_iter().enumerate() {
        if let Some(&target_idx) = matched_indices.get(smi_idx) {
            let existing = &mut gpus[target_idx];
            if smi.card.contains('(') && !existing.card.contains('(') {
                existing.card = smi.card;
            }
            if existing.busy_percent.is_none() {
                existing.busy_percent = smi.busy_percent;
            }
            if existing.vram_used_bytes.is_none() {
                existing.vram_used_bytes = smi.vram_used_bytes;
            }
            if existing.vram_total_bytes.is_none() {
                existing.vram_total_bytes = smi.vram_total_bytes;
            }
            if existing.temp_celsius.is_none() {
                existing.temp_celsius = smi.temp_celsius;
            }
            if existing.fan_percent.is_none() {
                existing.fan_percent = smi.fan_percent;
            }
            if existing.core_clock_mhz.is_none() {
                existing.core_clock_mhz = smi.core_clock_mhz;
            }
            if existing.mem_clock_mhz.is_none() {
                existing.mem_clock_mhz = smi.mem_clock_mhz;
            }
            if existing.power_watts.is_none() {
                existing.power_watts = smi.power_watts;
            }
        } else {
            matched_indices.push(gpus.len());
            gpus.push(smi);
        }
    }
}

/// Parses macOS thermal pressure from `sysctl` (`machdep.xcpm.cpu_thermal_level` /
/// `kern.thermal_level`) and/or `pmset -g therm` output.
#[must_use]
pub fn parse_macos_thermal_pressure(
    sysctl_level: Option<&str>,
    pmset_therm: Option<&str>,
) -> ThermalThrottleState {
    let mut best = ThermalThrottleState::Unknown;

    let promote = |cur: &mut ThermalThrottleState, next: ThermalThrottleState| {
        let rank = |s: ThermalThrottleState| match s {
            ThermalThrottleState::Unknown => 0,
            ThermalThrottleState::Nominal => 1,
            ThermalThrottleState::Fair => 2,
            ThermalThrottleState::Serious => 3,
            ThermalThrottleState::Critical => 4,
        };
        if rank(next) > rank(*cur) {
            *cur = next;
        }
    };

    if let Some(raw) = sysctl_level
        && let Ok(val) = raw.trim().parse::<i64>()
    {
        let mapped = if val <= 0 {
            ThermalThrottleState::Nominal
        } else if val <= 25 {
            ThermalThrottleState::Fair
        } else if val <= 70 {
            ThermalThrottleState::Serious
        } else {
            ThermalThrottleState::Critical
        };
        promote(&mut best, mapped);
    }

    if let Some(raw) = pmset_therm {
        let lower = raw.to_ascii_lowercase();
        if lower.contains("no thermal warning level has been recorded") {
            promote(&mut best, ThermalThrottleState::Nominal);
        }
        for line in raw.lines() {
            let trimmed = line.trim();
            let line_lower = trimmed.to_ascii_lowercase();
            if line_lower.contains("cpu_speed_limit")
                && let Some((_, rhs)) = line_lower.split_once('=')
                && let Ok(limit) = rhs.trim().parse::<u32>()
            {
                let mapped = match limit {
                    100.. => ThermalThrottleState::Nominal,
                    85..=99 => ThermalThrottleState::Fair,
                    50..=84 => ThermalThrottleState::Serious,
                    _ => ThermalThrottleState::Critical,
                };
                promote(&mut best, mapped);
            } else if line_lower.contains("thermal") {
                if line_lower.contains("critical") || line_lower.contains("trapping") {
                    promote(&mut best, ThermalThrottleState::Critical);
                } else if line_lower.contains("serious") || line_lower.contains("heavy") {
                    promote(&mut best, ThermalThrottleState::Serious);
                } else if line_lower.contains("fair") || line_lower.contains("moderate") {
                    promote(&mut best, ThermalThrottleState::Fair);
                } else if line_lower.contains("nominal") {
                    promote(&mut best, ThermalThrottleState::Nominal);
                }
            }
        }
    }

    best
}

/// Parses `ioreg -rn AppleSMC` or diagnostic fan dump lines into [`FanSensorReading`] entries.
#[must_use]
pub fn parse_macos_ioreg_fans(raw: &str) -> Vec<FanSensorReading> {
    let mut fans: Vec<FanSensorReading> = Vec::new();
    let mut cur_label: Option<String> = None;
    let mut cur_rpm: Option<u32> = None;
    let mut cur_min: Option<u32> = None;
    let mut cur_max: Option<u32> = None;
    let mut cur_target: Option<u32> = None;

    let flush = |fans: &mut Vec<FanSensorReading>,
                 label: &mut Option<String>,
                 rpm: &mut Option<u32>,
                 min: &mut Option<u32>,
                 max: &mut Option<u32>,
                 target: &mut Option<u32>| {
        if let Some(actual) = rpm.take() {
            let clean_label = label
                .take()
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| format!("Fan #{}", fans.len()));
            let min_rpm = min.take();
            let max_rpm = max.take().filter(|&m| m > 0);
            let target_rpm = target.take();
            let percent = max_rpm.map(|mx| {
                let mn = min_rpm.unwrap_or(0);
                if mx > mn && actual >= mn {
                    ((actual - mn) as f32 / (mx - mn) as f32 * 100.0).clamp(0.0, 100.0)
                } else {
                    ((actual as f32 / mx as f32) * 100.0).clamp(0.0, 100.0)
                }
            });
            fans.push(FanSensorReading {
                label: clean_label,
                rpm: actual,
                min_rpm,
                max_rpm,
                target_rpm,
                percent,
            });
        } else {
            *label = None;
            *min = None;
            *max = None;
            *target = None;
        }
    };

    for line in raw.lines() {
        let trimmed = line.trim();
        if let Some(after) = trimmed.strip_prefix("+-o ") {
            flush(
                &mut fans,
                &mut cur_label,
                &mut cur_rpm,
                &mut cur_min,
                &mut cur_max,
                &mut cur_target,
            );
            let name = after.split('<').next().unwrap_or(after).trim();
            if name.to_ascii_lowercase().contains("fan") {
                cur_label = Some(name.to_string());
            }
            continue;
        }
        let Some((lhs, rhs)) = trimmed.split_once('=') else {
            continue;
        };
        let key = lhs.trim().trim_matches('"').to_ascii_lowercase();
        let val_num = parse_first_f32_token(rhs).map(|v| v.max(0.0).round() as u32);
        match key.as_str() {
            "fanlabel" | "name" | "location" => {
                let v = rhs.trim().trim_matches('"');
                if !v.is_empty() {
                    cur_label = Some(v.to_string());
                }
            }
            "actualspeed" | "fanrpm" | "currentspeed" | "f0ac" | "f1ac" => {
                if let Some(v) = val_num {
                    cur_rpm = Some(v);
                }
            }
            "minspeed" | "f0mn" | "f1mn" => {
                cur_min = val_num;
            }
            "maxspeed" | "f0mx" | "f1mx" => {
                cur_max = val_num;
            }
            "targetspeed" | "f0tg" | "f1tg" => {
                cur_target = val_num;
            }
            _ => {}
        }
    }
    flush(
        &mut fans,
        &mut cur_label,
        &mut cur_rpm,
        &mut cur_min,
        &mut cur_max,
        &mut cur_target,
    );
    fans
}

/// Determines whether a macOS host should report `fanless_hint = true`.
#[must_use]
pub fn detect_macos_fanless_hint(
    hw_model: Option<&str>,
    smc_fan_count: Option<u32>,
    fans: &[FanSensorReading],
) -> bool {
    if !fans.is_empty() {
        return false;
    }
    if smc_fan_count == Some(0) {
        return true;
    }
    let Some(model) = hw_model.map(|s| s.trim().to_ascii_lowercase()) else {
        return false;
    };
    model.contains("macbookair")
        || model.contains("macbook air")
        || matches!(
            model.as_str(),
            "mac14,2"
                | "mac14,15"
                | "mac15,12"
                | "mac15,13"
                | "mac16,12"
                | "mac16,13"
                | "macbook8,1"
                | "macbook9,1"
                | "macbook10,1"
        )
}

/// Decodes raw AppleSMC key bytes (`flt `, `fpe2`, `ui8 `, `ui16`) into `f32`.
#[must_use]
pub fn decode_smc_numeric_bytes(data_type: [u8; 4], bytes: &[u8]) -> Option<f32> {
    match &data_type {
        b"flt " if bytes.len() >= 4 => {
            let val = f32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
            val.is_finite().then_some(val)
        }
        b"fpe2" if bytes.len() >= 2 => {
            Some(f32::from(u16::from_be_bytes([bytes[0], bytes[1]])) / 4.0)
        }
        b"ui16" if bytes.len() >= 2 => Some(f32::from(u16::from_be_bytes([bytes[0], bytes[1]]))),
        b"ui8 " if !bytes.is_empty() => Some(f32::from(bytes[0])),
        _ => None,
    }
}

#[cfg(target_os = "macos")]
fn query_macos_smc_fans_native() -> (Option<u32>, Vec<FanSensorReading>) {
    use std::ffi::{CStr, c_char, c_void};
    use std::sync::OnceLock;

    const KERNEL_INDEX_SMC: u32 = 2;
    const SMC_CMD_READ_BYTES: u8 = 5;
    const SMC_CMD_READ_KEYINFO: u8 = 9;

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    #[allow(dead_code)]
    struct SmcKeyData {
        key: u32,
        vers_and_plimit: [u32; 6],
        data_size: u32,
        data_type: u32,
        data_attributes: u8,
        _pad_info: [u8; 3],
        result: u8,
        status: u8,
        data8: u8,
        _pad_res: u8,
        data32: u32,
        bytes: [u8; 32],
    }

    const _: () = assert!(std::mem::size_of::<SmcKeyData>() == 80);

    type CFDictionaryRef = *const c_void;
    type CFMutableDictionaryRef = *mut c_void;

    struct SmcApis {
        io_service_matching: unsafe extern "C" fn(*const c_char) -> CFMutableDictionaryRef,
        io_service_get_matching_service: unsafe extern "C" fn(u32, CFDictionaryRef) -> u32,
        io_service_open: unsafe extern "C" fn(u32, u32, u32, *mut u32) -> i32,
        io_service_close: unsafe extern "C" fn(u32) -> i32,
        io_object_release: unsafe extern "C" fn(u32) -> i32,
        io_connect_call_struct_method:
            unsafe extern "C" fn(u32, u32, *const c_void, usize, *mut c_void, *mut usize) -> i32,
        mach_task_self_val: u32,
    }
    // SAFETY: Function pointers and `mach_task_self_val` are immutable once loaded via `dlopen`.
    unsafe impl Send for SmcApis {}
    // SAFETY: Same as `Send`.
    unsafe impl Sync for SmcApis {}

    unsafe fn dlsym_ptr(handle: *mut c_void, name: &CStr) -> Option<*mut c_void> {
        // SAFETY: `handle` is open and `name` is NUL-terminated.
        let p = unsafe { libc::dlsym(handle, name.as_ptr()) };
        (!p.is_null()).then_some(p)
    }

    static APIS: OnceLock<Option<SmcApis>> = OnceLock::new();
    let Some(apis) = APIS
        .get_or_init(|| {
            // SAFETY: Static Apple system paths opened read-only for dynamic symbol lookup.
            let iokit = unsafe {
                libc::dlopen(
                    c"/System/Library/Frameworks/IOKit.framework/IOKit".as_ptr(),
                    libc::RTLD_LAZY | libc::RTLD_LOCAL,
                )
            };
            // SAFETY: Static Apple system library path.
            let sys = unsafe {
                libc::dlopen(
                    c"/usr/lib/libSystem.B.dylib".as_ptr(),
                    libc::RTLD_LAZY | libc::RTLD_LOCAL,
                )
            };
            if iokit.is_null() || sys.is_null() {
                return None;
            }
            // SAFETY: Symbol signatures match Apple IOKit/XNU C ABI.
            unsafe {
                let mach_task_self_val = dlsym_ptr(sys, c"mach_task_self_")
                    .map(|p| *p.cast::<u32>())
                    .unwrap_or(0);
                if mach_task_self_val == 0 {
                    return None;
                }
                Some(SmcApis {
                    io_service_matching: std::mem::transmute::<
                        *mut c_void,
                        unsafe extern "C" fn(*const c_char) -> CFMutableDictionaryRef,
                    >(dlsym_ptr(
                        iokit,
                        c"IOServiceMatching",
                    )?),
                    io_service_get_matching_service: std::mem::transmute::<
                        *mut c_void,
                        unsafe extern "C" fn(u32, CFDictionaryRef) -> u32,
                    >(dlsym_ptr(
                        iokit,
                        c"IOServiceGetMatchingService",
                    )?),
                    io_service_open: std::mem::transmute::<
                        *mut c_void,
                        unsafe extern "C" fn(u32, u32, u32, *mut u32) -> i32,
                    >(dlsym_ptr(iokit, c"IOServiceOpen")?),
                    io_service_close: std::mem::transmute::<
                        *mut c_void,
                        unsafe extern "C" fn(u32) -> i32,
                    >(dlsym_ptr(iokit, c"IOServiceClose")?),
                    io_object_release: std::mem::transmute::<
                        *mut c_void,
                        unsafe extern "C" fn(u32) -> i32,
                    >(dlsym_ptr(iokit, c"IOObjectRelease")?),
                    io_connect_call_struct_method: std::mem::transmute::<
                        *mut c_void,
                        unsafe extern "C" fn(
                            u32,
                            u32,
                            *const c_void,
                            usize,
                            *mut c_void,
                            *mut usize,
                        ) -> i32,
                    >(dlsym_ptr(
                        iokit,
                        c"IOConnectCallStructMethod",
                    )?),
                    mach_task_self_val,
                })
            }
        })
        .as_ref()
    else {
        return (None, Vec::new());
    };

    let read_key = |conn: u32, key: [u8; 4]| -> Option<([u8; 4], Vec<u8>)> {
        let mut info_out = SmcKeyData::default();
        let mut out_size = std::mem::size_of::<SmcKeyData>();
        let info_in = SmcKeyData {
            key: u32::from_be_bytes(key),
            data8: SMC_CMD_READ_KEYINFO,
            ..Default::default()
        };
        // SAFETY: `conn` is open `AppleSMC` client and structs are 80-byte aligned POD.
        let rc = unsafe {
            (apis.io_connect_call_struct_method)(
                conn,
                KERNEL_INDEX_SMC,
                (&info_in as *const SmcKeyData).cast(),
                std::mem::size_of::<SmcKeyData>(),
                (&mut info_out as *mut SmcKeyData).cast(),
                &mut out_size,
            )
        };
        if rc != 0 || info_out.result != 0 || info_out.data_size == 0 || info_out.data_size > 32 {
            return None;
        }
        let read_in = SmcKeyData {
            key: info_in.key,
            data_size: info_out.data_size,
            data8: SMC_CMD_READ_BYTES,
            ..Default::default()
        };
        let mut val_out = SmcKeyData::default();
        let mut val_size = std::mem::size_of::<SmcKeyData>();
        // SAFETY: `conn` is open `AppleSMC` client and `read_in`/`val_out` are valid stack structs.
        let rc2 = unsafe {
            (apis.io_connect_call_struct_method)(
                conn,
                KERNEL_INDEX_SMC,
                (&read_in as *const SmcKeyData).cast(),
                std::mem::size_of::<SmcKeyData>(),
                (&mut val_out as *mut SmcKeyData).cast(),
                &mut val_size,
            )
        };
        if rc2 != 0 {
            return None;
        }
        let len = (info_out.data_size as usize).min(32);
        Some((
            info_out.data_type.to_be_bytes(),
            val_out.bytes[..len].to_vec(),
        ))
    };

    // SAFETY: Static C string matching service `"AppleSMC"`.
    let matching = unsafe { (apis.io_service_matching)(c"AppleSMC".as_ptr()) };
    if matching.is_null() {
        return (None, Vec::new());
    }
    // SAFETY: Takes ownership of `matching` dictionary.
    let service = unsafe { (apis.io_service_get_matching_service)(0, matching) };
    if service == 0 {
        return (None, Vec::new());
    }
    let mut conn: u32 = 0;
    // SAFETY: Opens read-only user client on `AppleSMC`, released/closed below.
    let open_rc = unsafe { (apis.io_service_open)(service, apis.mach_task_self_val, 0, &mut conn) };
    // SAFETY: Releases `io_service_t`.
    unsafe {
        let _ = (apis.io_object_release)(service);
    }
    if open_rc != 0 || conn == 0 {
        return (None, Vec::new());
    }

    let fan_count = read_key(conn, *b"FNum").and_then(|(dt, bytes)| {
        decode_smc_numeric_bytes(dt, &bytes).map(|v| v.max(0.0).round() as u32)
    });

    let mut fans = Vec::new();
    let count = fan_count.unwrap_or(2).min(8);
    for idx in 0..count {
        let d = b'0' + (idx as u8);
        let ac_key = [b'F', d, b'A', b'c'];
        let Some((dt, bytes)) = read_key(conn, ac_key) else {
            continue;
        };
        let Some(rpm_f) = decode_smc_numeric_bytes(dt, &bytes) else {
            continue;
        };
        let rpm = rpm_f.max(0.0).round() as u32;
        let min_rpm = read_key(conn, [b'F', d, b'M', b'n'])
            .and_then(|(t, b)| decode_smc_numeric_bytes(t, &b))
            .map(|v| v.max(0.0).round() as u32);
        let max_rpm = read_key(conn, [b'F', d, b'M', b'x'])
            .and_then(|(t, b)| decode_smc_numeric_bytes(t, &b))
            .map(|v| v.max(0.0).round() as u32)
            .filter(|&v| v > 0);
        let target_rpm = read_key(conn, [b'F', d, b'T', b'g'])
            .and_then(|(t, b)| decode_smc_numeric_bytes(t, &b))
            .map(|v| v.max(0.0).round() as u32);
        let label = read_key(conn, [b'F', d, b'I', b'D'])
            .and_then(|(_, b)| {
                let slice = if b.len() > 4 { &b[4..] } else { &b[..] };
                let end = slice.iter().position(|&c| c == 0).unwrap_or(slice.len());
                let s = String::from_utf8_lossy(&slice[..end]).trim().to_string();
                (!s.is_empty()).then_some(s)
            })
            .unwrap_or_else(|| format!("Fan #{idx}"));
        let percent = max_rpm.map(|mx| {
            let mn = min_rpm.unwrap_or(0);
            if mx > mn && rpm >= mn {
                ((rpm - mn) as f32 / (mx - mn) as f32 * 100.0).clamp(0.0, 100.0)
            } else {
                ((rpm as f32 / mx as f32) * 100.0).clamp(0.0, 100.0)
            }
        });
        fans.push(FanSensorReading {
            label,
            rpm,
            min_rpm,
            max_rpm,
            target_rpm,
            percent,
        });
    }

    // SAFETY: Matches `IOServiceOpen`.
    unsafe {
        let _ = (apis.io_service_close)(conn);
    }

    (fan_count, fans)
}

/// Parses Windows `Win32_Fan` PowerShell CIM JSON (`Name`, `DesiredSpeed`, `Rpm`) into [`FanSensorReading`].
#[must_use]
pub fn parse_windows_fan_cim_json(raw: &str) -> Vec<FanSensorReading> {
    let Ok(val) = serde_json::from_str::<serde_json::Value>(raw.trim()) else {
        return Vec::new();
    };
    let items: Vec<&serde_json::Map<String, serde_json::Value>> = match &val {
        serde_json::Value::Array(arr) => arr.iter().filter_map(|v| v.as_object()).collect(),
        serde_json::Value::Object(obj) => vec![obj],
        _ => Vec::new(),
    };
    let mut fans = Vec::new();
    for (idx, obj) in items.into_iter().enumerate() {
        let rpm_opt = obj
            .get("Rpm")
            .or_else(|| obj.get("DesiredSpeed"))
            .and_then(|v| v.as_u64())
            .and_then(|v| u32::try_from(v).ok())
            .filter(|&v| v > 0);
        let Some(rpm) = rpm_opt else {
            continue;
        };
        let label = obj
            .get("Name")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .unwrap_or_else(|| format!("Fan #{}", idx + 1));
        fans.push(FanSensorReading {
            label,
            rpm,
            min_rpm: None,
            max_rpm: None,
            target_rpm: obj
                .get("DesiredSpeed")
                .and_then(|v| v.as_u64())
                .and_then(|v| u32::try_from(v).ok())
                .filter(|&v| v > 0),
            percent: None,
        });
    }
    fans
}

/// Selects the highest positive RPM across sampled [`FanSensorReading`] entries.
#[must_use]
pub fn select_ambient_fan_rpm(fans: &[FanSensorReading]) -> Option<u32> {
    fans.iter().filter(|f| f.rpm > 0).map(|f| f.rpm).max()
}

/// Lightweight cross-platform host ambient fan RPM probe for GUI/tray polling.
///
/// - Linux: reads `/sys/class/hwmon/hwmon*/fan*_input`
/// - macOS: queries native IOKit `AppleSMC` (`F0Ac`..`F7Ac`) with bounded `ioreg -rn AppleSMC` fallback
/// - Windows: queries `Win32_Fan` via bounded PowerShell CIM JSON
#[must_use]
pub fn sample_ambient_fan_rpm() -> Option<u32> {
    #[cfg(target_os = "linux")]
    {
        select_ambient_fan_rpm(&collect_linux_hwmon_fans())
    }
    #[cfg(target_os = "macos")]
    {
        let (fan_count, mut fans) = query_macos_smc_fans_native();
        if fans.is_empty()
            && fan_count != Some(0)
            && let Some(raw) = run_command_bounded(
                "ioreg",
                &["-rn", "AppleSMC"],
                Duration::from_millis(250),
                SENSORS_MAX_CMD_BYTES,
            )
        {
            fans = parse_macos_ioreg_fans(&raw);
        }
        select_ambient_fan_rpm(&fans)
    }
    #[cfg(target_os = "windows")]
    {
        let ps_cmd = "Get-CimInstance -ClassName Win32_Fan -ErrorAction SilentlyContinue | Select-Object Name,DesiredSpeed,VariableSpeed | ConvertTo-Json -Compress";
        let raw = run_command_bounded(
            "powershell",
            &["-NoProfile", "-NonInteractive", "-Command", ps_cmd],
            Duration::from_millis(500),
            64 * 1024,
        )?;
        let fans = parse_windows_fan_cim_json(&raw);
        select_ambient_fan_rpm(&fans)
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        None
    }
}

/// Parses Windows `MSAcpi_ThermalZoneTemperature` (`CurrentTemperature` in tenths of Kelvin)
/// CIM JSON into [`ThermalSensorReading`]s and inferred [`ThermalThrottleState`].
#[must_use]
pub fn parse_windows_thermal_zone_json(
    raw: &str,
) -> (Vec<ThermalSensorReading>, ThermalThrottleState) {
    let Ok(val) = serde_json::from_str::<serde_json::Value>(raw.trim()) else {
        return (Vec::new(), ThermalThrottleState::Unknown);
    };
    let items: Vec<&serde_json::Map<String, serde_json::Value>> = match &val {
        serde_json::Value::Array(arr) => arr.iter().filter_map(|v| v.as_object()).collect(),
        serde_json::Value::Object(obj) => vec![obj],
        _ => Vec::new(),
    };

    let mut readings = Vec::new();
    let mut state = ThermalThrottleState::Unknown;

    for (idx, obj) in items.into_iter().enumerate() {
        let label = obj
            .get("InstanceName")
            .or_else(|| obj.get("Name"))
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .unwrap_or_else(|| format!("TZ{idx}"));

        let cur_dk = obj.get("CurrentTemperature").and_then(|v| v.as_u64());
        let crit_dk = obj.get("CriticalTripPoint").and_then(|v| v.as_u64());
        let throttle_reasons = obj.get("ThrottleReasons").and_then(|v| v.as_u64());

        if let Some(dk) = cur_dk {
            let celsius = (dk as f32 / 10.0) - 273.15;
            if (-40.0..=200.0).contains(&celsius) {
                readings.push(ThermalSensorReading { label, celsius });
                let zone_state = if let Some(crit) = crit_dk.filter(|&c| c > 0) {
                    let crit_c = (crit as f32 / 10.0) - 273.15;
                    let margin = crit_c - celsius;
                    if margin <= 2.0 {
                        ThermalThrottleState::Critical
                    } else if margin <= 10.0 {
                        ThermalThrottleState::Serious
                    } else if margin <= 20.0 {
                        ThermalThrottleState::Fair
                    } else {
                        ThermalThrottleState::Nominal
                    }
                } else if celsius >= 95.0 {
                    ThermalThrottleState::Serious
                } else {
                    ThermalThrottleState::Nominal
                };
                if matches!(state, ThermalThrottleState::Unknown)
                    || matches!(zone_state, ThermalThrottleState::Critical)
                    || (matches!(zone_state, ThermalThrottleState::Serious)
                        && !matches!(state, ThermalThrottleState::Critical))
                    || (matches!(zone_state, ThermalThrottleState::Fair)
                        && matches!(state, ThermalThrottleState::Nominal))
                {
                    state = zone_state;
                }
            }
        }
        if let Some(reasons) = throttle_reasons
            && reasons > 0
            && !matches!(state, ThermalThrottleState::Critical)
        {
            state = ThermalThrottleState::Serious;
        }
    }

    (readings, state)
}

/// Summary of macOS `IOReport` GPU & ANE utilization and energy telemetry.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct MacOsIoReportSummary {
    /// GPU active utilization percentage (`0.0..=100.0`).
    pub gpu_busy_percent: Option<f32>,
    /// Apple Neural Engine active utilization percentage (`0.0..=100.0`).
    pub ane_busy_percent: Option<f32>,
    /// CPU package power in Watts from `Energy Model`.
    pub cpu_power_watts: Option<f32>,
    /// GPU power in Watts from `Energy Model`.
    pub gpu_power_watts: Option<f32>,
    /// ANE power in Watts from `Energy Model`.
    pub ane_power_watts: Option<f32>,
}

/// Decodes macOS `IOReport` channel readings `(group, channel_name, active_residency_or_uj, total_residency)`
/// over `sample_duration_secs` into [`MacOsIoReportSummary`].
pub fn parse_macos_ioreport_channels(
    channels: &[(&str, &str, u64, u64)],
    sample_duration_secs: f32,
) -> MacOsIoReportSummary {
    let mut summary = MacOsIoReportSummary::default();
    let dt = sample_duration_secs.max(1e-3);

    for &(group, channel, val, total) in channels {
        let gl = group.to_ascii_lowercase();
        let cl = channel.to_ascii_lowercase();

        if gl.contains("gpu") && total > 0 {
            let pct = ((val as f64 / total as f64) * 100.0).clamp(0.0, 100.0) as f32;
            if cl.contains("idle") || cl == "off" {
                let busy = (100.0 - pct).clamp(0.0, 100.0);
                summary.gpu_busy_percent =
                    Some(summary.gpu_busy_percent.map_or(busy, |b| b.max(busy)));
            } else if cl.contains("active") || cl.contains("gpuph") || cl.contains("p1") {
                summary.gpu_busy_percent =
                    Some(summary.gpu_busy_percent.map_or(pct, |b| b.max(pct)));
            }
        } else if gl.contains("ane") && total > 0 {
            let pct = ((val as f64 / total as f64) * 100.0).clamp(0.0, 100.0) as f32;
            if cl.contains("idle") || cl == "off" {
                let busy = (100.0 - pct).clamp(0.0, 100.0);
                summary.ane_busy_percent =
                    Some(summary.ane_busy_percent.map_or(busy, |b| b.max(busy)));
            } else if cl.contains("active") || cl.contains("on") {
                summary.ane_busy_percent =
                    Some(summary.ane_busy_percent.map_or(pct, |b| b.max(pct)));
            }
        } else if gl.contains("energy") {
            // IOReport Energy Model reports microjoules (or millijoules on older kernels).
            // Values > 1_000_000 uJ over a short interval correspond to Watts = uJ / 1e6 / dt.
            let watts = (val as f32) / 1_000_000.0 / dt;
            if cl.contains("gpu") {
                summary.gpu_power_watts = Some(summary.gpu_power_watts.unwrap_or(0.0) + watts);
            } else if cl.contains("ane") {
                summary.ane_power_watts = Some(watts);
            } else if cl.contains("cpu") || cl.contains("ecpu") || cl.contains("pcpu") {
                summary.cpu_power_watts = Some(summary.cpu_power_watts.unwrap_or(0.0) + watts);
            }
        }
    }

    summary
}

/// Normalizes an `IOReport` Energy Model integer counter to microjoules (`uJ`) using its unit label.
#[cfg_attr(not(any(target_os = "macos", test)), allow(dead_code))]
fn normalize_ioreport_energy_uj(raw: u64, unit_label: Option<&str>) -> u64 {
    match unit_label.map(str::trim) {
        Some("mJ") | Some("mj") => raw.saturating_mul(1_000),
        Some("nJ") | Some("nj") => raw / 1_000,
        Some("J") | Some("j") => raw.saturating_mul(1_000_000),
        _ => raw, // "uJ" or unknown defaults to microjoules
    }
}

/// Summarizes multi-state `IOReport` residencies (e.g. `IDLE`/`OFF` vs `P1`/`P2`/`ACTIVE`) into a
/// single `(group, channel, active_residency, total_residency)` tuple for [`parse_macos_ioreport_channels`].
#[cfg_attr(not(any(target_os = "macos", test)), allow(dead_code))]
fn summarize_ioreport_state_residencies(
    group: &str,
    channel: &str,
    states: &[(&str, u64)],
) -> Option<(String, String, u64, u64)> {
    let total: u64 = states
        .iter()
        .map(|(_, v)| *v)
        .fold(0u64, u64::saturating_add);
    if total == 0 {
        return None;
    }

    let mut idle_sum = 0u64;
    let mut has_idle_state = false;
    for &(name, val) in states {
        let nl = name.trim().to_ascii_lowercase();
        if nl == "idle" || nl == "off" || nl == "inact" || nl.contains("idle") {
            has_idle_state = true;
            idle_sum = idle_sum.saturating_add(val);
        }
    }

    if has_idle_state {
        return Some((
            group.to_string(),
            "IDLE".to_string(),
            idle_sum.min(total),
            total,
        ));
    }

    // Fallback when only explicit active states are reported alongside unknown states.
    let active_sum: u64 = states
        .iter()
        .filter(|(name, _)| {
            let nl = name.trim().to_ascii_lowercase();
            nl.contains("active") || nl == "on" || nl.starts_with('p') || nl.starts_with('v')
        })
        .map(|(_, v)| *v)
        .fold(0u64, u64::saturating_add);

    if active_sum > 0 {
        Some((
            group.to_string(),
            "ACTIVE".to_string(),
            active_sum.min(total),
            total,
        ))
    } else {
        Some((group.to_string(), channel.to_string(), 0, total))
    }
}

#[cfg(target_os = "windows")]
mod win_dxgi {
    use std::ffi::c_void;

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    pub struct Guid {
        pub data1: u32,
        pub data2: u16,
        pub data3: u16,
        pub data4: [u8; 8],
    }

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    pub struct DxgiLuid {
        pub low_part: u32,
        pub high_part: i32,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    pub struct DxgiAdapterDesc1 {
        pub description: [u16; 128],
        pub vendor_id: u32,
        pub device_id: u32,
        pub sub_sys_id: u32,
        pub revision: u32,
        pub dedicated_video_memory: usize,
        pub dedicated_system_memory: usize,
        pub shared_system_memory: usize,
        pub adapter_luid: DxgiLuid,
        pub flags: u32,
    }

    impl Default for DxgiAdapterDesc1 {
        fn default() -> Self {
            // SAFETY: `DxgiAdapterDesc1` is a plain-old-data C struct.
            unsafe { std::mem::zeroed() }
        }
    }

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    pub struct DxgiQueryVideoMemoryInfo {
        pub budget: u64,
        pub current_usage: u64,
        pub available_for_reservation: u64,
        pub current_reservation: u64,
    }

    #[repr(C)]
    pub struct IDXGIFactory1Vtbl {
        pub query_interface:
            unsafe extern "system" fn(*mut c_void, *const Guid, *mut *mut c_void) -> i32,
        pub add_ref: unsafe extern "system" fn(*mut c_void) -> u32,
        pub release: unsafe extern "system" fn(*mut c_void) -> u32,
        pub set_private_data: *const c_void,
        pub set_private_data_interface: *const c_void,
        pub get_private_data: *const c_void,
        pub get_parent: *const c_void,
        pub enum_adapters: *const c_void,
        pub make_window_association: *const c_void,
        pub get_window_association: *const c_void,
        pub create_swap_chain: *const c_void,
        pub create_software_adapter: *const c_void,
        pub enum_adapters1:
            unsafe extern "system" fn(*mut c_void, u32, *mut *mut IDXGIAdapter1Com) -> i32,
        pub is_current: *const c_void,
    }

    #[repr(C)]
    pub struct IDXGIFactory1Com {
        pub vtbl: *const IDXGIFactory1Vtbl,
    }

    #[repr(C)]
    pub struct IDXGIAdapter1Vtbl {
        pub query_interface:
            unsafe extern "system" fn(*mut c_void, *const Guid, *mut *mut c_void) -> i32,
        pub add_ref: unsafe extern "system" fn(*mut c_void) -> u32,
        pub release: unsafe extern "system" fn(*mut c_void) -> u32,
        pub set_private_data: *const c_void,
        pub set_private_data_interface: *const c_void,
        pub get_private_data: *const c_void,
        pub get_parent: *const c_void,
        pub enum_outputs: *const c_void,
        pub get_desc: *const c_void,
        pub check_interface_support: *const c_void,
        pub get_desc1: unsafe extern "system" fn(*mut c_void, *mut DxgiAdapterDesc1) -> i32,
    }

    #[repr(C)]
    pub struct IDXGIAdapter1Com {
        pub vtbl: *const IDXGIAdapter1Vtbl,
    }

    #[repr(C)]
    pub struct IDXGIAdapter3Vtbl {
        pub query_interface:
            unsafe extern "system" fn(*mut c_void, *const Guid, *mut *mut c_void) -> i32,
        pub add_ref: unsafe extern "system" fn(*mut c_void) -> u32,
        pub release: unsafe extern "system" fn(*mut c_void) -> u32,
        pub set_private_data: *const c_void,
        pub set_private_data_interface: *const c_void,
        pub get_private_data: *const c_void,
        pub get_parent: *const c_void,
        pub enum_outputs: *const c_void,
        pub get_desc: *const c_void,
        pub check_interface_support: *const c_void,
        pub get_desc1: unsafe extern "system" fn(*mut c_void, *mut DxgiAdapterDesc1) -> i32,
        pub get_desc2: *const c_void,
        pub register_hw_content_protection: *const c_void,
        pub unregister_hw_content_protection: *const c_void,
        pub query_video_memory_info:
            unsafe extern "system" fn(*mut c_void, u32, u32, *mut DxgiQueryVideoMemoryInfo) -> i32,
    }

    #[repr(C)]
    pub struct IDXGIAdapter3Com {
        pub vtbl: *const IDXGIAdapter3Vtbl,
    }

    pub const IID_IDXGI_FACTORY1: Guid = Guid {
        data1: 0x770a_ae78,
        data2: 0xf26f,
        data3: 0x4dba,
        data4: [0xa8, 0x29, 0x25, 0x3c, 0x83, 0xd1, 0xb3, 0x87],
    };

    pub const IID_IDXGI_ADAPTER3: Guid = Guid {
        data1: 0x6459_67a4,
        data2: 0x1392,
        data3: 0x4310,
        data4: [0xa7, 0x98, 0x80, 0x53, 0xce, 0x3e, 0x93, 0xfd],
    };

    pub const DXGI_ADAPTER_FLAG_SOFTWARE: u32 = 2;
    pub const DXGI_MEMORY_SEGMENT_GROUP_LOCAL: u32 = 0;
}

#[cfg(target_os = "windows")]
fn query_windows_dxgi_gpus() -> Vec<GpuDeviceTelemetry> {
    use std::ffi::c_void;
    use std::os::windows::ffi::OsStrExt;
    use win_dxgi::*;
    use windows_sys::Win32::Foundation::FreeLibrary;
    use windows_sys::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};

    let mut lib_name: Vec<u16> = std::ffi::OsStr::new("dxgi.dll").encode_wide().collect();
    lib_name.push(0);
    // SAFETY: `lib_name` is null-terminated UTF-16.
    let hmod = unsafe { LoadLibraryW(lib_name.as_ptr()) };
    if hmod.is_null() {
        return Vec::new();
    }

    type CreateFactory1Fn = unsafe extern "system" fn(*const Guid, *mut *mut c_void) -> i32;
    // SAFETY: `hmod` is a valid module handle and `"CreateDXGIFactory1\0"` is null-terminated ASCII.
    let proc = unsafe { GetProcAddress(hmod, c"CreateDXGIFactory1".as_ptr().cast()) };
    let Some(proc_ptr) = proc else {
        // SAFETY: `hmod` was loaded by `LoadLibraryW`.
        unsafe {
            let _ = FreeLibrary(hmod);
        }
        return Vec::new();
    };

    // SAFETY: `CreateDXGIFactory1` has `unsafe extern "system" fn(*const Guid, *mut *mut c_void) -> i32` signature.
    let create_factory1: CreateFactory1Fn = unsafe { std::mem::transmute(proc_ptr) };

    let mut factory_ptr: *mut c_void = std::ptr::null_mut();
    // SAFETY: `IID_IDXGI_FACTORY1` and `factory_ptr` are valid pointers.
    let hr = unsafe { create_factory1(&IID_IDXGI_FACTORY1, &mut factory_ptr) };
    if hr < 0 || factory_ptr.is_null() {
        // SAFETY: `hmod` was loaded by `LoadLibraryW`.
        unsafe {
            let _ = FreeLibrary(hmod);
        }
        return Vec::new();
    }

    let factory = factory_ptr.cast::<IDXGIFactory1Com>();
    let mut gpus = Vec::new();

    for idx in 0..8u32 {
        let mut adapter1: *mut IDXGIAdapter1Com = std::ptr::null_mut();
        // SAFETY: `factory` is a valid `IDXGIFactory1` COM pointer with valid vtable.
        let enum_hr =
            unsafe { ((*(*factory).vtbl).enum_adapters1)(factory.cast(), idx, &mut adapter1) };
        if enum_hr < 0 || adapter1.is_null() {
            break;
        }

        let mut desc = DxgiAdapterDesc1::default();
        // SAFETY: `adapter1` is a valid `IDXGIAdapter1` COM pointer.
        let desc_hr = unsafe { ((*(*adapter1).vtbl).get_desc1)(adapter1.cast(), &mut desc) };
        if desc_hr >= 0 && (desc.flags & DXGI_ADAPTER_FLAG_SOFTWARE) == 0 {
            let mut vram_used = None;
            let mut adapter3_ptr: *mut c_void = std::ptr::null_mut();
            // SAFETY: `adapter1` supports `QueryInterface` for `IID_IDXGI_ADAPTER3` on WDDM 2+.
            let qi_hr = unsafe {
                ((*(*adapter1).vtbl).query_interface)(
                    adapter1.cast(),
                    &IID_IDXGI_ADAPTER3,
                    &mut adapter3_ptr,
                )
            };
            if qi_hr >= 0 && !adapter3_ptr.is_null() {
                let adapter3 = adapter3_ptr.cast::<IDXGIAdapter3Com>();
                let mut vmem = DxgiQueryVideoMemoryInfo::default();
                // SAFETY: `adapter3` is a valid `IDXGIAdapter3` COM pointer; slot 14 is `QueryVideoMemoryInfo`.
                let qv_hr = unsafe {
                    ((*(*adapter3).vtbl).query_video_memory_info)(
                        adapter3.cast(),
                        0,
                        DXGI_MEMORY_SEGMENT_GROUP_LOCAL,
                        &mut vmem,
                    )
                };
                if qv_hr >= 0 {
                    vram_used = Some(vmem.current_usage);
                }
                // SAFETY: `adapter3` was returned by `QueryInterface` and must be released.
                unsafe {
                    ((*(*adapter3).vtbl).release)(adapter3.cast());
                }
            }

            let luid_card = format!(
                "luid_0x{:08X}_0x{:08X}",
                desc.adapter_luid.high_part as u32, desc.adapter_luid.low_part
            );
            let vendor = normalize_gpu_vendor_id(desc.vendor_id).to_string();
            gpus.push(GpuDeviceTelemetry {
                card: luid_card,
                vendor,
                busy_percent: None,
                vram_used_bytes: vram_used,
                vram_total_bytes: u64::try_from(desc.dedicated_video_memory)
                    .ok()
                    .filter(|&b| b > 0),
                temp_celsius: None,
                ..Default::default()
            });
        }

        // SAFETY: `adapter1` was returned by `EnumAdapters1` and must be released.
        unsafe {
            ((*(*adapter1).vtbl).release)(adapter1.cast());
        }
    }

    // SAFETY: `factory` was returned by `CreateDXGIFactory1` and must be released.
    unsafe {
        ((*(*factory).vtbl).release)(factory.cast());
        let _ = FreeLibrary(hmod);
    }

    gpus
}

#[cfg(target_os = "windows")]
fn query_windows_pdh_gpu_engine() -> Option<PdhGpuUtilizationSummary> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::System::Performance::{
        PDH_FMT_COUNTERVALUE_ITEM_W, PDH_FMT_DOUBLE, PDH_HCOUNTER, PDH_HQUERY, PDH_MORE_DATA,
        PdhAddEnglishCounterW, PdhCloseQuery, PdhCollectQueryData, PdhGetFormattedCounterArrayW,
        PdhOpenQueryW,
    };

    let mut query: PDH_HQUERY = std::ptr::null_mut();
    // SAFETY: `query` is a valid stack out-pointer for `PdhOpenQueryW`.
    if unsafe { PdhOpenQueryW(std::ptr::null(), 0, &mut query) } != 0 || query.is_null() {
        return None;
    }

    let mut counter: PDH_HCOUNTER = std::ptr::null_mut();
    let mut path_w: Vec<u16> = std::ffi::OsStr::new(r"\GPU Engine(*)\Utilization Percentage")
        .encode_wide()
        .collect();
    path_w.push(0);

    // SAFETY: `query`, `path_w`, and `counter` are valid pointers.
    if unsafe { PdhAddEnglishCounterW(query, path_w.as_ptr(), 0, &mut counter) } != 0
        || counter.is_null()
    {
        // SAFETY: `query` was opened by `PdhOpenQueryW`.
        unsafe {
            let _ = PdhCloseQuery(query);
        }
        return None;
    }

    // Rate counters require two samples separated by a brief interval.
    // SAFETY: `query` is an open PDH query handle.
    if unsafe { PdhCollectQueryData(query) } != 0 {
        // SAFETY: `query` was opened by `PdhOpenQueryW`.
        unsafe {
            let _ = PdhCloseQuery(query);
        }
        return None;
    }
    std::thread::sleep(Duration::from_millis(80));
    // SAFETY: `query` is an open PDH query handle.
    if unsafe { PdhCollectQueryData(query) } != 0 {
        // SAFETY: `query` was opened by `PdhOpenQueryW`.
        unsafe {
            let _ = PdhCloseQuery(query);
        }
        return None;
    }

    let mut buf_size: u32 = 0;
    let mut item_count: u32 = 0;
    // SAFETY: First call probes required buffer size.
    let rc0 = unsafe {
        PdhGetFormattedCounterArrayW(
            counter,
            PDH_FMT_DOUBLE,
            &mut buf_size,
            &mut item_count,
            std::ptr::null_mut(),
        )
    };
    if rc0 != PDH_MORE_DATA || buf_size == 0 {
        // SAFETY: `query` was opened by `PdhOpenQueryW`.
        unsafe {
            let _ = PdhCloseQuery(query);
        }
        return None;
    }

    let mut backing = vec![0u64; (buf_size as usize).div_ceil(8)];
    // SAFETY: `backing` is 8-byte aligned and at least `buf_size` bytes long.
    let rc1 = unsafe {
        PdhGetFormattedCounterArrayW(
            counter,
            PDH_FMT_DOUBLE,
            &mut buf_size,
            &mut item_count,
            backing.as_mut_ptr().cast::<PDH_FMT_COUNTERVALUE_ITEM_W>(),
        )
    };
    if rc1 != 0 {
        // SAFETY: `query` was opened by `PdhOpenQueryW`.
        unsafe {
            let _ = PdhCloseQuery(query);
        }
        return None;
    }

    let mut pairs: Vec<(String, f64)> = Vec::with_capacity(item_count as usize);
    let items_ptr = backing.as_ptr().cast::<PDH_FMT_COUNTERVALUE_ITEM_W>();
    for i in 0..(item_count as usize) {
        // SAFETY: `i < item_count` and `PdhGetFormattedCounterArrayW` populated `item_count` entries inside `backing`.
        let item = unsafe { &*items_ptr.add(i) };
        if item.szName.is_null() {
            continue;
        }
        let mut len = 0usize;
        // SAFETY: `item.szName` is a valid null-terminated UTF-16 string within `backing`.
        unsafe {
            while len < 512 && *item.szName.add(len) != 0 {
                len += 1;
            }
            let slice = std::slice::from_raw_parts(item.szName, len);
            let name = String::from_utf16_lossy(slice);
            let val = item.FmtValue.Anonymous.doubleValue;
            pairs.push((name, val));
        }
    }

    // SAFETY: `query` was opened by `PdhOpenQueryW`.
    unsafe {
        let _ = PdhCloseQuery(query);
    }

    let borrowed: Vec<(&str, f64)> = pairs.iter().map(|(s, v)| (s.as_str(), *v)).collect();
    Some(aggregate_pdh_gpu_utilization(&borrowed))
}

#[cfg(target_os = "windows")]
fn query_windows_nvml_gpus() -> Option<Vec<GpuDeviceTelemetry>> {
    use std::ffi::c_void;
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Foundation::FreeLibrary;
    use windows_sys::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct NvmlUtilization {
        gpu: u32,
        memory: u32,
    }

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct NvmlMemory {
        total: u64,
        free: u64,
        used: u64,
    }

    let mut lib_name: Vec<u16> = std::ffi::OsStr::new("nvml.dll").encode_wide().collect();
    lib_name.push(0);
    // SAFETY: `lib_name` is null-terminated UTF-16; returns null when NVIDIA driver is absent.
    let hmod = unsafe { LoadLibraryW(lib_name.as_ptr()) };
    if hmod.is_null() {
        return None;
    }

    type NvmlInitFn = unsafe extern "C" fn() -> i32;
    type NvmlShutdownFn = unsafe extern "C" fn() -> i32;
    type NvmlCountFn = unsafe extern "C" fn(*mut u32) -> i32;
    type NvmlHandleFn = unsafe extern "C" fn(u32, *mut *mut c_void) -> i32;
    type NvmlTempFn = unsafe extern "C" fn(*mut c_void, u32, *mut u32) -> i32;
    type NvmlUtilFn = unsafe extern "C" fn(*mut c_void, *mut NvmlUtilization) -> i32;
    type NvmlMemFn = unsafe extern "C" fn(*mut c_void, *mut NvmlMemory) -> i32;

    // SAFETY: All symbol names are null-terminated ASCII strings resolved from `nvml.dll`.
    let (init_p, shut_p, cnt_p, hdl_p, temp_p, util_p, mem_p) = unsafe {
        (
            GetProcAddress(hmod, c"nvmlInit_v2".as_ptr().cast()),
            GetProcAddress(hmod, c"nvmlShutdown".as_ptr().cast()),
            GetProcAddress(hmod, c"nvmlDeviceGetCount_v2".as_ptr().cast()),
            GetProcAddress(hmod, c"nvmlDeviceGetHandleByIndex_v2".as_ptr().cast()),
            GetProcAddress(hmod, c"nvmlDeviceGetTemperature".as_ptr().cast()),
            GetProcAddress(hmod, c"nvmlDeviceGetUtilizationRates".as_ptr().cast()),
            GetProcAddress(hmod, c"nvmlDeviceGetMemoryInfo".as_ptr().cast()),
        )
    };

    let (Some(init_p), Some(shut_p), Some(cnt_p), Some(hdl_p)) = (init_p, shut_p, cnt_p, hdl_p)
    else {
        // SAFETY: `hmod` was loaded by `LoadLibraryW`.
        unsafe {
            let _ = FreeLibrary(hmod);
        }
        return None;
    };

    // SAFETY: Function pointer signatures match NVIDIA NVML C ABI.
    let nvml_init: NvmlInitFn = unsafe { std::mem::transmute(init_p) };
    // SAFETY: Function pointer signature matches `nvmlShutdown`.
    let nvml_shutdown: NvmlShutdownFn = unsafe { std::mem::transmute(shut_p) };
    // SAFETY: Function pointer signature matches `nvmlDeviceGetCount_v2`.
    let nvml_count: NvmlCountFn = unsafe { std::mem::transmute(cnt_p) };
    // SAFETY: Function pointer signature matches `nvmlDeviceGetHandleByIndex_v2`.
    let nvml_handle: NvmlHandleFn = unsafe { std::mem::transmute(hdl_p) };

    // SAFETY: Initializes NVML library.
    if unsafe { nvml_init() } != 0 {
        // SAFETY: `hmod` was loaded by `LoadLibraryW`.
        unsafe {
            let _ = FreeLibrary(hmod);
        }
        return None;
    }

    let mut count = 0u32;
    let mut out = Vec::new();
    // SAFETY: `count` is a valid stack out-pointer.
    if unsafe { nvml_count(&mut count) } == 0 {
        for idx in 0..count.min(8) {
            let mut dev: *mut c_void = std::ptr::null_mut();
            // SAFETY: `dev` is a valid stack out-pointer.
            if unsafe { nvml_handle(idx, &mut dev) } != 0 || dev.is_null() {
                continue;
            }
            let temp_celsius = temp_p.and_then(|p| {
                // SAFETY: Signature matches `nvmlDeviceGetTemperature`.
                let f: NvmlTempFn = unsafe { std::mem::transmute(p) };
                let mut t = 0u32;
                // SAFETY: `dev` is a valid NVML device handle; sensor `0` is `NVML_TEMPERATURE_GPU`.
                (unsafe { f(dev, 0, &mut t) } == 0).then_some(t as f32)
            });
            let busy_percent = util_p.and_then(|p| {
                // SAFETY: Signature matches `nvmlDeviceGetUtilizationRates`.
                let f: NvmlUtilFn = unsafe { std::mem::transmute(p) };
                let mut u = NvmlUtilization::default();
                // SAFETY: `dev` is a valid NVML device handle.
                (unsafe { f(dev, &mut u) } == 0).then_some(u.gpu.min(100) as f32)
            });
            let (vram_used_bytes, vram_total_bytes) = mem_p
                .and_then(|p| {
                    // SAFETY: Signature matches `nvmlDeviceGetMemoryInfo`.
                    let f: NvmlMemFn = unsafe { std::mem::transmute(p) };
                    let mut m = NvmlMemory::default();
                    // SAFETY: `dev` is a valid NVML device handle.
                    (unsafe { f(dev, &mut m) } == 0).then_some((Some(m.used), Some(m.total)))
                })
                .unwrap_or((None, None));

            out.push(GpuDeviceTelemetry {
                card: format!("nvml{idx}"),
                vendor: "NVIDIA".to_string(),
                busy_percent,
                vram_used_bytes,
                vram_total_bytes,
                temp_celsius,
                ..Default::default()
            });
        }
    }

    // SAFETY: `nvml_init` succeeded so `nvml_shutdown` balances it before `FreeLibrary`.
    unsafe {
        let _ = nvml_shutdown();
        let _ = FreeLibrary(hmod);
    }

    Some(out)
}

#[cfg(any(target_os = "macos", test))]
fn decode_cf_model_bytes(raw: &[u8]) -> Option<String> {
    let end = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
    let s = String::from_utf8_lossy(&raw[..end]).trim().to_string();
    (!s.is_empty()).then_some(s)
}

#[cfg(any(target_os = "macos", test))]
fn decode_ioreport_simple_int(raw_val: i64) -> Option<u64> {
    (raw_val != i64::MIN && raw_val >= 0).then_some(raw_val as u64)
}

#[cfg(target_os = "macos")]
fn query_macos_ioaccelerator_native() -> Vec<GpuDeviceTelemetry> {
    use std::ffi::c_void;

    type CFTypeRef = *const c_void;
    type CFAllocatorRef = *const c_void;
    type CFDictionaryRef = *const c_void;
    type CFMutableDictionaryRef = *mut c_void;
    type CFStringRef = *const c_void;
    type CFDataRef = *const c_void;
    type CFNumberRef = *const c_void;
    type IOObjectT = u32;
    type IOIteratorT = u32;
    type MachPortT = u32;

    const K_CF_STRING_ENCODING_UTF8: u32 = 0x0800_0100;
    const K_CF_NUMBER_SINT64_TYPE: libc::c_int = 4;

    #[link(name = "IOKit", kind = "framework")]
    unsafe extern "C" {
        fn IOServiceMatching(name: *const libc::c_char) -> CFMutableDictionaryRef;
        fn IOServiceGetMatchingServices(
            main_port: MachPortT,
            matching: CFMutableDictionaryRef,
            existing: *mut IOIteratorT,
        ) -> i32;
        fn IOIteratorNext(iterator: IOIteratorT) -> IOObjectT;
        fn IORegistryEntryCreateCFProperties(
            entry: IOObjectT,
            properties: *mut CFMutableDictionaryRef,
            allocator: CFAllocatorRef,
            options: u32,
        ) -> i32;
        fn IORegistryEntryGetName(entry: IOObjectT, name: *mut libc::c_char) -> i32;
        fn IOObjectRelease(object: IOObjectT) -> i32;
    }

    #[link(name = "CoreFoundation", kind = "framework")]
    unsafe extern "C" {
        static kCFAllocatorDefault: CFAllocatorRef;
        fn CFRelease(cf: CFTypeRef);
        fn CFGetTypeID(cf: CFTypeRef) -> usize;
        fn CFStringGetTypeID() -> usize;
        fn CFDataGetTypeID() -> usize;
        fn CFDataGetLength(the_data: CFDataRef) -> isize;
        fn CFDataGetBytePtr(the_data: CFDataRef) -> *const u8;
        fn CFNumberGetTypeID() -> usize;
        fn CFDictionaryGetTypeID() -> usize;
        fn CFStringCreateWithCString(
            alloc: CFAllocatorRef,
            c_str: *const libc::c_char,
            encoding: u32,
        ) -> CFStringRef;
        fn CFStringGetCString(
            the_string: CFStringRef,
            buffer: *mut libc::c_char,
            buffer_size: isize,
            encoding: u32,
        ) -> u8;
        fn CFDictionaryGetValue(the_dict: CFDictionaryRef, key: *const c_void) -> *const c_void;
        fn CFNumberGetValue(
            number: CFNumberRef,
            the_type: libc::c_int,
            value_ptr: *mut c_void,
        ) -> u8;
    }

    unsafe fn cf_str(cstr: &std::ffi::CStr) -> CFStringRef {
        // SAFETY: `kCFAllocatorDefault` and `cstr` are valid CoreFoundation inputs.
        unsafe {
            CFStringCreateWithCString(
                kCFAllocatorDefault,
                cstr.as_ptr(),
                K_CF_STRING_ENCODING_UTF8,
            )
        }
    }

    unsafe fn dict_get_i64(dict: CFDictionaryRef, key: &std::ffi::CStr) -> Option<i64> {
        // SAFETY: `dict` and `val` CoreFoundation types are verified via `CFGetTypeID` before unboxing.
        unsafe {
            if dict.is_null() || CFGetTypeID(dict) != CFDictionaryGetTypeID() {
                return None;
            }
            let k = cf_str(key);
            if k.is_null() {
                return None;
            }
            let val = CFDictionaryGetValue(dict, k);
            CFRelease(k);
            if val.is_null() || CFGetTypeID(val) != CFNumberGetTypeID() {
                return None;
            }
            let mut out: i64 = 0;
            if CFNumberGetValue(
                val,
                K_CF_NUMBER_SINT64_TYPE,
                std::ptr::addr_of_mut!(out).cast(),
            ) != 0
            {
                Some(out)
            } else {
                None
            }
        }
    }

    unsafe fn dict_get_string(dict: CFDictionaryRef, key: &std::ffi::CStr) -> Option<String> {
        // SAFETY: `dict` and `val` CoreFoundation types are checked against `CFString` or `CFData` before reading.
        unsafe {
            if dict.is_null() || CFGetTypeID(dict) != CFDictionaryGetTypeID() {
                return None;
            }
            let k = cf_str(key);
            if k.is_null() {
                return None;
            }
            let val = CFDictionaryGetValue(dict, k);
            CFRelease(k);
            if val.is_null() {
                return None;
            }
            let val_type = CFGetTypeID(val);
            if val_type == CFStringGetTypeID() {
                let mut buf = [0i8; 256];
                if CFStringGetCString(val, buf.as_mut_ptr(), 256, K_CF_STRING_ENCODING_UTF8) != 0 {
                    Some(
                        std::ffi::CStr::from_ptr(buf.as_ptr())
                            .to_string_lossy()
                            .trim()
                            .to_string(),
                    )
                } else {
                    None
                }
            } else if val_type == CFDataGetTypeID() {
                let len = CFDataGetLength(val);
                let ptr = CFDataGetBytePtr(val);
                if len <= 0 || ptr.is_null() {
                    return None;
                }
                let bounded = usize::try_from(len).unwrap_or(0).min(4096);
                let slice = std::slice::from_raw_parts(ptr, bounded);
                decode_cf_model_bytes(slice)
            } else {
                None
            }
        }
    }

    // SAFETY: `IOServiceMatching` consumes the literal name `"IOAccelerator"` and returns a matching dict.
    let matching = unsafe { IOServiceMatching(c"IOAccelerator".as_ptr()) };
    if matching.is_null() {
        return Vec::new();
    }
    let mut iter: IOIteratorT = 0;
    // SAFETY: `IOServiceGetMatchingServices` takes ownership of `matching` and populates `iter`.
    let kr = unsafe { IOServiceGetMatchingServices(0, matching, &mut iter) };
    if kr != 0 || iter == 0 {
        return Vec::new();
    }

    let mut gpus = Vec::new();
    loop {
        // SAFETY: `iter` is a live IOKit iterator.
        let service = unsafe { IOIteratorNext(iter) };
        if service == 0 {
            break;
        }

        let mut name_buf = [0i8; 128];
        // SAFETY: `service` is a valid IOKit registry entry.
        let card = if unsafe { IORegistryEntryGetName(service, name_buf.as_mut_ptr()) } == 0 {
            // SAFETY: `IORegistryEntryGetName` guarantees a null-terminated `io_name_t` buffer.
            unsafe {
                std::ffi::CStr::from_ptr(name_buf.as_ptr())
                    .to_string_lossy()
                    .into_owned()
            }
        } else {
            format!("ioaccel{}", gpus.len())
        };

        let mut props: CFMutableDictionaryRef = std::ptr::null_mut();
        // SAFETY: `service` is valid; `props` receives a retained CFMutableDictionaryRef.
        if unsafe { IORegistryEntryCreateCFProperties(service, &mut props, kCFAllocatorDefault, 0) }
            == 0
            && !props.is_null()
        {
            // SAFETY: `props` is a valid CFDictionaryRef.
            let vendor = unsafe { dict_get_string(props, c"model") }
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "Apple".to_string());

            let mut busy_percent = None;
            let mut vram_used_bytes = None;
            let mut vram_total_bytes = None;

            // SAFETY: `props` is a valid CFDictionaryRef; lookup `PerformanceStatistics` sub-dict.
            let perf_key = unsafe { cf_str(c"PerformanceStatistics") };
            if !perf_key.is_null() {
                // SAFETY: `perf_key` and `props` are valid CoreFoundation refs.
                let perf_val = unsafe { CFDictionaryGetValue(props, perf_key) };
                // SAFETY: `perf_key` was created by `cf_str`.
                unsafe { CFRelease(perf_key) };
                let perf_is_dict = if perf_val.is_null() {
                    false
                } else {
                    // SAFETY: Verify `perf_val` is actually a CFDictionary before passing to `dict_get_i64`.
                    unsafe { CFGetTypeID(perf_val) == CFDictionaryGetTypeID() }
                };
                if perf_is_dict {
                    // SAFETY: `perf_val` is the `PerformanceStatistics` CFDictionaryRef.
                    unsafe {
                        if let Some(pct) = dict_get_i64(perf_val, c"Device Utilization %")
                            .or_else(|| dict_get_i64(perf_val, c"GPU Activity(%)"))
                        {
                            busy_percent = Some((pct as f32).clamp(0.0, 100.0));
                        }
                        if let Some(used) = dict_get_i64(perf_val, c"vramUsedBytes")
                            .or_else(|| dict_get_i64(perf_val, c"In use system memory"))
                            .filter(|&v| v >= 0)
                        {
                            vram_used_bytes = Some(used as u64);
                        }
                        if let Some(tot) = dict_get_i64(perf_val, c"vramTotalBytes")
                            .or_else(|| dict_get_i64(perf_val, c"Alloc system memory"))
                            .filter(|&v| v > 0)
                        {
                            vram_total_bytes = Some(tot as u64);
                        }
                    }
                }
            }

            gpus.push(GpuDeviceTelemetry {
                card,
                vendor,
                busy_percent,
                vram_used_bytes,
                vram_total_bytes,
                temp_celsius: None,
                ..Default::default()
            });
            // SAFETY: `props` was retained by `IORegistryEntryCreateCFProperties`.
            unsafe { CFRelease(props) };
        }

        // SAFETY: `service` was retained by `IOIteratorNext`.
        unsafe {
            let _ = IOObjectRelease(service);
        }
    }

    // SAFETY: `iter` was retained by `IOServiceGetMatchingServices`.
    unsafe {
        let _ = IOObjectRelease(iter);
    }

    gpus
}

#[cfg(target_os = "macos")]
fn query_macos_ioreport_native() -> Option<MacOsIoReportSummary> {
    use std::ffi::{CStr, c_void};

    // Dynamically probe `libIOReport.dylib` via `dlopen` so builds never require private SDK stubs.
    type CFTypeRef = *const c_void;
    type CFAllocatorRef = *const c_void;
    type CFDictionaryRef = *const c_void;
    type CFMutableDictionaryRef = *mut c_void;
    type CFArrayRef = *const c_void;
    type CFStringRef = *const c_void;

    const K_CF_STRING_ENCODING_UTF8: u32 = 0x0800_0100;

    #[link(name = "CoreFoundation", kind = "framework")]
    unsafe extern "C" {
        static kCFAllocatorDefault: CFAllocatorRef;
        fn CFRelease(cf: CFTypeRef);
        fn CFGetTypeID(cf: CFTypeRef) -> usize;
        fn CFStringGetTypeID() -> usize;
        fn CFStringCreateWithCString(
            alloc: CFAllocatorRef,
            c_str: *const libc::c_char,
            encoding: u32,
        ) -> CFStringRef;
        fn CFStringGetCString(
            the_string: CFStringRef,
            buffer: *mut libc::c_char,
            buffer_size: isize,
            encoding: u32,
        ) -> u8;
        fn CFDictionaryGetCount(the_dict: CFDictionaryRef) -> isize;
        fn CFDictionaryGetValue(the_dict: CFDictionaryRef, key: *const c_void) -> *const c_void;
        fn CFArrayGetTypeID() -> usize;
        fn CFArrayGetCount(the_array: CFArrayRef) -> isize;
        fn CFArrayGetValueAtIndex(the_array: CFArrayRef, idx: isize) -> *const c_void;
    }

    unsafe fn cf_string_to_rust(cf_str: CFStringRef) -> Option<String> {
        // SAFETY: Check `CFGetTypeID` before calling `CFStringGetCString`.
        if cf_str.is_null() || unsafe { CFGetTypeID(cf_str) != CFStringGetTypeID() } {
            return None;
        }
        let mut buf = [0i8; 256];
        // SAFETY: `cf_str` is a valid CFStringRef and `buf` is 256 bytes.
        if unsafe { CFStringGetCString(cf_str, buf.as_mut_ptr(), 256, K_CF_STRING_ENCODING_UTF8) }
            != 0
        {
            // SAFETY: `CFStringGetCString` guarantees null-terminated UTF-8 in `buf`.
            let s = unsafe { CStr::from_ptr(buf.as_ptr()) }
                .to_string_lossy()
                .trim()
                .to_string();
            (!s.is_empty()).then_some(s)
        } else {
            None
        }
    }

    // SAFETY: Opening standard system dylib with RTLD_LAZY.
    let handle = unsafe { libc::dlopen(c"/usr/lib/libIOReport.dylib".as_ptr(), libc::RTLD_LAZY) };
    if handle.is_null() {
        return None;
    }

    type CopyChannelsInGroupFn =
        unsafe extern "C" fn(CFStringRef, CFStringRef, u64, u64, u64) -> CFMutableDictionaryRef;
    type CreateSubFn = unsafe extern "C" fn(
        *const c_void,
        CFMutableDictionaryRef,
        *mut CFMutableDictionaryRef,
        u64,
        *const c_void,
    ) -> *mut c_void;
    type CreateSamplesFn =
        unsafe extern "C" fn(*mut c_void, CFMutableDictionaryRef, *const c_void) -> CFDictionaryRef;
    type CreateSamplesDeltaFn =
        unsafe extern "C" fn(CFDictionaryRef, CFDictionaryRef, *const c_void) -> CFDictionaryRef;
    type ChannelGetStrFn = unsafe extern "C" fn(CFDictionaryRef) -> CFStringRef;
    type SimpleGetIntFn = unsafe extern "C" fn(CFDictionaryRef, i32) -> i64;
    type StateGetCountFn = unsafe extern "C" fn(CFDictionaryRef) -> i32;
    type StateGetNameFn = unsafe extern "C" fn(CFDictionaryRef, i32) -> CFStringRef;
    type StateGetResidencyFn = unsafe extern "C" fn(CFDictionaryRef, i32) -> i64;

    // SAFETY: Resolving public/standard symbols from `libIOReport.dylib`.
    let (
        copy_grp,
        create_sub,
        create_samp,
        create_delta,
        get_group_sym,
        get_name_sym,
        get_unit_sym,
        get_int_sym,
        state_count_sym,
        state_name_sym,
        state_res_sym,
    ) = unsafe {
        (
            libc::dlsym(handle, c"IOReportCopyChannelsInGroup".as_ptr()),
            libc::dlsym(handle, c"IOReportCreateSubscription".as_ptr()),
            libc::dlsym(handle, c"IOReportCreateSamples".as_ptr()),
            libc::dlsym(handle, c"IOReportCreateSamplesDelta".as_ptr()),
            libc::dlsym(handle, c"IOReportChannelGetGroup".as_ptr()),
            libc::dlsym(handle, c"IOReportChannelGetChannelName".as_ptr()),
            libc::dlsym(handle, c"IOReportChannelGetUnitLabel".as_ptr()),
            libc::dlsym(handle, c"IOReportSimpleGetIntegerValue".as_ptr()),
            libc::dlsym(handle, c"IOReportStateGetCount".as_ptr()),
            libc::dlsym(handle, c"IOReportStateGetNameForIndex".as_ptr()),
            libc::dlsym(handle, c"IOReportStateGetResidency".as_ptr()),
        )
    };

    if copy_grp.is_null()
        || create_sub.is_null()
        || create_samp.is_null()
        || create_delta.is_null()
        || get_group_sym.is_null()
        || get_name_sym.is_null()
    {
        // SAFETY: `handle` was opened by `dlopen`.
        unsafe {
            let _ = libc::dlclose(handle);
        }
        return None;
    }

    // SAFETY: Function pointer casts match `libIOReport.dylib` C ABI.
    let copy_channels: CopyChannelsInGroupFn = unsafe { std::mem::transmute(copy_grp) };
    // SAFETY: Function pointer cast matches `IOReportCreateSubscription`.
    let create_subscription: CreateSubFn = unsafe { std::mem::transmute(create_sub) };
    // SAFETY: Function pointer cast matches `IOReportCreateSamples`.
    let create_samples: CreateSamplesFn = unsafe { std::mem::transmute(create_samp) };
    // SAFETY: Function pointer cast matches `IOReportCreateSamplesDelta`.
    let create_samples_delta: CreateSamplesDeltaFn = unsafe { std::mem::transmute(create_delta) };
    // SAFETY: Function pointer cast matches `IOReportChannelGetGroup`.
    let get_group: ChannelGetStrFn = unsafe { std::mem::transmute(get_group_sym) };
    // SAFETY: Function pointer cast matches `IOReportChannelGetChannelName`.
    let get_channel_name: ChannelGetStrFn = unsafe { std::mem::transmute(get_name_sym) };
    let get_unit_label: Option<ChannelGetStrFn> = (!get_unit_sym.is_null()).then(|| {
        // SAFETY: Function pointer cast matches `IOReportChannelGetUnitLabel`.
        unsafe { std::mem::transmute(get_unit_sym) }
    });
    let get_simple_int: Option<SimpleGetIntFn> = (!get_int_sym.is_null()).then(|| {
        // SAFETY: Function pointer cast matches `IOReportSimpleGetIntegerValue`.
        unsafe { std::mem::transmute(get_int_sym) }
    });
    let state_get_count: Option<StateGetCountFn> = (!state_count_sym.is_null()).then(|| {
        // SAFETY: Function pointer cast matches `IOReportStateGetCount`.
        unsafe { std::mem::transmute(state_count_sym) }
    });
    let state_get_name: Option<StateGetNameFn> = (!state_name_sym.is_null()).then(|| {
        // SAFETY: Function pointer cast matches `IOReportStateGetNameForIndex`.
        unsafe { std::mem::transmute(state_name_sym) }
    });
    let state_get_residency: Option<StateGetResidencyFn> = (!state_res_sym.is_null()).then(|| {
        // SAFETY: Function pointer cast matches `IOReportStateGetResidency`.
        unsafe { std::mem::transmute(state_res_sym) }
    });

    struct GroupSubscription {
        sub: *mut c_void,
        sub_channels: CFMutableDictionaryRef,
        s1: CFDictionaryRef,
    }

    let mut subs: Vec<GroupSubscription> = Vec::new();
    for group_cstr in [c"GPU Stats", c"ANE Stats", c"Energy Model"] {
        // SAFETY: `group_cstr` is a static CStr.
        let group_cf = unsafe {
            CFStringCreateWithCString(
                kCFAllocatorDefault,
                group_cstr.as_ptr(),
                K_CF_STRING_ENCODING_UTF8,
            )
        };
        if group_cf.is_null() {
            continue;
        }
        // SAFETY: Queries channels for this group from `libIOReport`.
        let channels = unsafe { copy_channels(group_cf, std::ptr::null(), 0, 0, 0) };
        // SAFETY: `group_cf` was created by `CFStringCreateWithCString`.
        unsafe { CFRelease(group_cf) };
        if channels.is_null() {
            continue;
        }
        // SAFETY: `channels` is a valid CFDictionaryRef.
        if unsafe { CFDictionaryGetCount(channels) } == 0 {
            // SAFETY: `channels` was retained by `copy_channels`.
            unsafe { CFRelease(channels) };
            continue;
        }

        let mut sub_channels: CFMutableDictionaryRef = std::ptr::null_mut();
        // SAFETY: Creates an IOReport subscription for the discovered group channels.
        let sub = unsafe {
            create_subscription(
                std::ptr::null(),
                channels,
                &mut sub_channels,
                0,
                std::ptr::null(),
            )
        };
        // SAFETY: `channels` was retained by `copy_channels`.
        unsafe { CFRelease(channels) };
        if sub.is_null() || sub_channels.is_null() {
            if !sub_channels.is_null() {
                // SAFETY: `sub_channels` was populated by `create_subscription`.
                unsafe { CFRelease(sub_channels) };
            }
            if !sub.is_null() {
                // SAFETY: `sub` was returned by `create_subscription`.
                unsafe { CFRelease(sub) };
            }
            continue;
        }

        // SAFETY: Captures initial sample dictionary `s1`.
        let s1 = unsafe { create_samples(sub, sub_channels, std::ptr::null()) };
        if s1.is_null() {
            // SAFETY: Releases `sub_channels` and `sub`.
            unsafe {
                CFRelease(sub_channels);
                CFRelease(sub);
            }
            continue;
        }
        subs.push(GroupSubscription {
            sub,
            sub_channels,
            s1,
        });
    }

    if subs.is_empty() {
        // SAFETY: `handle` was opened by `dlopen`.
        unsafe {
            let _ = libc::dlclose(handle);
        }
        return None;
    }

    let t0 = Instant::now();
    std::thread::sleep(Duration::from_millis(50));
    let elapsed_secs = t0.elapsed().as_secs_f32().max(1e-3);

    // SAFETY: Creates CFString key `"IOReportChannels"` to read the delta sample array directly.
    let channels_key = unsafe {
        CFStringCreateWithCString(
            kCFAllocatorDefault,
            c"IOReportChannels".as_ptr(),
            K_CF_STRING_ENCODING_UTF8,
        )
    };
    // SAFETY: `CFArrayGetTypeID` returns the runtime CoreFoundation array type ID.
    let array_type_id = unsafe { CFArrayGetTypeID() };

    let mut decoded_tuples: Vec<(String, String, u64, u64)> = Vec::new();

    for gs in &subs {
        // SAFETY: Captures second sample dictionary `s2`.
        let s2 = unsafe { create_samples(gs.sub, gs.sub_channels, std::ptr::null()) };
        let delta = if !s2.is_null() {
            // SAFETY: `gs.s1` and `s2` are valid sample dictionaries from the same subscription.
            unsafe { create_samples_delta(gs.s1, s2, std::ptr::null()) }
        } else {
            std::ptr::null()
        };

        if !delta.is_null() && !channels_key.is_null() {
            // SAFETY: `delta` and `channels_key` are valid CoreFoundation objects.
            let arr = unsafe { CFDictionaryGetValue(delta, channels_key) };
            // SAFETY: Verifies `arr` is non-null and actually a `CFArrayRef` before indexing.
            if !arr.is_null() && unsafe { CFGetTypeID(arr) } == array_type_id {
                // SAFETY: `arr` is a valid `CFArrayRef`.
                let count = unsafe { CFArrayGetCount(arr) };
                for idx in 0..count {
                    // SAFETY: `0 <= idx < count` for `CFArrayRef`.
                    let item = unsafe { CFArrayGetValueAtIndex(arr, idx) };
                    if item.is_null() {
                        continue;
                    }
                    // SAFETY: `item` is an `IOReport` sample dictionary inside `"IOReportChannels"`.
                    let group = unsafe { cf_string_to_rust(get_group(item)) }.unwrap_or_default();
                    // SAFETY: `item` is a valid channel sample dictionary.
                    let channel =
                        unsafe { cf_string_to_rust(get_channel_name(item)) }.unwrap_or_default();
                    if group.is_empty() && channel.is_empty() {
                        continue;
                    }

                    let mut handled_states = false;
                    if let (Some(sc_fn), Some(sn_fn), Some(sr_fn)) =
                        (state_get_count, state_get_name, state_get_residency)
                    {
                        // SAFETY: `item` is a valid channel sample dictionary.
                        let n_states = unsafe { sc_fn(item) };
                        if n_states > 0 {
                            handled_states = true;
                            let mut states: Vec<(String, u64)> =
                                Vec::with_capacity(n_states as usize);
                            for s_idx in 0..n_states {
                                // SAFETY: `0 <= s_idx < n_states`.
                                let s_name = unsafe { cf_string_to_rust(sn_fn(item, s_idx)) }
                                    .unwrap_or_default();
                                // SAFETY: `0 <= s_idx < n_states`.
                                let res = unsafe { sr_fn(item, s_idx) };
                                if res >= 0 {
                                    states.push((s_name, res as u64));
                                }
                            }
                            let borrowed: Vec<(&str, u64)> =
                                states.iter().map(|(n, v)| (n.as_str(), *v)).collect();
                            if let Some(tuple) =
                                summarize_ioreport_state_residencies(&group, &channel, &borrowed)
                            {
                                decoded_tuples.push(tuple);
                            }
                        }
                    }

                    if !handled_states && let Some(simple_fn) = get_simple_int {
                        // SAFETY: `item` is a valid channel sample dictionary and `idx = 0` per `libIOReport` ABI.
                        let raw_val = unsafe { simple_fn(item, 0) };
                        if let Some(val_u64) = decode_ioreport_simple_int(raw_val) {
                            let unit = get_unit_label.and_then(|u_fn| {
                                // SAFETY: `item` is a valid channel sample dictionary.
                                unsafe { cf_string_to_rust(u_fn(item)) }
                            });
                            let normalized = if group.to_ascii_lowercase().contains("energy") {
                                normalize_ioreport_energy_uj(val_u64, unit.as_deref())
                            } else {
                                val_u64
                            };
                            decoded_tuples.push((group, channel, normalized, 0));
                        }
                    }
                }
            }
        }

        // SAFETY: Releases per-subscription sample objects.
        unsafe {
            if !delta.is_null() {
                CFRelease(delta);
            }
            if !s2.is_null() {
                CFRelease(s2);
            }
            CFRelease(gs.s1);
            CFRelease(gs.sub_channels);
            CFRelease(gs.sub);
        }
    }

    // SAFETY: Releases `channels_key` and closes `libIOReport.dylib`.
    unsafe {
        if !channels_key.is_null() {
            CFRelease(channels_key);
        }
        let _ = libc::dlclose(handle);
    }

    if decoded_tuples.is_empty() {
        return None;
    }

    let borrowed: Vec<(&str, &str, u64, u64)> = decoded_tuples
        .iter()
        .map(|(g, c, v, t)| (g.as_str(), c.as_str(), *v, *t))
        .collect();
    let summary = parse_macos_ioreport_channels(&borrowed, elapsed_secs);
    if summary.gpu_busy_percent.is_some()
        || summary.ane_busy_percent.is_some()
        || summary.cpu_power_watts.is_some()
        || summary.gpu_power_watts.is_some()
        || summary.ane_power_watts.is_some()
    {
        Some(summary)
    } else {
        None
    }
}

/// Parses Linux `/sys/class/accel/accel*` device attributes into [`NpuTelemetry`].
pub fn parse_linux_accel_npu_sysfs(
    accel_name: &str,
    driver_name: Option<&str>,
    vendor_id: Option<&str>,
    device_id: Option<&str>,
    utilization_raw: Option<&str>,
    power_microwatts: Option<u64>,
    memory_used_bytes: Option<u64>,
) -> NpuTelemetry {
    let driver = driver_name
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string);
    let vendor_norm = vendor_id.map(str::trim).map(|v| {
        if v.eq_ignore_ascii_case("0x8086") {
            "Intel".to_string()
        } else if v.eq_ignore_ascii_case("0x1022") || v.eq_ignore_ascii_case("0x1002") {
            "AMD".to_string()
        } else if v.eq_ignore_ascii_case("0x17cb") {
            "Qualcomm".to_string()
        } else {
            v.to_string()
        }
    });
    let vendor = vendor_norm.or_else(|| {
        driver.as_deref().and_then(|d| {
            let dl = d.to_ascii_lowercase();
            if dl.contains("vpu") || dl.contains("intel") {
                Some("Intel".to_string())
            } else if dl.contains("xdna") || dl.contains("amd") {
                Some("AMD".to_string())
            } else {
                None
            }
        })
    });
    let model = match (
        driver.as_deref(),
        device_id.map(str::trim).filter(|s| !s.is_empty()),
    ) {
        (Some(d), Some(dev)) if d.eq_ignore_ascii_case("amdxdna") => {
            Some(format!("AMD XDNA NPU ({dev})"))
        }
        (Some(d), Some(dev)) if d.contains("vpu") => Some(format!("Intel AI Boost NPU ({dev})")),
        (Some(d), _) => Some(format!("{d} ({accel_name})")),
        (None, Some(dev)) => Some(format!("{accel_name} ({dev})")),
        (None, None) => Some(accel_name.to_string()),
    };

    let utilization_percent = utilization_raw
        .and_then(|s| s.trim().parse::<f32>().ok())
        .filter(|v| v.is_finite())
        .map(|v| v.clamp(0.0, 100.0));
    let power_watts = power_microwatts.map(|uw| (uw as f32) / 1_000_000.0);

    NpuTelemetry {
        available: true,
        vendor,
        model,
        driver,
        utilization_percent,
        power_watts,
        memory_used_bytes,
        note: None,
    }
}

/// Builds [`NpuTelemetry`] from macOS Apple Silicon ANE sensor & `IOReport` readings.
pub fn build_macos_ane_npu_telemetry(
    apple_silicon: &AppleSiliconSensors,
    ane_busy_percent: Option<f32>,
) -> NpuTelemetry {
    let is_apple_silicon = apple_silicon
        .soc_model
        .as_deref()
        .is_some_and(|m| m.to_ascii_lowercase().contains("apple"));
    let available =
        is_apple_silicon || apple_silicon.ane_power_watts.is_some() || ane_busy_percent.is_some();

    if !available {
        return NpuTelemetry {
            available: false,
            note: Some("Apple Neural Engine (ANE) not detected on this Mac.".to_string()),
            ..Default::default()
        };
    }

    NpuTelemetry {
        available: true,
        vendor: Some("Apple".to_string()),
        model: Some(
            apple_silicon
                .soc_model
                .as_deref()
                .map(|m| format!("{m} ANE"))
                .unwrap_or_else(|| "Apple Neural Engine".to_string()),
        ),
        driver: Some("AppleANE / IOReport".to_string()),
        utilization_percent: ane_busy_percent.map(|v| v.clamp(0.0, 100.0)),
        power_watts: apple_silicon.ane_power_watts,
        memory_used_bytes: None,
        note: (ane_busy_percent.is_none() && apple_silicon.ane_power_watts.is_none())
            .then(|| "ANE detected via SoC; live IOReport ANE residency unavailable.".to_string()),
    }
}

/// Builds [`NpuTelemetry`] from Windows PDH `\GPU Engine(*NPU*)\Utilization Percentage` summary.
pub fn build_windows_npu_from_pdh(pdh: Option<&PdhGpuUtilizationSummary>) -> NpuTelemetry {
    if let Some(summary) = pdh
        && let Some(pct) = summary.npu_busy_percent
    {
        return NpuTelemetry {
            available: true,
            vendor: Some("Windows NPU".to_string()),
            model: Some("WDDM / MCDM NPU Engine".to_string()),
            driver: Some("PDH GPU Engine (*NPU*)".to_string()),
            utilization_percent: Some(pct.clamp(0.0, 100.0)),
            power_watts: None,
            memory_used_bytes: None,
            note: None,
        };
    }

    NpuTelemetry {
        available: false,
        note: Some(
            "Windows NPU PDH counters (\\GPU Engine(*NPU*)\\Utilization Percentage) unavailable or no NPU detected."
                .to_string(),
        ),
        ..Default::default()
    }
}

#[cfg(target_os = "linux")]
fn sample_linux_accel_npu() -> NpuTelemetry {
    use std::fs;
    use std::path::Path;

    let accel_root = Path::new("/sys/class/accel");
    let Ok(entries) = fs::read_dir(accel_root) else {
        return NpuTelemetry {
            available: false,
            note: Some("No Linux /sys/class/accel NPU device found.".to_string()),
            ..Default::default()
        };
    };

    let mut accels: Vec<_> = entries
        .flatten()
        .filter_map(|e| {
            let name = e.file_name().to_string_lossy().into_owned();
            name.starts_with("accel").then_some((name, e.path()))
        })
        .collect();
    accels.sort_by(|a, b| a.0.cmp(&b.0));

    if let Some((name, path)) = accels.into_iter().next() {
        let dev_dir = path.join("device");
        let driver = fs::read_link(dev_dir.join("driver"))
            .ok()
            .and_then(|p| p.file_name().map(|n| n.to_string_lossy().into_owned()));
        let vendor = fs::read_to_string(dev_dir.join("vendor")).ok();
        let device = fs::read_to_string(dev_dir.join("device")).ok();
        let util = fs::read_to_string(dev_dir.join("npu_busy_percent"))
            .or_else(|_| fs::read_to_string(dev_dir.join("utilization")))
            .or_else(|_| fs::read_to_string(dev_dir.join("busy_percent")))
            .ok();
        let mem_used = read_sysfs_u64(&dev_dir.join("mem_info_vram_used"))
            .or_else(|| read_sysfs_u64(&dev_dir.join("memory_used")));
        let power_uw = fs::read_dir(dev_dir.join("hwmon")).ok().and_then(|dirs| {
            dirs.flatten().find_map(|hw| {
                read_sysfs_u64(&hw.path().join("power1_input"))
                    .or_else(|| read_sysfs_u64(&hw.path().join("power1_average")))
            })
        });

        return parse_linux_accel_npu_sysfs(
            &name,
            driver.as_deref(),
            vendor.as_deref(),
            device.as_deref(),
            util.as_deref(),
            power_uw,
            mem_used,
        );
    }

    NpuTelemetry {
        available: false,
        note: Some("No Linux /sys/class/accel/accel* NPU device detected.".to_string()),
        ..Default::default()
    }
}

/// Parses Linux `/proc/<pid>/status` text and sums `voluntary_ctxt_switches` and
/// `nonvoluntary_ctxt_switches` as a cumulative process wakeup counter.
pub fn parse_linux_proc_status_ctxt_switches(raw: &str) -> Option<u64> {
    let mut voluntary: Option<u64> = None;
    let mut nonvoluntary: Option<u64> = None;

    for line in raw.lines() {
        let Some((key, val)) = line.split_once(':') else {
            continue;
        };
        match key.trim() {
            "voluntary_ctxt_switches" => {
                voluntary = val.trim().parse::<u64>().ok();
            }
            "nonvoluntary_ctxt_switches" => {
                nonvoluntary = val.trim().parse::<u64>().ok();
            }
            _ => {}
        }
    }

    match (voluntary, nonvoluntary) {
        (Some(v), Some(nv)) => Some(v.saturating_add(nv)),
        (Some(v), None) => Some(v),
        (None, Some(nv)) => Some(nv),
        (None, None) => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn windows_pdh_gpu_engine_parser_and_aggregator_work_on_linux() {
        let inst = "pid_4242_luid_0x00000000_0x00010A42_phys_0_eng_0_engtype_3D";
        let parsed = parse_pdh_gpu_engine_instance(inst).expect("valid pdh gpu instance");
        assert_eq!(parsed.pid, 4242);
        assert_eq!(parsed.luid_key, "luid_0x00000000_0x00010A42");
        assert_eq!(parsed.phys_index, 0);
        assert_eq!(parsed.eng_index, 0);
        assert_eq!(parsed.eng_type, "3D");

        assert!(parse_pdh_gpu_engine_instance("invalid_instance").is_none());

        let summary = aggregate_pdh_gpu_utilization(&[
            (
                "pid_100_luid_0x00000000_0x00010A42_phys_0_eng_0_engtype_3D",
                32.5,
            ),
            (
                "pid_200_luid_0x00000000_0x00010A42_phys_0_eng_0_engtype_3D",
                15.0,
            ),
            (
                "pid_200_luid_0x00000000_0x00010A42_phys_0_eng_1_engtype_Copy",
                4.0,
            ),
        ]);
        assert!((summary.total_busy_percent - 47.5).abs() < 0.01);
        assert_eq!(
            summary
                .by_luid_hex
                .get("luid_0x00000000_0x00010A42")
                .copied(),
            Some(47.5)
        );
        assert_eq!(summary.per_pid_usage.len(), 2);
        assert_eq!(summary.per_pid_usage[0].pid, 100);
        assert_eq!(summary.per_pid_usage[0].engine, "3D");
    }

    #[test]
    fn macos_ioaccelerator_and_ioreport_parsers_work_on_linux() {
        let ioreg_sample = r#"
+-o AGXAcceleratorG15S  <class AGXAcceleratorG15S, id 0x100000512, registered, matched, active, busy 0>
    {
      "model" = "Apple M3 Pro"
      "PerformanceStatistics" = {"In use system memory"=536870912,"Alloc system memory"=2147483648,"Device Utilization %"=24}
    }
"#;
        let gpus = parse_macos_ioaccelerator_ioreg(ioreg_sample);
        assert_eq!(gpus.len(), 1);
        assert_eq!(gpus[0].card, "AGXAcceleratorG15S");
        assert_eq!(gpus[0].vendor, "Apple M3 Pro");
        assert_eq!(gpus[0].busy_percent, Some(24.0));
        assert_eq!(gpus[0].vram_used_bytes, Some(536_870_912));
        assert_eq!(gpus[0].vram_total_bytes, Some(2_147_483_648));

        let ioreport = parse_macos_ioreport_channels(
            &[
                ("GPU Stats", "GPUPH", 350, 1000),
                ("ANE Stats", "IDLE", 800, 1000),
                ("Energy Model", "GPU Energy", 4_200_000, 0),
                ("Energy Model", "GPU SRAM Energy", 800_000, 0),
                ("Energy Model", "ANE Energy", 800_000, 0),
                ("Energy Model", "ECPU", 1_500_000, 0),
                ("Energy Model", "PCPU", 3_500_000, 0),
            ],
            1.0,
        );
        assert_eq!(ioreport.gpu_busy_percent, Some(35.0));
        assert!((ioreport.ane_busy_percent.expect("ane busy") - 20.0).abs() < 0.01);
        assert!((ioreport.gpu_power_watts.expect("gpu w") - 5.0).abs() < 0.01);
        assert!((ioreport.ane_power_watts.expect("ane w") - 0.8).abs() < 0.01);
        assert!((ioreport.cpu_power_watts.expect("cpu w") - 5.0).abs() < 0.01);

        // Verify multi-state residency collapsing and unit normalization helpers.
        let gpu_state = summarize_ioreport_state_residencies(
            "GPU Stats",
            "GPUPH",
            &[("OFF", 700), ("P1", 200), ("P2", 100)],
        )
        .expect("gpu state");
        assert_eq!(gpu_state.1, "IDLE");
        assert_eq!(gpu_state.2, 700);
        assert_eq!(gpu_state.3, 1000);

        let ane_state = summarize_ioreport_state_residencies(
            "ANE Stats",
            "ANE",
            &[("ACTIVE", 250), ("IDLE", 750)],
        )
        .expect("ane state");
        assert_eq!(normalize_ioreport_energy_uj(4_200, Some("mJ")), 4_200_000);
        assert_eq!(
            normalize_ioreport_energy_uj(4_200_000_000, Some("nJ")),
            4_200_000
        );
        assert_eq!(
            normalize_ioreport_energy_uj(4_200_000, Some("uJ")),
            4_200_000
        );

        let summarized = parse_macos_ioreport_channels(
            &[
                (
                    gpu_state.0.as_str(),
                    gpu_state.1.as_str(),
                    gpu_state.2,
                    gpu_state.3,
                ),
                (
                    ane_state.0.as_str(),
                    ane_state.1.as_str(),
                    ane_state.2,
                    ane_state.3,
                ),
                (
                    "Energy Model",
                    "GPU Energy",
                    normalize_ioreport_energy_uj(2_500, Some("mJ")),
                    0,
                ),
            ],
            1.0,
        );
        assert!((summarized.gpu_busy_percent.expect("gpu") - 30.0).abs() < 0.01);
        assert!((summarized.ane_busy_percent.expect("ane") - 25.0).abs() < 0.01);
        assert!((summarized.gpu_power_watts.expect("gpu w") - 2.5).abs() < 0.01);
    }

    #[test]
    fn mon02_cf_model_bytes_and_ioreport_simple_int_decoding() {
        assert_eq!(
            decode_cf_model_bytes(b"Apple M3 Max\0\0\0").as_deref(),
            Some("Apple M3 Max")
        );
        assert_eq!(decode_cf_model_bytes(b"\0\0  "), None);
        assert_eq!(decode_ioreport_simple_int(0), Some(0));
        assert_eq!(decode_ioreport_simple_int(4_200_000), Some(4_200_000));
        assert_eq!(decode_ioreport_simple_int(-1), None);
        assert_eq!(decode_ioreport_simple_int(i64::MIN), None);
    }

    #[test]
    fn wave5a_nvidia_smi_amd_sysfs_and_merge_parsers() {
        let smi_csv = "\
NVIDIA GeForce RTX 4090, 42, 6144, 24576, 58, 185.4, 35, 2520, 10501
NVIDIA Tesla T4, [N/A], 1024, 15360, 44, [Not Supported], [N/A], 1590, 5000
";
        let smi_gpus = parse_nvidia_smi_gpu_csv(smi_csv);
        assert_eq!(smi_gpus.len(), 2);
        assert_eq!(smi_gpus[0].vendor, "NVIDIA");
        assert!(smi_gpus[0].card.contains("RTX 4090"));
        assert_eq!(smi_gpus[0].busy_percent, Some(42.0));
        assert_eq!(smi_gpus[0].vram_used_bytes, Some(6144 * 1024 * 1024));
        assert_eq!(smi_gpus[0].vram_total_bytes, Some(24576 * 1024 * 1024));
        assert_eq!(smi_gpus[0].temp_celsius, Some(58.0));
        assert_eq!(smi_gpus[0].power_watts, Some(185.4));
        assert_eq!(smi_gpus[0].fan_percent, Some(35));
        assert_eq!(smi_gpus[0].core_clock_mhz, Some(2520));
        assert_eq!(smi_gpus[0].mem_clock_mhz, Some(10501));
        assert_eq!(smi_gpus[1].busy_percent, None);
        assert_eq!(smi_gpus[1].fan_percent, None);

        let apps_csv = "\
4242, /usr/bin/python3, 4096
5150, llama-server, 8192
";
        let apps = parse_nvidia_smi_compute_apps_csv(apps_csv);
        assert_eq!(apps.len(), 2);
        assert_eq!(apps[0].pid, 5150);
        assert_eq!(apps[0].vram_bytes, 8192 * 1024 * 1024);
        assert_eq!(apps[0].driver, "nvidia");

        // Merging nvidia-smi enriches an existing NVIDIA DRM/DXGI card in place.
        let mut cards = vec![GpuDeviceTelemetry {
            card: "card0".to_string(),
            vendor: "NVIDIA".to_string(),
            ..Default::default()
        }];
        merge_nvidia_smi_into_gpus(&mut cards, smi_gpus);
        assert_eq!(cards.len(), 2);
        assert_eq!(cards[0].temp_celsius, Some(58.0));
        assert_eq!(cards[0].fan_percent, Some(35));
        assert_eq!(cards[0].core_clock_mhz, Some(2520));

        // AMD pp_dpm_sclk active frequency parsing.
        let sclk = "0: 500Mhz \n1: 1200Mhz\n2: 2350Mhz *\n";
        assert_eq!(parse_amd_pp_dpm_active_mhz(sclk), Some(2350));
    }

    #[test]
    fn wave5a_linux_hwmon_fan_and_thermal_throttle_parsers() {
        let fan = parse_linux_hwmon_fan_reading(
            Some("CPU Fan"),
            "nct6798 Fan 1",
            "1650\n",
            Some("400"),
            Some("2400"),
            Some("1600"),
            Some("128"),
        )
        .expect("fan reading");
        assert_eq!(fan.label, "CPU Fan");
        assert_eq!(fan.rpm, 1650);
        assert_eq!(fan.min_rpm, Some(400));
        assert_eq!(fan.max_rpm, Some(2400));
        assert_eq!(fan.target_rpm, Some(1600));
        assert!((fan.percent.unwrap() - 50.196).abs() < 0.5);

        assert_eq!(
            parse_linux_thermal_throttle_counts(&[0, 0], &[false]),
            ThermalThrottleState::Nominal
        );
        assert_eq!(
            parse_linux_thermal_throttle_counts(&[3], &[false]),
            ThermalThrottleState::Fair
        );
        assert_eq!(
            parse_linux_thermal_throttle_counts(&[25], &[false]),
            ThermalThrottleState::Serious
        );
        assert_eq!(
            parse_linux_thermal_throttle_counts(&[0], &[true]),
            ThermalThrottleState::Critical
        );
    }

    #[test]
    fn wave5a_macos_thermal_fan_fanless_and_smc_decoding() {
        assert_eq!(
            parse_macos_thermal_pressure(
                Some("0"),
                Some("Note: No thermal warning level has been recorded.")
            ),
            ThermalThrottleState::Nominal
        );
        assert_eq!(
            parse_macos_thermal_pressure(Some("45"), Some("CPU_Speed_Limit = 72")),
            ThermalThrottleState::Serious
        );
        assert_eq!(
            parse_macos_thermal_pressure(None, Some("Thermal level: Critical")),
            ThermalThrottleState::Critical
        );

        let ioreg_fans = "\
+-o Fan #0  <class IORegistryEntry>\n\
    \"FanLabel\" = \"Left Fan\"\n\
    \"ActualSpeed\" = 2150\n\
    \"MinSpeed\" = 1200\n\
    \"MaxSpeed\" = 5200\n\
    \"TargetSpeed\" = 2200\n\
";
        let parsed_fans = parse_macos_ioreg_fans(ioreg_fans);
        assert_eq!(parsed_fans.len(), 1);
        assert_eq!(parsed_fans[0].label, "Left Fan");
        assert_eq!(parsed_fans[0].rpm, 2150);
        assert_eq!(parsed_fans[0].max_rpm, Some(5200));

        assert!(detect_macos_fanless_hint(Some("Mac14,2"), None, &[]));
        assert!(detect_macos_fanless_hint(
            Some("MacBookPro18,1"),
            Some(0),
            &[]
        ));
        assert!(!detect_macos_fanless_hint(
            Some("MacBookPro18,1"),
            Some(2),
            &parsed_fans
        ));

        // Intel `fpe2` (2000.0 RPM => 8000 => 0x1F40) and Apple Silicon `flt ` LE f32.
        assert_eq!(
            decode_smc_numeric_bytes(*b"fpe2", &[0x1F, 0x40]),
            Some(2000.0)
        );
        assert_eq!(
            decode_smc_numeric_bytes(*b"flt ", &1850.5f32.to_le_bytes()),
            Some(1850.5)
        );
    }

    #[test]
    fn wave5a_windows_cim_fan_thermal_zone_and_legacy_snapshot_serde() {
        let fans_json = r#"[{"Name":"CPU Cooling Fan","DesiredSpeed":1950,"VariableSpeed":true},{"Name":"Empty","DesiredSpeed":0}]"#;
        let fans = parse_windows_fan_cim_json(fans_json);
        assert_eq!(fans.len(), 1);
        assert_eq!(fans[0].label, "CPU Cooling Fan");
        assert_eq!(fans[0].rpm, 1950);

        let zones_json = r#"{"InstanceName":"ACPI\\ThermalZone\\TZ00_0","CurrentTemperature":3232,"CriticalTripPoint":3782}"#;
        let (readings, state) = parse_windows_thermal_zone_json(zones_json);
        assert_eq!(readings.len(), 1);
        assert!((readings[0].celsius - 50.05).abs() < 0.1);
        assert_eq!(state, ThermalThrottleState::Nominal);

        let hot_json =
            r#"[{"InstanceName":"TZ01","CurrentTemperature":3770,"CriticalTripPoint":3782}]"#;
        let (_, hot_state) = parse_windows_thermal_zone_json(hot_json);
        assert_eq!(hot_state, ThermalThrottleState::Critical);

        let legacy_deep = r#"{
            "captured_at": "2026-01-01T00:00:00Z",
            "platform": "linux",
            "apple_silicon": null,
            "linux_psi": null,
            "gpus": [{"card": "card0", "vendor": "AMD", "busy_percent": 12.0, "vram_used_bytes": null, "vram_total_bytes": null, "temp_celsius": 45.0}],
            "process_gpu_usage": [],
            "notes": []
        }"#;
        let decoded: DeepSensorsSnapshot = serde_json::from_str(legacy_deep).expect("legacy deep");
        assert!(decoded.fans.is_empty());
        assert_eq!(decoded.thermal_throttle, ThermalThrottleState::Unknown);
        assert!(!decoded.fanless_hint);
        assert_eq!(decoded.gpus[0].fan_rpm, None);
        assert_eq!(decoded.gpus[0].core_clock_mhz, None);
    }

    #[test]
    fn select_ambient_fan_rpm_picks_highest_positive_rpm() {
        assert_eq!(select_ambient_fan_rpm(&[]), None);
        assert_eq!(
            select_ambient_fan_rpm(&[FanSensorReading {
                label: "Idle Fan".into(),
                rpm: 0,
                ..Default::default()
            }]),
            None
        );
        let fans = vec![
            FanSensorReading {
                label: "Left Fan".into(),
                rpm: 1420,
                ..Default::default()
            },
            FanSensorReading {
                label: "Right Fan".into(),
                rpm: 2180,
                ..Default::default()
            },
            FanSensorReading {
                label: "Stopped Fan".into(),
                rpm: 0,
                ..Default::default()
            },
        ];
        assert_eq!(select_ambient_fan_rpm(&fans), Some(2180));
    }
}
