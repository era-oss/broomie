//! Read-only hardware health telemetry: battery wear/cycle count and NVMe/SSD S.M.A.R.T. metrics.

#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::Value;

#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
use crate::cmd::run_command_bounded;

const NVME_DATA_UNIT_BYTES: f64 = 512_000.0;
const BYTES_PER_TB: f64 = 1_000_000_000_000.0;
#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
const HARDWARE_CMD_TIMEOUT: Duration = Duration::from_millis(1500);
#[cfg(target_os = "windows")]
const WINDOWS_PS_TIMEOUT: Duration = Duration::from_secs(5);
#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
const HARDWARE_BUDGET: Duration = Duration::from_millis(1900);
#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
const MAX_CMD_OUTPUT_BYTES: u64 = 512 * 1024;

/// Battery charge, cycle count, and maximum-capacity health telemetry.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BatteryHealth {
    /// Whether a battery is physically present.
    pub present: bool,
    /// Current state of charge percentage (`0.0..=100.0`).
    pub percent: Option<f32>,
    /// Whether the battery is actively charging.
    pub charging: bool,
    /// Cumulative charge cycle count, if reported.
    pub cycle_count: Option<u32>,
    /// Current full-charge capacity relative to design capacity (`0.0..=100.0`).
    pub max_capacity_percent: Option<f32>,
    /// Concise human-readable summary.
    pub detail: String,
}

/// Per-disk S.M.A.R.T. wear, thermal, and endurance telemetry.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DiskSmartHealth {
    /// OS device identifier (e.g. `/dev/nvme0`, `/dev/disk0`, `PhysicalDrive0`).
    pub device: String,
    /// Reported drive model name, if available.
    pub model: Option<String>,
    /// Percentage of rated drive endurance consumed (`0..=255` per NVMe spec).
    pub wear_percent_used: Option<u8>,
    /// Drive temperature in degrees Celsius.
    pub temperature_celsius: Option<f32>,
    /// Cumulative power-on hours.
    pub power_on_hours: Option<u64>,
    /// Total host data written in decimal terabytes (TB, `10^12` bytes).
    pub data_units_written_tb: Option<f64>,
    /// Overall S.M.A.R.T. pass/fail status (`Some(false)` indicates failing).
    pub healthy: Option<bool>,
    /// Concise human-readable summary.
    pub detail: String,
}

/// Aggregated read-only hardware health snapshot (battery + S.M.A.R.T. disks).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HardwareHealthSnapshot {
    /// Primary battery telemetry, if a battery is detected.
    pub battery: Option<BatteryHealth>,
    /// S.M.A.R.T. telemetry for detected physical drives.
    pub smart_disks: Vec<DiskSmartHealth>,
}

fn parse_trimmed_f64(raw: Option<&str>) -> Option<f64> {
    let val: f64 = raw?.trim().parse().ok()?;
    val.is_finite().then_some(val)
}

fn parse_trimmed_u32(raw: Option<&str>) -> Option<u32> {
    raw?.trim().parse().ok()
}

fn format_battery_detail(
    present: bool,
    percent: Option<f32>,
    charging: bool,
    status_label: Option<&str>,
    cycle_count: Option<u32>,
    max_capacity_percent: Option<f32>,
) -> String {
    if !present {
        return "No battery present".to_string();
    }

    let mut parts = Vec::new();
    if let Some(pct) = percent {
        let state = if charging {
            "charging"
        } else if let Some(label) = status_label
            && !label.is_empty()
        {
            label
        } else {
            "discharging"
        };
        parts.push(format!("{pct:.0}% ({state})"));
    } else if charging {
        parts.push("charging".to_string());
    }

    if let Some(cap) = max_capacity_percent {
        parts.push(format!("health {cap:.1}%"));
    }
    if let Some(cycles) = cycle_count {
        parts.push(format!("{cycles} cycles"));
    }

    if parts.is_empty() {
        "Battery present".to_string()
    } else {
        parts.join(", ")
    }
}

/// Parses Linux `/sys/class/power_supply/BAT*` attribute strings into [`BatteryHealth`].
pub fn parse_linux_battery_values(
    capacity: Option<&str>,
    status: Option<&str>,
    cycles: Option<&str>,
    full: Option<&str>,
    design: Option<&str>,
) -> BatteryHealth {
    let percent = parse_trimmed_f64(capacity).map(|v| v.clamp(0.0, 100.0) as f32);
    let status_trimmed = status.map(str::trim).filter(|s| !s.is_empty());
    let charging = status_trimmed.is_some_and(|s| s.eq_ignore_ascii_case("charging"));
    let cycle_count = parse_trimmed_u32(cycles);

    let max_capacity_percent = match (parse_trimmed_f64(full), parse_trimmed_f64(design)) {
        (Some(f), Some(d)) if f >= 0.0 && d > 0.0 => {
            Some(((f / d) * 100.0).clamp(0.0, 100.0) as f32)
        }
        _ => None,
    };

    let present = percent.is_some()
        || status_trimmed.is_some()
        || cycle_count.is_some()
        || max_capacity_percent.is_some();

    let status_lower = status_trimmed.map(str::to_ascii_lowercase);
    let detail = format_battery_detail(
        present,
        percent,
        charging,
        status_lower.as_deref(),
        cycle_count,
        max_capacity_percent,
    );

    BatteryHealth {
        present,
        percent,
        charging,
        cycle_count,
        max_capacity_percent,
        detail,
    }
}

/// Parses macOS `ioreg -rn AppleSmartBattery` output into [`BatteryHealth`].
pub fn parse_macos_ioreg_battery(raw: &str) -> Option<BatteryHealth> {
    let mut battery_installed: Option<bool> = None;
    let mut is_charging: Option<bool> = None;
    let mut current_capacity: Option<f64> = None;
    let mut max_capacity: Option<f64> = None;
    let mut apple_raw_max: Option<f64> = None;
    let mut nominal_charge_cap: Option<f64> = None;
    let mut design_capacity: Option<f64> = None;
    let mut cycle_count: Option<u32> = None;

    for line in raw.lines() {
        let Some((lhs, rhs)) = line.split_once('=') else {
            continue;
        };
        let key = lhs.trim().trim_matches('"');
        let val = rhs.trim();

        match key {
            "BatteryInstalled" if battery_installed.is_none() => {
                battery_installed = parse_ioreg_bool(val);
            }
            "IsCharging" if is_charging.is_none() => {
                is_charging = parse_ioreg_bool(val);
            }
            "CurrentCapacity" if current_capacity.is_none() => {
                current_capacity = val.parse::<f64>().ok().filter(|v| v.is_finite());
            }
            "MaxCapacity" if max_capacity.is_none() => {
                max_capacity = val.parse::<f64>().ok().filter(|v| v.is_finite());
            }
            "AppleRawMaxCapacity" if apple_raw_max.is_none() => {
                apple_raw_max = val.parse::<f64>().ok().filter(|v| v.is_finite());
            }
            "NominalChargeCapacity" if nominal_charge_cap.is_none() => {
                nominal_charge_cap = val.parse::<f64>().ok().filter(|v| v.is_finite());
            }
            "DesignCapacity" if design_capacity.is_none() => {
                design_capacity = val.parse::<f64>().ok().filter(|v| v.is_finite());
            }
            "CycleCount" if cycle_count.is_none() => {
                cycle_count = val.parse::<u32>().ok();
            }
            _ => {}
        }
    }

    let has_any_signal = battery_installed.is_some()
        || current_capacity.is_some()
        || max_capacity.is_some()
        || cycle_count.is_some()
        || design_capacity.is_some();
    if !has_any_signal {
        return None;
    }

    let present = battery_installed.unwrap_or(true);
    if !present {
        return Some(BatteryHealth {
            present: false,
            percent: None,
            charging: false,
            cycle_count: None,
            max_capacity_percent: None,
            detail: "No battery present".to_string(),
        });
    }

    let charging = is_charging.unwrap_or(false);
    let percent = match (current_capacity, max_capacity) {
        (Some(cur), Some(max)) if cur >= 0.0 && max > 0.0 => {
            Some(((cur / max) * 100.0).clamp(0.0, 100.0) as f32)
        }
        (Some(cur), None) if (0.0..=100.0).contains(&cur) => Some(cur as f32),
        _ => None,
    };

    // On Apple Silicon, MaxCapacity is 100 (percentage scale) while AppleRawMaxCapacity /
    // NominalChargeCapacity report actual mAh alongside DesignCapacity.
    let full_mah = apple_raw_max
        .or(nominal_charge_cap)
        .or(match (max_capacity, design_capacity) {
            (Some(max), Some(design)) if max > 100.0 || design <= 100.0 => Some(max),
            _ => None,
        });

    let max_capacity_percent = match (full_mah, design_capacity) {
        (Some(full), Some(design)) if full >= 0.0 && design > 0.0 => {
            Some(((full / design) * 100.0).clamp(0.0, 100.0) as f32)
        }
        _ => None,
    };

    let detail = format_battery_detail(
        true,
        percent,
        charging,
        None,
        cycle_count,
        max_capacity_percent,
    );

    Some(BatteryHealth {
        present: true,
        percent,
        charging,
        cycle_count,
        max_capacity_percent,
        detail,
    })
}

fn parse_ioreg_bool(val: &str) -> Option<bool> {
    let trimmed = val.trim();
    if trimmed.eq_ignore_ascii_case("yes") || trimmed.eq_ignore_ascii_case("true") {
        Some(true)
    } else if trimmed.eq_ignore_ascii_case("no") || trimmed.eq_ignore_ascii_case("false") {
        Some(false)
    } else {
        None
    }
}

fn json_u64(v: &Value) -> Option<u64> {
    if let Some(u) = v.as_u64() {
        Some(u)
    } else if let Some(f) = v.as_f64()
        && f.is_finite()
        && f >= 0.0
    {
        Some(f.round() as u64)
    } else {
        None
    }
}

fn json_f64(v: &Value) -> Option<f64> {
    v.as_f64().filter(|f| f.is_finite())
}

fn json_u8_clamped(v: &Value) -> Option<u8> {
    json_u64(v).map(|u| u.min(u64::from(u8::MAX)) as u8)
}

fn data_units_to_tb(units: f64) -> Option<f64> {
    if units.is_finite() && units >= 0.0 {
        Some((units * NVME_DATA_UNIT_BYTES) / BYTES_PER_TB)
    } else {
        None
    }
}

fn format_disk_detail(
    device: &str,
    model: Option<&str>,
    wear_percent_used: Option<u8>,
    temperature_celsius: Option<f32>,
    data_units_written_tb: Option<f64>,
    healthy: Option<bool>,
) -> String {
    let mut parts = Vec::new();
    if let Some(m) = model.filter(|s| !s.is_empty()) {
        parts.push(m.to_string());
    } else {
        parts.push(device.to_string());
    }

    match healthy {
        Some(true) => parts.push("SMART PASSED".to_string()),
        Some(false) => parts.push("SMART FAILED".to_string()),
        None => {}
    }

    if let Some(wear) = wear_percent_used {
        parts.push(format!("{wear}% wear"));
    }
    if let Some(tb) = data_units_written_tb {
        parts.push(format!("{tb:.2} TBW"));
    }
    if let Some(temp) = temperature_celsius {
        parts.push(format!("{temp:.0}°C"));
    }

    parts.join(", ")
}

/// Parses `smartctl -j -H -A` JSON output into [`DiskSmartHealth`].
pub fn parse_smartctl_json(device: &str, raw: &str) -> Option<DiskSmartHealth> {
    let root: Value = serde_json::from_str(raw).ok()?;
    let obj = root.as_object()?;

    let model = obj
        .get("model_name")
        .or_else(|| obj.get("scsi_model_name"))
        .or_else(|| obj.get("product"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string);

    let healthy = obj
        .get("smart_status")
        .and_then(|s| s.get("passed"))
        .and_then(Value::as_bool);

    let nvme_log = obj.get("nvme_smart_health_information_log");

    let wear_percent_used = nvme_log
        .and_then(|l| l.get("percentage_used").or_else(|| l.get("percent_used")))
        .and_then(json_u8_clamped);

    let temperature_celsius = obj
        .get("temperature")
        .and_then(|t| t.get("current"))
        .and_then(json_f64)
        .or_else(|| {
            nvme_log
                .and_then(|l| l.get("temperature"))
                .and_then(json_f64)
        })
        .map(|t| t as f32);

    let power_on_hours = obj
        .get("power_on_time")
        .and_then(|p| p.get("hours"))
        .and_then(json_u64)
        .or_else(|| {
            nvme_log
                .and_then(|l| l.get("power_on_hours"))
                .and_then(json_u64)
        });

    let data_units_written_tb = nvme_log
        .and_then(|l| l.get("data_units_written"))
        .and_then(json_f64)
        .and_then(data_units_to_tb);

    if model.is_none()
        && healthy.is_none()
        && wear_percent_used.is_none()
        && temperature_celsius.is_none()
        && power_on_hours.is_none()
        && data_units_written_tb.is_none()
    {
        return None;
    }

    let detail = format_disk_detail(
        device,
        model.as_deref(),
        wear_percent_used,
        temperature_celsius,
        data_units_written_tb,
        healthy,
    );

    Some(DiskSmartHealth {
        device: device.to_string(),
        model,
        wear_percent_used,
        temperature_celsius,
        power_on_hours,
        data_units_written_tb,
        healthy,
        detail,
    })
}

/// Parses `nvme smart-log -o json` output into [`DiskSmartHealth`].
pub fn parse_nvme_smart_json(device: &str, raw: &str) -> Option<DiskSmartHealth> {
    let root: Value = serde_json::from_str(raw).ok()?;
    let obj = root.as_object()?;

    let model = obj
        .get("model")
        .or_else(|| obj.get("mn"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string);

    let wear_percent_used = obj
        .get("percent_used")
        .or_else(|| obj.get("percentage_used"))
        .and_then(json_u8_clamped);

    // `nvme-cli` reports temperature in Kelvin (e.g. 310 K) in older releases and Celsius
    // (e.g. 37 C) in newer releases; values > 200 are unambiguously Kelvin.
    let temperature_celsius = obj
        .get("temperature")
        .and_then(json_f64)
        .map(|t| if t > 200.0 { t - 273.15 } else { t })
        .map(|t| t as f32);

    let power_on_hours = obj.get("power_on_hours").and_then(json_u64);

    let data_units_written_tb = obj
        .get("data_units_written")
        .and_then(json_f64)
        .and_then(data_units_to_tb);

    let critical_warning = obj.get("critical_warning").and_then(json_u64);
    let avail_spare = obj.get("avail_spare").and_then(json_u64);
    let spare_thresh = obj.get("spare_thresh").and_then(json_u64);

    let healthy = critical_warning.map(|cw| {
        if cw != 0 {
            return false;
        }
        if let (Some(avail), Some(thresh)) = (avail_spare, spare_thresh)
            && avail < thresh
        {
            return false;
        }
        true
    });

    if model.is_none()
        && wear_percent_used.is_none()
        && temperature_celsius.is_none()
        && power_on_hours.is_none()
        && data_units_written_tb.is_none()
        && healthy.is_none()
    {
        return None;
    }

    let detail = format_disk_detail(
        device,
        model.as_deref(),
        wear_percent_used,
        temperature_celsius,
        data_units_written_tb,
        healthy,
    );

    Some(DiskSmartHealth {
        device: device.to_string(),
        model,
        wear_percent_used,
        temperature_celsius,
        power_on_hours,
        data_units_written_tb,
        healthy,
        detail,
    })
}

/// Samples read-only battery and S.M.A.R.T. disk health on the current host.
///
/// Degrades gracefully on VMs, desktops without batteries, and unprivileged users,
/// and enforces bounded command timeouts (`<= 2s`).
pub fn sample_hardware_health() -> HardwareHealthSnapshot {
    #[cfg(target_os = "linux")]
    {
        sample_linux()
    }
    #[cfg(target_os = "macos")]
    {
        sample_macos()
    }
    #[cfg(target_os = "windows")]
    {
        sample_windows()
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        HardwareHealthSnapshot {
            battery: None,
            smart_disks: Vec::new(),
        }
    }
}

#[cfg(target_os = "linux")]
fn sample_linux() -> HardwareHealthSnapshot {
    use std::fs;
    use std::path::{Path, PathBuf};
    use std::time::Instant;

    let deadline = Instant::now() + HARDWARE_BUDGET;

    let battery = sample_linux_battery(Path::new("/sys/class/power_supply"));
    let mut smart_disks = Vec::new();

    let Ok(entries) = fs::read_dir("/sys/class/nvme") else {
        return HardwareHealthSnapshot {
            battery,
            smart_disks,
        };
    };

    let mut nvme_dirs: Vec<PathBuf> = entries
        .flatten()
        .map(|e| e.path())
        .filter(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.starts_with("nvme"))
        })
        .collect();
    nvme_dirs.sort();

    for nvme_dir in nvme_dirs.into_iter().take(8) {
        let Some(name) = nvme_dir.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        let device = format!("/dev/{name}");
        let sysfs_model = fs::read_to_string(nvme_dir.join("model"))
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        let sysfs_temp = read_linux_nvme_hwmon_temp(&nvme_dir);

        let remaining = deadline.saturating_duration_since(Instant::now());
        let cmd_timeout = remaining.min(HARDWARE_CMD_TIMEOUT);

        let cli_disk = if !cmd_timeout.is_zero() {
            run_command_bounded(
                "nvme",
                &["smart-log", &device, "-o", "json"],
                cmd_timeout,
                MAX_CMD_OUTPUT_BYTES,
            )
            .and_then(|out| parse_nvme_smart_json(&device, &out))
            .or_else(|| {
                let rem = deadline
                    .saturating_duration_since(Instant::now())
                    .min(HARDWARE_CMD_TIMEOUT);
                run_command_bounded(
                    "smartctl",
                    &["-j", "-H", "-A", &device],
                    rem,
                    MAX_CMD_OUTPUT_BYTES,
                )
                .and_then(|out| parse_smartctl_json(&device, &out))
            })
        } else {
            None
        };

        let disk = match cli_disk {
            Some(parsed) => enrich_linux_disk(parsed, sysfs_model, sysfs_temp),
            None => {
                let detail = format_disk_detail(
                    &device,
                    sysfs_model.as_deref(),
                    None,
                    sysfs_temp,
                    None,
                    None,
                );
                DiskSmartHealth {
                    device,
                    model: sysfs_model,
                    wear_percent_used: None,
                    temperature_celsius: sysfs_temp,
                    power_on_hours: None,
                    data_units_written_tb: None,
                    healthy: None,
                    detail,
                }
            }
        };

        smart_disks.push(disk);
    }

    HardwareHealthSnapshot {
        battery,
        smart_disks,
    }
}

#[cfg(target_os = "linux")]
fn sample_linux_battery(base: &std::path::Path) -> Option<BatteryHealth> {
    use std::fs;

    let entries = fs::read_dir(base).ok()?;
    let mut bat_dirs: Vec<_> = entries
        .flatten()
        .map(|e| e.path())
        .filter(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.starts_with("BAT"))
        })
        .collect();
    bat_dirs.sort();

    for dir in bat_dirs {
        if let Ok(present_raw) = fs::read_to_string(dir.join("present"))
            && present_raw.trim() == "0"
        {
            continue;
        }
        let capacity = fs::read_to_string(dir.join("capacity")).ok();
        let status = fs::read_to_string(dir.join("status")).ok();
        let cycles = fs::read_to_string(dir.join("cycle_count")).ok();
        let full = fs::read_to_string(dir.join("charge_full"))
            .or_else(|_| fs::read_to_string(dir.join("energy_full")))
            .ok();
        let design = fs::read_to_string(dir.join("charge_full_design"))
            .or_else(|_| fs::read_to_string(dir.join("energy_full_design")))
            .ok();

        let parsed = parse_linux_battery_values(
            capacity.as_deref(),
            status.as_deref(),
            cycles.as_deref(),
            full.as_deref(),
            design.as_deref(),
        );
        if parsed.present {
            return Some(parsed);
        }
    }

    None
}

#[cfg(target_os = "linux")]
fn read_linux_nvme_hwmon_temp(nvme_dir: &std::path::Path) -> Option<f32> {
    use std::fs;

    let entries = fs::read_dir(nvme_dir).ok()?;
    for entry in entries.flatten() {
        let name = entry.file_name();
        if !name.to_string_lossy().starts_with("hwmon") {
            continue;
        }
        let temp_path = entry.path().join("temp1_input");
        if let Ok(raw) = fs::read_to_string(temp_path)
            && let Ok(millic) = raw.trim().parse::<f64>()
            && millic.is_finite()
        {
            return Some((millic / 1000.0) as f32);
        }
    }
    None
}

#[cfg_attr(not(any(target_os = "linux", test)), allow(dead_code))]
fn enrich_linux_disk(
    mut parsed: DiskSmartHealth,
    sysfs_model: Option<String>,
    sysfs_temp: Option<f32>,
) -> DiskSmartHealth {
    let mut changed = false;
    if parsed.model.is_none() && sysfs_model.is_some() {
        parsed.model = sysfs_model;
        changed = true;
    }
    if parsed.temperature_celsius.is_none() && sysfs_temp.is_some() {
        parsed.temperature_celsius = sysfs_temp;
        changed = true;
    }
    if changed {
        parsed.detail = format_disk_detail(
            &parsed.device,
            parsed.model.as_deref(),
            parsed.wear_percent_used,
            parsed.temperature_celsius,
            parsed.data_units_written_tb,
            parsed.healthy,
        );
    }
    parsed
}

#[cfg_attr(
    not(any(target_os = "macos", target_os = "windows", test)),
    allow(dead_code)
)]
fn parse_smartctl_scan_devices(raw: &str, max_devices: usize) -> Vec<String> {
    let Ok(scan_json) = serde_json::from_str::<Value>(raw) else {
        return Vec::new();
    };
    let Some(devices) = scan_json.get("devices").and_then(Value::as_array) else {
        return Vec::new();
    };
    devices
        .iter()
        .filter_map(|dev| {
            dev.get("name")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToString::to_string)
        })
        .take(max_devices)
        .collect()
}

#[cfg(any(target_os = "macos", target_os = "windows"))]
fn collect_smartctl_disks(
    deadline: std::time::Instant,
    max_devices: usize,
) -> Vec<DiskSmartHealth> {
    use std::time::Instant;

    let mut smart_disks = Vec::new();
    let rem = deadline.saturating_duration_since(Instant::now());
    let Some(scan_raw) = run_command_bounded(
        "smartctl",
        &["--scan", "-j"],
        rem.min(HARDWARE_CMD_TIMEOUT),
        MAX_CMD_OUTPUT_BYTES,
    ) else {
        return smart_disks;
    };

    for dev_name in parse_smartctl_scan_devices(&scan_raw, max_devices) {
        let rem = deadline.saturating_duration_since(Instant::now());
        if rem.is_zero() {
            break;
        }
        if let Some(out) = run_command_bounded(
            "smartctl",
            &["-j", "-H", "-A", &dev_name],
            rem.min(HARDWARE_CMD_TIMEOUT),
            MAX_CMD_OUTPUT_BYTES,
        ) && let Some(disk) = parse_smartctl_json(&dev_name, &out)
        {
            smart_disks.push(disk);
        }
    }

    smart_disks
}

#[cfg_attr(not(any(target_os = "windows", test)), allow(dead_code))]
fn parse_windows_health_status(val: &Value) -> Option<bool> {
    if let Some(s) = val.as_str() {
        let trimmed = s.trim();
        if trimmed.eq_ignore_ascii_case("Healthy") {
            return Some(true);
        }
        if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("Unknown") {
            return None;
        }
        return Some(false);
    }

    match json_u64(val) {
        Some(0) => Some(true),
        Some(1 | 2) => Some(false),
        _ => None,
    }
}

#[cfg_attr(not(any(target_os = "windows", test)), allow(dead_code))]
fn parse_windows_hardware_json(raw: &str) -> Option<HardwareHealthSnapshot> {
    let root = serde_json::from_str::<Value>(raw.trim()).ok()?;
    let mut battery = None;
    let mut smart_disks = Vec::new();

    if let Some(bat) = root.get("Battery").filter(|v| !v.is_null()) {
        let percent = bat
            .get("EstimatedChargeRemaining")
            .and_then(json_f64)
            .map(|v| v.clamp(0.0, 100.0) as f32);
        let status_code = bat.get("BatteryStatus").and_then(json_u64);
        // Win32_Battery.BatteryStatus: 2 = AC/Unknown, 6..=9 = Charging states.
        let charging = status_code.is_some_and(|c| matches!(c, 6..=9));
        let detail = format_battery_detail(true, percent, charging, None, None, None);
        battery = Some(BatteryHealth {
            present: true,
            percent,
            charging,
            cycle_count: None,
            max_capacity_percent: None,
            detail,
        });
    }

    let disk_entries: Vec<&Value> = match root.get("Disks") {
        Some(Value::Array(arr)) => arr.iter().collect(),
        Some(obj @ Value::Object(_)) => vec![obj],
        _ => Vec::new(),
    };

    for disk in disk_entries {
        if !disk.is_object() {
            continue;
        }
        let dev_id_opt = disk.get("DeviceId").and_then(|v| {
            v.as_str()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToString::to_string)
                .or_else(|| json_u64(v).map(|n| n.to_string()))
        });
        let model = disk
            .get("FriendlyName")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string);
        let healthy = disk
            .get("HealthStatus")
            .and_then(parse_windows_health_status);
        let wear_percent_used = disk.get("Wear").and_then(json_u8_clamped);
        let temperature_celsius = disk.get("Temperature").and_then(json_f64).map(|t| t as f32);
        let power_on_hours = disk.get("PowerOnHours").and_then(json_u64);

        // PowerShell `@($null)` or empty WMI/CIM objects can yield `{}` with all-null fields;
        // skip ghost entries that carry neither a device ID nor any hardware metrics.
        if dev_id_opt.is_none()
            && model.is_none()
            && healthy.is_none()
            && wear_percent_used.is_none()
            && temperature_celsius.is_none()
            && power_on_hours.is_none()
        {
            continue;
        }

        let dev_id = dev_id_opt.unwrap_or_else(|| "0".to_string());
        let device = format!("PhysicalDrive{dev_id}");
        let detail = format_disk_detail(
            &device,
            model.as_deref(),
            wear_percent_used,
            temperature_celsius,
            None,
            healthy,
        );
        smart_disks.push(DiskSmartHealth {
            device,
            model,
            wear_percent_used,
            temperature_celsius,
            power_on_hours,
            data_units_written_tb: None,
            healthy,
            detail,
        });
    }

    Some(HardwareHealthSnapshot {
        battery,
        smart_disks,
    })
}

#[cfg(target_os = "macos")]
fn sample_macos() -> HardwareHealthSnapshot {
    use std::time::Instant;

    let deadline = Instant::now() + HARDWARE_BUDGET;
    let battery = run_command_bounded(
        "ioreg",
        &["-rn", "AppleSmartBattery"],
        HARDWARE_CMD_TIMEOUT,
        MAX_CMD_OUTPUT_BYTES,
    )
    .and_then(|out| parse_macos_ioreg_battery(&out))
    .filter(|b| b.present);

    let smart_disks = collect_smartctl_disks(deadline, 4);

    HardwareHealthSnapshot {
        battery,
        smart_disks,
    }
}

#[cfg(target_os = "windows")]
fn sample_windows() -> HardwareHealthSnapshot {
    use std::time::Instant;

    let ps_script = concat!(
        "$bat = Get-CimInstance -ClassName Win32_Battery -ErrorAction SilentlyContinue | Select-Object -First 1 EstimatedChargeRemaining,BatteryStatus;",
        "$disks = @(Get-PhysicalDisk -ErrorAction SilentlyContinue | Where-Object { $null -ne $_ } | ForEach-Object {",
        "  $rel = $_ | Get-StorageReliabilityCounter -ErrorAction SilentlyContinue;",
        "  [PSCustomObject]@{ DeviceId=$_.DeviceId; FriendlyName=$_.FriendlyName; HealthStatus=\"$($_.HealthStatus)\"; Wear=$rel.Wear; Temperature=$rel.Temperature; PowerOnHours=$rel.PowerOnHours }",
        "});",
        "[PSCustomObject]@{ Battery=$bat; Disks=@($disks | Where-Object { $null -ne $_ }) } | ConvertTo-Json -Compress -Depth 4"
    );

    let mut snapshot = run_command_bounded(
        "powershell",
        &["-NoProfile", "-NonInteractive", "-Command", ps_script],
        WINDOWS_PS_TIMEOUT,
        MAX_CMD_OUTPUT_BYTES,
    )
    .and_then(|out| parse_windows_hardware_json(&out))
    .unwrap_or(HardwareHealthSnapshot {
        battery: None,
        smart_disks: Vec::new(),
    });

    // Best-effort smartctl enrichment if PowerShell returned no disks or lacks wear/TBW.
    if snapshot.smart_disks.is_empty() {
        let deadline = Instant::now() + HARDWARE_BUDGET;
        snapshot.smart_disks = collect_smartctl_disks(deadline, 8);
    }

    snapshot
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn windows_hardware_json_parses_string_and_integer_health_status() {
        let raw = r#"{
            "Battery": { "EstimatedChargeRemaining": 84, "BatteryStatus": 6 },
            "Disks": [
                { "DeviceId": "0", "FriendlyName": "WD Black SN850X", "HealthStatus": "Healthy", "Wear": 4, "Temperature": 42, "PowerOnHours": 1000 },
                { "DeviceId": 1, "FriendlyName": "Old SATA", "HealthStatus": 0, "Wear": 10, "Temperature": 35, "PowerOnHours": 5000 },
                { "DeviceId": 2, "FriendlyName": "Warn Disk", "HealthStatus": 1, "Wear": 88 },
                { "DeviceId": 3, "FriendlyName": "Bad Disk", "HealthStatus": 2 },
                { "DeviceId": 4, "FriendlyName": "Unknown Int", "HealthStatus": 5 },
                { "DeviceId": 5, "FriendlyName": "Unhealthy Str", "HealthStatus": "Unhealthy" }
            ]
        }"#;

        let parsed = parse_windows_hardware_json(raw).expect("valid windows json");
        let bat = parsed.battery.expect("battery");
        assert!(bat.present);
        assert_eq!(bat.percent, Some(84.0));
        assert!(bat.charging);

        assert_eq!(parsed.smart_disks.len(), 6);
        assert_eq!(parsed.smart_disks[0].device, "PhysicalDrive0");
        assert_eq!(parsed.smart_disks[0].healthy, Some(true));
        assert_eq!(parsed.smart_disks[1].device, "PhysicalDrive1");
        assert_eq!(parsed.smart_disks[1].healthy, Some(true));
        assert_eq!(parsed.smart_disks[2].healthy, Some(false));
        assert_eq!(parsed.smart_disks[3].healthy, Some(false));
        assert_eq!(parsed.smart_disks[4].healthy, None);
        assert_eq!(parsed.smart_disks[5].healthy, Some(false));
    }

    #[test]
    fn smartctl_scan_json_parses_bounded_device_names() {
        let scan = r#"{
            "devices": [
                { "name": "/dev/nvme0", "type": "nvme" },
                { "name": "", "type": "sat" },
                { "type": "scsi" },
                { "name": "/dev/sda", "type": "sat" },
                { "name": "/dev/sdb", "type": "sat" },
                { "name": "/dev/sdc", "type": "sat" },
                { "name": "/dev/sdd", "type": "sat" },
                { "name": "/dev/sde", "type": "sat" },
                { "name": "/dev/sdf", "type": "sat" },
                { "name": "/dev/sdg", "type": "sat" },
                { "name": "/dev/sdh", "type": "sat" }
            ]
        }"#;

        let devs = parse_smartctl_scan_devices(scan, 8);
        assert_eq!(devs.len(), 8);
        assert_eq!(devs[0], "/dev/nvme0");
        assert_eq!(devs[1], "/dev/sda");
        assert_eq!(devs[7], "/dev/sdg");

        assert!(parse_smartctl_scan_devices("not json", 8).is_empty());
        assert!(parse_smartctl_scan_devices("{}", 8).is_empty());
    }

    #[test]
    fn linux_disk_enrichment_refreshes_detail_when_sysfs_temp_or_model_added() {
        let base = DiskSmartHealth {
            device: "/dev/nvme0".to_string(),
            model: None,
            wear_percent_used: Some(5),
            temperature_celsius: None,
            power_on_hours: Some(250),
            data_units_written_tb: Some(1.5),
            healthy: Some(true),
            detail: "/dev/nvme0, SMART PASSED, 5% wear, 1.50 TBW".to_string(),
        };

        let enriched = enrich_linux_disk(
            base.clone(),
            Some("Samsung 990 PRO".to_string()),
            Some(43.4),
        );
        assert_eq!(enriched.model.as_deref(), Some("Samsung 990 PRO"));
        assert_eq!(enriched.temperature_celsius, Some(43.4));
        assert!(
            enriched.detail.contains("Samsung 990 PRO"),
            "detail missing model: {}",
            enriched.detail
        );
        assert!(
            enriched.detail.contains("43°C"),
            "detail missing temperature: {}",
            enriched.detail
        );

        let only_temp = DiskSmartHealth {
            model: Some("WD SN850".to_string()),
            detail: "WD SN850, SMART PASSED".to_string(),
            ..base
        };
        let enriched_temp = enrich_linux_disk(only_temp, None, Some(39.0));
        assert_eq!(enriched_temp.temperature_celsius, Some(39.0));
        assert!(
            enriched_temp.detail.contains("39°C"),
            "detail missing temperature when only sysfs_temp added: {}",
            enriched_temp.detail
        );
    }

    #[test]
    fn windows_hardware_json_filters_powershell_null_and_empty_ghost_disks() {
        let null_array_raw = r#"{ "Battery": null, "Disks": [null] }"#;
        let parsed_null = parse_windows_hardware_json(null_array_raw).expect("valid json");
        assert!(parsed_null.battery.is_none());
        assert!(
            parsed_null.smart_disks.is_empty(),
            "PowerShell [null] must not produce a ghost PhysicalDrive0: {:?}",
            parsed_null.smart_disks
        );

        let mixed_raw = r#"{
            "Battery": null,
            "Disks": [
                null,
                {},
                { "DeviceId": null, "FriendlyName": null, "HealthStatus": "", "Wear": null, "Temperature": null, "PowerOnHours": null },
                { "DeviceId": "1", "FriendlyName": "Real NVMe", "HealthStatus": "Healthy" }
            ]
        }"#;
        let parsed_mixed = parse_windows_hardware_json(mixed_raw).expect("valid mixed json");
        assert_eq!(parsed_mixed.smart_disks.len(), 1);
        assert_eq!(parsed_mixed.smart_disks[0].device, "PhysicalDrive1");
        assert_eq!(
            parsed_mixed.smart_disks[0].model.as_deref(),
            Some("Real NVMe")
        );
    }
}
