//! Read-only hardware health telemetry: battery wear/cycle count and NVMe/SSD S.M.A.R.T. metrics.

use std::ffi::OsStr;
use std::fs::{File, OpenOptions};
use std::io::{ErrorKind, Read, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use serde_json::Value;

#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
use crate::cmd::run_command_bounded;
use crate::error::MonitorError;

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

/// Battery charge, cycle count, power draw, and maximum-capacity health telemetry.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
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
    /// Signed battery power rate in Watts (positive when charging, negative when discharging).
    #[serde(default)]
    pub power_watts: Option<f32>,
    /// Estimated time to empty (discharging) or full (charging) in minutes.
    #[serde(default)]
    pub time_remaining_mins: Option<u32>,
    /// Connected AC power adapter wattage, if reported by OS firmware.
    #[serde(default)]
    pub adapter_watts: Option<u32>,
    /// Battery pack temperature in degrees Celsius, if reported.
    #[serde(default)]
    pub temp_celsius: Option<f32>,
    /// Full-charge capacity in mAh, if reported directly by firmware.
    #[serde(default)]
    pub full_charge_mah: Option<u64>,
    /// Design capacity in mAh, if reported directly by firmware.
    #[serde(default)]
    pub design_capacity_mah: Option<u64>,
    /// Pack voltage in millivolts (mV), if reported.
    #[serde(default)]
    pub voltage_mv: Option<u64>,
    /// Signed pack current in milliamps (mA; positive charging, negative discharging), if reported.
    #[serde(default)]
    pub amperage_ma: Option<i64>,
    /// Whether an external AC/USB power source is connected, if reported.
    #[serde(default)]
    pub external_connected: Option<bool>,
    /// Whether the battery reports fully charged state, if reported.
    #[serde(default)]
    pub fully_charged: Option<bool>,
    /// Connected power adapter name/description, if reported by OS firmware.
    #[serde(default)]
    pub adapter_name: Option<String>,
}

/// Active OS sleep-prevention / wake assertion holding the host awake.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SleepBlockerEntry {
    /// Owning process ID, if exposed by the OS power daemon.
    pub pid: Option<u32>,
    /// Process or subsystem name holding the assertion.
    pub process_name: String,
    /// Assertion classification (e.g. `PreventUserIdleSystemSleep`, `sleep`, `SYSTEM`).
    pub assertion_type: String,
    /// Human-readable reason provided by the blocker.
    pub reason: String,
    /// How long the assertion has been held in seconds, when reported.
    #[serde(default)]
    pub duration_secs: Option<u64>,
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

/// Connected Bluetooth peripheral battery telemetry (keyboards, mice, headsets, etc.).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BluetoothBatteryDevice {
    /// Human-readable device name or model.
    pub name: String,
    /// Optional Bluetooth MAC address or device identifier.
    pub address: Option<String>,
    /// Peripheral kind (`keyboard`, `mouse`, `headset`, `gamepad`, `peripheral`, etc.).
    pub kind: String,
    /// Battery charge percentage (`0..=100`), if reported.
    pub battery_percent: Option<u8>,
    /// Whether the peripheral is actively charging, if known.
    pub charging: Option<bool>,
    /// Telemetry source identifier (`upower`, `sysfs`, `system_profiler`, `ioreg`, `windows_pnp`).
    pub source: String,
    /// Left earbud/channel battery charge percentage (`0..=100`), if reported.
    #[serde(default)]
    pub battery_left: Option<u8>,
    /// Right earbud/channel battery charge percentage (`0..=100`), if reported.
    #[serde(default)]
    pub battery_right: Option<u8>,
    /// Charging case battery charge percentage (`0..=100`), if reported.
    #[serde(default)]
    pub battery_case: Option<u8>,
    /// Bluetooth signal strength (RSSI) in dBm, if reported.
    #[serde(default)]
    pub rssi_dbm: Option<i32>,
    /// Whether the peripheral is currently connected, if reported.
    #[serde(default)]
    pub connected: Option<bool>,
}

/// Aggregated read-only hardware health snapshot (battery + S.M.A.R.T. disks + Bluetooth devices).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HardwareHealthSnapshot {
    /// Primary battery telemetry, if a battery is detected.
    pub battery: Option<BatteryHealth>,
    /// S.M.A.R.T. telemetry for detected physical drives.
    pub smart_disks: Vec<DiskSmartHealth>,
    /// Connected Bluetooth peripheral batteries.
    #[serde(default)]
    pub bluetooth_batteries: Vec<BluetoothBatteryDevice>,
}

/// Predictive S.M.A.R.T. health grade derived from Backblaze/Scrutiny failure thresholds.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum SmartHealthGrade {
    /// Explicit S.M.A.R.T. telemetry present with zero failure or warning indicators.
    Healthy,
    /// Early degradation, thermal/wear elevation, or worsening sector trend detected.
    Warning,
    /// Critical Backblaze/Scrutiny failure threshold breached; image disk immediately.
    Failing,
    /// Insufficient or unavailable S.M.A.R.T. telemetry.
    #[default]
    Unknown,
}

/// Physical storage transport protocol reported by S.M.A.R.T. tooling or OS probes.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum SmartProtocol {
    /// NVM Express SSD.
    Nvme,
    /// Serial ATA / ATA drive.
    Sata,
    /// Serial Attached SCSI drive.
    Sas,
    /// Unknown or unreported protocol.
    #[default]
    Unknown,
}

/// Deep predictive S.M.A.R.T. report modeling Backblaze/Scrutiny ATA + NVMe failure indicators.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct SmartPredictiveReport {
    /// OS device identifier (e.g. `/dev/sda`, `/dev/nvme0`, `PhysicalDrive0`).
    pub device_id: String,
    /// Reported drive model name.
    pub model: String,
    /// Detected drive transport protocol.
    pub protocol: SmartProtocol,
    /// Backblaze/Scrutiny predictive health grade.
    pub grade: SmartHealthGrade,
    /// Current drive temperature in degrees Celsius.
    pub temperature_c: Option<i32>,
    /// Rated SSD wear consumed (`0..=100`, or `> 100` if past rated endurance).
    pub wear_percent: Option<u8>,
    /// Cumulative power-on hours, if reported by S.M.A.R.T.
    #[serde(default)]
    pub power_on_hours: Option<u64>,
    /// Total host data written in decimal terabytes (TB, `10^12` bytes), if reported.
    #[serde(default)]
    pub data_units_written_tb: Option<f64>,
    /// ATA ID 5 (`Reallocated_Sector_Ct`).
    pub reallocated_sectors: Option<u64>,
    /// ATA ID 187 (`Reported_Uncorrect`).
    pub reported_uncorrect: Option<u64>,
    /// ATA ID 188 (`Command_Timeout`).
    pub command_timeouts: Option<u64>,
    /// ATA ID 197 (`Current_Pending_Sector`).
    pub pending_sectors: Option<u64>,
    /// ATA ID 198 (`Offline_Uncorrectable`).
    pub uncorrectable_sectors: Option<u64>,
    /// NVMe `critical_warning` bitmask.
    pub nvme_critical_warning: Option<u8>,
    /// NVMe `available_spare` percentage (`0..=100`).
    pub nvme_available_spare: Option<u8>,
    /// NVMe `media_errors` count.
    pub nvme_media_errors: Option<u64>,
    /// Human-readable predictive failure/warning reasons.
    pub reasons: Vec<String>,
    /// `true` when the drive is failing and direct recovery should create a `.img` copy first.
    pub recommend_image_first: bool,
}

/// Longitudinal delta comparing a historical [`SmartPredictiveReport`] snapshot against current telemetry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SmartTrendDelta {
    /// Change in ATA ID 5 reallocated sectors (`current - previous`).
    pub reallocated_delta: i64,
    /// Change in ATA ID 197 current pending sectors (`current - previous`).
    pub pending_delta: i64,
    /// Change in ATA ID 198 offline uncorrectable sectors (`current - previous`).
    pub uncorrectable_delta: i64,
    /// Change in NVMe `media_errors` (`current - previous`).
    pub nvme_media_errors_delta: i64,
    /// `true` if any critical error/sector counter increased between snapshots.
    pub worsening: bool,
    /// Concise human-readable trend summary.
    pub summary: String,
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
        ..Default::default()
    }
}

/// Enriches a parsed Linux [`BatteryHealth`] with optional sysfs power, runtime, and thermal readings.
#[allow(clippy::too_many_arguments)]
pub fn enrich_linux_battery_metrics(
    bat: &mut BatteryHealth,
    status_raw: Option<&str>,
    power_now_uw: Option<&str>,
    current_now_ua: Option<&str>,
    voltage_uv: Option<&str>,
    energy_now_uwh: Option<&str>,
    charge_now_uah: Option<&str>,
    time_to_empty_secs: Option<&str>,
    time_to_full_secs: Option<&str>,
    temp_tenths_c: Option<&str>,
) {
    let status_lower = status_raw.map(|s| s.trim().to_ascii_lowercase());
    let discharging = status_lower.as_deref() == Some("discharging");

    let mag_watts = parse_trimmed_f64(power_now_uw)
        .filter(|&w| w > 0.0)
        .map(|uw| uw / 1_000_000.0)
        .or_else(|| {
            let cur = parse_trimmed_f64(current_now_ua)?;
            let volt = parse_trimmed_f64(voltage_uv)?;
            if cur > 0.0 && volt > 0.0 {
                Some((cur * volt) / 1_000_000_000_000.0)
            } else {
                None
            }
        });
    if let Some(w) = mag_watts {
        let signed = if discharging || (!bat.charging && status_lower.as_deref() != Some("full")) {
            -w
        } else {
            w
        };
        bat.power_watts = Some(signed as f32);
    }

    let direct_mins = if bat.charging {
        parse_trimmed_u32(time_to_full_secs)
    } else {
        parse_trimmed_u32(time_to_empty_secs)
    }
    .filter(|&s| s > 0 && s < 60 * 60 * 100)
    .map(|s| s / 60);
    if direct_mins.is_some() {
        bat.time_remaining_mins = direct_mins;
    } else if !bat.charging
        && let Some(w) = mag_watts.filter(|&w| w > 0.1)
    {
        let wh_now = parse_trimmed_f64(energy_now_uwh)
            .map(|uwh| uwh / 1_000_000.0)
            .or_else(|| {
                let uah = parse_trimmed_f64(charge_now_uah)?;
                let uv = parse_trimmed_f64(voltage_uv)?;
                Some((uah / 1_000_000.0) * (uv / 1_000_000.0))
            });
        if let Some(wh) = wh_now.filter(|&wh| wh > 0.0) {
            let mins = ((wh / w) * 60.0).round();
            if mins.is_finite() && (1.0..6000.0).contains(&mins) {
                bat.time_remaining_mins = Some(mins as u32);
            }
        }
    }

    if let Some(uv) = parse_trimmed_f64(voltage_uv).filter(|&v| v > 0.0) {
        bat.voltage_mv = Some((uv / 1000.0).round() as u64);
    }
    if let Some(ua) = parse_trimmed_f64(current_now_ua).filter(|&v| v >= 0.0) {
        let ma = (ua / 1000.0).round() as i64;
        let signed = if discharging || (!bat.charging && status_lower.as_deref() != Some("full")) {
            -ma
        } else {
            ma
        };
        bat.amperage_ma = Some(signed);
    }
    if let Some(st) = status_lower.as_deref() {
        if st == "full" {
            bat.fully_charged = Some(true);
        } else if st == "charging" || st == "discharging" {
            bat.fully_charged = Some(false);
        }
    }

    if let Some(raw_temp) = parse_trimmed_f64(temp_tenths_c) {
        let c = if raw_temp > 200.0 {
            raw_temp / 10.0
        } else {
            raw_temp
        };
        if (0.0..=100.0).contains(&c) {
            bat.temp_celsius = Some(c as f32);
        }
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
    let mut instant_amperage_ma: Option<i64> = None;
    let mut voltage_mv: Option<f64> = None;
    let mut avg_time_to_empty: Option<u32> = None;
    let mut avg_time_to_full: Option<u32> = None;
    let mut raw_temperature: Option<f64> = None;
    let mut adapter_watts: Option<u32> = None;
    let mut external_connected: Option<bool> = None;
    let mut fully_charged: Option<bool> = None;
    let mut adapter_name: Option<String> = None;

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
            "ExternalConnected" if external_connected.is_none() => {
                external_connected = parse_ioreg_bool(val);
            }
            "FullyCharged" if fully_charged.is_none() => {
                fully_charged = parse_ioreg_bool(val);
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
            "InstantAmperage" | "Amperage" if instant_amperage_ma.is_none() => {
                instant_amperage_ma = val
                    .parse::<i64>()
                    .ok()
                    .or_else(|| val.parse::<u64>().ok().map(|u| u as i64));
            }
            "Voltage" if voltage_mv.is_none() => {
                voltage_mv = val
                    .parse::<f64>()
                    .ok()
                    .filter(|v| v.is_finite() && *v > 0.0);
            }
            "AvgTimeToEmpty" if avg_time_to_empty.is_none() => {
                avg_time_to_empty = val.parse::<u32>().ok().filter(|&m| m > 0 && m < 65_535);
            }
            "AvgTimeToFull" if avg_time_to_full.is_none() => {
                avg_time_to_full = val.parse::<u32>().ok().filter(|&m| m > 0 && m < 65_535);
            }
            "Temperature" if raw_temperature.is_none() => {
                raw_temperature = val.parse::<f64>().ok().filter(|v| v.is_finite());
            }
            "Watts" if adapter_watts.is_none() => {
                adapter_watts = val.parse::<u32>().ok().filter(|&w| w > 0);
            }
            "AdapterDetails" => {
                if adapter_watts.is_none()
                    && let Some(pos) = val.find("\"Watts\"=")
                {
                    let after = &val[pos + "\"Watts\"=".len()..];
                    let digits: String = after.chars().take_while(|c| c.is_ascii_digit()).collect();
                    adapter_watts = digits.parse::<u32>().ok().filter(|&w| w > 0);
                }
                if adapter_name.is_none() {
                    adapter_name = parse_ioreg_adapter_name(val);
                }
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
            ..Default::default()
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

    let power_watts = match (instant_amperage_ma, voltage_mv) {
        (Some(ma), Some(mv)) => {
            let watts = (ma as f64 / 1000.0) * (mv / 1000.0);
            watts.is_finite().then_some(watts as f32)
        }
        _ => None,
    };
    let time_remaining_mins = if charging {
        avg_time_to_full
    } else {
        avg_time_to_empty
    };
    let temp_celsius = raw_temperature.and_then(|t| {
        let c = if t > 1000.0 { t / 100.0 } else { t };
        (0.0..=100.0).contains(&c).then_some(c as f32)
    });

    Some(BatteryHealth {
        present: true,
        percent,
        charging,
        cycle_count,
        max_capacity_percent,
        detail,
        power_watts,
        time_remaining_mins,
        adapter_watts,
        temp_celsius,
        full_charge_mah: full_mah.filter(|&v| v > 0.0).map(|v| v.round() as u64),
        design_capacity_mah: design_capacity
            .filter(|&v| v > 0.0)
            .map(|v| v.round() as u64),
        voltage_mv: voltage_mv.map(|v| v.round() as u64),
        amperage_ma: instant_amperage_ma,
        external_connected,
        fully_charged,
        adapter_name,
    })
}

fn parse_ioreg_adapter_name(val: &str) -> Option<String> {
    for key in ["\"Name\"", "\"Description\""] {
        let Some(pos) = val.find(key) else {
            continue;
        };
        let rest = val[pos + key.len()..].trim_start();
        let Some(after_eq) = rest.strip_prefix('=') else {
            continue;
        };
        let after_eq = after_eq.trim_start();
        if let Some(inner) = after_eq.strip_prefix('"')
            && let Some(end) = inner.find('"')
        {
            let name = inner[..end].trim();
            if !name.is_empty() {
                return Some(name.to_string());
            }
        }
    }
    None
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
    let ata_table = obj
        .get("ata_smart_attributes")
        .and_then(|a| a.get("table"))
        .and_then(Value::as_array);

    let mut wear_percent_used = nvme_log
        .and_then(|l| l.get("percentage_used").or_else(|| l.get("percent_used")))
        .and_then(json_u8_clamped);
    let mut ata_temp: Option<f32> = None;
    let mut ata_poh: Option<u64> = None;
    let mut ata_wear_231: Option<u8> = None;
    let mut ata_wear_233: Option<u8> = None;
    if let Some(table) = ata_table {
        for attr in table {
            let Some(id) = attr.get("id").and_then(json_u64) else {
                continue;
            };
            match id {
                9 if ata_poh.is_none() => ata_poh = parse_ata_raw_u64(attr),
                194 => ata_temp = parse_ata_temperature_c(attr).map(|t| t as f32),
                190 if ata_temp.is_none() => {
                    ata_temp = parse_ata_temperature_c(attr).map(|t| t as f32);
                }
                231 => ata_wear_231 = parse_ata_wear_percent(attr),
                233 => ata_wear_233 = parse_ata_wear_percent(attr),
                _ => {}
            }
        }
    }
    if wear_percent_used.is_none() {
        wear_percent_used = ata_wear_231.or(ata_wear_233);
    }

    let temperature_celsius = obj
        .get("temperature")
        .and_then(|t| t.get("current"))
        .and_then(json_f64)
        .or_else(|| {
            nvme_log
                .and_then(|l| l.get("temperature"))
                .and_then(json_f64)
        })
        .map(|t| t as f32)
        .or(ata_temp);

    let power_on_hours = obj
        .get("power_on_time")
        .and_then(|p| p.get("hours"))
        .and_then(json_u64)
        .or_else(|| {
            nvme_log
                .and_then(|l| l.get("power_on_hours"))
                .and_then(json_u64)
        })
        .or(ata_poh);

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

/// Evaluates Backblaze/Scrutiny predictive S.M.A.R.T. thresholds on `report`, updating
/// `report.grade`, `report.reasons`, and `report.recommend_image_first`.
pub fn grade_smart_report(report: &mut SmartPredictiveReport, smart_passed: Option<bool>) {
    let mut failing_reasons = Vec::new();
    let mut warning_reasons = Vec::new();

    if smart_passed == Some(false) {
        failing_reasons.push("SMART overall-health self-assessment failed".to_string());
    }
    if let Some(cw) = report.nvme_critical_warning
        && cw > 0
    {
        failing_reasons.push(format!("NVMe critical_warning flag active (0x{cw:02X})"));
    }
    if let Some(spare) = report.nvme_available_spare
        && spare < 10
    {
        failing_reasons.push(format!(
            "NVMe available_spare critically low ({spare}% < 10%)"
        ));
    }
    if let Some(media) = report.nvme_media_errors
        && media > 0
    {
        failing_reasons.push(format!("NVMe media_errors detected ({media})"));
    }
    if let Some(pending) = report.pending_sectors
        && pending > 0
    {
        failing_reasons.push(format!(
            "ATA ID 197 Current_Pending_Sector = {pending} (> 0)"
        ));
    }
    if let Some(uncorr) = report.uncorrectable_sectors
        && uncorr > 0
    {
        failing_reasons.push(format!("ATA ID 198 Offline_Uncorrectable = {uncorr} (> 0)"));
    }
    if let Some(reallocated) = report.reallocated_sectors {
        if reallocated >= 10 {
            failing_reasons.push(format!(
                "ATA ID 5 Reallocated_Sector_Ct = {reallocated} (>= 10)"
            ));
        } else if reallocated > 0 {
            warning_reasons.push(format!(
                "ATA ID 5 Reallocated_Sector_Ct = {reallocated} (> 0)"
            ));
        }
    }
    if let Some(rep_uncorr) = report.reported_uncorrect {
        if rep_uncorr >= 5 {
            failing_reasons.push(format!(
                "ATA ID 187 uncorrectable errors = {rep_uncorr} (>= 5)"
            ));
        } else if rep_uncorr > 0 {
            warning_reasons.push(format!(
                "ATA ID 187 uncorrectable errors = {rep_uncorr} (> 0)"
            ));
        }
    }
    if let Some(timeouts) = report.command_timeouts
        && timeouts > 0
    {
        warning_reasons.push(format!("ATA ID 188 Command_Timeout = {timeouts} (> 0)"));
    }
    if let Some(wear) = report.wear_percent {
        if wear >= 100 {
            failing_reasons.push(format!("SSD wear level exhausted ({wear}% >= 100%)"));
        } else if wear >= 85 {
            warning_reasons.push(format!("SSD wear level elevated ({wear}% >= 85%)"));
        }
    }
    if let Some(temp) = report.temperature_c
        && temp >= 65
    {
        warning_reasons.push(format!("Drive temperature elevated ({temp}°C >= 65°C)"));
    }

    let has_explicit_smart = smart_passed.is_some()
        || report.wear_percent.is_some()
        || report.reallocated_sectors.is_some()
        || report.reported_uncorrect.is_some()
        || report.command_timeouts.is_some()
        || report.pending_sectors.is_some()
        || report.uncorrectable_sectors.is_some()
        || report.nvme_critical_warning.is_some()
        || report.nvme_available_spare.is_some()
        || report.nvme_media_errors.is_some();

    let mut reasons = Vec::with_capacity(failing_reasons.len() + warning_reasons.len());
    reasons.extend(failing_reasons.iter().cloned());
    reasons.extend(warning_reasons.iter().cloned());
    report.reasons = reasons;

    if !failing_reasons.is_empty() {
        report.grade = SmartHealthGrade::Failing;
        report.recommend_image_first = true;
    } else if !warning_reasons.is_empty() {
        report.grade = SmartHealthGrade::Warning;
        report.recommend_image_first = false;
    } else if has_explicit_smart {
        report.grade = SmartHealthGrade::Healthy;
        report.recommend_image_first = false;
    } else {
        report.grade = SmartHealthGrade::Unknown;
        report.recommend_image_first = false;
    }
}

fn signed_counter_delta(previous: Option<u64>, current: Option<u64>) -> i64 {
    match (previous, current) {
        (Some(p), Some(c)) => {
            let p_i = i64::try_from(p).unwrap_or(i64::MAX);
            let c_i = i64::try_from(c).unwrap_or(i64::MAX);
            c_i.saturating_sub(p_i)
        }
        _ => 0,
    }
}

/// Compares a prior historical [`SmartPredictiveReport`] snapshot against `current` and
/// detects worsening error/sector counters.
#[must_use]
pub fn compute_smart_trend(
    previous: &SmartPredictiveReport,
    current: &SmartPredictiveReport,
) -> SmartTrendDelta {
    let reallocated_delta =
        signed_counter_delta(previous.reallocated_sectors, current.reallocated_sectors);
    let pending_delta = signed_counter_delta(previous.pending_sectors, current.pending_sectors);
    let uncorrectable_delta = signed_counter_delta(
        previous.uncorrectable_sectors,
        current.uncorrectable_sectors,
    );
    let nvme_media_errors_delta =
        signed_counter_delta(previous.nvme_media_errors, current.nvme_media_errors);

    let worsening = reallocated_delta > 0
        || pending_delta > 0
        || uncorrectable_delta > 0
        || nvme_media_errors_delta > 0;

    let summary = if worsening {
        let mut parts = Vec::new();
        if reallocated_delta > 0 {
            parts.push(format!("reallocated +{reallocated_delta}"));
        }
        if pending_delta > 0 {
            parts.push(format!("pending +{pending_delta}"));
        }
        if uncorrectable_delta > 0 {
            parts.push(format!("uncorrectable +{uncorrectable_delta}"));
        }
        if nvme_media_errors_delta > 0 {
            parts.push(format!("nvme_media_errors +{nvme_media_errors_delta}"));
        }
        format!("Worsening S.M.A.R.T. trend: {}", parts.join(", "))
    } else {
        "Stable S.M.A.R.T. error counters".to_string()
    };

    SmartTrendDelta {
        reallocated_delta,
        pending_delta,
        uncorrectable_delta,
        nvme_media_errors_delta,
        worsening,
        summary,
    }
}

/// Applies a [`SmartTrendDelta`] to `report`, upgrading non-failing grades to
/// [`SmartHealthGrade::Warning`] when sector/media error counters are worsening.
pub fn apply_smart_trend_to_report(report: &mut SmartPredictiveReport, trend: &SmartTrendDelta) {
    if !trend.worsening {
        return;
    }
    if !report.reasons.iter().any(|r| r == &trend.summary) {
        report.reasons.push(trend.summary.clone());
    }
    if report.grade != SmartHealthGrade::Failing {
        report.grade = SmartHealthGrade::Warning;
    }
}

fn parse_ata_raw_u64(attr: &Value) -> Option<u64> {
    let raw = attr.get("raw")?;
    if let Some(val) = raw.get("value").and_then(json_u64) {
        return Some(val);
    }
    let s = raw.get("string").and_then(Value::as_str)?;
    s.split_whitespace().next()?.parse::<u64>().ok()
}

fn parse_ata_temperature_c(attr: &Value) -> Option<i32> {
    if let Some(raw_str) = attr
        .get("raw")
        .and_then(|r| r.get("string"))
        .and_then(Value::as_str)
        && let Some(first) = raw_str.split_whitespace().next()
        && let Ok(temp) = first.parse::<i32>()
        && (-40..=150).contains(&temp)
    {
        return Some(temp);
    }
    let val = parse_ata_raw_u64(attr)?;
    // Some HDDs pack min/max/current in upper 16-bit words of raw.value (low byte = current °C).
    let candidate = if val > 200 { val & 0xFF } else { val };
    let temp = i32::try_from(candidate).ok()?;
    (-40..=150).contains(&temp).then_some(temp)
}

fn parse_ata_wear_percent(attr: &Value) -> Option<u8> {
    // ATA IDs 231 (SSD_Life_Left) and 233 (Media_Wearout_Indicator) report normalized `value`
    // counting down from 100 (brand new = 0% wear) toward 0 (100% wear).
    if let Some(norm) = attr.get("value").and_then(json_u64)
        && norm <= 100
    {
        return Some(100u8.saturating_sub(norm as u8));
    }
    if let Some(raw_val) = parse_ata_raw_u64(attr)
        && raw_val <= 100
    {
        return Some(100u8.saturating_sub(raw_val as u8));
    }
    None
}

fn detect_smartctl_protocol(obj: &serde_json::Map<String, Value>) -> SmartProtocol {
    let dev_obj = obj.get("device").and_then(Value::as_object);
    let proto_str = dev_obj
        .and_then(|d| d.get("protocol").or_else(|| d.get("type")))
        .and_then(Value::as_str)
        .map(str::trim)
        .unwrap_or("");

    let lower = proto_str.to_ascii_lowercase();
    if lower.contains("nvme") {
        return SmartProtocol::Nvme;
    }
    if lower == "ata" || lower == "sata" || lower.starts_with("sat") {
        return SmartProtocol::Sata;
    }
    if lower == "sas" || lower == "scsi" {
        return SmartProtocol::Sas;
    }
    if obj.get("nvme_smart_health_information_log").is_some() {
        return SmartProtocol::Nvme;
    }
    if obj.get("ata_smart_attributes").is_some() {
        return SmartProtocol::Sata;
    }
    if obj.get("scsi_error_counter_log").is_some() || obj.get("scsi_model_name").is_some() {
        return SmartProtocol::Sas;
    }
    SmartProtocol::Unknown
}

/// Parses `smartctl -j -H -A` JSON output (both ATA/SATA and NVMe) into a Backblaze/Scrutiny
/// graded [`SmartPredictiveReport`].
pub fn parse_smartctl_predictive_json(
    device_id: &str,
    json_str: &str,
) -> Option<SmartPredictiveReport> {
    let root: Value = serde_json::from_str(json_str).ok()?;
    let obj = root.as_object()?;

    let model = obj
        .get("model_name")
        .or_else(|| obj.get("scsi_model_name"))
        .or_else(|| obj.get("product"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("")
        .to_string();

    let smart_passed = obj
        .get("smart_status")
        .and_then(|s| s.get("passed"))
        .and_then(Value::as_bool);

    let protocol = detect_smartctl_protocol(obj);
    let nvme_log = obj.get("nvme_smart_health_information_log");

    let nvme_critical_warning = nvme_log
        .and_then(|l| l.get("critical_warning"))
        .and_then(json_u8_clamped);
    let nvme_available_spare = nvme_log
        .and_then(|l| l.get("available_spare").or_else(|| l.get("avail_spare")))
        .and_then(json_u8_clamped);
    let nvme_media_errors = nvme_log
        .and_then(|l| l.get("media_errors"))
        .and_then(json_u64);
    let mut wear_percent = nvme_log
        .and_then(|l| l.get("percentage_used").or_else(|| l.get("percent_used")))
        .and_then(json_u8_clamped);

    let mut reallocated_sectors: Option<u64> = None;
    let mut reported_uncorrect: Option<u64> = None;
    let mut command_timeouts: Option<u64> = None;
    let mut pending_sectors: Option<u64> = None;
    let mut uncorrectable_sectors: Option<u64> = None;
    let mut ata_temp_194: Option<i32> = None;
    let mut ata_temp_190: Option<i32> = None;
    let mut ata_wear_231: Option<u8> = None;
    let mut ata_wear_233: Option<u8> = None;
    let mut ata_poh_9: Option<u64> = None;

    if let Some(table) = obj
        .get("ata_smart_attributes")
        .and_then(|a| a.get("table"))
        .and_then(Value::as_array)
    {
        for attr in table {
            let Some(id) = attr.get("id").and_then(json_u64) else {
                continue;
            };
            match id {
                5 => reallocated_sectors = parse_ata_raw_u64(attr),
                9 if ata_poh_9.is_none() => ata_poh_9 = parse_ata_raw_u64(attr),
                187 => reported_uncorrect = parse_ata_raw_u64(attr),
                188 => command_timeouts = parse_ata_raw_u64(attr),
                190 => ata_temp_190 = parse_ata_temperature_c(attr),
                194 => ata_temp_194 = parse_ata_temperature_c(attr),
                197 => pending_sectors = parse_ata_raw_u64(attr),
                198 => uncorrectable_sectors = parse_ata_raw_u64(attr),
                231 => ata_wear_231 = parse_ata_wear_percent(attr),
                233 => ata_wear_233 = parse_ata_wear_percent(attr),
                _ => {}
            }
        }
    }

    if wear_percent.is_none() {
        wear_percent = ata_wear_231.or(ata_wear_233);
    }

    let power_on_hours = obj
        .get("power_on_time")
        .and_then(|p| p.get("hours"))
        .and_then(json_u64)
        .or_else(|| {
            nvme_log
                .and_then(|l| l.get("power_on_hours"))
                .and_then(json_u64)
        })
        .or(ata_poh_9);

    let data_units_written_tb = nvme_log
        .and_then(|l| l.get("data_units_written"))
        .and_then(json_f64)
        .and_then(data_units_to_tb);

    let temperature_c = obj
        .get("temperature")
        .and_then(|t| t.get("current"))
        .and_then(json_f64)
        .or_else(|| {
            nvme_log
                .and_then(|l| l.get("temperature"))
                .and_then(json_f64)
        })
        .map(|t| t.round() as i32)
        .or(ata_temp_194)
        .or(ata_temp_190);

    let has_any_signal = !model.is_empty()
        || smart_passed.is_some()
        || temperature_c.is_some()
        || wear_percent.is_some()
        || power_on_hours.is_some()
        || data_units_written_tb.is_some()
        || reallocated_sectors.is_some()
        || reported_uncorrect.is_some()
        || command_timeouts.is_some()
        || pending_sectors.is_some()
        || uncorrectable_sectors.is_some()
        || nvme_critical_warning.is_some()
        || nvme_available_spare.is_some()
        || nvme_media_errors.is_some();

    if !has_any_signal {
        return None;
    }

    let mut report = SmartPredictiveReport {
        device_id: device_id.to_string(),
        model,
        protocol,
        grade: SmartHealthGrade::Unknown,
        temperature_c,
        wear_percent,
        power_on_hours,
        data_units_written_tb,
        reallocated_sectors,
        reported_uncorrect,
        command_timeouts,
        pending_sectors,
        uncorrectable_sectors,
        nvme_critical_warning,
        nvme_available_spare,
        nvme_media_errors,
        reasons: Vec::new(),
        recommend_image_first: false,
    };
    grade_smart_report(&mut report, smart_passed);
    Some(report)
}

#[cfg_attr(not(any(target_os = "linux", test)), allow(dead_code))]
fn parse_nvme_cli_predictive_json(device_id: &str, raw: &str) -> Option<SmartPredictiveReport> {
    let root: Value = serde_json::from_str(raw).ok()?;
    let obj = root.as_object()?;

    let model = obj
        .get("model")
        .or_else(|| obj.get("mn"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("")
        .to_string();
    let nvme_critical_warning = obj.get("critical_warning").and_then(json_u8_clamped);
    let nvme_available_spare = obj
        .get("avail_spare")
        .or_else(|| obj.get("available_spare"))
        .and_then(json_u8_clamped);
    let nvme_media_errors = obj.get("media_errors").and_then(json_u64);
    let wear_percent = obj
        .get("percent_used")
        .or_else(|| obj.get("percentage_used"))
        .and_then(json_u8_clamped);
    let power_on_hours = obj.get("power_on_hours").and_then(json_u64);
    let data_units_written_tb = obj
        .get("data_units_written")
        .and_then(json_f64)
        .and_then(data_units_to_tb);
    let temperature_c = obj
        .get("temperature")
        .and_then(json_f64)
        .map(|t| if t > 200.0 { t - 273.15 } else { t })
        .map(|t| t.round() as i32);

    if model.is_empty()
        && nvme_critical_warning.is_none()
        && nvme_available_spare.is_none()
        && nvme_media_errors.is_none()
        && wear_percent.is_none()
        && power_on_hours.is_none()
        && data_units_written_tb.is_none()
        && temperature_c.is_none()
    {
        return None;
    }

    let mut report = SmartPredictiveReport {
        device_id: device_id.to_string(),
        model,
        protocol: SmartProtocol::Nvme,
        grade: SmartHealthGrade::Unknown,
        temperature_c,
        wear_percent,
        power_on_hours,
        data_units_written_tb,
        nvme_critical_warning,
        nvme_available_spare,
        nvme_media_errors,
        ..SmartPredictiveReport::default()
    };
    grade_smart_report(&mut report, None);
    Some(report)
}

/// Samples predictive ATA + NVMe S.M.A.R.T. reports for physical drives on the current host.
///
/// Uses bounded command timeouts (`<= 2s` on Unix, bounded PowerShell timeout on Windows)
/// and falls back to OS-native sysfs / `diskutil` / `Get-StorageReliabilityCounter` probes
/// when `smartctl` is absent or lacks permissions.
pub fn sample_smart_predictive_reports() -> Vec<SmartPredictiveReport> {
    #[cfg(target_os = "linux")]
    {
        sample_predictive_linux()
    }
    #[cfg(target_os = "macos")]
    {
        sample_predictive_macos()
    }
    #[cfg(target_os = "windows")]
    {
        sample_predictive_windows()
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        Vec::new()
    }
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
            bluetooth_batteries: Vec::new(),
        }
    }
}

#[cfg_attr(not(any(target_os = "linux", test)), allow(dead_code))]
struct LinuxSdBlockProbe {
    device: String,
    sysfs_model: Option<String>,
    sysfs_temp: Option<f32>,
}

#[cfg_attr(not(any(target_os = "linux", test)), allow(dead_code))]
fn read_linux_hwmon_temp_in_dir(parent_dir: &std::path::Path) -> Option<f32> {
    use std::fs;

    let entries = fs::read_dir(parent_dir).ok()?;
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
fn collect_linux_sd_block_devices(
    sys_class_block: &std::path::Path,
    max_devices: usize,
) -> Vec<LinuxSdBlockProbe> {
    use std::fs;
    use std::path::PathBuf;

    let Ok(entries) = fs::read_dir(sys_class_block) else {
        return Vec::new();
    };
    let mut sd_dirs: Vec<PathBuf> = entries
        .flatten()
        .map(|e| e.path())
        .filter(|p| {
            let is_sd_disk = p.file_name().and_then(|n| n.to_str()).is_some_and(|n| {
                n.starts_with("sd")
                    && n.len() >= 3
                    && n[2..].bytes().all(|b| b.is_ascii_alphabetic())
            });
            is_sd_disk && !p.join("partition").is_file()
        })
        .collect();
    sd_dirs.sort();

    let mut out = Vec::new();
    for sd_dir in sd_dirs.into_iter().take(max_devices) {
        let Some(name) = sd_dir.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        let device = format!("/dev/{name}");
        let sysfs_model = fs::read_to_string(sd_dir.join("device/model"))
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        let sysfs_temp = read_linux_hwmon_temp_in_dir(&sd_dir.join("device"))
            .or_else(|| read_linux_hwmon_temp_in_dir(&sd_dir));
        out.push(LinuxSdBlockProbe {
            device,
            sysfs_model,
            sysfs_temp,
        });
    }
    out
}

#[cfg(target_os = "linux")]
fn sample_linux() -> HardwareHealthSnapshot {
    use std::fs;
    use std::path::{Path, PathBuf};
    use std::time::Instant;

    let deadline = Instant::now() + HARDWARE_BUDGET;

    let battery = sample_linux_battery(Path::new("/sys/class/power_supply"));
    let mut smart_disks = Vec::new();

    if let Ok(entries) = fs::read_dir("/sys/class/nvme") {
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
                    cached_smartctl_command(&["-j", "-H", "-A", &device], rem)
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
    }

    // SATA / SAS / USB block drives (`/sys/class/block/sd*`) with `-d sat` fallback for USB bridges.
    for probe in collect_linux_sd_block_devices(Path::new("/sys/class/block"), 8) {
        let remaining = deadline.saturating_duration_since(Instant::now());
        let cmd_timeout = remaining.min(HARDWARE_CMD_TIMEOUT);

        let cli_disk = if !cmd_timeout.is_zero() {
            cached_smartctl_command(&["-j", "-H", "-A", &probe.device], cmd_timeout)
                .and_then(|out| parse_smartctl_json(&probe.device, &out))
                .or_else(|| {
                    let rem = deadline
                        .saturating_duration_since(Instant::now())
                        .min(HARDWARE_CMD_TIMEOUT);
                    if rem.is_zero() {
                        return None;
                    }
                    cached_smartctl_command(&["-j", "-H", "-A", "-d", "sat", &probe.device], rem)
                        .and_then(|out| parse_smartctl_json(&probe.device, &out))
                })
        } else {
            None
        };

        match cli_disk {
            Some(parsed) => {
                smart_disks.push(enrich_linux_disk(
                    parsed,
                    probe.sysfs_model,
                    probe.sysfs_temp,
                ));
            }
            None if probe.sysfs_model.is_some() || probe.sysfs_temp.is_some() => {
                let detail = format_disk_detail(
                    &probe.device,
                    probe.sysfs_model.as_deref(),
                    None,
                    probe.sysfs_temp,
                    None,
                    None,
                );
                smart_disks.push(DiskSmartHealth {
                    device: probe.device,
                    model: probe.sysfs_model,
                    wear_percent_used: None,
                    temperature_celsius: probe.sysfs_temp,
                    power_on_hours: None,
                    data_units_written_tb: None,
                    healthy: None,
                    detail,
                });
            }
            None => {}
        }
    }

    let bluetooth_batteries = sample_linux_bluetooth_batteries(deadline);

    HardwareHealthSnapshot {
        battery,
        smart_disks,
        bluetooth_batteries,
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

        let mut parsed = parse_linux_battery_values(
            capacity.as_deref(),
            status.as_deref(),
            cycles.as_deref(),
            full.as_deref(),
            design.as_deref(),
        );
        if parsed.present {
            let power_now = fs::read_to_string(dir.join("power_now")).ok();
            let current_now = fs::read_to_string(dir.join("current_now")).ok();
            let voltage_now = fs::read_to_string(dir.join("voltage_now")).ok();
            let energy_now = fs::read_to_string(dir.join("energy_now")).ok();
            let charge_now = fs::read_to_string(dir.join("charge_now")).ok();
            let time_to_empty = fs::read_to_string(dir.join("time_to_empty_now")).ok();
            let time_to_full = fs::read_to_string(dir.join("time_to_full_now")).ok();
            let temp = fs::read_to_string(dir.join("temp")).ok();
            enrich_linux_battery_metrics(
                &mut parsed,
                status.as_deref(),
                power_now.as_deref(),
                current_now.as_deref(),
                voltage_now.as_deref(),
                energy_now.as_deref(),
                charge_now.as_deref(),
                time_to_empty.as_deref(),
                time_to_full.as_deref(),
                temp.as_deref(),
            );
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

fn parse_smartctl_scan_devices(raw: &str, max_devices: usize) -> Vec<(String, Option<String>)> {
    let Ok(scan_json) = serde_json::from_str::<Value>(raw) else {
        return Vec::new();
    };
    let Some(devices) = scan_json.get("devices").and_then(Value::as_array) else {
        return Vec::new();
    };
    devices
        .iter()
        .filter_map(|dev| {
            let name = dev
                .get("name")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty() && !s.starts_with('-'))?
                .to_string();
            let dev_type = dev
                .get("type")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty() && !s.starts_with('-'))
                .map(ToString::to_string);
            Some((name, dev_type))
        })
        .take(max_devices)
        .collect()
}

fn smartctl_device_args<'a>(dev_name: &'a str, dev_type: Option<&'a str>) -> Vec<&'a str> {
    let mut args = vec!["-j", "-H", "-A"];
    if let Some(dt) = dev_type
        && !dt.is_empty()
        && !dt.starts_with('-')
    {
        args.push("-d");
        args.push(dt);
    }
    args.push(dev_name);
    args
}

#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
const SMARTCTL_CACHE_TTL: std::time::Duration = std::time::Duration::from_secs(15);
#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
const SMARTCTL_CACHE_MAX_ENTRIES: usize = 64;

#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
#[derive(Default)]
struct SmartctlRawCache {
    entries: std::collections::HashMap<Vec<String>, (std::time::Instant, Option<String>)>,
}

#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
impl SmartctlRawCache {
    fn get(&self, key: &[String], now: std::time::Instant) -> Option<Option<String>> {
        let (cached_at, val) = self.entries.get(key)?;
        if now.saturating_duration_since(*cached_at) < SMARTCTL_CACHE_TTL {
            Some(val.clone())
        } else {
            None
        }
    }

    fn insert(&mut self, key: Vec<String>, val: Option<String>, now: std::time::Instant) {
        self.entries
            .retain(|_, (ts, _)| now.saturating_duration_since(*ts) < SMARTCTL_CACHE_TTL);
        if self.entries.len() >= SMARTCTL_CACHE_MAX_ENTRIES {
            self.entries.clear();
        }
        self.entries.insert(key, (now, val));
    }
}

#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
fn smartctl_raw_cache() -> &'static std::sync::Mutex<SmartctlRawCache> {
    static CACHE: std::sync::OnceLock<std::sync::Mutex<SmartctlRawCache>> =
        std::sync::OnceLock::new();
    CACHE.get_or_init(|| std::sync::Mutex::new(SmartctlRawCache::default()))
}

#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows", test))]
fn should_cache_smartctl_result(
    result: Option<&str>,
    timeout: std::time::Duration,
    elapsed: std::time::Duration,
) -> bool {
    result.is_some() || (timeout >= HARDWARE_CMD_TIMEOUT && elapsed < timeout)
}

#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
fn cached_smartctl_command(args: &[&str], timeout: std::time::Duration) -> Option<String> {
    if timeout.is_zero() {
        return None;
    }
    let key: Vec<String> = args.iter().map(|s| (*s).to_string()).collect();
    let now = std::time::Instant::now();
    if let Ok(guard) = smartctl_raw_cache().lock()
        && let Some(hit) = guard.get(&key, now)
    {
        return hit;
    }
    let started_at = std::time::Instant::now();
    let result = run_command_bounded("smartctl", args, timeout, MAX_CMD_OUTPUT_BYTES);
    let elapsed = started_at.elapsed();
    if should_cache_smartctl_result(result.as_deref(), timeout, elapsed)
        && let Ok(mut guard) = smartctl_raw_cache().lock()
    {
        guard.insert(key, result.clone(), std::time::Instant::now());
    }
    result
}

#[cfg(any(target_os = "macos", target_os = "windows"))]
fn collect_smartctl_disks(
    deadline: std::time::Instant,
    max_devices: usize,
) -> Vec<DiskSmartHealth> {
    use std::time::Instant;

    let mut smart_disks = Vec::new();
    let rem = deadline.saturating_duration_since(Instant::now());
    let Some(scan_raw) = cached_smartctl_command(&["--scan", "-j"], rem.min(HARDWARE_CMD_TIMEOUT))
    else {
        return smart_disks;
    };

    let devices = parse_smartctl_scan_devices(&scan_raw, max_devices);
    if devices.is_empty() {
        return smart_disks;
    }
    let workers = devices.len().min(4);
    let slots: Vec<std::sync::Mutex<Option<DiskSmartHealth>>> = (0..devices.len())
        .map(|_| std::sync::Mutex::new(None))
        .collect();
    let next_idx = std::sync::atomic::AtomicUsize::new(0);
    std::thread::scope(|scope| {
        for _ in 0..workers {
            scope.spawn(|| {
                loop {
                    let idx = next_idx.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    let Some((dev_name, dev_type)) = devices.get(idx) else {
                        break;
                    };
                    let rem = deadline.saturating_duration_since(Instant::now());
                    if rem.is_zero() {
                        break;
                    }
                    let args = smartctl_device_args(dev_name, dev_type.as_deref());
                    if let Some(out) = cached_smartctl_command(&args, rem.min(HARDWARE_CMD_TIMEOUT))
                        && let Some(disk) = parse_smartctl_json(dev_name, &out)
                        && let Ok(mut slot) = slots[idx].lock()
                    {
                        *slot = Some(disk);
                    }
                }
            });
        }
    });
    smart_disks.extend(
        slots
            .into_iter()
            .filter_map(|s| s.into_inner().ok().flatten()),
    );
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
        let time_remaining_mins = bat
            .get("EstimatedRunTime")
            .and_then(json_u64)
            .filter(|&m| m > 0 && m < 100_000)
            .map(|m| m as u32);
        let power_watts = root
            .get("BatteryStatus")
            .filter(|v| !v.is_null())
            .and_then(|st| {
                let charge_mw = st.get("ChargeRate").and_then(json_f64).unwrap_or(0.0);
                let discharge_mw = st.get("DischargeRate").and_then(json_f64).unwrap_or(0.0);
                if charge_mw > 0.0 {
                    Some((charge_mw / 1000.0) as f32)
                } else if discharge_mw > 0.0 {
                    Some((-discharge_mw / 1000.0) as f32)
                } else {
                    None
                }
            });
        let detail = format_battery_detail(true, percent, charging, None, None, None);
        battery = Some(BatteryHealth {
            present: true,
            percent,
            charging,
            cycle_count: None,
            max_capacity_percent: None,
            detail,
            power_watts,
            time_remaining_mins,
            ..Default::default()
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

    let bluetooth_batteries = root
        .get("Bluetooth")
        .and_then(|v| serde_json::to_string(v).ok())
        .map(|s| parse_windows_bluetooth_batteries_json(&s))
        .unwrap_or_default();

    Some(HardwareHealthSnapshot {
        battery,
        smart_disks,
        bluetooth_batteries,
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
    let bluetooth_batteries = sample_macos_bluetooth_batteries(deadline);

    HardwareHealthSnapshot {
        battery,
        smart_disks,
        bluetooth_batteries,
    }
}

#[cfg(target_os = "windows")]
fn sample_windows() -> HardwareHealthSnapshot {
    use std::time::Instant;

    let ps_script = concat!(
        "$bat = Get-CimInstance -ClassName Win32_Battery -ErrorAction SilentlyContinue | Select-Object -First 1 EstimatedChargeRemaining,BatteryStatus,EstimatedRunTime;",
        "$batSt = Get-CimInstance -Namespace root\\wmi -ClassName BatteryStatus -ErrorAction SilentlyContinue | Select-Object -First 1 ChargeRate,DischargeRate;",
        "$disks = @(Get-PhysicalDisk -ErrorAction SilentlyContinue | Where-Object { $null -ne $_ } | ForEach-Object {",
        "  $rel = $_ | Get-StorageReliabilityCounter -ErrorAction SilentlyContinue;",
        "  [PSCustomObject]@{ DeviceId=$_.DeviceId; FriendlyName=$_.FriendlyName; HealthStatus=\"$($_.HealthStatus)\"; Wear=$rel.Wear; Temperature=$rel.Temperature; PowerOnHours=$rel.PowerOnHours }",
        "});",
        "$bt = @(Get-PnpDevice -Class Bluetooth,HIDClass -Status OK -ErrorAction SilentlyContinue | ForEach-Object {",
        "  $prop = $_ | Get-PnpDeviceProperty -KeyName '{104EA319-6EE2-4701-BD47-8DDBF425BBE5} 2' -ErrorAction SilentlyContinue;",
        "  if ($null -ne $prop -and $null -ne $prop.Data) { [PSCustomObject]@{ Name=$_.FriendlyName; InstanceId=$_.InstanceId; Class=$_.Class; BatteryPercent=$prop.Data } }",
        "});",
        "[PSCustomObject]@{ Battery=$bat; BatteryStatus=$batSt; Disks=@($disks | Where-Object { $null -ne $_ }); Bluetooth=@($bt | Where-Object { $null -ne $_ }) } | ConvertTo-Json -Compress -Depth 4"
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
        bluetooth_batteries: Vec::new(),
    });

    // Best-effort smartctl enrichment if PowerShell returned no disks or lacks wear/TBW.
    if snapshot.smart_disks.is_empty() {
        let deadline = Instant::now() + HARDWARE_BUDGET;
        snapshot.smart_disks = collect_smartctl_disks(deadline, 8);
    }

    snapshot
}

#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
fn collect_smartctl_predictive_reports(
    deadline: std::time::Instant,
    max_devices: usize,
) -> Vec<SmartPredictiveReport> {
    use std::time::Instant;

    let mut reports = Vec::new();
    let rem = deadline.saturating_duration_since(Instant::now());
    if rem.is_zero() {
        return reports;
    }

    let scan_raw = cached_smartctl_command(&["--scan-open", "-j"], rem.min(HARDWARE_CMD_TIMEOUT))
        .or_else(|| {
            let rem2 = deadline.saturating_duration_since(Instant::now());
            if rem2.is_zero() {
                return None;
            }
            cached_smartctl_command(&["--scan", "-j"], rem2.min(HARDWARE_CMD_TIMEOUT))
        });

    let Some(scan_json) = scan_raw else {
        return reports;
    };

    let devices = parse_smartctl_scan_devices(&scan_json, max_devices);
    if devices.is_empty() {
        return reports;
    }
    let workers = devices.len().min(4);
    let slots: Vec<std::sync::Mutex<Option<SmartPredictiveReport>>> = (0..devices.len())
        .map(|_| std::sync::Mutex::new(None))
        .collect();
    let next_idx = std::sync::atomic::AtomicUsize::new(0);
    std::thread::scope(|scope| {
        for _ in 0..workers {
            scope.spawn(|| {
                loop {
                    let idx = next_idx.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    let Some((dev_name, dev_type)) = devices.get(idx) else {
                        break;
                    };
                    let rem = deadline.saturating_duration_since(Instant::now());
                    if rem.is_zero() {
                        break;
                    }
                    let args = smartctl_device_args(dev_name, dev_type.as_deref());
                    if let Some(out) = cached_smartctl_command(&args, rem.min(HARDWARE_CMD_TIMEOUT))
                        && let Some(report) = parse_smartctl_predictive_json(dev_name, &out)
                        && let Ok(mut slot) = slots[idx].lock()
                    {
                        *slot = Some(report);
                    }
                }
            });
        }
    });
    reports.extend(
        slots
            .into_iter()
            .filter_map(|s| s.into_inner().ok().flatten()),
    );
    reports
}

#[cfg(target_os = "linux")]
fn sample_predictive_linux() -> Vec<SmartPredictiveReport> {
    use std::collections::HashSet;
    use std::fs;
    use std::path::PathBuf;
    use std::time::Instant;

    let deadline = Instant::now() + HARDWARE_BUDGET;
    let mut reports = collect_smartctl_predictive_reports(deadline, 8);
    let mut seen_devices: HashSet<String> = reports.iter().map(|r| r.device_id.clone()).collect();

    // Sysfs NVMe fallback (with optional nvme-cli telemetry when smartctl wasn't available).
    if let Ok(entries) = fs::read_dir("/sys/class/nvme") {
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
            let sysfs_temp = read_linux_nvme_hwmon_temp(&nvme_dir).map(|t| t.round() as i32);

            if let Some(existing) = reports
                .iter_mut()
                .find(|r| r.device_id == device || r.device_id.starts_with(&format!("{device}n")))
            {
                if existing.model.is_empty()
                    && let Some(m) = sysfs_model
                {
                    existing.model = m;
                }
                if existing.temperature_c.is_none()
                    && let Some(t) = sysfs_temp
                {
                    let had_failed_self_assessment = existing
                        .reasons
                        .iter()
                        .any(|r| r.contains("self-assessment failed"));
                    let smart_passed = had_failed_self_assessment.then_some(false);
                    existing.temperature_c = Some(t);
                    grade_smart_report(existing, smart_passed);
                }
                seen_devices.insert(device);
                continue;
            }

            let rem = deadline.saturating_duration_since(Instant::now());
            let mut report = if !rem.is_zero() {
                run_command_bounded(
                    "nvme",
                    &["smart-log", &device, "-o", "json"],
                    rem.min(HARDWARE_CMD_TIMEOUT),
                    MAX_CMD_OUTPUT_BYTES,
                )
                .and_then(|out| parse_nvme_cli_predictive_json(&device, &out))
            } else {
                None
            }
            .unwrap_or_else(|| {
                let mut r = SmartPredictiveReport {
                    device_id: device.clone(),
                    model: sysfs_model.clone().unwrap_or_default(),
                    protocol: SmartProtocol::Nvme,
                    temperature_c: sysfs_temp,
                    ..SmartPredictiveReport::default()
                };
                grade_smart_report(&mut r, None);
                r
            });

            if report.model.is_empty()
                && let Some(m) = sysfs_model
            {
                report.model = m;
            }
            if report.temperature_c.is_none()
                && let Some(t) = sysfs_temp
            {
                report.temperature_c = Some(t);
                grade_smart_report(&mut report, None);
            }
            seen_devices.insert(device);
            reports.push(report);
        }
    }

    // Sysfs ATA/SATA/SAS block device fallback for drives missed by smartctl.
    if let Ok(entries) = fs::read_dir("/sys/block") {
        let mut block_dirs: Vec<PathBuf> = entries
            .flatten()
            .map(|e| e.path())
            .filter(|p| {
                p.file_name().and_then(|n| n.to_str()).is_some_and(|n| {
                    !n.starts_with("loop")
                        && !n.starts_with("ram")
                        && !n.starts_with("zram")
                        && !n.starts_with("dm-")
                        && !n.starts_with("nvme")
                })
            })
            .collect();
        block_dirs.sort();

        for blk_dir in block_dirs.into_iter().take(8) {
            let Some(name) = blk_dir.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            let device = format!("/dev/{name}");
            if seen_devices.contains(&device) {
                continue;
            }
            let model = fs::read_to_string(blk_dir.join("device/model"))
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty());
            let Some(model_str) = model else {
                continue;
            };
            let temp =
                read_linux_nvme_hwmon_temp(&blk_dir.join("device")).map(|t| t.round() as i32);
            let mut r = SmartPredictiveReport {
                device_id: device.clone(),
                model: model_str,
                protocol: if name.starts_with("sd") || name.starts_with("hd") {
                    SmartProtocol::Sata
                } else {
                    SmartProtocol::Unknown
                },
                temperature_c: temp,
                ..SmartPredictiveReport::default()
            };
            grade_smart_report(&mut r, None);
            seen_devices.insert(device);
            reports.push(r);
        }
    }

    reports
}

#[cfg_attr(not(any(target_os = "macos", test)), allow(dead_code))]
fn parse_macos_nvme_profiler_json(raw: &str) -> Vec<SmartPredictiveReport> {
    let Ok(root) = serde_json::from_str::<Value>(raw) else {
        return Vec::new();
    };
    let Some(items) = root.get("SPNVMeDataType").and_then(Value::as_array) else {
        return Vec::new();
    };

    let mut out = Vec::new();
    for controller in items {
        let Some(disks) = controller.get("_items").and_then(Value::as_array) else {
            continue;
        };
        for disk in disks {
            let bsd = disk
                .get("bsd_name")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty());
            let device_id = bsd
                .map(|b| {
                    if b.starts_with("/dev/") {
                        b.to_string()
                    } else {
                        format!("/dev/{b}")
                    }
                })
                .unwrap_or_else(|| "nvme".to_string());
            let model = disk
                .get("device_model")
                .or_else(|| disk.get("_name"))
                .and_then(Value::as_str)
                .map(str::trim)
                .unwrap_or("")
                .to_string();
            let smart_passed = disk
                .get("smart_status")
                .and_then(Value::as_str)
                .and_then(|s| {
                    let l = s.trim().to_ascii_lowercase();
                    if l == "verified" || l == "passed" {
                        Some(true)
                    } else if l == "failing" || l == "failed" {
                        Some(false)
                    } else {
                        None
                    }
                });
            if model.is_empty() && smart_passed.is_none() {
                continue;
            }
            let mut r = SmartPredictiveReport {
                device_id,
                model,
                protocol: SmartProtocol::Nvme,
                ..SmartPredictiveReport::default()
            };
            grade_smart_report(&mut r, smart_passed);
            out.push(r);
        }
    }
    out
}

#[cfg_attr(not(any(target_os = "macos", test)), allow(dead_code))]
fn parse_macos_diskutil_smart(device_id: &str, raw: &str) -> Option<SmartPredictiveReport> {
    let mut model = String::new();
    let mut smart_passed = None;
    let mut protocol = SmartProtocol::Unknown;

    for line in raw.lines() {
        let Some((lhs, rhs)) = line.split_once(':') else {
            continue;
        };
        let key = lhs.trim();
        let val = rhs.trim();
        if key.eq_ignore_ascii_case("Device / Media Name") && !val.is_empty() {
            model = val.to_string();
        } else if key.eq_ignore_ascii_case("Protocol") {
            let lower = val.to_ascii_lowercase();
            if lower.contains("nvme") || lower.contains("apple fabric") {
                protocol = SmartProtocol::Nvme;
            } else if lower.contains("sata") || lower.contains("ata") {
                protocol = SmartProtocol::Sata;
            } else if lower.contains("sas") {
                protocol = SmartProtocol::Sas;
            }
        } else if key.eq_ignore_ascii_case("SMART Status") {
            let lower = val.to_ascii_lowercase();
            if lower == "verified" {
                smart_passed = Some(true);
            } else if lower == "failing" {
                smart_passed = Some(false);
            }
        }
    }

    if model.is_empty() && smart_passed.is_none() {
        return None;
    }
    let mut r = SmartPredictiveReport {
        device_id: device_id.to_string(),
        model,
        protocol,
        ..SmartPredictiveReport::default()
    };
    grade_smart_report(&mut r, smart_passed);
    Some(r)
}

#[cfg(target_os = "macos")]
fn sample_predictive_macos() -> Vec<SmartPredictiveReport> {
    use std::time::Instant;

    let deadline = Instant::now() + HARDWARE_BUDGET;
    let mut reports = collect_smartctl_predictive_reports(deadline, 4);
    if !reports.is_empty() {
        return reports;
    }

    let rem = deadline.saturating_duration_since(Instant::now());
    if !rem.is_zero()
        && let Some(out) = run_command_bounded(
            "system_profiler",
            &["SPNVMeDataType", "-json"],
            rem.min(HARDWARE_CMD_TIMEOUT),
            MAX_CMD_OUTPUT_BYTES,
        )
    {
        reports.extend(parse_macos_nvme_profiler_json(&out));
    }

    if reports.is_empty() {
        let rem = deadline.saturating_duration_since(Instant::now());
        if !rem.is_zero()
            && let Some(out) = run_command_bounded(
                "diskutil",
                &["info", "/dev/disk0"],
                rem.min(HARDWARE_CMD_TIMEOUT),
                MAX_CMD_OUTPUT_BYTES,
            )
            && let Some(r) = parse_macos_diskutil_smart("/dev/disk0", &out)
        {
            reports.push(r);
        }
    }

    reports
}

#[cfg_attr(not(any(target_os = "windows", test)), allow(dead_code))]
fn parse_windows_predictive_json(raw: &str) -> Vec<SmartPredictiveReport> {
    let Ok(root) = serde_json::from_str::<Value>(raw.trim()) else {
        return Vec::new();
    };
    let disk_entries: Vec<&Value> = match root.get("Disks") {
        Some(Value::Array(arr)) => arr.iter().collect(),
        Some(obj @ Value::Object(_)) => vec![obj],
        _ => match &root {
            Value::Array(arr) => arr.iter().collect(),
            obj @ Value::Object(_)
                if obj.get("DeviceId").is_some() || obj.get("FriendlyName").is_some() =>
            {
                vec![obj]
            }
            _ => Vec::new(),
        },
    };

    let mut out = Vec::new();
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
            .unwrap_or("")
            .to_string();
        let smart_passed = disk
            .get("HealthStatus")
            .and_then(parse_windows_health_status);
        let wear_percent = disk.get("Wear").and_then(json_u8_clamped);
        let power_on_hours = disk.get("PowerOnHours").and_then(json_u64);
        let temperature_c = disk
            .get("Temperature")
            .and_then(json_f64)
            .map(|t| t.round() as i32);
        let read_errors_uncorrected = disk.get("ReadErrorsUncorrected").and_then(json_u64);
        let write_errors_uncorrected = disk.get("WriteErrorsUncorrected").and_then(json_u64);
        let bus_str = disk
            .get("BusType")
            .and_then(Value::as_str)
            .map(|s| s.trim().to_ascii_lowercase())
            .unwrap_or_default();

        if dev_id_opt.is_none()
            && model.is_empty()
            && smart_passed.is_none()
            && wear_percent.is_none()
            && power_on_hours.is_none()
            && temperature_c.is_none()
            && read_errors_uncorrected.is_none()
        {
            continue;
        }

        let protocol = if bus_str.contains("nvme") {
            SmartProtocol::Nvme
        } else if bus_str.contains("sata") || bus_str.contains("ata") {
            SmartProtocol::Sata
        } else if bus_str.contains("sas") {
            SmartProtocol::Sas
        } else {
            SmartProtocol::Unknown
        };

        let total_uncorr = match (read_errors_uncorrected, write_errors_uncorrected) {
            (Some(r), Some(w)) => Some(r.saturating_add(w)),
            (Some(r), None) => Some(r),
            (None, Some(w)) => Some(w),
            (None, None) => None,
        };

        let device_id = format!(
            "PhysicalDrive{}",
            dev_id_opt.unwrap_or_else(|| "0".to_string())
        );
        let mut r = SmartPredictiveReport {
            device_id,
            model,
            protocol,
            temperature_c,
            wear_percent,
            power_on_hours,
            uncorrectable_sectors: if protocol != SmartProtocol::Nvme {
                total_uncorr
            } else {
                None
            },
            nvme_media_errors: if protocol == SmartProtocol::Nvme {
                total_uncorr
            } else {
                None
            },
            ..SmartPredictiveReport::default()
        };
        grade_smart_report(&mut r, smart_passed);
        out.push(r);
    }

    out
}

#[cfg(target_os = "windows")]
fn sample_predictive_windows() -> Vec<SmartPredictiveReport> {
    use std::time::Instant;

    let ps_script = concat!(
        "$disks = @(Get-PhysicalDisk -ErrorAction SilentlyContinue | Where-Object { $null -ne $_ } | ForEach-Object {",
        "  $rel = $_ | Get-StorageReliabilityCounter -ErrorAction SilentlyContinue;",
        "  [PSCustomObject]@{ DeviceId=$_.DeviceId; FriendlyName=$_.FriendlyName; BusType=\"$($_.BusType)\"; HealthStatus=\"$($_.HealthStatus)\"; Wear=$rel.Wear; Temperature=$rel.Temperature; PowerOnHours=$rel.PowerOnHours; ReadErrorsUncorrected=$rel.ReadErrorsUncorrected; WriteErrorsUncorrected=$rel.WriteErrorsUncorrected }",
        "});",
        "[PSCustomObject]@{ Disks=@($disks | Where-Object { $null -ne $_ }) } | ConvertTo-Json -Compress -Depth 4"
    );

    let mut reports = run_command_bounded(
        "powershell",
        &["-NoProfile", "-NonInteractive", "-Command", ps_script],
        WINDOWS_PS_TIMEOUT,
        MAX_CMD_OUTPUT_BYTES,
    )
    .map(|out| parse_windows_predictive_json(&out))
    .unwrap_or_default();

    let deadline = Instant::now() + HARDWARE_BUDGET;
    let smartctl_reports = collect_smartctl_predictive_reports(deadline, 8);
    if reports.is_empty() {
        return smartctl_reports;
    }
    if !smartctl_reports.is_empty() {
        for sc in smartctl_reports {
            if !reports
                .iter()
                .any(|r| !r.model.is_empty() && r.model.eq_ignore_ascii_case(&sc.model))
            {
                reports.push(sc);
            }
        }
    }

    reports
}

// ---------------------------------------------------------------------------
// DriveDx SMART Storytelling, Lifetime Left, Pure-Rust PDF 1.4 & RMA Bundle
// ---------------------------------------------------------------------------

/// Plain-English DriveDx-style interpretation of a single S.M.A.R.T. attribute.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SmartAttributeStory {
    /// Attribute identifier (e.g. `"5"`, `"197"`, `"NVMe-Spare"`).
    pub id: String,
    /// Human-readable attribute name.
    pub name: String,
    /// Raw or formatted attribute value.
    pub raw_value: String,
    /// Severity grade for this individual attribute.
    pub severity: SmartHealthGrade,
    /// Plain-English explanation of what this indicator means.
    pub plain_english_meaning: String,
    /// Concrete recommended next step for the user.
    pub recommended_action: String,
}

/// DriveDx-style narrative report and remaining SSD lifetime estimate.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SmartStoryReport {
    /// OS device identifier.
    pub device_id: String,
    /// Drive model string.
    pub model: String,
    /// Overall predictive health grade.
    pub grade: SmartHealthGrade,
    /// Rated SSD wear consumed (`0..=100+`).
    pub wear_percent: Option<u8>,
    /// Cumulative power-on hours.
    pub power_on_hours: Option<u64>,
    /// Total terabytes written (TBW).
    pub tbw_written_tb: Option<f64>,
    /// Estimated remaining SSD lifetime in days, when calculable.
    pub estimated_lifetime_left_days: Option<u64>,
    /// Human-readable remaining lifetime label.
    pub estimated_lifetime_label: String,
    /// Plain-English summary narrative of overall drive condition.
    pub summary_story: String,
    /// Plain-English breakdown of individual S.M.A.R.T. attributes.
    pub attributes: Vec<SmartAttributeStory>,
}

/// Builds a DriveDx-style [`SmartStoryReport`] and estimates remaining SSD lifetime from
/// [`SmartPredictiveReport::wear_percent`] and [`SmartPredictiveReport::power_on_hours`].
#[must_use]
pub fn build_smart_story_report(report: &SmartPredictiveReport) -> SmartStoryReport {
    let estimated_lifetime_left_days = match (report.wear_percent, report.power_on_hours) {
        (Some(w), _) if w >= 100 => Some(0),
        (Some(w), Some(poh)) if (1..100).contains(&w) && poh >= 24 => {
            let days = ((100u8 - w) as f64 / w as f64) * (poh as f64 / 24.0);
            (days.is_finite() && days >= 0.0).then_some(days.round() as u64)
        }
        _ => None,
    };

    let estimated_lifetime_label = match estimated_lifetime_left_days {
        Some(0) => "0 days remaining (rated endurance exhausted)".to_string(),
        Some(days) if days >= 365 => {
            format!("~{days} days (~{:.1} years) remaining", days as f64 / 365.0)
        }
        Some(days) => format!("~{days} days remaining"),
        None if report.wear_percent == Some(0) => {
            "Early life (0% rated endurance wear consumed)".to_string()
        }
        None => "Insufficient wear or power-on telemetry".to_string(),
    };

    let mut attributes = Vec::new();

    if let Some(reallocated) = report.reallocated_sectors {
        let (severity, meaning, action) = if reallocated >= 10 {
            (
                SmartHealthGrade::Failing,
                format!(
                    "{reallocated} physical sectors failed and were remapped to spare blocks (critical threshold >= 10)."
                ),
                "Image this drive immediately to another disk and prepare an RMA or replacement."
                    .to_string(),
            )
        } else if reallocated > 0 {
            (
                SmartHealthGrade::Warning,
                format!(
                    "{reallocated} sector(s) were remapped to spares; early surface/NAND degradation."
                ),
                "Ensure backups are current and monitor whether this counter climbs.".to_string(),
            )
        } else {
            (
                SmartHealthGrade::Healthy,
                "No bad sectors have been remapped to spare blocks.".to_string(),
                "No action needed.".to_string(),
            )
        };
        attributes.push(SmartAttributeStory {
            id: "5".to_string(),
            name: "Reallocated_Sector_Ct".to_string(),
            raw_value: reallocated.to_string(),
            severity,
            plain_english_meaning: meaning,
            recommended_action: action,
        });
    }

    if let Some(rep_uncorr) = report.reported_uncorrect {
        let (severity, meaning, action) = if rep_uncorr >= 5 {
            (
                SmartHealthGrade::Failing,
                format!(
                    "{rep_uncorr} uncorrectable read/write errors reached the host (>= 5 threshold)."
                ),
                "Stop writing to the drive and create a read-only image immediately.".to_string(),
            )
        } else if rep_uncorr > 0 {
            (
                SmartHealthGrade::Warning,
                format!("{rep_uncorr} hardware ECC uncorrectable error(s) reported."),
                "Verify important files and keep a fresh backup.".to_string(),
            )
        } else {
            (
                SmartHealthGrade::Healthy,
                "Zero uncorrectable host errors reported.".to_string(),
                "No action needed.".to_string(),
            )
        };
        attributes.push(SmartAttributeStory {
            id: "187".to_string(),
            name: "Reported_Uncorrect".to_string(),
            raw_value: rep_uncorr.to_string(),
            severity,
            plain_english_meaning: meaning,
            recommended_action: action,
        });
    }

    if let Some(timeouts) = report.command_timeouts {
        let (severity, meaning, action) = if timeouts > 0 {
            (
                SmartHealthGrade::Warning,
                format!(
                    "{timeouts} storage command(s) timed out; often caused by a loose cable, power sag, or dying controller."
                ),
                "Inspect SATA/power cabling and check host kernel I/O logs.".to_string(),
            )
        } else {
            (
                SmartHealthGrade::Healthy,
                "Zero command timeouts recorded.".to_string(),
                "No action needed.".to_string(),
            )
        };
        attributes.push(SmartAttributeStory {
            id: "188".to_string(),
            name: "Command_Timeout".to_string(),
            raw_value: timeouts.to_string(),
            severity,
            plain_english_meaning: meaning,
            recommended_action: action,
        });
    }

    if let Some(pending) = report.pending_sectors {
        let (severity, meaning, action) = if pending > 0 {
            (
                SmartHealthGrade::Failing,
                format!(
                    "{pending} unstable sector(s) failed reads and are waiting to be remapped."
                ),
                "Do not write or run fsck in-place; image the drive read-only first.".to_string(),
            )
        } else {
            (
                SmartHealthGrade::Healthy,
                "No unstable sectors waiting for reallocation.".to_string(),
                "No action needed.".to_string(),
            )
        };
        attributes.push(SmartAttributeStory {
            id: "197".to_string(),
            name: "Current_Pending_Sector".to_string(),
            raw_value: pending.to_string(),
            severity,
            plain_english_meaning: meaning,
            recommended_action: action,
        });
    }

    if let Some(uncorr) = report.uncorrectable_sectors {
        let (severity, meaning, action) = if uncorr > 0 {
            (
                SmartHealthGrade::Failing,
                format!(
                    "{uncorr} sector(s) failed offline surface/ECC checks and cannot be read cleanly."
                ),
                "Evacuate critical data and replace the drive.".to_string(),
            )
        } else {
            (
                SmartHealthGrade::Healthy,
                "No offline uncorrectable sectors detected.".to_string(),
                "No action needed.".to_string(),
            )
        };
        attributes.push(SmartAttributeStory {
            id: "198".to_string(),
            name: "Offline_Uncorrectable".to_string(),
            raw_value: uncorr.to_string(),
            severity,
            plain_english_meaning: meaning,
            recommended_action: action,
        });
    }

    if let Some(cw) = report.nvme_critical_warning {
        let (severity, meaning, action) = if cw > 0 {
            (
                SmartHealthGrade::Failing,
                format!("NVMe controller raised critical_warning bitmask 0x{cw:02X}."),
                "Evacuate data onto another drive immediately and initiate RMA.".to_string(),
            )
        } else {
            (
                SmartHealthGrade::Healthy,
                "NVMe controller critical_warning bitmask is clear (0x00).".to_string(),
                "No action needed.".to_string(),
            )
        };
        attributes.push(SmartAttributeStory {
            id: "NVMe-CW".to_string(),
            name: "Critical_Warning".to_string(),
            raw_value: format!("0x{cw:02X}"),
            severity,
            plain_english_meaning: meaning,
            recommended_action: action,
        });
    }

    if let Some(spare) = report.nvme_available_spare {
        let (severity, meaning, action) = if spare < 10 {
            (
                SmartHealthGrade::Failing,
                format!("Only {spare}% NVMe spare flash blocks remain (< 10% critical floor)."),
                "Back up and replace SSD immediately before it switches read-only.".to_string(),
            )
        } else if spare < 25 {
            (
                SmartHealthGrade::Warning,
                format!("NVMe spare block reserve has dropped to {spare}%."),
                "Monitor wear closely and plan a replacement drive.".to_string(),
            )
        } else {
            (
                SmartHealthGrade::Healthy,
                format!("{spare}% of factory spare flash blocks remain available."),
                "No action needed.".to_string(),
            )
        };
        attributes.push(SmartAttributeStory {
            id: "NVMe-Spare".to_string(),
            name: "Available_Spare".to_string(),
            raw_value: format!("{spare}%"),
            severity,
            plain_english_meaning: meaning,
            recommended_action: action,
        });
    }

    if let Some(media) = report.nvme_media_errors {
        let (severity, meaning, action) = if media > 0 {
            (
                SmartHealthGrade::Failing,
                format!(
                    "{media} unrecovered NVMe media/data integrity error(s) detected by controller ECC."
                ),
                "Image or evacuate critical files immediately; SSD NAND is failing.".to_string(),
            )
        } else {
            (
                SmartHealthGrade::Healthy,
                "Zero NVMe media and data integrity errors logged.".to_string(),
                "No action needed.".to_string(),
            )
        };
        attributes.push(SmartAttributeStory {
            id: "NVMe-Media".to_string(),
            name: "Media_and_Data_Integrity_Errors".to_string(),
            raw_value: media.to_string(),
            severity,
            plain_english_meaning: meaning,
            recommended_action: action,
        });
    }

    if let Some(wear) = report.wear_percent {
        let (severity, meaning, action) = if wear >= 100 {
            (
                SmartHealthGrade::Failing,
                format!("SSD rated write endurance is exhausted ({wear}% used)."),
                "Back up immediately and replace SSD.".to_string(),
            )
        } else if wear >= 85 {
            (
                SmartHealthGrade::Warning,
                format!(
                    "SSD has consumed {wear}% of its rated endurance ({estimated_lifetime_label})."
                ),
                "Plan a proactive replacement and verify backups.".to_string(),
            )
        } else {
            (
                SmartHealthGrade::Healthy,
                format!(
                    "SSD has consumed {wear}% of its rated endurance ({estimated_lifetime_label})."
                ),
                "No action needed.".to_string(),
            )
        };
        attributes.push(SmartAttributeStory {
            id: "Wear".to_string(),
            name: "SSD_Wear_Percent".to_string(),
            raw_value: format!("{wear}%"),
            severity,
            plain_english_meaning: meaning,
            recommended_action: action,
        });
    }

    if let Some(temp) = report.temperature_c {
        let (severity, meaning, action) = if temp >= 65 {
            (
                SmartHealthGrade::Warning,
                format!("Drive temperature is elevated at {temp} °C (>= 65 °C warning threshold)."),
                "Improve airflow/heatsink cooling and pause heavy sustained imaging if > 55 °C."
                    .to_string(),
            )
        } else {
            (
                SmartHealthGrade::Healthy,
                format!("Operating temperature is normal at {temp} °C."),
                "No action needed.".to_string(),
            )
        };
        attributes.push(SmartAttributeStory {
            id: "Temp".to_string(),
            name: "Temperature_Celsius".to_string(),
            raw_value: format!("{temp} C"),
            severity,
            plain_english_meaning: meaning,
            recommended_action: action,
        });
    }

    if let Some(poh) = report.power_on_hours {
        let days_powered = poh / 24;
        attributes.push(SmartAttributeStory {
            id: "9".to_string(),
            name: "Power_On_Hours".to_string(),
            raw_value: poh.to_string(),
            severity: SmartHealthGrade::Healthy,
            plain_english_meaning: format!(
                "Drive has accumulated {poh} power-on hours (~{days_powered} days of runtime)."
            ),
            recommended_action: "Informational age metric.".to_string(),
        });
    }

    if let Some(tbw) = report.data_units_written_tb {
        attributes.push(SmartAttributeStory {
            id: "TBW".to_string(),
            name: "Data_Units_Written".to_string(),
            raw_value: format!("{tbw:.2} TB"),
            severity: SmartHealthGrade::Healthy,
            plain_english_meaning: format!(
                "Host has written approximately {tbw:.2} TB across the lifetime of this drive."
            ),
            recommended_action: "Informational endurance metric.".to_string(),
        });
    }

    let label = if report.model.is_empty() {
        report.device_id.clone()
    } else {
        format!("{} ({})", report.model, report.device_id)
    };

    let summary_story = match report.grade {
        SmartHealthGrade::Failing => format!(
            "{label} is FAILING predictive SMART checks ({}). Immediate read-only backup or ddrescue imaging is recommended; avoid writing new data.",
            if report.reasons.is_empty() {
                "critical threshold breached".to_string()
            } else {
                report.reasons.join("; ")
            }
        ),
        SmartHealthGrade::Warning => format!(
            "{label} shows early warning signs ({}). Verify backups and avoid stressful benchmarks until healthy.",
            if report.reasons.is_empty() {
                "elevated wear or temperature".to_string()
            } else {
                report.reasons.join("; ")
            }
        ),
        SmartHealthGrade::Healthy => format!(
            "{label} is healthy with zero critical sector or media errors. Estimated endurance: {estimated_lifetime_label}."
        ),
        SmartHealthGrade::Unknown => format!(
            "{label} has limited SMART telemetry available; run with elevated privileges or smartmontools for full diagnostics."
        ),
    };

    SmartStoryReport {
        device_id: report.device_id.clone(),
        model: report.model.clone(),
        grade: report.grade,
        wear_percent: report.wear_percent,
        power_on_hours: report.power_on_hours,
        tbw_written_tb: report.data_units_written_tb,
        estimated_lifetime_left_days,
        estimated_lifetime_label,
        summary_story,
        attributes,
    }
}

fn sanitize_pdf_ascii(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '°' => out.push_str(" deg"),
            '—' | '–' => out.push('-'),
            '’' | '‘' => out.push('\''),
            '“' | '”' => out.push('"'),
            '\t' => out.push(' '),
            c if c.is_ascii() && (0x20..=0x7E).contains(&(c as u32)) => out.push(c),
            c if c.is_control() => out.push(' '),
            _ => out.push('?'),
        }
    }
    out
}

fn wrap_ascii_line(line: &str, max_cols: usize) -> Vec<String> {
    let clean = sanitize_pdf_ascii(line);
    if clean.len() <= max_cols {
        return vec![clean];
    }
    let mut lines = Vec::new();
    let mut current = String::new();
    for word in clean.split_whitespace() {
        if current.is_empty() {
            if word.len() <= max_cols {
                current.push_str(word);
            } else {
                let mut start = 0;
                while start < word.len() {
                    let end = (start + max_cols).min(word.len());
                    lines.push(word[start..end].to_string());
                    start = end;
                }
            }
        } else if current.len() + 1 + word.len() <= max_cols {
            current.push(' ');
            current.push_str(word);
        } else {
            lines.push(std::mem::take(&mut current));
            if word.len() <= max_cols {
                current.push_str(word);
            } else {
                let mut start = 0;
                while start < word.len() {
                    let end = (start + max_cols).min(word.len());
                    lines.push(word[start..end].to_string());
                    start = end;
                }
            }
        }
    }
    if !current.is_empty() {
        lines.push(current);
    }
    if lines.is_empty() {
        lines.push(String::new());
    }
    lines
}

fn escape_pdf_literal(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '(' => out.push_str("\\("),
            ')' => out.push_str("\\)"),
            _ => out.push(ch),
        }
    }
    out
}

/// Renders a minimal, spec-compliant pure-Rust PDF 1.4 RMA diagnostic report (`%PDF-1.4`,
/// `/Helvetica`, valid `xref` byte offsets, and `%%EOF` trailer).
#[must_use]
pub fn render_rma_pdf_bytes(stories: &[SmartStoryReport]) -> Vec<u8> {
    const MAX_COLS: usize = 86;
    const LINES_PER_PAGE: usize = 48;

    let mut lines: Vec<String> = Vec::new();
    lines.push("Broomie S.M.A.R.T. & RMA Diagnostic Report".to_string());
    lines.push("====================================================".to_string());
    lines.push(String::new());

    if stories.is_empty() {
        lines.push("No drives were included in this diagnostic report.".to_string());
    } else {
        for (idx, story) in stories.iter().enumerate() {
            if idx > 0 {
                lines.push(String::new());
                lines.push("----------------------------------------------------".to_string());
            }
            let title = if story.model.is_empty() {
                story.device_id.clone()
            } else {
                format!("{} ({})", story.model, story.device_id)
            };
            lines.extend(wrap_ascii_line(&format!("Drive: {title}"), MAX_COLS));
            lines.push(format!("Grade: {:?}", story.grade));
            if let Some(w) = story.wear_percent {
                lines.push(format!("SSD Wear Used: {w}%"));
            }
            if let Some(poh) = story.power_on_hours {
                lines.push(format!("Power-On Hours: {poh}"));
            }
            if let Some(tbw) = story.tbw_written_tb {
                lines.push(format!("Total Written (TBW): {tbw:.2} TB"));
            }
            lines.extend(wrap_ascii_line(
                &format!("Estimated Lifetime: {}", story.estimated_lifetime_label),
                MAX_COLS,
            ));
            lines.extend(wrap_ascii_line(
                &format!("Summary: {}", story.summary_story),
                MAX_COLS,
            ));
            if !story.attributes.is_empty() {
                lines.push("Attributes:".to_string());
                for attr in &story.attributes {
                    let row = format!(
                        "  [{}] {} ({}) = {} -> {}",
                        match attr.severity {
                            SmartHealthGrade::Healthy => "OK",
                            SmartHealthGrade::Warning => "WARN",
                            SmartHealthGrade::Failing => "FAIL",
                            SmartHealthGrade::Unknown => "UNK",
                        },
                        attr.name,
                        attr.id,
                        attr.raw_value,
                        attr.plain_english_meaning
                    );
                    lines.extend(wrap_ascii_line(&row, MAX_COLS));
                }
            }
        }
    }

    let pages: Vec<&[String]> = lines.chunks(LINES_PER_PAGE).collect();
    let page_count = pages.len().max(1);

    // Object numbering:
    // 1: Catalog
    // 2: Pages
    // 3: Font (/Helvetica)
    // 4..4+page_count: Page objects
    // 4+page_count..4+2*page_count: Content stream objects
    let first_page_id = 4usize;
    let first_stream_id = first_page_id + page_count;
    let total_objects = 3 + page_count * 2;

    let mut pdf = Vec::with_capacity(4096);
    pdf.extend_from_slice(b"%PDF-1.4\n");

    let mut offsets = vec![0usize; total_objects + 1];

    let push_obj = |buf: &mut Vec<u8>, offsets: &mut [usize], id: usize, body: &[u8]| {
        offsets[id] = buf.len();
        buf.extend_from_slice(format!("{id} 0 obj\n").as_bytes());
        buf.extend_from_slice(body);
        if !body.ends_with(b"\n") {
            buf.push(b'\n');
        }
        buf.extend_from_slice(b"endobj\n");
    };

    push_obj(
        &mut pdf,
        &mut offsets,
        1,
        b"<< /Type /Catalog /Pages 2 0 R >>",
    );

    let kids: Vec<String> = (0..page_count)
        .map(|i| format!("{} 0 R", first_page_id + i))
        .collect();
    let pages_body = format!(
        "<< /Type /Pages /Kids [ {} ] /Count {page_count} >>",
        kids.join(" ")
    );
    push_obj(&mut pdf, &mut offsets, 2, pages_body.as_bytes());

    push_obj(
        &mut pdf,
        &mut offsets,
        3,
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
    );

    for i in 0..page_count {
        let page_id = first_page_id + i;
        let stream_id = first_stream_id + i;
        let page_body = format!(
            "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 3 0 R >> >> /Contents {stream_id} 0 R >>"
        );
        push_obj(&mut pdf, &mut offsets, page_id, page_body.as_bytes());
    }

    for (i, chunk) in pages.iter().enumerate() {
        let stream_id = first_stream_id + i;
        let mut content = String::from("BT\n/F1 10 Tf\n14 TL\n48 748 Td\n");
        for (line_idx, line) in chunk.iter().enumerate() {
            let escaped = escape_pdf_literal(line);
            if line_idx == 0 {
                content.push_str(&format!("({escaped}) Tj\n"));
            } else {
                content.push_str(&format!("T* ({escaped}) Tj\n"));
            }
        }
        content.push_str("ET\n");
        let stream_obj = format!(
            "<< /Length {} >>\nstream\n{content}endstream",
            content.len()
        );
        push_obj(&mut pdf, &mut offsets, stream_id, stream_obj.as_bytes());
    }

    let xref_offset = pdf.len();
    pdf.extend_from_slice(b"xref\n");
    pdf.extend_from_slice(format!("0 {}\n", total_objects + 1).as_bytes());
    pdf.extend_from_slice(b"0000000000 65535 f \n");
    for off in offsets.iter().skip(1) {
        let line = format!("{off:010} 00000 n \n");
        pdf.extend_from_slice(line.as_bytes());
    }
    pdf.extend_from_slice(b"trailer\n");
    pdf.extend_from_slice(format!("<< /Size {} /Root 1 0 R >>\n", total_objects + 1).as_bytes());
    pdf.extend_from_slice(b"startxref\n");
    pdf.extend_from_slice(format!("{xref_offset}\n").as_bytes());
    pdf.extend_from_slice(b"%%EOF\n");

    pdf
}

/// Renders a human-readable Markdown summary (`rma_summary.md`) for RMA diagnostic bundles.
#[must_use]
pub fn render_rma_markdown(stories: &[SmartStoryReport]) -> String {
    let mut out = String::from("# Broomie S.M.A.R.T. & RMA Diagnostic Summary\n\n");
    if stories.is_empty() {
        out.push_str("No drives were included in this report.\n");
        return out;
    }

    for story in stories {
        let label = if story.model.is_empty() {
            story.device_id.clone()
        } else {
            format!("{} (`{}`)", story.model, story.device_id)
        };
        out.push_str(&format!("## {label}\n\n"));
        out.push_str(&format!("- **Grade:** `{:?}`\n", story.grade));
        if let Some(wear) = story.wear_percent {
            out.push_str(&format!("- **SSD Wear:** {wear}%\n"));
        }
        if let Some(poh) = story.power_on_hours {
            out.push_str(&format!("- **Power-On Hours:** {poh}\n"));
        }
        if let Some(tbw) = story.tbw_written_tb {
            out.push_str(&format!("- **Data Written (TBW):** {tbw:.2} TB\n"));
        }
        out.push_str(&format!(
            "- **Estimated Remaining Lifetime:** {}\n",
            story.estimated_lifetime_label
        ));
        out.push_str(&format!("\n{}\n\n", story.summary_story));

        if !story.attributes.is_empty() {
            out.push_str("| ID | Attribute | Value | Severity | Meaning | Recommended Action |\n");
            out.push_str("| :--- | :--- | :--- | :--- | :--- | :--- |\n");
            for attr in &story.attributes {
                out.push_str(&format!(
                    "| {} | {} | {} | `{:?}` | {} | {} |\n",
                    attr.id,
                    attr.name,
                    attr.raw_value,
                    attr.severity,
                    attr.plain_english_meaning.replace('|', "\\|"),
                    attr.recommended_action.replace('|', "\\|"),
                ));
            }
            out.push('\n');
        }
    }
    out
}

fn crc32_ieee(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &byte in data {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320u32 & mask);
        }
    }
    !crc
}

fn build_stored_zip(entries: &[(&str, &[u8])]) -> Result<Vec<u8>, MonitorError> {
    struct CdEntry<'a> {
        name: &'a [u8],
        crc: u32,
        size: u32,
        local_offset: u32,
    }

    let mut out = Vec::new();
    let mut cd = Vec::with_capacity(entries.len());

    for &(name, data) in entries {
        let name_bytes = name.as_bytes();
        let size = u32::try_from(data.len()).map_err(|_| {
            MonitorError::InvalidAction(format!("ZIP entry `{name}` exceeds 4 GiB limit"))
        })?;
        let name_len = u16::try_from(name_bytes.len()).map_err(|_| {
            MonitorError::InvalidAction(format!("ZIP entry name `{name}` too long"))
        })?;
        let local_offset = u32::try_from(out.len()).map_err(|_| {
            MonitorError::InvalidAction("ZIP archive offset exceeds 4 GiB limit".to_string())
        })?;
        let crc = crc32_ieee(data);

        // Local file header (30 bytes + name)
        out.extend_from_slice(&0x0403_4B50u32.to_le_bytes());
        out.extend_from_slice(&20u16.to_le_bytes()); // version needed
        out.extend_from_slice(&0u16.to_le_bytes()); // flags
        out.extend_from_slice(&0u16.to_le_bytes()); // method: Store (0)
        out.extend_from_slice(&0u16.to_le_bytes()); // mod time
        out.extend_from_slice(&0x5421u16.to_le_bytes()); // mod date (2022-01-01)
        out.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(&size.to_le_bytes());
        out.extend_from_slice(&size.to_le_bytes());
        out.extend_from_slice(&name_len.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes()); // extra len
        out.extend_from_slice(name_bytes);
        out.extend_from_slice(data);

        cd.push(CdEntry {
            name: name_bytes,
            crc,
            size,
            local_offset,
        });
    }

    let cd_offset = u32::try_from(out.len()).map_err(|_| {
        MonitorError::InvalidAction("ZIP central directory offset exceeds 4 GiB".to_string())
    })?;

    for entry in &cd {
        let name_len = entry.name.len() as u16;
        out.extend_from_slice(&0x0201_4B50u32.to_le_bytes());
        out.extend_from_slice(&20u16.to_le_bytes()); // version made by
        out.extend_from_slice(&20u16.to_le_bytes()); // version needed
        out.extend_from_slice(&0u16.to_le_bytes()); // flags
        out.extend_from_slice(&0u16.to_le_bytes()); // method: Store (0)
        out.extend_from_slice(&0u16.to_le_bytes()); // mod time
        out.extend_from_slice(&0x5421u16.to_le_bytes()); // mod date
        out.extend_from_slice(&entry.crc.to_le_bytes());
        out.extend_from_slice(&entry.size.to_le_bytes());
        out.extend_from_slice(&entry.size.to_le_bytes());
        out.extend_from_slice(&name_len.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes()); // extra len
        out.extend_from_slice(&0u16.to_le_bytes()); // comment len
        out.extend_from_slice(&0u16.to_le_bytes()); // disk number start
        out.extend_from_slice(&0u16.to_le_bytes()); // internal attrs
        out.extend_from_slice(&0u32.to_le_bytes()); // external attrs
        out.extend_from_slice(&entry.local_offset.to_le_bytes());
        out.extend_from_slice(entry.name);
    }

    let cd_size = u32::try_from(out.len().saturating_sub(cd_offset as usize))
        .map_err(|_| MonitorError::InvalidAction("ZIP central directory too large".to_string()))?;
    let count = u16::try_from(cd.len())
        .map_err(|_| MonitorError::InvalidAction("too many ZIP entries".to_string()))?;

    // End of central directory record (22 bytes)
    out.extend_from_slice(&0x0605_4B50u32.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes()); // disk number
    out.extend_from_slice(&0u16.to_le_bytes()); // start disk
    out.extend_from_slice(&count.to_le_bytes());
    out.extend_from_slice(&count.to_le_bytes());
    out.extend_from_slice(&cd_size.to_le_bytes());
    out.extend_from_slice(&cd_offset.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes()); // comment len

    Ok(out)
}

fn default_forbidden_export_prefixes() -> Vec<PathBuf> {
    let mut prefixes = Vec::new();
    #[cfg(unix)]
    {
        for sys_dir in [
            "/etc",
            "/usr",
            "/bin",
            "/sbin",
            "/lib",
            "/lib64",
            "/boot",
            "/dev",
            "/proc",
            "/sys",
            "/run",
            "/var/run",
            "/System",
            "/Library",
            "/private/etc",
            "/private/var/db",
        ] {
            prefixes.push(PathBuf::from(sys_dir));
        }
    }
    #[cfg(windows)]
    {
        for key in ["SystemRoot", "WINDIR", "ProgramFiles", "ProgramFiles(x86)"] {
            if let Some(val) = std::env::var_os(key)
                && !val.is_empty()
            {
                prefixes.push(PathBuf::from(val));
            }
        }
    }
    if let Some(home) = std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE")) {
        let home_path = PathBuf::from(home);
        for cred in [".ssh", ".gnupg", ".aws", ".kube", ".docker"] {
            prefixes.push(home_path.join(cred));
        }
    }
    prefixes
}

fn lexical_normalize_export_path(path: &Path) -> Result<PathBuf, MonitorError> {
    if path.as_os_str().is_empty() {
        return Err(MonitorError::InvalidAction(
            "target path is empty".to_string(),
        ));
    }
    if path.to_string_lossy().contains('\0') {
        return Err(MonitorError::InvalidAction(
            "target path contains null byte".to_string(),
        ));
    }
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::Prefix(p) => out.push(p.as_os_str()),
            Component::RootDir => out.push(Component::RootDir.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                return Err(MonitorError::InvalidAction(format!(
                    "parent directory traversal (`..`) disallowed in target path: {}",
                    path.display()
                )));
            }
            Component::Normal(seg) => out.push(seg),
        }
    }
    Ok(out)
}

#[cfg_attr(not(any(target_os = "windows", test)), allow(dead_code))]
fn path_starts_with_case_insensitive(candidate: &Path, prefix: &Path) -> bool {
    let mut cand_iter = candidate.components();
    for p_comp in prefix.components() {
        let Some(c_comp) = cand_iter.next() else {
            return false;
        };
        if c_comp.as_os_str().to_string_lossy().to_ascii_lowercase()
            != p_comp.as_os_str().to_string_lossy().to_ascii_lowercase()
        {
            return false;
        }
    }
    true
}

fn validate_safe_export_target(path: &Path) -> Result<PathBuf, MonitorError> {
    let normalized = lexical_normalize_export_path(path)?;
    if !normalized.is_absolute() {
        return Err(MonitorError::InvalidAction(format!(
            "target path must be absolute: {}",
            normalized.display()
        )));
    }

    let mut resolved_forbidden = Vec::new();
    for prefix in default_forbidden_export_prefixes() {
        if let Ok(norm) = lexical_normalize_export_path(&prefix) {
            if let Ok(canon) = std::fs::canonicalize(&norm) {
                resolved_forbidden.push(canon);
            }
            resolved_forbidden.push(norm);
        }
    }

    let check_forbidden = |candidate: &Path| -> Result<(), MonitorError> {
        for prefix in &resolved_forbidden {
            let blocked = {
                #[cfg(windows)]
                {
                    path_starts_with_case_insensitive(candidate, prefix)
                }
                #[cfg(not(windows))]
                {
                    candidate.starts_with(prefix)
                }
            };
            if blocked {
                return Err(MonitorError::InvalidAction(format!(
                    "target path {} targets protected prefix {}",
                    candidate.display(),
                    prefix.display()
                )));
            }
        }
        Ok(())
    };

    check_forbidden(&normalized)?;

    let mut existing_ancestor: Option<PathBuf> = None;
    let mut tail_segments: Vec<&OsStr> = Vec::new();
    let mut cursor: &Path = &normalized;
    loop {
        if let Ok(meta) = std::fs::symlink_metadata(cursor) {
            if meta.file_type().is_symlink() {
                match std::fs::canonicalize(cursor) {
                    Ok(canon_link) => {
                        check_forbidden(&canon_link)?;
                        existing_ancestor = Some(cursor.to_path_buf());
                        break;
                    }
                    Err(e) => {
                        if !tail_segments.is_empty() {
                            return Err(MonitorError::InvalidAction(format!(
                                "unresolvable symlink in target path {}: {e}",
                                normalized.display()
                            )));
                        }
                    }
                }
            } else {
                existing_ancestor = Some(cursor.to_path_buf());
                break;
            }
        }
        match (cursor.file_name(), cursor.parent()) {
            (Some(name), Some(parent)) => {
                tail_segments.push(name);
                cursor = parent;
            }
            _ => break,
        }
    }

    if let Some(ancestor) = existing_ancestor {
        let canon = std::fs::canonicalize(&ancestor)?;
        let mut resolved = canon;
        for seg in tail_segments.into_iter().rev() {
            resolved.push(seg);
        }
        check_forbidden(&resolved)?;
    }

    Ok(normalized)
}

fn numbered_export_filename(base: &str, attempt: u32) -> String {
    if attempt == 0 {
        return base.to_string();
    }
    if let Some((stem, ext)) = base.rsplit_once('.')
        && !stem.is_empty()
        && !ext.is_empty()
    {
        return format!("{stem} ({attempt}).{ext}");
    }
    format!("{base} ({attempt})")
}

fn sanitize_leaf_filename(raw: &str) -> String {
    let cleaned: String = raw
        .chars()
        .map(|c| {
            if c == '/' || c == '\\' || c == '\0' || c.is_control() {
                '_'
            } else {
                c
            }
        })
        .collect();
    let trimmed = cleaned.trim();
    if trimmed.is_empty() || trimmed == "." || trimmed == ".." {
        "rma_report.zip".to_string()
    } else {
        trimmed.to_string()
    }
}

struct TempPathGuard(Option<PathBuf>);

impl Drop for TempPathGuard {
    fn drop(&mut self) {
        if let Some(p) = self.0.take() {
            drop(std::fs::remove_file(p));
        }
    }
}

fn open_exclusive_private(path: &Path) -> std::io::Result<File> {
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    opts.open(path)
}

fn write_atomic_noclobber_bytes(
    dest_dir: &Path,
    filename: &str,
    data: &[u8],
) -> Result<PathBuf, MonitorError> {
    static NEXT_TEMP_SEQ: AtomicU64 = AtomicU64::new(1);

    std::fs::create_dir_all(dest_dir)?;
    let safe_name = sanitize_leaf_filename(filename);

    let mut tmp_guard = TempPathGuard(None);
    let mut tmp_file = None;
    for _ in 0..32 {
        let seq = NEXT_TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let candidate_tmp = dest_dir.join(format!(".broomie-rma-{}-{seq}.tmp", std::process::id()));
        match open_exclusive_private(&candidate_tmp) {
            Ok(file) => {
                tmp_guard.0 = Some(candidate_tmp.clone());
                tmp_file = Some(file);
                break;
            }
            Err(e) if e.kind() == ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(MonitorError::Io(e)),
        }
    }

    let mut file = tmp_file.ok_or_else(|| {
        MonitorError::Io(std::io::Error::new(
            ErrorKind::AlreadyExists,
            "failed to allocate temporary export file",
        ))
    })?;
    let tmp_path = tmp_guard
        .0
        .clone()
        .ok_or_else(|| MonitorError::Io(std::io::Error::other("missing temporary export path")))?;

    file.write_all(data)?;
    file.flush()?;
    file.sync_all()?;
    drop(file);

    for attempt in 0..=1000 {
        let candidate_name = numbered_export_filename(&safe_name, attempt);
        let candidate_path = dest_dir.join(&candidate_name);
        match std::fs::hard_link(&tmp_path, &candidate_path) {
            Ok(()) => {
                drop(tmp_guard);
                return Ok(candidate_path);
            }
            Err(e) if e.kind() == ErrorKind::AlreadyExists => continue,
            Err(e) if e.kind() == ErrorKind::Unsupported => {
                match open_exclusive_private(&candidate_path) {
                    Ok(mut direct) => {
                        direct.write_all(data)?;
                        direct.flush()?;
                        direct.sync_all()?;
                        drop(tmp_guard);
                        return Ok(candidate_path);
                    }
                    Err(e2) if e2.kind() == ErrorKind::AlreadyExists => continue,
                    Err(e2) => return Err(MonitorError::Io(e2)),
                }
            }
            Err(e) => return Err(MonitorError::Io(e)),
        }
    }

    Err(MonitorError::Io(std::io::Error::new(
        ErrorKind::AlreadyExists,
        format!("exceeded no-clobber attempts for {safe_name}"),
    )))
}

/// Exports an RMA diagnostic bundle (`.zip` with `rma_report.pdf`, `rma_summary.md`,
/// `rma_report.json`) or standalone `.pdf` / `.md` / `.json` report atomically without
/// overwriting existing files.
pub fn export_rma_diagnostic_bundle(
    out_path: &Path,
    stories: &[SmartStoryReport],
) -> Result<PathBuf, MonitorError> {
    let safe_target = validate_safe_export_target(out_path)?;
    let dest_dir = safe_target.parent().ok_or_else(|| {
        MonitorError::InvalidAction(format!(
            "export target {} has no parent directory",
            safe_target.display()
        ))
    })?;
    let raw_filename = safe_target
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| {
            MonitorError::InvalidAction(format!(
                "export target {} has no valid filename",
                safe_target.display()
            ))
        })?;

    let ext = safe_target
        .extension()
        .and_then(|e| e.to_str())
        .map(str::to_ascii_lowercase);

    let (target_filename, payload) = match ext.as_deref() {
        Some("pdf") => (raw_filename.to_string(), render_rma_pdf_bytes(stories)),
        Some("md") => (
            raw_filename.to_string(),
            render_rma_markdown(stories).into_bytes(),
        ),
        Some("json") => (
            raw_filename.to_string(),
            serde_json::to_vec_pretty(stories)?,
        ),
        Some("zip") => {
            let pdf_bytes = render_rma_pdf_bytes(stories);
            let md_bytes = render_rma_markdown(stories).into_bytes();
            let json_bytes = serde_json::to_vec_pretty(stories)?;
            let zip_bytes = build_stored_zip(&[
                ("rma_report.pdf", &pdf_bytes),
                ("rma_summary.md", &md_bytes),
                ("rma_report.json", &json_bytes),
            ])?;
            (raw_filename.to_string(), zip_bytes)
        }
        _ => {
            let pdf_bytes = render_rma_pdf_bytes(stories);
            let md_bytes = render_rma_markdown(stories).into_bytes();
            let json_bytes = serde_json::to_vec_pretty(stories)?;
            let zip_bytes = build_stored_zip(&[
                ("rma_report.pdf", &pdf_bytes),
                ("rma_summary.md", &md_bytes),
                ("rma_report.json", &json_bytes),
            ])?;
            (format!("{raw_filename}.zip"), zip_bytes)
        }
    };

    write_atomic_noclobber_bytes(dest_dir, &target_filename, &payload)
}

// ---------------------------------------------------------------------------
// SSD TRIM / Discard Probe & Non-Destructive Benchmark
// ---------------------------------------------------------------------------

/// Read-only TRIM/discard capability check plus optional healthy-drive sequential benchmark.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SsdTrimAndBenchmarkReport {
    /// OS device identifier probed for TRIM support.
    pub device_id: String,
    /// Whether OS/controller TRIM/discard is enabled (`None` if indeterminate).
    pub trim_supported: Option<bool>,
    /// Human-readable TRIM capability detail.
    pub trim_detail: String,
    /// User-chosen healthy directory where benchmark ran (if requested).
    pub benchmark_dir: Option<PathBuf>,
    /// Measured sequential read throughput in MB/s (`10^6` B/s), if benchmark ran.
    pub sequential_read_mb_per_sec: Option<f64>,
    /// Measured sequential write throughput in MB/s (`10^6` B/s), if benchmark ran.
    pub sequential_write_mb_per_sec: Option<f64>,
    /// Reason benchmark was skipped or refused (e.g. `Warning`/`Failing` drive guard).
    pub benchmark_skipped_reason: Option<String>,
}

/// Parses Linux `/sys/block/<dev>/queue/discard_max_bytes` and `discard_granularity`.
#[must_use]
pub fn parse_linux_trim_sysfs_bytes(
    discard_max_bytes: Option<&str>,
    discard_granularity: Option<&str>,
) -> Option<bool> {
    let max_b = discard_max_bytes?.trim().parse::<u64>().ok()?;
    if max_b == 0 {
        return Some(false);
    }
    if let Some(gran) = discard_granularity.and_then(|s| s.trim().parse::<u64>().ok())
        && gran == 0
    {
        return Some(false);
    }
    Some(true)
}

/// Parses `lsblk -J -b -o NAME,KNAME,PATH,DISC-MAX,DISC-GRAN` JSON output for `device_id`.
#[must_use]
pub fn parse_lsblk_discard_json(raw: &str, device_id: &str) -> Option<(bool, String)> {
    let root: Value = serde_json::from_str(raw.trim()).ok()?;
    let list = root.get("blockdevices")?.as_array()?;
    let target_leaf = Path::new(device_id)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(device_id);

    fn search(items: &[Value], device_id: &str, target_leaf: &str) -> Option<(bool, String)> {
        for dev in items {
            let path = dev.get("path").and_then(Value::as_str).unwrap_or("");
            let name = dev.get("name").and_then(Value::as_str).unwrap_or("");
            let kname = dev.get("kname").and_then(Value::as_str).unwrap_or("");
            let matches = path == device_id
                || name == target_leaf
                || kname == target_leaf
                || (!target_leaf.is_empty() && path.ends_with(&format!("/{target_leaf}")));
            if matches {
                let disc_max = dev.get("disc-max").and_then(json_u64).unwrap_or(0);
                let disc_gran = dev.get("disc-gran").and_then(json_u64).unwrap_or(0);
                let supported = disc_max > 0 && disc_gran > 0;
                let detail = if supported {
                    format!("TRIM/discard supported (disc-max={disc_max} B, gran={disc_gran} B)")
                } else {
                    format!("TRIM/discard unsupported (disc-max={disc_max} B, gran={disc_gran} B)")
                };
                return Some((supported, detail));
            }
            if let Some(children) = dev.get("children").and_then(Value::as_array)
                && let Some(found) = search(children, device_id, target_leaf)
            {
                return Some(found);
            }
        }
        None
    }

    search(list, device_id, target_leaf)
}

/// Parses macOS `system_profiler SPNVMeDataType` / `SPSerialATADataType` or `diskutil` TRIM status.
#[must_use]
pub fn parse_macos_trim_output(raw: &str) -> Option<bool> {
    if let Ok(val) = serde_json::from_str::<Value>(raw.trim()) {
        for key in ["SPNVMeDataType", "SPSerialATADataType"] {
            if let Some(arr) = val.get(key).and_then(Value::as_array) {
                for item in arr {
                    if let Some(sub) = item.get("_items").and_then(Value::as_array) {
                        for dev in sub {
                            if let Some(ts) = dev
                                .get("device_trim_support")
                                .or_else(|| dev.get("trim_support"))
                                .and_then(Value::as_str)
                            {
                                let l = ts.trim().to_ascii_lowercase();
                                if l == "yes" || l == "true" {
                                    return Some(true);
                                }
                                if l == "no" || l == "false" {
                                    return Some(false);
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    for line in raw.lines() {
        let lower = line.to_ascii_lowercase();
        if lower.contains("trim support") || lower.contains("ssd trim") {
            if lower.contains(": yes") || lower.contains("supported") {
                return Some(true);
            }
            if lower.contains(": no") || lower.contains("not supported") {
                return Some(false);
            }
        }
    }
    None
}

/// Parses Windows `fsutil behavior query DisableDeleteNotify` output.
/// Note: `DisableDeleteNotify = 0` means TRIM is **enabled** (`Some(true)`).
#[must_use]
pub fn parse_windows_fsutil_trim(raw: &str) -> Option<bool> {
    let mut saw_zero = false;
    let mut saw_one = false;
    for line in raw.lines() {
        let lower = line.to_ascii_lowercase();
        if !lower.contains("disabledeletenotify") {
            continue;
        }
        if let Some((_, rhs)) = line.split_once('=') {
            let val = rhs.split_whitespace().next().unwrap_or("");
            if val == "0" {
                saw_zero = true;
            } else if val == "1" {
                saw_one = true;
            }
        }
    }
    if saw_zero {
        Some(true)
    } else if saw_one {
        Some(false)
    } else {
        None
    }
}

#[cfg(any(target_os = "linux", test))]
fn linux_trim_block_candidates(device_id: &str) -> Vec<String> {
    let leaf = Path::new(device_id)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(device_id)
        .trim();
    if leaf.is_empty() || leaf.contains('/') || leaf.contains("..") {
        return Vec::new();
    }

    let mut out = vec![leaf.to_string()];
    let mut push_unique = |cand: &str| {
        if !cand.is_empty() && !out.iter().any(|existing| existing == cand) {
            out.push(cand.to_string());
        }
    };

    // Map `/dev/nvme0` controller IDs to namespace block devices (sysfs + `nvme0n1` fallback).
    if let Some(ctrl_suffix) = leaf.strip_prefix("nvme")
        && !ctrl_suffix.is_empty()
        && ctrl_suffix.bytes().all(|b| b.is_ascii_digit())
    {
        #[cfg(target_os = "linux")]
        if let Ok(entries) = std::fs::read_dir(Path::new("/sys/class/nvme").join(leaf)) {
            let mut ns_names: Vec<String> = entries
                .flatten()
                .filter_map(|e| e.file_name().into_string().ok())
                .filter(|n| n.starts_with(&format!("{leaf}n")))
                .collect();
            ns_names.sort();
            for ns in ns_names {
                push_unique(&ns);
            }
        }
        push_unique(&format!("{leaf}n1"));
    }

    // Strip partition suffixes: `nvme0n1p3` -> `nvme0n1`, `mmcblk0p2` -> `mmcblk0`, `sda12` -> `sda`.
    if let Some((base, part)) = leaf.rsplit_once('p')
        && !part.is_empty()
        && part.bytes().all(|b| b.is_ascii_digit())
        && base.ends_with(|c: char| c.is_ascii_digit())
    {
        push_unique(base);
    } else if (leaf.starts_with("sd")
        || leaf.starts_with("vd")
        || leaf.starts_with("xvd")
        || leaf.starts_with("hd"))
        && let trimmed = leaf.trim_end_matches(|c: char| c.is_ascii_digit())
        && trimmed.len() < leaf.len()
        && !trimmed.is_empty()
    {
        push_unique(trimmed);
    }

    out
}

fn probe_trim_readonly(device_id: &str) -> (Option<bool>, String) {
    #[cfg(target_os = "linux")]
    {
        let candidates = linux_trim_block_candidates(device_id);
        for name in &candidates {
            let qdir = Path::new("/sys/block").join(name).join("queue");
            let max_raw = std::fs::read_to_string(qdir.join("discard_max_bytes")).ok();
            let gran_raw = std::fs::read_to_string(qdir.join("discard_granularity")).ok();
            if let Some(supported) =
                parse_linux_trim_sysfs_bytes(max_raw.as_deref(), gran_raw.as_deref())
            {
                let detail = if supported {
                    format!(
                        "Linux sysfs discard enabled for /dev/{name} (discard_max_bytes={})",
                        max_raw.as_deref().unwrap_or("?").trim()
                    )
                } else {
                    format!("Linux sysfs discard disabled for /dev/{name} (discard_max_bytes=0)")
                };
                return (Some(supported), detail);
            }
        }
        if let Some(lsblk_out) = run_command_bounded(
            "lsblk",
            &["-J", "-b", "-o", "NAME,KNAME,PATH,DISC-MAX,DISC-GRAN"],
            HARDWARE_CMD_TIMEOUT,
            MAX_CMD_OUTPUT_BYTES,
        ) {
            if let Some((supported, detail)) = parse_lsblk_discard_json(&lsblk_out, device_id) {
                return (Some(supported), detail);
            }
            for cand in &candidates {
                if let Some((supported, detail)) =
                    parse_lsblk_discard_json(&lsblk_out, &format!("/dev/{cand}"))
                {
                    return (Some(supported), detail);
                }
            }
        }
        (
            None,
            format!("TRIM status indeterminate for {device_id} (sysfs/lsblk unavailable)"),
        )
    }
    #[cfg(target_os = "macos")]
    {
        for dtype in ["SPNVMeDataType", "SPSerialATADataType"] {
            if let Some(out) = run_command_bounded(
                "system_profiler",
                &[dtype, "-json"],
                HARDWARE_CMD_TIMEOUT,
                MAX_CMD_OUTPUT_BYTES,
            ) && let Some(supported) = parse_macos_trim_output(&out)
            {
                let detail = if supported {
                    "macOS TRIM support: Yes".to_string()
                } else {
                    "macOS TRIM support: No".to_string()
                };
                return (Some(supported), detail);
            }
        }
        if !device_id.starts_with('-')
            && let Some(out) = run_command_bounded(
                "diskutil",
                &["info", device_id],
                HARDWARE_CMD_TIMEOUT,
                MAX_CMD_OUTPUT_BYTES,
            )
            && let Some(supported) = parse_macos_trim_output(&out)
        {
            return (
                Some(supported),
                format!(
                    "macOS diskutil TRIM support: {}",
                    if supported { "Yes" } else { "No" }
                ),
            );
        }
        (
            None,
            format!("TRIM status indeterminate for {device_id} on macOS"),
        )
    }
    #[cfg(target_os = "windows")]
    {
        if let Some(out) = run_command_bounded(
            "fsutil",
            &["behavior", "query", "DisableDeleteNotify"],
            HARDWARE_CMD_TIMEOUT,
            MAX_CMD_OUTPUT_BYTES,
        ) && let Some(supported) = parse_windows_fsutil_trim(&out)
        {
            let detail = if supported {
                "Windows DisableDeleteNotify = 0 (TRIM enabled)".to_string()
            } else {
                "Windows DisableDeleteNotify = 1 (TRIM disabled)".to_string()
            };
            return (Some(supported), detail);
        }
        (
            None,
            format!("TRIM status indeterminate for {device_id} on Windows"),
        )
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        (
            None,
            format!("TRIM probe not implemented for {device_id} on this OS"),
        )
    }
}

/// Probes read-only SSD TRIM/discard capability and optionally runs a bounded non-destructive
/// sequential read/write scratch benchmark inside `benchmark_dir`.
///
/// Strictly refuses to write scratch files onto any drive whose `smart_grade` is
/// [`SmartHealthGrade::Warning`] or [`SmartHealthGrade::Failing`].
pub fn probe_ssd_trim_and_benchmark(
    device_id: &str,
    smart_grade: SmartHealthGrade,
    benchmark_dir: Option<&Path>,
) -> Result<SsdTrimAndBenchmarkReport, MonitorError> {
    static BENCH_SEQ: AtomicU64 = AtomicU64::new(1);

    let (trim_supported, trim_detail) = probe_trim_readonly(device_id);

    let Some(dir) = benchmark_dir else {
        return Ok(SsdTrimAndBenchmarkReport {
            device_id: device_id.to_string(),
            trim_supported,
            trim_detail,
            benchmark_dir: None,
            sequential_read_mb_per_sec: None,
            sequential_write_mb_per_sec: None,
            benchmark_skipped_reason: None,
        });
    };

    let safe_dir = validate_safe_export_target(dir)?;
    if matches!(
        smart_grade,
        SmartHealthGrade::Warning | SmartHealthGrade::Failing
    ) {
        return Ok(SsdTrimAndBenchmarkReport {
            device_id: device_id.to_string(),
            trim_supported,
            trim_detail,
            benchmark_dir: Some(safe_dir),
            sequential_read_mb_per_sec: None,
            sequential_write_mb_per_sec: None,
            benchmark_skipped_reason: Some(format!(
                "Refused scratch benchmark writes onto drive {device_id} because SMART grade is {smart_grade:?}."
            )),
        });
    }

    if !safe_dir.is_dir() {
        return Err(MonitorError::InvalidAction(format!(
            "benchmark directory does not exist: {}",
            safe_dir.display()
        )));
    }

    const BENCH_TOTAL_BYTES: usize = 4 * 1024 * 1024;
    const CHUNK_BYTES: usize = 64 * 1024;
    const ALIGN_BYTES: usize = 4096;

    // Allocate 4 KiB-aligned buffers so O_DIRECT / FILE_FLAG_NO_BUFFERING never fails alignment checks.
    struct AlignedIoBuf {
        backing: Vec<u64>,
        u64_offset: usize,
        len: usize,
    }
    impl AlignedIoBuf {
        fn new(len: usize, fill: u8) -> Self {
            let backing_u64s = (len + ALIGN_BYTES).div_ceil(std::mem::size_of::<u64>());
            let fill_word = u64::from_ne_bytes([fill; 8]);
            let backing = vec![fill_word; backing_u64s];
            let base_addr = backing.as_ptr() as usize;
            let align_rem = base_addr % ALIGN_BYTES;
            let byte_off = if align_rem == 0 {
                0
            } else {
                ALIGN_BYTES - align_rem
            };
            let u64_offset = byte_off / std::mem::size_of::<u64>();
            Self {
                backing,
                u64_offset,
                len,
            }
        }
        fn as_slice(&self) -> &[u8] {
            // SAFETY: `backing[u64_offset..]` holds at least `len` initialized `u64` bytes aligned to `ALIGN_BYTES`.
            unsafe {
                std::slice::from_raw_parts(
                    self.backing.as_ptr().add(self.u64_offset).cast::<u8>(),
                    self.len,
                )
            }
        }
        fn as_mut_slice(&mut self) -> &mut [u8] {
            // SAFETY: `backing[u64_offset..]` holds at least `len` mutable bytes exclusively owned by `&mut self`.
            unsafe {
                std::slice::from_raw_parts_mut(
                    self.backing.as_mut_ptr().add(self.u64_offset).cast::<u8>(),
                    self.len,
                )
            }
        }
    }

    fn open_bench_write(path: &Path) -> std::io::Result<(File, bool)> {
        #[cfg(target_os = "linux")]
        {
            use std::os::unix::fs::OpenOptionsExt;
            let mut direct_opts = OpenOptions::new();
            direct_opts
                .write(true)
                .create_new(true)
                .mode(0o600)
                .custom_flags(libc::O_DIRECT);
            match direct_opts.open(path) {
                Ok(f) => return Ok((f, true)),
                Err(e)
                    if matches!(
                        e.raw_os_error(),
                        Some(libc::EINVAL | libc::EOPNOTSUPP | libc::ENOSYS)
                    ) => {}
                Err(e) => return Err(e),
            }
        }
        #[cfg(target_os = "windows")]
        {
            use std::os::windows::fs::OpenOptionsExt;
            const FILE_FLAG_NO_BUFFERING: u32 = 0x2000_0000;
            const FILE_FLAG_WRITE_THROUGH: u32 = 0x8000_0000;
            let mut direct_opts = OpenOptions::new();
            direct_opts
                .write(true)
                .create_new(true)
                .custom_flags(FILE_FLAG_NO_BUFFERING | FILE_FLAG_WRITE_THROUGH);
            if let Ok(f) = direct_opts.open(path) {
                return Ok((f, true));
            }
        }
        let file = open_exclusive_private(path)?;
        #[cfg(target_os = "macos")]
        {
            use std::os::unix::io::AsRawFd;
            // SAFETY: Disabling unified buffer cache on freshly opened benchmark scratch descriptor.
            unsafe {
                let _ = libc::fcntl(file.as_raw_fd(), libc::F_NOCACHE, 1);
            }
            return Ok((file, true));
        }
        #[allow(unreachable_code)]
        Ok((file, false))
    }

    fn open_bench_read(path: &Path, prefer_direct: bool) -> std::io::Result<File> {
        #[cfg(target_os = "linux")]
        if prefer_direct {
            use std::os::unix::fs::OpenOptionsExt;
            let mut direct_opts = OpenOptions::new();
            direct_opts.read(true).custom_flags(libc::O_DIRECT);
            match direct_opts.open(path) {
                Ok(f) => return Ok(f),
                Err(e)
                    if matches!(
                        e.raw_os_error(),
                        Some(libc::EINVAL | libc::EOPNOTSUPP | libc::ENOSYS)
                    ) => {}
                Err(e) => return Err(e),
            }
        }
        #[cfg(target_os = "windows")]
        if prefer_direct {
            use std::os::windows::fs::OpenOptionsExt;
            const FILE_FLAG_NO_BUFFERING: u32 = 0x2000_0000;
            if let Ok(f) = OpenOptions::new()
                .read(true)
                .custom_flags(FILE_FLAG_NO_BUFFERING)
                .open(path)
            {
                return Ok(f);
            }
        }
        let file = File::open(path)?;
        #[cfg(target_os = "macos")]
        {
            use std::os::unix::io::AsRawFd;
            // SAFETY: Enabling `F_NOCACHE` bypasses unified buffer cache reads.
            unsafe {
                let _ = libc::fcntl(file.as_raw_fd(), libc::F_NOCACHE, 1);
            }
        }
        #[cfg(target_os = "linux")]
        {
            use std::os::unix::io::AsRawFd;
            // SAFETY: Hint kernel page cache to drop buffered pages before sequential benchmark read.
            unsafe {
                let _ = libc::posix_fadvise(file.as_raw_fd(), 0, 0, libc::POSIX_FADV_DONTNEED);
            }
        }
        #[cfg(not(any(target_os = "linux", target_os = "windows")))]
        let _ = prefer_direct;
        Ok(file)
    }

    let payload = AlignedIoBuf::new(CHUNK_BYTES, 0xA5);

    // Retry exclusive creation and ONLY arm TempPathGuard once creation actually succeeds.
    let mut _guard = TempPathGuard(None);
    let mut created: Option<(PathBuf, File, bool)> = None;
    for _ in 0..32 {
        let seq = BENCH_SEQ.fetch_add(1, Ordering::Relaxed);
        let candidate_tmp =
            safe_dir.join(format!(".broomie-bench-{}-{seq}.tmp", std::process::id()));
        match open_bench_write(&candidate_tmp) {
            Ok((f, direct)) => {
                _guard.0 = Some(candidate_tmp.clone());
                created = Some((candidate_tmp, f, direct));
                break;
            }
            Err(e) if e.kind() == ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(MonitorError::Io(e)),
        }
    }
    let (scratch_path, mut write_file, used_direct) = created.ok_or_else(|| {
        MonitorError::Io(std::io::Error::new(
            ErrorKind::AlreadyExists,
            "failed to allocate exclusive benchmark scratch file",
        ))
    })?;

    let write_start = Instant::now();
    {
        let mut written = 0usize;
        while written < BENCH_TOTAL_BYTES {
            let to_write = CHUNK_BYTES.min(BENCH_TOTAL_BYTES - written);
            write_file.write_all(&payload.as_slice()[..to_write])?;
            written += to_write;
        }
        write_file.flush()?;
        write_file.sync_all()?;
        #[cfg(target_os = "linux")]
        if !used_direct {
            use std::os::unix::io::AsRawFd;
            // SAFETY: Evict written pages from page cache before benchmark read phase.
            unsafe {
                let _ =
                    libc::posix_fadvise(write_file.as_raw_fd(), 0, 0, libc::POSIX_FADV_DONTNEED);
            }
        }
        drop(write_file);
    }
    let write_secs = write_start.elapsed().as_secs_f64().max(1e-6);
    let write_mb_s =
        ((BENCH_TOTAL_BYTES as f64 / 1_000_000.0) / write_secs * 100.0).round() / 100.0;

    let read_start = Instant::now();
    {
        let mut f = open_bench_read(&scratch_path, used_direct)?;
        let mut buf = AlignedIoBuf::new(CHUNK_BYTES, 0);
        let mut total_read = 0usize;
        loop {
            let n = f.read(buf.as_mut_slice())?;
            if n == 0 {
                break;
            }
            total_read += n;
        }
        if total_read != BENCH_TOTAL_BYTES {
            return Err(MonitorError::Io(std::io::Error::new(
                ErrorKind::UnexpectedEof,
                format!("short benchmark read: {total_read} != {BENCH_TOTAL_BYTES}"),
            )));
        }
    }
    let read_secs = read_start.elapsed().as_secs_f64().max(1e-6);
    let read_mb_s = ((BENCH_TOTAL_BYTES as f64 / 1_000_000.0) / read_secs * 100.0).round() / 100.0;

    Ok(SsdTrimAndBenchmarkReport {
        device_id: device_id.to_string(),
        trim_supported,
        trim_detail,
        benchmark_dir: Some(safe_dir),
        sequential_read_mb_per_sec: Some(read_mb_s),
        sequential_write_mb_per_sec: Some(write_mb_s),
        benchmark_skipped_reason: None,
    })
}

// ---------------------------------------------------------------------------
// Cross-OS Bluetooth Peripheral Battery Parsers
// ---------------------------------------------------------------------------

fn normalize_bt_kind(hint: &str) -> String {
    let lower = hint.to_ascii_lowercase();
    if lower.contains("keyboard") || lower.contains("mx keys") || lower.contains("keychron") {
        "keyboard".to_string()
    } else if lower.contains("mouse")
        || lower.contains("trackpad")
        || lower.contains("trackball")
        || lower.contains("mx master")
        || lower.contains("mx anywhere")
    {
        "mouse".to_string()
    } else if lower.contains("headset")
        || lower.contains("headphone")
        || lower.contains("airpod")
        || lower.contains("audio")
    {
        "headset".to_string()
    } else if lower.contains("gaming") || lower.contains("controller") || lower.contains("gamepad")
    {
        "gamepad".to_string()
    } else if lower.contains("phone") {
        "phone".to_string()
    } else {
        "peripheral".to_string()
    }
}

fn parse_pct_u8(raw: &str) -> Option<u8> {
    let cleaned: String = raw
        .trim()
        .chars()
        .take_while(|c| c.is_ascii_digit() || *c == '.')
        .collect();
    if cleaned.is_empty() {
        return None;
    }
    let val = cleaned.parse::<f64>().ok()?;
    if !val.is_finite() || val < 0.0 {
        return None;
    }
    Some(val.round().clamp(0.0, 100.0) as u8)
}

fn extract_mac_from_str(s: &str) -> Option<String> {
    let bytes = s.as_bytes();
    if bytes.len() < 17 {
        return None;
    }
    for i in 0..=bytes.len() - 17 {
        let win = &bytes[i..i + 17];
        let sep = win[2];
        if (sep == b':' || sep == b'-' || sep == b'_')
            && win[5] == sep
            && win[8] == sep
            && win[11] == sep
            && win[14] == sep
        {
            let hex_ok = [0, 1, 3, 4, 6, 7, 9, 10, 12, 13, 15, 16]
                .into_iter()
                .all(|idx| win[idx].is_ascii_hexdigit());
            if hex_ok {
                let raw = std::str::from_utf8(win).ok()?;
                return Some(raw.replace(['-', '_'], ":").to_ascii_uppercase());
            }
        }
    }
    None
}

fn dedup_bluetooth_batteries(devices: Vec<BluetoothBatteryDevice>) -> Vec<BluetoothBatteryDevice> {
    let mut out: Vec<BluetoothBatteryDevice> = Vec::new();
    for dev in devices {
        let dup = out.iter().any(|existing| {
            if let (Some(a), Some(b)) = (&existing.address, &dev.address) {
                a.eq_ignore_ascii_case(b)
            } else {
                existing.name.eq_ignore_ascii_case(&dev.name)
                    && existing.kind.eq_ignore_ascii_case(&dev.kind)
            }
        });
        if !dup {
            out.push(dev);
        }
    }
    out
}

/// Parses Linux `upower -d` output for connected Bluetooth/HID peripheral batteries.
#[must_use]
pub fn parse_linux_upower_bluetooth_batteries(raw: &str) -> Vec<BluetoothBatteryDevice> {
    #[derive(Default)]
    struct Block {
        header: String,
        native_path: String,
        model: String,
        serial: String,
        kind_hint: String,
        percent: Option<u8>,
        charging: Option<bool>,
        power_supply: Option<bool>,
    }

    let mut out = Vec::new();
    let mut cur: Option<Block> = None;

    let flush = |block: Block, out: &mut Vec<BluetoothBatteryDevice>| {
        let header_l = block.header.to_ascii_lowercase();
        if header_l.contains("displaydevice") || header_l.contains("line_power") {
            return;
        }
        let path_l = block.native_path.to_ascii_lowercase();
        let is_bat_main = header_l.contains("battery_bat") && block.power_supply == Some(true);
        if is_bat_main {
            return;
        }
        let looks_bt_or_hid = path_l.contains("bluez")
            || path_l.contains("hid-")
            || header_l.contains("keyboard")
            || header_l.contains("mouse")
            || header_l.contains("headset")
            || header_l.contains("headphone")
            || header_l.contains("gaming_input")
            || header_l.contains("phone")
            || block.power_supply == Some(false)
            || extract_mac_from_str(&block.native_path).is_some()
            || extract_mac_from_str(&block.serial).is_some();

        if !looks_bt_or_hid || block.percent.is_none() {
            return;
        }

        let name = if !block.model.is_empty() {
            block.model
        } else if !block.kind_hint.is_empty() {
            block.kind_hint.clone()
        } else {
            "Bluetooth Device".to_string()
        };
        let address = extract_mac_from_str(&block.serial)
            .or_else(|| extract_mac_from_str(&block.native_path))
            .or_else(|| (!block.serial.is_empty()).then_some(block.serial));
        let kind = normalize_bt_kind(&format!("{} {} {}", block.header, block.kind_hint, name));
        out.push(BluetoothBatteryDevice {
            name,
            address,
            kind,
            battery_percent: block.percent,
            charging: block.charging,
            source: "upower".to_string(),
            ..Default::default()
        });
    };

    for line in raw.lines() {
        let trimmed = line.trim();
        if let Some(dev_hdr) = trimmed.strip_prefix("Device:") {
            if let Some(prev) = cur.take() {
                flush(prev, &mut out);
            }
            cur = Some(Block {
                header: dev_hdr.trim().to_string(),
                ..Default::default()
            });
            continue;
        }
        let Some(ref mut blk) = cur else {
            continue;
        };
        let Some((lhs, rhs)) = trimmed.split_once(':') else {
            continue;
        };
        let key = lhs.trim().to_ascii_lowercase();
        let val = rhs.trim();
        match key.as_str() {
            "native-path" => blk.native_path = val.to_string(),
            "model" => blk.model = val.to_string(),
            "serial" => blk.serial = val.to_string(),
            "percentage" => blk.percent = parse_pct_u8(val),
            "power supply" => {
                blk.power_supply =
                    Some(val.eq_ignore_ascii_case("yes") || val.eq_ignore_ascii_case("true"));
            }
            "state" => {
                let vl = val.to_ascii_lowercase();
                if vl == "charging" {
                    blk.charging = Some(true);
                } else if vl == "discharging" || vl == "fully-charged" {
                    blk.charging = Some(false);
                }
            }
            "keyboard" | "mouse" | "headset" | "headphones" | "gaming-input" | "phone" => {
                blk.kind_hint = key;
            }
            _ => {}
        }
    }
    if let Some(prev) = cur.take() {
        flush(prev, &mut out);
    }

    dedup_bluetooth_batteries(out)
}

/// Parses Linux `/sys/class/power_supply` entries for Bluetooth/HID peripheral batteries.
#[must_use]
pub fn parse_linux_sysfs_bluetooth_batteries(
    power_supply_dir: &Path,
) -> Vec<BluetoothBatteryDevice> {
    let Ok(entries) = std::fs::read_dir(power_supply_dir) else {
        return Vec::new();
    };
    let mut dirs: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
    dirs.sort();

    let mut out = Vec::new();
    for dir in dirs {
        let Some(entry_name) = dir.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        let name_l = entry_name.to_ascii_lowercase();
        if name_l.starts_with("bat") || name_l.starts_with("ac") || name_l.starts_with("ucsi") {
            continue;
        }
        let scope = std::fs::read_to_string(dir.join("scope"))
            .ok()
            .map(|s| s.trim().to_ascii_lowercase());
        let is_bt_hid = scope.as_deref() == Some("device")
            || name_l.starts_with("hid-")
            || name_l.contains("bluetooth")
            || name_l.contains("sony_controller")
            || name_l.contains("dualsense")
            || name_l.contains("nintendo");
        if !is_bt_hid {
            continue;
        }

        let capacity = std::fs::read_to_string(dir.join("capacity"))
            .ok()
            .and_then(|s| parse_pct_u8(&s));
        let Some(battery_percent) = capacity else {
            continue;
        };

        let model_name = std::fs::read_to_string(dir.join("model_name"))
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| entry_name.to_string());
        let status = std::fs::read_to_string(dir.join("status"))
            .ok()
            .map(|s| s.trim().to_ascii_lowercase());
        let charging = match status.as_deref() {
            Some("charging") => Some(true),
            Some("discharging" | "not charging" | "full") => Some(false),
            _ => None,
        };
        let serial = std::fs::read_to_string(dir.join("serial_number"))
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        let address = serial
            .as_deref()
            .and_then(extract_mac_from_str)
            .or_else(|| extract_mac_from_str(entry_name))
            .or(serial);
        let kind = normalize_bt_kind(&format!("{entry_name} {model_name}"));

        out.push(BluetoothBatteryDevice {
            name: model_name,
            address,
            kind,
            battery_percent: Some(battery_percent),
            charging,
            source: "sysfs".to_string(),
            ..Default::default()
        });
    }

    dedup_bluetooth_batteries(out)
}

/// Parses macOS `system_profiler SPBluetoothDataType -json` output into [`BluetoothBatteryDevice`] list.
#[must_use]
pub fn parse_macos_bluetooth_batteries_json(raw: &str) -> Vec<BluetoothBatteryDevice> {
    let Ok(root) = serde_json::from_str::<Value>(raw.trim()) else {
        return Vec::new();
    };
    let Some(controllers) = root.get("SPBluetoothDataType").and_then(Value::as_array) else {
        return Vec::new();
    };

    let mut out = Vec::new();

    fn parse_bt_pct(val: &Value) -> Option<u8> {
        val.as_str()
            .and_then(parse_pct_u8)
            .or_else(|| json_u64(val).map(|u| u.min(100) as u8))
    }

    fn parse_bt_rssi(val: &Value) -> Option<i32> {
        if let Some(n) = val.as_i64() {
            return i32::try_from(n).ok();
        }
        let s = val.as_str()?.trim();
        s.split_whitespace().next()?.parse::<i32>().ok()
    }

    fn inspect_device_obj(
        name: &str,
        obj: &serde_json::Map<String, Value>,
        connected: Option<bool>,
        out: &mut Vec<BluetoothBatteryDevice>,
    ) {
        let battery_main = obj
            .get("device_batteryLevelMain")
            .or_else(|| obj.get("device_batteryPercent"))
            .and_then(parse_bt_pct);
        let battery_left = obj.get("device_batteryLevelLeft").and_then(parse_bt_pct);
        let battery_right = obj.get("device_batteryLevelRight").and_then(parse_bt_pct);
        let battery_case = obj.get("device_batteryLevelCase").and_then(parse_bt_pct);
        let rssi_dbm = obj.get("device_rssi").and_then(parse_bt_rssi);

        let battery_percent = battery_main
            .or(battery_left)
            .or(battery_right)
            .or(battery_case);
        let Some(pct) = battery_percent else {
            return;
        };

        let address = obj
            .get("device_address")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string);
        let minor_type = obj
            .get("device_minorType")
            .and_then(Value::as_str)
            .unwrap_or("");
        let kind = normalize_bt_kind(&format!("{minor_type} {name}"));

        out.push(BluetoothBatteryDevice {
            name: name.to_string(),
            address,
            kind,
            battery_percent: Some(pct),
            charging: None,
            source: "system_profiler".to_string(),
            battery_left,
            battery_right,
            battery_case,
            rssi_dbm,
            connected,
        });
    }

    for ctrl in controllers {
        if let Some(connected) = ctrl.get("device_connected").and_then(Value::as_array) {
            for entry in connected {
                if let Some(map) = entry.as_object() {
                    // Older/newer macOS format: `{ "AirPods Pro": { "device_batteryLevelMain": "85%" } }`
                    // OR flat object `{ "device_name": "...", "device_batteryLevelMain": "85%" }`
                    if map.contains_key("device_batteryLevelMain")
                        || map.contains_key("device_batteryPercent")
                        || map.contains_key("device_batteryLevelLeft")
                        || map.contains_key("device_batteryLevelRight")
                        || map.contains_key("device_batteryLevelCase")
                    {
                        let name = map
                            .get("_name")
                            .or_else(|| map.get("device_name"))
                            .and_then(Value::as_str)
                            .unwrap_or("Bluetooth Device");
                        inspect_device_obj(name, map, Some(true), &mut out);
                    } else {
                        for (dev_name, dev_val) in map {
                            if let Some(dev_obj) = dev_val.as_object() {
                                inspect_device_obj(dev_name, dev_obj, Some(true), &mut out);
                            }
                        }
                    }
                }
            }
        }
    }

    dedup_bluetooth_batteries(out)
}

/// Parses macOS `ioreg -r -c AppleDeviceManagementHIDEventService` output for Bluetooth HID batteries.
#[must_use]
pub fn parse_macos_ioreg_bluetooth_batteries(raw: &str) -> Vec<BluetoothBatteryDevice> {
    let mut out = Vec::new();
    let mut name: Option<String> = None;
    let mut address: Option<String> = None;
    let mut percent: Option<u8> = None;
    let mut transport: Option<String> = None;

    let flush = |name: &mut Option<String>,
                 address: &mut Option<String>,
                 percent: &mut Option<u8>,
                 transport: &mut Option<String>,
                 out: &mut Vec<BluetoothBatteryDevice>| {
        if let (Some(n), Some(pct)) = (name.take(), percent.take()) {
            let is_bt = transport
                .as_deref()
                .is_none_or(|t| t.to_ascii_lowercase().contains("bluetooth"));
            if is_bt {
                let kind = normalize_bt_kind(&n);
                out.push(BluetoothBatteryDevice {
                    name: n,
                    address: address.take(),
                    kind,
                    battery_percent: Some(pct),
                    charging: None,
                    source: "ioreg".to_string(),
                    ..Default::default()
                });
            }
        }
        *name = None;
        *address = None;
        *percent = None;
        *transport = None;
    };

    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("+-o ") {
            flush(
                &mut name,
                &mut address,
                &mut percent,
                &mut transport,
                &mut out,
            );
            continue;
        }
        let Some((lhs, rhs)) = trimmed.split_once('=') else {
            continue;
        };
        let key = lhs.trim().trim_matches('"');
        let val = rhs.trim().trim_matches('"');
        match key {
            "Product" if !val.is_empty() => name = Some(val.to_string()),
            "DeviceAddress" if !val.is_empty() => address = Some(val.to_string()),
            "Transport" if !val.is_empty() => transport = Some(val.to_string()),
            "BatteryPercent" => percent = parse_pct_u8(val),
            _ => {}
        }
    }
    flush(
        &mut name,
        &mut address,
        &mut percent,
        &mut transport,
        &mut out,
    );

    dedup_bluetooth_batteries(out)
}

/// Parses Windows PowerShell PnP/WMI JSON for Bluetooth peripheral battery levels.
#[must_use]
pub fn parse_windows_bluetooth_batteries_json(raw: &str) -> Vec<BluetoothBatteryDevice> {
    let Ok(val) = serde_json::from_str::<Value>(raw.trim()) else {
        return Vec::new();
    };
    let entries: Vec<&Value> = match &val {
        Value::Array(arr) => arr.iter().collect(),
        obj @ Value::Object(_) => vec![obj],
        _ => Vec::new(),
    };

    let mut out = Vec::new();
    for item in entries {
        let Some(obj) = item.as_object() else {
            continue;
        };
        let battery_percent = obj
            .get("BatteryPercent")
            .or_else(|| obj.get("Level"))
            .and_then(|v| {
                json_u64(v)
                    .map(|u| u.min(100) as u8)
                    .or_else(|| v.as_str().and_then(parse_pct_u8))
            });
        let Some(pct) = battery_percent else {
            continue;
        };
        let name = obj
            .get("Name")
            .or_else(|| obj.get("FriendlyName"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("Bluetooth Device")
            .to_string();
        let instance_id = obj
            .get("Address")
            .or_else(|| obj.get("InstanceId"))
            .or_else(|| obj.get("DeviceID"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let address = instance_id
            .and_then(extract_mac_from_str)
            .or_else(|| instance_id.map(ToString::to_string));
        let class_str = obj.get("Class").and_then(Value::as_str).unwrap_or("");
        let kind = normalize_bt_kind(&format!("{class_str} {name}"));
        let charging = obj.get("Charging").and_then(Value::as_bool);

        out.push(BluetoothBatteryDevice {
            name,
            address,
            kind,
            battery_percent: Some(pct),
            charging,
            source: "windows_pnp".to_string(),
            ..Default::default()
        });
    }

    dedup_bluetooth_batteries(out)
}

#[cfg(target_os = "linux")]
fn sample_linux_bluetooth_batteries(deadline: Instant) -> Vec<BluetoothBatteryDevice> {
    let mut devices = parse_linux_sysfs_bluetooth_batteries(Path::new("/sys/class/power_supply"));
    let rem = deadline.saturating_duration_since(Instant::now());
    if !rem.is_zero()
        && let Some(out) = run_command_bounded(
            "upower",
            &["-d"],
            rem.min(HARDWARE_CMD_TIMEOUT),
            MAX_CMD_OUTPUT_BYTES,
        )
    {
        devices.extend(parse_linux_upower_bluetooth_batteries(&out));
    }
    dedup_bluetooth_batteries(devices)
}

#[cfg(target_os = "macos")]
fn sample_macos_bluetooth_batteries(deadline: Instant) -> Vec<BluetoothBatteryDevice> {
    let mut devices = Vec::new();
    let rem = deadline.saturating_duration_since(Instant::now());
    if !rem.is_zero()
        && let Some(out) = run_command_bounded(
            "system_profiler",
            &["SPBluetoothDataType", "-json"],
            rem.min(HARDWARE_CMD_TIMEOUT),
            MAX_CMD_OUTPUT_BYTES,
        )
    {
        devices.extend(parse_macos_bluetooth_batteries_json(&out));
    }
    let rem2 = deadline.saturating_duration_since(Instant::now());
    if devices.is_empty()
        && !rem2.is_zero()
        && let Some(out) = run_command_bounded(
            "ioreg",
            &["-r", "-c", "AppleDeviceManagementHIDEventService"],
            rem2.min(HARDWARE_CMD_TIMEOUT),
            MAX_CMD_OUTPUT_BYTES,
        )
    {
        devices.extend(parse_macos_ioreg_bluetooth_batteries(&out));
    }
    dedup_bluetooth_batteries(devices)
}

/// Parses macOS `pmset -g assertions` "Listed by owning process:" lines into [`SleepBlockerEntry`].
pub fn parse_macos_pmset_assertions(raw: &str) -> Vec<SleepBlockerEntry> {
    let mut out = Vec::new();
    let mut in_listed = false;
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.eq_ignore_ascii_case("Listed by owning process:") {
            in_listed = true;
            continue;
        }
        if !in_listed && !trimmed.starts_with("pid ") {
            continue;
        }
        if trimmed.is_empty()
            || trimmed.starts_with("Kernel Assertions:")
            || trimmed.starts_with("Idle sleep")
        {
            if in_listed && !trimmed.is_empty() && !trimmed.starts_with("pid ") {
                in_listed = false;
            }
            continue;
        }
        let Some(rest) = trimmed.strip_prefix("pid ") else {
            continue;
        };
        let Some((pid_proc, after_colon)) = rest.split_once("):") else {
            continue;
        };
        let Some((pid_str, proc_name)) = pid_proc.split_once('(') else {
            continue;
        };
        let pid = pid_str.trim().parse::<u32>().ok();
        let after_bracket = after_colon
            .find(']')
            .map(|idx| after_colon[idx + 1..].trim())
            .unwrap_or_else(|| after_colon.trim());
        let (duration_secs, after_dur) = if let Some((tok, tail)) = after_bracket.split_once(' ') {
            if let Some(secs) = parse_hms_duration_secs(tok) {
                (Some(secs), tail.trim())
            } else {
                (None, after_bracket)
            }
        } else {
            (None, after_bracket)
        };
        let (assertion_type, reason) =
            if let Some((atype, named_part)) = after_dur.split_once("named:") {
                (
                    atype.trim().to_string(),
                    named_part.trim().trim_matches('"').to_string(),
                )
            } else {
                let mut parts = after_dur.splitn(2, ' ');
                let atype = parts.next().unwrap_or("").trim().to_string();
                let reason = parts
                    .next()
                    .unwrap_or("")
                    .trim()
                    .trim_matches('"')
                    .to_string();
                (atype, reason)
            };
        if !proc_name.trim().is_empty() && !assertion_type.is_empty() {
            out.push(SleepBlockerEntry {
                pid,
                process_name: proc_name.trim().to_string(),
                assertion_type,
                reason,
                duration_secs,
            });
        }
    }
    out
}

fn parse_hms_duration_secs(tok: &str) -> Option<u64> {
    let mut parts = tok.split(':');
    let h = parts.next()?.parse::<u64>().ok()?;
    let m = parts.next()?.parse::<u64>().ok()?;
    let s = parts.next()?.parse::<u64>().ok()?;
    if parts.next().is_some() {
        return None;
    }
    Some(h * 3600 + m * 60 + s)
}

/// Parses Linux `systemd-inhibit --list --no-legend` output (tab or multi-space columns).
pub fn parse_linux_systemd_inhibit(raw: &str) -> Vec<SleepBlockerEntry> {
    let mut out = Vec::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        // Format: WHO  UID  USER  PID  COMM  WHAT  WHY  MODE
        let cols: Vec<&str> = if trimmed.contains('\t') {
            trimmed.split('\t').map(str::trim).collect()
        } else {
            trimmed.split_whitespace().collect()
        };
        if cols.len() >= 7 && trimmed.contains('\t') {
            let pid = cols[3].parse::<u32>().ok();
            let process_name = if cols[4].is_empty() { cols[0] } else { cols[4] };
            out.push(SleepBlockerEntry {
                pid,
                process_name: process_name.to_string(),
                assertion_type: cols[5].to_string(),
                reason: cols[6].to_string(),
                duration_secs: None,
            });
        } else if cols.len() >= 6 {
            let pid = cols[3].parse::<u32>().ok();
            let why_end = cols.len().saturating_sub(1);
            let reason = if why_end > 6 {
                cols[6..why_end].join(" ")
            } else {
                cols.get(6).copied().unwrap_or("").to_string()
            };
            out.push(SleepBlockerEntry {
                pid,
                process_name: cols[4].to_string(),
                assertion_type: cols[5].to_string(),
                reason,
                duration_secs: None,
            });
        }
    }
    out
}

/// Parses Windows `powercfg /requests` output into [`SleepBlockerEntry`] entries.
pub fn parse_windows_powercfg_requests(raw: &str) -> Vec<SleepBlockerEntry> {
    let mut out = Vec::new();
    let mut current_section: Option<String> = None;
    let mut pending_process: Option<String> = None;

    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some(sec) = trimmed.strip_suffix(':')
            && !sec.contains(' ')
            && sec.chars().all(|c| c.is_ascii_uppercase() || c == '_')
        {
            if let Some(proc_name) = pending_process.take()
                && let Some(ref s) = current_section
            {
                out.push(SleepBlockerEntry {
                    pid: None,
                    process_name: proc_name,
                    assertion_type: s.clone(),
                    reason: String::new(),
                    duration_secs: None,
                });
            }
            current_section = Some(sec.to_string());
            continue;
        }
        if trimmed.eq_ignore_ascii_case("None.") {
            continue;
        }
        if trimmed.starts_with('[') && trimmed.contains(']') {
            if let Some(proc_name) = pending_process.take()
                && let Some(ref s) = current_section
            {
                out.push(SleepBlockerEntry {
                    pid: None,
                    process_name: proc_name,
                    assertion_type: s.clone(),
                    reason: String::new(),
                    duration_secs: None,
                });
            }
            let after = trimmed
                .split_once(']')
                .map(|(_, r)| r.trim())
                .unwrap_or(trimmed);
            let short = after
                .rsplit(['\\', '/'])
                .next()
                .unwrap_or(after)
                .trim()
                .to_string();
            pending_process = Some(short);
        } else if let Some(proc_name) = pending_process.take()
            && let Some(ref s) = current_section
        {
            out.push(SleepBlockerEntry {
                pid: None,
                process_name: proc_name,
                assertion_type: s.clone(),
                reason: trimmed.to_string(),
                duration_secs: None,
            });
        }
    }
    if let Some(proc_name) = pending_process
        && let Some(ref s) = current_section
    {
        out.push(SleepBlockerEntry {
            pid: None,
            process_name: proc_name,
            assertion_type: s.clone(),
            reason: String::new(),
            duration_secs: None,
        });
    }
    out
}

/// Samples active OS sleep-prevention assertions on demand (read-only, zero background overhead).
pub fn sample_sleep_blockers() -> Vec<SleepBlockerEntry> {
    #[cfg(target_os = "macos")]
    {
        run_command_bounded(
            "pmset",
            &["-g", "assertions"],
            HARDWARE_CMD_TIMEOUT,
            MAX_CMD_OUTPUT_BYTES,
        )
        .map(|out| parse_macos_pmset_assertions(&out))
        .unwrap_or_default()
    }
    #[cfg(target_os = "linux")]
    {
        run_command_bounded(
            "systemd-inhibit",
            &["--list", "--no-legend"],
            HARDWARE_CMD_TIMEOUT,
            MAX_CMD_OUTPUT_BYTES,
        )
        .map(|out| parse_linux_systemd_inhibit(&out))
        .unwrap_or_default()
    }
    #[cfg(target_os = "windows")]
    {
        run_command_bounded(
            "powercfg",
            &["/requests"],
            HARDWARE_CMD_TIMEOUT,
            MAX_CMD_OUTPUT_BYTES,
        )
        .map(|out| parse_windows_powercfg_requests(&out))
        .unwrap_or_default()
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        Vec::new()
    }
}

// ---------------------------------------------------------------------------
// Scrutiny-Class Time-Series, NVMe 2.0 Logs & USB UASP Bridge Diagnostics
// ---------------------------------------------------------------------------

/// Summary of S.M.A.R.T. / NVMe 2.0 error log entries (`smartctl -l error`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SmartErrorLogSummary {
    /// Total logged error count across NVMe or ATA error logs.
    pub total_errors: u64,
    /// Concise human-readable summaries of recent error log entries.
    pub recent_entries: Vec<String>,
}

/// Single read-only S.M.A.R.T. / NVMe self-test log record (`smartctl -l selftest`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SmartSelfTestRecord {
    /// Self-test type (`Short`, `Extended`, `Conveyance`, etc.).
    pub test_type: String,
    /// Reported result status string (`Completed without error`, `Aborted`, etc.).
    pub status: String,
    /// Parsed pass/fail boolean when unambiguous (`Some(true)` passed, `Some(false)` failed).
    pub passed: Option<bool>,
    /// Power-on hours when the self-test executed.
    pub lifetime_hours: Option<u64>,
    /// First failing LBA if the self-test recorded a read failure.
    pub failing_lba: Option<u64>,
}

/// USB-to-NVMe / SATA UASP enclosure passthrough diagnostic and `-d` remediation hint.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct UsbBridgeDiagnostic {
    /// `true` when `smartctl` reported a USB bridge / UASP passthrough error or missing driver hint.
    pub detected: bool,
    /// Detected bridge chipset or USB hint when present.
    pub bridge_hint: Option<String>,
    /// Recommended read-only `smartctl -d ...` flag (e.g. `"-d sat"`, `"-d sntjmicron"`).
    pub remediation_flag: Option<String>,
    /// Human-readable remediation explanation.
    pub detail: String,
}

/// Extended read-only `smartctl` diagnostics (`-j -H -A -l error -l selftest`) supporting
/// smartmontools 7.5 / NVMe 2.0 JSON and USB bridge passthrough detection.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct SmartExtendedDiagnostics {
    /// Device identifier probed.
    pub device_id: String,
    /// Hardware serial number reported by `smartctl`.
    pub serial: String,
    /// NVMe specification version string (e.g. `"2.0"`, `"1.4"`).
    pub nvme_version: Option<String>,
    /// `smartctl` version string (e.g. `"7.5"`).
    pub smartctl_version: Option<String>,
    /// Parsed `smartctl -l error` summary.
    pub error_log: SmartErrorLogSummary,
    /// Parsed `smartctl -l selftest` history entries (strictly read-only).
    pub self_test_log: Vec<SmartSelfTestRecord>,
    /// USB-to-NVMe / SATA UASP bridge passthrough diagnostic, if triggered.
    pub usb_bridge: Option<UsbBridgeDiagnostic>,
    /// Base predictive S.M.A.R.T. report when telemetry was readable.
    pub report: Option<SmartPredictiveReport>,
}

/// Longitudinal Scrutiny-class degradation velocity & remaining lifetime estimate computed from
/// persisted [`broomie_storage::SmartHistorySampleRecord`] snapshots.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct SmartDegradationVelocity {
    /// Device identifier.
    pub device_id: String,
    /// Drive model string.
    pub model: String,
    /// Drive serial number.
    pub serial: String,
    /// Number of time-series samples evaluated.
    pub sample_count: usize,
    /// Observation span in days between oldest and newest sample.
    pub span_days: f64,
    /// Most recent recorded temperature (°C).
    pub latest_temp_c: Option<i32>,
    /// Mean recorded temperature (°C) across the window.
    pub avg_temp_c: Option<f64>,
    /// Peak recorded temperature (°C) across the window.
    pub max_temp_c: Option<i32>,
    /// Temperature drift rate (°C per 30 days) when `span_days >= 1.0`.
    pub temp_velocity_c_per_30d: Option<f64>,
    /// Most recent endurance wear percentage (`0..=100+`).
    pub latest_wear_pct: Option<u8>,
    /// Rated wear consumption rate (% per 30 days) when `span_days >= 1.0`.
    pub wear_velocity_pct_per_30d: Option<f64>,
    /// Most recent total bytes written (TBW in bytes).
    pub latest_tbw_bytes: Option<u64>,
    /// Host write velocity (TB per 30 days) when `span_days >= 1.0`.
    pub tbw_velocity_tb_per_30d: Option<f64>,
    /// Net change in ATA reallocated sectors across the window.
    pub reallocated_delta: i64,
    /// Net change in ATA pending sectors across the window.
    pub pending_delta: i64,
    /// Estimated remaining SSD lifetime in days from wear velocity (or POH fallback).
    pub estimated_remaining_days: Option<u64>,
    /// Latest predictive health grade.
    pub latest_grade: SmartHealthGrade,
}

/// Strictly read-only `smartctl` CLI arguments including error & self-test log queries
/// (NEVER issues `-t` / self-test write commands).
#[must_use]
pub fn smartctl_extended_readonly_args<'a>(
    dev_name: &'a str,
    dev_type: Option<&'a str>,
) -> Vec<&'a str> {
    let mut args = vec!["-j", "-H", "-A", "-l", "error", "-l", "selftest"];
    if let Some(dt) = dev_type
        && !dt.is_empty()
        && !dt.starts_with('-')
    {
        args.push("-d");
        args.push(dt);
    }
    args.push(dev_name);
    args
}

/// Parses `smartctl -j -H -A -l error -l selftest` JSON (smartmontools 7.5 / NVMe 2.0 & ATA)
/// including error logs, self-test history, serial, NVMe version, and USB UASP bridge issues.
#[must_use]
pub fn parse_smartctl_extended_json(
    device_id: &str,
    json_str: &str,
) -> Option<SmartExtendedDiagnostics> {
    let root: Value = serde_json::from_str(json_str).ok()?;
    let obj = root.as_object()?;

    let serial = obj
        .get("serial_number")
        .and_then(Value::as_str)
        .map(str::trim)
        .unwrap_or("")
        .to_string();

    let nvme_version = obj.get("nvme_version").and_then(|v| {
        v.get("string")
            .and_then(Value::as_str)
            .map(str::to_string)
            .or_else(|| {
                let major = v.get("major")?.as_u64()?;
                let minor = v.get("minor")?.as_u64()?;
                Some(format!("{major}.{minor}"))
            })
    });

    let smartctl_version = obj
        .get("smartctl")
        .and_then(|s| s.get("version"))
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_u64)
                .map(|n| n.to_string())
                .collect::<Vec<_>>()
                .join(".")
        })
        .filter(|s| !s.is_empty());

    let error_log = parse_smartctl_error_log(obj);
    let self_test_log = parse_smartctl_selftest_log(obj);
    let usb_bridge = detect_usb_bridge_passthrough_issue(device_id, obj);
    let report = parse_smartctl_predictive_json(device_id, json_str);

    if report.is_none()
        && serial.is_empty()
        && nvme_version.is_none()
        && error_log.total_errors == 0
        && self_test_log.is_empty()
        && usb_bridge.is_none()
    {
        return None;
    }

    Some(SmartExtendedDiagnostics {
        device_id: device_id.to_string(),
        serial,
        nvme_version,
        smartctl_version,
        error_log,
        self_test_log,
        usb_bridge,
        report,
    })
}

fn parse_smartctl_error_log(obj: &serde_json::Map<String, Value>) -> SmartErrorLogSummary {
    let mut total_errors = 0u64;
    let mut recent_entries = Vec::new();

    // NVMe 1.x / 2.0 `nvme_error_information_log`
    if let Some(nvme_err) = obj.get("nvme_error_information_log") {
        let count = nvme_err
            .get("size")
            .and_then(json_u64)
            .or_else(|| {
                nvme_err
                    .get("table")
                    .and_then(Value::as_array)
                    .map(|a| a.len() as u64)
            })
            .unwrap_or(0);
        total_errors = total_errors.saturating_add(count);
        if let Some(table) = nvme_err.get("table").and_then(Value::as_array) {
            for entry in table.iter().take(8) {
                let err_count = entry.get("error_count").and_then(json_u64).unwrap_or(0);
                let status = entry
                    .get("status_field")
                    .and_then(|s| s.get("string"))
                    .and_then(Value::as_str)
                    .or_else(|| entry.get("status_field_raw").and_then(Value::as_str))
                    .unwrap_or("unknown status");
                let lba = entry.get("lba").and_then(json_u64);
                let desc = if let Some(lba) = lba {
                    format!("NVMe error #{err_count}: {status} (LBA {lba})")
                } else {
                    format!("NVMe error #{err_count}: {status}")
                };
                recent_entries.push(desc);
            }
        }
    }

    // ATA `ata_smart_error_log`
    if let Some(ata_err) = obj.get("ata_smart_error_log") {
        let summary = ata_err.get("summary").or_else(|| ata_err.get("extended"));
        if let Some(sum) = summary {
            let count = sum
                .get("count")
                .and_then(json_u64)
                .or_else(|| {
                    sum.get("table")
                        .and_then(Value::as_array)
                        .map(|a| a.len() as u64)
                })
                .unwrap_or(0);
            total_errors = total_errors.saturating_add(count);
            if let Some(table) = sum.get("table").and_then(Value::as_array) {
                for entry in table.iter().take(8) {
                    let num = entry.get("error_number").and_then(json_u64).unwrap_or(0);
                    let lifetime = entry.get("lifetime_hours").and_then(json_u64);
                    let desc_str = entry
                        .get("error_description")
                        .and_then(Value::as_str)
                        .unwrap_or("ATA command error");
                    let desc = if let Some(hrs) = lifetime {
                        format!("ATA error #{num} @ {hrs}h: {desc_str}")
                    } else {
                        format!("ATA error #{num}: {desc_str}")
                    };
                    recent_entries.push(desc);
                }
            }
        }
    }

    SmartErrorLogSummary {
        total_errors,
        recent_entries,
    }
}

fn parse_smartctl_selftest_log(obj: &serde_json::Map<String, Value>) -> Vec<SmartSelfTestRecord> {
    let mut out = Vec::new();

    // NVMe 2.0 `nvme_self_test_log`
    if let Some(nvme_st) = obj.get("nvme_self_test_log")
        && let Some(table) = nvme_st.get("table").and_then(Value::as_array)
    {
        for entry in table.iter().take(16) {
            let test_type = entry
                .get("self_test_code")
                .and_then(|c| c.get("string"))
                .and_then(Value::as_str)
                .unwrap_or("NVMe Self-Test")
                .to_string();
            let status = entry
                .get("self_test_result")
                .and_then(|r| r.get("string"))
                .and_then(Value::as_str)
                .unwrap_or("Unknown")
                .to_string();
            let result_val = entry
                .get("self_test_result")
                .and_then(|r| r.get("value"))
                .and_then(json_u64);
            let passed = result_val.map(|v| v == 0).or_else(|| {
                let low = status.to_ascii_lowercase();
                if low.contains("completed without error") || low.contains("no error") {
                    Some(true)
                } else if low.contains("fail") || low.contains("error") || low.contains("aborted") {
                    Some(false)
                } else {
                    None
                }
            });
            let lifetime_hours = entry.get("power_on_hours").and_then(json_u64);
            let failing_lba = entry.get("failing_lba").and_then(json_u64);
            out.push(SmartSelfTestRecord {
                test_type,
                status,
                passed,
                lifetime_hours,
                failing_lba,
            });
        }
    }

    // ATA `ata_smart_self_test_log`
    if let Some(ata_st) = obj.get("ata_smart_self_test_log")
        && let Some(table) = ata_st
            .get("standard")
            .and_then(|s| s.get("table"))
            .and_then(Value::as_array)
    {
        for entry in table.iter().take(16) {
            let test_type = entry
                .get("type")
                .and_then(|t| t.get("string"))
                .and_then(Value::as_str)
                .unwrap_or("ATA Self-Test")
                .to_string();
            let status_obj = entry.get("status");
            let status = status_obj
                .and_then(|s| s.get("string"))
                .and_then(Value::as_str)
                .unwrap_or("Unknown")
                .to_string();
            let passed = status_obj
                .and_then(|s| s.get("passed"))
                .and_then(Value::as_bool);
            let lifetime_hours = entry.get("lifetime_hours").and_then(json_u64);
            let failing_lba = entry.get("lba_of_first_error").and_then(json_u64);
            out.push(SmartSelfTestRecord {
                test_type,
                status,
                passed,
                lifetime_hours,
                failing_lba,
            });
        }
    }

    out
}

fn detect_usb_bridge_passthrough_issue(
    device_id: &str,
    obj: &serde_json::Map<String, Value>,
) -> Option<UsbBridgeDiagnostic> {
    let mut message_texts = Vec::new();
    if let Some(msgs) = obj
        .get("smartctl")
        .and_then(|s| s.get("messages"))
        .and_then(Value::as_array)
    {
        for msg in msgs {
            if let Some(text) = msg.get("string").and_then(Value::as_str) {
                message_texts.push(text.to_string());
            }
        }
    }

    let joined = message_texts.join(" | ");
    let low = joined.to_ascii_lowercase();
    let has_bridge_error = low.contains("unknown usb bridge")
        || low.contains("please specify device type with the -d option")
        || low.contains("unable to detect device type")
        || low.contains("unsupported") && (low.contains("usb") || low.contains("scsi"))
        || low.contains("uasp")
        || (low.contains("scsi error") && low.contains("smart"));

    let usb_vendor = obj
        .get("device")
        .and_then(|d| d.get("usb_id"))
        .and_then(|u| u.get("vendor_name").or_else(|| u.get("id")))
        .and_then(Value::as_str)
        .map(str::to_string);

    if !has_bridge_error && usb_vendor.is_none() {
        return None;
    }
    if !has_bridge_error
        && (obj.get("ata_smart_attributes").is_some()
            || obj.get("nvme_smart_health_information_log").is_some())
    {
        return None;
    }

    let remediation_flag = if low.contains("jmicron") {
        "-d sntjmicron"
    } else if low.contains("realtek") || low.contains("rtl9210") {
        "-d sntrealtek"
    } else if low.contains("asmedia") {
        "-d sntasmedia"
    } else if low.contains("nvme") {
        "-d nvme"
    } else {
        "-d sat"
    };

    Some(UsbBridgeDiagnostic {
        detected: true,
        bridge_hint: usb_vendor.or_else(|| {
            message_texts
                .iter()
                .find(|m| m.to_ascii_lowercase().contains("usb"))
                .cloned()
        }),
        remediation_flag: Some(remediation_flag.to_string()),
        detail: format!(
            "USB-to-NVMe/SATA UASP bridge blocked SMART passthrough on {device_id}; retry read-only with `smartctl {remediation_flag} -j -H -A {device_id}`."
        ),
    })
}

/// Probes read-only extended `smartctl` diagnostics (`-j -H -A -l error -l selftest`)
/// for local drives without ever issuing active `smartctl -t` self-tests.
#[must_use]
pub fn probe_smart_extended_diagnostics(device_id: Option<&str>) -> Vec<SmartExtendedDiagnostics> {
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        let _ = device_id;
        Vec::new()
    }
    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    {
        let deadline = Instant::now() + HARDWARE_BUDGET;
        let rem = deadline.saturating_duration_since(Instant::now());
        let Some(scan_raw) = run_command_bounded(
            "smartctl",
            &["--scan", "-j"],
            rem.min(HARDWARE_CMD_TIMEOUT),
            MAX_CMD_OUTPUT_BYTES,
        ) else {
            return Vec::new();
        };

        let mut out = Vec::new();
        for (dev_name, dev_type) in parse_smartctl_scan_devices(&scan_raw, 8) {
            if let Some(filter) = device_id
                && dev_name != filter
            {
                continue;
            }
            let rem = deadline.saturating_duration_since(Instant::now());
            if rem.is_zero() {
                break;
            }
            let args = smartctl_extended_readonly_args(&dev_name, dev_type.as_deref());
            if let Some(raw) = run_command_bounded(
                "smartctl",
                &args,
                rem.min(HARDWARE_CMD_TIMEOUT),
                MAX_CMD_OUTPUT_BYTES,
            ) && let Some(parsed) = parse_smartctl_extended_json(&dev_name, &raw)
            {
                out.push(parsed);
            }
        }
        out
    }
}

/// Converts a [`SmartPredictiveReport`] (and optional [`SmartExtendedDiagnostics`]) into a
/// [`broomie_storage::SmartHistorySampleRecord`] ready for `SCHEMA_V15` persistence.
#[must_use]
pub fn predictive_report_to_history_record(
    report: &SmartPredictiveReport,
    serial: &str,
    sampled_at_ms: i64,
    extended: Option<&SmartExtendedDiagnostics>,
) -> broomie_storage::SmartHistorySampleRecord {
    let tbw_bytes = report
        .data_units_written_tb
        .filter(|tb| tb.is_finite() && *tb >= 0.0)
        .map(|tb| (tb * BYTES_PER_TB).round() as u64);

    let effective_serial = if !serial.trim().is_empty() {
        serial.trim().to_string()
    } else {
        extended.map(|e| e.serial.clone()).unwrap_or_default()
    };

    let metrics_json = serde_json::json!({
        "protocol": format!("{:?}", report.protocol),
        "power_on_hours": report.power_on_hours,
        "reported_uncorrect": report.reported_uncorrect,
        "command_timeouts": report.command_timeouts,
        "uncorrectable_sectors": report.uncorrectable_sectors,
        "nvme_critical_warning": report.nvme_critical_warning,
        "nvme_available_spare": report.nvme_available_spare,
        "nvme_media_errors": report.nvme_media_errors,
        "nvme_version": extended.and_then(|e| e.nvme_version.clone()),
        "error_log_total": extended.map(|e| e.error_log.total_errors),
        "self_test_count": extended.map(|e| e.self_test_log.len()),
        "usb_bridge_issue": extended.and_then(|e| e.usb_bridge.as_ref().map(|u| u.detected)),
        "usb_bridge_hint": extended.and_then(|e| e.usb_bridge.as_ref().and_then(|u| u.remediation_flag.clone())),
    })
    .to_string();

    let health_grade = match report.grade {
        SmartHealthGrade::Healthy => "Healthy",
        SmartHealthGrade::Warning => "Warning",
        SmartHealthGrade::Failing => "Failing",
        SmartHealthGrade::Unknown => "Unknown",
    }
    .to_string();

    broomie_storage::SmartHistorySampleRecord {
        id: None,
        device_id: report.device_id.clone(),
        model: report.model.clone(),
        serial: effective_serial,
        sampled_at_ms,
        temp_c: report.temperature_c,
        wear_pct: report.wear_percent,
        tbw_bytes,
        reallocated_sectors: report.reallocated_sectors,
        pending_sectors: report.pending_sectors,
        health_grade,
        metrics_json,
    }
}

/// Computes multi-month temperature, wear, and TBW degradation velocity and estimated remaining
/// drive lifetime in days from persisted [`broomie_storage::SmartHistorySampleRecord`] history.
#[must_use]
pub fn compute_smart_degradation_velocity(
    samples: &[broomie_storage::SmartHistorySampleRecord],
) -> Option<SmartDegradationVelocity> {
    if samples.is_empty() {
        return None;
    }
    let mut ordered: Vec<&broomie_storage::SmartHistorySampleRecord> = samples.iter().collect();
    ordered.sort_by_key(|s| (s.sampled_at_ms, s.id.unwrap_or(0)));

    let first = ordered[0];
    let last = ordered[ordered.len() - 1];
    let span_ms = last.sampled_at_ms.saturating_sub(first.sampled_at_ms);
    let span_days = (span_ms as f64) / 86_400_000.0;

    let temps: Vec<i32> = ordered.iter().filter_map(|s| s.temp_c).collect();
    let avg_temp_c = if temps.is_empty() {
        None
    } else {
        Some(temps.iter().map(|&t| f64::from(t)).sum::<f64>() / (temps.len() as f64))
    };
    let max_temp_c = temps.iter().copied().max();

    let temp_velocity_c_per_30d = if span_days >= 1.0 {
        ordered
            .iter()
            .find_map(|s| s.temp_c.map(|t| (s.sampled_at_ms, t)))
            .zip(
                ordered
                    .iter()
                    .rev()
                    .find_map(|s| s.temp_c.map(|t| (s.sampled_at_ms, t))),
            )
            .and_then(|((t0_ms, t0), (t1_ms, t1))| {
                let d_days = (t1_ms.saturating_sub(t0_ms) as f64) / 86_400_000.0;
                (d_days >= 1.0).then_some((f64::from(t1 - t0) / d_days) * 30.0)
            })
    } else {
        None
    };

    let wear_velocity_pct_per_30d = if span_days >= 1.0 {
        ordered
            .iter()
            .find_map(|s| s.wear_pct.map(|w| (s.sampled_at_ms, w)))
            .zip(
                ordered
                    .iter()
                    .rev()
                    .find_map(|s| s.wear_pct.map(|w| (s.sampled_at_ms, w))),
            )
            .and_then(|((t0_ms, w0), (t1_ms, w1))| {
                let d_days = (t1_ms.saturating_sub(t0_ms) as f64) / 86_400_000.0;
                if d_days >= 1.0 && w1 >= w0 {
                    Some((f64::from(w1 - w0) / d_days) * 30.0)
                } else {
                    None
                }
            })
    } else {
        None
    };

    let tbw_velocity_tb_per_30d = if span_days >= 1.0 {
        ordered
            .iter()
            .find_map(|s| s.tbw_bytes.map(|b| (s.sampled_at_ms, b)))
            .zip(
                ordered
                    .iter()
                    .rev()
                    .find_map(|s| s.tbw_bytes.map(|b| (s.sampled_at_ms, b))),
            )
            .and_then(|((t0_ms, b0), (t1_ms, b1))| {
                let d_days = (t1_ms.saturating_sub(t0_ms) as f64) / 86_400_000.0;
                if d_days >= 1.0 && b1 >= b0 {
                    let delta_tb = ((b1 - b0) as f64) / BYTES_PER_TB;
                    Some((delta_tb / d_days) * 30.0)
                } else {
                    None
                }
            })
    } else {
        None
    };

    let first_realloc = ordered
        .iter()
        .find_map(|s| s.reallocated_sectors)
        .unwrap_or(0);
    let last_realloc = ordered
        .iter()
        .rev()
        .find_map(|s| s.reallocated_sectors)
        .unwrap_or(0);
    let reallocated_delta = i64::try_from(last_realloc)
        .unwrap_or(i64::MAX)
        .saturating_sub(i64::try_from(first_realloc).unwrap_or(i64::MAX));

    let first_pending = ordered.iter().find_map(|s| s.pending_sectors).unwrap_or(0);
    let last_pending = ordered
        .iter()
        .rev()
        .find_map(|s| s.pending_sectors)
        .unwrap_or(0);
    let pending_delta = i64::try_from(last_pending)
        .unwrap_or(i64::MAX)
        .saturating_sub(i64::try_from(first_pending).unwrap_or(i64::MAX));

    let latest_wear_pct = ordered.iter().rev().find_map(|s| s.wear_pct);
    let latest_tbw_bytes = ordered.iter().rev().find_map(|s| s.tbw_bytes);
    let latest_temp_c = ordered.iter().rev().find_map(|s| s.temp_c);

    let poh_from_metrics: Option<u64> = serde_json::from_str::<Value>(&last.metrics_json)
        .ok()
        .and_then(|v| v.get("power_on_hours").and_then(json_u64));

    let estimated_remaining_days = match (latest_wear_pct, wear_velocity_pct_per_30d) {
        (Some(w), _) if w >= 100 => Some(0),
        (Some(w), Some(vel_30d)) if vel_30d > 0.0 => {
            let pct_per_day = vel_30d / 30.0;
            let days = f64::from(100 - w) / pct_per_day;
            (days.is_finite() && days >= 0.0).then_some(days.round() as u64)
        }
        (Some(w), _) if (1..100).contains(&w) => poh_from_metrics.and_then(|poh| {
            if poh >= 24 {
                let days = (f64::from(100 - w) / f64::from(w)) * (poh as f64 / 24.0);
                (days.is_finite() && days >= 0.0).then_some(days.round() as u64)
            } else {
                None
            }
        }),
        _ => None,
    };

    let latest_grade = match last.health_grade.as_str() {
        "Healthy" => SmartHealthGrade::Healthy,
        "Warning" => SmartHealthGrade::Warning,
        "Failing" => SmartHealthGrade::Failing,
        _ => SmartHealthGrade::Unknown,
    };

    Some(SmartDegradationVelocity {
        device_id: last.device_id.clone(),
        model: last.model.clone(),
        serial: last.serial.clone(),
        sample_count: ordered.len(),
        span_days,
        latest_temp_c,
        avg_temp_c,
        max_temp_c,
        temp_velocity_c_per_30d,
        latest_wear_pct,
        wear_velocity_pct_per_30d,
        latest_tbw_bytes,
        tbw_velocity_tb_per_30d,
        reallocated_delta,
        pending_delta,
        estimated_remaining_days,
        latest_grade,
    })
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
        assert_eq!(
            devs[0],
            ("/dev/nvme0".to_string(), Some("nvme".to_string()))
        );
        assert_eq!(devs[1], ("/dev/sda".to_string(), Some("sat".to_string())));
        assert_eq!(devs[7], ("/dev/sdg".to_string(), Some("sat".to_string())));
        assert_eq!(
            smartctl_device_args("/dev/sda", Some("sat,12")),
            vec!["-j", "-H", "-A", "-d", "sat,12", "/dev/sda"]
        );
        assert_eq!(
            smartctl_device_args("/dev/nvme0", None),
            vec!["-j", "-H", "-A", "/dev/nvme0"]
        );

        assert!(parse_smartctl_scan_devices("not json", 8).is_empty());
        assert!(parse_smartctl_scan_devices("{}", 8).is_empty());

        // MON-23: component-boundary case-insensitive prefix matching must not block sibling dirs.
        assert!(!path_starts_with_case_insensitive(
            Path::new("/WindowsBackup/report.zip"),
            Path::new("/Windows")
        ));
        assert!(!path_starts_with_case_insensitive(
            Path::new("/Users/u/.ssh-backup/report.zip"),
            Path::new("/Users/u/.ssh")
        ));
        assert!(path_starts_with_case_insensitive(
            Path::new("/USERS/U/.SSH/id_ed25519"),
            Path::new("/Users/u/.ssh")
        ));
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

    #[test]
    fn predictive_smartctl_parses_healthy_warning_and_failing_sata_fixtures() {
        let sata_healthy = r#"{
            "device": { "name": "/dev/sda", "type": "sat", "protocol": "ATA" },
            "model_name": "ST8000VN004-2M2101",
            "smart_status": { "passed": true },
            "temperature": { "current": 34 },
            "ata_smart_attributes": {
                "table": [
                    { "id": 5, "name": "Reallocated_Sector_Ct", "value": 100, "raw": { "value": 0, "string": "0" } },
                    { "id": 187, "name": "Reported_Uncorrectable", "value": 100, "raw": { "value": 0, "string": "0" } },
                    { "id": 188, "name": "Command_Timeout", "value": 100, "raw": { "value": 0, "string": "0 0 0" } },
                    { "id": 194, "name": "Temperature_Celsius", "value": 66, "raw": { "value": 206158430242, "string": "34 (Min/Max 20/48)" } },
                    { "id": 197, "name": "Current_Pending_Sector", "value": 100, "raw": { "value": 0, "string": "0" } },
                    { "id": 198, "name": "Offline_Uncorrectable", "value": 100, "raw": { "value": 0, "string": "0" } },
                    { "id": 231, "name": "SSD_Life_Left", "value": 97, "raw": { "value": 97, "string": "97" } }
                ]
            }
        }"#;

        let healthy =
            parse_smartctl_predictive_json("/dev/sda", sata_healthy).expect("sata healthy");
        assert_eq!(healthy.protocol, SmartProtocol::Sata);
        assert_eq!(healthy.grade, SmartHealthGrade::Healthy);
        assert_eq!(healthy.model, "ST8000VN004-2M2101");
        assert_eq!(healthy.temperature_c, Some(34));
        assert_eq!(healthy.wear_percent, Some(3));
        assert_eq!(healthy.reallocated_sectors, Some(0));
        assert!(!healthy.recommend_image_first);
        assert!(healthy.reasons.is_empty());

        let sata_warning = r#"{
            "device": { "name": "/dev/sdb", "type": "sat", "protocol": "ATA" },
            "model_name": "Crucial MX500",
            "smart_status": { "passed": true },
            "ata_smart_attributes": {
                "table": [
                    { "id": 5, "name": "Reallocated_Sector_Ct", "value": 99, "raw": { "value": 3, "string": "3" } },
                    { "id": 187, "name": "Reported_Uncorrectable", "value": 98, "raw": { "value": 2, "string": "2" } },
                    { "id": 188, "name": "Command_Timeout", "value": 100, "raw": { "value": 1, "string": "1" } },
                    { "id": 194, "name": "Temperature_Celsius", "value": 34, "raw": { "value": 66, "string": "66" } },
                    { "id": 197, "name": "Current_Pending_Sector", "value": 100, "raw": { "value": 0, "string": "0" } },
                    { "id": 198, "name": "Offline_Uncorrectable", "value": 100, "raw": { "value": 0, "string": "0" } },
                    { "id": 233, "name": "Media_Wearout_Indicator", "value": 12, "raw": { "value": 0, "string": "0" } }
                ]
            }
        }"#;

        let warning =
            parse_smartctl_predictive_json("/dev/sdb", sata_warning).expect("sata warning");
        assert_eq!(warning.grade, SmartHealthGrade::Warning);
        assert_eq!(warning.wear_percent, Some(88));
        assert_eq!(warning.temperature_c, Some(66));
        assert!(!warning.recommend_image_first);
        assert_eq!(warning.reasons.len(), 5);

        let sata_failing = r#"{
            "device": { "name": "/dev/sdc", "type": "sat", "protocol": "ATA" },
            "model_name": "WDC WD40EFRX",
            "smart_status": { "passed": true },
            "ata_smart_attributes": {
                "table": [
                    { "id": 5, "name": "Reallocated_Sector_Ct", "value": 90, "raw": { "value": 12, "string": "12" } },
                    { "id": 187, "name": "Reported_Uncorrectable", "value": 95, "raw": { "value": 5, "string": "5" } },
                    { "id": 197, "name": "Current_Pending_Sector", "value": 99, "raw": { "value": 4, "string": "4" } },
                    { "id": 198, "name": "Offline_Uncorrectable", "value": 99, "raw": { "value": 2, "string": "2" } }
                ]
            }
        }"#;

        let failing =
            parse_smartctl_predictive_json("/dev/sdc", sata_failing).expect("sata failing");
        assert_eq!(failing.grade, SmartHealthGrade::Failing);
        assert!(failing.recommend_image_first);
        assert_eq!(failing.reallocated_sectors, Some(12));
        assert_eq!(failing.reported_uncorrect, Some(5));
        assert_eq!(failing.pending_sectors, Some(4));
        assert_eq!(failing.uncorrectable_sectors, Some(2));
        assert_eq!(failing.reasons.len(), 4);
    }

    #[test]
    fn predictive_smartctl_parses_nvme_and_trend_deltas() {
        let nvme_healthy = r#"{
            "device": { "name": "/dev/nvme0", "type": "nvme", "protocol": "NVMe" },
            "model_name": "Samsung SSD 990 PRO 2TB",
            "smart_status": { "passed": true },
            "nvme_smart_health_information_log": {
                "critical_warning": 0,
                "temperature": 42,
                "available_spare": 100,
                "percentage_used": 4,
                "media_errors": 0
            }
        }"#;
        let ok = parse_smartctl_predictive_json("/dev/nvme0", nvme_healthy).expect("nvme ok");
        assert_eq!(ok.protocol, SmartProtocol::Nvme);
        assert_eq!(ok.grade, SmartHealthGrade::Healthy);
        assert_eq!(ok.nvme_available_spare, Some(100));
        assert_eq!(ok.wear_percent, Some(4));
        assert!(!ok.recommend_image_first);

        let nvme_failing = r#"{
            "device": { "name": "/dev/nvme1", "type": "nvme", "protocol": "NVMe" },
            "model_name": "Failing NVMe",
            "smart_status": { "passed": true },
            "nvme_smart_health_information_log": {
                "critical_warning": 4,
                "temperature": 71,
                "available_spare": 8,
                "percentage_used": 92,
                "media_errors": 3
            }
        }"#;
        let bad = parse_smartctl_predictive_json("/dev/nvme1", nvme_failing).expect("nvme bad");
        assert_eq!(bad.grade, SmartHealthGrade::Failing);
        assert!(bad.recommend_image_first);
        assert_eq!(bad.nvme_critical_warning, Some(4));
        assert_eq!(bad.nvme_available_spare, Some(8));
        assert_eq!(bad.nvme_media_errors, Some(3));

        // Trend comparison: stable vs worsening
        let prev = SmartPredictiveReport {
            device_id: "/dev/sda".to_string(),
            model: "Test".to_string(),
            protocol: SmartProtocol::Sata,
            grade: SmartHealthGrade::Healthy,
            reallocated_sectors: Some(0),
            pending_sectors: Some(0),
            uncorrectable_sectors: Some(0),
            nvme_media_errors: None,
            ..SmartPredictiveReport::default()
        };
        let mut curr = SmartPredictiveReport {
            reallocated_sectors: Some(2),
            pending_sectors: Some(0),
            uncorrectable_sectors: Some(0),
            ..prev.clone()
        };
        let trend = compute_smart_trend(&prev, &curr);
        assert!(trend.worsening);
        assert_eq!(trend.reallocated_delta, 2);
        assert_eq!(trend.pending_delta, 0);
        apply_smart_trend_to_report(&mut curr, &trend);
        assert_eq!(curr.grade, SmartHealthGrade::Warning);
        assert!(curr.reasons.iter().any(|r| r.contains("reallocated +2")));

        let stable = compute_smart_trend(&prev, &prev);
        assert!(!stable.worsening);
    }

    #[test]
    fn predictive_platform_fallback_parsers_handle_macos_windows_and_nvme_cli() {
        let nvme_cli = r#"{
            "model": "WD Black SN850X",
            "critical_warning": 0,
            "temperature": 312,
            "avail_spare": 100,
            "percent_used": 6,
            "media_errors": 0
        }"#;
        let parsed_cli = parse_nvme_cli_predictive_json("/dev/nvme0", nvme_cli).expect("nvme cli");
        assert_eq!(parsed_cli.grade, SmartHealthGrade::Healthy);
        assert_eq!(parsed_cli.temperature_c, Some(39));

        let mac_profiler = r#"{
            "SPNVMeDataType": [{
                "_items": [{
                    "bsd_name": "disk0",
                    "device_model": "APPLE SSD AP1024Z",
                    "smart_status": "Verified"
                }]
            }]
        }"#;
        let mac_list = parse_macos_nvme_profiler_json(mac_profiler);
        assert_eq!(mac_list.len(), 1);
        assert_eq!(mac_list[0].device_id, "/dev/disk0");
        assert_eq!(mac_list[0].grade, SmartHealthGrade::Healthy);

        let diskutil_fail = "\
   Device / Media Name:      APPLE SSD AP0512Q
   Protocol:                 Apple Fabric
   SMART Status:             Failing
";
        let mac_du = parse_macos_diskutil_smart("/dev/disk0", diskutil_fail).expect("diskutil");
        assert_eq!(mac_du.grade, SmartHealthGrade::Failing);
        assert!(mac_du.recommend_image_first);

        let win_json = r#"{
            "Disks": [
                {
                    "DeviceId": "0",
                    "FriendlyName": "Samsung 980 PRO",
                    "BusType": "NVMe",
                    "HealthStatus": "Healthy",
                    "Wear": 5,
                    "Temperature": 40,
                    "ReadErrorsUncorrected": 0,
                    "WriteErrorsUncorrected": 0
                },
                {
                    "DeviceId": "1",
                    "FriendlyName": "Old Seagate",
                    "BusType": "SATA",
                    "HealthStatus": "Warning",
                    "Wear": 0,
                    "Temperature": 38,
                    "ReadErrorsUncorrected": 3,
                    "WriteErrorsUncorrected": 0
                }
            ]
        }"#;
        let win_reports = parse_windows_predictive_json(win_json);
        assert_eq!(win_reports.len(), 2);
        assert_eq!(win_reports[0].grade, SmartHealthGrade::Healthy);
        assert_eq!(win_reports[0].protocol, SmartProtocol::Nvme);
        assert_eq!(win_reports[1].grade, SmartHealthGrade::Failing);
        assert!(win_reports[1].recommend_image_first);
        assert_eq!(win_reports[1].uncorrectable_sectors, Some(3));
    }

    #[test]
    fn linux_sd_block_discovery_filters_partitions_and_reads_ata_smartctl_health() {
        let tmp = tempfile::TempDir::new().expect("tempdir");
        let root = tmp.path();

        // Whole disks sda & sdb plus partition sda1 and non-sd nvme0n1/loop0.
        std::fs::create_dir_all(root.join("sda/device/hwmon0")).expect("sda");
        std::fs::write(root.join("sda/device/model"), "Samsung SSD 870 EVO\n").expect("model");
        std::fs::write(root.join("sda/device/hwmon0/temp1_input"), "36000\n").expect("temp");

        std::fs::create_dir_all(root.join("sda1")).expect("sda1");
        std::fs::write(root.join("sda1/partition"), "1\n").expect("part");

        std::fs::create_dir_all(root.join("sdb/device")).expect("sdb");
        std::fs::write(root.join("sdb/device/model"), "USB Bridge Disk\n").expect("sdb model");

        std::fs::create_dir_all(root.join("loop0")).expect("loop0");
        std::fs::create_dir_all(root.join("nvme0n1")).expect("nvme0n1");

        let found = collect_linux_sd_block_devices(root, 8);
        assert_eq!(found.len(), 2);
        assert_eq!(found[0].device, "/dev/sda");
        assert_eq!(found[0].sysfs_model.as_deref(), Some("Samsung SSD 870 EVO"));
        assert_eq!(found[0].sysfs_temp, Some(36.0));
        assert_eq!(found[1].device, "/dev/sdb");

        // Verify parse_smartctl_json extracts ATA wear/temp/POH for `-d sat` JSON too.
        let sat_json = r#"{
            "model_name": "Samsung SSD 870 EVO 1TB",
            "smart_status": { "passed": true },
            "ata_smart_attributes": {
                "table": [
                    { "id": 9, "name": "Power_On_Hours", "value": 99, "raw": { "value": 4120, "string": "4120" } },
                    { "id": 194, "name": "Temperature_Celsius", "value": 64, "raw": { "value": 36, "string": "36 (Min/Max 22/45)" } },
                    { "id": 231, "name": "SSD_Life_Left", "value": 96, "raw": { "value": 96, "string": "96" } }
                ]
            }
        }"#;
        let parsed = parse_smartctl_json("/dev/sdb", sat_json).expect("sat smartctl json");
        assert_eq!(parsed.healthy, Some(true));
        assert_eq!(parsed.power_on_hours, Some(4120));
        assert_eq!(parsed.temperature_celsius, Some(36.0));
        assert_eq!(parsed.wear_percent_used, Some(4));
    }

    #[test]
    fn smart_story_and_lifetime_math_cover_wear_bounds() {
        let base = SmartPredictiveReport {
            device_id: "/dev/nvme0".to_string(),
            model: "Samsung 990 PRO (Rev B)".to_string(),
            protocol: SmartProtocol::Nvme,
            grade: SmartHealthGrade::Healthy,
            temperature_c: Some(41),
            wear_percent: Some(10),
            power_on_hours: Some(2400),
            data_units_written_tb: Some(48.5),
            nvme_critical_warning: Some(0),
            nvme_available_spare: Some(100),
            nvme_media_errors: Some(0),
            ..SmartPredictiveReport::default()
        };
        let story = build_smart_story_report(&base);
        // ((100 - 10) / 10) * (2400 / 24) = 9.0 * 100.0 = 900 days
        assert_eq!(story.estimated_lifetime_left_days, Some(900));
        assert!(story.estimated_lifetime_label.contains("900 days"));
        assert!(story.summary_story.contains("healthy"));
        assert!(story.attributes.iter().any(|a| a.id == "Wear"));
        assert!(story.attributes.iter().any(|a| a.id == "9"));
        assert!(story.attributes.iter().any(|a| a.id == "TBW"));

        // w == 1, poh == 24 -> 99 days
        let min_poh = SmartPredictiveReport {
            wear_percent: Some(1),
            power_on_hours: Some(24),
            ..base.clone()
        };
        assert_eq!(
            build_smart_story_report(&min_poh).estimated_lifetime_left_days,
            Some(99)
        );

        // poh < 24 -> None
        let too_young = SmartPredictiveReport {
            wear_percent: Some(10),
            power_on_hours: Some(23),
            ..base.clone()
        };
        assert_eq!(
            build_smart_story_report(&too_young).estimated_lifetime_left_days,
            None
        );

        // w == 0 -> None
        let zero_wear = SmartPredictiveReport {
            wear_percent: Some(0),
            power_on_hours: Some(5000),
            ..base.clone()
        };
        assert_eq!(
            build_smart_story_report(&zero_wear).estimated_lifetime_left_days,
            None
        );

        // w >= 100 -> Some(0) even without POH
        let exhausted = SmartPredictiveReport {
            wear_percent: Some(100),
            power_on_hours: None,
            grade: SmartHealthGrade::Failing,
            ..base
        };
        let exh_story = build_smart_story_report(&exhausted);
        assert_eq!(exh_story.estimated_lifetime_left_days, Some(0));
        assert!(exh_story.estimated_lifetime_label.contains("0 days"));
    }

    #[test]
    fn render_rma_pdf_bytes_produces_valid_pdf_14_with_exact_xref_offsets() {
        let mut rep = SmartPredictiveReport {
            device_id: "/dev/sda".to_string(),
            model: "Crucial MX500 \\ (Test)".to_string(),
            protocol: SmartProtocol::Sata,
            grade: SmartHealthGrade::Failing,
            temperature_c: Some(68),
            wear_percent: Some(92),
            power_on_hours: Some(24000),
            reallocated_sectors: Some(14),
            pending_sectors: Some(3),
            reasons: vec!["ATA ID 5 Reallocated_Sector_Ct = 14 (>= 10)".to_string()],
            recommend_image_first: true,
            ..SmartPredictiveReport::default()
        };
        grade_smart_report(&mut rep, Some(false));
        let story = build_smart_story_report(&rep);

        // Render 4 drives to force multi-page pagination too.
        let pdf = render_rma_pdf_bytes(&[story.clone(), story.clone(), story.clone(), story]);
        let pdf_text = String::from_utf8(pdf.clone()).expect("pure ASCII PDF 1.4");
        assert!(pdf_text.starts_with("%PDF-1.4\n"));
        assert!(pdf_text.contains("/BaseFont /Helvetica"));
        assert!(pdf_text.ends_with("%%EOF\n"));
        // Verify parentheses/backslash escaping in content stream.
        assert!(pdf_text.contains("Crucial MX500 \\\\ \\(Test\\)"));

        // Validate startxref offset and every xref object offset.
        let startxref_pos = pdf_text.rfind("startxref\n").expect("startxref");
        let after_sx = &pdf_text[startxref_pos + "startxref\n".len()..];
        let xref_offset: usize = after_sx
            .lines()
            .next()
            .expect("xref offset line")
            .trim()
            .parse()
            .expect("numeric xref offset");
        assert!(
            pdf_text[xref_offset..].starts_with("xref\n"),
            "xref offset {xref_offset} did not point to xref header"
        );

        let mut xref_lines = pdf_text[xref_offset..].lines();
        assert_eq!(xref_lines.next(), Some("xref"));
        let count_line = xref_lines.next().expect("xref count line");
        let total_objs: usize = count_line
            .split_whitespace()
            .nth(1)
            .expect("count")
            .parse()
            .expect("usize count");
        assert!(total_objs >= 6);
        assert_eq!(xref_lines.next(), Some("0000000000 65535 f "));
        for obj_id in 1..total_objs {
            let entry = xref_lines.next().expect("xref entry");
            assert_eq!(entry.len(), 19, "unexpected xref line len: `{entry}`");
            let off: usize = entry[..10].parse().expect("10-digit offset");
            let expected_hdr = format!("{obj_id} 0 obj\n");
            assert!(
                pdf_text[off..].starts_with(&expected_hdr),
                "object {obj_id} offset {off} did not start with `{expected_hdr}`"
            );
        }
    }

    #[test]
    fn export_rma_diagnostic_bundle_writes_zip_pdf_md_json_atomically_without_clobber() {
        let tmp = tempfile::TempDir::new().expect("tempdir");
        let rep = SmartPredictiveReport {
            device_id: "/dev/nvme0".to_string(),
            model: "WD Black SN850X".to_string(),
            protocol: SmartProtocol::Nvme,
            grade: SmartHealthGrade::Healthy,
            wear_percent: Some(5),
            power_on_hours: Some(1200),
            data_units_written_tb: Some(14.2),
            ..SmartPredictiveReport::default()
        };
        let stories = vec![build_smart_story_report(&rep)];

        // 1. .zip bundle with rma_report.pdf, rma_summary.md, rma_report.json
        let zip_req = tmp.path().join("rma_bundle.zip");
        let zip_written =
            export_rma_diagnostic_bundle(&zip_req, &stories).expect("export zip bundle");
        assert_eq!(zip_written, zip_req);
        let zip_bytes = std::fs::read(&zip_written).expect("read zip");
        assert!(zip_bytes.starts_with(b"PK\x03\x04"));

        // Walk PKZIP local headers and verify exact entry names + CRC32s.
        let mut cursor = 0usize;
        let mut names = Vec::new();
        while cursor + 30 <= zip_bytes.len() && &zip_bytes[cursor..cursor + 4] == b"PK\x03\x04" {
            let crc = u32::from_le_bytes(zip_bytes[cursor + 14..cursor + 18].try_into().unwrap());
            let size = u32::from_le_bytes(zip_bytes[cursor + 18..cursor + 22].try_into().unwrap())
                as usize;
            let name_len =
                u16::from_le_bytes(zip_bytes[cursor + 26..cursor + 28].try_into().unwrap())
                    as usize;
            let extra_len =
                u16::from_le_bytes(zip_bytes[cursor + 28..cursor + 30].try_into().unwrap())
                    as usize;
            let name_start = cursor + 30;
            let data_start = name_start + name_len + extra_len;
            let name = String::from_utf8(zip_bytes[name_start..name_start + name_len].to_vec())
                .expect("utf8 entry name");
            let data = &zip_bytes[data_start..data_start + size];
            assert_eq!(crc32_ieee(data), crc, "CRC mismatch for {name}");
            if name == "rma_report.pdf" {
                assert!(data.starts_with(b"%PDF-1.4\n"));
            } else if name == "rma_summary.md" {
                let md = std::str::from_utf8(data).expect("utf8 md");
                assert!(md.contains("WD Black SN850X"));
            } else if name == "rma_report.json" {
                let decoded: Vec<SmartStoryReport> =
                    serde_json::from_slice(data).expect("valid json in zip");
                assert_eq!(decoded, stories);
            }
            names.push(name);
            cursor = data_start + size;
        }
        assert_eq!(
            names,
            vec!["rma_report.pdf", "rma_summary.md", "rma_report.json"]
        );

        // 2. Standalone .pdf + no-clobber conflict numbering
        let pdf_req = tmp.path().join("report.pdf");
        let p1 = export_rma_diagnostic_bundle(&pdf_req, &stories).expect("export pdf 1");
        assert_eq!(p1, pdf_req);
        let p2 = export_rma_diagnostic_bundle(&pdf_req, &stories).expect("export pdf 2");
        assert_eq!(p2, tmp.path().join("report (1).pdf"));
        assert!(
            std::fs::read(&p1)
                .expect("read p1")
                .starts_with(b"%PDF-1.4\n")
        );
        assert!(
            std::fs::read(&p2)
                .expect("read p2")
                .starts_with(b"%PDF-1.4\n")
        );

        // 3. Standalone .md and .json
        let md_path =
            export_rma_diagnostic_bundle(&tmp.path().join("summary.md"), &stories).expect("md");
        assert!(
            std::fs::read_to_string(md_path)
                .expect("read md")
                .contains("WD Black SN850X")
        );
        let json_path =
            export_rma_diagnostic_bundle(&tmp.path().join("report.json"), &stories).expect("json");
        let parsed: Vec<SmartStoryReport> =
            serde_json::from_slice(&std::fs::read(json_path).expect("read json")).expect("parse");
        assert_eq!(parsed, stories);

        // 4. Rejects relative, traversal, and system paths
        assert!(export_rma_diagnostic_bundle(Path::new("rel/report.zip"), &stories).is_err());
        assert!(export_rma_diagnostic_bundle(&tmp.path().join("../escape.zip"), &stories).is_err());
        #[cfg(unix)]
        assert!(export_rma_diagnostic_bundle(Path::new("/etc/rma_report.pdf"), &stories).is_err());
    }

    #[test]
    fn ssd_trim_parsers_and_benchmark_refusal_on_degraded_drives() {
        assert_eq!(
            parse_linux_trim_sysfs_bytes(Some("2147450880\n"), Some("512\n")),
            Some(true)
        );
        assert_eq!(
            parse_linux_trim_sysfs_bytes(Some("0\n"), Some("512\n")),
            Some(false)
        );

        let lsblk = r#"{
            "blockdevices": [
                { "name": "nvme0n1", "kname": "nvme0n1", "path": "/dev/nvme0n1", "disc-max": 2199023255040, "disc-gran": 512 },
                { "name": "sda", "kname": "sda", "path": "/dev/sda", "disc-max": 0, "disc-gran": 0 }
            ]
        }"#;
        assert_eq!(
            parse_lsblk_discard_json(lsblk, "/dev/nvme0n1").map(|(b, _)| b),
            Some(true)
        );
        assert_eq!(
            parse_lsblk_discard_json(lsblk, "/dev/sda").map(|(b, _)| b),
            Some(false)
        );

        assert_eq!(
            parse_macos_trim_output("   TRIM Support: Yes\n"),
            Some(true)
        );
        assert_eq!(
            parse_macos_trim_output("   TRIM Support: No\n"),
            Some(false)
        );
        assert_eq!(
            parse_windows_fsutil_trim("NTFS DisableDeleteNotify = 0  (Disabled)\n"),
            Some(true)
        );
        assert_eq!(
            parse_windows_fsutil_trim("NTFS DisableDeleteNotify = 1  (Enabled)\n"),
            Some(false)
        );

        // Refuses to write scratch files onto Warning or Failing drives!
        let warn_dir = tempfile::TempDir::new().expect("warn dir");
        let warn_rep = probe_ssd_trim_and_benchmark(
            "/dev/sda",
            SmartHealthGrade::Warning,
            Some(warn_dir.path()),
        )
        .expect("warning probe succeeds safely");
        assert!(warn_rep.benchmark_skipped_reason.is_some());
        assert_eq!(warn_rep.sequential_read_mb_per_sec, None);
        assert_eq!(warn_rep.sequential_write_mb_per_sec, None);
        assert_eq!(
            std::fs::read_dir(warn_dir.path())
                .expect("read warn dir")
                .count(),
            0,
            "Warning drive must receive ZERO scratch writes"
        );

        let fail_rep = probe_ssd_trim_and_benchmark(
            "/dev/sdb",
            SmartHealthGrade::Failing,
            Some(warn_dir.path()),
        )
        .expect("failing probe succeeds safely");
        assert!(fail_rep.benchmark_skipped_reason.is_some());
        assert_eq!(fail_rep.sequential_read_mb_per_sec, None);
        assert_eq!(
            std::fs::read_dir(warn_dir.path())
                .expect("read fail dir")
                .count(),
            0,
            "Failing drive must receive ZERO scratch writes"
        );

        // Healthy drive executes bounded benchmark and cleans up its scratch file.
        let ok_dir = tempfile::TempDir::new().expect("ok dir");
        let ok_rep = probe_ssd_trim_and_benchmark(
            "/dev/nvme0n1",
            SmartHealthGrade::Healthy,
            Some(ok_dir.path()),
        )
        .expect("healthy benchmark");
        assert_eq!(ok_rep.benchmark_skipped_reason, None);
        assert!(ok_rep.sequential_read_mb_per_sec.is_some_and(|v| v > 0.0));
        assert!(ok_rep.sequential_write_mb_per_sec.is_some_and(|v| v > 0.0));
        assert_eq!(
            std::fs::read_dir(ok_dir.path())
                .expect("read ok dir")
                .count(),
            0,
            "Healthy benchmark must clean up scratch file"
        );
    }

    #[test]
    fn bluetooth_battery_parsers_cover_linux_macos_windows_and_legacy_serde() {
        let upower = "\
Device: /org/freedesktop/UPower/devices/battery_BAT0
  native-path:          BAT0
  power supply:         yes
  percentage:           82%
Device: /org/freedesktop/UPower/devices/keyboard_dev_AA_BB_CC_DD_EE_FF
  native-path:          /org/bluez/hci0/dev_AA_BB_CC_DD_EE_FF
  model:                Keychron K2 Pro
  serial:               AA:BB:CC:DD:EE:FF
  power supply:         no
  keyboard
    state:              discharging
    percentage:         74%
Device: /org/freedesktop/UPower/devices/headset_dev_11_22_33_44_55_66
  native-path:          /org/bluez/hci0/dev_11_22_33_44_55_66
  model:                Sony WH-1000XM5
  power supply:         no
  state:                charging
  percentage:           91%
";
        let up_devs = parse_linux_upower_bluetooth_batteries(upower);
        assert_eq!(up_devs.len(), 2);
        assert_eq!(up_devs[0].name, "Keychron K2 Pro");
        assert_eq!(up_devs[0].kind, "keyboard");
        assert_eq!(up_devs[0].battery_percent, Some(74));
        assert_eq!(up_devs[0].charging, Some(false));
        assert_eq!(up_devs[0].address.as_deref(), Some("AA:BB:CC:DD:EE:FF"));
        assert_eq!(up_devs[1].kind, "headset");
        assert_eq!(up_devs[1].charging, Some(true));

        let sysfs_tmp = tempfile::TempDir::new().expect("sysfs");
        #[cfg(unix)]
        let hid_dir = sysfs_tmp.path().join("hid-dc:2c:26:11:22:33-battery");
        #[cfg(windows)]
        let hid_dir = sysfs_tmp.path().join("hid-dc-2c-26-11-22-33-battery");
        std::fs::create_dir_all(&hid_dir).expect("hid dir");
        std::fs::write(hid_dir.join("scope"), "Device\n").expect("scope");
        std::fs::write(hid_dir.join("model_name"), "MX Master 3S\n").expect("model");
        std::fs::write(hid_dir.join("capacity"), "65\n").expect("cap");
        std::fs::write(hid_dir.join("status"), "Discharging\n").expect("status");
        let sysfs_devs = parse_linux_sysfs_bluetooth_batteries(sysfs_tmp.path());
        assert_eq!(sysfs_devs.len(), 1);
        assert_eq!(sysfs_devs[0].name, "MX Master 3S");
        assert_eq!(sysfs_devs[0].kind, "mouse");
        assert_eq!(sysfs_devs[0].battery_percent, Some(65));
        assert_eq!(sysfs_devs[0].address.as_deref(), Some("DC:2C:26:11:22:33"));

        let mac_sp = r#"{
            "SPBluetoothDataType": [{
                "device_connected": [
                    {
                        "Magic Trackpad": {
                            "device_address": "11-22-33-44-55-66",
                            "device_minorType": "Trackpad",
                            "device_batteryLevelMain": "88%",
                            "device_rssi": -42
                        }
                    },
                    {
                        "AirPods Pro": {
                            "device_address": "AA-BB-CC-DD-EE-11",
                            "device_minorType": "Headphones",
                            "device_batteryLevelLeft": "72%",
                            "device_batteryLevelRight": "68%",
                            "device_batteryLevelCase": "95%",
                            "device_rssi": "-51 dBm"
                        }
                    }
                ]
            }]
        }"#;
        let mac_devs = parse_macos_bluetooth_batteries_json(mac_sp);
        assert_eq!(mac_devs.len(), 2);
        assert_eq!(mac_devs[0].name, "Magic Trackpad");
        assert_eq!(mac_devs[0].kind, "mouse");
        assert_eq!(mac_devs[0].battery_percent, Some(88));
        assert_eq!(mac_devs[0].rssi_dbm, Some(-42));
        assert_eq!(mac_devs[0].connected, Some(true));
        assert_eq!(mac_devs[1].name, "AirPods Pro");
        assert_eq!(mac_devs[1].battery_percent, Some(72));
        assert_eq!(mac_devs[1].battery_left, Some(72));
        assert_eq!(mac_devs[1].battery_right, Some(68));
        assert_eq!(mac_devs[1].battery_case, Some(95));
        assert_eq!(mac_devs[1].rssi_dbm, Some(-51));
        assert_eq!(mac_devs[1].connected, Some(true));

        let mac_ioreg = "\
+-o AppleDeviceManagementHIDEventService  <class AppleDeviceManagementHIDEventService>
    {
      \"Product\" = \"Magic Keyboard\"
      \"DeviceAddress\" = \"aa-bb-cc-dd-ee-01\"
      \"Transport\" = \"Bluetooth\"
      \"BatteryPercent\" = 53
    }
";
        let ioreg_devs = parse_macos_ioreg_bluetooth_batteries(mac_ioreg);
        assert_eq!(ioreg_devs.len(), 1);
        assert_eq!(ioreg_devs[0].kind, "keyboard");
        assert_eq!(ioreg_devs[0].battery_percent, Some(53));

        let win_bt = r#"[
            { "Name": "Xbox Wireless Controller", "InstanceId": "BTHENUM\\DEV_AABBCCDDEEFF", "Class": "HIDClass", "BatteryPercent": 45, "Charging": false }
        ]"#;
        let win_devs = parse_windows_bluetooth_batteries_json(win_bt);
        assert_eq!(win_devs.len(), 1);
        assert_eq!(win_devs[0].name, "Xbox Wireless Controller");
        assert_eq!(win_devs[0].battery_percent, Some(45));
        assert_eq!(win_devs[0].charging, Some(false));

        // Legacy serde defaults without bluetooth_batteries / power_on_hours / data_units_written_tb
        let legacy_hw: HardwareHealthSnapshot =
            serde_json::from_str(r#"{"battery":null,"smart_disks":[]}"#).expect("legacy hw");
        assert!(legacy_hw.bluetooth_batteries.is_empty());

        let legacy_smart: SmartPredictiveReport = serde_json::from_str(
            r#"{"device_id":"/dev/sda","model":"M","protocol":"Sata","grade":"Healthy","temperature_c":35,"wear_percent":1,"reallocated_sectors":0,"reported_uncorrect":0,"command_timeouts":0,"pending_sectors":0,"uncorrectable_sectors":0,"nvme_critical_warning":null,"nvme_available_spare":null,"nvme_media_errors":null,"reasons":[],"recommend_image_first":false}"#,
        )
        .expect("legacy smart");
        assert_eq!(legacy_smart.power_on_hours, None);
        assert_eq!(legacy_smart.data_units_written_tb, None);
    }

    #[test]
    fn mon13_mon14_wear_100_failing_smart_preserved_and_nvme_trim_candidates() {
        let mut rep = SmartPredictiveReport {
            device_id: "/dev/nvme0".into(),
            wear_percent: Some(100),
            ..Default::default()
        };
        grade_smart_report(&mut rep, Some(false));
        assert_eq!(rep.grade, SmartHealthGrade::Failing);
        assert!(rep.recommend_image_first);
        assert!(
            rep.reasons
                .iter()
                .any(|r| r.contains("self-assessment failed"))
        );
        assert!(
            rep.reasons
                .iter()
                .any(|r| r.contains("wear level exhausted"))
        );

        let had_failed = rep
            .reasons
            .iter()
            .any(|r| r.contains("self-assessment failed"));
        rep.temperature_c = Some(42);
        grade_smart_report(&mut rep, had_failed.then_some(false));
        assert_eq!(rep.grade, SmartHealthGrade::Failing);
        assert!(rep.recommend_image_first);

        let nvme_cands = linux_trim_block_candidates("/dev/nvme0");
        assert!(nvme_cands.contains(&"nvme0n1".to_string()));
        let part_cands = linux_trim_block_candidates("/dev/nvme0n1p3");
        assert!(part_cands.contains(&"nvme0n1".to_string()));
        let sda_cands = linux_trim_block_candidates("/dev/sda12");
        assert!(sda_cands.contains(&"sda".to_string()));
    }

    #[test]
    fn phase4_battery_watts_and_sleep_blockers_parsers_work_cross_platform() {
        let mut lin = parse_linux_battery_values(
            Some("74"),
            Some("Discharging"),
            Some("95"),
            Some("4800"),
            Some("5200"),
        );
        enrich_linux_battery_metrics(
            &mut lin,
            Some("Discharging"),
            Some("11200000"),
            None,
            Some("11500000"),
            Some("36000000"),
            None,
            None,
            None,
            Some("315"),
        );
        assert!(lin.power_watts.is_some_and(|w| (w + 11.2).abs() < 0.05));
        assert!(lin.time_remaining_mins.is_some_and(|m| m > 180));
        assert!(lin.temp_celsius.is_some_and(|t| (t - 31.5).abs() < 0.1));
        assert_eq!(lin.voltage_mv, Some(11500));
        assert_eq!(lin.fully_charged, Some(false));

        let ioreg_sample = concat!(
            "\"BatteryInstalled\" = Yes\n",
            "\"IsCharging\" = Yes\n",
            "\"ExternalConnected\" = Yes\n",
            "\"FullyCharged\" = No\n",
            "\"CurrentCapacity\" = 84\n",
            "\"MaxCapacity\" = 100\n",
            "\"AppleRawMaxCapacity\" = 5400\n",
            "\"DesignCapacity\" = 6000\n",
            "\"InstantAmperage\" = 1800\n",
            "\"Voltage\" = 12000\n",
            "\"AvgTimeToFull\" = 42\n",
            "\"Temperature\" = 3025\n",
            "\"AdapterDetails\" = {\"Watts\"=96,\"Name\"=\"USB-C\"}\n",
        );
        let mac_bat = parse_macos_ioreg_battery(ioreg_sample).expect("macos bat");
        assert!(mac_bat.power_watts.is_some_and(|w| (w - 21.6).abs() < 0.1));
        assert_eq!(mac_bat.time_remaining_mins, Some(42));
        assert_eq!(mac_bat.adapter_watts, Some(96));
        assert_eq!(mac_bat.full_charge_mah, Some(5400));
        assert_eq!(mac_bat.design_capacity_mah, Some(6000));
        assert_eq!(mac_bat.voltage_mv, Some(12000));
        assert_eq!(mac_bat.amperage_ma, Some(1800));
        assert_eq!(mac_bat.external_connected, Some(true));
        assert_eq!(mac_bat.fully_charged, Some(false));
        assert_eq!(mac_bat.adapter_name.as_deref(), Some("USB-C"));
        assert!(
            mac_bat
                .temp_celsius
                .is_some_and(|t| (t - 30.25).abs() < 0.1)
        );

        let pmset = concat!(
            "Listed by owning process:\n",
            "   pid 412(caffeinate): [0x00001234] 00:12:05 NoIdleSleepAssertion named: \"Building release\"\n",
            "   pid 98(powerd): [0x00005678] 01:00:00 PreventUserIdleSystemSleep named: \"Audio playback\"\n",
        );
        let mac_sb = parse_macos_pmset_assertions(pmset);
        assert_eq!(mac_sb.len(), 2);
        assert_eq!(mac_sb[0].pid, Some(412));
        assert_eq!(mac_sb[0].process_name, "caffeinate");
        assert_eq!(mac_sb[0].assertion_type, "NoIdleSleepAssertion");
        assert_eq!(mac_sb[0].reason, "Building release");
        assert_eq!(mac_sb[0].duration_secs, Some(725));

        let inhibit = concat!(
            "ScreenSaver\t1000\talice\t5512\tcaffeinate-ui\tidle:sleep\tPresentation mode\tblock\n",
            "NetworkManager\t0\troot\t402\tNetworkManager\tsleep\tUpdating routes\tdelay\n",
        );
        let lin_sb = parse_linux_systemd_inhibit(inhibit);
        assert_eq!(lin_sb.len(), 2);
        assert_eq!(lin_sb[0].pid, Some(5512));
        assert_eq!(lin_sb[0].process_name, "caffeinate-ui");
        assert_eq!(lin_sb[0].reason, "Presentation mode");

        let powercfg = concat!(
            "SYSTEM:\n",
            "[PROCESS] \\Device\\HarddiskVolume3\\Program Files\\App\\worker.exe\n",
            "  Uploading backup archive.\n\n",
            "AWAYMODE:\n",
            "None.\n\n",
            "EXECUTION:\n",
            "None.\n",
        );
        let win_sb = parse_windows_powercfg_requests(powercfg);
        assert_eq!(win_sb.len(), 1);
        assert_eq!(win_sb[0].assertion_type, "SYSTEM");
        assert_eq!(win_sb[0].process_name, "worker.exe");
        assert!(win_sb[0].reason.contains("Uploading backup archive"));
    }

    #[test]
    fn scrutiny_nvme2_logs_usb_uasp_bridge_and_degradation_velocity() {
        // 1. Smartmontools 7.5 / NVMe 2.0 extended JSON with error + self-test logs.
        let nvme2_json = r#"{
            "smartctl": { "version": [7, 5] },
            "model_name": "WD_BLACK SN850X 2000GB",
            "serial_number": "WDS200T2X0E-001",
            "nvme_version": { "major": 2, "minor": 0, "string": "2.0" },
            "smart_status": { "passed": true },
            "power_on_time": { "hours": 4320 },
            "temperature": { "current": 44 },
            "nvme_smart_health_information_log": {
                "critical_warning": 0,
                "available_spare": 100,
                "percentage_used": 8,
                "media_errors": 1,
                "data_units_written": 80000000
            },
            "nvme_error_information_log": {
                "size": 1,
                "table": [
                    { "error_count": 1, "lba": 98304, "status_field": { "string": "Unrecovered Read Error" } }
                ]
            },
            "nvme_self_test_log": {
                "table": [
                    {
                        "self_test_code": { "string": "Short" },
                        "self_test_result": { "value": 0, "string": "Completed without error" },
                        "power_on_hours": 4300
                    }
                ]
            }
        }"#;
        let ext = parse_smartctl_extended_json("/dev/nvme0n1", nvme2_json)
            .expect("nvme 2.0 extended parse");
        assert_eq!(ext.serial, "WDS200T2X0E-001");
        assert_eq!(ext.nvme_version.as_deref(), Some("2.0"));
        assert_eq!(ext.smartctl_version.as_deref(), Some("7.5"));
        assert_eq!(ext.error_log.total_errors, 1);
        assert!(ext.error_log.recent_entries[0].contains("LBA 98304"));
        assert_eq!(ext.self_test_log.len(), 1);
        assert_eq!(ext.self_test_log[0].passed, Some(true));
        assert!(ext.usb_bridge.is_none());

        // 2. USB-to-NVMe/SATA UASP bridge passthrough failure -> `-d sat` remediation hint.
        let usb_json = r#"{
            "smartctl": {
                "version": [7, 5],
                "exit_status": 2,
                "messages": [
                    { "string": "/dev/sdb: Unknown USB bridge [0x152d:0x0578 (0x0100)]", "severity": "error" },
                    { "string": "Please specify device type with the -d option.", "severity": "error" }
                ]
            }
        }"#;
        let usb_ext = parse_smartctl_extended_json("/dev/sdb", usb_json).expect("usb bridge parse");
        let bridge = usb_ext.usb_bridge.expect("usb bridge diagnostic");
        assert!(bridge.detected);
        assert_eq!(bridge.remediation_flag.as_deref(), Some("-d sat"));
        assert!(bridge.detail.contains("-d sat"));

        // 3. Multi-month degradation velocity & estimated remaining lifetime (days).
        let t0 = 1_760_000_000_000i64;
        let day_ms = 86_400_000i64;
        let s1 = broomie_storage::SmartHistorySampleRecord {
            id: Some(1),
            device_id: "/dev/nvme0n1".to_string(),
            model: "WD_BLACK SN850X".to_string(),
            serial: "WDS200T2X0E-001".to_string(),
            sampled_at_ms: t0,
            temp_c: Some(40),
            wear_pct: Some(5),
            tbw_bytes: Some(20_000_000_000_000),
            reallocated_sectors: Some(0),
            pending_sectors: Some(0),
            health_grade: "Healthy".to_string(),
            metrics_json: r#"{"power_on_hours":2000}"#.to_string(),
        };
        let s2 = broomie_storage::SmartHistorySampleRecord {
            id: Some(2),
            device_id: "/dev/nvme0n1".to_string(),
            model: "WD_BLACK SN850X".to_string(),
            serial: "WDS200T2X0E-001".to_string(),
            sampled_at_ms: t0 + 90 * day_ms,
            temp_c: Some(46),
            wear_pct: Some(14),
            tbw_bytes: Some(50_000_000_000_000),
            reallocated_sectors: Some(1),
            pending_sectors: Some(0),
            health_grade: "Healthy".to_string(),
            metrics_json: r#"{"power_on_hours":4160}"#.to_string(),
        };
        let vel = compute_smart_degradation_velocity(&[s2, s1]).expect("velocity");
        assert_eq!(vel.sample_count, 2);
        assert!((vel.span_days - 90.0).abs() < 0.01);
        assert_eq!(vel.max_temp_c, Some(46));
        assert!(
            vel.wear_velocity_pct_per_30d
                .is_some_and(|v| (v - 3.0).abs() < 0.01)
        );
        assert!(
            vel.tbw_velocity_tb_per_30d
                .is_some_and(|v| (v - 10.0).abs() < 0.01)
        );
        assert_eq!(vel.reallocated_delta, 1);
        // Remaining 86% at 0.1%/day -> 860 days.
        assert_eq!(vel.estimated_remaining_days, Some(860));
    }

    #[test]
    fn smartctl_cache_does_not_poison_on_zero_or_short_timeout() {
        use std::time::{Duration, Instant};

        assert!(!should_cache_smartctl_result(
            None,
            Duration::from_millis(50),
            Duration::from_millis(1)
        ));
        assert!(!should_cache_smartctl_result(
            None,
            HARDWARE_CMD_TIMEOUT,
            HARDWARE_CMD_TIMEOUT
        ));
        assert!(should_cache_smartctl_result(
            None,
            HARDWARE_CMD_TIMEOUT,
            Duration::from_millis(5)
        ));
        assert!(should_cache_smartctl_result(
            Some("ok"),
            Duration::from_millis(50),
            Duration::from_millis(5)
        ));

        let unique_zero = ["--broomie-test-zero-timeout-no-poison"];
        let zero_key: Vec<String> = unique_zero.iter().map(|s| (*s).to_string()).collect();
        assert_eq!(cached_smartctl_command(&unique_zero, Duration::ZERO), None);
        {
            let guard = smartctl_raw_cache().lock().expect("cache lock");
            assert!(
                guard.get(&zero_key, Instant::now()).is_none(),
                "zero timeout must not insert into global smartctl cache"
            );
        }

        let unique_short = ["--broomie-test-short-timeout-no-poison"];
        let short_key: Vec<String> = unique_short.iter().map(|s| (*s).to_string()).collect();
        let _ = cached_smartctl_command(&unique_short, Duration::from_millis(50));
        {
            let guard = smartctl_raw_cache().lock().expect("cache lock");
            assert!(
                guard.get(&short_key, Instant::now()).is_none(),
                "short timeout None result must not poison global smartctl cache"
            );
        }
    }
}
