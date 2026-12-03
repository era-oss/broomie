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
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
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
    if let Some(wear) = report.wear_percent
        && wear >= 85
    {
        warning_reasons.push(format!("SSD wear level elevated ({wear}% >= 85%)"));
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

    let scan_raw = run_command_bounded(
        "smartctl",
        &["--scan-open", "-j"],
        rem.min(HARDWARE_CMD_TIMEOUT),
        MAX_CMD_OUTPUT_BYTES,
    )
    .or_else(|| {
        let rem2 = deadline.saturating_duration_since(Instant::now());
        if rem2.is_zero() {
            return None;
        }
        run_command_bounded(
            "smartctl",
            &["--scan", "-j"],
            rem2.min(HARDWARE_CMD_TIMEOUT),
            MAX_CMD_OUTPUT_BYTES,
        )
    });

    let Some(scan_json) = scan_raw else {
        return reports;
    };

    for dev_name in parse_smartctl_scan_devices(&scan_json, max_devices) {
        let rem = deadline.saturating_duration_since(Instant::now());
        if rem.is_zero() {
            break;
        }
        if let Some(out) = run_command_bounded(
            "smartctl",
            &["-j", "-H", "-A", &dev_name],
            rem.min(HARDWARE_CMD_TIMEOUT),
            MAX_CMD_OUTPUT_BYTES,
        ) && let Some(report) = parse_smartctl_predictive_json(&dev_name, &out)
        {
            reports.push(report);
        }
    }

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
                    existing.temperature_c = Some(t);
                    grade_smart_report(existing, None);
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
        "  [PSCustomObject]@{ DeviceId=$_.DeviceId; FriendlyName=$_.FriendlyName; BusType=\"$($_.BusType)\"; HealthStatus=\"$($_.HealthStatus)\"; Wear=$rel.Wear; Temperature=$rel.Temperature; ReadErrorsUncorrected=$rel.ReadErrorsUncorrected; WriteErrorsUncorrected=$rel.WriteErrorsUncorrected }",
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
}
