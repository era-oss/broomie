#[cfg(any(target_os = "linux", test))]
use std::io::Read;
use std::path::{Component, Path, PathBuf};

use crate::protocol::{
    HelperRejectCode, MAX_LOCK_TARGET_PATHS, PrivilegedSensorReading, SensorKind,
};

/// Maximum bytes read from a single Linux sysfs sensor attribute file (4 KiB).
pub const MAX_SENSOR_READ_BYTES: usize = 4096;

/// Validates explicit sensor device paths with OS-specific fail-closed allowlists:
/// - Linux: ONLY regular sysfs sensor attribute files under `/sys/class/hwmon/`,
///   `/sys/class/thermal/`, or `/sys/devices/.../hwmon/`.
/// - macOS: ONLY `/AppleSMC`, `/AppleSMC/<4-char T/F/V/P key>`, `/IOHID`, or `/IOHID/<idx>`.
/// - Windows: ONLY `\\.\PhysicalDrive<0..=15>` or `root\WMI:MSAcpi_ThermalZoneTemperature[:<inst>]`.
pub fn validate_sensor_device_paths(
    device_paths: &[PathBuf],
) -> Result<Vec<PathBuf>, (HelperRejectCode, String)> {
    if device_paths.len() > MAX_LOCK_TARGET_PATHS {
        return Err((
            HelperRejectCode::BoundsExceeded,
            format!(
                "device_paths length {} exceeds maximum {MAX_LOCK_TARGET_PATHS}",
                device_paths.len()
            ),
        ));
    }

    let mut out = Vec::with_capacity(device_paths.len());
    for raw in device_paths {
        #[cfg(target_os = "linux")]
        {
            out.push(validate_linux_sensor_device_path(raw)?);
        }
        #[cfg(target_os = "macos")]
        {
            out.push(validate_macos_sensor_device_path(raw)?);
        }
        #[cfg(target_os = "windows")]
        {
            out.push(validate_windows_sensor_device_path(raw)?);
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
        {
            return Err((
                HelperRejectCode::InvalidPath,
                format!(
                    "explicit sensor device path {} is unsupported on this OS",
                    raw.display()
                ),
            ));
        }
    }
    Ok(out)
}

#[cfg(target_os = "linux")]
fn validate_linux_sensor_device_path(raw: &Path) -> Result<PathBuf, (HelperRejectCode, String)> {
    let s = raw.to_string_lossy();
    if s.is_empty() || s.contains('\0') {
        return Err((
            HelperRejectCode::InvalidPath,
            "sensor device path must not be empty or contain NUL".to_string(),
        ));
    }
    if !raw.is_absolute() {
        return Err((
            HelperRejectCode::InvalidPath,
            format!("sensor device path must be absolute: {}", raw.display()),
        ));
    }
    if raw.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err((
            HelperRejectCode::InvalidPath,
            format!(
                "sensor device path must not contain '..': {}",
                raw.display()
            ),
        ));
    }
    if !raw.starts_with("/sys/class/hwmon")
        && !raw.starts_with("/sys/class/thermal")
        && !raw.starts_with("/sys/devices")
    {
        return Err((
            HelperRejectCode::InvalidPath,
            format!(
                "sensor device path {} is outside allowed sysfs sensor roots",
                raw.display()
            ),
        ));
    }
    let canonical = std::fs::canonicalize(raw).map_err(|err| {
        (
            HelperRejectCode::InvalidPath,
            format!("cannot canonicalize sensor device {}: {err}", raw.display()),
        )
    })?;
    validate_canonical_sensor_subpath(&canonical)?;
    let meta = std::fs::symlink_metadata(&canonical).map_err(|err| {
        (
            HelperRejectCode::InvalidPath,
            format!("cannot stat sensor device {}: {err}", canonical.display()),
        )
    })?;
    if !meta.file_type().is_file() {
        return Err((
            HelperRejectCode::InvalidPath,
            format!(
                "sensor device path {} must be a regular sysfs attribute file",
                canonical.display()
            ),
        ));
    }
    Ok(canonical)
}

/// Validates a macOS sensor identifier path, allowing ONLY `/AppleSMC`, `/AppleSMC/<key>`
/// (4-byte ASCII sensor key starting with `T`, `F`, `V`, or `P`), `/IOHID`, or `/IOHID/<idx>`.
pub fn validate_macos_sensor_device_path(
    raw: &Path,
) -> Result<PathBuf, (HelperRejectCode, String)> {
    let s = raw.to_string_lossy();
    if s.is_empty() || s.contains('\0') || s.contains('\\') {
        return Err((
            HelperRejectCode::InvalidPath,
            "macOS sensor device path must not be empty or contain NUL/backslash".to_string(),
        ));
    }
    if raw.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err((
            HelperRejectCode::InvalidPath,
            format!(
                "macOS sensor device path must not contain '..': {}",
                raw.display()
            ),
        ));
    }

    let trimmed = s.as_ref();
    if trimmed == "/AppleSMC" || trimmed == "/IOHID" {
        return Ok(PathBuf::from(trimmed));
    }
    if let Some(key) = trimmed.strip_prefix("/AppleSMC/") {
        let bytes = key.as_bytes();
        if bytes.len() == 4
            && matches!(bytes[0], b'T' | b'F' | b'V' | b'P')
            && bytes.iter().all(|b| b.is_ascii_alphanumeric())
        {
            return Ok(PathBuf::from(trimmed));
        }
    }
    if let Some(idx) = trimmed.strip_prefix("/IOHID/")
        && !idx.is_empty()
        && idx.len() <= 4
        && idx.bytes().all(|b| b.is_ascii_digit())
    {
        return Ok(PathBuf::from(trimmed));
    }

    Err((
        HelperRejectCode::InvalidPath,
        format!(
            "macOS sensor device path {} is outside allowed /AppleSMC and /IOHID roots",
            raw.display()
        ),
    ))
}

/// Validates a Windows sensor identifier path, allowing ONLY `\\.\PhysicalDrive<0..=15>` or
/// `root\WMI:MSAcpi_ThermalZoneTemperature` (with optional safe `:<instance>` suffix).
pub fn validate_windows_sensor_device_path(
    raw: &Path,
) -> Result<PathBuf, (HelperRejectCode, String)> {
    let s = raw.to_string_lossy();
    if s.is_empty() || s.contains('\0') || s.contains("..") {
        return Err((
            HelperRejectCode::InvalidPath,
            "Windows sensor device path must not be empty or contain NUL/'..'".to_string(),
        ));
    }
    let trimmed = s.as_ref();

    // 1. Allow `\\.\PhysicalDrive<0..=15>` (case-insensitive prefix).
    if trimmed.len() > r"\\.\PhysicalDrive".len()
        && trimmed[..r"\\.\PhysicalDrive".len()].eq_ignore_ascii_case(r"\\.\PhysicalDrive")
    {
        let idx_str = &trimmed[r"\\.\PhysicalDrive".len()..];
        if !idx_str.is_empty()
            && idx_str.len() <= 2
            && idx_str.bytes().all(|b| b.is_ascii_digit())
            && let Ok(idx) = idx_str.parse::<u32>()
            && idx < 16
        {
            return Ok(PathBuf::from(format!(r"\\.\PhysicalDrive{idx}")));
        }
    }

    // 2. Allow `root\WMI:MSAcpi_ThermalZoneTemperature` or `...:<instance>`.
    const WMI_PREFIX: &str = r"root\WMI:MSAcpi_ThermalZoneTemperature";
    if trimmed.eq_ignore_ascii_case(WMI_PREFIX) {
        return Ok(PathBuf::from(WMI_PREFIX));
    }
    if trimmed.len() > WMI_PREFIX.len() + 1
        && trimmed[..WMI_PREFIX.len()].eq_ignore_ascii_case(WMI_PREFIX)
        && trimmed.as_bytes()[WMI_PREFIX.len()] == b':'
    {
        let instance = &trimmed[WMI_PREFIX.len() + 1..];
        if !instance.is_empty()
            && instance.len() <= 128
            && instance.bytes().all(|b| {
                b.is_ascii_alphanumeric()
                    || matches!(b, b'_' | b'-' | b'\\' | b'.' | b' ' | b'(' | b')')
            })
        {
            return Ok(PathBuf::from(format!("{WMI_PREFIX}:{instance}")));
        }
    }

    Err((
        HelperRejectCode::InvalidPath,
        format!(
            "Windows sensor device path {} is outside allowed PhysicalDrive/WMI sensor roots",
            raw.display()
        ),
    ))
}

/// Filters collected sensor readings to match explicitly requested validated paths
/// (returning all readings when `validated_paths` is empty).
pub fn filter_readings_by_validated_paths(
    readings: Vec<PrivilegedSensorReading>,
    validated_paths: &[PathBuf],
) -> Vec<PrivilegedSensorReading> {
    if validated_paths.is_empty() {
        return readings;
    }
    let filters: Vec<String> = validated_paths
        .iter()
        .map(|p| p.to_string_lossy().to_ascii_lowercase())
        .collect();
    readings
        .into_iter()
        .filter(|r| {
            let dev = r.device_path.to_string_lossy().to_ascii_lowercase();
            filters.iter().any(|f| {
                dev == *f
                    || dev
                        .strip_prefix(f.as_str())
                        .is_some_and(|rest| rest.starts_with('/') || rest.starts_with(':'))
            })
        })
        .collect()
}

/// Validates that a canonical sysfs path points to an allowed hwmon or thermal attribute file
/// (`temp*_input`, `fan*_input`, `in*_input`, `power*_input`, etc.) and never raw PCI MMIO or `/dev/*`.
pub fn validate_canonical_sensor_subpath(
    canonical: &Path,
) -> Result<(), (HelperRejectCode, String)> {
    let Some(file_name) = canonical.file_name().and_then(|n| n.to_str()) else {
        return Err((
            HelperRejectCode::InvalidPath,
            format!("invalid sensor filename: {}", canonical.display()),
        ));
    };
    let Some(parent) = canonical.parent() else {
        return Err((
            HelperRejectCode::InvalidPath,
            format!(
                "sensor path missing parent directory: {}",
                canonical.display()
            ),
        ));
    };
    let parent_name = parent.file_name().and_then(|n| n.to_str()).unwrap_or("");

    let is_hwmon_class = canonical.starts_with("/sys/class/hwmon")
        && is_numbered_prefix(parent_name, "hwmon")
        && parent.parent() == Some(Path::new("/sys/class/hwmon"));
    let is_hwmon_device =
        canonical.starts_with("/sys/devices") && is_numbered_prefix(parent_name, "hwmon");
    if (is_hwmon_class || is_hwmon_device) && is_allowed_hwmon_attr_filename(file_name) {
        return Ok(());
    }

    let is_thermal_zone = (canonical.starts_with("/sys/class/thermal")
        || canonical.starts_with("/sys/devices/virtual/thermal"))
        && is_numbered_prefix(parent_name, "thermal_zone")
        && file_name == "temp";
    if is_thermal_zone {
        return Ok(());
    }

    Err((
        HelperRejectCode::InvalidPath,
        format!(
            "sensor path {} is not an allowed hwmon/thermal attribute file",
            canonical.display()
        ),
    ))
}

fn is_numbered_prefix(name: &str, prefix: &str) -> bool {
    name.strip_prefix(prefix)
        .is_some_and(|rest| !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit()))
}

fn is_allowed_hwmon_attr_filename(name: &str) -> bool {
    const STANDARD_INPUT_PREFIXES: &[&str] = &[
        "temp", "fan", "in", "power", "curr", "energy", "freq", "humidity",
    ];
    if let Some(stem) = name.strip_suffix("_input") {
        return STANDARD_INPUT_PREFIXES
            .iter()
            .any(|prefix| is_numbered_prefix(stem, prefix));
    }
    if let Some(stem) = name.strip_suffix("_average") {
        return is_numbered_prefix(stem, "power");
    }
    false
}

#[cfg(any(target_os = "linux", test))]
fn read_bounded_sysfs_string(path: &Path) -> std::io::Result<String> {
    let link_meta = std::fs::symlink_metadata(path)?;
    if !link_meta.file_type().is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "sysfs sensor attribute must be a regular non-symlink file",
        ));
    }
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NONBLOCK);
    }
    let file = opts.open(path)?;
    let fd_meta = file.metadata()?;
    if !fd_meta.file_type().is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "opened sysfs sensor node is not a regular file",
        ));
    }
    let mut buf = Vec::with_capacity(256);
    file.take((MAX_SENSOR_READ_BYTES + 1) as u64)
        .read_to_end(&mut buf)?;
    if buf.len() > MAX_SENSOR_READ_BYTES {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("sysfs sensor output exceeded {MAX_SENSOR_READ_BYTES} bytes"),
        ));
    }
    String::from_utf8(buf).map_err(|err| std::io::Error::new(std::io::ErrorKind::InvalidData, err))
}

/// Target plan derived from validated macOS sensor device paths.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MacosSensorPlan {
    pub query_all_smc: bool,
    pub smc_keys: Vec<[u8; 4]>,
    pub query_all_iohid: bool,
    pub iohid_indices: Vec<i64>,
}

/// Computes which AppleSMC keys and IOHID indices need to be probed for `validated_paths`.
pub fn plan_macos_sensor_targets(validated_paths: &[PathBuf]) -> MacosSensorPlan {
    if validated_paths.is_empty() {
        return MacosSensorPlan {
            query_all_smc: true,
            smc_keys: Vec::new(),
            query_all_iohid: true,
            iohid_indices: Vec::new(),
        };
    }
    let mut plan = MacosSensorPlan::default();
    for path in validated_paths {
        let s = path.to_string_lossy();
        if s.eq_ignore_ascii_case("/AppleSMC") {
            plan.query_all_smc = true;
            plan.smc_keys.clear();
        } else if let Some(rest) = s
            .strip_prefix("/AppleSMC/")
            .or_else(|| s.strip_prefix("/applesmc/"))
        {
            if !plan.query_all_smc && rest.len() == 4 {
                let bytes = rest.as_bytes();
                let key = [bytes[0], bytes[1], bytes[2], bytes[3]];
                if !plan.smc_keys.contains(&key) {
                    plan.smc_keys.push(key);
                }
            }
        } else if s.eq_ignore_ascii_case("/IOHID") {
            plan.query_all_iohid = true;
            plan.iohid_indices.clear();
        } else if let Some(rest) = s
            .strip_prefix("/IOHID/")
            .or_else(|| s.strip_prefix("/iohid/"))
            && !plan.query_all_iohid
            && let Ok(idx) = rest.parse::<i64>()
            && !plan.iohid_indices.contains(&idx)
        {
            plan.iohid_indices.push(idx);
        }
    }
    plan
}

/// Target plan derived from validated Windows sensor device paths.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WindowsSensorPlan {
    pub drive_indices: Vec<u32>,
    pub query_wmi: bool,
}

/// Computes which `\\.\PhysicalDriveN` handles and whether WMI ACPI thermal zones should be probed.
pub fn plan_windows_sensor_targets(validated_paths: &[PathBuf]) -> WindowsSensorPlan {
    if validated_paths.is_empty() {
        return WindowsSensorPlan {
            drive_indices: (0..16u32).collect(),
            query_wmi: true,
        };
    }
    let mut plan = WindowsSensorPlan::default();
    for path in validated_paths {
        let s = path.to_string_lossy();
        let lower = s.to_ascii_lowercase();
        if let Some(rest) = lower.strip_prefix(r"\\.\physicaldrive") {
            if let Ok(idx) = rest.parse::<u32>()
                && idx < 16
                && !plan.drive_indices.contains(&idx)
            {
                plan.drive_indices.push(idx);
            }
        } else if lower.starts_with(r"root\wmi:msacpi_thermalzonetemperature") {
            plan.query_wmi = true;
        }
    }
    plan
}

/// Performs read-only sensor inspection across Linux hwmon/thermal/NVMe, macOS IOKit/AppleSMC,
/// or Windows storage/NVMe/WMI thermal interfaces, returning bounded [`PrivilegedSensorReading`]s.
pub fn read_privileged_sensors(
    device_paths: &[PathBuf],
) -> Result<Vec<PrivilegedSensorReading>, (HelperRejectCode, String)> {
    let validated = validate_sensor_device_paths(device_paths)?;

    #[cfg(target_os = "linux")]
    {
        Ok(linux_native::read_linux_sensors(&validated))
    }

    #[cfg(target_os = "macos")]
    {
        Ok(filter_readings_by_validated_paths(
            macos_native::read_macos_sensors(&validated),
            &validated,
        ))
    }

    #[cfg(target_os = "windows")]
    {
        Ok(filter_readings_by_validated_paths(
            windows_native::read_windows_sensors(&validated),
            &validated,
        ))
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        let _ = validated;
        Ok(Vec::new())
    }
}

/// Parses a millidegree Celsius string (e.g. `"45250"` -> `45.25`).
pub fn parse_millidegree_celsius(raw: &str) -> Option<f64> {
    let milli: f64 = raw.trim().parse().ok()?;
    milli.is_finite().then_some(milli / 1000.0)
}

/// Parses a Linux hwmon `in*_input` millivolt integer/float string (e.g. `"1205"` -> `1205.0`).
pub fn parse_millivolts(raw: &str) -> Option<f64> {
    let mv: f64 = raw.trim().parse().ok()?;
    mv.is_finite().then_some(mv)
}

/// Parses a Linux hwmon `power*_input`/`power*_average` microwatt string into Watts (`15_500_000` -> `15.5`).
pub fn parse_microwatts_to_watts(raw: &str) -> Option<f64> {
    let uw: f64 = raw.trim().parse().ok()?;
    uw.is_finite().then_some(uw / 1_000_000.0)
}

/// Extracts the hwmon stem (`"temp1"`, `"in0"`, `"power1"`, `"fan2"`) from an attribute filename.
pub fn hwmon_sensor_stem(file_name: &str) -> Option<&str> {
    file_name
        .strip_suffix("_input")
        .or_else(|| file_name.strip_suffix("_average"))
}

/// Classifies and converts a single Linux hwmon sensor attribute into a normalized [`PrivilegedSensorReading`].
pub fn classify_hwmon_sensor_reading(
    chip_name: &str,
    file_path: &Path,
    file_name: &str,
    sensor_label: Option<&str>,
    raw: &str,
) -> Option<PrivilegedSensorReading> {
    let stem = hwmon_sensor_stem(file_name)?;
    let chip = chip_name.trim();
    let chip_prefix = if chip.is_empty() { "hwmon" } else { chip };
    let label_suffix = sensor_label
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(stem);
    let label = format!("{chip_prefix}: {label_suffix}");

    if file_name.starts_with("temp") && file_name.ends_with("_input") {
        let celsius = parse_millidegree_celsius(raw)?;
        let kind = if chip_prefix.to_ascii_lowercase().contains("nvme") {
            SensorKind::NvmeTemperatureCelsius
        } else {
            SensorKind::ThermalCelsius
        };
        return Some(PrivilegedSensorReading {
            device_path: file_path.to_path_buf(),
            label,
            kind,
            value: celsius,
            unit: "C".to_string(),
        });
    }

    if file_name.starts_with("fan") && file_name.ends_with("_input") {
        let rpm: f64 = raw.trim().parse().ok()?;
        return rpm.is_finite().then(|| PrivilegedSensorReading {
            device_path: file_path.to_path_buf(),
            label,
            kind: SensorKind::FanRpm,
            value: rpm,
            unit: "RPM".to_string(),
        });
    }

    if file_name.starts_with("in") && file_name.ends_with("_input") {
        let mv = parse_millivolts(raw)?;
        return Some(PrivilegedSensorReading {
            device_path: file_path.to_path_buf(),
            label,
            kind: SensorKind::VoltageMillivolts,
            value: mv,
            unit: "mV".to_string(),
        });
    }

    if file_name.starts_with("power")
        && (file_name.ends_with("_input") || file_name.ends_with("_average"))
    {
        let watts = parse_microwatts_to_watts(raw)?;
        return Some(PrivilegedSensorReading {
            device_path: file_path.to_path_buf(),
            label,
            kind: SensorKind::PowerWatts,
            value: watts,
            unit: "W".to_string(),
        });
    }

    None
}

/// Parses a standard 512-byte NVMe SMART / Health Information Log (Log Identifier `0x02`, NVMe
/// Spec §5.14.1.2) into temperature (optional), power cycles, and media error readings.
pub fn parse_nvme_health_log_bytes(
    device_path: &Path,
    label_prefix: &str,
    log: &[u8],
    include_temp: bool,
    out: &mut Vec<PrivilegedSensorReading>,
) {
    if log.len() < 192 {
        return;
    }

    if include_temp {
        let kelvin = u16::from_le_bytes([log[1], log[2]]);
        if (200..=500).contains(&kelvin) {
            let celsius = f64::from(kelvin) - 273.15;
            out.push(PrivilegedSensorReading {
                device_path: device_path.to_path_buf(),
                label: format!("{label_prefix}: Composite Temperature"),
                kind: SensorKind::NvmeTemperatureCelsius,
                value: (celsius * 100.0).round() / 100.0,
                unit: "C".to_string(),
            });
        }
    }

    if out.len() >= MAX_LOCK_TARGET_PATHS {
        return;
    }

    if let Some(cycle_bytes) = log.get(112..128)
        && let Ok(arr) = <[u8; 16]>::try_from(cycle_bytes)
    {
        let power_cycles = u128::from_le_bytes(arr);
        out.push(PrivilegedSensorReading {
            device_path: device_path.to_path_buf(),
            label: format!("{label_prefix}: Power Cycles"),
            kind: SensorKind::NvmePowerCycles,
            value: power_cycles as f64,
            unit: "count".to_string(),
        });
    }

    if out.len() >= MAX_LOCK_TARGET_PATHS {
        return;
    }

    if let Some(media_bytes) = log.get(160..176)
        && let Ok(arr) = <[u8; 16]>::try_from(media_bytes)
    {
        let media_errors = u128::from_le_bytes(arr);
        out.push(PrivilegedSensorReading {
            device_path: device_path.to_path_buf(),
            label: format!("{label_prefix}: Media and Data Integrity Errors"),
            kind: SensorKind::NvmeMediaErrors,
            value: media_errors as f64,
            unit: "count".to_string(),
        });
    }
}

/// Decodes an AppleSMC `sp78` (signed 7.8 fixed-point big-endian) value into `f64` (e.g., Celsius).
pub fn decode_smc_sp78(bytes: [u8; 2]) -> f64 {
    f64::from(i16::from_be_bytes(bytes)) / 256.0
}

/// Decodes an AppleSMC `fpe2` (unsigned 14.2 fixed-point big-endian) value into `f64` (e.g., fan RPM).
pub fn decode_smc_fpe2(bytes: [u8; 2]) -> f64 {
    f64::from(u16::from_be_bytes(bytes)) / 4.0
}

/// Decodes an AppleSMC `flt ` (IEEE-754 little-endian `f32`) value into `f64`.
pub fn decode_smc_flt(bytes: [u8; 4]) -> Option<f64> {
    let v = f64::from(f32::from_le_bytes(bytes));
    v.is_finite().then_some(v)
}

/// Decodes an AppleSMC typed payload (`sp78`, `fpe2`, `flt `, `fp88`, `ui16`, `ui32`, `sp4b`, etc.).
pub fn decode_smc_value(data_type: [u8; 4], bytes: &[u8]) -> Option<f64> {
    match &data_type {
        b"sp78" if bytes.len() >= 2 => Some(decode_smc_sp78([bytes[0], bytes[1]])),
        b"sp4b" if bytes.len() >= 2 => {
            Some(f64::from(i16::from_be_bytes([bytes[0], bytes[1]])) / 2048.0)
        }
        b"sp5a" if bytes.len() >= 2 => {
            Some(f64::from(i16::from_be_bytes([bytes[0], bytes[1]])) / 1024.0)
        }
        b"sp69" if bytes.len() >= 2 => {
            Some(f64::from(i16::from_be_bytes([bytes[0], bytes[1]])) / 512.0)
        }
        b"sp96" if bytes.len() >= 2 => {
            Some(f64::from(i16::from_be_bytes([bytes[0], bytes[1]])) / 64.0)
        }
        b"fpe2" if bytes.len() >= 2 => Some(decode_smc_fpe2([bytes[0], bytes[1]])),
        b"fp88" if bytes.len() >= 2 => {
            Some(f64::from(u16::from_be_bytes([bytes[0], bytes[1]])) / 256.0)
        }
        b"flt " if bytes.len() >= 4 => decode_smc_flt([bytes[0], bytes[1], bytes[2], bytes[3]]),
        b"ui8 " if !bytes.is_empty() => Some(f64::from(bytes[0])),
        b"ui16" if bytes.len() >= 2 => Some(f64::from(u16::from_be_bytes([bytes[0], bytes[1]]))),
        b"ui32" if bytes.len() >= 4 => Some(f64::from(u32::from_be_bytes([
            bytes[0], bytes[1], bytes[2], bytes[3],
        ]))),
        _ => None,
    }
}

/// Maps a validated 4-character AppleSMC key and decoded value into [`PrivilegedSensorReading`].
pub fn map_macos_smc_key_to_sensor(
    key: [u8; 4],
    data_type: [u8; 4],
    raw: &[u8],
) -> Option<PrivilegedSensorReading> {
    if !key.iter().all(|b| b.is_ascii_graphic()) {
        return None;
    }
    let val = decode_smc_value(data_type, raw)?;
    if !val.is_finite() {
        return None;
    }
    let key_str = std::str::from_utf8(&key).ok()?;
    let device_path = PathBuf::from(format!("/AppleSMC/{key_str}"));

    match key[0] {
        b'T' if (-40.0..=150.0).contains(&val) && val.abs() > 0.01 => {
            let kind = if matches!(key[1], b'H' | b'N') {
                SensorKind::NvmeTemperatureCelsius
            } else {
                SensorKind::ThermalCelsius
            };
            Some(PrivilegedSensorReading {
                device_path,
                label: format!("AppleSMC: {key_str}"),
                kind,
                value: (val * 100.0).round() / 100.0,
                unit: "C".to_string(),
            })
        }
        b'F' if key.ends_with(b"Ac") && (0.0..=20_000.0).contains(&val) => {
            Some(PrivilegedSensorReading {
                device_path,
                label: format!("AppleSMC: {key_str}"),
                kind: SensorKind::FanRpm,
                value: (val * 10.0).round() / 10.0,
                unit: "RPM".to_string(),
            })
        }
        b'V' if (0.05..=50.0).contains(&val) => Some(PrivilegedSensorReading {
            device_path,
            label: format!("AppleSMC: {key_str}"),
            kind: SensorKind::VoltageMillivolts,
            value: (val * 1000.0 * 10.0).round() / 10.0,
            unit: "mV".to_string(),
        }),
        b'P' if (0.01..=1_000.0).contains(&val) => Some(PrivilegedSensorReading {
            device_path,
            label: format!("AppleSMC: {key_str}"),
            kind: SensorKind::PowerWatts,
            value: (val * 100.0).round() / 100.0,
            unit: "W".to_string(),
        }),
        _ => None,
    }
}

/// Converts a Windows WMI `MSAcpi_ThermalZoneTemperature.CurrentTemperature` value (tenths of a
/// Kelvin) into Celsius, rejecting out-of-range sentinel readings outside `-40°C..=150°C`.
pub fn parse_wmi_decikelvin_celsius(decikelvins: i64) -> Option<f64> {
    if !(2331..=4231).contains(&decikelvins) {
        return None;
    }
    let celsius = (decikelvins as f64 / 10.0) - 273.15;
    Some((celsius * 100.0).round() / 100.0)
}

/// Decodes a Windows `STORAGE_PROTOCOL_DATA_DESCRIPTOR` buffer returned by
/// `IOCTL_STORAGE_QUERY_PROPERTY` (`StorageDeviceProtocolSpecificProperty`) for NVMe Log Page `0x02`.
pub fn parse_windows_nvme_protocol_descriptor(
    buf: &[u8],
    drive_path: &Path,
    label_prefix: &str,
    include_temp: bool,
    out: &mut Vec<PrivilegedSensorReading>,
) -> bool {
    // STORAGE_PROTOCOL_DATA_DESCRIPTOR layout:
    // 0..4 Version (u32), 4..8 Size (u32), 8..48 STORAGE_PROTOCOL_SPECIFIC_DATA:
    //   8..12  ProtocolType (3 = NVMe)
    //   12..16 DataType (2 = LogPage)
    //   16..20 ProtocolDataRequestValue (2 = SMART/Health)
    //   20..24 ProtocolDataRequestSubValue
    //   24..28 ProtocolDataOffset (relative to byte offset 8, start of ProtocolSpecificData)
    //   28..32 ProtocolDataLength
    if buf.len() < 48 {
        return false;
    }
    let protocol_type = u32::from_le_bytes([buf[8], buf[9], buf[10], buf[11]]);
    let data_type = u32::from_le_bytes([buf[12], buf[13], buf[14], buf[15]]);
    let req_val = u32::from_le_bytes([buf[16], buf[17], buf[18], buf[19]]);
    let rel_offset = u32::from_le_bytes([buf[24], buf[25], buf[26], buf[27]]) as usize;
    let data_len = u32::from_le_bytes([buf[28], buf[29], buf[30], buf[31]]) as usize;

    if protocol_type != 3 || data_type != 2 || req_val != 2 {
        return false;
    }
    let Some(abs_start) = 8usize.checked_add(rel_offset) else {
        return false;
    };
    let Some(abs_end) = abs_start.checked_add(data_len) else {
        return false;
    };
    let Some(log_slice) = buf.get(abs_start..abs_end) else {
        return false;
    };

    let before = out.len();
    parse_nvme_health_log_bytes(drive_path, label_prefix, log_slice, include_temp, out);
    out.len() > before
}

/// Decodes a Windows `STORAGE_TEMPERATURE_DATA_DESCRIPTOR` buffer into Celsius sensor readings.
pub fn parse_windows_storage_temperature_descriptor(
    buf: &[u8],
    drive_path: &Path,
    label_prefix: &str,
    is_nvme: bool,
    out: &mut Vec<PrivilegedSensorReading>,
) {
    // STORAGE_TEMPERATURE_DATA_DESCRIPTOR layout:
    // 0..4 Version (u32), 4..8 Size (u32), 8..10 CriticalTemp (i16), 10..12 WarningTemp (i16),
    // 12..14 InfoCount (u16), 14..16 Reserved0, 16..24 Reserved1, 24.. TemperatureInfo[InfoCount]
    // Each STORAGE_TEMPERATURE_INFO is 16 bytes: 0..2 Index (u16), 2..4 Temperature (i16 C).
    if buf.len() < 24 {
        return;
    }
    let info_count = u16::from_le_bytes([buf[12], buf[13]]) as usize;
    let kind = if is_nvme {
        SensorKind::NvmeTemperatureCelsius
    } else {
        SensorKind::ThermalCelsius
    };
    for idx in 0..info_count.min(16) {
        let Some(entry_start) = 24usize.checked_add(idx * 16) else {
            break;
        };
        let Some(entry) = buf.get(entry_start..entry_start + 16) else {
            break;
        };
        let sensor_idx = u16::from_le_bytes([entry[0], entry[1]]);
        let temp_c = i16::from_le_bytes([entry[2], entry[3]]);
        if (-40..=150).contains(&temp_c) && temp_c != 0 {
            out.push(PrivilegedSensorReading {
                device_path: drive_path.to_path_buf(),
                label: format!("{label_prefix}: Temp {sensor_idx}"),
                kind,
                value: f64::from(temp_c),
                unit: "C".to_string(),
            });
        }
        if out.len() >= MAX_LOCK_TARGET_PATHS {
            break;
        }
    }
}

#[cfg(target_os = "linux")]
mod linux_native {
    use std::collections::HashSet;
    use std::os::unix::fs::{FileTypeExt, OpenOptionsExt};
    use std::os::unix::io::AsRawFd;
    use std::path::{Path, PathBuf};

    use super::{
        MAX_LOCK_TARGET_PATHS, PrivilegedSensorReading, SensorKind, classify_hwmon_sensor_reading,
        parse_millidegree_celsius, parse_nvme_health_log_bytes, read_bounded_sysfs_string,
    };

    /// Matches `/usr/include/linux/nvme_ioctl.h`: `_IOWR('N', 0x41, struct nvme_passthru_cmd)`.
    const NVME_IOCTL_ADMIN_CMD: u64 = 0xC048_4E41;

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct NvmePassthruCmd {
        opcode: u8,
        flags: u8,
        rsvd1: u16,
        nsid: u32,
        cdw2: u32,
        cdw3: u32,
        metadata: u64,
        addr: u64,
        metadata_len: u32,
        data_len: u32,
        cdw10: u32,
        cdw11: u32,
        cdw12: u32,
        cdw13: u32,
        cdw14: u32,
        cdw15: u32,
        timeout_ms: u32,
        result: u32,
    }

    pub(super) fn read_linux_sensors(validated_paths: &[PathBuf]) -> Vec<PrivilegedSensorReading> {
        let mut readings = Vec::new();

        if validated_paths.is_empty() {
            let mut seen_hwmon_dirs = HashSet::new();
            collect_hwmon_readings(&mut seen_hwmon_dirs, &mut readings);
            collect_thermal_zone_readings(&mut readings);
            collect_nvme_readings(&mut seen_hwmon_dirs, &mut readings);
            return readings;
        }

        for dev in validated_paths {
            let Some(file_name) = dev.file_name().map(|n| n.to_string_lossy().into_owned()) else {
                continue;
            };
            let Ok(raw) = read_bounded_sysfs_string(dev) else {
                continue;
            };
            let parent = dev.parent();
            let chip_name = parent
                .and_then(|d| {
                    read_bounded_sysfs_string(&d.join("name"))
                        .ok()
                        .or_else(|| read_bounded_sysfs_string(&d.join("type")).ok())
                })
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "hwmon".to_string());

            if file_name == "temp" {
                if let Some(celsius) = parse_millidegree_celsius(&raw) {
                    readings.push(PrivilegedSensorReading {
                        device_path: dev.clone(),
                        label: chip_name,
                        kind: SensorKind::ThermalCelsius,
                        value: celsius,
                        unit: "C".to_string(),
                    });
                }
            } else {
                let sensor_label = parent
                    .and_then(|d| {
                        super::hwmon_sensor_stem(&file_name).map(|s| d.join(format!("{s}_label")))
                    })
                    .and_then(|p| read_bounded_sysfs_string(&p).ok());
                if let Some(reading) = classify_hwmon_sensor_reading(
                    &chip_name,
                    dev,
                    &file_name,
                    sensor_label.as_deref(),
                    &raw,
                ) {
                    readings.push(reading);
                }
            }

            if readings.len() >= MAX_LOCK_TARGET_PATHS {
                break;
            }
        }
        readings
    }

    fn collect_hwmon_readings(
        seen_hwmon_dirs: &mut HashSet<PathBuf>,
        out: &mut Vec<PrivilegedSensorReading>,
    ) {
        let Ok(entries) = std::fs::read_dir("/sys/class/hwmon") else {
            return;
        };
        for entry in entries.flatten() {
            read_hwmon_dir(&entry.path(), seen_hwmon_dirs, out);
            if out.len() >= MAX_LOCK_TARGET_PATHS {
                break;
            }
        }
    }

    fn collect_thermal_zone_readings(out: &mut Vec<PrivilegedSensorReading>) {
        let Ok(entries) = std::fs::read_dir("/sys/class/thermal") else {
            return;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let name = entry.file_name();
            if !name.to_string_lossy().starts_with("thermal_zone") {
                continue;
            }
            let temp_file = path.join("temp");
            let Ok(raw_temp) = read_bounded_sysfs_string(&temp_file) else {
                continue;
            };
            let Some(celsius) = parse_millidegree_celsius(&raw_temp) else {
                continue;
            };
            let label = read_bounded_sysfs_string(&path.join("type"))
                .map(|s| s.trim().to_string())
                .unwrap_or_else(|_| name.to_string_lossy().into_owned());
            out.push(PrivilegedSensorReading {
                device_path: temp_file,
                label,
                kind: SensorKind::ThermalCelsius,
                value: celsius,
                unit: "C".to_string(),
            });
            if out.len() >= MAX_LOCK_TARGET_PATHS {
                break;
            }
        }
    }

    fn read_hwmon_dir(
        dir: &Path,
        seen_hwmon_dirs: &mut HashSet<PathBuf>,
        out: &mut Vec<PrivilegedSensorReading>,
    ) -> bool {
        let canonical_dir = std::fs::canonicalize(dir).unwrap_or_else(|_| dir.to_path_buf());
        if !seen_hwmon_dirs.insert(canonical_dir) {
            return false;
        }
        let Ok(files) = std::fs::read_dir(dir) else {
            return false;
        };
        let chip_name = read_bounded_sysfs_string(&dir.join("name"))
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "hwmon".to_string());

        let mut added_nvme_temp = false;
        for entry in files.flatten() {
            let fname = entry.file_name();
            let name_str = fname.to_string_lossy();
            let Some(stem) = super::hwmon_sensor_stem(&name_str) else {
                continue;
            };
            let path = entry.path();
            let Ok(raw) = read_bounded_sysfs_string(&path) else {
                continue;
            };
            let sensor_label = read_bounded_sysfs_string(&dir.join(format!("{stem}_label"))).ok();
            if let Some(reading) = classify_hwmon_sensor_reading(
                &chip_name,
                &path,
                &name_str,
                sensor_label.as_deref(),
                &raw,
            ) {
                if reading.kind == SensorKind::NvmeTemperatureCelsius {
                    added_nvme_temp = true;
                }
                out.push(reading);
            }
            if out.len() >= MAX_LOCK_TARGET_PATHS {
                break;
            }
        }
        added_nvme_temp
    }

    fn collect_nvme_readings(
        seen_hwmon_dirs: &mut HashSet<PathBuf>,
        out: &mut Vec<PrivilegedSensorReading>,
    ) {
        let Ok(entries) = std::fs::read_dir("/sys/class/nvme") else {
            return;
        };
        for entry in entries.flatten() {
            if out.len() >= MAX_LOCK_TARGET_PATHS {
                break;
            }
            let ctrl_dir = entry.path();
            let ctrl_name = entry.file_name().to_string_lossy().into_owned();
            if !ctrl_name.starts_with("nvme") {
                continue;
            }
            let model = read_bounded_sysfs_string(&ctrl_dir.join("model"))
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty());
            let label_prefix = match model {
                Some(ref m) => format!("{ctrl_name} ({m})"),
                None => ctrl_name.clone(),
            };

            let mut had_hwmon_temp = false;
            for hwmon_parent in [
                ctrl_dir.join("hwmon"),
                ctrl_dir.join("device/hwmon"),
                ctrl_dir.clone(),
            ] {
                if let Ok(hwmon_entries) = std::fs::read_dir(&hwmon_parent) {
                    for hw_entry in hwmon_entries.flatten() {
                        let hw_name = hw_entry.file_name();
                        if hw_name.to_string_lossy().starts_with("hwmon")
                            && read_hwmon_dir(&hw_entry.path(), seen_hwmon_dirs, out)
                        {
                            had_hwmon_temp = true;
                        }
                    }
                }
            }

            let mut got_power_cycles = false;
            let mut got_media_errors = false;
            for (attr, kind) in [
                ("power_cycles", SensorKind::NvmePowerCycles),
                ("media_errors", SensorKind::NvmeMediaErrors),
            ] {
                let attr_path = ctrl_dir.join(attr);
                if let Ok(raw) = read_bounded_sysfs_string(&attr_path)
                    && let Ok(val) = raw.trim().parse::<u64>()
                {
                    let label_name = if attr == "power_cycles" {
                        got_power_cycles = true;
                        "Power Cycles"
                    } else {
                        got_media_errors = true;
                        "Media and Data Integrity Errors"
                    };
                    out.push(PrivilegedSensorReading {
                        device_path: attr_path,
                        label: format!("{label_prefix}: {label_name}"),
                        kind,
                        value: val as f64,
                        unit: "count".to_string(),
                    });
                }
            }

            if (!got_power_cycles || !got_media_errors) && out.len() < MAX_LOCK_TARGET_PATHS {
                let dev_node = PathBuf::from("/dev").join(&ctrl_name);
                probe_nvme_smart_ioctl(&dev_node, &label_prefix, !had_hwmon_temp, out);
            }
        }
    }

    fn probe_nvme_smart_ioctl(
        dev_node: &Path,
        label_prefix: &str,
        include_temp: bool,
        out: &mut Vec<PrivilegedSensorReading>,
    ) {
        let Ok(meta) = std::fs::symlink_metadata(dev_node) else {
            return;
        };
        if !meta.file_type().is_char_device() {
            return;
        }
        let Ok(file) = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NONBLOCK)
            .open(dev_node)
        else {
            return;
        };

        let mut log_buf = [0u8; 512];
        // NVMe Get Log Page (opcode 0x02), Broadcast NSID (0xFFFFFFFF),
        // CDW10 = ((512 / 4 - 1) << 16) | 0x02 (SMART / Health Information Log).
        let mut cmd = NvmePassthruCmd {
            opcode: 0x02,
            flags: 0,
            rsvd1: 0,
            nsid: 0xFFFF_FFFF,
            cdw2: 0,
            cdw3: 0,
            metadata: 0,
            addr: log_buf.as_mut_ptr() as u64,
            metadata_len: 0,
            data_len: 512,
            cdw10: (127_u32 << 16) | 0x02,
            cdw11: 0,
            cdw12: 0,
            cdw13: 0,
            cdw14: 0,
            cdw15: 0,
            timeout_ms: 1500,
            result: 0,
        };

        // SAFETY: `file` is a verified NVMe character controller node, `cmd` matches kernel
        // `struct nvme_passthru_cmd` (72 bytes), and `addr` points to 512 writable stack bytes.
        let rc = unsafe { libc::ioctl(file.as_raw_fd(), NVME_IOCTL_ADMIN_CMD as _, &mut cmd) };
        if rc == 0 {
            parse_nvme_health_log_bytes(dev_node, label_prefix, &log_buf, include_temp, out);
        }
    }
}

#[cfg(target_os = "macos")]
mod macos_native {
    use std::collections::HashSet;
    use std::ffi::{CStr, c_char, c_void};
    use std::path::PathBuf;
    use std::sync::OnceLock;

    use super::{
        MAX_LOCK_TARGET_PATHS, PrivilegedSensorReading, SensorKind, map_macos_smc_key_to_sensor,
    };

    const KERNEL_INDEX_SMC: u32 = 2;
    const SMC_CMD_READ_BYTES: u8 = 5;
    const SMC_CMD_READ_INDEX: u8 = 8;
    const SMC_CMD_READ_KEYINFO: u8 = 9;

    const K_CF_STRING_ENCODING_UTF8: u32 = 0x0800_0100;
    const K_CF_NUMBER_SINT64_TYPE: i32 = 4;
    const K_IOHID_EVENT_TYPE_TEMPERATURE: u32 = 15;
    const K_IOHID_EVENT_FIELD_TEMPERATURE_LEVEL: u32 = K_IOHID_EVENT_TYPE_TEMPERATURE << 16;

    type CFTypeRef = *const c_void;
    type CFDictionaryRef = *const c_void;
    type CFMutableDictionaryRef = *const c_void;
    type CFArrayRef = *const c_void;
    type CFStringRef = *const c_void;
    type CFIndex = isize;

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct SmcKeyDataVers {
        major: u8,
        minor: u8,
        build: u8,
        reserved: u8,
        release: u16,
    }

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct SmcKeyDataPLimit {
        version: u16,
        length: u16,
        cpu_p_limit: u32,
        gpu_p_limit: u32,
        mem_p_limit: u32,
    }

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct SmcKeyDataKeyInfo {
        data_size: u32,
        data_type: u32,
        data_attributes: u8,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct SmcKeyData {
        key: u32,
        vers: SmcKeyDataVers,
        p_limit_data: SmcKeyDataPLimit,
        key_info: SmcKeyDataKeyInfo,
        result: u8,
        status: u8,
        data8: u8,
        pad: u8,
        data32: u32,
        bytes: [u8; 32],
    }

    impl Default for SmcKeyData {
        fn default() -> Self {
            // SAFETY: `SmcKeyData` is a pure POD C layout (`80` bytes).
            unsafe { std::mem::zeroed() }
        }
    }

    struct CfOwned(CFTypeRef, unsafe extern "C" fn(CFTypeRef));

    impl Drop for CfOwned {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: `self.0` was created/retained by CoreFoundation or IOKit `Copy`/`Create`.
                unsafe { (self.1)(self.0) };
            }
        }
    }

    struct MacosSensorApis {
        // CoreFoundation
        cf_release: unsafe extern "C" fn(CFTypeRef),
        cf_dictionary_create_mutable: unsafe extern "C" fn(
            CFTypeRef,
            CFIndex,
            *const c_void,
            *const c_void,
        ) -> CFMutableDictionaryRef,
        cf_dictionary_set_value:
            unsafe extern "C" fn(CFMutableDictionaryRef, *const c_void, *const c_void),
        cf_string_create_with_cstring:
            unsafe extern "C" fn(CFTypeRef, *const c_char, u32) -> CFStringRef,
        cf_string_get_length: unsafe extern "C" fn(CFStringRef) -> CFIndex,
        cf_string_get_cstring: unsafe extern "C" fn(CFStringRef, *mut c_char, CFIndex, u32) -> u8,
        cf_number_create: unsafe extern "C" fn(CFTypeRef, i32, *const c_void) -> CFTypeRef,
        cf_array_get_count: unsafe extern "C" fn(CFArrayRef) -> CFIndex,
        cf_array_get_value_at_index: unsafe extern "C" fn(CFArrayRef, CFIndex) -> CFTypeRef,
        kcf_type_dict_key_callbacks: *const c_void,
        kcf_type_dict_value_callbacks: *const c_void,
        // IOKit AppleSMC
        io_service_matching: unsafe extern "C" fn(*const c_char) -> CFMutableDictionaryRef,
        io_service_get_matching_service: unsafe extern "C" fn(u32, CFDictionaryRef) -> u32,
        io_service_open: unsafe extern "C" fn(u32, u32, u32, *mut u32) -> i32,
        io_service_close: unsafe extern "C" fn(u32) -> i32,
        io_object_release: unsafe extern "C" fn(u32) -> i32,
        io_connect_call_struct_method:
            unsafe extern "C" fn(u32, u32, *const c_void, usize, *mut c_void, *mut usize) -> i32,
        mach_task_self_val: u32,
        // Optional Apple Silicon IOHIDEventSystemClient thermal SPI
        iohid_client_create: Option<unsafe extern "C" fn(CFTypeRef) -> CFTypeRef>,
        iohid_client_set_matching: Option<unsafe extern "C" fn(CFTypeRef, CFDictionaryRef)>,
        iohid_client_copy_services: Option<unsafe extern "C" fn(CFTypeRef) -> CFArrayRef>,
        iohid_service_copy_property:
            Option<unsafe extern "C" fn(CFTypeRef, CFStringRef) -> CFTypeRef>,
        iohid_service_copy_event:
            Option<unsafe extern "C" fn(CFTypeRef, u32, CFTypeRef, u32) -> CFTypeRef>,
        iohid_event_get_float_value: Option<unsafe extern "C" fn(CFTypeRef, u32) -> f64>,
    }

    // SAFETY: Resolved Apple system framework function pointers and global callback descriptors
    // are immutable across threads for the lifetime of the process.
    unsafe impl Send for MacosSensorApis {}
    // SAFETY: Same as `Send`.
    unsafe impl Sync for MacosSensorApis {}

    unsafe fn dlsym_ptr(handle: *mut c_void, name: &CStr) -> Option<*mut c_void> {
        // SAFETY: `handle` is open and `name` is NUL-terminated.
        let ptr = unsafe { libc::dlsym(handle, name.as_ptr()) };
        (!ptr.is_null()).then_some(ptr)
    }

    fn load_apis() -> Option<&'static MacosSensorApis> {
        static APIS: OnceLock<Option<MacosSensorApis>> = OnceLock::new();
        APIS.get_or_init(|| {
            // SAFETY: Static Apple system framework paths loaded once and never `dlclose`d.
            let cf = unsafe {
                libc::dlopen(
                    c"/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation".as_ptr(),
                    libc::RTLD_LAZY | libc::RTLD_LOCAL,
                )
            };
            // SAFETY: Static Apple system framework path.
            let iokit = unsafe {
                libc::dlopen(
                    c"/System/Library/Frameworks/IOKit.framework/IOKit".as_ptr(),
                    libc::RTLD_LAZY | libc::RTLD_LOCAL,
                )
            };
            // SAFETY: `libc` exports `mach_task_self_` / `mach_task_self`.
            let sys = unsafe {
                libc::dlopen(
                    c"/usr/lib/libSystem.B.dylib".as_ptr(),
                    libc::RTLD_LAZY | libc::RTLD_LOCAL,
                )
            };
            if cf.is_null() || iokit.is_null() || sys.is_null() {
                return None;
            }
            // SAFETY: All function pointer casts match Apple CoreFoundation / IOKit / XNU C ABIs.
            unsafe {
                let mach_task_self_val = dlsym_ptr(sys, c"mach_task_self_")
                    .map(|p| *p.cast::<u32>())
                    .unwrap_or(0);
                Some(MacosSensorApis {
                    cf_release: std::mem::transmute::<*mut c_void, unsafe extern "C" fn(CFTypeRef)>(
                        dlsym_ptr(cf, c"CFRelease")?,
                    ),
                    cf_dictionary_create_mutable: std::mem::transmute::<
                        *mut c_void,
                        unsafe extern "C" fn(
                            CFTypeRef,
                            CFIndex,
                            *const c_void,
                            *const c_void,
                        ) -> CFMutableDictionaryRef,
                    >(dlsym_ptr(
                        cf,
                        c"CFDictionaryCreateMutable",
                    )?),
                    cf_dictionary_set_value: std::mem::transmute::<
                        *mut c_void,
                        unsafe extern "C" fn(CFMutableDictionaryRef, *const c_void, *const c_void),
                    >(dlsym_ptr(
                        cf,
                        c"CFDictionarySetValue",
                    )?),
                    cf_string_create_with_cstring: std::mem::transmute::<
                        *mut c_void,
                        unsafe extern "C" fn(CFTypeRef, *const c_char, u32) -> CFStringRef,
                    >(dlsym_ptr(
                        cf,
                        c"CFStringCreateWithCString",
                    )?),
                    cf_string_get_length: std::mem::transmute::<
                        *mut c_void,
                        unsafe extern "C" fn(CFStringRef) -> CFIndex,
                    >(dlsym_ptr(
                        cf,
                        c"CFStringGetLength",
                    )?),
                    cf_string_get_cstring: std::mem::transmute::<
                        *mut c_void,
                        unsafe extern "C" fn(CFStringRef, *mut c_char, CFIndex, u32) -> u8,
                    >(dlsym_ptr(
                        cf,
                        c"CFStringGetCString",
                    )?),
                    cf_number_create: std::mem::transmute::<
                        *mut c_void,
                        unsafe extern "C" fn(CFTypeRef, i32, *const c_void) -> CFTypeRef,
                    >(dlsym_ptr(cf, c"CFNumberCreate")?),
                    cf_array_get_count: std::mem::transmute::<
                        *mut c_void,
                        unsafe extern "C" fn(CFArrayRef) -> CFIndex,
                    >(dlsym_ptr(cf, c"CFArrayGetCount")?),
                    cf_array_get_value_at_index: std::mem::transmute::<
                        *mut c_void,
                        unsafe extern "C" fn(CFArrayRef, CFIndex) -> CFTypeRef,
                    >(dlsym_ptr(
                        cf,
                        c"CFArrayGetValueAtIndex",
                    )?),
                    kcf_type_dict_key_callbacks: dlsym_ptr(cf, c"kCFTypeDictionaryKeyCallBacks")?,
                    kcf_type_dict_value_callbacks: dlsym_ptr(
                        cf,
                        c"kCFTypeDictionaryValueCallBacks",
                    )?,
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
                    iohid_client_create: dlsym_ptr(iokit, c"IOHIDEventSystemClientCreate").map(
                        |p| {
                            std::mem::transmute::<
                                *mut c_void,
                                unsafe extern "C" fn(CFTypeRef) -> CFTypeRef,
                            >(p)
                        },
                    ),
                    iohid_client_set_matching: dlsym_ptr(
                        iokit,
                        c"IOHIDEventSystemClientSetMatching",
                    )
                    .map(|p| {
                        std::mem::transmute::<
                            *mut c_void,
                            unsafe extern "C" fn(CFTypeRef, CFDictionaryRef),
                        >(p)
                    }),
                    iohid_client_copy_services: dlsym_ptr(
                        iokit,
                        c"IOHIDEventSystemClientCopyServices",
                    )
                    .map(|p| {
                        std::mem::transmute::<
                            *mut c_void,
                            unsafe extern "C" fn(CFTypeRef) -> CFArrayRef,
                        >(p)
                    }),
                    iohid_service_copy_property: dlsym_ptr(
                        iokit,
                        c"IOHIDServiceClientCopyProperty",
                    )
                    .map(|p| {
                        std::mem::transmute::<
                            *mut c_void,
                            unsafe extern "C" fn(CFTypeRef, CFStringRef) -> CFTypeRef,
                        >(p)
                    }),
                    iohid_service_copy_event: dlsym_ptr(iokit, c"IOHIDServiceClientCopyEvent").map(
                        |p| {
                            std::mem::transmute::<
                                *mut c_void,
                                unsafe extern "C" fn(CFTypeRef, u32, CFTypeRef, u32) -> CFTypeRef,
                            >(p)
                        },
                    ),
                    iohid_event_get_float_value: dlsym_ptr(iokit, c"IOHIDEventGetFloatValue").map(
                        |p| {
                            std::mem::transmute::<
                                *mut c_void,
                                unsafe extern "C" fn(CFTypeRef, u32) -> f64,
                            >(p)
                        },
                    ),
                })
            }
        })
        .as_ref()
    }

    pub(super) fn read_macos_sensors(validated_paths: &[PathBuf]) -> Vec<PrivilegedSensorReading> {
        let Some(apis) = load_apis() else {
            return Vec::new();
        };
        let plan = super::plan_macos_sensor_targets(validated_paths);
        let mut out = Vec::new();
        if plan.query_all_smc || !plan.smc_keys.is_empty() {
            collect_applesmc_readings(apis, &plan, &mut out);
        }
        if out.len() < MAX_LOCK_TARGET_PATHS
            && (plan.query_all_iohid || !plan.iohid_indices.is_empty())
        {
            collect_iohid_thermal_readings(apis, &plan, &mut out);
        }
        out
    }

    fn smc_call(apis: &MacosSensorApis, conn: u32, input: &SmcKeyData) -> Option<SmcKeyData> {
        let mut output = SmcKeyData::default();
        let mut out_size = std::mem::size_of::<SmcKeyData>();
        // SAFETY: `conn` is an open `AppleSMC` `io_connect_t` and `input`/`output` are 80-byte structs.
        let rc = unsafe {
            (apis.io_connect_call_struct_method)(
                conn,
                KERNEL_INDEX_SMC,
                (input as *const SmcKeyData).cast(),
                std::mem::size_of::<SmcKeyData>(),
                (&mut output as *mut SmcKeyData).cast(),
                &mut out_size,
            )
        };
        (rc == 0).then_some(output)
    }

    fn read_smc_key(apis: &MacosSensorApis, conn: u32, key: [u8; 4]) -> Option<([u8; 4], Vec<u8>)> {
        let key_info_in = SmcKeyData {
            key: u32::from_be_bytes(key),
            data8: SMC_CMD_READ_KEYINFO,
            ..Default::default()
        };
        let info_out = smc_call(apis, conn, &key_info_in)?;
        if info_out.result != 0
            || info_out.key_info.data_size == 0
            || info_out.key_info.data_size > 32
        {
            return None;
        }
        let read_in = SmcKeyData {
            key: key_info_in.key,
            key_info: SmcKeyDataKeyInfo {
                data_size: info_out.key_info.data_size,
                ..Default::default()
            },
            data8: SMC_CMD_READ_BYTES,
            ..Default::default()
        };
        let val_out = smc_call(apis, conn, &read_in)?;
        let len = usize::try_from(info_out.key_info.data_size).ok()?.min(32);
        Some((
            info_out.key_info.data_type.to_be_bytes(),
            val_out.bytes[..len].to_vec(),
        ))
    }

    fn collect_applesmc_readings(
        apis: &MacosSensorApis,
        plan: &super::MacosSensorPlan,
        out: &mut Vec<PrivilegedSensorReading>,
    ) {
        if apis.mach_task_self_val == 0 {
            return;
        }
        // SAFETY: `IOServiceMatching` consumes static `"AppleSMC"` C string.
        let matching = unsafe { (apis.io_service_matching)(c"AppleSMC".as_ptr()) };
        if matching.is_null() {
            return;
        }
        // SAFETY: `IOServiceGetMatchingService` consumes one reference to `matching`.
        let service = unsafe { (apis.io_service_get_matching_service)(0, matching) };
        if service == 0 {
            return;
        }

        let mut conn: u32 = 0;
        // SAFETY: Opens `AppleSMC` user client connection, closed below.
        let open_rc =
            unsafe { (apis.io_service_open)(service, apis.mach_task_self_val, 0, &mut conn) };
        // SAFETY: Release `io_service_t` reference obtained from `IOServiceGetMatchingService`.
        unsafe {
            let _ = (apis.io_object_release)(service);
        }
        if open_rc != 0 || conn == 0 {
            return;
        }

        let mut seen_keys: HashSet<[u8; 4]> = HashSet::new();
        const WELL_KNOWN_KEYS: &[[u8; 4]] = &[
            *b"TC0P", *b"TC0D", *b"TC0E", *b"TC0F", *b"TG0P", *b"TG0D", *b"Tm0P", *b"TB0T",
            *b"Ts0P", *b"TH0P", *b"TH0a", *b"F0Ac", *b"F1Ac", *b"PSTR", *b"PDTR", *b"PCPC",
            *b"VC0C", *b"VP0R",
        ];

        let target_keys: &[[u8; 4]] = if plan.query_all_smc {
            WELL_KNOWN_KEYS
        } else {
            &plan.smc_keys
        };

        for &key in target_keys {
            if out.len() >= MAX_LOCK_TARGET_PATHS {
                break;
            }
            if !seen_keys.insert(key) {
                continue;
            }
            if let Some((dtype, bytes)) = read_smc_key(apis, conn, key)
                && let Some(reading) = map_macos_smc_key_to_sensor(key, dtype, &bytes)
            {
                out.push(reading);
            }
        }

        // Enumerate SMC keys via `#KEY` index lookup only when all SMC keys are requested.
        if plan.query_all_smc
            && let Some((_, count_bytes)) = read_smc_key(apis, conn, *b"#KEY")
            && count_bytes.len() >= 4
        {
            let total = u32::from_be_bytes([
                count_bytes[0],
                count_bytes[1],
                count_bytes[2],
                count_bytes[3],
            ])
            .min(512);
            for idx in 0..total {
                if out.len() >= MAX_LOCK_TARGET_PATHS {
                    break;
                }
                let idx_in = SmcKeyData {
                    data8: SMC_CMD_READ_INDEX,
                    data32: idx,
                    ..Default::default()
                };
                let Some(idx_out) = smc_call(apis, conn, &idx_in) else {
                    continue;
                };
                if idx_out.result != 0 {
                    continue;
                }
                let key = idx_out.key.to_be_bytes();
                if !matches!(key[0], b'T' | b'F' | b'P' | b'V') || !seen_keys.insert(key) {
                    continue;
                }
                if let Some((dtype, bytes)) = read_smc_key(apis, conn, key)
                    && let Some(reading) = map_macos_smc_key_to_sensor(key, dtype, &bytes)
                {
                    out.push(reading);
                }
            }
        }

        // SAFETY: Matches successful `IOServiceOpen`.
        unsafe {
            let _ = (apis.io_service_close)(conn);
        }
    }

    fn collect_iohid_thermal_readings(
        apis: &MacosSensorApis,
        plan: &super::MacosSensorPlan,
        out: &mut Vec<PrivilegedSensorReading>,
    ) {
        let (
            Some(client_create),
            Some(set_matching),
            Some(copy_services),
            Some(copy_prop),
            Some(copy_event),
            Some(get_float),
        ) = (
            apis.iohid_client_create,
            apis.iohid_client_set_matching,
            apis.iohid_client_copy_services,
            apis.iohid_service_copy_property,
            apis.iohid_service_copy_event,
            apis.iohid_event_get_float_value,
        )
        else {
            return;
        };

        // SAFETY: Creates temporary IOHIDEventSystemClient freed by `CfOwned`.
        let client = unsafe { client_create(std::ptr::null()) };
        if client.is_null() {
            return;
        }
        let _client_guard = CfOwned(client, apis.cf_release);

        // SAFETY: Creates mutable dictionary for Apple vendor thermal usage page (0xff00 / 5).
        let dict = unsafe {
            (apis.cf_dictionary_create_mutable)(
                std::ptr::null(),
                2,
                apis.kcf_type_dict_key_callbacks,
                apis.kcf_type_dict_value_callbacks,
            )
        };
        if dict.is_null() {
            return;
        }
        let _dict_guard = CfOwned(dict, apis.cf_release);

        // SAFETY: Static NUL-terminated keys and stack i64 constants create CF objects guarded by `CfOwned`.
        unsafe {
            let k_page = (apis.cf_string_create_with_cstring)(
                std::ptr::null(),
                c"PrimaryUsagePage".as_ptr(),
                K_CF_STRING_ENCODING_UTF8,
            );
            let k_usage = (apis.cf_string_create_with_cstring)(
                std::ptr::null(),
                c"PrimaryUsage".as_ptr(),
                K_CF_STRING_ENCODING_UTF8,
            );
            let page_val: i64 = 0xff00;
            let usage_val: i64 = 5;
            let v_page = (apis.cf_number_create)(
                std::ptr::null(),
                K_CF_NUMBER_SINT64_TYPE,
                (&page_val as *const i64).cast(),
            );
            let v_usage = (apis.cf_number_create)(
                std::ptr::null(),
                K_CF_NUMBER_SINT64_TYPE,
                (&usage_val as *const i64).cast(),
            );
            let _g1 = CfOwned(k_page, apis.cf_release);
            let _g2 = CfOwned(k_usage, apis.cf_release);
            let _g3 = CfOwned(v_page, apis.cf_release);
            let _g4 = CfOwned(v_usage, apis.cf_release);
            if k_page.is_null() || k_usage.is_null() || v_page.is_null() || v_usage.is_null() {
                return;
            }
            (apis.cf_dictionary_set_value)(dict, k_page, v_page);
            (apis.cf_dictionary_set_value)(dict, k_usage, v_usage);
            set_matching(client, dict);
        }

        // SAFETY: Copies array of matching `IOHIDServiceClient` handles.
        let services = unsafe { copy_services(client) };
        if services.is_null() {
            return;
        }
        let _svc_guard = CfOwned(services, apis.cf_release);

        // SAFETY: Static C string creates `CFString` for `"Product"`.
        let k_product = unsafe {
            (apis.cf_string_create_with_cstring)(
                std::ptr::null(),
                c"Product".as_ptr(),
                K_CF_STRING_ENCODING_UTF8,
            )
        };
        let _prod_key_guard = CfOwned(k_product, apis.cf_release);

        // SAFETY: `services` is a non-null `CFArrayRef`.
        let count = unsafe { (apis.cf_array_get_count)(services) };
        for idx in 0..count {
            if out.len() >= MAX_LOCK_TARGET_PATHS {
                break;
            }
            if !plan.query_all_iohid && !plan.iohid_indices.contains(&(idx as i64)) {
                continue;
            }
            // SAFETY: `0 <= idx < count`.
            let svc = unsafe { (apis.cf_array_get_value_at_index)(services, idx) };
            if svc.is_null() {
                continue;
            }
            // SAFETY: Reads temperature event from `IOHIDServiceClient`.
            let ev =
                unsafe { copy_event(svc, K_IOHID_EVENT_TYPE_TEMPERATURE, std::ptr::null(), 0) };
            if ev.is_null() {
                continue;
            }
            let _ev_guard = CfOwned(ev, apis.cf_release);
            // SAFETY: `ev` is a temperature `IOHIDEventRef`.
            let temp_c = unsafe { get_float(ev, K_IOHID_EVENT_FIELD_TEMPERATURE_LEVEL) };
            if !temp_c.is_finite() || !(-40.0..=150.0).contains(&temp_c) || temp_c.abs() <= 0.01 {
                continue;
            }
            let prod_name = if !k_product.is_null() {
                // SAFETY: Copies optional `"Product"` CFString property.
                let prop = unsafe { copy_prop(svc, k_product) };
                if prop.is_null() {
                    None
                } else {
                    let _pg = CfOwned(prop, apis.cf_release);
                    // SAFETY: Reads UTF-8 bytes from CFString property.
                    let utf16_len = unsafe { (apis.cf_string_get_length)(prop) };
                    if utf16_len > 0 {
                        let cap = (utf16_len as usize)
                            .saturating_mul(4)
                            .saturating_add(2)
                            .max(64);
                        let mut buf = vec![0u8; cap];
                        // SAFETY: `buf` holds `cap` writable bytes.
                        let ok = unsafe {
                            (apis.cf_string_get_cstring)(
                                prop,
                                buf.as_mut_ptr().cast::<c_char>(),
                                cap as CFIndex,
                                K_CF_STRING_ENCODING_UTF8,
                            )
                        };
                        if ok != 0 {
                            let nul = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
                            let s = String::from_utf8_lossy(&buf[..nul]).trim().to_string();
                            (!s.is_empty()).then_some(s)
                        } else {
                            None
                        }
                    } else {
                        None
                    }
                }
            } else {
                None
            }
            .unwrap_or_else(|| format!("HIDThermal{idx}"));

            let lower = prod_name.to_ascii_lowercase();
            let kind = if lower.contains("nand") || lower.contains("ssd") {
                SensorKind::NvmeTemperatureCelsius
            } else {
                SensorKind::ThermalCelsius
            };
            out.push(PrivilegedSensorReading {
                device_path: PathBuf::from(format!("/IOHID/{idx}")),
                label: format!("IOHID: {prod_name}"),
                kind,
                value: (temp_c * 100.0).round() / 100.0,
                unit: "C".to_string(),
            });
        }
    }
}

#[cfg(target_os = "windows")]
mod windows_native {
    use std::ffi::c_void;
    use std::os::windows::ffi::OsStrExt;
    use std::path::{Path, PathBuf};

    use windows_sys::Win32::Foundation::{
        CloseHandle, FreeLibrary, GENERIC_READ, GENERIC_WRITE, HANDLE, HMODULE,
        INVALID_HANDLE_VALUE,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
    };
    use windows_sys::Win32::System::IO::DeviceIoControl;
    use windows_sys::Win32::System::Ioctl::{
        IOCTL_STORAGE_QUERY_PROPERTY, NVMeDataTypeLogPage, PropertyStandardQuery, ProtocolTypeNvme,
        STORAGE_PROPERTY_QUERY, STORAGE_PROTOCOL_SPECIFIC_DATA,
        StorageDeviceProtocolSpecificProperty, StorageDeviceTemperatureProperty,
    };
    use windows_sys::Win32::System::LibraryLoader::{
        GetProcAddress, LOAD_LIBRARY_SEARCH_SYSTEM32, LoadLibraryExW,
    };

    use super::{
        MAX_LOCK_TARGET_PATHS, PrivilegedSensorReading, SensorKind,
        parse_windows_nvme_protocol_descriptor, parse_windows_storage_temperature_descriptor,
        parse_wmi_decikelvin_celsius,
    };

    pub(super) fn read_windows_sensors(
        validated_paths: &[PathBuf],
    ) -> Vec<PrivilegedSensorReading> {
        let plan = super::plan_windows_sensor_targets(validated_paths);
        let mut out = Vec::new();
        if !plan.drive_indices.is_empty() {
            collect_physical_drive_sensors(&plan.drive_indices, &mut out);
        }
        if out.len() < MAX_LOCK_TARGET_PATHS && plan.query_wmi {
            collect_wmi_acpi_thermal_zones(&mut out);
        }
        out
    }

    struct HandleGuard(HANDLE);

    impl Drop for HandleGuard {
        fn drop(&mut self) {
            if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
                // SAFETY: `self.0` is an open Win32 device handle.
                unsafe {
                    let _ = CloseHandle(self.0);
                }
            }
        }
    }

    fn open_physical_drive(path: &Path) -> Option<HandleGuard> {
        let wide: Vec<u16> = path
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        for access in [GENERIC_READ | GENERIC_WRITE, GENERIC_READ, 0u32] {
            // SAFETY: `wide` is NUL-terminated UTF-16 device path (`\\.\PhysicalDriveN`).
            let h = unsafe {
                CreateFileW(
                    wide.as_ptr(),
                    access,
                    FILE_SHARE_READ | FILE_SHARE_WRITE,
                    std::ptr::null(),
                    OPEN_EXISTING,
                    0,
                    std::ptr::null_mut(),
                )
            };
            if !h.is_null() && h != INVALID_HANDLE_VALUE {
                return Some(HandleGuard(h));
            }
        }
        None
    }

    fn collect_physical_drive_sensors(
        drive_indices: &[u32],
        out: &mut Vec<PrivilegedSensorReading>,
    ) {
        for &idx in drive_indices {
            if out.len() >= MAX_LOCK_TARGET_PATHS {
                break;
            }
            let drive_str = format!(r"\\.\PhysicalDrive{idx}");
            let drive_path = PathBuf::from(&drive_str);
            let Some(handle) = open_physical_drive(&drive_path) else {
                continue;
            };
            let label_prefix = format!("PhysicalDrive{idx}");
            let has_nvme_readings = query_nvme_smart_log(handle.0, &drive_path, &label_prefix, out);
            query_storage_temperature(handle.0, &drive_path, &label_prefix, has_nvme_readings, out);
        }
    }

    fn query_nvme_smart_log(
        handle: HANDLE,
        drive_path: &Path,
        label_prefix: &str,
        out: &mut Vec<PrivilegedSensorReading>,
    ) -> bool {
        let header_offset = std::mem::offset_of!(STORAGE_PROPERTY_QUERY, AdditionalParameters);
        let spec_len = std::mem::size_of::<STORAGE_PROTOCOL_SPECIFIC_DATA>();
        let query_len = header_offset + spec_len + 512;
        let mut in_buf = vec![0u8; query_len];

        // Fill `STORAGE_PROPERTY_QUERY` prefix + `STORAGE_PROTOCOL_SPECIFIC_DATA`.
        in_buf[0..4].copy_from_slice(&StorageDeviceProtocolSpecificProperty.to_le_bytes());
        in_buf[4..8].copy_from_slice(&PropertyStandardQuery.to_le_bytes());
        let proto = STORAGE_PROTOCOL_SPECIFIC_DATA {
            ProtocolType: ProtocolTypeNvme,
            DataType: NVMeDataTypeLogPage as u32,
            ProtocolDataRequestValue: 0x02,
            ProtocolDataRequestSubValue: 0,
            ProtocolDataOffset: u32::try_from(spec_len).unwrap_or(0),
            ProtocolDataLength: 512,
            ..Default::default()
        };
        // SAFETY: `in_buf` has `header_offset + spec_len + 512` bytes allocated and `proto` is POD.
        unsafe {
            std::ptr::copy_nonoverlapping(
                (&proto as *const STORAGE_PROTOCOL_SPECIFIC_DATA).cast::<u8>(),
                in_buf.as_mut_ptr().add(header_offset),
                spec_len,
            );
        }

        let mut out_buf = vec![0u8; query_len];
        let mut returned: u32 = 0;
        // SAFETY: `handle` is an open PhysicalDrive handle and both buffers have size `query_len`.
        let ok = unsafe {
            DeviceIoControl(
                handle,
                IOCTL_STORAGE_QUERY_PROPERTY,
                in_buf.as_ptr().cast(),
                u32::try_from(in_buf.len()).unwrap_or(0),
                out_buf.as_mut_ptr().cast(),
                u32::try_from(out_buf.len()).unwrap_or(0),
                &mut returned,
                std::ptr::null_mut(),
            )
        };
        if ok == 0 || (returned as usize) < 48 {
            return false;
        }
        let valid_len = (returned as usize).min(out_buf.len());
        parse_windows_nvme_protocol_descriptor(
            &out_buf[..valid_len],
            drive_path,
            label_prefix,
            true,
            out,
        )
    }

    fn query_storage_temperature(
        handle: HANDLE,
        drive_path: &Path,
        label_prefix: &str,
        already_got_nvme: bool,
        out: &mut Vec<PrivilegedSensorReading>,
    ) {
        if already_got_nvme {
            return;
        }
        let query = STORAGE_PROPERTY_QUERY {
            PropertyId: StorageDeviceTemperatureProperty,
            QueryType: PropertyStandardQuery,
            AdditionalParameters: [0],
        };
        let mut out_buf = [0u8; 512];
        let mut returned: u32 = 0;
        // SAFETY: `handle` is an open PhysicalDrive handle and `query`/`out_buf` are valid buffers.
        let ok = unsafe {
            DeviceIoControl(
                handle,
                IOCTL_STORAGE_QUERY_PROPERTY,
                (&query as *const STORAGE_PROPERTY_QUERY).cast(),
                u32::try_from(std::mem::size_of::<STORAGE_PROPERTY_QUERY>()).unwrap_or(0),
                out_buf.as_mut_ptr().cast(),
                u32::try_from(out_buf.len()).unwrap_or(0),
                &mut returned,
                std::ptr::null_mut(),
            )
        };
        if ok != 0 && (returned as usize) >= 24 {
            let valid_len = (returned as usize).min(out_buf.len());
            parse_windows_storage_temperature_descriptor(
                &out_buf[..valid_len],
                drive_path,
                label_prefix,
                false,
                out,
            );
        }
    }

    #[repr(C)]
    struct Guid {
        data1: u32,
        data2: u16,
        data3: u16,
        data4: [u8; 8],
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct ComVariant {
        vt: u16,
        reserved1: u16,
        reserved2: u16,
        reserved3: u16,
        val1: u64,
        val2: u64,
    }

    impl Default for ComVariant {
        fn default() -> Self {
            // SAFETY: 24-byte x64 COM `VARIANT` is valid zero-initialized (`VT_EMPTY`).
            unsafe { std::mem::zeroed() }
        }
    }

    struct LibGuard(HMODULE);

    impl Drop for LibGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: `self.0` was loaded by `LoadLibraryExW`.
                unsafe {
                    let _ = FreeLibrary(self.0);
                }
            }
        }
    }

    struct ComInitGuard {
        should_uninit: bool,
        uninit_fn: unsafe extern "system" fn(),
    }

    impl Drop for ComInitGuard {
        fn drop(&mut self) {
            if self.should_uninit {
                // SAFETY: Matches `CoInitializeEx` on the current thread.
                unsafe { (self.uninit_fn)() };
            }
        }
    }

    struct ComPtr(*mut *const *const c_void);

    impl Drop for ComPtr {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: Every COM interface inherits `IUnknown` with `Release` at vtable slot 2.
                unsafe {
                    let vtable = *self.0;
                    let release: unsafe extern "system" fn(*mut c_void) -> u32 =
                        std::mem::transmute(*vtable.add(2));
                    let _ = release(self.0.cast());
                }
            }
        }
    }

    struct BstrGuard(*mut u16, unsafe extern "system" fn(*mut u16));

    impl Drop for BstrGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: `self.0` was allocated by `SysAllocString`.
                unsafe { (self.1)(self.0) };
            }
        }
    }

    fn wide_nul(s: &str) -> Vec<u16> {
        std::ffi::OsStr::new(s)
            .encode_wide()
            .chain(std::iter::once(0))
            .collect()
    }

    fn collect_wmi_acpi_thermal_zones(out: &mut Vec<PrivilegedSensorReading>) {
        let ole32_name = wide_nul("ole32.dll");
        let oleaut32_name = wide_nul("oleaut32.dll");
        // SAFETY: System32-only DLL lookup prevents DLL planting.
        let ole32 = unsafe {
            LoadLibraryExW(
                ole32_name.as_ptr(),
                std::ptr::null_mut(),
                LOAD_LIBRARY_SEARCH_SYSTEM32,
            )
        };
        // SAFETY: System32-only DLL lookup.
        let oleaut32 = unsafe {
            LoadLibraryExW(
                oleaut32_name.as_ptr(),
                std::ptr::null_mut(),
                LOAD_LIBRARY_SEARCH_SYSTEM32,
            )
        };
        let _ole32_guard = LibGuard(ole32);
        let _oleaut32_guard = LibGuard(oleaut32);
        if ole32.is_null() || oleaut32.is_null() {
            return;
        }

        type FnCoInitializeEx = unsafe extern "system" fn(*const c_void, u32) -> i32;
        type FnCoUninitialize = unsafe extern "system" fn();
        type FnCoCreateInstance = unsafe extern "system" fn(
            *const Guid,
            *mut c_void,
            u32,
            *const Guid,
            *mut *mut c_void,
        ) -> i32;
        type FnCoSetProxyBlanket = unsafe extern "system" fn(
            *mut c_void,
            u32,
            u32,
            *const u16,
            u32,
            u32,
            *const c_void,
            u32,
        ) -> i32;
        type FnSysAllocString = unsafe extern "system" fn(*const u16) -> *mut u16;
        type FnSysFreeString = unsafe extern "system" fn(*mut u16);
        type FnVariantInit = unsafe extern "system" fn(*mut ComVariant);
        type FnVariantClear = unsafe extern "system" fn(*mut ComVariant) -> i32;

        // SAFETY: Resolving documented Win32 COM / Automation functions from System32 DLLs.
        let (
            Some(co_init),
            Some(co_uninit),
            Some(co_create),
            Some(co_proxy),
            Some(sys_alloc),
            Some(sys_free),
            Some(var_init),
            Some(var_clear),
        ) = (unsafe {
            (
                GetProcAddress(ole32, c"CoInitializeEx".as_ptr().cast())
                    .map(|p| std::mem::transmute::<_, FnCoInitializeEx>(p)),
                GetProcAddress(ole32, c"CoUninitialize".as_ptr().cast())
                    .map(|p| std::mem::transmute::<_, FnCoUninitialize>(p)),
                GetProcAddress(ole32, c"CoCreateInstance".as_ptr().cast())
                    .map(|p| std::mem::transmute::<_, FnCoCreateInstance>(p)),
                GetProcAddress(ole32, c"CoSetProxyBlanket".as_ptr().cast())
                    .map(|p| std::mem::transmute::<_, FnCoSetProxyBlanket>(p)),
                GetProcAddress(oleaut32, c"SysAllocString".as_ptr().cast())
                    .map(|p| std::mem::transmute::<_, FnSysAllocString>(p)),
                GetProcAddress(oleaut32, c"SysFreeString".as_ptr().cast())
                    .map(|p| std::mem::transmute::<_, FnSysFreeString>(p)),
                GetProcAddress(oleaut32, c"VariantInit".as_ptr().cast())
                    .map(|p| std::mem::transmute::<_, FnVariantInit>(p)),
                GetProcAddress(oleaut32, c"VariantClear".as_ptr().cast())
                    .map(|p| std::mem::transmute::<_, FnVariantClear>(p)),
            )
        })
        else {
            return;
        };

        const S_OK: i32 = 0;
        const S_FALSE: i32 = 1;
        const RPC_E_CHANGED_MODE: i32 = -2147417850; // 0x80010106
        const COINIT_MULTITHREADED: u32 = 0;
        const CLSCTX_INPROC_SERVER: u32 = 1;
        const WBEM_FLAG_FORWARD_ONLY: i32 = 0x20;
        const WBEM_FLAG_RETURN_IMMEDIATELY: i32 = 0x10;

        // SAFETY: Initializes COM for this blocking worker thread.
        let init_hr = unsafe { co_init(std::ptr::null(), COINIT_MULTITHREADED) };
        if init_hr != S_OK && init_hr != S_FALSE && init_hr != RPC_E_CHANGED_MODE {
            return;
        }
        let _com_guard = ComInitGuard {
            should_uninit: init_hr == S_OK || init_hr == S_FALSE,
            uninit_fn: co_uninit,
        };

        const CLSID_WBEM_LOCATOR: Guid = Guid {
            data1: 0x4590_f811,
            data2: 0x1d3a,
            data3: 0x11d0,
            data4: [0x89, 0x1f, 0x00, 0xaa, 0x00, 0x4b, 0x2e, 0x24],
        };
        const IID_IWBEM_LOCATOR: Guid = Guid {
            data1: 0xdc12_a687,
            data2: 0x737f,
            data3: 0x11cf,
            data4: [0x88, 0x4d, 0x00, 0xaa, 0x00, 0x4b, 0x2e, 0x24],
        };

        let mut raw_locator: *mut c_void = std::ptr::null_mut();
        // SAFETY: Instantiates local WMI locator (`CLSID_WbemLocator`).
        let hr = unsafe {
            co_create(
                &CLSID_WBEM_LOCATOR,
                std::ptr::null_mut(),
                CLSCTX_INPROC_SERVER,
                &IID_IWBEM_LOCATOR,
                &mut raw_locator,
            )
        };
        if hr < 0 || raw_locator.is_null() {
            return;
        }
        let _locator = ComPtr(raw_locator.cast());

        let ns_w = wide_nul(r"root\WMI");
        // SAFETY: Allocates BSTR freed by `BstrGuard`.
        let bstr_ns = BstrGuard(unsafe { sys_alloc(ns_w.as_ptr()) }, sys_free);
        if bstr_ns.0.is_null() {
            return;
        }

        type FnConnectServer = unsafe extern "system" fn(
            *mut c_void,
            *mut u16,
            *mut u16,
            *mut u16,
            *mut u16,
            i32,
            *mut u16,
            *mut c_void,
            *mut *mut c_void,
        ) -> i32;
        let mut raw_svc: *mut c_void = std::ptr::null_mut();
        // SAFETY: `IWbemLocator::ConnectServer` sits at vtable slot 3.
        let conn_hr = unsafe {
            let vtable = *raw_locator.cast::<*const *const c_void>();
            let connect: FnConnectServer = std::mem::transmute(*vtable.add(3));
            connect(
                raw_locator,
                bstr_ns.0,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                0,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                &mut raw_svc,
            )
        };
        if conn_hr < 0 || raw_svc.is_null() {
            return;
        }
        let _svc = ComPtr(raw_svc.cast());

        // SAFETY: Applies impersonation blanket to WMI proxy (`RPC_C_AUTHN_WINNT=10`, `IMPERSONATE=3`).
        unsafe {
            let _ = co_proxy(raw_svc, 10, 0, std::ptr::null(), 3, 3, std::ptr::null(), 0);
        }

        let wql_w = wide_nul("WQL");
        let query_w =
            wide_nul("SELECT InstanceName, CurrentTemperature FROM MSAcpi_ThermalZoneTemperature");
        // SAFETY: Allocate BSTRs freed on drop.
        let bstr_wql = BstrGuard(unsafe { sys_alloc(wql_w.as_ptr()) }, sys_free);
        // SAFETY: Allocate query BSTR.
        let bstr_query = BstrGuard(unsafe { sys_alloc(query_w.as_ptr()) }, sys_free);
        if bstr_wql.0.is_null() || bstr_query.0.is_null() {
            return;
        }

        type FnExecQuery = unsafe extern "system" fn(
            *mut c_void,
            *mut u16,
            *mut u16,
            i32,
            *mut c_void,
            *mut *mut c_void,
        ) -> i32;
        let mut raw_enum: *mut c_void = std::ptr::null_mut();
        // SAFETY: `IWbemServices::ExecQuery` sits at vtable slot 20.
        let query_hr = unsafe {
            let vtable = *raw_svc.cast::<*const *const c_void>();
            let exec_query: FnExecQuery = std::mem::transmute(*vtable.add(20));
            exec_query(
                raw_svc,
                bstr_wql.0,
                bstr_query.0,
                WBEM_FLAG_FORWARD_ONLY | WBEM_FLAG_RETURN_IMMEDIATELY,
                std::ptr::null_mut(),
                &mut raw_enum,
            )
        };
        if query_hr < 0 || raw_enum.is_null() {
            return;
        }
        let _enum = ComPtr(raw_enum.cast());

        type FnNext =
            unsafe extern "system" fn(*mut c_void, i32, u32, *mut *mut c_void, *mut u32) -> i32;
        type FnGet = unsafe extern "system" fn(
            *mut c_void,
            *const u16,
            i32,
            *mut ComVariant,
            *mut i32,
            *mut i32,
        ) -> i32;

        let prop_temp_w = wide_nul("CurrentTemperature");
        let prop_name_w = wide_nul("InstanceName");

        for zone_idx in 0..64u32 {
            if out.len() >= MAX_LOCK_TARGET_PATHS {
                break;
            }
            let mut raw_obj: *mut c_void = std::ptr::null_mut();
            let mut returned: u32 = 0;
            // SAFETY: `IEnumWbemClassObject::Next` sits at vtable slot 4.
            let next_hr = unsafe {
                let vtable = *raw_enum.cast::<*const *const c_void>();
                let next_fn: FnNext = std::mem::transmute(*vtable.add(4));
                next_fn(raw_enum, 2000, 1, &mut raw_obj, &mut returned)
            };
            if next_hr != S_OK || returned == 0 || raw_obj.is_null() {
                break;
            }
            let _obj = ComPtr(raw_obj.cast());

            let mut var_temp = ComVariant::default();
            let mut var_name = ComVariant::default();
            // SAFETY: `VariantInit` initializes `ComVariant` buffers and `IWbemClassObject::Get` sits at slot 4.
            unsafe {
                var_init(&mut var_temp);
                var_init(&mut var_name);
                let vtable = *raw_obj.cast::<*const *const c_void>();
                let get_fn: FnGet = std::mem::transmute(*vtable.add(4));
                let hr_temp = get_fn(
                    raw_obj,
                    prop_temp_w.as_ptr(),
                    0,
                    &mut var_temp,
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                );
                let _hr_name = get_fn(
                    raw_obj,
                    prop_name_w.as_ptr(),
                    0,
                    &mut var_name,
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                );

                if hr_temp >= 0 {
                    // VT_I4=3, VT_UI4=19, VT_I2=2, VT_UI2=18
                    let raw_dk = match var_temp.vt {
                        3 => Some(i64::from((var_temp.val1 as u32) as i32)),
                        19 => Some(i64::from(var_temp.val1 as u32)),
                        2 => Some(i64::from((var_temp.val1 as u16) as i16)),
                        18 => Some(i64::from(var_temp.val1 as u16)),
                        _ => None,
                    };
                    if let Some(dk) = raw_dk
                        && let Some(celsius) = parse_wmi_decikelvin_celsius(dk)
                    {
                        // VT_BSTR=8: `val1` points to UTF-16 NUL-terminated buffer.
                        let instance = if var_name.vt == 8 && var_name.val1 != 0 {
                            let ptr = var_name.val1 as *const u16;
                            let mut len = 0usize;
                            while len < 512 && *ptr.add(len) != 0 {
                                len += 1;
                            }
                            let s = String::from_utf16_lossy(std::slice::from_raw_parts(ptr, len))
                                .trim()
                                .to_string();
                            (!s.is_empty()).then_some(s)
                        } else {
                            None
                        }
                        .unwrap_or_else(|| format!("ACPI\\ThermalZone\\{zone_idx}"));

                        out.push(PrivilegedSensorReading {
                            device_path: PathBuf::from(format!(
                                r"root\WMI:MSAcpi_ThermalZoneTemperature:{instance}"
                            )),
                            label: format!("WMI ACPI: {instance}"),
                            kind: SensorKind::ThermalCelsius,
                            value: celsius,
                            unit: "C".to_string(),
                        });
                    }
                }

                let _ = var_clear(&mut var_temp);
                let _ = var_clear(&mut var_name);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn sensor_subpath_allows_only_hwmon_and_thermal_attributes() {
        for good in [
            "/sys/class/hwmon/hwmon0/temp1_input",
            "/sys/class/hwmon/hwmon12/fan2_input",
            "/sys/devices/platform/coretemp.0/hwmon/hwmon4/temp3_input",
            "/sys/devices/pci0000:00/0000:00:0e.0/nvme/nvme0/hwmon1/power1_average",
            "/sys/class/hwmon/hwmon2/in0_input",
            "/sys/class/thermal/thermal_zone0/temp",
            "/sys/devices/virtual/thermal/thermal_zone2/temp",
        ] {
            assert!(
                validate_canonical_sensor_subpath(Path::new(good)).is_ok(),
                "expected allowed sensor path: {good}"
            );
        }

        for bad in [
            "/dev/zero",
            "/dev/urandom",
            "/dev/sda",
            "/sys/class/hwmon/hwmon0",
            "/sys/class/hwmon/hwmon0/name",
            "/sys/class/hwmon/hwmon0/uevent",
            "/sys/devices/pci0000:00/0000:00:02.0/resource0",
            "/sys/devices/pci0000:00/0000:00:02.0/rom",
            "/sys/class/thermal/thermal_zone0/mode",
            "/sys/kernel/mm/transparent_hugepage/enabled",
        ] {
            assert!(
                validate_canonical_sensor_subpath(Path::new(bad)).is_err(),
                "expected rejected path: {bad}"
            );
        }
    }

    #[test]
    fn validate_sensor_device_paths_rejects_dev_zero_and_oversized_reads() {
        if Path::new("/dev/zero").exists() {
            let err = validate_sensor_device_paths(&[PathBuf::from("/dev/zero")])
                .expect_err("/dev/zero must be rejected");
            assert_eq!(err.0, HelperRejectCode::InvalidPath);
        }

        let tmp = tempfile::tempdir().expect("tempdir");
        let big = tmp.path().join("big_sensor");
        let mut f = std::fs::File::create(&big).expect("create big file");
        f.write_all(&vec![b'1'; MAX_SENSOR_READ_BYTES + 128])
            .expect("write oversized data");
        drop(f);
        let err = read_bounded_sysfs_string(&big).expect_err("must enforce 4 KiB read cap");
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
    }

    #[test]
    fn classify_hwmon_sensor_reading_handles_in_voltage_and_power_labels() {
        let in0 = classify_hwmon_sensor_reading(
            "amdgpu",
            Path::new("/sys/class/hwmon/hwmon1/in0_input"),
            "in0_input",
            Some("vddgfx\n"),
            "812\n",
        )
        .expect("in0 classified");
        assert_eq!(in0.kind, SensorKind::VoltageMillivolts);
        assert_eq!(in0.unit, "mV");
        assert_eq!(in0.label, "amdgpu: vddgfx");
        assert!((in0.value - 812.0).abs() < 1e-6);

        let pwr = classify_hwmon_sensor_reading(
            "coretemp",
            Path::new("/sys/class/hwmon/hwmon2/power1_average"),
            "power1_average",
            Some("package"),
            "24500000\n",
        )
        .expect("power1 classified");
        assert_eq!(pwr.kind, SensorKind::PowerWatts);
        assert_eq!(pwr.unit, "W");
        assert_eq!(pwr.label, "coretemp: package");
        assert!((pwr.value - 24.5).abs() < 1e-6);

        let nvme_temp = classify_hwmon_sensor_reading(
            "nvme",
            Path::new("/sys/class/hwmon/hwmon3/temp1_input"),
            "temp1_input",
            Some("Composite"),
            "38900",
        )
        .expect("nvme temp");
        assert_eq!(nvme_temp.kind, SensorKind::NvmeTemperatureCelsius);
        assert!((nvme_temp.value - 38.9).abs() < 1e-6);
    }

    #[test]
    fn parse_nvme_health_log_bytes_extracts_temp_power_cycles_and_media_errors() {
        let mut log = [0u8; 512];
        // Composite temperature = 313 K => 39.85 C
        log[1..3].copy_from_slice(&313u16.to_le_bytes());
        // Power cycles = 420 at bytes 112..128
        log[112..128].copy_from_slice(&420u128.to_le_bytes());
        // Media errors = 3 at bytes 160..176
        log[160..176].copy_from_slice(&3u128.to_le_bytes());

        let mut readings = Vec::new();
        parse_nvme_health_log_bytes(
            Path::new("/dev/nvme0"),
            "nvme0 (WD_BLACK)",
            &log,
            true,
            &mut readings,
        );
        assert_eq!(readings.len(), 3);
        assert_eq!(readings[0].kind, SensorKind::NvmeTemperatureCelsius);
        assert!((readings[0].value - 39.85).abs() < 0.02);
        assert_eq!(readings[1].kind, SensorKind::NvmePowerCycles);
        assert_eq!(readings[1].unit, "count");
        assert!((readings[1].value - 420.0).abs() < 1e-6);
        assert_eq!(readings[2].kind, SensorKind::NvmeMediaErrors);
        assert!((readings[2].value - 3.0).abs() < 1e-6);
    }

    #[test]
    fn decode_macos_smc_formats_and_filters_keys() {
        // sp78: 48.5 C => 48 * 256 + 128 = 0x3080
        let t = map_macos_smc_key_to_sensor(*b"TC0P", *b"sp78", &[0x30, 0x80]).expect("TC0P");
        assert_eq!(t.kind, SensorKind::ThermalCelsius);
        assert_eq!(t.unit, "C");
        assert!((t.value - 48.5).abs() < 1e-3);

        // fpe2: 2400 RPM => 2400 * 4 = 9600 = 0x2580
        let f = map_macos_smc_key_to_sensor(*b"F0Ac", *b"fpe2", &[0x25, 0x80]).expect("F0Ac");
        assert_eq!(f.kind, SensorKind::FanRpm);
        assert_eq!(f.unit, "RPM");
        assert!((f.value - 2400.0).abs() < 1e-3);

        // Non-actual fan keys (`F0Mn`) are filtered out.
        assert!(map_macos_smc_key_to_sensor(*b"F0Mn", *b"fpe2", &[0x10, 0x00]).is_none());

        // Apple Silicon `flt ` power (18.25 W) & voltage (12.1 V -> 12100 mV)
        let p = map_macos_smc_key_to_sensor(*b"PSTR", *b"flt ", &18.25_f32.to_le_bytes())
            .expect("PSTR");
        assert_eq!(p.kind, SensorKind::PowerWatts);
        assert!((p.value - 18.25).abs() < 1e-2);

        let v =
            map_macos_smc_key_to_sensor(*b"VC0C", *b"flt ", &1.15_f32.to_le_bytes()).expect("VC0C");
        assert_eq!(v.kind, SensorKind::VoltageMillivolts);
        assert!((v.value - 1150.0).abs() < 1.0);
    }

    #[test]
    fn parse_windows_nvme_and_wmi_decikelvin_sensors() {
        assert!((parse_wmi_decikelvin_celsius(3132).expect("40.05 C") - 40.05).abs() < 0.02);
        assert!(parse_wmi_decikelvin_celsius(0).is_none());
        assert!(parse_wmi_decikelvin_celsius(9999).is_none());

        // Build synthetic STORAGE_PROTOCOL_DATA_DESCRIPTOR (48-byte header + 512-byte SMART log).
        let spec_size = 40usize;
        let mut desc = vec![0u8; 8 + spec_size + 512];
        desc[8..12].copy_from_slice(&3u32.to_le_bytes()); // ProtocolTypeNvme
        desc[12..16].copy_from_slice(&2u32.to_le_bytes()); // NVMeDataTypeLogPage
        desc[16..20].copy_from_slice(&2u32.to_le_bytes()); // Log Page 0x02
        desc[24..28].copy_from_slice(&(spec_size as u32).to_le_bytes()); // offset from byte 8
        desc[28..32].copy_from_slice(&512u32.to_le_bytes());

        let log_start = 8 + spec_size;
        desc[log_start + 1..log_start + 3].copy_from_slice(&310u16.to_le_bytes()); // ~36.85 C
        desc[log_start + 112..log_start + 128].copy_from_slice(&77u128.to_le_bytes());
        desc[log_start + 160..log_start + 176].copy_from_slice(&1u128.to_le_bytes());

        let mut out = Vec::new();
        assert!(parse_windows_nvme_protocol_descriptor(
            &desc,
            Path::new(r"\\.\PhysicalDrive0"),
            "PhysicalDrive0",
            true,
            &mut out
        ));
        assert_eq!(out.len(), 3);
        assert_eq!(out[0].kind, SensorKind::NvmeTemperatureCelsius);
        assert_eq!(out[1].kind, SensorKind::NvmePowerCycles);
        assert_eq!(out[2].kind, SensorKind::NvmeMediaErrors);
    }

    #[test]
    fn os_aware_macos_and_windows_sensor_path_validators_fail_closed() {
        // macOS allowlist
        for good in [
            "/AppleSMC",
            "/AppleSMC/TC0P",
            "/AppleSMC/F0Ac",
            "/AppleSMC/PSTR",
            "/AppleSMC/VC0C",
            "/IOHID",
            "/IOHID/0",
            "/IOHID/12",
        ] {
            assert!(
                validate_macos_sensor_device_path(Path::new(good)).is_ok(),
                "expected valid macOS sensor path: {good}"
            );
        }
        for bad in [
            "",
            "/etc/passwd",
            "/dev/zero",
            "/sys/class/hwmon/hwmon0/temp1_input",
            "/AppleSMC/../etc/passwd",
            "/AppleSMC/ABCD",
            "/AppleSMC/T0",
            "/AppleSMC/TC0P/extra",
            "/IOHID/abc",
            "/IOHID/99999",
            "AppleSMC/TC0P",
        ] {
            assert_eq!(
                validate_macos_sensor_device_path(Path::new(bad))
                    .expect_err(&format!("must reject macOS path: {bad}"))
                    .0,
                HelperRejectCode::InvalidPath
            );
        }

        // Windows allowlist
        for good in [
            r"\\.\PhysicalDrive0",
            r"\\.\physicaldrive15",
            r"root\WMI:MSAcpi_ThermalZoneTemperature",
            r"root\WMI:MSAcpi_ThermalZoneTemperature:ACPI\ThermalZone\TZ00_0",
        ] {
            assert!(
                validate_windows_sensor_device_path(Path::new(good)).is_ok(),
                "expected valid Windows sensor path: {good}"
            );
        }
        for bad in [
            "",
            "/etc/passwd",
            r"C:\Windows\System32\cmd.exe",
            r"\\.\C:",
            r"\\.\pipe\broomie",
            r"\\.\GLOBALROOT\Device\Harddisk0",
            r"\\.\PhysicalDrive16",
            r"\\.\PhysicalDrive0\sub",
            r"root\WMI:MSAcpi_ThermalZoneTemperature:..\evil",
            r"root\WMI:MSAcpi_ThermalZoneTemperature:bad;cmd",
            r"root\WMI:OtherClass",
        ] {
            assert_eq!(
                validate_windows_sensor_device_path(Path::new(bad))
                    .expect_err(&format!("must reject Windows path: {bad}"))
                    .0,
                HelperRejectCode::InvalidPath
            );
        }

        // Filtering honors exact paths and category prefixes.
        let readings = vec![
            PrivilegedSensorReading {
                device_path: PathBuf::from("/AppleSMC/F0Ac"),
                label: "AppleSMC: F0Ac".into(),
                kind: SensorKind::FanRpm,
                value: 2100.0,
                unit: "RPM".into(),
            },
            PrivilegedSensorReading {
                device_path: PathBuf::from("/IOHID/0"),
                label: "IOHID: PMU".into(),
                kind: SensorKind::ThermalCelsius,
                value: 44.0,
                unit: "C".into(),
            },
        ];
        assert_eq!(
            filter_readings_by_validated_paths(readings.clone(), &[PathBuf::from("/AppleSMC")])
                .len(),
            1
        );
        assert_eq!(
            filter_readings_by_validated_paths(readings.clone(), &[PathBuf::from("/IOHID/0")])
                .len(),
            1
        );
        assert_eq!(filter_readings_by_validated_paths(readings, &[]).len(), 2);
    }

    #[test]
    fn sensor_target_planners_skip_unrequested_backends_and_keys() {
        let mac_smc_only = plan_macos_sensor_targets(&[PathBuf::from("/AppleSMC/TC0P")]);
        assert!(!mac_smc_only.query_all_smc);
        assert_eq!(mac_smc_only.smc_keys, vec![*b"TC0P"]);
        assert!(!mac_smc_only.query_all_iohid);
        assert!(mac_smc_only.iohid_indices.is_empty());

        let mac_iohid_only = plan_macos_sensor_targets(&[PathBuf::from("/IOHID/2")]);
        assert!(!mac_iohid_only.query_all_smc);
        assert!(mac_iohid_only.smc_keys.is_empty());
        assert!(!mac_iohid_only.query_all_iohid);
        assert_eq!(mac_iohid_only.iohid_indices, vec![2]);

        let mac_all = plan_macos_sensor_targets(&[]);
        assert!(mac_all.query_all_smc && mac_all.query_all_iohid);

        let win_drive = plan_windows_sensor_targets(&[PathBuf::from(r"\\.\PhysicalDrive3")]);
        assert_eq!(win_drive.drive_indices, vec![3]);
        assert!(!win_drive.query_wmi);

        let win_wmi = plan_windows_sensor_targets(&[PathBuf::from(
            r"root\WMI:MSAcpi_ThermalZoneTemperature",
        )]);
        assert!(win_wmi.drive_indices.is_empty());
        assert!(win_wmi.query_wmi);
    }
}
