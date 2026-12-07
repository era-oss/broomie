#[cfg(any(target_os = "linux", test))]
use std::io::Read;
use std::path::{Component, Path, PathBuf};

#[cfg(target_os = "linux")]
use crate::protocol::SensorKind;
use crate::protocol::{HelperRejectCode, MAX_LOCK_TARGET_PATHS, PrivilegedSensorReading};

/// Maximum bytes read from a single Linux sysfs sensor attribute file (4 KiB).
pub const MAX_SENSOR_READ_BYTES: usize = 4096;

/// Validates explicit sensor device paths, permitting ONLY regular sysfs sensor attribute files
/// under `/sys/class/hwmon/`, `/sys/class/thermal/`, or `/sys/devices/.../hwmon/`.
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
        out.push(canonical);
    }
    Ok(out)
}

/// Validates that a canonical sysfs path points to an allowed hwmon or thermal attribute file
/// (`temp*_input`, `fan*_input`, `in*_input`, etc.) and never raw PCI MMIO (`resource*`) or `/dev/*`.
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

/// Performs read-only sensor inspection across Linux hwmon/thermal/NVMe sysfs nodes (or validated
/// `device_paths`), returning bounded [`PrivilegedSensorReading`] entries.
pub fn read_privileged_sensors(
    device_paths: &[PathBuf],
) -> Result<Vec<PrivilegedSensorReading>, (HelperRejectCode, String)> {
    let validated = validate_sensor_device_paths(device_paths)?;

    #[cfg(target_os = "linux")]
    {
        Ok(read_linux_sensors(&validated))
    }

    #[cfg(not(target_os = "linux"))]
    {
        let _ = validated;
        Ok(Vec::new())
    }
}

/// Parses a millidegree Celsius string (e.g. `"45250"` -> `45.25`).
pub fn parse_millidegree_celsius(raw: &str) -> Option<f64> {
    let milli: f64 = raw.trim().parse().ok()?;
    Some(milli / 1000.0)
}

#[cfg(target_os = "linux")]
fn read_linux_sensors(validated_paths: &[PathBuf]) -> Vec<PrivilegedSensorReading> {
    let mut readings = Vec::new();

    if validated_paths.is_empty() {
        collect_hwmon_readings(&mut readings);
        collect_thermal_zone_readings(&mut readings);
        return readings;
    }

    for dev in validated_paths {
        let name_str = dev
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| "sensor".to_string());
        let Ok(raw) = read_bounded_sysfs_string(dev) else {
            continue;
        };
        if name_str.starts_with("fan") {
            if let Ok(rpm) = raw.trim().parse::<f64>() {
                readings.push(PrivilegedSensorReading {
                    device_path: dev.clone(),
                    label: name_str,
                    kind: SensorKind::FanRpm,
                    value: rpm,
                    unit: "RPM".to_string(),
                });
            }
        } else if let Some(val) = parse_millidegree_celsius(&raw) {
            readings.push(PrivilegedSensorReading {
                device_path: dev.clone(),
                label: name_str,
                kind: SensorKind::ThermalCelsius,
                value: val,
                unit: "C".to_string(),
            });
        }
        if readings.len() >= MAX_LOCK_TARGET_PATHS {
            break;
        }
    }
    readings
}

#[cfg(target_os = "linux")]
fn collect_hwmon_readings(out: &mut Vec<PrivilegedSensorReading>) {
    let Ok(entries) = std::fs::read_dir("/sys/class/hwmon") else {
        return;
    };
    for entry in entries.flatten() {
        read_hwmon_or_thermal_dir(&entry.path(), out);
        if out.len() >= MAX_LOCK_TARGET_PATHS {
            break;
        }
    }
}

#[cfg(target_os = "linux")]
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

#[cfg(target_os = "linux")]
fn read_hwmon_or_thermal_dir(dir: &Path, out: &mut Vec<PrivilegedSensorReading>) {
    let Ok(files) = std::fs::read_dir(dir) else {
        return;
    };
    let chip_name = read_bounded_sysfs_string(&dir.join("name"))
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|_| "hwmon".to_string());

    for entry in files.flatten() {
        let fname = entry.file_name();
        let name_str = fname.to_string_lossy();
        if name_str.starts_with("temp") && name_str.ends_with("_input") {
            let path = entry.path();
            if let Ok(raw) = read_bounded_sysfs_string(&path)
                && let Some(celsius) = parse_millidegree_celsius(&raw)
            {
                let stem = name_str.trim_end_matches("_input");
                let label = read_bounded_sysfs_string(&dir.join(format!("{stem}_label")))
                    .map(|s| format!("{chip_name}: {}", s.trim()))
                    .unwrap_or_else(|_| format!("{chip_name}: {stem}"));
                let kind = if chip_name.contains("nvme") {
                    SensorKind::NvmeTemperatureCelsius
                } else {
                    SensorKind::ThermalCelsius
                };
                out.push(PrivilegedSensorReading {
                    device_path: path,
                    label,
                    kind,
                    value: celsius,
                    unit: "C".to_string(),
                });
            }
        } else if name_str.starts_with("fan") && name_str.ends_with("_input") {
            let path = entry.path();
            if let Ok(raw) = read_bounded_sysfs_string(&path)
                && let Ok(rpm) = raw.trim().parse::<f64>()
            {
                out.push(PrivilegedSensorReading {
                    device_path: path,
                    label: format!("{chip_name}: {name_str}"),
                    kind: SensorKind::FanRpm,
                    value: rpm,
                    unit: "RPM".to_string(),
                });
            }
        }
        if out.len() >= MAX_LOCK_TARGET_PATHS {
            break;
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
}
