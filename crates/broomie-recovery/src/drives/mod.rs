//! Native drive discovery, strict read-only device opening, encryption detection,
//! partition inspection, and Different-Volume Destination Guard.
//!
//! Adapted from `sudo-py-dev/reclaim` (`drives/*`, `partition.rs`) under the MIT License.

#[cfg(target_os = "linux")]
pub mod linux;
pub mod macos;
pub mod partition;
pub mod windows;

use std::fs::File;
use std::io::Read;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use serde_json::Value;

use crate::model::{
    DestinationCheck, DriveEntry, DriveInspection, DriveSmartStatus, EncryptionStatus,
    PartitionScheme, RecoveryError,
};

const SMART_CMD_TIMEOUT: Duration = Duration::from_millis(1500);
const MAX_SMART_CMD_BYTES: u64 = 512 * 1024;

/// Lists physical disks and mounted partitions visible on the current OS.
pub fn list_drives() -> Result<Vec<DriveEntry>, RecoveryError> {
    #[cfg(target_os = "linux")]
    {
        linux::list_drives()
    }
    #[cfg(target_os = "macos")]
    {
        macos::list_drives()
    }
    #[cfg(target_os = "windows")]
    {
        windows::list_drives()
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        Ok(Vec::new())
    }
}

/// Opens a device node, volume, or disk image strictly read-only.
///
/// Never sets write flags, never mutates mounts, and uses `O_NONBLOCK` on Unix so named pipes
/// cannot hang the caller. On Linux `PermissionDenied`, returns an actionable hint recommending
/// UDisks2/polkit FD passing or imaging to `.img`.
pub fn open_source_readonly(path: &Path) -> Result<File, RecoveryError> {
    #[cfg(unix)]
    {
        use std::fs::OpenOptions;
        use std::os::unix::fs::OpenOptionsExt;

        let flags = nix::fcntl::OFlag::O_NONBLOCK.bits();
        OpenOptions::new()
            .read(true)
            .custom_flags(flags)
            .open(path)
            .map_err(|err| map_open_error(path, err))
    }

    #[cfg(windows)]
    {
        windows::open_readonly_device(path).map_err(|err| map_open_error(path, err))
    }
}

/// Returns `true` when `path` refers to an OS raw disk / block / volume device node
/// (e.g. `/dev/disk0`, `/dev/rdisk0`, `/dev/sda`, `/dev/nvme0n1`, `\\.\PhysicalDrive0`, `\\.\C:`)
/// rather than a regular `.img` file.
#[must_use]
pub fn is_raw_block_device_path(path: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::FileTypeExt;
        if let Ok(meta) = std::fs::symlink_metadata(path) {
            let ft = meta.file_type();
            if ft.is_block_device() || ft.is_char_device() {
                return true;
            }
        }
    }
    let raw = path.to_string_lossy();
    const UNIX_RAW_PREFIXES: &[&str] = &[
        "/dev/disk",
        "/dev/rdisk",
        "/dev/sd",
        "/dev/nvme",
        "/dev/hd",
        "/dev/vd",
        "/dev/xvd",
        "/dev/mmcblk",
        "/dev/dm-",
        "/dev/mapper/",
        "/dev/md",
        "/dev/loop",
        "/dev/null",
        "/dev/zero",
    ];
    const WINDOWS_RAW_PREFIXES: &[&str] = &[r"\\.\", r"\\?\GLOBALROOT\", r"\\?\Volume"];
    UNIX_RAW_PREFIXES
        .iter()
        .chain(WINDOWS_RAW_PREFIXES.iter())
        .any(|prefix| raw.starts_with(prefix))
}

pub(crate) fn map_open_error(path: &Path, err: std::io::Error) -> RecoveryError {
    if err.kind() == std::io::ErrorKind::PermissionDenied {
        #[cfg(target_os = "linux")]
        let hint = "Raw block devices require root elevation (sudo), 'disk' group membership, or UDisks2/polkit authorization, or scan a user-readable .img disk image.".to_string();
        #[cfg(target_os = "macos")]
        let hint = "Raw disk nodes on macOS (/dev/disk* and /dev/rdisk*) require root elevation (sudo), and System Integrity Protection (SIP) restricts direct raw access to the active boot disk. Elevate or inspect/scan a user-readable .img disk image or external volume.".to_string();
        #[cfg(target_os = "windows")]
        let hint = "Raw volume access on Windows (\\\\.\\X:) requires Administrator privileges, or scan a user-readable .img disk image.".to_string();
        #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
        let hint = "Insufficient permissions to open source read-only.".to_string();

        RecoveryError::PermissionDenied {
            path: path.to_path_buf(),
            hint,
        }
    } else {
        RecoveryError::Io(err)
    }
}

/// Inspects the first 8 KiB of a source header for full-disk / volume encryption signatures.
#[must_use]
pub fn detect_encryption_from_header(header: &[u8]) -> EncryptionStatus {
    // LUKS1 / LUKS2: "LUKS\xBA\xBE" at offset 0, u16 BE version at offset 6.
    if header.len() >= 8 && &header[0..6] == b"LUKS\xba\xbe" {
        let ver = u16::from_be_bytes([header[6], header[7]]);
        return EncryptionStatus::Luks {
            version: u8::try_from(ver).unwrap_or(0),
        };
    }

    // BitLocker volume boot record signature "-FVE-FS-" at offset 3.
    if header.len() >= 11 && &header[3..11] == b"-FVE-FS-" {
        return EncryptionStatus::BitLocker;
    }

    // Apple APFS Container Superblock (`NXSB` at offset 32):
    // Detect FileVault / APFS encryption via `nx_flags` (`NX_CRYPTO_SW = 0x4` at 0x4F0),
    // non-zero `nx_keylocker` (`pr_block_count` at 0x518), or non-zero `nx_mkb_locker`
    // (`pr_block_count` at 0x578).
    if header.len() >= 0x520 && &header[32..36] == b"NXSB" {
        const NX_CRYPTO_SW: u64 = 0x0000_0004;
        let nx_flags = u64::from_le_bytes([
            header[0x4F0],
            header[0x4F1],
            header[0x4F2],
            header[0x4F3],
            header[0x4F4],
            header[0x4F5],
            header[0x4F6],
            header[0x4F7],
        ]);
        let keylocker_blocks = u64::from_le_bytes([
            header[0x518],
            header[0x519],
            header[0x51A],
            header[0x51B],
            header[0x51C],
            header[0x51D],
            header[0x51E],
            header[0x51F],
        ]);
        let mkb_locker_blocks = if header.len() >= 0x580 {
            u64::from_le_bytes([
                header[0x578],
                header[0x579],
                header[0x57A],
                header[0x57B],
                header[0x57C],
                header[0x57D],
                header[0x57E],
                header[0x57F],
            ])
        } else {
            0
        };
        if (nx_flags & NX_CRYPTO_SW) != 0 || keylocker_blocks > 0 || mkb_locker_blocks > 0 {
            return EncryptionStatus::FileVault;
        }
    }

    // Legacy Apple CoreStorage (FileVault 2) volume header:
    // `version == 1` at 0x08..0x0A, `"CS"` magic at 0x58..0x5A (offset 88), without MBR 0x55AA.
    if header.len() >= 512
        && &header[88..90] == b"CS"
        && u16::from_le_bytes([header[8], header[9]]) == 1
        && (header[510] != 0x55 || header[511] != 0xAA)
    {
        return EncryptionStatus::FileVault;
    }

    EncryptionStatus::Unencrypted
}

/// Checks whether `dest_dir` provably resides on a separate backing physical drive from `source`.
///
/// - Returns [`DestinationCheck::SameDrive`] if backing disks or filesystems overlap.
/// - Returns [`DestinationCheck::Separate`] only when both sides resolve to non-empty disjoint
///   backing physical device sets.
/// - Returns [`DestinationCheck::Unknown`] whenever backing provenance cannot be determined.
#[must_use]
pub fn check_destination(source: &Path, dest_dir: &Path) -> DestinationCheck {
    #[cfg(target_os = "linux")]
    {
        linux::check_destination(source, dest_dir)
    }
    #[cfg(target_os = "macos")]
    {
        macos::check_destination(source, dest_dir)
    }
    #[cfg(target_os = "windows")]
    {
        windows::check_destination(source, dest_dir)
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        let _ = (source, dest_dir);
        DestinationCheck::Unknown {
            reason: "destination guard unsupported on this platform".to_string(),
        }
    }
}

/// Inspects a block device, partition, or `.img` file (metadata, MBR/GPT partitions, encryption,
/// sector-0 hex dump, and safety warnings).
pub fn inspect_source(path: &Path) -> Result<DriveInspection, RecoveryError> {
    partition::inspect_source(path)
}

/// Reads up to 64 KiB starting at `offset` from `source` and returns a formatted hex+ASCII view.
pub fn read_sector_hex(source: &Path, offset: u64, length: usize) -> Result<String, RecoveryError> {
    partition::read_sector_hex(source, offset, length)
}

/// Infers partition scheme from the first two sectors of a source.
#[must_use]
pub fn detect_partition_scheme(buf: &[u8], sector_size: u32) -> PartitionScheme {
    let sec = usize::try_from(sector_size).unwrap_or(512).max(512);
    if buf.len() >= sec + 8 && &buf[sec..sec + 8] == b"EFI PART" {
        return PartitionScheme::Gpt;
    }
    if buf.len() >= 512 && buf[510] == 0x55 && buf[511] == 0xAA {
        // Check if MBR has protective GPT entry (type 0xEE) or real filesystem BPB.
        let has_fs_magic = (buf.len() >= 11 && &buf[3..11] == b"NTFS    ")
            || (buf.len() >= 11 && &buf[3..11] == b"EXFAT   ")
            || (buf.len() >= 90 && &buf[82..90] == b"FAT32   ")
            || (buf.len() >= 62 && (&buf[54..62] == b"FAT16   " || &buf[54..62] == b"FAT12   "));
        if has_fs_magic {
            return PartitionScheme::Superfloppy;
        }
        return PartitionScheme::Mbr;
    }
    if buf.len() >= 1082 && buf[1080] == 0x53 && buf[1081] == 0xEF {
        return PartitionScheme::Superfloppy;
    }
    if buf.len() >= 1026 && (&buf[1024..1026] == b"H+" || &buf[1024..1026] == b"HX") {
        return PartitionScheme::Superfloppy;
    }
    PartitionScheme::Unknown
}

pub(super) fn run_smart_command_bounded(
    program: &str,
    args: &[&str],
    timeout: Duration,
    max_bytes: u64,
) -> Option<String> {
    if timeout.is_zero() {
        return None;
    }

    let mut child = Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;

    let mut stdout = child.stdout.take()?;
    let cap = usize::try_from(max_bytes).unwrap_or(usize::MAX);
    let (tx, rx) = mpsc::sync_channel(1);

    std::thread::spawn(move || {
        let mut buf = Vec::new();
        let mut chunk = [0u8; 8192];
        loop {
            match stdout.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => {
                    let remaining = cap.saturating_sub(buf.len());
                    if remaining > 0 {
                        buf.extend_from_slice(&chunk[..n.min(remaining)]);
                    }
                }
                Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(_) => break,
            }
        }
        drop(tx.send(buf));
    });

    let deadline = Instant::now() + timeout;
    let exited = loop {
        match child.try_wait() {
            Ok(Some(_)) => break true,
            Ok(None) => {
                let now = Instant::now();
                if now >= deadline {
                    drop(child.kill());
                    drop(child.wait());
                    break false;
                }
                std::thread::sleep(
                    deadline
                        .saturating_duration_since(now)
                        .min(Duration::from_millis(10)),
                );
            }
            Err(_) => {
                drop(child.kill());
                drop(child.wait());
                break false;
            }
        }
    };

    if !exited {
        return None;
    }

    let drain_wait = deadline
        .saturating_duration_since(Instant::now())
        .max(Duration::from_millis(25));
    let bytes = rx.recv_timeout(drain_wait).ok()?;
    Some(String::from_utf8_lossy(&bytes).into_owned())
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

fn parse_ata_raw_u64(attr: &Value) -> Option<u64> {
    let raw = attr.get("raw")?;
    if let Some(val) = raw.get("value").and_then(json_u64) {
        return Some(val);
    }
    raw.get("string")
        .and_then(Value::as_str)?
        .split_whitespace()
        .next()?
        .parse::<u64>()
        .ok()
}

fn parse_ata_temp_c(attr: &Value) -> Option<i32> {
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
    let candidate = if val > 200 { val & 0xFF } else { val };
    let temp = i32::try_from(candidate).ok()?;
    (-40..=150).contains(&temp).then_some(temp)
}

fn parse_ata_wear_pct(attr: &Value) -> Option<u8> {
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

#[allow(clippy::too_many_arguments)]
fn classify_smart_thresholds(
    smart_passed: Option<bool>,
    reallocated_sectors: Option<u64>,
    ata_id187_errors: Option<u64>,
    command_timeouts: Option<u64>,
    pending_sectors: Option<u64>,
    uncorrectable_sectors: Option<u64>,
    nvme_critical_warning: Option<u64>,
    nvme_available_spare: Option<u64>,
    nvme_media_errors: Option<u64>,
    wear_percent: Option<u64>,
    temperature_c: Option<i32>,
) -> DriveSmartStatus {
    let mut failing = Vec::new();
    let mut warning = Vec::new();

    if smart_passed == Some(false) {
        failing.push("SMART overall-health self-assessment failed".to_string());
    }
    if let Some(cw) = nvme_critical_warning
        && cw > 0
    {
        failing.push(format!("NVMe critical_warning flag active (0x{cw:02X})"));
    }
    if let Some(spare) = nvme_available_spare
        && spare < 10
    {
        failing.push(format!(
            "NVMe available_spare critically low ({spare}% < 10%)"
        ));
    }
    if let Some(media) = nvme_media_errors
        && media > 0
    {
        failing.push(format!("NVMe media_errors detected ({media})"));
    }
    if let Some(pending) = pending_sectors
        && pending > 0
    {
        failing.push(format!(
            "ATA ID 197 Current_Pending_Sector = {pending} (> 0)"
        ));
    }
    if let Some(uncorr) = uncorrectable_sectors
        && uncorr > 0
    {
        failing.push(format!("ATA ID 198 Offline_Uncorrectable = {uncorr} (> 0)"));
    }
    if let Some(reallocated) = reallocated_sectors {
        if reallocated >= 10 {
            failing.push(format!(
                "ATA ID 5 Reallocated_Sector_Ct = {reallocated} (>= 10)"
            ));
        } else if reallocated > 0 {
            warning.push(format!(
                "ATA ID 5 Reallocated_Sector_Ct = {reallocated} (> 0)"
            ));
        }
    }
    if let Some(rep_uncorr) = ata_id187_errors {
        if rep_uncorr >= 5 {
            failing.push(format!(
                "ATA ID 187 uncorrectable errors = {rep_uncorr} (>= 5)"
            ));
        } else if rep_uncorr > 0 {
            warning.push(format!(
                "ATA ID 187 uncorrectable errors = {rep_uncorr} (> 0)"
            ));
        }
    }
    if let Some(timeouts) = command_timeouts
        && timeouts > 0
    {
        warning.push(format!("ATA ID 188 Command_Timeout = {timeouts} (> 0)"));
    }
    if let Some(wear) = wear_percent
        && wear >= 85
    {
        warning.push(format!("SSD wear level elevated ({wear}% >= 85%)"));
    }
    if let Some(temp) = temperature_c
        && temp >= 65
    {
        warning.push(format!("Drive temperature elevated ({temp}°C >= 65°C)"));
    }

    if !failing.is_empty() {
        return DriveSmartStatus::Failing { reasons: failing };
    }
    if !warning.is_empty() {
        return DriveSmartStatus::Warning { reasons: warning };
    }

    let has_explicit_smart = smart_passed.is_some()
        || reallocated_sectors.is_some()
        || ata_id187_errors.is_some()
        || command_timeouts.is_some()
        || pending_sectors.is_some()
        || uncorrectable_sectors.is_some()
        || nvme_critical_warning.is_some()
        || nvme_available_spare.is_some()
        || nvme_media_errors.is_some()
        || wear_percent.is_some();

    if has_explicit_smart {
        DriveSmartStatus::Healthy
    } else {
        DriveSmartStatus::Unavailable
    }
}

/// Evaluates `smartctl -j -H -A` JSON output against Backblaze/Scrutiny critical thresholds.
#[must_use]
pub fn evaluate_smartctl_json_status(json_str: &str) -> DriveSmartStatus {
    let Ok(root) = serde_json::from_str::<Value>(json_str) else {
        return DriveSmartStatus::Unavailable;
    };
    let Some(obj) = root.as_object() else {
        return DriveSmartStatus::Unavailable;
    };

    let smart_passed = obj
        .get("smart_status")
        .and_then(|s| s.get("passed"))
        .and_then(Value::as_bool);

    let nvme_log = obj.get("nvme_smart_health_information_log");
    let nvme_critical_warning = nvme_log
        .and_then(|l| l.get("critical_warning"))
        .and_then(json_u64);
    let nvme_available_spare = nvme_log
        .and_then(|l| l.get("available_spare").or_else(|| l.get("avail_spare")))
        .and_then(json_u64);
    let nvme_media_errors = nvme_log
        .and_then(|l| l.get("media_errors"))
        .and_then(json_u64);
    let mut wear_percent = nvme_log
        .and_then(|l| l.get("percentage_used").or_else(|| l.get("percent_used")))
        .and_then(json_u64);

    let mut reallocated_sectors = None;
    let mut ata_id187_errors = None;
    let mut command_timeouts = None;
    let mut pending_sectors = None;
    let mut uncorrectable_sectors = None;
    let mut ata_temp_194 = None;
    let mut ata_temp_190 = None;
    let mut ata_wear_231 = None;
    let mut ata_wear_233 = None;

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
                187 => ata_id187_errors = parse_ata_raw_u64(attr),
                188 => command_timeouts = parse_ata_raw_u64(attr),
                190 => ata_temp_190 = parse_ata_temp_c(attr),
                194 => ata_temp_194 = parse_ata_temp_c(attr),
                197 => pending_sectors = parse_ata_raw_u64(attr),
                198 => uncorrectable_sectors = parse_ata_raw_u64(attr),
                231 => ata_wear_231 = parse_ata_wear_pct(attr).map(u64::from),
                233 => ata_wear_233 = parse_ata_wear_pct(attr).map(u64::from),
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

    classify_smart_thresholds(
        smart_passed,
        reallocated_sectors,
        ata_id187_errors,
        command_timeouts,
        pending_sectors,
        uncorrectable_sectors,
        nvme_critical_warning,
        nvme_available_spare,
        nvme_media_errors,
        wear_percent,
        temperature_c,
    )
}

#[cfg(target_os = "linux")]
fn evaluate_nvme_cli_json_status(json_str: &str) -> DriveSmartStatus {
    let Ok(root) = serde_json::from_str::<Value>(json_str) else {
        return DriveSmartStatus::Unavailable;
    };
    let Some(obj) = root.as_object() else {
        return DriveSmartStatus::Unavailable;
    };

    let nvme_critical_warning = obj.get("critical_warning").and_then(json_u64);
    let nvme_available_spare = obj
        .get("avail_spare")
        .or_else(|| obj.get("available_spare"))
        .and_then(json_u64);
    let nvme_media_errors = obj.get("media_errors").and_then(json_u64);
    let wear_percent = obj
        .get("percent_used")
        .or_else(|| obj.get("percentage_used"))
        .and_then(json_u64);
    let temperature_c = obj
        .get("temperature")
        .and_then(json_f64)
        .map(|t| if t > 200.0 { t - 273.15 } else { t })
        .map(|t| t.round() as i32);

    classify_smart_thresholds(
        None,
        None,
        None,
        None,
        None,
        None,
        nvme_critical_warning,
        nvme_available_spare,
        nvme_media_errors,
        wear_percent,
        temperature_c,
    )
}

fn merge_smart_statuses(statuses: Vec<DriveSmartStatus>) -> DriveSmartStatus {
    let mut failing_reasons = Vec::new();
    let mut warning_reasons = Vec::new();
    let mut any_healthy = false;

    for status in statuses {
        match status {
            DriveSmartStatus::Failing { reasons } => failing_reasons.extend(reasons),
            DriveSmartStatus::Warning { reasons } => warning_reasons.extend(reasons),
            DriveSmartStatus::Healthy => any_healthy = true,
            DriveSmartStatus::Unavailable => {}
        }
    }

    if !failing_reasons.is_empty() {
        DriveSmartStatus::Failing {
            reasons: failing_reasons,
        }
    } else if !warning_reasons.is_empty() {
        DriveSmartStatus::Warning {
            reasons: warning_reasons,
        }
    } else if any_healthy {
        DriveSmartStatus::Healthy
    } else {
        DriveSmartStatus::Unavailable
    }
}

/// Probes S.M.A.R.T. health for the physical drive backing `source`.
///
/// Regular disk image files (and `.img` paths) are always exempted and return
/// [`DriveSmartStatus::Healthy`]. For physical block devices, volumes, or mounted paths,
/// resolves the underlying physical whole disk and runs bounded `smartctl -j -H -A`
/// (with OS-specific fallbacks).
#[must_use]
pub fn probe_source_smart_status(source: &Path) -> DriveSmartStatus {
    // Regular `.img` files (and any regular file image) are always safe/exempt.
    if std::fs::metadata(source).is_ok_and(|m| m.is_file()) {
        return DriveSmartStatus::Healthy;
    }
    if source
        .extension()
        .is_some_and(|ext| ext.eq_ignore_ascii_case("img"))
    {
        return DriveSmartStatus::Healthy;
    }

    #[cfg(target_os = "linux")]
    {
        probe_linux_smart_status(source)
    }
    #[cfg(target_os = "macos")]
    {
        probe_macos_smart_status(source)
    }
    #[cfg(target_os = "windows")]
    {
        probe_windows_smart_status(source)
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        let _ = source;
        DriveSmartStatus::Unavailable
    }
}

#[cfg(target_os = "linux")]
fn probe_linux_smart_status(source: &Path) -> DriveSmartStatus {
    let Ok(disks) = linux::resolve_backing_disks(source) else {
        return DriveSmartStatus::Unavailable;
    };
    let mut statuses = Vec::new();
    for disk in disks {
        if disk.starts_with("loop") || disk.starts_with("ram") || disk.starts_with("zram") {
            continue;
        }
        let dev_path = format!("/dev/{disk}");
        let smartctl_status = run_smart_command_bounded(
            "smartctl",
            &["-j", "-H", "-A", &dev_path],
            SMART_CMD_TIMEOUT,
            MAX_SMART_CMD_BYTES,
        )
        .map(|out| evaluate_smartctl_json_status(&out))
        .unwrap_or(DriveSmartStatus::Unavailable);

        if !matches!(smartctl_status, DriveSmartStatus::Unavailable) {
            statuses.push(smartctl_status);
            continue;
        }

        // NVMe CLI / sysfs fallback when smartctl is absent or lacks permissions.
        if disk.starts_with("nvme") {
            let nvme_status = run_smart_command_bounded(
                "nvme",
                &["smart-log", &dev_path, "-o", "json"],
                SMART_CMD_TIMEOUT,
                MAX_SMART_CMD_BYTES,
            )
            .map(|out| evaluate_nvme_cli_json_status(&out))
            .unwrap_or(DriveSmartStatus::Unavailable);
            if !matches!(nvme_status, DriveSmartStatus::Unavailable) {
                statuses.push(nvme_status);
                continue;
            }
        }

        // Sysfs hwmon temperature check as a last-resort thermal warning signal.
        let sys_dev_dir = Path::new("/sys/block").join(&disk).join("device");
        if let Ok(entries) = std::fs::read_dir(&sys_dev_dir) {
            for ent in entries.flatten() {
                if ent.file_name().to_string_lossy().starts_with("hwmon")
                    && let Ok(raw) = std::fs::read_to_string(ent.path().join("temp1_input"))
                    && let Ok(millic) = raw.trim().parse::<f64>()
                    && millic.is_finite()
                {
                    let temp_c = (millic / 1000.0).round() as i32;
                    if temp_c >= 65 {
                        statuses.push(DriveSmartStatus::Warning {
                            reasons: vec![format!(
                                "Drive temperature elevated ({temp_c}°C >= 65°C)"
                            )],
                        });
                    }
                    break;
                }
            }
        }
    }

    merge_smart_statuses(statuses)
}

#[cfg(target_os = "macos")]
fn probe_macos_smart_status(source: &Path) -> DriveSmartStatus {
    let disks = macos::resolve_whole_physical_disks(source);
    let mut statuses = Vec::new();
    for dev_path in disks {
        let smartctl_status = run_smart_command_bounded(
            "smartctl",
            &["-j", "-H", "-A", &dev_path],
            SMART_CMD_TIMEOUT,
            MAX_SMART_CMD_BYTES,
        )
        .map(|out| evaluate_smartctl_json_status(&out))
        .unwrap_or(DriveSmartStatus::Unavailable);
        if !matches!(smartctl_status, DriveSmartStatus::Unavailable) {
            statuses.push(smartctl_status);
            continue;
        }

        if let Some(info_out) = run_smart_command_bounded(
            "diskutil",
            &["info", &dev_path],
            SMART_CMD_TIMEOUT,
            MAX_SMART_CMD_BYTES,
        ) {
            for line in info_out.lines() {
                if let Some((lhs, rhs)) = line.split_once(':')
                    && lhs.trim().eq_ignore_ascii_case("SMART Status")
                {
                    let val = rhs.trim().to_ascii_lowercase();
                    if val == "verified" {
                        statuses.push(DriveSmartStatus::Healthy);
                    } else if val == "failing" {
                        statuses.push(DriveSmartStatus::Failing {
                            reasons: vec![format!("diskutil SMART Status: Failing on {dev_path}")],
                        });
                    }
                }
            }
        }
    }
    merge_smart_statuses(statuses)
}

#[cfg(target_os = "windows")]
fn probe_windows_smart_status(source: &Path) -> DriveSmartStatus {
    let Some(disk_nums) = windows::resolve_win_disk_numbers(source) else {
        return DriveSmartStatus::Unavailable;
    };
    let mut statuses = Vec::new();
    for num in disk_nums {
        let dev_path = format!(r"\\.\PhysicalDrive{num}");
        let smartctl_status = run_smart_command_bounded(
            "smartctl",
            &["-j", "-H", "-A", &dev_path],
            SMART_CMD_TIMEOUT,
            MAX_SMART_CMD_BYTES,
        )
        .map(|out| evaluate_smartctl_json_status(&out))
        .unwrap_or(DriveSmartStatus::Unavailable);
        if !matches!(smartctl_status, DriveSmartStatus::Unavailable) {
            statuses.push(smartctl_status);
            continue;
        }

        let ps_cmd = format!(
            "$d = Get-PhysicalDisk -DeviceNumber {num} -ErrorAction SilentlyContinue; if ($d) {{ $r = $d | Get-StorageReliabilityCounter -ErrorAction SilentlyContinue; [PSCustomObject]@{{ HealthStatus=\"$($d.HealthStatus)\"; Wear=$r.Wear; Temperature=$r.Temperature; ReadErrorsUncorrected=$r.ReadErrorsUncorrected; WriteErrorsUncorrected=$r.WriteErrorsUncorrected }} | ConvertTo-Json -Compress }}"
        );
        if let Some(ps_out) = run_smart_command_bounded(
            "powershell",
            &["-NoProfile", "-NonInteractive", "-Command", &ps_cmd],
            Duration::from_secs(4),
            MAX_SMART_CMD_BYTES,
        ) && let Ok(val) = serde_json::from_str::<Value>(ps_out.trim())
        {
            let smart_passed = val.get("HealthStatus").and_then(|v| {
                let s = v.as_str()?.trim();
                if s.eq_ignore_ascii_case("Healthy") {
                    Some(true)
                } else if s.is_empty() || s.eq_ignore_ascii_case("Unknown") {
                    None
                } else {
                    Some(false)
                }
            });
            let wear = val.get("Wear").and_then(json_u64);
            let temp = val
                .get("Temperature")
                .and_then(json_f64)
                .map(|t| t.round() as i32);
            let uncorr = match (
                val.get("ReadErrorsUncorrected").and_then(json_u64),
                val.get("WriteErrorsUncorrected").and_then(json_u64),
            ) {
                (Some(r), Some(w)) => Some(r.saturating_add(w)),
                (Some(r), None) => Some(r),
                (None, Some(w)) => Some(w),
                (None, None) => None,
            };
            statuses.push(classify_smart_thresholds(
                smart_passed,
                None,
                None,
                None,
                None,
                uncorr,
                None,
                None,
                None,
                wear,
                temp,
            ));
        }
    }
    merge_smart_statuses(statuses)
}

/// Mandatory recovery safety gate blocking direct scans on failing drives unless explicitly
/// overridden with `allow_failing_drive = true`.
pub fn enforce_smart_recovery_gate(
    source: &Path,
    status: &DriveSmartStatus,
    allow_failing_drive: bool,
) -> Result<(), RecoveryError> {
    match status {
        DriveSmartStatus::Failing { reasons } if !allow_failing_drive => {
            Err(RecoveryError::FailingDriveBlocked {
                source: source.to_path_buf(),
                reasons: reasons.clone(),
            })
        }
        DriveSmartStatus::Failing { .. }
        | DriveSmartStatus::Warning { .. }
        | DriveSmartStatus::Healthy
        | DriveSmartStatus::Unavailable => Ok(()),
    }
}
