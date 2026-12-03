//! macOS native drive discovery and Different-Volume Destination Guard.

#![cfg_attr(not(target_os = "macos"), allow(dead_code))]

use std::path::Path;

use crate::model::{DestinationCheck, DriveEntry, RecoveryError};

#[cfg(target_os = "macos")]
pub fn list_drives() -> Result<Vec<DriveEntry>, RecoveryError> {
    use crate::model::{EncryptionStatus, PartitionScheme};
    use std::path::PathBuf;

    let output = std::process::Command::new("diskutil")
        .args(["list"])
        .output()?;
    if !output.status.success() {
        return Ok(Vec::new());
    }
    let stdout = String::from_utf8_lossy(&output.stdout);
    let mut entries = Vec::new();
    for line in stdout.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("/dev/disk") {
            let dev_str = trimmed.split_whitespace().next().unwrap_or("");
            if dev_str.is_empty() {
                continue;
            }
            let id = dev_str.trim_start_matches("/dev/").to_string();
            entries.push(DriveEntry {
                id: id.clone(),
                name: id,
                device_path: PathBuf::from(dev_str),
                mount_points: Vec::new(),
                total_bytes: 0,
                sector_size: 512,
                filesystem: None,
                removable: trimmed.contains("external"),
                is_ssd: None,
                is_system_volume: false,
                encryption: EncryptionStatus::Unknown,
                scheme: PartitionScheme::Unknown,
            });
        }
    }
    Ok(entries)
}

#[cfg(not(target_os = "macos"))]
pub fn list_drives() -> Result<Vec<DriveEntry>, RecoveryError> {
    Ok(Vec::new())
}

#[cfg(target_os = "macos")]
pub fn check_destination(source: &Path, dest_dir: &Path) -> DestinationCheck {
    use std::os::unix::fs::MetadataExt;

    let mut cur = Some(dest_dir);
    let mut existing_dest = None;
    while let Some(p) = cur {
        if p.exists() {
            existing_dest = Some(p.to_path_buf());
            break;
        }
        cur = p.parent();
    }
    let Some(dest_probe) = existing_dest else {
        return DestinationCheck::Unknown {
            reason: "destination has no existing ancestor".to_string(),
        };
    };

    if let (Ok(sm), Ok(dm)) = (std::fs::metadata(source), std::fs::metadata(&dest_probe)) {
        if sm.is_file() && sm.dev() == dm.dev() {
            return DestinationCheck::SameDrive {
                reason: "source image and destination share st_dev".to_string(),
            };
        }
        if sm.dev() != 0 && dm.dev() != 0 && sm.dev() != dm.dev() {
            return DestinationCheck::Separate;
        }
    }

    DestinationCheck::Unknown {
        reason: "unable to determine backing physical whole-disk on macOS".to_string(),
    }
}

#[cfg(not(target_os = "macos"))]
pub fn check_destination(_source: &Path, _dest_dir: &Path) -> DestinationCheck {
    DestinationCheck::Unknown {
        reason: "macOS destination check called on non-macOS host".to_string(),
    }
}
