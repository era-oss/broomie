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
use std::path::Path;

use crate::model::{
    DestinationCheck, DriveEntry, DriveInspection, EncryptionStatus, PartitionScheme, RecoveryError,
};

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

fn map_open_error(path: &Path, err: std::io::Error) -> RecoveryError {
    if err.kind() == std::io::ErrorKind::PermissionDenied {
        #[cfg(target_os = "linux")]
        let hint = "Raw block devices require read permission (via UDisks2 polkit authorization, 'disk' group, or elevated helper), or scan a user-readable .img file.".to_string();
        #[cfg(target_os = "macos")]
        let hint = "Raw disk nodes on macOS (/dev/rdisk*) require Full Disk Access or root elevation, or scan a user-readable .img file.".to_string();
        #[cfg(target_os = "windows")]
        let hint = "Raw volume access on Windows (\\\\.\\X:) requires Administrator privileges, or scan a user-readable .img file.".to_string();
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
