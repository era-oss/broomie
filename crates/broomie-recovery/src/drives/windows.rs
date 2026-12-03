//! Windows native drive discovery, read-only `CreateFileW` + `FSCTL_ALLOW_EXTENDED_DASD_IO`,
//! and Different-Volume Destination Guard via `IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS`.

#![cfg_attr(not(target_os = "windows"), allow(dead_code))]

use std::path::Path;

use crate::model::{DestinationCheck, DriveEntry, RecoveryError};

#[cfg(target_os = "windows")]
pub fn open_readonly_device(path: &Path) -> std::io::Result<std::fs::File> {
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::io::FromRawHandle;
    use windows_sys::Win32::Foundation::{GENERIC_READ, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
    };
    use windows_sys::Win32::System::IO::DeviceIoControl;
    use windows_sys::Win32::System::Ioctl::FSCTL_ALLOW_EXTENDED_DASD_IO;

    let mut wide: Vec<u16> = path.as_os_str().encode_wide().collect();
    wide.push(0);

    // SAFETY: `wide` is null-terminated UTF-16, opened read-only with full sharing flags.
    let handle = unsafe {
        CreateFileW(
            wide.as_ptr(),
            GENERIC_READ,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            std::ptr::null(),
            OPEN_EXISTING,
            0,
            std::ptr::null_mut(),
        )
    };
    if handle == INVALID_HANDLE_VALUE {
        return Err(std::io::Error::last_os_error());
    }

    // Best-effort DASD I/O unlock so trailing partition sectors can be read on volumes.
    let mut bytes_returned: u32 = 0;
    // SAFETY: `handle` is a valid open Win32 handle; no input/output buffers are required for
    // `FSCTL_ALLOW_EXTENDED_DASD_IO`.
    unsafe {
        let _ = DeviceIoControl(
            handle,
            FSCTL_ALLOW_EXTENDED_DASD_IO,
            std::ptr::null(),
            0,
            std::ptr::null_mut(),
            0,
            &mut bytes_returned,
            std::ptr::null_mut(),
        );
    }

    // SAFETY: `handle` was just created by `CreateFileW` and ownership transfers to `File`.
    Ok(unsafe { std::fs::File::from_raw_handle(handle as std::os::windows::io::RawHandle) })
}

#[cfg(target_os = "windows")]
pub fn list_drives() -> Result<Vec<DriveEntry>, RecoveryError> {
    use crate::model::{EncryptionStatus, PartitionScheme};
    use std::os::windows::ffi::OsStrExt;
    use std::path::PathBuf;
    use windows_sys::Win32::Storage::FileSystem::{GetDriveTypeW, GetLogicalDrives};

    // SAFETY: `GetLogicalDrives` takes no pointers and returns a drive bitmask.
    let mask = unsafe { GetLogicalDrives() };
    let sys_drive = std::env::var("SystemDrive")
        .unwrap_or_else(|_| "C:".to_string())
        .to_ascii_uppercase();

    let mut entries = Vec::new();
    for idx in 0..26u32 {
        if (mask & (1u32 << idx)) == 0 {
            continue;
        }
        let letter = char::from(b'A' + u8::try_from(idx).unwrap_or(0));
        let root_str = format!("{letter}:\\");
        let mut wide: Vec<u16> = std::ffi::OsStr::new(&root_str).encode_wide().collect();
        wide.push(0);
        // SAFETY: `wide` is null-terminated UTF-16.
        let dtype = unsafe { GetDriveTypeW(wide.as_ptr()) };
        let removable = dtype == 2; // DRIVE_REMOVABLE
        let dev_path = PathBuf::from(format!(r"\\.\{letter}:"));
        let is_system_volume = format!("{letter}:") == sys_drive;

        entries.push(DriveEntry {
            id: format!("{letter}:"),
            name: format!("Drive {letter}:"),
            device_path: dev_path,
            mount_points: vec![PathBuf::from(root_str)],
            total_bytes: 0,
            sector_size: 512,
            filesystem: None,
            removable,
            is_ssd: None,
            is_system_volume,
            encryption: EncryptionStatus::Unknown,
            scheme: PartitionScheme::Unknown,
        });
    }
    Ok(entries)
}

#[cfg(not(target_os = "windows"))]
pub fn list_drives() -> Result<Vec<DriveEntry>, RecoveryError> {
    Ok(Vec::new())
}

#[cfg(target_os = "windows")]
pub fn check_destination(source: &Path, dest_dir: &Path) -> DestinationCheck {
    use std::collections::BTreeSet;
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Storage::FileSystem::GetVolumePathNameW;
    use windows_sys::Win32::System::IO::DeviceIoControl;
    use windows_sys::Win32::System::Ioctl::{
        IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS, VOLUME_DISK_EXTENTS,
    };

    fn resolve_win_disk_numbers(path: &Path) -> Option<BTreeSet<u32>> {
        let path_str = path.to_string_lossy();
        let vol_dev = if path_str.starts_with(r"\\.\") {
            path_str.into_owned()
        } else {
            let mut wide: Vec<u16> = path.as_os_str().encode_wide().collect();
            wide.push(0);
            let mut vol_buf = vec![0u16; 260];
            // SAFETY: `wide` is null-terminated and `vol_buf` has 260 `u16` capacity.
            let ok = unsafe {
                GetVolumePathNameW(
                    wide.as_ptr(),
                    vol_buf.as_mut_ptr(),
                    u32::try_from(vol_buf.len()).unwrap_or(260),
                )
            };
            if ok == 0 {
                return None;
            }
            let len = vol_buf
                .iter()
                .position(|&c| c == 0)
                .unwrap_or(vol_buf.len());
            let vol = String::from_utf16_lossy(&vol_buf[..len]);
            let trimmed = vol.trim_end_matches('\\');
            format!(r"\\.\{trimmed}")
        };

        let file = open_readonly_device(Path::new(&vol_dev)).ok()?;
        let mut buf = vec![0u8; std::mem::size_of::<VOLUME_DISK_EXTENTS>() + 256];
        let mut bytes_ret = 0u32;
        // SAFETY: `file` is an open volume handle and `buf` is sized for `VOLUME_DISK_EXTENTS`.
        let ok = unsafe {
            DeviceIoControl(
                file.as_raw_handle() as _,
                IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS,
                std::ptr::null(),
                0,
                buf.as_mut_ptr().cast(),
                u32::try_from(buf.len()).unwrap_or(0),
                &mut bytes_ret,
                std::ptr::null_mut(),
            )
        };
        if ok == 0 || (bytes_ret as usize) < std::mem::size_of::<u32>() {
            return None;
        }
        // SAFETY: `buf` is at least `size_of::<VOLUME_DISK_EXTENTS>()` bytes long.
        let vde = unsafe { &*buf.as_ptr().cast::<VOLUME_DISK_EXTENTS>() };
        let count = vde.NumberOfDiskExtents as usize;
        let mut set = BTreeSet::new();
        for i in 0..count.min(16) {
            let off = std::mem::offset_of!(VOLUME_DISK_EXTENTS, Extents) + i * 24;
            if off + 4 <= buf.len() {
                let disk_num =
                    u32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]]);
                set.insert(disk_num);
            }
        }
        Some(set)
    }

    let mut cur = Some(dest_dir);
    let mut existing = None;
    while let Some(p) = cur {
        if p.exists() {
            existing = Some(p.to_path_buf());
            break;
        }
        cur = p.parent();
    }
    let Some(dest_probe) = existing else {
        return DestinationCheck::Unknown {
            reason: "destination has no existing ancestor".to_string(),
        };
    };

    match (
        resolve_win_disk_numbers(source),
        resolve_win_disk_numbers(&dest_probe),
    ) {
        (Some(s), Some(d)) if !s.is_empty() && !d.is_empty() => {
            if s.intersection(&d).next().is_some() {
                DestinationCheck::SameDrive {
                    reason: "source and destination share a physical disk extent".to_string(),
                }
            } else {
                DestinationCheck::Separate
            }
        }
        _ => DestinationCheck::Unknown {
            reason: "unable to query volume disk extents on Windows".to_string(),
        },
    }
}

#[cfg(not(target_os = "windows"))]
pub fn check_destination(_source: &Path, _dest_dir: &Path) -> DestinationCheck {
    DestinationCheck::Unknown {
        reason: "Windows destination check called on non-Windows host".to_string(),
    }
}
