//! Windows native drive discovery, read-only `CreateFileW` + `FSCTL_ALLOW_EXTENDED_DASD_IO`,
//! and Different-Volume Destination Guard via `IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS`.

#![cfg_attr(not(target_os = "windows"), allow(dead_code))]

use std::path::Path;

#[cfg(any(target_os = "windows", test))]
use crate::drives::detect_encryption_from_header;
#[cfg(target_os = "windows")]
use crate::drives::detect_partition_scheme;
#[cfg(any(target_os = "windows", test))]
use crate::model::EncryptionStatus;
#[cfg(target_os = "windows")]
use crate::model::PartitionScheme;
use crate::model::{DestinationCheck, DriveEntry, RecoveryError};

#[cfg(target_os = "windows")]
fn open_readonly_raw_handle(path: &Path) -> std::io::Result<std::fs::File> {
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
pub fn open_readonly_device(path: &Path) -> std::io::Result<std::fs::File> {
    open_readonly_device_with_vss_fallback(
        path,
        open_readonly_raw_handle,
        query_vss_shadows_readonly,
    )
}

#[cfg(target_os = "windows")]
fn open_volume_metadata_query(path: &Path) -> std::io::Result<std::fs::File> {
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::io::FromRawHandle;
    use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, FILE_ATTRIBUTE_NORMAL, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
        OPEN_EXISTING,
    };

    let mut wide: Vec<u16> = path.as_os_str().encode_wide().collect();
    wide.push(0);

    // `dwDesiredAccess = 0` requests metadata/IOCTL-query access without requiring Administrator elevation
    // for `IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS`.
    // SAFETY: `wide` is a null-terminated UTF-16 string and sharing flags match Win32 volume handles.
    let handle = unsafe {
        CreateFileW(
            wide.as_ptr(),
            0,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            std::ptr::null(),
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL,
            std::ptr::null_mut(),
        )
    };
    if handle == INVALID_HANDLE_VALUE {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: `handle` is a valid non-null Win32 handle transferred exclusively to `File`.
    Ok(unsafe { std::fs::File::from_raw_handle(handle as std::os::windows::io::RawHandle) })
}

#[cfg(target_os = "windows")]
fn query_handle_disk_length(handle: std::os::windows::io::RawHandle) -> Option<u64> {
    use windows_sys::Win32::System::IO::DeviceIoControl;
    use windows_sys::Win32::System::Ioctl::{GET_LENGTH_INFORMATION, IOCTL_DISK_GET_LENGTH_INFO};

    let mut info = GET_LENGTH_INFORMATION { Length: 0 };
    let mut bytes_ret = 0u32;
    // SAFETY: `handle` is an open Win32 device/volume handle and `info` is a stack `GET_LENGTH_INFORMATION`.
    let ok = unsafe {
        DeviceIoControl(
            handle as _,
            IOCTL_DISK_GET_LENGTH_INFO,
            std::ptr::null(),
            0,
            std::ptr::addr_of_mut!(info).cast(),
            u32::try_from(std::mem::size_of::<GET_LENGTH_INFORMATION>()).unwrap_or(8),
            &mut bytes_ret,
            std::ptr::null_mut(),
        )
    };
    (ok != 0 && info.Length > 0).then_some(info.Length as u64)
}

#[cfg(target_os = "windows")]
fn query_handle_sector_size(handle: std::os::windows::io::RawHandle) -> Option<u32> {
    use windows_sys::Win32::System::IO::DeviceIoControl;
    use windows_sys::Win32::System::Ioctl::{DISK_GEOMETRY, IOCTL_DISK_GET_DRIVE_GEOMETRY};

    // SAFETY: `DISK_GEOMETRY` is a plain-old-data C struct.
    let mut geom: DISK_GEOMETRY = unsafe { std::mem::zeroed() };
    let mut bytes_ret = 0u32;
    // SAFETY: `handle` is a valid Win32 device handle and `geom` is a stack `DISK_GEOMETRY`.
    let ok = unsafe {
        DeviceIoControl(
            handle as _,
            IOCTL_DISK_GET_DRIVE_GEOMETRY,
            std::ptr::null(),
            0,
            std::ptr::addr_of_mut!(geom).cast(),
            u32::try_from(std::mem::size_of::<DISK_GEOMETRY>()).unwrap_or(0),
            &mut bytes_ret,
            std::ptr::null_mut(),
        )
    };
    if ok != 0 && geom.BytesPerSector >= 512 && geom.BytesPerSector.is_power_of_two() {
        Some(geom.BytesPerSector)
    } else {
        None
    }
}

#[cfg(target_os = "windows")]
fn query_handle_seek_penalty_ssd(handle: std::os::windows::io::RawHandle) -> Option<bool> {
    use windows_sys::Win32::System::IO::DeviceIoControl;
    use windows_sys::Win32::System::Ioctl::{
        DEVICE_SEEK_PENALTY_DESCRIPTOR, IOCTL_STORAGE_QUERY_PROPERTY, PropertyStandardQuery,
        STORAGE_PROPERTY_QUERY, StorageDeviceSeekPenaltyProperty,
    };

    let query = STORAGE_PROPERTY_QUERY {
        PropertyId: StorageDeviceSeekPenaltyProperty,
        QueryType: PropertyStandardQuery,
        AdditionalParameters: [0],
    };
    let mut desc = DEVICE_SEEK_PENALTY_DESCRIPTOR {
        Version: 0,
        Size: 0,
        IncursSeekPenalty: 0,
    };
    let mut bytes_ret = 0u32;
    // SAFETY: `handle` is a valid Win32 handle; `query` and `desc` match `IOCTL_STORAGE_QUERY_PROPERTY`.
    let ok = unsafe {
        DeviceIoControl(
            handle as _,
            IOCTL_STORAGE_QUERY_PROPERTY,
            std::ptr::addr_of!(query).cast(),
            u32::try_from(std::mem::size_of::<STORAGE_PROPERTY_QUERY>()).unwrap_or(12),
            std::ptr::addr_of_mut!(desc).cast(),
            u32::try_from(std::mem::size_of::<DEVICE_SEEK_PENALTY_DESCRIPTOR>()).unwrap_or(12),
            &mut bytes_ret,
            std::ptr::null_mut(),
        )
    };
    if ok == 0 {
        return None;
    }
    let raw = [
        desc.Version.to_le_bytes(),
        desc.Size.to_le_bytes(),
        [desc.IncursSeekPenalty, 0, 0, 0],
    ]
    .concat();
    parse_windows_seek_penalty_descriptor(&raw)
}

#[cfg(target_os = "windows")]
fn query_handle_storage_device_info(
    handle: std::os::windows::io::RawHandle,
) -> Option<WindowsStorageDeviceInfo> {
    use windows_sys::Win32::System::IO::DeviceIoControl;
    use windows_sys::Win32::System::Ioctl::{
        IOCTL_STORAGE_QUERY_PROPERTY, PropertyStandardQuery, STORAGE_PROPERTY_QUERY,
        StorageDeviceProperty,
    };

    let query = STORAGE_PROPERTY_QUERY {
        PropertyId: StorageDeviceProperty,
        QueryType: PropertyStandardQuery,
        AdditionalParameters: [0],
    };
    let mut buf = vec![0u8; 1024];
    let mut bytes_ret = 0u32;
    // SAFETY: `handle` is a valid Win32 handle and `buf` is 1024 bytes for `STORAGE_DEVICE_DESCRIPTOR`.
    let ok = unsafe {
        DeviceIoControl(
            handle as _,
            IOCTL_STORAGE_QUERY_PROPERTY,
            std::ptr::addr_of!(query).cast(),
            u32::try_from(std::mem::size_of::<STORAGE_PROPERTY_QUERY>()).unwrap_or(12),
            buf.as_mut_ptr().cast(),
            u32::try_from(buf.len()).unwrap_or(1024),
            &mut bytes_ret,
            std::ptr::null_mut(),
        )
    };
    if ok == 0 {
        return None;
    }
    let used = (bytes_ret as usize).min(buf.len());
    parse_windows_storage_device_descriptor(&buf[..used])
}

#[cfg(target_os = "windows")]
fn query_volume_fs_and_label(root_str: &str) -> (Option<String>, Option<String>) {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Storage::FileSystem::GetVolumeInformationW;

    let mut wide_root: Vec<u16> = std::ffi::OsStr::new(root_str).encode_wide().collect();
    wide_root.push(0);
    let mut vol_name = [0u16; 260];
    let mut fs_name = [0u16; 64];
    let mut serial = 0u32;
    let mut max_comp = 0u32;
    let mut flags = 0u32;

    // SAFETY: `wide_root` is null-terminated UTF-16 and output buffers have fixed capacities.
    let ok = unsafe {
        GetVolumeInformationW(
            wide_root.as_ptr(),
            vol_name.as_mut_ptr(),
            u32::try_from(vol_name.len()).unwrap_or(260),
            &mut serial,
            &mut max_comp,
            &mut flags,
            fs_name.as_mut_ptr(),
            u32::try_from(fs_name.len()).unwrap_or(64),
        )
    };
    if ok == 0 {
        return (None, None);
    }

    let label = utf16_nul_to_string(&vol_name);
    let fs = utf16_nul_to_string(&fs_name);
    (fs, label)
}

#[cfg(target_os = "windows")]
fn query_volume_total_bytes(root_str: &str) -> Option<u64> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Storage::FileSystem::GetDiskFreeSpaceExW;

    let mut wide_root: Vec<u16> = std::ffi::OsStr::new(root_str).encode_wide().collect();
    wide_root.push(0);
    let mut total_bytes = 0u64;
    // SAFETY: `wide_root` is null-terminated UTF-16 and `total_bytes` is a valid out-pointer.
    let ok = unsafe {
        GetDiskFreeSpaceExW(
            wide_root.as_ptr(),
            std::ptr::null_mut(),
            &mut total_bytes,
            std::ptr::null_mut(),
        )
    };
    (ok != 0 && total_bytes > 0).then_some(total_bytes)
}

#[cfg(target_os = "windows")]
fn probe_windows_header_enc_and_scheme(
    file: &std::fs::File,
    sector_size: u32,
) -> (EncryptionStatus, PartitionScheme) {
    use std::os::windows::fs::FileExt;
    let mut buf = [0u8; 8192];
    if let Ok(n) = file.seek_read(&mut buf, 0)
        && n > 0
    {
        let slice = &buf[..n];
        return (
            detect_encryption_from_header(slice),
            detect_partition_scheme(slice, sector_size),
        );
    }
    (EncryptionStatus::Unknown, PartitionScheme::Unknown)
}

#[cfg(target_os = "windows")]
pub fn list_drives() -> Result<Vec<DriveEntry>, RecoveryError> {
    use std::collections::HashMap;
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::io::AsRawHandle;
    use std::path::PathBuf;
    use windows_sys::Win32::Storage::FileSystem::{GetDriveTypeW, GetLogicalDrives};

    // SAFETY: `GetLogicalDrives` takes no pointers and returns a drive bitmask.
    let mask = unsafe { GetLogicalDrives() };
    let sys_drive = std::env::var("SystemDrive")
        .unwrap_or_else(|_| "C:".to_string())
        .to_ascii_uppercase();

    let mut entries = Vec::new();
    let mut mounts_by_disk: HashMap<u32, Vec<PathBuf>> = HashMap::new();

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

        let (filesystem, vol_label) = query_volume_fs_and_label(&root_str);
        let mut total_bytes = query_volume_total_bytes(&root_str).unwrap_or(0);
        let mut sector_size = 512u32;
        let mut is_ssd = None;
        let mut encryption = EncryptionStatus::Unknown;
        let mut scheme = PartitionScheme::Unknown;

        if let Ok(file) = open_readonly_device(&dev_path) {
            let handle = file.as_raw_handle();
            if total_bytes == 0
                && let Some(len) = query_handle_disk_length(handle)
            {
                total_bytes = len;
            }
            if let Some(sec) = query_handle_sector_size(handle) {
                sector_size = sec;
            }
            is_ssd = query_handle_seek_penalty_ssd(handle);
            let (enc, sch) = probe_windows_header_enc_and_scheme(&file, sector_size);
            encryption = enc;
            scheme = sch;
        }

        let mount_pb = PathBuf::from(&root_str);
        if let Some(disks) = resolve_win_disk_numbers(&mount_pb) {
            for d in disks {
                mounts_by_disk.entry(d).or_default().push(mount_pb.clone());
            }
        }

        let name = match vol_label {
            Some(lbl) if !lbl.is_empty() => format!("{lbl} ({letter}:)"),
            _ => format!("Drive {letter}:"),
        };

        entries.push(DriveEntry {
            id: format!("{letter}:"),
            name,
            device_path: dev_path,
            mount_points: vec![mount_pb],
            total_bytes,
            sector_size,
            filesystem,
            removable,
            is_ssd,
            is_system_volume,
            encryption,
            scheme,
        });
    }

    // Enumerate whole physical drives `\\.\PhysicalDrive0..15` via DeviceIoControl.
    for disk_idx in 0..16u32 {
        let dev_str = format!(r"\\.\PhysicalDrive{disk_idx}");
        let dev_path = PathBuf::from(&dev_str);
        let Ok(file) = open_readonly_device(&dev_path) else {
            continue;
        };
        let handle = file.as_raw_handle();
        let total_bytes = query_handle_disk_length(handle).unwrap_or(0);
        let sector_size = query_handle_sector_size(handle).unwrap_or(512);
        let is_ssd = query_handle_seek_penalty_ssd(handle);
        let dev_info = query_handle_storage_device_info(handle);
        let (encryption, scheme) = probe_windows_header_enc_and_scheme(&file, sector_size);

        let mount_points = mounts_by_disk.remove(&disk_idx).unwrap_or_default();
        let is_system_volume = mount_points.iter().any(|mp| {
            mp.to_string_lossy()
                .trim_end_matches('\\')
                .eq_ignore_ascii_case(&sys_drive)
        });
        let removable = dev_info.as_ref().is_some_and(|i| i.removable);
        let name = dev_info
            .and_then(|i| i.display_name())
            .unwrap_or_else(|| format!("PhysicalDrive{disk_idx}"));

        entries.push(DriveEntry {
            id: format!("PhysicalDrive{disk_idx}"),
            name,
            device_path: dev_path,
            mount_points,
            total_bytes,
            sector_size,
            filesystem: None,
            removable,
            is_ssd,
            is_system_volume,
            encryption,
            scheme,
        });
    }

    Ok(entries)
}

#[cfg(not(target_os = "windows"))]
pub fn list_drives() -> Result<Vec<DriveEntry>, RecoveryError> {
    Ok(Vec::new())
}

#[cfg(target_os = "windows")]
fn resolve_volume_root(path: &Path) -> Option<String> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Storage::FileSystem::GetVolumePathNameW;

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
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_string())
    }
}

#[cfg(target_os = "windows")]
pub(crate) fn resolve_win_disk_numbers(path: &Path) -> Option<std::collections::BTreeSet<u32>> {
    use std::collections::BTreeSet;
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Storage::FileSystem::IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS;
    use windows_sys::Win32::System::IO::DeviceIoControl;
    use windows_sys::Win32::System::Ioctl::{DISK_EXTENT, VOLUME_DISK_EXTENTS};

    // Verify our C ABI offsets match `windows-sys` on Windows targets.
    const _: () = assert!(std::mem::offset_of!(VOLUME_DISK_EXTENTS, Extents) == 8);
    const _: () = assert!(std::mem::size_of::<DISK_EXTENT>() == 24);
    const _: () = assert!(std::mem::offset_of!(DISK_EXTENT, DiskNumber) == 0);

    let path_str = path.to_string_lossy();
    if let Some(disk_num) = parse_windows_physical_drive_number(&path_str) {
        return Some(BTreeSet::from([disk_num]));
    }

    let vol_dev = if path_str.starts_with(r"\\.\") || path_str.starts_with(r"\\?\") {
        path_str.trim_end_matches('\\').to_string()
    } else {
        let trimmed = resolve_volume_root(path)?;
        format!(r"\\.\{trimmed}")
    };

    let file = open_volume_metadata_query(Path::new(&vol_dev)).ok()?;
    // 8-byte-aligned buffer (`VOLUME_DISK_EXTENTS` has align 8); 1024 bytes holds up to 42 extents.
    let mut buf = vec![0u64; 128];
    let buf_bytes = buf.len() * std::mem::size_of::<u64>();
    let mut bytes_ret = 0u32;
    // SAFETY: `file` is an open volume handle and `buf` is 8-byte aligned and `buf_bytes` long.
    let ok = unsafe {
        DeviceIoControl(
            file.as_raw_handle() as _,
            IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS,
            std::ptr::null(),
            0,
            buf.as_mut_ptr().cast(),
            u32::try_from(buf_bytes).unwrap_or(0),
            &mut bytes_ret,
            std::ptr::null_mut(),
        )
    };
    let ret_len = (bytes_ret as usize).min(buf_bytes);
    if ok == 0 || ret_len < std::mem::size_of::<u32>() {
        return None;
    }
    // SAFETY: `buf` is a live `Vec<u64>` of `buf_bytes` bytes and `ret_len <= buf_bytes`.
    let raw_bytes = unsafe { std::slice::from_raw_parts(buf.as_ptr().cast::<u8>(), ret_len) };
    parse_volume_disk_extents_bytes(raw_bytes)
}

#[cfg(target_os = "windows")]
pub fn check_destination(source: &Path, dest_dir: &Path) -> DestinationCheck {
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

    if !crate::drives::is_raw_block_device_path(source)
        && std::fs::symlink_metadata(source).is_err()
    {
        return DestinationCheck::Unknown {
            reason: format!("source path {} does not exist", source.display()),
        };
    }

    if std::fs::metadata(source).is_ok_and(|m| m.is_file())
        && let (Some(src_vol), Some(dst_vol)) = (
            resolve_volume_root(source),
            resolve_volume_root(&dest_probe),
        )
        && src_vol.eq_ignore_ascii_case(&dst_vol)
    {
        return DestinationCheck::SameDrive {
            reason: format!("source image and destination share Windows volume ({src_vol})"),
        };
    }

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

/// Decoded metadata from Windows `IOCTL_STORAGE_QUERY_PROPERTY` (`StorageDeviceProperty`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WindowsStorageDeviceInfo {
    /// Vendor identifier string, if present.
    pub vendor: Option<String>,
    /// Product/model identifier string, if present.
    pub product: Option<String>,
    /// Whether `RemovableMedia` or `BusTypeUsb` (`7`) is set.
    pub removable: bool,
    /// Raw `STORAGE_BUS_TYPE` code.
    pub bus_type: u32,
}

impl WindowsStorageDeviceInfo {
    /// Formats a clean display name combining `vendor` and `product`.
    #[must_use]
    pub fn display_name(&self) -> Option<String> {
        let parts: Vec<&str> = [self.vendor.as_deref(), self.product.as_deref()]
            .into_iter()
            .flatten()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .collect();
        if parts.is_empty() {
            None
        } else {
            Some(parts.join(" "))
        }
    }
}

fn read_cstr_at_offset(raw: &[u8], offset: u32) -> Option<String> {
    let off = usize::try_from(offset).ok()?;
    if off == 0 || off >= raw.len() {
        return None;
    }
    let tail = &raw[off..];
    let nul_pos = tail.iter().position(|&b| b == 0).unwrap_or(tail.len());
    let s = String::from_utf8_lossy(&tail[..nul_pos]).trim().to_string();
    (!s.is_empty()).then_some(s)
}

/// Parses a `STORAGE_DEVICE_DESCRIPTOR` byte buffer returned by `IOCTL_STORAGE_QUERY_PROPERTY`.
pub fn parse_windows_storage_device_descriptor(raw: &[u8]) -> Option<WindowsStorageDeviceInfo> {
    // STORAGE_DEVICE_DESCRIPTOR header is 36 bytes before RawDeviceProperties:
    // Version(0..4), Size(4..8), DeviceType(8), DeviceTypeModifier(9), RemovableMedia(10),
    // CommandQueueing(11), VendorIdOffset(12..16), ProductIdOffset(16..20),
    // ProductRevisionOffset(20..24), SerialNumberOffset(24..28), BusType(28..32), RawPropertiesLength(32..36).
    if raw.len() < 36 {
        return None;
    }
    let removable_media = raw[10] != 0;
    let vendor_off = u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]);
    let product_off = u32::from_le_bytes([raw[16], raw[17], raw[18], raw[19]]);
    let bus_type = u32::from_le_bytes([raw[28], raw[29], raw[30], raw[31]]);

    const BUS_TYPE_USB: u32 = 7;
    Some(WindowsStorageDeviceInfo {
        vendor: read_cstr_at_offset(raw, vendor_off),
        product: read_cstr_at_offset(raw, product_off),
        removable: removable_media || bus_type == BUS_TYPE_USB,
        bus_type,
    })
}

/// Parses a `DEVICE_SEEK_PENALTY_DESCRIPTOR` byte buffer (`IncursSeekPenalty == 0` -> `Some(true)` SSD).
pub fn parse_windows_seek_penalty_descriptor(raw: &[u8]) -> Option<bool> {
    // Version(0..4), Size(4..8), IncursSeekPenalty(8)
    if raw.len() < 9 {
        return None;
    }
    let size = u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]);
    if size < 9 && size != 0 {
        return None;
    }
    Some(raw[8] == 0)
}

/// Parses a `GET_LENGTH_INFORMATION` byte buffer (`IOCTL_DISK_GET_LENGTH_INFO`).
pub fn parse_windows_disk_length_info(raw: &[u8]) -> Option<u64> {
    if raw.len() < 8 {
        return None;
    }
    let len = i64::from_le_bytes([
        raw[0], raw[1], raw[2], raw[3], raw[4], raw[5], raw[6], raw[7],
    ]);
    (len > 0).then_some(len as u64)
}

/// Converts a null-terminated UTF-16 slice (such as `GetVolumeInformationW` buffers) to `Option<String>`.
pub fn utf16_nul_to_string(buf: &[u16]) -> Option<String> {
    let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    let s = String::from_utf16_lossy(&buf[..len]).trim().to_string();
    (!s.is_empty()).then_some(s)
}

/// Parses `\\.\PhysicalDriveN` or `\\?\PhysicalDriveN` (case-insensitive) into physical disk index `N`.
pub(crate) fn parse_windows_physical_drive_number(path_str: &str) -> Option<u32> {
    let rest = path_str
        .strip_prefix(r"\\.\")
        .or_else(|| path_str.strip_prefix(r"\\?\"))?;
    let trimmed = rest.trim_end_matches('\\');
    let prefix = "physicaldrive";
    if trimmed.len() <= prefix.len() || !trimmed[..prefix.len()].eq_ignore_ascii_case(prefix) {
        return None;
    }
    trimmed[prefix.len()..].parse::<u32>().ok()
}

/// Parses a `VOLUME_DISK_EXTENTS` byte buffer returned by `IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS`.
///
/// Fails closed (`None`) if `raw` is truncated before `NumberOfDiskExtents` or any extent's
/// `DiskNumber` field (`off + 4 <= raw.len()`).
pub(crate) fn parse_volume_disk_extents_bytes(
    raw: &[u8],
) -> Option<std::collections::BTreeSet<u32>> {
    const EXTENTS_OFFSET: usize = 8;
    const DISK_EXTENT_SIZE: usize = 24;

    if raw.len() < std::mem::size_of::<u32>() {
        return None;
    }
    let count = u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]) as usize;
    if count == 0 {
        return None;
    }
    let mut set = std::collections::BTreeSet::new();
    for i in 0..count {
        let off = EXTENTS_OFFSET.checked_add(i.checked_mul(DISK_EXTENT_SIZE)?)?;
        if off.checked_add(4)? > raw.len() {
            return None;
        }
        let disk_num = u32::from_le_bytes([raw[off], raw[off + 1], raw[off + 2], raw[off + 3]]);
        set.insert(disk_num);
    }
    Some(set)
}

/// Extracts a normalized Windows drive letter root (e.g. `"C:"`) from raw volume paths such as
/// `\\.\C:`, `\\?\C:`, `C:`, or `C:\`. Returns `None` for physical drives or shadow copy paths.
#[must_use]
pub fn parse_windows_drive_letter_path(path: &Path) -> Option<String> {
    let raw = path.to_string_lossy();
    let trimmed = raw
        .strip_prefix(r"\\.\")
        .or_else(|| raw.strip_prefix(r"\\?\"))
        .unwrap_or(raw.as_ref())
        .trim_end_matches(['\\', '/']);
    let bytes = trimmed.as_bytes();
    if bytes.len() == 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        Some(format!("{}:", (bytes[0] as char).to_ascii_uppercase()))
    } else {
        None
    }
}

/// Validates and normalizes a Windows VSS shadow copy device path
/// (`\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy<N>`).
#[must_use]
pub fn is_valid_vss_shadow_device_path(candidate: &str) -> bool {
    let trimmed = candidate.trim().trim_end_matches('\\');
    const PREFIX: &str = r"\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy";
    if trimmed.len() <= PREFIX.len() || !trimmed[..PREFIX.len()].eq_ignore_ascii_case(PREFIX) {
        return false;
    }
    let suffix = &trimmed[PREFIX.len()..];
    !suffix.is_empty() && suffix.bytes().all(|b| b.is_ascii_digit())
}

fn shadow_copy_number(path: &str) -> u64 {
    const PREFIX_LEN: usize = r"\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy".len();
    path.trim()
        .trim_end_matches('\\')
        .get(PREFIX_LEN..)
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(0)
}

/// Parses read-only `vssadmin list shadows` stdout into validated VSS shadow copy paths
/// (`\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy<N>`), optionally filtered by `volume_letter`
/// (e.g. `"C:"`), sorted newest (highest shadow index) first.
#[must_use]
pub fn parse_vss_shadow_copy_paths(output: &str, volume_letter: Option<&str>) -> Vec<String> {
    let target_vol = volume_letter
        .and_then(|v| parse_windows_drive_letter_path(Path::new(v)))
        .map(|v| format!("({v})"));

    let mut current_vol_matches = target_vol.is_none();
    let mut paths: Vec<String> = Vec::new();

    for raw_line in output.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        if let Some(ref want) = target_vol {
            if line.to_ascii_lowercase().starts_with("original volume:") {
                current_vol_matches = line
                    .to_ascii_uppercase()
                    .contains(&want.to_ascii_uppercase());
                continue;
            }
            if line
                .to_ascii_lowercase()
                .starts_with("contents of shadow copy set")
            {
                current_vol_matches = false;
                continue;
            }
        }
        if !current_vol_matches {
            continue;
        }
        if let Some(pos) = line.find(r"\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy") {
            let candidate = line[pos..].trim().trim_end_matches(['\\', '"', '\'']);
            if is_valid_vss_shadow_device_path(candidate)
                && !paths.iter().any(|p| p.eq_ignore_ascii_case(candidate))
            {
                paths.push(candidate.to_string());
            }
        }
    }

    paths.sort_by_key(|p| std::cmp::Reverse(shadow_copy_number(p)));
    paths
}

/// Parses read-only WMI/CIM JSON output from `Get-CimInstance Win32_ShadowCopy | Select-Object
/// DeviceObject,VolumeName | ConvertTo-Json` into validated VSS shadow copy paths, sorted newest
/// first.
#[must_use]
pub fn parse_vss_cim_shadow_copies_json(
    json_str: &str,
    volume_letter: Option<&str>,
) -> Vec<String> {
    let trimmed = json_str.trim();
    if trimmed.is_empty() {
        return Vec::new();
    }
    let Ok(val) = serde_json::from_str::<serde_json::Value>(trimmed) else {
        return Vec::new();
    };
    let items: Vec<&serde_json::Value> = match &val {
        serde_json::Value::Array(arr) => arr.iter().collect(),
        serde_json::Value::Object(_) => vec![&val],
        _ => return Vec::new(),
    };
    let want_vol = volume_letter.and_then(|v| parse_windows_drive_letter_path(Path::new(v)));
    let mut out = Vec::new();
    for item in items {
        let Some(dev) = item.get("DeviceObject").and_then(|v| v.as_str()) else {
            continue;
        };
        if let Some(ref want) = want_vol
            && let Some(vol_name) = item.get("VolumeName").and_then(|v| v.as_str())
        {
            let upper = vol_name.to_ascii_uppercase();
            if !upper.contains(&want.to_ascii_uppercase()) && !upper.starts_with(r"\\?\VOLUME{") {
                continue;
            }
        }
        let normalized = dev.trim().trim_end_matches('\\');
        if is_valid_vss_shadow_device_path(normalized)
            && !out
                .iter()
                .any(|p: &String| p.eq_ignore_ascii_case(normalized))
        {
            out.push(normalized.to_string());
        }
    }
    out.sort_by_key(|p| std::cmp::Reverse(shadow_copy_number(p)));
    out
}

/// Returns `true` when an `std::io::Error` represents Windows `ERROR_ACCESS_DENIED` (`5`),
/// `ERROR_SHARING_VIOLATION` (`32`), or `ErrorKind::PermissionDenied`.
#[must_use]
pub fn is_windows_lock_or_access_error(err: &std::io::Error) -> bool {
    err.kind() == std::io::ErrorKind::PermissionDenied || matches!(err.raw_os_error(), Some(5 | 32))
}

/// Attempts to open `path` strictly read-only via `open_fn`. If `open_fn` fails with
/// `ERROR_ACCESS_DENIED` (`5`) or `ERROR_SHARING_VIOLATION` (`32`) on a Windows drive-letter
/// volume path (`\\.\C:`), queries existing read-only VSS shadow copy paths via `query_vss` and
/// opens the newest available shadow copy read-only (`O_RDONLY` / `GENERIC_READ`).
pub fn open_readonly_device_with_vss_fallback<T, FOpen, FQuery>(
    path: &Path,
    mut open_fn: FOpen,
    mut query_vss: FQuery,
) -> std::io::Result<T>
where
    FOpen: FnMut(&Path) -> std::io::Result<T>,
    FQuery: FnMut(&str) -> Vec<String>,
{
    match open_fn(path) {
        Ok(handle) => Ok(handle),
        Err(orig_err) => {
            if !is_windows_lock_or_access_error(&orig_err) {
                return Err(orig_err);
            }
            let Some(vol_letter) = parse_windows_drive_letter_path(path) else {
                return Err(orig_err);
            };
            let shadows = query_vss(&vol_letter);
            for shadow_path in shadows {
                if !is_valid_vss_shadow_device_path(&shadow_path) {
                    continue;
                }
                if let Ok(handle) = open_fn(Path::new(&shadow_path)) {
                    return Ok(handle);
                }
            }
            Err(orig_err)
        }
    }
}

#[cfg(target_os = "windows")]
fn query_vss_shadows_readonly(vol_letter: &str) -> Vec<String> {
    const VSS_CMD_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);
    const VSS_CMD_MAX_BYTES: usize = 2 * 1024 * 1024;
    // Strictly read-only query of existing shadow copies (never creates/deletes snapshots).
    let for_arg = format!("/for={vol_letter}");
    if let Ok(out) = broomie_platform::cmd::run_command_bounded(
        "vssadmin",
        &["list", "shadows", &for_arg],
        &[],
        VSS_CMD_TIMEOUT,
        VSS_CMD_MAX_BYTES,
    ) && out.status.success()
    {
        let stdout = String::from_utf8_lossy(&out.stdout);
        let parsed = parse_vss_shadow_copy_paths(&stdout, Some(vol_letter));
        if !parsed.is_empty() {
            return parsed;
        }
    }
    if let Ok(out) = broomie_platform::cmd::run_command_bounded(
        "powershell",
        &[
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            "Get-CimInstance Win32_ShadowCopy | Select-Object DeviceObject,VolumeName | ConvertTo-Json -Compress",
        ],
        &[],
        VSS_CMD_TIMEOUT,
        VSS_CMD_MAX_BYTES,
    ) && out.status.success()
    {
        let stdout = String::from_utf8_lossy(&out.stdout);
        return parse_vss_cim_shadow_copies_json(&stdout, Some(vol_letter));
    }
    Vec::new()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_windows_physical_drive_paths() {
        assert_eq!(
            parse_windows_physical_drive_number(r"\\.\PhysicalDrive0"),
            Some(0)
        );
        assert_eq!(
            parse_windows_physical_drive_number(r"\\.\physicaldrive12"),
            Some(12)
        );
        assert_eq!(
            parse_windows_physical_drive_number(r"\\?\PhysicalDrive3\"),
            Some(3)
        );
        assert_eq!(parse_windows_physical_drive_number(r"\\.\C:"), None);
        assert_eq!(
            parse_windows_physical_drive_number(r"\\.\PhysicalDrive"),
            None
        );
        assert_eq!(
            parse_windows_physical_drive_number(r"\\.\PhysicalDrive1a"),
            None
        );
        assert_eq!(
            parse_windows_physical_drive_number(r"C:\PhysicalDrive0"),
            None
        );
    }

    #[test]
    fn parses_volume_disk_extents_with_bounds_checks() {
        // 2 extents: disk 0 and disk 3
        let mut buf = vec![0u8; 8 + 2 * 24];
        buf[0..4].copy_from_slice(&2u32.to_le_bytes());
        buf[8..12].copy_from_slice(&0u32.to_le_bytes());
        buf[32..36].copy_from_slice(&3u32.to_le_bytes());
        let set = parse_volume_disk_extents_bytes(&buf);
        assert_eq!(set, Some(std::collections::BTreeSet::from([0, 3])));

        // Truncated before u32 count
        assert_eq!(parse_volume_disk_extents_bytes(&[1, 0, 0]), None);
        // Zero extents
        assert_eq!(parse_volume_disk_extents_bytes(&[0, 0, 0, 0]), None);
        // Truncated before second extent's DiskNumber
        assert_eq!(parse_volume_disk_extents_bytes(&buf[..35]), None);
    }

    #[test]
    fn parses_windows_ioctl_descriptors_and_bitlocker_header_cross_platform() {
        // STORAGE_DEVICE_DESCRIPTOR with Vendor="Samsung", Product="990 PRO", BusType=17 (NVMe)
        let mut sdd = vec![0u8; 64];
        sdd[0..4].copy_from_slice(&40u32.to_le_bytes());
        sdd[4..8].copy_from_slice(&64u32.to_le_bytes());
        sdd[10] = 0; // RemovableMedia = false
        sdd[12..16].copy_from_slice(&36u32.to_le_bytes());
        sdd[16..20].copy_from_slice(&44u32.to_le_bytes());
        sdd[28..32].copy_from_slice(&17u32.to_le_bytes()); // BusTypeNvme
        sdd[36..43].copy_from_slice(b"Samsung");
        sdd[44..51].copy_from_slice(b"990 PRO");

        let info = parse_windows_storage_device_descriptor(&sdd).expect("sdd");
        assert_eq!(info.vendor.as_deref(), Some("Samsung"));
        assert_eq!(info.product.as_deref(), Some("990 PRO"));
        assert_eq!(info.display_name().as_deref(), Some("Samsung 990 PRO"));
        assert!(!info.removable);

        // USB removable detection via BusTypeUsb (7) even if RemovableMedia == 0
        sdd[28..32].copy_from_slice(&7u32.to_le_bytes());
        assert!(
            parse_windows_storage_device_descriptor(&sdd)
                .expect("usb sdd")
                .removable
        );

        // DEVICE_SEEK_PENALTY_DESCRIPTOR: IncursSeekPenalty = 0 -> SSD (true); 1 -> HDD (false)
        let mut seek = [0u8; 12];
        seek[4..8].copy_from_slice(&12u32.to_le_bytes());
        seek[8] = 0;
        assert_eq!(parse_windows_seek_penalty_descriptor(&seek), Some(true));
        seek[8] = 1;
        assert_eq!(parse_windows_seek_penalty_descriptor(&seek), Some(false));

        // GET_LENGTH_INFORMATION
        let len_bytes = (512_000_000_000i64).to_le_bytes();
        assert_eq!(
            parse_windows_disk_length_info(&len_bytes),
            Some(512_000_000_000)
        );

        // -FVE-FS- BitLocker signature at offset 3
        let mut bitlocker_vbr = [0u8; 512];
        bitlocker_vbr[3..11].copy_from_slice(b"-FVE-FS-");
        assert_eq!(
            detect_encryption_from_header(&bitlocker_vbr),
            EncryptionStatus::BitLocker
        );

        // GetVolumeInformationW UTF-16 buffer decoding
        let ntfs_u16: Vec<u16> = "NTFS\0\0".encode_utf16().collect();
        assert_eq!(utf16_nul_to_string(&ntfs_u16).as_deref(), Some("NTFS"));
    }
}
