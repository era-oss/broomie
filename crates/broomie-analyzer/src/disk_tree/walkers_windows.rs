#[cfg(windows)]
struct WinHandleGuard(windows_sys::Win32::Foundation::HANDLE);

#[cfg(windows)]
impl Drop for WinHandleGuard {
    fn drop(&mut self) {
        use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
        if self.0 != INVALID_HANDLE_VALUE && !self.0.is_null() {
            // SAFETY: `self.0` was returned by `CreateFileW` and has not yet been closed.
            unsafe {
                CloseHandle(self.0);
            }
        }
    }
}

#[cfg(windows)]
fn encode_wide_nul(path: &std::path::Path) -> Vec<u16> {
    use std::os::windows::ffi::OsStrExt;
    path.as_os_str().encode_wide().chain(Some(0)).collect()
}

#[cfg(windows)]
pub(super) fn query_windows_volume_cluster_size(path: &std::path::Path) -> u64 {
    use windows_sys::Win32::Storage::FileSystem::{GetDiskFreeSpaceW, GetVolumePathNameW};

    const DEFAULT_CLUSTER_BYTES: u64 = 4096;
    let wide = encode_wide_nul(path);
    let mut vol_buf = vec![0u16; wide.len().saturating_add(32).max(260)];
    // SAFETY: `wide` is NUL-terminated UTF-16 and `vol_buf` has `vol_buf.len()` writable UTF-16 code units.
    let vol_ok =
        unsafe { GetVolumePathNameW(wide.as_ptr(), vol_buf.as_mut_ptr(), vol_buf.len() as u32) };
    let root_ptr = if vol_ok != 0 {
        vol_buf.as_ptr()
    } else {
        wide.as_ptr()
    };

    let mut sectors_per_cluster: u32 = 0;
    let mut bytes_per_sector: u32 = 0;
    // SAFETY: `root_ptr` is NUL-terminated UTF-16 and output pointers reference valid stack integers.
    let ok = unsafe {
        GetDiskFreeSpaceW(
            root_ptr,
            &raw mut sectors_per_cluster,
            &raw mut bytes_per_sector,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        )
    };
    if ok != 0 && sectors_per_cluster > 0 && bytes_per_sector > 0 {
        u64::from(sectors_per_cluster).saturating_mul(u64::from(bytes_per_sector))
    } else {
        DEFAULT_CLUSTER_BYTES
    }
}

#[cfg(windows)]
fn query_windows_compressed_file_size_wide(wide: &[u16]) -> Option<u64> {
    use windows_sys::Win32::Foundation::{GetLastError, NO_ERROR, SetLastError};
    use windows_sys::Win32::Storage::FileSystem::{GetCompressedFileSizeW, INVALID_FILE_SIZE};

    // SAFETY: Resetting the calling thread's error slot before `GetCompressedFileSizeW`
    // ensures `INVALID_FILE_SIZE` is only treated as an error when `GetCompressedFileSizeW` fails.
    unsafe {
        SetLastError(NO_ERROR);
    }
    let mut high: u32 = 0;
    // SAFETY: `wide` is NUL-terminated UTF-16 and `high` is valid writable stack storage.
    let low = unsafe { GetCompressedFileSizeW(wide.as_ptr(), &raw mut high) };
    if low == INVALID_FILE_SIZE {
        // SAFETY: `GetLastError` reads the calling thread's last-error slot immediately after `GetCompressedFileSizeW`.
        let err = unsafe { GetLastError() };
        if err != NO_ERROR {
            return None;
        }
    }
    Some((u64::from(high) << 32) | u64::from(low))
}

#[cfg(windows)]
fn query_windows_compression_info_handle(
    raw_handle: windows_sys::Win32::Foundation::HANDLE,
) -> Option<u64> {
    use std::ffi::c_void;
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_COMPRESSION_INFO, FileCompressionInfo, GetFileInformationByHandleEx,
    };

    let mut comp_info = FILE_COMPRESSION_INFO::default();
    // SAFETY: `raw_handle` is a valid open file handle and `comp_info` holds `FILE_COMPRESSION_INFO`.
    let ok = unsafe {
        GetFileInformationByHandleEx(
            raw_handle,
            FileCompressionInfo,
            (&raw mut comp_info).cast::<c_void>(),
            std::mem::size_of::<FILE_COMPRESSION_INFO>() as u32,
        )
    };
    (ok != 0 && comp_info.CompressedFileSize >= 0).then_some(comp_info.CompressedFileSize as u64)
}

#[cfg(windows)]
fn query_windows_standard_alloc_handle(
    raw_handle: windows_sys::Win32::Foundation::HANDLE,
) -> Option<u64> {
    use std::ffi::c_void;
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_STANDARD_INFO, FileStandardInfo, GetFileInformationByHandleEx,
    };

    let mut std_info = FILE_STANDARD_INFO::default();
    // SAFETY: `raw_handle` is a valid open file handle and `std_info` holds `FILE_STANDARD_INFO`.
    let ok = unsafe {
        GetFileInformationByHandleEx(
            raw_handle,
            FileStandardInfo,
            (&raw mut std_info).cast::<c_void>(),
            std::mem::size_of::<FILE_STANDARD_INFO>() as u32,
        )
    };
    (ok != 0 && std_info.AllocationSize >= 0).then_some(std_info.AllocationSize as u64)
}

#[cfg(windows)]
fn open_windows_attributes_handle(wide: &[u16]) -> Option<WinHandleGuard> {
    use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
        FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
    };

    // SAFETY: `wide` is NUL-terminated UTF-16 and security/template pointers are null per `CreateFileW`.
    let raw_handle = unsafe {
        CreateFileW(
            wide.as_ptr(),
            FILE_READ_ATTRIBUTES,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            std::ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
            std::ptr::null_mut(),
        )
    };
    if raw_handle == INVALID_HANDLE_VALUE || raw_handle.is_null() {
        None
    } else {
        Some(WinHandleGuard(raw_handle))
    }
}

#[cfg(windows)]
pub(super) fn query_windows_compressed_file_size(path: &std::path::Path) -> Option<u64> {
    let wide = encode_wide_nul(path);
    if let Some(bytes) = query_windows_compressed_file_size_wide(&wide) {
        return Some(bytes);
    }
    let guard = open_windows_attributes_handle(&wide)?;
    query_windows_compression_info_handle(guard.0)
}

#[cfg(windows)]
pub(super) fn probe_windows_file_identity_and_alloc(
    path: &std::path::Path,
    meta: &std::fs::Metadata,
    cluster_size: u64,
    is_placeholder: bool,
) -> (u64, u64, bool, u64) {
    use std::os::windows::fs::MetadataExt;
    use windows_sys::Win32::Storage::FileSystem::{
        BY_HANDLE_FILE_INFORMATION, FILE_ATTRIBUTE_COMPRESSED, FILE_ATTRIBUTE_SPARSE_FILE,
        GetFileInformationByHandle,
    };

    let attrs = meta.file_attributes();
    let is_sparse_or_compressed =
        (attrs & (FILE_ATTRIBUTE_SPARSE_FILE | FILE_ATTRIBUTE_COMPRESSED)) != 0;
    let wide = encode_wide_nul(path);
    let handle_guard = open_windows_attributes_handle(&wide);

    let (dev, ino, is_hardlink) = if let Some(ref guard) = handle_guard {
        let mut info = BY_HANDLE_FILE_INFORMATION::default();
        // SAFETY: `guard.0` is an open file handle and `info` is valid writable stack storage.
        let ok = unsafe { GetFileInformationByHandle(guard.0, &raw mut info) };
        if ok != 0 {
            super::aggregation::windows_file_identity_from_raw(
                info.dwVolumeSerialNumber,
                info.nFileIndexHigh,
                info.nFileIndexLow,
                info.nNumberOfLinks,
            )
        } else {
            (0, 0, false)
        }
    } else {
        (0, 0, false)
    };

    if is_placeholder {
        return (dev, ino, is_hardlink, 0);
    }

    let compressed_size = if is_sparse_or_compressed {
        query_windows_compressed_file_size_wide(&wide).or_else(|| {
            handle_guard
                .as_ref()
                .and_then(|guard| query_windows_compression_info_handle(guard.0))
        })
    } else {
        None
    };
    let std_alloc_size = handle_guard
        .as_ref()
        .and_then(|guard| query_windows_standard_alloc_handle(guard.0));
    let allocated = super::aggregation::resolve_windows_allocated_size(
        meta.len(),
        cluster_size,
        false,
        is_sparse_or_compressed,
        compressed_size,
        std_alloc_size,
    );
    (dev, ino, is_hardlink, allocated)
}

#[cfg(target_os = "windows")]
pub(super) mod windows_mft {
    use std::collections::{HashMap, HashSet};
    use std::ffi::c_void;
    use std::path::Path;

    use chrono::{DateTime, Utc};
    use tokio_util::sync::CancellationToken;
    use windows_sys::Win32::Foundation::{
        CloseHandle, ERROR_HANDLE_EOF, GENERIC_READ, GetLastError, HANDLE, INVALID_HANDLE_VALUE,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, FILE_ATTRIBUTE_COMPRESSED, FILE_ATTRIBUTE_DIRECTORY,
        FILE_ATTRIBUTE_SPARSE_FILE, FILE_BASIC_INFO, FILE_BEGIN, FILE_COMPRESSION_INFO,
        FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_ID_DESCRIPTOR,
        FILE_ID_DESCRIPTOR_0, FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE, FILE_SHARE_READ,
        FILE_SHARE_WRITE, FILE_STANDARD_INFO, FileBasicInfo, FileCompressionInfo, FileIdType,
        FileStandardInfo, GetFileInformationByHandleEx, OPEN_EXISTING, OpenFileById, ReadFile,
        SetFilePointerEx,
    };
    use windows_sys::Win32::System::IO::DeviceIoControl;
    use windows_sys::Win32::System::Ioctl::{
        FSCTL_ENUM_USN_DATA, FSCTL_GET_NTFS_VOLUME_DATA, MFT_ENUM_DATA_V0, NTFS_VOLUME_DATA_BUFFER,
        USN_RECORD_V2,
    };

    use super::super::{
        DiskTreeNode, DiskTreeScanExtras, MftExtendedRecord, WIN_CLOUD_PLACEHOLDER_MASK,
        build_disk_tree_from_extended_mft_records, extract_mft_record_data_runs,
        merge_extended_mft_records, node_name, parse_extended_mft_records_into,
        parse_ntfs_boot_sector, resolve_mft_root_frn, windows_filetime_to_utc,
    };

    const NTFS_ROOT_FRN: u64 = 5;
    const FRN_MASK: u64 = 0x0000_FFFF_FFFF_FFFF;

    struct HandleGuard(HANDLE);

    impl Drop for HandleGuard {
        fn drop(&mut self) {
            if self.0 != INVALID_HANDLE_VALUE && !self.0.is_null() {
                // SAFETY: `self.0` is an open Win32 volume handle obtained from `CreateFileW`
                // and has not yet been closed.
                unsafe {
                    CloseHandle(self.0);
                }
            }
        }
    }

    fn parse_volume_drive_letter(root: &Path) -> Option<char> {
        let raw = root.to_str()?;
        let trimmed = raw.strip_prefix(r"\\?\").unwrap_or(raw);
        let bytes = trimmed.as_bytes();
        if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
            return Some((bytes[0] as char).to_ascii_uppercase());
        }
        None
    }

    struct UsnFileInfo {
        allocated_bytes: u64,
        apparent_bytes: u64,
        modified_at: Option<DateTime<Utc>>,
    }

    fn query_file_info_by_id(
        volume_handle: HANDLE,
        raw_frn: u64,
        file_attributes: u32,
        is_cloud: bool,
    ) -> Option<UsnFileInfo> {
        let desc = FILE_ID_DESCRIPTOR {
            dwSize: std::mem::size_of::<FILE_ID_DESCRIPTOR>() as u32,
            Type: FileIdType,
            Anonymous: FILE_ID_DESCRIPTOR_0 {
                FileId: raw_frn as i64,
            },
        };
        // SAFETY: `volume_handle` is a valid open NTFS volume handle, `desc` is a fully
        // initialized `FILE_ID_DESCRIPTOR` with `dwSize` matching its byte size and
        // `Type == FileIdType`, and `lpSecurityAttributes` is null as allowed by `OpenFileById`.
        let file_handle = unsafe {
            OpenFileById(
                volume_handle,
                &desc,
                FILE_READ_ATTRIBUTES,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                std::ptr::null(),
                FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
            )
        };
        if file_handle == INVALID_HANDLE_VALUE || file_handle.is_null() {
            return None;
        }
        let _file_guard = HandleGuard(file_handle);

        let mut std_info = FILE_STANDARD_INFO::default();
        // SAFETY: `file_handle` is valid and `std_info` is writable for `FILE_STANDARD_INFO` bytes.
        let std_ok = unsafe {
            GetFileInformationByHandleEx(
                file_handle,
                FileStandardInfo,
                (&raw mut std_info).cast::<c_void>(),
                std::mem::size_of::<FILE_STANDARD_INFO>() as u32,
            )
        };
        if std_ok == 0 || std_info.EndOfFile < 0 {
            return None;
        }

        let apparent_bytes = std_info.EndOfFile as u64;
        let allocated_bytes = if is_cloud {
            0
        } else if (file_attributes & (FILE_ATTRIBUTE_SPARSE_FILE | FILE_ATTRIBUTE_COMPRESSED)) != 0
        {
            let mut comp_info = FILE_COMPRESSION_INFO::default();
            // SAFETY: `file_handle` is valid and `comp_info` is writable for `FILE_COMPRESSION_INFO` bytes.
            let comp_ok = unsafe {
                GetFileInformationByHandleEx(
                    file_handle,
                    FileCompressionInfo,
                    (&raw mut comp_info).cast::<c_void>(),
                    std::mem::size_of::<FILE_COMPRESSION_INFO>() as u32,
                )
            };
            if comp_ok != 0 && comp_info.CompressedFileSize >= 0 {
                comp_info.CompressedFileSize as u64
            } else {
                u64::try_from(std_info.AllocationSize).unwrap_or(apparent_bytes)
            }
        } else {
            u64::try_from(std_info.AllocationSize).unwrap_or(apparent_bytes)
        };

        let mut basic_info = FILE_BASIC_INFO::default();
        // SAFETY: `file_handle` is valid and `basic_info` is writable for `FILE_BASIC_INFO` bytes.
        let basic_ok = unsafe {
            GetFileInformationByHandleEx(
                file_handle,
                FileBasicInfo,
                (&raw mut basic_info).cast::<c_void>(),
                std::mem::size_of::<FILE_BASIC_INFO>() as u32,
            )
        };
        let modified_at = if basic_ok != 0 {
            u64::try_from(basic_info.LastWriteTime)
                .ok()
                .and_then(windows_filetime_to_utc)
        } else {
            None
        };

        Some(UsnFileInfo {
            allocated_bytes,
            apparent_bytes,
            modified_at,
        })
    }

    fn read_volume_at(handle: HANDLE, offset: i64, buf: &mut [u8]) -> bool {
        let mut new_pos: i64 = 0;
        // SAFETY: `handle` is an open Win32 volume handle and `new_pos` is valid writable
        // stack storage for `SetFilePointerEx`.
        let seek_ok = unsafe { SetFilePointerEx(handle, offset, &mut new_pos, FILE_BEGIN) };
        if seek_ok == 0 || new_pos != offset {
            return false;
        }
        let mut total_read = 0usize;
        while total_read < buf.len() {
            let remaining = (buf.len() - total_read).min(u32::MAX as usize) as u32;
            let mut bytes_read: u32 = 0;
            // SAFETY: `handle` is open for `GENERIC_READ`, the slice starting at
            // `buf[total_read..]` has at least `remaining` writable bytes, and `bytes_read`
            // is valid stack storage.
            let ok = unsafe {
                ReadFile(
                    handle,
                    buf.as_mut_ptr().add(total_read),
                    remaining,
                    &raw mut bytes_read,
                    std::ptr::null_mut(),
                )
            };
            if ok == 0 || bytes_read == 0 {
                return false;
            }
            total_read += bytes_read as usize;
        }
        true
    }

    fn try_scan_ntfs_mft_direct_with_handle(
        handle: HANDLE,
        root: &Path,
        max_depth: Option<usize>,
        cancel: &CancellationToken,
    ) -> Option<(DiskTreeNode, DiskTreeScanExtras)> {
        if cancel.is_cancelled() {
            return None;
        }
        // Read 4096 bytes so raw unbuffered reads succeed on 4Kn NVMe physical sectors; the BPB sits in the first 512 bytes.
        let mut boot_buf = [0u8; 4096];
        if !read_volume_at(handle, 0, &mut boot_buf) {
            return None;
        }
        let boot = parse_ntfs_boot_sector(&boot_buf[..512])?;
        let sector_size = usize::from(boot.bytes_per_sector);
        let rec0_offset = i64::try_from(boot.mft_lcn.checked_mul(boot.cluster_size)?).ok()?;
        let rec0_read_len = boot.mft_record_size.max(sector_size);
        let mut rec0_buf = vec![0u8; rec0_read_len];
        if !read_volume_at(handle, rec0_offset, &mut rec0_buf) {
            return None;
        }
        let runs =
            extract_mft_record_data_runs(&rec0_buf[..boot.mft_record_size], boot.cluster_size)?;

        const MAX_MFT_READ_BYTES: u64 = 2 * 1024 * 1024 * 1024;
        let chunk_target = (1024 * 1024usize)
            .max(boot.mft_record_size)
            .max(sector_size);
        let align_unit = boot.mft_record_size.max(sector_size);
        let chunk_cap = (chunk_target / align_unit).max(1) * align_unit;
        let mut chunk_buf = vec![0u8; chunk_cap];

        let mut raw_records: Vec<MftExtendedRecord> = Vec::new();
        let mut total_mft_bytes = 0u64;
        let mut frn_cursor = 0u64;

        for run in runs {
            if cancel.is_cancelled() {
                return None;
            }
            if run.is_sparse() || run.byte_len == 0 {
                frn_cursor = frn_cursor.saturating_add(run.byte_len / boot.mft_record_size as u64);
                continue;
            }
            let mut run_pos = 0u64;
            while run_pos < run.byte_len {
                if cancel.is_cancelled() {
                    return None;
                }
                if total_mft_bytes >= MAX_MFT_READ_BYTES {
                    return None;
                }
                let remaining = (run.byte_len - run_pos).min(chunk_cap as u64) as usize;
                let read_len = (remaining / align_unit) * align_unit;
                if read_len == 0 {
                    break;
                }
                let disk_offset = run.byte_offset.checked_add(i64::try_from(run_pos).ok()?)?;
                if !read_volume_at(handle, disk_offset, &mut chunk_buf[..read_len]) {
                    return None;
                }
                parse_extended_mft_records_into(
                    &chunk_buf[..read_len],
                    boot.mft_record_size,
                    boot.cluster_size,
                    frn_cursor,
                    &mut raw_records,
                );
                let recs_in_chunk = (read_len / boot.mft_record_size) as u64;
                frn_cursor = frn_cursor.saturating_add(recs_in_chunk);
                run_pos = run_pos.saturating_add(read_len as u64);
                total_mft_bytes = total_mft_bytes.saturating_add(read_len as u64);
            }
        }

        if raw_records.is_empty() {
            return None;
        }
        let mut records = merge_extended_mft_records(raw_records);
        if !records.iter().any(|r| r.file_ref_number == NTFS_ROOT_FRN) {
            records.push(MftExtendedRecord {
                file_ref_number: NTFS_ROOT_FRN,
                parent_file_ref_number: NTFS_ROOT_FRN,
                name: node_name(root),
                allocated_bytes: 0,
                apparent_bytes: 0,
                is_dir: true,
                is_cloud_placeholder: false,
                modified_at: None,
                base_frn: 0,
                best_name_rank: 4,
                file_attributes: 0,
                extension_frns: Vec::new(),
            });
        }
        let target_frn = resolve_mft_root_frn(root, &records)?;
        build_disk_tree_from_extended_mft_records(root, target_frn, &records, max_depth)
    }

    #[allow(dead_code)]
    pub(in crate::disk_tree) fn try_scan_ntfs_mft_direct(
        root: &Path,
        max_depth: Option<usize>,
        cancel: &CancellationToken,
    ) -> Option<(DiskTreeNode, DiskTreeScanExtras)> {
        if cancel.is_cancelled() {
            return None;
        }
        let drive = parse_volume_drive_letter(root)?;
        let volume_path = format!(r"\\.\{drive}:");
        let mut wide: Vec<u16> = volume_path.encode_utf16().collect();
        wide.push(0);

        // SAFETY: `wide` is NUL-terminated UTF-16, and security attributes and template handle
        // pointers are null as permitted by `CreateFileW`.
        let raw_handle = unsafe {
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
        if raw_handle == INVALID_HANDLE_VALUE || raw_handle.is_null() {
            return None;
        }
        let handle = HandleGuard(raw_handle);
        try_scan_ntfs_mft_direct_with_handle(handle.0, root, max_depth, cancel)
    }

    pub(in crate::disk_tree) fn try_scan_ntfs_volume(
        root: &Path,
        max_depth: Option<usize>,
        cancel: &CancellationToken,
    ) -> Option<(DiskTreeNode, DiskTreeScanExtras)> {
        if cancel.is_cancelled() {
            return None;
        }
        let drive = parse_volume_drive_letter(root)?;
        let volume_path = format!(r"\\.\{drive}:");
        let mut wide: Vec<u16> = volume_path.encode_utf16().collect();
        wide.push(0);

        // SAFETY: `wide` is NUL-terminated UTF-16, and all pointer arguments for security
        // attributes and template handle are null as permitted by `CreateFileW`.
        let raw_handle = unsafe {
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
        if raw_handle == INVALID_HANDLE_VALUE || raw_handle.is_null() {
            tracing::debug!(
                path = %root.display(),
                "CreateFileW failed for NTFS volume (likely insufficient privileges); falling back"
            );
            return None;
        }
        let handle = HandleGuard(raw_handle);

        let mut vol_data = NTFS_VOLUME_DATA_BUFFER::default();
        let mut bytes_returned: u32 = 0;
        // SAFETY: `handle.0` is a valid volume handle; `vol_data` is sized for
        // `NTFS_VOLUME_DATA_BUFFER` and `bytes_returned` is valid stack storage.
        let is_ntfs = unsafe {
            DeviceIoControl(
                handle.0,
                FSCTL_GET_NTFS_VOLUME_DATA,
                std::ptr::null(),
                0,
                (&raw mut vol_data).cast::<c_void>(),
                std::mem::size_of::<NTFS_VOLUME_DATA_BUFFER>() as u32,
                &raw mut bytes_returned,
                std::ptr::null_mut(),
            )
        };
        if is_ntfs == 0 {
            tracing::debug!(path = %root.display(), "FSCTL_GET_NTFS_VOLUME_DATA failed; not NTFS");
            return None;
        }

        if let Some((tree, extras)) =
            try_scan_ntfs_mft_direct_with_handle(handle.0, root, max_depth, cancel)
        {
            return Some((tree, extras));
        }
        if cancel.is_cancelled() {
            return None;
        }

        let mut enum_data = MFT_ENUM_DATA_V0 {
            StartFileReferenceNumber: 0,
            LowUsn: 0,
            HighUsn: i64::MAX,
        };
        // 64 KiB buffer aligned to 8 bytes (`u64`) for `USN_RECORD_V2` reads.
        let mut aligned_buf = vec![0u64; 8192];
        let buf_bytes_len = (aligned_buf.len() * std::mem::size_of::<u64>()) as u32;
        let mut records: Vec<MftExtendedRecord> = Vec::new();
        let mut file_targets: Vec<(usize, u64, u64, u32, bool)> = Vec::new();
        let mut saw_root = false;

        loop {
            if cancel.is_cancelled() {
                return None;
            }
            let mut returned: u32 = 0;
            // SAFETY: `enum_data` is initialized `MFT_ENUM_DATA_V0`, `aligned_buf` is
            // writable for `buf_bytes_len` bytes, and `returned` is valid stack storage.
            let ok = unsafe {
                DeviceIoControl(
                    handle.0,
                    FSCTL_ENUM_USN_DATA,
                    (&raw const enum_data).cast::<c_void>(),
                    std::mem::size_of::<MFT_ENUM_DATA_V0>() as u32,
                    aligned_buf.as_mut_ptr().cast::<c_void>(),
                    buf_bytes_len,
                    &raw mut returned,
                    std::ptr::null_mut(),
                )
            };
            if ok == 0 {
                // SAFETY: Calling `GetLastError` immediately after `DeviceIoControl` returns 0
                // reads the calling thread's last-error slot and has no pointer preconditions.
                let err = unsafe { GetLastError() };
                if err == ERROR_HANDLE_EOF {
                    break;
                }
                tracing::debug!(
                    path = %root.display(),
                    win32_error = err,
                    "FSCTL_ENUM_USN_DATA failed; falling back to jwalk"
                );
                return None;
            }
            if returned <= 8 {
                break;
            }

            let byte_len = (returned as usize).min(buf_bytes_len as usize);
            // SAFETY: `aligned_buf` has `byte_len <= aligned_buf.len() * 8` initialized bytes
            // written by `DeviceIoControl`.
            let buf: &[u8] =
                unsafe { std::slice::from_raw_parts(aligned_buf.as_ptr().cast::<u8>(), byte_len) };

            let next_frn = u64::from_le_bytes(buf[..8].try_into().ok()?);
            let mut offset = 8usize;

            while offset
                .checked_add(std::mem::size_of::<USN_RECORD_V2>())
                .is_some_and(|end| end <= byte_len)
            {
                // SAFETY: `offset + size_of::<USN_RECORD_V2>() <= byte_len`, so reading an
                // unaligned `USN_RECORD_V2` header is within `buf` bounds.
                let usn_rec = unsafe {
                    std::ptr::read_unaligned(buf.as_ptr().add(offset).cast::<USN_RECORD_V2>())
                };
                let rec_len = usn_rec.RecordLength as usize;
                let Some(next_offset) = offset.checked_add(rec_len) else {
                    break;
                };
                if rec_len < std::mem::size_of::<USN_RECORD_V2>() || next_offset > byte_len {
                    break;
                }

                if usn_rec.MajorVersion == 2 {
                    let name_offset = usn_rec.FileNameOffset as usize;
                    let name_bytes = usn_rec.FileNameLength as usize;
                    if let Some(name_end) = name_offset.checked_add(name_bytes)
                        && name_end <= rec_len
                        && name_bytes.is_multiple_of(2)
                    {
                        let name_slice = &buf[offset + name_offset..offset + name_end];
                        let utf16: Vec<u16> = name_slice
                            .as_chunks::<2>()
                            .0
                            .iter()
                            .map(|&c| u16::from_le_bytes(c))
                            .collect();
                        let name = String::from_utf16_lossy(&utf16);
                        let frn = usn_rec.FileReferenceNumber & FRN_MASK;
                        let parent_frn = usn_rec.ParentFileReferenceNumber & FRN_MASK;
                        if frn == NTFS_ROOT_FRN {
                            saw_root = true;
                        }
                        let is_dir = (usn_rec.FileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
                        let is_cloud =
                            !is_dir && (usn_rec.FileAttributes & WIN_CLOUD_PLACEHOLDER_MASK) != 0;
                        let rec_idx = records.len();
                        records.push(MftExtendedRecord {
                            file_ref_number: frn,
                            parent_file_ref_number: parent_frn,
                            name,
                            allocated_bytes: 0,
                            apparent_bytes: 0,
                            is_dir,
                            is_cloud_placeholder: is_cloud,
                            modified_at: None,
                            base_frn: 0,
                            best_name_rank: 3,
                            file_attributes: usn_rec.FileAttributes,
                            extension_frns: Vec::new(),
                        });
                        if !is_dir {
                            file_targets.push((
                                rec_idx,
                                usn_rec.FileReferenceNumber,
                                parent_frn,
                                usn_rec.FileAttributes,
                                is_cloud,
                            ));
                        }
                    }
                }

                offset = next_offset;
            }

            if next_frn == enum_data.StartFileReferenceNumber {
                break;
            }
            enum_data.StartFileReferenceNumber = next_frn;
        }

        if records.is_empty() {
            tracing::debug!(path = %root.display(), "FSCTL_ENUM_USN_DATA returned empty records; falling back");
            return None;
        }

        if !saw_root {
            records.push(MftExtendedRecord {
                file_ref_number: NTFS_ROOT_FRN,
                parent_file_ref_number: NTFS_ROOT_FRN,
                name: node_name(root),
                allocated_bytes: 0,
                apparent_bytes: 0,
                is_dir: true,
                is_cloud_placeholder: false,
                modified_at: None,
                base_frn: 0,
                best_name_rank: 4,
                file_attributes: 0,
                extension_frns: Vec::new(),
            });
        }

        let target_frn = resolve_mft_root_frn(root, &records)?;

        // Scope `OpenFileById` metadata queries to files actually inside `target_frn`'s subtree
        // so scanning a small subdirectory does not stat the entire volume.
        let mut dir_children: HashMap<u64, Vec<u64>> = HashMap::new();
        for rec in &records {
            if rec.is_dir && rec.file_ref_number != rec.parent_file_ref_number {
                dir_children
                    .entry(rec.parent_file_ref_number)
                    .or_default()
                    .push(rec.file_ref_number);
            }
        }
        let mut subtree_dirs = HashSet::new();
        let mut dir_stack = vec![target_frn];
        while let Some(dir_frn) = dir_stack.pop() {
            if !subtree_dirs.insert(dir_frn) {
                continue;
            }
            if let Some(children) = dir_children.get(&dir_frn) {
                dir_stack.extend(children.iter().copied());
            }
        }
        file_targets.retain(|&(_, _, parent_frn, _, _)| subtree_dirs.contains(&parent_frn));

        let worker_count = std::thread::available_parallelism()
            .map_or(4, |n| n.get().clamp(2, 8))
            .min(file_targets.len().max(1));
        let next_idx = std::sync::atomic::AtomicUsize::new(0);
        let file_count = std::sync::atomic::AtomicU64::new(0);
        let resolved_ok_count = std::sync::atomic::AtomicU64::new(0);
        let vol_handle_addr = handle.0 as usize;

        let chunk_results: Vec<Vec<(usize, UsnFileInfo)>> = std::thread::scope(|s| {
            let mut handles = Vec::with_capacity(worker_count);
            for _ in 0..worker_count {
                handles.push(s.spawn(|| {
                    let mut local_updates = Vec::new();
                    let mut local_count = 0u64;
                    let mut local_ok = 0u64;
                    let vol_handle = vol_handle_addr as HANDLE;
                    const CHUNK: usize = 256;
                    loop {
                        if cancel.is_cancelled() {
                            break;
                        }
                        let start = next_idx.fetch_add(CHUNK, std::sync::atomic::Ordering::Relaxed);
                        if start >= file_targets.len() {
                            break;
                        }
                        let end = (start + CHUNK).min(file_targets.len());
                        for &(rec_idx, raw_frn, _, attrs, is_cloud) in &file_targets[start..end] {
                            local_count = local_count.saturating_add(1);
                            if let Some(info) =
                                query_file_info_by_id(vol_handle, raw_frn, attrs, is_cloud)
                            {
                                local_updates.push((rec_idx, info));
                                local_ok = local_ok.saturating_add(1);
                            }
                        }
                    }
                    file_count.fetch_add(local_count, std::sync::atomic::Ordering::Relaxed);
                    resolved_ok_count.fetch_add(local_ok, std::sync::atomic::Ordering::Relaxed);
                    local_updates
                }));
            }
            handles.into_iter().filter_map(|h| h.join().ok()).collect()
        });

        if cancel.is_cancelled() {
            return None;
        }
        for updates in chunk_results {
            for (rec_idx, info) in updates {
                records[rec_idx].apparent_bytes = info.apparent_bytes;
                records[rec_idx].allocated_bytes = info.allocated_bytes;
                records[rec_idx].modified_at = info.modified_at;
            }
        }
        let file_count = file_count.load(std::sync::atomic::Ordering::Relaxed);
        let resolved_ok_count = resolved_ok_count.load(std::sync::atomic::Ordering::Relaxed);
        if file_count > 0 && resolved_ok_count == 0 {
            tracing::debug!(
                path = %root.display(),
                file_count,
                "MFT file info resolution failed for all subtree files; falling back to jwalk"
            );
            return None;
        }

        build_disk_tree_from_extended_mft_records(root, target_frn, &records, max_depth)
    }
}
