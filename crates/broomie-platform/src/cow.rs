//! Copy-on-write (CoW) file cloning primitive shared across `broomie` crates.
//!
//! Attempts OS-native zero-copy extent cloning (`FICLONE` on Linux Btrfs/XFS,
//! `fclonefileat` on macOS APFS, and `FSCTL_DUPLICATE_EXTENTS_TO_FILE` on Windows ReFS)
//! and falls back cleanly to a regular buffered copy with `sync_all()` on unsupported
//! filesystems.

use std::fs::{self, File, OpenOptions};
use std::io::ErrorKind;
use std::path::Path;

/// Attempts an OS-native zero-copy copy-on-write clone from `src` to `dst`, falling back
/// gracefully to a regular byte-for-byte copy on unsupported filesystems.
///
/// Returns `Ok(true)` when a zero-copy CoW clone succeeded, or `Ok(false)` when regular
/// copy fallback was used. Rejects symlinks, non-regular source files, and already-existing
/// destinations (`create_new(true)`).
pub fn try_cow_clone_file(src: &Path, dst: &Path) -> std::io::Result<bool> {
    try_cow_clone_file_impl(src, dst, true, true)
}

/// Batch-friendly variant of [`try_cow_clone_file`] that omits the per-file `sync_all()`
/// durability barrier so callers committing many cloned files in a single batch can sync the
/// batch directory and metadata atomically at commit time instead of forcing a journal flush
/// on every individual file.
///
/// Preserves all safety checks (`O_NOFOLLOW`, regular-file verification, `create_new(true)`,
/// `0o600` permissions on Unix, and partial-file cleanup on failure).
pub fn try_cow_clone_file_nosync(src: &Path, dst: &Path) -> std::io::Result<bool> {
    try_cow_clone_file_impl(src, dst, false, true)
}

/// Attempts an OS-native zero-copy copy-on-write clone WITHOUT falling back to a regular
/// byte-for-byte copy. Returns `Ok(true)` if zero-copy CoW succeeded, or `Ok(false)` (leaving
/// `dst` absent) when the underlying filesystem does not support CoW cloning.
pub fn try_cow_reflink_only(src: &Path, dst: &Path, sync_file: bool) -> std::io::Result<bool> {
    try_cow_clone_file_impl(src, dst, sync_file, false)
}

fn try_cow_clone_file_impl(
    src: &Path,
    dst: &Path,
    sync_file: bool,
    allow_copy_fallback: bool,
) -> std::io::Result<bool> {
    #[cfg(target_os = "linux")]
    {
        linux_cow_clone_or_copy(src, dst, sync_file, allow_copy_fallback)
    }

    #[cfg(target_os = "macos")]
    {
        macos_cow_clone_or_copy(src, dst, sync_file, allow_copy_fallback)
    }

    #[cfg(target_os = "windows")]
    {
        windows_cow_clone_or_copy(src, dst, sync_file, allow_copy_fallback)
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        let meta = fs::symlink_metadata(src)?;
        if meta.file_type().is_symlink() {
            return Err(std::io::Error::new(
                ErrorKind::InvalidInput,
                format!("refusing to clone symlink {}", src.display()),
            ));
        }
        if !meta.is_file() {
            return Err(std::io::Error::new(
                ErrorKind::InvalidInput,
                format!("source {} is not a regular file", src.display()),
            ));
        }
        if !allow_copy_fallback {
            return Ok(false);
        }
        regular_copy_create_new(src, dst, sync_file)?;
        Ok(false)
    }
}

#[cfg(unix)]
fn open_src_regular_nofollow(src: &Path) -> std::io::Result<File> {
    use std::os::unix::fs::OpenOptionsExt;

    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(src)
        .map_err(|err| {
            if err.raw_os_error() == Some(libc::ELOOP) {
                std::io::Error::new(
                    ErrorKind::InvalidInput,
                    format!("refusing to clone symlink {}", src.display()),
                )
            } else {
                err
            }
        })?;
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(std::io::Error::new(
            ErrorKind::InvalidInput,
            format!("source {} is not a regular file", src.display()),
        ));
    }
    Ok(file)
}

fn open_dst_create_new(dst: &Path) -> std::io::Result<File> {
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(windows)]
    {
        // ReFS extent duplication and fallback cleanup benefit from read+write on the new handle.
        opts.read(true);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    opts.open(dst)
}

fn regular_copy_from_open_file(
    src_file: &mut File,
    dst_file: &mut File,
    sync_file: bool,
) -> std::io::Result<()> {
    use std::io::Write;
    let _copied = std::io::copy(src_file, dst_file)?;
    dst_file.flush()?;
    if sync_file {
        dst_file.sync_all()?;
    }
    Ok(())
}

#[cfg(target_os = "macos")]
fn regular_copy_create_new_from_file(
    src_file: &mut File,
    dst: &Path,
    sync_file: bool,
) -> std::io::Result<()> {
    let mut dst_file = open_dst_create_new(dst)?;
    if let Err(err) = regular_copy_from_open_file(src_file, &mut dst_file, sync_file) {
        drop(dst_file);
        if let Err(rm_err) = fs::remove_file(dst) {
            tracing::debug!(path = %dst.display(), error = %rm_err, "failed removing partial CoW fallback copy");
        }
        return Err(err);
    }
    Ok(())
}

#[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
fn regular_copy_create_new(src: &Path, dst: &Path, sync_file: bool) -> std::io::Result<()> {
    let mut src_file = File::open(src)?;
    if !src_file.metadata()?.is_file() {
        return Err(std::io::Error::new(
            ErrorKind::InvalidInput,
            format!("source {} is not a regular file", src.display()),
        ));
    }
    let mut dst_file = open_dst_create_new(dst)?;
    if let Err(err) = regular_copy_from_open_file(&mut src_file, &mut dst_file, sync_file) {
        drop(dst_file);
        drop(fs::remove_file(dst));
        return Err(err);
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn linux_cow_clone_or_copy(
    src: &Path,
    dst: &Path,
    sync_file: bool,
    allow_copy_fallback: bool,
) -> std::io::Result<bool> {
    use std::ffi::{c_int, c_ulong};
    use std::os::fd::AsRawFd;

    #[cfg(target_env = "musl")]
    type IoctlRequest = c_int;
    #[cfg(not(target_env = "musl"))]
    type IoctlRequest = c_ulong;

    // `_IOW(0x94, 9, int)` from `<linux/fs.h>`.
    #[cfg(target_env = "musl")]
    const FICLONE: IoctlRequest = 0x4004_9409u32 as c_int;
    #[cfg(not(target_env = "musl"))]
    const FICLONE: IoctlRequest = 0x4004_9409 as c_ulong;

    unsafe extern "C" {
        fn ioctl(fd: c_int, request: IoctlRequest, ...) -> c_int;
    }

    let mut src_file = open_src_regular_nofollow(src)?;
    let mut dst_file = open_dst_create_new(dst)?;

    // SAFETY: `dst_file` and `src_file` are valid open file descriptors; `FICLONE` takes the
    // source file descriptor (`c_int`) as its third variadic argument and clones extents into
    // `dst_file` without mutating `src_file`.
    let rc = unsafe { ioctl(dst_file.as_raw_fd(), FICLONE, src_file.as_raw_fd() as c_int) };
    if rc == 0 {
        if sync_file {
            dst_file.sync_all()?;
        }
        return Ok(true);
    }

    let err = std::io::Error::last_os_error();
    let unsupported = matches!(
        err.raw_os_error(),
        Some(code)
            if code == libc::EOPNOTSUPP
                || code == libc::EXDEV
                || code == libc::EINVAL
                || code == libc::ENOSYS
                || code == libc::ENOTTY
    );
    if !unsupported {
        drop(dst_file);
        if let Err(rm_err) = fs::remove_file(dst) {
            tracing::debug!(path = %dst.display(), error = %rm_err, "failed removing failed FICLONE target");
        }
        return Err(err);
    }
    if !allow_copy_fallback {
        drop(dst_file);
        if let Err(rm_err) = fs::remove_file(dst) {
            tracing::debug!(path = %dst.display(), error = %rm_err, "failed removing non-CoW probe target");
        }
        return Ok(false);
    }

    if let Err(copy_err) = regular_copy_from_open_file(&mut src_file, &mut dst_file, sync_file) {
        drop(dst_file);
        if let Err(rm_err) = fs::remove_file(dst) {
            tracing::debug!(path = %dst.display(), error = %rm_err, "failed removing partial fallback copy");
        }
        return Err(copy_err);
    }
    Ok(false)
}

#[cfg(target_os = "macos")]
fn macos_cow_clone_or_copy(
    src: &Path,
    dst: &Path,
    sync_file: bool,
    allow_copy_fallback: bool,
) -> std::io::Result<bool> {
    use std::ffi::{CString, c_char, c_int};
    use std::os::fd::AsRawFd;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::OpenOptionsExt;

    const CLONE_NOFOLLOW: u32 = 0x0001;

    unsafe extern "C" {
        fn fclonefileat(srcfd: c_int, dst_dirfd: c_int, dst: *const c_char, flags: u32) -> c_int;
    }

    let mut src_file = open_src_regular_nofollow(src)?;
    let dst_name = dst
        .file_name()
        .ok_or_else(|| std::io::Error::new(ErrorKind::InvalidInput, "dst path has no file name"))?;
    let dst_name_c = CString::new(dst_name.as_bytes())
        .map_err(|_| std::io::Error::new(ErrorKind::InvalidInput, "dst contains NUL byte"))?;
    let parent_dir = match dst.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    let dir_file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
        .open(parent_dir)?;

    // SAFETY: `src_file` and `dir_file` are valid open descriptors and `dst_name_c` is a
    // NUL-terminated basename; `fclonefileat` clones without path-based TOCTOU on `src`.
    let rc = unsafe {
        fclonefileat(
            src_file.as_raw_fd(),
            dir_file.as_raw_fd(),
            dst_name_c.as_ptr(),
            CLONE_NOFOLLOW,
        )
    };
    if rc == 0 {
        let cloned = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(dst)?;
        // Enforce strict vault permissions (0o600) instead of retaining source mode, and propagate sync errors.
        // SAFETY: `cloned` is a valid open file descriptor.
        if unsafe { libc::fchmod(cloned.as_raw_fd(), 0o600) } != 0 {
            let err = std::io::Error::last_os_error();
            drop(cloned);
            drop(fs::remove_file(dst));
            return Err(err);
        }
        if sync_file {
            cloned.sync_all()?;
        }
        return Ok(true);
    }

    let err = std::io::Error::last_os_error();
    let unsupported = matches!(
        err.raw_os_error(),
        Some(code)
            if code == libc::ENOTSUP
                || code == libc::EOPNOTSUPP
                || code == libc::EXDEV
                || code == libc::EINVAL
                || code == libc::ENOSYS
    );
    if !unsupported {
        return Err(err);
    }
    if !allow_copy_fallback {
        return Ok(false);
    }

    regular_copy_create_new_from_file(&mut src_file, dst, sync_file)?;
    Ok(false)
}

#[cfg(any(target_os = "windows", test))]
#[derive(Debug, Clone, PartialEq, Eq)]
struct RefsCowPlan {
    unit: u64,
    aligned_len: u64,
    chunks: Vec<(u64, u64)>,
}

#[cfg(any(target_os = "windows", test))]
fn plan_refs_duplicate_extents(
    file_len: u64,
    cluster_size: u64,
    integrity_chunk_size: u64,
) -> Option<RefsCowPlan> {
    // ReFS requires offsets/byte_count aligned to max(cluster_size, integrity_chunk_size).
    // Default safely to 64 KiB if OS cluster metadata is zero or unavailable.
    let raw_unit = cluster_size.max(integrity_chunk_size);
    let unit = if raw_unit == 0 { 64 * 1024 } else { raw_unit };
    if file_len == 0 {
        return Some(RefsCowPlan {
            unit,
            aligned_len: 0,
            chunks: Vec::new(),
        });
    }
    let rem = file_len % unit;
    let aligned_len = if rem == 0 {
        file_len
    } else {
        file_len.checked_add(unit - rem)?
    };
    if i64::try_from(aligned_len).is_err() {
        return None;
    }

    // Keep each IOCTL extent batch <= 1 GiB (aligned down to `unit`) to stay well within u32/ReFS limits.
    const TARGET_MAX_CHUNK: u64 = 1024 * 1024 * 1024;
    let max_chunk = if unit > TARGET_MAX_CHUNK {
        unit
    } else {
        (TARGET_MAX_CHUNK / unit) * unit
    };

    let mut chunks = Vec::new();
    let mut offset = 0u64;
    while offset < aligned_len {
        let count = (aligned_len - offset).min(max_chunk);
        chunks.push((offset, count));
        offset += count;
    }
    Some(RefsCowPlan {
        unit,
        aligned_len,
        chunks,
    })
}

#[cfg(target_os = "windows")]
fn windows_cow_clone_or_copy(
    src: &Path,
    dst: &Path,
    sync_file: bool,
    allow_copy_fallback: bool,
) -> std::io::Result<bool> {
    use std::io::{Seek, SeekFrom};
    use std::os::windows::fs::MetadataExt;
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Foundation::{
        ERROR_INVALID_FUNCTION, ERROR_INVALID_PARAMETER, ERROR_NOT_SAME_DEVICE,
        ERROR_NOT_SUPPORTED, HANDLE,
    };
    use windows_sys::Win32::Storage::FileSystem::GetVolumeInformationByHandleW;
    use windows_sys::Win32::System::IO::DeviceIoControl;
    use windows_sys::Win32::System::Ioctl::{
        DUPLICATE_EXTENTS_DATA, FSCTL_DUPLICATE_EXTENTS_TO_FILE, FSCTL_GET_INTEGRITY_INFORMATION,
        FSCTL_GET_INTEGRITY_INFORMATION_BUFFER, FSCTL_SET_SPARSE,
    };

    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
    const FILE_ATTRIBUTE_SPARSE_FILE: u32 = 0x0200;
    const FILE_SUPPORTS_BLOCK_REFCOUNTING: u32 = 0x0800_0000;
    const ERROR_BLOCK_TOO_MANY_REFERENCES: i32 = 342;

    let link_meta = fs::symlink_metadata(src)?;
    if link_meta.file_type().is_symlink() {
        return Err(std::io::Error::new(
            ErrorKind::InvalidInput,
            format!("refusing to clone symlink {}", src.display()),
        ));
    }
    if (link_meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
        return Err(std::io::Error::new(
            ErrorKind::InvalidInput,
            format!("refusing to clone reparse point {}", src.display()),
        ));
    }
    if !link_meta.is_file() {
        return Err(std::io::Error::new(
            ErrorKind::InvalidInput,
            format!("source {} is not a regular file", src.display()),
        ));
    }

    let mut src_file = OpenOptions::new().read(true).open(src)?;
    let src_meta = src_file.metadata()?;
    if !src_meta.is_file() || (src_meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
        return Err(std::io::Error::new(
            ErrorKind::InvalidInput,
            format!("source {} is not a regular non-reparse file", src.display()),
        ));
    }
    let src_len = src_meta.len();
    let is_sparse = (src_meta.file_attributes() & FILE_ATTRIBUTE_SPARSE_FILE) != 0;

    let mut dst_file = open_dst_create_new(dst)?;
    let src_handle = src_file.as_raw_handle() as HANDLE;
    let dst_handle = dst_file.as_raw_handle() as HANDLE;

    let mut fs_flags: u32 = 0;
    // SAFETY: `dst_handle` is valid and `fs_flags` is a writable `u32`.
    let vol_ok = unsafe {
        GetVolumeInformationByHandleW(
            dst_handle,
            std::ptr::null_mut(),
            0,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &mut fs_flags,
            std::ptr::null_mut(),
            0,
        )
    };
    let supports_cow = vol_ok != 0 && (fs_flags & FILE_SUPPORTS_BLOCK_REFCOUNTING) != 0;

    if !supports_cow && !allow_copy_fallback {
        drop(dst_file);
        if let Err(rm_err) = fs::remove_file(dst) {
            tracing::debug!(path = %dst.display(), error = %rm_err, "failed removing non-CoW Windows probe target");
        }
        return Ok(false);
    }

    if supports_cow {
        if src_len == 0 {
            if sync_file {
                dst_file.sync_all()?;
            }
            return Ok(true);
        }

        let mut integrity = FSCTL_GET_INTEGRITY_INFORMATION_BUFFER::default();
        let mut bytes_returned: u32 = 0;
        // SAFETY: `src_handle` is valid and `integrity` is writable for `size_of` bytes.
        let got_integrity = unsafe {
            DeviceIoControl(
                src_handle,
                FSCTL_GET_INTEGRITY_INFORMATION,
                std::ptr::null(),
                0,
                (&mut integrity as *mut FSCTL_GET_INTEGRITY_INFORMATION_BUFFER).cast(),
                std::mem::size_of::<FSCTL_GET_INTEGRITY_INFORMATION_BUFFER>() as u32,
                &mut bytes_returned,
                std::ptr::null_mut(),
            )
        };
        let (cluster_size, integrity_chunk) = if got_integrity != 0 {
            (
                u64::from(integrity.ClusterSizeInBytes),
                u64::from(integrity.ChecksumChunkSizeInBytes),
            )
        } else {
            (windows_cluster_size_for_path(dst).unwrap_or(64 * 1024), 0)
        };

        if let Some(plan) = plan_refs_duplicate_extents(src_len, cluster_size, integrity_chunk) {
            if is_sparse {
                let mut returned: u32 = 0;
                // SAFETY: `dst_handle` is valid for `FSCTL_SET_SPARSE`.
                let _ = unsafe {
                    DeviceIoControl(
                        dst_handle,
                        FSCTL_SET_SPARSE,
                        std::ptr::null(),
                        0,
                        std::ptr::null_mut(),
                        0,
                        &mut returned,
                        std::ptr::null_mut(),
                    )
                };
            }

            if dst_file.set_len(plan.aligned_len).is_ok() {
                let mut cloned_all = true;
                for (offset, count) in &plan.chunks {
                    let mut dup = DUPLICATE_EXTENTS_DATA {
                        FileHandle: src_handle,
                        SourceFileOffset: *offset as i64,
                        TargetFileOffset: *offset as i64,
                        ByteCount: *count as i64,
                    };
                    let mut ret: u32 = 0;
                    // SAFETY: `dst_handle` and `src_handle` are valid handles; `dup` is initialized
                    // with cluster-aligned offsets/byte count inside `plan.aligned_len`.
                    let ok = unsafe {
                        DeviceIoControl(
                            dst_handle,
                            FSCTL_DUPLICATE_EXTENTS_TO_FILE,
                            (&mut dup as *mut DUPLICATE_EXTENTS_DATA).cast(),
                            std::mem::size_of::<DUPLICATE_EXTENTS_DATA>() as u32,
                            std::ptr::null_mut(),
                            0,
                            &mut ret,
                            std::ptr::null_mut(),
                        )
                    };
                    if ok == 0 {
                        let err = std::io::Error::last_os_error();
                        let fallback_code = matches!(
                            err.raw_os_error(),
                            Some(code)
                                if code == ERROR_NOT_SUPPORTED as i32
                                    || code == ERROR_INVALID_FUNCTION as i32
                                    || code == ERROR_NOT_SAME_DEVICE as i32
                                    || code == ERROR_INVALID_PARAMETER as i32
                                    || code == ERROR_BLOCK_TOO_MANY_REFERENCES
                        );
                        if fallback_code {
                            cloned_all = false;
                            break;
                        }
                        drop(dst_file);
                        drop(fs::remove_file(dst));
                        return Err(err);
                    }
                }

                if cloned_all {
                    let finish_res = if sync_file {
                        dst_file.set_len(src_len).and_then(|()| dst_file.sync_all())
                    } else {
                        dst_file.set_len(src_len)
                    };
                    if let Err(err) = finish_res {
                        drop(dst_file);
                        drop(fs::remove_file(dst));
                        return Err(err);
                    }
                    return Ok(true);
                }
            }

            // Reset destination before buffered copy fallback.
            if let Err(err) = dst_file
                .set_len(0)
                .and_then(|()| dst_file.seek(SeekFrom::Start(0)).map(|_| ()))
            {
                drop(dst_file);
                drop(fs::remove_file(dst));
                return Err(err);
            }
        }
    }

    if !allow_copy_fallback {
        drop(dst_file);
        if let Err(rm_err) = fs::remove_file(dst) {
            tracing::debug!(path = %dst.display(), error = %rm_err, "failed removing non-CoW Windows probe target");
        }
        return Ok(false);
    }

    src_file.seek(SeekFrom::Start(0))?;
    if let Err(err) = regular_copy_from_open_file(&mut src_file, &mut dst_file, sync_file) {
        drop(dst_file);
        if let Err(rm_err) = fs::remove_file(dst) {
            tracing::debug!(path = %dst.display(), error = %rm_err, "failed removing partial CoW fallback copy");
        }
        return Err(err);
    }
    Ok(false)
}

#[cfg(target_os = "windows")]
fn windows_cluster_size_for_path(path: &Path) -> Option<u64> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Storage::FileSystem::{GetDiskFreeSpaceW, GetVolumePathNameW};

    let mut wide: Vec<u16> = path.as_os_str().encode_wide().collect();
    wide.push(0);
    let mut vol_buf = vec![0u16; wide.len().saturating_add(16).max(260)];
    // SAFETY: `wide` is NUL-terminated UTF-16 and `vol_buf` is writable.
    if unsafe {
        GetVolumePathNameW(
            wide.as_ptr(),
            vol_buf.as_mut_ptr(),
            u32::try_from(vol_buf.len()).unwrap_or(u32::MAX),
        )
    } == 0
    {
        return None;
    }
    let mut spc: u32 = 0;
    let mut bps: u32 = 0;
    let mut free_clusters: u32 = 0;
    let mut total_clusters: u32 = 0;
    // SAFETY: `vol_buf` is NUL-terminated and all output pointers are valid `u32` locations.
    let ok = unsafe {
        GetDiskFreeSpaceW(
            vol_buf.as_ptr(),
            &mut spc,
            &mut bps,
            &mut free_clusters,
            &mut total_clusters,
        )
    };
    if ok != 0 && spc > 0 && bps > 0 {
        Some(u64::from(spc).saturating_mul(u64::from(bps)))
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clones_or_copies_regular_file_and_rejects_existing_destination() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let src = tmp.path().join("source.bin");
        let dst = tmp.path().join("dest.bin");
        let payload = b"broomie-cow-test-payload-0123456789";
        fs::write(&src, payload).expect("write source");

        let used_cow = try_cow_clone_file(&src, &dst).expect("clone or copy should succeed");
        assert_eq!(fs::read(&dst).expect("read dst"), payload);

        #[cfg(unix)]
        if !used_cow {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&dst).expect("dst meta").permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
        #[cfg(not(unix))]
        let _ = used_cow;

        let dup_err = try_cow_clone_file(&src, &dst).expect_err("existing dst must be rejected");
        assert_eq!(dup_err.kind(), ErrorKind::AlreadyExists);

        let dst_nosync = tmp.path().join("dest_nosync.bin");
        let _used_cow_nosync =
            try_cow_clone_file_nosync(&src, &dst_nosync).expect("nosync clone should succeed");
        assert_eq!(fs::read(&dst_nosync).expect("read dst_nosync"), payload);
        let dup_nosync =
            try_cow_clone_file_nosync(&src, &dst_nosync).expect_err("existing dst rejected");
        assert_eq!(dup_nosync.kind(), ErrorKind::AlreadyExists);
    }

    #[test]
    fn rejects_non_regular_source_and_missing_source() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let dir_src = tmp.path().join("subdir");
        fs::create_dir_all(&dir_src).expect("create dir");
        let err = try_cow_clone_file(&dir_src, &tmp.path().join("out"))
            .expect_err("directory source must be rejected");
        assert_eq!(err.kind(), ErrorKind::InvalidInput);

        let missing = try_cow_clone_file(&tmp.path().join("nope"), &tmp.path().join("out2"))
            .expect_err("missing source must error");
        assert_eq!(missing.kind(), ErrorKind::NotFound);
    }

    #[cfg(unix)]
    #[test]
    fn rejects_symlink_source() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let target = tmp.path().join("real.txt");
        let link = tmp.path().join("link.txt");
        fs::write(&target, b"secret").expect("write target");
        std::os::unix::fs::symlink(&target, &link).expect("create symlink");

        let err = try_cow_clone_file(&link, &tmp.path().join("cloned.txt"))
            .expect_err("symlink source must be rejected");
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
    }

    #[test]
    fn refs_cow_alignment_plan_rounds_up_and_chunks_safely() {
        let p0 = plan_refs_duplicate_extents(0, 4096, 0).expect("zero len");
        assert_eq!(p0.aligned_len, 0);
        assert!(p0.chunks.is_empty());

        let p1 = plan_refs_duplicate_extents(5000, 4096, 0).expect("4k cluster");
        assert_eq!(p1.unit, 4096);
        assert_eq!(p1.aligned_len, 8192);
        assert_eq!(p1.chunks, vec![(0, 8192)]);

        // Integrity chunk size (64 KiB) supersedes 4 KiB cluster size.
        let p2 = plan_refs_duplicate_extents(70_000, 4096, 65_536).expect("64k integrity");
        assert_eq!(p2.unit, 65_536);
        assert_eq!(p2.aligned_len, 131_072);
        assert_eq!(p2.chunks, vec![(0, 131_072)]);

        // Large (> 1 GiB) file splits cleanly into aligned chunks.
        let big = (1024 * 1024 * 1024) + 123;
        let p3 = plan_refs_duplicate_extents(big, 65_536, 0).expect("multi chunk");
        assert_eq!(p3.chunks.len(), 2);
        assert_eq!(p3.chunks[0], (0, 1024 * 1024 * 1024));
        assert_eq!(p3.chunks[1], (1024 * 1024 * 1024, 65_536));
    }
}
