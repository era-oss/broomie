//! Copy-on-write (CoW) file cloning primitive shared across `broomie` crates.
//!
//! Attempts OS-native zero-copy extent cloning (`FICLONE` on Linux Btrfs/XFS,
//! `clonefile` on macOS APFS) and falls back cleanly to a regular buffered copy
//! with `sync_all()` on unsupported filesystems or Windows.

use std::fs::{self, File, OpenOptions};
use std::io::ErrorKind;
use std::path::Path;

/// Attempts an OS-native zero-copy copy-on-write clone from `src` to `dst`, falling back
/// gracefully to a regular byte-for-byte copy on unsupported filesystems or Windows.
///
/// Returns `Ok(true)` when a zero-copy CoW clone succeeded, or `Ok(false)` when regular
/// copy fallback was used. Rejects symlinks, non-regular source files, and already-existing
/// destinations (`create_new(true)`).
pub fn try_cow_clone_file(src: &Path, dst: &Path) -> std::io::Result<bool> {
    #[cfg(target_os = "linux")]
    {
        linux_cow_clone_or_copy(src, dst)
    }

    #[cfg(target_os = "macos")]
    {
        macos_cow_clone_or_copy(src, dst)
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let meta = fs::symlink_metadata(src)?;
        if meta.file_type().is_symlink() {
            return Err(std::io::Error::new(
                ErrorKind::InvalidInput,
                format!("refusing to clone symlink {}", src.display()),
            ));
        }
        #[cfg(windows)]
        {
            use std::os::windows::fs::MetadataExt;
            const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
            if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
                return Err(std::io::Error::new(
                    ErrorKind::InvalidInput,
                    format!("refusing to clone reparse point {}", src.display()),
                ));
            }
        }
        if !meta.is_file() {
            return Err(std::io::Error::new(
                ErrorKind::InvalidInput,
                format!("source {} is not a regular file", src.display()),
            ));
        }
        regular_copy_create_new(src, dst)?;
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
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    opts.open(dst)
}

fn regular_copy_from_open_file(src_file: &mut File, dst_file: &mut File) -> std::io::Result<()> {
    use std::io::Write;
    let _copied = std::io::copy(src_file, dst_file)?;
    dst_file.flush()?;
    dst_file.sync_all()?;
    Ok(())
}

#[cfg(not(target_os = "linux"))]
fn regular_copy_create_new_from_file(src_file: &mut File, dst: &Path) -> std::io::Result<()> {
    let mut dst_file = open_dst_create_new(dst)?;
    if let Err(err) = regular_copy_from_open_file(src_file, &mut dst_file) {
        drop(dst_file);
        if let Err(rm_err) = fs::remove_file(dst) {
            tracing::debug!(path = %dst.display(), error = %rm_err, "failed removing partial CoW fallback copy");
        }
        return Err(err);
    }
    Ok(())
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn regular_copy_create_new(src: &Path, dst: &Path) -> std::io::Result<()> {
    let mut src_file = File::open(src)?;
    if !src_file.metadata()?.is_file() {
        return Err(std::io::Error::new(
            ErrorKind::InvalidInput,
            format!("source {} is not a regular file", src.display()),
        ));
    }
    regular_copy_create_new_from_file(&mut src_file, dst)
}

#[cfg(target_os = "linux")]
fn linux_cow_clone_or_copy(src: &Path, dst: &Path) -> std::io::Result<bool> {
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
        dst_file.sync_all()?;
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

    if let Err(copy_err) = regular_copy_from_open_file(&mut src_file, &mut dst_file) {
        drop(dst_file);
        if let Err(rm_err) = fs::remove_file(dst) {
            tracing::debug!(path = %dst.display(), error = %rm_err, "failed removing partial fallback copy");
        }
        return Err(copy_err);
    }
    Ok(false)
}

#[cfg(target_os = "macos")]
fn macos_cow_clone_or_copy(src: &Path, dst: &Path) -> std::io::Result<bool> {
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
        cloned.sync_all()?;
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

    regular_copy_create_new_from_file(&mut src_file, dst)?;
    Ok(false)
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
}
