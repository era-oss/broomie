//! Linux fallback when the per-volume FreeDesktop Trash refuses an item with quota/space
//! exhaustion (e.g. systemd `tmpfs` `/tmp` mounted with `usrquota`).
//!
//! Moving `/tmp` entries into `/tmp/.Trash-<uid>` consumes the same per-user tmpfs quota and can
//! fail with `EDQUOT`/`ENOSPC` before the item is moved. The FreeDesktop Trash specification
//! permits falling back to the user's home trash (`$XDG_DATA_HOME/Trash`); this module performs
//! that move (cross-device copy + remove, never following symlinks) and writes a spec-compliant
//! `.trashinfo` receipt so the item stays restorable.

use std::ffi::OsString;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs as unix_fs;
use std::path::{Path, PathBuf};

use chrono::Local;

fn home_trash_dir() -> io::Result<PathBuf> {
    if let Some(xdg) = std::env::var_os("XDG_DATA_HOME").filter(|v| !v.is_empty()) {
        return Ok(PathBuf::from(xdg).join("Trash"));
    }
    if let Some(home) = std::env::var_os("HOME").filter(|v| !v.is_empty()) {
        return Ok(PathBuf::from(home).join(".local/share/Trash"));
    }
    Err(io::Error::new(
        io::ErrorKind::NotFound,
        "neither XDG_DATA_HOME nor HOME is set",
    ))
}

/// Returns `true` for per-volume Trash failures caused by filesystem quota or free-space limits.
pub(super) fn is_trash_quota_or_space_error(err: &trash::Error) -> bool {
    match err {
        trash::Error::FileSystem { source, .. } => matches!(
            source.raw_os_error(),
            Some(code)
                if code == nix::errno::Errno::EDQUOT as i32
                    || code == nix::errno::Errno::ENOSPC as i32
        ),
        _ => false,
    }
}

/// Moves `target` into the user's home FreeDesktop Trash, creating `files/`, `info/`, and the
/// percent-encoded `.trashinfo` receipt. Returns an error without removing the source when the
/// copy cannot be completed.
pub(super) fn move_to_linux_home_trash(target: &Path) -> io::Result<()> {
    let trash_dir = home_trash_dir()?;
    move_to_trash_dir(target, &trash_dir)
}

fn move_to_trash_dir(target: &Path, trash_dir: &Path) -> io::Result<()> {
    let file_name = target
        .file_name()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "target has no file name"))?;
    let parent = target
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let canonical_parent = fs::canonicalize(parent)?;
    let src = canonical_parent.join(file_name);
    fs::symlink_metadata(&src)?;

    let files_dir = trash_dir.join("files");
    let info_dir = trash_dir.join("info");
    fs::create_dir_all(&files_dir)?;
    fs::create_dir_all(&info_dir)?;

    let mut appendage = 0usize;
    loop {
        appendage += 1;
        let mut in_trash_name: OsString = file_name.to_os_string();
        if appendage > 1 {
            in_trash_name.push(format!(".{appendage}"));
        }
        let mut info_name = in_trash_name.clone();
        info_name.push(".trashinfo");
        let info_path = info_dir.join(&info_name);
        let dst = files_dir.join(&in_trash_name);
        if dst.symlink_metadata().is_ok() || info_path.symlink_metadata().is_ok() {
            continue;
        }

        let mut info_file = match OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&info_path)
        {
            Ok(file) => file,
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(err) => return Err(err),
        };
        let receipt = trash_info_contents(&src);
        if let Err(err) = info_file
            .write_all(receipt.as_bytes())
            .and_then(|()| info_file.flush())
        {
            let _ = fs::remove_file(&info_path).ok();
            return Err(err);
        }
        drop(info_file);

        match move_noclobber(&src, &dst) {
            Ok(()) => return Ok(()),
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {
                let _ = fs::remove_file(&info_path).ok();
                continue;
            }
            Err(err) => {
                // Keep the receipt when the destination exists (copy completed but source removal
                // failed partially) so recoverable data is never orphaned from its metadata.
                if dst.symlink_metadata().is_err() {
                    let _ = fs::remove_file(&info_path).ok();
                }
                return Err(err);
            }
        }
    }
}

fn trash_info_contents(src: &Path) -> String {
    let encoded = percent_encode_path(src);
    let deletion_date = Local::now().format("%Y-%m-%dT%H:%M:%S");
    format!("[Trash Info]\nPath={encoded}\nDeletionDate={deletion_date}\n")
}

fn percent_encode_path(path: &Path) -> String {
    let mut out = String::with_capacity(path.as_os_str().len());
    for &byte in path.as_os_str().as_bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~' | b'/') {
            out.push(char::from(byte));
        } else {
            const HEX: &[u8; 16] = b"0123456789ABCDEF";
            out.push('%');
            out.push(char::from(HEX[usize::from(byte >> 4)]));
            out.push(char::from(HEX[usize::from(byte & 0x0f)]));
        }
    }
    out
}

fn move_noclobber(src: &Path, dst: &Path) -> io::Result<()> {
    let meta = fs::symlink_metadata(src)?;
    if meta.file_type().is_symlink() {
        let target = fs::read_link(src)?;
        match unix_fs::symlink(&target, dst) {
            Ok(()) => {}
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => return Err(err),
            Err(err) => return Err(err),
        }
        return fs::remove_file(src);
    }

    match fs::rename(src, dst) {
        Ok(()) => return Ok(()),
        Err(err) if is_cross_device(&err) => {}
        Err(err) => return Err(err),
    }

    if meta.is_dir() {
        copy_dir_noclobber(src, dst)?;
        fs::remove_dir_all(src)
    } else {
        copy_file_noclobber(src, dst)?;
        fs::remove_file(src)
    }
}

fn is_cross_device(err: &io::Error) -> bool {
    err.kind() == io::ErrorKind::CrossesDevices
        || err.raw_os_error() == Some(nix::errno::Errno::EXDEV as i32)
}

fn copy_file_noclobber(src: &Path, dst: &Path) -> io::Result<()> {
    let mut input = File::open(src)?;
    let mut output = OpenOptions::new().write(true).create_new(true).open(dst)?;
    if let Err(err) = io::copy(&mut input, &mut output) {
        drop(output);
        let _ = fs::remove_file(dst).ok();
        return Err(err);
    }
    drop(output);
    let perms = fs::metadata(src)?.permissions();
    fs::set_permissions(dst, perms)?;
    Ok(())
}

fn copy_dir_noclobber(src: &Path, dst: &Path) -> io::Result<()> {
    fs::create_dir(dst)?;
    let result = (|| -> io::Result<()> {
        for entry in fs::read_dir(src)? {
            let entry = entry?;
            let child_src = entry.path();
            let child_dst = dst.join(entry.file_name());
            let meta = fs::symlink_metadata(&child_src)?;
            if meta.file_type().is_symlink() {
                let target = fs::read_link(&child_src)?;
                unix_fs::symlink(&target, &child_dst)?;
            } else if meta.is_dir() {
                copy_dir_noclobber(&child_src, &child_dst)?;
            } else {
                copy_file_noclobber(&child_src, &child_dst)?;
            }
        }
        let perms = fs::metadata(src)?.permissions();
        fs::set_permissions(dst, perms)?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_dir_all(dst).ok();
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn quota_and_space_errors_are_classified_and_other_errors_are_not() {
        for code in [
            nix::errno::Errno::EDQUOT as i32,
            nix::errno::Errno::ENOSPC as i32,
        ] {
            let err = trash::Error::FileSystem {
                path: PathBuf::from("/tmp/.Trash-1000/info/x.trashinfo"),
                source: io::Error::from_raw_os_error(code),
            };
            assert!(is_trash_quota_or_space_error(&err));
        }
        let denied = trash::Error::FileSystem {
            path: PathBuf::from("/tmp/.Trash-1000/info/x.trashinfo"),
            source: io::Error::from_raw_os_error(nix::errno::Errno::EACCES as i32),
        };
        assert!(!is_trash_quota_or_space_error(&denied));
        let unknown = trash::Error::Unknown {
            description: "Disk quota exceeded".to_string(),
        };
        assert!(!is_trash_quota_or_space_error(&unknown));
    }

    #[test]
    fn percent_encode_keeps_slashes_and_encodes_spaces_and_non_ascii() {
        assert_eq!(
            percent_encode_path(Path::new("/tmp/my file é.txt")),
            "/tmp/my%20file%20%C3%A9.txt"
        );
    }

    #[test]
    fn home_trash_move_copies_tree_and_symlink_and_writes_receipt() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let src_root = tmp.path().join("src dir");
        let nested = src_root.join("nested");
        fs::create_dir_all(&nested).expect("mkdir nested");
        fs::write(nested.join("data file.bin"), b"payload").expect("write file");
        unix_fs::symlink("nested/data file.bin", src_root.join("link")).expect("symlink");
        fs::set_permissions(
            nested.join("data file.bin"),
            fs::Permissions::from_mode(0o600),
        )
        .expect("chmod file");

        let trash_dir = tmp.path().join("home/.local/share/Trash");
        move_to_trash_dir(&src_root, &trash_dir).expect("move to trash");

        assert!(!src_root.exists(), "source must be removed after copy");
        let trashed = trash_dir.join("files/src dir");
        assert_eq!(
            fs::read(trashed.join("nested/data file.bin")).expect("read copied file"),
            b"payload"
        );
        assert!(
            fs::symlink_metadata(trashed.join("link"))
                .expect("link stat")
                .file_type()
                .is_symlink(),
            "symlink must be copied as a symlink, never dereferenced"
        );
        let info_path = trash_dir.join("info/src dir.trashinfo");
        let info = fs::read_to_string(&info_path).expect("read receipt");
        assert!(info.starts_with("[Trash Info]\nPath=/"));
        assert!(info.contains("src%20dir"));
        assert!(info.contains("\nDeletionDate="));

        // A second item with the same name gets a unique suffix without clobbering the first.
        let second = tmp.path().join("src dir");
        fs::create_dir_all(&second).expect("mkdir second");
        fs::write(second.join("second.txt"), b"two").expect("write second");
        move_to_trash_dir(&second, &trash_dir).expect("move second");
        assert!(trash_dir.join("files/src dir.2/second.txt").is_file());
        assert!(trash_dir.join("info/src dir.2.trashinfo").is_file());
        assert!(trashed.join("nested/data file.bin").is_file());
    }
}
