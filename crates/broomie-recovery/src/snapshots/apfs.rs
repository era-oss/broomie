//! APFS recovery views. `tmutil` discovers snapshots; it does not mount them.

use std::path::Path;

use super::{RecoveryError, SnapshotInfo, macos_apfs_mounts, validate_tmutil_snapshot_name};

const MOUNT_DIR_PREFIX: &str = "broomie-apfs-recovery-";
const MOUNT_DIR_PARENT: &str = "/private/tmp";

fn snapshot_source<'a>(table: &'a str, snapshot: &SnapshotInfo) -> Option<&'a str> {
    macos_apfs_mounts(table)
        .find(|(source, mount, _)| *mount == snapshot.volume && !source.contains('@'))
        .map(|(source, _, _)| source)
        .or_else(|| {
            // Sealed macOS SSV root mounts may report `com.apple.os.update-<hash>@/dev/diskXsYsZ on /`.
            if snapshot.volume != "/" {
                return None;
            }
            macos_apfs_mounts(table).find_map(|(source, mount, _)| {
                if mount != "/" {
                    return None;
                }
                let (prefix, dev) = source.split_once('@')?;
                prefix.starts_with("com.apple.os.update-").then_some(dev)
            })
        })
}

#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
fn classify_command_stderr(stderr: &str) -> std::io::ErrorKind {
    let lower = stderr.to_ascii_lowercase();
    if lower.contains("permission denied") || lower.contains("operation not permitted") {
        std::io::ErrorKind::PermissionDenied
    } else if lower.contains("no such file or directory")
        || lower.contains("not found")
        || lower.contains("does not exist")
    {
        std::io::ErrorKind::NotFound
    } else {
        std::io::ErrorKind::Other
    }
}

#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
fn mount_error(name: &str, volume: &Path, err: std::io::Error) -> RecoveryError {
    let context = format!(
        "could not mount APFS snapshot {name} on {}: {err}",
        volume.display()
    );
    match err.kind() {
        std::io::ErrorKind::NotFound => RecoveryError::NotFound(format!(
            "{context}. It may have been removed by macOS; refresh Snapshots."
        )),
        std::io::ErrorKind::PermissionDenied => RecoveryError::PermissionDenied {
            path: volume.to_path_buf(),
            hint: format!(
                "{context}. Verify Full Disk Access for Broomie and its daemon. If macOS still refuses the mount, browse the snapshot in Time Machine."
            ),
        },
        kind => std::io::Error::new(
            kind,
            format!("{context}. Try browsing the snapshot in Time Machine."),
        )
        .into(),
    }
}

fn matching_snapshot_mounts<'a>(
    table: &'a str,
    name: &'a str,
    device: &'a str,
) -> impl Iterator<Item = &'a Path> {
    macos_apfs_mounts(table)
        .filter(move |(source, _, read_only)| {
            *read_only && source.split_once('@') == Some((name, device))
        })
        .map(|(_, mount, _)| Path::new(mount))
}

fn temporary_mount(path: &Path) -> bool {
    path.strip_prefix(MOUNT_DIR_PARENT)
        .ok()
        .and_then(|rel| rel.iter().next())
        .and_then(std::ffi::OsStr::to_str)
        .is_some_and(|dir| dir.starts_with(MOUNT_DIR_PREFIX))
}

fn with_snapshot_mount<T, M: AsRef<Path>>(
    snapshot: &SnapshotInfo,
    table: &str,
    is_mounted: impl Fn(&Path, &str, &str) -> bool,
    attach: impl FnOnce(&str, &Path) -> Result<M, RecoveryError>,
    read: impl FnOnce(&Path) -> Result<T, RecoveryError>,
) -> Result<T, RecoveryError> {
    let name = validate_tmutil_snapshot_name(&snapshot.name)?;
    let device = snapshot_source(table, snapshot).ok_or_else(|| {
        RecoveryError::NotFound(format!(
            "APFS source volume {} for snapshot {name} is not mounted. Reconnect the volume and refresh Snapshots.",
            snapshot.volume
        ))
    })?;
    // A directory with the right timestamp is not enough (other volumes can have the same
    // snapshot name). Use the kernel mount table and never borrow another Broomie job's view.
    if let Some(root) = matching_snapshot_mounts(table, name, device)
        .find(|path| !temporary_mount(path) && is_mounted(path, name, device))
    {
        return read(root);
    }
    let mounted = attach(device, Path::new(&snapshot.volume))?;
    read(mounted.as_ref())
}

#[cfg(target_os = "macos")]
mod system {
    use std::ffi::{CStr, CString, OsStr};
    use std::fs::{self, Permissions};
    use std::io::{self, ErrorKind};
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::PermissionsExt;
    use std::path::PathBuf;
    use std::sync::Mutex;
    use std::time::Duration;

    use broomie_platform::cmd::{BoundedCommandError, run_command_bounded_os};

    use super::*;

    // Serialize these short-lived views within the daemon: APFS can report EBUSY when the
    // same snapshot is mounted twice. The lock also keeps restores from racing our cleanup.
    static SNAPSHOT_MOUNT_LOCK: Mutex<()> = Mutex::new(());

    pub(super) fn command(program: &str, args: &[&OsStr]) -> io::Result<String> {
        let output = run_command_bounded_os(
            program,
            args,
            &[("LC_ALL", "C")],
            Duration::from_secs(10),
            256 * 1024,
        )
        .map_err(|err| match err {
            BoundedCommandError::Spawn(err) | BoundedCommandError::Wait(err) => {
                io::Error::new(err.kind(), format!("{program}: {err}"))
            }
            BoundedCommandError::TimedOut => {
                io::Error::new(ErrorKind::TimedOut, format!("{program} timed out"))
            }
            other => io::Error::other(format!("{program}: {other}")),
        })?;
        if output.status.success() {
            return Ok(String::from_utf8_lossy(&output.stdout).into_owned());
        }
        let stderr = String::from_utf8_lossy(&output.stderr);
        let stderr = stderr.trim();
        let kind = classify_command_stderr(stderr);
        Err(io::Error::new(
            kind,
            format!("{program} exited with {}: {stderr}", output.status),
        ))
    }

    fn is_read_only_snapshot_mount(path: &Path, name: &str, device: &str) -> bool {
        if !path.symlink_metadata().is_ok_and(|meta| meta.is_dir()) {
            return false;
        }
        let Ok(c_path) = CString::new(path.as_os_str().as_bytes()) else {
            return false;
        };
        let mut stat = std::mem::MaybeUninit::<libc::statfs>::uninit();
        // SAFETY: `c_path` is null-terminated and `stat` has room for one statfs record.
        if unsafe { libc::statfs(c_path.as_ptr(), stat.as_mut_ptr()) } != 0 {
            return false;
        }
        // SAFETY: statfs returned success, so the record is initialized.
        let stat = unsafe { stat.assume_init() };
        // SAFETY: statfs populates these fields with NUL-terminated C strings.
        let (source, mount, fs_type) = unsafe {
            (
                CStr::from_ptr(stat.f_mntfromname.as_ptr()),
                CStr::from_ptr(stat.f_mntonname.as_ptr()),
                CStr::from_ptr(stat.f_fstypename.as_ptr()),
            )
        };
        // Recheck exact mount identity; a stale or misleading text row cannot expose a live tree.
        stat.f_flags & u32::try_from(libc::MNT_RDONLY).unwrap_or(1) != 0
            && fs_type.to_bytes() == b"apfs"
            && mount == c_path.as_c_str()
            && source
                .to_str()
                .is_ok_and(|src| src.split_once('@') == Some((name, device)))
    }

    struct SnapshotMount {
        path: PathBuf,
        parent: PathBuf,
    }

    impl SnapshotMount {
        fn attach(name: &str, volume: &Path, device: &str) -> Result<Self, RecoveryError> {
            let dir = tempfile::Builder::new()
                .prefix(MOUNT_DIR_PREFIX)
                .permissions(Permissions::from_mode(0o700))
                .tempdir_in(MOUNT_DIR_PARENT)?;
            let path = dir.path().join("view");
            fs::create_dir(&path)?;
            // TempDir recursively removes its contents. Cleanup of a mount must never do
            // that, even if the command times out after mounting or unmounting fails.
            let mounted = Self {
                path,
                parent: dir.keep(),
            };
            // In the -s form, mount_apfs(8) calls for the mounted base volume path,
            // not the device node used by its ordinary volume-mount form.
            command(
                "/sbin/mount_apfs",
                &[
                    OsStr::new("-o"),
                    OsStr::new("rdonly,nobrowse,nodev,nosuid,noexec"),
                    OsStr::new("-s"),
                    OsStr::new(name),
                    volume.as_os_str(),
                    mounted.path.as_os_str(),
                ],
            )
            .map_err(|err| mount_error(name, volume, err))?;

            if !is_read_only_snapshot_mount(&mounted.path, name, device) {
                return Err(io::Error::other(format!(
                    "macOS did not expose {name} on {} as a read-only APFS snapshot",
                    volume.display()
                ))
                .into());
            }
            Ok(mounted)
        }
    }

    impl AsRef<Path> for SnapshotMount {
        fn as_ref(&self) -> &Path {
            &self.path
        }
    }

    impl Drop for SnapshotMount {
        fn drop(&mut self) {
            // rmdir on a mounted directory fails without touching anything below it. It
            // succeeds immediately if mount_apfs never mounted the snapshot.
            if fs::remove_dir(&self.path).is_err() {
                let result = command("/sbin/umount", &[self.path.as_os_str()]);
                if let Err(err) = fs::remove_dir(&self.path) {
                    tracing::warn!(path = %self.path.display(), unmount = ?result.err(), %err, "could not clean up recovery snapshot mount");
                    return;
                }
            }
            if let Err(err) = fs::remove_dir(&self.parent) {
                tracing::warn!(path = %self.parent.display(), %err, "could not remove recovery snapshot mount directory");
            }
        }
    }

    pub(super) fn with_root<T>(
        snapshot: &SnapshotInfo,
        read: impl FnOnce(&Path) -> Result<T, RecoveryError>,
    ) -> Result<T, RecoveryError> {
        let _lock = SNAPSHOT_MOUNT_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        with_snapshot_mount(
            snapshot,
            &super::mount_table()?,
            is_read_only_snapshot_mount,
            |device, volume| SnapshotMount::attach(&snapshot.name, volume, device),
            read,
        )
    }
}

#[cfg(target_os = "macos")]
pub(super) fn mount_table() -> Result<String, RecoveryError> {
    Ok(system::command("/sbin/mount", &[])?)
}

#[cfg(target_os = "macos")]
pub(super) fn list_local_snapshots(volume: &Path) -> Result<String, RecoveryError> {
    Ok(system::command(
        "/usr/bin/tmutil",
        &[
            std::ffi::OsStr::new("listlocalsnapshots"),
            volume.as_os_str(),
        ],
    )?)
}

#[cfg(target_os = "macos")]
pub(super) fn with_snapshot_root<T>(
    snapshot: &SnapshotInfo,
    read: impl FnOnce(&Path) -> Result<T, RecoveryError>,
) -> Result<T, RecoveryError> {
    system::with_root(snapshot, read)
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::PathBuf;

    use super::*;
    use crate::snapshots::{browse_snapshot_dir, parse_tmutil_output_for_volume};

    const NAME: &str = "com.apple.TimeMachine.2026-12-03-140000.local";
    const DATA: &str = "/System/Volumes/Data";
    const BASE_VOLUMES: &str = "/dev/disk3s5 on /System/Volumes/Data (apfs, local, journaled)\n\
        /dev/disk4s1 on /Volumes/Other Data (apfs, local, journaled)\n";

    fn data_snapshot() -> SnapshotInfo {
        parse_tmutil_output_for_volume(NAME, DATA).remove(0)
    }

    #[test]
    fn apfs_browse_reuses_exact_read_only_mount_for_the_source_volume() -> Result<(), RecoveryError>
    {
        let tmp = tempfile::tempdir()?;
        let right = tmp.path().join("Right Snapshot");
        let wrong = tmp.path().join("Wrong Snapshot");
        fs::create_dir_all(right.join("Users"))?;
        fs::write(right.join("Users/historical.txt"), b"snapshot contents")?;
        fs::create_dir_all(wrong.join("Users"))?;
        fs::write(wrong.join("Users/wrong.txt"), b"different volume")?;
        let table = format!(
            "{BASE_VOLUMES}{NAME}@/dev/disk4s1 on {} (apfs, local, read-only)\n\
             {NAME}@/dev/disk3s5 on {} (apfs, local)\n\
             {NAME}@/dev/disk3s5 on {} (apfs, local, read-only)\n",
            wrong.display(),
            wrong.display(),
            right.display(),
        );
        let entries = with_snapshot_mount(
            &data_snapshot(),
            &table,
            |path, _, _| path.is_dir(),
            |_, _| -> Result<PathBuf, RecoveryError> { panic!("snapshot is already mounted") },
            |root| browse_snapshot_dir(root, Path::new("Users")),
        )?;
        assert_eq!(entries[0].rel_path, Path::new("Users/historical.txt"));
        Ok(())
    }

    #[test]
    fn apfs_browse_opens_unmounted_snapshot_from_data_volume() -> Result<(), RecoveryError> {
        let tmp = tempfile::tempdir()?;
        let view = tmp.path().join("mounted");
        fs::create_dir_all(view.join("Users/alice"))?;
        fs::write(view.join("Users/alice/deleted.txt"), b"previous version")?;
        let other_view = tmp.path().join("other");
        fs::create_dir_all(&other_view)?;
        let table = format!(
            "{BASE_VOLUMES}{NAME}@/dev/disk4s1 on {other} (apfs, local, read-only)\n\
             {NAME}@/dev/disk3s5 on {other} (apfs, local, read-only)",
            other = other_view.display(),
        );
        let entries = with_snapshot_mount(
            &data_snapshot(),
            &table,
            |_, _, _| false, // An unmounted placeholder remains in the earlier mount table.
            |device, volume| {
                assert_eq!(volume, Path::new(DATA));
                assert_eq!(device, "/dev/disk3s5");
                Ok(view)
            },
            |root| browse_snapshot_dir(root, Path::new("Users/alice")),
        )?;
        assert_eq!(entries[0].rel_path, Path::new("Users/alice/deleted.txt"));
        assert_eq!(entries[0].size_bytes, 16);
        Ok(())
    }

    #[test]
    fn apfs_unavailable_mount_does_not_browse_the_live_filesystem() {
        let result = with_snapshot_mount(
            &data_snapshot(),
            BASE_VOLUMES,
            |_, _, _| false,
            |_, volume| -> Result<PathBuf, RecoveryError> {
                Err(RecoveryError::PermissionDenied {
                    path: volume.to_path_buf(),
                    hint: "macOS refused the mount".to_owned(),
                })
            },
            |_| -> Result<(), RecoveryError> { panic!("unmounted snapshot must not be browsed") },
        );
        assert!(
            matches!(result, Err(RecoveryError::PermissionDenied { path, .. }) if path == Path::new(DATA))
        );
    }

    #[test]
    fn apfs_missing_source_is_not_confused_with_an_already_mounted_snapshot() {
        let result = with_snapshot_mount(
            &data_snapshot(),
            "/dev/disk4s1 on /Volumes/Other Data (apfs, local, journaled)",
            |_, _, _| false,
            |_, _| -> Result<PathBuf, RecoveryError> { panic!("source is not mounted") },
            |root| browse_snapshot_dir(root, Path::new("")),
        );
        assert!(
            matches!(result, Err(RecoveryError::NotFound(msg)) if msg.contains(DATA) && msg.contains(NAME))
        );
    }

    #[test]
    fn apfs_sealed_ssv_root_resolves_underlying_device_not_time_machine_mount()
    -> Result<(), RecoveryError> {
        let tmp = tempfile::tempdir()?;
        let view = tmp.path().join("ssv-view");
        fs::create_dir_all(&view)?;
        let root_snap = parse_tmutil_output_for_volume(NAME, "/").remove(0);
        let table = format!(
            "com.apple.os.update-6C38A1B2@/dev/disk3s1s1 on / (apfs, sealed, local, read-only, journaled)\n\
             {NAME}@/dev/disk3s5 on /System/Volumes/Data (apfs, local, read-only)\n"
        );
        let entries = with_snapshot_mount(
            &root_snap,
            &table,
            |_, _, _| false,
            |device, volume| {
                assert_eq!(device, "/dev/disk3s1s1");
                assert_eq!(volume, Path::new("/"));
                Ok(view)
            },
            |root| browse_snapshot_dir(root, Path::new("")),
        )?;
        assert!(entries.is_empty());

        let tm_only_table =
            format!("{NAME}@/dev/disk3s1s1 on / (apfs, local, read-only, nobrowse)\n");
        let missing = with_snapshot_mount(
            &root_snap,
            &tm_only_table,
            |_, _, _| false,
            |_, _| -> Result<PathBuf, RecoveryError> { panic!("must not treat TM mount as base") },
            |root| browse_snapshot_dir(root, Path::new("")),
        );
        assert!(matches!(missing, Err(RecoveryError::NotFound(_))));
        Ok(())
    }

    #[test]
    fn apfs_command_stderr_and_mount_error_classify_not_found_and_permission_denied() {
        use std::io::ErrorKind;

        assert_eq!(
            classify_command_stderr("mount_apfs: snapshot not found"),
            ErrorKind::NotFound
        );
        assert_eq!(
            classify_command_stderr(
                "mount_apfs: volume could not be mounted: No such file or directory"
            ),
            ErrorKind::NotFound
        );
        assert_eq!(
            classify_command_stderr("mount_apfs: Operation not permitted"),
            ErrorKind::PermissionDenied
        );
        assert_eq!(
            classify_command_stderr("mount_apfs: permission denied"),
            ErrorKind::PermissionDenied
        );
        assert_eq!(
            classify_command_stderr("mount_apfs: Resource busy"),
            ErrorKind::Other
        );

        let nf = mount_error(
            NAME,
            Path::new(DATA),
            std::io::Error::new(ErrorKind::NotFound, "no such file"),
        );
        assert!(matches!(nf, RecoveryError::NotFound(msg) if msg.contains(NAME)));

        let pd = mount_error(
            NAME,
            Path::new(DATA),
            std::io::Error::new(ErrorKind::PermissionDenied, "operation not permitted"),
        );
        assert!(matches!(
            pd,
            RecoveryError::PermissionDenied { path, hint }
                if path == Path::new(DATA) && hint.contains("Full Disk Access")
        ));
    }
}
