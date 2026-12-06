//! Filesystem boundary, read-only mount, and container/VM storage path probes.

use std::collections::HashSet;
use std::path::{Component, Path, PathBuf};

/// Returns the Unix device ID (`st_dev`) for `path` without following a trailing symlink.
///
/// Returns `None` if `path` cannot be stat'd or on non-Unix platforms.
#[must_use]
pub fn path_device_id(path: &Path) -> Option<u64> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        std::fs::symlink_metadata(path).ok().map(|m| m.dev())
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        None
    }
}

/// Returns the Unix device ID (`st_dev`) for a root directory, following a trailing symlink if the
/// configured root itself is a symlinked directory.
///
/// Returns `None` if `path` cannot be stat'd or on non-Unix platforms.
#[must_use]
pub fn dir_device_id(path: &Path) -> Option<u64> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        std::fs::metadata(path).ok().map(|m| m.dev())
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        None
    }
}

/// Returns `true` if `path` (non-symlink) resides on a mounted read-only filesystem.
///
/// Never follows a trailing symlink (`symlink_metadata` is checked first). Returns `false` if
/// metadata or filesystem flags cannot be queried.
#[must_use]
pub fn is_read_only_filesystem(path: &Path) -> bool {
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return false;
    };
    if meta.file_type().is_symlink() {
        return false;
    }

    #[cfg(unix)]
    {
        use nix::sys::statvfs::{FsFlags, statvfs};
        statvfs(path).is_ok_and(|stat| stat.flags().contains(FsFlags::ST_RDONLY))
    }

    #[cfg(windows)]
    {
        is_windows_volume_read_only(path)
    }

    #[cfg(not(any(unix, windows)))]
    {
        false
    }
}

/// Returns `true` if the open file descriptor `fd` resides on a mounted read-only filesystem.
#[cfg(unix)]
#[must_use]
pub fn is_fd_read_only_filesystem(fd: std::os::fd::BorrowedFd<'_>) -> bool {
    use nix::sys::statvfs::{FsFlags, fstatvfs};
    fstatvfs(fd).is_ok_and(|stat| stat.flags().contains(FsFlags::ST_RDONLY))
}

#[cfg(windows)]
fn is_windows_volume_read_only(path: &Path) -> bool {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Storage::FileSystem::{GetVolumeInformationW, GetVolumePathNameW};

    // `FILE_READ_ONLY_VOLUME` from Win32 `WinNT.h` (`0x00080000`).
    const FILE_READ_ONLY_VOLUME: u32 = 0x0008_0000;

    let mut wide_path: Vec<u16> = path.as_os_str().encode_wide().collect();
    wide_path.push(0);

    let mut vol_buf = vec![0u16; 260];
    // SAFETY: `wide_path` is NUL-terminated UTF-16 and `vol_buf` is writable for `vol_buf.len()` `u16`s.
    let got_vol = unsafe {
        GetVolumePathNameW(
            wide_path.as_ptr(),
            vol_buf.as_mut_ptr(),
            u32::try_from(vol_buf.len()).unwrap_or(260),
        )
    };
    if got_vol == 0 {
        return false;
    }

    let mut fs_flags: u32 = 0;
    // SAFETY: `vol_buf` is NUL-terminated by `GetVolumePathNameW` and `fs_flags` is a valid out pointer.
    let ok = unsafe {
        GetVolumeInformationW(
            vol_buf.as_ptr(),
            std::ptr::null_mut(),
            0,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &mut fs_flags,
            std::ptr::null_mut(),
            0,
        )
    };
    ok != 0 && (fs_flags & FILE_READ_ONLY_VOLUME) != 0
}

/// Collects child mount points strictly beneath `root` on Linux (by reading `/proc/self/mountinfo`)
/// so scanners can also detect same-`st_dev` bind mounts.
///
/// Returns an empty set on non-Linux platforms or when `/proc/self/mountinfo` is unavailable.
#[must_use]
pub fn collect_mount_points_under(root: &Path) -> HashSet<PathBuf> {
    #[cfg(target_os = "linux")]
    {
        let Ok(mountinfo) = std::fs::read_to_string("/proc/self/mountinfo") else {
            return HashSet::new();
        };
        let canon_root = std::fs::canonicalize(root).ok();
        parse_mountinfo_mount_points(&mountinfo, root, canon_root.as_deref())
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = root;
        HashSet::new()
    }
}

#[cfg(any(target_os = "linux", test))]
fn parse_mountinfo_mount_points(
    mountinfo: &str,
    root: &Path,
    canon_root: Option<&Path>,
) -> HashSet<PathBuf> {
    let norm_root = normalize_lexical_path(root);
    let norm_canon = canon_root.map(normalize_lexical_path);
    let mut mounts = HashSet::new();

    for line in mountinfo.lines() {
        let left = line.split(" - ").next().unwrap_or(line);
        let mut fields = left.split_whitespace();
        let Some(raw_mp) = fields.nth(4) else {
            continue;
        };
        let mp = normalize_lexical_path(&unescape_mountinfo_path(raw_mp));

        if mp != norm_root && mp.starts_with(&norm_root) {
            if let Ok(rel) = mp.strip_prefix(&norm_root) {
                mounts.insert(root.join(rel));
            }
            mounts.insert(mp.clone());
        }

        if let Some(ref cr) = norm_canon
            && mp != *cr
            && mp.starts_with(cr)
        {
            if let Ok(rel) = mp.strip_prefix(cr) {
                mounts.insert(root.join(rel));
            }
            mounts.insert(mp);
        }
    }

    mounts
}

#[cfg(any(target_os = "linux", test))]
fn unescape_mountinfo_path(raw: &str) -> PathBuf {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'\\'
            && i + 3 < bytes.len()
            && is_octal_digit(bytes[i + 1])
            && is_octal_digit(bytes[i + 2])
            && is_octal_digit(bytes[i + 3])
        {
            let val =
                ((bytes[i + 1] - b'0') << 6) | ((bytes[i + 2] - b'0') << 3) | (bytes[i + 3] - b'0');
            out.push(val);
            i += 4;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }

    #[cfg(unix)]
    {
        use std::ffi::OsString;
        use std::os::unix::ffi::OsStringExt;
        PathBuf::from(OsString::from_vec(out))
    }
    #[cfg(not(unix))]
    {
        PathBuf::from(String::from_utf8_lossy(&out).into_owned())
    }
}

#[cfg(any(target_os = "linux", test))]
const fn is_octal_digit(b: u8) -> bool {
    b >= b'0' && b <= b'7'
}

/// Returns `true` if `path` enters a container runtime, BuildKit/overlayfs snapshot, or VM disk
/// storage directory whose contents must never be scanned or mutated by file cleaners.
///
/// Designed to avoid false positives on user source repositories (for example `~/Projects/buildkit`
/// or `~/Kiri/my-app` return `false`).
#[must_use]
pub fn is_container_or_vm_storage_path(path: &Path, home: Option<&Path>) -> bool {
    let segments = normalized_lower_segments(path);
    if segments.is_empty() {
        return false;
    }

    const UNAMBIGUOUS_RUNTIME_SEGMENTS: &[&str] = &["runc-overlayfs", "overlay2", "fuse-overlayfs"];

    for seg in &segments {
        if UNAMBIGUOUS_RUNTIME_SEGMENTS.contains(&seg.as_str())
            || seg.starts_with("buildx_buildkit_")
            || seg.starts_with("io.containerd.snapshotter.")
        {
            return true;
        }
    }

    const CONTAINER_STORAGE_CHAINS: &[&[&str]] = &[
        &["var", "lib", "buildkit"],
        &["var", "lib", "docker"],
        &["var", "lib", "containerd"],
        &["var", "lib", "containers"],
        &["var", "lib", "kubelet"],
        &["var", "lib", "crio"],
        &["buildkit", "runc-overlayfs"],
        &["buildkit", "snapshots"],
        &["buildkit", "executor"],
        &["containers", "storage", "overlay"],
        &["containers", "storage", "overlay-containers"],
        &["containers", "storage", "overlay-layers"],
        &["containers", "storage", "overlay-images"],
        &["containers", "storage", "vfs"],
        &["docker", "overlay2"],
        &["docker", "buildkit"],
        &["docker", "containers"],
        &["colima", "_lima"],
        &["lima", "_disks"],
    ];

    if CONTAINER_STORAGE_CHAINS
        .iter()
        .any(|chain| has_segment_chain(&segments, chain))
    {
        return true;
    }

    if let Some(home_dir) = home {
        let mut home_candidates = vec![normalize_lexical_path(home_dir)];
        if let Ok(canon_home) = std::fs::canonicalize(home_dir) {
            let norm_canon = normalize_lexical_path(&canon_home);
            if !home_candidates.contains(&norm_canon) {
                home_candidates.push(norm_canon);
            }
        }
        for home_root in home_candidates {
            let home_segs = normalized_lower_segments(&home_root);
            for runtime_dir in ["orbstack", ".orbstack", ".lima", ".colima"] {
                let mut target_segs = home_segs.clone();
                target_segs.push(runtime_dir.to_string());
                if segments.len() >= target_segs.len()
                    && segments[..target_segs.len()] == target_segs[..]
                {
                    return true;
                }
            }
        }
    }

    false
}

fn has_segment_chain(segments: &[String], chain: &[&str]) -> bool {
    if chain.is_empty() || segments.len() < chain.len() {
        return false;
    }
    segments
        .windows(chain.len())
        .any(|w| w.iter().zip(chain.iter()).all(|(a, b)| a == *b))
}

fn normalized_lower_segments(path: &Path) -> Vec<String> {
    path.components()
        .filter_map(|comp| match comp {
            Component::Normal(seg) => {
                let raw = seg.to_string_lossy();
                let trimmed = if cfg!(windows) {
                    raw.trim_end_matches(['.', ' '])
                } else {
                    raw.as_ref()
                };
                Some(trimmed.to_ascii_lowercase())
            }
            _ => None,
        })
        .collect()
}

fn normalize_lexical_path(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::Prefix(p) => out.push(p.as_os_str()),
            Component::RootDir => out.push(Component::RootDir.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                if !out.pop() && !out.has_root() {
                    out.push("..");
                }
            }
            Component::Normal(seg) => out.push(seg),
        }
    }
    if out.as_os_str().is_empty() {
        PathBuf::from(".")
    } else {
        out
    }
}

#[cfg(test)]
mod tests {
    use tempfile::TempDir;

    use super::*;

    #[test]
    fn device_id_and_ro_probe_handle_writable_missing_and_symlinks() {
        let tmp = TempDir::new().expect("tempdir");
        let root = tmp.path();

        #[cfg(unix)]
        {
            assert!(path_device_id(root).is_some());
            assert_eq!(path_device_id(root), dir_device_id(root));

            let file_path = root.join("probe.txt");
            std::fs::write(&file_path, b"ok").expect("write");
            let file = std::fs::File::open(&file_path).expect("open");
            use std::os::fd::AsFd;
            assert!(!is_fd_read_only_filesystem(file.as_fd()));

            let link = root.join("link_to_root");
            std::os::unix::fs::symlink(root, &link).expect("symlink");
            assert!(!is_read_only_filesystem(&link));
        }

        assert!(!is_read_only_filesystem(root));
        let missing = root.join("does-not-exist");
        assert!(path_device_id(&missing).is_none());
        assert!(!is_read_only_filesystem(&missing));
    }

    #[test]
    fn parse_mountinfo_filters_child_mounts_and_unescapes_spaces() {
        let sample = "\
22 1 259:2 / / rw,relatime - ext4 /dev/nvme0n1p2 rw\n\
31 22 0:42 / /home/alice rw,relatime - btrfs /dev/nvme0n1p3 rw\n\
45 31 259:2 /var/lib/buildkit /home/alice/Kiri/buildx_buildkit_kiri-build0 ro,relatime - ext4 /dev/nvme0n1p2 ro\n\
46 31 0:48 / /home/alice/My\\040Drive rw,relatime - fuse.sshfs remote:/ rw\n\
47 31 259:2 /mnt/real/scan/submount /mnt/real/scan/submount ro,bind - ext4 /dev/nvme0n1p2 ro\n\
48 22 259:2 /var/lib/docker /var/lib/docker rw,relatime - ext4 /dev/nvme0n1p2 rw\n";

        let home = Path::new("/home/alice");
        let mounts = parse_mountinfo_mount_points(sample, home, None);
        assert!(!mounts.contains(home));
        assert!(mounts.contains(&home.join("Kiri/buildx_buildkit_kiri-build0")));
        assert!(mounts.contains(&home.join("My Drive")));
        assert!(!mounts.contains(Path::new("/var/lib/docker")));

        let sym_root = Path::new("/tmp/scan");
        let canon_root = Path::new("/mnt/real/scan");
        let mapped = parse_mountinfo_mount_points(sample, sym_root, Some(canon_root));
        assert!(mapped.contains(&sym_root.join("submount")));
        assert!(mapped.contains(&canon_root.join("submount")));
    }

    #[test]
    fn container_and_vm_storage_matcher_blocks_runtimes_without_false_positives() {
        let home = Path::new("/Users/alice");

        assert!(is_container_or_vm_storage_path(
            Path::new(
                "/Users/alice/Kiri/buildx_buildkit_kiri-build0/var/lib/buildkit/runc-overlayfs/snapshots/snapshots/89/fs/app/node_modules"
            ),
            Some(home)
        ));
        assert!(is_container_or_vm_storage_path(
            Path::new("/Users/alice/Kiri/buildx_buildkit_kiri-build0"),
            Some(home)
        ));
        assert!(is_container_or_vm_storage_path(
            Path::new("/var/lib/docker/overlay2/abc/merged/app/node_modules"),
            Some(home)
        ));
        assert!(is_container_or_vm_storage_path(
            Path::new("/var/lib/containerd/io.containerd.snapshotter.v1.overlayfs/snapshots/1/fs"),
            Some(home)
        ));
        assert!(is_container_or_vm_storage_path(
            Path::new("/Users/alice/OrbStack/ubuntu/app/node_modules"),
            Some(home)
        ));
        assert!(is_container_or_vm_storage_path(
            Path::new("/Users/alice/.orbstack/data/ubuntu/app/node_modules"),
            Some(home)
        ));
        assert!(is_container_or_vm_storage_path(
            Path::new("/Users/alice/.lima/default/disk"),
            Some(home)
        ));
        assert!(is_container_or_vm_storage_path(
            Path::new("/Users/alice/.colima/default/docker.sock"),
            Some(home)
        ));
        assert!(is_container_or_vm_storage_path(
            Path::new(
                "/Users/alice/.local/share/containers/storage/overlay-containers/abc/userdata"
            ),
            Some(home)
        ));

        // Legitimate user projects must NOT be matched
        assert!(!is_container_or_vm_storage_path(
            Path::new("/Users/alice/Projects/buildkit/node_modules"),
            Some(home)
        ));
        assert!(!is_container_or_vm_storage_path(
            Path::new("/Users/alice/Projects/containerd/target"),
            Some(home)
        ));
        assert!(!is_container_or_vm_storage_path(
            Path::new("/Users/alice/Kiri/my-app/node_modules"),
            Some(home)
        ));
        assert!(!is_container_or_vm_storage_path(
            Path::new("/Users/alice/Projects/OrbStack/node_modules"),
            Some(home)
        ));
        assert!(!is_container_or_vm_storage_path(
            Path::new("/Users/alice/Projects/.lima/app/node_modules"),
            Some(home)
        ));
    }
}
