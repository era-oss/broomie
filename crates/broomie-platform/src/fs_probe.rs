//! Filesystem boundary, read-only mount, APFS firmlinks, mounted volume enumeration, and
//! container/VM storage path probes.

use std::collections::HashSet;
use std::path::{Component, Path, PathBuf};

use serde::{Deserialize, Serialize};

/// Entry from macOS `/usr/share/firmlinks` mapping a system mount path to its writable Data
/// volume subpath under `/System/Volumes/Data`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ApfsFirmlink {
    /// Relative path on the system root (e.g., `Users`, `Applications`, `usr/local`).
    pub mount_relative: PathBuf,
    /// Relative path on `/System/Volumes/Data` (e.g., `Users`, `Applications`, `usr/local`).
    pub data_relative: PathBuf,
}

/// Cross-platform summary of a currently mounted filesystem/volume.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MountedVolumeInfo {
    /// Mount point path (e.g., `/`, `/Volumes/Macintosh HD`, `C:\`).
    pub mount_point: PathBuf,
    /// Human-friendly volume or mount label.
    pub name: String,
    /// Filesystem type label (e.g., `ext4`, `btrfs`, `apfs`, `ntfs`).
    pub filesystem: String,
    /// Total volume capacity in bytes.
    pub total_bytes: u64,
    /// Available bytes for non-privileged callers.
    pub available_bytes: u64,
    /// Used bytes on the volume (`total - free`).
    pub used_bytes: u64,
    /// Whether the volume is mounted read-only.
    pub is_read_only: bool,
    /// Whether the backing device is removable (USB, SD, optical).
    pub is_removable: bool,
    /// Whether the volume is a mounted disk image (`.dmg`, loop device, ISO/UDF).
    pub is_disk_image: bool,
}

/// Parses macOS `/usr/share/firmlinks` content (`<link_path>\t<data_subpath>`) into structured
/// [`ApfsFirmlink`] entries.
///
/// Ignores `#` comments and blank lines. Handles 1-column entries where `data_relative` equals
/// `mount_relative`, and strips any leading `/` so both fields remain relative paths.
#[must_use]
pub fn parse_apfs_firmlinks(raw: &str) -> Vec<ApfsFirmlink> {
    let mut out = Vec::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let (mount_raw, data_raw) = if let Some((lhs, rhs)) = trimmed.split_once('\t') {
            (lhs.trim(), rhs.trim())
        } else {
            let mut parts = trimmed.split_whitespace();
            let Some(first) = parts.next() else {
                continue;
            };
            let second = parts.next().unwrap_or(first);
            (first, second)
        };

        let mount_clean = mount_raw.trim_matches('/');
        let data_clean = if data_raw.is_empty() {
            mount_clean
        } else {
            data_raw.trim_matches('/')
        };
        if mount_clean.is_empty() || data_clean.is_empty() {
            continue;
        }
        out.push(ApfsFirmlink {
            mount_relative: PathBuf::from(mount_clean),
            data_relative: PathBuf::from(data_clean),
        });
    }
    out
}

/// Returns `/System/Volumes/Data/<data_relative>` twin paths that must be marked `FirmlinkTwin`
/// and excluded from recursion when scanning `root` (preventing APFS firmlink double-counting).
///
/// Follows the `macdiskmap` rule: `/System`, the firmlink path `/<mount_relative>`, and the twin
/// path `/System/Volumes/Data/<data_relative>` must all fall inside `root`, with `twin != root`.
#[must_use]
pub fn firmlink_twin_exclusions(root: &Path, firmlinks: &[ApfsFirmlink]) -> Vec<PathBuf> {
    let norm_root = normalize_lexical_path(root);
    let system_dir = Path::new("/System");
    if !system_dir.starts_with(&norm_root) {
        return Vec::new();
    }

    let data_vol = Path::new("/System/Volumes/Data");
    let mut seen = HashSet::new();
    let mut exclusions = Vec::new();

    for entry in firmlinks {
        let firmlink_path = Path::new("/").join(&entry.mount_relative);
        let twin_path = data_vol.join(&entry.data_relative);
        if firmlink_path.starts_with(&norm_root)
            && twin_path.starts_with(&norm_root)
            && twin_path != norm_root
            && seen.insert(twin_path.clone())
        {
            exclusions.push(twin_path);
        }
    }

    exclusions
}

/// Enumerates currently mounted non-virtual volumes with capacity, read-only, removable, and
/// disk-image metadata across Linux, macOS, and Windows.
#[must_use]
pub fn list_mounted_volumes() -> Vec<MountedVolumeInfo> {
    #[cfg(target_os = "linux")]
    {
        list_mounted_volumes_linux()
    }
    #[cfg(target_os = "macos")]
    {
        list_mounted_volumes_macos()
    }
    #[cfg(target_os = "windows")]
    {
        list_mounted_volumes_windows()
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        Vec::new()
    }
}

#[cfg(any(target_os = "linux", test))]
#[derive(Debug, Clone, PartialEq, Eq)]
struct LinuxMountEntry {
    mount_point: PathBuf,
    mount_options: String,
    fs_type: String,
    mount_source: String,
}

#[cfg(any(target_os = "linux", test))]
fn parse_linux_mountinfo_entries(raw: &str) -> Vec<LinuxMountEntry> {
    let mut entries = Vec::new();
    for line in raw.lines() {
        let Some((left, right)) = line.split_once(" - ") else {
            continue;
        };
        let mut left_fields = left.split_whitespace();
        let Some(raw_mp) = left_fields.nth(4) else {
            continue;
        };
        let Some(mount_options) = left_fields.next() else {
            continue;
        };
        let mut right_fields = right.split_whitespace();
        let Some(fs_type) = right_fields.next() else {
            continue;
        };
        let Some(mount_source) = right_fields.next() else {
            continue;
        };
        entries.push(LinuxMountEntry {
            mount_point: normalize_lexical_path(&unescape_mountinfo_path(raw_mp)),
            mount_options: mount_options.to_string(),
            fs_type: fs_type.to_string(),
            mount_source: unescape_mountinfo_path(mount_source)
                .to_string_lossy()
                .into_owned(),
        });
    }
    entries
}

#[cfg(any(target_os = "linux", test))]
fn is_linux_pseudo_filesystem(fs_type: &str, mount_point: &Path) -> bool {
    if matches!(
        fs_type,
        "proc"
            | "sysfs"
            | "devtmpfs"
            | "devpts"
            | "cgroup"
            | "cgroup2"
            | "pstore"
            | "bpf"
            | "tracefs"
            | "debugfs"
            | "securityfs"
            | "configfs"
            | "fusectl"
            | "hugetlbfs"
            | "mqueue"
            | "ramfs"
            | "autofs"
            | "rpc_pipefs"
            | "nsfs"
            | "binfmt_misc"
            | "efivarfs"
            | "selinuxfs"
            | "rootfs"
    ) {
        return true;
    }
    if fs_type == "tmpfs"
        && (mount_point.starts_with("/run")
            || mount_point.starts_with("/sys")
            || mount_point == Path::new("/dev/shm"))
    {
        return true;
    }
    false
}

#[cfg(target_os = "linux")]
fn linux_mount_is_removable(mount_source: &str, mount_point: &Path) -> bool {
    if mount_point.starts_with("/media/") || mount_point.starts_with("/run/media/") {
        return true;
    }
    if let Some(base) = mount_source.strip_prefix("/dev/") {
        let base_name = base.rsplit('/').next().unwrap_or(base);
        let disk = base_name.trim_end_matches(|c: char| c.is_ascii_digit());
        let disk = disk.strip_suffix('p').unwrap_or(disk);
        if !disk.is_empty()
            && let Ok(val) = std::fs::read_to_string(format!("/sys/block/{disk}/removable"))
        {
            return val.trim() == "1";
        }
    }
    false
}

#[cfg(any(target_os = "linux", test))]
fn dedupe_linux_overmounts(entries: Vec<LinuxMountEntry>) -> Vec<LinuxMountEntry> {
    let mut index_by_mount: std::collections::HashMap<PathBuf, usize> =
        std::collections::HashMap::new();
    let mut active: Vec<LinuxMountEntry> = Vec::with_capacity(entries.len());
    for entry in entries {
        if let Some(&idx) = index_by_mount.get(&entry.mount_point) {
            // Later entries in `/proc/self/mountinfo` are active top-most overmounts (PLAT-13).
            active[idx] = entry;
        } else {
            let idx = active.len();
            index_by_mount.insert(entry.mount_point.clone(), idx);
            active.push(entry);
        }
    }
    active
}

#[cfg(target_os = "linux")]
fn list_mounted_volumes_linux() -> Vec<MountedVolumeInfo> {
    use nix::sys::statvfs::{FsFlags, statvfs};

    let Ok(raw) = std::fs::read_to_string("/proc/self/mountinfo") else {
        return Vec::new();
    };
    let mut volumes = Vec::new();

    for entry in dedupe_linux_overmounts(parse_linux_mountinfo_entries(&raw)) {
        if is_linux_pseudo_filesystem(&entry.fs_type, &entry.mount_point) {
            continue;
        }
        let Ok(stat) = statvfs(&entry.mount_point) else {
            continue;
        };
        let unit = if stat.fragment_size() > 0 {
            stat.fragment_size()
        } else {
            stat.block_size()
        };
        let total_bytes = stat.blocks().saturating_mul(unit);
        if total_bytes == 0 {
            continue;
        }
        let available_bytes = stat.blocks_available().saturating_mul(unit);
        let free_bytes = stat.blocks_free().saturating_mul(unit);
        let used_bytes = total_bytes.saturating_sub(free_bytes);
        let is_read_only = stat.flags().contains(FsFlags::ST_RDONLY)
            || entry.mount_options.split(',').any(|opt| opt == "ro");
        let is_disk_image = entry.mount_source.starts_with("/dev/loop")
            || matches!(
                entry.fs_type.as_str(),
                "iso9660" | "udf" | "squashfs" | "fuseiso"
            );
        let is_removable = linux_mount_is_removable(&entry.mount_source, &entry.mount_point);
        let name = if entry.mount_point == Path::new("/") {
            "Root".to_string()
        } else {
            entry
                .mount_point
                .file_name()
                .map(|s| s.to_string_lossy().into_owned())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| entry.mount_point.display().to_string())
        };

        volumes.push(MountedVolumeInfo {
            mount_point: entry.mount_point,
            name,
            filesystem: entry.fs_type,
            total_bytes,
            available_bytes,
            used_bytes,
            is_read_only,
            is_removable,
            is_disk_image,
        });
    }

    volumes
}

#[cfg(target_os = "macos")]
fn list_mounted_volumes_macos() -> Vec<MountedVolumeInfo> {
    use std::ffi::CStr;

    // SAFETY: Querying mounted filesystem count with null buffer and MNT_NOWAIT is standard BSD ABI.
    let count = unsafe { libc::getfsstat(std::ptr::null_mut(), 0, libc::MNT_NOWAIT) };
    if count <= 0 {
        return Vec::new();
    }

    let cap = usize::try_from(count).unwrap_or(0).saturating_add(4);
    let mut stats: Vec<libc::statfs> = vec![
        // SAFETY: `libc::statfs` is a POD C struct that is valid when zero-initialized.
        unsafe { std::mem::zeroed() };
        cap
    ];
    let buf_bytes = libc::c_int::try_from(
        stats
            .len()
            .saturating_mul(std::mem::size_of::<libc::statfs>()),
    )
    .unwrap_or(libc::c_int::MAX);
    // SAFETY: `stats` has capacity for `buf_bytes` bytes of `libc::statfs` structs.
    let written = unsafe { libc::getfsstat(stats.as_mut_ptr(), buf_bytes, libc::MNT_NOWAIT) };
    if written <= 0 {
        return Vec::new();
    }

    let valid_len = usize::try_from(written).unwrap_or(0).min(stats.len());
    let mut seen = HashSet::new();
    let mut volumes = Vec::new();

    for st in &stats[..valid_len] {
        // SAFETY: `f_fstypename`, `f_mntonname`, and `f_mntfromname` are fixed C char arrays NUL-terminated by the kernel.
        let fs_type = unsafe { CStr::from_ptr(st.f_fstypename.as_ptr()) }
            .to_string_lossy()
            .into_owned();
        // SAFETY: Same kernel-populated NUL-terminated C string guarantee.
        let mnt_on = unsafe { CStr::from_ptr(st.f_mntonname.as_ptr()) }
            .to_string_lossy()
            .into_owned();
        // SAFETY: Same kernel-populated NUL-terminated C string guarantee.
        let mnt_from = unsafe { CStr::from_ptr(st.f_mntfromname.as_ptr()) }
            .to_string_lossy()
            .into_owned();

        if matches!(
            fs_type.as_str(),
            "devfs" | "autofs" | "volfs" | "fdesc" | "nullfs"
        ) {
            continue;
        }
        let mount_point = PathBuf::from(&mnt_on);
        if !seen.insert(mount_point.clone()) {
            continue;
        }

        let bsize = u64::from(st.f_bsize);
        let total_bytes = st.f_blocks.saturating_mul(bsize);
        if total_bytes == 0 {
            continue;
        }
        let available_bytes = st.f_bavail.saturating_mul(bsize);
        let free_bytes = st.f_bfree.saturating_mul(bsize);
        let used_bytes = total_bytes.saturating_sub(free_bytes);

        let flags = st.f_flags;
        let is_read_only = (flags & u32::try_from(libc::MNT_RDONLY).unwrap_or(1)) != 0;
        let is_local = (flags & u32::try_from(libc::MNT_LOCAL).unwrap_or(0x1000)) != 0;
        let is_disk_image = mnt_from.contains("DiskImages")
            || mnt_from.to_ascii_lowercase().ends_with(".dmg")
            || matches!(fs_type.as_str(), "cd9660" | "udf")
            || (is_read_only && mnt_on.starts_with("/Volumes/"));
        let is_removable = !is_local || is_disk_image || mnt_on.starts_with("/Volumes/");

        let name = if mnt_on == "/" {
            "Macintosh HD".to_string()
        } else {
            mount_point
                .file_name()
                .map(|s| s.to_string_lossy().into_owned())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| mnt_on.clone())
        };

        volumes.push(MountedVolumeInfo {
            mount_point,
            name,
            filesystem: fs_type,
            total_bytes,
            available_bytes,
            used_bytes,
            is_read_only,
            is_removable,
            is_disk_image,
        });
    }

    volumes
}

#[cfg(target_os = "windows")]
fn list_mounted_volumes_windows() -> Vec<MountedVolumeInfo> {
    use windows_sys::Win32::Storage::FileSystem::{
        GetDiskFreeSpaceExW, GetDriveTypeW, GetLogicalDriveStringsW, GetVolumeInformationW,
    };

    const DRIVE_REMOVABLE: u32 = 2;
    const DRIVE_CDROM: u32 = 5;
    const FILE_READ_ONLY_VOLUME: u32 = 0x0008_0000;

    // SAFETY: Querying required UTF-16 buffer length with null pointer is documented Win32 usage.
    let mut needed = unsafe { GetLogicalDriveStringsW(0, std::ptr::null_mut()) };
    if needed == 0 {
        return Vec::new();
    }

    let mut buf: Vec<u16>;
    let mut written: u32;
    loop {
        buf = vec![0u16; needed as usize + 1];
        // SAFETY: `buf` has capacity `needed + 1` UTF-16 code units.
        written = unsafe { GetLogicalDriveStringsW(needed, buf.as_mut_ptr()) };
        if written == 0 {
            return Vec::new();
        }
        if (written as usize) < buf.len() {
            break;
        }
        // A drive mounted between sizing and fill; grow buffer and retry (PLAT-13).
        needed = written.saturating_add(16);
    }

    let mut volumes = Vec::new();
    let slice = &buf[..written as usize];
    for drive_wide in slice.split(|&c| c == 0).filter(|s| !s.is_empty()) {
        let mut root_w = drive_wide.to_vec();
        root_w.push(0);
        let root_str = String::from_utf16_lossy(drive_wide);
        let mount_point = PathBuf::from(&root_str);

        // SAFETY: `root_w` is NUL-terminated UTF-16.
        let drive_type = unsafe { GetDriveTypeW(root_w.as_ptr()) };
        if drive_type <= 1 {
            continue;
        }

        let mut vol_name_buf = [0u16; 260];
        let mut fs_name_buf = [0u16; 64];
        let mut fs_flags: u32 = 0;
        // SAFETY: Output buffers and pointers are valid and sized accurately.
        let info_ok = unsafe {
            GetVolumeInformationW(
                root_w.as_ptr(),
                vol_name_buf.as_mut_ptr(),
                vol_name_buf.len() as u32,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                &mut fs_flags,
                fs_name_buf.as_mut_ptr(),
                fs_name_buf.len() as u32,
            )
        };

        let mut avail: u64 = 0;
        let mut total: u64 = 0;
        let mut free: u64 = 0;
        // SAFETY: `root_w` is NUL-terminated UTF-16 and output pointers are valid u64 locations.
        let space_ok =
            unsafe { GetDiskFreeSpaceExW(root_w.as_ptr(), &mut avail, &mut total, &mut free) };
        if space_ok == 0 || total == 0 {
            continue;
        }

        let vol_name = if info_ok != 0 {
            let len = vol_name_buf
                .iter()
                .position(|&c| c == 0)
                .unwrap_or(vol_name_buf.len());
            String::from_utf16_lossy(&vol_name_buf[..len])
        } else {
            String::new()
        };
        let fs_name = if info_ok != 0 {
            let len = fs_name_buf
                .iter()
                .position(|&c| c == 0)
                .unwrap_or(fs_name_buf.len());
            String::from_utf16_lossy(&fs_name_buf[..len]).to_ascii_lowercase()
        } else {
            "unknown".to_string()
        };

        let is_read_only = info_ok != 0 && (fs_flags & FILE_READ_ONLY_VOLUME) != 0;
        let is_removable = drive_type == DRIVE_REMOVABLE || drive_type == DRIVE_CDROM;
        let is_disk_image = drive_type == DRIVE_CDROM || matches!(fs_name.as_str(), "udf" | "cdfs");
        let name = if vol_name.trim().is_empty() {
            root_str.trim_end_matches('\\').to_string()
        } else {
            vol_name
        };

        volumes.push(MountedVolumeInfo {
            mount_point,
            name,
            filesystem: fs_name,
            total_bytes: total,
            available_bytes: avail,
            used_bytes: total.saturating_sub(free),
            is_read_only,
            is_removable,
            is_disk_image,
        });
    }

    volumes
}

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

    let mut vol_buf = vec![0u16; wide_path.len().saturating_add(16).max(260)];
    // SAFETY: `wide_path` is NUL-terminated UTF-16 and `vol_buf` is writable for `vol_buf.len()` `u16`s.
    let got_vol = unsafe {
        GetVolumePathNameW(
            wide_path.as_ptr(),
            vol_buf.as_mut_ptr(),
            u32::try_from(vol_buf.len()).unwrap_or(u32::MAX),
        )
    };
    if got_vol == 0 {
        tracing::debug!(
            path = %path.display(),
            error = %std::io::Error::last_os_error(),
            "GetVolumePathNameW failed while checking read-only volume status"
        );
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

    #[test]
    fn parse_apfs_firmlinks_and_compute_twin_exclusions() {
        let raw = "\
# macOS APFS firmlinks
Applications\tApplications
Library/Preferences/Logging
/Users/\t/Users
usr/local\tusr/local

# comment
Library/Application Support/Apple\tLibrary/Application Support/Apple
";
        let firmlinks = parse_apfs_firmlinks(raw);
        assert_eq!(firmlinks.len(), 5);
        assert_eq!(firmlinks[0].mount_relative, PathBuf::from("Applications"));
        assert_eq!(firmlinks[0].data_relative, PathBuf::from("Applications"));
        assert_eq!(
            firmlinks[1].mount_relative,
            PathBuf::from("Library/Preferences/Logging")
        );
        assert_eq!(
            firmlinks[1].data_relative,
            PathBuf::from("Library/Preferences/Logging")
        );
        assert_eq!(firmlinks[2].mount_relative, PathBuf::from("Users"));
        assert_eq!(firmlinks[2].data_relative, PathBuf::from("Users"));
        assert_eq!(
            firmlinks[4].data_relative,
            PathBuf::from("Library/Application Support/Apple")
        );

        let root_twins = firmlink_twin_exclusions(Path::new("/"), &firmlinks);
        assert!(root_twins.contains(&PathBuf::from("/System/Volumes/Data/Users")));
        assert!(root_twins.contains(&PathBuf::from("/System/Volumes/Data/Applications")));
        assert!(root_twins.contains(&PathBuf::from("/System/Volumes/Data/usr/local")));

        // Scanning /Users or /System/Volumes/Data directly must NOT exclude anything.
        assert!(firmlink_twin_exclusions(Path::new("/Users"), &firmlinks).is_empty());
        assert!(firmlink_twin_exclusions(Path::new("/System/Volumes/Data"), &firmlinks).is_empty());
        assert!(firmlink_twin_exclusions(Path::new("/System"), &firmlinks).is_empty());

        // Firmlink inside /System itself would be excluded when scanning /System.
        let sys_firmlink = vec![ApfsFirmlink {
            mount_relative: PathBuf::from("System/Library/Caches"),
            data_relative: PathBuf::from("System/Library/Caches"),
        }];
        assert_eq!(
            firmlink_twin_exclusions(Path::new("/System"), &sys_firmlink),
            vec![PathBuf::from("/System/Volumes/Data/System/Library/Caches")]
        );
    }

    #[test]
    fn parse_linux_mountinfo_volumes_extracts_options_and_skips_pseudo_fs() {
        let sample = "\
22 1 259:2 / / rw,relatime - ext4 /dev/nvme0n1p2 rw\n\
23 22 0:5 / /proc rw,nosuid,nodev,noexec - proc proc rw\n\
24 22 0:25 / /run rw,nosuid,nodev - tmpfs tmpfs rw\n\
46 22 7:3 / /mnt/iso ro,relatime - iso9660 /dev/loop3 ro\n";
        let entries = parse_linux_mountinfo_entries(sample);
        assert_eq!(entries.len(), 4);
        assert!(!is_linux_pseudo_filesystem(
            &entries[0].fs_type,
            &entries[0].mount_point
        ));
        assert!(is_linux_pseudo_filesystem(
            &entries[1].fs_type,
            &entries[1].mount_point
        ));
        assert!(is_linux_pseudo_filesystem(
            &entries[2].fs_type,
            &entries[2].mount_point
        ));
        assert_eq!(entries[3].fs_type, "iso9660");
        assert_eq!(entries[3].mount_source, "/dev/loop3");
        assert_eq!(entries[3].mount_options, "ro,relatime");

        // Overmounted mount points must keep the active top-most (last) mount (PLAT-13).
        let overmount_sample = "\
22 1 259:2 / /mnt/data rw,relatime - ext4 /dev/sda1 rw\n\
55 22 259:3 / /mnt/data ro,relatime - btrfs /dev/sdb1 ro\n";
        let deduped = dedupe_linux_overmounts(parse_linux_mountinfo_entries(overmount_sample));
        assert_eq!(deduped.len(), 1);
        assert_eq!(deduped[0].fs_type, "btrfs");
        assert_eq!(deduped[0].mount_source, "/dev/sdb1");
        assert_eq!(deduped[0].mount_options, "ro,relatime");

        #[cfg(target_os = "linux")]
        {
            let vols = list_mounted_volumes();
            assert!(
                vols.iter().any(|v| v.mount_point == Path::new("/")),
                "expected root mount '/' in list_mounted_volumes"
            );
        }
    }
}
