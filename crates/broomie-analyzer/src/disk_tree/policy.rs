#[cfg(target_os = "linux")]
use std::collections::HashMap;
use std::collections::HashSet;
use std::fs::Metadata;
use std::path::{Path, PathBuf};

use jwalk::WalkDir;
use tokio_util::sync::CancellationToken;

use crate::error::AnalyzerError;

#[cfg(target_os = "macos")]
use super::ApfsCloneInfo;
use super::compute_firmlink_twin_set;

#[cfg_attr(not(any(target_os = "macos", test)), allow(dead_code))]
pub(super) fn normalize_lexical_root(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            std::path::Component::Prefix(p) => out.push(p.as_os_str()),
            std::path::Component::RootDir => out.push(std::path::MAIN_SEPARATOR_STR),
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => {
                out.pop();
            }
            std::path::Component::Normal(seg) => out.push(seg),
        }
    }
    if out.as_os_str().is_empty() {
        PathBuf::from(std::path::MAIN_SEPARATOR_STR)
    } else {
        out
    }
}

/// Traversal policy for macOS APFS firmlinks, `/System/Volumes/Data` twins, and Linux Btrfs
/// same-filesystem subvolumes.
#[derive(Debug, Clone, Default)]
pub(crate) struct FirmlinkWalkPolicy {
    pub twin_exclusions: HashSet<PathBuf>,
    pub firmlink_mounts: HashSet<PathBuf>,
    pub companion_data_dev: Option<u64>,
    #[cfg(target_os = "linux")]
    pub btrfs: LinuxBtrfsSubvolPolicy,
}

#[cfg(target_os = "linux")]
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct LinuxMountPointEntry {
    pub fstype: String,
    pub super_key: String,
    pub mount_root: String,
    pub source: String,
}

#[cfg(target_os = "linux")]
#[derive(Debug, Clone, Default)]
pub(crate) struct LinuxBtrfsSubvolPolicy {
    /// `f_fsid` bytes of `walk_root` when it sits on a Btrfs filesystem (`BTRFS_SUPER_MAGIC`).
    pub root_fsid: Option<[u8; 8]>,
    /// Anonymous superblock `major:minor` key from `/proc/self/mountinfo` for `walk_root` (`e.g. "0:30"`).
    pub walk_super_key: Option<String>,
    /// Btrfs subvolume mount root of `walk_root` (`e.g. "/@"`).
    pub walk_mount_root: Option<String>,
    /// Backing block device / source of `walk_root` (`e.g. "/dev/mapper/root"`).
    pub walk_source: Option<String>,
    /// All active mount points strictly under `walk_root` (topmost overmounts kept).
    pub mount_points: HashMap<PathBuf, LinuxMountPointEntry>,
}

#[cfg(target_os = "linux")]
fn unescape_mountinfo_octal_field(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'\\'
            && i + 3 < bytes.len()
            && (b'0'..=b'3').contains(&bytes[i + 1])
            && (b'0'..=b'7').contains(&bytes[i + 2])
            && (b'0'..=b'7').contains(&bytes[i + 3])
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
    String::from_utf8_lossy(&out).into_owned()
}

#[cfg(target_os = "linux")]
fn btrfs_fsid_from_libc_statfs(sfs: &libc::statfs) -> Option<[u8; 8]> {
    #[allow(clippy::unnecessary_cast)]
    if (sfs.f_type as i64) != (libc::BTRFS_SUPER_MAGIC as i64) {
        return None;
    }
    if std::mem::size_of::<libc::fsid_t>() < 8 {
        return None;
    }
    let mut raw = [0u8; 8];
    // SAFETY: `sfs.f_fsid` is an initialized `libc::fsid_t` whose representation is >= 8 bytes,
    // and `raw` is a writable 8-byte stack buffer.
    unsafe {
        std::ptr::copy_nonoverlapping((&raw const sfs.f_fsid).cast::<u8>(), raw.as_mut_ptr(), 8);
    }
    Some(raw)
}

#[cfg(target_os = "linux")]
pub(crate) fn probe_btrfs_fsid_fd(fd: std::os::fd::RawFd) -> Option<[u8; 8]> {
    let mut sfs = std::mem::MaybeUninit::<libc::statfs>::zeroed();
    // SAFETY: `fd` is an open directory descriptor and `sfs` points to writable `libc::statfs`.
    if unsafe { libc::fstatfs(fd, sfs.as_mut_ptr()) } != 0 {
        return None;
    }
    // SAFETY: `libc::fstatfs` returned 0, so `sfs` is initialized.
    let sfs = unsafe { sfs.assume_init() };
    btrfs_fsid_from_libc_statfs(&sfs)
}

#[cfg(target_os = "linux")]
fn probe_btrfs_fsid_nofollow(path: &Path) -> Option<[u8; 8]> {
    use nix::fcntl::{AT_FDCWD, OFlag, openat};
    use nix::sys::stat::Mode;
    use std::os::fd::AsRawFd;

    let fd = openat(
        AT_FDCWD,
        path,
        OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC,
        Mode::empty(),
    )
    .ok()?;
    probe_btrfs_fsid_fd(fd.as_raw_fd())
}

#[cfg(target_os = "linux")]
fn is_duplicate_or_ancestor_btrfs_mount_root(
    walk_mount_root: &str,
    child_mount_root: &str,
) -> bool {
    fn norm(s: &str) -> &str {
        let trimmed = s.trim_end_matches('/');
        if trimmed.is_empty() { "/" } else { trimmed }
    }
    let w = norm(walk_mount_root);
    let c = norm(child_mount_root);
    c == w || c == "/" || w.starts_with(&format!("{c}/"))
}

#[cfg(target_os = "linux")]
impl LinuxBtrfsSubvolPolicy {
    pub(crate) fn from_mountinfo_raw(
        walk_root: &Path,
        root_fsid: Option<[u8; 8]>,
        mountinfo_raw: &str,
    ) -> Self {
        let norm_walk = normalize_lexical_root(walk_root);
        let mut all_mounts: HashMap<PathBuf, LinuxMountPointEntry> = HashMap::new();
        for line in mountinfo_raw.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let Some((left, right)) = trimmed.split_once(" - ") else {
                continue;
            };
            let left_fields: Vec<&str> = left.split_whitespace().collect();
            let right_fields: Vec<&str> = right.split_whitespace().collect();
            if left_fields.len() < 5 || right_fields.len() < 2 {
                continue;
            }
            let super_key = left_fields[2].to_string();
            let mount_root = unescape_mountinfo_octal_field(left_fields[3]);
            let mp =
                normalize_lexical_root(Path::new(&unescape_mountinfo_octal_field(left_fields[4])));
            let fstype = right_fields[0].to_string();
            let source = unescape_mountinfo_octal_field(right_fields[1]);
            all_mounts.insert(
                mp,
                LinuxMountPointEntry {
                    fstype,
                    super_key,
                    mount_root,
                    source,
                },
            );
        }

        // Deepest active mount containing `norm_walk`.
        let mut enclosing: Option<(usize, &LinuxMountPointEntry)> = None;
        for (mp, info) in &all_mounts {
            if norm_walk == *mp || norm_walk.starts_with(mp) {
                let score = mp.as_os_str().len();
                if enclosing.is_none_or(|(best, _)| score > best) {
                    enclosing = Some((score, info));
                }
            }
        }

        let (walk_super_key, walk_mount_root, walk_source) = match enclosing {
            Some((_, info)) if info.fstype == "btrfs" => (
                Some(info.super_key.clone()),
                Some(info.mount_root.clone()),
                Some(info.source.clone()),
            ),
            _ => (None, None, None),
        };

        let mount_points = all_mounts
            .into_iter()
            .filter(|(mp, _)| *mp != norm_walk && mp.starts_with(&norm_walk))
            .collect();

        Self {
            root_fsid,
            walk_super_key,
            walk_mount_root,
            walk_source,
            mount_points,
        }
    }

    pub(crate) fn allows_subvol_with_probe(
        &self,
        child_path: &Path,
        entry_dev: u64,
        child_fsid: Option<[u8; 8]>,
        require_live_fsid_for_mounted: bool,
    ) -> bool {
        let Some(expected_fsid) = self.root_fsid else {
            return false;
        };
        let norm_child = normalize_lexical_root(child_path);

        if let Some(mp) = self.mount_points.get(&norm_child) {
            if mp.fstype != "btrfs" {
                return false;
            }
            let same_super = self
                .walk_super_key
                .as_deref()
                .is_some_and(|wk| wk == mp.super_key)
                || self
                    .walk_source
                    .as_deref()
                    .is_some_and(|ws| ws == mp.source);
            if !same_super {
                return false;
            }
            if let Some(ref w_root) = self.walk_mount_root
                && is_duplicate_or_ancestor_btrfs_mount_root(w_root, &mp.mount_root)
            {
                return false;
            }
            return if require_live_fsid_for_mounted {
                child_fsid == Some(expected_fsid)
            } else {
                child_fsid.is_none_or(|id| id == expected_fsid)
            };
        }

        // Unmounted embedded Btrfs subvolume: kernel assigns an anonymous `major == 0` device
        // sharing the exact Btrfs superblock `f_fsid`.
        #[allow(clippy::unnecessary_cast)]
        let major = libc::major(entry_dev as _) as u64;
        major == 0 && child_fsid == Some(expected_fsid)
    }
}

impl FirmlinkWalkPolicy {
    #[cfg_attr(not(any(target_os = "macos", test)), allow(dead_code))]
    pub(crate) fn from_firmlinks_raw(
        root: &Path,
        walk_root: &Path,
        companion_data_dev: Option<u64>,
        raw: &str,
    ) -> Self {
        let mut twin_exclusions = compute_firmlink_twin_set(root, raw);
        if walk_root != root {
            twin_exclusions.extend(compute_firmlink_twin_set(walk_root, raw));
        }

        let norm_root = normalize_lexical_root(root);
        let norm_walk = normalize_lexical_root(walk_root);
        let data_vol = Path::new("/System/Volumes/Data");
        let mut firmlink_mounts = HashSet::new();
        for entry in broomie_platform::parse_apfs_firmlinks(raw) {
            let mount_path = Path::new("/").join(&entry.mount_relative);
            if mount_path == data_vol || mount_path.starts_with(data_vol) {
                continue;
            }
            if mount_path.starts_with(&norm_root) || mount_path.starts_with(&norm_walk) {
                firmlink_mounts.insert(mount_path);
            }
        }

        Self {
            twin_exclusions,
            firmlink_mounts,
            companion_data_dev,
            #[cfg(target_os = "linux")]
            btrfs: LinuxBtrfsSubvolPolicy::default(),
        }
    }

    pub(crate) fn is_twin(&self, path: &Path) -> bool {
        self.twin_exclusions.contains(path)
    }

    /// Returns `Some(next_expected_dev)` if directory traversal may descend into `child_path`,
    /// allowing APFS firmlinks into `/System/Volumes/Data` on macOS and same-UUID Linux Btrfs
    /// subvolumes while skipping unrelated mounts.
    #[cfg_attr(not(any(unix, test)), allow(dead_code))]
    pub(crate) fn next_dev_if_allowed(
        &self,
        child_path: &Path,
        expected_dev: u64,
        entry_dev: Option<u64>,
        is_mount_point: bool,
    ) -> Option<u64> {
        let actual_dev = entry_dev.unwrap_or(expected_dev);
        if !is_mount_point && actual_dev == expected_dev {
            return Some(expected_dev);
        }
        if let Some(data_dev) = self.companion_data_dev
            && self.firmlink_mounts.contains(child_path)
            && entry_dev.is_none_or(|d| d == data_dev)
        {
            return Some(data_dev);
        }
        #[cfg(target_os = "linux")]
        if let Some(actual) = entry_dev
            && self.btrfs.allows_subvol_with_probe(
                child_path,
                actual,
                probe_btrfs_fsid_nofollow(child_path),
                true,
            )
        {
            return Some(actual);
        }
        None
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn next_dev_for_linux_statx(
        &self,
        parent_raw_fd: std::os::fd::RawFd,
        c_name: &std::ffi::CStr,
        child_path: &Path,
        expected_dev: u64,
        actual_dev: u64,
    ) -> Option<u64> {
        if actual_dev == expected_dev {
            return Some(expected_dev);
        }
        self.btrfs.root_fsid?;
        // SAFETY: `parent_raw_fd` is a valid, open directory descriptor from the enclosing `Dir`
        // for the synchronous duration of this `openat` call.
        let parent_fd = unsafe { std::os::fd::BorrowedFd::borrow_raw(parent_raw_fd) };
        let child_fsid = nix::fcntl::openat(
            parent_fd,
            c_name,
            nix::fcntl::OFlag::O_RDONLY
                | nix::fcntl::OFlag::O_DIRECTORY
                | nix::fcntl::OFlag::O_NOFOLLOW
                | nix::fcntl::OFlag::O_CLOEXEC,
            nix::sys::stat::Mode::empty(),
        )
        .ok()
        .and_then(|fd| {
            use std::os::fd::AsRawFd;
            probe_btrfs_fsid_fd(fd.as_raw_fd())
        });
        if self
            .btrfs
            .allows_subvol_with_probe(child_path, actual_dev, child_fsid, true)
        {
            Some(actual_dev)
        } else {
            None
        }
    }

    #[cfg_attr(not(unix), allow(dead_code))]
    pub(crate) fn allows_jwalk_entry(&self, entry_path: &Path, actual_dev: u64) -> bool {
        let under_firmlink = self.companion_data_dev.is_some_and(|data_dev| {
            actual_dev == data_dev
                && self
                    .firmlink_mounts
                    .iter()
                    .any(|mount| entry_path == mount || entry_path.starts_with(mount))
        });
        if under_firmlink {
            return true;
        }
        #[cfg(target_os = "linux")]
        {
            if self.btrfs.allows_subvol_with_probe(
                entry_path,
                actual_dev,
                probe_btrfs_fsid_nofollow(entry_path),
                true,
            ) {
                return true;
            }
        }
        false
    }
}

pub(super) fn collect_live_firmlink_policy(root: &Path, walk_root: &Path) -> FirmlinkWalkPolicy {
    #[cfg(target_os = "macos")]
    {
        use std::os::unix::fs::MetadataExt;
        let Ok(raw) = std::fs::read_to_string("/usr/share/firmlinks") else {
            return FirmlinkWalkPolicy::default();
        };
        let companion_data_dev = std::fs::symlink_metadata("/System/Volumes/Data")
            .ok()
            .map(|m| m.dev());
        FirmlinkWalkPolicy::from_firmlinks_raw(root, walk_root, companion_data_dev, &raw)
    }
    #[cfg(target_os = "linux")]
    {
        let _ = root;
        let root_fsid = probe_btrfs_fsid_nofollow(walk_root);
        let btrfs = if root_fsid.is_some() {
            let mountinfo = std::fs::read_to_string("/proc/self/mountinfo").unwrap_or_default();
            LinuxBtrfsSubvolPolicy::from_mountinfo_raw(walk_root, root_fsid, &mountinfo)
        } else {
            LinuxBtrfsSubvolPolicy::default()
        };
        FirmlinkWalkPolicy {
            btrfs,
            ..FirmlinkWalkPolicy::default()
        }
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        let _ = (root, walk_root);
        FirmlinkWalkPolicy::default()
    }
}

#[cfg(target_os = "macos")]
pub(super) mod macos_apfs {
    use std::ffi::{c_char, c_int, c_ulong, c_void};
    use std::os::unix::ffi::OsStrExt;
    use std::path::Path;

    use super::ApfsCloneInfo;

    pub(super) const ATTR_BIT_MAP_COUNT: u16 = 5;
    pub(super) const ATTR_CMN_RETURNED_ATTRS: u32 = 0x8000_0000;
    pub(in crate::disk_tree) const ATTR_CMNEXT_CLONEID: u32 = 0x0000_0100;
    pub(in crate::disk_tree) const ATTR_CMNEXT_EXT_FLAGS: u32 = 0x0000_0200;
    pub(super) const FSOPT_NOFOLLOW: c_ulong = 0x0000_0001;
    pub(super) const FSOPT_ATTR_CMN_EXTENDED: c_ulong = 0x0000_0020;
    pub(in crate::disk_tree) const EF_SHARES_ALL_BLOCKS: u64 = 0x0000_0040;

    #[repr(C)]
    struct AttrList {
        bitmapcount: u16,
        reserved: u16,
        commonattr: u32,
        volattr: u32,
        dirattr: u32,
        fileattr: u32,
        forkattr: u32,
    }

    #[repr(C)]
    #[derive(Default)]
    struct AttributeSet {
        commonattr: u32,
        volattr: u32,
        dirattr: u32,
        fileattr: u32,
        forkattr: u32,
    }

    #[repr(C)]
    #[derive(Default)]
    struct CloneAttrBuf {
        length: u32,
        returned: AttributeSet,
        clone_id: u64,
        ext_flags: u64,
    }

    unsafe extern "C" {
        fn getattrlist(
            path: *const c_char,
            attr_list: *mut c_void,
            attr_buf: *mut c_void,
            attr_buf_size: usize,
            options: c_ulong,
        ) -> c_int;
    }

    /// Queries APFS `ATTR_CMNEXT_CLONEID` and `ATTR_CMNEXT_EXT_FLAGS` via `getattrlist`.
    /// Returns `None` on non-APFS volumes or when the filesystem does not support clone IDs.
    pub fn query_apfs_clone_info(path: &Path) -> Option<ApfsCloneInfo> {
        let bytes = path.as_os_str().as_bytes();
        if bytes.contains(&0) {
            return None;
        }
        let mut stack_buf = [0u8; 1024];
        let mut heap_buf: Vec<u8> = Vec::new();
        let c_ptr = if bytes.len() < stack_buf.len() {
            stack_buf[..bytes.len()].copy_from_slice(bytes);
            stack_buf[bytes.len()] = 0;
            stack_buf.as_ptr().cast::<c_char>()
        } else {
            heap_buf.reserve_exact(bytes.len() + 1);
            heap_buf.extend_from_slice(bytes);
            heap_buf.push(0);
            heap_buf.as_ptr().cast::<c_char>()
        };
        let mut attr_list = AttrList {
            bitmapcount: ATTR_BIT_MAP_COUNT,
            reserved: 0,
            commonattr: ATTR_CMN_RETURNED_ATTRS,
            volattr: 0,
            dirattr: 0,
            fileattr: 0,
            forkattr: ATTR_CMNEXT_CLONEID | ATTR_CMNEXT_EXT_FLAGS,
        };
        let mut buf = CloneAttrBuf::default();

        // SAFETY: `c_ptr` points to a NUL-terminated buffer (`stack_buf` or `heap_buf`) valid
        // for the duration of this call; `attr_list` is initialized with `ATTR_BIT_MAP_COUNT`;
        // `buf` is zero-initialized `CloneAttrBuf` whose exact byte size is passed as `attr_buf_size`.
        let rc = unsafe {
            getattrlist(
                c_ptr,
                (&raw mut attr_list).cast::<c_void>(),
                (&raw mut buf).cast::<c_void>(),
                std::mem::size_of::<CloneAttrBuf>(),
                FSOPT_NOFOLLOW | FSOPT_ATTR_CMN_EXTENDED,
            )
        };

        if rc != 0 || (buf.length as usize) < std::mem::size_of::<CloneAttrBuf>() {
            return None;
        }
        let required_bits = ATTR_CMNEXT_CLONEID | ATTR_CMNEXT_EXT_FLAGS;
        if (buf.returned.forkattr & required_bits) != required_bits || buf.clone_id == 0 {
            return None;
        }

        Some(ApfsCloneInfo {
            clone_id: buf.clone_id,
            shares_all_blocks: (buf.ext_flags & EF_SHARES_ALL_BLOCKS) != 0,
        })
    }
}

pub(super) fn is_virtual_pseudo_fs_root(path: &Path) -> bool {
    #[cfg(target_os = "linux")]
    {
        matches!(path.to_str(), Some("/proc" | "/sys" | "/dev"))
    }
    #[cfg(target_os = "macos")]
    {
        matches!(
            path.to_str(),
            Some(
                "/dev"
                    | "/net"
                    | "/System/Volumes/Preboot"
                    | "/System/Volumes/VM"
                    | "/System/Volumes/Recovery"
                    | "/System/Volumes/Update"
                    | "/System/Volumes/iSCPreboot"
                    | "/System/Volumes/Hardware"
            )
        )
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = path;
        false
    }
}

/// Returns `true` on Windows for NTFS reparse points (junctions, symlinks, mount points)
/// so directory walkers never recurse through junctions such as `AppData\Local\Application Data`.
pub(crate) fn is_windows_reparse_point_metadata(meta: &Metadata) -> bool {
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = meta;
        false
    }
}

pub(crate) fn prepare_safe_walk(
    root: &Path,
    cancel: &CancellationToken,
) -> Result<(PathBuf, Metadata, jwalk::WalkDir), AnalyzerError> {
    if cancel.is_cancelled() {
        return Err(AnalyzerError::Cancelled);
    }

    let root_meta = std::fs::metadata(root).map_err(|e| AnalyzerError::InvalidRoot {
        path: root.to_path_buf(),
        reason: e.to_string(),
    })?;

    #[cfg(unix)]
    let root_dev = {
        use std::os::unix::fs::MetadataExt;
        Some(root_meta.dev())
    };
    let root_is_symlink = std::fs::symlink_metadata(root)
        .map(|m| m.file_type().is_symlink())
        .unwrap_or(false);
    let walk_root = if root_is_symlink {
        std::fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf())
    } else {
        root.to_path_buf()
    };

    let firmlink_policy = collect_live_firmlink_policy(root, &walk_root);
    let walker = configure_walk(
        &walk_root,
        #[cfg(unix)]
        root_dev,
        &firmlink_policy,
        cancel,
    );
    Ok((walk_root, root_meta, walker))
}

pub(crate) fn configure_walk(
    root: &Path,
    #[cfg(unix)] root_dev: Option<u64>,
    firmlink_policy: &FirmlinkWalkPolicy,
    cancel: &CancellationToken,
) -> jwalk::WalkDir {
    let cancel_walk = cancel.clone();
    let firmlink_policy = firmlink_policy.clone();
    #[cfg(not(unix))]
    let _ = &firmlink_policy;
    let parallelism = if rayon::current_thread_index().is_some() {
        jwalk::Parallelism::Serial
    } else {
        let threads = std::thread::available_parallelism().map_or(2, |n| n.get().clamp(2, 4));
        match rayon::ThreadPoolBuilder::new()
            .num_threads(threads)
            .thread_name(|idx| format!("broomie-diskwalk-{idx}"))
            .build()
        {
            Ok(pool) => jwalk::Parallelism::RayonExistingPool {
                pool: std::sync::Arc::new(pool),
                busy_timeout: None,
            },
            Err(_) => jwalk::Parallelism::Serial,
        }
    };
    WalkDir::new(root)
        .parallelism(parallelism)
        .skip_hidden(false)
        .follow_links(false)
        .process_read_dir(move |_depth, _path, _state, children| {
            if cancel_walk.is_cancelled() {
                children.clear();
                return;
            }
            children.retain_mut(|res| {
                let Ok(entry) = res else {
                    return true;
                };
                if entry.file_type.is_symlink() {
                    entry.read_children = None;
                    return false;
                }
                if !entry.file_type.is_dir() {
                    return true;
                }
                let entry_path = entry.path();
                #[cfg(unix)]
                {
                    if firmlink_policy.is_twin(&entry_path)
                        || is_virtual_pseudo_fs_root(&entry_path)
                    {
                        entry.read_children = None;
                        return false;
                    }
                    if let Ok(meta) = entry.metadata() {
                        if meta.file_type().is_symlink()
                            || broomie_platform::is_cloud_placeholder_metadata(&meta)
                        {
                            entry.read_children = None;
                            return false;
                        }
                        if let Some(expected_dev) = root_dev {
                            use std::os::unix::fs::MetadataExt;
                            if meta.dev() != expected_dev
                                && !firmlink_policy.allows_jwalk_entry(&entry_path, meta.dev())
                            {
                                entry.read_children = None;
                                return false;
                            }
                        }
                    }
                    true
                }
                #[cfg(not(unix))]
                {
                    if is_virtual_pseudo_fs_root(&entry_path) {
                        entry.read_children = None;
                        return false;
                    }
                    if let Ok(meta) = entry.metadata()
                        && (meta.file_type().is_symlink()
                            || is_windows_reparse_point_metadata(&meta)
                            || broomie_platform::is_cloud_placeholder_metadata(&meta))
                    {
                        entry.read_children = None;
                        return false;
                    }
                    true
                }
            });
        })
}
