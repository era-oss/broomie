use std::collections::{HashMap, HashSet};
use std::fs::Metadata;
use std::path::{Path, PathBuf};

use broomie_platform::StandardPaths;
use chrono::{DateTime, Utc};
use jwalk::WalkDir;
use serde::{Deserialize, Serialize};
use tokio_util::sync::CancellationToken;

use crate::error::AnalyzerError;

/// Recursive `ncdu`-style disk usage tree node.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiskTreeNode {
    /// File or directory basename.
    pub name: String,
    /// Full path to this entry.
    pub path: PathBuf,
    /// Allocated physical size in bytes (`blocks() * 512` on Unix, `len()` elsewhere).
    pub size_bytes: u64,
    /// Apparent file size in bytes (`metadata.len()`), summed recursively for directories.
    pub apparent_bytes: u64,
    /// Total regular/non-directory files contained recursively.
    pub file_count: u64,
    /// Total subdirectories contained recursively.
    pub dir_count: u64,
    /// Whether this node is a directory.
    pub is_dir: bool,
    /// Last modification timestamp if available.
    pub modified_at: Option<DateTime<Utc>>,
    /// Child nodes sorted by `size_bytes` descending.
    pub children: Vec<DiskTreeNode>,
}

/// Filter parameters for finding large and/or old files.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LargeOldFilter {
    /// Minimum apparent file size in bytes.
    pub min_size_bytes: u64,
    /// Optional minimum age in days since last modification.
    pub min_age_days: Option<u64>,
    /// Maximum number of entries to return.
    pub top: usize,
}

/// A file matching [`LargeOldFilter`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LargeFileEntry {
    /// Full path to the file.
    pub path: PathBuf,
    /// Apparent file size in bytes.
    pub size_bytes: u64,
    /// Age in whole days since `modified_at`.
    pub age_days: u64,
    /// Last modification timestamp.
    pub modified_at: DateTime<Utc>,
}

/// High-value heavy directory or storage bucket surfaced for user review.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HiddenSpaceInsight {
    /// Stable identifier for this insight category.
    pub id: String,
    /// Human-readable display label.
    pub label: String,
    /// Directory path on disk.
    pub path: PathBuf,
    /// Physical disk usage in bytes.
    pub size_bytes: u64,
    /// Actionable guidance for reviewing or reclaiming space safely.
    pub hint: String,
}

/// APFS clone metadata returned for copy-on-write files on macOS.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ApfsCloneInfo {
    /// APFS clone/data-stream identifier (`ATTR_CMNEXT_CLONEID`).
    pub clone_id: u64,
    /// Whether `EF_SHARES_ALL_BLOCKS` is set (file shares all data blocks with a clone).
    pub shares_all_blocks: bool,
}

/// Tracks seen APFS full-block clones `(dev, clone_id)` so subsequent unmutated clones
/// do not inflate physical or apparent disk usage.
#[derive(Debug, Default)]
pub struct ApfsCloneTracker {
    seen_clones: HashSet<(u64, u64)>,
}

impl ApfsCloneTracker {
    /// Creates an empty clone tracker.
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns `true` if `info` represents a clone sharing all blocks with a previously seen
    /// file on the same device (`dev`).
    pub fn is_duplicate_full_clone(&mut self, dev: u64, info: ApfsCloneInfo) -> bool {
        info.shares_all_blocks
            && info.clone_id != 0
            && !self.seen_clones.insert((dev, info.clone_id))
    }
}

#[cfg(target_os = "macos")]
mod macos_apfs {
    use std::ffi::{CString, c_char, c_int, c_ulong, c_void};
    use std::os::unix::ffi::OsStrExt;
    use std::path::Path;

    use super::ApfsCloneInfo;

    const ATTR_BIT_MAP_COUNT: u16 = 5;
    const ATTR_CMN_RETURNED_ATTRS: u32 = 0x8000_0000;
    const ATTR_CMNEXT_CLONEID: u32 = 0x0000_0100;
    const ATTR_CMNEXT_EXT_FLAGS: u32 = 0x0000_0200;
    const FSOPT_NOFOLLOW: c_ulong = 0x0000_0001;
    const FSOPT_ATTR_CMN_EXTENDED: c_ulong = 0x0000_0020;
    const EF_SHARES_ALL_BLOCKS: u64 = 0x0000_0040;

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
        let c_path = CString::new(path.as_os_str().as_bytes()).ok()?;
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

        // SAFETY: `c_path` is NUL-terminated; `attr_list` is initialized with `ATTR_BIT_MAP_COUNT`;
        // `buf` is zero-initialized `CloneAttrBuf` whose exact byte size is passed as `attr_buf_size`.
        let rc = unsafe {
            getattrlist(
                c_path.as_ptr(),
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

/// Queries APFS clone metadata (`ATTR_CMNEXT_CLONEID` / `EF_SHARES_ALL_BLOCKS`) for `path` on macOS.
#[cfg(target_os = "macos")]
pub fn query_apfs_clone_info(path: &Path) -> Option<ApfsCloneInfo> {
    macos_apfs::query_apfs_clone_info(path)
}

#[derive(Debug)]
struct TempNode {
    name: String,
    path: PathBuf,
    depth: usize,
    parent: Option<PathBuf>,
    is_dir: bool,
    size_bytes: u64,
    apparent_bytes: u64,
    file_count: u64,
    dir_count: u64,
    modified_at: Option<DateTime<Utc>>,
    children_paths: Vec<PathBuf>,
}

#[cfg(unix)]
fn physical_size(meta: &Metadata) -> u64 {
    use std::os::unix::fs::MetadataExt;
    meta.blocks().saturating_mul(512)
}

#[cfg(not(unix))]
fn physical_size(meta: &Metadata) -> u64 {
    meta.len()
}

fn modified_utc(meta: &Metadata) -> Option<DateTime<Utc>> {
    meta.modified().ok().map(DateTime::<Utc>::from)
}

pub(crate) fn node_name(path: &Path) -> String {
    path.file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| path.to_string_lossy().into_owned())
}

fn is_virtual_pseudo_fs_root(path: &Path) -> bool {
    #[cfg(target_os = "linux")]
    {
        matches!(path.to_str(), Some("/proc" | "/sys" | "/dev"))
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = path;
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

    let walker = configure_walk(
        &walk_root,
        #[cfg(unix)]
        root_dev,
        cancel,
    );
    Ok((walk_root, root_meta, walker))
}

pub(crate) fn configure_walk(
    root: &Path,
    #[cfg(unix)] root_dev: Option<u64>,
    cancel: &CancellationToken,
) -> jwalk::WalkDir {
    let cancel_walk = cancel.clone();
    WalkDir::new(root)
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
                if !entry.file_type.is_dir() {
                    return true;
                }
                let entry_path = entry.path();
                if is_virtual_pseudo_fs_root(&entry_path) {
                    return false;
                }
                #[cfg(unix)]
                if let Some(expected_dev) = root_dev {
                    use std::os::unix::fs::MetadataExt;
                    if let Ok(meta) = entry.metadata()
                        && meta.dev() != expected_dev
                    {
                        entry.read_children = None;
                        return false;
                    }
                }
                true
            });
        })
}

/// Flat NTFS Master File Table / USN journal entry used to build a [`DiskTreeNode`] tree.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MftRecordEntry {
    /// 48-bit NTFS file reference number (FRN).
    pub file_ref_number: u64,
    /// Parent directory's 48-bit file reference number.
    pub parent_file_ref_number: u64,
    /// File or directory basename.
    pub name: String,
    /// Logical size in bytes (`0` for directories).
    pub size_bytes: u64,
    /// Whether this entry is a directory.
    pub is_dir: bool,
}

/// Builds a recursive [`DiskTreeNode`] tree from flat NTFS MFT/USN records rooted at `root_frn`.
///
/// Uses a `HashSet<u64>` guard to prevent infinite loops on cyclic parent links or duplicate
/// hardlink FRNs, aggregates `size_bytes`, `apparent_bytes`, `file_count`, and `dir_count`,
/// and sorts every directory's `children` descending by `size_bytes`. Returns `None` if
/// `root_frn` is missing from `records`.
pub fn build_disk_tree_from_mft_records(
    root_path: &Path,
    root_frn: u64,
    records: &[MftRecordEntry],
) -> Option<DiskTreeNode> {
    let mut by_frn: HashMap<u64, &MftRecordEntry> = HashMap::with_capacity(records.len());
    for rec in records {
        by_frn.entry(rec.file_ref_number).or_insert(rec);
    }

    if !by_frn.contains_key(&root_frn) {
        return None;
    }

    let mut children_by_parent: HashMap<u64, Vec<u64>> = HashMap::new();
    for rec in records {
        if rec.file_ref_number == rec.parent_file_ref_number {
            continue;
        }
        children_by_parent
            .entry(rec.parent_file_ref_number)
            .or_default()
            .push(rec.file_ref_number);
    }

    enum Frame {
        Enter {
            frn: u64,
            path: PathBuf,
            is_root: bool,
        },
        Exit {
            path: PathBuf,
            name: String,
            is_dir: bool,
            own_size: u64,
            child_count: usize,
        },
    }

    let mut visited: HashSet<u64> = HashSet::with_capacity(by_frn.len());
    visited.insert(root_frn);

    let mut stack = vec![Frame::Enter {
        frn: root_frn,
        path: root_path.to_path_buf(),
        is_root: true,
    }];
    let mut built: Vec<DiskTreeNode> = Vec::new();

    while let Some(frame) = stack.pop() {
        match frame {
            Frame::Enter { frn, path, is_root } => {
                let Some(rec) = by_frn.get(&frn) else {
                    continue;
                };
                let name = if is_root && rec.name.is_empty() {
                    node_name(root_path)
                } else {
                    rec.name.clone()
                };

                let mut child_frns = Vec::new();
                if rec.is_dir
                    && let Some(raw_children) = children_by_parent.get(&frn)
                {
                    for &child_frn in raw_children {
                        if by_frn.contains_key(&child_frn) && visited.insert(child_frn) {
                            child_frns.push(child_frn);
                        }
                    }
                }

                let child_count = child_frns.len();
                stack.push(Frame::Exit {
                    path: path.clone(),
                    name,
                    is_dir: rec.is_dir,
                    own_size: rec.size_bytes,
                    child_count,
                });

                for child_frn in child_frns.into_iter().rev() {
                    if let Some(child_rec) = by_frn.get(&child_frn) {
                        stack.push(Frame::Enter {
                            frn: child_frn,
                            path: path.join(&child_rec.name),
                            is_root: false,
                        });
                    }
                }
            }
            Frame::Exit {
                path,
                name,
                is_dir,
                own_size,
                child_count,
            } => {
                let split_idx = built.len().saturating_sub(child_count);
                let mut children = built.split_off(split_idx);

                let (size_bytes, apparent_bytes, file_count, dir_count) = if is_dir {
                    let mut sz = 0u64;
                    let mut app = 0u64;
                    let mut fc = 0u64;
                    let mut dc = 0u64;
                    for child in &children {
                        sz = sz.saturating_add(child.size_bytes);
                        app = app.saturating_add(child.apparent_bytes);
                        fc = fc.saturating_add(child.file_count);
                        dc = dc
                            .saturating_add(child.dir_count)
                            .saturating_add(u64::from(child.is_dir));
                    }
                    children.sort_by(|a, b| {
                        b.size_bytes
                            .cmp(&a.size_bytes)
                            .then_with(|| b.apparent_bytes.cmp(&a.apparent_bytes))
                            .then_with(|| a.name.cmp(&b.name))
                    });
                    (sz, app, fc, dc)
                } else {
                    (own_size, own_size, 1, 0)
                };

                built.push(DiskTreeNode {
                    name,
                    path,
                    size_bytes,
                    apparent_bytes,
                    file_count,
                    dir_count,
                    is_dir,
                    modified_at: None,
                    children,
                });
            }
        }
    }

    built.pop()
}

#[cfg(target_os = "windows")]
mod windows_mft {
    use std::ffi::c_void;
    use std::path::Path;

    use tokio_util::sync::CancellationToken;
    use windows_sys::Win32::Foundation::{
        CloseHandle, ERROR_HANDLE_EOF, GENERIC_READ, GetLastError, HANDLE, INVALID_HANDLE_VALUE,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, FILE_ATTRIBUTE_DIRECTORY, FILE_FLAG_BACKUP_SEMANTICS,
        FILE_FLAG_OPEN_REPARSE_POINT, FILE_ID_DESCRIPTOR, FILE_ID_DESCRIPTOR_0,
        FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, FileIdType,
        GetFileSizeEx, OPEN_EXISTING, OpenFileById,
    };
    use windows_sys::Win32::System::IO::DeviceIoControl;
    use windows_sys::Win32::System::Ioctl::{
        FSCTL_ENUM_USN_DATA, FSCTL_GET_NTFS_VOLUME_DATA, MFT_ENUM_DATA_V0, NTFS_VOLUME_DATA_BUFFER,
        USN_RECORD_V2,
    };

    use super::{DiskTreeNode, MftRecordEntry, build_disk_tree_from_mft_records, node_name};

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
            let rest = &trimmed[2..];
            if rest.is_empty() || rest == r"\" || rest == "/" {
                return Some((bytes[0] as char).to_ascii_uppercase());
            }
        }
        None
    }

    fn trim_tree_depth(node: &mut DiskTreeNode, depth: usize, max_depth: usize) {
        if depth >= max_depth {
            node.children.clear();
            return;
        }
        for child in &mut node.children {
            trim_tree_depth(child, depth + 1, max_depth);
        }
    }

    fn query_file_size_by_id(volume_handle: HANDLE, raw_frn: u64) -> Option<u64> {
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
        let mut file_size: i64 = 0;
        // SAFETY: `file_handle` is an open Win32 file handle guarded by `_file_guard` and
        // `file_size` points to valid writable stack storage for `GetFileSizeEx`.
        let ok = unsafe { GetFileSizeEx(file_handle, &mut file_size) };
        if ok != 0 && file_size >= 0 {
            Some(file_size as u64)
        } else {
            None
        }
    }

    pub(super) fn try_scan_ntfs_volume(
        root: &Path,
        max_depth: Option<usize>,
        cancel: &CancellationToken,
    ) -> Option<DiskTreeNode> {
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

        let mut enum_data = MFT_ENUM_DATA_V0 {
            StartFileReferenceNumber: 0,
            LowUsn: 0,
            HighUsn: i64::MAX,
        };
        // 64 KiB buffer aligned to 8 bytes (`u64`) for `USN_RECORD_V2` reads.
        let mut aligned_buf = vec![0u64; 8192];
        let buf_bytes_len = (aligned_buf.len() * std::mem::size_of::<u64>()) as u32;
        let mut records: Vec<MftRecordEntry> = Vec::new();
        let mut file_targets: Vec<(usize, u64)> = Vec::new();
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
                        && name_bytes % 2 == 0
                    {
                        let name_slice = &buf[offset + name_offset..offset + name_end];
                        let utf16: Vec<u16> = name_slice
                            .chunks_exact(2)
                            .map(|c| u16::from_le_bytes([c[0], c[1]]))
                            .collect();
                        let name = String::from_utf16_lossy(&utf16);
                        let frn = usn_rec.FileReferenceNumber & FRN_MASK;
                        let parent_frn = usn_rec.ParentFileReferenceNumber & FRN_MASK;
                        if frn == NTFS_ROOT_FRN {
                            saw_root = true;
                        }
                        let is_dir = (usn_rec.FileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
                        let rec_idx = records.len();
                        records.push(MftRecordEntry {
                            file_ref_number: frn,
                            parent_file_ref_number: parent_frn,
                            name,
                            size_bytes: 0,
                            is_dir,
                        });
                        if !is_dir {
                            file_targets.push((rec_idx, usn_rec.FileReferenceNumber));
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

        let mut file_count = 0u64;
        let mut total_resolved_bytes = 0u64;
        for (idx, raw_frn) in file_targets {
            if cancel.is_cancelled() {
                return None;
            }
            file_count = file_count.saturating_add(1);
            if let Some(sz) = query_file_size_by_id(handle.0, raw_frn) {
                records[idx].size_bytes = sz;
                total_resolved_bytes = total_resolved_bytes.saturating_add(sz);
            }
        }
        if file_count > 0 && total_resolved_bytes == 0 {
            tracing::debug!(
                path = %root.display(),
                file_count,
                "MFT file size resolution returned zero total bytes; falling back to jwalk"
            );
            return None;
        }

        if !saw_root {
            records.push(MftRecordEntry {
                file_ref_number: NTFS_ROOT_FRN,
                parent_file_ref_number: NTFS_ROOT_FRN,
                name: node_name(root),
                size_bytes: 0,
                is_dir: true,
            });
        }

        let mut tree = build_disk_tree_from_mft_records(root, NTFS_ROOT_FRN, &records)?;
        if let Some(limit) = max_depth {
            trim_tree_depth(&mut tree, 0, limit);
        }
        Some(tree)
    }
}

/// Scans `root` in parallel (`jwalk`/`rayon`) and builds a recursive [`DiskTreeNode`] tree
/// sorted by `size_bytes` descending, respecting `max_depth` and `cancel`.
pub fn scan_disk_tree(
    root: &Path,
    max_depth: Option<usize>,
    cancel: &CancellationToken,
) -> Result<DiskTreeNode, AnalyzerError> {
    if cancel.is_cancelled() {
        return Err(AnalyzerError::Cancelled);
    }

    #[cfg(target_os = "windows")]
    {
        if let Some(tree) = windows_mft::try_scan_ntfs_volume(root, max_depth, cancel) {
            return Ok(tree);
        }
        if cancel.is_cancelled() {
            return Err(AnalyzerError::Cancelled);
        }
        tracing::debug!(
            path = %root.display(),
            "NTFS MFT fast path skipped or failed; falling back to jwalk scanner"
        );
    }

    let root_meta = std::fs::metadata(root).map_err(|e| AnalyzerError::InvalidRoot {
        path: root.to_path_buf(),
        reason: e.to_string(),
    })?;

    if !root_meta.is_dir() {
        let is_file = root_meta.is_file();
        return Ok(DiskTreeNode {
            name: node_name(root),
            path: root.to_path_buf(),
            size_bytes: physical_size(&root_meta),
            apparent_bytes: root_meta.len(),
            file_count: u64::from(is_file),
            dir_count: 0,
            is_dir: false,
            modified_at: modified_utc(&root_meta),
            children: Vec::new(),
        });
    }

    let root_is_symlink = std::fs::symlink_metadata(root)
        .map(|m| m.file_type().is_symlink())
        .unwrap_or(false);
    let walk_root = if root_is_symlink {
        std::fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf())
    } else {
        root.to_path_buf()
    };

    #[cfg(unix)]
    let root_dev = {
        use std::os::unix::fs::MetadataExt;
        Some(root_meta.dev())
    };

    let mut nodes: HashMap<PathBuf, TempNode> = HashMap::new();
    nodes.insert(
        walk_root.clone(),
        TempNode {
            name: node_name(root),
            path: root.to_path_buf(),
            depth: 0,
            parent: None,
            is_dir: true,
            size_bytes: 0,
            apparent_bytes: 0,
            file_count: 0,
            dir_count: 0,
            modified_at: modified_utc(&root_meta),
            children_paths: Vec::new(),
        },
    );

    let walker = configure_walk(
        &walk_root,
        #[cfg(unix)]
        root_dev,
        cancel,
    );

    let keep_limit = max_depth.unwrap_or(usize::MAX);
    let mut max_kept_depth = 0usize;
    #[cfg(unix)]
    let mut seen_hardlinks: HashSet<(u64, u64)> = HashSet::new();
    #[cfg(target_os = "macos")]
    let mut clone_tracker = ApfsCloneTracker::new();

    for entry_res in walker {
        if cancel.is_cancelled() {
            return Err(AnalyzerError::Cancelled);
        }

        let entry = match entry_res {
            Ok(e) => e,
            Err(err) => {
                tracing::debug!(error = %err, "skipping unreadable entry during disk tree scan");
                continue;
            }
        };

        let depth = entry.depth;
        if depth == 0 {
            continue;
        }

        let path = entry.path();
        let meta = match entry.metadata() {
            Ok(m) => m,
            Err(err) => {
                tracing::debug!(path = %path.display(), error = %err, "skipping entry metadata error");
                continue;
            }
        };

        let is_dir = entry.file_type().is_dir();
        if !is_dir {
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                if meta.nlink() > 1 && !seen_hardlinks.insert((meta.dev(), meta.ino())) {
                    continue;
                }
            }
        }
        let raw_phys = if is_dir { 0 } else { physical_size(&meta) };
        let raw_apparent = if is_dir { 0 } else { meta.len() };
        #[cfg(target_os = "macos")]
        let (phys, apparent) = {
            use std::os::unix::fs::MetadataExt;
            if !is_dir
                && raw_phys > 0
                && meta.is_file()
                && let Some(clone_info) = query_apfs_clone_info(&path)
                && clone_tracker.is_duplicate_full_clone(meta.dev(), clone_info)
            {
                (0, 0)
            } else {
                (raw_phys, raw_apparent)
            }
        };
        #[cfg(not(target_os = "macos"))]
        let (phys, apparent) = (raw_phys, raw_apparent);
        let mod_at = modified_utc(&meta);

        if depth <= keep_limit {
            max_kept_depth = max_kept_depth.max(depth);
            let parent_path = entry.parent_path().to_path_buf();
            if let Some(parent_node) = nodes.get_mut(&parent_path) {
                parent_node.children_paths.push(path.clone());
            }
            nodes.insert(
                path.clone(),
                TempNode {
                    name: node_name(&path),
                    path,
                    depth,
                    parent: Some(parent_path),
                    is_dir,
                    size_bytes: phys,
                    apparent_bytes: apparent,
                    file_count: u64::from(!is_dir),
                    dir_count: 0,
                    modified_at: mod_at,
                    children_paths: Vec::new(),
                },
            );
        } else {
            // Roll entries deeper than `max_depth` directly into their kept ancestor.
            let steps_up = depth - keep_limit;
            let mut ancestor = path.as_path();
            for _ in 0..steps_up {
                if let Some(p) = ancestor.parent() {
                    ancestor = p;
                }
            }
            if let Some(ancestor_node) = nodes.get_mut(ancestor) {
                if is_dir {
                    ancestor_node.dir_count = ancestor_node.dir_count.saturating_add(1);
                } else {
                    ancestor_node.size_bytes = ancestor_node.size_bytes.saturating_add(phys);
                    ancestor_node.apparent_bytes =
                        ancestor_node.apparent_bytes.saturating_add(apparent);
                    ancestor_node.file_count = ancestor_node.file_count.saturating_add(1);
                }
            }
        }
    }

    if cancel.is_cancelled() {
        return Err(AnalyzerError::Cancelled);
    }

    // Group kept paths by depth so we can aggregate bottom-up in O(N).
    let mut by_depth: Vec<Vec<PathBuf>> = vec![Vec::new(); max_kept_depth + 1];
    for (path, node) in &nodes {
        by_depth[node.depth].push(path.clone());
    }

    for depth in (1..=max_kept_depth).rev() {
        for path in &by_depth[depth] {
            let (parent_opt, sz, app, fc, dc, is_dir) = match nodes.get(path) {
                Some(n) => (
                    n.parent.clone(),
                    n.size_bytes,
                    n.apparent_bytes,
                    n.file_count,
                    n.dir_count,
                    n.is_dir,
                ),
                None => continue,
            };
            if let Some(parent_path) = parent_opt
                && let Some(parent) = nodes.get_mut(&parent_path)
            {
                parent.size_bytes = parent.size_bytes.saturating_add(sz);
                parent.apparent_bytes = parent.apparent_bytes.saturating_add(app);
                parent.file_count = parent.file_count.saturating_add(fc);
                parent.dir_count = parent
                    .dir_count
                    .saturating_add(dc)
                    .saturating_add(u64::from(is_dir));
            }
        }
    }

    build_tree_node_iterative(&walk_root, &mut nodes).ok_or_else(|| AnalyzerError::InvalidRoot {
        path: root.to_path_buf(),
        reason: "root missing after scan".to_string(),
    })
}

fn build_tree_node_iterative(
    root_path: &Path,
    nodes: &mut HashMap<PathBuf, TempNode>,
) -> Option<DiskTreeNode> {
    enum Frame {
        Enter(PathBuf),
        Exit { temp: TempNode, child_count: usize },
    }

    let mut stack = vec![Frame::Enter(root_path.to_path_buf())];
    let mut built: Vec<DiskTreeNode> = Vec::new();

    while let Some(frame) = stack.pop() {
        match frame {
            Frame::Enter(path) => {
                let Some(mut temp) = nodes.remove(&path) else {
                    continue;
                };
                let child_paths = std::mem::take(&mut temp.children_paths);
                let existing_children: Vec<PathBuf> = child_paths
                    .into_iter()
                    .filter(|p| nodes.contains_key(p))
                    .collect();
                let child_count = existing_children.len();
                stack.push(Frame::Exit { temp, child_count });
                for child_path in existing_children.into_iter().rev() {
                    stack.push(Frame::Enter(child_path));
                }
            }
            Frame::Exit { temp, child_count } => {
                let split_idx = built.len().saturating_sub(child_count);
                let mut children = built.split_off(split_idx);
                children.sort_by(|a, b| {
                    b.size_bytes
                        .cmp(&a.size_bytes)
                        .then_with(|| b.apparent_bytes.cmp(&a.apparent_bytes))
                        .then_with(|| a.name.cmp(&b.name))
                });
                built.push(DiskTreeNode {
                    name: temp.name,
                    path: temp.path,
                    size_bytes: temp.size_bytes,
                    apparent_bytes: temp.apparent_bytes,
                    file_count: temp.file_count,
                    dir_count: temp.dir_count,
                    is_dir: temp.is_dir,
                    modified_at: temp.modified_at,
                    children,
                });
            }
        }
    }

    built.pop()
}

/// Finds files under `root` matching size and age criteria in `filter`, sorted largest-first
/// and truncated to `filter.top`.
pub fn find_large_old_files(
    root: &Path,
    filter: &LargeOldFilter,
    cancel: &CancellationToken,
) -> Result<Vec<LargeFileEntry>, AnalyzerError> {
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
    let walk_root = if std::fs::symlink_metadata(root)
        .map(|m| m.file_type().is_symlink())
        .unwrap_or(false)
    {
        std::fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf())
    } else {
        root.to_path_buf()
    };

    let now = Utc::now();
    let walker = configure_walk(
        &walk_root,
        #[cfg(unix)]
        root_dev,
        cancel,
    );

    let mut matches = Vec::new();
    for entry_res in walker {
        if cancel.is_cancelled() {
            return Err(AnalyzerError::Cancelled);
        }

        let entry = match entry_res {
            Ok(e) => e,
            Err(err) => {
                tracing::debug!(error = %err, "skipping unreadable entry during large/old scan");
                continue;
            }
        };

        if !entry.file_type().is_file() {
            continue;
        }

        let meta = match entry.metadata() {
            Ok(m) => m,
            Err(err) => {
                tracing::debug!(path = %entry.path().display(), error = %err, "skipping metadata error");
                continue;
            }
        };

        let size_bytes = meta.len();
        if size_bytes < filter.min_size_bytes {
            continue;
        }

        let Some(modified_at) = modified_utc(&meta) else {
            continue;
        };

        let age_days = now
            .signed_duration_since(modified_at)
            .num_days()
            .max(0)
            .cast_unsigned();

        if let Some(min_age) = filter.min_age_days
            && age_days < min_age
        {
            continue;
        }

        matches.push(LargeFileEntry {
            path: entry.path(),
            size_bytes,
            age_days,
            modified_at,
        });
    }

    matches.sort_by(|a, b| {
        b.size_bytes
            .cmp(&a.size_bytes)
            .then_with(|| b.age_days.cmp(&a.age_days))
            .then_with(|| a.path.cmp(&b.path))
    });
    matches.truncate(filter.top);
    Ok(matches)
}

fn is_real_home_dir(home: &Path) -> bool {
    std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from)
        .is_some_and(|real| real == home)
}

fn measure_dir_physical_bytes(root: &Path, min_age_days: Option<u64>) -> u64 {
    if !root.is_dir() {
        return 0;
    }

    let now = Utc::now();
    #[cfg(unix)]
    let mut seen_hardlinks: HashSet<(u64, u64)> = HashSet::new();
    #[cfg(target_os = "macos")]
    let mut clone_tracker = ApfsCloneTracker::new();

    let mut total: u64 = 0;
    for entry_res in WalkDir::new(root).skip_hidden(false).follow_links(false) {
        let Ok(entry) = entry_res else {
            continue;
        };
        if entry.file_type().is_dir() {
            continue;
        }
        let Ok(meta) = entry.metadata() else {
            continue;
        };

        if let Some(min_days) = min_age_days {
            let Some(mod_at) = modified_utc(&meta) else {
                continue;
            };
            let age_days = now
                .signed_duration_since(mod_at)
                .num_days()
                .max(0)
                .cast_unsigned();
            if age_days < min_days {
                continue;
            }
        }

        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if meta.nlink() > 1 && !seen_hardlinks.insert((meta.dev(), meta.ino())) {
                continue;
            }
        }

        let phys = physical_size(&meta);
        if phys == 0 {
            continue;
        }

        #[cfg(target_os = "macos")]
        if meta.is_file() {
            use std::os::unix::fs::MetadataExt;
            let entry_path = entry.path();
            if let Some(clone_info) = query_apfs_clone_info(&entry_path)
                && clone_tracker.is_duplicate_full_clone(meta.dev(), clone_info)
            {
                continue;
            }
        }

        total = total.saturating_add(phys);
    }
    total
}

/// Pure read-only helper surfacing high-value heavy directories that exist under `paths`:
/// `Old Downloads 90d+`, `Xcode DerivedData/Simulators`, `iOS Backups`, `Docker/OrbStack Data`,
/// `Steam Library`, and `mise installs`.
pub fn collect_hidden_space_insights(paths: &StandardPaths) -> Vec<HiddenSpaceInsight> {
    let mut insights = Vec::new();
    let mut visited_dirs: HashSet<PathBuf> = HashSet::new();

    // 1. Old Downloads (90+ days untouched)
    let downloads = paths.home.join("Downloads");
    if downloads.is_dir() {
        let old_bytes = measure_dir_physical_bytes(&downloads, Some(90));
        if old_bytes > 0 {
            insights.push(HiddenSpaceInsight {
                id: "old_downloads_90d".to_string(),
                label: "Old Downloads (90d+)".to_string(),
                path: downloads,
                size_bytes: old_bytes,
                hint: "Files in Downloads untouched for 90+ days; review old installers, archives, and disk images.".to_string(),
            });
        }
    }

    // 2. High-value heavy directories
    let mut candidates: Vec<(&str, &str, PathBuf, &str)> = vec![
        (
            "xcode_derived_data",
            "Xcode DerivedData",
            paths.home.join("Library/Developer/Xcode/DerivedData"),
            "Xcode build intermediates; safe to clean stale project build caches when Xcode is closed.",
        ),
        (
            "xcode_simulators",
            "Xcode Simulators",
            paths.home.join("Library/Developer/CoreSimulator/Devices"),
            "iOS/tvOS/watchOS simulator device volumes; prune unavailable runtimes with 'xcrun simctl delete unavailable'.",
        ),
        (
            "xcode_simulator_caches",
            "Xcode Simulator Caches",
            paths.home.join("Library/Developer/CoreSimulator/Caches"),
            "Xcode CoreSimulator dyld and runtime caches; clean safely when simulators are stopped.",
        ),
        (
            "ios_backups",
            "iOS Backups",
            paths
                .home
                .join("Library/Application Support/MobileSync/Backup"),
            "Local iPhone/iPad device backups; remove obsolete device backups via Finder or Apple Devices.",
        ),
        (
            "orbstack_data",
            "OrbStack Data",
            paths.home.join("OrbStack"),
            "OrbStack Linux VM and container storage; reclaim space via 'orb' or 'docker system prune'.",
        ),
        (
            "orbstack_state",
            "OrbStack State",
            paths.home.join(".orbstack"),
            "OrbStack VM disk images and state; inspect unused volumes and images before pruning.",
        ),
        (
            "docker_data",
            "Docker Data",
            paths.home.join("Library/Containers/com.docker.docker/Data"),
            "Docker Desktop VM disk images and container layers; prune unused data with 'docker system prune'.",
        ),
        (
            "docker_data",
            "Docker Data",
            paths.home.join(".local/share/docker"),
            "Rootless Docker images, containers, and volumes; prune unused data with 'docker system prune'.",
        ),
        (
            "docker_data",
            "Docker Data",
            paths.home.join("AppData/Local/Docker"),
            "Docker Desktop WSL/VM disk images; prune unused data with 'docker system prune'.",
        ),
        (
            "steam_library",
            "Steam Library",
            paths.home.join("Library/Application Support/Steam"),
            "Installed Steam games and shader caches; uninstall unused titles from the Steam client.",
        ),
        (
            "steam_library",
            "Steam Library",
            paths.home.join(".local/share/Steam"),
            "Installed Steam games, Proton prefixes, and shader caches; uninstall unused titles from Steam.",
        ),
        (
            "steam_library",
            "Steam Library",
            paths.home.join(".steam/steam"),
            "Installed Steam games, Proton prefixes, and shader caches; uninstall unused titles from Steam.",
        ),
        (
            "steam_library",
            "Steam Library",
            paths.home.join("AppData/Local/Steam"),
            "Steam local library and caches; uninstall unused titles from the Steam client.",
        ),
        (
            "mise_installs",
            "mise installs",
            paths.home.join(".local/share/mise/installs"),
            "Installed mise toolchains and runtime versions; prune unused versions with 'mise prune'.",
        ),
    ];

    if is_real_home_dir(&paths.home)
        && let Some(xdg_data) = std::env::var_os("XDG_DATA_HOME")
            .map(PathBuf::from)
            .filter(|p| p.is_absolute())
    {
        candidates.push((
            "mise_installs",
            "mise installs",
            xdg_data.join("mise/installs"),
            "Installed mise toolchains and runtime versions; prune unused versions with 'mise prune'.",
        ));
    }

    for (id, label, path, hint) in candidates {
        if !path.is_dir() {
            continue;
        }
        let canonical = std::fs::canonicalize(&path).unwrap_or_else(|_| path.clone());
        if !visited_dirs.insert(canonical) {
            continue;
        }
        let size_bytes = measure_dir_physical_bytes(&path, None);
        if size_bytes == 0 {
            continue;
        }
        insights.push(HiddenSpaceInsight {
            id: id.to_string(),
            label: label.to_string(),
            path,
            size_bytes,
            hint: hint.to_string(),
        });
    }

    insights.sort_by(|a, b| {
        b.size_bytes
            .cmp(&a.size_bytes)
            .then_with(|| a.id.cmp(&b.id))
            .then_with(|| a.path.cmp(&b.path))
    });

    insights
}
